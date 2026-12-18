/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <functional>
#include <new>
#include <thread>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "data_fabric_address_errors.h"
#include "data_fabric_address_service_impl.h"
#include "data_fabric_address_test_utils.h"
#include "fakes/navigation_mock.h"
#include "navigation_common_utils.h"
#include "system_ability_definition.h"

using namespace OHOS;
using namespace OHOS::DataFabricAddress;
using namespace NativePreferences;
using namespace testing;
using namespace testing::ext;
using DataFabricAddressTest::TestDataFabricAddressCallbackStub;

namespace {
constexpr int32_t TEST_LOCATION_LOCATOR_SA_ID = LOCATION_LOCATOR_SA_ID;
constexpr int32_t TEST_UNRELATED_SA_ID = 9000;
bool g_failDeathRecipientAllocation = false;

class NullRemoteCallbackStub : public TestDataFabricAddressCallbackStub {
public:
    sptr<IRemoteObject> AsObject() override
    {
        return nullptr;
    }
};

// An IRemoteObject whose AddDeathRecipient always fails, used to verify that a failed death-notice
// registration must not commit the cache entry.
class RegistrationFailedRemote : public IRemoteObject {
public:
    RegistrationFailedRemote() : IRemoteObject(u"RegistrationFailedRemote") {}
    ~RegistrationFailedRemote() override = default;
    int32_t GetObjectRefCount() override { return 0; }
    int SendRequest(uint32_t, MessageParcel &, MessageParcel &, MessageOption &) override { return 0; }
    bool AddDeathRecipient(const sptr<DeathRecipient> &) override { return false; }
    bool RemoveDeathRecipient(const sptr<DeathRecipient> &) override { return true; }
    int Dump(int, const std::vector<std::u16string> &) override { return 0; }
};

// A callback whose AsObject() returns the RegistrationFailedRemote, used to verify that a failed
// death-notice registration does not commit the cache entry.
class RegistrationFailedCallbackStub : public TestDataFabricAddressCallbackStub {
public:
    sptr<IRemoteObject> AsObject() override
    {
        return registrationFailedRemote_;
    }

private:
    sptr<IRemoteObject> registrationFailedRemote_ = new RegistrationFailedRemote();
};

// An IRemoteObject which accepts the death recipient and can be flipped to dead after it has been
// cached, used to verify that the stale entry is cleaned before the occupancy check. The remote must
// be alive when it is cached (the death notice was lost afterwards), otherwise the explicit alive
// check of AddCallback would reject it before the cache insertion.
class DeadRemote : public RegistrationFailedRemote {
public:
    DeadRemote() = default;
    ~DeadRemote() override = default;
    bool AddDeathRecipient(const sptr<DeathRecipient> &) override { return true; }
    bool IsObjectDead() const override { return dead_; }
    void MarkDead() { dead_ = true; }

private:
    bool dead_ = false;
};

// A callback whose remote can be flipped to dead after it has been cached, used to verify the stale
// entry cleanup before the occupancy check.
class DeadRemoteCallbackStub : public TestDataFabricAddressCallbackStub {
public:
    sptr<IRemoteObject> AsObject() override
    {
        return deadRemote_;
    }

    sptr<DeadRemote> deadRemote_ = new DeadRemote();
};

// An IRemoteObject which counts the death-notice registrations and removals, used to verify that the
// recipient of a replaced subscription is released once the replacement is committed.
class RecipientCountingRemote : public IRemoteObject {
public:
    RecipientCountingRemote() : IRemoteObject(u"RecipientCountingRemote") {}
    ~RecipientCountingRemote() override = default;
    int32_t GetObjectRefCount() override
    {
        return 0;
    }
    int SendRequest(uint32_t, MessageParcel &, MessageParcel &, MessageOption &) override
    {
        return 0;
    }
    bool AddDeathRecipient(const sptr<DeathRecipient> &recipient) override
    {
        if (recipient != nullptr) {
            recipient_ = recipient;
            addCount_++;
        }
        return true;
    }
    bool RemoveDeathRecipient(const sptr<DeathRecipient> &recipient) override
    {
        if (recipient != nullptr && recipient_ == recipient) {
            removeCount_++;
        }
        return true;
    }
    bool IsObjectDead() const override
    {
        return false;
    }
    int Dump(int, const std::vector<std::u16string> &) override
    {
        return 0;
    }

    int32_t addCount_ = 0;
    int32_t removeCount_ = 0;
private:
    sptr<DeathRecipient> recipient_;
};

// A callback exposing the counting remote, used by the replacement test.
class RecipientCountingCallbackStub : public TestDataFabricAddressCallbackStub {
public:
    sptr<IRemoteObject> AsObject() override
    {
        return countingRemote_;
    }

    sptr<RecipientCountingRemote> countingRemote_ = new RecipientCountingRemote();
};

// An IRemoteObject which delivers the death notice synchronously from AddDeathRecipient, simulating an
// IPC implementation which notifies an already dead proxy from inside the registration call.
class SynchronousObituaryRemote : public IRemoteObject {
public:
    SynchronousObituaryRemote() : IRemoteObject(u"SynchronousObituaryRemote") {}
    ~SynchronousObituaryRemote() override = default;
    int32_t GetObjectRefCount() override
    {
        return 0;
    }
    int SendRequest(uint32_t, MessageParcel &, MessageParcel &, MessageOption &) override
    {
        return 0;
    }
    bool AddDeathRecipient(const sptr<DeathRecipient> &recipient) override
    {
        addCalled = true;
        dead_ = true;
        if (recipient != nullptr) {
            obituaryCount++;
            wptr<IRemoteObject> self(static_cast<IRemoteObject *>(this));
            recipient->OnRemoteDied(self);
        }
        return true;
    }
    bool RemoveDeathRecipient(const sptr<DeathRecipient> &) override
    {
        return true;
    }
    bool IsObjectDead() const override
    {
        return dead_;
    }
    int Dump(int, const std::vector<std::u16string> &) override
    {
        return 0;
    }

    bool addCalled = false;
    int32_t obituaryCount = 0;

private:
    bool dead_ = false;
};

class SynchronousObituaryCallbackStub : public TestDataFabricAddressCallbackStub {
public:
    sptr<IRemoteObject> AsObject() override
    {
        return remote_;
    }

    sptr<SynchronousObituaryRemote> remote_ = new SynchronousObituaryRemote();
};

// An IRemoteObject which delivers the death notice synchronously from RemoveDeathRecipient, simulating
// an IPC implementation which notifies from inside the removal call.
class SynchronousRemoveObituaryRemote : public IRemoteObject {
public:
    SynchronousRemoveObituaryRemote() : IRemoteObject(u"SynchronousRemoveObituaryRemote") {}
    ~SynchronousRemoveObituaryRemote() override = default;
    int32_t GetObjectRefCount() override
    {
        return 0;
    }
    int SendRequest(uint32_t, MessageParcel &, MessageParcel &, MessageOption &) override
    {
        return 0;
    }
    bool AddDeathRecipient(const sptr<DeathRecipient> &recipient) override
    {
        recipient_ = recipient;
        return recipient_ != nullptr;
    }
    bool RemoveDeathRecipient(const sptr<DeathRecipient> &recipient) override
    {
        if (recipient == nullptr || recipient != recipient_) {
            return true;
        }
        removeCount++;
        wptr<IRemoteObject> self(static_cast<IRemoteObject *>(this));
        recipient->OnRemoteDied(self);
        return true;
    }
    bool IsObjectDead() const override
    {
        return false;
    }
    int Dump(int, const std::vector<std::u16string> &) override
    {
        return 0;
    }

    int32_t removeCount = 0;

private:
    sptr<DeathRecipient> recipient_;
};

class SynchronousRemoveObituaryCallbackStub : public TestDataFabricAddressCallbackStub {
public:
    sptr<IRemoteObject> AsObject() override
    {
        return remote_;
    }

    sptr<SynchronousRemoveObituaryRemote> remote_ = new SynchronousRemoveObituaryRemote();
};

// An IRemoteObject which counts death recipient calls and runs test hooks while the service cache lock
// must not be held.
class HookedDeathRemote : public IRemoteObject {
public:
    HookedDeathRemote() : IRemoteObject(u"HookedDeathRemote") {}
    ~HookedDeathRemote() override = default;
    int32_t GetObjectRefCount() override
    {
        return 0;
    }
    int SendRequest(uint32_t, MessageParcel &, MessageParcel &, MessageOption &) override
    {
        return 0;
    }
    bool AddDeathRecipient(const sptr<DeathRecipient> &) override
    {
        addCount_++;
        if (onAdd_) {
            onAdd_();
        }
        return true;
    }
    bool RemoveDeathRecipient(const sptr<DeathRecipient> &) override
    {
        removeCount_++;
        if (onRemove_) {
            onRemove_();
        }
        return true;
    }
    bool IsObjectDead() const override
    {
        return false;
    }
    int Dump(int, const std::vector<std::u16string> &) override
    {
        return 0;
    }

    std::function<void()> onAdd_;
    std::function<void()> onRemove_;
    int32_t addCount_ = 0;
    int32_t removeCount_ = 0;
};

class HookedDeathCallbackStub : public TestDataFabricAddressCallbackStub {
public:
    sptr<IRemoteObject> AsObject() override
    {
        return remote_;
    }

    sptr<HookedDeathRemote> remote_ = new HookedDeathRemote();
};

// The service AddCallback/RemoveCallback take a generation out-parameter. The existing test cases
// only check the cache side effect, wrap the calls so that the generation stays a local detail.
inline bool TestAddCallback(DataFabricAddressServiceImpl *service, const DataFabricAddressParams &params,
    const sptr<IDataFabricAddressCallback> &callback)
{
    uint64_t generation = 0;
    return service->AddCallback(params, callback, generation);
}

inline int32_t TestRemoveCallback(DataFabricAddressServiceImpl *service, const DataFabricAddressParams &params,
    sptr<IRemoteObject> &callbackObject, sptr<IRemoteObject::DeathRecipient> &deathRecipient, bool &removed)
{
    uint64_t generation = 0;
    DataFabricAddressServiceImpl::UnsubscribeMode mode = DataFabricAddressServiceImpl::UnsubscribeMode::NORMAL;
    return service->RemoveCallback(params, callbackObject, deathRecipient, removed, generation, mode);
}

// Probes the subscribe call mutex from another thread. While the owner holds it across the manager call,
// a try_lock from another thread can not succeed. try_lock must not be called on the owning thread.
inline bool IsSubscribeCallMutexHeld(DataFabricAddressServiceImpl *service)
{
    std::atomic<bool> acquired { false };
    std::thread probe([service, &acquired]() {
        if (service->subscribeCallMutex_.try_lock()) {
            acquired = true;
            service->subscribeCallMutex_.unlock();
        }
    });
    probe.join();
    return !acquired;
}

class DataFabricAddressServiceImplTest : public testing::Test {
public:
    void SetUp() override
    {
        ResetFactoryToUninit();
        DataFabricAddressTest::ResetNavigationManagerMock();
        DataFabricAddressTest::ResetNavigationCommonUtilsMock();
    }

    void TearDown() override
    {
        ResetFactoryToUninit();
    }

    static void InitFactory()
    {
        auto &factory = DataFabricAddressServiceImpl::factory_;
        factory.staticActs_->OnSystemAbilityAdded(TEST_LOCATION_LOCATOR_SA_ID, "");
    }

    static void ResetFactoryToUninit()
    {
        auto &factory = DataFabricAddressServiceImpl::factory_;
        factory.staticActs_->OnSystemAbilityRemoved(TEST_LOCATION_LOCATOR_SA_ID, "");
    }

    static bool IsFactoryInited()
    {
        return DataFabricAddressServiceImpl::factory_.IsInited();
    }
};

} // namespace

// The death recipient allocation uses new (std::nothrow). Replace the global nothrow allocation function
// so a unit test can force the allocation failure branch deterministically.
void *operator new(std::size_t size, const std::nothrow_t &) noexcept
{
    if (g_failDeathRecipientAllocation &&
        size == sizeof(OHOS::DataFabricAddress::DataFabricAddressServiceImpl::DeathRecipientListener)) {
        return nullptr;
    }
    return ::operator new(size);
}

void operator delete(void *ptr, const std::nothrow_t &) noexcept
{
    ::operator delete(ptr);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest001
 * @tc.desc: Test factory init status when the location ability is added and an unrelated ability is ignored.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest001, TestSize.Level0)
{
    EXPECT_FALSE(IsFactoryInited());
    auto &factory = DataFabricAddressServiceImpl::factory_;
    factory.staticActs_->OnSystemAbilityAdded(TEST_UNRELATED_SA_ID, "");
    EXPECT_FALSE(IsFactoryInited());
    factory.staticActs_->OnSystemAbilityAdded(TEST_LOCATION_LOCATOR_SA_ID, "");
    EXPECT_TRUE(IsFactoryInited());
}

/**
 * @tc.name: DataFabricAddressServiceImplTest002
 * @tc.desc: Test factory init status when the location ability is removed after init.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest002, TestSize.Level0)
{
    InitFactory();
    EXPECT_TRUE(IsFactoryInited());
    auto &factory = DataFabricAddressServiceImpl::factory_;
    factory.staticActs_->OnSystemAbilityAdded(TEST_LOCATION_LOCATOR_SA_ID, "");
    EXPECT_TRUE(IsFactoryInited());
    factory.staticActs_->OnSystemAbilityRemoved(TEST_LOCATION_LOCATOR_SA_ID, "");
    EXPECT_FALSE(IsFactoryInited());
    factory.staticActs_->OnSystemAbilityAdded(TEST_LOCATION_LOCATOR_SA_ID, "");
    EXPECT_TRUE(IsFactoryInited());
}

/**
 * @tc.name: DataFabricAddressServiceImplTest003
 * @tc.desc: Test factory init status when an unrelated system ability is removed after init.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest003, TestSize.Level0)
{
    InitFactory();
    EXPECT_TRUE(IsFactoryInited());
    auto &factory = DataFabricAddressServiceImpl::factory_;
    factory.staticActs_->OnSystemAbilityRemoved(TEST_UNRELATED_SA_ID, "");
    EXPECT_TRUE(IsFactoryInited());
    EXPECT_EQ(DataFabricAddressTest::GetLocatorRemovedCount(), 0);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest004
 * @tc.desc: Test Subscribe when the system ability has not been initialized.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest004, TestSize.Level0)
{
    DataFabricAddressServiceImpl service;
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    int32_t result = service.Subscribe(params, callback);
    EXPECT_EQ(result, INTERNAL_EXCEPTION);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest005
 * @tc.desc: Test Unsubscribe does not require the locator, it succeeds when the system ability has not
 *           been initialized.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest005, TestSize.Level0)
{
    DataFabricAddressServiceImpl service;
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    int32_t result = service.Unsubscribe(params);
    EXPECT_EQ(result, RUN_OK);
    EXPECT_TRUE(service.subscribeCacheMap_.empty());
}

/**
 * @tc.name: DataFabricAddressServiceImplTest006
 * @tc.desc: Test Subscribe succeeds when the system ability is initialized and the params are valid.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest006, TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    DataFabricAddressServiceImpl service;
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    int32_t result = service.Subscribe(params, callback);
    EXPECT_EQ(result, RUN_OK);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest007
 * @tc.desc: Test Unsubscribe succeeds when the params are not subscribed.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest007, TestSize.Level0)
{
    InitFactory();
    DataFabricAddressServiceImpl service;
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    int32_t result = service.Unsubscribe(params);
    EXPECT_EQ(result, RUN_OK);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest008
 * @tc.desc: Test ValidateParams when the scenario type is not navigation commute.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest008, TestSize.Level0)
{
    DataFabricAddressServiceImpl service;
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    // Scenario type outside the valid range of BusinessScenario.
    params.scenarioType = static_cast<BusinessScenario>(1);
    NativePreferences::LocationPoint homePoint;
    NativePreferences::LocationPoint companyPoint;
    int32_t result = service.ValidateParams(params, homePoint, companyPoint);
    EXPECT_EQ(result, ABNORMAL_OPERATION_EXCEPTION);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest009
 * @tc.desc: Test ValidateParams when there is only one reference point.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest009, TestSize.Level0)
{
    DataFabricAddressServiceImpl service;
    NativePreferences::DataFabricAddressParams params;
    params.scenarioType = BusinessScenario::SCENARIO_NAVIGATION_COMMUTE;
    params.locationInfo.actionType = ActionType::SUBSCRIPTION;
    params.locationInfo.points = {
        { LabelType::HOME, CoordinateSystemType::WGS84, DataFabricAddressTest::MakeWgs84HomePoint() },
    };
    NativePreferences::LocationPoint homePoint;
    NativePreferences::LocationPoint companyPoint;
    int32_t result = service.ValidateParams(params, homePoint, companyPoint);
    EXPECT_EQ(result, PARAMETER_EXCEPTION);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest010
 * @tc.desc: Test ValidateParams when both reference points are company points.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest010, TestSize.Level0)
{
    DataFabricAddressServiceImpl service;
    NativePreferences::DataFabricAddressParams params;
    params.scenarioType = BusinessScenario::SCENARIO_NAVIGATION_COMMUTE;
    params.locationInfo.actionType = ActionType::SUBSCRIPTION;
    params.locationInfo.points = {
        { LabelType::COMPANY, CoordinateSystemType::WGS84, DataFabricAddressTest::MakeWgs84HomePoint() },
        { LabelType::COMPANY, CoordinateSystemType::WGS84, DataFabricAddressTest::MakeWgs84CompanyPoint() },
    };
    NativePreferences::LocationPoint homePoint;
    NativePreferences::LocationPoint companyPoint;
    int32_t result = service.ValidateParams(params, homePoint, companyPoint);
    EXPECT_EQ(result, PARAMETER_EXCEPTION);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest011
 * @tc.desc: Test ValidateParams when both reference points are home points.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest011, TestSize.Level0)
{
    DataFabricAddressServiceImpl service;
    NativePreferences::DataFabricAddressParams params;
    params.scenarioType = BusinessScenario::SCENARIO_NAVIGATION_COMMUTE;
    params.locationInfo.actionType = ActionType::SUBSCRIPTION;
    params.locationInfo.points = {
        { LabelType::HOME, CoordinateSystemType::WGS84, DataFabricAddressTest::MakeWgs84HomePoint() },
        { LabelType::HOME, CoordinateSystemType::WGS84, DataFabricAddressTest::MakeWgs84CompanyPoint() },
    };
    NativePreferences::LocationPoint homePoint;
    NativePreferences::LocationPoint companyPoint;
    int32_t result = service.ValidateParams(params, homePoint, companyPoint);
    EXPECT_EQ(result, PARAMETER_EXCEPTION);
}

/**
 * @tc.name: ValidateParams_InvalidActionType_Rejected
 * @tc.desc: Test ValidateParams rejects an out-of-range action type with PARAMETER_EXCEPTION. The
 *           in-process validation covers the requests constructed without going through the parcel,
 *           the boundary check in Unmarshal only guards the binder path.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, ValidateParams_InvalidActionType_Rejected, TestSize.Level0)
{
    DataFabricAddressServiceImpl service;
    for (const int32_t invalidAction : { -1, 2, INT32_MAX }) {
        NativePreferences::DataFabricAddressParams params =
            DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
                DataFabricAddressTest::MakeWgs84CompanyPoint());
        params.locationInfo.actionType = static_cast<ActionType>(invalidAction);
        NativePreferences::LocationPoint homePoint;
        NativePreferences::LocationPoint companyPoint;
        int32_t result = service.ValidateParams(params, homePoint, companyPoint);
        EXPECT_EQ(result, PARAMETER_EXCEPTION);
    }
}

/**
 * @tc.name: Subscribe_InvalidActionType_RejectedWithoutOccupyingSlot
 * @tc.desc: Test a subscribe with an out-of-range action type returns PARAMETER_EXCEPTION before the
 *           cache insertion, so the single subscriber slot and the navigation manager stay untouched.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, Subscribe_InvalidActionType_RejectedWithoutOccupyingSlot, TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    for (const int32_t invalidAction : { -1, 2, INT32_MAX }) {
        sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
        NativePreferences::DataFabricAddressParams params =
            DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
                DataFabricAddressTest::MakeWgs84CompanyPoint());
        params.locationInfo.actionType = static_cast<ActionType>(invalidAction);
        int32_t result = service->Subscribe(params, callback);
        EXPECT_EQ(result, PARAMETER_EXCEPTION);
        EXPECT_TRUE(service->subscribeCacheMap_.empty());
        EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 0);
    }

    // A valid subscription of the same caller succeeds after the rejected attempts, the out-of-range
    // value never occupied the single subscriber slot.
    sptr<IDataFabricAddressCallback> validCallback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams validParams =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    int32_t validResult = service->Subscribe(validParams, validCallback);
    EXPECT_EQ(validResult, RUN_OK);
    EXPECT_EQ(service->subscribeCacheMap_.size(), 1u);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 1);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest012
 * @tc.desc: Test ValidateParams when home and company commute distance is supported.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest012, TestSize.Level0)
{
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    DataFabricAddressServiceImpl service;
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    NativePreferences::LocationPoint homePoint;
    NativePreferences::LocationPoint companyPoint;
    int32_t result = service.ValidateParams(params, homePoint, companyPoint);
    EXPECT_EQ(result, RUN_OK);
    EXPECT_EQ(homePoint.latitude, DataFabricAddressTest::MakeWgs84HomePoint().latitude);
    EXPECT_EQ(companyPoint.latitude, DataFabricAddressTest::MakeWgs84CompanyPoint().latitude);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest013
 * @tc.desc: Test ValidateParams when the distance between home and company cannot be obtained.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest013, TestSize.Level0)
{
    DataFabricAddressTest::SetGetDistanceResult(false, 0.0);
    DataFabricAddressServiceImpl service;
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    NativePreferences::LocationPoint homePoint;
    NativePreferences::LocationPoint companyPoint;
    int32_t result = service.ValidateParams(params, homePoint, companyPoint);
    EXPECT_EQ(result, INTERNAL_EXCEPTION);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest014
 * @tc.desc: Test ValidateParams when the commute distance is too short.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest014, TestSize.Level0)
{
    DataFabricAddressTest::SetGetDistanceResult(true, 499.0);
    DataFabricAddressServiceImpl service;
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    NativePreferences::LocationPoint homePoint;
    NativePreferences::LocationPoint companyPoint;
    int32_t result = service.ValidateParams(params, homePoint, companyPoint);
    EXPECT_EQ(result, ABNORMAL_OPERATION_EXCEPTION);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest015
 * @tc.desc: Test ValidateParams when the home GCJ02 coordinate conversion fails.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest015, TestSize.Level0)
{
    DataFabricAddressTest::SetGcj02ToWgs84Result(false);
    DataFabricAddressServiceImpl service;
    NativePreferences::DataFabricAddressParams params;
    params.scenarioType = BusinessScenario::SCENARIO_NAVIGATION_COMMUTE;
    params.locationInfo.actionType = ActionType::SUBSCRIPTION;
    params.locationInfo.points = {
        { LabelType::HOME, CoordinateSystemType::GCJ02, DataFabricAddressTest::MakeWgs84HomePoint() },
        { LabelType::COMPANY, CoordinateSystemType::WGS84, DataFabricAddressTest::MakeWgs84CompanyPoint() },
    };
    NativePreferences::LocationPoint homePoint;
    NativePreferences::LocationPoint companyPoint;
    int32_t result = service.ValidateParams(params, homePoint, companyPoint);
    EXPECT_EQ(result, INTERNAL_EXCEPTION);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest016
 * @tc.desc: Test ValidateParams when the company GCJ02 coordinate conversion fails.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest016, TestSize.Level0)
{
    DataFabricAddressTest::SetGcj02ToWgs84Result(false);
    DataFabricAddressServiceImpl service;
    NativePreferences::DataFabricAddressParams params;
    params.scenarioType = BusinessScenario::SCENARIO_NAVIGATION_COMMUTE;
    params.locationInfo.actionType = ActionType::SUBSCRIPTION;
    params.locationInfo.points = {
        { LabelType::HOME, CoordinateSystemType::WGS84, DataFabricAddressTest::MakeWgs84HomePoint() },
        { LabelType::COMPANY, CoordinateSystemType::GCJ02, DataFabricAddressTest::MakeWgs84CompanyPoint() },
    };
    NativePreferences::LocationPoint homePoint;
    NativePreferences::LocationPoint companyPoint;
    int32_t result = service.ValidateParams(params, homePoint, companyPoint);
    EXPECT_EQ(result, INTERNAL_EXCEPTION);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest017
 * @tc.desc: Test ObtainWgs84ReferencePoints with no reference point.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest017, TestSize.Level0)
{
    DataFabricAddressServiceImpl service;
    NativePreferences::ReferenceLocationInfo referenceInfo;
    referenceInfo.actionType = ActionType::SUBSCRIPTION;
    NativePreferences::LocationPoint homePoint;
    NativePreferences::LocationPoint companyPoint;
    EXPECT_EQ(PARAMETER_EXCEPTION, service.ObtainWgs84ReferencePoints(referenceInfo, homePoint, companyPoint));
}

/**
 * @tc.name: DataFabricAddressServiceImplTest018
 * @tc.desc: Test ObtainWgs84ReferencePoints with no reference point.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest018, TestSize.Level0)
{
    DataFabricAddressServiceImpl service;
    NativePreferences::ReferenceLocationInfo referenceInfo;
    referenceInfo.actionType = ActionType::SUBSCRIPTION;
    referenceInfo.points = {
        { LabelType::HOME, CoordinateSystemType::WGS84, DataFabricAddressTest::MakeWgs84HomePoint() },
        { LabelType::COMPANY, CoordinateSystemType::WGS84, DataFabricAddressTest::MakeWgs84CompanyPoint() },
    };
    NativePreferences::LocationPoint homePoint;
    NativePreferences::LocationPoint companyPoint;
    EXPECT_EQ(RUN_OK, service.ObtainWgs84ReferencePoints(referenceInfo, homePoint, companyPoint));
    EXPECT_EQ(homePoint.latitude, DataFabricAddressTest::MakeWgs84HomePoint().latitude);
    EXPECT_EQ(companyPoint.latitude, DataFabricAddressTest::MakeWgs84CompanyPoint().latitude);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest019
 * @tc.desc: Test ObtainWgs84ReferencePoints with two gcj02 points converted successfully.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest019, TestSize.Level0)
{
    DataFabricAddressTest::SetGcj02ToWgs84Result(true);
    DataFabricAddressServiceImpl service;
    NativePreferences::ReferenceLocationInfo referenceInfo;
    referenceInfo.actionType = ActionType::SUBSCRIPTION;
    referenceInfo.points = {
        { LabelType::HOME, CoordinateSystemType::GCJ02, DataFabricAddressTest::MakeWgs84HomePoint() },
        { LabelType::COMPANY, CoordinateSystemType::GCJ02, DataFabricAddressTest::MakeWgs84CompanyPoint() },
    };
    NativePreferences::LocationPoint homePoint;
    NativePreferences::LocationPoint companyPoint;
    EXPECT_EQ(RUN_OK, service.ObtainWgs84ReferencePoints(referenceInfo, homePoint, companyPoint));
    EXPECT_EQ(homePoint.latitude, DataFabricAddressTest::MakeWgs84HomePoint().latitude - 0.001);
    EXPECT_EQ(companyPoint.latitude, DataFabricAddressTest::MakeWgs84CompanyPoint().latitude - 0.001);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest020
 * @tc.desc: Test ObtainWgs84ReferencePoints when gcj02 conversion fails.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest020, TestSize.Level0)
{
    DataFabricAddressTest::SetGcj02ToWgs84Result(false);
    DataFabricAddressServiceImpl service;
    NativePreferences::ReferenceLocationInfo referenceInfo;
    referenceInfo.actionType = ActionType::SUBSCRIPTION;
    referenceInfo.points = {
        { LabelType::HOME, CoordinateSystemType::GCJ02, DataFabricAddressTest::MakeWgs84HomePoint() },
        { LabelType::COMPANY, CoordinateSystemType::WGS84, DataFabricAddressTest::MakeWgs84CompanyPoint() },
    };
    NativePreferences::LocationPoint homePoint;
    NativePreferences::LocationPoint companyPoint;
    EXPECT_EQ(INTERNAL_EXCEPTION, service.ObtainWgs84ReferencePoints(referenceInfo, homePoint, companyPoint));
}

/**
 * @tc.name: DataFabricAddressServiceImplTest021
 * @tc.desc: Test IsSupportedCommuteDistance when distance cannot be obtained.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest021, TestSize.Level0)
{
    DataFabricAddressTest::SetGetDistanceResult(false, 0.0);
    DataFabricAddressServiceImpl service;
    NativePreferences::LocationPoint homePoint = DataFabricAddressTest::MakeWgs84HomePoint();
    NativePreferences::LocationPoint companyPoint = DataFabricAddressTest::MakeWgs84CompanyPoint();
    int32_t result = service.IsSupportedCommuteDistance(homePoint, companyPoint);
    EXPECT_EQ(result, INTERNAL_EXCEPTION);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest022
 * @tc.desc: Test IsSupportedCommuteDistance when the distance meets the minimum requirement.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest022, TestSize.Level0)
{
    DataFabricAddressTest::SetGetDistanceResult(true, 10000.0);
    DataFabricAddressServiceImpl service;
    NativePreferences::LocationPoint homePoint = DataFabricAddressTest::MakeWgs84HomePoint();
    NativePreferences::LocationPoint companyPoint = DataFabricAddressTest::MakeWgs84CompanyPoint();
    int32_t result = service.IsSupportedCommuteDistance(homePoint, companyPoint);
    EXPECT_EQ(result, RUN_OK);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest023
 * @tc.desc: Test IsSupportedCommuteDistance when the distance is too short.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest023, TestSize.Level0)
{
    DataFabricAddressTest::SetGetDistanceResult(true, 100.0);
    DataFabricAddressServiceImpl service;
    NativePreferences::LocationPoint homePoint = DataFabricAddressTest::MakeWgs84HomePoint();
    NativePreferences::LocationPoint companyPoint = DataFabricAddressTest::MakeWgs84CompanyPoint();
    int32_t result = service.IsSupportedCommuteDistance(homePoint, companyPoint);
    EXPECT_EQ(result, ABNORMAL_OPERATION_EXCEPTION);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest024
 * @tc.desc: Test AddCallback when the action type is update, no callback is cached.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest024, TestSize.Level0)
{
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteUpdateParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    EXPECT_TRUE(TestAddCallback(service.get(), params, callback));
    EXPECT_TRUE(service->subscribeCacheMap_.empty());
}

/**
 * @tc.name: DataFabricAddressServiceImplTest025
 * @tc.desc: Test AddCallback with subscription action caches the callback.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest025, TestSize.Level0)
{
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    EXPECT_TRUE(TestAddCallback(service.get(), params, callback));
    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
    EXPECT_TRUE(service->subscribeCacheMap_[params].callback != nullptr);
    EXPECT_TRUE(service->subscribeCacheMap_[params].cbDeathRecipient != nullptr);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest026
 * @tc.desc: Test RemoveCallback treats the params as already unsubscribed when they are not cached.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest026, TestSize.Level0)
{
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    sptr<IRemoteObject> callbackObject { nullptr };
    sptr<IRemoteObject::DeathRecipient> deathRecipient { nullptr };
    // Simulate that another caller owns the last cached subscription.
    service->lastSubscribedToken_ = 0xFFFF8888FFFF6666ULL;
    bool removed = true;
    int32_t result = TestRemoveCallback(service.get(), params, callbackObject, deathRecipient, removed);
    EXPECT_EQ(result, RUN_OK);
    // The caller does not own the subscription, so it must not tear the navigation manager down.
    EXPECT_FALSE(removed);
    EXPECT_TRUE(callbackObject == nullptr);
    EXPECT_TRUE(deathRecipient == nullptr);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest027
 * @tc.desc: Test RemoveCallback removes the cached callback.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest027, TestSize.Level0)
{
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), params, callback));
    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
    sptr<IRemoteObject> callbackObject { nullptr };
    sptr<IRemoteObject::DeathRecipient> deathRecipient { nullptr };
    bool removed = false;
    int32_t result = TestRemoveCallback(service.get(), params, callbackObject, deathRecipient, removed);
    EXPECT_EQ(result, RUN_OK);
    EXPECT_TRUE(removed);
    EXPECT_TRUE(callbackObject != nullptr);
    EXPECT_TRUE(deathRecipient != nullptr);
    EXPECT_TRUE(service->subscribeCacheMap_.empty());
}

/**
 * @tc.name: DataFabricAddressServiceImplTest028
 * @tc.desc: Test RemoveCallback only removes the matching cached entry.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest028, TestSize.Level0)
{
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    NativePreferences::DataFabricAddressParams params1 =
        DataFabricAddressTest::MakeCommuteSubscriptionParams({ 30.0, 120.0 }, { 30.5, 120.5 });
    NativePreferences::DataFabricAddressParams params2 =
        DataFabricAddressTest::MakeCommuteSubscriptionParams({ 31.0, 121.0 }, { 31.5, 121.5 });
    EXPECT_TRUE(TestAddCallback(service.get(), params1, new TestDataFabricAddressCallbackStub()));
    EXPECT_TRUE(TestAddCallback(service.get(), params2, new TestDataFabricAddressCallbackStub()));
    ASSERT_EQ(service->subscribeCacheMap_.size(), 2u);
    sptr<IRemoteObject> callbackObject { nullptr };
    sptr<IRemoteObject::DeathRecipient> deathRecipient { nullptr };
    bool removed = false;
    int32_t result = TestRemoveCallback(service.get(), params1, callbackObject, deathRecipient, removed);
    EXPECT_EQ(result, RUN_OK);
    EXPECT_TRUE(removed);
    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
    EXPECT_TRUE(service->subscribeCacheMap_.find(params2) != service->subscribeCacheMap_.end());
}

/**
 * @tc.name: DataFabricAddressServiceImplTest029
 * @tc.desc: Test OnRemoteDied when the service has been destroyed.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest029, TestSize.Level0)
{
    std::weak_ptr<DataFabricAddressServiceImpl> emptyService;
    EXPECT_TRUE(emptyService.expired());
    DataFabricAddressServiceImpl::DeathRecipientListener listener(emptyService);
    sptr<IRemoteObject> remote = new TestDataFabricAddressCallbackStub();
    wptr<IRemoteObject> diedRemote(remote.GetRefPtr());
    EXPECT_NO_FATAL_FAILURE(listener.OnRemoteDied(diedRemote));
}

/**
 * @tc.name: DataFabricAddressServiceImplTest030
 * @tc.desc: Test OnRemoteDied when the died remote object is null.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest030, TestSize.Level0)
{
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), params, callback));
    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
    std::weak_ptr<DataFabricAddressServiceImpl> weakService = service;
    DataFabricAddressServiceImpl::DeathRecipientListener listener(weakService);
    wptr<IRemoteObject> remote;
    EXPECT_NO_FATAL_FAILURE(listener.OnRemoteDied(remote));
    EXPECT_EQ(service->subscribeCacheMap_.size(), 1u);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest031
 * @tc.desc: Test OnRemoteDied removes the matching callback from the cache.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest031, TestSize.Level0)
{
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), params, callback));
    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
    std::weak_ptr<DataFabricAddressServiceImpl> weakService = service;
    DataFabricAddressServiceImpl::DeathRecipientListener listener(weakService);
    wptr<IRemoteObject> remote(callback->AsObject().GetRefPtr());
    listener.OnRemoteDied(remote);
    EXPECT_TRUE(service->subscribeCacheMap_.empty());
}

/**
 * @tc.name: OnRemoteDied_PassesRemovedEntryGenerationToManager
 * @tc.desc: Test the death path passes the generation of the removed entry to the manager teardown,
 *           so a stale teardown of a replaced subscription is refused by the manager generation check.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, OnRemoteDied_PassesRemovedEntryGenerationToManager, TestSize.Level0)
{
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), params, callback));
    const auto iter = service->subscribeCacheMap_.find(params);
    ASSERT_NE(iter, service->subscribeCacheMap_.end());
    const uint64_t removedGeneration = iter->second.generation;
    ASSERT_NE(removedGeneration, 0u);

    std::weak_ptr<DataFabricAddressServiceImpl> weakService = service;
    DataFabricAddressServiceImpl::DeathRecipientListener listener(weakService);
    wptr<IRemoteObject> remote(callback->AsObject().GetRefPtr());
    listener.OnRemoteDied(remote);

    EXPECT_TRUE(service->subscribeCacheMap_.empty());
    EXPECT_EQ(DataFabricAddressTest::GetLastUnsubscribeGeneration(), removedGeneration);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest032
 * @tc.desc: Test OnRemoteDied removes cache entries with null callback or death recipient.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest032, TestSize.Level0)
{
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    service->subscribeCacheMap_[params] = DataFabricAddressServiceImpl::SubscribeCacheData{ nullptr, nullptr };
    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    std::weak_ptr<DataFabricAddressServiceImpl> weakService = service;
    DataFabricAddressServiceImpl::DeathRecipientListener listener(weakService);
    wptr<IRemoteObject> remote(callback->AsObject().GetRefPtr());
    listener.OnRemoteDied(remote);
    EXPECT_TRUE(service->subscribeCacheMap_.empty());
}

/**
 * @tc.name: DataFabricAddressServiceImplTest033
 * @tc.desc: Test OnRemoteDied only removes the matching callback and keeps others.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest033, TestSize.Level0)
{
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    NativePreferences::DataFabricAddressParams params1 =
        DataFabricAddressTest::MakeCommuteSubscriptionParams({ 30.0, 120.0 }, { 30.5, 120.5 });
    NativePreferences::DataFabricAddressParams params2 =
        DataFabricAddressTest::MakeCommuteSubscriptionParams({ 31.0, 121.0 }, { 31.5, 121.5 });
    NativePreferences::DataFabricAddressParams params3 =
        DataFabricAddressTest::MakeCommuteSubscriptionParams({ 32.0, 122.0 }, { 32.5, 122.5 });
    sptr<IDataFabricAddressCallback> callback1 = new TestDataFabricAddressCallbackStub();
    sptr<IDataFabricAddressCallback> callback2 = new TestDataFabricAddressCallbackStub();
    sptr<IDataFabricAddressCallback> callback3 = new TestDataFabricAddressCallbackStub();
    EXPECT_TRUE(TestAddCallback(service.get(), params1, callback1));
    EXPECT_TRUE(TestAddCallback(service.get(), params2, callback2));
    EXPECT_TRUE(TestAddCallback(service.get(), params3, callback3));
    ASSERT_EQ(service->subscribeCacheMap_.size(), 3u);
    std::weak_ptr<DataFabricAddressServiceImpl> weakService = service;
    DataFabricAddressServiceImpl::DeathRecipientListener listener(weakService);
    wptr<IRemoteObject> remote(callback2->AsObject().GetRefPtr());
    listener.OnRemoteDied(remote);
    ASSERT_EQ(service->subscribeCacheMap_.size(), 2u);
    EXPECT_TRUE(service->subscribeCacheMap_.find(params1) != service->subscribeCacheMap_.end());
    EXPECT_TRUE(service->subscribeCacheMap_.find(params3) != service->subscribeCacheMap_.end());
}

/**
 * @tc.name: DataFabricAddressServiceImplTest034
 * @tc.desc: Test Unsubscribe when the caller is not the origin subscriber, the cached entry is kept.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest034, TestSize.Level0)
{
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), params, callback));
    // Simulate that the entry was registered by a different caller.
    service->subscribeCacheMap_[params].callerFullTokenId = 0xFFFF8888FFFF6666ULL;
    InitFactory();
    DataFabricAddressTest::SetUnsubscribeNavigationManagerResult(ABNORMAL_OPERATION_EXCEPTION);
    int32_t result = service->Unsubscribe(params);
    EXPECT_EQ(result, UNSUBSCRIBE_EXCEPTION);
    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
    EXPECT_TRUE(service->subscribeCacheMap_[params].callback == callback);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest035
 * @tc.desc: Test Unsubscribe of the origin subscriber still triggers the navigation unsubscribe.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest035, TestSize.Level0)
{
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), params, callback));
    InitFactory();
    DataFabricAddressTest::SetUnsubscribeNavigationManagerResult(ABNORMAL_OPERATION_EXCEPTION);
    int32_t result = service->Unsubscribe(params);
    EXPECT_EQ(result, ABNORMAL_OPERATION_EXCEPTION);
    EXPECT_TRUE(service->subscribeCacheMap_.empty());
}

/**
 * @tc.name: DataFabricAddressServiceImplTest036
 * @tc.desc: Test Subscribe with the update action and no cached subscription is rejected without
 *           reaching the navigation manager.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest036, TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    DataFabricAddressServiceImpl service;
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteUpdateParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    int32_t result = service.Subscribe(params, callback);
    EXPECT_EQ(result, ABNORMAL_OPERATION_EXCEPTION);
    EXPECT_TRUE(service.subscribeCacheMap_.empty());
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 0);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest037
 * @tc.desc: Test IsSupportedCommuteDistance rejects the distance equal to the minimum supported distance.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest037, TestSize.Level0)
{
    DataFabricAddressTest::SetGetDistanceResult(true, DEFAULT_MIN_SUPPORTED_COMMUTE_DISTANCE);
    DataFabricAddressServiceImpl service;
    NativePreferences::LocationPoint homePoint = DataFabricAddressTest::MakeWgs84HomePoint();
    NativePreferences::LocationPoint companyPoint = DataFabricAddressTest::MakeWgs84CompanyPoint();
    int32_t result = service.IsSupportedCommuteDistance(homePoint, companyPoint);
    EXPECT_EQ(result, ABNORMAL_OPERATION_EXCEPTION);
}

/**
 * @tc.name: IsSupportedCommuteDistance_DistanceAboveMinimum_ReturnsOk
 * @tc.desc: Test IsSupportedCommuteDistance accepts the distance just above the minimum supported distance.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest,
    IsSupportedCommuteDistance_DistanceAboveMinimum_ReturnsOk, TestSize.Level0)
{
    DataFabricAddressTest::SetGetDistanceResult(true, DEFAULT_MIN_SUPPORTED_COMMUTE_DISTANCE + 1.0);
    DataFabricAddressServiceImpl service;
    NativePreferences::LocationPoint homePoint = DataFabricAddressTest::MakeWgs84HomePoint();
    NativePreferences::LocationPoint companyPoint = DataFabricAddressTest::MakeWgs84CompanyPoint();
    int32_t result = service.IsSupportedCommuteDistance(homePoint, companyPoint);
    EXPECT_EQ(result, RUN_OK);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest038
 * @tc.desc: Test IsSupportedCommuteDistance rejects the distance less than the minimum supported distance.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest038, TestSize.Level0)
{
    DataFabricAddressTest::SetGetDistanceResult(true, DEFAULT_MIN_SUPPORTED_COMMUTE_DISTANCE - 1.0);
    DataFabricAddressServiceImpl service;
    NativePreferences::LocationPoint homePoint = DataFabricAddressTest::MakeWgs84HomePoint();
    NativePreferences::LocationPoint companyPoint = DataFabricAddressTest::MakeWgs84CompanyPoint();
    int32_t result = service.IsSupportedCommuteDistance(homePoint, companyPoint);
    EXPECT_EQ(result, ABNORMAL_OPERATION_EXCEPTION);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest039
 * @tc.desc: Test ValidateParams accepts the commute distance of 750 m which was rejected by the old 1000 m threshold.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest039, TestSize.Level0)
{
    DataFabricAddressTest::SetGetDistanceResult(true, 750.0);
    DataFabricAddressServiceImpl service;
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    NativePreferences::LocationPoint homePoint;
    NativePreferences::LocationPoint companyPoint;
    int32_t result = service.ValidateParams(params, homePoint, companyPoint);
    EXPECT_EQ(result, RUN_OK);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest040
 * @tc.desc: Test Subscribe with the update action fails when the navigation manager update fails, and
 *           the cached subscription is kept.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest040, TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> ownerCallback = new TestDataFabricAddressCallbackStub();
    sptr<IDataFabricAddressCallback> updateCallback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams ownerParams =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    NativePreferences::DataFabricAddressParams updateParams =
        DataFabricAddressTest::MakeCommuteUpdateParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), ownerParams, ownerCallback));
    DataFabricAddressTest::SetSubscribeNavigationManagerResult(INTERNAL_EXCEPTION);

    int32_t result = service->Subscribe(updateParams, updateCallback);

    EXPECT_EQ(result, INTERNAL_EXCEPTION);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 1);
    EXPECT_EQ(DataFabricAddressTest::GetLastSubscribeAction(),
        static_cast<int32_t>(NativePreferences::ActionType::UPDATE));
    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
    EXPECT_TRUE(service->subscribeCacheMap_[ownerParams].callback == ownerCallback);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest041
 * @tc.desc: Test RemoveCallback erases a cached entry whose callback has been released.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest041, TestSize.Level0)
{
    InitFactory();
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), params, callback));
    service->subscribeCacheMap_[params].callback = nullptr;
    int32_t result = service->Unsubscribe(params);
    EXPECT_EQ(result, RUN_OK);
    EXPECT_TRUE(service->subscribeCacheMap_.empty());
}

/**
 * @tc.name: DataFabricAddressServiceImplTest042
 * @tc.desc: Test RemoveCallback erases a cached entry whose death recipient has been released.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest042, TestSize.Level0)
{
    InitFactory();
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), params, callback));
    service->subscribeCacheMap_[params].cbDeathRecipient = nullptr;
    int32_t result = service->Unsubscribe(params);
    EXPECT_EQ(result, RUN_OK);
    EXPECT_TRUE(service->subscribeCacheMap_.empty());
}

/**
 * @tc.name: DataFabricAddressServiceImplTest043
 * @tc.desc: Test OnRemoteDied erases a cached entry whose death recipient has been released.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest043, TestSize.Level0)
{
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), params, callback));
    service->subscribeCacheMap_[params].cbDeathRecipient = nullptr;
    std::weak_ptr<DataFabricAddressServiceImpl> weakService = service;
    DataFabricAddressServiceImpl::DeathRecipientListener listener(weakService);
    wptr<IRemoteObject> remote(callback->AsObject().GetRefPtr());
    listener.OnRemoteDied(remote);
    EXPECT_TRUE(service->subscribeCacheMap_.empty());
}

/**
 * @tc.name: DataFabricAddressServiceImplTest044
 * @tc.desc: Test Subscribe rejects a second caller when another caller already owns the subscription.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest044, TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> ownerCallback = new TestDataFabricAddressCallbackStub();
    sptr<IDataFabricAddressCallback> otherCallback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams ownerParams =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    NativePreferences::DataFabricAddressParams otherParams =
        DataFabricAddressTest::MakeCommuteSubscriptionParams({ 31.5, 121.5 }, { 32.0, 122.0 });
    ASSERT_TRUE(TestAddCallback(service.get(), ownerParams, ownerCallback));
    // Simulate that the cached subscription was registered by another caller.
    service->subscribeCacheMap_[ownerParams].callerFullTokenId = 0xFFFF8888FFFF6666ULL;

    int32_t result = service->Subscribe(otherParams, otherCallback);

    EXPECT_EQ(result, SUBSCRIBE_EXCEPTION);
    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
    EXPECT_TRUE(service->subscribeCacheMap_.find(otherParams) == service->subscribeCacheMap_.end());
    EXPECT_TRUE(service->subscribeCacheMap_[ownerParams].callback == ownerCallback);
    // The rejected caller must not reach the navigation manager.
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 0);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest045
 * @tc.desc: Test a repeated subscription of the same caller with a new callback takes over the cached
 *           entry: one entry remains, the latest callback and a fresh generation are installed.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest045, TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<RecipientCountingCallbackStub> firstCallback = new RecipientCountingCallbackStub();
    sptr<IDataFabricAddressCallback> secondCallback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), params, firstCallback));
    EXPECT_EQ(firstCallback->countingRemote_->addCount_, 1);
    sptr<IRemoteObject::DeathRecipient> firstDeathRecipient =
        service->subscribeCacheMap_[params].cbDeathRecipient;
    const uint64_t firstGeneration = service->subscribeCacheMap_[params].generation;

    int32_t result = service->Subscribe(params, secondCallback);

    EXPECT_EQ(result, RUN_OK);
    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
    // The latest callback of the same caller takes the slot over, the old entry is not duplicated.
    EXPECT_TRUE(service->subscribeCacheMap_[params].callback == secondCallback);
    EXPECT_TRUE(service->subscribeCacheMap_[params].cbDeathRecipient != firstDeathRecipient);
    EXPECT_NE(service->subscribeCacheMap_[params].generation, firstGeneration);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 1);
    EXPECT_TRUE(DataFabricAddressTest::GetLastSubscribeCallback() == secondCallback);
    // The committed replacement releases the death recipient of the replaced callback.
    EXPECT_EQ(firstCallback->countingRemote_->removeCount_, 1);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest046
 * @tc.desc: Test Subscribe of the origin caller with different params is rejected because only one
 *           subscription exists, the reference points can only be changed by an update action.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest046, TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams ownerParams =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    NativePreferences::DataFabricAddressParams otherParams =
        DataFabricAddressTest::MakeCommuteSubscriptionParams({ 31.5, 121.5 }, { 32.0, 122.0 });
    ASSERT_TRUE(TestAddCallback(service.get(), ownerParams, callback));

    int32_t result = service->Subscribe(otherParams, callback);

    EXPECT_EQ(result, SUBSCRIBE_EXCEPTION);
    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
    EXPECT_TRUE(service->subscribeCacheMap_.find(otherParams) == service->subscribeCacheMap_.end());
    EXPECT_TRUE(service->subscribeCacheMap_[ownerParams].callback == callback);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 0);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest047
 * @tc.desc: Test Subscribe with the update action of the origin caller with new reference points reaches
 *           the navigation manager with only the update action and keeps the cached callback.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest047, TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> ownerCallback = new TestDataFabricAddressCallbackStub();
    sptr<IDataFabricAddressCallback> updateCallback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams ownerParams =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    NativePreferences::DataFabricAddressParams updateParams =
        DataFabricAddressTest::MakeCommuteUpdateParams({ 31.5, 121.5 }, { 32.0, 122.0 });
    ASSERT_TRUE(TestAddCallback(service.get(), ownerParams, ownerCallback));

    int32_t result = service->Subscribe(updateParams, updateCallback);

    EXPECT_EQ(result, RUN_OK);
    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
    EXPECT_TRUE(service->subscribeCacheMap_[ownerParams].callback == ownerCallback);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 1);
    EXPECT_EQ(DataFabricAddressTest::GetLastSubscribeAction(),
        static_cast<int32_t>(NativePreferences::ActionType::UPDATE));
}

/**
 * @tc.name: DataFabricAddressServiceImplTest048
 * @tc.desc: Test a failed subscription rolls back the cache so that another caller can subscribe.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest048, TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    DataFabricAddressTest::SetSubscribeNavigationManagerResult(INTERNAL_EXCEPTION);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> firstCallback = new TestDataFabricAddressCallbackStub();
    sptr<IDataFabricAddressCallback> secondCallback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams firstParams =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    NativePreferences::DataFabricAddressParams secondParams =
        DataFabricAddressTest::MakeCommuteSubscriptionParams({ 31.5, 121.5 }, { 32.0, 122.0 });

    EXPECT_EQ(service->Subscribe(firstParams, firstCallback), INTERNAL_EXCEPTION);
    EXPECT_TRUE(service->subscribeCacheMap_.empty());

    // The failed subscription must not keep the single subscriber slot occupied.
    DataFabricAddressTest::SetSubscribeNavigationManagerResult(RUN_OK);
    EXPECT_EQ(service->Subscribe(secondParams, secondCallback), RUN_OK);
    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
    EXPECT_TRUE(service->subscribeCacheMap_[secondParams].callback == secondCallback);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest049
 * @tc.desc: Test the subscription cache lock is free while the navigation manager is called, and the
 *           cache slot has been reserved before the call so that the single subscriber check still holds.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest049, TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    bool cacheLockAvailable = false;
    size_t cachedCount = 0;
    DataFabricAddressTest::SetSubscribeNavigationManagerHook([&service, &cacheLockAvailable, &cachedCount]() {
        cacheLockAvailable = service->subscribersMutex_.try_lock();
        if (cacheLockAvailable) {
            cachedCount = service->subscribeCacheMap_.size();
            service->subscribersMutex_.unlock();
        }
    });

    int32_t result = service->Subscribe(params, callback);

    EXPECT_EQ(result, RUN_OK);
    // The navigation manager calls the geofence and locator services synchronously, the cache lock must
    // not be held during it, otherwise a concurrent subscription or a client death is blocked.
    EXPECT_TRUE(cacheLockAvailable);
    // The subscription slot is reserved before the call, a concurrent second subscription is rejected.
    EXPECT_EQ(cachedCount, 1u);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 1);
}

/**
 * @tc.name: Subscribe_HoldsCallMutexDuringManagerCall
 * @tc.desc: Test Subscribe holds the call mutex across the manager call, so a concurrent unsubscribe or
 *           death notice can not act on the cache entry while the manager is being updated.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, Subscribe_HoldsCallMutexDuringManagerCall, TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    bool callMutexHeld = false;
    DataFabricAddressTest::SetSubscribeNavigationManagerHook([&service, &callMutexHeld]() {
        callMutexHeld = IsSubscribeCallMutexHeld(service.get());
    });
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());

    EXPECT_EQ(service->Subscribe(params, callback), RUN_OK);

    EXPECT_TRUE(callMutexHeld);
}

/**
 * @tc.name: Unsubscribe_HoldsCallMutexDuringManagerTeardown
 * @tc.desc: Test Unsubscribe holds the call mutex across the manager teardown, so a concurrent subscribe
 *           can not commit the subscription while the cache removal is being torn down.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, Unsubscribe_HoldsCallMutexDuringManagerTeardown, TestSize.Level0)
{
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), params, callback));
    bool callMutexHeld = false;
    DataFabricAddressTest::SetUnsubscribeNavigationManagerHook([&service, &callMutexHeld]() {
        callMutexHeld = IsSubscribeCallMutexHeld(service.get());
    });

    EXPECT_EQ(service->Unsubscribe(params), RUN_OK);

    EXPECT_TRUE(callMutexHeld);
    EXPECT_TRUE(service->subscribeCacheMap_.empty());
}

/**
 * @tc.name: OnRemoteDied_HoldsCallMutexDuringManagerTeardown
 * @tc.desc: Test the death cleanup holds the call mutex across the manager teardown, so a concurrent
 *           subscribe can not interleave with the cache removal.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, OnRemoteDied_HoldsCallMutexDuringManagerTeardown, TestSize.Level0)
{
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), params, callback));
    std::weak_ptr<DataFabricAddressServiceImpl> weakService = service;
    DataFabricAddressServiceImpl::DeathRecipientListener listener(weakService);
    wptr<IRemoteObject> remote(callback->AsObject().GetRefPtr());
    bool callMutexHeld = false;
    DataFabricAddressTest::SetUnsubscribeNavigationManagerHook([&service, &callMutexHeld]() {
        callMutexHeld = IsSubscribeCallMutexHeld(service.get());
    });

    listener.OnRemoteDied(remote);

    EXPECT_TRUE(callMutexHeld);
    EXPECT_TRUE(service->subscribeCacheMap_.empty());
}
/**
 * @tc.name: DataFabricAddressServiceImplTest050
 * @tc.desc: Test Unsubscribe of a caller which does not own the subscription neither removes the cached
 *           entry nor tears the navigation manager down.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest050, TestSize.Level0)
{
    InitFactory();
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> ownerCallback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams ownerParams =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    NativePreferences::DataFabricAddressParams otherParams =
        DataFabricAddressTest::MakeCommuteSubscriptionParams({ 31.5, 121.5 }, { 32.0, 122.0 });
    ASSERT_TRUE(TestAddCallback(service.get(), ownerParams, ownerCallback));
    // Simulate that the cached subscription was registered by another caller.
    service->subscribeCacheMap_[ownerParams].callerFullTokenId = 0xFFFF8888FFFF6666ULL;
    service->lastSubscribedToken_ = 0xFFFF8888FFFF6666ULL;

    int32_t result = service->Unsubscribe(otherParams);

    // The caller is treated as already unsubscribed, the collection of the owner keeps running.
    EXPECT_EQ(result, RUN_OK);
    EXPECT_EQ(DataFabricAddressTest::GetUnsubscribeManagerCallCount(), 0);
    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
    EXPECT_TRUE(service->subscribeCacheMap_[ownerParams].callback == ownerCallback);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest051
 * @tc.desc: Test the owner retries Unsubscribe after its cache entry has been removed, the navigation
 *           manager tear down is retried so that a partial tear down failure can be recovered.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest051, TestSize.Level0)
{
    InitFactory();
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), params, callback));
    ASSERT_EQ(service->Unsubscribe(params), RUN_OK);
    ASSERT_EQ(DataFabricAddressTest::GetUnsubscribeManagerCallCount(), 1);
    EXPECT_FALSE(DataFabricAddressTest::GetLastUnsubscribeRetry());
    ASSERT_TRUE(service->subscribeCacheMap_.empty());

    // The cache entry is already removed, the second call only retries the navigation manager tear down.
    EXPECT_EQ(service->Unsubscribe(params), RUN_OK);
    EXPECT_EQ(DataFabricAddressTest::GetUnsubscribeManagerCallCount(), 2);
    EXPECT_TRUE(DataFabricAddressTest::GetLastUnsubscribeRetry());
}

/**
 * @tc.name: DataFabricAddressServiceImplTest052
 * @tc.desc: Test the death of the only subscriber tears the navigation manager down, so that the
 *           collection does not outlive the subscriber which can never receive the reports.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest052, TestSize.Level0)
{
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), params, callback));
    std::weak_ptr<DataFabricAddressServiceImpl> weakService = service;
    DataFabricAddressServiceImpl::DeathRecipientListener listener(weakService);
    wptr<IRemoteObject> remote(callback->AsObject().GetRefPtr());

    listener.OnRemoteDied(remote);

    EXPECT_TRUE(service->subscribeCacheMap_.empty());
    EXPECT_EQ(DataFabricAddressTest::GetUnsubscribeManagerCallCount(), 1);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest053
 * @tc.desc: Test the death of a client which does not own the subscription neither removes the cached
 *           entry nor tears the navigation manager down.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest053, TestSize.Level0)
{
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> ownerCallback = new TestDataFabricAddressCallbackStub();
    sptr<IDataFabricAddressCallback> otherCallback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), params, ownerCallback));
    std::weak_ptr<DataFabricAddressServiceImpl> weakService = service;
    DataFabricAddressServiceImpl::DeathRecipientListener listener(weakService);
    wptr<IRemoteObject> remote(otherCallback->AsObject().GetRefPtr());

    listener.OnRemoteDied(remote);

    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
    EXPECT_TRUE(service->subscribeCacheMap_[params].callback == ownerCallback);
    EXPECT_EQ(DataFabricAddressTest::GetUnsubscribeManagerCallCount(), 0);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest054
 * @tc.desc: Test the death of one subscriber keeps the collection running when another subscription is
 *           still cached.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest054, TestSize.Level0)
{
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> deadCallback = new TestDataFabricAddressCallbackStub();
    sptr<IDataFabricAddressCallback> aliveCallback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams deadParams =
        DataFabricAddressTest::MakeCommuteSubscriptionParams({ 30.0, 120.0 }, { 30.5, 120.5 });
    NativePreferences::DataFabricAddressParams aliveParams =
        DataFabricAddressTest::MakeCommuteSubscriptionParams({ 31.0, 121.0 }, { 31.5, 121.5 });
    ASSERT_TRUE(TestAddCallback(service.get(), deadParams, deadCallback));
    ASSERT_TRUE(TestAddCallback(service.get(), aliveParams, aliveCallback));
    std::weak_ptr<DataFabricAddressServiceImpl> weakService = service;
    DataFabricAddressServiceImpl::DeathRecipientListener listener(weakService);
    wptr<IRemoteObject> remote(deadCallback->AsObject().GetRefPtr());

    listener.OnRemoteDied(remote);

    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
    EXPECT_TRUE(service->subscribeCacheMap_.find(deadParams) == service->subscribeCacheMap_.end());
    EXPECT_TRUE(service->subscribeCacheMap_[aliveParams].callback == aliveCallback);
    EXPECT_EQ(DataFabricAddressTest::GetUnsubscribeManagerCallCount(), 0);
}

/**
 * @tc.name: Subscribe_UpdateWithoutCachedSubscriptionBeforeInit_ReturnsAbnormalOperationException
 * @tc.desc: Test Subscribe with the update action before the factory is inited and without a cached
 *           subscription returns ABNORMAL_OPERATION_EXCEPTION instead of INTERNAL_EXCEPTION.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest,
    Subscribe_UpdateWithoutCachedSubscriptionBeforeInit_ReturnsAbnormalOperationException, TestSize.Level0)
{
    DataFabricAddressServiceImpl service;
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteUpdateParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());

    int32_t result = service.Subscribe(params, callback);

    EXPECT_EQ(result, ABNORMAL_OPERATION_EXCEPTION);
    EXPECT_TRUE(service.subscribeCacheMap_.empty());
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 0);
}

/**
 * @tc.name: Subscribe_UpdateWhileFactoryNotInitedWithCachedSubscription_ReturnsOk
 * @tc.desc: Test Subscribe with the update action skips the locator initialization gate when the caller
 *           already owns a cached subscription.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest,
    Subscribe_UpdateWhileFactoryNotInitedWithCachedSubscription_ReturnsOk, TestSize.Level0)
{
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> ownerCallback = new TestDataFabricAddressCallbackStub();
    sptr<IDataFabricAddressCallback> updateCallback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams ownerParams =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    NativePreferences::DataFabricAddressParams updateParams =
        DataFabricAddressTest::MakeCommuteUpdateParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), ownerParams, ownerCallback));

    int32_t result = service->Subscribe(updateParams, updateCallback);

    EXPECT_EQ(result, RUN_OK);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 1);
    EXPECT_EQ(DataFabricAddressTest::GetLastSubscribeAction(),
        static_cast<int32_t>(NativePreferences::ActionType::UPDATE));
    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
    EXPECT_TRUE(service->subscribeCacheMap_[ownerParams].callback == ownerCallback);
}

/**
 * @tc.name: Subscribe_UpdateByOtherCaller_ReturnsSubscribeException
 * @tc.desc: Test Subscribe with the update action is rejected when another caller owns the cached
 *           subscription.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest,
    Subscribe_UpdateByOtherCaller_ReturnsSubscribeException, TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> ownerCallback = new TestDataFabricAddressCallbackStub();
    sptr<IDataFabricAddressCallback> otherCallback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams ownerParams =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    NativePreferences::DataFabricAddressParams updateParams =
        DataFabricAddressTest::MakeCommuteUpdateParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), ownerParams, ownerCallback));
    service->subscribeCacheMap_[ownerParams].callerFullTokenId = 0xFFFF8888FFFF6666ULL;

    int32_t result = service->Subscribe(updateParams, otherCallback);

    EXPECT_EQ(result, SUBSCRIBE_EXCEPTION);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 0);
    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
    EXPECT_TRUE(service->subscribeCacheMap_[ownerParams].callback == ownerCallback);
}

/**
 * @tc.name: OnSystemAbility_UnrelatedAbility_Ignored
 * @tc.desc: Test an unrelated system ability does not notify the navigation manager about the locator.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, OnSystemAbility_UnrelatedAbility_Ignored, TestSize.Level0)
{
    auto &factory = DataFabricAddressServiceImpl::factory_;
    factory.staticActs_->OnSystemAbilityAdded(TEST_UNRELATED_SA_ID, "");
    EXPECT_FALSE(IsFactoryInited());
    factory.staticActs_->OnSystemAbilityRemoved(TEST_UNRELATED_SA_ID, "");

    EXPECT_FALSE(IsFactoryInited());
    EXPECT_EQ(DataFabricAddressTest::GetLocatorRemovedCount(), 0);
}

/**
 * @tc.name: OnSystemAbility_LocatorAdded_MarksFactoryInited
 * @tc.desc: Test the locator add notification marks the factory inited.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, OnSystemAbility_LocatorAdded_MarksFactoryInited, TestSize.Level0)
{
    auto &factory = DataFabricAddressServiceImpl::factory_;
    EXPECT_FALSE(IsFactoryInited());
    factory.staticActs_->OnSystemAbilityAdded(TEST_LOCATION_LOCATOR_SA_ID, "");
    EXPECT_TRUE(IsFactoryInited());
    factory.staticActs_->OnSystemAbilityAdded(TEST_LOCATION_LOCATOR_SA_ID, "");
    EXPECT_TRUE(IsFactoryInited());
    EXPECT_EQ(DataFabricAddressTest::GetLocatorRemovedCount(), 0);
}

/**
 * @tc.name: OnSystemAbility_LocatorRemoved_ReportsActiveSubscription
 * @tc.desc: Test the locator remove notification marks the factory uninited and reports the active
 *           subscription for DFX. The location client owns the passive location recovery.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, OnSystemAbility_LocatorRemoved_ReportsActiveSubscription, TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetLocatorHadSubscription(true);
    auto &factory = DataFabricAddressServiceImpl::factory_;

    factory.staticActs_->OnSystemAbilityRemoved(TEST_LOCATION_LOCATOR_SA_ID, "");

    EXPECT_FALSE(IsFactoryInited());
    EXPECT_EQ(DataFabricAddressTest::GetLocatorRemovedCount(), 1);
}

/**
 * @tc.name: OnSystemAbility_GeofenceAdded_NotEffectFactoryInit
 * @tc.desc: Test the geofence add notification does not change the factory init status, it only marks
 *           the geofence service online in the navigation monitor.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, OnSystemAbility_GeofenceAdded_NotEffectFactoryInit, TestSize.Level0)
{
    auto &factory = DataFabricAddressServiceImpl::factory_;
    EXPECT_FALSE(IsFactoryInited());
    factory.staticActs_->OnSystemAbilityAdded(MSDP_GEOFENCE_SERVICE_ID, "");
    EXPECT_FALSE(IsFactoryInited());
    factory.staticActs_->OnSystemAbilityRemoved(MSDP_GEOFENCE_SERVICE_ID, "");
    EXPECT_FALSE(IsFactoryInited());
    EXPECT_EQ(DataFabricAddressTest::GetLocatorRemovedCount(), 0);
}

/**
 * @tc.name: OnSystemAbility_GeofenceRemoved_NotEffectFactoryInit
 * @tc.desc: Test the geofence remove notification does not change the factory init status, it reports
 *           the active subscription for DFX and schedules the service load. The load is a no-op in the
 *           unit tests because no executor is bound to the static acts.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, OnSystemAbility_GeofenceRemoved_NotEffectFactoryInit, TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetLocatorHadSubscription(true);
    auto &factory = DataFabricAddressServiceImpl::factory_;

    factory.staticActs_->OnSystemAbilityRemoved(MSDP_GEOFENCE_SERVICE_ID, "");

    EXPECT_TRUE(IsFactoryInited());
    EXPECT_EQ(DataFabricAddressTest::GetLocatorRemovedCount(), 0);
}

/**
 * @tc.name: OnBind_WithoutExecutor_ReturnsOkAndStaysNoop
 * @tc.desc: Test OnBind accepts an empty BindInfo, the static acts keep the null executor so the
 *           geofence load scheduled by the removed notification stays a no-op in the unit tests.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, OnBind_WithoutExecutor_ReturnsOkAndStaysNoop, TestSize.Level0)
{
    DataFabricAddressServiceImpl service;
    ASSERT_EQ(service.OnBind({}), RUN_OK);
    EXPECT_EQ(DataFabricAddressServiceImpl::binderInfo_.executors, nullptr);

    InitFactory();
    DataFabricAddressTest::SetLocatorHadSubscription(true);
    auto &factory = DataFabricAddressServiceImpl::factory_;
    factory.staticActs_->OnSystemAbilityRemoved(MSDP_GEOFENCE_SERVICE_ID, "");

    EXPECT_TRUE(IsFactoryInited());
    EXPECT_EQ(DataFabricAddressTest::GetLocatorRemovedCount(), 0);
}

/**
 * @tc.name: OnSystemAbility_GeofenceRemoved_NoSubscription_SkipsLoad
 * @tc.desc: Test the geofence removal with no active subscription returns Ok and does not schedule
 *           the service load nor report the dependency lost.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, OnSystemAbility_GeofenceRemoved_NoSubscription_SkipsLoad, TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetLocatorHadSubscription(false);
    auto &factory = DataFabricAddressServiceImpl::factory_;

    int32_t result = factory.staticActs_->OnSystemAbilityRemoved(MSDP_GEOFENCE_SERVICE_ID, "");

    EXPECT_EQ(result, RUN_OK);
    EXPECT_TRUE(IsFactoryInited());
    EXPECT_EQ(DataFabricAddressTest::GetLocatorRemovedCount(), 0);
}

/**
 * @tc.name: OnBind_WithExecutorPool_CachesItInStaticBinderInfo
 * @tc.desc: Test OnBind caches the executor pool handed over by the app layer into the static member,
 *           so the geofence load scheduled by the static acts can be delivered asynchronously.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, OnBind_WithExecutorPool_CachesItInStaticBinderInfo, TestSize.Level0)
{
    DataFabricAddressServiceImpl service;
    auto executors = std::make_shared<ExecutorPool>(1, 0);
    ASSERT_NE(executors, nullptr);

    ASSERT_EQ(service.OnBind({ .executors = executors }), RUN_OK);
    EXPECT_NE(DataFabricAddressServiceImpl::binderInfo_.executors, nullptr);

    service.OnBind({ .executors = nullptr });
    EXPECT_EQ(DataFabricAddressServiceImpl::binderInfo_.executors, nullptr);
}

/**
 * @tc.name: OnSystemAbility_GeofenceRemoved_WithExecutor_SchedulesLoad
 * @tc.desc: Test the geofence removal with an active subscription and a bound executor schedules the
 *           service load instead of skipping it. The load task runs asynchronously on the executor
 *           pool, the test only verifies the scheduling decision, not the load result.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, OnSystemAbility_GeofenceRemoved_WithExecutor_SchedulesLoad, TestSize.Level0)
{
    DataFabricAddressServiceImpl service;
    auto executors = std::make_shared<ExecutorPool>(1, 0);
    ASSERT_NE(executors, nullptr);
    ASSERT_EQ(service.OnBind({ .executors = executors }), RUN_OK);

    InitFactory();
    DataFabricAddressTest::SetLocatorHadSubscription(true);
    auto &factory = DataFabricAddressServiceImpl::factory_;

    int32_t result = factory.staticActs_->OnSystemAbilityRemoved(MSDP_GEOFENCE_SERVICE_ID, "");

    EXPECT_EQ(result, RUN_OK);
    EXPECT_TRUE(IsFactoryInited());
    EXPECT_EQ(DataFabricAddressTest::GetLocatorRemovedCount(), 0);
    service.OnBind({ .executors = nullptr });
}

/**
 * @tc.name: Unsubscribe_WhileFactoryNotInitedWithCachedSubscription_RemovesCache
 * @tc.desc: Test Unsubscribe tears the cached subscription down even when the locator is not available.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest,
    Unsubscribe_WhileFactoryNotInitedWithCachedSubscription_RemovesCache, TestSize.Level0)
{
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), params, callback));

    int32_t result = service->Unsubscribe(params);

    EXPECT_EQ(result, RUN_OK);
    EXPECT_TRUE(service->subscribeCacheMap_.empty());
    EXPECT_EQ(DataFabricAddressTest::GetUnsubscribeManagerCallCount(), 1);
}

/**
 * @tc.name: Subscribe_NullCallbackRemote_ReturnsInternalException
 * @tc.desc: Test Subscribe rejects a callback whose remote object is null, so no callback is cached.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest,
    Subscribe_NullCallbackRemote_ReturnsInternalException, TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> callback = new NullRemoteCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());

    int32_t result = service->Subscribe(params, callback);

    EXPECT_EQ(result, INTERNAL_EXCEPTION);
    EXPECT_TRUE(service->subscribeCacheMap_.empty());
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 0);
}

/**
 * @tc.name: Subscribe_RepeatedWithNullCachedCallback_UsesPassedCallback
 * @tc.desc: Test a repeated subscription uses the passed callback when the cached callback has been released.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest,
    Subscribe_RepeatedWithNullCachedCallback_UsesPassedCallback, TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> ownerCallback = new TestDataFabricAddressCallbackStub();
    sptr<IDataFabricAddressCallback> newCallback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), params, ownerCallback));
    service->subscribeCacheMap_[params].callback = nullptr;

    int32_t result = service->Subscribe(params, newCallback);

    EXPECT_EQ(result, RUN_OK);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 1);
    EXPECT_EQ(DataFabricAddressTest::GetLastSubscribeAction(),
        static_cast<int32_t>(NativePreferences::ActionType::SUBSCRIPTION));
    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
    // The released cached callback is replaced by the passed one.
    EXPECT_TRUE(service->subscribeCacheMap_[params].callback == newCallback);
}

/**
 * @tc.name: Subscribe_RepeatedWithNavigationFailure_KeepsCache
 * @tc.desc: Test a failed repeated subscription restores the previous owner and re-subscribes its
 *           collection, so the cache entry is not a subscription without a collection.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest,
    Subscribe_RepeatedWithNavigationFailure_KeepsCache, TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> ownerCallback = new TestDataFabricAddressCallbackStub();
    sptr<RecipientCountingCallbackStub> secondCallback = new RecipientCountingCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), params, ownerCallback));
    sptr<IRemoteObject::DeathRecipient> ownerRecipient = service->subscribeCacheMap_[params].cbDeathRecipient;
    const uint64_t ownerGeneration = service->subscribeCacheMap_[params].generation;
    int32_t subscribeCallCount = 0;
    DataFabricAddressTest::SetSubscribeNavigationManagerHook([&subscribeCallCount]() {
        subscribeCallCount++;
        // The takeover fails, the service then re-subscribes the previous owner to rebuild the collection.
        DataFabricAddressTest::SetSubscribeNavigationManagerResult(
            subscribeCallCount == 1 ? INTERNAL_EXCEPTION : RUN_OK);
    });

    int32_t result = service->Subscribe(params, secondCallback);

    EXPECT_EQ(result, INTERNAL_EXCEPTION);
    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
    // The failed replacement is rolled back to the previous owner, recipient and generation.
    EXPECT_TRUE(service->subscribeCacheMap_[params].callback == ownerCallback);
    EXPECT_TRUE(service->subscribeCacheMap_[params].cbDeathRecipient == ownerRecipient);
    EXPECT_EQ(service->subscribeCacheMap_[params].generation, ownerGeneration);
    // The takeover failed, the service re-subscribed the previous owner afterwards.
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 2);
    EXPECT_TRUE(DataFabricAddressTest::GetLastSubscribeCallback() == ownerCallback);
    EXPECT_EQ(DataFabricAddressTest::GetLastSubscribeGeneration(), ownerGeneration);
    // The recipient registered for the failed takeover is released by the restore.
    EXPECT_EQ(secondCallback->countingRemote_->removeCount_, 1);
}

/**
 * @tc.name: AddCallback_DeathRecipientRegistrationFailed_KeepsCacheEmpty
 * @tc.desc: Test AddCallback does not commit the cache entry when the death-notice registration fails,
 *           so the single subscriber slot is not occupied by an entry whose cleanup never runs.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest,
    AddCallback_DeathRecipientRegistrationFailed_KeepsCacheEmpty, TestSize.Level0)
{
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> callback = new RegistrationFailedCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    EXPECT_FALSE(TestAddCallback(service.get(), params, callback));
    EXPECT_TRUE(service->subscribeCacheMap_.empty());
    EXPECT_EQ(service->lastSubscribedToken_, 0u);
}

/**
 * @tc.name: AddCallback_SynchronousObituary_DoesNotCacheDeadCallback
 * @tc.desc: Test a death notice delivered synchronously from AddDeathRecipient does not reenter the cache
 *           locks, and the liveness re-check drops the callback instead of caching it.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, AddCallback_SynchronousObituary_DoesNotCacheDeadCallback,
    TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<SynchronousObituaryCallbackStub> callback = new SynchronousObituaryCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());

    EXPECT_EQ(service->Subscribe(params, callback), INTERNAL_EXCEPTION);

    EXPECT_TRUE(service->subscribeCacheMap_.empty());
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 0);
    // The synchronous obituary must have been delivered from the registration, and the entry was dropped.
    EXPECT_TRUE(callback->remote_->addCalled);
    EXPECT_EQ(callback->remote_->obituaryCount, 1);
    EXPECT_EQ(service->lastSubscribedToken_, 0u);
}

/**
 * @tc.name: PrepareSubscription_DeadCachedEntry_CleanedBeforeOccupancyCheck
 * @tc.desc: Test the stale entry whose callback remote is dead is cleaned before the occupancy check,
 *           so a qualified caller can subscribe without waiting for the service restart.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest,
    PrepareSubscription_DeadCachedEntry_CleanedBeforeOccupancyCheck, TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    NativePreferences::DataFabricAddressParams deadParams =
        DataFabricAddressTest::MakeCommuteSubscriptionParams({ 30.0, 120.0 }, { 30.5, 120.5 });
    sptr<DeadRemoteCallbackStub> deadCallback = new DeadRemoteCallbackStub();
    // The remote is alive when the entry is cached, then its death notice is lost (the remote turns
    // dead without OnRemoteDied being delivered), leaving the stale entry occupying the single slot.
    ASSERT_TRUE(TestAddCallback(service.get(), deadParams, deadCallback));
    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
    deadCallback->deadRemote_->MarkDead();

    // A new qualified caller subscribes, the stale dead entry must be cleaned before the occupancy
    // check so that the single slot is free for the new subscription.
    NativePreferences::DataFabricAddressParams newParams =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    sptr<IDataFabricAddressCallback> newCallback = new TestDataFabricAddressCallbackStub();
    int32_t result = service->Subscribe(newParams, newCallback);
    EXPECT_EQ(result, RUN_OK);
    EXPECT_EQ(service->subscribeCacheMap_.size(), 1u);
    EXPECT_TRUE(service->subscribeCacheMap_.find(deadParams) == service->subscribeCacheMap_.end());
    EXPECT_TRUE(service->subscribeCacheMap_.find(newParams) != service->subscribeCacheMap_.end());
}

/**
 * @tc.name: Unsubscribe_PassesRemovedEntryGenerationToManager
 * @tc.desc: Test the cache passes the generation of the removed entry to the manager teardown, so a
 *           stale teardown of a replaced subscription is refused by the manager generation check.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, Unsubscribe_PassesRemovedEntryGenerationToManager, TestSize.Level0)
{
    InitFactory();
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), params, callback));
    const auto iter = service->subscribeCacheMap_.find(params);
    ASSERT_NE(iter, service->subscribeCacheMap_.end());
    const uint64_t removedGeneration = iter->second.generation;
    ASSERT_NE(removedGeneration, 0u);

    int32_t result = service->Unsubscribe(params);

    EXPECT_EQ(result, RUN_OK);
    EXPECT_TRUE(service->subscribeCacheMap_.empty());
    EXPECT_EQ(DataFabricAddressTest::GetLastUnsubscribeGeneration(), removedGeneration);
}

/**
 * @tc.name: Subscribe_RepeatSubscription_ReusesCachedGeneration
 * @tc.desc: Test a repeated subscription with the same callback keeps the cached generation and recipient,
 *           so the manager treats it as the same owner instead of a replaced subscription.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, Subscribe_RepeatSubscription_ReusesCachedGeneration, TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_EQ(service->Subscribe(params, callback), RUN_OK);
    const auto iter = service->subscribeCacheMap_.find(params);
    ASSERT_NE(iter, service->subscribeCacheMap_.end());
    const uint64_t cachedGeneration = iter->second.generation;
    ASSERT_NE(cachedGeneration, 0u);
    sptr<IRemoteObject::DeathRecipient> cachedRecipient = iter->second.cbDeathRecipient;

    EXPECT_EQ(service->Subscribe(params, callback), RUN_OK);

    EXPECT_EQ(DataFabricAddressTest::GetLastSubscribeGeneration(), cachedGeneration);
    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
    // The same callback repeats the subscription, the cached owner and generation are kept.
    EXPECT_TRUE(service->subscribeCacheMap_[params].callback == callback);
    EXPECT_TRUE(service->subscribeCacheMap_[params].cbDeathRecipient == cachedRecipient);
    EXPECT_EQ(service->subscribeCacheMap_[params].generation, cachedGeneration);
}

/**
 * @tc.name: Subscribe_UpdateWithOnlyStaleCachedEntry_RejectedAndCollectionReleased
 * @tc.desc: Test an update whose only cached entry is stale is rejected after the stale entry is dropped,
 *           and the collection left without a receiver is torn down with the generation of that entry.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest,
    Subscribe_UpdateWithOnlyStaleCachedEntry_RejectedAndCollectionReleased, TestSize.Level0)
{
    InitFactory();
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    NativePreferences::DataFabricAddressParams deadParams =
        DataFabricAddressTest::MakeCommuteSubscriptionParams({ 30.0, 120.0 }, { 30.5, 120.5 });
    sptr<DeadRemoteCallbackStub> deadCallback = new DeadRemoteCallbackStub();
    ASSERT_TRUE(TestAddCallback(service.get(), deadParams, deadCallback));
    const auto iter = service->subscribeCacheMap_.find(deadParams);
    ASSERT_NE(iter, service->subscribeCacheMap_.end());
    const uint64_t deadGeneration = iter->second.generation;
    ASSERT_NE(deadGeneration, 0u);
    deadCallback->deadRemote_->MarkDead();

    NativePreferences::DataFabricAddressParams updateParams =
        DataFabricAddressTest::MakeCommuteUpdateParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    sptr<IDataFabricAddressCallback> updateCallback = new TestDataFabricAddressCallbackStub();
    int32_t result = service->Subscribe(updateParams, updateCallback);

    EXPECT_EQ(result, ABNORMAL_OPERATION_EXCEPTION);
    EXPECT_TRUE(service->subscribeCacheMap_.empty());
    // The collection of the dropped entry has no receiver left, it is released with its generation.
    EXPECT_EQ(DataFabricAddressTest::GetUnsubscribeManagerCallCount(), 1);
    EXPECT_EQ(DataFabricAddressTest::GetLastUnsubscribeGeneration(), deadGeneration);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 0);
}

/**
 * @tc.name: Subscribe_SubscriptionRejectedAfterStaleCleanup_ReleasesCollection
 * @tc.desc: Test a SUBSCRIPTION rejected by the initialization gate after the stale cached entry was
 *           dropped releases the collection left without a receiver.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest,
    Subscribe_SubscriptionRejectedAfterStaleCleanup_ReleasesCollection, TestSize.Level0)
{
    // The factory stays uninitialized, so the request is rejected after the stale entry is dropped.
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    NativePreferences::DataFabricAddressParams deadParams =
        DataFabricAddressTest::MakeCommuteSubscriptionParams({ 30.0, 120.0 }, { 30.5, 120.5 });
    sptr<DeadRemoteCallbackStub> deadCallback = new DeadRemoteCallbackStub();
    ASSERT_TRUE(TestAddCallback(service.get(), deadParams, deadCallback));
    const auto iter = service->subscribeCacheMap_.find(deadParams);
    ASSERT_NE(iter, service->subscribeCacheMap_.end());
    const uint64_t deadGeneration = iter->second.generation;
    ASSERT_NE(deadGeneration, 0u);
    deadCallback->deadRemote_->MarkDead();

    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    int32_t result = service->Subscribe(params, callback);

    EXPECT_EQ(result, INTERNAL_EXCEPTION);
    EXPECT_TRUE(service->subscribeCacheMap_.empty());
    // The collection of the dropped entry has no receiver left, it is released with its generation.
    EXPECT_EQ(DataFabricAddressTest::GetUnsubscribeManagerCallCount(), 1);
    EXPECT_EQ(DataFabricAddressTest::GetLastUnsubscribeGeneration(), deadGeneration);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 0);
}

/**
 * @tc.name: Subscribe_RejectedWithLiveCachedEntry_KeepsCollection
 * @tc.desc: Test the stale cleanup keeps the collection when a live cached subscription remains, the
 *           rejected request must not tear the collection of that live subscription down.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, Subscribe_RejectedWithLiveCachedEntry_KeepsCollection, TestSize.Level0)
{
    InitFactory();
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    NativePreferences::DataFabricAddressParams deadParams =
        DataFabricAddressTest::MakeCommuteSubscriptionParams({ 30.0, 120.0 }, { 30.5, 120.5 });
    NativePreferences::DataFabricAddressParams liveParams =
        DataFabricAddressTest::MakeCommuteSubscriptionParams({ 31.0, 121.0 }, { 31.5, 121.5 });
    sptr<DeadRemoteCallbackStub> deadCallback = new DeadRemoteCallbackStub();
    sptr<IDataFabricAddressCallback> liveCallback = new TestDataFabricAddressCallbackStub();
    ASSERT_TRUE(TestAddCallback(service.get(), deadParams, deadCallback));
    ASSERT_TRUE(TestAddCallback(service.get(), liveParams, liveCallback));
    deadCallback->deadRemote_->MarkDead();

    sptr<IDataFabricAddressCallback> otherCallback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams otherParams =
        DataFabricAddressTest::MakeCommuteSubscriptionParams({ 32.0, 122.0 }, { 32.5, 122.5 });
    int32_t result = service->Subscribe(otherParams, otherCallback);

    EXPECT_EQ(result, SUBSCRIBE_EXCEPTION);
    // A live subscription keeps the collection, the stale entry is dropped without a teardown.
    EXPECT_EQ(DataFabricAddressTest::GetUnsubscribeManagerCallCount(), 0);
    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
    EXPECT_TRUE(service->subscribeCacheMap_.find(deadParams) == service->subscribeCacheMap_.end());
    EXPECT_TRUE(service->subscribeCacheMap_.find(liveParams) != service->subscribeCacheMap_.end());
}

/**
 * @tc.name: RemoveDeadSubscriptions_MultipleStaleEntries_ReleasesAllGenerations
 * @tc.desc: Test the cleanup passes every removed generation to the manager when several stale entries
 *           are dropped at once, so the manager tears down the collection held by any of them.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, RemoveDeadSubscriptions_MultipleStaleEntries_ReleasesAllGenerations,
    TestSize.Level0)
{
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    NativePreferences::DataFabricAddressParams firstParams =
        DataFabricAddressTest::MakeCommuteSubscriptionParams({ 31.0, 121.0 }, { 31.5, 121.5 });
    NativePreferences::DataFabricAddressParams secondParams =
        DataFabricAddressTest::MakeCommuteSubscriptionParams({ 30.0, 120.0 }, { 30.5, 120.5 });
    sptr<DeadRemoteCallbackStub> firstCallback = new DeadRemoteCallbackStub();
    sptr<DeadRemoteCallbackStub> secondCallback = new DeadRemoteCallbackStub();
    ASSERT_TRUE(TestAddCallback(service.get(), firstParams, firstCallback));
    ASSERT_TRUE(TestAddCallback(service.get(), secondParams, secondCallback));
    const uint64_t firstGeneration = service->subscribeCacheMap_[firstParams].generation;
    const uint64_t secondGeneration = service->subscribeCacheMap_[secondParams].generation;
    ASSERT_LT(firstGeneration, secondGeneration);
    firstCallback->deadRemote_->MarkDead();
    secondCallback->deadRemote_->MarkDead();

    NativePreferences::DataFabricAddressParams updateParams =
        DataFabricAddressTest::MakeCommuteUpdateParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    sptr<IDataFabricAddressCallback> updateCallback = new TestDataFabricAddressCallbackStub();
    int32_t result = service->Subscribe(updateParams, updateCallback);

    EXPECT_EQ(result, ABNORMAL_OPERATION_EXCEPTION);
    EXPECT_TRUE(service->subscribeCacheMap_.empty());
    EXPECT_EQ(DataFabricAddressTest::GetUnsubscribeManagerCallCount(), 1);
    EXPECT_EQ(DataFabricAddressTest::GetLastUnsubscribeGeneration(), secondGeneration);
    std::vector<uint64_t> releasedGenerations = DataFabricAddressTest::GetLastUnsubscribeGenerations();
    ASSERT_EQ(releasedGenerations.size(), 2u);
    EXPECT_TRUE(std::find(releasedGenerations.begin(), releasedGenerations.end(), firstGeneration) !=
        releasedGenerations.end());
    EXPECT_TRUE(std::find(releasedGenerations.begin(), releasedGenerations.end(), secondGeneration) !=
        releasedGenerations.end());
}

/**
 * @tc.name: Subscribe_CleanupReleaseFailure_ReleasesStaleCollection
 * @tc.desc: Test a rejected request still calls the manager release of the stale entry and logs the failure.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, Subscribe_CleanupReleaseFailure_ReleasesStaleCollection, TestSize.Level0)
{
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    NativePreferences::DataFabricAddressParams deadParams =
        DataFabricAddressTest::MakeCommuteSubscriptionParams({ 30.0, 120.0 }, { 30.5, 120.5 });
    sptr<DeadRemoteCallbackStub> deadCallback = new DeadRemoteCallbackStub();
    ASSERT_TRUE(TestAddCallback(service.get(), deadParams, deadCallback));
    const uint64_t deadGeneration = service->subscribeCacheMap_[deadParams].generation;
    deadCallback->deadRemote_->MarkDead();
    DataFabricAddressTest::SetUnsubscribeNavigationManagerResult(INTERNAL_EXCEPTION);

    NativePreferences::DataFabricAddressParams updateParams =
        DataFabricAddressTest::MakeCommuteUpdateParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    sptr<IDataFabricAddressCallback> updateCallback = new TestDataFabricAddressCallbackStub();
    int32_t result = service->Subscribe(updateParams, updateCallback);

    EXPECT_EQ(result, ABNORMAL_OPERATION_EXCEPTION);
    EXPECT_TRUE(service->subscribeCacheMap_.empty());
    EXPECT_EQ(DataFabricAddressTest::GetUnsubscribeManagerCallCount(), 1);
    EXPECT_EQ(DataFabricAddressTest::GetLastUnsubscribeGeneration(), deadGeneration);
}

/**
 * @tc.name: Subscribe_SameCallbackRepeatNavigationFailure_KeepsCache
 * @tc.desc: Test a failed same-callback repeat subscription keeps the cached owner instead of rolling back.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, Subscribe_SameCallbackRepeatNavigationFailure_KeepsCache, TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), params, callback));
    const uint64_t cachedGeneration = service->subscribeCacheMap_[params].generation;
    sptr<IRemoteObject::DeathRecipient> cachedRecipient = service->subscribeCacheMap_[params].cbDeathRecipient;
    DataFabricAddressTest::SetSubscribeNavigationManagerResult(INTERNAL_EXCEPTION);

    int32_t result = service->Subscribe(params, callback);

    EXPECT_EQ(result, INTERNAL_EXCEPTION);
    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
    EXPECT_TRUE(service->subscribeCacheMap_[params].callback == callback);
    EXPECT_TRUE(service->subscribeCacheMap_[params].cbDeathRecipient == cachedRecipient);
    EXPECT_EQ(service->subscribeCacheMap_[params].generation, cachedGeneration);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 1);
}

/**
 * @tc.name: Subscribe_ReplacementRebuildFailure_KeepsRestoredOwner
 * @tc.desc: Test a failed takeover whose owner rebuild also fails keeps the restored previous owner cached.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, Subscribe_ReplacementRebuildFailure_KeepsRestoredOwner, TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> ownerCallback = new TestDataFabricAddressCallbackStub();
    sptr<RecipientCountingCallbackStub> secondCallback = new RecipientCountingCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), params, ownerCallback));
    sptr<IRemoteObject::DeathRecipient> ownerRecipient = service->subscribeCacheMap_[params].cbDeathRecipient;
    const uint64_t ownerGeneration = service->subscribeCacheMap_[params].generation;
    DataFabricAddressTest::SetSubscribeNavigationManagerResult(INTERNAL_EXCEPTION);

    int32_t result = service->Subscribe(params, secondCallback);

    EXPECT_EQ(result, INTERNAL_EXCEPTION);
    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
    EXPECT_TRUE(service->subscribeCacheMap_[params].callback == ownerCallback);
    EXPECT_TRUE(service->subscribeCacheMap_[params].cbDeathRecipient == ownerRecipient);
    EXPECT_EQ(service->subscribeCacheMap_[params].generation, ownerGeneration);
    // The takeover failed, the rebuild also failed, the restored owner stays cached.
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 2);
    EXPECT_TRUE(DataFabricAddressTest::GetLastSubscribeCallback() == ownerCallback);
    EXPECT_EQ(DataFabricAddressTest::GetLastSubscribeGeneration(), ownerGeneration);
    EXPECT_EQ(secondCallback->countingRemote_->removeCount_, 1);
}

/**
 * @tc.name: Subscribe_ReplacementPreviousOwnerDied_DropsEntry
 * @tc.desc: Test a failed takeover drops the entry when the previous owner died during the manager call.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, Subscribe_ReplacementPreviousOwnerDied_DropsEntry, TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<DeadRemoteCallbackStub> ownerCallback = new DeadRemoteCallbackStub();
    sptr<RecipientCountingCallbackStub> secondCallback = new RecipientCountingCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), params, ownerCallback));
    int32_t subscribeCallCount = 0;
    DataFabricAddressTest::SetSubscribeNavigationManagerHook([&]() {
        subscribeCallCount++;
        if (subscribeCallCount == 1) {
            ownerCallback->deadRemote_->MarkDead();
            DataFabricAddressTest::SetSubscribeNavigationManagerResult(INTERNAL_EXCEPTION);
        }
    });

    int32_t result = service->Subscribe(params, secondCallback);

    EXPECT_EQ(result, INTERNAL_EXCEPTION);
    EXPECT_TRUE(service->subscribeCacheMap_.empty());
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 1);
    EXPECT_EQ(secondCallback->countingRemote_->removeCount_, 1);
}

/**
 * @tc.name: Subscribe_TakeOverNullCallbackRemote_Rejected
 * @tc.desc: Test a takeover with a null callback remote is rejected and keeps the cached owner.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, Subscribe_TakeOverNullCallbackRemote_Rejected, TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> ownerCallback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), params, ownerCallback));
    sptr<IDataFabricAddressCallback> nullCallback = new NullRemoteCallbackStub();

    int32_t result = service->Subscribe(params, nullCallback);

    EXPECT_EQ(result, INTERNAL_EXCEPTION);
    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
    EXPECT_TRUE(service->subscribeCacheMap_[params].callback == ownerCallback);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 0);
}

/**
 * @tc.name: Subscribe_TakeOverDeadCallbackRemote_Rejected
 * @tc.desc: Test a takeover with a dead callback remote is rejected and keeps the cached owner.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, Subscribe_TakeOverDeadCallbackRemote_Rejected, TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> ownerCallback = new TestDataFabricAddressCallbackStub();
    sptr<DeadRemoteCallbackStub> deadCallback = new DeadRemoteCallbackStub();
    deadCallback->deadRemote_->MarkDead();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), params, ownerCallback));

    int32_t result = service->Subscribe(params, deadCallback);

    EXPECT_EQ(result, INTERNAL_EXCEPTION);
    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
    EXPECT_TRUE(service->subscribeCacheMap_[params].callback == ownerCallback);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 0);
}

/**
 * @tc.name: Subscribe_TakeOverRegistrationFailed_Rejected
 * @tc.desc: Test a takeover whose death recipient registration fails is rejected and keeps the cached owner.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, Subscribe_TakeOverRegistrationFailed_Rejected, TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> ownerCallback = new TestDataFabricAddressCallbackStub();
    sptr<IDataFabricAddressCallback> failedCallback = new RegistrationFailedCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), params, ownerCallback));

    int32_t result = service->Subscribe(params, failedCallback);

    EXPECT_EQ(result, INTERNAL_EXCEPTION);
    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
    EXPECT_TRUE(service->subscribeCacheMap_[params].callback == ownerCallback);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 0);
}

/**
 * @tc.name: Subscribe_NewSubscriptionDeadCallbackRemote_Rejected
 * @tc.desc: Test a new subscription with a dead callback remote is rejected without caching an entry.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, Subscribe_NewSubscriptionDeadCallbackRemote_Rejected, TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<DeadRemoteCallbackStub> deadCallback = new DeadRemoteCallbackStub();
    deadCallback->deadRemote_->MarkDead();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());

    int32_t result = service->Subscribe(params, deadCallback);

    EXPECT_EQ(result, INTERNAL_EXCEPTION);
    EXPECT_TRUE(service->subscribeCacheMap_.empty());
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 0);
}

/**
 * @tc.name: OnRemoteDied_ManagerTeardownFailure_RemovesEntry
 * @tc.desc: Test the death cleanup removes the entry even when the manager teardown returns failure.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, OnRemoteDied_ManagerTeardownFailure_RemovesEntry, TestSize.Level0)
{
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), params, callback));
    std::weak_ptr<DataFabricAddressServiceImpl> weakService = service;
    DataFabricAddressServiceImpl::DeathRecipientListener listener(weakService);
    wptr<IRemoteObject> remote(callback->AsObject().GetRefPtr());
    DataFabricAddressTest::SetUnsubscribeNavigationManagerResult(INTERNAL_EXCEPTION);

    listener.OnRemoteDied(remote);

    EXPECT_TRUE(service->subscribeCacheMap_.empty());
    EXPECT_EQ(DataFabricAddressTest::GetUnsubscribeManagerCallCount(), 1);
}

/**
 * @tc.name: Subscribe_ReplacementFailure_EntryMissing_NoRebuild
 * @tc.desc: Test a failed takeover skips the rebuild when the cache entry disappeared during the manager call.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, Subscribe_ReplacementFailure_EntryMissing_NoRebuild, TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> ownerCallback = new TestDataFabricAddressCallbackStub();
    sptr<RecipientCountingCallbackStub> secondCallback = new RecipientCountingCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), params, ownerCallback));
    int32_t subscribeCallCount = 0;
    DataFabricAddressTest::SetSubscribeNavigationManagerHook([&]() {
        subscribeCallCount++;
        if (subscribeCallCount == 1) {
            std::lock_guard<std::mutex> lock(service->subscribersMutex_);
            service->subscribeCacheMap_.clear();
            DataFabricAddressTest::SetSubscribeNavigationManagerResult(INTERNAL_EXCEPTION);
        }
    });

    int32_t result = service->Subscribe(params, secondCallback);

    EXPECT_EQ(result, INTERNAL_EXCEPTION);
    EXPECT_TRUE(service->subscribeCacheMap_.empty());
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 1);
}

/**
 * @tc.name: Subscribe_ReplacementFailure_NullCachedCallback_Restored
 * @tc.desc: Test the failed takeover restore tolerates a null cached callback and rebuilds the previous owner.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, Subscribe_ReplacementFailure_NullCachedCallback_Restored, TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> ownerCallback = new TestDataFabricAddressCallbackStub();
    sptr<RecipientCountingCallbackStub> secondCallback = new RecipientCountingCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), params, ownerCallback));
    sptr<IRemoteObject::DeathRecipient> ownerRecipient = service->subscribeCacheMap_[params].cbDeathRecipient;
    const uint64_t ownerGeneration = service->subscribeCacheMap_[params].generation;
    int32_t subscribeCallCount = 0;
    DataFabricAddressTest::SetSubscribeNavigationManagerHook([&]() {
        subscribeCallCount++;
        if (subscribeCallCount == 1) {
            std::lock_guard<std::mutex> lock(service->subscribersMutex_);
            service->subscribeCacheMap_[params].callback = nullptr;
            DataFabricAddressTest::SetSubscribeNavigationManagerResult(INTERNAL_EXCEPTION);
        } else {
            DataFabricAddressTest::SetSubscribeNavigationManagerResult(RUN_OK);
        }
    });

    int32_t result = service->Subscribe(params, secondCallback);

    EXPECT_EQ(result, INTERNAL_EXCEPTION);
    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
    EXPECT_TRUE(service->subscribeCacheMap_[params].callback == ownerCallback);
    EXPECT_TRUE(service->subscribeCacheMap_[params].cbDeathRecipient == ownerRecipient);
    EXPECT_EQ(service->subscribeCacheMap_[params].generation, ownerGeneration);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 2);
    EXPECT_EQ(secondCallback->countingRemote_->removeCount_, 0);
}

/**
 * @tc.name: Subscribe_ReplacementFailure_NullCachedRecipient_Restored
 * @tc.desc: Test the failed takeover restore tolerates a null cached death recipient and rebuilds the previous owner.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, Subscribe_ReplacementFailure_NullCachedRecipient_Restored,
    TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> ownerCallback = new TestDataFabricAddressCallbackStub();
    sptr<RecipientCountingCallbackStub> secondCallback = new RecipientCountingCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), params, ownerCallback));
    sptr<IRemoteObject::DeathRecipient> ownerRecipient = service->subscribeCacheMap_[params].cbDeathRecipient;
    const uint64_t ownerGeneration = service->subscribeCacheMap_[params].generation;
    int32_t subscribeCallCount = 0;
    DataFabricAddressTest::SetSubscribeNavigationManagerHook([&]() {
        subscribeCallCount++;
        if (subscribeCallCount == 1) {
            std::lock_guard<std::mutex> lock(service->subscribersMutex_);
            service->subscribeCacheMap_[params].cbDeathRecipient = nullptr;
            DataFabricAddressTest::SetSubscribeNavigationManagerResult(INTERNAL_EXCEPTION);
        } else {
            DataFabricAddressTest::SetSubscribeNavigationManagerResult(RUN_OK);
        }
    });

    int32_t result = service->Subscribe(params, secondCallback);

    EXPECT_EQ(result, INTERNAL_EXCEPTION);
    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
    EXPECT_TRUE(service->subscribeCacheMap_[params].callback == ownerCallback);
    EXPECT_TRUE(service->subscribeCacheMap_[params].cbDeathRecipient == ownerRecipient);
    EXPECT_EQ(service->subscribeCacheMap_[params].generation, ownerGeneration);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 2);
    EXPECT_EQ(secondCallback->countingRemote_->removeCount_, 0);
}

/**
 * @tc.name: Subscribe_ReplacementFailure_NullPreviousCallback_DropsEntry
 * @tc.desc: Test the failed takeover restore drops the entry when the previous callback is null.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, Subscribe_ReplacementFailure_NullPreviousCallback_DropsEntry,
    TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> ownerCallback = new TestDataFabricAddressCallbackStub();
    sptr<RecipientCountingCallbackStub> secondCallback = new RecipientCountingCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), params, ownerCallback));
    service->subscribeCacheMap_[params].callback = nullptr;
    DataFabricAddressTest::SetSubscribeNavigationManagerResult(INTERNAL_EXCEPTION);

    int32_t result = service->Subscribe(params, secondCallback);

    EXPECT_EQ(result, INTERNAL_EXCEPTION);
    EXPECT_TRUE(service->subscribeCacheMap_.empty());
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 1);
    EXPECT_EQ(secondCallback->countingRemote_->removeCount_, 1);
}

/**
 * @tc.name: Subscribe_ReplacementSuccess_NullPreviousRecipient_NoRemove
 * @tc.desc: Test a committed takeover skips the recipient release when the previous recipient is null.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, Subscribe_ReplacementSuccess_NullPreviousRecipient_NoRemove,
    TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<RecipientCountingCallbackStub> ownerCallback = new RecipientCountingCallbackStub();
    sptr<RecipientCountingCallbackStub> secondCallback = new RecipientCountingCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), params, ownerCallback));
    service->subscribeCacheMap_[params].cbDeathRecipient = nullptr;

    int32_t result = service->Subscribe(params, secondCallback);

    EXPECT_EQ(result, RUN_OK);
    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
    EXPECT_TRUE(service->subscribeCacheMap_[params].callback.GetRefPtr() == secondCallback.GetRefPtr());
    EXPECT_EQ(ownerCallback->countingRemote_->removeCount_, 0);
}

/**
 * @tc.name: RemoveDeadSubscriptions_NullCallbackRemote_KeepsEntry
 * @tc.desc: Test the stale cleanup keeps the entry when the cached callback remote is null.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, RemoveDeadSubscriptions_NullCallbackRemote_KeepsEntry, TestSize.Level0)
{
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    sptr<IDataFabricAddressCallback> nullCallback = new NullRemoteCallbackStub();
    std::weak_ptr<DataFabricAddressServiceImpl> weakService = service;
    sptr<IRemoteObject::DeathRecipient> recipient =
        new DataFabricAddressServiceImpl::DeathRecipientListener(weakService);
    service->subscribeCacheMap_[params] =
        DataFabricAddressServiceImpl::SubscribeCacheData{ recipient, nullCallback, 0, 1 };

    DataFabricAddressServiceImpl::PendingRemovals pendingRemovals;
    EXPECT_TRUE(service->RemoveDeadSubscriptions(pendingRemovals).empty());
    EXPECT_TRUE(pendingRemovals.empty());
    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
}

/**
 * @tc.name: RemoveDeadSubscriptions_NullRecipient_StillRemoves
 * @tc.desc: Test the stale cleanup still removes a dead entry when its death recipient is null.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, RemoveDeadSubscriptions_NullRecipient_StillRemoves, TestSize.Level0)
{
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    sptr<DeadRemoteCallbackStub> deadCallback = new DeadRemoteCallbackStub();
    deadCallback->deadRemote_->MarkDead();
    service->subscribeCacheMap_[params] =
        DataFabricAddressServiceImpl::SubscribeCacheData{ nullptr, deadCallback, 0, 1 };

    DataFabricAddressServiceImpl::PendingRemovals pendingRemovals;
    std::vector<uint64_t> removedGenerations = service->RemoveDeadSubscriptions(pendingRemovals);
    ASSERT_EQ(removedGenerations.size(), 1u);
    EXPECT_EQ(removedGenerations[0], 1u);
    EXPECT_TRUE(pendingRemovals.empty());
    EXPECT_TRUE(service->subscribeCacheMap_.empty());
}

/**
 * @tc.name: OnRemoteDied_NullDeathRecipientEntry_Removed
 * @tc.desc: Test the death cleanup removes an entry whose death recipient is null.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, OnRemoteDied_NullDeathRecipientEntry_Removed, TestSize.Level0)
{
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    service->subscribeCacheMap_[params] =
        DataFabricAddressServiceImpl::SubscribeCacheData{ nullptr, callback, 0, 1 };
    sptr<IDataFabricAddressCallback> otherCallback = new TestDataFabricAddressCallbackStub();
    std::weak_ptr<DataFabricAddressServiceImpl> weakService = service;
    DataFabricAddressServiceImpl::DeathRecipientListener listener(weakService);
    wptr<IRemoteObject> remote(otherCallback->AsObject().GetRefPtr());

    listener.OnRemoteDied(remote);

    EXPECT_TRUE(service->subscribeCacheMap_.empty());
}

/**
 * @tc.name: AddCallback_DeathRecipientAllocationFailed_KeepsCacheEmpty
 * @tc.desc: Test AddCallback rejects the subscription when the death recipient allocation returns null.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, AddCallback_DeathRecipientAllocationFailed_KeepsCacheEmpty, TestSize.Level0)
{
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());

    g_failDeathRecipientAllocation = true;
    const bool result = TestAddCallback(service.get(), params, callback);
    g_failDeathRecipientAllocation = false;

    EXPECT_FALSE(result);
    EXPECT_TRUE(service->subscribeCacheMap_.empty());
    EXPECT_EQ(service->lastSubscribedToken_, 0u);
}

/**
 * @tc.name: AddCallback_EntryAppearsDuringRegistration_RemovesRecipient
 * @tc.desc: Test AddCallback removes the registered recipient when the cache entry appears while the death
 *           recipient is being registered outside the cache lock.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, AddCallback_EntryAppearsDuringRegistration_RemovesRecipient,
    TestSize.Level0)
{
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    sptr<IDataFabricAddressCallback> ownerCallback = new TestDataFabricAddressCallbackStub();
    sptr<HookedDeathCallbackStub> otherCallback = new HookedDeathCallbackStub();
    otherCallback->remote_->onAdd_ = [&]() {
        std::lock_guard<std::mutex> lock(service->subscribersMutex_);
        service->subscribeCacheMap_[params] =
            DataFabricAddressServiceImpl::SubscribeCacheData{ nullptr, ownerCallback, 0, 77 };
    };

    EXPECT_FALSE(TestAddCallback(service.get(), params, otherCallback));

    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
    EXPECT_TRUE(service->subscribeCacheMap_[params].callback == ownerCallback);
    EXPECT_EQ(otherCallback->remote_->addCount_, 1);
    EXPECT_EQ(otherCallback->remote_->removeCount_, 1);
}

/**
 * @tc.name: AddCallback_EntryRemovedDuringRegistration_RemovesRecipient
 * @tc.desc: Test AddCallback removes the registered recipient when the cached entry disappears while the
 *           death recipient is being registered outside the cache lock.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, AddCallback_EntryRemovedDuringRegistration_RemovesRecipient,
    TestSize.Level0)
{
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    sptr<IDataFabricAddressCallback> ownerCallback = new TestDataFabricAddressCallbackStub();
    {
        std::lock_guard<std::mutex> lock(service->subscribersMutex_);
        service->subscribeCacheMap_[params] =
            DataFabricAddressServiceImpl::SubscribeCacheData{ nullptr, ownerCallback, 0, 55 };
    }
    sptr<HookedDeathCallbackStub> otherCallback = new HookedDeathCallbackStub();
    otherCallback->remote_->onAdd_ = [&]() {
        std::lock_guard<std::mutex> lock(service->subscribersMutex_);
        service->subscribeCacheMap_.erase(params);
    };

    EXPECT_FALSE(TestAddCallback(service.get(), params, otherCallback));

    EXPECT_TRUE(service->subscribeCacheMap_.empty());
    EXPECT_EQ(otherCallback->remote_->addCount_, 1);
    EXPECT_EQ(otherCallback->remote_->removeCount_, 1);
}

/**
 * @tc.name: Subscribe_SameParamsOtherCaller_ReturnsSubscribeException
 * @tc.desc: Test Subscribe rejects the same params from a caller which does not own the cached subscription.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, Subscribe_SameParamsOtherCaller_ReturnsSubscribeException,
    TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> ownerCallback = new TestDataFabricAddressCallbackStub();
    sptr<IDataFabricAddressCallback> otherCallback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), params, ownerCallback));
    service->subscribeCacheMap_[params].callerFullTokenId = 0xFFFF8888FFFF6666ULL;

    int32_t result = service->Subscribe(params, otherCallback);

    EXPECT_EQ(result, SUBSCRIBE_EXCEPTION);
    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);
    EXPECT_TRUE(service->subscribeCacheMap_[params].callback == ownerCallback);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 0);
}

/**
 * @tc.name: Subscribe_ManagerFailureAfterCleanup_ReleasesStaleCollection
 * @tc.desc: Test a subscription which fails in the navigation manager releases the collection of the stale
 *           entry dropped before the request, because the rolled back cache has no owner left.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, Subscribe_ManagerFailureAfterCleanup_ReleasesStaleCollection,
    TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    DataFabricAddressTest::SetSubscribeNavigationManagerResult(INTERNAL_EXCEPTION);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    NativePreferences::DataFabricAddressParams deadParams =
        DataFabricAddressTest::MakeCommuteSubscriptionParams({ 30.0, 120.0 }, { 30.5, 120.5 });
    sptr<DeadRemoteCallbackStub> deadCallback = new DeadRemoteCallbackStub();
    ASSERT_TRUE(TestAddCallback(service.get(), deadParams, deadCallback));
    const uint64_t deadGeneration = service->subscribeCacheMap_[deadParams].generation;
    deadCallback->deadRemote_->MarkDead();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();

    int32_t result = service->Subscribe(params, callback);

    EXPECT_EQ(result, INTERNAL_EXCEPTION);
    EXPECT_TRUE(service->subscribeCacheMap_.empty());
    EXPECT_EQ(DataFabricAddressTest::GetUnsubscribeManagerCallCount(), 1);
    EXPECT_EQ(DataFabricAddressTest::GetLastUnsubscribeGeneration(), deadGeneration);
}

/**
 * @tc.name: Unsubscribe_SynchronousObituaryOnRemove_SkipsCleanup
 * @tc.desc: Test a death notice delivered synchronously from RemoveDeathRecipient is ignored instead of
 *           reentering the call mutex held by Unsubscribe, and the teardown still completes.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, Unsubscribe_SynchronousObituaryOnRemove_SkipsCleanup,
    TestSize.Level0)
{
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<SynchronousRemoveObituaryCallbackStub> callback = new SynchronousRemoveObituaryCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_TRUE(TestAddCallback(service.get(), params, callback));
    ASSERT_EQ(service->subscribeCacheMap_.size(), 1u);

    int32_t result = service->Unsubscribe(params);

    EXPECT_EQ(result, RUN_OK);
    EXPECT_TRUE(service->subscribeCacheMap_.empty());
    EXPECT_EQ(callback->remote_->removeCount, 1);
    EXPECT_EQ(DataFabricAddressTest::GetUnsubscribeManagerCallCount(), 1);
}

/**
 * @tc.name: NextGeneration_SkipZeroAfterWrap
 * @tc.desc: Test NextGeneration never returns the zero sentinel even when the counter wraps around.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, NextGeneration_SkipZeroAfterWrap, TestSize.Level0)
{
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    sptr<IDataFabricAddressCallback> firstCallback = new TestDataFabricAddressCallbackStub();
    sptr<IDataFabricAddressCallback> secondCallback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams firstParams =
        DataFabricAddressTest::MakeCommuteSubscriptionParams({ 30.0, 120.0 }, { 30.5, 120.5 });
    NativePreferences::DataFabricAddressParams secondParams =
        DataFabricAddressTest::MakeCommuteSubscriptionParams({ 31.0, 121.0 }, { 31.5, 121.5 });

    service->nextGeneration_ = static_cast<uint64_t>(-1);
    ASSERT_TRUE(TestAddCallback(service.get(), firstParams, firstCallback));
    ASSERT_TRUE(TestAddCallback(service.get(), secondParams, secondCallback));

    EXPECT_EQ(service->subscribeCacheMap_[firstParams].generation, static_cast<uint64_t>(-1));
    EXPECT_NE(service->subscribeCacheMap_[secondParams].generation, 0u);
    EXPECT_EQ(service->subscribeCacheMap_[secondParams].generation, 1u);
}

/**
 * @tc.name: Subscribe_NewSubscriptionRollbackEntryMissing_NoCrash
 * @tc.desc: Test rolling back a new subscription tolerates the cache entry having been removed during the
 *           navigation manager call.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, Subscribe_NewSubscriptionRollbackEntryMissing_NoCrash, TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    DataFabricAddressTest::SetSubscribeNavigationManagerResult(INTERNAL_EXCEPTION);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    DataFabricAddressTest::SetSubscribeNavigationManagerHook([&service]() {
        std::lock_guard<std::mutex> lock(service->subscribersMutex_);
        service->subscribeCacheMap_.clear();
    });
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());

    int32_t result = service->Subscribe(params, callback);

    EXPECT_EQ(result, INTERNAL_EXCEPTION);
    EXPECT_TRUE(service->subscribeCacheMap_.empty());
}

/**
 * @tc.name: Subscribe_NewSubscriptionRollbackNullCachedCallback_NoPendingRemoval
 * @tc.desc: Test rolling back a new subscription tolerates a null cached callback without collecting a
 *           death recipient removal.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, Subscribe_NewSubscriptionRollbackNullCachedCallback_NoPendingRemoval,
    TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    DataFabricAddressTest::SetSubscribeNavigationManagerResult(INTERNAL_EXCEPTION);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    DataFabricAddressTest::SetSubscribeNavigationManagerHook([&service, &params]() {
        std::lock_guard<std::mutex> lock(service->subscribersMutex_);
        auto iter = service->subscribeCacheMap_.find(params);
        if (iter != service->subscribeCacheMap_.end()) {
            iter->second.callback = nullptr;
        }
    });
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();

    int32_t result = service->Subscribe(params, callback);

    EXPECT_EQ(result, INTERNAL_EXCEPTION);
    EXPECT_TRUE(service->subscribeCacheMap_.empty());
}

/**
 * @tc.name: Subscribe_NewSubscriptionRollbackNullCachedRecipient_NoPendingRemoval
 * @tc.desc: Test rolling back a new subscription tolerates a null cached death recipient without collecting
 *           a removal.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, Subscribe_NewSubscriptionRollbackNullCachedRecipient_NoPendingRemoval,
    TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    DataFabricAddressTest::SetSubscribeNavigationManagerResult(INTERNAL_EXCEPTION);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    DataFabricAddressTest::SetSubscribeNavigationManagerHook([&service, &params]() {
        std::lock_guard<std::mutex> lock(service->subscribersMutex_);
        auto iter = service->subscribeCacheMap_.find(params);
        if (iter != service->subscribeCacheMap_.end()) {
            iter->second.cbDeathRecipient = nullptr;
        }
    });
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();

    int32_t result = service->Subscribe(params, callback);

    EXPECT_EQ(result, INTERNAL_EXCEPTION);
    EXPECT_TRUE(service->subscribeCacheMap_.empty());
}

/**
 * @tc.name: Subscribe_InvalidParams_RejectedBeforeCache
 * @tc.desc: Test a subscription rejected by ValidateParams does not cache the callback or reach the manager.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, Subscribe_InvalidParams_RejectedBeforeCache, TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetGetDistanceResult(true, 5000.0);
    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    NativePreferences::DataFabricAddressParams params =
        DataFabricAddressTest::MakeCommuteSubscriptionParams(DataFabricAddressTest::MakeWgs84HomePoint(),
            DataFabricAddressTest::MakeWgs84CompanyPoint());
    params.locationInfo.points.pop_back();
    sptr<IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();

    int32_t result = service->Subscribe(params, callback);

    EXPECT_EQ(result, PARAMETER_EXCEPTION);
    EXPECT_TRUE(service->subscribeCacheMap_.empty());
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 0);
}
