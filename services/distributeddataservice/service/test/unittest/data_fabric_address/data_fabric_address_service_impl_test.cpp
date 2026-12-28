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

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <future>
#include <list>
#include <memory>
#include <new>
#include <string>
#include <thread>
#include <vector>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "data_fabric_address_errors.h"
#include "data_fabric_address_service_impl.h"
#include "data_fabric_address_test_utils.h"
#include "executor_pool.h"
#include "fakes/navigation_mock.h"
#include "iservice_registry.h"
#include "message_parcel.h"
#include "system_ability_definition.h"

using namespace OHOS;
using namespace OHOS::DataFabricAddress;
using namespace NativePreferences;
using namespace testing;
using namespace testing::ext;
using DataFabricAddressTest::MakeCommuteSubscriptionParams;
using DataFabricAddressTest::MakeCommuteUpdateParams;
using DataFabricAddressTest::MakeWgs84CompanyPoint;
using DataFabricAddressTest::MakeWgs84HomePoint;
using DataFabricAddressTest::TestCallbackRemote;
using DataFabricAddressTest::TestDataFabricAddressCallbackStub;
using TestService = DataFabricAddressServiceImpl;
using TestPool = ExecutorPool;

namespace {
constexpr int32_t TEST_LOCATION_LOCATOR_SA_ID = LOCATION_LOCATOR_SA_ID;
constexpr int32_t TEST_UNRELATED_SA_ID = 9000;
constexpr double TEST_COMMUTE_DISTANCE = 5000.0;
constexpr uint64_t TEST_OTHER_TOKEN = 0xFFFF8888FFFF6666ULL;
constexpr int32_t TEST_TIMEOUT_MS = 20;
constexpr int32_t TEST_TASK_SETTLE_MS = 50;
constexpr int32_t TEST_RETRY_GUARD_MS = 300;
constexpr int32_t WAIT_TIMEOUT_SECONDS = 2;
constexpr int32_t TEST_GEOFENCE_LOAD_TIMEOUT_MS = 3000;
constexpr size_t TEST_POOL_MAX_THREADS = 4;
constexpr size_t TEST_POOL_MIN_THREADS = 1;
constexpr size_t TEST_SINGLE_POOL_MAX_THREADS = 1;
constexpr size_t TEST_POOL_NO_MIN_THREADS = 0;
constexpr double TEST_SHORT_DISTANCE = 100.0;
constexpr uint64_t TEST_FIRST_GENERATION = 1;
constexpr uint64_t TEST_SECOND_GENERATION = 2;
constexpr uint64_t TEST_FOURTH_GENERATION = 4;
constexpr int32_t INVALID_BUSINESS_SCENARIO = 1;
constexpr int32_t INVALID_ACTION_TYPE = 2;
constexpr int32_t INVALID_LABEL_TYPE = 3;
constexpr int32_t INVALID_COORDINATE_SYSTEM_TYPE = 5;
constexpr int32_t UNKNOWN_LABEL_TYPE = 9;

template <typename Predicate>
bool WaitUntil(Predicate predicate)
{
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(WAIT_TIMEOUT_SECONDS);
    while (!predicate()) {
        if (std::chrono::steady_clock::now() >= deadline) {
            return false;
        }
        std::this_thread::yield();
    }
    return true;
}

std::future<int32_t> RunOnPool(const std::shared_ptr<TestPool> &pool, std::function<int32_t()> task)
{
    auto result = std::make_shared<std::promise<int32_t>>();
    auto future = result->get_future();
    pool->Execute([result, task = std::move(task)]() {
        result->set_value(task());
    });
    return future;
}

bool IsFutureReady(const std::future<int32_t> &future)
{
    return future.wait_for(std::chrono::seconds(WAIT_TIMEOUT_SECONDS)) == std::future_status::ready;
}

std::shared_ptr<TestPool> MakeTestPool()
{
    return std::make_shared<TestPool>(TEST_POOL_MAX_THREADS, TEST_POOL_MIN_THREADS);
}

class NullRemoteCallbackStub : public TestDataFabricAddressCallbackStub {
public:
    sptr<IRemoteObject> AsObject() override
    {
        return nullptr;
    }
};

class SystemAbilityManagerMock : public ISystemAbilityManager {
public:
    MOCK_METHOD(sptr<IRemoteObject>, AsObject, (), (override));
    MOCK_METHOD(std::vector<std::u16string>, ListSystemAbilities, (unsigned int), (override));
    MOCK_METHOD(sptr<IRemoteObject>, GetSystemAbility, (int32_t), (override));
    MOCK_METHOD(sptr<IRemoteObject>, CheckSystemAbility, (int32_t), (override));
    MOCK_METHOD(int32_t, RemoveSystemAbility, (int32_t), (override));
    MOCK_METHOD(int32_t, SubscribeSystemAbility, (int32_t, const sptr<ISystemAbilityStatusChange> &), (override));
    MOCK_METHOD(int32_t, UnSubscribeSystemAbility, (int32_t, const sptr<ISystemAbilityStatusChange> &), (override));
    MOCK_METHOD(sptr<IRemoteObject>, GetSystemAbility, (int32_t, const std::string &), (override));
    MOCK_METHOD(sptr<IRemoteObject>, CheckSystemAbility, (int32_t, const std::string &), (override));
    MOCK_METHOD(int32_t, AddOnDemandSystemAbilityInfo, (int32_t, const std::u16string &), (override));
    MOCK_METHOD(sptr<IRemoteObject>, CheckSystemAbility, (int32_t, bool &), (override));
    MOCK_METHOD(int32_t, AddSystemAbility,
        (int32_t, const sptr<IRemoteObject> &, const ISystemAbilityManager::SAExtraProp &), (override));
    MOCK_METHOD(int32_t, AddSystemProcess, (const std::u16string &, const sptr<IRemoteObject> &), (override));
    MOCK_METHOD(sptr<IRemoteObject>, LoadSystemAbility, (int32_t, int32_t), (override));
    MOCK_METHOD(int32_t, LoadSystemAbility, (int32_t, const sptr<ISystemAbilityLoadCallback> &), (override));
    MOCK_METHOD(int32_t, LoadSystemAbility,
        (int32_t, const std::string &, const sptr<ISystemAbilityLoadCallback> &), (override));
    MOCK_METHOD(int32_t, UnloadSystemAbility, (int32_t), (override));
    MOCK_METHOD(int32_t, CancelUnloadSystemAbility, (int32_t), (override));
    MOCK_METHOD(int32_t, UnloadAllIdleSystemAbility, (), (override));
    MOCK_METHOD(int32_t, GetSystemProcessInfo, (int32_t, SystemProcessInfo &), (override));
    MOCK_METHOD(int32_t, GetRunningSystemProcess, (std::list<SystemProcessInfo> &), (override));
    MOCK_METHOD(int32_t, SubscribeSystemProcess, (const sptr<ISystemProcessStatusChange> &), (override));
    MOCK_METHOD(int32_t, SendStrategy, (int32_t, std::vector<int32_t> &, int32_t, std::string &), (override));
    MOCK_METHOD(int32_t, UnSubscribeSystemProcess, (const sptr<ISystemProcessStatusChange> &), (override));
    MOCK_METHOD(int32_t, GetExtensionSaIds, (const std::string &, std::vector<int32_t> &), (override));
    MOCK_METHOD(int32_t, GetExtensionRunningSaList,
        (const std::string &, std::vector<sptr<IRemoteObject>> &), (override));
    MOCK_METHOD(int32_t, GetRunningSaExtensionInfoList,
        (const std::string &, std::vector<ISystemAbilityManager::SaExtensionInfo> &), (override));
    MOCK_METHOD(int32_t, GetCommonEventExtraDataIdlist,
        (int32_t, std::vector<int64_t> &, const std::string &), (override));
    MOCK_METHOD(int32_t, GetOnDemandReasonExtraData, (int64_t, MessageParcel &), (override));
    MOCK_METHOD(int32_t, GetOnDemandPolicy,
        (int32_t, OnDemandPolicyType, std::vector<SystemAbilityOnDemandEvent> &), (override));
    MOCK_METHOD(int32_t, UpdateOnDemandPolicy,
        (int32_t, OnDemandPolicyType, const std::vector<SystemAbilityOnDemandEvent> &), (override));
    MOCK_METHOD(int32_t, GetOnDemandSystemAbilityIds, (std::vector<int32_t> &), (override));
};
} // namespace

class DataFabricAddressServiceImplTest : public testing::Test {
public:
    void SetUp() override
    {
        ResetFactoryToUninit();
        {
            std::lock_guard<std::mutex> lock(DataFabricAddressServiceImpl::binderInfoMutex_);
            DataFabricAddressServiceImpl::binderInfo_ = DistributedData::FeatureSystem::Feature::BindInfo{};
        }
        executorPool_ = MakeTestPool();
        DataFabricAddressTest::ResetNavigationManagerMock();
        DataFabricAddressTest::ResetNavigationCommonUtilsMock();
        DataFabricAddressTest::SetGetDistanceResult(true, TEST_COMMUTE_DISTANCE);
    }

    void TearDown() override
    {
        ResetFactoryToUninit();
        {
            std::lock_guard<std::mutex> lock(DataFabricAddressServiceImpl::binderInfoMutex_);
            DataFabricAddressServiceImpl::binderInfo_ = DistributedData::FeatureSystem::Feature::BindInfo{};
        }
        executorPool_.reset();
        DataFabricAddressTest::ResetNavigationManagerMock();
        DataFabricAddressTest::ResetNavigationCommonUtilsMock();
    }

    static void InitFactory()
    {
        DataFabricAddressServiceImpl::factory_.staticActs_->OnSystemAbilityAdded(TEST_LOCATION_LOCATOR_SA_ID, "");
    }

    static void ResetFactoryToUninit()
    {
        DataFabricAddressServiceImpl::factory_.staticActs_->OnSystemAbilityRemoved(TEST_LOCATION_LOCATOR_SA_ID, "");
    }

    std::shared_ptr<TestService> MakeService()
    {
        InitFactory();
        auto service = std::make_shared<TestService>();
        DistributedData::FeatureSystem::Feature::BindInfo bindInfo;
        bindInfo.executors = executorPool_;
        service->OnBind(bindInfo);
        return service;
    }

    static sptr<TestDataFabricAddressCallbackStub> MakeCallback()
    {
        return sptr<TestDataFabricAddressCallbackStub>(new TestDataFabricAddressCallbackStub());
    }

    static DataFabricAddressParams MakeParams()
    {
        return MakeCommuteSubscriptionParams(MakeWgs84HomePoint(), MakeWgs84CompanyPoint());
    }

private:
    std::shared_ptr<TestPool> executorPool_;
};

/**
 * @tc.name: DataFabricAddressServiceImplTest001
 * @tc.desc: Test factory init tracks the locator ability and ignores unrelated abilities.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest001, TestSize.Level0)
{
    EXPECT_FALSE(DataFabricAddressServiceImpl::factory_.IsInited());
    auto &staticActs = DataFabricAddressServiceImpl::factory_.staticActs_;
    staticActs->OnSystemAbilityAdded(TEST_UNRELATED_SA_ID, "");
    EXPECT_FALSE(DataFabricAddressServiceImpl::factory_.IsInited());
    InitFactory();
    EXPECT_TRUE(DataFabricAddressServiceImpl::factory_.IsInited());
    ResetFactoryToUninit();
    EXPECT_FALSE(DataFabricAddressServiceImpl::factory_.IsInited());
}

/**
 * @tc.name: DataFabricAddressServiceImplTest002
 * @tc.desc: Test Subscribe is rejected before the locator is inited without touching the manager.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest002, TestSize.Level0)
{
    auto service = std::make_shared<TestService>();
    auto callback = MakeCallback();
    EXPECT_EQ(service->Subscribe(MakeParams(), callback), INTERNAL_EXCEPTION);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 0);
    EXPECT_FALSE(service->state_->cacheSlot_.has_value());
    EXPECT_EQ(service->Unsubscribe(MakeParams()), RUN_OK);
    EXPECT_EQ(DataFabricAddressTest::GetUnsubscribeManagerCallCount(), 0);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest003
 * @tc.desc: Test Subscribe validates scenario, point count, action, label and coordinate system.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest003, TestSize.Level0)
{
    auto service = std::make_shared<TestService>();
    LocationPoint home;
    LocationPoint company;
    DataFabricAddressParams params = MakeParams();
    params.scenarioType = static_cast<BusinessScenario>(INVALID_BUSINESS_SCENARIO);
    EXPECT_EQ(service->ValidateParams(params, home, company), ABNORMAL_OPERATION_EXCEPTION);
    params = MakeParams();
    params.locationInfo.points.resize(1);
    EXPECT_EQ(service->ValidateParams(params, home, company), PARAMETER_EXCEPTION);
    params = MakeParams();
    params.locationInfo.actionType = static_cast<ActionType>(INVALID_ACTION_TYPE);
    EXPECT_EQ(service->ValidateParams(params, home, company), PARAMETER_EXCEPTION);
    params = MakeParams();
    params.locationInfo.points[0].labelType = static_cast<LabelType>(INVALID_LABEL_TYPE);
    EXPECT_EQ(service->ValidateParams(params, home, company), PARAMETER_EXCEPTION);
    params = MakeParams();
    params.locationInfo.points[1].coordinateSystemType =
        static_cast<CoordinateSystemType>(INVALID_COORDINATE_SYSTEM_TYPE);
    EXPECT_EQ(service->ValidateParams(params, home, company), PARAMETER_EXCEPTION);
    params = MakeParams();
    params.locationInfo.points[1].labelType = LabelType::HOME;
    EXPECT_EQ(service->ValidateParams(params, home, company), PARAMETER_EXCEPTION);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest004
 * @tc.desc: Test Subscribe rejects invalid action values and does not occupy the single slot.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest004, TestSize.Level0)
{
    auto service = MakeService();
    auto callback = MakeCallback();
    const int32_t invalidActions[] = { -1, INVALID_ACTION_TYPE, INT32_MAX };
    for (int32_t action : invalidActions) {
        DataFabricAddressParams params = MakeParams();
        params.locationInfo.actionType = static_cast<ActionType>(action);
        EXPECT_EQ(service->Subscribe(params, callback), PARAMETER_EXCEPTION);
    }
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 0);
    EXPECT_EQ(service->Subscribe(MakeParams(), callback), RUN_OK);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 1);
    EXPECT_EQ(DataFabricAddressTest::GetLastSubscribeGeneration(), TEST_FIRST_GENERATION);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest005
 * @tc.desc: Test the reference point conversion and distance validation branches.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest005, TestSize.Level0)
{
    auto service = std::make_shared<TestService>();
    LocationPoint home;
    LocationPoint company;
    DataFabricAddressParams params = MakeParams();
    params.locationInfo.points[0].coordinateSystemType = CoordinateSystemType::GCJ02;
    DataFabricAddressTest::SetGcj02ToWgs84Result(false);
    EXPECT_EQ(service->ValidateParams(params, home, company), INTERNAL_EXCEPTION);
    DataFabricAddressTest::SetGcj02ToWgs84Result(true);
    EXPECT_EQ(service->ValidateParams(params, home, company), RUN_OK);
    DataFabricAddressTest::SetGetDistanceResult(true, TEST_SHORT_DISTANCE);
    EXPECT_EQ(service->ValidateParams(MakeParams(), home, company), ABNORMAL_OPERATION_EXCEPTION);
    DataFabricAddressTest::SetGetDistanceResult(false, 0.0);
    EXPECT_EQ(service->ValidateParams(MakeParams(), home, company), INTERNAL_EXCEPTION);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest006
 * @tc.desc: Test Unmarshal rejects invalid action types and invalid point metadata.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest006, TestSize.Level0)
{
    const int32_t invalidActions[] = { -1, INVALID_ACTION_TYPE, INT32_MAX };
    for (int32_t action : invalidActions) {
        MessageParcel data;
        data.WriteInt32(action);
        data.WriteInt32(0);
        ReferenceLocationInfo info;
        EXPECT_FALSE(info.Unmarshal(data));
    }
    MessageParcel negativeData;
    negativeData.WriteInt32(static_cast<int32_t>(ActionType::SUBSCRIPTION));
    negativeData.WriteInt32(-1);
    ReferenceLocationInfo negativeInfo;
    EXPECT_FALSE(negativeInfo.Unmarshal(negativeData));
    MessageParcel labelData;
    labelData.WriteInt32(3);
    labelData.WriteInt32(static_cast<int32_t>(CoordinateSystemType::WGS84));
    LocationInfo invalidLabel;
    EXPECT_FALSE(invalidLabel.Unmarshal(labelData));
    MessageParcel coordinateData;
    coordinateData.WriteInt32(static_cast<int32_t>(LabelType::HOME));
    coordinateData.WriteInt32(5);
    LocationInfo invalidCoordinate;
    EXPECT_FALSE(invalidCoordinate.Unmarshal(coordinateData));
}

/**
 * @tc.name: DataFabricAddressServiceImplTest007
 * @tc.desc: Test Subscribe succeeds, registers one death recipient and repeats without refresh.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest007, TestSize.Level0)
{
    auto service = MakeService();
    auto callback = MakeCallback();
    DataFabricAddressParams params = MakeParams();
    EXPECT_EQ(service->Subscribe(params, nullptr), INTERNAL_EXCEPTION);
    ASSERT_EQ(service->Subscribe(params, callback), RUN_OK);
    TestCallbackRemote *remote = callback->GetTestRemote();
    ASSERT_TRUE(remote != nullptr);
    EXPECT_EQ(remote->addCount, 1);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 1);
    EXPECT_EQ(DataFabricAddressTest::GetLastSubscribeAction(),
        static_cast<int32_t>(ActionType::SUBSCRIPTION));
    EXPECT_EQ(DataFabricAddressTest::GetLastSubscribeGeneration(), TEST_FIRST_GENERATION);
    ASSERT_TRUE(service->state_->cacheSlot_.has_value());
    ASSERT_TRUE(service->state_->committedSlot_.has_value());
    EXPECT_EQ(service->state_->cacheSlot_->generation, TEST_FIRST_GENERATION);
    EXPECT_EQ(service->state_->committedSlot_->generation, TEST_FIRST_GENERATION);
    EXPECT_EQ(service->Subscribe(params, callback), RUN_OK);
    EXPECT_EQ(remote->addCount, 1);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 1);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest008
 * @tc.desc: Test Subscribe rejects different params and different callers while the slot is occupied.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest008, TestSize.Level0)
{
    auto service = MakeService();
    auto callback = MakeCallback();
    ASSERT_EQ(service->Subscribe(MakeParams(), callback), RUN_OK);
    DataFabricAddressParams otherParams = MakeCommuteSubscriptionParams(
        { 32.0, 121.0 }, { 32.1, 121.1 });
    EXPECT_EQ(service->Subscribe(otherParams, MakeCallback()), SUBSCRIBE_EXCEPTION);
    service->state_->cacheSlot_->callerToken = TEST_OTHER_TOKEN;
    service->state_->lastSubscribedToken_ = TEST_OTHER_TOKEN;
    EXPECT_EQ(service->Subscribe(MakeParams(), MakeCallback()), SUBSCRIBE_EXCEPTION);
    EXPECT_EQ(service->Unsubscribe(MakeParams()), UNSUBSCRIBE_EXCEPTION);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 1);
    EXPECT_EQ(DataFabricAddressTest::GetUnsubscribeManagerCallCount(), 0);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest009
 * @tc.desc: Test a same caller takeover with a new callback replaces the owner generation and death recipient.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest009, TestSize.Level0)
{
    auto service = MakeService();
    auto firstCallback = MakeCallback();
    auto secondCallback = MakeCallback();
    DataFabricAddressParams params = MakeParams();
    ASSERT_EQ(service->Subscribe(params, firstCallback), RUN_OK);
    ASSERT_EQ(service->Subscribe(params, secondCallback), RUN_OK);
    EXPECT_EQ(DataFabricAddressTest::GetUnsubscribeManagerCallCount(), 1);
    EXPECT_EQ(DataFabricAddressTest::GetLastUnsubscribeGeneration(), TEST_FIRST_GENERATION);
    EXPECT_EQ(DataFabricAddressTest::GetLastSubscribeGeneration(), TEST_SECOND_GENERATION);
    ASSERT_TRUE(service->state_->cacheSlot_.has_value());
    EXPECT_TRUE(service->state_->cacheSlot_->callback.GetRefPtr() == secondCallback.GetRefPtr());
    EXPECT_GE(firstCallback->GetTestRemote()->removeCount, 1);
    int32_t unsubCount = DataFabricAddressTest::GetUnsubscribeManagerCallCount();
    firstCallback->GetTestRemote()->SimulateDeath();
    EXPECT_EQ(DataFabricAddressTest::GetUnsubscribeManagerCallCount(), unsubCount);
    EXPECT_TRUE(service->state_->cacheSlot_.has_value());
    EXPECT_EQ(service->state_->cacheSlot_->generation, TEST_SECOND_GENERATION);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest010
 * @tc.desc: Test AddDeathRecipient failure and dead remote checks do not leave the slot stuck.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest010, TestSize.Level0)
{
    auto service = MakeService();
    sptr<IDataFabricAddressCallback> nullRemote = new NullRemoteCallbackStub();
    EXPECT_EQ(service->Subscribe(MakeParams(), nullRemote), INTERNAL_EXCEPTION);
    EXPECT_FALSE(service->state_->cacheSlot_.has_value());
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 0);
    auto failedCallback = MakeCallback();
    failedCallback->GetTestRemote()->addResult = false;
    EXPECT_EQ(service->Subscribe(MakeParams(), failedCallback), INTERNAL_EXCEPTION);
    EXPECT_FALSE(service->state_->cacheSlot_.has_value());
    EXPECT_FALSE(service->state_->desiredActive_);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 0);
    auto deadCallback = MakeCallback();
    deadCallback->GetTestRemote()->dead = true;
    EXPECT_EQ(service->Subscribe(MakeParams(), deadCallback), INTERNAL_EXCEPTION);
    EXPECT_EQ(deadCallback->GetTestRemote()->addCount, 0);
    EXPECT_FALSE(service->state_->cacheSlot_.has_value());
    auto dyingCallback = MakeCallback();
    dyingCallback->GetTestRemote()->markDeadOnAdd = true;
    EXPECT_EQ(service->Subscribe(MakeParams(), dyingCallback), INTERNAL_EXCEPTION);
    EXPECT_GE(dyingCallback->GetTestRemote()->removeCount, 1);
    EXPECT_FALSE(service->state_->cacheSlot_.has_value());
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 0);
    EXPECT_EQ(service->Subscribe(MakeParams(), MakeCallback()), RUN_OK);
    EXPECT_EQ(DataFabricAddressTest::GetLastSubscribeGeneration(), TEST_FOURTH_GENERATION);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest011
 * @tc.desc: Test Unsubscribe clears the cache and death recipient, and a non-owner cache miss is a no-op.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest011, TestSize.Level0)
{
    auto service = MakeService();
    auto callback = MakeCallback();
    DataFabricAddressParams params = MakeParams();
    ASSERT_EQ(service->Subscribe(params, callback), RUN_OK);
    EXPECT_EQ(service->Unsubscribe(params), RUN_OK);
    EXPECT_FALSE(service->state_->cacheSlot_.has_value());
    EXPECT_FALSE(service->state_->committedSlot_.has_value());
    EXPECT_FALSE(service->state_->desiredActive_);
    EXPECT_EQ(DataFabricAddressTest::GetUnsubscribeManagerCallCount(), 1);
    EXPECT_EQ(DataFabricAddressTest::GetLastUnsubscribeGeneration(), TEST_FIRST_GENERATION);
    EXPECT_GE(callback->GetTestRemote()->removeCount, 1);
    EXPECT_EQ(service->Unsubscribe(params), RUN_OK);
    EXPECT_EQ(DataFabricAddressTest::GetUnsubscribeManagerCallCount(), 1);
    service->state_->lastSubscribedToken_ = TEST_OTHER_TOKEN;
    EXPECT_EQ(service->Unsubscribe(params), RUN_OK);
    EXPECT_EQ(DataFabricAddressTest::GetUnsubscribeManagerCallCount(), 1);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest012
 * @tc.desc: Test an unsubscribe failure restores the committed owner and compensates by resubscribing.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest012, TestSize.Level0)
{
    auto service = MakeService();
    auto callback = MakeCallback();
    DataFabricAddressParams params = MakeParams();
    ASSERT_EQ(service->Subscribe(params, callback), RUN_OK);
    auto compensated = std::make_shared<std::promise<void>>();
    std::future<void> compensatedFuture = compensated->get_future();
    DataFabricAddressTest::SetSubscribeNavigationManagerHook([compensated]() {
        if (DataFabricAddressTest::GetSubscribeActionCount() == 2) {
            compensated->set_value();
        }
    });
    DataFabricAddressTest::SetUnsubscribeNavigationManagerResult(INTERNAL_EXCEPTION);
    EXPECT_EQ(service->Unsubscribe(params), INTERNAL_EXCEPTION);
    ASSERT_TRUE(service->state_->cacheSlot_.has_value());
    EXPECT_TRUE(service->state_->desiredActive_);
    EXPECT_EQ(service->state_->cacheSlot_->generation, TEST_FIRST_GENERATION);
    EXPECT_EQ(compensatedFuture.wait_for(std::chrono::seconds(WAIT_TIMEOUT_SECONDS)), std::future_status::ready);
    EXPECT_TRUE(WaitUntil([&service]() { return service->state_->committedSlot_.has_value(); }));
    EXPECT_EQ(service->state_->committedSlot_->generation, TEST_FIRST_GENERATION);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest013
 * @tc.desc: Test Update requires a committed subscription and rejects a caller which is not the owner.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest013, TestSize.Level0)
{
    auto service = MakeService();
    DataFabricAddressParams updateParams = MakeCommuteUpdateParams(MakeWgs84HomePoint(), MakeWgs84CompanyPoint());
    EXPECT_EQ(service->Subscribe(updateParams, MakeCallback()), ABNORMAL_OPERATION_EXCEPTION);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 0);
    ASSERT_EQ(service->Subscribe(MakeParams(), MakeCallback()), RUN_OK);
    service->state_->cacheSlot_->callerToken = TEST_OTHER_TOKEN;
    EXPECT_EQ(service->Subscribe(updateParams, MakeCallback()), SUBSCRIBE_EXCEPTION);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 1);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest014
 * @tc.desc: Test Update updates the committed reference points and rolls them back on manager failure.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest014, TestSize.Level0)
{
    auto service = MakeService();
    ASSERT_EQ(service->Subscribe(MakeParams(), MakeCallback()), RUN_OK);
    LocationPoint newHome = { 32.0, 121.0 };
    LocationPoint newCompany = { 32.1, 121.1 };
    DataFabricAddressParams updateParams = MakeCommuteUpdateParams(newHome, newCompany);
    EXPECT_EQ(service->Subscribe(updateParams, nullptr), RUN_OK);
    EXPECT_EQ(DataFabricAddressTest::GetLastSubscribeAction(), static_cast<int32_t>(ActionType::UPDATE));
    EXPECT_EQ(DataFabricAddressTest::GetLastSubscribeGeneration(), TEST_FIRST_GENERATION);
    ASSERT_TRUE(service->state_->committedSlot_.has_value());
    EXPECT_DOUBLE_EQ(service->state_->committedSlot_->homePoint.latitude, newHome.latitude);
    EXPECT_DOUBLE_EQ(service->state_->committedSlot_->companyPoint.longitude, newCompany.longitude);
    DataFabricAddressTest::SetSubscribeNavigationManagerResult(INTERNAL_EXCEPTION);
    DataFabricAddressParams rollbackParams = MakeCommuteUpdateParams(MakeWgs84HomePoint(), MakeWgs84CompanyPoint());
    EXPECT_EQ(service->Subscribe(rollbackParams, nullptr), INTERNAL_EXCEPTION);
    EXPECT_DOUBLE_EQ(service->state_->cacheSlot_->homePoint.latitude, newHome.latitude);
    EXPECT_DOUBLE_EQ(service->state_->committedSlot_->homePoint.latitude, newHome.latitude);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest015
 * @tc.desc: Test a manager subscribe failure rolls back the callback and death recipient.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest015, TestSize.Level0)
{
    auto service = MakeService();
    auto callback = MakeCallback();
    DataFabricAddressTest::SetSubscribeNavigationManagerResult(INTERNAL_EXCEPTION);
    EXPECT_EQ(service->Subscribe(MakeParams(), callback), INTERNAL_EXCEPTION);
    EXPECT_FALSE(service->state_->cacheSlot_.has_value());
    EXPECT_FALSE(service->state_->committedSlot_.has_value());
    EXPECT_FALSE(service->state_->desiredActive_);
    EXPECT_GE(callback->GetTestRemote()->removeCount, 1);
    DataFabricAddressTest::SetSubscribeNavigationManagerResult(RUN_OK);
    EXPECT_EQ(service->Subscribe(MakeParams(), MakeCallback()), RUN_OK);
    EXPECT_EQ(DataFabricAddressTest::GetLastSubscribeGeneration(), TEST_SECOND_GENERATION);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest016
 * @tc.desc: Test a takeover failure restores the previous committed owner and resubscribes it.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest016, TestSize.Level0)
{
    auto service = MakeService();
    auto firstCallback = MakeCallback();
    DataFabricAddressParams params = MakeParams();
    ASSERT_EQ(service->Subscribe(params, firstCallback), RUN_OK);
    auto compensated = std::make_shared<std::promise<void>>();
    std::future<void> compensatedFuture = compensated->get_future();
    DataFabricAddressTest::SetSubscribeNavigationManagerHook([compensated]() {
        int32_t count = DataFabricAddressTest::GetSubscribeActionCount();
        if (count == 2) {
            DataFabricAddressTest::SetSubscribeNavigationManagerResult(INTERNAL_EXCEPTION);
        } else if (count == 3) {
            DataFabricAddressTest::SetSubscribeNavigationManagerResult(RUN_OK);
            compensated->set_value();
        }
    });
    EXPECT_EQ(service->Subscribe(params, MakeCallback()), INTERNAL_EXCEPTION);
    ASSERT_TRUE(service->state_->cacheSlot_.has_value());
    EXPECT_TRUE(service->state_->cacheSlot_->callback.GetRefPtr() == firstCallback.GetRefPtr());
    EXPECT_EQ(service->state_->cacheSlot_->generation, TEST_FIRST_GENERATION);
    EXPECT_EQ(compensatedFuture.wait_for(std::chrono::seconds(WAIT_TIMEOUT_SECONDS)), std::future_status::ready);
    EXPECT_TRUE(WaitUntil([&service]() {
        return service->state_->committedSlot_.has_value() &&
            service->state_->committedSlot_->generation == TEST_FIRST_GENERATION;
    }));
}

/**
 * @tc.name: DataFabricAddressServiceImplTest017
 * @tc.desc: Test a subscribe timeout rolls back the desired state and fences the late completion.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest017, TestSize.Level0)
{
    auto service = MakeService();
    DataFabricAddressTest::SetGeofenceServiceAlive(false);
    service->state_->subscribeTimeoutMs_ = TEST_TIMEOUT_MS;
    auto pool = MakeTestPool();
    auto entered = std::make_shared<std::promise<void>>();
    auto release = std::make_shared<std::promise<void>>();
    auto blockOnce = std::make_shared<std::atomic<bool>>(true);
    std::shared_future<void> releaseFuture = release->get_future().share();
    DataFabricAddressTest::SetSubscribeNavigationManagerHook([entered, releaseFuture, blockOnce]() {
        if (blockOnce->exchange(false)) {
            entered->set_value();
            releaseFuture.wait();
        }
    });
    auto callback = MakeCallback();
    DataFabricAddressParams params = MakeParams();
    std::future<int32_t> subscribeFuture = RunOnPool(pool, [service, params, callback]() {
        return service->Subscribe(params, callback);
    });
    EXPECT_EQ(entered->get_future().wait_for(std::chrono::seconds(WAIT_TIMEOUT_SECONDS)), std::future_status::ready);
    ASSERT_TRUE(IsFutureReady(subscribeFuture));
    EXPECT_EQ(subscribeFuture.get(), INTERNAL_EXCEPTION);
    EXPECT_FALSE(service->state_->cacheSlot_.has_value());
    EXPECT_FALSE(service->state_->desiredActive_);
    auto tornDown = std::make_shared<std::promise<void>>();
    std::future<void> tornDownFuture = tornDown->get_future();
    DataFabricAddressTest::SetUnsubscribeNavigationManagerHook([tornDown]() { tornDown->set_value(); });
    release->set_value();
    EXPECT_EQ(tornDownFuture.wait_for(std::chrono::seconds(WAIT_TIMEOUT_SECONDS)), std::future_status::ready);
    EXPECT_TRUE(WaitUntil([&service]() { return !service->state_->committedSlot_.has_value(); }));
    EXPECT_EQ(DataFabricAddressTest::GetLastUnsubscribeGeneration(), TEST_FIRST_GENERATION);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest018
 * @tc.desc: Test an unsubscribe timeout restores the committed owner and compensates late teardown.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest018, TestSize.Level0)
{
    auto service = MakeService();
    service->state_->operationTimeoutMs_ = TEST_TIMEOUT_MS;
    DataFabricAddressParams params = MakeParams();
    ASSERT_EQ(service->Subscribe(params, MakeCallback()), RUN_OK);
    auto pool = MakeTestPool();
    auto entered = std::make_shared<std::promise<void>>();
    auto release = std::make_shared<std::promise<void>>();
    std::shared_future<void> releaseFuture = release->get_future().share();
    DataFabricAddressTest::SetUnsubscribeNavigationManagerHook([entered, releaseFuture]() {
        entered->set_value();
        releaseFuture.wait();
    });
    std::future<int32_t> unsubscribeFuture = RunOnPool(pool, [service, params]() {
        return service->Unsubscribe(params);
    });
    EXPECT_EQ(entered->get_future().wait_for(std::chrono::seconds(WAIT_TIMEOUT_SECONDS)), std::future_status::ready);
    ASSERT_TRUE(IsFutureReady(unsubscribeFuture));
    EXPECT_EQ(unsubscribeFuture.get(), INTERNAL_EXCEPTION);
    ASSERT_TRUE(service->state_->cacheSlot_.has_value());
    EXPECT_TRUE(service->state_->desiredActive_);
    EXPECT_EQ(service->state_->cacheSlot_->generation, TEST_FIRST_GENERATION);
    auto compensated = std::make_shared<std::promise<void>>();
    std::future<void> compensatedFuture = compensated->get_future();
    DataFabricAddressTest::SetSubscribeNavigationManagerHook([compensated]() {
        if (DataFabricAddressTest::GetSubscribeActionCount() == 2) {
            compensated->set_value();
        }
    });
    release->set_value();
    EXPECT_EQ(compensatedFuture.wait_for(std::chrono::seconds(WAIT_TIMEOUT_SECONDS)), std::future_status::ready);
    EXPECT_TRUE(WaitUntil([&service]() { return service->state_->committedSlot_.has_value(); }));
    EXPECT_EQ(service->state_->committedSlot_->generation, TEST_FIRST_GENERATION);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest019
 * @tc.desc: Test a pending subscribe is superseded by a same caller callback takeover.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest019, TestSize.Level0)
{
    auto service = MakeService();
    auto pool = MakeTestPool();
    auto entered = std::make_shared<std::promise<void>>();
    auto release = std::make_shared<std::promise<void>>();
    auto blockOnce = std::make_shared<std::atomic<bool>>(true);
    std::shared_future<void> releaseFuture = release->get_future().share();
    DataFabricAddressTest::SetSubscribeNavigationManagerHook([entered, releaseFuture, blockOnce]() {
        if (blockOnce->exchange(false)) {
            entered->set_value();
            releaseFuture.wait();
        }
    });
    auto firstCallback = MakeCallback();
    auto secondCallback = MakeCallback();
    DataFabricAddressParams params = MakeParams();
    std::future<int32_t> firstFuture = RunOnPool(pool, [service, params, firstCallback]() {
        return service->Subscribe(params, firstCallback);
    });
    EXPECT_EQ(entered->get_future().wait_for(std::chrono::seconds(WAIT_TIMEOUT_SECONDS)), std::future_status::ready);
    std::future<int32_t> secondFuture = RunOnPool(pool, [service, params, secondCallback]() {
        return service->Subscribe(params, secondCallback);
    });
    ASSERT_TRUE(IsFutureReady(firstFuture));
    EXPECT_EQ(firstFuture.get(), INTERNAL_EXCEPTION);
    release->set_value();
    ASSERT_TRUE(IsFutureReady(secondFuture));
    EXPECT_EQ(secondFuture.get(), RUN_OK);
    EXPECT_EQ(DataFabricAddressTest::GetLastSubscribeGeneration(), TEST_SECOND_GENERATION);
    ASSERT_TRUE(service->state_->committedSlot_.has_value());
    EXPECT_EQ(service->state_->committedSlot_->generation, TEST_SECOND_GENERATION);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest020
 * @tc.desc: Test a pending unsubscribe is superseded by a new subscribe and returns ok.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest020, TestSize.Level0)
{
    auto service = MakeService();
    auto pool = MakeTestPool();
    DataFabricAddressParams params = MakeParams();
    auto firstCallback = MakeCallback();
    ASSERT_EQ(service->Subscribe(params, firstCallback), RUN_OK);
    auto entered = std::make_shared<std::promise<void>>();
    auto release = std::make_shared<std::promise<void>>();
    std::shared_future<void> releaseFuture = release->get_future().share();
    DataFabricAddressTest::SetUnsubscribeNavigationManagerHook([entered, releaseFuture]() {
        entered->set_value();
        releaseFuture.wait();
    });
    std::future<int32_t> unsubscribeFuture = RunOnPool(pool, [service, params]() {
        return service->Unsubscribe(params);
    });
    EXPECT_EQ(entered->get_future().wait_for(std::chrono::seconds(WAIT_TIMEOUT_SECONDS)), std::future_status::ready);
    auto secondCallback = MakeCallback();
    std::future<int32_t> subscribeFuture = RunOnPool(pool, [service, params, secondCallback]() {
        return service->Subscribe(params, secondCallback);
    });
    ASSERT_TRUE(IsFutureReady(unsubscribeFuture));
    EXPECT_EQ(unsubscribeFuture.get(), RUN_OK);
    release->set_value();
    ASSERT_TRUE(IsFutureReady(subscribeFuture));
    EXPECT_EQ(subscribeFuture.get(), RUN_OK);
    EXPECT_EQ(DataFabricAddressTest::GetLastUnsubscribeGeneration(), TEST_FIRST_GENERATION);
    EXPECT_EQ(DataFabricAddressTest::GetLastSubscribeGeneration(), TEST_SECOND_GENERATION);
    ASSERT_TRUE(service->state_->committedSlot_.has_value());
    EXPECT_EQ(service->state_->committedSlot_->generation, TEST_SECOND_GENERATION);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest021
 * @tc.desc: Test a current owner death notice schedules a generation fenced teardown.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest021, TestSize.Level0)
{
    auto service = MakeService();
    auto callback = MakeCallback();
    ASSERT_EQ(service->Subscribe(MakeParams(), callback), RUN_OK);
    auto tornDown = std::make_shared<std::promise<void>>();
    std::future<void> tornDownFuture = tornDown->get_future();
    DataFabricAddressTest::SetUnsubscribeNavigationManagerHook([tornDown]() { tornDown->set_value(); });
    callback->GetTestRemote()->SimulateDeath();
    EXPECT_EQ(tornDownFuture.wait_for(std::chrono::seconds(WAIT_TIMEOUT_SECONDS)), std::future_status::ready);
    EXPECT_EQ(DataFabricAddressTest::GetLastUnsubscribeGeneration(), TEST_FIRST_GENERATION);
    EXPECT_FALSE(service->state_->cacheSlot_.has_value());
    EXPECT_FALSE(service->state_->desiredActive_);
    EXPECT_TRUE(WaitUntil([&service]() { return !service->state_->committedSlot_.has_value(); }));
    EXPECT_EQ(DataFabricAddressTest::GetUnsubscribeManagerCallCount(), 1);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest022
 * @tc.desc: Test locator removal reports the manager's active or pending desired subscription.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest022, TestSize.Level0)
{
    InitFactory();
    DataFabricAddressTest::SetLocatorHadSubscription(true);
    auto &staticActs = DataFabricAddressServiceImpl::factory_.staticActs_;
    EXPECT_EQ(staticActs->OnSystemAbilityRemoved(TEST_LOCATION_LOCATOR_SA_ID, ""), RUN_OK);
    EXPECT_EQ(DataFabricAddressTest::GetLocatorRemovedCount(), 1);
    EXPECT_FALSE(DataFabricAddressServiceImpl::factory_.IsInited());
    DataFabricAddressTest::SetLocatorHadSubscription(false);
    EXPECT_EQ(staticActs->OnSystemAbilityRemoved(TEST_LOCATION_LOCATOR_SA_ID, ""), RUN_OK);
    EXPECT_EQ(DataFabricAddressTest::GetLocatorRemovedCount(), 2);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest023
 * @tc.desc: Test a delayed death teardown is fenced when a replacement subscription is installed.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest023, TestSize.Level0)
{
    auto service = MakeService();
    auto pool = MakeTestPool();
    DataFabricAddressParams params = MakeParams();
    auto firstCallback = MakeCallback();
    ASSERT_EQ(service->Subscribe(params, firstCallback), RUN_OK);
    auto entered = std::make_shared<std::promise<void>>();
    auto release = std::make_shared<std::promise<void>>();
    std::shared_future<void> releaseFuture = release->get_future().share();
    DataFabricAddressTest::SetUnsubscribeNavigationManagerHook([entered, releaseFuture]() {
        entered->set_value();
        releaseFuture.wait();
    });
    firstCallback->GetTestRemote()->SimulateDeath();
    EXPECT_EQ(entered->get_future().wait_for(std::chrono::seconds(WAIT_TIMEOUT_SECONDS)), std::future_status::ready);
    auto secondCallback = MakeCallback();
    std::future<int32_t> subscribeFuture = RunOnPool(pool, [service, params, secondCallback]() {
        return service->Subscribe(params, secondCallback);
    });
    ASSERT_TRUE(WaitUntil([&service]() {
        return service->state_->cacheSlot_.has_value() && service->state_->desiredActive_;
    }));
    release->set_value();
    ASSERT_TRUE(IsFutureReady(subscribeFuture));
    EXPECT_EQ(subscribeFuture.get(), RUN_OK);
    EXPECT_EQ(DataFabricAddressTest::GetLastUnsubscribeGeneration(), TEST_FIRST_GENERATION);
    EXPECT_EQ(DataFabricAddressTest::GetLastSubscribeGeneration(), TEST_SECOND_GENERATION);
    ASSERT_TRUE(service->state_->committedSlot_.has_value());
    EXPECT_EQ(service->state_->committedSlot_->generation, TEST_SECOND_GENERATION);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest024
 * @tc.desc: Test geofence ability callbacks report the subscription and do not change the locator init state.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest024, TestSize.Level0)
{
    InitFactory();
    auto &factory = DataFabricAddressServiceImpl::factory_;
    EXPECT_EQ(factory.staticActs_->OnSystemAbilityAdded(MSDP_GEOFENCE_SERVICE_ID, ""), RUN_OK);
    EXPECT_TRUE(factory.IsInited());
    DataFabricAddressTest::SetLocatorHadSubscription(false);
    EXPECT_EQ(factory.staticActs_->OnSystemAbilityRemoved(MSDP_GEOFENCE_SERVICE_ID, ""), RUN_OK);
    EXPECT_TRUE(factory.IsInited());
    EXPECT_EQ(DataFabricAddressTest::GetLocatorRemovedCount(), 0);
    DataFabricAddressTest::SetLocatorHadSubscription(true);
    EXPECT_EQ(factory.staticActs_->OnSystemAbilityRemoved(MSDP_GEOFENCE_SERVICE_ID, ""), RUN_OK);
    EXPECT_TRUE(factory.IsInited());
}

/**
 * @tc.name: DataFabricAddressServiceImplTest025
 * @tc.desc: Test generation allocation skips zero after the counter wraps around.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest025, TestSize.Level0)
{
    auto service = MakeService();
    service->state_->nextGeneration_ = UINT64_MAX;
    DataFabricAddressParams params = MakeParams();
    ASSERT_EQ(service->Subscribe(params, MakeCallback()), RUN_OK);
    EXPECT_EQ(DataFabricAddressTest::GetLastSubscribeGeneration(), UINT64_MAX);
    ASSERT_EQ(service->Unsubscribe(params), RUN_OK);
    ASSERT_EQ(service->Subscribe(params, MakeCallback()), RUN_OK);
    EXPECT_EQ(DataFabricAddressTest::GetLastSubscribeGeneration(), TEST_FIRST_GENERATION);
    EXPECT_EQ(service->state_->cacheSlot_->generation, TEST_FIRST_GENERATION);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest026
 * @tc.desc: Test a failed death teardown stays pending and is retried until the dependencies are released.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest026, TestSize.Level0)
{
    auto service = MakeService();
    service->state_->teardownRetryDelayMs_ = TEST_TIMEOUT_MS;
    auto callback = MakeCallback();
    ASSERT_EQ(service->Subscribe(MakeParams(), callback), RUN_OK);
    DataFabricAddressTest::SetUnsubscribeNavigationManagerResult(INTERNAL_EXCEPTION);
    DataFabricAddressTest::SetUnsubscribeNavigationManagerHook([]() {
        if (DataFabricAddressTest::GetUnsubscribeManagerCallCount() == 2) {
            DataFabricAddressTest::SetUnsubscribeNavigationManagerResult(RUN_OK);
        }
    });
    callback->GetTestRemote()->SimulateDeath();
    EXPECT_TRUE(WaitUntil([&service]() {
        return DataFabricAddressTest::GetUnsubscribeManagerCallCount() >= 2 &&
            !service->state_->teardownPending_ && !service->state_->committedSlot_.has_value();
    }));
    EXPECT_FALSE(service->state_->desiredActive_);
    EXPECT_EQ(DataFabricAddressTest::GetUnsubscribeManagerCallCount(), 2);
    EXPECT_EQ(DataFabricAddressTest::GetLastUnsubscribeGeneration(), TEST_FIRST_GENERATION);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest027
 * @tc.desc: Test duplicate locator add, unrelated remove and executor bound geofence removal branches.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest027, TestSize.Level0)
{
    InitFactory();
    auto &staticActs = DataFabricAddressServiceImpl::factory_.staticActs_;
    EXPECT_EQ(staticActs->OnSystemAbilityAdded(TEST_LOCATION_LOCATOR_SA_ID, ""), RUN_OK);
    EXPECT_TRUE(DataFabricAddressServiceImpl::factory_.IsInited());
    EXPECT_EQ(staticActs->OnSystemAbilityRemoved(TEST_UNRELATED_SA_ID, ""), RUN_OK);
    EXPECT_TRUE(DataFabricAddressServiceImpl::factory_.IsInited());
    DataFabricAddressServiceImpl service;
    auto executors = std::make_shared<ExecutorPool>(TEST_SINGLE_POOL_MAX_THREADS, TEST_POOL_NO_MIN_THREADS);
    DistributedData::FeatureSystem::Feature::BindInfo bindInfo;
    bindInfo.executors = executors;
    EXPECT_EQ(service.OnBind(bindInfo), RUN_OK);
    DataFabricAddressTest::SetLocatorHadSubscription(true);
    EXPECT_EQ(staticActs->OnSystemAbilityRemoved(MSDP_GEOFENCE_SERVICE_ID, ""), RUN_OK);
    EXPECT_TRUE(DataFabricAddressServiceImpl::factory_.IsInited());
    DistributedData::FeatureSystem::Feature::BindInfo emptyBindInfo;
    EXPECT_EQ(service.OnBind(emptyBindInfo), RUN_OK);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest028
 * @tc.desc: Test validation failure branches on the service entry and reference point conversion.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest028, TestSize.Level0)
{
    auto service = MakeService();
    DataFabricAddressTest::SetGetDistanceResult(true, TEST_SHORT_DISTANCE);
    EXPECT_EQ(service->Subscribe(MakeParams(), MakeCallback()), ABNORMAL_OPERATION_EXCEPTION);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 0);
    DataFabricAddressTest::SetGetDistanceResult(true, TEST_COMMUTE_DISTANCE);
    NativePreferences::LocationPoint home;
    NativePreferences::LocationPoint company;
    DataFabricAddressParams params = MakeParams();
    params.locationInfo.points[1].coordinateSystemType = CoordinateSystemType::GCJ02;
    DataFabricAddressTest::SetGcj02ToWgs84Result(false);
    EXPECT_EQ(service->ValidateParams(params, home, company), INTERNAL_EXCEPTION);
    DataFabricAddressTest::SetGcj02ToWgs84Result(true);
    EXPECT_EQ(service->ValidateParams(params, home, company), RUN_OK);
    DataFabricAddressParams missingHome = MakeParams();
    missingHome.locationInfo.points[0].labelType = LabelType::COMPANY;
    EXPECT_EQ(service->ValidateParams(missingHome, home, company), PARAMETER_EXCEPTION);
    ReferenceLocationInfo emptyPoints;
    EXPECT_EQ(service->ValidateReferencePoints(emptyPoints), RUN_OK);
    ReferenceLocationInfo unknownLabel;
    unknownLabel.points.resize(1);
    unknownLabel.points[0].labelType = static_cast<LabelType>(UNKNOWN_LABEL_TYPE);
    EXPECT_EQ(service->ValidateReferencePoints(unknownLabel), PARAMETER_EXCEPTION);
    EXPECT_EQ(service->ObtainWgs84ReferencePoints(unknownLabel, home, company), PARAMETER_EXCEPTION);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest033
 * @tc.desc: Test repeated subscribe pending wait, timeout and incomplete committed reactivation branches.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest033, TestSize.Level0)
{
    auto service = MakeService();
    auto pool = MakeTestPool();
    auto entered = std::make_shared<std::promise<void>>();
    auto release = std::make_shared<std::promise<void>>();
    auto blockOnce = std::make_shared<std::atomic<bool>>(true);
    std::shared_future<void> releaseFuture = release->get_future().share();
    DataFabricAddressTest::SetSubscribeNavigationManagerHook([entered, releaseFuture, blockOnce]() {
        if (blockOnce->exchange(false)) {
            entered->set_value();
            releaseFuture.wait();
        }
    });
    auto callback = MakeCallback();
    DataFabricAddressParams params = MakeParams();
    std::future<int32_t> firstFuture = RunOnPool(pool, [service, params, callback]() {
        return service->Subscribe(params, callback);
    });
    EXPECT_EQ(entered->get_future().wait_for(std::chrono::seconds(WAIT_TIMEOUT_SECONDS)), std::future_status::ready);
    std::future<int32_t> secondFuture = RunOnPool(pool, [service, params, callback]() {
        return service->Subscribe(params, callback);
    });
    EXPECT_TRUE(WaitUntil([&service]() { return service->state_->activeWaiters_ >= 2; }));
    release->set_value();
    ASSERT_TRUE(IsFutureReady(firstFuture));
    ASSERT_TRUE(IsFutureReady(secondFuture));
    EXPECT_EQ(firstFuture.get(), RUN_OK);
    EXPECT_EQ(secondFuture.get(), RUN_OK);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 1);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest034
 * @tc.desc: Test update rejected condition branches and point difference branches on both points.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest034, TestSize.Level0)
{
    auto service = MakeService();
    ASSERT_EQ(service->Subscribe(MakeParams(), MakeCallback()), RUN_OK);
    auto state = service->state_;
    DataFabricAddressParams updateParams = MakeCommuteUpdateParams(MakeWgs84HomePoint(), MakeWgs84CompanyPoint());
    NavigationSubscriptionState::Slot originalCommitted = *state->committedSlot_;
    state->committedSlot_.reset();
    EXPECT_EQ(service->Subscribe(updateParams, nullptr), ABNORMAL_OPERATION_EXCEPTION);
    state->committedSlot_ = originalCommitted;
    state->desiredActive_ = false;
    EXPECT_EQ(service->Subscribe(updateParams, nullptr), ABNORMAL_OPERATION_EXCEPTION);
    state->desiredActive_ = true;
    state->committedSlot_->generation = TEST_SECOND_GENERATION;
    EXPECT_EQ(service->Subscribe(updateParams, nullptr), ABNORMAL_OPERATION_EXCEPTION);
    state->committedSlot_ = originalCommitted;
    state->desiredGeneration_ = TEST_SECOND_GENERATION;
    EXPECT_EQ(service->Subscribe(updateParams, nullptr), ABNORMAL_OPERATION_EXCEPTION);
    state->desiredGeneration_ = TEST_FIRST_GENERATION;
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 1);

    NativePreferences::LocationPoint newHome = MakeWgs84HomePoint();
    newHome.longitude += 0.1;
    EXPECT_EQ(service->Subscribe(MakeCommuteUpdateParams(newHome, MakeWgs84CompanyPoint()), nullptr), RUN_OK);
    NativePreferences::LocationPoint newCompany = MakeWgs84CompanyPoint();
    newCompany.latitude += 0.1;
    int32_t before = DataFabricAddressTest::GetSubscribeActionCount();
    EXPECT_EQ(service->Subscribe(MakeCommuteUpdateParams(newHome, newCompany), nullptr), RUN_OK);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), before + 1);
    EXPECT_EQ(DataFabricAddressTest::GetLastSubscribeAction(), static_cast<int32_t>(ActionType::UPDATE));
}

/**
 * @tc.name: DataFabricAddressServiceImplTest042
 * @tc.desc: Test a late failed subscribe is ignored after being superseded and the new owner succeeds.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest042, TestSize.Level0)
{
    auto service = MakeService();
    auto pool = MakeTestPool();
    auto entered = std::make_shared<std::promise<void>>();
    auto release = std::make_shared<std::promise<void>>();
    auto blockOnce = std::make_shared<std::atomic<bool>>(true);
    std::shared_future<void> releaseFuture = release->get_future().share();
    DataFabricAddressTest::SetSubscribeNavigationManagerHook([entered, releaseFuture, blockOnce]() {
        if (DataFabricAddressTest::GetSubscribeActionCount() == 1) {
            DataFabricAddressTest::SetSubscribeNavigationManagerResult(INTERNAL_EXCEPTION);
            if (blockOnce->exchange(false)) {
                entered->set_value();
                releaseFuture.wait();
            }
        } else {
            DataFabricAddressTest::SetSubscribeNavigationManagerResult(RUN_OK);
        }
    });
    auto firstCallback = MakeCallback();
    auto secondCallback = MakeCallback();
    DataFabricAddressParams params = MakeParams();
    std::future<int32_t> firstFuture = RunOnPool(pool, [service, params, firstCallback]() {
        return service->Subscribe(params, firstCallback);
    });
    EXPECT_EQ(entered->get_future().wait_for(std::chrono::seconds(WAIT_TIMEOUT_SECONDS)), std::future_status::ready);
    std::future<int32_t> secondFuture = RunOnPool(pool, [service, params, secondCallback]() {
        return service->Subscribe(params, secondCallback);
    });
    ASSERT_TRUE(IsFutureReady(firstFuture));
    EXPECT_EQ(firstFuture.get(), INTERNAL_EXCEPTION);
    release->set_value();
    ASSERT_TRUE(IsFutureReady(secondFuture));
    EXPECT_EQ(secondFuture.get(), RUN_OK);
    ASSERT_TRUE(service->state_->committedSlot_.has_value());
    EXPECT_EQ(service->state_->committedSlot_->generation, TEST_SECOND_GENERATION);
    EXPECT_TRUE(service->state_->committedSlot_->callback.GetRefPtr() == secondCallback.GetRefPtr());
}

/**
 * @tc.name: DataFabricAddressServiceImplTest050
 * @tc.desc: Test geofence load handles null manager, failed load and successful load branches.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest050, TestSize.Level0)
{
    auto callback = MakeCallback();
    sptr<IRemoteObject> remote = callback->AsObject();
    sptr<SystemAbilityManagerMock> mock = new SystemAbilityManagerMock();
    sptr<ISystemAbilityManager> manager = mock;
    EXPECT_CALL(*mock, LoadSystemAbility(MSDP_GEOFENCE_SERVICE_ID, TEST_GEOFENCE_LOAD_TIMEOUT_MS))
        .WillOnce(Return(sptr<IRemoteObject>(nullptr)))
        .WillOnce(Return(remote));
    SystemAbilityManagerClient::GetInstance().SetSystemAbilityManager(manager);
    EXPECT_FALSE(DataFabricAddressServiceImpl::DataFabricAddressStatic::TryLoadGeofenceService());
    EXPECT_TRUE(DataFabricAddressServiceImpl::DataFabricAddressStatic::TryLoadGeofenceService());
    bool verified = Mock::VerifyAndClearExpectations(mock.GetRefPtr());
    SystemAbilityManagerClient::GetInstance().SetSystemAbilityManager(nullptr);
    EXPECT_FALSE(DataFabricAddressServiceImpl::DataFabricAddressStatic::TryLoadGeofenceService());
    auto current = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    EXPECT_TRUE(verified);
    EXPECT_TRUE(current == nullptr);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest051
 * @tc.desc: Test factory init check returns false when the static acts are not installed.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest051, TestSize.Level0)
{
    InitFactory();
    auto &factory = DataFabricAddressServiceImpl::factory_;
    auto savedActs = factory.staticActs_;
    factory.staticActs_.reset();
    EXPECT_FALSE(factory.IsInited());
    factory.staticActs_ = savedActs;
    EXPECT_TRUE(factory.IsInited());
}

/**
 * @tc.name: DataFabricAddressServiceImplTest052
 * @tc.desc: Test Update synchronizes cache and committed params so P2 resubscribe succeeds and P1 is rejected.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest052, TestSize.Level0)
{
    auto service = MakeService();
    auto callback = MakeCallback();
    DataFabricAddressParams firstParams = MakeParams();
    ASSERT_EQ(service->Subscribe(firstParams, callback), RUN_OK);
    LocationPoint newHome = { 32.0, 121.0 };
    LocationPoint newCompany = { 32.1, 121.1 };
    DataFabricAddressParams updateParams = MakeCommuteUpdateParams(newHome, newCompany);
    EXPECT_EQ(service->Subscribe(updateParams, nullptr), RUN_OK);
    ASSERT_TRUE(service->state_->cacheSlot_.has_value());
    ASSERT_TRUE(service->state_->committedSlot_.has_value());
    EXPECT_EQ(service->state_->cacheSlot_->params.locationInfo.actionType, ActionType::SUBSCRIPTION);
    EXPECT_DOUBLE_EQ(service->state_->cacheSlot_->params.locationInfo.points[0].locationPoint.latitude,
        newHome.latitude);
    EXPECT_DOUBLE_EQ(service->state_->committedSlot_->params.locationInfo.points[1].locationPoint.longitude,
        newCompany.longitude);
    DataFabricAddressParams secondParams = MakeCommuteSubscriptionParams(newHome, newCompany);
    EXPECT_EQ(service->Subscribe(secondParams, callback), RUN_OK);
    EXPECT_EQ(service->Subscribe(firstParams, callback), SUBSCRIBE_EXCEPTION);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest053
 * @tc.desc: Test Update failure restores params and old-param Unsubscribe still works after Update success.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest053, TestSize.Level0)
{
    auto service = MakeService();
    auto callback = MakeCallback();
    DataFabricAddressParams firstParams = MakeParams();
    ASSERT_EQ(service->Subscribe(firstParams, callback), RUN_OK);
    LocationPoint newHome = { 32.0, 121.0 };
    LocationPoint newCompany = { 32.1, 121.1 };
    DataFabricAddressParams updateParams = MakeCommuteUpdateParams(newHome, newCompany);
    DataFabricAddressTest::SetSubscribeNavigationManagerResult(INTERNAL_EXCEPTION);
    EXPECT_EQ(service->Subscribe(updateParams, nullptr), INTERNAL_EXCEPTION);
    ASSERT_TRUE(service->state_->cacheSlot_.has_value());
    EXPECT_DOUBLE_EQ(service->state_->cacheSlot_->params.locationInfo.points[0].locationPoint.latitude,
        MakeWgs84HomePoint().latitude);
    DataFabricAddressParams secondParams = MakeCommuteSubscriptionParams(newHome, newCompany);
    EXPECT_EQ(service->Subscribe(secondParams, callback), SUBSCRIBE_EXCEPTION);
    DataFabricAddressTest::SetSubscribeNavigationManagerResult(RUN_OK);
    EXPECT_EQ(service->Subscribe(updateParams, nullptr), RUN_OK);
    EXPECT_EQ(service->Subscribe(secondParams, callback), RUN_OK);
    EXPECT_EQ(service->Unsubscribe(firstParams), RUN_OK);
    EXPECT_FALSE(service->state_->cacheSlot_.has_value());
}

/**
 * @tc.name: DataFabricAddressServiceImplTest054
 * @tc.desc: Test geofence load retries on failure and stops after the load succeeds.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest054, TestSize.Level0)
{
    auto service = MakeService();
    ASSERT_TRUE(service != nullptr);
    auto callback = MakeCallback();
    sptr<IRemoteObject> remote = callback->AsObject();
    sptr<SystemAbilityManagerMock> mock = new SystemAbilityManagerMock();
    sptr<ISystemAbilityManager> manager = mock;
    std::atomic<int32_t> loadCount { 0 };
    EXPECT_CALL(*mock, LoadSystemAbility(MSDP_GEOFENCE_SERVICE_ID, TEST_GEOFENCE_LOAD_TIMEOUT_MS))
        .Times(3)
        .WillRepeatedly(Invoke([&loadCount, remote](int32_t, int32_t) -> sptr<IRemoteObject> {
            int32_t count = ++loadCount;
            return count < 3 ? sptr<IRemoteObject>(nullptr) : remote;
        }));
    SystemAbilityManagerClient::GetInstance().SetSystemAbilityManager(manager);
    DataFabricAddressTest::SetLocatorHadSubscription(true);
    auto &staticActs = DataFabricAddressServiceImpl::factory_.staticActs_;
    EXPECT_EQ(staticActs->OnSystemAbilityRemoved(MSDP_GEOFENCE_SERVICE_ID, ""), RUN_OK);
    EXPECT_TRUE(WaitUntil([&loadCount]() { return loadCount.load() >= 3; }));
    std::this_thread::sleep_for(std::chrono::milliseconds(TEST_TASK_SETTLE_MS));
    EXPECT_EQ(loadCount.load(), 3);
    EXPECT_EQ(staticActs->OnSystemAbilityAdded(MSDP_GEOFENCE_SERVICE_ID, ""), RUN_OK);
    bool verified = Mock::VerifyAndClearExpectations(mock.GetRefPtr());
    SystemAbilityManagerClient::GetInstance().SetSystemAbilityManager(nullptr);
    EXPECT_TRUE(verified);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest055
 * @tc.desc: Test geofence load retries stop after reaching the maximum attempt count.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest055, TestSize.Level0)
{
    auto service = MakeService();
    ASSERT_TRUE(service != nullptr);
    sptr<SystemAbilityManagerMock> mock = new SystemAbilityManagerMock();
    sptr<ISystemAbilityManager> manager = mock;
    std::atomic<int32_t> loadCount { 0 };
    EXPECT_CALL(*mock, LoadSystemAbility(MSDP_GEOFENCE_SERVICE_ID, TEST_GEOFENCE_LOAD_TIMEOUT_MS))
        .Times(3)
        .WillRepeatedly(Invoke([&loadCount](int32_t, int32_t) -> sptr<IRemoteObject> {
            ++loadCount;
            return sptr<IRemoteObject>(nullptr);
        }));
    SystemAbilityManagerClient::GetInstance().SetSystemAbilityManager(manager);
    DataFabricAddressTest::SetLocatorHadSubscription(true);
    auto &staticActs = DataFabricAddressServiceImpl::factory_.staticActs_;
    EXPECT_EQ(staticActs->OnSystemAbilityRemoved(MSDP_GEOFENCE_SERVICE_ID, ""), RUN_OK);
    EXPECT_TRUE(WaitUntil([&loadCount]() { return loadCount.load() >= 3; }));
    std::this_thread::sleep_for(std::chrono::milliseconds(TEST_TASK_SETTLE_MS));
    EXPECT_EQ(loadCount.load(), 3);
    EXPECT_EQ(staticActs->OnSystemAbilityAdded(MSDP_GEOFENCE_SERVICE_ID, ""), RUN_OK);
    bool verified = Mock::VerifyAndClearExpectations(mock.GetRefPtr());
    SystemAbilityManagerClient::GetInstance().SetSystemAbilityManager(nullptr);
    EXPECT_TRUE(verified);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest056
 * @tc.desc: Test a stale token skips a queued geofence load attempt before loading.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest056, TestSize.Level0)
{
    auto service = MakeService();
    auto singlePool = std::make_shared<TestPool>(TEST_SINGLE_POOL_MAX_THREADS, TEST_POOL_MIN_THREADS);
    DistributedData::FeatureSystem::Feature::BindInfo bindInfo;
    bindInfo.executors = singlePool;
    ASSERT_EQ(service->OnBind(bindInfo), RUN_OK);
    auto entered = std::make_shared<std::promise<void>>();
    std::future<void> enteredFuture = entered->get_future();
    auto release = std::make_shared<std::promise<void>>();
    std::shared_future<void> releaseFuture = release->get_future().share();
    singlePool->Execute([entered, releaseFuture]() {
        entered->set_value();
        releaseFuture.wait();
    });
    ASSERT_EQ(enteredFuture.wait_for(std::chrono::seconds(WAIT_TIMEOUT_SECONDS)), std::future_status::ready);
    sptr<SystemAbilityManagerMock> mock = new SystemAbilityManagerMock();
    sptr<ISystemAbilityManager> manager = mock;
    EXPECT_CALL(*mock, LoadSystemAbility(MSDP_GEOFENCE_SERVICE_ID, TEST_GEOFENCE_LOAD_TIMEOUT_MS)).Times(0);
    SystemAbilityManagerClient::GetInstance().SetSystemAbilityManager(manager);
    DataFabricAddressTest::SetLocatorHadSubscription(true);
    auto &staticActs = DataFabricAddressServiceImpl::factory_.staticActs_;
    ASSERT_EQ(staticActs->OnSystemAbilityRemoved(MSDP_GEOFENCE_SERVICE_ID, ""), RUN_OK);
    ASSERT_EQ(staticActs->OnSystemAbilityAdded(MSDP_GEOFENCE_SERVICE_ID, ""), RUN_OK);
    auto marker = std::make_shared<std::promise<void>>();
    std::future<void> markerFuture = marker->get_future();
    singlePool->Execute([marker]() { marker->set_value(); });
    release->set_value();
    EXPECT_EQ(markerFuture.wait_for(std::chrono::seconds(WAIT_TIMEOUT_SECONDS)), std::future_status::ready);
    bool verified = Mock::VerifyAndClearExpectations(mock.GetRefPtr());
    SystemAbilityManagerClient::GetInstance().SetSystemAbilityManager(nullptr);
    EXPECT_TRUE(verified);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest057
 * @tc.desc: Test a changed executor skips a queued geofence load attempt before loading.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest057, TestSize.Level0)
{
    auto service = MakeService();
    auto singlePool = std::make_shared<TestPool>(TEST_SINGLE_POOL_MAX_THREADS, TEST_POOL_MIN_THREADS);
    DistributedData::FeatureSystem::Feature::BindInfo bindInfo;
    bindInfo.executors = singlePool;
    ASSERT_EQ(service->OnBind(bindInfo), RUN_OK);
    auto entered = std::make_shared<std::promise<void>>();
    std::future<void> enteredFuture = entered->get_future();
    auto release = std::make_shared<std::promise<void>>();
    std::shared_future<void> releaseFuture = release->get_future().share();
    singlePool->Execute([entered, releaseFuture]() {
        entered->set_value();
        releaseFuture.wait();
    });
    ASSERT_EQ(enteredFuture.wait_for(std::chrono::seconds(WAIT_TIMEOUT_SECONDS)), std::future_status::ready);
    sptr<SystemAbilityManagerMock> mock = new SystemAbilityManagerMock();
    sptr<ISystemAbilityManager> manager = mock;
    EXPECT_CALL(*mock, LoadSystemAbility(MSDP_GEOFENCE_SERVICE_ID, TEST_GEOFENCE_LOAD_TIMEOUT_MS)).Times(0);
    SystemAbilityManagerClient::GetInstance().SetSystemAbilityManager(manager);
    DataFabricAddressTest::SetLocatorHadSubscription(true);
    auto &staticActs = DataFabricAddressServiceImpl::factory_.staticActs_;
    ASSERT_EQ(staticActs->OnSystemAbilityRemoved(MSDP_GEOFENCE_SERVICE_ID, ""), RUN_OK);
    DistributedData::FeatureSystem::Feature::BindInfo emptyBindInfo;
    ASSERT_EQ(service->OnBind(emptyBindInfo), RUN_OK);
    auto marker = std::make_shared<std::promise<void>>();
    std::future<void> markerFuture = marker->get_future();
    singlePool->Execute([marker]() { marker->set_value(); });
    release->set_value();
    EXPECT_EQ(markerFuture.wait_for(std::chrono::seconds(WAIT_TIMEOUT_SECONDS)), std::future_status::ready);
    bool verified = Mock::VerifyAndClearExpectations(mock.GetRefPtr());
    SystemAbilityManagerClient::GetInstance().SetSystemAbilityManager(nullptr);
    EXPECT_TRUE(verified);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest058
 * @tc.desc: Test a token change during a blocked load prevents scheduling a retry after the load fails.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressServiceImplTest, DataFabricAddressServiceImplTest058, TestSize.Level0)
{
    auto service = MakeService();
    auto singlePool = std::make_shared<TestPool>(TEST_SINGLE_POOL_MAX_THREADS, TEST_POOL_MIN_THREADS);
    DistributedData::FeatureSystem::Feature::BindInfo bindInfo;
    bindInfo.executors = singlePool;
    ASSERT_EQ(service->OnBind(bindInfo), RUN_OK);
    auto entered = std::make_shared<std::promise<void>>();
    std::future<void> enteredFuture = entered->get_future();
    auto release = std::make_shared<std::promise<void>>();
    std::shared_future<void> releaseFuture = release->get_future().share();
    std::atomic<int32_t> loadCount { 0 };
    sptr<SystemAbilityManagerMock> mock = new SystemAbilityManagerMock();
    sptr<ISystemAbilityManager> manager = mock;
    EXPECT_CALL(*mock, LoadSystemAbility(MSDP_GEOFENCE_SERVICE_ID, TEST_GEOFENCE_LOAD_TIMEOUT_MS))
        .Times(1)
        .WillOnce(Invoke([entered, releaseFuture, &loadCount](int32_t, int32_t) -> sptr<IRemoteObject> {
            ++loadCount;
            entered->set_value();
            releaseFuture.wait();
            return sptr<IRemoteObject>(nullptr);
        }));
    SystemAbilityManagerClient::GetInstance().SetSystemAbilityManager(manager);
    DataFabricAddressTest::SetLocatorHadSubscription(true);
    auto &staticActs = DataFabricAddressServiceImpl::factory_.staticActs_;
    ASSERT_EQ(staticActs->OnSystemAbilityRemoved(MSDP_GEOFENCE_SERVICE_ID, ""), RUN_OK);
    ASSERT_EQ(enteredFuture.wait_for(std::chrono::seconds(WAIT_TIMEOUT_SECONDS)), std::future_status::ready);
    ASSERT_EQ(staticActs->OnSystemAbilityAdded(MSDP_GEOFENCE_SERVICE_ID, ""), RUN_OK);
    auto marker = std::make_shared<std::promise<void>>();
    std::future<void> markerFuture = marker->get_future();
    singlePool->Execute([marker]() { marker->set_value(); });
    release->set_value();
    EXPECT_EQ(markerFuture.wait_for(std::chrono::seconds(WAIT_TIMEOUT_SECONDS)), std::future_status::ready);
    std::this_thread::sleep_for(std::chrono::milliseconds(TEST_RETRY_GUARD_MS));
    EXPECT_EQ(loadCount.load(), 1);
    bool verified = Mock::VerifyAndClearExpectations(mock.GetRefPtr());
    SystemAbilityManagerClient::GetInstance().SetSystemAbilityManager(nullptr);
    EXPECT_TRUE(verified);
}
