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

#ifndef DATA_FABRIC_ADDRESS_SERVICE_IMPL_TEST_UTILS_H
#define DATA_FABRIC_ADDRESS_SERVICE_IMPL_TEST_UTILS_H

#include <atomic>
#include <cstdint>
#include <functional>
#include <thread>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "data_fabric_address_errors.h"
#include "data_fabric_address_service_impl.h"
#include "data_fabric_address_test_utils.h"
#include "fakes/navigation_mock.h"
#include "navigation_common_utils.h"
#include "system_ability_definition.h"

// Shared test helpers for the DataFabricAddressServiceImpl unit tests.

namespace OHOS {
namespace DataFabricAddress {
namespace ServiceImplTest {
constexpr int32_t TEST_LOCATION_LOCATOR_SA_ID = LOCATION_LOCATOR_SA_ID;
constexpr int32_t TEST_UNRELATED_SA_ID = 9000;
extern bool g_failDeathRecipientAllocation;

class NullRemoteCallbackStub : public OHOS::DataFabricAddressTest::TestDataFabricAddressCallbackStub {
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
class RegistrationFailedCallbackStub : public OHOS::DataFabricAddressTest::TestDataFabricAddressCallbackStub {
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
class DeadRemoteCallbackStub : public OHOS::DataFabricAddressTest::TestDataFabricAddressCallbackStub {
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
class RecipientCountingCallbackStub : public OHOS::DataFabricAddressTest::TestDataFabricAddressCallbackStub {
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

class SynchronousObituaryCallbackStub : public OHOS::DataFabricAddressTest::TestDataFabricAddressCallbackStub {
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

class SynchronousRemoveObituaryCallbackStub : public OHOS::DataFabricAddressTest::TestDataFabricAddressCallbackStub {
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

class HookedDeathCallbackStub : public OHOS::DataFabricAddressTest::TestDataFabricAddressCallbackStub {
public:
    sptr<IRemoteObject> AsObject() override
    {
        return remote_;
    }

    sptr<HookedDeathRemote> remote_ = new HookedDeathRemote();
};

// The service AddCallback/RemoveCallback take a generation out-parameter. The existing test cases
// only check the cache side effect, wrap the calls so that the generation stays a local detail.
inline bool TestAddCallback(DataFabricAddressServiceImpl *service,
    const NativePreferences::DataFabricAddressParams &params,
    const sptr<NativePreferences::IDataFabricAddressCallback> &callback)
{
    uint64_t generation = 0;
    return service->AddCallback(params, callback, generation);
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

} // namespace ServiceImplTest
} // namespace DataFabricAddress
} // namespace OHOS

#endif // DATA_FABRIC_ADDRESS_SERVICE_IMPL_TEST_UTILS_H
