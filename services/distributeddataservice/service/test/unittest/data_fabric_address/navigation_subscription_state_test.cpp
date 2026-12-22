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
#include <future>
#include <memory>
#include <new>
#include <thread>

#include <gtest/gtest.h>

#include "data_fabric_address_errors.h"
#include "data_fabric_address_service_impl.h"
#include "data_fabric_address_test_utils.h"
#include "executor_pool.h"
#include "fakes/navigation_mock.h"
#include "navigation_live_view_monitor.h"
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
using DataFabricAddressTest::TestDataFabricAddressCallbackStub;
using TestService = DataFabricAddressServiceImpl;
using TestPool = ExecutorPool;

namespace {
constexpr int32_t TEST_LOCATION_LOCATOR_SA_ID = LOCATION_LOCATOR_SA_ID;
constexpr double TEST_COMMUTE_DISTANCE = 5000.0;
constexpr int32_t TEST_TIMEOUT_MS = 20;
constexpr int32_t TEST_SUBSCRIBE_TIMEOUT_MS = 40;
constexpr int32_t TEST_RETRY_ATTEMPTS = 2;
constexpr int32_t INVALID_BUSINESS_SCENARIO = 1;
constexpr int32_t WAIT_TIMEOUT_SECONDS = 2;
constexpr size_t TEST_POOL_MAX_THREADS = 4;
constexpr size_t TEST_POOL_MIN_THREADS = 1;
constexpr uint64_t TEST_FIRST_GENERATION = 1;
constexpr uint64_t TEST_SECOND_GENERATION = 2;
constexpr uint64_t TEST_THIRD_GENERATION = 3;
constexpr uint64_t TEST_REGISTRATION_GENERATION = 5;
constexpr uint64_t TEST_MISMATCH_GENERATION = 99;
constexpr uint64_t TEST_CHANGED_GENERATION = 4;
constexpr uint64_t TEST_TIMEOUT_GENERATION = 7;
constexpr uint64_t TEST_OTHER_TOKEN = 0xFFFF8888FFFF6666ULL;
bool g_failNothrowAllocation = false;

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

std::shared_ptr<TestPool> MakeTestPool()
{
    return std::make_shared<TestPool>(TEST_POOL_MAX_THREADS, TEST_POOL_MIN_THREADS);
}
} // namespace

// Replace the global nothrow allocation function so the allocation failure branch can be forced.
void *operator new(std::size_t size, const std::nothrow_t &) noexcept
{
    if (g_failNothrowAllocation && size == sizeof(NavigationSubscriptionState::DeathRecipientListener)) {
        return nullptr;
    }
    return ::operator new(size);
}

void operator delete(void *ptr, const std::nothrow_t &) noexcept
{
    ::operator delete(ptr);
}

class NavigationSubscriptionStateTest : public testing::Test {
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
 * @tc.name: DataFabricAddressServiceImplTest029
 * @tc.desc: Test death listener null state and null remote defensive branches.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest029, TestSize.Level0)
{
    auto service = MakeService();
    auto callback = MakeCallback();
    DataFabricAddressParams params = MakeParams();
    ASSERT_EQ(service->Subscribe(params, callback), RUN_OK);
    sptr<IRemoteObject::DeathRecipient> listener = service->state_->cacheSlot_->deathRecipient;
    ASSERT_TRUE(listener != nullptr);
    wptr<IRemoteObject> emptyRemote;
    listener->OnRemoteDied(emptyRemote);
    EXPECT_TRUE(service->state_->cacheSlot_.has_value());
    std::weak_ptr<NavigationSubscriptionState> weakState = service->state_;
    service.reset();
    EXPECT_TRUE(WaitUntil([&weakState]() { return weakState.expired(); }));
    callback->GetTestRemote()->SimulateDeath();
    listener->OnRemoteDied(emptyRemote);
    EXPECT_TRUE(callback->GetTestRemote()->dead);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest030
 * @tc.desc: Test state defensive branches for slots, recipients, retired entries and alive checks.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest030, TestSize.Level0)
{
    auto state = std::make_shared<NavigationSubscriptionState>();
    auto callback = MakeCallback();
    sptr<IRemoteObject> object = callback->AsObject();
    NavigationSubscriptionState::Slot emptySlot;
    state->RetireSlotLocked(emptySlot);
    NavigationSubscriptionState::Slot objectOnly;
    objectOnly.object = object;
    state->RetireSlotLocked(objectOnly);
    EXPECT_TRUE(state->retired_.empty());
    EXPECT_FALSE(state->HasAliveObject(emptySlot));
    NavigationSubscriptionState::Slot aliveSlot;
    aliveSlot.object = object;
    EXPECT_TRUE(state->HasAliveObject(aliveSlot));
    sptr<IRemoteObject::DeathRecipient> nullRecipient;
    EXPECT_FALSE(state->RegisterRecipient(nullptr, nullRecipient));
    EXPECT_FALSE(state->RegisterRecipient(object, nullRecipient));
    state->RemoveRecipient(nullptr, nullRecipient);
    state->RemoveRecipient(object, nullRecipient);
    callback->GetTestRemote()->dead = true;
    EXPECT_FALSE(state->HasAliveObject(aliveSlot));
}

/**
 * @tc.name: DataFabricAddressServiceImplTest031
 * @tc.desc: Test WaitRegistrationLocked predicate branches and registration superseded branches.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest031, TestSize.Level0)
{
    auto state = std::make_shared<NavigationSubscriptionState>();
    {
        std::unique_lock<std::mutex> lock(state->mutex_);
        state->WaitRegistrationLocked(lock);
    }
    state->registrationGeneration_ = TEST_REGISTRATION_GENERATION;
    state->cacheSlot_.reset();
    {
        std::unique_lock<std::mutex> lock(state->mutex_);
        state->WaitRegistrationLocked(lock);
    }
    NavigationSubscriptionState::Slot slot;
    slot.generation = TEST_CHANGED_GENERATION;
    state->cacheSlot_ = slot;
    {
        std::unique_lock<std::mutex> lock(state->mutex_);
        state->WaitRegistrationLocked(lock);
    }
    state->cacheSlot_->generation = TEST_REGISTRATION_GENERATION;
    auto entered = std::make_shared<std::promise<void>>();
    auto done = std::make_shared<std::promise<void>>();
    auto pool = MakeTestPool();
    pool->Execute([state, entered, done]() {
        std::unique_lock<std::mutex> lock(state->mutex_);
        entered->set_value();
        state->WaitRegistrationLocked(lock);
        lock.unlock();
        done->set_value();
    });
    EXPECT_EQ(entered->get_future().wait_for(std::chrono::seconds(WAIT_TIMEOUT_SECONDS)), std::future_status::ready);
    {
        std::unique_lock<std::mutex> lock(state->mutex_);
        state->registrationGeneration_ = 0;
        state->cond_.notify_all();
    }
    EXPECT_EQ(done->get_future().wait_for(std::chrono::seconds(WAIT_TIMEOUT_SECONDS)), std::future_status::ready);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest044
 * @tc.desc: Test registration finish superseded and registration generation mismatch branches.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest044, TestSize.Level0)
{
    auto callback = MakeCallback();
    sptr<IDataFabricAddressCallback> cb = callback;
    DataFabricAddressParams params = MakeParams();
    NativePreferences::LocationPoint home = MakeWgs84HomePoint();
    NativePreferences::LocationPoint company = MakeWgs84CompanyPoint();
    int32_t supersededStatus = RUN_OK;
    {
        auto finishState = std::make_shared<NavigationSubscriptionState>();
        std::unique_lock<std::mutex> lock(finishState->mutex_);
        auto start = finishState->BeginSubscribeLocked(params, home, company, cb, 0);
        finishState->cacheSlot_.reset();
        supersededStatus = finishState->FinishSubscribeRegistrationLocked(lock, start, true).status;
    }
    EXPECT_EQ(supersededStatus, INTERNAL_EXCEPTION);
    int32_t mismatchStatus = RUN_OK;
    {
        auto finishState = std::make_shared<NavigationSubscriptionState>();
        finishState->executor_.reset();
        std::unique_lock<std::mutex> lock(finishState->mutex_);
        auto start = finishState->BeginSubscribeLocked(params, home, company, cb, 0);
        finishState->registrationGeneration_ = start.generation + 1;
        mismatchStatus = finishState->FinishSubscribeRegistrationLocked(lock, start, false).status;
    }
    EXPECT_EQ(mismatchStatus, INTERNAL_EXCEPTION);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest032
 * @tc.desc: Test registration failure restores a live previous cache and tears down a dead previous owner.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest032, TestSize.Level0)
{
    auto service = MakeService();
    auto firstCallback = MakeCallback();
    DataFabricAddressParams params = MakeParams();
    ASSERT_EQ(service->Subscribe(params, firstCallback), RUN_OK);
    auto failedCallback = MakeCallback();
    failedCallback->GetTestRemote()->addResult = false;
    EXPECT_EQ(service->Subscribe(params, failedCallback), INTERNAL_EXCEPTION);
    ASSERT_TRUE(service->state_->cacheSlot_.has_value());
    EXPECT_TRUE(service->state_->cacheSlot_->callback.GetRefPtr() == firstCallback.GetRefPtr());
    EXPECT_TRUE(service->state_->desiredActive_);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 1);
    EXPECT_EQ(service->Unsubscribe(params), RUN_OK);

    auto deadService = MakeService();
    auto deadCallback = MakeCallback();
    ASSERT_EQ(deadService->Subscribe(params, deadCallback), RUN_OK);
    auto takeoverCallback = MakeCallback();
    takeoverCallback->GetTestRemote()->addResult = false;
    deadCallback->GetTestRemote()->dead = true;
    EXPECT_EQ(deadService->Subscribe(params, takeoverCallback), INTERNAL_EXCEPTION);
    EXPECT_FALSE(deadService->state_->cacheSlot_.has_value());
    EXPECT_FALSE(deadService->state_->desiredActive_);
    EXPECT_TRUE(WaitUntil([&deadService]() {
        return !deadService->state_->committedSlot_.has_value() &&
            !deadService->state_->teardownPending_ && !deadService->state_->workerScheduled_;
    }));
}

/**
 * @tc.name: DataFabricAddressServiceImplTest045
 * @tc.desc: Test repeated subscribe timeout and incomplete committed reactivation branches.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest045, TestSize.Level0)
{
    DataFabricAddressParams params = MakeParams();
    auto timeoutService = MakeService();
    auto timeoutCallback = MakeCallback();
    ASSERT_EQ(timeoutService->Subscribe(params, timeoutCallback), RUN_OK);
    DataFabricAddressTest::SetGeofenceServiceAlive(false);
    timeoutService->state_->subscribeTimeoutMs_ = TEST_TIMEOUT_MS;
    timeoutService->state_->completedEpoch_ = timeoutService->state_->epoch_ - 1;
    NavigationSubscriptionState::WaiterResult timeoutResult;
    {
        std::unique_lock<std::mutex> lock(timeoutService->state_->mutex_);
        timeoutResult = timeoutService->state_->HandleRepeatedSubscribeLocked(
            lock, *timeoutService->state_->cacheSlot_);
    }
    EXPECT_EQ(timeoutResult.status, INTERNAL_EXCEPTION);

    auto reactivateService = MakeService();
    auto reactivateCallback = MakeCallback();
    ASSERT_EQ(reactivateService->Subscribe(params, reactivateCallback), RUN_OK);
    auto state = reactivateService->state_;
    state->desiredActive_ = false;
    state->committedSlot_.reset();
    state->completedEpoch_ = state->epoch_;
    int32_t before = DataFabricAddressTest::GetSubscribeActionCount();
    EXPECT_EQ(reactivateService->Subscribe(params, reactivateCallback), RUN_OK);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), before + 1);
    EXPECT_EQ(DataFabricAddressTest::GetLastSubscribeAction(),
        static_cast<int32_t>(ActionType::SUBSCRIPTION));
    state->desiredActive_ = false;
    state->completedEpoch_ = state->epoch_;
    int32_t stableBefore = DataFabricAddressTest::GetSubscribeActionCount();
    EXPECT_EQ(reactivateService->Subscribe(params, reactivateCallback), RUN_OK);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), stableBefore);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest035
 * @tc.desc: Test cache miss owner unsubscribe conditions and finish unsubscribe without cache entry.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest035, TestSize.Level0)
{
    DataFabricAddressParams params = MakeParams();
    auto activeService = MakeService();
    ASSERT_EQ(activeService->Subscribe(params, MakeCallback()), RUN_OK);
    activeService->state_->cacheSlot_.reset();
    activeService->state_->desiredActive_ = true;
    EXPECT_EQ(activeService->Unsubscribe(params), RUN_OK);
    EXPECT_FALSE(activeService->state_->committedSlot_.has_value());

    auto epochService = MakeService();
    ASSERT_EQ(epochService->Subscribe(params, MakeCallback()), RUN_OK);
    epochService->state_->cacheSlot_.reset();
    epochService->state_->desiredActive_ = false;
    epochService->state_->committedSlot_.reset();
    epochService->state_->teardownPending_ = false;
    epochService->state_->completedEpoch_ = epochService->state_->epoch_ - 1;
    EXPECT_EQ(epochService->Unsubscribe(params), RUN_OK);

    auto pendingService = MakeService();
    ASSERT_EQ(pendingService->Subscribe(params, MakeCallback()), RUN_OK);
    pendingService->state_->cacheSlot_.reset();
    pendingService->state_->desiredActive_ = false;
    pendingService->state_->committedSlot_.reset();
    pendingService->state_->teardownPending_ = true;
    pendingService->state_->teardownGeneration_ = TEST_FIRST_GENERATION;
    pendingService->state_->completedEpoch_ = pendingService->state_->epoch_;
    EXPECT_EQ(pendingService->Unsubscribe(params), RUN_OK);
    EXPECT_FALSE(pendingService->state_->teardownPending_);
    EXPECT_EQ(DataFabricAddressTest::GetLastUnsubscribeGeneration(), TEST_FIRST_GENERATION);

    auto committedService = MakeService();
    ASSERT_EQ(committedService->Subscribe(params, MakeCallback()), RUN_OK);
    committedService->state_->cacheSlot_.reset();
    committedService->state_->desiredActive_ = false;
    EXPECT_EQ(committedService->Unsubscribe(params), RUN_OK);
    EXPECT_FALSE(committedService->state_->committedSlot_.has_value());
}

/**
 * @tc.name: DataFabricAddressServiceImplTest036
 * @tc.desc: Test rollback waiter defensive branches for update and dead previous committed slots.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest036, TestSize.Level0)
{
    auto service = MakeService();
    auto state = service->state_;
    state->executor_.reset();
    state->cacheSlot_ = NavigationSubscriptionState::Slot{};
    state->cacheSlot_->generation = TEST_FIRST_GENERATION;
    state->RollbackWaiterLocked(true, std::nullopt);
    EXPECT_TRUE(state->desiredActive_);
    EXPECT_EQ(state->desiredGeneration_, TEST_FIRST_GENERATION);
    state->cacheSlot_.reset();
    NavigationSubscriptionState::Slot previous;
    previous.generation = TEST_SECOND_GENERATION;
    state->RollbackWaiterLocked(true, std::optional<NavigationSubscriptionState::Slot>(previous));
    EXPECT_FALSE(state->desiredActive_);
    EXPECT_EQ(state->desiredGeneration_, 0u);
    state->desiredActive_ = true;
    auto deadCallback = MakeCallback();
    deadCallback->GetTestRemote()->dead = true;
    previous.generation = TEST_THIRD_GENERATION;
    previous.object = deadCallback->AsObject();
    state->RollbackWaiterLocked(false, std::optional<NavigationSubscriptionState::Slot>(previous));
    EXPECT_FALSE(state->cacheSlot_.has_value());
    EXPECT_FALSE(state->desiredActive_);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest037
 * @tc.desc: Test worker invalid plan, action default and apply result defensive branches.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest037, TestSize.Level0)
{
    auto state = std::make_shared<NavigationSubscriptionState>();
    state->executor_.reset();
    NavigationSubscriptionState::ActionPlan emptyPlan;
    EXPECT_EQ(state->ExecutePlan(emptyPlan), RUN_OK);
    state->desiredActive_ = true;
    state->RunWorker();
    EXPECT_EQ(state->completedResult_, INTERNAL_EXCEPTION);
    EXPECT_EQ(state->completedEpoch_, state->epoch_);
    state->workerScheduled_ = true;
    state->ScheduleWorkerLocked();
    EXPECT_TRUE(state->workerScheduled_);
    state->workerScheduled_ = false;
    state->ScheduleWorkerLocked();
    EXPECT_FALSE(state->workerScheduled_);

    auto applyState = std::make_shared<NavigationSubscriptionState>();
    NavigationSubscriptionState::ActionPlan updatePlan;
    updatePlan.kind = NavigationSubscriptionState::ActionKind::UPDATE;
    updatePlan.generation = TEST_SECOND_GENERATION;
    applyState->ApplyPlanResultLocked(updatePlan, RUN_OK);
    applyState->committedSlot_ = NavigationSubscriptionState::Slot{};
    applyState->committedSlot_->generation = TEST_FIRST_GENERATION;
    applyState->ApplyPlanResultLocked(updatePlan, RUN_OK);
    applyState->teardownPending_ = true;
    applyState->teardownGeneration_ = TEST_THIRD_GENERATION;
    NavigationSubscriptionState::ActionPlan unsubPlan;
    unsubPlan.kind = NavigationSubscriptionState::ActionKind::UNSUBSCRIBE;
    unsubPlan.generation = TEST_SECOND_GENERATION;
    applyState->ApplyPlanResultLocked(unsubPlan, RUN_OK);
    EXPECT_TRUE(applyState->teardownPending_);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest038
 * @tc.desc: Test retired slot duplicate identity and waiter finish counting branches.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest038, TestSize.Level0)
{
    auto service = MakeService();
    DataFabricAddressParams params = MakeParams();
    ASSERT_EQ(service->Subscribe(params, MakeCallback()), RUN_OK);
    auto state = service->state_;
    NavigationSubscriptionState::Slot slot = *state->cacheSlot_;
    auto recipient = slot.deathRecipient;
    auto directState = std::make_shared<NavigationSubscriptionState>();
    directState->RetireSlotLocked(slot);
    directState->RetireSlotLocked(slot);
    EXPECT_EQ(directState->retired_.size(), 1u);
    EXPECT_TRUE(state->IsRecipientLiveLocked(recipient));
    state->cacheSlot_->deathRecipient = nullptr;
    EXPECT_TRUE(state->IsRecipientLiveLocked(recipient));
    state->committedSlot_->deathRecipient = nullptr;
    EXPECT_FALSE(state->IsRecipientLiveLocked(recipient));
    state->committedSlot_.reset();
    EXPECT_FALSE(state->IsRecipientLiveLocked(recipient));
    auto waiterState = std::make_shared<NavigationSubscriptionState>();
    waiterState->activeWaiters_ = 0;
    EXPECT_TRUE(waiterState->FinishWaiterLocked().empty());
    waiterState->activeWaiters_ = 2;
    EXPECT_TRUE(waiterState->FinishWaiterLocked().empty());
    EXPECT_EQ(waiterState->activeWaiters_, 1);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest039
 * @tc.desc: Test stale death notice branches and death handling with active waiters.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest039, TestSize.Level0)
{
    auto service = MakeService();
    auto callback = MakeCallback();
    DataFabricAddressParams params = MakeParams();
    ASSERT_EQ(service->Subscribe(params, callback), RUN_OK);
    auto state = service->state_;
    sptr<IRemoteObject> client = callback->AsObject();
    uint64_t generation = state->cacheSlot_->generation;
    auto otherCallback = MakeCallback();
    state->HandleRemoteDied(otherCallback->AsObject(), generation);
    EXPECT_TRUE(state->cacheSlot_.has_value());
    state->cacheSlot_->object = nullptr;
    state->HandleRemoteDied(client, generation);
    EXPECT_TRUE(state->cacheSlot_.has_value());
    state->cacheSlot_->object = client;
    state->cacheSlot_.reset();
    state->HandleRemoteDied(client, generation);
    EXPECT_FALSE(state->cacheSlot_.has_value());

    auto waiterService = MakeService();
    auto waiterCallback = MakeCallback();
    ASSERT_EQ(waiterService->Subscribe(params, waiterCallback), RUN_OK);
    auto waiterState = waiterService->state_;
    sptr<IRemoteObject> waiterClient = waiterCallback->AsObject();
    uint64_t waiterGeneration = waiterState->cacheSlot_->generation;
    auto done = std::make_shared<std::promise<void>>();
    std::future<void> doneFuture = done->get_future();
    DataFabricAddressTest::SetUnsubscribeNavigationManagerHook([done]() { done->set_value(); });
    waiterState->activeWaiters_ = 1;
    waiterState->HandleRemoteDied(waiterClient, waiterGeneration);
    EXPECT_EQ(doneFuture.wait_for(std::chrono::seconds(WAIT_TIMEOUT_SECONDS)), std::future_status::ready);
    EXPECT_FALSE(waiterState->cacheSlot_.has_value());
    EXPECT_FALSE(waiterState->desiredActive_);
    EXPECT_TRUE(WaitUntil([waiterState]() {
        return !waiterState->committedSlot_.has_value() && !waiterState->workerScheduled_;
    }));
    EXPECT_EQ(waiterState->activeWaiters_, 1);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest040
 * @tc.desc: Test teardown retry scheduling guard branches.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest040, TestSize.Level0)
{
    auto state = std::make_shared<NavigationSubscriptionState>();
    state->ScheduleTeardownRetryLocked();
    EXPECT_FALSE(state->teardownRetryScheduled_);
    state->teardownPending_ = true;
    state->desiredActive_ = true;
    state->ScheduleTeardownRetryLocked();
    EXPECT_FALSE(state->teardownRetryScheduled_);
    state->desiredActive_ = false;
    state->activeWaiters_ = 1;
    state->ScheduleTeardownRetryLocked();
    EXPECT_FALSE(state->teardownRetryScheduled_);
    state->activeWaiters_ = 0;
    state->teardownRetryScheduled_ = true;
    state->ScheduleTeardownRetryLocked();
    EXPECT_TRUE(state->teardownRetryScheduled_);
    state->teardownRetryScheduled_ = false;
    state->executor_.reset();
    state->ScheduleTeardownRetryLocked();
    EXPECT_FALSE(state->teardownRetryScheduled_);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest041
 * @tc.desc: Test teardown retry timer early return and executor missing branches.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest041, TestSize.Level0)
{
    auto state = std::make_shared<NavigationSubscriptionState>();
    state->executor_.reset();
    state->HandleTeardownRetryTimer();
    EXPECT_FALSE(state->teardownRetryScheduled_);
    state->teardownPending_ = true;
    state->desiredActive_ = true;
    state->HandleTeardownRetryTimer();
    EXPECT_EQ(state->epoch_, 0u);
    state->desiredActive_ = false;
    state->activeWaiters_ = 1;
    state->HandleTeardownRetryTimer();
    EXPECT_EQ(state->epoch_, 0u);
    state->activeWaiters_ = 0;
    state->HandleTeardownRetryTimer();
    EXPECT_EQ(state->epoch_, 1u);
    EXPECT_FALSE(state->workerScheduled_);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest043
 * @tc.desc: Test registration rejection when the callback remote dies between registration and commit.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest043, TestSize.Level0)
{
    auto state = std::make_shared<NavigationSubscriptionState>();
    state->executor_.reset();
    auto callback = MakeCallback();
    sptr<IDataFabricAddressCallback> cb = callback;
    DataFabricAddressParams params = MakeParams();
    NativePreferences::LocationPoint home = MakeWgs84HomePoint();
    NativePreferences::LocationPoint company = MakeWgs84CompanyPoint();
    int32_t result = RUN_OK;
    {
        std::unique_lock<std::mutex> lock(state->mutex_);
        auto start = state->BeginSubscribeLocked(params, home, company, cb, 0);
        callback->GetTestRemote()->dead = true;
        result = state->FinishSubscribeRegistrationLocked(lock, start, true).status;
    }
    EXPECT_EQ(result, INTERNAL_EXCEPTION);
    EXPECT_FALSE(state->cacheSlot_.has_value());
    EXPECT_FALSE(state->desiredActive_);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest046
 * @tc.desc: Test an unsubscribe failure during a desired active takeover does not schedule off retry.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest046, TestSize.Level0)
{
    auto state = std::make_shared<NavigationSubscriptionState>();
    auto callback = MakeCallback();
    sptr<IDataFabricAddressCallback> cb = callback;
    NavigationSubscriptionState::Slot desired;
    desired.generation = TEST_SECOND_GENERATION;
    desired.callback = cb;
    desired.object = callback->AsObject();
    NavigationSubscriptionState::Slot committed;
    committed.generation = TEST_FIRST_GENERATION;
    committed.object = callback->AsObject();
    state->cacheSlot_ = desired;
    state->committedSlot_ = committed;
    state->desiredActive_ = true;
    state->desiredGeneration_ = TEST_SECOND_GENERATION;
    state->epoch_ = 1;
    DataFabricAddressTest::SetUnsubscribeNavigationManagerResult(INTERNAL_EXCEPTION);
    state->RunWorker();
    EXPECT_EQ(state->completedResult_, INTERNAL_EXCEPTION);
    EXPECT_TRUE(state->teardownPending_);
    EXPECT_FALSE(state->teardownRetryScheduled_);
    EXPECT_TRUE(state->desiredActive_);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest047
 * @tc.desc: Test repeated subscribe reuses generation after desired or committed generation mismatch.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest047, TestSize.Level0)
{
    auto service = MakeService();
    auto callback = MakeCallback();
    DataFabricAddressParams params = MakeParams();
    ASSERT_EQ(service->Subscribe(params, callback), RUN_OK);
    auto state = service->state_;
    state->desiredGeneration_ = TEST_MISMATCH_GENERATION;
    EXPECT_EQ(service->Subscribe(params, callback), RUN_OK);
    EXPECT_EQ(state->desiredGeneration_, TEST_FIRST_GENERATION);
    state->committedSlot_->generation = TEST_MISMATCH_GENERATION;
    EXPECT_EQ(service->Subscribe(params, callback), RUN_OK);
    ASSERT_TRUE(state->committedSlot_.has_value());
    EXPECT_EQ(state->committedSlot_->generation, TEST_FIRST_GENERATION);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest048
 * @tc.desc: Test subscribe returns internal error when the nothrow death listener allocation fails.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest048, TestSize.Level0)
{
    auto service = MakeService();
    auto callback = MakeCallback();
    g_failNothrowAllocation = true;
    int32_t result = service->Subscribe(MakeParams(), callback);
    g_failNothrowAllocation = false;
    EXPECT_EQ(result, INTERNAL_EXCEPTION);
    EXPECT_FALSE(service->state_->cacheSlot_.has_value());
    EXPECT_FALSE(service->state_->desiredActive_);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), 0);
    EXPECT_EQ(callback->GetTestRemote()->addCount, 0);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest049
 * @tc.desc: Test weak worker and teardown retry tasks ignore an already released state.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest049, TestSize.Level0)
{
    auto released = std::make_shared<NavigationSubscriptionState>();
    std::weak_ptr<NavigationSubscriptionState> expiredState = released;
    released.reset();
    NavigationSubscriptionState::RunWorkerTask(expiredState);
    NavigationSubscriptionState::RunTeardownRetryTask(expiredState);
    EXPECT_TRUE(expiredState.expired());
    auto state = std::make_shared<NavigationSubscriptionState>();
    state->executor_.reset();
    state->completedResult_ = INTERNAL_EXCEPTION;
    state->completedEpoch_ = 99;
    std::weak_ptr<NavigationSubscriptionState> liveState = state;
    NavigationSubscriptionState::RunWorkerTask(liveState);
    EXPECT_EQ(state->completedResult_, RUN_OK);
    EXPECT_EQ(state->completedEpoch_, state->epoch_);
    EXPECT_FALSE(liveState.expired());
}

/**
 * @tc.name: DataFabricAddressServiceImplTest054
 * @tc.desc: Test Subscribe, Update and Unsubscribe fail when waiting for registration exceeds the timeout.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest054, TestSize.Level0)
{
    auto state = std::make_shared<NavigationSubscriptionState>();
    auto callback = MakeCallback();
    sptr<IDataFabricAddressCallback> cb = callback;
    DataFabricAddressParams params = MakeParams();
    DataFabricAddressParams updateParams = MakeCommuteUpdateParams(MakeWgs84HomePoint(), MakeWgs84CompanyPoint());
    state->SetExecutor(MakeTestPool());
    state->operationTimeoutMs_ = TEST_TIMEOUT_MS;
    state->registrationGeneration_ = TEST_TIMEOUT_GENERATION;
    NavigationSubscriptionState::Slot slot;
    slot.generation = TEST_TIMEOUT_GENERATION;
    slot.object = callback->AsObject();
    state->cacheSlot_ = slot;
    EXPECT_EQ(state->Subscribe(params, MakeWgs84HomePoint(), MakeWgs84CompanyPoint(), cb),
        INTERNAL_EXCEPTION);
    EXPECT_EQ(state->Update(updateParams, MakeWgs84HomePoint(), MakeWgs84CompanyPoint()),
        INTERNAL_EXCEPTION);
    EXPECT_EQ(state->Unsubscribe(params), INTERNAL_EXCEPTION);
    EXPECT_EQ(state->registrationGeneration_, TEST_TIMEOUT_GENERATION);
    EXPECT_TRUE(state->cacheSlot_.has_value());
}

/**
 * @tc.name: DataFabricAddressServiceImplTest055
 * @tc.desc: Test ApplyPlanResultLocked ignores a plan whose kind is neither subscribe, unsubscribe nor update.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest055, TestSize.Level0)
{
    auto state = std::make_shared<NavigationSubscriptionState>();
    NavigationSubscriptionState::Slot committed;
    committed.generation = TEST_FIRST_GENERATION;
    committed.homePoint = { 1.0, 2.0 };
    state->committedSlot_ = committed;
    NavigationSubscriptionState::ActionPlan nonePlan;
    state->ApplyPlanResultLocked(nonePlan, RUN_OK);
    ASSERT_TRUE(state->committedSlot_.has_value());
    EXPECT_EQ(state->committedSlot_->generation, TEST_FIRST_GENERATION);
    EXPECT_DOUBLE_EQ(state->committedSlot_->homePoint.latitude, 1.0);
    EXPECT_DOUBLE_EQ(state->committedSlot_->homePoint.longitude, 2.0);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest056
 * @tc.desc: Test WaitRegistrationLocked wakes when the pending cache slot is removed.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest056, TestSize.Level0)
{
    auto state = std::make_shared<NavigationSubscriptionState>();
    state->registrationGeneration_ = TEST_REGISTRATION_GENERATION;
    NavigationSubscriptionState::Slot slot;
    slot.generation = TEST_REGISTRATION_GENERATION;
    state->cacheSlot_ = slot;
    auto entered = std::make_shared<std::promise<void>>();
    auto done = std::make_shared<std::promise<int32_t>>();
    std::future<void> enteredFuture = entered->get_future();
    std::future<int32_t> doneFuture = done->get_future();
    auto pool = MakeTestPool();
    pool->Execute([state, entered, done]() {
        std::unique_lock<std::mutex> lock(state->mutex_);
        entered->set_value();
        int32_t result = state->WaitRegistrationLocked(lock);
        lock.unlock();
        done->set_value(result);
    });
    EXPECT_EQ(enteredFuture.wait_for(std::chrono::seconds(WAIT_TIMEOUT_SECONDS)), std::future_status::ready);
    {
        std::unique_lock<std::mutex> lock(state->mutex_);
        state->cacheSlot_.reset();
        state->cond_.notify_all();
    }
    EXPECT_EQ(doneFuture.wait_for(std::chrono::seconds(WAIT_TIMEOUT_SECONDS)), std::future_status::ready);
    EXPECT_EQ(doneFuture.get(), RUN_OK);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest057
 * @tc.desc: Test WaitRegistrationLocked wakes when the pending cache slot generation changes.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest057, TestSize.Level0)
{
    auto state = std::make_shared<NavigationSubscriptionState>();
    state->registrationGeneration_ = TEST_REGISTRATION_GENERATION;
    NavigationSubscriptionState::Slot slot;
    slot.generation = TEST_REGISTRATION_GENERATION;
    state->cacheSlot_ = slot;
    auto entered = std::make_shared<std::promise<void>>();
    auto done = std::make_shared<std::promise<int32_t>>();
    std::future<void> enteredFuture = entered->get_future();
    std::future<int32_t> doneFuture = done->get_future();
    auto pool = MakeTestPool();
    pool->Execute([state, entered, done]() {
        std::unique_lock<std::mutex> lock(state->mutex_);
        entered->set_value();
        int32_t result = state->WaitRegistrationLocked(lock);
        lock.unlock();
        done->set_value(result);
    });
    EXPECT_EQ(enteredFuture.wait_for(std::chrono::seconds(WAIT_TIMEOUT_SECONDS)), std::future_status::ready);
    {
        std::unique_lock<std::mutex> lock(state->mutex_);
        state->cacheSlot_->generation = TEST_CHANGED_GENERATION;
        state->cond_.notify_all();
    }
    EXPECT_EQ(doneFuture.wait_for(std::chrono::seconds(WAIT_TIMEOUT_SECONDS)), std::future_status::ready);
    EXPECT_EQ(doneFuture.get(), RUN_OK);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest058
 * @tc.desc: Test a successful subscribe clears a superseded pending teardown.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest058, TestSize.Level0)
{
    auto state = std::make_shared<NavigationSubscriptionState>();
    NavigationSubscriptionState::ActionPlan subscribePlan;
    subscribePlan.kind = NavigationSubscriptionState::ActionKind::SUBSCRIBE;
    subscribePlan.generation = TEST_SECOND_GENERATION;
    subscribePlan.slot.generation = TEST_SECOND_GENERATION;
    state->ApplyPlanResultLocked(subscribePlan, RUN_OK);
    ASSERT_TRUE(state->committedSlot_.has_value());
    EXPECT_FALSE(state->teardownPending_);
    EXPECT_EQ(state->committedSlot_->generation, TEST_SECOND_GENERATION);

    state->teardownPending_ = true;
    state->teardownGeneration_ = TEST_FIRST_GENERATION;
    state->teardownRetryAttempts_ = NavigationSubscriptionState::maxTeardownRetryAttempts;
    subscribePlan.slot.generation = TEST_THIRD_GENERATION;
    state->ApplyPlanResultLocked(subscribePlan, RUN_OK);
    ASSERT_TRUE(state->committedSlot_.has_value());
    EXPECT_EQ(state->committedSlot_->generation, TEST_THIRD_GENERATION);
    EXPECT_FALSE(state->teardownPending_);
    EXPECT_EQ(state->teardownGeneration_, 0u);
    EXPECT_EQ(state->teardownRetryAttempts_, 0);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest059
 * @tc.desc: Test teardown retry backoff calculation, cap and max attempt stop branch.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest059, TestSize.Level0)
{
    auto state = std::make_shared<NavigationSubscriptionState>();
    state->teardownRetryDelayMs_ = TEST_TIMEOUT_MS;
    EXPECT_EQ(state->CalcTeardownRetryDelayLocked(), TEST_TIMEOUT_MS);
    state->teardownRetryAttempts_ = 1;
    EXPECT_EQ(state->CalcTeardownRetryDelayLocked(),
        TEST_TIMEOUT_MS * NavigationSubscriptionState::teardownRetryBackoffFactor);
    state->teardownRetryAttempts_ = 2;
    EXPECT_EQ(state->CalcTeardownRetryDelayLocked(),
        TEST_TIMEOUT_MS * NavigationSubscriptionState::teardownRetryBackoffFactor *
        NavigationSubscriptionState::teardownRetryBackoffFactor);
    state->teardownRetryDelayMs_ = NavigationSubscriptionState::maxTeardownRetryDelayMs;
    EXPECT_EQ(state->CalcTeardownRetryDelayLocked(), NavigationSubscriptionState::maxTeardownRetryDelayMs);

    auto maxState = std::make_shared<NavigationSubscriptionState>();
    maxState->executor_ = MakeTestPool();
    maxState->teardownPending_ = true;
    maxState->teardownRetryAttempts_ = NavigationSubscriptionState::maxTeardownRetryAttempts;
    maxState->ScheduleTeardownRetryLocked();
    EXPECT_FALSE(maxState->teardownRetryScheduled_);
    EXPECT_EQ(maxState->teardownRetryAttempts_, NavigationSubscriptionState::maxTeardownRetryAttempts);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest060
 * @tc.desc: Test failed unsubscribe resets retry attempts only for a new pending generation.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest060, TestSize.Level0)
{
    auto state = std::make_shared<NavigationSubscriptionState>();
    NavigationSubscriptionState::ActionPlan unsubscribePlan;
    unsubscribePlan.kind = NavigationSubscriptionState::ActionKind::UNSUBSCRIBE;
    unsubscribePlan.generation = TEST_FIRST_GENERATION;
    state->ApplyPlanResultLocked(unsubscribePlan, INTERNAL_EXCEPTION);
    EXPECT_TRUE(state->teardownPending_);
    EXPECT_EQ(state->teardownGeneration_, TEST_FIRST_GENERATION);
    EXPECT_EQ(state->teardownRetryAttempts_, 0);
    state->teardownRetryAttempts_ = TEST_RETRY_ATTEMPTS;
    state->ApplyPlanResultLocked(unsubscribePlan, INTERNAL_EXCEPTION);
    EXPECT_EQ(state->teardownRetryAttempts_, TEST_RETRY_ATTEMPTS);
    unsubscribePlan.generation = TEST_THIRD_GENERATION;
    state->ApplyPlanResultLocked(unsubscribePlan, INTERNAL_EXCEPTION);
    EXPECT_TRUE(state->teardownPending_);
    EXPECT_EQ(state->teardownGeneration_, TEST_THIRD_GENERATION);
    EXPECT_EQ(state->teardownRetryAttempts_, 0);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest061
 * @tc.desc: Test Subscribe, Update and Unsubscribe fail fast when no executor is bound.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest061, TestSize.Level0)
{
    auto state = std::make_shared<NavigationSubscriptionState>();
    auto callback = MakeCallback();
    DataFabricAddressParams params = MakeParams();
    EXPECT_EQ(state->Subscribe(params, MakeWgs84HomePoint(), MakeWgs84CompanyPoint(), callback),
        INTERNAL_EXCEPTION);
    EXPECT_FALSE(state->cacheSlot_.has_value());
    EXPECT_FALSE(state->workerScheduled_);
    EXPECT_EQ(state->activeWaiters_, 0);

    auto service = MakeService();
    ASSERT_EQ(service->Subscribe(params, MakeCallback()), RUN_OK);
    auto activeState = service->state_;
    activeState->executor_.reset();
    NavigationSubscriptionState::Slot before = *activeState->cacheSlot_;
    DataFabricAddressParams updateParams =
        MakeCommuteUpdateParams(MakeWgs84HomePoint(), MakeWgs84CompanyPoint());
    EXPECT_EQ(activeState->Update(updateParams, MakeWgs84HomePoint(), MakeWgs84CompanyPoint()),
        INTERNAL_EXCEPTION);
    EXPECT_DOUBLE_EQ(activeState->cacheSlot_->homePoint.latitude, before.homePoint.latitude);
    EXPECT_DOUBLE_EQ(activeState->cacheSlot_->companyPoint.longitude, before.companyPoint.longitude);
    EXPECT_EQ(activeState->activeWaiters_, 0);
    EXPECT_EQ(activeState->Unsubscribe(params), INTERNAL_EXCEPTION);
    EXPECT_TRUE(activeState->cacheSlot_.has_value());
    EXPECT_TRUE(activeState->desiredActive_);
    EXPECT_EQ(activeState->activeWaiters_, 0);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest062
 * @tc.desc: Test Unsubscribe rejects mismatched params and ignores coordinates and action type.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest062, TestSize.Level0)
{
    auto service = MakeService();
    DataFabricAddressParams params = MakeParams();
    ASSERT_EQ(service->Subscribe(params, MakeCallback()), RUN_OK);
    auto state = service->state_;
    DataFabricAddressParams wrongScenario = params;
    wrongScenario.scenarioType = static_cast<BusinessScenario>(INVALID_BUSINESS_SCENARIO);
    EXPECT_EQ(state->Unsubscribe(wrongScenario), UNSUBSCRIBE_EXCEPTION);
    DataFabricAddressParams wrongCount = params;
    wrongCount.locationInfo.points.resize(1);
    EXPECT_EQ(state->Unsubscribe(wrongCount), UNSUBSCRIBE_EXCEPTION);
    DataFabricAddressParams wrongLabel = params;
    wrongLabel.locationInfo.points[0].labelType = LabelType::COMPANY;
    EXPECT_EQ(state->Unsubscribe(wrongLabel), UNSUBSCRIBE_EXCEPTION);
    DataFabricAddressParams wrongCoordinate = params;
    wrongCoordinate.locationInfo.points[0].coordinateSystemType = CoordinateSystemType::GCJ02;
    EXPECT_EQ(state->Unsubscribe(wrongCoordinate), UNSUBSCRIBE_EXCEPTION);
    ASSERT_TRUE(state->cacheSlot_.has_value());
    DataFabricAddressParams updateAction = params;
    updateAction.locationInfo.actionType = ActionType::UPDATE;
    EXPECT_EQ(state->Unsubscribe(updateAction), RUN_OK);
    EXPECT_FALSE(state->cacheSlot_.has_value());
}

/**
 * @tc.name: DataFabricAddressServiceImplTest063
 * @tc.desc: Test Unsubscribe with old params succeeds after Update changes coordinates.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest063, TestSize.Level0)
{
    auto service = MakeService();
    DataFabricAddressParams params = MakeParams();
    ASSERT_EQ(service->Subscribe(params, MakeCallback()), RUN_OK);
    DataFabricAddressParams updateParams =
        MakeCommuteUpdateParams(MakeWgs84CompanyPoint(), MakeWgs84HomePoint());
    ASSERT_EQ(service->Subscribe(updateParams, nullptr), RUN_OK);
    EXPECT_EQ(service->state_->Unsubscribe(params), RUN_OK);
    EXPECT_FALSE(service->state_->cacheSlot_.has_value());
}

/**
 * @tc.name: DataFabricAddressServiceImplTest064
 * @tc.desc: Test worker blocked detection branches and timeout log without active plan time.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest064, TestSize.Level0)
{
    auto state = std::make_shared<NavigationSubscriptionState>();
    EXPECT_FALSE(state->IsWorkerBlockedLocked());
    state->workerScheduled_ = true;
    EXPECT_FALSE(state->IsWorkerBlockedLocked());
    state->workerStartTimeMs_ = static_cast<int64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
    EXPECT_FALSE(state->IsWorkerBlockedLocked());
    state->workerBlockedTimeoutMs_ = 0;
    state->workerStartTimeMs_ = 1;
    EXPECT_TRUE(state->IsWorkerBlockedLocked());

    auto timeoutState = std::make_shared<NavigationSubscriptionState>();
    timeoutState->operationTimeoutMs_ = TEST_TIMEOUT_MS;
    timeoutState->workerScheduled_ = true;
    timeoutState->workerStartTimeMs_ = 0;
    {
        std::unique_lock<std::mutex> lock(timeoutState->mutex_);
        timeoutState->epoch_ = TEST_FIRST_GENERATION;
        timeoutState->completedEpoch_ = 0;
        NavigationSubscriptionState::WaiterResult result = timeoutState->WaitAndFinalizeLocked(
            lock, TEST_FIRST_GENERATION, NavigationSubscriptionState::ActionKind::UPDATE, std::nullopt);
        EXPECT_EQ(result.status, INTERNAL_EXCEPTION);
    }
}

/**
 * @tc.name: DataFabricAddressServiceImplTest065
 * @tc.desc: Test Subscribe, Update and Unsubscribe fail fast when the worker is blocked.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest065, TestSize.Level0)
{
    auto service = MakeService();
    auto callback = MakeCallback();
    DataFabricAddressParams params = MakeParams();
    ASSERT_EQ(service->Subscribe(params, callback), RUN_OK);
    auto state = service->state_;
    ASSERT_TRUE(state->cacheSlot_.has_value());
    uint64_t generation = state->cacheSlot_->generation;
    state->workerScheduled_ = true;
    state->workerBlockedTimeoutMs_ = 0;
    state->workerStartTimeMs_ = 1;
    DataFabricAddressParams updateParams =
        MakeCommuteUpdateParams(MakeWgs84CompanyPoint(), MakeWgs84HomePoint());
    EXPECT_EQ(state->Subscribe(params, MakeWgs84HomePoint(), MakeWgs84CompanyPoint(), callback),
        INTERNAL_EXCEPTION);
    EXPECT_EQ(state->Update(updateParams, MakeWgs84HomePoint(), MakeWgs84CompanyPoint()), INTERNAL_EXCEPTION);
    EXPECT_EQ(state->Unsubscribe(params), INTERNAL_EXCEPTION);
    ASSERT_TRUE(state->cacheSlot_.has_value());
    EXPECT_EQ(state->cacheSlot_->generation, generation);
    EXPECT_TRUE(state->desiredActive_);
    EXPECT_EQ(state->activeWaiters_, 0);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest066
 * @tc.desc: Test operation timeout selection for subscribe depends on geofence alive state.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest066, TestSize.Level0)
{
    auto state = std::make_shared<NavigationSubscriptionState>();
    state->operationTimeoutMs_ = TEST_TIMEOUT_MS;
    state->subscribeTimeoutMs_ = TEST_SUBSCRIBE_TIMEOUT_MS;
    auto &monitor = NavigationLiveViewMonitor::GetInstance();
    monitor.SetGeofenceServiceAlive(false);
    EXPECT_EQ(state->GetOperationTimeoutMsLocked(NavigationSubscriptionState::ActionKind::SUBSCRIBE),
        TEST_SUBSCRIBE_TIMEOUT_MS);
    EXPECT_EQ(state->GetOperationTimeoutMsLocked(NavigationSubscriptionState::ActionKind::UPDATE),
        TEST_TIMEOUT_MS);
    EXPECT_EQ(state->GetOperationTimeoutMsLocked(NavigationSubscriptionState::ActionKind::UNSUBSCRIBE),
        TEST_TIMEOUT_MS);
    monitor.SetGeofenceServiceAlive(true);
    EXPECT_EQ(state->GetOperationTimeoutMsLocked(NavigationSubscriptionState::ActionKind::SUBSCRIBE),
        TEST_TIMEOUT_MS);
    monitor.SetGeofenceServiceAlive(false);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest067
 * @tc.desc: Test completed epoch precedence and rollback guard when a newer epoch advances.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest067, TestSize.Level0)
{
    auto state = std::make_shared<NavigationSubscriptionState>();
    {
        std::unique_lock<std::mutex> lock(state->mutex_);
        state->epoch_ = TEST_SECOND_GENERATION;
        state->completedEpoch_ = TEST_FIRST_GENERATION;
        EXPECT_EQ(state->WaitForEpochLocked(lock, TEST_FIRST_GENERATION, TEST_TIMEOUT_MS),
            NavigationSubscriptionState::WaitOutcome::COMPLETED);
    }
    auto supersededState = std::make_shared<NavigationSubscriptionState>();
    {
        std::unique_lock<std::mutex> lock(supersededState->mutex_);
        supersededState->epoch_ = TEST_SECOND_GENERATION;
        supersededState->completedEpoch_ = 0;
        EXPECT_EQ(supersededState->WaitForEpochLocked(lock, TEST_FIRST_GENERATION, TEST_TIMEOUT_MS),
            NavigationSubscriptionState::WaitOutcome::SUPERSEDED);
    }

    auto rollbackState = std::make_shared<NavigationSubscriptionState>();
    rollbackState->epoch_ = TEST_SECOND_GENERATION;
    rollbackState->completedEpoch_ = TEST_FIRST_GENERATION;
    rollbackState->completedResult_ = INTERNAL_EXCEPTION;
    rollbackState->cacheSlot_ = NavigationSubscriptionState::Slot{};
    rollbackState->cacheSlot_->generation = TEST_SECOND_GENERATION;
    rollbackState->desiredActive_ = false;
    NavigationSubscriptionState::Slot previous;
    previous.generation = TEST_FIRST_GENERATION;
    {
        std::unique_lock<std::mutex> lock(rollbackState->mutex_);
        auto result = rollbackState->WaitAndFinalizeLocked(lock, TEST_FIRST_GENERATION,
            NavigationSubscriptionState::ActionKind::SUBSCRIBE,
            std::optional<NavigationSubscriptionState::Slot>(previous));
        EXPECT_EQ(result.status, INTERNAL_EXCEPTION);
    }
    ASSERT_TRUE(rollbackState->cacheSlot_.has_value());
    EXPECT_EQ(rollbackState->cacheSlot_->generation, TEST_SECOND_GENERATION);
    EXPECT_FALSE(rollbackState->desiredActive_);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest068
 * @tc.desc: Test non-owner rejected operations do not reset the teardown retry budget.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest068, TestSize.Level0)
{
    auto state = std::make_shared<NavigationSubscriptionState>();
    state->executor_ = MakeTestPool();
    state->teardownRetryAttempts_ = NavigationSubscriptionState::maxTeardownRetryAttempts;
    auto callback = MakeCallback();
    DataFabricAddressParams params = MakeParams();
    NavigationSubscriptionState::Slot slot;
    slot.generation = TEST_SECOND_GENERATION;
    slot.callerToken = TEST_OTHER_TOKEN;
    slot.params = params;
    slot.callback = callback;
    slot.object = callback->AsObject();
    state->cacheSlot_ = slot;
    state->committedSlot_ = slot;
    state->desiredActive_ = true;
    state->desiredGeneration_ = slot.generation;
    EXPECT_EQ(state->Subscribe(params, MakeWgs84HomePoint(), MakeWgs84CompanyPoint(), callback),
        SUBSCRIBE_EXCEPTION);
    EXPECT_EQ(state->teardownRetryAttempts_, NavigationSubscriptionState::maxTeardownRetryAttempts);
    EXPECT_EQ(state->Update(params, MakeWgs84HomePoint(), MakeWgs84CompanyPoint()), SUBSCRIBE_EXCEPTION);
    EXPECT_EQ(state->teardownRetryAttempts_, NavigationSubscriptionState::maxTeardownRetryAttempts);
    EXPECT_EQ(state->Unsubscribe(params), UNSUBSCRIBE_EXCEPTION);
    EXPECT_EQ(state->teardownRetryAttempts_, NavigationSubscriptionState::maxTeardownRetryAttempts);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest069
 * @tc.desc: Test a failed new subscribe does not revive a previous owner being unsubscribed.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest069, TestSize.Level0)
{
    auto service = MakeService();
    DataFabricAddressParams params = MakeParams();
    auto firstCallback = MakeCallback();
    ASSERT_EQ(service->Subscribe(params, firstCallback), RUN_OK);
    auto entered = std::make_shared<std::promise<void>>();
    auto release = std::make_shared<std::promise<void>>();
    std::shared_future<void> releaseFuture = release->get_future().share();
    auto firstUnsubscribe = std::make_shared<std::atomic<bool>>(true);
    DataFabricAddressTest::SetUnsubscribeNavigationManagerHook(
        [entered, releaseFuture, firstUnsubscribe]() {
            if (firstUnsubscribe->exchange(false)) {
                entered->set_value();
                releaseFuture.wait();
            }
        });
    std::promise<int32_t> unsubscribeResult;
    std::future<int32_t> unsubscribeFuture = unsubscribeResult.get_future();
    std::thread unsubscribeThread([service, params, &unsubscribeResult]() {
        unsubscribeResult.set_value(service->Unsubscribe(params));
    });
    EXPECT_EQ(entered->get_future().wait_for(std::chrono::seconds(WAIT_TIMEOUT_SECONDS)),
        std::future_status::ready);
    DataFabricAddressTest::SetGeofenceServiceAlive(false);
    service->state_->subscribeTimeoutMs_ = TEST_TIMEOUT_MS;
    auto secondCallback = MakeCallback();
    EXPECT_EQ(service->Subscribe(params, secondCallback), INTERNAL_EXCEPTION);
    EXPECT_FALSE(service->state_->cacheSlot_.has_value());
    EXPECT_FALSE(service->state_->desiredActive_);
    release->set_value();
    EXPECT_EQ(unsubscribeFuture.wait_for(std::chrono::seconds(WAIT_TIMEOUT_SECONDS)), std::future_status::ready);
    EXPECT_EQ(unsubscribeFuture.get(), RUN_OK);
    unsubscribeThread.join();
    EXPECT_TRUE(WaitUntil([&service]() { return !service->state_->workerScheduled_; }));
    EXPECT_FALSE(service->state_->cacheSlot_.has_value());
    EXPECT_FALSE(service->state_->desiredActive_);
}

/**
 * @tc.name: DataFabricAddressServiceImplTest070
 * @tc.desc: Test repeated subscribe fails without changing the committed slot while geofence is offline.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationSubscriptionStateTest, DataFabricAddressServiceImplTest070, TestSize.Level0)
{
    auto service = MakeService();
    auto callback = MakeCallback();
    DataFabricAddressParams params = MakeParams();
    ASSERT_EQ(service->Subscribe(params, callback), RUN_OK);
    auto state = service->state_;
    ASSERT_TRUE(state->cacheSlot_.has_value());
    ASSERT_TRUE(state->committedSlot_.has_value());
    uint64_t generation = state->committedSlot_->generation;
    int32_t subscribeCount = DataFabricAddressTest::GetSubscribeActionCount();
    DataFabricAddressTest::SetGeofenceServiceAlive(false);
    EXPECT_EQ(service->Subscribe(params, callback), INTERNAL_EXCEPTION);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), subscribeCount);
    ASSERT_TRUE(state->cacheSlot_.has_value());
    ASSERT_TRUE(state->committedSlot_.has_value());
    EXPECT_EQ(state->committedSlot_->generation, generation);
    EXPECT_TRUE(state->desiredActive_);
    EXPECT_EQ(state->desiredGeneration_, generation);
    DataFabricAddressTest::SetGeofenceServiceAlive(true);
    EXPECT_EQ(service->Subscribe(params, callback), RUN_OK);
    EXPECT_EQ(DataFabricAddressTest::GetSubscribeActionCount(), subscribeCount);
    EXPECT_TRUE(state->committedSlot_.has_value());
    EXPECT_EQ(state->committedSlot_->generation, generation);
}
