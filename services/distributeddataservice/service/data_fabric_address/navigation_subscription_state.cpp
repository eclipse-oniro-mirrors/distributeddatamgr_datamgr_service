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

#include "navigation_subscription_state.h"

#include <chrono>
#include <cinttypes>
#include <new>
#include <utility>

#include "data_fabric_address_errors.h"
#include "executor_pool.h"
#include "ipc_skeleton.h"
#include "log_print.h"
#include "navigation_live_view_monitor.h"
#include "navigation_manager.h"

#undef LOG_TAG
#define LOG_TAG "NavigationSubscriptionState"

namespace OHOS {
namespace DataFabricAddress {
using namespace DistributedData;

namespace {
int64_t GetSteadyNowMs()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}

bool IsSameParams(const NativePreferences::DataFabricAddressParams &left,
    const NativePreferences::DataFabricAddressParams &right)
{
    return !(left < right) && !(right < left);
}

bool IsSameParamsIgnoringCoords(const NativePreferences::DataFabricAddressParams &left,
    const NativePreferences::DataFabricAddressParams &right)
{
    if (left.scenarioType != right.scenarioType) {
        return false;
    }
    const auto &leftPoints = left.locationInfo.points;
    const auto &rightPoints = right.locationInfo.points;
    if (leftPoints.size() != rightPoints.size()) {
        return false;
    }
    for (size_t i = 0; i < leftPoints.size(); ++i) {
        if (leftPoints[i].labelType != rightPoints[i].labelType) {
            return false;
        }
        if (leftPoints[i].coordinateSystemType != rightPoints[i].coordinateSystemType) {
            return false;
        }
    }
    return true;
}

bool IsPointDifferent(const NativePreferences::LocationPoint &left,
    const NativePreferences::LocationPoint &right)
{
    return left.latitude != right.latitude || left.longitude != right.longitude;
}
} // namespace

NavigationSubscriptionState::DeathRecipientListener::DeathRecipientListener(
    std::weak_ptr<NavigationSubscriptionState> state, uint64_t generation)
    : state_(std::move(state)), generation_(generation)
{
}

void NavigationSubscriptionState::DeathRecipientListener::OnRemoteDied(const wptr<IRemoteObject> &remote)
{
    auto state = state_.lock();
    auto client = remote.promote();
    if (state == nullptr || client == nullptr) {
        ZLOGW("Ignore death notice, state or remote is null, generation:%{public}" PRIu64, generation_);
        return;
    }
    state->HandleRemoteDied(client, generation_);
}

NavigationSubscriptionState::NavigationSubscriptionState() = default;

NavigationSubscriptionState::~NavigationSubscriptionState() = default;

void NavigationSubscriptionState::SetExecutor(const std::shared_ptr<ExecutorPool> &executor)
{
    std::lock_guard<std::mutex> lock(mutex_);
    executor_ = executor;
}

int32_t NavigationSubscriptionState::Subscribe(const NativePreferences::DataFabricAddressParams &params,
    const LocationPoint &homePoint, const LocationPoint &companyPoint, const Callback &callback)
{
    if (callback == nullptr) {
        ZLOGE("The subscribe callback is null.");
        return NativePreferences::INTERNAL_EXCEPTION;
    }
    sptr<IRemoteObject> object = callback->AsObject();
    if (object == nullptr) {
        ZLOGE("The subscribe callback remote is null.");
        return NativePreferences::INTERNAL_EXCEPTION;
    }
    uint64_t callerToken = IPCSkeleton::GetCallingFullTokenID();
    std::unique_lock<std::mutex> lock(mutex_);
    if (executor_ == nullptr) {
        ZLOGE("The executor is not bound.");
        return NativePreferences::INTERNAL_EXCEPTION;
    }
    if (IsWorkerBlockedLocked()) {
        ZLOGE("The navigation worker is blocked.");
        return NativePreferences::INTERNAL_EXCEPTION;
    }
    int32_t waitRet = WaitRegistrationLocked(lock);
    if (waitRet != NativePreferences::RUN_OK) {
        return waitRet;
    }
    if (cacheSlot_.has_value()) {
        if (cacheSlot_->callerToken != callerToken || !IsSameParams(cacheSlot_->params, params)) {
            ZLOGE("The subscription is occupied by another caller or params.");
            return NativePreferences::SUBSCRIBE_EXCEPTION;
        }
        bool sameCallback = cacheSlot_->object.GetRefPtr() == object.GetRefPtr();
        if (sameCallback) {
            WaiterResult repeated = HandleRepeatedSubscribeLocked(lock, *cacheSlot_);
            lock.unlock();
            RemoveRecipients(repeated.cleanup);
            return repeated.status;
        }
    }
    RegistrationStart start = BeginSubscribeLocked(params, homePoint, companyPoint, callback, callerToken);
    if (!start.accepted) {
        return start.status;
    }
    teardownRetryAttempts_ = 0;
    lock.unlock();
    bool registered = RegisterRecipient(start.slot.object, start.slot.deathRecipient);
    lock.lock();
    WaiterResult result = FinishSubscribeRegistrationLocked(lock, start, registered);
    lock.unlock();
    RemoveRecipients(result.cleanup);
    return result.status;
}

int32_t NavigationSubscriptionState::WaitRegistrationLocked(std::unique_lock<std::mutex> &lock)
{
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(operationTimeoutMs_);
    auto isRegistrationPending = [this]() {
        if (registrationGeneration_ == 0 || !cacheSlot_.has_value()) {
            return false;
        }
        return cacheSlot_->generation == registrationGeneration_;
    };
    while (isRegistrationPending()) {
        if (!cond_.wait_until(lock, deadline, [&isRegistrationPending]() {
            return !isRegistrationPending();
        })) {
            ZLOGE("Wait for subscription registration timeout.");
            return NativePreferences::INTERNAL_EXCEPTION;
        }
    }
    return NativePreferences::RUN_OK;
}

uint64_t NavigationSubscriptionState::NextGenerationLocked()
{
    uint64_t generation = nextGeneration_++;
    if (generation == 0) {
        generation = nextGeneration_++;
    }
    return generation;
}

void NavigationSubscriptionState::ClearTeardownPendingLocked()
{
    teardownPending_ = false;
    teardownGeneration_ = 0;
    teardownRetryAttempts_ = 0;
}

int32_t NavigationSubscriptionState::GetOperationTimeoutMsLocked(ActionKind kind) const
{
    if (kind == ActionKind::SUBSCRIBE &&
        !NavigationLiveViewMonitor::GetInstance().IsGeofenceServiceAlive()) {
        return subscribeTimeoutMs_;
    }
    return operationTimeoutMs_;
}

bool NavigationSubscriptionState::IsWorkerBlockedLocked() const
{
    if (!workerScheduled_ || workerStartTimeMs_ == 0) {
        return false;
    }
    return GetSteadyNowMs() - workerStartTimeMs_ > workerBlockedTimeoutMs_;
}

void NavigationSubscriptionState::ClearWorkerPlanLocked()
{
    workerStartTimeMs_ = 0;
    workerPlanKind_ = ActionKind::NONE;
    workerPlanGeneration_ = 0;
}

int32_t NavigationSubscriptionState::CalcTeardownRetryDelayLocked() const
{
    int64_t delayMs = teardownRetryDelayMs_;
    for (int32_t i = 0; i < teardownRetryAttempts_; ++i) {
        delayMs *= teardownRetryBackoffFactor;
        if (delayMs >= maxTeardownRetryDelayMs) {
            return maxTeardownRetryDelayMs;
        }
    }
    return static_cast<int32_t>(delayMs);
}

NavigationSubscriptionState::RegistrationStart NavigationSubscriptionState::BeginSubscribeLocked(
    const NativePreferences::DataFabricAddressParams &params, const LocationPoint &homePoint,
    const LocationPoint &companyPoint, const Callback &callback, uint64_t callerToken)
{
    RegistrationStart start;
    uint64_t generation = NextGenerationLocked();
    sptr<DeathRecipientListener> listener =
        new (std::nothrow) DeathRecipientListener(weak_from_this(), generation);
    if (listener == nullptr) {
        ZLOGE("Create the death recipient listener failed.");
        start.status = NativePreferences::INTERNAL_EXCEPTION;
        return start;
    }
    Slot slot;
    slot.generation = generation;
    slot.callerToken = callerToken;
    slot.params = params;
    slot.homePoint = homePoint;
    slot.companyPoint = companyPoint;
    slot.callback = callback;
    slot.object = callback->AsObject();
    slot.deathRecipient = listener;
    if (cacheSlot_.has_value()) {
        start.previousCache = cacheSlot_;
        RetireSlotLocked(*cacheSlot_);
    }
    cacheSlot_ = slot;
    registrationGeneration_ = generation;
    ++activeWaiters_;
    start.accepted = true;
    start.generation = generation;
    start.slot = slot;
    return start;
}

NavigationSubscriptionState::WaiterResult NavigationSubscriptionState::FinishSubscribeRegistrationLocked(
    std::unique_lock<std::mutex> &lock, const RegistrationStart &start, bool registered)
{
    if (registrationGeneration_ == start.generation) {
        registrationGeneration_ = 0;
        cond_.notify_all();
    }
    bool current = cacheSlot_.has_value() && cacheSlot_->generation == start.generation;
    if (!current) {
        ZLOGW("The registration of generation:%{public}" PRIu64 " was superseded.", start.generation);
        return { NativePreferences::INTERNAL_EXCEPTION, FinishWaiterLocked() };
    }
    bool objectAlive = HasAliveObject(*cacheSlot_);
    if (!registered || !objectAlive) {
        ZLOGE("Register death recipient failed, generation:%{public}" PRIu64, start.generation);
        cacheSlot_.reset();
        RestoreCacheSlotAfterFailureLocked(start.previousCache);
        return { NativePreferences::INTERNAL_EXCEPTION, FinishWaiterLocked() };
    }
    lastSubscribedToken_ = start.slot.callerToken;
    desiredActive_ = true;
    desiredGeneration_ = start.generation;
    SyncDesiredToManagerLocked();
    uint64_t operationEpoch = ++epoch_;
    ScheduleWorkerLocked();
    cond_.notify_all();
    return WaitAndFinalizeLocked(lock, operationEpoch, ActionKind::SUBSCRIBE, start.previousCache);
}

NavigationSubscriptionState::WaiterResult NavigationSubscriptionState::HandleRepeatedSubscribeLocked(
    std::unique_lock<std::mutex> &lock, const Slot &slot)
{
    teardownRetryAttempts_ = 0;
    uint64_t generation = slot.generation;
    if (desiredActive_ && desiredGeneration_ == generation && committedSlot_.has_value() &&
        committedSlot_->generation == generation && completedEpoch_ == epoch_) {
        if (!NavigationLiveViewMonitor::GetInstance().IsGeofenceServiceAlive()) {
            ZLOGW("The same subscription exists but the geofence service is offline, generation:%{public}" PRIu64,
                generation);
            return { NativePreferences::INTERNAL_EXCEPTION, {} };
        }
        ZLOGI("The same subscription already exists, reuse generation:%{public}" PRIu64, generation);
        return { NativePreferences::RUN_OK, {} };
    }
    if (epoch_ > completedEpoch_) {
        ++activeWaiters_;
        uint64_t pendingEpoch = epoch_;
        WaitOutcome outcome = WaitForEpochLocked(lock, pendingEpoch,
            GetOperationTimeoutMsLocked(ActionKind::SUBSCRIBE));
        int32_t status = outcome == WaitOutcome::COMPLETED ?
            completedResult_ : NativePreferences::INTERNAL_EXCEPTION;
        return { status, FinishWaiterLocked() };
    }
    desiredActive_ = true;
    desiredGeneration_ = generation;
    SyncDesiredToManagerLocked();
    std::optional<Slot> previousCommitted;
    if (committedSlot_.has_value()) {
        previousCommitted = *committedSlot_;
    }
    ++activeWaiters_;
    uint64_t operationEpoch = ++epoch_;
    ScheduleWorkerLocked();
    cond_.notify_all();
    return WaitAndFinalizeLocked(lock, operationEpoch, ActionKind::SUBSCRIBE, previousCommitted);
}

void NavigationSubscriptionState::RestoreCacheSlotAfterFailureLocked(const std::optional<Slot> &previousCache)
{
    if (previousCache.has_value() && HasAliveObject(*previousCache)) {
        cacheSlot_ = *previousCache;
        desiredActive_ = true;
        desiredGeneration_ = previousCache->generation;
        lastSubscribedToken_ = previousCache->callerToken;
        SyncDesiredToManagerLocked();
        return;
    }
    if (previousCache.has_value()) {
        RetireSlotLocked(*previousCache);
    }
    cacheSlot_.reset();
    desiredActive_ = false;
    desiredGeneration_ = 0;
    SyncDesiredToManagerLocked();
    BumpEpochAndScheduleLocked();
}

int32_t NavigationSubscriptionState::Update(const NativePreferences::DataFabricAddressParams &params,
    const LocationPoint &homePoint, const LocationPoint &companyPoint)
{
    uint64_t callerToken = IPCSkeleton::GetCallingFullTokenID();
    std::unique_lock<std::mutex> lock(mutex_);
    if (executor_ == nullptr) {
        ZLOGE("The executor is not bound.");
        return NativePreferences::INTERNAL_EXCEPTION;
    }
    if (IsWorkerBlockedLocked()) {
        ZLOGE("The navigation worker is blocked.");
        return NativePreferences::INTERNAL_EXCEPTION;
    }
    int32_t waitRet = WaitRegistrationLocked(lock);
    if (waitRet != NativePreferences::RUN_OK) {
        return waitRet;
    }
    if (!cacheSlot_.has_value() || cacheSlot_->callerToken != callerToken) {
        ZLOGE("The update caller does not own the cached subscription.");
        return cacheSlot_.has_value() ? NativePreferences::SUBSCRIBE_EXCEPTION :
            NativePreferences::ABNORMAL_OPERATION_EXCEPTION;
    }
    if (!committedSlot_.has_value() || !desiredActive_ ||
        committedSlot_->generation != cacheSlot_->generation ||
        desiredGeneration_ != cacheSlot_->generation) {
        ZLOGE("The update action requires a committed active subscription.");
        return NativePreferences::ABNORMAL_OPERATION_EXCEPTION;
    }
    teardownRetryAttempts_ = 0;
    Slot previousCommitted = *committedSlot_;
    NativePreferences::DataFabricAddressParams updatedParams = params;
    updatedParams.locationInfo.actionType = NativePreferences::ActionType::SUBSCRIPTION;
    cacheSlot_->homePoint = homePoint;
    cacheSlot_->companyPoint = companyPoint;
    cacheSlot_->params = updatedParams;
    SyncDesiredToManagerLocked();
    ++activeWaiters_;
    uint64_t operationEpoch = ++epoch_;
    ScheduleWorkerLocked();
    cond_.notify_all();
    WaiterResult result = WaitAndFinalizeLocked(lock, operationEpoch, ActionKind::UPDATE,
        std::optional<Slot>(previousCommitted));
    lock.unlock();
    RemoveRecipients(result.cleanup);
    return result.status;
}

int32_t NavigationSubscriptionState::Unsubscribe(const NativePreferences::DataFabricAddressParams &params)
{
    // The unsubscribe contract checks caller ownership and cached subscription params excluding coordinates.
    uint64_t callerToken = IPCSkeleton::GetCallingFullTokenID();
    std::unique_lock<std::mutex> lock(mutex_);
    int32_t waitRet = WaitRegistrationLocked(lock);
    if (waitRet != NativePreferences::RUN_OK) {
        return waitRet;
    }
    if (!cacheSlot_.has_value()) {
        if (callerToken != lastSubscribedToken_) {
            ZLOGW("The params are not cached and the caller is not the owner, treat as unsubscribed.");
            return NativePreferences::RUN_OK;
        }
        if (!desiredActive_ && !committedSlot_.has_value() && !teardownPending_ &&
            completedEpoch_ == epoch_) {
            ZLOGI("The subscription has already been torn down.");
            return NativePreferences::RUN_OK;
        }
        return FinishUnsubscribeLocked(lock);
    }
    if (cacheSlot_->callerToken != callerToken) {
        ZLOGE("The caller is not the origin subscriber, can not remove the callback.");
        return NativePreferences::UNSUBSCRIBE_EXCEPTION;
    }
    if (!IsSameParamsIgnoringCoords(cacheSlot_->params, params)) {
        ZLOGE("The unsubscribe params do not match the cached subscription.");
        return NativePreferences::UNSUBSCRIBE_EXCEPTION;
    }
    return FinishUnsubscribeLocked(lock);
}

int32_t NavigationSubscriptionState::FinishUnsubscribeLocked(std::unique_lock<std::mutex> &lock)
{
    if (executor_ == nullptr) {
        ZLOGE("The executor is not bound.");
        return NativePreferences::INTERNAL_EXCEPTION;
    }
    if (IsWorkerBlockedLocked()) {
        ZLOGE("The navigation worker is blocked.");
        return NativePreferences::INTERNAL_EXCEPTION;
    }
    teardownRetryAttempts_ = 0;
    std::optional<Slot> previousCommitted;
    if (committedSlot_.has_value()) {
        previousCommitted = *committedSlot_;
    }
    if (cacheSlot_.has_value()) {
        RetireSlotLocked(*cacheSlot_);
        cacheSlot_.reset();
        lastSubscribedToken_ = IPCSkeleton::GetCallingFullTokenID();
    }
    desiredActive_ = false;
    desiredGeneration_ = 0;
    SyncDesiredToManagerLocked();
    ++activeWaiters_;
    uint64_t operationEpoch = ++epoch_;
    ScheduleWorkerLocked();
    cond_.notify_all();
    WaiterResult result = WaitAndFinalizeLocked(lock, operationEpoch, ActionKind::UNSUBSCRIBE, previousCommitted);
    lock.unlock();
    RemoveRecipients(result.cleanup);
    return result.status;
}

void NavigationSubscriptionState::SyncDesiredToManagerLocked()
{
    NavigationManager::GetInstance().SetDesiredSubscription(desiredActive_, desiredGeneration_);
}

void NavigationSubscriptionState::BumpEpochAndScheduleLocked()
{
    ++epoch_;
    ScheduleWorkerLocked();
    cond_.notify_all();
}

void NavigationSubscriptionState::ScheduleWorkerLocked()
{
    if (workerScheduled_ || executor_ == nullptr) {
        return;
    }
    workerScheduled_ = true;
    std::weak_ptr<NavigationSubscriptionState> weak = weak_from_this();
    executor_->Execute([weak]() {
        RunWorkerTask(weak);
    });
}

void NavigationSubscriptionState::RunWorkerTask(const std::weak_ptr<NavigationSubscriptionState> &weak)
{
    auto state = weak.lock();
    if (state != nullptr) {
        state->RunWorker();
    }
}

void NavigationSubscriptionState::RunWorker()
{
    bool finished = false;
    while (!finished) {
        ActionPlan plan;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            bool hasPlan = BuildNextPlanLocked(plan);
            if (!hasPlan || plan.invalid) {
                ClearWorkerPlanLocked();
                completedEpoch_ = epoch_;
                completedResult_ = plan.invalid ? NativePreferences::INTERNAL_EXCEPTION : NativePreferences::RUN_OK;
                workerScheduled_ = false;
                cond_.notify_all();
                finished = true;
                continue;
            }
            workerStartTimeMs_ = GetSteadyNowMs();
            workerPlanKind_ = plan.kind;
            workerPlanGeneration_ = plan.generation;
        }
        int32_t result = ExecutePlan(plan);
        std::vector<RetiredEntry> cleanup;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            ClearWorkerPlanLocked();
            ApplyPlanResultLocked(plan, result);
            if (epoch_ == plan.epoch && result != NativePreferences::RUN_OK) {
                completedEpoch_ = plan.epoch;
                completedResult_ = result;
                workerScheduled_ = false;
                if (plan.kind == ActionKind::UNSUBSCRIBE && !desiredActive_ && activeWaiters_ == 0) {
                    ScheduleTeardownRetryLocked();
                }
                cond_.notify_all();
                finished = true;
            }
            if (activeWaiters_ == 0) {
                cleanup = CollectRetiredLocked();
            }
        }
        RemoveRecipients(cleanup);
    }
}

bool NavigationSubscriptionState::BuildNextPlanLocked(ActionPlan &plan)
{
    plan = ActionPlan();
    plan.epoch = epoch_;
    if (!desiredActive_) {
        if (committedSlot_.has_value()) {
            plan.kind = ActionKind::UNSUBSCRIBE;
            plan.generation = committedSlot_->generation;
            return true;
        }
        if (teardownPending_) {
            plan.kind = ActionKind::UNSUBSCRIBE;
            plan.generation = teardownGeneration_;
            return true;
        }
        return false;
    }
    if (!cacheSlot_.has_value()) {
        plan.invalid = true;
        return true;
    }
    const Slot &desired = *cacheSlot_;
    if (!committedSlot_.has_value()) {
        plan.kind = ActionKind::SUBSCRIBE;
        plan.generation = desired.generation;
        plan.homePoint = desired.homePoint;
        plan.companyPoint = desired.companyPoint;
        plan.callback = desired.callback;
        plan.slot = desired;
        return true;
    }
    if (committedSlot_->generation != desired.generation) {
        plan.kind = ActionKind::UNSUBSCRIBE;
        plan.generation = committedSlot_->generation;
        return true;
    }
    if (IsPointDifferent(committedSlot_->homePoint, desired.homePoint) ||
        IsPointDifferent(committedSlot_->companyPoint, desired.companyPoint)) {
        plan.kind = ActionKind::UPDATE;
        plan.generation = desired.generation;
        plan.homePoint = desired.homePoint;
        plan.companyPoint = desired.companyPoint;
        plan.callback = desired.callback;
        plan.slot = desired;
        return true;
    }
    return false;
}

int32_t NavigationSubscriptionState::ExecutePlan(const ActionPlan &plan)
{
    if (plan.kind == ActionKind::SUBSCRIBE) {
        return NavigationManager::GetInstance().SubscribeNavigationManager(
            NativePreferences::ActionType::SUBSCRIPTION, plan.homePoint, plan.companyPoint,
            plan.callback, plan.generation);
    }
    if (plan.kind == ActionKind::UNSUBSCRIBE) {
        return NavigationManager::GetInstance().UnsubscribeNavigationManager(plan.generation);
    }
    if (plan.kind == ActionKind::UPDATE) {
        return NavigationManager::GetInstance().SubscribeNavigationManager(
            NativePreferences::ActionType::UPDATE, plan.homePoint, plan.companyPoint,
            plan.callback, plan.generation);
    }
    return NativePreferences::RUN_OK;
}

void NavigationSubscriptionState::ApplyPlanResultLocked(const ActionPlan &plan, int32_t result)
{
    if (plan.kind == ActionKind::SUBSCRIBE) {
        if (result == NativePreferences::RUN_OK) {
            committedSlot_ = plan.slot;
            if (teardownPending_) {
                ZLOGW("Clear superseded pending teardown, generation:%{public}" PRIu64, teardownGeneration_);
            }
            ClearTeardownPendingLocked();
        } else {
            committedSlot_.reset();
        }
        return;
    }
    if (plan.kind == ActionKind::UNSUBSCRIBE) {
        if (committedSlot_.has_value() && committedSlot_->generation == plan.generation) {
            RetireSlotLocked(*committedSlot_);
            committedSlot_.reset();
        }
        if (result == NativePreferences::RUN_OK) {
            if (teardownPending_ && teardownGeneration_ == plan.generation) {
                ClearTeardownPendingLocked();
            }
        } else {
            if (!teardownPending_ || teardownGeneration_ != plan.generation) {
                teardownRetryAttempts_ = 0;
            }
            teardownPending_ = true;
            teardownGeneration_ = plan.generation;
        }
        return;
    }
    if (plan.kind == ActionKind::UPDATE && result == NativePreferences::RUN_OK &&
        committedSlot_.has_value() && committedSlot_->generation == plan.generation) {
        committedSlot_->homePoint = plan.homePoint;
        committedSlot_->companyPoint = plan.companyPoint;
        committedSlot_->params = plan.slot.params;
    }
}

void NavigationSubscriptionState::ScheduleTeardownRetryLocked()
{
    if (teardownRetryScheduled_ || !teardownPending_ || desiredActive_ || activeWaiters_ > 0 ||
        executor_ == nullptr) {
        return;
    }
    if (teardownRetryAttempts_ >= maxTeardownRetryAttempts) {
        ZLOGW("Stop teardown retry after max attempts, generation:%{public}" PRIu64 ", attempts:%{public}d",
            teardownGeneration_, teardownRetryAttempts_);
        return;
    }
    int32_t delayMs = CalcTeardownRetryDelayLocked();
    teardownRetryScheduled_ = true;
    ++teardownRetryAttempts_;
    std::weak_ptr<NavigationSubscriptionState> weak = weak_from_this();
    executor_->Schedule(std::chrono::milliseconds(delayMs), [weak]() {
        RunTeardownRetryTask(weak);
    });
}

void NavigationSubscriptionState::RunTeardownRetryTask(
    const std::weak_ptr<NavigationSubscriptionState> &weak)
{
    auto state = weak.lock();
    if (state != nullptr) {
        state->HandleTeardownRetryTimer();
    }
}

void NavigationSubscriptionState::HandleTeardownRetryTimer()
{
    std::unique_lock<std::mutex> lock(mutex_);
    teardownRetryScheduled_ = false;
    if (!teardownPending_ || desiredActive_ || activeWaiters_ > 0) {
        return;
    }
    ZLOGW("Retry pending navigation teardown, generation:%{public}" PRIu64, teardownGeneration_);
    ++epoch_;
    ScheduleWorkerLocked();
    cond_.notify_all();
}

NavigationSubscriptionState::WaitOutcome NavigationSubscriptionState::WaitForEpochLocked(
    std::unique_lock<std::mutex> &lock, uint64_t expectedEpoch, int32_t timeoutMs)
{
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    while (epoch_ == expectedEpoch && completedEpoch_ != expectedEpoch) {
        if (!cond_.wait_until(lock, deadline, [this, expectedEpoch]() {
            return epoch_ != expectedEpoch || completedEpoch_ == expectedEpoch;
        })) {
            return WaitOutcome::TIMEOUT;
        }
    }
    if (completedEpoch_ == expectedEpoch) {
        return WaitOutcome::COMPLETED;
    }
    return WaitOutcome::SUPERSEDED;
}

NavigationSubscriptionState::WaiterResult NavigationSubscriptionState::WaitAndFinalizeLocked(
    std::unique_lock<std::mutex> &lock, uint64_t expectedEpoch, ActionKind kind,
    const std::optional<Slot> &previousCommitted)
{
    int32_t timeoutMs = GetOperationTimeoutMsLocked(kind);
    WaitOutcome outcome = WaitForEpochLocked(lock, expectedEpoch, timeoutMs);
    int32_t status = NativePreferences::RUN_OK;
    bool shouldRollback = false;
    if (outcome == WaitOutcome::SUPERSEDED) {
        status = kind == ActionKind::UNSUBSCRIBE ? NativePreferences::RUN_OK :
            NativePreferences::INTERNAL_EXCEPTION;
    } else if (outcome == WaitOutcome::COMPLETED) {
        status = completedResult_;
        shouldRollback = status != NativePreferences::RUN_OK && epoch_ == expectedEpoch;
    } else {
        int64_t runningMs = 0;
        if (workerStartTimeMs_ > 0) {
            runningMs = GetSteadyNowMs() - workerStartTimeMs_;
        }
        ZLOGE("Wait navigation operation timeout, kind:%{public}d, timeoutMs:%{public}d, worker:%{public}d, "
            "planKind:%{public}d, planGen:%{public}" PRIu64 ", runningMs:%{public}" PRId64,
            static_cast<int32_t>(kind), timeoutMs, static_cast<int32_t>(workerScheduled_),
            static_cast<int32_t>(workerPlanKind_), workerPlanGeneration_, runningMs);
        status = NativePreferences::INTERNAL_EXCEPTION;
        shouldRollback = true;
    }
    if (shouldRollback) {
        RollbackWaiterLocked(kind == ActionKind::UPDATE, previousCommitted);
    }
    return { status, FinishWaiterLocked() };
}

void NavigationSubscriptionState::RollbackWaiterLocked(bool isUpdate, const std::optional<Slot> &previousCommitted)
{
    if (isUpdate) {
        if (cacheSlot_.has_value() && previousCommitted.has_value()) {
            cacheSlot_->homePoint = previousCommitted->homePoint;
            cacheSlot_->companyPoint = previousCommitted->companyPoint;
            cacheSlot_->params = previousCommitted->params;
        }
        desiredActive_ = cacheSlot_.has_value();
        desiredGeneration_ = cacheSlot_.has_value() ? cacheSlot_->generation : 0;
        SyncDesiredToManagerLocked();
        BumpEpochAndScheduleLocked();
        return;
    }
    if (cacheSlot_.has_value()) {
        RetireSlotLocked(*cacheSlot_);
        cacheSlot_.reset();
    }
    if (previousCommitted.has_value() && HasAliveObject(*previousCommitted)) {
        cacheSlot_ = *previousCommitted;
        desiredActive_ = true;
        desiredGeneration_ = previousCommitted->generation;
        lastSubscribedToken_ = previousCommitted->callerToken;
    } else {
        if (previousCommitted.has_value()) {
            RetireSlotLocked(*previousCommitted);
        }
        desiredActive_ = false;
        desiredGeneration_ = 0;
    }
    SyncDesiredToManagerLocked();
    BumpEpochAndScheduleLocked();
}

void NavigationSubscriptionState::RetireSlotLocked(const Slot &slot)
{
    if (slot.object == nullptr || slot.deathRecipient == nullptr) {
        return;
    }
    for (const auto &entry : retired_) {
        if (entry.recipient.GetRefPtr() == slot.deathRecipient.GetRefPtr()) {
            return;
        }
    }
    retired_.push_back({ slot.object, slot.deathRecipient });
}

bool NavigationSubscriptionState::IsRecipientLiveLocked(
    const sptr<IRemoteObject::DeathRecipient> &recipient) const
{
    if (cacheSlot_.has_value() && cacheSlot_->deathRecipient.GetRefPtr() == recipient.GetRefPtr()) {
        return true;
    }
    return committedSlot_.has_value() &&
        committedSlot_->deathRecipient.GetRefPtr() == recipient.GetRefPtr();
}

std::vector<NavigationSubscriptionState::RetiredEntry> NavigationSubscriptionState::CollectRetiredLocked()
{
    std::vector<RetiredEntry> cleanup;
    for (auto iter = retired_.begin(); iter != retired_.end();) {
        if (IsRecipientLiveLocked(iter->recipient)) {
            ++iter;
            continue;
        }
        cleanup.push_back(*iter);
        iter = retired_.erase(iter);
    }
    return cleanup;
}

std::vector<NavigationSubscriptionState::RetiredEntry> NavigationSubscriptionState::FinishWaiterLocked()
{
    if (activeWaiters_ > 0) {
        --activeWaiters_;
    }
    if (activeWaiters_ != 0) {
        return {};
    }
    return CollectRetiredLocked();
}

void NavigationSubscriptionState::HandleRemoteDied(const sptr<IRemoteObject> &client, uint64_t generation)
{
    std::vector<RetiredEntry> cleanup;
    {
        std::unique_lock<std::mutex> lock(mutex_);
        if (!cacheSlot_.has_value() || cacheSlot_->generation != generation ||
            cacheSlot_->object == nullptr || cacheSlot_->object.GetRefPtr() != client.GetRefPtr()) {
            ZLOGW("Ignore stale death notice, generation:%{public}" PRIu64, generation);
            return;
        }
        RetireSlotLocked(*cacheSlot_);
        cacheSlot_.reset();
        desiredActive_ = false;
        desiredGeneration_ = 0;
        SyncDesiredToManagerLocked();
        BumpEpochAndScheduleLocked();
        if (activeWaiters_ == 0) {
            cleanup = CollectRetiredLocked();
        }
    }
    RemoveRecipients(cleanup);
    ZLOGI("The subscriber of generation:%{public}" PRIu64 " died, teardown scheduled.", generation);
}

bool NavigationSubscriptionState::HasAliveObject(const Slot &slot)
{
    return slot.object != nullptr && !slot.object->IsObjectDead();
}

bool NavigationSubscriptionState::RegisterRecipient(const sptr<IRemoteObject> &object,
    const sptr<IRemoteObject::DeathRecipient> &recipient)
{
    if (object == nullptr || recipient == nullptr || object->IsObjectDead()) {
        ZLOGE("The callback remote is null or dead before register.");
        return false;
    }
    if (!object->AddDeathRecipient(recipient)) {
        ZLOGE("AddDeathRecipient failed.");
        return false;
    }
    if (object->IsObjectDead()) {
        ZLOGE("The callback remote died while registering the death recipient.");
        object->RemoveDeathRecipient(recipient);
        return false;
    }
    return true;
}

void NavigationSubscriptionState::RemoveRecipient(const sptr<IRemoteObject> &object,
    const sptr<IRemoteObject::DeathRecipient> &recipient)
{
    if (object == nullptr || recipient == nullptr || object->IsObjectDead()) {
        return;
    }
    object->RemoveDeathRecipient(recipient);
}

void NavigationSubscriptionState::RemoveRecipients(const std::vector<RetiredEntry> &entries)
{
    for (const auto &entry : entries) {
        RemoveRecipient(entry.object, entry.recipient);
    }
}
} // End of namespace DataFabricAddress
} // End of namespace OHOS
