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

#ifndef NAVIGATION_SUBSCRIPTION_STATE_H
#define NAVIGATION_SUBSCRIPTION_STATE_H

#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <vector>

#include "data_fabric_address_callback.h"
#include "data_fabric_address_errors.h"
#include "data_fabric_address_types.h"
#include "iremote_object.h"

namespace OHOS {
class ExecutorPool;

namespace DataFabricAddress {

// Owns the single navigation subscription state. Cache ownership, desired state, committed state,
// generation and operation epoch are protected by one short-held mutex. Dependency calls run on a
// single-flight ExecutorPool worker outside the mutex so that the public APIs never call the
// geofence/locator services synchronously while holding state.
class NavigationSubscriptionState : public std::enable_shared_from_this<NavigationSubscriptionState> {
public:
    using Callback = sptr<NativePreferences::IDataFabricAddressCallback>;
    using LocationPoint = NativePreferences::LocationPoint;

    NavigationSubscriptionState();
    ~NavigationSubscriptionState();

    int32_t Subscribe(const NativePreferences::DataFabricAddressParams &params,
        const LocationPoint &homePoint, const LocationPoint &companyPoint, const Callback &callback);
    int32_t Update(const NativePreferences::DataFabricAddressParams &params, const LocationPoint &homePoint,
        const LocationPoint &companyPoint);
    int32_t Unsubscribe(const NativePreferences::DataFabricAddressParams &params);
    void SetExecutor(const std::shared_ptr<ExecutorPool> &executor);

private:
    class DeathRecipientListener : public IRemoteObject::DeathRecipient {
    public:
        DeathRecipientListener(std::weak_ptr<NavigationSubscriptionState> state, uint64_t generation);
        ~DeathRecipientListener() override = default;
        void OnRemoteDied(const wptr<IRemoteObject> &remote) override;

    private:
        std::weak_ptr<NavigationSubscriptionState> state_;
        uint64_t generation_ { 0 };
    };

    enum class WaitOutcome : int32_t {
        COMPLETED,
        SUPERSEDED,
        TIMEOUT,
    };

    enum class ActionKind : int32_t {
        NONE,
        SUBSCRIBE,
        UNSUBSCRIBE,
        UPDATE,
    };

    struct Slot {
        uint64_t generation { 0 };
        uint64_t callerToken { 0 };
        NativePreferences::DataFabricAddressParams params;
        LocationPoint homePoint;
        LocationPoint companyPoint;
        Callback callback { nullptr };
        sptr<IRemoteObject> object { nullptr };
        sptr<IRemoteObject::DeathRecipient> deathRecipient { nullptr };
    };

    struct RetiredEntry {
        sptr<IRemoteObject> object { nullptr };
        sptr<IRemoteObject::DeathRecipient> recipient { nullptr };
    };

    struct RegistrationStart {
        bool accepted { false };
        int32_t status { NativePreferences::RUN_OK };
        uint64_t generation { 0 };
        Slot slot;
        std::optional<Slot> previousCache;
    };

    struct WaiterResult {
        int32_t status { NativePreferences::RUN_OK };
        std::vector<RetiredEntry> cleanup;
    };

    struct ActionPlan {
        ActionKind kind { ActionKind::NONE };
        uint64_t epoch { 0 };
        uint64_t generation { 0 };
        LocationPoint homePoint;
        LocationPoint companyPoint;
        Callback callback { nullptr };
        bool invalid { false };
        Slot slot;
    };

    int32_t WaitRegistrationLocked(std::unique_lock<std::mutex> &lock);
    int32_t FinishUnsubscribeLocked(std::unique_lock<std::mutex> &lock);
    int32_t CalcTeardownRetryDelayLocked() const;
    int32_t GetOperationTimeoutMsLocked(ActionKind kind) const;
    bool IsWorkerBlockedLocked() const;
    void ClearWorkerPlanLocked();
    RegistrationStart BeginSubscribeLocked(const NativePreferences::DataFabricAddressParams &params,
        const LocationPoint &homePoint, const LocationPoint &companyPoint, const Callback &callback,
        uint64_t callerToken);
    uint64_t NextGenerationLocked();
    void ScheduleTeardownRetryLocked();
    void HandleTeardownRetryTimer();
    void ClearTeardownPendingLocked();
    WaiterResult FinishSubscribeRegistrationLocked(std::unique_lock<std::mutex> &lock, const RegistrationStart &start,
        bool registered);
    WaiterResult HandleRepeatedSubscribeLocked(std::unique_lock<std::mutex> &lock, const Slot &slot);
    void RestoreCacheSlotAfterFailureLocked(const std::optional<Slot> &previousCache);
    void SyncDesiredToManagerLocked();
    void BumpEpochAndScheduleLocked();
    void ScheduleWorkerLocked();
    void RunWorker();
    static void RunWorkerTask(const std::weak_ptr<NavigationSubscriptionState> &weak);
    static void RunTeardownRetryTask(const std::weak_ptr<NavigationSubscriptionState> &weak);

    bool BuildNextPlanLocked(ActionPlan &plan);
    int32_t ExecutePlan(const ActionPlan &plan);
    void ApplyPlanResultLocked(const ActionPlan &plan, int32_t result);

    WaitOutcome WaitForEpochLocked(std::unique_lock<std::mutex> &lock, uint64_t expectedEpoch,
        int32_t timeoutMs);
    WaiterResult WaitAndFinalizeLocked(std::unique_lock<std::mutex> &lock, uint64_t expectedEpoch,
        ActionKind kind, const std::optional<Slot> &previousCommitted);
    void RollbackWaiterLocked(bool isUpdate, const std::optional<Slot> &previousCommitted);

    void RetireSlotLocked(const Slot &slot);
    bool IsRecipientLiveLocked(const sptr<IRemoteObject::DeathRecipient> &recipient) const;
    std::vector<RetiredEntry> CollectRetiredLocked();
    std::vector<RetiredEntry> FinishWaiterLocked();

    void HandleRemoteDied(const sptr<IRemoteObject> &client, uint64_t generation);
    static bool HasAliveObject(const Slot &slot);
    static bool RegisterRecipient(const sptr<IRemoteObject> &object,
        const sptr<IRemoteObject::DeathRecipient> &recipient);
    static void RemoveRecipient(const sptr<IRemoteObject> &object,
        const sptr<IRemoteObject::DeathRecipient> &recipient);
    static void RemoveRecipients(const std::vector<RetiredEntry> &entries);

    // UPDATE, UNSUBSCRIBE and registration waits use this bounded timeout.
    static constexpr int32_t defaultOperationTimeoutMs { 3000 };
    // SUBSCRIBE uses this budget only while the geofence service is offline and may need the 3s SA load.
    // Binder callers wait synchronously and wake immediately when the worker completes or is superseded.
    static constexpr int32_t defaultSubscribeTimeoutMs { 8000 };
    static constexpr int32_t defaultWorkerBlockedTimeoutMs { 10000 };
    // Initial teardown retry exceeds the geofence 5s subscribe retry guard.
    static constexpr int32_t defaultTeardownRetryDelayMs { 6000 };
    static constexpr int32_t maxTeardownRetryDelayMs { 300000 };
    static constexpr int32_t teardownRetryBackoffFactor { 10 };
    static constexpr int32_t maxTeardownRetryAttempts { 3 };
    static constexpr uint64_t initialGeneration { 1 };

    std::mutex mutex_;
    std::condition_variable cond_;
    std::shared_ptr<ExecutorPool> executor_;
    std::optional<Slot> cacheSlot_;
    std::optional<Slot> committedSlot_;
    bool desiredActive_ { false };
    uint64_t desiredGeneration_ { 0 };
    uint64_t lastSubscribedToken_ { 0 };
    uint64_t nextGeneration_ { initialGeneration };
    uint64_t epoch_ { 0 };
    uint64_t completedEpoch_ { 0 };
    int32_t completedResult_ { NativePreferences::RUN_OK };
    bool workerScheduled_ { false };
    int64_t workerStartTimeMs_ { 0 };
    ActionKind workerPlanKind_ { ActionKind::NONE };
    uint64_t workerPlanGeneration_ { 0 };
    int32_t workerBlockedTimeoutMs_ { defaultWorkerBlockedTimeoutMs };
    uint64_t registrationGeneration_ { 0 };
    int32_t activeWaiters_ { 0 };
    int32_t operationTimeoutMs_ { defaultOperationTimeoutMs };
    int32_t subscribeTimeoutMs_ { defaultSubscribeTimeoutMs };
    bool teardownPending_ { false };
    uint64_t teardownGeneration_ { 0 };
    bool teardownRetryScheduled_ { false };
    int32_t teardownRetryDelayMs_ { defaultTeardownRetryDelayMs };
    int32_t teardownRetryAttempts_ { 0 };
    std::vector<RetiredEntry> retired_;
};
} // End of namespace DataFabricAddress
} // End of namespace OHOS
#endif // NAVIGATION_SUBSCRIPTION_STATE_H
