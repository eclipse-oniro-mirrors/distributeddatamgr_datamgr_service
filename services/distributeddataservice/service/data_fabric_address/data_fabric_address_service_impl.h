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

#ifndef DATA_FABRIC_ADDRESS_SERVICE_IMPL_H
#define DATA_FABRIC_ADDRESS_SERVICE_IMPL_H

#include <cstdint>
#include <list>
#include <map>
#include <utility>
#include <vector>

#include "data_fabric_address_callback.h"
#include "data_fabric_address_errors.h"
#include "data_fabric_address_service_stub.h"
#include "feature/feature_system.h"

namespace OHOS {
namespace DataFabricAddress {
using namespace DistributedData;
using FeatureSystem = DistributedData::FeatureSystem;

class DataFabricAddressServiceImpl : public DataFabricAddressServiceStub,
    public std::enable_shared_from_this<DataFabricAddressServiceImpl> {
public:
    DataFabricAddressServiceImpl() = default;
    ~DataFabricAddressServiceImpl() = default;
    int32_t Subscribe(const DataFabricAddressParams& inputParams,
        sptr<IDataFabricAddressCallback> callback) override;
    int32_t Unsubscribe(const DataFabricAddressParams& inputParams) override;
    int32_t OnBind(const BindInfo &bindInfo) override;
private:
    using PendingRemovals =
        std::vector<std::pair<sptr<IRemoteObject>, sptr<IRemoteObject::DeathRecipient>>>;
    enum class SubscriptionAction {
        ADD,
        TAKE_OVER,
    };
    enum class UnsubscribeMode {
        NORMAL,
        RETRY,
    };
    enum class RemovalOutcome {
        REMOVED,
        NOT_OWNER,
        NOT_CACHED,
    };
    // Tracks the remote object whose death recipient is being registered or removed on this thread, so a
    // synchronous death notice delivered by that call does not reenter the call mutexes held by the caller.
    class DeathRecipientGuard {
    public:
        explicit DeathRecipientGuard(const IRemoteObject *object) : previous_(tOperatingObject)
        {
            tOperatingObject = object;
        }
        ~DeathRecipientGuard()
        {
            tOperatingObject = previous_;
        }
        DeathRecipientGuard(const DeathRecipientGuard &) = delete;
        DeathRecipientGuard &operator=(const DeathRecipientGuard &) = delete;
        static bool IsOperatingOn(const IRemoteObject *object)
        {
            return tOperatingObject == object;
        }
    private:
        const IRemoteObject *previous_;
        static thread_local const IRemoteObject *tOperatingObject;
    };
    class DeathRecipientListener : public IRemoteObject::DeathRecipient {
    public:
        explicit DeathRecipientListener(
            const std::weak_ptr<DataFabricAddressServiceImpl> &service) : service_(service) {}
        virtual ~DeathRecipientListener() = default;
        virtual void OnRemoteDied(const wptr<IRemoteObject> &object);
    private:
        std::weak_ptr<DataFabricAddressServiceImpl> service_;
    };
    struct SubscribeCacheData {
        sptr<IRemoteObject::DeathRecipient> cbDeathRecipient { nullptr };
        sptr<IDataFabricAddressCallback> callback { nullptr };
        uint64_t callerFullTokenId { 0 };
        uint64_t generation { 0 };
    };
    struct PreparedSubscription {
        int32_t status { NativePreferences::RUN_OK };
        int32_t errorCode { NativePreferences::INTERNAL_EXCEPTION };
        bool hasCachedParams { false };
        uint64_t generation { 0 };
        // Generations of the stale entries dropped before the request checks, non-empty only when no live
        // subscription remains. A failed request releases the collection with it.
        std::vector<uint64_t> cleanupGenerations;
        PendingRemovals pendingRemovals;
        NativePreferences::LocationPoint homePoint;
        NativePreferences::LocationPoint companyPoint;
        sptr<IDataFabricAddressCallback> callback { nullptr };
        // The owner replaced by a repeated subscription, restored when the manager fails. Its recipient
        // stays registered until the replacement commits.
        bool replaced { false };
        sptr<IDataFabricAddressCallback> previousCallback { nullptr };
        sptr<IRemoteObject::DeathRecipient> previousRecipient { nullptr };
        uint64_t previousGeneration { 0 };
        uint64_t previousToken { 0 };
    };
    class DataFabricAddressStatic : public DistributedData::StaticActs {
    public:
        ~DataFabricAddressStatic() override {};
        bool IsAbilityInited();
        int32_t OnSystemAbilityAdded(int32_t systemAbilityId, const std::string &deviceId) override;
        int32_t OnSystemAbilityRemoved(int32_t systemAbilityId, const std::string &deviceId) override;
        // Loads the geofence service back after it was killed, the client restores the subscription.
        static void LoadGeofenceService();
    private:
        std::atomic<bool> isInited_ { false };
    };
    class Factory {
    public:
        Factory();
        ~Factory();
        bool IsInited();
    private:
        std::shared_ptr<DataFabricAddressStatic> staticActs_;
    };
    static Factory factory_;
    // Executor bound to the feature. Cached statically because the geofence SA callbacks run on the
    // static acts, which outlive the lazily created service instance (same as data_share).
    static BindInfo binderInfo_;
    int32_t ValidateParams(const DataFabricAddressParams &inputParams, NativePreferences::LocationPoint& homePoint,
        NativePreferences::LocationPoint& companyPoint);
    bool AddCallback(const DataFabricAddressParams& inputParams, sptr<IDataFabricAddressCallback> callback,
        uint64_t& generation);
    bool RegisterAndCommitCallback(const DataFabricAddressParams& inputParams,
        const sptr<IDataFabricAddressCallback>& callback, SubscriptionAction action, uint64_t& generation);
    void CommitSubscription(const DataFabricAddressParams& inputParams,
        const sptr<IDataFabricAddressCallback>& callback, PreparedSubscription& prepared);
    void FinishSubscribe(const DataFabricAddressParams& inputParams, const PreparedSubscription& prepared,
        int32_t status);
    // Called with subscribersMutex_ held, it caches a new subscription with the pre-registered recipient.
    bool AddNewSubscription(const DataFabricAddressParams& inputParams,
        sptr<IDataFabricAddressCallback> callback, const sptr<DeathRecipientListener>& recipient,
        uint64_t& generation);
    // Called with subscribersMutex_ held, it replaces the cached owner with the pre-registered recipient.
    void TakeOverCachedSubscription(sptr<IDataFabricAddressCallback> callback,
        const sptr<DeathRecipientListener>& recipient, SubscribeCacheData& cacheData, uint64_t& generation);
    // It registers the death recipient and re-checks the remote liveness, called without subscribersMutex_.
    bool CreateAndRegisterDeathRecipient(const sptr<IRemoteObject>& object,
        sptr<DeathRecipientListener>& recipient);
    bool RegisterDeathRecipient(const sptr<IRemoteObject>& object,
        const sptr<IRemoteObject::DeathRecipient>& recipient);
    void UnregisterDeathRecipient(const sptr<IRemoteObject>& object,
        const sptr<IRemoteObject::DeathRecipient>& recipient);
    void ExecutePendingRemovals(const PendingRemovals& pendingRemovals);
    // Called with subscribersMutex_ held, it returns a fresh non-zero generation.
    uint64_t NextGeneration();
    void ReleaseStaleCollections(const std::vector<uint64_t>& generations);
    // Called with subscribersMutex_ held, it only prepares the subscription cache and never calls the
    // navigation manager.
    PreparedSubscription PrepareSubscription(const DataFabricAddressParams& inputParams);
    // Called with subscribersMutex_ held, it validates the request and fills the error code on failure.
    int32_t CheckSubscribeRequest(const DataFabricAddressParams& inputParams, PreparedSubscription& prepared);
    // Called with subscribersMutex_ held, it drops dead entries and returns their generations when no live
    // subscription remains, otherwise an empty list. The recipients to remove are appended to the caller.
    std::vector<uint64_t> RemoveDeadSubscriptions(PendingRemovals& pendingRemovals);
    // Called with subscribersMutex_ held, it drops the entries of the dead remote and reports whether the
    // collection lost its only subscriber.
    bool RemoveDeadSubscriberEntries(const sptr<IRemoteObject>& client,
        std::vector<sptr<IRemoteObject::DeathRecipient>>& toRemove, uint64_t& removedGeneration);
    bool IsSubscriptionOccupied(const DataFabricAddressParams& inputParams) const;
    void RollbackCachedSubscription(const DataFabricAddressParams& inputParams, PendingRemovals& pendingRemovals);
    // Called with subscribersMutex_ held, it restores the owner replaced by a failed repeated subscription.
    // Returns false when the previous owner died in the replacement window and the entry was dropped.
    bool RestoreReplacedCallback(const DataFabricAddressParams& inputParams,
        const PreparedSubscription& prepared, PendingRemovals& pendingRemovals);
    // Called with subscribersMutex_ held, it collects the replaced owner's recipient once committed.
    void RemoveReplacedRecipient(const PreparedSubscription& prepared, PendingRemovals& pendingRemovals);
    // Called with subscribersMutex_ held, it removes the cached subscription and returns the removal outcome.
    RemovalOutcome RemoveCallback(const DataFabricAddressParams& inputParams, SubscribeCacheData& removedEntry);
    int32_t HandleMissingSubscription(UnsubscribeMode mode);
    void ReleaseRemovedCallback(const SubscribeCacheData& removedEntry);
    void ReportUnsubscribeResult(int32_t status);
    int32_t ObtainWgs84ReferencePoints(const ReferenceLocationInfo &referenceInfo,
        NativePreferences::LocationPoint& homePoint, NativePreferences::LocationPoint& companyPoint);
    int32_t IsSupportedCommuteDistance(const NativePreferences::LocationPoint& homePoint,
        const NativePreferences::LocationPoint& companyPoint);

    std::mutex subscribersMutex_;
    // Serializes the subscription state transitions: the manager call runs outside subscribersMutex_, so a
    // concurrent call must not act on an entry which this call is about to roll back or remove. It is held
    // across the synchronous manager call, so a slow dependency also delays other transitions and death
    // cleanup.
    std::mutex subscribeCallMutex_;
    std::map<DataFabricAddressParams, SubscribeCacheData> subscribeCacheMap_;
    // The caller token of the last cached subscription. An unsubscription which misses the cache may only
    // tear the navigation manager down when it comes from this caller, otherwise any caller could stop the
    // collection of the current subscriber with arbitrary params.
    uint64_t lastSubscribedToken_ { 0 };
    // Generation of the last cached subscription, compared by the manager to refuse the teardown of a
    // replaced entry.
    uint64_t nextGeneration_ { 1 };
};
} // End of namespace DataFabricAddress
} // End of namespace OHOS
#endif // DATA_FABRIC_ADDRESS_SERVICE_IMPL_H
