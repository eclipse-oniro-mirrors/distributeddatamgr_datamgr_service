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
    class DeathRecipientListener : public IRemoteObject::DeathRecipient {
    public:
        explicit DeathRecipientListener(
            const std::weak_ptr<DataFabricAddressServiceImpl> &service) : service_(service) {}
        virtual ~DeathRecipientListener() = default;
        virtual void OnRemoteDied(const wptr<IRemoteObject> &object);
    private:
        std::weak_ptr<DataFabricAddressServiceImpl> service_;
    };
    // Set while the current thread is inside AddDeathRecipient. A synchronous death notice raised from the
    // registration must not take the call mutexes held by the registration path.
    static thread_local bool tRegisteringDeathRecipient;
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
        // Generation of the stale entries dropped before the request checks, non-zero only when no live
        // subscription remains. A rejected request releases the collection with it.
        uint64_t cleanupGeneration { 0 };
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
    // Called with subscribersMutex_ held, it caches a new subscription and its death recipient.
    bool AddNewSubscription(const DataFabricAddressParams& inputParams,
        sptr<IDataFabricAddressCallback> callback, uint64_t& generation);
    // Called with subscribersMutex_ held, it replaces the cached owner with the latest callback.
    bool TakeOverCachedSubscription(sptr<IDataFabricAddressCallback> callback, SubscribeCacheData& cacheData,
        uint64_t& generation);
    // Called with subscribersMutex_ held, it registers the death recipient and re-checks the remote liveness.
    bool CreateAndRegisterDeathRecipient(const sptr<IRemoteObject>& object,
        sptr<DeathRecipientListener>& recipient);
    // Called with subscribersMutex_ held, it only prepares the subscription cache and never calls the
    // navigation manager.
    PreparedSubscription PrepareSubscription(const DataFabricAddressParams& inputParams,
        const sptr<IDataFabricAddressCallback>& callback);
    // Called with subscribersMutex_ held, it validates the request and fills the error code on failure.
    int32_t CheckSubscribeRequest(const DataFabricAddressParams& inputParams, PreparedSubscription& prepared);
    // Called with subscribersMutex_ held, it drops dead entries and returns the highest removed generation
    // when no live subscription remains, otherwise 0.
    uint64_t RemoveDeadSubscriptions();
    // Called with subscribersMutex_ held, it drops the entries of the dead remote and reports whether the
    // collection lost its only subscriber.
    bool RemoveDeadSubscriberEntries(const sptr<IRemoteObject>& client,
        std::vector<sptr<IRemoteObject::DeathRecipient>>& toRemove, uint64_t& removedGeneration);
    bool IsSubscriptionOccupied(const DataFabricAddressParams& inputParams) const;
    void RollbackCachedSubscription(const DataFabricAddressParams& inputParams);
    // Called with subscribersMutex_ held, it restores the owner replaced by a failed repeated subscription.
    // Returns false when the previous owner died in the replacement window and the entry was dropped.
    bool RestoreReplacedCallback(const DataFabricAddressParams& inputParams,
        const PreparedSubscription& prepared);
    // Called with subscribersMutex_ held, it releases the replaced owner's recipient once committed.
    void RemoveReplacedRecipient(const PreparedSubscription& prepared);
    int32_t RemoveCallback(const DataFabricAddressParams& inputParams, sptr<IRemoteObject>& callbackObject,
        sptr<IRemoteObject::DeathRecipient>& deathRecipient, bool& removed, uint64_t& generation);
    int32_t ObtainWgs84ReferencePoints(const ReferenceLocationInfo &referenceInfo,
        NativePreferences::LocationPoint& homePoint, NativePreferences::LocationPoint& companyPoint);
    int32_t IsSupportedCommuteDistance(const NativePreferences::LocationPoint& homePoint,
        const NativePreferences::LocationPoint& companyPoint);

    std::mutex subscribersMutex_;
    // Serializes the subscription state transitions: the manager call runs outside subscribersMutex_, so a
    // concurrent call must not act on an entry which this call is about to roll back or remove.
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
