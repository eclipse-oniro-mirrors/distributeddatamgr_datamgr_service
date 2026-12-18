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

#include "data_fabric_address_service_impl.h"

#include <vector>

#include "data_fabric_address_errors.h"
#include "data_fabric_address_event_dfx.h"
#include "data_fabric_address_types.h"
#include "ipc_skeleton.h"
#include "iservice_registry.h"
#include "log_print.h"
#include "navigation_common_utils.h"
#include "navigation_live_view_monitor.h"
#include "navigation_manager.h"
#include "system_ability_definition.h"

#undef LOG_TAG
#define LOG_TAG "DataFabricAddressServiceImpl"

namespace OHOS {
namespace DataFabricAddress {
using namespace DistributedData;
// Maximum count of reference points supported by the commuting scenario
constexpr size_t NAVIGATION_REFERENCE_POINTS_MAX_COUNT { 2 };
// Timeout of the blocking load of the geofence service, same as the geofence client's load timeout.
constexpr int32_t GEOFENCE_LOAD_SA_TIMEOUT_MS { 3000 };

__attribute__((used)) DataFabricAddressServiceImpl::Factory DataFabricAddressServiceImpl::factory_;
DataFabricAddressServiceImpl::BindInfo DataFabricAddressServiceImpl::binderInfo_;
thread_local const IRemoteObject *DataFabricAddressServiceImpl::DeathRecipientGuard::tOperatingObject = nullptr;

DataFabricAddressServiceImpl::Factory::Factory()
{
    ZLOGI("Register data_fabric_address creator.");
    FeatureSystem::GetInstance().RegisterCreator("data_fabric_address", []() {
        return std::make_shared<DataFabricAddressServiceImpl>();
    });
    staticActs_ = std::make_shared<DataFabricAddressStatic>();
    FeatureSystem::GetInstance().RegisterStaticActs("data_fabric_address", staticActs_);
    ZLOGI("Register data_fabric_address creator finished.");
}

DataFabricAddressServiceImpl::Factory::~Factory()
{
}

int32_t DataFabricAddressServiceImpl::OnBind(const BindInfo &bindInfo)
{
    // Keep the executor pool for the static acts, cached statically, see binderInfo_ in the header.
    binderInfo_ = bindInfo;
    return RUN_OK;
}

bool DataFabricAddressServiceImpl::Factory::IsInited()
{
    return staticActs_ && staticActs_->IsAbilityInited();
}

bool DataFabricAddressServiceImpl::DataFabricAddressStatic::IsAbilityInited()
{
    return isInited_.load();
}

int32_t DataFabricAddressServiceImpl::DataFabricAddressStatic::OnSystemAbilityAdded(
    int32_t systemAbilityId, const std::string &deviceId)
{
    ZLOGI("OnSystemAbilityAdded enter, systemAbilityId=%{public}d", systemAbilityId);
    if (systemAbilityId == LOCATION_LOCATOR_SA_ID) {
        if (!isInited_) {
            ZLOGI("All needed system ability has been initialized.");
            isInited_ = true;
        }
    } else if (systemAbilityId == MSDP_GEOFENCE_SERVICE_ID) {
        // The geofence service can be loaded back instead of auto-restart, mark it online again.
        NavigationLiveViewMonitor::GetInstance().SetGeofenceServiceAlive(true);
        ZLOGI("Geofence service added.");
    }
    return RUN_OK;
}

int32_t DataFabricAddressServiceImpl::DataFabricAddressStatic::OnSystemAbilityRemoved(
    int32_t systemAbilityId, const std::string &deviceId)
{
    ZLOGI("OnSystemAbilityRemoved enter, systemAbilityId=%{public}d", systemAbilityId);
    if (systemAbilityId == LOCATION_LOCATOR_SA_ID) {
        isInited_ = false;
        // The location client recovers itself, report the active subscription for DFX.
        bool hadSubscription = NavigationManager::GetInstance().OnLocatorRemoved();
        if (hadSubscription) {
            RADAR_REPORT(NOTIFICATION_EVENT, LOCATOR_DEPENDENCY_LOST, RES_FAILED, "ERROR_CODE",
                LOCATOR_SA_REMOVED);
        }
        ZLOGI("Locator dependency removed, hadSubscription:%{public}d", hadSubscription ? 1 : 0);
    } else if (systemAbilityId == MSDP_GEOFENCE_SERVICE_ID) {
        // 2905 has no auto-restart (sa_profile 2905.json), load it back; the client restores the
        // subscription itself on load.
        NavigationLiveViewMonitor::GetInstance().SetGeofenceServiceAlive(false);
        bool hadSubscription = NavigationManager::GetInstance().OnGeofenceRemoved();
        if (hadSubscription) {
            RADAR_REPORT(NOTIFICATION_EVENT, GEOFENCE_DEPENDENCY_LOST, RES_FAILED, "ERROR_CODE",
                GEOFENCE_SA_REMOVED);
        }
        ZLOGI("Geofence dependency removed, hadSubscription:%{public}d", hadSubscription ? 1 : 0);
        if (!hadSubscription) {
            return RUN_OK;
        }
        // The blocking load runs on the executor pool (OnBind), never on the samgr callback thread.
        if (binderInfo_.executors == nullptr) {
            ZLOGW("No executor bound, skip the geofence service load.");
            return RUN_OK;
        }
        binderInfo_.executors->Execute([]() { LoadGeofenceService(); });
    }
    return RUN_OK;
}

void DataFabricAddressServiceImpl::DataFabricAddressStatic::LoadGeofenceService()
{
    auto manager = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    if (manager == nullptr) {
        ZLOGE("Get system ability manager failed.");
        RADAR_REPORT(NOTIFICATION_EVENT, GEOFENCE_DEPENDENCY_LOST, RES_FAILED, "ERROR_CODE",
            GEOFENCE_SA_LOAD_FAILED);
        return;
    }
    // Blocking load, the caller is freed by the executor pool.
    auto remoteObject = manager->LoadSystemAbility(MSDP_GEOFENCE_SERVICE_ID, GEOFENCE_LOAD_SA_TIMEOUT_MS);
    if (remoteObject == nullptr) {
        ZLOGE("Load geofence service failed.");
        RADAR_REPORT(NOTIFICATION_EVENT, GEOFENCE_DEPENDENCY_LOST, RES_FAILED, "ERROR_CODE",
            GEOFENCE_SA_LOAD_FAILED);
        return;
    }
    ZLOGI("Load geofence service success.");
}

int32_t DataFabricAddressServiceImpl::Subscribe(const DataFabricAddressParams& inputParams,
    sptr<IDataFabricAddressCallback> callback)
{
    ZLOGI("Service Subscribe enter.");
    // Serializes the state transition: a concurrent subscribe must not see the entry before the manager
    // call commits it, and an unsubscribe must not remove it in between.
    std::lock_guard<std::mutex> callLock(subscribeCallMutex_);
    PreparedSubscription prepared;
    {
        // The lock protects the subscription cache only. The navigation manager is called after it is
        // released because it subscribes the geofence and locator services synchronously, and the
        // event reporting is also done outside so that a slow event write never blocks the cache.
        std::lock_guard<std::mutex> lock(subscribersMutex_);
        prepared = PrepareSubscription(inputParams);
    }
    ExecutePendingRemovals(prepared.pendingRemovals);
    if (prepared.status == RUN_OK) {
        CommitSubscription(inputParams, callback, prepared);
    }
    if (prepared.status != RUN_OK) {
        if (!prepared.cleanupGenerations.empty()) {
            // The stale subscription was dropped and this request does not replace it, release the collection.
            ReleaseStaleCollections(prepared.cleanupGenerations);
        }
        RADAR_REPORT(CLIENT_REQUEST, DATA_FABRIC_ADDRESS_SUBSCRIBE, RES_FAILED, "ERROR_CODE",
            prepared.errorCode);
        return prepared.status;
    }

    ActionType actionType = inputParams.locationInfo.actionType;
    int32_t status = NavigationManager::GetInstance().SubscribeNavigationManager(
        actionType, prepared.homePoint, prepared.companyPoint, prepared.callback, prepared.generation);
    FinishSubscribe(inputParams, prepared, status);
    RADAR_REPORT(CLIENT_REQUEST, DATA_FABRIC_ADDRESS_SUBSCRIBE,
        status == RUN_OK ? RES_SUCCESS : RES_FAILED, "ERROR_CODE", status);
    return status;
}

void DataFabricAddressServiceImpl::CommitSubscription(const DataFabricAddressParams& inputParams,
    const sptr<IDataFabricAddressCallback>& callback, PreparedSubscription& prepared)
{
    uint64_t generation = 0;
    if (!AddCallback(inputParams, callback, generation)) {
        prepared.status = INTERNAL_EXCEPTION;
        prepared.errorCode = ADD_CALLBACK_FAILED;
        return;
    }
    prepared.generation = generation;
    prepared.callback = callback;
    // A different callback of the same caller takes over the cached subscription, see AddCallback.
    prepared.replaced = prepared.hasCachedParams &&
        prepared.previousCallback.GetRefPtr() != callback.GetRefPtr();
}

void DataFabricAddressServiceImpl::FinishSubscribe(const DataFabricAddressParams& inputParams,
    const PreparedSubscription& prepared, int32_t status)
{
    if (status != RUN_OK) {
        bool restored = false;
        PendingRemovals pendingRemovals;
        {
            std::lock_guard<std::mutex> lock(subscribersMutex_);
            if (prepared.replaced) {
                restored = RestoreReplacedCallback(inputParams, prepared, pendingRemovals);
            } else if (!prepared.hasCachedParams) {
                RollbackCachedSubscription(inputParams, pendingRemovals);
            }
        }
        ExecutePendingRemovals(pendingRemovals);
        if (restored) {
            // The failed takeover already stopped the collection, re-subscribe the restored owner. The
            // manager call runs without the cache lock but still under the call mutex.
            int32_t restoreStatus = NavigationManager::GetInstance().SubscribeNavigationManager(
                ActionType::SUBSCRIPTION, prepared.homePoint, prepared.companyPoint, prepared.previousCallback,
                prepared.previousGeneration);
            if (restoreStatus != RUN_OK) {
                ZLOGW("Restore the collection of the previous owner failed, ret:%{public}d", restoreStatus);
            }
        }
        if (!prepared.cleanupGenerations.empty()) {
            // The failed subscription rolled back its cache entry, the stale entry dropped before it has no owner.
            ReleaseStaleCollections(prepared.cleanupGenerations);
        }
    } else if (prepared.replaced) {
        PendingRemovals pendingRemovals;
        {
            std::lock_guard<std::mutex> lock(subscribersMutex_);
            RemoveReplacedRecipient(prepared, pendingRemovals);
        }
        ExecutePendingRemovals(pendingRemovals);
    }
}

DataFabricAddressServiceImpl::PreparedSubscription DataFabricAddressServiceImpl::PrepareSubscription(
    const DataFabricAddressParams& inputParams)
{
    PreparedSubscription prepared;
    // A lost death notice leaves a stale entry occupying the slot. Clean it before the request checks so
    // they observe the live state; a rejected request then releases the collection.
    prepared.cleanupGenerations = RemoveDeadSubscriptions(prepared.pendingRemovals);
    prepared.status = CheckSubscribeRequest(inputParams, prepared);
    if (prepared.status != RUN_OK) {
        return prepared;
    }
    // The collectors support a single callback slot, reject a conflicting subscription.
    if (IsSubscriptionOccupied(inputParams)) {
        ZLOGE("The subscription is occupied, only one subscriber is supported.");
        prepared.status = SUBSCRIBE_EXCEPTION;
        prepared.errorCode = ADD_CALLBACK_FAILED;
        return prepared;
    }
    int32_t ret = ValidateParams(inputParams, prepared.homePoint, prepared.companyPoint);
    if (ret != RUN_OK) {
        prepared.status = ret;
        prepared.errorCode = ret;
        return prepared;
    }
    // Read the pre-existing entry before AddCallback replaces it; a failed manager call restores it.
    const auto cachedIter = subscribeCacheMap_.find(inputParams);
    prepared.hasCachedParams = cachedIter != subscribeCacheMap_.end();
    if (prepared.hasCachedParams) {
        prepared.previousCallback = cachedIter->second.callback;
        prepared.previousRecipient = cachedIter->second.cbDeathRecipient;
        prepared.previousGeneration = cachedIter->second.generation;
        prepared.previousToken = cachedIter->second.callerFullTokenId;
    }
    return prepared;
}

// Called with subscribersMutex_ held, it only validates the request and never touches the cache.
int32_t DataFabricAddressServiceImpl::CheckSubscribeRequest(
    const DataFabricAddressParams& inputParams, PreparedSubscription& prepared)
{
    // Out-of-range action never reaches the cache logic, the rejection code is consistent for any caller.
    const int32_t actionValue = static_cast<int32_t>(inputParams.locationInfo.actionType);
    if (actionValue != static_cast<int32_t>(ActionType::SUBSCRIPTION) &&
        actionValue != static_cast<int32_t>(ActionType::UPDATE)) {
        ZLOGE("The action type must be SUBSCRIPTION or UPDATE.");
        prepared.errorCode = PARAMETER_EXCEPTION;
        return PARAMETER_EXCEPTION;
    }
    const bool isUpdate = inputParams.locationInfo.actionType == ActionType::UPDATE;
    if (isUpdate && subscribeCacheMap_.empty()) {
        ZLOGE("The update action requires an existing subscription.");
        prepared.errorCode = UPDATE_WITHOUT_SUBSCRIPTION;
        return ABNORMAL_OPERATION_EXCEPTION;
    }
    if (!isUpdate && !factory_.IsInited()) {
        ZLOGE("System ability not initialized.");
        prepared.errorCode = SYSTEM_ABILITY_NOT_INITED;
        return INTERNAL_EXCEPTION;
    }
    return RUN_OK;
}

// Called with subscribersMutex_ held, it returns a fresh non-zero generation.
uint64_t DataFabricAddressServiceImpl::NextGeneration()
{
    uint64_t generation = nextGeneration_++;
    if (generation == 0) {
        generation = nextGeneration_++;
    }
    return generation;
}

void DataFabricAddressServiceImpl::ReleaseStaleCollections(const std::vector<uint64_t>& generations)
{
    int32_t cleanupStatus = NavigationManager::GetInstance().UnsubscribeStaleCollections(generations);
    if (cleanupStatus != RUN_OK) {
        ZLOGW("Release the collection of the dropped subscription failed, ret:%{public}d", cleanupStatus);
    }
}

// Called with subscribersMutex_ held, it drops the cache entries whose callback is dead.
std::vector<uint64_t> DataFabricAddressServiceImpl::RemoveDeadSubscriptions(PendingRemovals& pendingRemovals)
{
    std::vector<uint64_t> removedGenerations;
    for (auto iter = subscribeCacheMap_.begin(); iter != subscribeCacheMap_.end();) {
        auto &cacheData = iter->second;
        sptr<IRemoteObject> deadObject { nullptr };
        if (cacheData.callback != nullptr) {
            deadObject = cacheData.callback->AsObject();
        }
        if (deadObject != nullptr && deadObject->IsObjectDead()) {
            ZLOGW("The cached callback is dead, clean the stale subscription entry.");
            sptr<IRemoteObject::DeathRecipient> deadRecipient = cacheData.cbDeathRecipient;
            uint64_t deadGeneration = cacheData.generation;
            iter = subscribeCacheMap_.erase(iter);
            removedGenerations.push_back(deadGeneration);
            if (deadRecipient != nullptr) {
                pendingRemovals.emplace_back(deadObject, deadRecipient);
            }
            continue;
        }
        ++iter;
    }
    // The collectors support a single callback slot, so the cache is expected to hold one entry. Only
    // when no live subscription remains are the removed generations returned for the manager cleanup.
    return subscribeCacheMap_.empty() ? removedGenerations : std::vector<uint64_t>();
}

void DataFabricAddressServiceImpl::RollbackCachedSubscription(const DataFabricAddressParams& inputParams,
    PendingRemovals& pendingRemovals)
{
    const auto iter = subscribeCacheMap_.find(inputParams);
    if (iter == subscribeCacheMap_.end()) {
        return;
    }
    sptr<IRemoteObject> object { nullptr };
    if (iter->second.callback != nullptr) {
        object = iter->second.callback->AsObject();
    }
    sptr<IRemoteObject::DeathRecipient> deathRecipient = iter->second.cbDeathRecipient;
    subscribeCacheMap_.erase(iter);
    if (object != nullptr && deathRecipient != nullptr) {
        pendingRemovals.emplace_back(object, deathRecipient);
    }
    ZLOGW("Roll back the cached subscription of the failed subscribe.");
}

bool DataFabricAddressServiceImpl::RestoreReplacedCallback(const DataFabricAddressParams& inputParams,
    const PreparedSubscription& prepared, PendingRemovals& pendingRemovals)
{
    const auto iter = subscribeCacheMap_.find(inputParams);
    if (iter == subscribeCacheMap_.end()) {
        return false;
    }
    sptr<IRemoteObject> object { nullptr };
    if (iter->second.callback != nullptr) {
        object = iter->second.callback->AsObject();
    }
    if (object != nullptr && iter->second.cbDeathRecipient != nullptr) {
        // Drop the recipient of the failed replacement, the previous recipient was never removed.
        pendingRemovals.emplace_back(object, iter->second.cbDeathRecipient);
    }
    sptr<IRemoteObject> previousObject { nullptr };
    if (prepared.previousCallback != nullptr) {
        previousObject = prepared.previousCallback->AsObject();
    }
    if (previousObject == nullptr || previousObject->IsObjectDead()) {
        // The previous owner died in the replacement window, the entry must not be restored.
        subscribeCacheMap_.erase(iter);
        ZLOGW("The previous subscription owner died, drop the entry instead of restoring it.");
        return false;
    }
    iter->second.callback = prepared.previousCallback;
    iter->second.cbDeathRecipient = prepared.previousRecipient;
    iter->second.generation = prepared.previousGeneration;
    iter->second.callerFullTokenId = prepared.previousToken;
    lastSubscribedToken_ = prepared.previousToken;
    ZLOGW("Restore the subscription owner replaced by the failed repeated subscription.");
    return true;
}

void DataFabricAddressServiceImpl::RemoveReplacedRecipient(const PreparedSubscription& prepared,
    PendingRemovals& pendingRemovals)
{
    sptr<IRemoteObject> previousObject { nullptr };
    if (prepared.previousCallback != nullptr) {
        previousObject = prepared.previousCallback->AsObject();
    }
    if (previousObject == nullptr || prepared.previousRecipient == nullptr) {
        return;
    }
    pendingRemovals.emplace_back(previousObject, prepared.previousRecipient);
    ZLOGI("Release the death recipient of the replaced subscription owner.");
}

bool DataFabricAddressServiceImpl::AddCallback(const DataFabricAddressParams& inputParams,
    sptr<IDataFabricAddressCallback> callback, uint64_t& generation)
{
    ZLOGI("Service AddCallback enter.");
    if (inputParams.locationInfo.actionType == ActionType::UPDATE) {
        ZLOGI("The update action do not need to add callback.");
        generation = 0;
        return true;
    }
    SubscriptionAction action = SubscriptionAction::TAKE_OVER;
    {
        std::lock_guard<std::mutex> lock(subscribersMutex_);
        const auto cachedIter = subscribeCacheMap_.find(inputParams);
        if (cachedIter == subscribeCacheMap_.end()) {
            action = SubscriptionAction::ADD;
        } else if (cachedIter->second.callback.GetRefPtr() == callback.GetRefPtr()) {
            ZLOGI("The same callback repeats the subscription, keep the cached entry.");
            // Reuse the cached generation, otherwise the manager would treat the repeat as a new owner and
            // refuse the cached subscription teardown.
            generation = cachedIter->second.generation;
            return true;
        }
    }
    return RegisterAndCommitCallback(inputParams, callback, action, generation);
}

bool DataFabricAddressServiceImpl::RegisterAndCommitCallback(const DataFabricAddressParams& inputParams,
    const sptr<IDataFabricAddressCallback>& callback, SubscriptionAction action, uint64_t& generation)
{
    auto object = callback->AsObject();
    if (object == nullptr) {
        ZLOGE("The callback remote is null.");
        return false;
    }
    // A dead remote gets no death notice, caching it would occupy the single slot with no cleanup path.
    if (object->IsObjectDead()) {
        ZLOGE("The callback remote is already dead.");
        return false;
    }
    sptr<DeathRecipientListener> recipient { nullptr };
    if (!CreateAndRegisterDeathRecipient(object, recipient)) {
        return false;
    }
    {
        std::lock_guard<std::mutex> lock(subscribersMutex_);
        if (action == SubscriptionAction::ADD) {
            if (AddNewSubscription(inputParams, callback, recipient, generation)) {
                return true;
            }
        } else {
            const auto cachedIter = subscribeCacheMap_.find(inputParams);
            if (cachedIter != subscribeCacheMap_.end()) {
                TakeOverCachedSubscription(callback, recipient, cachedIter->second, generation);
                return true;
            }
        }
    }
    // The cache changed while the death recipient was registered, the recipient must not leak.
    UnregisterDeathRecipient(object, recipient);
    ZLOGE("Failed to cache the subscription.");
    return false;
}

bool DataFabricAddressServiceImpl::AddNewSubscription(const DataFabricAddressParams& inputParams,
    sptr<IDataFabricAddressCallback> callback, const sptr<DeathRecipientListener>& recipient,
    uint64_t& generation)
{
    const uint64_t callerToken = IPCSkeleton::GetCallingFullTokenID();
    // The fresh generation lets the manager refuse the teardown of a replaced entry.
    const uint64_t newGeneration = NextGeneration();
    if (!subscribeCacheMap_.emplace(inputParams, SubscribeCacheData{recipient, callback,
        callerToken, newGeneration}).second) {
        ZLOGE("Failed to cache the subscription.");
        return false;
    }
    generation = newGeneration;
    // Only the last owner may retry the manager tear down after its cache entry was removed.
    lastSubscribedToken_ = callerToken;
    ZLOGI("Service AddCallback exit.");
    return true;
}

void DataFabricAddressServiceImpl::TakeOverCachedSubscription(sptr<IDataFabricAddressCallback> callback,
    const sptr<DeathRecipientListener>& recipient, SubscribeCacheData& cacheData, uint64_t& generation)
{
    // The new recipient is registered on the new callback's remote, the previous recipient stays on the
    // previous remote until commit. Production callbacks are distinct proxies, so they never share a
    // remote; a shared remote would require the proxy to support multiple recipients.
    cacheData.callback = callback;
    cacheData.cbDeathRecipient = recipient;
    cacheData.callerFullTokenId = IPCSkeleton::GetCallingFullTokenID();
    cacheData.generation = NextGeneration();
    generation = cacheData.generation;
    lastSubscribedToken_ = cacheData.callerFullTokenId;
    ZLOGI("The cached subscription is taken over by the latest callback.");
}

void DataFabricAddressServiceImpl::ExecutePendingRemovals(const PendingRemovals& pendingRemovals)
{
    for (const auto &removal : pendingRemovals) {
        UnregisterDeathRecipient(removal.first, removal.second);
    }
}

bool DataFabricAddressServiceImpl::CreateAndRegisterDeathRecipient(const sptr<IRemoteObject>& object,
    sptr<DeathRecipientListener>& recipient)
{
    recipient = new (std::nothrow) DeathRecipientListener(weak_from_this());
    if (recipient == nullptr) {
        ZLOGE("Failed to create cbDeathRecipient.");
        return false;
    }
    // A synchronous obituary may be delivered when the remote died in the check-register window. The entry
    // is not cached yet, OnRemoteDied ignores it; the liveness re-check below decides whether to commit.
    if (!RegisterDeathRecipient(object, recipient)) {
        // Failed registration means OnRemoteDied never runs, committing the cache would leave the slot occupied.
        ZLOGE("Failed to register the death recipient, the callback remote is dead.");
        return false;
    }
    // The remote may die between the alive check and the registration, do not cache an entry no notice can clean.
    if (object->IsObjectDead()) {
        UnregisterDeathRecipient(object, recipient);
        ZLOGE("The callback remote died before the subscription was committed.");
        return false;
    }
    return true;
}

bool DataFabricAddressServiceImpl::RegisterDeathRecipient(const sptr<IRemoteObject>& object,
    const sptr<IRemoteObject::DeathRecipient>& recipient)
{
    DeathRecipientGuard guard(object.GetRefPtr());
    return object->AddDeathRecipient(recipient);
}

void DataFabricAddressServiceImpl::UnregisterDeathRecipient(const sptr<IRemoteObject>& object,
    const sptr<IRemoteObject::DeathRecipient>& recipient)
{
    DeathRecipientGuard guard(object.GetRefPtr());
    object->RemoveDeathRecipient(recipient);
}

bool DataFabricAddressServiceImpl::IsSubscriptionOccupied(const DataFabricAddressParams& inputParams) const
{
    if (subscribeCacheMap_.empty()) {
        // Nothing is cached, the subscription or the update can rebuild the state freely.
        return false;
    }
    const uint64_t callerToken = IPCSkeleton::GetCallingFullTokenID();
    if (inputParams.locationInfo.actionType == ActionType::UPDATE) {
        // Points are part of the cache key, so an update with new points is matched by the caller.
        for (const auto &entry : subscribeCacheMap_) {
            if (entry.second.callerFullTokenId != callerToken) {
                ZLOGW("The subscription is owned by another caller.");
                return true;
            }
        }
        return false;
    }
    // A repeated subscription is accepted only for the cached params of the same caller.
    const auto iter = subscribeCacheMap_.find(inputParams);
    if (iter != subscribeCacheMap_.end() && iter->second.callerFullTokenId == callerToken) {
        return false;
    }
    ZLOGW("The subscription is occupied, the params or the caller does not match the cached subscription.");
    return true;
}

int32_t DataFabricAddressServiceImpl::Unsubscribe(const DataFabricAddressParams& inputParams)
{
    ZLOGI("Service Unsubscribe enter.");
    // Serialize with Subscribe so the removal cannot interleave with a subscribe committing the subscription.
    std::lock_guard<std::mutex> callLock(subscribeCallMutex_);
    sptr<IRemoteObject> callbackObject { nullptr };
    sptr<IRemoteObject::DeathRecipient> deathRecipient { nullptr };
    int32_t result = RUN_OK;
    int32_t errorCode = INTERNAL_EXCEPTION;
    bool removed = false;
    UnsubscribeMode mode = UnsubscribeMode::NORMAL;
    uint64_t generation = 0;
    {
        std::lock_guard<std::mutex> lock(subscribersMutex_);
        if (!factory_.IsInited()) {
            // The locator is not required to tear the subscription down.
            ZLOGW("Unsubscribe before the locator is inited, tear the subscription down anyway.");
        }
        result = RemoveCallback(inputParams, callbackObject, deathRecipient, removed, generation, mode);
        if (result != RUN_OK) {
            errorCode = REMOVE_CALLBACK_FAILED;
        }
    }
    if (result != RUN_OK) {
        // The event is reported outside the cache lock, the write may block.
        RADAR_REPORT(CLIENT_REQUEST, DATA_FABRIC_ADDRESS_UNSUBSCRIBE, RES_FAILED, "ERROR_CODE", errorCode);
        return result;
    }
    if (!removed) {
        // The caller does not own the subscription, it must not stop the collection of another caller.
        ZLOGI("Service Unsubscribe exit, the caller does not own the subscription.");
        RADAR_REPORT(CLIENT_REQUEST, DATA_FABRIC_ADDRESS_UNSUBSCRIBE, RES_SUCCESS);
        return RUN_OK;
    }

    if (callbackObject != nullptr) {
        UnregisterDeathRecipient(callbackObject, deathRecipient);
    }
    int32_t status = RUN_OK;
    if (mode == UnsubscribeMode::RETRY) {
        status = NavigationManager::GetInstance().RetryUnsubscribeNavigationManager();
    } else {
        status = NavigationManager::GetInstance().UnsubscribeNavigationManager(generation);
    }
    RADAR_REPORT(CLIENT_REQUEST, DATA_FABRIC_ADDRESS_UNSUBSCRIBE,
        status == RUN_OK ? RES_SUCCESS : RES_FAILED, "ERROR_CODE", status);
    return status;
}

int32_t DataFabricAddressServiceImpl::RemoveCallback(const DataFabricAddressParams& inputParams,
    sptr<IRemoteObject>& callbackObject, sptr<IRemoteObject::DeathRecipient>& deathRecipient, bool& removed,
    uint64_t& generation, UnsubscribeMode& mode)
{
    ZLOGI("Service RemoveCallback enter.");
    removed = false;
    mode = UnsubscribeMode::NORMAL;
    generation = 0;
    const auto iter = subscribeCacheMap_.find(inputParams);
    if (iter == subscribeCacheMap_.end()) {
        // The first unsubscribe removed the entry before the tear down, only the last owner may retry.
        removed = IPCSkeleton::GetCallingFullTokenID() == lastSubscribedToken_;
        if (removed) {
            mode = UnsubscribeMode::RETRY;
            ZLOGW("The params are not cached, only the owner retries the tear down.");
        } else {
            ZLOGW("The inputParams not exist in the subscribeCacheMap_, treat as already unsubscribed.");
        }
        return RUN_OK;
    }
    auto &cacheData = iter->second;
    if (cacheData.callerFullTokenId != IPCSkeleton::GetCallingFullTokenID()) {
        ZLOGE("The caller is not the origin subscriber of the params, can not remove the callback.");
        return UNSUBSCRIBE_EXCEPTION;
    }
    if (cacheData.callback != nullptr && cacheData.cbDeathRecipient != nullptr) {
        callbackObject = cacheData.callback->AsObject();
        deathRecipient = cacheData.cbDeathRecipient;
    }
    generation = cacheData.generation;
    subscribeCacheMap_.erase(iter);
    removed = true;
    ZLOGI("Service RemoveCallback exit.");
    return RUN_OK;
}

int32_t DataFabricAddressServiceImpl::ValidateParams(const DataFabricAddressParams &inputParams,
    NativePreferences::LocationPoint& homePoint, NativePreferences::LocationPoint& companyPoint)
{
    if (inputParams.scenarioType != BusinessScenario::SCENARIO_NAVIGATION_COMMUTE) {
        ZLOGE("The scenario type must be 'SCENARIO_NAVIGATION_COMMUTE' from BusinessScenario enum.");
        return NativePreferences::ABNORMAL_OPERATION_EXCEPTION;
    }
    // The Unmarshal covers the binder path, the in-process check covers the internal calls.
    const int32_t actionValue = static_cast<int32_t>(inputParams.locationInfo.actionType);
    if (actionValue != static_cast<int32_t>(ActionType::SUBSCRIPTION) &&
        actionValue != static_cast<int32_t>(ActionType::UPDATE)) {
        ZLOGE("The action type must be SUBSCRIPTION or UPDATE.");
        return NativePreferences::PARAMETER_EXCEPTION;
    }

    // The commuting scenario requires only 2 coordinate points
    size_t pointCount = inputParams.locationInfo.points.size();
    if (pointCount != NAVIGATION_REFERENCE_POINTS_MAX_COUNT) {
        ZLOGE("The SCENARIO_NAVIGATION_COMMUTE reference points count must be %{public}zu",
            NAVIGATION_REFERENCE_POINTS_MAX_COUNT);
        return NativePreferences::PARAMETER_EXCEPTION;
    }

    int32_t obtainError = ObtainWgs84ReferencePoints(inputParams.locationInfo, homePoint, companyPoint);
    if (obtainError != NativePreferences::RUN_OK) {
        return obtainError;
    }

    // Home-company distance: too short a distance does not support the navigation service.
    return IsSupportedCommuteDistance(homePoint, companyPoint);
}

int32_t DataFabricAddressServiceImpl::ObtainWgs84ReferencePoints(const ReferenceLocationInfo &referenceInfo,
    NativePreferences::LocationPoint& homePoint, NativePreferences::LocationPoint& companyPoint)
{
    ZLOGI("ObtainWgs84ReferencePoints enter.");
    bool hasHomePoint = false;
    LocationInfo homePointInfo;
    bool hasCompanyPoint = false;
    LocationInfo companyPointInfo;
    for (size_t i = 0; i < referenceInfo.points.size(); i++) {
        LocationInfo locationPointInfo = referenceInfo.points[i];
        LabelType labelType = locationPointInfo.labelType;
        if (labelType == LabelType::HOME) {
            homePointInfo = locationPointInfo;
            hasHomePoint = true;
        } else if (labelType == LabelType::COMPANY) {
            companyPointInfo = locationPointInfo;
            hasCompanyPoint = true;
        }
    }
    if (!hasHomePoint || !hasCompanyPoint) {
        ZLOGE("The input reference points are missing home or company location info.");
        return NativePreferences::PARAMETER_EXCEPTION;
    }

    homePoint = homePointInfo.locationPoint;
    if (homePointInfo.coordinateSystemType == NativePreferences::CoordinateSystemType::GCJ02) {
        ZLOGI("The input home point coordinate system is gcj02.");
        NativePreferences::LocationPoint homePointGcj02 = homePointInfo.locationPoint;
        if (!NavigationCommonUtil::Gcj02ToWgs84(homePointGcj02, homePoint)) {
            ZLOGE("The input home reference point coordinate system transform failed, the input latitude="
                "%{private}.6f, longitude=%{private}.6f", homePointGcj02.latitude, homePointGcj02.longitude);
            return NativePreferences::INTERNAL_EXCEPTION;
        }
    }

    companyPoint = companyPointInfo.locationPoint;
    if (companyPointInfo.coordinateSystemType == NativePreferences::CoordinateSystemType::GCJ02) {
        ZLOGI("The input company point coordinate system is gcj02.");
        NativePreferences::LocationPoint companyPointGcj02 = companyPointInfo.locationPoint;
        if (!NavigationCommonUtil::Gcj02ToWgs84(companyPointGcj02, companyPoint)) {
            ZLOGE("The input company reference point coordinate system transform failed, the input latitude="
                "%{private}.6f, longitude=%{private}.6f", companyPointGcj02.latitude, companyPointGcj02.longitude);
            return NativePreferences::INTERNAL_EXCEPTION;
        }
    }
    return NativePreferences::RUN_OK;
}

int32_t DataFabricAddressServiceImpl::IsSupportedCommuteDistance(const NativePreferences::LocationPoint& homePoint,
    const NativePreferences::LocationPoint& companyPoint)
{
    ZLOGI("IsSupportedCommuteDistance enter.");
    // The commute scenario requires the home-company distance to be greater than the minimum.
    double distance = 0.0;
    if (!NavigationCommonUtil::GetDistance(homePoint, companyPoint, distance)) {
        ZLOGE("Failed to get distance.");
        return NativePreferences::INTERNAL_EXCEPTION;
    }

    double minSupportedDistance = DEFAULT_MIN_SUPPORTED_COMMUTE_DISTANCE;
    if (distance > minSupportedDistance) {
        return NativePreferences::RUN_OK;
    }
    ZLOGE("The distance between home and the company is too short, this operation is not supported, the input home"
        " latitude=%{private}.6f, longitude=%{private}.6f, company latitude=%{private}.6f, longitude=%{private}.6f"
        ", distance=%{private}.2f", homePoint.latitude, homePoint.longitude, companyPoint.latitude,
        companyPoint.longitude, distance);
    return NativePreferences::ABNORMAL_OPERATION_EXCEPTION;
}

void DataFabricAddressServiceImpl::DeathRecipientListener::OnRemoteDied(const wptr<IRemoteObject> &remote)
{
    ZLOGI("Recv death notice.");
    sptr<IRemoteObject> client = remote.promote();
    if (client == nullptr) {
        ZLOGW("The remote promote is null.");
        return;
    }
    if (DataFabricAddressServiceImpl::DeathRecipientGuard::IsOperatingOn(client.GetRefPtr())) {
        // A synchronous death notice of the registration or removal in progress, the caller owns the state.
        ZLOGW("The callback remote died during the death recipient operation, skip the cleanup.");
        return;
    }
    auto service = service_.lock();
    if (service == nullptr) {
        ZLOGW("The service has been destroyed.");
        return;
    }
    // Serialize with Subscribe/Unsubscribe so the death cleanup cannot interleave with a transition.
    std::lock_guard<std::mutex> callLock(service->subscribeCallMutex_);
    std::vector<sptr<IRemoteObject::DeathRecipient>> toRemove;
    bool needTeardown = false;
    uint64_t removedGeneration = 0;
    {
        std::lock_guard<std::mutex> lock(service->subscribersMutex_);
        needTeardown = service->RemoveDeadSubscriberEntries(client, toRemove, removedGeneration);
    }
    for (auto &deathRecipient : toRemove) {
        service->UnregisterDeathRecipient(client, deathRecipient);
    }
    if (!needTeardown) {
        return;
    }
    // Called outside the cache lock because the manager tears the dependencies down synchronously. The
    // removed generation lets the manager refuse a teardown which raced with a replacement subscription.
    int32_t ret = NavigationManager::GetInstance().UnsubscribeNavigationManager(removedGeneration);
    if (ret != RUN_OK) {
        ZLOGW("Unsubscribe the navigation manager of the dead subscriber failed, ret:%{public}d", ret);
    }
}

// Called with subscribersMutex_ held, it drops the entries of the dead remote.
bool DataFabricAddressServiceImpl::RemoveDeadSubscriberEntries(const sptr<IRemoteObject>& client,
    std::vector<sptr<IRemoteObject::DeathRecipient>>& toRemove, uint64_t& removedGeneration)
{
    bool ownerRemoved = false;
    auto iter = subscribeCacheMap_.begin();
    while (iter != subscribeCacheMap_.end()) {
        auto &cacheData = iter->second;
        if (cacheData.callback == nullptr || cacheData.cbDeathRecipient == nullptr) {
            ZLOGW("The cached callback or cbDeathRecipient is null, remove it from cache map.");
            iter = subscribeCacheMap_.erase(iter);
            continue;
        }
        if (cacheData.callback->AsObject() == client) {
            ZLOGI("The callback will be remove.");
            ownerRemoved = true;
            toRemove.push_back(cacheData.cbDeathRecipient);
            removedGeneration = cacheData.generation;
            iter = subscribeCacheMap_.erase(iter);
            continue;
        }
        ++iter;
    }
    // The collection must not outlive its only subscriber, otherwise the passive location and the
    // live view callbacks keep running while the reports can never be delivered.
    return ownerRemoved && subscribeCacheMap_.empty();
}
} // End of namespace DataFabricAddress
} // End of namespace OHOS
