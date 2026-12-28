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

#include "navigation_live_view_monitor.h"

#include <cinttypes>
#include <dlfcn.h>

#include <new>
#include <utility>

#include "data_fabric_address_errors.h"
#include "data_fabric_address_event_dfx.h"
#include "log_print.h"
#include "navigation_common_utils.h"

#undef LOG_TAG
#define LOG_TAG "NavigationLiveViewMonitor"

namespace OHOS {
namespace DataFabricAddress {
using namespace DistributedData;
const size_t WAYPOINT_MIN_SIZE = 2;
const size_t WAYPOINT_MAX_SIZE = WaypointPolicy::MAX_REPORT_COUNT;
const size_t REPORT_MAX_SIZE = 10240;
// The live view may never deliver an end event, so an active record older than this is treated as
// stale and dropped by the next navigation start.
constexpr int64_t STALE_NAVIGATION_SECONDS = 6 * 60 * 60;
constexpr double DEFAULT_INVALID_LAT_VALUE = 100.0;
constexpr double DEFAULT_INVALID_LNG_VALUE = 200.0;

namespace {
constexpr const char *GEOFENCE_CLIENT_SO_PATH = "/system/lib64/platformsdk/libgeofence_client.z.so";
constexpr const char *SUBSCRIBE_LIVE_VIEW_FUNC_NAME = "CSubscribeLiveView";
constexpr const char *UNSUBSCRIBE_LIVE_VIEW_FUNC_NAME = "CUnsubscribeLiveView";

using SubscribeLiveViewFunc = int32_t (*)(const sptr<IRemoteObject> &);
using UnsubscribeLiveViewFunc = int32_t (*)();

std::mutex g_dlopenMutex;
void *g_geofenceHandle = nullptr;
SubscribeLiveViewFunc g_subscribeLiveViewFunc = nullptr;
UnsubscribeLiveViewFunc g_unsubscribeLiveViewFunc = nullptr;
std::atomic<uint64_t> g_nextObserverId { 1 };

int32_t LoadGeofenceLiveViewApi()
{
    std::lock_guard<std::mutex> lock(g_dlopenMutex);
    if (g_geofenceHandle != nullptr) {
        return NativePreferences::RUN_OK;
    }
    void *handle = dlopen(GEOFENCE_CLIENT_SO_PATH, RTLD_LAZY);
    if (handle == nullptr) {
        ZLOGE("dlopen geofence client failed, error:%{public}s", dlerror());
        return NativePreferences::INTERNAL_EXCEPTION;
    }
    SubscribeLiveViewFunc subscribeFunc = reinterpret_cast<SubscribeLiveViewFunc>(
        dlsym(handle, SUBSCRIBE_LIVE_VIEW_FUNC_NAME));
    UnsubscribeLiveViewFunc unsubscribeFunc = reinterpret_cast<UnsubscribeLiveViewFunc>(
        dlsym(handle, UNSUBSCRIBE_LIVE_VIEW_FUNC_NAME));
    if (subscribeFunc == nullptr || unsubscribeFunc == nullptr) {
        ZLOGE("dlsym live view api failed, error:%{public}s", dlerror());
        dlclose(handle);
        return NativePreferences::INTERNAL_EXCEPTION;
    }
    g_geofenceHandle = handle;
    g_subscribeLiveViewFunc = subscribeFunc;
    g_unsubscribeLiveViewFunc = unsubscribeFunc;
    return NativePreferences::RUN_OK;
}
} // namespace

LiveViewObserverImpl::LiveViewObserverImpl(uint64_t generation)
    : generation_(generation), observerId_(g_nextObserverId.fetch_add(1))
{
}

NavigationLiveViewMonitor &NavigationLiveViewMonitor::GetInstance()
{
    static NavigationLiveViewMonitor instance;
    return instance;
}

int32_t NavigationLiveViewMonitor::CheckSubscribedOwner(
    const NativePreferences::LocationPoint &homePoint,
    const NativePreferences::LocationPoint &companyPoint,
    const sptr<NativePreferences::IDataFabricAddressCallback>& callback, uint64_t generation,
    bool &handled, uint64_t &oldOwnerGeneration)
{
    std::lock_guard<std::mutex> lock(mutex_);
    handled = false;
    oldOwnerGeneration = 0;
    if (!isSubscribed_.load() || ownerGeneration_ == 0) {
        return NativePreferences::RUN_OK;
    }
    if (generation < ownerGeneration_) {
        ZLOGW("Reject stale live view subscribe, generation:%{public}" PRIu64 ", owner:%{public}" PRIu64,
            generation, ownerGeneration_);
        handled = true;
        return NativePreferences::INTERNAL_EXCEPTION;
    }
    if (generation == ownerGeneration_ && geofenceServiceAlive_.load()) {
        if (callback != nullptr) {
            homePoint_ = homePoint;
            companyPoint_ = companyPoint;
            callback_ = callback;
            ZLOGI("Navigation live view monitor has been subscribed, refresh the subscriber.");
        }
        ZLOGI("Navigation live view monitor has been subscribed.");
        handled = true;
        return NativePreferences::RUN_OK;
    }
    if (generation == ownerGeneration_) {
        ZLOGI("The geofence service is offline, resubscribe the live view below.");
        return NativePreferences::RUN_OK;
    }
    oldOwnerGeneration = ownerGeneration_;
    ZLOGI("Replace the live view owner with a newer generation.");
    return NativePreferences::RUN_OK;
}

int32_t NavigationLiveViewMonitor::SubscribeNavigationLiveView(
    const NativePreferences::LocationPoint &homePoint,
    const NativePreferences::LocationPoint &companyPoint,
    const sptr<NativePreferences::IDataFabricAddressCallback>& callback, uint64_t generation)
{
    std::lock_guard<std::mutex> lifecycleLock(lifecycleMutex_);
    ZLOGI("Enter, generation:%{public}" PRIu64, generation);
    if (generation == 0) {
        ZLOGE("The input generation is invalid.");
        RADAR_REPORT(CLIENT_REQUEST, LIVE_VIEW_SUBSCRIBE, RES_FAILED, "ERROR_CODE", ADD_CALLBACK_FAILED);
        return NativePreferences::INTERNAL_EXCEPTION;
    }
    bool handled = false;
    uint64_t oldOwnerGeneration = 0;
    int32_t status = CheckSubscribedOwner(homePoint, companyPoint, callback, generation, handled,
        oldOwnerGeneration);
    if (handled) {
        return status;
    }
    if (callback == nullptr) {
        ZLOGE("The input callback is null.");
        RADAR_REPORT(CLIENT_REQUEST, LIVE_VIEW_SUBSCRIBE, RES_FAILED, "ERROR_CODE", ADD_CALLBACK_FAILED);
        return NativePreferences::INTERNAL_EXCEPTION;
    }
    if (oldOwnerGeneration != 0) {
        int32_t unsubscribeRet = UnsubscribeNavigationLiveViewInternal(oldOwnerGeneration);
        if (unsubscribeRet != NativePreferences::RUN_OK) {
            ZLOGE("Unsubscribe old live view owner before subscribe failed, ret:%{public}d", unsubscribeRet);
            RADAR_REPORT(CLIENT_REQUEST, LIVE_VIEW_SUBSCRIBE, RES_FAILED, "ERROR_CODE",
                LIVE_VIEW_SUBSCRIBE_FAILED);
            return NativePreferences::INTERNAL_EXCEPTION;
        }
    }
    int32_t errorCode = NativePreferences::RUN_OK;
    int32_t ret = DoSubscribeNavigationLiveView(homePoint, companyPoint, callback, generation, errorCode);
    if (ret != NativePreferences::RUN_OK) {
        RADAR_REPORT(CLIENT_REQUEST, LIVE_VIEW_SUBSCRIBE, RES_FAILED, "ERROR_CODE", errorCode);
        return ret;
    }
    RADAR_REPORT(CLIENT_REQUEST, LIVE_VIEW_SUBSCRIBE, RES_SUCCESS);
    return NativePreferences::RUN_OK;
}

int32_t NavigationLiveViewMonitor::DoSubscribeNavigationLiveView(
    const NativePreferences::LocationPoint &homePoint,
    const NativePreferences::LocationPoint &companyPoint,
    const sptr<NativePreferences::IDataFabricAddressCallback>& callback, uint64_t generation,
    int32_t &errorCode)
{
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (isSubscribed_.load() && ownerGeneration_ > generation) {
            ZLOGW("Reject stale live view subscribe before geofence call, generation:%{public}" PRIu64
                ", owner:%{public}" PRIu64, generation, ownerGeneration_);
            return NativePreferences::INTERNAL_EXCEPTION;
        }
    }
    int32_t ret = LoadGeofenceLiveViewApi();
    if (ret != NativePreferences::RUN_OK) {
        ZLOGE("Load geofence live view api failed, ret:%{public}d", ret);
        errorCode = LIVE_VIEW_SUBSCRIBE_FAILED;
        return ret;
    }
    sptr<LiveViewObserverImpl> observer = sptr<LiveViewObserverImpl>(new (std::nothrow) LiveViewObserverImpl(
        generation));
    if (observer == nullptr) {
        ZLOGE("Create live view observer failed.");
        errorCode = LIVE_VIEW_SUBSCRIBE_FAILED;
        return NativePreferences::INTERNAL_EXCEPTION;
    }
    ret = g_subscribeLiveViewFunc(observer);
    if (ret != NativePreferences::RUN_OK) {
        ZLOGE("Subscribe live view failed, ret:%{public}d", ret);
        errorCode = LIVE_VIEW_SUBSCRIBE_FAILED;
        return NativePreferences::INTERNAL_EXCEPTION;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    homePoint_ = homePoint;
    companyPoint_ = companyPoint;
    observer_ = observer;
    callback_ = callback;
    ownerGeneration_ = generation;
    ownerObserverId_ = observer->GetObserverId();
    isSubscribed_.store(true);
    geofenceServiceAlive_.store(true);
    return NativePreferences::RUN_OK;
}

void NavigationLiveViewMonitor::UpdateReferenceLocation(
    const NativePreferences::LocationPoint &homePoint,
    const NativePreferences::LocationPoint &companyPoint, uint64_t generation)
{
    std::lock_guard<std::mutex> lifecycleLock(lifecycleMutex_);
    ZLOGI("Enter, generation:%{public}" PRIu64, generation);
    std::lock_guard<std::mutex> lock(mutex_);
    if (isSubscribed_.load() && ownerGeneration_ != 0 && ownerGeneration_ != generation) {
        ZLOGW("Reject stale update, generation:%{public}" PRIu64 ", owner:%{public}" PRIu64,
            generation, ownerGeneration_);
        return;
    }
    homePoint_ = homePoint;
    companyPoint_ = companyPoint;
}

int32_t NavigationLiveViewMonitor::UnsubscribeNavigationLiveView(uint64_t expectedGeneration)
{
    std::lock_guard<std::mutex> lifecycleLock(lifecycleMutex_);
    return UnsubscribeNavigationLiveViewInternal(expectedGeneration);
}

int32_t NavigationLiveViewMonitor::UnsubscribeNavigationLiveViewInternal(uint64_t expectedGeneration)
{
    ZLOGI("Enter, expectedGeneration:%{public}" PRIu64, expectedGeneration);
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!isSubscribed_.load()) {
            ZLOGI("Navigation live view monitor has not been subscribed.");
            return NativePreferences::RUN_OK;
        }
        if (ownerGeneration_ != 0 && expectedGeneration != ownerGeneration_) {
            ZLOGW("Fence stale live view unsubscribe, expected:%{public}" PRIu64 ", owner:%{public}" PRIu64,
                expectedGeneration, ownerGeneration_);
            return NativePreferences::RUN_OK;
        }
        if (observer_ == nullptr) {
            isSubscribed_.store(false);
            ownerGeneration_ = 0;
            ownerObserverId_ = 0;
            ZLOGI("The observer_ is null, doesn't need to unsubscribe.");
            return NativePreferences::RUN_OK;
        }
        isUnsubscribing_.store(true);
    }
    int32_t ret = DoUnsubscribeNavigationLiveView(expectedGeneration);
    if (ret != NativePreferences::RUN_OK) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            isUnsubscribing_.store(false);
        }
        RADAR_REPORT(CLIENT_REQUEST, LIVE_VIEW_UNSUBSCRIBE, RES_FAILED, "ERROR_CODE",
            LIVE_VIEW_UNSUBSCRIBE_FAILED);
        return ret;
    }
    RADAR_REPORT(CLIENT_REQUEST, LIVE_VIEW_UNSUBSCRIBE, RES_SUCCESS);
    ZLOGI("Exit");
    return NativePreferences::RUN_OK;
}

int32_t NavigationLiveViewMonitor::DoUnsubscribeNavigationLiveView(uint64_t expectedGeneration)
{
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (ownerGeneration_ != 0 && ownerGeneration_ != expectedGeneration) {
            isUnsubscribing_.store(false);
            ZLOGW("Fence stale live view unsubscribe before geofence call, expected:%{public}" PRIu64
                ", owner:%{public}" PRIu64, expectedGeneration, ownerGeneration_);
            return NativePreferences::RUN_OK;
        }
    }
    int32_t ret = g_unsubscribeLiveViewFunc();
    if (ret != NativePreferences::RUN_OK) {
        ZLOGE("Unsubscribe live view failed, ret:%{public}d", ret);
        return ret;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    homePoint_ = { DEFAULT_INVALID_LAT_VALUE, DEFAULT_INVALID_LNG_VALUE };
    companyPoint_ = { DEFAULT_INVALID_LAT_VALUE, DEFAULT_INVALID_LNG_VALUE };
    observer_ = nullptr;
    callback_ = nullptr;
    ownerGeneration_ = 0;
    ownerObserverId_ = 0;
    isSubscribed_.store(false);
    isUnsubscribing_.store(false);
    return NativePreferences::RUN_OK;
}

void NavigationLiveViewMonitor::ReportNavigationData(NativePreferences::StatusCode code,
    const std::string &result, uint64_t generation, uint64_t observerId)
{
    ZLOGI("Enter, report code:%{public}d, generation:%{public}" PRIu64,
        static_cast<int32_t>(code), generation);
    sptr<NativePreferences::IDataFabricAddressCallback> callback = nullptr;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!isSubscribed_.load() || isUnsubscribing_.load() || callback_ == nullptr) {
            ZLOGE("Navigation manager has not been subscribed or the callback_ is null.");
            return;
        }
        if (ownerGeneration_ != generation) {
            ZLOGW("Drop report of stale generation:%{public}" PRIu64 ", owner:%{public}" PRIu64,
                generation, ownerGeneration_);
            return;
        }
        if (observerId == 0 || ownerObserverId_ != observerId) {
            ZLOGW("Drop report of stale observer, generation:%{public}" PRIu64, generation);
            return;
        }
        callback = callback_;
    }
    callback->OnDataFabricAddressChanged({code, result});
    ZLOGI("Exit");
}

NativePreferences::LocationPoint NavigationLiveViewMonitor::GetHomePoint()
{
    std::lock_guard<std::mutex> lock(mutex_);
    return homePoint_;
}

bool NavigationLiveViewMonitor::HasActiveNavigation()
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (observer_ == nullptr) {
        return false;
    }
    return observer_->HasActiveNavigation();
}

void NavigationLiveViewMonitor::AddWaypointToActiveNavigations(const Waypoint &waypoint)
{
    sptr<LiveViewObserverImpl> observer;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        observer = observer_;
    }
    if (observer != nullptr) {
        observer->AddWaypoint(waypoint);
    }
}

NativePreferences::LocationPoint NavigationLiveViewMonitor::GetCompanyPoint()
{
    std::lock_guard<std::mutex> lock(mutex_);
    return companyPoint_;
}

void NavigationLiveViewMonitor::SetGeofenceServiceAlive(bool alive)
{
    // Atomic: called from the samgr status callback thread, consulted outside the lock.
    geofenceServiceAlive_.store(alive);
    ZLOGI("SetGeofenceServiceAlive:%{public}d", alive ? 1 : 0);
}

bool NavigationLiveViewMonitor::IsGeofenceServiceAlive()
{
    return geofenceServiceAlive_.load();
}

int32_t LiveViewObserverImpl::OnRemoteRequest(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    (void)reply;
    (void)option;
    ZLOGI("OnRemoteRequest enter, code:%{public}u", code);
    if (data.ReadInterfaceToken() != ILiveViewCallback::GetDescriptor()) {
        ZLOGE("OnRemoteRequest failed, the descriptor is not matched.");
        return ERR_INVALID_STATE;
    }
    if (code != static_cast<uint32_t>(ILiveViewCallback::CMD_ON_LIVE_VIEW_CHANGED)) {
        ZLOGE("OnRemoteRequest unknown code:%{public}u", code);
        return ERR_UNKNOWN_TRANSACTION;
    }

    LiveViewEvent event;
    int32_t eventType = 0;
    if (!data.ReadInt32(eventType) || !data.ReadString(event.bundleName) ||
        !data.ReadInt32(event.notificationId) || !data.ReadInt64(event.timestamp)) {
        ZLOGE("OnRemoteRequest read live view event failed.");
        return ERR_INVALID_DATA;
    }
    if (eventType < static_cast<int32_t>(LiveViewEventType::LIVE_VIEW_START) ||
        eventType > static_cast<int32_t>(LiveViewEventType::LIVE_VIEW_END)) {
        ZLOGE("OnRemoteRequest eventType overrange:%{public}d", eventType);
        return ERR_INVALID_DATA;
    }
    event.eventType = static_cast<LiveViewEventType>(eventType);
    OnLiveViewChanged(event);
    return ERR_NONE;
}

void LiveViewObserverImpl::OnLiveViewChanged(const LiveViewEvent &event)
{
    ZLOGI("Enter");
    if (event.eventType == LiveViewEventType::LIVE_VIEW_START) {
        HandleLiveViewStart(event);
    } else {
        HandleLiveViewEnd(event);
    }
    ZLOGI("Exit");
}

void LiveViewObserverImpl::HandleLiveViewStart(const LiveViewEvent &event)
{
    ZLOGI("HandleLiveViewStart enter.");
    std::lock_guard<std::mutex> lock(mutex_);
    const int64_t now = NavigationCommonUtil::GetNowSecondTimestamp();
    // The end event of a navigation may be lost, drop the records which have not been refreshed for
    // too long so that a new navigation reusing the same key is not merged with the stale one.
    for (auto it = activeRecords_.begin(); it != activeRecords_.end();) {
        if (now - it->second.startTimestamp > STALE_NAVIGATION_SECONDS) {
            ZLOGW("The live view record %{public}s is stale, remove it.", it->first.c_str());
            it = activeRecords_.erase(it);
        } else {
            ++it;
        }
    }

    const std::string recordKey = BuildRecordKey(event.bundleName, event.notificationId);
    if (activeRecords_.find(recordKey) != activeRecords_.end()) {
        ZLOGI("Live view %{public}s has been record.", recordKey.c_str());
        return;
    }

    // Each navigation keeps its own waypoints, a new navigation starts with an empty buffer.
    activeRecords_.emplace(recordKey, NavigationRecord { now, {} });
    ZLOGI("Navigation start, key:%{public}s, startTimestamp:%{public}" PRId64, recordKey.c_str(), now);
}

void LiveViewObserverImpl::HandleLiveViewEnd(const LiveViewEvent &event)
{
    ZLOGI("HandleLiveViewEnd enter.");
    int64_t startTimestamp = 0;
    std::vector<Waypoint> waypoints;
    const std::string recordKey = BuildRecordKey(event.bundleName, event.notificationId);
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = activeRecords_.find(recordKey);
        if (it == activeRecords_.end()) {
            ZLOGW("Live view %{public}s has not been record.", recordKey.c_str());
            return;
        }
        startTimestamp = it->second.startTimestamp;
        waypoints = std::move(it->second.waypoints);
        activeRecords_.erase(it);
    }

    std::string result;
    if (!ConstructReportResult(startTimestamp, event.bundleName, recordKey, waypoints, result)) {
        NavigationLiveViewMonitor::GetInstance().ReportNavigationData(
            NativePreferences::StatusCode::FAILURE, "", generation_, observerId_);
        RADAR_REPORT(NOTIFICATION_EVENT, NAVIGATION_DATA_REPORT, RES_FAILED, "ERROR_CODE",
            REPORT_NAVIGATION_DATA_FAILED);
    } else {
        NavigationLiveViewMonitor::GetInstance().ReportNavigationData(
            NativePreferences::StatusCode::SUCCESS, result, generation_, observerId_);
        RADAR_REPORT(NOTIFICATION_EVENT, NAVIGATION_DATA_REPORT, RES_SUCCESS);
    }
    ZLOGI("HandleLiveViewEnd exit.");
}

bool LiveViewObserverImpl::HasActiveNavigation()
{
    std::lock_guard<std::mutex> lock(mutex_);
    return !activeRecords_.empty();
}

void LiveViewObserverImpl::AddWaypoint(const Waypoint &waypoint)
{
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto &entry : activeRecords_) {
        WaypointPolicy::Append(entry.second.waypoints, waypoint);
    }
}

std::string LiveViewObserverImpl::BuildRecordKey(const std::string &bundleName, int32_t notificationId) const
{
    return bundleName + "#" + std::to_string(notificationId);
}

bool LiveViewObserverImpl::IsReportableTrip(const std::string &recordKey,
    const std::vector<Waypoint> &allWaypoints)
{
    if (allWaypoints.size() < WAYPOINT_MIN_SIZE) {
        ZLOGE("The waypoints count can not less than %{public}zu, key:%{public}s, count:%{public}zu.",
            WAYPOINT_MIN_SIZE, recordKey.c_str(), allWaypoints.size());
        return false;
    }
    const Waypoint &startWaypoint = allWaypoints.front();
    const Waypoint &endWaypoint = allWaypoints.back();
    NativePreferences::LocationPoint startPoint = startWaypoint.ToLocationPoint();
    NativePreferences::LocationPoint endPoint = endWaypoint.ToLocationPoint();
    ZLOGD("The navigation start latitude=%{private}.6f, longitude=%{private}.6f, startTimestamp=%{public}" PRId64
        ", end latitude=%{private}.6f, longitude=%{private}.6f, endTimestamp=%{public}" PRId64 ", key:%{public}s",
        startPoint.latitude, startPoint.longitude, startWaypoint.timestamp, endPoint.latitude, endPoint.longitude,
        endWaypoint.timestamp, recordKey.c_str());
    if (NavigationCommonUtil::IsDistanceLessThan(startPoint, endPoint, DEFAULT_MIN_NAVIGATION_TRIP_DISTANCE)) {
        ZLOGE("The trip is shorter than or equal to %{public}f, skip reporting, key:%{public}s.",
            DEFAULT_MIN_NAVIGATION_TRIP_DISTANCE, recordKey.c_str());
        return false;
    }

    double distanceFromHome = 0.0;
    double distanceFromCompany = 0.0;
    if (!NavigationCommonUtil::GetDistance(endPoint, NavigationLiveViewMonitor::GetInstance().GetHomePoint(),
        distanceFromHome) || !NavigationCommonUtil::GetDistance(endPoint,
        NavigationLiveViewMonitor::GetInstance().GetCompanyPoint(), distanceFromCompany)) {
        ZLOGE("Failed to get the distance from navigation end point to home or company, key:%{public}s.",
            recordKey.c_str());
        return false;
    }
    if (distanceFromHome > DEFAULT_MAX_NAVIGATION_END_DISTANCE &&
        distanceFromCompany > DEFAULT_MAX_NAVIGATION_END_DISTANCE) {
        ZLOGE("The distance from navigation end point to home and company all are greater than %{public}f, "
            "the navigation data is invalid, key:%{public}s.", DEFAULT_MAX_NAVIGATION_END_DISTANCE,
            recordKey.c_str());
        return false;
    }
    return true;
}

bool LiveViewObserverImpl::BuildNavigationResult(int64_t startTimestamp, int64_t endTimestamp,
    const std::string &bundleName, const std::vector<Waypoint> &allWaypoints, std::string &result)
{
    const Waypoint &navigationStartPoint = allWaypoints.front();
    const Waypoint &navigationEndPoint = allWaypoints.back();
    std::vector<Waypoint> waypoints(allWaypoints.begin() + 1, allWaypoints.end() - 1);
    ZLOGI("The source waypoints count=%{public}zu", waypoints.size());
    if (waypoints.size() > WAYPOINT_MAX_SIZE) {
        size_t eraseCount = waypoints.size() - WAYPOINT_MAX_SIZE;
        waypoints.erase(waypoints.begin(), waypoints.begin() + eraseCount);
        ZLOGW("The waypoints count exceeds %{public}zu, the final waypoints count=%{public}zu", WAYPOINT_MAX_SIZE,
            waypoints.size());
    }
    NavigationResult navigationResult = {
        .startTimestamp = startTimestamp,
        .endTimestamp = endTimestamp,
        .startLatitude = navigationStartPoint.latitude,
        .startLongitude = navigationStartPoint.longitude,
        .endLatitude = navigationEndPoint.latitude,
        .endLongitude = navigationEndPoint.longitude,
        .bundleName = bundleName,
        .waypoints = waypoints
    };
    result = navigationResult.ToString();
    if (result.size() > REPORT_MAX_SIZE) {
        ZLOGE("The length of the report data  exceeds the threshold %{public}zu", REPORT_MAX_SIZE);
        return false;
    }
    return true;
}

bool LiveViewObserverImpl::ConstructReportResult(int64_t startTimestamp, const std::string &bundleName,
    const std::string &recordKey, const std::vector<Waypoint> &waypoints, std::string &result)
{
    int64_t endTimestamp = NavigationCommonUtil::GetNowSecondTimestamp();
    ZLOGD("Construct report, key:%{public}s, startTimestamp:%{public}" PRId64 ", endTimestamp:%{public}" PRId64
        ", waypointCount:%{public}zu", recordKey.c_str(), startTimestamp, endTimestamp, waypoints.size());
    if (!IsReportableTrip(recordKey, waypoints)) {
        return false;
    }
    return BuildNavigationResult(startTimestamp, endTimestamp, bundleName, waypoints, result);
}
} // End of namespace DataFabricAddress
} // End of namespace OHOS
