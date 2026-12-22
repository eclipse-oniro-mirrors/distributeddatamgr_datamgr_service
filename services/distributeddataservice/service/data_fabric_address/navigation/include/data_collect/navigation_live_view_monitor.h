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

#ifndef NAVIGATION_LIVE_VIEW_MONITOR_H
#define NAVIGATION_LIVE_VIEW_MONITOR_H

#include <atomic>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "data_fabric_address_callback.h"
#include "iremote_stub.h"
#include "message_option.h"
#include "message_parcel.h"
#include "navigation_base_data.h"
#include "navigation_common_utils.h"

namespace OHOS {
namespace DataFabricAddress {
enum class LiveViewEventType : int32_t {
    LIVE_VIEW_START = 0,
    LIVE_VIEW_END,
};

struct LiveViewEvent {
    LiveViewEventType eventType = LiveViewEventType::LIVE_VIEW_START;
    std::string bundleName;
    int32_t notificationId = 0;
    int64_t timestamp;
};

class ILiveViewCallback : public IRemoteBroker {
public:
    enum {
        CMD_ON_LIVE_VIEW_CHANGED = 0,
    };

    virtual void OnLiveViewChanged(const LiveViewEvent &event) = 0;

    DECLARE_INTERFACE_DESCRIPTOR(u"ohos.msdp.ILiveViewCallback");
};

class LiveViewObserverImpl final : public IRemoteStub<ILiveViewCallback> {
public:
    explicit LiveViewObserverImpl(uint64_t generation = DEFAULT_NAVIGATION_GENERATION);
    ~LiveViewObserverImpl() override = default;

    uint64_t GetObserverId() const
    {
        return observerId_;
    }
    int OnRemoteRequest(uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) override;
    void OnLiveViewChanged(const LiveViewEvent &event) override;
    bool HasActiveNavigation();
    void AddWaypoint(const Waypoint &waypoint);

private:
    struct NavigationRecord {
        int64_t startTimestamp = 0;
        std::vector<Waypoint> waypoints;
    };

    void HandleLiveViewStart(const LiveViewEvent &event);
    void HandleLiveViewEnd(const LiveViewEvent &event);
    std::string BuildRecordKey(const std::string &bundleName, int32_t notificationId) const;
    bool ConstructReportResult(int64_t startTimestamp, const std::string &bundleName,
        const std::string &recordKey, const std::vector<Waypoint> &waypoints, std::string &result);
    bool IsReportableTrip(const std::string &recordKey, const std::vector<Waypoint> &allWaypoints);
    bool BuildNavigationResult(int64_t startTimestamp, int64_t endTimestamp, const std::string &bundleName,
        const std::vector<Waypoint> &allWaypoints, std::string &result);

    uint64_t generation_ { DEFAULT_NAVIGATION_GENERATION };
    uint64_t observerId_ { 0 };
    std::mutex mutex_;
    std::map<std::string, NavigationRecord> activeRecords_;
};

class NavigationLiveViewMonitor {
public:
    static NavigationLiveViewMonitor &GetInstance();
    int32_t SubscribeNavigationLiveView(const NativePreferences::LocationPoint &homePoint,
        const NativePreferences::LocationPoint &companyPoint,
        const sptr<NativePreferences::IDataFabricAddressCallback>& callback,
        uint64_t generation = DEFAULT_NAVIGATION_GENERATION);
    void UpdateReferenceLocation(const NativePreferences::LocationPoint &homePoint,
        const NativePreferences::LocationPoint &companyPoint,
        uint64_t generation = DEFAULT_NAVIGATION_GENERATION);
    int32_t UnsubscribeNavigationLiveView(uint64_t expectedGeneration = DEFAULT_NAVIGATION_GENERATION);
    bool HasActiveNavigation();
    void AddWaypointToActiveNavigations(const Waypoint &waypoint);
    void ReportNavigationData(NativePreferences::StatusCode code, const std::string &result,
        uint64_t generation, uint64_t observerId);
    NativePreferences::LocationPoint GetHomePoint();
    NativePreferences::LocationPoint GetCompanyPoint();
    // Geofence can be loaded back instead of auto-restart, the alive flag gates the subscribed early return.
    void SetGeofenceServiceAlive(bool alive);
    bool IsGeofenceServiceAlive();
private:
    NavigationLiveViewMonitor() = default;
    ~NavigationLiveViewMonitor() = default;

    // Called without mutex_ held: the geofence api load and calls may block, the lock only protects the state
    // and is re-acquired after them. The navigation manager serializes the calls, which never report events.
    int32_t DoSubscribeNavigationLiveView(const NativePreferences::LocationPoint &homePoint,
        const NativePreferences::LocationPoint &companyPoint,
        const sptr<NativePreferences::IDataFabricAddressCallback>& callback, uint64_t generation,
        int32_t &errorCode);
    int32_t CheckSubscribedOwner(const NativePreferences::LocationPoint &homePoint,
        const NativePreferences::LocationPoint &companyPoint,
        const sptr<NativePreferences::IDataFabricAddressCallback>& callback, uint64_t generation,
        bool &handled, uint64_t &oldOwnerGeneration);
    int32_t DoUnsubscribeNavigationLiveView(uint64_t expectedGeneration);
    int32_t UnsubscribeNavigationLiveViewInternal(uint64_t expectedGeneration);

    std::mutex mutex_;
    // Serializes live view owner lifecycle: generation check, geofence call and state commit must stay atomic
    // because the geofence live view is a single non-replaceable subscription slot. This lock intentionally
    // spans the synchronous geofence call, whose callers are serialized by the subscription state machine
    // single-flight worker. Geofence callbacks only report data or add waypoints and never acquire this lock,
    // so there is no reverse lock dependency.
    std::mutex lifecycleMutex_;
    std::atomic<bool> isSubscribed_ { false };
    // Set while the geofence unsubscription is in flight, the reports arriving meanwhile are dropped.
    std::atomic<bool> isUnsubscribing_ { false };
    // Whether the geofence service is online, set by the static acts on SA added/removed callbacks.
    std::atomic<bool> geofenceServiceAlive_ { false };
    // The owner generation guards subscribe/update/unsubscribe/report against stale operations.
    uint64_t ownerGeneration_ { 0 };
    uint64_t ownerObserverId_ { 0 };
    NativePreferences::LocationPoint homePoint_;
    NativePreferences::LocationPoint companyPoint_;
    sptr<LiveViewObserverImpl> observer_ { nullptr };
    sptr<NativePreferences::IDataFabricAddressCallback> callback_ { nullptr };
};
} // End of namespace DataFabricAddress
} // End of namespace OHOS
#endif // NAVIGATION_LIVE_VIEW_MONITOR_H
