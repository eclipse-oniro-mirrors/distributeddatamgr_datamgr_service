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

#ifndef NAVIGATION_MANAGER_H
#define NAVIGATION_MANAGER_H

#include <cinttypes>
#include <cstdint>
#include <mutex>

#include "data_fabric_address_callback.h"
#include "data_fabric_address_types.h"
#include "navigation_common_utils.h"
#include "refbase.h"

namespace OHOS {
namespace DataFabricAddress {

class NavigationManager {
public:
    static NavigationManager &GetInstance();
    // The home/company coordinates are reserved interface parameters: this module currently does not store, persist,
    // or collect them. generation fences stale subscribe/update/unsubscribe operations of an older owner.
    int32_t SubscribeNavigationManager(const NativePreferences::ActionType& actionType,
        const NativePreferences::LocationPoint &homePoint, const NativePreferences::LocationPoint &companyPoint,
        const sptr<NativePreferences::IDataFabricAddressCallback> &callback,
        uint64_t generation = DEFAULT_NAVIGATION_GENERATION);
    int32_t UnsubscribeNavigationManager(uint64_t expectedGeneration = DEFAULT_NAVIGATION_GENERATION);
    // Records the desired subscription of the caller so that dependency loss callbacks can report a pending
    // subscription without blocking on the worker.
    void SetDesiredSubscription(bool desiredActive, uint64_t generation);
    // The location client recovers itself, this only reports the active or pending desired subscription for DFX.
    bool OnLocatorRemoved();
    // Geofence has no auto-restart, it is loaded back by the data fabric service; only reports the
    // active or pending desired subscription for DFX, never changes the subscription state.
    bool OnGeofenceRemoved();
private:
    // The navigation subscription state machine worker serializes the dependency calls, mutex_ only guards the
    // short state snapshots and is never held while a system ability or data collect dependency is called.
    enum class State {
        NOT_SUBSCRIBED,
        SUBSCRIBING,
        SUBSCRIBED,
        UNSUBSCRIBING,
    };

    NavigationManager() = default;
    ~NavigationManager() = default;
    int32_t DoSubscribeAction(const NativePreferences::LocationPoint &homePoint,
        const NativePreferences::LocationPoint &companyPoint,
        const sptr<NativePreferences::IDataFabricAddressCallback> &callback, uint64_t generation);
    int32_t PrepareSubscribeState(const sptr<NativePreferences::IDataFabricAddressCallback> &callback,
        uint64_t generation, bool &needSubscribe);
    int32_t DoUpdateAction(const NativePreferences::LocationPoint &homePoint,
        const NativePreferences::LocationPoint &companyPoint, uint64_t generation);
    int32_t DoUnsubscribeAction(uint64_t expectedGeneration, bool &wasSubscribed);
    int32_t ReportUnsubscribeResult(int32_t passiveRet, int32_t liveViewRet);
    void FinishSubscribeFailure(uint64_t generation);

    std::mutex mutex_;
    State state_ = State::NOT_SUBSCRIBED;
    uint64_t generation_ { 0 };
    bool desiredActive_ { false };
    uint64_t desiredGeneration_ { 0 };
};
} // End of namespace DataFabricAddress
} // End of namespace OHOS
#endif // NAVIGATION_MANAGER_H
