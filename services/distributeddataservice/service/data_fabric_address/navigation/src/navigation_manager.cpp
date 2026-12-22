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

#include "navigation_manager.h"

#include "data_fabric_address_errors.h"
#include "data_fabric_address_event_dfx.h"
#include "log_print.h"
#include "navigation_live_view_monitor.h"
#include "navigation_passive_location_handler.h"

#undef LOG_TAG
#define LOG_TAG "NavigationManager"

namespace OHOS {
namespace DataFabricAddress {
using namespace DistributedData;

NavigationManager &NavigationManager::GetInstance()
{
    static NavigationManager instance;
    return instance;
}

int32_t NavigationManager::SubscribeNavigationManager(const NativePreferences::ActionType& actionType,
    const NativePreferences::LocationPoint &homePoint, const NativePreferences::LocationPoint &companyPoint,
    const sptr<NativePreferences::IDataFabricAddressCallback> &callback, uint64_t generation)
{
    ZLOGI("SubscribeNavigationManager enter, the input action is %{public}d", static_cast<int32_t>(actionType));
    int32_t ret = NativePreferences::PARAMETER_EXCEPTION;
    if (actionType == NativePreferences::ActionType::SUBSCRIPTION) {
        ret = DoSubscribeAction(homePoint, companyPoint, callback, generation);
    } else if (actionType == NativePreferences::ActionType::UPDATE) {
        ret = DoUpdateAction(homePoint, companyPoint, generation);
    } else {
        ZLOGE("The input action is error.");
    }
    RADAR_REPORT(CLIENT_REQUEST, NAVIGATION_SUBSCRIBE, ret == NativePreferences::RUN_OK ? RES_SUCCESS : RES_FAILED,
        "ERROR_CODE", ret);
    return ret;
}

int32_t NavigationManager::UnsubscribeNavigationManager(uint64_t expectedGeneration)
{
    ZLOGI("UnsubscribeNavigationManager enter, expectedGeneration:%{public}" PRIu64, expectedGeneration);
    bool wasSubscribed = false;
    int32_t ret = DoUnsubscribeAction(expectedGeneration, wasSubscribed);
    if (ret == NativePreferences::RUN_OK && wasSubscribed) {
        RADAR_REPORT(CLIENT_REQUEST, NAVIGATION_UNSUBSCRIBE, RES_SUCCESS);
    }
    ZLOGI("UnsubscribeNavigationManager exit, ret:%{public}d", ret);
    return ret;
}

void NavigationManager::SetDesiredSubscription(bool desiredActive, uint64_t generation)
{
    std::lock_guard<std::mutex> lock(mutex_);
    desiredActive_ = desiredActive;
    desiredGeneration_ = desiredActive ? generation : 0;
}

bool NavigationManager::OnLocatorRemoved()
{
    ZLOGI("OnLocatorRemoved enter.");
    bool hadSubscription = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        hadSubscription = state_ != State::NOT_SUBSCRIBED || desiredActive_;
    }
    ZLOGI("OnLocatorRemoved exit, hadSubscription:%{public}d", hadSubscription ? 1 : 0);
    return hadSubscription;
}

bool NavigationManager::OnGeofenceRemoved()
{
    ZLOGI("OnGeofenceRemoved enter.");
    bool hadSubscription = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        hadSubscription = state_ != State::NOT_SUBSCRIBED || desiredActive_;
    }
    ZLOGI("OnGeofenceRemoved exit, hadSubscription:%{public}d", hadSubscription ? 1 : 0);
    return hadSubscription;
}

int32_t NavigationManager::PrepareSubscribeState(
    const sptr<NativePreferences::IDataFabricAddressCallback> &callback, uint64_t generation,
    bool &needSubscribe)
{
    if (callback == nullptr || generation == 0) {
        ZLOGE("The input callback is null or generation is invalid.");
        return NativePreferences::INTERNAL_EXCEPTION;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    if ((state_ == State::SUBSCRIBED || state_ == State::SUBSCRIBING) && generation_ != 0 &&
        generation_ != generation) {
        ZLOGW("Reject stale subscribe, active generation:%{public}" PRIu64, generation_);
        return NativePreferences::INTERNAL_EXCEPTION;
    }
    desiredActive_ = true;
    desiredGeneration_ = generation;
    if (state_ == State::SUBSCRIBED && generation_ == generation &&
        NavigationLiveViewMonitor::GetInstance().IsGeofenceServiceAlive()) {
        needSubscribe = false;
        ZLOGI("Navigation manager has been subscribed with the same generation.");
        return NativePreferences::RUN_OK;
    }
    if (state_ == State::SUBSCRIBED) {
        ZLOGI("The geofence service is offline, resubscribe the live view.");
    }
    generation_ = generation;
    state_ = State::SUBSCRIBING;
    needSubscribe = true;
    return NativePreferences::RUN_OK;
}

int32_t NavigationManager::DoSubscribeAction(const NativePreferences::LocationPoint &homePoint,
    const NativePreferences::LocationPoint &companyPoint,
    const sptr<NativePreferences::IDataFabricAddressCallback> &callback, uint64_t generation)
{
    ZLOGI("DoSubscribeAction enter, generation:%{public}" PRIu64, generation);
    bool needSubscribe = false;
    int32_t ret = PrepareSubscribeState(callback, generation, needSubscribe);
    if (ret != NativePreferences::RUN_OK || !needSubscribe) {
        return ret;
    }
    ret = NavigationLiveViewMonitor::GetInstance().SubscribeNavigationLiveView(
        homePoint, companyPoint, callback, generation);
    if (ret != NativePreferences::RUN_OK) {
        ZLOGE("Subscribe navigation live view failed.");
        FinishSubscribeFailure(generation);
        return NativePreferences::INTERNAL_EXCEPTION;
    }
    ret = NavigationPassiveLocationHandler::GetInstance().SubscribePassiveLocation();
    if (ret != NativePreferences::RUN_OK) {
        ZLOGE("Subscribe passive location failed, roll back the live view subscription.");
        int32_t rollbackRet = NavigationLiveViewMonitor::GetInstance().UnsubscribeNavigationLiveView(generation);
        if (rollbackRet != NativePreferences::RUN_OK) {
            ZLOGW("Roll back the live view subscription failed, ret:%{public}d", rollbackRet);
        }
        FinishSubscribeFailure(generation);
        return NativePreferences::INTERNAL_EXCEPTION;
    }
    {
        std::lock_guard<std::mutex> lock(mutex_);
        state_ = State::SUBSCRIBED;
        generation_ = generation;
    }
    ZLOGI("DoSubscribeAction exit.");
    return NativePreferences::RUN_OK;
}

void NavigationManager::FinishSubscribeFailure(uint64_t generation)
{
    std::lock_guard<std::mutex> lock(mutex_);
    state_ = State::NOT_SUBSCRIBED;
    generation_ = 0;
    if (desiredGeneration_ == generation) {
        desiredActive_ = false;
        desiredGeneration_ = 0;
    }
}

int32_t NavigationManager::DoUpdateAction(const NativePreferences::LocationPoint &homePoint,
    const NativePreferences::LocationPoint &companyPoint, uint64_t generation)
{
    ZLOGI("DoUpdateAction enter, generation:%{public}" PRIu64, generation);
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (state_ != State::SUBSCRIBED) {
            ZLOGE("Navigation manager has not subscribed, can't update.");
            return NativePreferences::ABNORMAL_OPERATION_EXCEPTION;
        }
        if (generation_ != generation) {
            ZLOGW("Reject stale update, active generation:%{public}" PRIu64, generation_);
            return NativePreferences::INTERNAL_EXCEPTION;
        }
    }
    NavigationLiveViewMonitor::GetInstance().UpdateReferenceLocation(homePoint, companyPoint, generation);
    ZLOGI("DoUpdateAction exit.");
    return NativePreferences::RUN_OK;
}

int32_t NavigationManager::DoUnsubscribeAction(uint64_t expectedGeneration, bool &wasSubscribed)
{
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if ((state_ == State::SUBSCRIBED || state_ == State::SUBSCRIBING) && generation_ != 0 &&
            expectedGeneration != generation_) {
            ZLOGW("Fence stale unsubscribe, expected:%{public}" PRIu64 ", active:%{public}" PRIu64,
                expectedGeneration, generation_);
            return NativePreferences::RUN_OK;
        }
        wasSubscribed = state_ == State::SUBSCRIBED;
        state_ = State::UNSUBSCRIBING;
        desiredActive_ = false;
        desiredGeneration_ = 0;
    }
    int32_t passiveRet = NavigationPassiveLocationHandler::GetInstance().UnsubscribePassiveLocation();
    if (passiveRet != NativePreferences::RUN_OK) {
        ZLOGE("Unsubscribe passive location failed, ret:%{public}d", passiveRet);
    }
    int32_t liveViewRet = NavigationLiveViewMonitor::GetInstance().UnsubscribeNavigationLiveView(
        expectedGeneration);
    if (liveViewRet != NativePreferences::RUN_OK) {
        ZLOGE("Unsubscribe navigation live view failed, ret:%{public}d", liveViewRet);
    }
    {
        std::lock_guard<std::mutex> lock(mutex_);
        state_ = State::NOT_SUBSCRIBED;
        generation_ = 0;
    }
    return ReportUnsubscribeResult(passiveRet, liveViewRet);
}

int32_t NavigationManager::ReportUnsubscribeResult(int32_t passiveRet, int32_t liveViewRet)
{
    if (passiveRet != NativePreferences::RUN_OK) {
        RADAR_REPORT(CLIENT_REQUEST, NAVIGATION_UNSUBSCRIBE, RES_FAILED, "ERROR_CODE", passiveRet);
    }
    if (liveViewRet != NativePreferences::RUN_OK) {
        RADAR_REPORT(CLIENT_REQUEST, NAVIGATION_UNSUBSCRIBE, RES_FAILED, "ERROR_CODE", liveViewRet);
    }
    if (passiveRet != NativePreferences::RUN_OK || liveViewRet != NativePreferences::RUN_OK) {
        ZLOGI("Unsubscribe navigation dependency teardown partially failed.");
        return NativePreferences::INTERNAL_EXCEPTION;
    }
    return NativePreferences::RUN_OK;
}
} // End of namespace DataFabricAddress
} // End of namespace OHOS
