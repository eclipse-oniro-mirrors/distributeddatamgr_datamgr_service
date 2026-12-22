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

#include <atomic>
#include <chrono>

#include "data_fabric_address_errors.h"
#include "data_fabric_address_event_dfx.h"
#include "data_fabric_address_types.h"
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
constexpr int32_t GEOFENCE_LOAD_MAX_ATTEMPTS { 3 };
constexpr int32_t GEOFENCE_LOAD_RETRY_DELAY_MS { 200 };

namespace {
std::atomic<uint64_t> g_geofenceLoadToken { 0 };

int32_t ConvertReferencePoint(const LocationInfo &referencePoint, const char *label, LocationPoint &output)
{
    output = referencePoint.locationPoint;
    if (referencePoint.coordinateSystemType != NativePreferences::CoordinateSystemType::GCJ02) {
        return NativePreferences::RUN_OK;
    }
    ZLOGI("The input %{public}s point coordinate system is gcj02.", label);
    LocationPoint gcj02Point = referencePoint.locationPoint;
    if (NavigationCommonUtil::Gcj02ToWgs84(gcj02Point, output)) {
        return NativePreferences::RUN_OK;
    }
    ZLOGE("The input %{public}s reference point coordinate transform failed, latitude=%{private}.6f, "
        "longitude=%{private}.6f", label, gcj02Point.latitude, gcj02Point.longitude);
    return NativePreferences::INTERNAL_EXCEPTION;
}
} // namespace

__attribute__((used)) DataFabricAddressServiceImpl::Factory DataFabricAddressServiceImpl::factory_;
DataFabricAddressServiceImpl::BindInfo DataFabricAddressServiceImpl::binderInfo_;
std::mutex DataFabricAddressServiceImpl::binderInfoMutex_;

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
    // Keep the executor pool for the static acts and the subscription state worker.
    std::shared_ptr<ExecutorPool> executors;
    {
        std::lock_guard<std::mutex> lock(binderInfoMutex_);
        binderInfo_ = bindInfo;
        executors = binderInfo_.executors;
    }
    state_->SetExecutor(executors);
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
        ++g_geofenceLoadToken;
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
        bool hadSubscription = NavigationManager::GetInstance().OnLocatorRemoved();
        if (hadSubscription) {
            RADAR_REPORT(NOTIFICATION_EVENT, LOCATOR_DEPENDENCY_LOST, RES_FAILED, "ERROR_CODE",
                LOCATOR_SA_REMOVED);
        }
        ZLOGI("Locator dependency removed, hadSubscription:%{public}d", hadSubscription ? 1 : 0);
    } else if (systemAbilityId == MSDP_GEOFENCE_SERVICE_ID) {
        uint64_t token = ++g_geofenceLoadToken;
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
        std::shared_ptr<ExecutorPool> executors;
        {
            std::lock_guard<std::mutex> lock(binderInfoMutex_);
            executors = binderInfo_.executors;
        }
        if (executors == nullptr) {
            ZLOGW("No executor bound, skip the geofence service load.");
            return RUN_OK;
        }
        executors->Execute([executors, token]() {
            DataFabricAddressServiceImpl::DataFabricAddressStatic::RunGeofenceLoadAttempt(
                executors, token, 0);
        });
    }
    return RUN_OK;
}

bool DataFabricAddressServiceImpl::DataFabricAddressStatic::TryLoadGeofenceService()
{
    auto manager = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    if (manager == nullptr) {
        ZLOGE("Get system ability manager failed.");
        return false;
    }
    auto remoteObject = manager->LoadSystemAbility(MSDP_GEOFENCE_SERVICE_ID, GEOFENCE_LOAD_SA_TIMEOUT_MS);
    if (remoteObject == nullptr) {
        ZLOGE("Load geofence service failed.");
        return false;
    }
    ZLOGI("Load geofence service success.");
    return true;
}

bool DataFabricAddressServiceImpl::DataFabricAddressStatic::IsCurrentExecutor(
    const std::shared_ptr<ExecutorPool> &executors)
{
    std::shared_ptr<ExecutorPool> current;
    {
        std::lock_guard<std::mutex> lock(binderInfoMutex_);
        current = binderInfo_.executors;
    }
    return current == executors;
}

bool DataFabricAddressServiceImpl::DataFabricAddressStatic::IsGeofenceLoadAttemptStale(
    const std::shared_ptr<ExecutorPool> &executors, uint64_t token)
{
    return g_geofenceLoadToken.load() != token || !IsCurrentExecutor(executors);
}

void DataFabricAddressServiceImpl::DataFabricAddressStatic::RunGeofenceLoadAttempt(
    const std::shared_ptr<ExecutorPool> &executors, uint64_t token, int32_t attempt)
{
    if (IsGeofenceLoadAttemptStale(executors, token)) {
        ZLOGW("Skip stale geofence load attempt, attempt:%{public}d", attempt);
        return;
    }
    if (TryLoadGeofenceService()) {
        return;
    }
    if (IsGeofenceLoadAttemptStale(executors, token)) {
        return;
    }
    int32_t nextAttempt = attempt + 1;
    if (nextAttempt >= GEOFENCE_LOAD_MAX_ATTEMPTS) {
        ZLOGE("Load geofence service failed after max attempts:%{public}d", GEOFENCE_LOAD_MAX_ATTEMPTS);
        RADAR_REPORT(NOTIFICATION_EVENT, GEOFENCE_DEPENDENCY_LOST, RES_FAILED, "ERROR_CODE",
            GEOFENCE_SA_LOAD_FAILED);
        return;
    }
    ZLOGW("Schedule geofence load retry, attempt:%{public}d", nextAttempt + 1);
    executors->Schedule(std::chrono::milliseconds(GEOFENCE_LOAD_RETRY_DELAY_MS),
        [executors, token, nextAttempt]() {
            DataFabricAddressServiceImpl::DataFabricAddressStatic::RunGeofenceLoadAttempt(
                executors, token, nextAttempt);
        });
}

bool DataFabricAddressServiceImpl::IsValidAction(const NativePreferences::ActionType &actionType) const
{
    int32_t actionValue = static_cast<int32_t>(actionType);
    return actionValue == static_cast<int32_t>(NativePreferences::ActionType::SUBSCRIPTION) ||
        actionValue == static_cast<int32_t>(NativePreferences::ActionType::UPDATE);
}

// Maps subscribe failures to RADAR_REPORT error codes only, the client still receives the original status.
static int32_t MapSubscribeDfxError(NativePreferences::ActionType actionType, int32_t status)
{
    if (status == NativePreferences::SUBSCRIBE_EXCEPTION) {
        return static_cast<int32_t>(ADD_CALLBACK_FAILED);
    }
    if (actionType == NativePreferences::ActionType::UPDATE &&
        status == NativePreferences::ABNORMAL_OPERATION_EXCEPTION) {
        return static_cast<int32_t>(UPDATE_WITHOUT_SUBSCRIPTION);
    }
    return status;
}

int32_t DataFabricAddressServiceImpl::Subscribe(const DataFabricAddressParams& inputParams,
    sptr<IDataFabricAddressCallback> callback)
{
    ZLOGI("Service Subscribe enter.");
    const NativePreferences::ActionType actionType = inputParams.locationInfo.actionType;
    if (!IsValidAction(actionType)) {
        ZLOGE("The subscribe action type is invalid.");
        RADAR_REPORT(CLIENT_REQUEST, DATA_FABRIC_ADDRESS_SUBSCRIBE, RES_FAILED, "ERROR_CODE",
            NativePreferences::PARAMETER_EXCEPTION);
        return NativePreferences::PARAMETER_EXCEPTION;
    }
    if (actionType == NativePreferences::ActionType::SUBSCRIPTION && !factory_.IsInited()) {
        ZLOGE("System ability not initialized.");
        RADAR_REPORT(CLIENT_REQUEST, DATA_FABRIC_ADDRESS_SUBSCRIBE, RES_FAILED, "ERROR_CODE",
            SYSTEM_ABILITY_NOT_INITED);
        return NativePreferences::INTERNAL_EXCEPTION;
    }
    NativePreferences::LocationPoint homePoint;
    NativePreferences::LocationPoint companyPoint;
    int32_t ret = ValidateParams(inputParams, homePoint, companyPoint);
    if (ret != NativePreferences::RUN_OK) {
        RADAR_REPORT(CLIENT_REQUEST, DATA_FABRIC_ADDRESS_SUBSCRIBE, RES_FAILED, "ERROR_CODE", ret);
        return ret;
    }
    int32_t status = actionType == NativePreferences::ActionType::SUBSCRIPTION ?
        state_->Subscribe(inputParams, homePoint, companyPoint, callback) :
        state_->Update(inputParams, homePoint, companyPoint);
    if (status == NativePreferences::RUN_OK) {
        RADAR_REPORT(CLIENT_REQUEST, DATA_FABRIC_ADDRESS_SUBSCRIBE, RES_SUCCESS);
    } else {
        int32_t errorCode = MapSubscribeDfxError(actionType, status);
        RADAR_REPORT(CLIENT_REQUEST, DATA_FABRIC_ADDRESS_SUBSCRIBE, RES_FAILED, "ERROR_CODE", errorCode);
    }
    return status;
}

int32_t DataFabricAddressServiceImpl::Unsubscribe(const DataFabricAddressParams& inputParams)
{
    ZLOGI("Service Unsubscribe enter.");
    int32_t status = state_->Unsubscribe(inputParams);
    if (status == NativePreferences::RUN_OK) {
        RADAR_REPORT(CLIENT_REQUEST, DATA_FABRIC_ADDRESS_UNSUBSCRIBE, RES_SUCCESS);
    } else {
        // Maps unsubscribe failures to RADAR_REPORT error codes only, the client still receives status.
        int32_t errorCode = status == NativePreferences::UNSUBSCRIBE_EXCEPTION ?
            REMOVE_CALLBACK_FAILED : status;
        RADAR_REPORT(CLIENT_REQUEST, DATA_FABRIC_ADDRESS_UNSUBSCRIBE, RES_FAILED, "ERROR_CODE", errorCode);
    }
    return status;
}

int32_t DataFabricAddressServiceImpl::ValidateParams(const DataFabricAddressParams &inputParams,
    NativePreferences::LocationPoint& homePoint, NativePreferences::LocationPoint& companyPoint)
{
    if (!IsValidAction(inputParams.locationInfo.actionType)) {
        ZLOGE("The action type is invalid.");
        return NativePreferences::PARAMETER_EXCEPTION;
    }
    if (inputParams.scenarioType != BusinessScenario::SCENARIO_NAVIGATION_COMMUTE) {
        ZLOGE("The scenario type must be 'SCENARIO_NAVIGATION_COMMUTE' from BusinessScenario enum.");
        return NativePreferences::ABNORMAL_OPERATION_EXCEPTION;
    }
    size_t pointCount = inputParams.locationInfo.points.size();
    if (pointCount != NAVIGATION_REFERENCE_POINTS_MAX_COUNT) {
        ZLOGE("The SCENARIO_NAVIGATION_COMMUTE reference points count must be %{public}zu",
            NAVIGATION_REFERENCE_POINTS_MAX_COUNT);
        return NativePreferences::PARAMETER_EXCEPTION;
    }
    int32_t pointRet = ValidateReferencePoints(inputParams.locationInfo);
    if (pointRet != NativePreferences::RUN_OK) {
        return pointRet;
    }
    int32_t obtainError = ObtainWgs84ReferencePoints(inputParams.locationInfo, homePoint, companyPoint);
    if (obtainError != NativePreferences::RUN_OK) {
        return obtainError;
    }
    return IsSupportedCommuteDistance(homePoint, companyPoint);
}

int32_t DataFabricAddressServiceImpl::ValidateReferencePoints(const ReferenceLocationInfo &referenceInfo) const
{
    for (const auto &point : referenceInfo.points) {
        int32_t label = static_cast<int32_t>(point.labelType);
        if (label != static_cast<int32_t>(LabelType::HOME) &&
            label != static_cast<int32_t>(LabelType::COMPANY)) {
            ZLOGE("The reference point label type is invalid:%{public}d", label);
            return NativePreferences::PARAMETER_EXCEPTION;
        }
        int32_t coordinate = static_cast<int32_t>(point.coordinateSystemType);
        if (coordinate != static_cast<int32_t>(CoordinateSystemType::WGS84) &&
            coordinate != static_cast<int32_t>(CoordinateSystemType::GCJ02)) {
            ZLOGE("The reference point coordinate system is invalid:%{public}d", coordinate);
            return NativePreferences::PARAMETER_EXCEPTION;
        }
    }
    return NativePreferences::RUN_OK;
}

int32_t DataFabricAddressServiceImpl::ObtainWgs84ReferencePoints(const ReferenceLocationInfo &referenceInfo,
    NativePreferences::LocationPoint& homePoint, NativePreferences::LocationPoint& companyPoint)
{
    ZLOGI("ObtainWgs84ReferencePoints enter.");
    bool hasHomePoint = false;
    bool hasCompanyPoint = false;
    LocationInfo homePointInfo;
    LocationInfo companyPointInfo;
    for (const auto &point : referenceInfo.points) {
        if (point.labelType == LabelType::HOME) {
            homePointInfo = point;
            hasHomePoint = true;
        } else if (point.labelType == LabelType::COMPANY) {
            companyPointInfo = point;
            hasCompanyPoint = true;
        }
    }
    if (!hasHomePoint || !hasCompanyPoint) {
        ZLOGE("The input reference points are missing home or company location info.");
        return NativePreferences::PARAMETER_EXCEPTION;
    }
    int32_t ret = ConvertReferencePoint(homePointInfo, "home", homePoint);
    if (ret != NativePreferences::RUN_OK) {
        return ret;
    }
    return ConvertReferencePoint(companyPointInfo, "company", companyPoint);
}

int32_t DataFabricAddressServiceImpl::IsSupportedCommuteDistance(const NativePreferences::LocationPoint& homePoint,
    const NativePreferences::LocationPoint& companyPoint)
{
    ZLOGI("IsSupportedCommuteDistance enter.");
    double distance = 0.0;
    if (!NavigationCommonUtil::GetDistance(homePoint, companyPoint, distance)) {
        ZLOGE("Failed to get distance.");
        return NativePreferences::INTERNAL_EXCEPTION;
    }
    double minSupportedDistance = DEFAULT_MIN_SUPPORTED_COMMUTE_DISTANCE;
    if (distance > minSupportedDistance) {
        return NativePreferences::RUN_OK;
    }
    ZLOGE("The distance between home and the company is too short, the input home latitude=%{private}.6f, "
        "longitude=%{private}.6f, company latitude=%{private}.6f, longitude=%{private}.6f, distance=%{private}.2f",
        homePoint.latitude, homePoint.longitude, companyPoint.latitude, companyPoint.longitude, distance);
    return NativePreferences::ABNORMAL_OPERATION_EXCEPTION;
}
} // End of namespace DataFabricAddress
} // End of namespace OHOS
