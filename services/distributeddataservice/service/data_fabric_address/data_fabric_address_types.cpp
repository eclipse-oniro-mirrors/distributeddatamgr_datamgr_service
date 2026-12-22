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

#include "data_fabric_address_types.h"

#include <utility>

#include "data_fabric_address_api_helper.h"
#include "data_fabric_address_errors.h"
#include "message_parcel.h"

namespace OHOS {
namespace NativePreferences {

constexpr int32_t POINTS_MAX_COUNT {128};

namespace {
bool IsValidScenarioValue(int32_t scenarioValue)
{
    return scenarioValue == static_cast<int32_t>(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE);
}

bool IsValidActionValue(int32_t actionValue)
{
    return actionValue == static_cast<int32_t>(ActionType::SUBSCRIPTION) ||
        actionValue == static_cast<int32_t>(ActionType::UPDATE);
}

bool IsValidLabelValue(int32_t labelValue)
{
    return labelValue == static_cast<int32_t>(LabelType::HOME) ||
        labelValue == static_cast<int32_t>(LabelType::COMPANY);
}

bool IsValidCoordinateSystemValue(int32_t coordinateSystemValue)
{
    return coordinateSystemValue == static_cast<int32_t>(CoordinateSystemType::WGS84) ||
        coordinateSystemValue == static_cast<int32_t>(CoordinateSystemType::GCJ02);
}
} // namespace

bool LocationPoint::Unmarshal(MessageParcel &parcel)
{
    if (!parcel.ReadDouble(latitude) || !parcel.ReadDouble(longitude)) {
        return false;
    }
    return DataFabricAddressApiHelper::IsValidLatLng(latitude, longitude);
}

bool LocationInfo::Unmarshal(MessageParcel &parcel)
{
    int32_t labelValue = 0;
    int32_t coordinateSystemValue = 0;
    if (!parcel.ReadInt32(labelValue) || !parcel.ReadInt32(coordinateSystemValue)) {
        return false;
    }
    if (!IsValidLabelValue(labelValue) || !IsValidCoordinateSystemValue(coordinateSystemValue)) {
        return false;
    }
    labelType = static_cast<LabelType>(labelValue);
    coordinateSystemType = static_cast<CoordinateSystemType>(coordinateSystemValue);
    return locationPoint.Unmarshal(parcel);
}

bool ReferenceLocationInfo::Unmarshal(MessageParcel &parcel)
{
    int32_t actionValue = 0;
    int32_t pointsCount = 0;
    if (!parcel.ReadInt32(actionValue) || !parcel.ReadInt32(pointsCount)) {
        return false;
    }
    if (!IsValidActionValue(actionValue) || pointsCount < 0 || pointsCount > POINTS_MAX_COUNT) {
        return false;
    }
    actionType = static_cast<ActionType>(actionValue);
    points.clear();
    for (int32_t i = 0; i < pointsCount; ++i) {
        LocationInfo point;
        if (!point.Unmarshal(parcel)) {
            return false;
        }
        points.push_back(point);
    }
    return true;
}

bool DataFabricAddressParams::Unmarshal(MessageParcel &parcel)
{
    int32_t errorCode = NativePreferences::INTERNAL_EXCEPTION;
    return Unmarshal(parcel, errorCode);
}

bool DataFabricAddressParams::Unmarshal(MessageParcel &parcel, int32_t &errorCode)
{
    errorCode = NativePreferences::INTERNAL_EXCEPTION;
    int32_t scenarioValue = 0;
    if (!parcel.ReadInt32(scenarioValue)) {
        return false;
    }
    if (!IsValidScenarioValue(scenarioValue)) {
        errorCode = NativePreferences::ABNORMAL_OPERATION_EXCEPTION;
        return false;
    }
    ReferenceLocationInfo parsedLocation;
    if (!parsedLocation.Unmarshal(parcel)) {
        return false;
    }
    scenarioType = static_cast<BusinessScenario>(scenarioValue);
    locationInfo = std::move(parsedLocation);
    errorCode = NativePreferences::RUN_OK;
    return true;
}
} // End of namespace NativePreferences
} // End of namespace OHOS
