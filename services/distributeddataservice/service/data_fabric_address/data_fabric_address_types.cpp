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

#include "message_parcel.h"

namespace OHOS {
namespace NativePreferences {

constexpr int32_t POINTS_MAX_COUNT {128};

bool LocationPoint::Unmarshal(MessageParcel &parcel)
{
    return parcel.ReadDouble(latitude) && parcel.ReadDouble(longitude);
}

bool LocationInfo::Unmarshal(MessageParcel &parcel)
{
    int32_t labelValue = 0;
    int32_t coordinateSystemValue = 0;
    if (!parcel.ReadInt32(labelValue) || !parcel.ReadInt32(coordinateSystemValue)) {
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
    if (pointsCount < 0 || pointsCount > POINTS_MAX_COUNT) {
        return false;
    }
    // An out-of-range action would otherwise be cached and occupy the single subscriber slot.
    if (actionValue != static_cast<int32_t>(ActionType::SUBSCRIPTION) &&
        actionValue != static_cast<int32_t>(ActionType::UPDATE)) {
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
    int32_t scenarioValue = 0;
    if (!parcel.ReadInt32(scenarioValue)) {
        return false;
    }
    scenarioType = static_cast<BusinessScenario>(scenarioValue);
    return locationInfo.Unmarshal(parcel);
}
} // End of namespace NativePreferences
} // End of namespace OHOS
