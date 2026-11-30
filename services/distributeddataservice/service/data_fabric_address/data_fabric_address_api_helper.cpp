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

#include "data_fabric_address_api_helper.h"

#include <cmath>

namespace OHOS {
namespace NativePreferences {
constexpr double LNG_MIN_VALUE = -180.0;
constexpr double LNG_MAX_VALUE = 180.0;
constexpr double LAT_MIN_VALUE = -90.0;
constexpr double LAT_MAX_VALUE = 90.0;

bool DataFabricAddressApiHelper::IsValidLatLng(double latitude, double longitude)
{
    if (std::isnan(latitude) || std::isnan(longitude)) {
        return false;
    }

    if (latitude < LAT_MIN_VALUE || latitude > LAT_MAX_VALUE || longitude < LNG_MIN_VALUE ||
        longitude > LNG_MAX_VALUE) {
        return false;
    }
    return true;
}
} // End of namespace NativePreferences
} // End of namespace OHOS
