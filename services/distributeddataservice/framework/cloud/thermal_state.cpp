/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#define LOG_TAG "ThermalState"
#include "cloud/thermal_state.h"

namespace OHOS::DistributedData {
bool StoppedAppInfo::Marshal(json &node) const
{
    SetValue(node[GET_NAME(user)], user);
    SetValue(node[GET_NAME(bundleName)], bundleName);
    SetValue(node[GET_NAME(storeId)], storeId);
    return true;
}

bool StoppedAppInfo::Unmarshal(const json &node)
{
    GetValue(node, GET_NAME(user), user);
    GetValue(node, GET_NAME(bundleName), bundleName);
    GetValue(node, GET_NAME(storeId), storeId);
    return true;
}

bool ThermalState::Marshal(json &node) const
{
    SetValue(node[GET_NAME(thermalStopped)], thermalStopped);
    SetValue(node[GET_NAME(thermalLevel)], thermalLevel);
    SetValue(node[GET_NAME(stoppedApps)], stoppedApps);
    return true;
}

bool ThermalState::Unmarshal(const json &node)
{
    GetValue(node, GET_NAME(thermalStopped), thermalStopped);
    GetValue(node, GET_NAME(thermalLevel), thermalLevel);
    GetValue(node, GET_NAME(stoppedApps), stoppedApps);
    return true;
}
} // namespace OHOS::DistributedData
