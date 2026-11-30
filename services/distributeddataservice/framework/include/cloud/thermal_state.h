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

#ifndef OHOS_DISTRIBUTED_DATA_SERVICES_FRAMEWORK_CLOUD_THERMAL_STATE_H
#define OHOS_DISTRIBUTED_DATA_SERVICES_FRAMEWORK_CLOUD_THERMAL_STATE_H

#include "serializable/serializable.h"
#include "visibility.h"

namespace OHOS::DistributedData {
struct API_EXPORT StoppedAppInfo final : public Serializable {
    int32_t user = 0;
    std::string bundleName;
    std::string storeId;
    StoppedAppInfo() = default;
    StoppedAppInfo(int32_t u, std::string b, std::string s)
        : user(u), bundleName(std::move(b)), storeId(std::move(s)) {}

    API_LOCAL bool Marshal(json &node) const override;
    API_LOCAL bool Unmarshal(const json &node) override;
};

class API_EXPORT ThermalState final : public Serializable {
public:
    bool thermalStopped = false;
    int32_t thermalLevel = 0;
    std::vector<StoppedAppInfo> stoppedApps;

    API_LOCAL bool Marshal(json &node) const override;
    API_LOCAL bool Unmarshal(const json &node) override;
};
} // namespace OHOS::DistributedData
#endif // OHOS_DISTRIBUTED_DATA_SERVICES_FRAMEWORK_CLOUD_THERMAL_STATE_H
