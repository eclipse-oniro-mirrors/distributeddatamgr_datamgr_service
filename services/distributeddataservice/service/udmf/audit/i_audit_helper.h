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
#ifndef DISTRIBUTEDDATAMGR_SERVICE_UDMF_AUDIT_I_AUDIT_HELPER_H
#define DISTRIBUTEDDATAMGR_SERVICE_UDMF_AUDIT_I_AUDIT_HELPER_H

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>

#include "unified_meta.h"

namespace OHOS {
namespace UDMF {

using AuditEntries = std::map<std::string, ValueType>;

// Records are fetched on demand so a full event never copies the remaining entries.
struct AuditEvent {
    uint32_t sourceTokenId = 0;
    uint32_t targetTokenId = 0;
    int32_t userId = 0;
    size_t recordCount = 0;
    std::function<std::shared_ptr<const AuditEntries>(size_t)> readEntries;
};

class IAuditHelper {
public:
    virtual ~IAuditHelper() = default;
    virtual void ReportDragAuditEvent(const AuditEvent &event) = 0;
};

} // namespace UDMF
} // namespace OHOS
#endif // DISTRIBUTEDDATAMGR_SERVICE_UDMF_AUDIT_I_AUDIT_HELPER_H
