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
#ifndef DISTRIBUTEDDATAMGR_SERVICE_UDMF_AUDIT_AUDIT_HELPER_H
#define DISTRIBUTEDDATAMGR_SERVICE_UDMF_AUDIT_AUDIT_HELPER_H

#include <memory>
#include <string>

#include "../common/drag_data_encoder.h"
#include "i_audit_helper.h"

namespace OHOS {
namespace UDMF {

class AuditHelper : public IAuditHelper {
public:
    void ReportDragAuditEvent(const AuditEvent &event) override;
    static std::string BuildAuditData(const AuditEvent &event);

private:
    static size_t EstimateStringSize(const std::string &str);
    static size_t EstimateJsonSize(const nlohmann::json &json);
    static void TruncateJsonValue(nlohmann::json &json);
    static void TruncateWantJson(nlohmann::json &wantJson);
    static nlohmann::json ConvertValueToJson(const ValueType &value);
    static nlohmann::json ConvertValueToJson(
        const ValueType &value, size_t maxValueSize, DragDataEncoder::ObjectPath &path);
    static nlohmann::json ConvertWantToJson(std::shared_ptr<OHOS::AAFwk::Want> want);
    static nlohmann::json ConvertEntriesToJson(const AuditEntries &entries);
    static nlohmann::json ConvertEntriesToJson(const AuditEntries &entries, DragDataEncoder::ObjectPath &path);
    static nlohmann::json ConvertRecordToJson(const std::shared_ptr<const AuditEntries> &entries);
    static int32_t PublishAuditEvent(const std::string &auditData);
};

} // namespace UDMF
} // namespace OHOS
#endif // DISTRIBUTEDDATAMGR_SERVICE_UDMF_AUDIT_AUDIT_HELPER_H