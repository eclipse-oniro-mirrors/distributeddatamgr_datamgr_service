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
#define LOG_TAG "AuditHelper"

#include "audit_helper.h"

#include <chrono>

#include "../common/drag_data_encoder.h"
#include "common_event_data.h"
#include "common_event_manager.h"
#include "common_event_publish_info.h"
#include "log_print.h"
#include "visibility.h"
#include "want.h"

namespace OHOS {
namespace UDMF {

constexpr const char *DRAG_AUDIT_EVENT = "usual.event.DRAG_AUDIT";
static constexpr size_t MAX_DATA_SIZE = DragDataEncoder::MAX_CONTENT_BYTES;

int32_t AuditHelper::PublishAuditEvent(const std::string &auditData)
{
    AAFwk::Want want;
    want.SetAction(DRAG_AUDIT_EVENT);
    want.SetParam("auditData", auditData);

    EventFwk::CommonEventData event(want);
    EventFwk::CommonEventPublishInfo publishInfo;
    publishInfo.SetOrdered(true);
    int32_t ret = EventFwk::CommonEventManager::NewPublishCommonEvent(event, publishInfo);
    if (ret != 0) {
        ZLOGE("Failed to publish drag audit event, ret = %{public}d", ret);
    } else {
        ZLOGI("Drag audit event published successfully");
    }
    return ret;
}

std::string AuditHelper::BuildAuditData(const AuditEvent &event)
{
    if (event.recordCount > 0 && !event.readEntries) {
        return {};
    }
    nlohmann::json root;
    root["sourceTokenId"] = event.sourceTokenId;
    root["targetTokenId"] = event.targetTokenId;
    root["userId"] = event.userId;
    auto now = std::chrono::system_clock::now().time_since_epoch();
    root["happenTime"] = std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
    auto &records = root["content"]["entries"];
    records = nlohmann::json::array();
    size_t overhead = DragDataEncoder::SerializedSize(root);
    if (overhead >= MAX_DATA_SIZE) {
        ZLOGE("Fixed overhead %{public}zu exceeds limit", overhead);
        return {};
    }
    size_t remaining = MAX_DATA_SIZE - overhead;
    for (size_t i = 0; i < event.recordCount; ++i) {
        size_t separator = records.empty() ? 0 : 1;
        if (remaining < separator + DragDataEncoder::OBJECT_BYTES) {
            break;
        }
        auto entries = event.readEntries(i);
        auto record = nlohmann::json::object();
        size_t available = remaining - separator;
        if (entries &&
            DragDataEncoder::EncodeEntries(*entries, record, available) == DragDataEncoder::Status::INVALID) {
            ZLOGE("Invalid drag audit object graph");
            return {};
        }
        size_t cost = DragDataEncoder::SerializedSize(record) + separator;
        if (cost > remaining) {
            break;
        }
        remaining -= cost;
        records.push_back(std::move(record));
    }

    auto result = root.dump(-1, ' ', false, DistributedData::Serializable::error_handler_t::replace);
    while (result.size() > MAX_DATA_SIZE && !records.empty()) {
        records.erase(records.size() - 1);
        result = root.dump(-1, ' ', false, DistributedData::Serializable::error_handler_t::replace);
    }
    return result.size() <= MAX_DATA_SIZE ? result : std::string{};
}

void AuditHelper::ReportDragAuditEvent(const AuditEvent &event)
{
    auto auditData = BuildAuditData(event);
    if (!auditData.empty()) {
        PublishAuditEvent(auditData);
    }
}
} // namespace UDMF
} // namespace OHOS

API_EXPORT std::shared_ptr<OHOS::UDMF::IAuditHelper> Create() asm("CreateAuditHelper");
std::shared_ptr<OHOS::UDMF::IAuditHelper> Create()
{
    return std::make_shared<OHOS::UDMF::AuditHelper>();
}
