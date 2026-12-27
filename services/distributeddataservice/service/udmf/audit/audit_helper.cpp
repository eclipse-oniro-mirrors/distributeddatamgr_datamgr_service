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
#include <utility>

#include "../common/drag_data_encoder.h"
#include "common_event_data.h"
#include "common_event_manager.h"
#include "common_event_publish_info.h"
#include "log_print.h"
#include "temp_udata_loader.h"
#include "want.h"

namespace OHOS {
namespace UDMF {

constexpr const char *DRAG_AUDIT_EVENT = "usual.event.DRAG_AUDIT";

static void PublishAuditEvent(const std::string &auditData)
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
}

std::string AuditHelper::BuildAuditData(const std::vector<std::shared_ptr<UnifiedRecord>> &records,
    uint32_t sourceTokenId, uint32_t targetTokenId, int32_t userId)
{
    constexpr size_t MAX_DATA_SIZE = DragDataEncoder::MAX_CONTENT_BYTES;
    nlohmann::json root;
    root["sourceTokenId"] = sourceTokenId;
    root["targetTokenId"] = targetTokenId;
    root["userId"] = userId;
    auto now = std::chrono::system_clock::now().time_since_epoch();
    root["happenTime"] = std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
    auto &outputRecords = root["content"]["entries"];
    outputRecords = nlohmann::json::array();
    size_t overhead = DragDataEncoder::SerializedSize(root);
    if (overhead >= MAX_DATA_SIZE) {
        ZLOGE("Fixed overhead %{public}zu exceeds limit", overhead);
        return {};
    }
    size_t remaining = MAX_DATA_SIZE - overhead;
    for (const auto &source : records) {
        size_t separator = outputRecords.empty() ? 0 : 1;
        if (remaining < separator + DragDataEncoder::OBJECT_BYTES) {
            break;
        }
        auto entries = source ? source->GetEntries() : nullptr;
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
        outputRecords.push_back(std::move(record));
    }

    auto result = root.dump(-1, ' ', false, DistributedData::Serializable::error_handler_t::replace);
    while (result.size() > MAX_DATA_SIZE && !outputRecords.empty()) {
        outputRecords.erase(outputRecords.size() - 1);
        result = root.dump(-1, ' ', false, DistributedData::Serializable::error_handler_t::replace);
    }
    return result.size() <= MAX_DATA_SIZE ? result : std::string{};
}

void AuditHelper::ReportDragAuditEvent(
    const UnifiedData &unifiedData, int32_t userId, uint32_t tokenId, const std::shared_ptr<ExecutorPool> &executors)
{
    if (executors == nullptr) {
        ZLOGE("Audit executor is unavailable");
        return;
    }
    auto runtime = unifiedData.GetRuntime();
    uint32_t sourceTokenId = runtime ? runtime->tokenId : 0;
    auto task = [data = unifiedData, userId, tokenId, sourceTokenId]() {
        std::vector<std::shared_ptr<UnifiedRecord>> records;
        if (TempUDataLoader::IsTempUData(data)) {
            UnifiedData decoded;
            if (!TempUDataLoader::Decode(data, decoded, userId)) {
                ZLOGE("Restore temp unified data failed");
                return;
            }
            records = decoded.GetRecords();
        } else {
            records = data.GetRecords();
        }
        auto auditData = BuildAuditData(records, sourceTokenId, tokenId, userId);
        if (!auditData.empty()) {
            PublishAuditEvent(auditData);
        }
    };
    if (executors->Execute(std::move(task)) == ExecutorPool::INVALID_TASK_ID) {
        ZLOGE("Audit task rejected");
    }
}
} // namespace UDMF
} // namespace OHOS
