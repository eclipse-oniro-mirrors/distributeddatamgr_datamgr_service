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
static constexpr size_t ENTRIES_BUDGET_RATIO = 60;
static constexpr size_t JSON_NULL_SIZE = 4;
static constexpr size_t JSON_BOOL_SIZE = 5;
static constexpr size_t JSON_NUMBER_SIZE = 16;
static constexpr size_t JSON_STRING_DELIMITER_SIZE = 2;
static constexpr size_t JSON_ESCAPED_CHAR_SIZE = 2;
static constexpr size_t JSON_UNICODE_ESCAPE_SIZE = 6;
static constexpr size_t JSON_ARRAY_OVERHEAD = 2;
static constexpr size_t JSON_OBJECT_OVERHEAD = 2;
static constexpr size_t JSON_KEY_VALUE_SEPARATOR = 4;
static constexpr size_t JSON_CHAR_SIZE = 1;
static constexpr size_t JSON_ARRAY_SEPARATOR_SIZE = 1;
static constexpr size_t JSON_BINARY_BYTE_SIZE = 4;
static constexpr size_t JSON_BINARY_OVERHEAD = 25;
static constexpr size_t JSON_PRINTABLE_CHAR_MIN = 0x20;
static constexpr size_t PERCENTAGE_DENOMINATOR = 100;
static constexpr size_t MAX_WANT_TRUNCATE_ITERATIONS = 20;

size_t AuditHelper::EstimateStringSize(const std::string &str)
{
    size_t size = JSON_STRING_DELIMITER_SIZE;
    for (char c : str) {
        if (c == '"' || c == '\\' || c == '\b' || c == '\f' || c == '\n' || c == '\r' || c == '\t') {
            size += JSON_ESCAPED_CHAR_SIZE;
        } else if (c < JSON_PRINTABLE_CHAR_MIN) {
            size += JSON_UNICODE_ESCAPE_SIZE;
        } else {
            size += JSON_CHAR_SIZE;
        }
    }
    return size;
}

size_t AuditHelper::EstimateJsonSize(const nlohmann::json &json)
{
    if (json.is_null()) {
        return JSON_NULL_SIZE;
    }
    if (json.is_boolean()) {
        return JSON_BOOL_SIZE;
    }
    if (json.is_number()) {
        return JSON_NUMBER_SIZE;
    }
    if (json.is_string()) {
        return EstimateStringSize(json.get_ref<const std::string&>());
    }
    if (json.is_binary()) {
        size_t binarySize = json.get_binary().size();
        return binarySize * JSON_BINARY_BYTE_SIZE + JSON_BINARY_OVERHEAD;
    }
    if (json.is_array()) {
        size_t size = JSON_ARRAY_OVERHEAD;
        for (const auto &item : json) {
            size += EstimateJsonSize(item) + JSON_ARRAY_SEPARATOR_SIZE;
        }
        return size > JSON_ARRAY_OVERHEAD ? size - JSON_ARRAY_SEPARATOR_SIZE : size;
    }
    if (json.is_object()) {
        size_t size = JSON_OBJECT_OVERHEAD;
        for (auto it = json.begin(); it != json.end(); ++it) {
            size_t keySize = EstimateStringSize(it.key());
            size += keySize + EstimateJsonSize(it.value()) + JSON_KEY_VALUE_SEPARATOR;
        }
        return size;
    }
    return JSON_NUMBER_SIZE;
}

void AuditHelper::TruncateJsonValue(nlohmann::json &json)
{
    auto it = json.begin();
    if (!it->is_string()) {
        return;
    }
    std::string val = it->get<std::string>();
    size_t maxLen = MAX_DATA_SIZE - 10;
    if (val.size() <= maxLen) {
        return;
    }
    size_t end = DragDataEncoder::Utf8PrefixLength(val, maxLen);
    it.value() = val.substr(0, end);
}

void AuditHelper::TruncateWantJson(nlohmann::json &wantJson)
{
    for (size_t i = 0; i < MAX_WANT_TRUNCATE_ITERATIONS && EstimateJsonSize(wantJson) > MAX_DATA_SIZE; ++i) {
        if (wantJson.size() > 1) {
            wantJson.erase(std::prev(wantJson.end()));
        } else {
            TruncateJsonValue(wantJson);
            break;
        }
    }
}

nlohmann::json AuditHelper::ConvertWantToJson(std::shared_ptr<OHOS::AAFwk::Want> want)
{
    nlohmann::json wantJson;
    if (want == nullptr) {
        return wantJson;
    }

    wantJson["action"] = want->GetAction();
    wantJson["bundle"] = want->GetBundle();
    wantJson["deviceId"] = want->GetDeviceId();
    wantJson["moduleName"] = want->GetModuleName();
    wantJson["type"] = want->GetType();
    wantJson["flags"] = want->GetFlags();
    wantJson["uri"] = want->GetUriString();

    auto element = want->GetElement();
    nlohmann::json elementJson;
    elementJson["uri"] = element.GetURI();
    wantJson["element"] = elementJson;

    TruncateWantJson(wantJson);
    return wantJson;
}

nlohmann::json AuditHelper::ConvertValueToJson(const ValueType &value)
{
    DragDataEncoder::ObjectPath path;
    return ConvertValueToJson(value, MAX_DATA_SIZE, path);
}

nlohmann::json AuditHelper::ConvertValueToJson(
    const ValueType &value, size_t maxValueSize, DragDataEncoder::ObjectPath &path)
{
    if (auto str = std::get_if<std::string>(&value)) {
        return str->substr(0, DragDataEncoder::Utf8PrefixLength(*str, maxValueSize));
    }
    if (auto bytes = std::get_if<std::vector<uint8_t>>(&value)) {
        return DragDataEncoder::BinaryPrefix(*bytes, maxValueSize);
    }
    if (auto want = std::get_if<std::shared_ptr<AAFwk::Want>>(&value)) {
        return ConvertWantToJson(*want);
    }
    if (std::holds_alternative<std::shared_ptr<Object>>(value)) {
        const auto &object = std::get<std::shared_ptr<Object>>(value);
        if (!object || !path.Enter(*object)) {
            return nlohmann::json::object();
        }
        auto result = ConvertEntriesToJson(object->value_, path);
        path.Leave(*object);
        return result;
    }
    return DragDataEncoder::EncodeScalar(value);
}

nlohmann::json AuditHelper::ConvertEntriesToJson(const AuditEntries &entries)
{
    DragDataEncoder::ObjectPath path;
    return ConvertEntriesToJson(entries, path);
}

nlohmann::json AuditHelper::ConvertEntriesToJson(const AuditEntries &entries, DragDataEncoder::ObjectPath &path)
{
    auto output = nlohmann::json::object();
    size_t remaining = MAX_DATA_SIZE * ENTRIES_BUDGET_RATIO / PERCENTAGE_DENOMINATOR - JSON_OBJECT_OVERHEAD;
    for (const auto &[key, value] : entries) {
        size_t overhead = EstimateStringSize(key) + JSON_KEY_VALUE_SEPARATOR;
        if (overhead >= remaining) {
            continue;
        }
        size_t available = remaining - overhead;
        auto encoded = ConvertValueToJson(value, MAX_DATA_SIZE, path);
        size_t size = EstimateJsonSize(encoded);
        // Only text and binary values can shrink when retried with a smaller limit.
        if (size > available && available > JSON_STRING_DELIMITER_SIZE &&
            (std::holds_alternative<std::string>(value) || std::holds_alternative<std::vector<uint8_t>>(value))) {
            encoded = ConvertValueToJson(value, (available - JSON_STRING_DELIMITER_SIZE) / 2, path);
            size = EstimateJsonSize(encoded);
        }
        if (size <= available) {
            output[key] = std::move(encoded);
            remaining -= overhead + size;
        }
    }
    return output;
}

nlohmann::json AuditHelper::ConvertRecordToJson(const std::shared_ptr<const AuditEntries> &entries)
{
    return entries ? ConvertEntriesToJson(*entries) : nlohmann::json::object();
}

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
    root["content"] = nlohmann::json::object();
    root["happenTime"] = 0;

    size_t overhead = root.dump().size();
    if (overhead >= MAX_DATA_SIZE) {
        ZLOGE("Fixed overhead %{public}zu exceeds limit", overhead);
        return {};
    }
    size_t budget = MAX_DATA_SIZE - overhead;

    nlohmann::json recordsJson = nlohmann::json::array();
    for (size_t i = 0; i < event.recordCount; ++i) {
        nlohmann::json recordJson = ConvertRecordToJson(event.readEntries(i));
        std::string recordStr = recordJson.dump();
        size_t cost = recordStr.size() + JSON_ARRAY_SEPARATOR_SIZE;
        if (cost > budget) {
            break;
        }
        recordsJson.push_back(std::move(recordJson));
        budget -= cost;
    }

    nlohmann::json unifiedDataJson;
    unifiedDataJson["entries"] = std::move(recordsJson);
    root["content"] = std::move(unifiedDataJson);
    auto now = std::chrono::system_clock::now();
    auto milliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch());
    root["happenTime"] = milliseconds.count();

    std::string auditData = root.dump();
    auto &content = root["content"];
    auto entriesIt = content.find("entries");
    while (auditData.size() > MAX_DATA_SIZE && entriesIt != content.end() && !entriesIt->empty()) {
        entriesIt->erase(entriesIt->size() - 1);
        auditData = root.dump();
    }

    return auditData;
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
