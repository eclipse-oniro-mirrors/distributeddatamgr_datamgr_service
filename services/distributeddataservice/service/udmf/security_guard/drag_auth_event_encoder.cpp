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

#include "drag_auth_event_encoder.h"

#include <utility>

#include "../common/drag_data_encoder.h"
#include "unified_data.h"

namespace OHOS::UDMF {
namespace {
using DragDataEncoder::Json;
using DragDataEncoder::SerializedSize;
static_assert(DRAG_AUTH_MAX_CONTENT_BYTES == DragDataEncoder::MAX_CONTENT_BYTES);

AuthBuildStatus EncodeRecord(const std::shared_ptr<UnifiedRecord> &record, Json &encodedRecords, size_t &remaining)
{
    if (!record) {
        return AuthBuildStatus::INVALID_DATA;
    }
    // A negative size is malformed; large records are encoded as a bounded preview.
    auto sourceBytes = record->GetSize();
    if (sourceBytes < 0) {
        return AuthBuildStatus::INVALID_ENCODING;
    }
    auto type = record->GetUtdId();
    if (type.size() > DRAG_AUTH_MAX_CONTENT_BYTES) {
        return AuthBuildStatus::TOO_LARGE;
    }
    Json node = { { "utdId", std::move(type) }, { "entries", Json::object() } };
    size_t separator = encodedRecords.empty() ? 0 : 1;
    size_t minimum = SerializedSize(node) + separator;
    if (minimum > remaining) {
        return AuthBuildStatus::TOO_LARGE;
    }
    auto entries = record->GetEntries();
    if (!entries) {
        return AuthBuildStatus::INVALID_DATA;
    }
    size_t available = remaining - minimum + DragDataEncoder::OBJECT_BYTES;
    auto status = DragDataEncoder::EncodeEntries(*entries, node["entries"], available);
    if (status == DragDataEncoder::Status::INVALID) {
        return AuthBuildStatus::INVALID_ENCODING;
    }
    size_t cost = SerializedSize(node) + separator;
    if (cost > remaining) {
        return AuthBuildStatus::INVALID_ENCODING;
    }
    remaining -= cost;
    encodedRecords.push_back(std::move(node));
    return status == DragDataEncoder::Status::COMPLETE ? AuthBuildStatus::SUCCESS : AuthBuildStatus::TOO_LARGE;
}
} // namespace
AuthBuildStatus EncodeDragAuthContent(const DragAuthContext &context, Json &content)
{
    if (!context.data) {
        return AuthBuildStatus::INVALID_DATA;
    }
    Json root = { { "sourceTokenId", context.sourceTokenId }, { "targetTokenId", context.targetTokenId },
        { "content", { { "entries", Json::array() } } } };
    size_t overhead = SerializedSize(root);
    if (overhead > DRAG_AUTH_MAX_CONTENT_BYTES) {
        return AuthBuildStatus::TOO_LARGE;
    }
    size_t remaining = DRAG_AUTH_MAX_CONTENT_BYTES - overhead;
    auto records = context.data->GetRecords();
    for (const auto &record : records) {
        auto status = EncodeRecord(record, root["content"]["entries"], remaining);
        if (status == AuthBuildStatus::INVALID_DATA || status == AuthBuildStatus::INVALID_ENCODING) {
            return status;
        }
        if (status == AuthBuildStatus::TOO_LARGE) {
            break;
        }
    }
    content = std::move(root);
    return AuthBuildStatus::SUCCESS;
}
std::shared_ptr<const AuthEventBuilder> CreateDragAuthEventBuilder()
{
    AuthEventContract contract;
    contract.encode = EncodeDragAuthContent;
    return std::make_shared<AuthEventBuilder>(std::move(contract));
}
} // namespace OHOS::UDMF
