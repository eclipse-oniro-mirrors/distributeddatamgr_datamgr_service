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

#ifndef UDMF_DRAG_DATA_ENCODER_H
#define UDMF_DRAG_DATA_ENCODER_H

#include <cstddef>
#include <map>
#include <string>

#include "serializable/serializable.h"
#include "unified_meta.h"

namespace OHOS::UDMF::DragDataEncoder {
using Json = DistributedData::Serializable::json;
inline constexpr size_t MAX_CONTENT_BYTES = 10 * 1024;
inline constexpr size_t OBJECT_BYTES = 2;

enum class Status { COMPLETE, TRUNCATED, INVALID };

size_t SerializedSize(const Json &node);
Status EncodeEntries(const std::map<std::string, ValueType> &entries, Json &output, size_t &remaining);
} // namespace OHOS::UDMF::DragDataEncoder
#endif // UDMF_DRAG_DATA_ENCODER_H
