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

#include <algorithm>
#include <unordered_set>

#include "serializable/serializable.h"
#include "unified_meta.h"

namespace OHOS::UDMF::DragDataEncoder {
using Json = DistributedData::Serializable::json;
inline constexpr size_t MAX_CONTENT_BYTES = 10 * 1024;
inline constexpr size_t MAX_OBJECT_DEPTH = 64;

inline size_t Utf8PrefixLength(const std::string &value, size_t limit)
{
    size_t end = std::min(value.size(), limit);
    while (end > 0 && end < value.size() && (static_cast<uint8_t>(value[end]) & 0xC0U) == 0x80U) {
        --end;
    }
    return end;
}

inline Json BinaryPrefix(const std::vector<uint8_t> &bytes, size_t limit)
{
    auto length = std::min(bytes.size(), limit);
    return Json::binary(std::vector<uint8_t>(bytes.begin(), bytes.begin() + length));
}

inline Json EncodeScalar(const ValueType &value)
{
    if (std::holds_alternative<std::shared_ptr<Media::PixelMap>>(value)) {
        return "[PixelMap]";
    }
    if (auto item = std::get_if<int32_t>(&value)) {
        return *item;
    }
    if (auto item = std::get_if<int64_t>(&value)) {
        return *item;
    }
    if (auto item = std::get_if<double>(&value)) {
        return *item;
    }
    if (auto item = std::get_if<bool>(&value)) {
        return *item;
    }
    return nullptr;
}

// Track only the current path. Sibling entries may legitimately share an object.
class ObjectPath {
public:
    bool AtLimit() const
    {
        return active_.size() >= MAX_OBJECT_DEPTH;
    }

    bool Enter(const Object &object)
    {
        return !AtLimit() && active_.insert(&object).second;
    }

    void Leave(const Object &object)
    {
        active_.erase(&object);
    }

private:
    std::unordered_set<const Object *> active_;
};
} // namespace OHOS::UDMF::DragDataEncoder
#endif // UDMF_DRAG_DATA_ENCODER_H
