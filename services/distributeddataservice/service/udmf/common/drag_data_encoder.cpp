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

#include "drag_data_encoder.h"

#include <memory>
#include <unordered_set>
#include <utility>
#include <variant>
#include <vector>

#include "want.h"
#include "want_params_wrapper.h"

namespace OHOS::UDMF::DragDataEncoder {
namespace {
constexpr size_t MAX_OBJECT_DEPTH = 64;
constexpr size_t QUOTE_BYTES = 2;
constexpr size_t MEMBER_SEPARATOR_BYTES = 2; // Comma and colon.
constexpr size_t SHORT_ESCAPE_BYTES = sizeof(R"(\n)") - 1;
constexpr size_t UNICODE_ESCAPE_BYTES = sizeof(R"(\u0000)") - 1;
constexpr unsigned char FIRST_PRINTABLE = 0x20;
constexpr uint8_t UTF8_PREFIX_MASK = 0xC0;
constexpr uint8_t UTF8_CONTINUATION = 0x80;

size_t EscapedByteCost(unsigned char ch)
{
    if (ch == '"' || ch == '\\' || ch == '\b' || ch == '\f' || ch == '\n' || ch == '\r' || ch == '\t') {
        return SHORT_ESCAPE_BYTES;
    }
    return ch < FIRST_PRINTABLE ? UNICODE_ESCAPE_BYTES : 1;
}

// The caller reserves both quotes. Back up if the budget splits a UTF-8 character.
size_t TextPrefixLength(const std::string &value, size_t &available)
{
    size_t end = 0;
    for (unsigned char ch : value) {
        size_t cost = EscapedByteCost(ch);
        if (cost > available) {
            break;
        }
        available -= cost;
        ++end;
    }
    while (end > 0 && end < value.size() &&
        (static_cast<uint8_t>(value[end]) & UTF8_PREFIX_MASK) == UTF8_CONTINUATION) {
        --end;
        ++available; // Each byte of a multibyte character costs one byte in UTF-8 JSON.
    }
    return end;
}

size_t BinaryPrefixLength(const std::vector<uint8_t> &bytes, size_t &available)
{
    constexpr uint8_t TWO_DIGITS = 10;
    constexpr uint8_t THREE_DIGITS = 100;
    size_t length = 0;
    for (uint8_t byte : bytes) {
        // Compact JSON represents each byte as a decimal integer separated by commas.
        size_t cost = 1 + (byte >= TWO_DIGITS) + (byte >= THREE_DIGITS) + (length != 0);
        if (cost > available) {
            break;
        }
        available -= cost;
        ++length;
    }
    return length;
}

Json EncodeScalar(const ValueType &value)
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

class EntryEncoder {
public:
    // Each object consumes its braces. Charge a key only when its value fits or has a usable preview.
    Status EncodeEntries(const std::map<std::string, ValueType> &entries, Json &output, size_t &remaining)
    {
        if (remaining < OBJECT_BYTES) {
            return Status::TRUNCATED;
        }
        output = Json::object();
        remaining -= OBJECT_BYTES;
        for (const auto &[key, value] : entries) {
            size_t separators = output.empty() ? 1 : MEMBER_SEPARATOR_BYTES;
            // The smallest member has an empty key and a one-digit value.
            if (remaining < separators + QUOTE_BYTES + 1) {
                break;
            }
            size_t overhead = key.size() > remaining ? remaining : SerializedSize(key) + separators;
            if (overhead >= remaining) {
                continue;
            }
            size_t valueBudget = remaining - overhead;
            size_t available = valueBudget;
            Json encoded;
            auto status = EncodeValue(value, encoded, available);
            if (status == Status::INVALID) {
                return status;
            }
            if (available < valueBudget) {
                output[key] = std::move(encoded);
                remaining = available;
            }
        }
        return Status::COMPLETE;
    }

private:
    Status EncodeValue(const ValueType &value, Json &output, size_t &remaining)
    {
        if (active_.size() >= MAX_OBJECT_DEPTH) {
            return Status::INVALID;
        }
        if (!std::holds_alternative<std::shared_ptr<Object>>(value)) {
            return EncodeLeaf(value, output, remaining);
        }
        const auto &object = std::get<std::shared_ptr<Object>>(value);
        if (!object) {
            output = nullptr;
            return Consume(output, remaining);
        }
        if (!active_.insert(object.get()).second) {
            return Status::INVALID;
        }
        auto status = EncodeEntries(object->value_, output, remaining);
        active_.erase(object.get());
        return status;
    }

    static Status Consume(const Json &output, size_t &remaining)
    {
        size_t cost = SerializedSize(output);
        if (cost > remaining) {
            return Status::TRUNCATED;
        }
        remaining -= cost;
        return Status::COMPLETE;
    }

    Status EncodeLeaf(const ValueType &value, Json &output, size_t &remaining) const
    {
        if (auto text = std::get_if<std::string>(&value)) {
            return EncodeText(*text, output, remaining);
        }
        if (auto bytes = std::get_if<std::vector<uint8_t>>(&value)) {
            static const size_t overhead = SerializedSize(Json::binary(std::vector<uint8_t>{}));
            if (remaining < overhead) {
                return Status::TRUNCATED;
            }
            remaining -= overhead;
            size_t length = BinaryPrefixLength(*bytes, remaining);
            output = Json::binary(std::vector<uint8_t>(bytes->begin(), bytes->begin() + length));
            return length == bytes->size() ? Status::COMPLETE : Status::TRUNCATED;
        }
        if (std::holds_alternative<std::shared_ptr<AAFwk::Want>>(value)) {
            const auto &want = std::get<std::shared_ptr<AAFwk::Want>>(value);
            if (want) {
                return EncodeWant(*want, output, remaining);
            }
        }
        output = EncodeScalar(value);
        return Consume(output, remaining);
    }

    static Status EncodeText(const std::string &text, Json &output, size_t &remaining)
    {
        if (remaining < QUOTE_BYTES) {
            return Status::TRUNCATED;
        }
        remaining -= QUOTE_BYTES;
        size_t length = TextPrefixLength(text, remaining);
        output = text.substr(0, length);
        return length == text.size() ? Status::COMPLETE : Status::TRUNCATED;
    }

    static Status EncodeWant(const AAFwk::Want &want, Json &output, size_t &remaining)
    {
        output = { { "action", "" } };
        size_t minimum = SerializedSize(output);
        if (minimum > remaining) {
            return Status::TRUNCATED;
        }
        remaining -= minimum - QUOTE_BYTES;
        if (EncodeText(want.GetAction(), output["action"], remaining) == Status::TRUNCATED) {
            return Status::TRUNCATED;
        }
        Json fields = { { "bundleName", want.GetBundle() }, { "deviceId", want.GetDeviceId() },
            { "abilityName", want.GetAbilityNameRef() }, { "moduleName", want.GetModuleName() },
            { "type", want.GetType() }, { "flags", want.GetFlags() }, { "uri", want.GetUriString() },
            { "element", { { "uri", want.GetElement().GetURI() } } } };
        for (auto it = fields.begin(); it != fields.end(); ++it) {
            size_t overhead = SerializedSize(it.key()) + MEMBER_SEPARATOR_BYTES;
            if (overhead >= remaining || (it->is_string() && overhead + QUOTE_BYTES > remaining)) {
                continue;
            }
            size_t available = remaining - overhead;
            if (it->is_string()) {
                available -= QUOTE_BYTES;
                auto &text = it->get_ref<std::string &>();
                text.resize(TextPrefixLength(text, available));
            } else if (Consume(it.value(), available) == Status::TRUNCATED) {
                continue;
            }
            output[it.key()] = std::move(it.value());
            remaining = available;
        }
        return EncodeWantExtras(want, output, remaining);
    }

    static Status EncodeWantExtras(const AAFwk::Want &want, Json &output, size_t &remaining)
    {
        // Keep complete entities and the same opaque parameter string as Want::ToString().
        constexpr size_t arrayCost = sizeof(R"(,"entities":[])") - 1;
        if (remaining < arrayCost) {
            return Status::TRUNCATED;
        }
        remaining -= arrayCost;
        auto &entities = output["entities"];
        entities = Json::array();
        for (const auto &entity : want.GetEntities()) {
            if (entity.size() > remaining) {
                break;
            }
            size_t cost = SerializedSize(entity) + (entities.empty() ? 0 : 1);
            if (cost > remaining) {
                break;
            }
            entities.push_back(entity);
            remaining -= cost;
        }
        constexpr size_t paramCost = sizeof(R"(,"parameters":)") - 1;
        if (remaining < paramCost + QUOTE_BYTES) {
            return Status::TRUNCATED;
        }
        auto params = AAFwk::WantParamWrapper(want.GetParams()).ToString();
        // The system wrapper returns "{}" for no parameters and an empty string on failure.
        if (params.empty()) {
            return Status::INVALID;
        }
        size_t available = remaining - paramCost - QUOTE_BYTES;
        if (TextPrefixLength(params, available) != params.size()) {
            return Status::TRUNCATED;
        }
        remaining = available;
        output["parameters"] = std::move(params);
        return Status::COMPLETE;
    }

    std::unordered_set<const Object *> active_;
};
} // namespace

size_t SerializedSize(const Json &node)
{
    return node.dump(-1, ' ', false, DistributedData::Serializable::error_handler_t::replace).size();
}

Status EncodeEntries(const std::map<std::string, ValueType> &entries, Json &output, size_t &remaining)
{
    EntryEncoder encoder;
    return encoder.EncodeEntries(entries, output, remaining);
}
} // namespace OHOS::UDMF::DragDataEncoder
