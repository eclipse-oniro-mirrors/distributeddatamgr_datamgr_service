/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include <fuzzer/FuzzedDataProvider.h>

#include "queryhelper_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "query_helper.h"

using namespace OHOS::DistributedKv;

namespace {
constexpr size_t MAX_FIELD_LENGTH = 16;
constexpr size_t MAX_SHORT_TEXT_LENGTH = 8;
constexpr size_t MAX_QUERY_SEGMENT_COUNT = 8;
constexpr size_t QUERY_BRANCH_COUNT = 3;
const std::vector<std::string> TYPED_KEYWORDS = {
    "^EQUAL", "^NOT_EQUAL", "^GREATER", "^LESS", "^GREATER_EQUAL", "^LESS_EQUAL", "^IN", "^NOT_IN",
};
const std::vector<std::string> FIELD_TYPES = { "STRING", "INTEGER", "LONG", "DOUBLE", "BOOL", "UNKNOWN_TYPE" };
const std::vector<std::string> SINGLE_FIELD_KEYWORDS = {
    "^IS_NULL", "^IS_NOT_NULL", "^LIKE", "^NOT_LIKE", "^ASC", "^DESC", "^KEY_PREFIX", "^DEVICE_ID",
    "^SUGGEST_INDEX",
};
const std::vector<std::string> NO_PARAM_KEYWORDS = {
    "^AND", "^OR", "^BEGIN_GROUP", "^END_GROUP", "^OrderByWriteTime", "^LIMIT", "^IN_KEYS", "^UNKNOWN_KEYWORD",
};
const std::vector<std::string> BOOL_TOKENS = { "^IS_ASC", "true", "false", "garbage" };

size_t PickIndex(FuzzedDataProvider &provider, size_t bound)
{
    if (bound == 0) {
        return 0;
    }
    return provider.ConsumeIntegralInRange<size_t>(0, bound - 1);
}

std::string BuildTypedKeyword(FuzzedDataProvider &provider)
{
    std::string kw = TYPED_KEYWORDS[PickIndex(provider, TYPED_KEYWORDS.size())];
    std::string type = FIELD_TYPES[PickIndex(provider, FIELD_TYPES.size())];
    std::string field = provider.ConsumeRandomLengthString(MAX_FIELD_LENGTH);
    std::string value = provider.ConsumeRandomLengthString(MAX_FIELD_LENGTH);
    if (kw == "^IN" || kw == "^NOT_IN") {
        return kw + " " + type + " " + field + " ^START " + value + " ^END";
    }
    return kw + " " + type + " " + field + " " + value;
}

std::string BuildSingleFieldKeyword(FuzzedDataProvider &provider)
{
    std::string kw = SINGLE_FIELD_KEYWORDS[PickIndex(provider, SINGLE_FIELD_KEYWORDS.size())];
    std::string field = provider.ConsumeRandomLengthString(MAX_FIELD_LENGTH);
    return kw + " " + field;
}

std::string BuildNoParamKeyword(FuzzedDataProvider &provider)
{
    std::string kw = NO_PARAM_KEYWORDS[PickIndex(provider, NO_PARAM_KEYWORDS.size())];
    if (kw == "^LIMIT") {
        return kw + " " + std::to_string(provider.ConsumeIntegral<int32_t>()) + " " +
               std::to_string(provider.ConsumeIntegral<int32_t>());
    }
    if (kw == "^OrderByWriteTime") {
        return kw + " " + BOOL_TOKENS[PickIndex(provider, BOOL_TOKENS.size())];
    }
    if (kw == "^IN_KEYS") {
        return kw + " ^START " + provider.ConsumeRandomLengthString(MAX_SHORT_TEXT_LENGTH) + " ^END";
    }
    return kw;
}

std::string BuildStructuredQuery(FuzzedDataProvider &provider)
{
    size_t count = provider.ConsumeIntegralInRange<size_t>(1, MAX_QUERY_SEGMENT_COUNT);
    std::string query;
    for (size_t i = 0; i < count; ++i) {
        size_t branch = provider.ConsumeIntegralInRange<size_t>(0, QUERY_BRANCH_COUNT - 1);
        if (branch == 0) {
            query += BuildTypedKeyword(provider);
        } else if (branch == 1) {
            query += BuildSingleFieldKeyword(provider);
        } else {
            query += BuildNoParamKeyword(provider);
        }
        query += " ";
    }
    return query;
}
} // namespace

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider provider(data, size);
    std::string query;
    if (provider.ConsumeBool()) {
        query = BuildStructuredQuery(provider);
    } else {
        query = provider.ConsumeRemainingBytesAsString();
    }
    bool isSuccess = false;
    (void)QueryHelper::StringToDbQuery(query, isSuccess);
    return 0;
}
