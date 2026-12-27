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

#include <fuzzer/FuzzedDataProvider.h>

#include "rdbquery_fuzzer.h"

#include <fuzzer/FuzzedDataProvider.h>

#include "rdb_predicates_memo.h"
#include "rdb_query.h"

namespace OHOS {
using namespace OHOS::DistributedRdb;

namespace {
constexpr uint8_t MAX_TABLE_COUNT = 4;
constexpr uint8_t MAX_DEVICE_COUNT = 4;
constexpr uint8_t MAX_OPERATION_COUNT = 16;
constexpr uint8_t MAX_VALUE_COUNT = 4;
constexpr uint8_t MAX_STRING_LENGTH = 64;
// RdbPredicateOperator contains OPERATOR_MAX(29) enumerators; NOT_GLOB has no handler
// in RdbQuery::HANDLES, which exercises the nullptr skip branch.
constexpr uint8_t OPERATOR_RANGE = 29;
enum PredicateValueKind : uint8_t {
    KIND_SINGLE_STRING = 0,
    KIND_SINGLE_INTEGER,
    KIND_STRING_LIST,
    KIND_INTEGER_LIST,
};
constexpr uint8_t VALUE_KIND_COUNT = 4;
} // namespace

PredicatesMemo ConsumePredicates(FuzzedDataProvider &provider)
{
    PredicatesMemo predicates;
    uint8_t tableCount = provider.ConsumeIntegral<uint8_t>() % MAX_TABLE_COUNT + 1;
    predicates.tables_.reserve(tableCount);
    for (uint8_t i = 0; i < tableCount; i++) {
        predicates.tables_.push_back(provider.ConsumeRandomLengthString(MAX_STRING_LENGTH));
    }
    uint8_t deviceCount = provider.ConsumeIntegral<uint8_t>() % MAX_DEVICE_COUNT;
    predicates.devices_.reserve(deviceCount);
    for (uint8_t i = 0; i < deviceCount; i++) {
        predicates.devices_.push_back(provider.ConsumeRandomLengthString(MAX_STRING_LENGTH));
    }
    uint8_t operationCount = provider.ConsumeIntegral<uint8_t>() % MAX_OPERATION_COUNT;
    for (uint8_t i = 0; i < operationCount; i++) {
        RdbPredicateOperator operation =
            static_cast<RdbPredicateOperator>(provider.ConsumeIntegral<uint8_t>() % OPERATOR_RANGE);
        std::string field = provider.ConsumeRandomLengthString(MAX_STRING_LENGTH);
        PredicateValueKind valueKind =
            static_cast<PredicateValueKind>(provider.ConsumeIntegral<uint8_t>() % VALUE_KIND_COUNT);
        switch (valueKind) {
            case KIND_SINGLE_STRING:
                predicates.AddOperation(operation, field, provider.ConsumeRandomLengthString(MAX_STRING_LENGTH));
                break;
            case KIND_SINGLE_INTEGER:
                predicates.AddOperation(operation, field, provider.ConsumeIntegral<int64_t>());
                break;
            case KIND_STRING_LIST: {
                std::vector<std::string> values;
                uint8_t valueCount = provider.ConsumeIntegral<uint8_t>() % MAX_VALUE_COUNT + 1;
                values.reserve(valueCount);
                for (uint8_t j = 0; j < valueCount; j++) {
                    values.push_back(provider.ConsumeRandomLengthString(MAX_STRING_LENGTH));
                }
                predicates.AddOperation(operation, field, values);
                break;
            }
            default: {
                std::vector<int64_t> values;
                uint8_t valueCount = provider.ConsumeIntegral<uint8_t>() % MAX_VALUE_COUNT + 1;
                values.reserve(valueCount);
                for (uint8_t j = 0; j < valueCount; j++) {
                    values.push_back(provider.ConsumeIntegral<int64_t>());
                }
                predicates.AddOperation(operation, field, values);
                break;
            }
        }
    }
    return predicates;
}

void OnRdbQueryFuzz(FuzzedDataProvider &provider)
{
    PredicatesMemo predicates = ConsumePredicates(provider);
    bool isPriority = provider.ConsumeBool();
    RdbQuery query(predicates, isPriority);

    query.GetStatement();
    query.GetBindArgs();
    query.GetQuery();
    query.GetRemoteCondition();
    query.IsRemoteQuery();
    query.IsPriority();
    query.GetTables();
    query.GetDevices();
    query.IsEqual(provider.ConsumeIntegral<uint64_t>());
}
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider provider(data, size);
    OHOS::OnRdbQueryFuzz(provider);
    return 0;
}
