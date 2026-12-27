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

#include "rdbquery2_fuzzer.h"

#include <fuzzer/FuzzedDataProvider.h>

#include "rdb_query.h"
#include "store/general_value.h"

namespace OHOS {
using namespace OHOS::DistributedRdb;
using namespace OHOS::DistributedData;

namespace {
constexpr uint8_t MAX_TABLE_COUNT = 4;
constexpr uint8_t MAX_NODE_COUNT = 8;
constexpr uint8_t MAX_VALUE_COUNT = 4;
constexpr uint8_t MAX_STRING_LENGTH = 64;
constexpr uint8_t QUERY_OPERATION_COUNT = 7;
// QueryOperation enumerators are not consecutive (ILLEGAL=0, IN=1, OR=0x101,
// AND=0x102, EQUAL_TO=0x201, BEGIN_GROUP=0x301, END_GROUP=0x302).
constexpr uint32_t QUERY_OPERATION_VALUES[QUERY_OPERATION_COUNT] = { 0, 1, 0x101, 0x102, 0x201, 0x301, 0x302 };
} // namespace

std::vector<std::string> ConsumeStrings(FuzzedDataProvider &provider)
{
    std::vector<std::string> strings;
    uint8_t count = provider.ConsumeIntegral<uint8_t>() % MAX_TABLE_COUNT;
    strings.reserve(count);
    for (uint8_t i = 0; i < count; i++) {
        strings.push_back(provider.ConsumeRandomLengthString(MAX_STRING_LENGTH));
    }
    return strings;
}

void OnRdbQueryTablesFuzz(FuzzedDataProvider &provider)
{
    std::vector<std::string> tables = ConsumeStrings(provider);
    RdbQuery query(tables);

    std::vector<std::string> columns = ConsumeStrings(provider);
    query.SetColumns(columns);
    std::vector<std::string> movedColumns = ConsumeStrings(provider);
    query.SetColumns(std::move(movedColumns));
    std::vector<std::string> gotColumns = query.GetColumns();

    QueryNodes nodes;
    uint8_t nodeCount = provider.ConsumeIntegral<uint8_t>() % MAX_NODE_COUNT;
    nodes.reserve(nodeCount);
    for (uint8_t i = 0; i < nodeCount; i++) {
        QueryNode node;
        uint8_t opIndex = provider.ConsumeIntegral<uint8_t>() % QUERY_OPERATION_COUNT;
        node.op = static_cast<QueryOperation>(QUERY_OPERATION_VALUES[opIndex]);
        node.fieldName = provider.ConsumeRandomLengthString(MAX_STRING_LENGTH);
        uint8_t valueCount = provider.ConsumeIntegral<uint8_t>() % MAX_VALUE_COUNT;
        node.fieldValue.reserve(valueCount);
        for (uint8_t j = 0; j < valueCount; j++) {
            node.fieldValue.push_back(provider.ConsumeRandomLengthString(MAX_STRING_LENGTH));
        }
        nodes.push_back(std::move(node));
    }
    std::string tableName = provider.ConsumeRandomLengthString(MAX_STRING_LENGTH);
    query.SetQueryNodes(tableName, std::move(nodes));
    QueryNodes gotNodes = query.GetQueryNodes(tableName);

    query.GetTables();
    query.GetDevices();
}

void OnRdbQueryRemoteFuzz(FuzzedDataProvider &provider)
{
    std::string device = provider.ConsumeRandomLengthString(MAX_STRING_LENGTH);
    std::string sql = provider.ConsumeRandomLengthString(MAX_STRING_LENGTH);
    Values args;
    uint8_t argCount = provider.ConsumeIntegral<uint8_t>() % MAX_VALUE_COUNT;
    args.reserve(argCount);
    for (uint8_t i = 0; i < argCount; i++) {
        args.push_back(provider.ConsumeRandomLengthString(MAX_STRING_LENGTH));
    }
    RdbQuery remoteQuery(device, sql, std::move(args));
    remoteQuery.IsRemoteQuery();
    remoteQuery.GetRemoteCondition();
    remoteQuery.GetDevices();
}
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider provider(data, size);
    OHOS::OnRdbQueryTablesFuzz(provider);
    OHOS::OnRdbQueryRemoteFuzz(provider);
    return 0;
}
