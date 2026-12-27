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

#include "cachecursor_fuzzer.h"

#include <fuzzer/FuzzedDataProvider.h>

#include "cache_cursor.h"
#include "store/general_value.h"

namespace OHOS {
using namespace OHOS::DistributedData;

namespace {
constexpr uint8_t MAX_ROW_COUNT = 8;
constexpr uint8_t MAX_COLUMN_COUNT = 6;
constexpr uint8_t MAX_STRING_LENGTH = 64;
constexpr uint8_t MAX_BYTE_LENGTH = 32;
constexpr uint8_t VALUE_TYPE_COUNT = 6;
enum ColumnValueType : uint8_t {
    TYPE_MONOSTATE = 0,
    TYPE_INTEGER,
    TYPE_DOUBLE,
    TYPE_STRING,
    TYPE_BOOL,
    TYPE_BYTES,
};
constexpr int32_t COLUMN_INDEX_RANGE = 16;
} // namespace

Bytes ConsumeBytesValue(FuzzedDataProvider &provider)
{
    uint8_t byteLength = provider.ConsumeIntegral<uint8_t>() % MAX_BYTE_LENGTH;
    return provider.ConsumeBytes<uint8_t>(byteLength);
}

Value ConsumeColumnValue(FuzzedDataProvider &provider)
{
    ColumnValueType typeIndex = static_cast<ColumnValueType>(provider.ConsumeIntegral<uint8_t>() % VALUE_TYPE_COUNT);
    switch (typeIndex) {
        case TYPE_MONOSTATE:
            return Value();
        case TYPE_INTEGER:
            return provider.ConsumeIntegral<int64_t>();
        case TYPE_DOUBLE:
            return provider.ConsumeFloatingPoint<double>();
        case TYPE_STRING:
            return provider.ConsumeRandomLengthString(MAX_STRING_LENGTH);
        case TYPE_BOOL:
            return provider.ConsumeBool();
        default:
            return ConsumeBytesValue(provider);
    }
}

std::vector<VBucket> ConsumeRecords(FuzzedDataProvider &provider)
{
    std::vector<VBucket> records;
    uint8_t rowCount = provider.ConsumeIntegral<uint8_t>() % MAX_ROW_COUNT;
    records.reserve(rowCount);
    for (uint8_t row = 0; row < rowCount; row++) {
        VBucket bucket;
        uint8_t columnCount = provider.ConsumeIntegral<uint8_t>() % MAX_COLUMN_COUNT;
        for (uint8_t col = 0; col < columnCount; col++) {
            std::string columnName = provider.ConsumeRandomLengthString(MAX_STRING_LENGTH);
            bucket[columnName] = ConsumeColumnValue(provider);
        }
        records.push_back(std::move(bucket));
    }
    return records;
}

void OnCacheCursorFuzz(FuzzedDataProvider &provider)
{
    std::vector<VBucket> records = ConsumeRecords(provider);
    DistributedRdb::CacheCursor cursor(std::move(records));

    std::vector<std::string> columnNames;
    cursor.GetColumnNames(columnNames);
    std::string columnName;
    cursor.GetColumnName(provider.ConsumeIntegral<int32_t>(), columnName);
    cursor.GetColumnName(provider.ConsumeIntegral<int32_t>() % COLUMN_INDEX_RANGE, columnName);
    cursor.GetColumnType(provider.ConsumeIntegral<int32_t>());
    cursor.GetColumnType(provider.ConsumeIntegral<int32_t>() % COLUMN_INDEX_RANGE);
    cursor.GetCount();
    cursor.MoveToFirst();
    cursor.MoveToNext();
    cursor.MoveToPrev();
    cursor.IsEnd();
    cursor.Close();
}
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider provider(data, size);
    OHOS::OnCacheCursorFuzz(provider);
    return 0;
}
