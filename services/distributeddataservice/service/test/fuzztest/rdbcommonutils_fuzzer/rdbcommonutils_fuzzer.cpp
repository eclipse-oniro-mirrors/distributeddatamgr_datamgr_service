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

#include "rdbcommonutils_fuzzer.h"

#include <fuzzer/FuzzedDataProvider.h>

#include "rdb_common_utils.h"
#include "rdb_types.h"

namespace OHOS {
using namespace OHOS::DistributedRdb;

namespace {
constexpr uint8_t MAX_TABLE_COUNT = 6;
constexpr uint8_t MAX_REFERENCE_COUNT = 4;
constexpr uint8_t MAX_FIELD_COUNT = 4;
constexpr uint8_t MAX_STRING_LENGTH = 64;
constexpr int32_t STATUS_RANGE_MIN = -300;
constexpr int32_t STATUS_RANGE_MAX = 20;
} // namespace

void OnRdbCommonUtilsFuzz(FuzzedDataProvider &provider)
{
    RdbChangedData changedData;
    uint8_t tableCount = provider.ConsumeIntegral<uint8_t>() % MAX_TABLE_COUNT;
    for (uint8_t i = 0; i < tableCount; i++) {
        std::string tableName = provider.ConsumeRandomLengthString(MAX_STRING_LENGTH);
        RdbChangeProperties properties;
        properties.isTrackedDataChange = provider.ConsumeBool();
        properties.isP2pSyncDataChange = provider.ConsumeBool();
        properties.isKnowledgeDataChange = provider.ConsumeBool();
        properties.isCloudSyncDataChange = provider.ConsumeBool();
        changedData.tableData[tableName] = properties;
    }
    RdbCommonUtils::GetSearchableTables(changedData);
    RdbCommonUtils::GetP2PTables(changedData);
    RdbCommonUtils::GetCloudTables(changedData);

    std::vector<Reference> references;
    uint8_t referenceCount = provider.ConsumeIntegral<uint8_t>() % MAX_REFERENCE_COUNT;
    references.reserve(referenceCount);
    for (uint8_t i = 0; i < referenceCount; i++) {
        Reference reference;
        reference.sourceTable = provider.ConsumeRandomLengthString(MAX_STRING_LENGTH);
        reference.targetTable = provider.ConsumeRandomLengthString(MAX_STRING_LENGTH);
        uint8_t fieldCount = provider.ConsumeIntegral<uint8_t>() % MAX_FIELD_COUNT;
        for (uint8_t j = 0; j < fieldCount; j++) {
            std::string fieldName = provider.ConsumeRandomLengthString(MAX_STRING_LENGTH);
            reference.refFields[fieldName] = provider.ConsumeRandomLengthString(MAX_STRING_LENGTH);
        }
        references.push_back(std::move(reference));
    }
    std::vector<DistributedData::Reference> relationships = RdbCommonUtils::Convert(references);

    int32_t status = provider.ConsumeIntegral<int32_t>();
    RdbCommonUtils::ConvertNativeRdbStatus(status);
    RdbCommonUtils::ConvertGeneralRdbStatus(status);
    int32_t rangedStatus = provider.ConsumeIntegralInRange<int32_t>(STATUS_RANGE_MIN, STATUS_RANGE_MAX);
    RdbCommonUtils::ConvertNativeRdbStatus(rangedStatus);
    RdbCommonUtils::ConvertGeneralRdbStatus(rangedStatus);

    int32_t dbStatusValue = provider.ConsumeIntegralInRange<int32_t>(STATUS_RANGE_MIN, STATUS_RANGE_MAX);
    DistributedDB::DBStatus dbStatus = static_cast<DistributedDB::DBStatus>(dbStatusValue);
    RdbCommonUtils::GetInterfaceErrorString(dbStatus);
    RdbCommonUtils::GetCallbackErrorString(dbStatus);
}
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider provider(data, size);
    OHOS::OnRdbCommonUtilsFuzz(provider);
    return 0;
}
