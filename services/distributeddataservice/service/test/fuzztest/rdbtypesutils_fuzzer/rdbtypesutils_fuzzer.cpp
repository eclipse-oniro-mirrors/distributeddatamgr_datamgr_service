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

#include "rdbtypesutils_fuzzer.h"

#include <fuzzer/FuzzedDataProvider.h>

#include "message_parcel.h"
#include "rdb_types_utils.h"

namespace OHOS {
using namespace OHOS::DistributedRdb;
using ITypesUtil::NotifyConfig;
using ITypesUtil::Option;
using ITypesUtil::StatReporter;
using ITypesUtil::SubOption;

namespace {
constexpr uint8_t MAX_TABLE_COUNT = 4;
constexpr uint8_t MAX_OPERATION_COUNT = 8;
constexpr uint8_t MAX_FIELD_COUNT = 4;
constexpr uint8_t MAX_ID_COUNT = 4;
constexpr uint8_t MAX_STRING_LENGTH = 64;
constexpr uint8_t SUBSCRIBE_MODE_COUNT = 6; // REMOTE..LOCAL_DETAIL
constexpr uint8_t MAX_PASSWORD_LENGTH = 32;
constexpr uint8_t OPERATOR_RANGE = 29; // RdbPredicateOperator OPERATOR_MAX
} // namespace

PredicatesMemo ConsumePredicates(FuzzedDataProvider &provider)
{
    PredicatesMemo predicates;
    uint8_t tableCount = provider.ConsumeIntegral<uint8_t>() % MAX_TABLE_COUNT + 1;
    predicates.tables_.reserve(tableCount);
    for (uint8_t i = 0; i < tableCount; i++) {
        predicates.tables_.push_back(provider.ConsumeRandomLengthString(MAX_STRING_LENGTH));
    }
    uint8_t operationCount = provider.ConsumeIntegral<uint8_t>() % MAX_OPERATION_COUNT;
    for (uint8_t i = 0; i < operationCount; i++) {
        RdbPredicateOperator operation =
            static_cast<RdbPredicateOperator>(provider.ConsumeIntegral<uint8_t>() % OPERATOR_RANGE);
        std::string field = provider.ConsumeRandomLengthString(MAX_STRING_LENGTH);
        predicates.AddOperation(operation, field, provider.ConsumeRandomLengthString(MAX_STRING_LENGTH));
    }
    return predicates;
}

RdbChangedData ConsumeChangedData(FuzzedDataProvider &provider)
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
    return changedData;
}

Reference ConsumeReference(FuzzedDataProvider &provider)
{
    Reference reference;
    reference.sourceTable = provider.ConsumeRandomLengthString(MAX_STRING_LENGTH);
    reference.targetTable = provider.ConsumeRandomLengthString(MAX_STRING_LENGTH);
    uint8_t fieldCount = provider.ConsumeIntegral<uint8_t>() % MAX_FIELD_COUNT;
    for (uint8_t j = 0; j < fieldCount; j++) {
        std::string fieldName = provider.ConsumeRandomLengthString(MAX_STRING_LENGTH);
        reference.refFields[fieldName] = provider.ConsumeRandomLengthString(MAX_STRING_LENGTH);
    }
    return reference;
}

Origin ConsumeOrigin(FuzzedDataProvider &provider)
{
    Origin origin;
    origin.origin = provider.ConsumeIntegral<int32_t>();
    origin.dataType = provider.ConsumeIntegral<int32_t>();
    uint8_t idCount = provider.ConsumeIntegral<uint8_t>() % MAX_ID_COUNT;
    origin.id.reserve(idCount);
    for (uint8_t i = 0; i < idCount; i++) {
        origin.id.push_back(provider.ConsumeRandomLengthString(MAX_STRING_LENGTH));
    }
    origin.store = provider.ConsumeRandomLengthString(MAX_STRING_LENGTH);
    return origin;
}

RdbSyncerParam ConsumeSyncerParam(FuzzedDataProvider &provider)
{
    RdbSyncerParam param;
    param.bundleName_ = provider.ConsumeRandomLengthString(MAX_STRING_LENGTH);
    param.hapName_ = provider.ConsumeRandomLengthString(MAX_STRING_LENGTH);
    param.storeName_ = provider.ConsumeRandomLengthString(MAX_STRING_LENGTH);
    param.customDir_ = provider.ConsumeRandomLengthString(MAX_STRING_LENGTH);
    param.area_ = provider.ConsumeIntegral<int32_t>();
    param.level_ = provider.ConsumeIntegral<int32_t>();
    param.haMode_ = provider.ConsumeIntegral<int32_t>();
    param.type_ = provider.ConsumeIntegral<int32_t>();
    param.roleType_ = provider.ConsumeIntegral<uint32_t>();
    param.isEncrypt_ = provider.ConsumeBool();
    param.isAutoClean_ = provider.ConsumeBool();
    param.isAutoCleanDevice_ = provider.ConsumeBool();
    param.isSearchable_ = provider.ConsumeBool();
    param.user_ = provider.ConsumeRandomLengthString(MAX_STRING_LENGTH);
    uint8_t passwordLength = provider.ConsumeIntegral<uint8_t>() % MAX_PASSWORD_LENGTH;
    param.password_ = provider.ConsumeBytes<uint8_t>(passwordLength);
    return param;
}

void OnPredicatesRoundTripFuzz(FuzzedDataProvider &provider)
{
    PredicatesMemo predicates = ConsumePredicates(provider);
    MessageParcel predicatesParcel;
    ITypesUtil::Marshalling(predicates, predicatesParcel);
    PredicatesMemo predicatesOut;
    ITypesUtil::Unmarshalling(predicatesOut, predicatesParcel);
}

void OnOptionRoundTripFuzz(FuzzedDataProvider &provider)
{
    Option option;
    option.mode = provider.ConsumeIntegral<int32_t>();
    option.seqNum = provider.ConsumeIntegral<uint32_t>();
    option.isAsync = provider.ConsumeBool();
    option.isAutoSync = provider.ConsumeBool();
    option.isCompensation = provider.ConsumeBool();
    option.enableErrorDetail = provider.ConsumeBool();
    option.isEnablePredicate = provider.ConsumeBool();
    option.isDownloadOnly = provider.ConsumeBool();
    option.isFullSync = provider.ConsumeBool();
    MessageParcel optionParcel;
    ITypesUtil::Marshalling(option, optionParcel);
    Option optionOut;
    ITypesUtil::Unmarshalling(optionOut, optionParcel);
}

void OnSubOptionRoundTripFuzz(FuzzedDataProvider &provider)
{
    SubOption subOption;
    subOption.mode = static_cast<SubscribeMode>(provider.ConsumeIntegral<uint8_t>() % SUBSCRIBE_MODE_COUNT);
    subOption.event = provider.ConsumeRandomLengthString(MAX_STRING_LENGTH);
    MessageParcel subOptionParcel;
    ITypesUtil::Marshalling(subOption, subOptionParcel);
    SubOption subOptionOut;
    ITypesUtil::Unmarshalling(subOptionOut, subOptionParcel);
}

void OnNotifyConfigRoundTripFuzz(FuzzedDataProvider &provider)
{
    NotifyConfig notifyConfig;
    notifyConfig.delay_ = provider.ConsumeIntegral<uint32_t>();
    notifyConfig.isFull_ = provider.ConsumeBool();
    MessageParcel notifyConfigParcel;
    ITypesUtil::Marshalling(notifyConfig, notifyConfigParcel);
    NotifyConfig notifyConfigOut;
    ITypesUtil::Unmarshalling(notifyConfigOut, notifyConfigParcel);
}

void OnChangedDataRoundTripFuzz(FuzzedDataProvider &provider)
{
    RdbChangedData changedData = ConsumeChangedData(provider);
    MessageParcel changedDataParcel;
    ITypesUtil::Marshalling(changedData, changedDataParcel);
    RdbChangedData changedDataOut;
    ITypesUtil::Unmarshalling(changedDataOut, changedDataParcel);
}

void OnReferenceRoundTripFuzz(FuzzedDataProvider &provider)
{
    Reference reference = ConsumeReference(provider);
    MessageParcel referenceParcel;
    ITypesUtil::Marshalling(reference, referenceParcel);
    Reference referenceOut;
    ITypesUtil::Unmarshalling(referenceOut, referenceParcel);
}

void OnStatReporterRoundTripFuzz(FuzzedDataProvider &provider)
{
    StatReporter statReporter;
    statReporter.statType = provider.ConsumeIntegral<uint32_t>();
    statReporter.bundleName = provider.ConsumeRandomLengthString(MAX_STRING_LENGTH);
    statReporter.storeName = provider.ConsumeRandomLengthString(MAX_STRING_LENGTH);
    statReporter.subType = provider.ConsumeIntegral<uint32_t>();
    statReporter.costTime = provider.ConsumeIntegral<uint32_t>();
    MessageParcel statReporterParcel;
    ITypesUtil::Marshalling(statReporter, statReporterParcel);
    StatReporter statReporterOut;
    ITypesUtil::Unmarshalling(statReporterOut, statReporterParcel);
}

void OnOriginRoundTripFuzz(FuzzedDataProvider &provider)
{
    Origin origin = ConsumeOrigin(provider);
    MessageParcel originParcel;
    ITypesUtil::Marshalling(origin, originParcel);
    Origin originOut;
    ITypesUtil::Unmarshalling(originOut, originParcel);
}

void OnSyncerParamRoundTripFuzz(FuzzedDataProvider &provider)
{
    RdbSyncerParam syncerParam = ConsumeSyncerParam(provider);
    MessageParcel syncerParamParcel;
    ITypesUtil::Marshalling(syncerParam, syncerParamParcel);
    RdbSyncerParam syncerParamOut;
    ITypesUtil::Unmarshalling(syncerParamOut, syncerParamParcel);
}

void OnStatisticRoundTripFuzz(FuzzedDataProvider &provider)
{
    Statistic statistic;
    statistic.total = provider.ConsumeIntegral<uint32_t>();
    statistic.success = provider.ConsumeIntegral<uint32_t>();
    statistic.failed = provider.ConsumeIntegral<uint32_t>();
    statistic.untreated = provider.ConsumeIntegral<uint32_t>();
    MessageParcel statisticParcel;
    ITypesUtil::Marshalling(statistic, statisticParcel);
    Statistic statisticOut;
    ITypesUtil::Unmarshalling(statisticOut, statisticParcel);
}

void OnRdbTypesUtilsFuzz(FuzzedDataProvider &provider)
{
    OnPredicatesRoundTripFuzz(provider);
    OnOptionRoundTripFuzz(provider);
    OnSubOptionRoundTripFuzz(provider);
    OnNotifyConfigRoundTripFuzz(provider);
    OnChangedDataRoundTripFuzz(provider);
    OnReferenceRoundTripFuzz(provider);
    OnStatReporterRoundTripFuzz(provider);
    OnOriginRoundTripFuzz(provider);
    OnSyncerParamRoundTripFuzz(provider);
    OnStatisticRoundTripFuzz(provider);
}
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider provider(data, size);
    OHOS::OnRdbTypesUtilsFuzz(provider);
    return 0;
}
