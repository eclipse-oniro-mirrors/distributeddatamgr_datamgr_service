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
#include "schemameta_fuzzer.h"
#include "cloud/schema_meta.h"
#include "cloud/cloud_info.h"
#include "cloud/cloud_extra_data.h"
#include "cloud/cloud_last_sync_info.h"
#include "cloud/cloud_db_sync_config.h"
#include "cloud/subscription.h"

using namespace OHOS::DistributedData;

namespace OHOS {
void FuzzCloudExtraTypes(Serializable::json &node)
{
    ExtraData extraData;
    extraData.Marshal(node);
    extraData.Unmarshal(node);

    ExtensionInfo extensionInfo;
    extensionInfo.Marshal(node);
    extensionInfo.Unmarshal(node);

    Context context;
    context.Marshal(node);
    context.Unmarshal(node);

    Subscription subscription;
    subscription.Marshal(node);
    subscription.Unmarshal(node);

    Subscription::Relation relation;
    relation.Marshal(node);
    relation.Unmarshal(node);
}

void FuzzCloudUnmarshall(const std::string &jsonStr)
{
    SchemaMeta metaFromStr;
    metaFromStr.Unmarshall(jsonStr);
    CloudInfo infoFromStr;
    infoFromStr.Unmarshall(jsonStr);
    CloudLastSyncInfo lastSyncFromStr;
    lastSyncFromStr.Unmarshall(jsonStr);
    CloudDbSyncConfig dbSyncConfigFromStr;
    dbSyncConfigFromStr.Unmarshall(jsonStr);
    Subscription subscriptionFromStr;
    subscriptionFromStr.Unmarshall(jsonStr);
}

void SchemaMetaFuzz(FuzzedDataProvider &provider)
{
    Serializable::json node;
    std::string key = provider.ConsumeRandomLengthString();
    std::string strVal = provider.ConsumeRandomLengthString();
    int intVal = provider.ConsumeIntegral<int>();
    bool boolVal = provider.ConsumeBool();
    node[key] = strVal;
    node["integer"] = intVal;
    node["boolean"] = boolVal;

    SchemaMeta schemaMeta;
    schemaMeta.Marshal(node);
    schemaMeta.Unmarshal(node);

    SchemaMeta::Database database;
    database.Marshal(node);
    database.Unmarshal(node);

    SchemaMeta::Table table;
    table.Marshal(node);
    table.Unmarshal(node);

    SchemaMeta::Field field;
    field.Marshal(node);
    field.Unmarshal(node);

    SchemaMeta::CompatibleConstraint constraint;
    constraint.Marshal(node);
    constraint.Unmarshal(node);

    SchemaMeta::FieldsPolicy fieldsPolicy;
    fieldsPolicy.Marshal(node);
    fieldsPolicy.Unmarshal(node);

    SchemaMeta::CompatiblePolicy compatiblePolicy;
    compatiblePolicy.Marshal(node);
    compatiblePolicy.Unmarshal(node);

    FuzzCloudExtraTypes(node);

    std::string jsonStr = provider.ConsumeRemainingBytesAsString();
    FuzzCloudUnmarshall(jsonStr);
}
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider provider(data, size);
    OHOS::SchemaMetaFuzz(provider);
    return 0;
}
