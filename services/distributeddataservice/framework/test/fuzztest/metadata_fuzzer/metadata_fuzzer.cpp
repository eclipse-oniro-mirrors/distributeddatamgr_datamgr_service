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
#include "metadata_fuzzer.h"
#include "metadata/switches_meta_data.h"
#include "metadata/strategy_meta_data.h"
#include "metadata/store_meta_data_local.h"
#include "metadata/matrix_meta_data.h"
#include "metadata/auto_launch_meta_data.h"
#include "metadata/special_channel_data.h"
#include "metadata/meta_data.h"

using namespace OHOS::DistributedData;

namespace OHOS {
void MetadataFuzz(FuzzedDataProvider &provider)
{
    Serializable::json node;
    std::string key = provider.ConsumeRandomLengthString();
    std::string strVal = provider.ConsumeRandomLengthString();
    int intVal = provider.ConsumeIntegral<int>();
    bool boolVal = provider.ConsumeBool();
    node[key] = strVal;
    node["integer"] = intVal;
    node["boolean"] = boolVal;

    SwitchesMetaData switchesMeta;
    switchesMeta.Marshal(node);
    switchesMeta.Unmarshal(node);

    StrategyMeta strategyMeta;
    strategyMeta.Marshal(node);
    strategyMeta.Unmarshal(node);

    StoreMetaDataLocal storeMetaLocal;
    storeMetaLocal.Marshal(node);
    storeMetaLocal.Unmarshal(node);

    PolicyValue policyValue;
    policyValue.Marshal(node);
    policyValue.Unmarshal(node);

    MatrixMetaData matrixMeta;
    matrixMeta.Marshal(node);
    matrixMeta.Unmarshal(node);

    AutoLaunchMetaData autoLaunchMeta;
    autoLaunchMeta.Marshal(node);
    autoLaunchMeta.Unmarshal(node);

    SpecialChannelData specialChannel;
    specialChannel.Marshal(node);
    specialChannel.Unmarshal(node);

    MetaData metaData;
    metaData.Marshal(node);
    metaData.Unmarshal(node);

    std::string jsonStr = provider.ConsumeRemainingBytesAsString();
    SwitchesMetaData switchesFromStr;
    switchesFromStr.Unmarshall(jsonStr);
    StoreMetaDataLocal storeLocalFromStr;
    storeLocalFromStr.Unmarshall(jsonStr);
    AutoLaunchMetaData autoLaunchFromStr;
    autoLaunchFromStr.Unmarshall(jsonStr);
}
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider provider(data, size);
    OHOS::MetadataFuzz(provider);
    return 0;
}
