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
#include "storemetadata_fuzzer.h"
#include "metadata/store_meta_data.h"
#include "metadata/secret_key_meta_data.h"
#include "metadata/bundle_version_meta_data.h"
#include "metadata/device_meta_data.h"
#include "metadata/user_meta_data.h"
#include "metadata/version_meta_data.h"
#include "metadata/corrupted_meta_data.h"
#include "metadata/appid_meta_data.h"
#include "metadata/object_user_meta_data.h"
#include "metadata/capability_range.h"
#include "metadata/capability_meta_data.h"

using namespace OHOS::DistributedData;

namespace OHOS {
void FuzzExtendedMetadata(Serializable::json &node)
{
    DeviceMetaData deviceMeta;
    deviceMeta.Marshal(node);
    deviceMeta.Unmarshal(node);

    UserStatus userStatus;
    userStatus.Marshal(node);
    userStatus.Unmarshal(node);

    UserMetaData userMetaData;
    userMetaData.Marshal(node);
    userMetaData.Unmarshal(node);

    VersionMetaData versionMeta;
    versionMeta.Marshal(node);
    versionMeta.Unmarshal(node);

    CorruptedMetaData corruptedMeta;
    corruptedMeta.Marshal(node);
    corruptedMeta.Unmarshal(node);

    AppIDMetaData appIdMeta;
    appIdMeta.Marshal(node);
    appIdMeta.Unmarshal(node);

    ObjectUserMetaData objectUserMeta;
    objectUserMeta.Marshal(node);
    objectUserMeta.Unmarshal(node);

    CapabilityRange capabilityRange;
    capabilityRange.Marshal(node);
    capabilityRange.Unmarshal(node);

    CapMetaData capMeta;
    capMeta.Marshal(node);
    capMeta.Unmarshal(node);
}

void StoreMetaDataFuzz(FuzzedDataProvider &provider)
{
    Serializable::json node;
    std::string key = provider.ConsumeRandomLengthString();
    std::string strVal = provider.ConsumeRandomLengthString();
    int intVal = provider.ConsumeIntegral<int>();
    bool boolVal = provider.ConsumeBool();
    node[key] = strVal;
    node["integer"] = intVal;
    node["boolean"] = boolVal;

    StoreMetaData storeMeta;
    storeMeta.Marshal(node);
    storeMeta.Unmarshal(node);

    SecretKeyMetaData secretKey;
    secretKey.Marshal(node);
    secretKey.Unmarshal(node);

    BundleVersionMetaData bundleVersion;
    bundleVersion.Marshal(node);
    bundleVersion.Unmarshal(node);

    FuzzExtendedMetadata(node);

    std::string jsonStr = provider.ConsumeRemainingBytesAsString();
    StoreMetaData metaFromStr;
    metaFromStr.Unmarshall(jsonStr);
    SecretKeyMetaData secretKeyFromStr;
    secretKeyFromStr.Unmarshall(jsonStr);
    DeviceMetaData deviceMetaFromStr;
    deviceMetaFromStr.Unmarshall(jsonStr);
    UserMetaData userMetaFromStr;
    userMetaFromStr.Unmarshall(jsonStr);
}
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider provider(data, size);
    OHOS::StoreMetaDataFuzz(provider);
    return 0;
}
