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
#include "cloudlastsyncinfo_fuzzer.h"
#include "cloud/cloud_last_sync_info.h"

using namespace OHOS::DistributedData;

namespace OHOS {
void CloudLastSyncInfoFuzz(FuzzedDataProvider &provider)
{
    CloudLastSyncInfo info;
    info.id = provider.ConsumeRandomLengthString();
    info.storeId = provider.ConsumeRandomLengthString();
    info.startTime = provider.ConsumeIntegral<int64_t>();
    info.finishTime = provider.ConsumeIntegral<int64_t>();
    info.code = provider.ConsumeIntegral<int32_t>();
    info.syncStatus = provider.ConsumeIntegral<int32_t>();
    info.instanceId = provider.ConsumeIntegral<int32_t>();
    info.message = provider.ConsumeRandomLengthString();

    // Marshall/Unmarshall（API_EXPORT），内部经虚表派发调用 API_LOCAL 的 Marshal/Unmarshal
    Serializable::json node = info.Marshall();
    CloudLastSyncInfo unmarshalled;
    // 用 replace 错误处理器，避免 fuzz 串含非法 UTF-8 时 strict 模式抛异常（-fno-exceptions 下 abort）
    unmarshalled.Unmarshall(node.dump(-1, ' ', false, Serializable::error_handler_t::replace));

    // GetKey 两个公有重载（.cpp 实现，经 Constant::Join）
    int32_t user = provider.ConsumeIntegral<int32_t>();
    std::string bundleName = provider.ConsumeRandomLengthString();
    std::string storeId = provider.ConsumeRandomLengthString();
    int32_t instanceId = provider.ConsumeIntegral<int32_t>();
    (void)CloudLastSyncInfo::GetKey(user, bundleName, storeId, instanceId);
    (void)CloudLastSyncInfo::GetKey(user, bundleName);

    // Unmarshall 任意字符串，覆盖反序列化异常路径
    std::string jsonStr = provider.ConsumeRemainingBytesAsString();
    CloudLastSyncInfo fromStr;
    fromStr.Unmarshall(jsonStr);
}
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider provider(data, size);
    OHOS::CloudLastSyncInfoFuzz(provider);
    return 0;
}
