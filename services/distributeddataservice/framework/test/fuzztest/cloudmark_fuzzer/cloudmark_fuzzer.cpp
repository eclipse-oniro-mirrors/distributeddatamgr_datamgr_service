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
#include "cloudmark_fuzzer.h"
#include "cloud/cloud_mark.h"
#include "metadata/store_meta_data.h"

using namespace OHOS::DistributedData;

namespace OHOS {
void CloudMarkFuzz(FuzzedDataProvider &provider)
{
    StoreMetaData meta;
    meta.bundleName = provider.ConsumeRandomLengthString();
    meta.deviceId = provider.ConsumeRandomLengthString();
    meta.storeId = provider.ConsumeRandomLengthString();
    meta.user = std::to_string(provider.ConsumeIntegral<int32_t>());
    meta.instanceId = provider.ConsumeIntegral<int32_t>();

    CloudMark cloudMark(meta);
    cloudMark.isClearWaterMark = provider.ConsumeBool();
    cloudMark.bundleName = provider.ConsumeRandomLengthString();
    cloudMark.deviceId = provider.ConsumeRandomLengthString();
    cloudMark.storeId = provider.ConsumeRandomLengthString();
    cloudMark.userId = provider.ConsumeIntegral<int32_t>();
    cloudMark.index = provider.ConsumeIntegral<int32_t>();

    // Marshall/Unmarshall（API_EXPORT），内部经虚表派发调用 API_LOCAL 的 Marshal/Unmarshal
    Serializable::json node = cloudMark.Marshall();
    CloudMark unmarshalled;
    // 用 replace 错误处理器，避免 fuzz 串含非法 UTF-8 时 strict 模式抛异常（-fno-exceptions 下 abort）
    unmarshalled.Unmarshall(node.dump(-1, ' ', false, Serializable::error_handler_t::replace));

    // operator== 为 API_LOCAL（隐藏可见性），fuzz 仅链接 distributeddatasvcfwk（-fvisibility=hidden
    // 共享库）时不可见，直接调用会报 undefined reference。改用导出的 operator!= 取反，
    // 其内部（cloud_mark.cpp）仍会调用 operator==，等价覆盖不变。
    (void)(!(cloudMark != unmarshalled));
    (void)(cloudMark != unmarshalled);

    cloudMark.GetKey();

    std::string jsonStr = provider.ConsumeRemainingBytesAsString();
    CloudMark fromStr;
    fromStr.Unmarshall(jsonStr);
}
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider provider(data, size);
    OHOS::CloudMarkFuzz(provider);
    return 0;
}
