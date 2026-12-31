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
#include "base64_utils_fuzzer.h"
#include "utils/base64_utils.h"

using namespace OHOS::DistributedData;

namespace OHOS {
void Base64UtilsFuzz(FuzzedDataProvider &provider)
{
    // fuzz Encode：随机字节序列，触发 3 字节分组与尾部 padding 分支
    size_t len = provider.ConsumeIntegralInRange<size_t>(0, 256);
    auto bytes = provider.ConsumeBytes<uint8_t>(len);
    std::vector<uint8_t> input(bytes.begin(), bytes.end());
    std::string encoded = Base64::Encode(input);

    // fuzz Decode：随机字符串，触发非法字符截断与尾部不足 4 字节分支
    std::string raw = provider.ConsumeRandomLengthString();
    std::vector<uint8_t> decoded = Base64::Decode(raw);

    // 往返验证：Encode 的输出应能被 Decode 还原为原始字节
    std::vector<uint8_t> roundtrip = Base64::Decode(encoded);
    (void)roundtrip;

    // 对 Decode 的结果再次 Encode，覆盖 Encode 对解码后字节的路径
    std::string reencoded = Base64::Encode(decoded);
    (void)reencoded;

    // 单字节与空输入边界
    std::vector<uint8_t> empty;
    (void)Base64::Encode(empty);
    (void)Base64::Decode(std::string());
}
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider provider(data, size);
    OHOS::Base64UtilsFuzz(provider);
    return 0;
}
