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
#include "utils_fuzzer.h"
#include "utils/anonymous.h"
#include "utils/base64_utils.h"
#include "utils/block_integer.h"
#include "serializable/serializable.h"

using namespace OHOS::DistributedData;

namespace OHOS {
constexpr size_t MAX_BYTES_SIZE = 256;

void UtilsFuzz(FuzzedDataProvider &provider)
{
    std::string name = provider.ConsumeRandomLengthString();
    Anonymous::Change(name);

    std::vector<uint8_t> bytes = provider.ConsumeBytes<uint8_t>(
        provider.ConsumeIntegralInRange<size_t>(0, MAX_BYTES_SIZE));
    std::string encoded = Base64::Encode(bytes);
    Base64::Decode(encoded);

    std::string jsonStr = provider.ConsumeRandomLengthString();
    Serializable::IsJson(jsonStr);
    Serializable::ToJson(jsonStr);

    int interval = provider.ConsumeIntegralInRange<int>(1, 100);
    BlockInteger blockInt(interval);
    blockInt = provider.ConsumeIntegral<int>();
    blockInt++;
    blockInt++;
    (void)static_cast<int>(blockInt);
}
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider provider(data, size);
    OHOS::UtilsFuzz(provider);
    return 0;
}
