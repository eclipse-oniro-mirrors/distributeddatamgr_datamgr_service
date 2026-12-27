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

#include "hmfstagutil_fuzzer.h"

#include <fuzzer/FuzzedDataProvider.h>

#include "hmfs_tag_util.h"

namespace OHOS {
using namespace OHOS::DistributedData;

namespace {
constexpr size_t MAX_PATH_LENGTH = 256;
} // namespace

void OnHmfsTagUtilFuzz(FuzzedDataProvider &provider)
{
    std::string path = provider.ConsumeRandomLengthString(MAX_PATH_LENGTH);
    HmfsTagUtil::SetKeyFileFlag(path);
    HmfsTagUtil::GetKeyFileFlag(path);
    HmfsTagUtil::ClearKeyFileFlag(path);
}
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider provider(data, size);
    OHOS::OnHmfsTagUtilFuzz(provider);
    return 0;
}
