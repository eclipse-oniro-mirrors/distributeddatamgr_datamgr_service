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

#include "bmsdelegate_fuzzer.h"

#include <fuzzer/FuzzedDataProvider.h>

#include <cstddef>
#include <cstdint>
#include <string>

#include "bms/bms_delegate.h"

using namespace OHOS::DistributedData;

namespace OHOS {
// Semantic bundle name pool: the installed settings bundle drives the BMS
// query success path on a live system, the uninstalled bundle drives the
// query failure branch, the empty bundle drives the empty-argument branch.
constexpr const char *BUNDLE_NAME_POOL[] = {
    "com.ohos.settingsdata",
    "com.example.provider",
    "",
};
constexpr size_t BUNDLE_NAME_POOL_SIZE = sizeof(BUNDLE_NAME_POOL) / sizeof(BUNDLE_NAME_POOL[0]);

// GetCallerAppIdentifier drives the BMS proxy acquisition (cached object,
// samgr lookup, death recipient registration) and the bundle info query,
// whose failure branches return an empty identifier.
void GetCallerAppIdentifierFuzz(FuzzedDataProvider &fdp)
{
    auto delegate = BmsDelegate::GetInstance();
    if (delegate == nullptr) {
        return;
    }
    std::string bundleName = BUNDLE_NAME_POOL[fdp.ConsumeIntegral<uint8_t>() % BUNDLE_NAME_POOL_SIZE];
    int32_t userId = fdp.ConsumeIntegral<int32_t>();
    (void)delegate->GetCallerAppIdentifier(bundleName, userId);
}
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (data == nullptr) {
        return 0;
    }
    FuzzedDataProvider fdp(data, size);
    OHOS::GetCallerAppIdentifierFuzz(fdp);
    return 0;
}
