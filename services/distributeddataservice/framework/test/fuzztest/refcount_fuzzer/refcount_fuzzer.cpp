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
#include "refcount_fuzzer.h"
#include "utils/ref_count.h"

using namespace OHOS::DistributedData;

namespace OHOS {
void RefCountFuzz(FuzzedDataProvider &provider)
{
    RefCount defaultRef;
    (void)static_cast<bool>(defaultRef);

    bool withCallback = provider.ConsumeBool();
    if (withCallback) {
        RefCount refWithAction([]() {});
        (void)static_cast<bool>(refWithAction);

        RefCount copied(refWithAction);
        (void)static_cast<bool>(copied);

        RefCount moved(std::move(refWithAction));
        (void)static_cast<bool>(moved);

        RefCount assigned([]() {});
        assigned = copied;
        (void)static_cast<bool>(assigned);

        RefCount moveAssigned([]() {});
        moveAssigned = std::move(moved);
        (void)static_cast<bool>(moveAssigned);
    } else {
        RefCount emptyRef;
        (void)static_cast<bool>(emptyRef);

        RefCount copied(emptyRef);
        (void)static_cast<bool>(copied);

        RefCount moved(std::move(emptyRef));
        (void)static_cast<bool>(moved);
    }
}
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider provider(data, size);
    OHOS::RefCountFuzz(provider);
    return 0;
}
