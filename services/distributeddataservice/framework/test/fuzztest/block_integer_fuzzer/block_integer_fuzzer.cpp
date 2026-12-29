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
#include "block_integer_fuzzer.h"
#include "utils/block_integer.h"

using namespace OHOS::DistributedData;

namespace OHOS {
void BlockIntegerFuzz(FuzzedDataProvider &provider)
{
    // interval 限制在小范围，避免 usleep 阻塞 fuzzer 过久
    int32_t interval = provider.ConsumeIntegralInRange<int32_t>(0, 1000);
    BlockInteger blockInt(interval);

    // 拷贝构造（.h 内联）
    BlockInteger copied(blockInt);
    (void)static_cast<int>(copied);

    // operator=(int)（.cpp 实现）
    int32_t value = provider.ConsumeIntegral<int32_t>();
    blockInt = value;

    // operator int() 与 operator<(int)（.h 内联）
    (void)static_cast<int>(blockInt);
    (void)(blockInt < value);

    // 前置自增 operator++()（.cpp 实现，含 usleep）
    ++blockInt;
    (void)static_cast<int>(blockInt);

    // 后置自增 operator++(int)（.cpp 实现，含 usleep 与临时对象构造）
    BlockInteger postInc = blockInt++;
    (void)static_cast<int>(postInc);

    // 再次赋值并比较，覆盖 operator=(int) 不同输入
    int32_t another = provider.ConsumeIntegral<int32_t>();
    blockInt = another;
    (void)static_cast<int>(blockInt);
    (void)(blockInt < another);
}
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider provider(data, size);
    OHOS::BlockIntegerFuzz(provider);
    return 0;
}
