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

#include "crypto_huks_mock.h"

#include <atomic>
#include <dlfcn.h>

#include "hks_api.h"
#include "hks_param.h"

namespace {
std::atomic<bool> g_initParamSetFail{ false };
std::atomic<bool> g_addParamsFail{ false };
std::atomic<bool> g_buildParamSetFail{ false };
std::atomic<bool> g_keyExistFail{ false };

using HksInitParamSetFn = int32_t (*)(struct HksParamSet **);
using HksAddParamsFn = int32_t (*)(struct HksParamSet *, const struct HksParam *, uint16_t);
using HksBuildParamSetFn = int32_t (*)(struct HksParamSet **);
using HksKeyExistFn = int32_t (*)(const struct HksBlob *, const struct HksParamSet *);
} // namespace

namespace OHOS::Test {
void CryptoHksMock::SetInitParamSetFail(bool fail)
{
    g_initParamSetFail.store(fail);
}

void CryptoHksMock::SetAddParamsFail(bool fail)
{
    g_addParamsFail.store(fail);
}

void CryptoHksMock::SetBuildParamSetFail(bool fail)
{
    g_buildParamSetFail.store(fail);
}

void CryptoHksMock::SetKeyExistFail(bool fail)
{
    g_keyExistFail.store(fail);
}

void CryptoHksMock::ResetAll()
{
    g_initParamSetFail.store(false);
    g_addParamsFail.store(false);
    g_buildParamSetFail.store(false);
    g_keyExistFail.store(false);
}
} // namespace OHOS::Test

// Interposed HUKS SDK symbols. The definitions below shadow the shared library
// symbols for the whole test binary; calls are forwarded through RTLD_NEXT so
// the real behaviour is unchanged unless a fault switch is armed.
extern "C" int32_t HksInitParamSet(struct HksParamSet **paramSet)
{
    if (g_initParamSetFail.load()) {
        return HKS_FAILURE;
    }
    static const auto real = reinterpret_cast<HksInitParamSetFn>(dlsym(RTLD_NEXT, "HksInitParamSet"));
    return real != nullptr ? real(paramSet) : HKS_FAILURE;
}

extern "C" int32_t HksAddParams(struct HksParamSet *paramSet, const struct HksParam *params, uint16_t paramCnt)
{
    if (g_addParamsFail.load()) {
        return HKS_FAILURE;
    }
    static const auto real = reinterpret_cast<HksAddParamsFn>(dlsym(RTLD_NEXT, "HksAddParams"));
    return real != nullptr ? real(paramSet, params, paramCnt) : HKS_FAILURE;
}

extern "C" int32_t HksBuildParamSet(struct HksParamSet **paramSet)
{
    if (g_buildParamSetFail.load()) {
        return HKS_FAILURE;
    }
    static const auto real = reinterpret_cast<HksBuildParamSetFn>(dlsym(RTLD_NEXT, "HksBuildParamSet"));
    return real != nullptr ? real(paramSet) : HKS_FAILURE;
}

extern "C" int32_t HksKeyExist(const struct HksBlob *keyName, const struct HksParamSet *paramSet)
{
    if (g_keyExistFail.load()) {
        return HKS_FAILURE;
    }
    static const auto real = reinterpret_cast<HksKeyExistFn>(dlsym(RTLD_NEXT, "HksKeyExist"));
    return real != nullptr ? real(keyName, paramSet) : HKS_FAILURE;
}
