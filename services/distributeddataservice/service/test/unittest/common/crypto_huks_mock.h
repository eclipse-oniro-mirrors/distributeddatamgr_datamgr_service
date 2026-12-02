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

#ifndef OHOS_DISTRIBUTED_DATA_SERVICES_SERVICE_TEST_CRYPTO_HUKS_MOCK_H
#define OHOS_DISTRIBUTED_DATA_SERVICES_SERVICE_TEST_CRYPTO_HUKS_MOCK_H

namespace OHOS::Test {
// Fault-injection switches for the HUKS SDK functions used by CryptoManager.
// The mock interposes the real HUKS library symbols at link time and forwards
// every call to the real implementation unless the matching switch is armed,
// so the failure branches of HksInitParamSet / HksAddParams / HksBuildParamSet
// and the unexpected-error branch of PrepareRootKey can be covered in UT.
class CryptoHksMock {
public:
    static void SetInitParamSetFail(bool fail);
    static void SetAddParamsFail(bool fail);
    static void SetBuildParamSetFail(bool fail);
    static void SetKeyExistFail(bool fail);
    static void ResetAll();
};
} // namespace OHOS::Test
#endif // OHOS_DISTRIBUTED_DATA_SERVICES_SERVICE_TEST_CRYPTO_HUKS_MOCK_H
