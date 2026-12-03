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

#include "udmf_fuse_backend_linker.h"

namespace OHOS::UDMF {
namespace {
int g_backendHandle = 0;
} // namespace

void *OpenFuseBackendLibrary()
{
    return &g_backendHandle;
}

FuseBackendEntry FindFuseBackendEntry(void *handle)
{
    return handle == &g_backendHandle ? GetUdmfFuseBackend : nullptr;
}

int CloseFuseBackendLibrary(void *handle)
{
    return handle == &g_backendHandle ? 0 : -1;
}
} // namespace OHOS::UDMF
