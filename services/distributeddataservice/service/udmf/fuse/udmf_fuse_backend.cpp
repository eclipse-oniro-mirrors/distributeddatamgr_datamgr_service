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

#include "udmf_fuse_backend.h"

#include "drag_proxy_authorization.h"
#include "udmf_fuse_session_manager.h"

namespace OHOS::UDMF {
namespace {
const UdmfFuseBackendHost *g_host = nullptr;

const UdmfFuseBackend BACKEND{
    [](const UdmfFuseBackendHost &host) { g_host = &host; },
    [] { return UdmfFuseSessionManager::GetInstance().IsIdle(); },
    [](const std::shared_ptr<ExecutorPool> &executor) {
        UdmfFuseSessionManager::GetInstance().SetExecutor(executor);
    },
    [](const std::string &key, const UdmfFuseSessionMetadata &metadata, const VirtualEntry &entry,
        const sptr<IRemoteObject> &provider) {
        return UdmfFuseSessionManager::GetInstance().Register(key, metadata, entry, provider);
    },
    [](const std::string &key, UdmfFuseSessionMetadata &metadata) {
        return UdmfFuseSessionManager::GetInstance().GetMetadata(key, metadata);
    },
    [](const std::string &key, uint32_t targetTokenId, int32_t targetUid, int32_t targetGid, std::string &uri) {
        return UdmfFuseSessionManager::GetInstance().Activate(key, targetTokenId, targetUid, targetGid, uri);
    },
    [](const std::string &key) {
        UdmfFuseSessionManager::GetInstance().Remove(key);
    },
    DragProxyAuthorization::IsAuthorized,
};
} // namespace

const UdmfFuseBackendHost &GetUdmfFuseBackendHost()
{
    return *g_host;
}

extern "C" __attribute__((visibility("default"))) const UdmfFuseBackend *GetUdmfFuseBackend(uint32_t version)
{
    return version == UDMF_FUSE_BACKEND_VERSION ? &BACKEND : nullptr;
}
} // namespace OHOS::UDMF
