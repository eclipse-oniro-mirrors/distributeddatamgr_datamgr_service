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

#ifndef UDMF_FUSE_BACKEND_H
#define UDMF_FUSE_BACKEND_H

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "executor_pool.h"
#include "iremote_object.h"
#include "udmf_fuse_provider_reader.h"
#include "virtual_entry.h"

namespace OHOS::UDMF {
inline constexpr char UDMF_FUSE_BACKEND_LIBRARY[] = "libudmf_fuse_backend.z.so";
inline constexpr char UDMF_FUSE_BACKEND_ENTRY[] = "GetUdmfFuseBackend";

struct UdmfFuseSessionMetadata {
    int32_t userId;
    uint32_t sourceTokenId;
    uint32_t recordIndex;
};

enum class UdmfFuseRemovalScope : uint8_t {
    ANY,
    PENDING_ONLY,
};

struct UdmfFuseActivationRequest {
    const std::string &sessionId;
    uint32_t targetTokenId;
    int32_t targetUid;
    int32_t targetGid;
    // Invoked synchronously after activation, with the session mutex released.
    std::function<bool()> authorizeUris;
};

struct UdmfFuseBackendHost {
    std::function<ExecutorPool::TaskId(ExecutorPool &, ExecutorPool::Duration, ExecutorPool::Task)> schedule;
    bool (*removeTask)(ExecutorPool &executor, ExecutorPool::TaskId taskId);
    std::function<sptr<IRemoteObject::DeathRecipient>(ExecutorPool::Task)> makeDeathRecipient;
    decltype(&ReadUdmfFuseProvider) readProvider;
    decltype(&CancelUdmfFuseProvider) cancelProvider;
};

// Internal ABI. The host and backend are built and installed together.
struct UdmfFuseBackend {
    void (*setHost)(const UdmfFuseBackendHost &host);
    bool (*isIdle)();
    void (*retryUnmounts)();
    void (*setExecutor)(const std::shared_ptr<ExecutorPool> &executor);
    // Returns 0 or a negative errno.
    int32_t (*registerEntry)(const std::string &key, const UdmfFuseSessionMetadata &metadata,
        const VirtualEntry &entry, const sptr<IRemoteObject> &provider);
    bool (*getMetadata)(const std::string &key, UdmfFuseSessionMetadata &metadata);
    int32_t (*activate)(const UdmfFuseActivationRequest &request, std::string &uri);
    bool (*remove)(const std::string &key, UdmfFuseRemovalScope scope);
    bool (*isProxyAuthorized)(uint32_t requesterTokenId, const std::vector<uint32_t> &authorizedTokenIds);
    // Preflight only. Register rechecks quota while publishing the session.
    int32_t (*checkRegistration)(const std::string &key, uint32_t sourceTokenId);
};

const UdmfFuseBackendHost &GetUdmfFuseBackendHost();

extern "C" const UdmfFuseBackend *GetUdmfFuseBackend();
} // namespace OHOS::UDMF

#endif // UDMF_FUSE_BACKEND_H
