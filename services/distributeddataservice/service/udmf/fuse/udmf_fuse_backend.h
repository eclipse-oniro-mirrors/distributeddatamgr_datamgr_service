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
#include "virtual_entry.h"

namespace OHOS::UDMF {
inline constexpr uint32_t UDMF_FUSE_BACKEND_VERSION = 3;
inline constexpr char UDMF_FUSE_BACKEND_LIBRARY[] = "libudmf_fuse_backend.z.so";
inline constexpr char UDMF_FUSE_BACKEND_ENTRY[] = "GetUdmfFuseBackend";

struct UdmfFuseSessionMetadata {
    int32_t userId;
    uint32_t sourceTokenId;
    uint32_t recordIndex;
};

struct UdmfFuseBackendHost {
    using ReadHandler = std::function<int32_t(int32_t, const std::vector<uint8_t> &)>;

    std::function<ExecutorPool::TaskId(ExecutorPool &, ExecutorPool::Duration, ExecutorPool::Task)> schedule;
    bool (*removeTask)(ExecutorPool &executor, ExecutorPool::TaskId taskId);
    std::function<sptr<IRemoteObject::DeathRecipient>(ExecutorPool::Task)> makeDeathRecipient;
    std::function<sptr<IRemoteObject>(ReadHandler)> makeReadCallback;
};

// Internal ABI. The host and backend are built and installed together.
struct UdmfFuseBackend {
    void (*setHost)(const UdmfFuseBackendHost &host);
    bool (*isIdle)();
    void (*setExecutor)(const std::shared_ptr<ExecutorPool> &executor);
    // Returns a UDMF status code.
    int32_t (*registerEntry)(const std::string &key, const UdmfFuseSessionMetadata &metadata,
        const VirtualEntry &entry, const sptr<IRemoteObject> &provider);
    bool (*getMetadata)(const std::string &key, UdmfFuseSessionMetadata &metadata);
    int32_t (*activate)(const std::string &key, uint32_t targetTokenId, int32_t targetUid,
        int32_t targetGid, std::string &uri);
    void (*remove)(const std::string &key);
    bool (*isProxyAuthorized)(uint32_t requesterTokenId, const std::vector<uint32_t> &authorizedTokenIds);
};

const UdmfFuseBackendHost &GetUdmfFuseBackendHost();

extern "C" const UdmfFuseBackend *GetUdmfFuseBackend(uint32_t version);
} // namespace OHOS::UDMF

#endif // UDMF_FUSE_BACKEND_H
