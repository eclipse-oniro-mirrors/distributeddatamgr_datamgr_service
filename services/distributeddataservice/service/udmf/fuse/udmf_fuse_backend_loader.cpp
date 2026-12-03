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

#define LOG_TAG "UdmfFuseBackendLoader"

#include "udmf_fuse_backend_loader.h"

#include <chrono>
#include <dlfcn.h>
#include <mutex>
#include <new>
#include <optional>
#include <utility>

#include "log_print.h"
#include "udmf_fuse_backend_linker.h"
#include "virtual_entry_read_callback_stub.h"

namespace OHOS::UDMF {
namespace {
using BackendRef = std::shared_ptr<const UdmfFuseBackend>;
constexpr std::chrono::seconds IDLE_CHECK_INTERVAL(10);

std::mutex g_loadMutex;
void *g_handle = nullptr;
BackendRef g_backend;
UdmfFuseBackendHost g_host;
std::weak_ptr<ExecutorPool> g_executor;
ExecutorPool::TaskId g_idleTask = ExecutorPool::INVALID_TASK_ID;
uint64_t g_executorGeneration = 0;

// The handler and all of its captures must be destroyed before the library reference.
// These wrappers and the executor's own closures are compiled into the host library.
template<typename Handler>
struct PinnedHandler {
    BackendRef backend;
    Handler handler;
};

class ProviderDeathRecipient final : public IRemoteObject::DeathRecipient {
public:
    explicit ProviderDeathRecipient(PinnedHandler<ExecutorPool::Task> handler) : handler_(std::move(handler))
    {
    }

    void OnRemoteDied(const wptr<IRemoteObject> &remote) override
    {
        (void)remote;
        handler_.handler();
    }

private:
    const PinnedHandler<ExecutorPool::Task> handler_;
};

class ProviderReadCallback final : public VirtualEntryReadCallbackStub {
public:
    explicit ProviderReadCallback(PinnedHandler<UdmfFuseBackendHost::ReadHandler> handler)
        : handler_(std::move(handler))
    {
    }

    int32_t OnResult(int32_t status, const std::vector<uint8_t> &data) override
    {
        auto handler = TakeHandler();
        return handler.has_value() ? handler->handler(status, data) : 0;
    }

private:
    std::optional<PinnedHandler<UdmfFuseBackendHost::ReadHandler>> TakeHandler()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return std::exchange(handler_, std::nullopt);
    }

    std::mutex mutex_;
    std::optional<PinnedHandler<UdmfFuseBackendHost::ReadHandler>> handler_;
};

void BindHost(const BackendRef &backend)
{
    std::weak_ptr<const UdmfFuseBackend> weak = backend;
    g_host = {
        [weak](ExecutorPool &executor, ExecutorPool::Duration delay, ExecutorPool::Task task) {
            auto run = [pinned = PinnedHandler<ExecutorPool::Task>{ weak.lock(), std::move(task) }] {
                pinned.handler();
            };
            return delay == ExecutorPool::INVALID_DELAY ? executor.Execute(std::move(run))
                                                        : executor.Schedule(delay, std::move(run));
        },
        [](ExecutorPool &executor, ExecutorPool::TaskId taskId) { return executor.Remove(taskId, false); },
        [weak](ExecutorPool::Task task) -> sptr<IRemoteObject::DeathRecipient> {
            return new (std::nothrow) ProviderDeathRecipient({ weak.lock(), std::move(task) });
        },
        [weak](UdmfFuseBackendHost::ReadHandler handler) -> sptr<IRemoteObject> {
            return new (std::nothrow) ProviderReadCallback({ weak.lock(), std::move(handler) });
        },
    };
    backend->setHost(g_host);
}

void OpenBackendLocked()
{
    void *handle = OpenFuseBackendLibrary();
    if (handle == nullptr) {
        const char *error = dlerror();
        ZLOGE("Open FUSE backend failed: %{public}s", error == nullptr ? "unknown error" : error);
        return;
    }
    auto getBackend = FindFuseBackendEntry(handle);
    const auto *backend = getBackend == nullptr ? nullptr : getBackend(UDMF_FUSE_BACKEND_VERSION);
    if (backend == nullptr) {
        ZLOGE("FUSE backend entry is missing or ABI version does not match");
        (void)CloseFuseBackendLibrary(handle);
        return;
    }
    g_handle = handle;
    g_backend = BackendRef(backend, [](const UdmfFuseBackend *) {});
    BindHost(g_backend);
    g_backend->setExecutor(g_executor.lock());
    ZLOGI("Loaded UDMF FUSE backend");
}

bool UnloadIfIdleLocked()
{
    if (g_backend == nullptr || g_backend.use_count() != 1 || !g_backend->isIdle()) {
        return false;
    }
    // A FUSE worker may have queued a pinned task before the last controller was removed.
    if (g_backend.use_count() != 1) {
        return false;
    }
    if (CloseFuseBackendLibrary(g_handle) != 0) {
        const char *error = dlerror();
        ZLOGW("Close FUSE backend failed: %{public}s", error == nullptr ? "unknown error" : error);
        return false;
    }
    g_backend.reset();
    g_host = {};
    g_handle = nullptr;
    ZLOGI("Closed UDMF FUSE backend handle");
    return true;
}

void ScheduleIdleCheckLocked()
{
    auto executor = g_executor.lock();
    if (g_backend == nullptr || executor == nullptr || g_idleTask != ExecutorPool::INVALID_TASK_ID) {
        return;
    }
    auto generation = g_executorGeneration;
    g_idleTask = executor->Schedule(IDLE_CHECK_INTERVAL, [generation] {
        std::lock_guard<std::mutex> lock(g_loadMutex);
        if (generation != g_executorGeneration) {
            return;
        }
        g_idleTask = ExecutorPool::INVALID_TASK_ID;
        if (!UnloadIfIdleLocked()) {
            ScheduleIdleCheckLocked();
        }
    });
}
} // namespace

void UdmfFuseBackendLoader::SetExecutor(const std::shared_ptr<ExecutorPool> &executor)
{
    // An old pool may wait for its idle check to return during destruction.
    std::shared_ptr<ExecutorPool> previous;
    std::lock_guard<std::mutex> lock(g_loadMutex);
    previous = g_executor.lock();
    if (previous != executor) {
        ++g_executorGeneration;
        if (previous != nullptr && g_idleTask != ExecutorPool::INVALID_TASK_ID) {
            (void)previous->Remove(g_idleTask, false);
        }
        g_idleTask = ExecutorPool::INVALID_TASK_ID;
        g_executor = executor;
    }
    if (g_backend != nullptr) {
        g_backend->setExecutor(executor);
        ScheduleIdleCheckLocked();
    }
}

std::shared_ptr<const UdmfFuseBackend> UdmfFuseBackendLoader::Load()
{
    std::lock_guard<std::mutex> lock(g_loadMutex);
    if (g_backend == nullptr) {
        OpenBackendLocked();
    }
    ScheduleIdleCheckLocked();
    return g_backend;
}

std::shared_ptr<const UdmfFuseBackend> UdmfFuseBackendLoader::GetLoaded()
{
    std::lock_guard<std::mutex> lock(g_loadMutex);
    return g_backend;
}

bool UdmfFuseBackendLoader::UnloadIfIdle()
{
    std::lock_guard<std::mutex> lock(g_loadMutex);
    return UnloadIfIdleLocked();
}
} // namespace OHOS::UDMF
