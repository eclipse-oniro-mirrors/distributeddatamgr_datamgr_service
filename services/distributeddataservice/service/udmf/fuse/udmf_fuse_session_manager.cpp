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

#include "udmf_fuse_session_manager.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <iterator>
#include <new>
#include <unordered_set>
#include <utility>

#include "drag_proxy_authorization.h"
#include "log_print.h"
#include "sandbox_helper.h"
#include "thread/thread_manager.h"
#include "udmf_fuse_controller.h"
#include "udmf_fuse_mount_adapter.h"
#include "utils/crypto.h"

namespace OHOS::UDMF {
namespace {
// /mnt/data is a shared mount tree. Appspawn exposes the per-user UDMF FUSE directory through a
// stable application-side path, so the mount is visible to the drop target without exposing user IDs.
constexpr char UDMF_FUSE_MOUNT_PREFIX[] = "/mnt/data/";
constexpr char UDMF_FUSE_MOUNT_SUFFIX[] = "/udmf_fuse/files";
constexpr char UDMF_FUSE_APP_MOUNT_POINT[] = "/data/service/el2/udmf_fuse/files";
constexpr std::chrono::hours ACTIVE_SESSION_LEASE(24);
constexpr std::chrono::seconds INITIAL_OPEN_TIMEOUT(30);
constexpr std::chrono::seconds IDLE_SESSION_TIMEOUT(5);
constexpr std::chrono::seconds DRAINING_GRACE_PERIOD(30);
constexpr size_t MAX_ENTRY_ID_BYTES = 1024;
constexpr size_t MAX_NAME_BYTES = 255;
constexpr uint32_t MAX_ENTRY_DEPTH = 64;
constexpr uint32_t MAX_ENTRY_COUNT = 4096;
constexpr uint32_t MAX_PENDING_SESSIONS = 8;
constexpr uint32_t MAX_PENDING_SESSIONS_PER_SOURCE = 4;
constexpr uint32_t MAX_ACTIVE_SESSIONS = 3;
constexpr uint32_t RESERVED_EXECUTOR_THREADS = 2;
constexpr uint32_t MAX_ACTIVE_SESSIONS_PER_SOURCE = 2;
constexpr int32_t ALIAS_LENGTH = 32;
constexpr int32_t ALIAS_MINIMUM = 'a';
constexpr int32_t ALIAS_MAXIMUM = 'z';

std::pair<int32_t, int32_t> ResolveAccessIdentity(uint32_t targetTokenId, int32_t targetUid, int32_t targetGid)
{
    int32_t proxyUid = -1;
    if (!DragProxyAuthorization::GetFileManagerProxyUid(targetTokenId, proxyUid)) {
        return { targetUid, targetGid };
    }
    ZLOGI("Use file manager as FUSE reader for desktop drop, uid:%{public}d", proxyUid);
    return { proxyUid, proxyUid };
}

std::string GenerateAlias()
{
    auto random = DistributedData::Crypto::Random(ALIAS_LENGTH, ALIAS_MINIMUM, ALIAS_MAXIMUM);
    return random.size() == static_cast<size_t>(ALIAS_LENGTH) ? std::string(random.begin(), random.end()) : "";
}

std::string BuildAppUri(const std::string &relativePath)
{
    return "file://" + UdmfFuseSessionManager::GetAppMountPoint() + "/" +
        AppFileService::SandboxHelper::Encode(relativePath);
}

bool IsValidEntry(const VirtualEntry &entry, uint32_t depth, uint32_t &count)
{
    if (depth > MAX_ENTRY_DEPTH || count >= MAX_ENTRY_COUNT) {
        return false;
    }
    ++count;
    if (entry.name.empty() || entry.name.size() > MAX_NAME_BYTES || entry.name == "." || entry.name == ".." ||
        entry.name.find_first_of("/\\") != std::string::npos || entry.name.find('\0') != std::string::npos) {
        return false;
    }
    if (entry.type == VirtualEntryType::FILE) {
        return !entry.id.empty() && entry.id.size() <= MAX_ENTRY_ID_BYTES && entry.size >= 0 && entry.subItems.empty();
    }
    if (entry.type != VirtualEntryType::DIRECTORY || entry.size != -1 || !entry.id.empty()) {
        return false;
    }
    std::unordered_set<std::string> names;
    for (const auto &child : entry.subItems) {
        if (!names.emplace(child.name).second || !IsValidEntry(child, depth + 1, count)) {
            return false;
        }
    }
    return true;
}

} // namespace

UdmfFuseSessionManager &UdmfFuseSessionManager::GetInstance()
{
    static UdmfFuseSessionManager manager;
    return manager;
}

void UdmfFuseSessionManager::SetExecutor(const std::shared_ptr<ExecutorPool> &executor)
{
    std::lock_guard<std::mutex> lock(mutex_);
    executor_ = executor;
}

bool UdmfFuseSessionManager::IsIdle() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return sessions_.empty() && controllers_.empty() && pendingUnmounts_.empty() && mountingUserCount_ == 0;
}

void UdmfFuseSessionManager::RetryUnmounts()
{
    std::set<int32_t> userIds;
    std::vector<RemovedSession> expired;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto now = std::chrono::steady_clock::now();
        for (auto it = sessions_.begin(); it != sessions_.end();) {
            auto current = it++;
            const auto &session = current->second;
            if (session.state == State::DRAINING && session.drainDeadline <= now) {
                expired.push_back(RemoveSessionLocked(current));
            }
        }
        userIds = pendingUnmounts_;
        for (const auto &[userId, controller] : controllers_) {
            userIds.insert(userId);
        }
    }
    for (const auto &session : expired) {
        FinishRemoval(session);
    }
    for (int32_t userId : userIds) {
        TryUnmountUser(userId);
    }
}

int32_t UdmfFuseSessionManager::Register(const std::string &sessionId, const SessionInfo &session)
{
    return IsValid(session.root) ? RegisterValidated(sessionId, session) : -EINVAL;
}

int32_t UdmfFuseSessionManager::Register(const std::string &sessionId, const UdmfFuseSessionMetadata &metadata,
    const VirtualEntry &entry, const sptr<IRemoteObject> &provider)
{
    if (!IsValid(entry)) {
        return -EINVAL;
    }
    static std::atomic<uint64_t> generation{ 1 };
    SessionInfo session;
    session.userId = metadata.userId;
    session.sourceTokenId = metadata.sourceTokenId;
    session.recordIndex = metadata.recordIndex;
    session.generation = generation.fetch_add(1, std::memory_order_relaxed);
    session.root = entry;
    session.provider = provider;
    return RegisterValidated(sessionId, std::move(session));
}

int32_t UdmfFuseSessionManager::RegisterValidated(const std::string &sessionId, SessionInfo session)
{
    if (sessionId.empty() || session.userId < 0 || session.sourceTokenId == 0 || session.generation == 0 ||
        session.provider == nullptr) {
        return -EINVAL;
    }
    auto recipient = GetUdmfFuseBackendHost().makeDeathRecipient(
        [sessionId] { UdmfFuseSessionManager::GetInstance().Remove(sessionId); });
    if (recipient == nullptr) {
        return -ENOMEM;
    }
    const auto provider = session.provider;
    const auto sourceTokenId = session.sourceTokenId;
    session.deathRecipient = recipient;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        int32_t status = CheckRegistrationLocked(sessionId, sourceTokenId);
        if (status != 0) {
            return status;
        }
        sessions_.emplace(sessionId, std::move(session));
        ++pendingSessionCount_;
        ++pendingSourceSessionCounts_[sourceTokenId];
    }
    if (!provider->AddDeathRecipient(recipient) || provider->IsObjectDead()) {
        Remove(sessionId);
        return -EPIPE;
    }
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = sessions_.find(sessionId);
        if (it != sessions_.end() && it->second.deathRecipient == recipient) {
            return 0;
        }
    }
    (void)provider->RemoveDeathRecipient(recipient);
    return -ESTALE;
}

int32_t UdmfFuseSessionManager::CheckRegistration(const std::string &sessionId, uint32_t sourceTokenId) const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return CheckRegistrationLocked(sessionId, sourceTokenId);
}

int32_t UdmfFuseSessionManager::CheckRegistrationLocked(const std::string &sessionId, uint32_t sourceTokenId) const
{
    if (sessions_.find(sessionId) != sessions_.end()) {
        return -EEXIST;
    }
    auto sourceCount = pendingSourceSessionCounts_.find(sourceTokenId);
    if (pendingSessionCount_ >= MAX_PENDING_SESSIONS ||
        (sourceCount != pendingSourceSessionCounts_.end() &&
            sourceCount->second >= MAX_PENDING_SESSIONS_PER_SOURCE)) {
        ZLOGW("Reject virtual entry registration because pending quota is exhausted, pending:%{public}u",
            pendingSessionCount_);
        return -EAGAIN;
    }
    return 0;
}

bool UdmfFuseSessionManager::Get(const std::string &sessionId, SessionInfo &session) const
{
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = sessions_.find(sessionId);
    if (it == sessions_.end()) {
        return false;
    }
    session = it->second;
    return true;
}

bool UdmfFuseSessionManager::GetMetadata(const std::string &sessionId, UdmfFuseSessionMetadata &metadata) const
{
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = sessions_.find(sessionId);
    if (it == sessions_.end()) {
        return false;
    }
    metadata = { it->second.userId, it->second.sourceTokenId, it->second.recordIndex };
    return true;
}

int32_t UdmfFuseSessionManager::Activate(
    const std::string &sessionId, uint32_t targetTokenId, int32_t targetUid, int32_t targetGid, std::string &uri)
{
    return Activate({ sessionId, targetTokenId, targetUid, targetGid, {} }, uri);
}

int32_t UdmfFuseSessionManager::Activate(const UdmfFuseActivationRequest &request, std::string &uri)
{
    const auto &[sessionId, targetTokenId, targetUid, targetGid, authorizeUris] = request;
    if (targetTokenId == 0 || targetUid < 0 || targetGid < 0) {
        return -EINVAL;
    }
    int32_t userId;
    uint64_t generation;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = sessions_.find(sessionId);
        if (it == sessions_.end()) {
            return -ESTALE;
        }
        userId = it->second.userId;
        generation = it->second.generation;
    }
    auto [accessUid, accessGid] = ResolveAccessIdentity(targetTokenId, targetUid, targetGid);
    ActivationTarget target{ targetTokenId, targetUid, targetGid, accessUid, accessGid, authorizeUris };
    auto mountMutex = GetMountMutex(userId);
    std::lock_guard<std::mutex> mountLock(*mountMutex);
    TryUnmountUserLocked(userId, true);
    return ActivateForUser(sessionId, userId, generation, target, uri);
}

int32_t UdmfFuseSessionManager::ActivateForUser(const std::string &sessionId, int32_t userId, uint64_t generation,
    const ActivationTarget &target, std::string &uri)
{
    std::unique_lock<std::mutex> lock(mutex_);
    auto initial = sessions_.find(sessionId);
    bool wasActive = initial != sessions_.end() && initial->second.state == State::ACTIVE;
    int32_t ret = ActivateLocked(sessionId, generation, target, uri);
    if (ret == -ENODEV && controllers_.find(userId) == controllers_.end()) {
        lock.unlock();
        ret = MountUser(userId);
        if (ret != 0) {
            return ret;
        }
        lock.lock();
        ret = ActivateLocked(sessionId, generation, target, uri);
    }
    lock.unlock();
    if (ret == 0) {
        bool authorized = !target.authorizeUris || target.authorizeUris();
        if (!wasActive) {
            ret = FinishActivation(sessionId, generation, authorized);
        } else if (!authorized) {
            ret = -EACCES;
        }
    }
    if (ret != 0) {
        uri.clear();
        TryUnmountUserLocked(userId);
    }
    return ret;
}

int32_t UdmfFuseSessionManager::FinishActivation(const std::string &sessionId, uint64_t generation, bool authorized)
{
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = sessions_.find(sessionId);
    if (it == sessions_.end() || it->second.generation != generation || it->second.state != State::ACTIVATING) {
        return -ESTALE;
    }
    auto &session = it->second;
    if (authorized) {
        CompleteActivationLocked(sessionId, session);
        return 0;
    }
    auto controller = controllers_.find(session.userId);
    if (controller != controllers_.end()) {
        (void)controller->second->DetachSession(sessionId, nullptr);
    }
    DecreaseActiveSessionLocked(session.userId, session.sourceTokenId);
    session.state = State::PENDING_DROP;
    session.alias.clear();
    session.targetTokenId = 0;
    session.targetUid = -1;
    session.targetGid = -1;
    session.accessUid = -1;
    return -EACCES;
}

int32_t UdmfFuseSessionManager::ActivateLocked(const std::string &sessionId, uint64_t generation,
    const ActivationTarget &target, std::string &uri)
{
    auto it = sessions_.find(sessionId);
    if (it == sessions_.end() || it->second.generation != generation) {
        return -ESTALE;
    }
    auto &session = it->second;
    if (session.state == State::ACTIVE) {
        if (session.targetTokenId != target.tokenId || session.targetUid != target.uid) {
            return -EACCES;
        }
        auto controller = controllers_.find(session.userId);
        if (controller == controllers_.end() || controller->second->HasFailed()) {
            return -EIO;
        }
        uri = BuildAppUri(session.alias + "/" + session.root.name);
        return 0;
    }
    if (session.state != State::PENDING_DROP) {
        return -ESTALE;
    }
    auto sourceCount = activeSourceSessionCounts_.find(session.sourceTokenId);
    uint32_t sourceActiveCount = sourceCount == activeSourceSessionCounts_.end() ? 0 : sourceCount->second;
    if (activeSessionCount_ >= MAX_ACTIVE_SESSIONS || sourceActiveCount >= MAX_ACTIVE_SESSIONS_PER_SOURCE) {
        ZLOGW("Reject virtual entry activation because active quota is exhausted, active:%{public}u, "
              "sourceActive:%{public}u", activeSessionCount_, sourceActiveCount);
        return -EAGAIN;
    }
    std::string relativePath;
    int32_t ret = AddControllerSessionLocked(sessionId, session, target, relativePath);
    if (ret != 0) {
        return ret;
    }
    session.targetTokenId = target.tokenId;
    session.targetUid = target.uid;
    session.targetGid = target.gid;
    session.accessUid = target.accessUid;
    session.state = State::ACTIVATING;
    // Keep the pending quota until authorization commits the activation.
    ++activeSessionCount_;
    ++activeSourceSessionCounts_[session.sourceTokenId];
    ++activeSessionCounts_[session.userId];
    uri = BuildAppUri(relativePath);
    return 0;
}

void UdmfFuseSessionManager::CompleteActivationLocked(const std::string &sessionId, SessionInfo &session)
{
    session.state = State::ACTIVE;
    std::vector<VirtualEntry>().swap(session.root.subItems);
    DecreasePendingSessionLocked(session.sourceTokenId);
    if (executor_ == nullptr) {
        return;
    }
    uint64_t generation = session.generation;
    session.expiryTask = GetUdmfFuseBackendHost().schedule(*executor_, ACTIVE_SESSION_LEASE,
        [sessionId, generation] { UdmfFuseSessionManager::GetInstance().Expire(sessionId, generation); });
    ScheduleCleanupTaskLocked(sessionId, session, INITIAL_OPEN_TIMEOUT);
}

int32_t UdmfFuseSessionManager::AddControllerSessionLocked(const std::string &sessionId, SessionInfo &session,
    const ActivationTarget &target, std::string &relativePath)
{
    auto controller = controllers_.find(session.userId);
    if (controller == controllers_.end()) {
        return -ENODEV;
    }
    session.alias = GenerateAlias();
    if (session.alias.empty()) {
        return -EIO;
    }
    UdmfFuseController::SessionOptions options{ sessionId, session.alias, &session.root, session.provider,
        static_cast<uid_t>(target.accessUid), static_cast<gid_t>(target.accessGid) };
    return controller->second->AddSession(options, relativePath);
}

int32_t UdmfFuseSessionManager::AcquireOpen(const std::string &sessionId, int32_t callingUid)
{
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = sessions_.find(sessionId);
    if (it == sessions_.end() || it->second.state != State::ACTIVE) {
        return -ESTALE;
    }
    if (callingUid < 0 || callingUid != it->second.accessUid) {
        return -EACCES;
    }
    CancelCleanupTaskLocked(it->second);
    ++it->second.openCount;
    return 0;
}

void UdmfFuseSessionManager::ReleaseOpen(const std::string &sessionId)
{
    std::unique_lock<std::mutex> lock(mutex_);
    auto it = sessions_.find(sessionId);
    if (it == sessions_.end() || it->second.openCount == 0) {
        return;
    }
    auto &session = it->second;
    if (--session.openCount != 0) {
        return;
    }
    if (session.state == State::ACTIVE) {
        ScheduleCleanupTaskLocked(sessionId, session, IDLE_SESSION_TIMEOUT);
        return;
    }
    if (session.state != State::DRAINING) {
        return;
    }
    auto removed = RemoveSessionLocked(it);
    auto executor = executor_;
    lock.unlock();
    FinishRemoval(removed);
    // The FUSE worker must finish before another thread can join the loop.
    if (executor != nullptr) {
        (void)GetUdmfFuseBackendHost().schedule(*executor, ExecutorPool::INVALID_DELAY,
            [userId = removed.userId] { UdmfFuseSessionManager::GetInstance().TryUnmountUser(userId); });
    }
}

bool UdmfFuseSessionManager::Remove(const std::string &sessionId, UdmfFuseRemovalScope scope)
{
    std::unique_lock<std::mutex> lock(mutex_);
    auto it = sessions_.find(sessionId);
    if (it == sessions_.end()) {
        return true;
    }
    if (scope == UdmfFuseRemovalScope::PENDING_ONLY && it->second.state != State::PENDING_DROP) {
        return false;
    }
    DrainOrRemoveLocked(it, lock);
    return true;
}

void UdmfFuseSessionManager::DrainOrRemoveLocked(SessionMap::iterator it, std::unique_lock<std::mutex> &lock)
{
    auto &session = it->second;
    if (session.state == State::DRAINING && session.openCount != 0) {
        return;
    }
    if (session.state == State::ACTIVE && session.openCount != 0) {
        CancelSessionTasksLocked(session);
        session.state = State::DRAINING;
        session.drainDeadline = std::chrono::steady_clock::now() + DRAINING_GRACE_PERIOD;
        auto provider = session.provider;
        auto recipient = std::move(session.deathRecipient);
        lock.unlock();
        if (provider != nullptr && recipient != nullptr && !provider->IsObjectDead()) {
            (void)provider->RemoveDeathRecipient(recipient);
        }
        return;
    }
    auto removed = RemoveSessionLocked(it);
    lock.unlock();
    FinishRemoval(removed);
    TryUnmountUser(removed.userId);
}

UdmfFuseSessionManager::RemovedSession UdmfFuseSessionManager::RemoveSessionLocked(SessionMap::iterator it)
{
    auto &session = it->second;
    CancelSessionTasksLocked(session);
    auto controller = controllers_.find(session.userId);
    RemovedSession removed{ session.userId, std::move(session.provider), std::move(session.deathRecipient), {} };
    if (session.state != State::PENDING_DROP && controller != controllers_.end()) {
        (void)controller->second->DetachSession(it->first, &removed.fileIds);
    }
    if (session.state == State::PENDING_DROP || session.state == State::ACTIVATING) {
        DecreasePendingSessionLocked(session.sourceTokenId);
    }
    if (session.state != State::PENDING_DROP) {
        DecreaseActiveSessionLocked(session.userId, session.sourceTokenId);
    }
    sessions_.erase(it);
    return removed;
}

void UdmfFuseSessionManager::FinishRemoval(const RemovedSession &session)
{
    if (!session.fileIds.empty()) {
        GetUdmfFuseBackendHost().cancelProvider(session.provider, session.fileIds);
    }
    if (session.provider != nullptr && session.deathRecipient != nullptr && !session.provider->IsObjectDead()) {
        (void)session.provider->RemoveDeathRecipient(session.deathRecipient);
    }
}

void UdmfFuseSessionManager::Expire(const std::string &sessionId, uint64_t generation)
{
    std::unique_lock<std::mutex> lock(mutex_);
    auto it = sessions_.find(sessionId);
    if (it == sessions_.end() || it->second.generation != generation) {
        return;
    }
    it->second.expiryTask = ExecutorPool::INVALID_TASK_ID;
    DrainOrRemoveLocked(it, lock);
}

std::string UdmfFuseSessionManager::GetMountPoint(int32_t userId)
{
    return std::string(UDMF_FUSE_MOUNT_PREFIX) + std::to_string(userId) + UDMF_FUSE_MOUNT_SUFFIX;
}

std::string UdmfFuseSessionManager::GetAppMountPoint()
{
    return UDMF_FUSE_APP_MOUNT_POINT;
}

bool UdmfFuseSessionManager::IsValid(const VirtualEntry &entry)
{
    uint32_t count = 0;
    return IsValidEntry(entry, 0, count);
}

bool UdmfFuseSessionManager::HasActiveSessionLocked(int32_t userId) const
{
    auto it = activeSessionCounts_.find(userId);
    return it != activeSessionCounts_.end() && it->second != 0;
}

void UdmfFuseSessionManager::DecreasePendingSessionLocked(uint32_t sourceTokenId)
{
    auto count = pendingSourceSessionCounts_.find(sourceTokenId);
    if (count == pendingSourceSessionCounts_.end()) {
        return;
    }
    if (pendingSessionCount_ > 0) {
        --pendingSessionCount_;
    }
    if (count->second > 1) {
        --count->second;
        return;
    }
    pendingSourceSessionCounts_.erase(count);
}

void UdmfFuseSessionManager::DecreaseActiveSessionLocked(int32_t userId, uint32_t sourceTokenId)
{
    auto sourceCount = activeSourceSessionCounts_.find(sourceTokenId);
    auto userCount = activeSessionCounts_.find(userId);
    if (sourceCount == activeSourceSessionCounts_.end() || userCount == activeSessionCounts_.end()) {
        return;
    }
    if (activeSessionCount_ > 0) {
        --activeSessionCount_;
    }
    if (sourceCount->second > 1) {
        --sourceCount->second;
    } else {
        activeSourceSessionCounts_.erase(sourceCount);
    }
    if (userCount->second > 1) {
        --userCount->second;
        return;
    }
    activeSessionCounts_.erase(userCount);
}

void UdmfFuseSessionManager::CancelCleanupTaskLocked(SessionInfo &session)
{
    if (executor_ != nullptr && session.cleanupTask != ExecutorPool::INVALID_TASK_ID) {
        (void)GetUdmfFuseBackendHost().removeTask(*executor_, session.cleanupTask);
    }
    session.cleanupTask = ExecutorPool::INVALID_TASK_ID;
}

void UdmfFuseSessionManager::CancelSessionTasksLocked(SessionInfo &session)
{
    if (executor_ != nullptr && session.expiryTask != ExecutorPool::INVALID_TASK_ID) {
        (void)GetUdmfFuseBackendHost().removeTask(*executor_, session.expiryTask);
    }
    session.expiryTask = ExecutorPool::INVALID_TASK_ID;
    CancelCleanupTaskLocked(session);
}

void UdmfFuseSessionManager::ScheduleCleanupTaskLocked(
    const std::string &sessionId, SessionInfo &session, const std::chrono::seconds &delay)
{
    CancelCleanupTaskLocked(session);
    if (executor_ == nullptr) {
        return;
    }
    uint64_t generation = session.generation;
    session.cleanupTask = GetUdmfFuseBackendHost().schedule(*executor_, delay,
        [sessionId, generation] { UdmfFuseSessionManager::GetInstance().CleanupInactive(sessionId, generation); });
    if (session.cleanupTask == ExecutorPool::INVALID_TASK_ID) {
        ZLOGW("Schedule virtual entry cleanup task failed");
    }
}

void UdmfFuseSessionManager::CleanupInactive(const std::string &sessionId, uint64_t generation)
{
    std::unique_lock<std::mutex> lock(mutex_);
    auto it = sessions_.find(sessionId);
    if (it == sessions_.end() || it->second.generation != generation) {
        return;
    }
    it->second.cleanupTask = ExecutorPool::INVALID_TASK_ID;
    if (it->second.state != State::ACTIVE || it->second.openCount != 0) {
        return;
    }
    ZLOGI("Clean inactive virtual entry session");
    DrainOrRemoveLocked(it, lock);
}

std::shared_ptr<std::mutex> UdmfFuseSessionManager::GetMountMutex(int32_t userId)
{
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto it = mountMutexes_.begin(); it != mountMutexes_.end();) {
        it = it->second.expired() ? mountMutexes_.erase(it) : std::next(it);
    }
    auto &entry = mountMutexes_[userId];
    auto mutex = entry.lock();
    if (mutex == nullptr) {
        mutex = std::make_shared<std::mutex>();
        entry = mutex;
    }
    return mutex;
}

int32_t UdmfFuseSessionManager::MountUser(int32_t userId)
{
    const uint32_t maxWorkers = DistributedData::ThreadManager::GetInstance().GetMaxThreadNum();
    std::shared_ptr<ExecutorPool> executor;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (executor_ == nullptr) {
            return -ENODEV;
        }
        // Retain capacity for the timer scheduler and ordinary executor work.
        if (maxWorkers <= RESERVED_EXECUTOR_THREADS ||
            controllers_.size() + mountingUserCount_ >=
            std::min(MAX_ACTIVE_SESSIONS, maxWorkers - RESERVED_EXECUTOR_THREADS)) {
            return -EAGAIN;
        }
        executor = executor_;
        ++mountingUserCount_;
    }
    std::shared_ptr<UdmfFuseController> controller;
    int32_t ret = StartController(userId, executor, controller);
    std::lock_guard<std::mutex> lock(mutex_);
    --mountingUserCount_;
    if (ret == 0) {
        controllers_.emplace(userId, std::move(controller));
    }
    return ret;
}

int32_t UdmfFuseSessionManager::StartController(int32_t userId, const std::shared_ptr<ExecutorPool> &executor,
    std::shared_ptr<UdmfFuseController> &controller)
{
    std::string mountPoint = GetMountPoint(userId);
    bool needsUnmount;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        needsUnmount = pendingUnmounts_.count(userId) != 0;
    }
    if (needsUnmount) {
        int32_t ret = UdmfFuseMountAdapter::Unmount(userId, mountPoint);
        if (ret != 0) {
            return ret;
        }
        std::lock_guard<std::mutex> lock(mutex_);
        pendingUnmounts_.erase(userId);
    }
    int fuseFd = -1;
    int32_t ret = UdmfFuseMountAdapter::Mount(userId, mountPoint, fuseFd);
    if (ret != 0) {
        return ret;
    }
    controller = std::make_shared<UdmfFuseController>(userId);
    ret = controller->Start(fuseFd, executor);
    if (ret != 0) {
        if (UdmfFuseMountAdapter::Unmount(userId, mountPoint) != 0) {
            std::lock_guard<std::mutex> lock(mutex_);
            pendingUnmounts_.insert(userId);
        }
        return ret;
    }
    return 0;
}

std::vector<UdmfFuseSessionManager::RemovedSession> UdmfFuseSessionManager::RemoveFailedSessionsLocked(int32_t userId)
{
    std::vector<RemovedSession> failedSessions;
    for (auto it = sessions_.begin(); it != sessions_.end();) {
        auto current = it++;
        const auto &session = current->second;
        if (session.userId == userId && session.state != State::PENDING_DROP) {
            failedSessions.push_back(RemoveSessionLocked(current));
        }
    }
    return failedSessions;
}

void UdmfFuseSessionManager::TryUnmountUserLocked(int32_t userId, bool failedOnly)
{
    std::shared_ptr<UdmfFuseController> controller;
    std::vector<RemovedSession> failedSessions;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = controllers_.find(userId);
        if (it == controllers_.end()) {
            if (failedOnly || pendingUnmounts_.count(userId) == 0) {
                return;
            }
        } else {
            controller = it->second;
            if (controller->HasFailed()) {
                failedSessions = RemoveFailedSessionsLocked(userId);
            } else if (failedOnly || HasActiveSessionLocked(userId)) {
                return;
            }
        }
    }
    for (const auto &session : failedSessions) {
        FinishRemoval(session);
    }
    if (controller != nullptr) {
        controller->Stop();
    }
    int32_t ret = UdmfFuseMountAdapter::Unmount(userId, GetMountPoint(userId));
    std::lock_guard<std::mutex> lock(mutex_);
    controllers_.erase(userId);
    if (ret == 0) {
        pendingUnmounts_.erase(userId);
    } else {
        pendingUnmounts_.insert(userId);
        ZLOGW("Unmount UDMF FUSE failed, userId:%{public}d, ret:%{public}d", userId, ret);
    }
}

void UdmfFuseSessionManager::TryUnmountUser(int32_t userId)
{
    auto mountMutex = GetMountMutex(userId);
    // Active mount operations and periodic maintenance recheck deferred cleanup.
    std::unique_lock<std::mutex> lock(*mountMutex, std::try_to_lock);
    if (lock.owns_lock()) {
        TryUnmountUserLocked(userId);
    }
}
} // namespace OHOS::UDMF
