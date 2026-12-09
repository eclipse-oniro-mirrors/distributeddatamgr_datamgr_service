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

#define LOG_TAG "UdmfFuseProviderReader"

#include "udmf_fuse_provider_reader.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cinttypes>
#include <condition_variable>
#include <deque>
#include <memory>
#include <mutex>
#include <new>
#include <unordered_map>
#include <utility>

#include "log_print.h"
#include "virtual_entry_provider_proxy.h"
#include "virtual_entry_read_callback_stub.h"

namespace OHOS::UDMF {
namespace {
constexpr size_t MAX_PROVIDER_READS = 3;
constexpr size_t MAX_READS_PER_PROVIDER = MAX_PROVIDER_READS;
constexpr uint32_t PROVIDER_TIMEOUT_THRESHOLD = 3;
constexpr std::chrono::seconds PROVIDER_CIRCUIT_COOLDOWN(30);

struct ProviderGate {
    struct State {
        sptr<IRemoteObject> provider;
        size_t inFlight = 0;
        size_t timedOutInFlight = 0;
        uint32_t consecutiveTimeouts = 0;
        std::chrono::steady_clock::time_point openUntil;
        std::chrono::steady_clock::time_point lastTimeout;
    };

    struct Waiter {
        uint64_t ticket = 0;
        std::string sessionId;
    };

    int32_t Acquire(const sptr<IRemoteObject> &provider, const std::string &sessionId,
        const std::chrono::steady_clock::time_point &deadline)
    {
        if (provider == nullptr || sessionId.empty()) {
            return -EPIPE;
        }
        std::unique_lock<std::mutex> lock(mutex);
        const auto *providerKey = provider.GetRefPtr();
        uint64_t ticket = nextTicket++;
        waiters.push_back({ ticket, sessionId });
        do {
            auto now = std::chrono::steady_clock::now();
            ClearRecoveredProvidersLocked(now);
            auto state = states.find(providerKey);
            if (state != states.end() && (state->second.openUntil > now || state->second.timedOutInFlight != 0)) {
                RemoveWaiterLocked(ticket);
                condition.notify_all();
                return -ETIMEDOUT;
            }
            size_t providerInFlight = state == states.end() ? 0 : state->second.inFlight;
            if (totalInFlight < MAX_PROVIDER_READS && providerInFlight < MAX_READS_PER_PROVIDER &&
                IsNextWaiterLocked(ticket)) {
                auto &providerState = states[providerKey];
                providerState.provider = provider;
                ++providerState.inFlight;
                ++sessionInFlight[sessionId];
                ++totalInFlight;
                RemoveWaiterLocked(ticket);
                condition.notify_all();
                return 0;
            }
        } while (condition.wait_until(lock, deadline) != std::cv_status::timeout);
        RemoveWaiterLocked(ticket);
        condition.notify_all();
        return -ETIMEDOUT;
    }

    void RecordTimeout(const sptr<IRemoteObject> &provider, const std::string &sessionId)
    {
        std::lock_guard<std::mutex> lock(mutex);
        auto it = states.find(provider.GetRefPtr());
        if (it == states.end()) {
            return;
        }
        auto &state = it->second;
        // Release the shared slot while keeping unfinished work charged to this provider.
        ++state.timedOutInFlight;
        ReleaseActiveSlotLocked(sessionId);
        ++state.consecutiveTimeouts;
        state.lastTimeout = std::chrono::steady_clock::now();
        if (state.consecutiveTimeouts >= PROVIDER_TIMEOUT_THRESHOLD) {
            state.openUntil = std::chrono::steady_clock::now() + PROVIDER_CIRCUIT_COOLDOWN;
        }
        condition.notify_all();
    }

    void Release(const sptr<IRemoteObject> &provider, const std::string &sessionId, bool timedOut, bool responsive)
    {
        std::lock_guard<std::mutex> lock(mutex);
        auto it = states.find(provider.GetRefPtr());
        if (it == states.end()) {
            return;
        }
        auto &state = it->second;
        --state.inFlight;
        if (timedOut) {
            --state.timedOutInFlight;
        } else {
            ReleaseActiveSlotLocked(sessionId);
        }
        if (responsive) {
            state.consecutiveTimeouts = 0;
            state.openUntil = {};
        }
        if (state.inFlight == 0 && state.consecutiveTimeouts == 0) {
            states.erase(it);
        }
        condition.notify_all();
    }

    void ReleaseActiveSlotLocked(const std::string &sessionId)
    {
        --totalInFlight;
        auto session = sessionInFlight.find(sessionId);
        if (session != sessionInFlight.end() && --session->second == 0) {
            sessionInFlight.erase(session);
        }
    }

    void ClearRecoveredProvidersLocked(const std::chrono::steady_clock::time_point &now)
    {
        for (auto it = states.begin(); it != states.end();) {
            const auto &state = it->second;
            if (state.inFlight == 0 && state.lastTimeout != std::chrono::steady_clock::time_point{} &&
                now - state.lastTimeout >= PROVIDER_CIRCUIT_COOLDOWN) {
                it = states.erase(it);
                continue;
            }
            ++it;
        }
    }

    bool IsNextWaiterLocked(uint64_t ticket) const
    {
        bool hasUnservedSession = false;
        for (const auto &waiter : waiters) {
            if (sessionInFlight.find(waiter.sessionId) == sessionInFlight.end()) {
                hasUnservedSession = true;
                break;
            }
        }
        for (const auto &waiter : waiters) {
            bool sessionHasSlot = sessionInFlight.find(waiter.sessionId) != sessionInFlight.end();
            if (hasUnservedSession && sessionHasSlot) {
                continue;
            }
            return waiter.ticket == ticket;
        }
        return false;
    }

    void RemoveWaiterLocked(uint64_t ticket)
    {
        auto waiter = std::find_if(
            waiters.begin(), waiters.end(), [ticket](const Waiter &item) { return item.ticket == ticket; });
        if (waiter != waiters.end()) {
            waiters.erase(waiter);
        }
    }

    std::mutex mutex;
    std::condition_variable condition;
    size_t totalInFlight = 0;
    uint64_t nextTicket = 0;
    std::unordered_map<const IRemoteObject *, State> states;
    std::unordered_map<std::string, size_t> sessionInFlight;
    std::deque<Waiter> waiters;
};

class ProviderReadCallback final : public VirtualEntryReadCallbackStub {
public:
    struct Result {
        std::mutex mutex;
        std::condition_variable condition;
        bool done = false;
        bool timedOut = false;
        int32_t status = -EIO;
        std::vector<uint8_t> bytes;
    };

    ProviderReadCallback(std::shared_ptr<Result> result, std::shared_ptr<ProviderGate> gate,
        sptr<IRemoteObject> provider, std::string sessionId, size_t maxLength)
        : result_(std::move(result)), gate_(std::move(gate)), provider_(provider), sessionId_(std::move(sessionId)),
          maxLength_(maxLength)
    {
    }

    ~ProviderReadCallback() override
    {
        Release(false);
    }

    int32_t OnResult(int32_t status, const std::vector<uint8_t> &data) override
    {
        bool responsive = false;
        {
            std::lock_guard<std::mutex> lock(result_->mutex);
            if (result_->done) {
                return 0;
            }
            result_->done = true;
            responsive = !result_->timedOut;
            if (responsive) {
                result_->status = data.size() > maxLength_ ? -EIO : status;
                if (result_->status == 0) {
                    result_->bytes = data;
                }
            }
        }
        Release(responsive);
        result_->condition.notify_all();
        return 0;
    }

    void RecordTimeout()
    {
        gate_->RecordTimeout(provider_, sessionId_);
    }

private:
    void Release(bool responsive)
    {
        bool expected = false;
        if (released_.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
            std::lock_guard<std::mutex> lock(result_->mutex);
            gate_->Release(provider_, sessionId_, result_->timedOut, responsive);
        }
    }

    const std::shared_ptr<Result> result_;
    const std::shared_ptr<ProviderGate> gate_;
    const sptr<IRemoteObject> provider_;
    const std::string sessionId_;
    const size_t maxLength_ = 0;
    std::atomic<bool> released_{ false };
};

} // namespace

int32_t ReadUdmfFuseProvider(const sptr<IRemoteObject> &provider, const UdmfFuseProviderReadRequest &request,
    const std::chrono::steady_clock::time_point &deadline, std::vector<uint8_t> &bytes)
{
    static auto providerGate = std::make_shared<ProviderGate>();
    int32_t ret = providerGate->Acquire(provider, request.sessionId, deadline);
    if (ret != 0) {
        ZLOGW(
            "Acquire virtual entry provider read slot failed, length:%{public}d, ret:%{public}d", request.length, ret);
        return ret;
    }
    auto result = std::make_shared<ProviderReadCallback::Result>();
    sptr<ProviderReadCallback> callback = new (std::nothrow) ProviderReadCallback(
        result, providerGate, provider, request.sessionId, static_cast<size_t>(request.length));
    if (callback == nullptr) {
        providerGate->Release(provider, request.sessionId, false, false);
        return -ENOMEM;
    }
    VirtualEntryProviderProxy providerProxy(provider);
    ret = providerProxy.ReadAsync(request.id, request.offset, request.length, callback->AsObject());
    if (ret != 0) {
        return ret;
    }
    std::unique_lock<std::mutex> lock(result->mutex);
    if (!result->condition.wait_until(lock, deadline, [&result] { return result->done; })) {
        result->timedOut = true;
        callback->RecordTimeout();
        ZLOGW("Virtual entry provider read timed out, offset:%{public}" PRId64 ", length:%{public}d", request.offset,
            request.length);
        return -ETIMEDOUT;
    }
    bytes = std::move(result->bytes);
    return result->status;
}
void CancelUdmfFuseProvider(const sptr<IRemoteObject> &provider, const std::vector<std::string> &ids)
{
    if (provider == nullptr || ids.empty()) {
        return;
    }
    VirtualEntryProviderProxy::EnsureRegistered();
    auto virtualProvider = iface_cast<IVirtualEntryProvider>(provider);
    if (virtualProvider != nullptr) {
        (void)virtualProvider->Cancel(ids);
    }
}
} // namespace OHOS::UDMF
