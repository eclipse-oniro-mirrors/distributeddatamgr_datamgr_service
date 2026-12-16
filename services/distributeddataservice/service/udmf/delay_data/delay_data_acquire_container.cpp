/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#define LOG_TAG "DelayDataAcquireContainer"

#include "delay_data_acquire_container.h"

#include <algorithm>
#include "error_code.h"
#include "udmf_notifier_proxy.h"

namespace OHOS {
namespace UDMF {

DelayDataAcquireContainer &DelayDataAcquireContainer::GetInstance()
{
    static DelayDataAcquireContainer instance;
    return instance;
}

bool DelayDataAcquireContainer::RegisterDelayDataCallback(
    const std::string &key, const DelayGetDataInfo &info, Request *registered)
{
    return TryRegister(key, info, registered) == E_OK;
}

int32_t DelayDataAcquireContainer::TryRegister(
    const std::string &key, const DelayGetDataInfo &info, Request *registered)
{
    if (key.empty()) {
        return E_INVALID_PARAMETERS;
    }
    PurgeExpired();
    auto watch = std::make_shared<DelayCallbackWatch>(info.dataCallback, [] { GetInstance().PurgeExpired(); });
    std::shared_ptr<DelayCallbackWatch> previous;
    std::lock_guard<std::mutex> lock(delayDataMutex_);
    if (watch->IsDead()) {
        return E_ERROR;
    }
    auto it = delayDataCallback_.find(key);
    if (it != delayDataCallback_.end()) {
        if (it->second.info.tokenId != info.tokenId) {
            return E_NO_PERMISSION;
        }
        previous = std::move(it->second.watch);
    } else {
        auto count = std::count_if(delayDataCallback_.begin(), delayDataCallback_.end(),
            [&info](const auto &entry) { return entry.second.info.tokenId == info.tokenId; });
        if (delayDataCallback_.size() >= maxDelayEntries || static_cast<size_t>(count) >= maxEntriesPerToken) {
            return E_ERROR;
        }
    }
    Request request{ info, ++nextGeneration_, Clock::now() + deliveryLifetime };
    if (registered != nullptr) {
        *registered = request;
    }
    request.watch = std::move(watch);
    delayDataCallback_.insert_or_assign(key, std::move(request));
    return E_OK;
}

void DelayDataAcquireContainer::PurgeExpired(Clock::time_point now)
{
    std::map<std::string, Request> removed;
    {
        std::lock_guard<std::mutex> lock(delayDataMutex_);
        for (auto it = delayDataCallback_.begin(); it != delayDataCallback_.end();) {
            const auto &request = it->second;
            if (request.expires <= now || (request.watch && request.watch->IsDead())) {
                removed.insert(delayDataCallback_.extract(it++));
            } else {
                ++it;
            }
        }
    }
    // Finish timed-out reads outside the mutex, just like a failed data load.
    for (const auto &[key, request] : removed) {
        if (request.info.dataCallback != nullptr && request.watch && !request.watch->IsDead()) {
            DelayDataCallbackProxy(request.info.dataCallback).DelayDataCallback(key, UnifiedData());
        }
    }
}

void DelayDataAcquireContainer::RemoveByToken(uint32_t tokenId)
{
    std::vector<Request> removed;
    std::lock_guard<std::mutex> lock(delayDataMutex_);
    for (auto it = delayDataCallback_.begin(); it != delayDataCallback_.end();) {
        if (it->second.info.tokenId == tokenId) {
            removed.emplace_back(std::move(it->second));
            it = delayDataCallback_.erase(it);
        } else {
            ++it;
        }
    }
}

sptr<IRemoteObject> DelayDataAcquireContainer::TakeDelayDataCallback(const std::string &key, const Request &expected)
{
    PurgeExpired();
    std::shared_ptr<DelayCallbackWatch> watch;
    std::lock_guard<std::mutex> lock(delayDataMutex_);
    auto it = delayDataCallback_.find(key);
    if (it == delayDataCallback_.end() || expected.generation == 0 || it->second.generation != expected.generation) {
        return nullptr;
    }
    auto callback = it->second.info.dataCallback;
    watch = std::move(it->second.watch);
    delayDataCallback_.erase(it);
    return callback;
}

bool DelayDataAcquireContainer::HandleDelayDataCallback(const std::string &key, const UnifiedData &unifiedData)
{
    Request request;
    if (!QueryDelayDataRequest(key, request)) {
        return false;
    }
    auto callback = iface_cast<IDelayDataCallback>(TakeDelayDataCallback(key, request));
    if (callback == nullptr) {
        return false;
    }
    callback->DelayDataCallback(key, unifiedData);
    return true;
}

bool DelayDataAcquireContainer::QueryDelayDataRequest(const std::string &key, Request &request)
{
    PurgeExpired();
    std::lock_guard<std::mutex> lock(delayDataMutex_);
    auto it = delayDataCallback_.find(key);
    if (it == delayDataCallback_.end()) {
        return false;
    }
    request = Request{ it->second.info, it->second.generation, it->second.expires };
    return true;
}

bool DelayDataAcquireContainer::QueryDelayGetDataInfo(const std::string &key, DelayGetDataInfo &getDataInfo)
{
    Request request;
    if (!QueryDelayDataRequest(key, request)) {
        return false;
    }
    getDataInfo = request.info;
    return true;
}

std::vector<std::string> DelayDataAcquireContainer::QueryAllDelayKeys()
{
    PurgeExpired();
    std::lock_guard<std::mutex> lock(delayDataMutex_);
    std::vector<std::string> keys;
    for (const auto &[key, _] : delayDataCallback_) {
        if (key.empty()) {
            continue;
        }
        keys.emplace_back(key);
    }
    return keys;
}

bool DelayDataAcquireContainer::IsContainDelayData(const std::string &key)
{
    PurgeExpired();
    std::lock_guard<std::mutex> lock(delayDataMutex_);
    return delayDataCallback_.find(key) != delayDataCallback_.end();
}

} // namespace UDMF
} // namespace OHOS
