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

#ifndef UDMF_DELAY_DATA_ACQUIRE_CONTAINER_H
#define UDMF_DELAY_DATA_ACQUIRE_CONTAINER_H

#include <chrono>
#include <map>
#include <memory>
#include <mutex>
#include <vector>
#include "block_data.h"
#include "delay_callback_watch.h"
#include "unified_data.h"

namespace OHOS {
namespace UDMF {

class DelayDataAcquireContainer {
public:
    static DelayDataAcquireContainer &GetInstance();
    using Clock = std::chrono::steady_clock;
    void PurgeExpired(Clock::time_point now = Clock::now());
    void RemoveByToken(uint32_t tokenId);
    // A retry is distinct even when the native caller reuses its callback object.
    struct Request {
        DelayGetDataInfo info;
        uint64_t generation = 0;
        Clock::time_point expires = Clock::time_point::max();
        std::shared_ptr<DelayCallbackWatch> watch = nullptr;
    };
    int32_t TryRegister(const std::string &key, const DelayGetDataInfo &info, Request *registered);
    bool RegisterDelayDataCallback(
        const std::string &key, const DelayGetDataInfo &info, Request *registered = nullptr);
    bool QueryDelayDataRequest(const std::string &key, Request &request);
    sptr<IRemoteObject> TakeDelayDataCallback(const std::string &key, const Request &expected);
    bool HandleDelayDataCallback(const std::string &key, const UnifiedData &unifiedData);
    bool QueryDelayGetDataInfo(const std::string &key, DelayGetDataInfo &info);
    bool IsContainDelayData(const std::string &key);
    std::vector<std::string> QueryAllDelayKeys();

private:
    DelayDataAcquireContainer() = default;
    ~DelayDataAcquireContainer() = default;
    DelayDataAcquireContainer(const DelayDataAcquireContainer &obj) = delete;
    DelayDataAcquireContainer &operator=(const DelayDataAcquireContainer &obj) = delete;

    static constexpr size_t maxDelayEntries = 128;
    static constexpr size_t maxEntriesPerToken = 8;
    static constexpr std::chrono::seconds deliveryLifetime{ 30 };
    std::mutex delayDataMutex_;
    uint64_t nextGeneration_ = 0;
    std::map<std::string, Request> delayDataCallback_{};
};
} // namespace UDMF
} // namespace OHOS
#endif // UDMF_DELAY_DATA_ACQUIRE_CONTAINER_H
