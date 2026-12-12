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

#ifndef DISTRIBUTEDDATAMGR_CLOUD_SYNC_STAT_ADAPTER_H
#define DISTRIBUTEDDATAMGR_CLOUD_SYNC_STAT_ADAPTER_H

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>

#include "concurrent_map.h"
#include "executor_pool.h"

namespace OHOS {
namespace DistributedDataDfx {
enum CloudSyncTriggerMode : uint8_t {
    TRIGGER_MANUAL = 0,
    TRIGGER_DATA_CHANGE = 1,
    TRIGGER_CLOUD_CHANGE = 2,
    TRIGGER_NETWORK_RECOVERY = 3,
    TRIGGER_THERMAL_COMPENSATION = 4,
    TRIGGER_UNLOCK = 5,
    TRIGGER_LOGIN = 6,
    TRIGGER_SYNC_SWITCH = 7,
    TRIGGER_SERVICE_INIT = 8,
    TRIGGER_USER_SWITCH = 9,
};

constexpr size_t MAX_TRIGGER_MODE_NUM = 16;

struct CloudSyncStatKey {
    std::string bundleName;
    std::string storeName;
    bool operator<(const CloudSyncStatKey &other) const;
};

struct CloudSyncStatBucket {
    uint32_t successCount = 0;
    uint32_t failureCount = 0;
    uint64_t syncLatencyMs = 0;
};

struct CloudSyncStatValue {
    std::array<CloudSyncStatBucket, MAX_TRIGGER_MODE_NUM> buckets = {};
};

class CloudSyncStatAdapter {
public:
    static CloudSyncStatAdapter &GetInstance();
    static uint8_t ConvertTriggerMode(int32_t triggerMode);
    void ReportStat(const std::string &bundleName, const std::string &storeName, uint8_t triggerMode,
        bool success, uint64_t latencyMs);
    void SetThreadPool(std::shared_ptr<ExecutorPool> executors);

private:
    CloudSyncStatAdapter() = default;
    ~CloudSyncStatAdapter() = default;
    CloudSyncStatAdapter(const CloudSyncStatAdapter &) = delete;
    CloudSyncStatAdapter &operator=(const CloudSyncStatAdapter &) = delete;
    void InvokeSync();
    void ReportOneEntry(const CloudSyncStatKey &key, const CloudSyncStatValue &value);
    void StartTimer();

    std::shared_ptr<ExecutorPool> executors_ = nullptr;
    ConcurrentMap<CloudSyncStatKey, CloudSyncStatValue> statEvents_;
    std::atomic<bool> running_ = false;
    std::atomic<bool> flushing_ = false;
    std::mutex flushMutex_;
};
} // namespace DistributedDataDfx
} // namespace OHOS
#endif // DISTRIBUTEDDATAMGR_CLOUD_SYNC_STAT_ADAPTER_H
