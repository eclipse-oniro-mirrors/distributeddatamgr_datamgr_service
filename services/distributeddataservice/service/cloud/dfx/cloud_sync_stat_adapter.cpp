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

#define LOG_TAG "CloudSyncStatAdapter"

#include "cloud_sync_stat_adapter.h"

#include <algorithm>
#include <chrono>
#include <string>
#include <utility>
#include <vector>

#include "hisysevent.h"
#include "log_print.h"
#include "store/general_value.h"
#include "utils/anonymous.h"

namespace OHOS {
namespace DistributedDataDfx {
using DistributedData::Anonymous;
namespace {
constexpr const char *DISTRIBUTED_DATAMGR = "DISTDATAMGR";
constexpr const char *STATISTIC_EVENT = "CLOUD_SYNC_STATISTIC";
constexpr int32_t WAIT_TIME = 60 * 60 * 6;
constexpr uint32_t MAX_STAT_ENTRIES = 1000;
constexpr uint32_t REPORT_BATCH_SIZE = 100;
} // namespace

CloudSyncStatAdapter &CloudSyncStatAdapter::GetInstance()
{
    static CloudSyncStatAdapter instance;
    return instance;
}

bool CloudSyncStatKey::operator<(const CloudSyncStatKey &other) const
{
    if (bundleName != other.bundleName) {
        return bundleName < other.bundleName;
    }
    return storeName < other.storeName;
}

uint8_t CloudSyncStatAdapter::ConvertTriggerMode(int32_t triggerMode)
{
    switch (triggerMode) {
        case DistributedData::MODE_DATA_CHANGE:
            return TRIGGER_DATA_CHANGE;
        case DistributedData::MODE_PUSH:
        case DistributedData::MODE_CONSISTENCY:
            return TRIGGER_CLOUD_CHANGE;
        case DistributedData::MODE_ONLINE:
            return TRIGGER_NETWORK_RECOVERY;
        case DistributedData::MODE_THERMAL:
            return TRIGGER_THERMAL_COMPENSATION;
        case DistributedData::MODE_UNLOCK:
            return TRIGGER_UNLOCK;
        case DistributedData::MODE_LOGIN:
            return TRIGGER_LOGIN;
        case DistributedData::MODE_USER_SWITCH:
            return TRIGGER_USER_SWITCH;
        case DistributedData::MODE_SYNC_SWITCH:
            return TRIGGER_SYNC_SWITCH;
        case DistributedData::MODE_SERVICE_INIT:
            return TRIGGER_SERVICE_INIT;
        case DistributedData::MODE_DEFAULT:
        default:
            return TRIGGER_MANUAL;
    }
}

void CloudSyncStatAdapter::ReportStat(const std::string &bundleName, const std::string &storeName,
    uint8_t triggerMode, bool success, uint64_t latencyMs)
{
    if (executors_ == nullptr) {
        return;
    }
    if (bundleName.empty()) {
        return;
    }
    uint8_t trigger = triggerMode < MAX_TRIGGER_MODE_NUM ? triggerMode : TRIGGER_MANUAL;
    CloudSyncStatKey key = { bundleName, storeName };
    statEvents_.Compute(key, [trigger, success, latencyMs](const CloudSyncStatKey &key,
        CloudSyncStatValue &value) {
        CloudSyncStatBucket &bucket = value.buckets[trigger];
        if (success) {
            bucket.successCount++;
        } else {
            bucket.failureCount++;
        }
        bucket.syncLatencyMs += latencyMs;
        return true;
    });
    if (statEvents_.Size() > MAX_STAT_ENTRIES && !flushing_.exchange(true)) {
        executors_->Execute([]() {
            CloudSyncStatAdapter::GetInstance().InvokeSync();
        });
    }
}

void CloudSyncStatAdapter::ReportOneEntry(const CloudSyncStatKey &key, const CloudSyncStatValue &value)
{
    std::vector<uint8_t> triggerModes;
    std::vector<uint32_t> successCounts;
    std::vector<uint32_t> failureCounts;
    std::vector<uint64_t> syncLatencies;
    for (uint8_t trigger = 0; trigger < MAX_TRIGGER_MODE_NUM; trigger++) {
        const CloudSyncStatBucket &bucket = value.buckets[trigger];
        if (bucket.successCount == 0 && bucket.failureCount == 0) {
            continue;
        }
        triggerModes.push_back(trigger);
        successCounts.push_back(bucket.successCount);
        failureCounts.push_back(bucket.failureCount);
        syncLatencies.push_back(bucket.syncLatencyMs);
    }
    uint32_t arraySize = static_cast<uint32_t>(triggerModes.size());
    if (arraySize == 0) {
        return;
    }
    std::string anonymousStoreName = Anonymous::Change(key.storeName);
    HiSysEventParam params[] = {
        { .name = "BUNDLE_NAME", .t = HISYSEVENT_STRING,
          .v = { .s = const_cast<char *>(key.bundleName.c_str()) }, .arraySize = 0 },
        { .name = "STORE_NAME", .t = HISYSEVENT_STRING,
          .v = { .s = const_cast<char *>(anonymousStoreName.c_str()) }, .arraySize = 0 },
        { .name = "TRIGGER_MODE", .t = HISYSEVENT_UINT8_ARRAY, .v = { .array = triggerModes.data() },
          .arraySize = arraySize },
        { .name = "SUCCESS_COUNT", .t = HISYSEVENT_UINT32_ARRAY, .v = { .array = successCounts.data() },
          .arraySize = arraySize },
        { .name = "FAILURE_COUNT", .t = HISYSEVENT_UINT32_ARRAY, .v = { .array = failureCounts.data() },
          .arraySize = arraySize },
        { .name = "SYNC_LATENCY", .t = HISYSEVENT_UINT64_ARRAY, .v = { .array = syncLatencies.data() },
          .arraySize = arraySize },
    };
    auto size = sizeof(params) / sizeof(params[0]);
    OH_HiSysEvent_Write(DISTRIBUTED_DATAMGR, STATISTIC_EVENT, HISYSEVENT_STATISTIC, params, size);
}

void CloudSyncStatAdapter::InvokeSync()
{
    std::lock_guard<std::mutex> lock(flushMutex_);
    auto statEvents = std::move(statEvents_);
    uint32_t count = statEvents.Size();
    flushing_.store(false);
    if (count == 0) {
        return;
    }

    std::vector<std::pair<CloudSyncStatKey, CloudSyncStatValue>> entries;
    entries.reserve(count);
    statEvents.ForEach([&entries](const CloudSyncStatKey &key, CloudSyncStatValue &value) {
        entries.emplace_back(key, value);
        return false;
    });
    for (uint32_t start = 0; start < entries.size(); start += REPORT_BATCH_SIZE) {
        uint32_t end = std::min(start + REPORT_BATCH_SIZE, static_cast<uint32_t>(entries.size()));
        for (uint32_t i = start; i < end; i++) {
            ReportOneEntry(entries[i].first, entries[i].second);
        }
    }
}

void CloudSyncStatAdapter::StartTimer()
{
    if (executors_ == nullptr) {
        return;
    }
    if (running_.exchange(true)) {
        return;
    }
    auto interval = std::chrono::seconds(WAIT_TIME);
    auto fun = [this]() {
        InvokeSync();
    };
    executors_->Schedule(fun, interval);
}

void CloudSyncStatAdapter::SetThreadPool(std::shared_ptr<ExecutorPool> executors)
{
    executors_ = executors;
    StartTimer();
}
} // namespace DistributedDataDfx
} // namespace OHOS
