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

#include "batterystatemonitor_fuzzer.h"

#include <fuzzer/FuzzedDataProvider.h>

#include <cstddef>
#include <cstdint>
#include <string>

#include "battery_state/battery_state_monitor.h"

using namespace OHOS::DistributedData;

namespace OHOS {
// Semantic observer name pool: the empty entry drives the E_INVALID_ARGS
// branch of Subscribe, the two named entries drive the registered-observer
// hit and the not-found branch of Unsubscribe, and consecutive subscriptions
// with different names drive the observers-remain / last-observer-cleanup
// branches of the unsubscribe state machine.
constexpr const char *NAME_POOL[] = {
    "auto_cache",
    "rdb_sync",
    "",
};
constexpr size_t NAME_POOL_SIZE = sizeof(NAME_POOL) / sizeof(NAME_POOL[0]);

// Dispatch targets of the entry switch, indexed by the first consumed byte.
enum FuzzTarget : uint8_t {
    FUZZ_SUBSCRIBE = 0,
    FUZZ_UNSUBSCRIBE,
    FUZZ_GET_SNAPSHOT,
};

// Target interface count of this fuzzer, used by the entry switch.
constexpr size_t TARGET_SIZE = 3;

std::string ConsumeNameFromPool(FuzzedDataProvider &fdp)
{
    return NAME_POOL[fdp.ConsumeIntegral<uint8_t>() % NAME_POOL_SIZE];
}

// Subscribe drives the argument check, the prepare/complete subscription
// state machine and the initial capacity level query; the null-observer
// input covers the E_INVALID_ARGS branch.
void SubscribeFuzz(FuzzedDataProvider &fdp)
{
    auto *monitor = BatteryStateMonitor::GetInstance();
    std::string name = ConsumeNameFromPool(fdp);
    if (fdp.ConsumeBool()) {
        monitor->Subscribe(name, [](const BatteryStateMonitor::Snapshot &snapshot) { (void)snapshot; });
    } else {
        monitor->Subscribe(name, nullptr);
    }
}

void UnsubscribeFuzz(FuzzedDataProvider &fdp)
{
    auto *monitor = BatteryStateMonitor::GetInstance();
    std::string name = ConsumeNameFromPool(fdp);
    monitor->Unsubscribe(name);
}

void GetSnapshotFuzz(FuzzedDataProvider &fdp)
{
    auto *monitor = BatteryStateMonitor::GetInstance();
    (void)monitor->GetSnapshot();
}
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (data == nullptr) {
        return 0;
    }
    FuzzedDataProvider fdp(data, size);
    uint8_t target = fdp.ConsumeIntegral<uint8_t>() % OHOS::TARGET_SIZE;
    switch (target) {
        case OHOS::FUZZ_SUBSCRIBE:
            OHOS::SubscribeFuzz(fdp);
            break;
        case OHOS::FUZZ_UNSUBSCRIBE:
            OHOS::UnsubscribeFuzz(fdp);
            break;
        default:
            OHOS::GetSnapshotFuzz(fdp);
            break;
    }
    return 0;
}
