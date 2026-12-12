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

#define LOG_TAG "CloudSyncStatAdapterTest"
#include <gtest/gtest.h>

#include <chrono>
#include <memory>
#include <string>
#include <thread>

#include "cloud_sync_stat_adapter.h"
#include "store/general_value.h"

using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::DistributedDataDfx;

namespace {
const std::string BUNDLE = "com.example.ut";
const std::string STORE = "store_ut";
constexpr uint32_t WAIT_TIMEOUT_MS = 5000;

uint32_t CountNonEmptyBuckets(const CloudSyncStatValue &value)
{
    uint32_t count = 0;
    for (uint8_t trigger = 0; trigger < MAX_TRIGGER_MODE_NUM; trigger++) {
        const CloudSyncStatBucket &bucket = value.buckets[trigger];
        if (bucket.successCount != 0 || bucket.failureCount != 0) {
            count++;
        }
    }
    return count;
}

class CloudSyncStatAdapterTest : public testing::Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp();
    void TearDown();

    CloudSyncStatAdapter &Adapter();
    uint32_t EntrySize();
    uint32_t BucketCount(const CloudSyncStatKey &key);
    CloudSyncStatBucket GetBucket(const CloudSyncStatKey &key, uint8_t trigger);
};

CloudSyncStatAdapter &CloudSyncStatAdapterTest::Adapter()
{
    return CloudSyncStatAdapter::GetInstance();
}

uint32_t CloudSyncStatAdapterTest::EntrySize()
{
    return Adapter().statEvents_.Size();
}

uint32_t CloudSyncStatAdapterTest::BucketCount(const CloudSyncStatKey &key)
{
    uint32_t count = 0;
    Adapter().statEvents_.ForEach([&key, &count](const CloudSyncStatKey &entry, CloudSyncStatValue &value) {
        if (entry.bundleName == key.bundleName && entry.storeName == key.storeName) {
            count += CountNonEmptyBuckets(value);
        }
        return false;
    });
    return count;
}

CloudSyncStatBucket CloudSyncStatAdapterTest::GetBucket(const CloudSyncStatKey &key, uint8_t trigger)
{
    CloudSyncStatBucket result = {};
    Adapter().statEvents_.ForEach([&key, trigger, &result](const CloudSyncStatKey &entry,
        CloudSyncStatValue &value) {
        if (entry.bundleName == key.bundleName && entry.storeName == key.storeName) {
            result = value.buckets[trigger];
        }
        return false;
    });
    return result;
}

void CloudSyncStatAdapterTest::SetUpTestCase(void) {}

void CloudSyncStatAdapterTest::TearDownTestCase(void) {}

void CloudSyncStatAdapterTest::SetUp()
{
    Adapter().statEvents_.EraseIf([](const CloudSyncStatKey &, CloudSyncStatValue &) { return true; });
    Adapter().executors_ = nullptr;
    Adapter().running_ = false;
}

void CloudSyncStatAdapterTest::TearDown() {}

/**
 * @tc.name: KeyOperatorLess001
 * @tc.desc: Test CloudSyncStatKey operator less with different bundle names or store names
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CloudSyncStatAdapterTest, KeyOperatorLess001, TestSize.Level0)
{
    CloudSyncStatKey left = { "bundleA", "storeA" };
    CloudSyncStatKey right = { "bundleB", "storeA" };
    EXPECT_TRUE(left < right);
    EXPECT_FALSE(right < left);
    left = { BUNDLE, "storeA" };
    right = { BUNDLE, "storeB" };
    EXPECT_TRUE(left < right);
    EXPECT_FALSE(right < left);
    left = { BUNDLE, STORE };
    right = { BUNDLE, STORE };
    EXPECT_FALSE(left < right);
    EXPECT_FALSE(right < left);
}

/**
 * @tc.name: ConvertTriggerMode001
 * @tc.desc: Test all trigger mode conversions from SyncTriggerMode to statistic buckets
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CloudSyncStatAdapterTest, ConvertTriggerMode001, TestSize.Level0)
{
    EXPECT_EQ(CloudSyncStatAdapter::ConvertTriggerMode(DistributedData::MODE_DEFAULT), TRIGGER_MANUAL);
    EXPECT_EQ(CloudSyncStatAdapter::ConvertTriggerMode(DistributedData::MODE_DATA_CHANGE), TRIGGER_DATA_CHANGE);
    EXPECT_EQ(CloudSyncStatAdapter::ConvertTriggerMode(DistributedData::MODE_PUSH), TRIGGER_CLOUD_CHANGE);
    EXPECT_EQ(CloudSyncStatAdapter::ConvertTriggerMode(DistributedData::MODE_CONSISTENCY), TRIGGER_CLOUD_CHANGE);
    EXPECT_EQ(CloudSyncStatAdapter::ConvertTriggerMode(DistributedData::MODE_ONLINE), TRIGGER_NETWORK_RECOVERY);
    EXPECT_EQ(CloudSyncStatAdapter::ConvertTriggerMode(DistributedData::MODE_THERMAL), TRIGGER_THERMAL_COMPENSATION);
    EXPECT_EQ(CloudSyncStatAdapter::ConvertTriggerMode(DistributedData::MODE_UNLOCK), TRIGGER_UNLOCK);
    EXPECT_EQ(CloudSyncStatAdapter::ConvertTriggerMode(DistributedData::MODE_LOGIN), TRIGGER_LOGIN);
    EXPECT_EQ(CloudSyncStatAdapter::ConvertTriggerMode(DistributedData::MODE_USER_SWITCH), TRIGGER_USER_SWITCH);
    EXPECT_EQ(CloudSyncStatAdapter::ConvertTriggerMode(DistributedData::MODE_SYNC_SWITCH), TRIGGER_SYNC_SWITCH);
    EXPECT_EQ(CloudSyncStatAdapter::ConvertTriggerMode(DistributedData::MODE_SERVICE_INIT), TRIGGER_SERVICE_INIT);
    EXPECT_EQ(CloudSyncStatAdapter::ConvertTriggerMode(DistributedData::MODE_BROADCASTER), TRIGGER_MANUAL);
    EXPECT_EQ(CloudSyncStatAdapter::ConvertTriggerMode(99), TRIGGER_MANUAL);
    EXPECT_EQ(CloudSyncStatAdapter::ConvertTriggerMode(-1), TRIGGER_MANUAL);
}

/**
 * @tc.name: ReportStatWithoutThreadPool001
 * @tc.desc: Test ReportStat is ignored when the executor pool is not injected
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CloudSyncStatAdapterTest, ReportStatWithoutThreadPool001, TestSize.Level0)
{
    CloudSyncStatAdapter::GetInstance().ReportStat(BUNDLE, STORE, TRIGGER_MANUAL, true, 10);
    EXPECT_EQ(EntrySize(), 0u);
}

/**
 * @tc.name: ReportStatEmptyBundle001
 * @tc.desc: Test ReportStat is ignored when the bundle name is empty
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CloudSyncStatAdapterTest, ReportStatEmptyBundle001, TestSize.Level0)
{
    auto executor = std::make_shared<ExecutorPool>(2, 1);
    Adapter().executors_ = executor;
    Adapter().ReportStat("", STORE, TRIGGER_MANUAL, true, 10);
    EXPECT_EQ(EntrySize(), 0u);
}

/**
 * @tc.name: ReportStatBucketAccumulation001
 * @tc.desc: Test ReportStat accumulates success, failure and latency on the trigger mode bucket
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CloudSyncStatAdapterTest, ReportStatBucketAccumulation001, TestSize.Level0)
{
    auto executor = std::make_shared<ExecutorPool>(2, 1);
    Adapter().executors_ = executor;
    CloudSyncStatKey key = { BUNDLE, STORE };
    Adapter().ReportStat(BUNDLE, STORE, TRIGGER_MANUAL, true, 10);
    Adapter().ReportStat(BUNDLE, STORE, TRIGGER_MANUAL, true, 20);
    Adapter().ReportStat(BUNDLE, STORE, TRIGGER_MANUAL, false, 30);
    EXPECT_EQ(EntrySize(), 1u);
    CloudSyncStatBucket bucket = GetBucket(key, TRIGGER_MANUAL);
    EXPECT_EQ(bucket.successCount, 2u);
    EXPECT_EQ(bucket.failureCount, 1u);
    EXPECT_EQ(bucket.syncLatencyMs, 60u);
}

/**
 * @tc.name: ReportStatBucketByTriggerMode001
 * @tc.desc: Test ReportStat splits statistics into independent buckets by trigger mode
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CloudSyncStatAdapterTest, ReportStatBucketByTriggerMode001, TestSize.Level0)
{
    auto executor = std::make_shared<ExecutorPool>(2, 1);
    Adapter().executors_ = executor;
    CloudSyncStatKey key = { BUNDLE, STORE };
    Adapter().ReportStat(BUNDLE, STORE, TRIGGER_MANUAL, true, 10);
    Adapter().ReportStat(BUNDLE, STORE, TRIGGER_NETWORK_RECOVERY, false, 20);
    Adapter().ReportStat(BUNDLE, STORE, TRIGGER_CLOUD_CHANGE, true, 30);
    Adapter().ReportStat("bundle_other", STORE, TRIGGER_MANUAL, true, 40);
    EXPECT_EQ(EntrySize(), 2u);
    EXPECT_EQ(BucketCount(key), 3u);
    EXPECT_EQ(GetBucket(key, TRIGGER_MANUAL).successCount, 1u);
    EXPECT_EQ(GetBucket(key, TRIGGER_MANUAL).syncLatencyMs, 10u);
    EXPECT_EQ(GetBucket(key, TRIGGER_NETWORK_RECOVERY).failureCount, 1u);
    EXPECT_EQ(GetBucket(key, TRIGGER_NETWORK_RECOVERY).syncLatencyMs, 20u);
    EXPECT_EQ(GetBucket(key, TRIGGER_CLOUD_CHANGE).syncLatencyMs, 30u);
}

/**
 * @tc.name: ReportStatInvalidTriggerMode001
 * @tc.desc: Test ReportStat clamps an out of range trigger mode to the manual bucket
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CloudSyncStatAdapterTest, ReportStatInvalidTriggerMode001, TestSize.Level0)
{
    auto executor = std::make_shared<ExecutorPool>(2, 1);
    Adapter().executors_ = executor;
    CloudSyncStatKey key = { BUNDLE, STORE };
    Adapter().ReportStat(BUNDLE, STORE, MAX_TRIGGER_MODE_NUM, true, 10);
    EXPECT_EQ(EntrySize(), 1u);
    EXPECT_EQ(BucketCount(key), 1u);
    CloudSyncStatBucket bucket = GetBucket(key, TRIGGER_MANUAL);
    EXPECT_EQ(bucket.successCount, 1u);
}

/**
 * @tc.name: ReportStatEntryCountTriggersFlush001
 * @tc.desc: Test ReportStat triggers an asynchronous flush when entries exceed the threshold
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CloudSyncStatAdapterTest, ReportStatEntryCountTriggersFlush001, TestSize.Level0)
{
    auto executor = std::make_shared<ExecutorPool>(2, 1);
    Adapter().executors_ = executor;
    for (uint32_t i = 0; i < 1001; i++) {
        Adapter().ReportStat(BUNDLE + std::to_string(i), STORE, TRIGGER_MANUAL, true, 1);
    }
    EXPECT_EQ(EntrySize(), 1001u);
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(WAIT_TIMEOUT_MS);
    while (EntrySize() > 0 && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    EXPECT_EQ(EntrySize(), 0u);
}

/**
 * @tc.name: InvokeSyncEmptyAndClear001
 * @tc.desc: Test InvokeSync skips on empty entries and clears entries after report
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CloudSyncStatAdapterTest, InvokeSyncEmptyAndClear001, TestSize.Level0)
{
    Adapter().InvokeSync();
    EXPECT_EQ(EntrySize(), 0u);
    auto executor = std::make_shared<ExecutorPool>(2, 1);
    Adapter().executors_ = executor;
    Adapter().ReportStat(BUNDLE, STORE, TRIGGER_MANUAL, true, 10);
    Adapter().ReportStat(BUNDLE, STORE, TRIGGER_CLOUD_CHANGE, false, 0);
    EXPECT_EQ(EntrySize(), 1u);
    Adapter().InvokeSync();
    EXPECT_EQ(EntrySize(), 0u);
}

/**
 * @tc.name: InvokeSyncBatchedReport001
 * @tc.desc: Test InvokeSync reports all entries in batches of the batch size
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CloudSyncStatAdapterTest, InvokeSyncBatchedReport001, TestSize.Level0)
{
    auto executor = std::make_shared<ExecutorPool>(2, 1);
    Adapter().executors_ = executor;
    for (uint32_t i = 0; i < 250; i++) {
        Adapter().ReportStat(BUNDLE + std::to_string(i), STORE, TRIGGER_MANUAL, true, 1);
    }
    EXPECT_EQ(EntrySize(), 250u);
    Adapter().InvokeSync();
    EXPECT_EQ(EntrySize(), 0u);
}

/**
 * @tc.name: InvokeSyncConcurrentSafe001
 * @tc.desc: Test InvokeSync is serialized when invoked concurrently
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CloudSyncStatAdapterTest, InvokeSyncConcurrentSafe001, TestSize.Level0)
{
    auto executor = std::make_shared<ExecutorPool>(4, 2);
    Adapter().executors_ = executor;
    for (uint32_t i = 0; i < 50; i++) {
        Adapter().ReportStat(BUNDLE + std::to_string(i), STORE, TRIGGER_MANUAL, true, 1);
    }
    std::thread first([]() {
        CloudSyncStatAdapter::GetInstance().InvokeSync();
    });
    std::thread second([]() {
        CloudSyncStatAdapter::GetInstance().InvokeSync();
    });
    first.join();
    second.join();
    EXPECT_EQ(EntrySize(), 0u);
}

/**
 * @tc.name: ReportOneEntryBuckets001
 * @tc.desc: Test ReportOneEntry skips empty buckets and reports non empty buckets
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CloudSyncStatAdapterTest, ReportOneEntryBuckets001, TestSize.Level0)
{
    CloudSyncStatKey key = { BUNDLE, STORE };
    CloudSyncStatValue value = {};
    Adapter().ReportOneEntry(key, value);
    EXPECT_EQ(EntrySize(), 0u);
    value.buckets[TRIGGER_MANUAL].successCount = 2;
    value.buckets[TRIGGER_MANUAL].syncLatencyMs = 100;
    value.buckets[TRIGGER_NETWORK_RECOVERY].failureCount = 1;
    Adapter().ReportOneEntry(key, value);
    Adapter().ReportOneEntry({ "bundle_other", "store_other" }, value);
    EXPECT_EQ(EntrySize(), 0u);
}

/**
 * @tc.name: SetThreadPool001
 * @tc.desc: Test SetThreadPool with null or valid executors and the repeated bind guard
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CloudSyncStatAdapterTest, SetThreadPool001, TestSize.Level0)
{
    Adapter().SetThreadPool(nullptr);
    EXPECT_EQ(Adapter().executors_, nullptr);
    EXPECT_FALSE(Adapter().running_);
    Adapter().ReportStat(BUNDLE, STORE, TRIGGER_MANUAL, true, 10);
    EXPECT_EQ(EntrySize(), 0u);
    auto executor = std::make_shared<ExecutorPool>(2, 1);
    Adapter().SetThreadPool(executor);
    EXPECT_EQ(Adapter().executors_, executor);
    EXPECT_TRUE(Adapter().running_);
    Adapter().SetThreadPool(executor);
    EXPECT_TRUE(Adapter().running_);
    Adapter().ReportStat(BUNDLE, STORE, TRIGGER_MANUAL, true, 10);
    EXPECT_EQ(EntrySize(), 1u);
}
} // namespace
