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
#define LOG_TAG "RdbResultSetSlotTest"

#include "rdb_result_set_slot.h"

#include <atomic>
#include <functional>
#include <thread>
#include <vector>

#include "gtest/gtest.h"
#include "log_print.h"
#include "rdb_types.h"

using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::DistributedRdb;
namespace OHOS::Test {
namespace DistributedRDBTest {
class RdbResultSetSlotTest : public testing::Test {
public:
    static void SetUpTestCase(void){};
    static void TearDownTestCase(void){};
    void SetUp(){};
    void TearDown(){};
};

namespace {
// Repeatedly create and destroy one slot, counting successful creations; runs on the hammering threads.
void HammerReserve(int32_t rounds, std::atomic<int32_t> &reserved)
{
    for (int32_t round = 0; round < rounds; ++round) {
        auto [code, slot] = RdbResultSetSlot::Create();
        if (code == RDB_OK) {
            reserved.fetch_add(1, std::memory_order_relaxed);
        }
    }
}
} // namespace

/**
* @tc.name: Create_OpenResultSetsReachLimit_ReturnsError
* @tc.desc: Create succeeds until open result sets reach the global limit, then returns RDB_ERROR with an empty
*           token and recovers after tokens are destroyed.
* @tc.type: FUNC
* @tc.require:
* @tc.author: agent
*/
HWTEST_F(RdbResultSetSlotTest, Create_OpenResultSetsReachLimit_ReturnsError, TestSize.Level1)
{
    std::vector<RdbResultSetSlot> slots;
    for (int32_t i = 0; i < MAX_OPEN_RESULT_SETS; ++i) {
        auto [code, slot] = RdbResultSetSlot::Create();
        ASSERT_EQ(code, RDB_OK);
        slots.push_back(std::move(slot));
    }
    EXPECT_NE(RdbResultSetSlot::Create().first, RDB_OK);
    slots.clear();
    auto [code, slot] = RdbResultSetSlot::Create();
    EXPECT_EQ(code, RDB_OK);
}

/**
* @tc.name: MoveAssignment_ReleasesOldAndTakesNew_SlotAccounted
* @tc.desc: Move assignment releases the slot held by the target, takes over the source slot, and a self
*           assignment keeps the slot untouched.
* @tc.type: FUNC
* @tc.require:
* @tc.author: agent
*/
HWTEST_F(RdbResultSetSlotTest, MoveAssignment_ReleasesOldAndTakesNew_SlotAccounted, TestSize.Level1)
{
    auto [heldCode, held] = RdbResultSetSlot::Create();
    ASSERT_EQ(heldCode, RDB_OK);
    auto [takenCode, taken] = RdbResultSetSlot::Create();
    ASSERT_EQ(takenCode, RDB_OK);

    held = std::move(taken);
    EXPECT_FALSE(static_cast<bool>(taken));
    EXPECT_TRUE(static_cast<bool>(held));

    std::vector<RdbResultSetSlot> slots;
    for (int32_t i = 1; i < MAX_OPEN_RESULT_SETS; ++i) {
        auto [extraCode, extra] = RdbResultSetSlot::Create();
        ASSERT_EQ(extraCode, RDB_OK);
        slots.push_back(std::move(extra));
    }
    EXPECT_NE(RdbResultSetSlot::Create().first, RDB_OK);

    RdbResultSetSlot &alias = held;
    held = std::move(alias);
    EXPECT_TRUE(static_cast<bool>(held));
    EXPECT_NE(RdbResultSetSlot::Create().first, RDB_OK);

    slots.clear();
    held = {};
    auto [recoveredCode, recovered] = RdbResultSetSlot::Create();
    EXPECT_EQ(recoveredCode, RDB_OK);
}

/**
* @tc.name: Create_ConcurrentUnderFullLimit_ExactlyRemainingSucceed
* @tc.desc: Concurrent Create never overshoots the global limit: with one slot fewer than the worker count
*           available, exactly that many workers obtain a slot and hold it until the observation is done.
* @tc.type: FUNC
* @tc.require:
* @tc.author: agent
*/
HWTEST_F(RdbResultSetSlotTest, Create_ConcurrentUnderFullLimit_ExactlyRemainingSucceed, TestSize.Level1)
{
    constexpr int32_t threadCount = 8;
    constexpr int32_t heldBefore = MAX_OPEN_RESULT_SETS - (threadCount - 1);
    std::vector<RdbResultSetSlot> heldSlots;
    for (int32_t i = 0; i < heldBefore; ++i) {
        auto [code, slot] = RdbResultSetSlot::Create();
        ASSERT_EQ(code, RDB_OK);
        heldSlots.push_back(std::move(slot));
    }

    std::atomic<int32_t> succeeded{ 0 };
    std::atomic<bool> started{ false };
    std::atomic<bool> finish{ false };
    std::atomic<int32_t> arrived{ 0 };
    std::vector<std::thread> workers;
    for (int32_t i = 0; i < threadCount; ++i) {
        workers.emplace_back([&started, &finish, &succeeded, &arrived]() {
            while (!started.load(std::memory_order_acquire)) {
                std::this_thread::yield();
            }
            auto [code, slot] = RdbResultSetSlot::Create();
            if (code == RDB_OK) {
                succeeded.fetch_add(1, std::memory_order_relaxed);
            }
            arrived.fetch_add(1, std::memory_order_release);
            // Hold the reserved slot until the main thread has observed the result, so no worker releases
            // during the observation window and the successful count is deterministic.
            while (!finish.load(std::memory_order_acquire)) {
                std::this_thread::yield();
            }
        });
    }
    started.store(true, std::memory_order_release);
    while (arrived.load(std::memory_order_acquire) < threadCount) {
        std::this_thread::yield();
    }
    EXPECT_EQ(succeeded.load(), threadCount - 1);
    finish.store(true, std::memory_order_release);
    for (auto &worker : workers) {
        worker.join();
    }
    heldSlots.clear();
}

/**
* @tc.name: CreateAndSurrender_ConcurrentHammer_SlotsFullyAccounted
* @tc.desc: Concurrent create and release keeps every slot accounted, and all slots are available again after
*           the hammering threads finish.
* @tc.type: FUNC
* @tc.require:
* @tc.author: agent
*/
HWTEST_F(RdbResultSetSlotTest, CreateAndSurrender_ConcurrentHammer_SlotsFullyAccounted, TestSize.Level1)
{
    constexpr int32_t threadCount = 8;
    constexpr int32_t rounds = 200;
    std::atomic<int32_t> reserved{ 0 };
    std::vector<std::thread> hammering;
    for (int32_t i = 0; i < threadCount; ++i) {
        hammering.emplace_back(HammerReserve, rounds, std::ref(reserved));
    }
    for (auto &worker : hammering) {
        worker.join();
    }
    EXPECT_EQ(reserved.load(), threadCount * rounds);

    std::vector<RdbResultSetSlot> slots;
    int32_t acquired = 0;
    for (std::pair<int32_t, RdbResultSetSlot> held = RdbResultSetSlot::Create(); held.first == RDB_OK;
         held = RdbResultSetSlot::Create()) {
        slots.push_back(std::move(held.second));
        ++acquired;
    }
    EXPECT_EQ(acquired, MAX_OPEN_RESULT_SETS);
    slots.clear();
}
} // namespace DistributedRDBTest
} // namespace OHOS::Test
