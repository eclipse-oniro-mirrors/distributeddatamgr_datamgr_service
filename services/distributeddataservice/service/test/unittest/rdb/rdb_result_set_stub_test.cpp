/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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
#define LOG_TAG "RdbResultSetStubTest"

#include "rdb_result_set_stub.h"

#include <atomic>
#include <functional>
#include <thread>
#include <vector>

#include "gtest/gtest.h"
#include "log_print.h"
#include "message_parcel.h"
#include "rdb_result_set_impl.h"
#include "rdb_result_set_slot.h"
#include "securec.h"
#include "store/cursor.h"

using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::DistributedRdb;
using namespace OHOS::DistributedData;
const std::u16string INTERFACE_TOKEN = u"OHOS::NativeRdb.IResultSet";
namespace OHOS::Test {
namespace DistributedRDBTest {
class RdbResultSetStubTest : public testing::Test {
public:
    static void SetUpTestCase(void){};
    static void TearDownTestCase(void){};
    void SetUp(){};
    void TearDown(){};
};

/**
* @tc.name: OnRemoteRequest001
* @tc.desc: RdbResultSetStub OnRemoteRequest function error test.
* @tc.type: FUNC
* @tc.require:
* @tc.author: SQL
*/
HWTEST_F(RdbResultSetStubTest, OnRemoteRequest001, TestSize.Level1)
{
    std::shared_ptr<DistributedData::Cursor> dbResultSet;
    auto result = std::make_shared<RdbResultSetImpl>(dbResultSet);
    MessageParcel request1;
    MessageParcel reply1;
    MessageOption option1;
    std::shared_ptr<RdbResultSetStub> rdbResultSetStub1 = std::make_shared<RdbResultSetStub>(result);
    auto ret = rdbResultSetStub1->OnRemoteRequest(RdbResultSetStub::Code::CMD_GET_ALL_COLUMN_NAMES,
        request1, reply1, option1);
    EXPECT_EQ(ret, -1);

    result = nullptr;
    uint8_t value = 1;
    uint8_t *data = &value;
    size_t size = 1;
    MessageParcel request2;
    request2.WriteInterfaceToken(INTERFACE_TOKEN);
    request2.WriteBuffer(data, size);
    request2.RewindRead(0);
    MessageParcel reply2;
    MessageOption option2;
    std::shared_ptr<RdbResultSetStub> rdbResultSetStub2 = std::make_shared<RdbResultSetStub>(result);
    ret = rdbResultSetStub2->OnRemoteRequest(RdbResultSetStub::Code::CMD_GET_ALL_COLUMN_NAMES,
        request2, reply2, option2);
    EXPECT_EQ(ret, -1);

    MessageParcel request3;
    MessageParcel reply3;
    MessageOption option3;
    std::shared_ptr<RdbResultSetStub> rdbResultSetStub3 = std::make_shared<RdbResultSetStub>(result);
    ret = rdbResultSetStub3->OnRemoteRequest(RdbResultSetStub::Code::CMD_GET_ALL_COLUMN_NAMES,
        request3, reply3, option3);
    EXPECT_EQ(ret, -1);
}

/**
* @tc.name: OnRemoteRequest002
* @tc.desc: RdbResultSetStub OnRemoteRequest function error test.
* @tc.type: FUNC
* @tc.require:
* @tc.author: SQL
*/
HWTEST_F(RdbResultSetStubTest, OnRemoteRequest002, TestSize.Level1)
{
    std::shared_ptr<DistributedData::Cursor> dbResultSet;
    auto result = std::make_shared<RdbResultSetImpl>(dbResultSet);
    std::shared_ptr<RdbResultSetStub> rdbResultSetStub = std::make_shared<RdbResultSetStub>(result);
    uint8_t value = 1;
    uint8_t *data = &value;
    size_t size = 1;
    MessageParcel request1;
    request1.WriteInterfaceToken(INTERFACE_TOKEN);
    request1.WriteBuffer(data, size);
    request1.RewindRead(0);
    MessageParcel reply1;
    MessageOption option1;
    uint32_t code = -1;
    auto ret = rdbResultSetStub->OnRemoteRequest(code, request1, reply1, option1);
    EXPECT_GT(ret, 0);

    code = 20; // invalid code > Code::CMD_MAX
    MessageParcel request2;
    request2.WriteInterfaceToken(INTERFACE_TOKEN);
    request2.WriteBuffer(data, size);
    request2.RewindRead(0);
    MessageParcel reply2;
    MessageOption option2;
    ret = rdbResultSetStub->OnRemoteRequest(code, request2, reply2, option2);
    EXPECT_GT(ret, 0);
}

/**
* @tc.name: RdbResultSetStub
* @tc.desc: RdbResultSetStub function test.
* @tc.type: FUNC
* @tc.require:
* @tc.author: SQL
*/
HWTEST_F(RdbResultSetStubTest, RdbResultSetStub, TestSize.Level1)
{
    std::shared_ptr<DistributedData::Cursor> dbResultSet;
    auto result = std::make_shared<RdbResultSetImpl>(dbResultSet);
    std::shared_ptr<RdbResultSetStub> rdbResultSetStub = std::make_shared<RdbResultSetStub>(result);
    for (uint32_t i = RdbResultSetStub::Code::CMD_GET_ALL_COLUMN_NAMES; i < RdbResultSetStub::Code::CMD_MAX; ++i)
    {
        RdbResultSetStub::Code code = static_cast<RdbResultSetStub::Code>(i);
        uint8_t value = 1;
        uint8_t *data = &value;
        size_t size = 1;
        MessageParcel request;
        request.WriteInterfaceToken(INTERFACE_TOKEN);
        request.WriteBuffer(data, size);
        request.RewindRead(0);
        MessageParcel reply;
        MessageOption option;
        auto ret = rdbResultSetStub->OnRemoteRequest(code, request, reply, option);
        EXPECT_EQ(ret, 0);
    }
}

/**
* @tc.name: Reserve_OpenResultSetsReachLimit_ReturnEmptyToken
* @tc.desc: Reserve succeeds until open result sets reach the global limit, then returns an empty token and
*           recovers after tokens are destroyed.
* @tc.type: FUNC
* @tc.require:
* @tc.author: agent
*/
HWTEST_F(RdbResultSetStubTest, Reserve_OpenResultSetsReachLimit_ReturnEmptyToken, TestSize.Level1)
{
    std::vector<RdbResultSetSlot> slots;
    for (int32_t i = 0; i < MAX_OPEN_RESULT_SETS; ++i) {
        auto slot = RdbResultSetSlot::Reserve();
        ASSERT_TRUE(static_cast<bool>(slot));
        slots.push_back(std::move(slot));
    }
    EXPECT_FALSE(static_cast<bool>(RdbResultSetSlot::Reserve()));
    slots.clear();
    EXPECT_TRUE(static_cast<bool>(RdbResultSetSlot::Reserve()));
}

/**
* @tc.name: OnClose_ReservedSlotReleased_AcquireSucceeds
* @tc.desc: OnClose releases the reserved slot so a new result set can be created, and destroying the closed stub
*           does not release the slot a second time.
* @tc.type: FUNC
* @tc.require:
* @tc.author: agent
*/
HWTEST_F(RdbResultSetStubTest, OnClose_ReservedSlotReleased_AcquireSucceeds, TestSize.Level1)
{
    std::shared_ptr<DistributedData::Cursor> dbResultSet;
    auto result = std::make_shared<RdbResultSetImpl>(dbResultSet);
    auto slot = RdbResultSetSlot::Reserve();
    ASSERT_TRUE(static_cast<bool>(slot));
    std::shared_ptr<RdbResultSetStub> rdbResultSetStub = std::make_shared<RdbResultSetStub>(result, std::move(slot));
    std::vector<RdbResultSetSlot> slots;
    for (int32_t i = 1; i < MAX_OPEN_RESULT_SETS; ++i) {
        auto held = RdbResultSetSlot::Reserve();
        ASSERT_TRUE(static_cast<bool>(held));
        slots.push_back(std::move(held));
    }
    EXPECT_FALSE(static_cast<bool>(RdbResultSetSlot::Reserve()));

    MessageParcel request;
    request.WriteInterfaceToken(INTERFACE_TOKEN);
    MessageParcel reply;
    MessageOption option;
    EXPECT_EQ(rdbResultSetStub->OnRemoteRequest(RdbResultSetStub::Code::CMD_CLOSE, request, reply, option), 0);
    int32_t status = -1;
    EXPECT_TRUE(reply.ReadInt32(status));
    EXPECT_EQ(status, 0);

    auto freed = RdbResultSetSlot::Reserve();
    EXPECT_TRUE(static_cast<bool>(freed));
    EXPECT_FALSE(static_cast<bool>(RdbResultSetSlot::Reserve()));

    rdbResultSetStub = nullptr;
    EXPECT_FALSE(static_cast<bool>(RdbResultSetSlot::Reserve()));

    slots.clear();
    freed = {};
    std::vector<RdbResultSetSlot> refill;
    int32_t acquired = 0;
    for (auto held = RdbResultSetSlot::Reserve(); static_cast<bool>(held); held = RdbResultSetSlot::Reserve()) {
        refill.push_back(std::move(held));
        ++acquired;
    }
    EXPECT_EQ(acquired, MAX_OPEN_RESULT_SETS);
    refill.clear();
}

/**
* @tc.name: Destructor_ReservedSlotNotClosed_SlotReleased
* @tc.desc: Stub destruction releases exactly the reserved slot when the caller never sends Close: the counter is
*           full while the stub is alive and exactly one slot comes back after it is destroyed.
* @tc.type: FUNC
* @tc.require:
* @tc.author: agent
*/
HWTEST_F(RdbResultSetStubTest, Destructor_ReservedSlotNotClosed_SlotReleased, TestSize.Level1)
{
    std::shared_ptr<DistributedData::Cursor> dbResultSet;
    auto result = std::make_shared<RdbResultSetImpl>(dbResultSet);
    std::vector<RdbResultSetSlot> slots;
    for (int32_t i = 1; i < MAX_OPEN_RESULT_SETS; ++i) {
        auto held = RdbResultSetSlot::Reserve();
        ASSERT_TRUE(static_cast<bool>(held));
        slots.push_back(std::move(held));
    }
    {
        auto slot = RdbResultSetSlot::Reserve();
        ASSERT_TRUE(static_cast<bool>(slot));
        std::shared_ptr<RdbResultSetStub> rdbResultSetStub =
            std::make_shared<RdbResultSetStub>(result, std::move(slot));
        EXPECT_NE(rdbResultSetStub, nullptr);
        EXPECT_FALSE(static_cast<bool>(RdbResultSetSlot::Reserve()));
    }
    auto freed = RdbResultSetSlot::Reserve();
    EXPECT_TRUE(static_cast<bool>(freed));
    EXPECT_FALSE(static_cast<bool>(RdbResultSetSlot::Reserve()));

    slots.clear();
    freed = {};
}

/**
* @tc.name: OnClose_UnreservedSlot_NotCounted
* @tc.desc: A stub created without a reserved slot never changes the open result set count.
* @tc.type: FUNC
* @tc.require:
* @tc.author: agent
*/
HWTEST_F(RdbResultSetStubTest, OnClose_UnreservedSlot_NotCounted, TestSize.Level1)
{
    std::shared_ptr<DistributedData::Cursor> dbResultSet;
    auto result = std::make_shared<RdbResultSetImpl>(dbResultSet);
    std::shared_ptr<RdbResultSetStub> rdbResultSetStub = std::make_shared<RdbResultSetStub>(result);
    std::vector<RdbResultSetSlot> slots;
    for (int32_t i = 0; i < MAX_OPEN_RESULT_SETS; ++i) {
        auto held = RdbResultSetSlot::Reserve();
        ASSERT_TRUE(static_cast<bool>(held));
        slots.push_back(std::move(held));
    }

    MessageParcel request;
    request.WriteInterfaceToken(INTERFACE_TOKEN);
    MessageParcel reply;
    MessageOption option;
    EXPECT_EQ(rdbResultSetStub->OnRemoteRequest(RdbResultSetStub::Code::CMD_CLOSE, request, reply, option), 0);
    rdbResultSetStub = nullptr;
    EXPECT_FALSE(static_cast<bool>(RdbResultSetSlot::Reserve()));
    slots.clear();
}

class CloseFailResultSet : public NativeRdb::ResultSet {
public:
    CloseFailResultSet() = default;
    ~CloseFailResultSet() override = default;

    int Close() override
    {
        return NativeRdb::E_ERROR;
    }

    int GetAllColumnNames(std::vector<std::string> &) override
    {
        return NativeRdb::E_OK;
    }

    int GetColumnCount(int &) override
    {
        return NativeRdb::E_OK;
    }

    int GetColumnType(int, NativeRdb::ColumnType &) override
    {
        return NativeRdb::E_OK;
    }

    int GetColumnIndex(const std::string &, int &) override
    {
        return NativeRdb::E_ERROR;
    }

    int GetColumnName(int, std::string &) override
    {
        return NativeRdb::E_OK;
    }

    int GetRowCount(int &) override
    {
        return NativeRdb::E_OK;
    }

    int GetRowIndex(int &) const override
    {
        return NativeRdb::E_OK;
    }

    int GoTo(int) override
    {
        return NativeRdb::E_OK;
    }

    int GoToRow(int) override
    {
        return NativeRdb::E_OK;
    }

    int GoToFirstRow() override
    {
        return NativeRdb::E_OK;
    }

    int GoToLastRow() override
    {
        return NativeRdb::E_OK;
    }

    int GoToNextRow() override
    {
        return NativeRdb::E_OK;
    }

    int GoToPreviousRow() override
    {
        return NativeRdb::E_OK;
    }

    int IsEnded(bool &result) override
    {
        result = true;
        return NativeRdb::E_OK;
    }

    int IsStarted(bool &result) const override
    {
        result = false;
        return NativeRdb::E_OK;
    }

    int IsAtFirstRow(bool &result) const override
    {
        result = false;
        return NativeRdb::E_OK;
    }

    int IsAtLastRow(bool &result) override
    {
        result = false;
        return NativeRdb::E_OK;
    }

    int GetBlob(int, std::vector<uint8_t> &) override
    {
        return NativeRdb::E_OK;
    }

    int GetString(int, std::string &) override
    {
        return NativeRdb::E_OK;
    }

    int GetInt(int, int &) override
    {
        return NativeRdb::E_OK;
    }

    int GetLong(int, int64_t &) override
    {
        return NativeRdb::E_OK;
    }

    int GetDouble(int, double &) override
    {
        return NativeRdb::E_OK;
    }

    int IsColumnNull(int, bool &isNull) override
    {
        isNull = true;
        return NativeRdb::E_OK;
    }

    bool IsClosed() const override
    {
        return false;
    }

    int GetAsset(int32_t, NativeRdb::ValueObject::Asset &) override
    {
        return NativeRdb::E_ERROR;
    }

    int GetAssets(int32_t, NativeRdb::ValueObject::Assets &) override
    {
        return NativeRdb::E_ERROR;
    }

    int Get(int32_t, NativeRdb::ValueObject &) override
    {
        return NativeRdb::E_ERROR;
    }

    int GetRow(NativeRdb::RowEntity &) override
    {
        return NativeRdb::E_ERROR;
    }

    int GetSize(int, size_t &) override
    {
        return NativeRdb::E_ERROR;
    }
};

/**
* @tc.name: OnClose_CloseFails_SlotRetainedUntilStubDestroyed
* @tc.desc: OnClose keeps the reserved slot when Close fails, and the slot is given back when the stub object is
*           destroyed.
* @tc.type: FUNC
* @tc.require:
* @tc.author: agent
*/
HWTEST_F(RdbResultSetStubTest, OnClose_CloseFails_SlotRetainedUntilStubDestroyed, TestSize.Level1)
{
    auto slot = RdbResultSetSlot::Reserve();
    ASSERT_TRUE(static_cast<bool>(slot));
    auto result = std::make_shared<CloseFailResultSet>();
    {
        std::shared_ptr<RdbResultSetStub> rdbResultSetStub =
            std::make_shared<RdbResultSetStub>(result, std::move(slot));
        MessageParcel request;
        request.WriteInterfaceToken(INTERFACE_TOKEN);
        MessageParcel reply;
        MessageOption option;
        EXPECT_EQ(rdbResultSetStub->OnRemoteRequest(RdbResultSetStub::Code::CMD_CLOSE, request, reply, option), 0);
        int32_t status = RDB_OK;
        EXPECT_TRUE(reply.ReadInt32(status));
        EXPECT_EQ(status, NativeRdb::E_ERROR);

        std::vector<RdbResultSetSlot> slots;
        for (int32_t i = 1; i < MAX_OPEN_RESULT_SETS; ++i) {
            auto held = RdbResultSetSlot::Reserve();
            ASSERT_TRUE(static_cast<bool>(held));
            slots.push_back(std::move(held));
        }
        EXPECT_FALSE(static_cast<bool>(RdbResultSetSlot::Reserve()));
        slots.clear();
    }
    EXPECT_TRUE(static_cast<bool>(RdbResultSetSlot::Reserve()));
}

namespace {
// Wait for the start flag and then close the stub; runs on the closer threads.
void CloseStubWhenStarted(std::shared_ptr<RdbResultSetStub> rdbResultSetStub, const std::atomic<bool> &go)
{
    while (!go.load(std::memory_order_acquire)) {
        std::this_thread::yield();
    }
    MessageParcel request;
    request.WriteInterfaceToken(INTERFACE_TOKEN);
    MessageParcel reply;
    MessageOption option;
    rdbResultSetStub->OnRemoteRequest(RdbResultSetStub::Code::CMD_CLOSE, request, reply, option);
}

// Repeatedly reserve and release one slot, counting successful reservations; runs on the hammering threads.
void HammerReserve(int32_t rounds, std::atomic<int32_t> &reserved)
{
    for (int32_t round = 0; round < rounds; ++round) {
        auto slot = RdbResultSetSlot::Reserve();
        if (static_cast<bool>(slot)) {
            reserved.fetch_add(1, std::memory_order_relaxed);
        }
    }
}
} // namespace

/**
* @tc.name: OnClose_ConcurrentCloseSameStub_SlotReleasedOnce
* @tc.desc: Closing the same stub concurrently from two threads releases exactly one slot, so at most one new
*           reservation succeeds while other slots are held.
* @tc.type: FUNC
* @tc.require:
* @tc.author: agent
*/
HWTEST_F(RdbResultSetStubTest, OnClose_ConcurrentCloseSameStub_SlotReleasedOnce, TestSize.Level1)
{
    std::shared_ptr<DistributedData::Cursor> dbResultSet;
    auto result = std::make_shared<RdbResultSetImpl>(dbResultSet);
    std::vector<RdbResultSetSlot> slots;
    for (int32_t i = 1; i < MAX_OPEN_RESULT_SETS; ++i) {
        auto held = RdbResultSetSlot::Reserve();
        ASSERT_TRUE(static_cast<bool>(held));
        slots.push_back(std::move(held));
    }

    constexpr int32_t rounds = 50;
    constexpr int32_t closerCount = 2;
    for (int32_t round = 0; round < rounds; ++round) {
        auto slot = RdbResultSetSlot::Reserve();
        ASSERT_TRUE(static_cast<bool>(slot));
        std::shared_ptr<RdbResultSetStub> rdbResultSetStub =
            std::make_shared<RdbResultSetStub>(result, std::move(slot));
        std::atomic<bool> go{ false };
        std::vector<std::thread> closers;
        for (int32_t i = 0; i < closerCount; ++i) {
            closers.emplace_back(CloseStubWhenStarted, rdbResultSetStub, std::cref(go));
        }
        go.store(true, std::memory_order_release);
        for (auto &closer : closers) {
            closer.join();
        }
        auto released = RdbResultSetSlot::Reserve();
        EXPECT_TRUE(static_cast<bool>(released));
        EXPECT_FALSE(static_cast<bool>(RdbResultSetSlot::Reserve()));
        released = {};
        rdbResultSetStub = nullptr;
    }
    slots.clear();
}

/**
* @tc.name: MoveAssignment_ReleasesOldAndTakesNew_SlotAccounted
* @tc.desc: Move assignment releases the slot held by the target, takes over the source slot, and a self
*           assignment keeps the slot untouched.
* @tc.type: FUNC
* @tc.require:
* @tc.author: agent
*/
HWTEST_F(RdbResultSetStubTest, MoveAssignment_ReleasesOldAndTakesNew_SlotAccounted, TestSize.Level1)
{
    auto held = RdbResultSetSlot::Reserve();
    ASSERT_TRUE(static_cast<bool>(held));
    auto taken = RdbResultSetSlot::Reserve();
    ASSERT_TRUE(static_cast<bool>(taken));

    held = std::move(taken);
    EXPECT_FALSE(static_cast<bool>(taken));
    EXPECT_TRUE(static_cast<bool>(held));

    std::vector<RdbResultSetSlot> slots;
    for (int32_t i = 1; i < MAX_OPEN_RESULT_SETS; ++i) {
        auto extra = RdbResultSetSlot::Reserve();
        ASSERT_TRUE(static_cast<bool>(extra));
        slots.push_back(std::move(extra));
    }
    EXPECT_FALSE(static_cast<bool>(RdbResultSetSlot::Reserve()));

    RdbResultSetSlot &alias = held;
    held = std::move(alias);
    EXPECT_TRUE(static_cast<bool>(held));
    EXPECT_FALSE(static_cast<bool>(RdbResultSetSlot::Reserve()));

    slots.clear();
    held = {};
    EXPECT_TRUE(static_cast<bool>(RdbResultSetSlot::Reserve()));
}

/**
* @tc.name: Reserve_ConcurrentUnderFullLimit_ExactlyRemainingSucceed
* @tc.desc: Concurrent Reserve never overshoots the global limit: with one slot fewer than the worker count
*           available, exactly that many workers obtain a slot and hold it until the observation is done.
* @tc.type: FUNC
* @tc.require:
* @tc.author: agent
*/
HWTEST_F(RdbResultSetStubTest, Reserve_ConcurrentUnderFullLimit_ExactlyRemainingSucceed, TestSize.Level1)
{
    constexpr int32_t threadCount = 8;
    constexpr int32_t heldBefore = MAX_OPEN_RESULT_SETS - (threadCount - 1);
    std::vector<RdbResultSetSlot> heldSlots;
    for (int32_t i = 0; i < heldBefore; ++i) {
        auto slot = RdbResultSetSlot::Reserve();
        ASSERT_TRUE(static_cast<bool>(slot));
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
            auto slot = RdbResultSetSlot::Reserve();
            if (static_cast<bool>(slot)) {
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
* @tc.name: ReserveAndSurrender_ConcurrentHammer_SlotsFullyAccounted
* @tc.desc: Concurrent reserve and release keeps every slot accounted, and all slots are available again after
*           the hammering threads finish.
* @tc.type: FUNC
* @tc.require:
* @tc.author: agent
*/
HWTEST_F(RdbResultSetStubTest, ReserveAndSurrender_ConcurrentHammer_SlotsFullyAccounted, TestSize.Level1)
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
    for (auto held = RdbResultSetSlot::Reserve(); static_cast<bool>(held); held = RdbResultSetSlot::Reserve()) {
        slots.push_back(std::move(held));
        ++acquired;
    }
    EXPECT_EQ(acquired, MAX_OPEN_RESULT_SETS);
    slots.clear();
}
} // namespace DistributedRDBTest
} // namespace OHOS::Test