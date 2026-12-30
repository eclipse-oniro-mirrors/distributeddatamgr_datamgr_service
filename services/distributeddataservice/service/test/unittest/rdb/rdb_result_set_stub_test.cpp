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
* @tc.name: OnClose_ReservedSlotReleased_AcquireSucceeds
* @tc.desc: OnClose releases the slot held by the result set so a new result set can be created, and destroying
*           the closed result set does not release the slot a second time.
* @tc.type: FUNC
* @tc.require:
* @tc.author: agent
*/
HWTEST_F(RdbResultSetStubTest, OnClose_ReservedSlotReleased_AcquireSucceeds, TestSize.Level1)
{
    std::shared_ptr<DistributedData::Cursor> dbResultSet;
    auto [code, slot] = RdbResultSetSlot::Create();
    ASSERT_EQ(code, RDB_OK);
    auto result = std::make_shared<RdbResultSetImpl>(dbResultSet, std::move(slot));
    std::shared_ptr<RdbResultSetStub> rdbResultSetStub = std::make_shared<RdbResultSetStub>(result);
    std::vector<RdbResultSetSlot> slots;
    for (int32_t i = 1; i < MAX_OPEN_RESULT_SETS; ++i) {
        auto [heldCode, held] = RdbResultSetSlot::Create();
        ASSERT_EQ(heldCode, RDB_OK);
        slots.push_back(std::move(held));
    }
    EXPECT_NE(RdbResultSetSlot::Create().first, RDB_OK);

    MessageParcel request;
    request.WriteInterfaceToken(INTERFACE_TOKEN);
    MessageParcel reply;
    MessageOption option;
    EXPECT_EQ(rdbResultSetStub->OnRemoteRequest(RdbResultSetStub::Code::CMD_CLOSE, request, reply, option), 0);
    int32_t status = -1;
    EXPECT_TRUE(reply.ReadInt32(status));
    EXPECT_EQ(status, 0);

    auto [freedCode, freed] = RdbResultSetSlot::Create();
    EXPECT_EQ(freedCode, RDB_OK);
    EXPECT_NE(RdbResultSetSlot::Create().first, RDB_OK);

    rdbResultSetStub = nullptr;
    result = nullptr;
    EXPECT_NE(RdbResultSetSlot::Create().first, RDB_OK);

    slots.clear();
    freed = {};
}

/**
* @tc.name: Destructor_ReservedSlotNotClosed_SlotReleased
* @tc.desc: Result set destruction releases exactly the reserved slot when the caller never sends Close: the
*           counter is full while the result set is alive and exactly one slot comes back after it is destroyed.
* @tc.type: FUNC
* @tc.require:
* @tc.author: agent
*/
HWTEST_F(RdbResultSetStubTest, Destructor_ReservedSlotNotClosed_SlotReleased, TestSize.Level1)
{
    std::shared_ptr<DistributedData::Cursor> dbResultSet;
    std::vector<RdbResultSetSlot> slots;
    for (int32_t i = 1; i < MAX_OPEN_RESULT_SETS; ++i) {
        auto [heldCode, held] = RdbResultSetSlot::Create();
        ASSERT_EQ(heldCode, RDB_OK);
        slots.push_back(std::move(held));
    }
    {
        auto [code, slot] = RdbResultSetSlot::Create();
        ASSERT_EQ(code, RDB_OK);
        auto result = std::make_shared<RdbResultSetImpl>(dbResultSet, std::move(slot));
        std::shared_ptr<RdbResultSetStub> rdbResultSetStub = std::make_shared<RdbResultSetStub>(result);
        EXPECT_NE(rdbResultSetStub, nullptr);
        EXPECT_NE(RdbResultSetSlot::Create().first, RDB_OK);
    }
    auto [freedCode, freed] = RdbResultSetSlot::Create();
    EXPECT_EQ(freedCode, RDB_OK);
    EXPECT_NE(RdbResultSetSlot::Create().first, RDB_OK);

    slots.clear();
    freed = {};
}

/**
* @tc.name: OnClose_UnreservedSlot_NotCounted
* @tc.desc: A result set created without a reserved slot never changes the open result set count.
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
        auto [heldCode, held] = RdbResultSetSlot::Create();
        ASSERT_EQ(heldCode, RDB_OK);
        slots.push_back(std::move(held));
    }

    MessageParcel request;
    request.WriteInterfaceToken(INTERFACE_TOKEN);
    MessageParcel reply;
    MessageOption option;
    EXPECT_EQ(rdbResultSetStub->OnRemoteRequest(RdbResultSetStub::Code::CMD_CLOSE, request, reply, option), 0);
    rdbResultSetStub = nullptr;
    result = nullptr;
    EXPECT_NE(RdbResultSetSlot::Create().first, RDB_OK);
    slots.clear();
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
    std::vector<RdbResultSetSlot> slots;
    for (int32_t i = 1; i < MAX_OPEN_RESULT_SETS; ++i) {
        auto [heldCode, held] = RdbResultSetSlot::Create();
        ASSERT_EQ(heldCode, RDB_OK);
        slots.push_back(std::move(held));
    }

    constexpr int32_t rounds = 50;
    constexpr int32_t closerCount = 2;
    for (int32_t round = 0; round < rounds; ++round) {
        auto [code, slot] = RdbResultSetSlot::Create();
        ASSERT_EQ(code, RDB_OK);
        auto result = std::make_shared<RdbResultSetImpl>(dbResultSet, std::move(slot));
        std::shared_ptr<RdbResultSetStub> rdbResultSetStub = std::make_shared<RdbResultSetStub>(result);
        std::atomic<bool> go{ false };
        std::vector<std::thread> closers;
        for (int32_t i = 0; i < closerCount; ++i) {
            closers.emplace_back(CloseStubWhenStarted, rdbResultSetStub, std::cref(go));
        }
        go.store(true, std::memory_order_release);
        for (auto &closer : closers) {
            closer.join();
        }
        auto [releasedCode, released] = RdbResultSetSlot::Create();
        EXPECT_EQ(releasedCode, RDB_OK);
        EXPECT_NE(RdbResultSetSlot::Create().first, RDB_OK);
        released = {};
        rdbResultSetStub = nullptr;
        result = nullptr;
    }
    slots.clear();
}

} // namespace DistributedRDBTest
} // namespace OHOS::Test