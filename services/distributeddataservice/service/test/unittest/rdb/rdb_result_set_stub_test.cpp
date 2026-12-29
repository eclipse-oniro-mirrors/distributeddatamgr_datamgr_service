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
    for (int32_t i = 0; i < RdbResultSetSlot::MAX_OPEN_RESULT_SETS; ++i) {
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
* @tc.desc: OnClose releases the reserved slot so a new result set can be created, without double release on
*           destroy.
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
    std::shared_ptr<RdbResultSetStub> rdbResultSetStub = std::make_shared<RdbResultSetStub>(result,
        std::move(slot));
    std::vector<RdbResultSetSlot> slots;
    for (int32_t i = 1; i < RdbResultSetSlot::MAX_OPEN_RESULT_SETS; ++i) {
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

    {
        auto freed = RdbResultSetSlot::Reserve();
        EXPECT_TRUE(static_cast<bool>(freed));
    }
    slots.clear();
    rdbResultSetStub = nullptr;
    std::vector<RdbResultSetSlot> refill;
    int32_t acquired = 0;
    while (true) {
        auto held = RdbResultSetSlot::Reserve();
        if (!static_cast<bool>(held)) {
            break;
        }
        refill.push_back(std::move(held));
        ++acquired;
    }
    EXPECT_EQ(acquired, RdbResultSetSlot::MAX_OPEN_RESULT_SETS);
    refill.clear();
}

/**
* @tc.name: Destructor_ReservedSlotNotClosed_SlotReleased
* @tc.desc: Stub destruction releases the reserved slot when the caller never sends Close.
* @tc.type: FUNC
* @tc.require:
* @tc.author: agent
*/
HWTEST_F(RdbResultSetStubTest, Destructor_ReservedSlotNotClosed_SlotReleased, TestSize.Level1)
{
    std::shared_ptr<DistributedData::Cursor> dbResultSet;
    auto result = std::make_shared<RdbResultSetImpl>(dbResultSet);
    {
        auto slot = RdbResultSetSlot::Reserve();
        ASSERT_TRUE(static_cast<bool>(slot));
        std::shared_ptr<RdbResultSetStub> rdbResultSetStub = std::make_shared<RdbResultSetStub>(result,
            std::move(slot));
        EXPECT_NE(rdbResultSetStub, nullptr);
    }
    {
        auto freed = RdbResultSetSlot::Reserve();
        EXPECT_TRUE(static_cast<bool>(freed));
    }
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
    for (int32_t i = 0; i < RdbResultSetSlot::MAX_OPEN_RESULT_SETS; ++i) {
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
} // namespace DistributedRDBTest
} // namespace OHOS::Test