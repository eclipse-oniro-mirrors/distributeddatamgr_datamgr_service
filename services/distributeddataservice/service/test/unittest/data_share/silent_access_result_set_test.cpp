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

#define LOG_TAG "SilentAccessResultSetTest"

#include "silent_access_result_set.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "datashare_errno.h"
#include "ipc_types.h"
#include "ishared_result_set_stub.h"
#include "message_parcel.h"
#include "result_set_bridge.h"

namespace OHOS::Test {
using namespace testing::ext;
using namespace OHOS::DataShare;

namespace {
constexpr int32_t TEST_ROW_COUNT = 3;
const std::vector<std::string> TEST_COLUMN_NAMES = { "id", "value" };

class FakeResultSetBridge : public ResultSetBridge {
public:
    int GetAllColumnNames(std::vector<std::string> &columnNames) override
    {
        columnNames = TEST_COLUMN_NAMES;
        return E_OK;
    }

    int GetRowCount(int32_t &count) override
    {
        count = TEST_ROW_COUNT;
        return E_OK;
    }

    int OnGo(int32_t startRowIndex, int32_t targetRowIndex, Writer &writer) override
    {
        startRowIndex_ = startRowIndex;
        targetRowIndex_ = targetRowIndex;
        return E_OK;
    }

    int32_t startRowIndex_ = -1;
    int32_t targetRowIndex_ = -1;
};
} // namespace

class SilentAccessResultSetTest : public testing::Test {
public:
    static void SetUpTestCase(void){};
    static void TearDownTestCase(void){};
    void SetUp(){};
    void TearDown(){};
};

/**
 * @tc.name: GetRowCount_WithBridge_ReturnsBridgeRowCount
 * @tc.desc: test GetRowCount returns the row count provided by the bridge after XCollie guard
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: agent
 */
HWTEST_F(SilentAccessResultSetTest, GetRowCount_WithBridge_ReturnsBridgeRowCount, TestSize.Level1)
{
    std::shared_ptr<ResultSetBridge> bridge = std::make_shared<FakeResultSetBridge>();
    SilentAccessResultSet resultSet(bridge);
    int count = -1;
    EXPECT_EQ(resultSet.GetRowCount(count), E_OK);
    EXPECT_EQ(count, TEST_ROW_COUNT);
}

/**
 * @tc.name: GetAllColumnNames_WithBridge_ReturnsBridgeColumnNames
 * @tc.desc: test GetAllColumnNames returns the columns provided by the bridge after XCollie guard
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: agent
 */
HWTEST_F(SilentAccessResultSetTest, GetAllColumnNames_WithBridge_ReturnsBridgeColumnNames, TestSize.Level1)
{
    std::shared_ptr<ResultSetBridge> bridge = std::make_shared<FakeResultSetBridge>();
    SilentAccessResultSet resultSet(bridge);
    std::vector<std::string> columnNames;
    EXPECT_EQ(resultSet.GetAllColumnNames(columnNames), E_OK);
    EXPECT_EQ(columnNames, TEST_COLUMN_NAMES);
}

/**
 * @tc.name: OnGo_WithBridge_ReturnsTrueAndCachedIndex
 * @tc.desc: test OnGo delegates to the bridge and reports the cached index after XCollie guard
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: agent
 */
HWTEST_F(SilentAccessResultSetTest, OnGo_WithBridge_ReturnsTrueAndCachedIndex, TestSize.Level1)
{
    auto fakeBridge = std::make_shared<FakeResultSetBridge>();
    std::shared_ptr<ResultSetBridge> bridge = fakeBridge;
    SilentAccessResultSet resultSet(bridge);
    int cachedIndex = -1;
    EXPECT_TRUE(resultSet.OnGo(1, 2, &cachedIndex));
    EXPECT_EQ(cachedIndex, E_OK);
    EXPECT_EQ(fakeBridge->startRowIndex_, 1);
    EXPECT_EQ(fakeBridge->targetRowIndex_, 2);
}

/**
 * @tc.name: Close_WithBridge_ReleasesBridge
 * @tc.desc: test Close releases the bridge so later reads fail after XCollie guard
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: agent
 */
HWTEST_F(SilentAccessResultSetTest, Close_WithBridge_ReleasesBridge, TestSize.Level1)
{
    std::shared_ptr<ResultSetBridge> bridge = std::make_shared<FakeResultSetBridge>();
    SilentAccessResultSet resultSet(bridge);
    EXPECT_EQ(resultSet.Close(), E_OK);
    int count = -1;
    EXPECT_NE(resultSet.GetRowCount(count), E_OK);
}

/**
 * @tc.name: CursorApis_OnServiceSideResultSet_KeepBaseBehavior
 * @tc.desc: cursor APIs are not overridden by SilentAccessResultSet; they must keep the
 *           DataShareAbsResultSet implementations so the object stays behaviorally
 *           equivalent to a plain DataShareResultSet
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: agent
 */
HWTEST_F(SilentAccessResultSetTest, CursorApis_OnServiceSideResultSet_KeepBaseBehavior, TestSize.Level1)
{
    std::shared_ptr<ResultSetBridge> bridge = std::make_shared<FakeResultSetBridge>();
    SilentAccessResultSet resultSet(bridge);
    int count = -1;
    std::string name;
    int index = -1;
    EXPECT_EQ(resultSet.GetColumnCount(count), E_OK);
    EXPECT_EQ(count, 2);
    EXPECT_EQ(resultSet.GetColumnName(0, name), E_OK);
    EXPECT_EQ(name, "id");
    EXPECT_EQ(resultSet.GetColumnIndex("value", index), E_OK);
    EXPECT_EQ(index, 1);
    EXPECT_FALSE(resultSet.IsClosed());

    int position = -1;
    bool flag = true;
    EXPECT_EQ(resultSet.GoToFirstRow(), E_OK);
    EXPECT_EQ(resultSet.GetRowIndex(position), E_OK);
    EXPECT_EQ(position, 0);
    EXPECT_EQ(resultSet.IsAtFirstRow(flag), E_OK);
    EXPECT_TRUE(flag);
    EXPECT_EQ(resultSet.IsStarted(flag), E_OK);
    EXPECT_TRUE(flag);
    EXPECT_EQ(resultSet.GoTo(1), E_OK);
    EXPECT_EQ(resultSet.GoToLastRow(), E_OK);
    EXPECT_EQ(resultSet.IsAtLastRow(flag), E_OK);
    EXPECT_TRUE(flag);
    EXPECT_EQ(resultSet.GoToPreviousRow(), E_OK);
    EXPECT_EQ(resultSet.GetRowIndex(position), E_OK);
    EXPECT_EQ(position, 1);
    EXPECT_EQ(resultSet.GoToNextRow(), E_OK);
    EXPECT_EQ(resultSet.IsEnded(flag), E_OK);
    EXPECT_FALSE(flag);

    EXPECT_EQ(resultSet.Close(), E_OK);
    EXPECT_TRUE(resultSet.IsClosed());
}

/**
 * @tc.name: OnRemoteRequest_ThroughStubDispatch_GuardsCodes0To3
 * @tc.desc: drive the real ISharedResultSetStub dispatch path so codes 0-3 reach the
 *           XCollie-guarded SilentAccessResultSet entries and replies stay intact
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: agent
 */
HWTEST_F(SilentAccessResultSetTest, OnRemoteRequest_ThroughStubDispatch_GuardsCodes0To3, TestSize.Level1)
{
    std::shared_ptr<ResultSetBridge> bridge = std::make_shared<FakeResultSetBridge>();
    std::shared_ptr<DataShareResultSet> resultSet = std::make_shared<SilentAccessResultSet>(bridge);
    ISharedResultSetStub stub(resultSet);
    MessageOption option;

    MessageParcel data;
    data.WriteInterfaceToken(ISharedResultSetStub::GetDescriptor());
    MessageParcel reply;
    EXPECT_EQ(
        stub.OnRemoteRequest(static_cast<uint32_t>(ResultCode::FUNC_GET_ROW_COUNT), data, reply, option), NO_ERROR);
    EXPECT_EQ(reply.ReadInt32(), E_OK);
    EXPECT_EQ(reply.ReadInt32(), TEST_ROW_COUNT);

    MessageParcel data1;
    data1.WriteInterfaceToken(ISharedResultSetStub::GetDescriptor());
    MessageParcel reply1;
    EXPECT_EQ(stub.OnRemoteRequest(static_cast<uint32_t>(ResultCode::FUNC_GET_ALL_COLUMN_NAMES), data1, reply1, option),
        NO_ERROR);
    EXPECT_EQ(reply1.ReadInt32(), E_OK);
    std::vector<std::string> names;
    reply1.ReadStringVector(&names);
    EXPECT_EQ(names, TEST_COLUMN_NAMES);

    MessageParcel data2;
    data2.WriteInterfaceToken(ISharedResultSetStub::GetDescriptor());
    data2.WriteInt32(1);
    data2.WriteInt32(2);
    MessageParcel reply2;
    EXPECT_EQ(stub.OnRemoteRequest(static_cast<uint32_t>(ResultCode::FUNC_ON_GO), data2, reply2, option), NO_ERROR);
    EXPECT_EQ(reply2.ReadInt32(), E_OK);

    MessageParcel data3;
    data3.WriteInterfaceToken(ISharedResultSetStub::GetDescriptor());
    MessageParcel reply3;
    EXPECT_EQ(stub.OnRemoteRequest(static_cast<uint32_t>(ResultCode::FUNC_CLOSE), data3, reply3, option), NO_ERROR);
    EXPECT_EQ(reply3.ReadInt32(), E_OK);
}

/**
 * @tc.name: GetRowCount_WithNullBridge_ReturnsError
 * @tc.desc: test the delegation failure path when the result set carries no bridge
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: agent
 */
HWTEST_F(SilentAccessResultSetTest, GetRowCount_WithNullBridge_ReturnsError, TestSize.Level1)
{
    std::shared_ptr<ResultSetBridge> emptyBridge;
    SilentAccessResultSet resultSet(emptyBridge);
    int count = -1;
    std::vector<std::string> columnNames;
    EXPECT_NE(resultSet.GetRowCount(count), E_OK);
    EXPECT_NE(resultSet.GetAllColumnNames(columnNames), E_OK);
    EXPECT_FALSE(resultSet.OnGo(0, 1));
}
} // namespace OHOS::Test
