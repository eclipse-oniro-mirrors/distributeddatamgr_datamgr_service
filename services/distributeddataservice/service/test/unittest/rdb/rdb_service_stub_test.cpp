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
#define LOG_TAG "RdbServiceStubTest"

#include "rdb_service_stub.h"

#include <memory>
#include <string>
#include <vector>

#include "gtest/gtest.h"
#include "ipc_types.h"
#include "log_print.h"
#include "message_parcel.h"
#include "rdb_result_set_impl.h"
#include "rdb_result_set_slot.h"
#include "rdb_types_utils.h"
#include "store/cursor.h"

using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::DistributedRdb;
namespace OHOS::Test {
namespace RdbServiceStubTest {
class RdbServiceStubTest : public testing::Test {
public:
    static void SetUpTestCase(void){};
    static void TearDownTestCase(void){};
    void SetUp(){};
    void TearDown(){};
};

namespace {
const std::u16string SERVICE_INTERFACE_TOKEN = u"OHOS.DistributedRdb.IRdbService";

RdbSyncerParam MakeSyncerParam()
{
    RdbSyncerParam param;
    param.bundleName_ = "com.example.unittest";
    param.storeName_ = "remote_query_unittest";
    return param;
}

void WriteRemoteQueryRequest(MessageParcel &request)
{
    request.WriteInterfaceToken(SERVICE_INTERFACE_TOKEN);
    ITypesUtil::Marshal(request, MakeSyncerParam(), std::string("remote_device"), std::string("select * from test"),
        std::vector<std::string>{ "arg" });
}

uint32_t RemoteQueryCode()
{
    return static_cast<uint32_t>(RdbServiceCode::RDB_SERVICE_CMD_REMOTE_QUERY);
}

std::shared_ptr<NativeRdb::ResultSet> MakeEmptyResultSet()
{
    std::shared_ptr<DistributedData::Cursor> cursor;
    return std::make_shared<RdbResultSetImpl>(cursor);
}
} // namespace

class MockRdbServiceStub : public RdbServiceStub {
public:
    std::pair<int32_t, std::shared_ptr<ResultSet>> queryResult_{ RDB_ERROR, nullptr };
    int32_t remoteQueryCalls_ = 0;

    std::string ObtainDistributedTableName(const RdbSyncerParam &, const std::string &, const std::string &) override
    {
        return {};
    }

    int32_t SetDistributedTables(const RdbSyncerParam &, const std::vector<std::string> &,
        const std::vector<Reference> &, bool, int32_t) override
    {
        return RDB_OK;
    }

    std::pair<int32_t, int64_t> RetainDeviceData(
        const RdbSyncerParam &, const std::map<std::string, std::vector<std::string>> &) override
    {
        return {};
    }

    std::pair<int32_t, std::vector<std::string>> ObtainUuid(
        const RdbSyncerParam &, const std::vector<std::string> &) override
    {
        return {};
    }

    int32_t Sync(const RdbSyncerParam &, const Option &, const PredicatesMemo &, const AsyncDetail &) override
    {
        return RDB_OK;
    }

    int32_t StopCloudSync(const RdbSyncerParam &) override
    {
        return RDB_OK;
    }

    int32_t Subscribe(const RdbSyncerParam &, const SubscribeOption &, std::shared_ptr<RdbStoreObserver>) override
    {
        return RDB_OK;
    }

    int32_t UnSubscribe(const RdbSyncerParam &, const SubscribeOption &, std::shared_ptr<RdbStoreObserver>) override
    {
        return RDB_OK;
    }

    int32_t RegisterAutoSyncCallback(const RdbSyncerParam &, std::shared_ptr<DetailProgressObserver>) override
    {
        return RDB_OK;
    }

    int32_t UnregisterAutoSyncCallback(const RdbSyncerParam &, std::shared_ptr<DetailProgressObserver>) override
    {
        return RDB_OK;
    }

    std::pair<int32_t, std::shared_ptr<ResultSet>> RemoteQuery(
        const RdbSyncerParam &, const std::string &, const std::string &, const std::vector<std::string> &) override
    {
        ++remoteQueryCalls_;
        return queryResult_;
    }

    int32_t InitNotifier(const RdbSyncerParam &, const sptr<IRemoteObject> &) override
    {
        return RDB_OK;
    }

    int32_t BeforeOpen(RdbSyncerParam &) override
    {
        return RDB_OK;
    }

    std::pair<int32_t, std::vector<std::string>> GetSilentAccessStores(const RdbSyncerParam &) override
    {
        return {};
    }

    int32_t AfterOpen(const RdbSyncerParam &) override
    {
        return RDB_OK;
    }

    int32_t RegisterMatrix(const RdbSyncerParam &, MatrixFileInfo &) override
    {
        return RDB_OK;
    }

    int32_t Delete(const RdbSyncerParam &) override
    {
        return RDB_OK;
    }

    std::pair<int32_t, std::shared_ptr<ResultSet>> QuerySharingResource(
        const RdbSyncerParam &, const PredicatesMemo &, const std::vector<std::string> &) override
    {
        return queryResult_;
    }

    int32_t NotifyDataChange(const RdbSyncerParam &, const RdbChangedData &, const RdbNotifyConfig &) override
    {
        return RDB_OK;
    }

    int32_t SetSearchable(const RdbSyncerParam &, bool) override
    {
        return RDB_OK;
    }

    int32_t RequestFullDataDonation(const RdbSyncerParam &, bool) override
    {
        return RDB_OK;
    }

    int32_t Disable(const RdbSyncerParam &) override
    {
        return RDB_OK;
    }

    int32_t Enable(const RdbSyncerParam &) override
    {
        return RDB_OK;
    }

    int32_t GetPassword(const RdbSyncerParam &, std::vector<std::vector<uint8_t>> &) override
    {
        return RDB_OK;
    }

    std::pair<int32_t, uint32_t> LockCloudContainer(const RdbSyncerParam &) override
    {
        return {};
    }

    int32_t UnlockCloudContainer(const RdbSyncerParam &) override
    {
        return RDB_OK;
    }

    int32_t GetDebugInfo(const RdbSyncerParam &, std::map<std::string, RdbDebugInfo> &) override
    {
        return RDB_OK;
    }

    int32_t GetDfxInfo(const RdbSyncerParam &, RdbDfxInfo &) override
    {
        return RDB_OK;
    }

    int32_t VerifyPromiseInfo(const RdbSyncerParam &) override
    {
        return RDB_OK;
    }

    int32_t ReportStatistic(const RdbSyncerParam &, const RdbStatEvent &) override
    {
        return RDB_OK;
    }
};

/**
* @tc.name: OnRemoteDoRemoteQuery_UnmarshalFails_ReturnsInvalidDataErr
* @tc.desc: OnRemoteDoRemoteQuery replies IPC_STUB_INVALID_DATA_ERR when the request parcel cannot be unmarshalled.
* @tc.type: FUNC
* @tc.require:
* @tc.author: agent
*/
HWTEST_F(RdbServiceStubTest, OnRemoteDoRemoteQuery_UnmarshalFails_ReturnsInvalidDataErr, TestSize.Level1)
{
    MockRdbServiceStub stub;
    MessageParcel request;
    request.WriteInterfaceToken(SERVICE_INTERFACE_TOKEN);
    uint8_t data = 0xFF;
    request.WriteBuffer(&data, 1);
    request.RewindRead(0);
    MessageParcel reply;
    EXPECT_EQ(stub.OnRemoteRequest(RemoteQueryCode(), request, reply), IPC_STUB_INVALID_DATA_ERR);
}

/**
* @tc.name: OnRemoteDoRemoteQuery_OpenResultSetsExhausted_RepliesRdbError
* @tc.desc: OnRemoteDoRemoteQuery is rejected with RDB_ERROR and an empty result set object when all open result
*           set slots are held, and the query itself is never executed.
* @tc.type: FUNC
* @tc.require:
* @tc.author: agent
*/
HWTEST_F(RdbServiceStubTest, OnRemoteDoRemoteQuery_OpenResultSetsExhausted_RepliesRdbError, TestSize.Level1)
{
    MockRdbServiceStub stub;
    stub.queryResult_ = { RDB_OK, MakeEmptyResultSet() };
    MessageParcel request;
    WriteRemoteQueryRequest(request);

    std::vector<RdbResultSetSlot> slots;
    for (int32_t i = 0; i < RdbResultSetSlot::MAX_OPEN_RESULT_SETS; ++i) {
        auto slot = RdbResultSetSlot::Reserve();
        ASSERT_TRUE(static_cast<bool>(slot));
        slots.push_back(std::move(slot));
    }

    MessageParcel reply;
    EXPECT_EQ(stub.OnRemoteRequest(RemoteQueryCode(), request, reply), RDB_OK);
    EXPECT_EQ(stub.remoteQueryCalls_, 0);
    int32_t status = RDB_OK;
    sptr<IRemoteObject> object;
    EXPECT_TRUE(ITypesUtil::Unmarshal(reply, status, object));
    EXPECT_EQ(status, RDB_ERROR);
    EXPECT_NE(object.GetRefPtr(), nullptr);

    slots.clear();
    EXPECT_TRUE(static_cast<bool>(RdbResultSetSlot::Reserve()));
}

/**
* @tc.name: OnRemoteDoRemoteQuery_QueryReturnsNoResultSet_RepliesRdbError
* @tc.desc: OnRemoteDoRemoteQuery replies RDB_ERROR with an empty result set object and gives the reserved slot
*           back when the query returns no result set.
* @tc.type: FUNC
* @tc.require:
* @tc.author: agent
*/
HWTEST_F(RdbServiceStubTest, OnRemoteDoRemoteQuery_QueryReturnsNoResultSet_RepliesRdbError, TestSize.Level1)
{
    MockRdbServiceStub stub;
    stub.queryResult_ = { RDB_ERROR, nullptr };
    MessageParcel request;
    WriteRemoteQueryRequest(request);

    MessageParcel reply;
    EXPECT_EQ(stub.OnRemoteRequest(RemoteQueryCode(), request, reply), RDB_OK);
    EXPECT_EQ(stub.remoteQueryCalls_, 1);
    int32_t status = RDB_OK;
    sptr<IRemoteObject> object;
    EXPECT_TRUE(ITypesUtil::Unmarshal(reply, status, object));
    EXPECT_EQ(status, RDB_ERROR);
    EXPECT_NE(object.GetRefPtr(), nullptr);

    EXPECT_TRUE(static_cast<bool>(RdbResultSetSlot::Reserve()));
}

/**
* @tc.name: OnRemoteDoRemoteQuery_QuerySucceeds_SlotReleasedWithReply
* @tc.desc: OnRemoteDoRemoteQuery transfers the reserved slot to the replied result set object and the slot is
*           given back once the reply and the object are dropped.
* @tc.type: FUNC
* @tc.require:
* @tc.author: agent
*/
HWTEST_F(RdbServiceStubTest, OnRemoteDoRemoteQuery_QuerySucceeds_SlotReleasedWithReply, TestSize.Level1)
{
    MockRdbServiceStub stub;
    stub.queryResult_ = { RDB_OK, MakeEmptyResultSet() };
    MessageParcel request;
    WriteRemoteQueryRequest(request);

    {
        MessageParcel reply;
        EXPECT_EQ(stub.OnRemoteRequest(RemoteQueryCode(), request, reply), RDB_OK);
        EXPECT_EQ(stub.remoteQueryCalls_, 1);
        int32_t status = RDB_ERROR;
        sptr<IRemoteObject> object;
        EXPECT_TRUE(ITypesUtil::Unmarshal(reply, status, object));
        EXPECT_EQ(status, RDB_OK);
        EXPECT_NE(object.GetRefPtr(), nullptr);
    }

    std::vector<RdbResultSetSlot> slots;
    int32_t acquired = 0;
    while (true) {
        auto slot = RdbResultSetSlot::Reserve();
        if (!static_cast<bool>(slot)) {
            break;
        }
        slots.push_back(std::move(slot));
        ++acquired;
    }
    EXPECT_EQ(acquired, RdbResultSetSlot::MAX_OPEN_RESULT_SETS);
    slots.clear();
}
} // namespace RdbServiceStubTest
} // namespace OHOS::Test
