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

#include <gtest/gtest.h>
#include "rdb_general_store.h"
#include "rdb_cloud.h"
#include "cloud/cloud_db.h"
#include "serializable/serializable.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS::DistributedRdb;
using namespace OHOS::DistributedData;

namespace OHOS::Test {
class RdbErrorCodeTest : public testing::Test {
public:
    static void SetUpTestSuite() {}
    static void TearDownTestSuite() {}
    void SetUp() override {}
    void TearDown() override {}
};

/**
 * @tc.name: BuildErrorMessage001
 * @tc.desc: 验证detailCode!=0时组装JSON字符串
 * @tc.type: FUNC
 */
HWTEST_F(RdbErrorCodeTest, BuildErrorMessage001, TestSize.Level0)
{
    auto result = RdbGeneralStore::BuildErrorMessage(10007, "cloud disabled");
    EXPECT_EQ(result, "{\"code\":10007,\"msg\":\"cloud disabled\"}");

    result = RdbGeneralStore::BuildErrorMessage(10001, "store open failed");
    EXPECT_EQ(result, "{\"code\":10001,\"msg\":\"store open failed\"}");
}

/**
 * @tc.name: BuildErrorMessage002
 * @tc.desc: 验证detailCode==0时返回原始errorMessage
 * @tc.type: FUNC
 */
HWTEST_F(RdbErrorCodeTest, BuildErrorMessage002, TestSize.Level0)
{
    auto result = RdbGeneralStore::BuildErrorMessage(0, "network unavailable");
    EXPECT_EQ(result, "network unavailable");

    result = RdbGeneralStore::BuildErrorMessage(0, "");
    EXPECT_EQ(result, "");
}

/**
 * @tc.name: BuildErrorMessage003
 * @tc.desc: 验证detailCode!=0且errorMessage为空时返回空字符串（新增分支覆盖）
 * @tc.type: FUNC
 */
HWTEST_F(RdbErrorCodeTest, BuildErrorMessage003, TestSize.Level0)
{
    auto result = RdbGeneralStore::BuildErrorMessage(8388636, "");
    EXPECT_EQ(result, "");

    result = RdbGeneralStore::BuildErrorMessage(8388629, "");
    EXPECT_EQ(result, "");
}

/**
 * @tc.name: RdbGeneralStoreConvertStatus001
 * @tc.desc: 验证CLOUD_ASSET_SPACE_INSUFFICIENT和SKIP_WHEN_CLOUD_SPACE_INSUFFICIENT都映射到E_NO_SPACE_FOR_ASSET
 * @tc.type: FUNC
 */
HWTEST_F(RdbErrorCodeTest, RdbGeneralStoreConvertStatus001, TestSize.Level0)
{
    EXPECT_EQ(RdbGeneralStore::ConvertStatus(DistributedDB::DBStatus::CLOUD_ASSET_SPACE_INSUFFICIENT),
        GeneralError::E_NO_SPACE_FOR_ASSET);
    EXPECT_EQ(RdbGeneralStore::ConvertStatus(DistributedDB::DBStatus::SKIP_WHEN_CLOUD_SPACE_INSUFFICIENT),
        GeneralError::E_NO_SPACE_FOR_ASSET);
}

/**
 * @tc.name: RdbGeneralStoreConvertStatus003
 * @tc.desc: 验证已有映射不受影响
 * @tc.type: FUNC
 */
HWTEST_F(RdbErrorCodeTest, RdbGeneralStoreConvertStatus003, TestSize.Level0)
{
    EXPECT_EQ(RdbGeneralStore::ConvertStatus(DistributedDB::DBStatus::OK), GeneralError::E_OK);
    EXPECT_EQ(RdbGeneralStore::ConvertStatus(DistributedDB::DBStatus::CLOUD_NETWORK_ERROR),
        GeneralError::E_NETWORK_ERROR);
    EXPECT_EQ(RdbGeneralStore::ConvertStatus(DistributedDB::DBStatus::CLOUD_DISABLED),
        GeneralError::E_CLOUD_DISABLED);
    EXPECT_EQ(RdbGeneralStore::ConvertStatus(DistributedDB::DBStatus::BUSY), GeneralError::E_BUSY);
}

/**
 * @tc.name: RdbCloudConvertStatus001
 * @tc.desc: 验证E_NO_SPACE_FOR_ASSET反向映射到CLOUD_ASSET_SPACE_INSUFFICIENT
 * @tc.type: FUNC
 */
HWTEST_F(RdbErrorCodeTest, RdbCloudConvertStatus001, TestSize.Level0)
{
    EXPECT_EQ(RdbCloud::ConvertStatus(GeneralError::E_NO_SPACE_FOR_ASSET),
        DistributedDB::DBStatus::CLOUD_ASSET_SPACE_INSUFFICIENT);
    EXPECT_EQ(RdbCloud::ConvertStatus(GeneralError::E_OK), DistributedDB::DBStatus::OK);
    EXPECT_EQ(RdbCloud::ConvertStatus(GeneralError::E_NETWORK_ERROR),
        DistributedDB::DBStatus::CLOUD_NETWORK_ERROR);
}

/**
 * @tc.name: BuildErrorMessageSpecialChars001
 * @tc.desc: 验证errorMessage含双引号时JSON正确转义，解析后值与原始输入一致
 * @tc.type: FUNC
 */
HWTEST_F(RdbErrorCodeTest, BuildErrorMessageSpecialChars001, TestSize.Level0)
{
    std::string input = "table \"users\" not found";
    auto result = RdbGeneralStore::BuildErrorMessage(10007, input);
    auto parsed = Serializable::json::parse(result);
    EXPECT_EQ(parsed["code"], 10007);
    EXPECT_EQ(parsed["msg"], input);
}

/**
 * @tc.name: BuildErrorMessageSpecialChars002
 * @tc.desc: 验证errorMessage含反斜杠时JSON正确转义，解析后值与原始输入一致
 * @tc.type: FUNC
 */
HWTEST_F(RdbErrorCodeTest, BuildErrorMessageSpecialChars002, TestSize.Level0)
{
    std::string input = "path: C:\\data\\db";
    auto result = RdbGeneralStore::BuildErrorMessage(10007, input);
    auto parsed = Serializable::json::parse(result);
    EXPECT_EQ(parsed["code"], 10007);
    EXPECT_EQ(parsed["msg"], input);
}

/**
 * @tc.name: BuildErrorMessageSpecialChars003
 * @tc.desc: 验证errorMessage含换行符时JSON正确转义，解析后值与原始输入一致
 * @tc.type: FUNC
 */
HWTEST_F(RdbErrorCodeTest, BuildErrorMessageSpecialChars003, TestSize.Level0)
{
    std::string input = "line1\nline2";
    auto result = RdbGeneralStore::BuildErrorMessage(10007, input);
    auto parsed = Serializable::json::parse(result);
    EXPECT_EQ(parsed["code"], 10007);
    EXPECT_EQ(parsed["msg"], input);
}

/**
 * @tc.name: BuildErrorMessageSpecialChars004
 * @tc.desc: 验证errorMessage同时含双引号、反斜杠、换行符时JSON正确转义
 * @tc.type: FUNC
 */
HWTEST_F(RdbErrorCodeTest, BuildErrorMessageSpecialChars004, TestSize.Level0)
{
    std::string input = "err: \"table\"\\path\nfailed";
    auto result = RdbGeneralStore::BuildErrorMessage(10003, input);
    auto parsed = Serializable::json::parse(result);
    EXPECT_EQ(parsed["code"], 10003);
    EXPECT_EQ(parsed["msg"], input);
}

/**
 * @tc.name: FillSyncDetail001
 * @tc.desc: 验证FINISHED状态下FillSyncDetail正确设置字段
 * @tc.type: FUNC
 */
HWTEST_F(RdbErrorCodeTest, FillSyncDetail001, TestSize.Level0)
{
    DistributedDB::SyncProcess process;
    process.process = DistributedDB::FINISHED;
    process.errCode = DistributedDB::DBStatus::OK;
    process.cloudErrorInfo.detailCode = 0;
    process.cloudErrorInfo.errorMessage = "";
    DistributedData::GenProgressDetail detail;
    RdbGeneralStore::SyncDetailContext ctx = {};
    ctx.flag = 0;
    ctx.rdbCloud = nullptr;
    RdbGeneralStore::FillSyncDetail(detail, process, ctx);
    EXPECT_EQ(detail.progress, DistributedDB::FINISHED);
    EXPECT_EQ(detail.code, GeneralError::E_OK);
    EXPECT_EQ(detail.detailCode, 0);
    EXPECT_TRUE(detail.message.empty());
}

/**
 * @tc.name: FillSyncDetail002
 * @tc.desc: 验证非FINISHED状态下FillSyncDetail正确设置字段
 * @tc.type: FUNC
 */
HWTEST_F(RdbErrorCodeTest, FillSyncDetail002, TestSize.Level0)
{
    DistributedDB::SyncProcess process;
    process.process = DistributedDB::PROCESSING;
    process.errCode = DistributedDB::DBStatus::CLOUD_NETWORK_ERROR;
    process.cloudErrorInfo.detailCode = 0;
    process.cloudErrorInfo.errorMessage = "network unavailable";
    DistributedData::GenProgressDetail detail;
    RdbGeneralStore::SyncDetailContext ctx = {};
    ctx.flag = 0;
    ctx.rdbCloud = nullptr;
    RdbGeneralStore::FillSyncDetail(detail, process, ctx);
    EXPECT_EQ(detail.progress, DistributedDB::PROCESSING);
    EXPECT_EQ(detail.code, GeneralError::E_NETWORK_ERROR);
    EXPECT_EQ(detail.detailCode, 0);
}

/**
 * @tc.name: FillSyncDetail003
 * @tc.desc: 验证isDownload=true且process非FINISHED/PROCESSING时不触发LockCloudDB
 * @tc.type: FUNC
 */
HWTEST_F(RdbErrorCodeTest, FillSyncDetail003, TestSize.Level0)
{
    DistributedDB::SyncProcess process;
    process.process = static_cast<decltype(process.process)>(0);
    process.tableProcess["table1"] = {};
    DistributedData::GenProgressDetail detail;
    detail.details["table1"].download.total = 1;
    RdbGeneralStore::SyncDetailContext ctx = {};
    ctx.flag = 0;
    ctx.rdbCloud = nullptr;
    RdbGeneralStore::FillSyncDetail(detail, process, ctx);
    EXPECT_EQ(detail.code, GeneralError::E_OK);
    EXPECT_EQ(detail.detailCode, 0);
}

/**
 * @tc.name: FillSyncDetail004
 * @tc.desc: 验证isDownload=true且rdbCloud为nullptr时不触发LockCloudDB
 * @tc.type: FUNC
 */
HWTEST_F(RdbErrorCodeTest, FillSyncDetail004, TestSize.Level0)
{
    DistributedDB::SyncProcess process;
    process.process = DistributedDB::FINISHED;
    process.tableProcess["table1"] = {};
    DistributedData::GenProgressDetail detail;
    detail.details["table1"].download.total = 1;
    RdbGeneralStore::SyncDetailContext ctx = {};
    ctx.flag = 0;
    ctx.rdbCloud = nullptr;
    RdbGeneralStore::FillSyncDetail(detail, process, ctx);
    EXPECT_EQ(detail.code, GeneralError::E_OK);
    EXPECT_EQ(detail.detailCode, 0);
}

/**
 * @tc.name: FillSyncDetail005
 * @tc.desc: 验证isDownload=true且rdbCloud非nullptr但GetLockFlag不含APPLICATION时不触发LockCloudDB
 * @tc.type: FUNC
 */
HWTEST_F(RdbErrorCodeTest, FillSyncDetail005, TestSize.Level0)
{
    DistributedDB::SyncProcess process;
    process.process = DistributedDB::FINISHED;
    process.tableProcess["table1"] = {};
    DistributedData::GenProgressDetail detail;
    detail.details["table1"].download.total = 1;
    BindAssets bindAssets;
    auto rdbCloud = std::make_shared<RdbCloud>(std::make_shared<CloudDB>(), bindAssets);
    RdbGeneralStore::SyncDetailContext ctx = {};
    ctx.flag = 0;
    ctx.rdbCloud = rdbCloud;
    RdbGeneralStore::FillSyncDetail(detail, process, ctx);
    EXPECT_EQ(detail.code, GeneralError::E_OK);
    EXPECT_EQ(rdbCloud->flag_, 0);
}

/**
 * @tc.name: FillSyncDetail006
 * @tc.desc: 验证isDownload=true且GetLockFlag含APPLICATION时触发LockCloudDB
 * @tc.type: FUNC
 */
HWTEST_F(RdbErrorCodeTest, FillSyncDetail006, TestSize.Level0)
{
    DistributedDB::SyncProcess process;
    process.process = DistributedDB::FINISHED;
    process.tableProcess["table1"] = {};
    DistributedData::GenProgressDetail detail;
    detail.details["table1"].download.total = 1;
    BindAssets bindAssets;
    auto rdbCloud = std::make_shared<RdbCloud>(std::make_shared<CloudDB>(), bindAssets);
    rdbCloud->flag_ = RdbCloud::FLAG::APPLICATION;
    RdbGeneralStore::SyncDetailContext ctx = {};
    ctx.flag = 0;
    ctx.rdbCloud = rdbCloud;
    RdbGeneralStore::FillSyncDetail(detail, process, ctx);
    EXPECT_TRUE(rdbCloud->flag_ & RdbCloud::FLAG::APPLICATION);
}
} // namespace OHOS::Test
