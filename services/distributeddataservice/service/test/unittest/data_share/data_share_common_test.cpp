/*
* Copyright (c) 2025 Huawei Device Co., Ltd.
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
#define LOG_TAG "DataShareCommonTest"

#include <gtest/gtest.h>
#include <unistd.h>
#include "extension_connect_adaptor.h"
#include "data_share_profile_config.h"
#include "div_strategy.h"
#include "log_print.h"
#include "rdb_delegate.h"
#include "rdb_subscriber_manager.h"
#include "scheduler_manager.h"
#include "seq_strategy.h"
#include "strategy.h"

namespace OHOS::Test {
using namespace testing::ext;
using namespace OHOS::DataShare;
class DataShareCommonTest : public testing::Test {
public:
    static constexpr int64_t USER_TEST = 100;
    static void SetUpTestCase(void){};
    static void TearDownTestCase(void){};
    void SetUp(){};
    void TearDown(){};
};

/**
* @tc.name: DivStrategy001
* @tc.desc: test DivStrategy function when three parameters are all nullptr
* @tc.type: FUNC
* @tc.require:SQL
*/
HWTEST_F(DataShareCommonTest, DivStrategy001, TestSize.Level1)
{
    ZLOGI("DataShareCommonTest DivStrategy001 start");
    std::shared_ptr<Strategy> check = nullptr;
    std::shared_ptr<Strategy> trueAction = nullptr;
    std::shared_ptr<Strategy> falseAction = nullptr;
    DivStrategy divStrategy(check, trueAction, falseAction);
    auto context = std::make_shared<Context>();
    bool result = divStrategy.operator()(context);
    EXPECT_EQ(result, false);
    ZLOGI("DataShareCommonTest DivStrategy001 end");
}

/**
* @tc.name: DivStrategy002
* @tc.desc: test DivStrategy function when trueAction and falseAction are nullptr
* @tc.type: FUNC
* @tc.require:SQL
*/
HWTEST_F(DataShareCommonTest, DivStrategy002, TestSize.Level1)
{
    ZLOGI("DataShareCommonTest DivStrategy002 start");
    std::shared_ptr<Strategy> check = std::make_shared<Strategy>();
    std::shared_ptr<Strategy> trueAction = nullptr;
    std::shared_ptr<Strategy> falseAction = nullptr;
    DivStrategy divStrategy(check, trueAction, falseAction);
    auto context = std::make_shared<Context>();
    bool result = divStrategy.operator()(context);
    EXPECT_EQ(result, false);
    ZLOGI("DataShareCommonTest DivStrategy002 end");
}

/**
* @tc.name: DivStrategy003
* @tc.desc: test DivStrategy function when only falseAction is nullptr
* @tc.type: FUNC
* @tc.require:SQL
*/
HWTEST_F(DataShareCommonTest, DivStrategy003, TestSize.Level1)
{
    ZLOGI("DataShareCommonTest DivStrategy003 start");
    std::shared_ptr<Strategy> check = std::make_shared<Strategy>();
    std::shared_ptr<Strategy> trueAction = std::make_shared<Strategy>();
    std::shared_ptr<Strategy> falseAction = nullptr;
    DivStrategy divStrategy(check, trueAction, falseAction);
    auto context = std::make_shared<Context>();
    bool result = divStrategy.operator()(context);
    EXPECT_EQ(result, false);
    ZLOGI("DataShareCommonTest DivStrategy003 end");
}

/**
* @tc.name: SeqStrategyInit001
* @tc.desc: test SeqStrategyInit function when item is nullptr
* @tc.type: FUNC
* @tc.require:issueIBX9E1
* @tc.precon: None
* @tc.step:
    1.Creat a seqStrategy object and strategy2 = nullptr
    2.call Init function
* @tc.experct: Init failed and return false
*/
HWTEST_F(DataShareCommonTest, SeqStrategyInit001, TestSize.Level1)
{
    ZLOGI("SeqStrategyInit001 start");
    Strategy* strategy1 = new Strategy();
    Strategy* strategy2 = nullptr;
    SeqStrategy seqStrategy;
    bool result = seqStrategy.Init({strategy1, strategy2});
    EXPECT_FALSE(result);
    delete strategy1;
    ZLOGI("SeqStrategyInit001 end");
}

/**
* @tc.name: DoConnect001
* @tc.desc: test DoConnect function when callback_ is nullptr
* @tc.type: FUNC
* @tc.require:issueIBX9E1
* @tc.precon: None
* @tc.step:
    1.Creat a ExtensionConnectAdaptor object and callback = nullptr
    2.call DoConnect function
* @tc.experct: DoConnect failed and return false
*/
HWTEST_F(DataShareCommonTest, DoConnect001, TestSize.Level1)
{
    ZLOGI("DoConnect001 start");
    std::string uri = "testUri";
    std::string bundleName = "testBundle";
    AAFwk::WantParams wantParams;
    ExtensionConnectAdaptor extensionConnectAdaptor;
    bool result = extensionConnectAdaptor.DoConnect(uri, bundleName, wantParams);
    EXPECT_FALSE(result);
    ZLOGI("DoConnect001 end");
}

/**
* @tc.name: InsertEx001
* @tc.desc: test InsertEx function when store_ is nullptr
* @tc.type: FUNC
* @tc.require:issueIBX9E1
* @tc.precon: None
* @tc.step:
    1.Creat a rdbDelegate object and store_ = nullptr
    2.call InsertEx function
* @tc.experct: InsertEx failed and return E_DB_ERROR
*/
HWTEST_F(DataShareCommonTest, InsertEx001, TestSize.Level1)
{
    ZLOGI("InsertEx001 start");
    DistributedData::StoreMetaData metaData;
    metaData.user = "100";
    metaData.bundleName = "test";
    metaData.area = 1;
    int version = 0;
    bool registerFunction = false;
    std::string extUri = "uri";
    std::string backup = "backup";
    RdbDelegate rdbDelegate;
    rdbDelegate.Init(metaData, version, registerFunction, extUri, backup);
    rdbDelegate.store_ = nullptr;
    std::string tableName = "";
    DataShare::DataShareValuesBucket valuesBucket;
    std::string name0 = "";
    valuesBucket.Put("", name0);
    auto result = rdbDelegate.InsertEx(tableName, valuesBucket);
    EXPECT_EQ(result.first, E_DB_ERROR);
    ZLOGI("InsertEx001 end");
}

/**
* @tc.name: UpdateEx001
* @tc.desc: test UpdateEx function when store_ is nullptr
* @tc.type: FUNC
* @tc.require:issueIBX9E1
* @tc.precon: None
* @tc.step:
    1.Creat a RdbDelegate object and store_ = nullptr
    2.call UpdateEx function
* @tc.experct: UpdateEx failed and return E_DB_ERROR
*/
HWTEST_F(DataShareCommonTest, UpdateEx001, TestSize.Level1)
{
    ZLOGI("UpdateEx001 start");
    DistributedData::StoreMetaData metaData;
    metaData.user = "100";
    metaData.bundleName = "test";
    metaData.area = 1;
    int version = 0;
    bool registerFunction = false;
    std::string extUri = "uri";
    std::string backup = "backup";
    RdbDelegate rdbDelegate;
    rdbDelegate.Init(metaData, version, registerFunction, extUri, backup);
    rdbDelegate.store_ = nullptr;
    std::string tableName = "";
    DataShare::DataShareValuesBucket valuesBucket;
    std::string name0 = "";
    valuesBucket.Put("", name0);
    DataSharePredicates predicate;
    auto result = rdbDelegate.UpdateEx(tableName, predicate, valuesBucket);
    EXPECT_EQ(result.first, E_DB_ERROR);
    ZLOGI("UpdateEx001 end");
}

/**
* @tc.name: DeleteEx001
* @tc.desc: test DeleteEx function when store_ is nullptr
* @tc.type: FUNC
* @tc.require:issueIBX9E1
* @tc.precon: None
* @tc.step:
    1.Creat a RdbDelegate object and store_ = nullptr
    2.call DeleteEx function
* @tc.experct: DeleteEx failed and return E_DB_ERROR
*/
HWTEST_F(DataShareCommonTest, DeleteEx001, TestSize.Level1)
{
    ZLOGI("DeleteEx001 start");
    DistributedData::StoreMetaData metaData;
    metaData.user = "100";
    metaData.bundleName = "test";
    metaData.area = 1;
    int version = 0;
    bool registerFunction = false;
    std::string extUri = "uri";
    std::string backup = "backup";
    RdbDelegate rdbDelegate;
    rdbDelegate.Init(metaData, version, registerFunction, extUri, backup);
    rdbDelegate.store_ = nullptr;
    std::string tableName = "";
    DataSharePredicates predicate;
    auto result = rdbDelegate.DeleteEx(tableName, predicate);
    EXPECT_EQ(result.first, E_DB_ERROR);
    ZLOGI("DeleteEx001 end");
}

/**
* @tc.name: Query001
* @tc.desc: test Query function when store_ is nullptr
* @tc.type: FUNC
* @tc.require:issueIBX9E1
* @tc.precon: None
* @tc.step:
    1.Creat a RdbDelegate object and store_ = nullptr
    2.call Query function
* @tc.experct: Query failed and return errCode
*/
HWTEST_F(DataShareCommonTest, Query001, TestSize.Level1)
{
    ZLOGI("Query001 start");
    DistributedData::StoreMetaData metaData;
    metaData.user = "100";
    metaData.bundleName = "test";
    metaData.area = 1;
    int version = 0;
    bool registerFunction = false;
    std::string extUri = "uri";
    std::string backup = "backup";
    RdbDelegate rdbDelegate;
    rdbDelegate.Init(metaData, version, registerFunction, extUri, backup);
    rdbDelegate.store_ = nullptr;
    std::string tableName = "";
    DataSharePredicates predicate;
    std::vector<std::string> columns;
    int32_t callingPid = 1;
    uint32_t callingTokenId = 1;
    auto result = rdbDelegate.Query(tableName, predicate, columns, callingPid, callingTokenId);
    EXPECT_EQ(result.first, rdbDelegate.errCode_);
    ZLOGI("Query001 end");
}

/**
* @tc.name: Query002
* @tc.desc: test Query function when store_ is nullptr
* @tc.type: FUNC
* @tc.require:issueIBX9E1
* @tc.precon: None
* @tc.step:
    1.Creat a RdbDelegate object and store_ = nullptr
    2.call Query function
* @tc.experct: Query failed and return ""
*/
HWTEST_F(DataShareCommonTest, Query002, TestSize.Level1)
{
    ZLOGI("Query002 start");
    DistributedData::StoreMetaData metaData;
    metaData.user = "100";
    metaData.bundleName = "test";
    metaData.area = 1;
    int version = 0;
    bool registerFunction = false;
    std::string extUri = "uri";
    std::string backup = "backup";
    RdbDelegate rdbDelegate;
    rdbDelegate.Init(metaData, version, registerFunction, extUri, backup);
    rdbDelegate.store_ = nullptr;
    std::string sql = "testsql";
    std::vector<std::string> selectionArgs;
    auto result = rdbDelegate.Query(sql, selectionArgs);
    EXPECT_EQ(result, "");
    ZLOGI("Query002 end");
}

/**
* @tc.name: QuerySql001
* @tc.desc: test QuerySql function when store_ is nullptr
* @tc.type: FUNC
* @tc.require:issueIBX9E1
* @tc.precon: None
* @tc.step:
    1.Creat a RdbDelegate object and store_ = nullptr
    2.call QuerySql function
* @tc.experct: QuerySql failed and return nullptr
*/
HWTEST_F(DataShareCommonTest, QuerySql001, TestSize.Level1)
{
    ZLOGI("QuerySql001 start");
    DistributedData::StoreMetaData metaData;
    metaData.user = "100";
    metaData.bundleName = "test";
    metaData.area = 1;
    int version = 0;
    bool registerFunction = false;
    std::string extUri = "uri";
    std::string backup = "backup";
    RdbDelegate rdbDelegate;
    rdbDelegate.Init(metaData, version, registerFunction, extUri, backup);
    rdbDelegate.store_ = nullptr;
    std::string sql = "testsql";
    auto result = rdbDelegate.QuerySql(sql);
    EXPECT_EQ(result, nullptr);
    ZLOGI("QuerySql001 end");
}

/**
* @tc.name: UpdateSql001
* @tc.desc: test UpdateSql function when store_ is nullptr
* @tc.type: FUNC
* @tc.require:issueIBX9E1
* @tc.precon: None
* @tc.step:
    1.Creat a RdbDelegate object and store_ = nullptr
    2.call UpdateSql function
* @tc.experct: UpdateSql failed and return E_ERROR
*/
HWTEST_F(DataShareCommonTest, UpdateSql001, TestSize.Level1)
{
    ZLOGI("UpdateSql001 start");
    DistributedData::StoreMetaData metaData;
    metaData.user = "100";
    metaData.bundleName = "test";
    metaData.area = 1;
    int version = 0;
    bool registerFunction = false;
    std::string extUri = "uri";
    std::string backup = "backup";
    RdbDelegate rdbDelegate;
    rdbDelegate.Init(metaData, version, registerFunction, extUri, backup);
    rdbDelegate.store_ = nullptr;
    std::string sql = "testsql";
    auto result = rdbDelegate.UpdateSql(sql);
    EXPECT_EQ(result.first, OHOS::DataShare::E_ERROR);
    ZLOGI("UpdateSql001 end");
}

/**
* @tc.name: EraseTimerTaskId001
* @tc.desc: test EraseTimerTaskId function when not find key
* @tc.type: FUNC
* @tc.require:issueIBX9E1
* @tc.precon: None
* @tc.step:
    1.Creat a SchedulerManager object and timerCache_ is null
    2.call EraseTimerTaskId function
* @tc.experct: not find key, EraseTimerTaskId failed and return -1
*/
HWTEST_F(DataShareCommonTest, EraseTimerTaskId001, TestSize.Level1)
{
    ZLOGI("EraseTimerTaskId001 start");
    Key key("uri1", 1, "name1");
    auto& manager = SchedulerManager::GetInstance();
    int64_t result = manager.EraseTimerTaskId(key);
    EXPECT_EQ(result, -1);
    ZLOGI("EraseTimerTaskId001 end");
}

/**
* @tc.name: EraseTimerTaskId002
* @tc.desc: test EraseTimerTaskId function when find key
* @tc.type: FUNC
* @tc.require:issueIBX9E1
* @tc.precon: None
* @tc.step:
    1.Creat a SchedulerManager object and timerCache_[key] = timeid
    2.call EraseTimerTaskId function
* @tc.experct: find key, EraseTimerTaskId success and return timeid
*/
HWTEST_F(DataShareCommonTest, EraseTimerTaskId002, TestSize.Level1)
{
    ZLOGI("EraseTimerTaskId002 start");
    Key key("uri1", 1, "name1");
    auto& manager = SchedulerManager::GetInstance();
    int64_t timeid = 1;
    manager.timerCache_[key] = timeid;
    int64_t result = manager.EraseTimerTaskId(key);
    EXPECT_EQ(result, timeid);
    ZLOGI("EraseTimerTaskId002 end");
}

/**
* @tc.name: GetSchedulerStatus001
* @tc.desc: test GetSchedulerStatus function when not find key
* @tc.type: FUNC
* @tc.require:issueIBX9E1
* @tc.precon: None
* @tc.step:
    1.Creat a SchedulerManager object and schedulerStatusCache_ is null
    2.call GetSchedulerStatus function
* @tc.experct: not find key, GetSchedulerStatus failed and return false
*/
HWTEST_F(DataShareCommonTest, GetSchedulerStatus001, TestSize.Level1)
{
    ZLOGI("GetSchedulerStatus001 start");
    Key key("uri1", 1, "name1");
    auto& manager = SchedulerManager::GetInstance();
    bool result = manager.GetSchedulerStatus(key);
    EXPECT_FALSE(result);
    ZLOGI("GetSchedulerStatus001 end");
}

/**
* @tc.name: GetSchedulerStatus002
* @tc.desc: test GetSchedulerStatus function when find key
* @tc.type: FUNC
* @tc.require:issueIBX9E1
* @tc.precon: None
* @tc.step:
    1.Creat a SchedulerManager object and schedulerStatusCache_[key] = true;
    2.call GetSchedulerStatus function
* @tc.experct: find key, GetSchedulerStatus success and return true
*/
HWTEST_F(DataShareCommonTest, GetSchedulerStatus002, TestSize.Level1)
{
    ZLOGI("GetSchedulerStatus002 start");
    Key key("uri1", 1, "name1");
    auto& manager = SchedulerManager::GetInstance();
    manager.schedulerStatusCache_[key] = true;
    bool result = manager.GetSchedulerStatus(key);
    EXPECT_TRUE(result);
    ZLOGI("GetSchedulerStatus002 end");
}

/**
* @tc.name: RemoveTimer001
* @tc.desc: test RemoveTimer function when executor_ is nullptr
* @tc.type: FUNC
* @tc.require:issueIBX9E1
* @tc.precon: None
* @tc.step:
    1.Creat a SchedulerManager object what timerCache_[key] = 1 and executor_ is nullptr
    2.call RemoveTimer function to remove timer
* @tc.experct: RemoveTimer failed and timerCache_ is not null
*/
HWTEST_F(DataShareCommonTest, RemoveTimer001, TestSize.Level1)
{
    ZLOGI("RemoveTimer001 start");
    Key key("uri1", 1, "name1");
    auto& manager = SchedulerManager::GetInstance();
    manager.executor_ = nullptr;
    manager.timerCache_[key] = 1;
    manager.RemoveTimer(key);
    EXPECT_NE(manager.timerCache_.find(key), manager.timerCache_.end());
    ZLOGI("RemoveTimer001 end");
}

/**
* @tc.name: RemoveTimer002
* @tc.desc: test RemoveTimer function when executor_ is not nullptr
* @tc.type: FUNC
* @tc.require:issueIBX9E1
* @tc.precon: None
* @tc.step:
    1.Creat a SchedulerManager object and timerCache_[key] = 1 and executor_ is not nullptr
    2.call RemoveTimer function to remove timer
* @tc.experct: RemoveTimer success and timerCache_ is null
*/
HWTEST_F(DataShareCommonTest, RemoveTimer002, TestSize.Level1)
{
    ZLOGI("RemoveTimer002 start");
    Key key("uri1", 1, "name1");
    auto& manager = SchedulerManager::GetInstance();
    manager.executor_ = std::make_shared<ExecutorPool>(5, 3);
    manager.timerCache_[key] = 1;
    manager.RemoveTimer(key);
    EXPECT_EQ(manager.timerCache_.find(key), manager.timerCache_.end());
    ZLOGI("RemoveTimer002 end");
}

/**
* @tc.name: ClearTimer001
* @tc.desc: test ClearTimer function when executor_ is nullptr
* @tc.type: FUNC
* @tc.require:issueIBX9E1
* @tc.precon: None
* @tc.step:
    1.Creat a SchedulerManager object what timerCache_[key] = 1 and executor_ is nullptr
    2.call ClearTimer function to clear timer
* @tc.experct: ClearTimer failed and timerCache_ is not empty
*/
HWTEST_F(DataShareCommonTest, ClearTimer001, TestSize.Level1)
{
    ZLOGI("ClearTimer001 start");
    Key key("uri1", 1, "name1");
    auto& manager = SchedulerManager::GetInstance();
    manager.executor_ = nullptr;
    manager.timerCache_[key] = 1;
    manager.ClearTimer();
    EXPECT_FALSE(manager.timerCache_.empty());
    ZLOGI("ClearTimer001 end");
}

/**
* @tc.name: ClearTimer002
* @tc.desc: test ClearTimer function when executor_ is  not nullptr and find key
* @tc.type: FUNC
* @tc.require:issueIBX9E1
* @tc.precon: None
* @tc.step:
    1.Creat a SchedulerManager object and timerCache_[key] = 1 and executor_ is not nullptr
    2.call ClearTimer function to clear timer
* @tc.experct: ClearTimer success and timerCache_ is empty
*/
HWTEST_F(DataShareCommonTest, ClearTimer002, TestSize.Level1)
{
    ZLOGI("ClearTimer002 start");
    Key key("uri1", 1, "name1");
    auto& manager = SchedulerManager::GetInstance();
    manager.executor_ = std::make_shared<ExecutorPool>(5, 3);
    manager.timerCache_[key] = 1;
    manager.ClearTimer();
    EXPECT_TRUE(manager.timerCache_.empty());
    ZLOGI("ClearTimer002 end");
}

/**
* @tc.name: ClearTimer003
* @tc.desc: test ClearTimer function when executor_ is  not nullptr and not find key
* @tc.type: FUNC
* @tc.require:issueIBX9E1
* @tc.precon: None
* @tc.step:
    1.Creat a SchedulerManager object and timerCache_ is null
    2.call ClearTimer function
* @tc.experct: ClearTimer failed and timerCache_ is empty
*/
HWTEST_F(DataShareCommonTest, ClearTimer003, TestSize.Level1)
{
    ZLOGI("ClearTimer003 start");
    Key key("uri1", 1, "name1");
    auto& manager = SchedulerManager::GetInstance();
    manager.executor_ = std::make_shared<ExecutorPool>(5, 3);
    manager.ClearTimer();
    EXPECT_TRUE(manager.timerCache_.empty());
    ZLOGI("ClearTimer003 end");
}

/**
 * @tc.name: RdbDelegateGetConfigReplicaPath
 * @tc.desc: preserve the custom replica path when DataShare builds RDB config
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataShareCommonTest, RdbDelegateGetConfigReplicaPath, TestSize.Level1)
{
    RdbDelegate delegate;
    DistributedData::StoreMetaData meta;
    meta.dataDir = "/data/service/el1/public/database/datashare/config";
    meta.replicaPath = "/data/service/el1/public/database/datashare/replica";

    auto [result, config] = delegate.GetConfig(meta, false);
    EXPECT_EQ(result, OHOS::DataShare::E_OK);
    EXPECT_EQ(config.GetPath(), meta.dataDir);
    EXPECT_EQ(config.GetReplicaPath(), meta.replicaPath);
}

/**
 * @tc.name: RdbDelegateGetConfigSingleModeSkipsBinlogFileSize
 * @tc.desc: SetBinlogFileSize is not applied when haMode is SINGLE
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataShareCommonTest, RdbDelegateGetConfigSingleModeSkipsBinlogFileSize, TestSize.Level1)
{
    RdbDelegate delegate;
    DistributedData::StoreMetaData meta;
    meta.dataDir = "/data/service/el1/public/database/datashare/config";
    meta.haMode = NativeRdb::HAMode::SINGLE;
    meta.binlogFileSize = 64 * 1024;

    auto [result, config] = delegate.GetConfig(meta, false);
    EXPECT_EQ(result, OHOS::DataShare::E_OK);
    EXPECT_EQ(config.GetBinlogFileSize(), NativeRdb::RdbStoreConfig::BINLOG_FILE_SIZE_DEFAULT);
}

/**
 * @tc.name: RdbDelegateGetConfigDualWriteModeSetsBinlogFileSize
 * @tc.desc: SetBinlogFileSize is applied when haMode is MAIN_REPLICA
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataShareCommonTest, RdbDelegateGetConfigDualWriteModeSetsBinlogFileSize, TestSize.Level1)
{
    RdbDelegate delegate;
    DistributedData::StoreMetaData meta;
    meta.dataDir = "/data/service/el1/public/database/datashare/config";
    meta.haMode = NativeRdb::HAMode::MAIN_REPLICA;
    meta.binlogFileSize = 64 * 1024;

    auto [result, config] = delegate.GetConfig(meta, false);
    EXPECT_EQ(result, OHOS::DataShare::E_OK);
    EXPECT_EQ(config.GetBinlogFileSize(), meta.binlogFileSize);
}

/**
 * @tc.name: RdbDelegateGetConfigDualWriteModeUnsetBinlogSizeUsesDefault
 * @tc.desc: Default binlog size is used when binlogFileSize is 0 in dual-write mode
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataShareCommonTest, RdbDelegateGetConfigDualWriteModeUnsetBinlogSizeUsesDefault, TestSize.Level1)
{
    RdbDelegate delegate;
    DistributedData::StoreMetaData meta;
    meta.dataDir = "/data/service/el1/public/database/datashare/config";
    meta.haMode = NativeRdb::HAMode::MAIN_REPLICA;
    meta.binlogFileSize = 0;

    auto [result, config] = delegate.GetConfig(meta, false);
    EXPECT_EQ(result, OHOS::DataShare::E_OK);
    EXPECT_EQ(config.GetBinlogFileSize(), NativeRdb::RdbStoreConfig::BINLOG_FILE_SIZE_DEFAULT);
}

/**
 * @tc.name: RdbDelegateInitSameReplicaPathSkipsReopen
 * @tc.desc: Init keeps the current handle when the replica path is unchanged
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataShareCommonTest, RdbDelegateInitSameReplicaPathSkipsReopen, TestSize.Level1)
{
    RdbDelegate delegate;
    delegate.isInited_ = true;
    delegate.replicaPath_ = "/data/replica/a";
    delegate.tokenId_ = 7;
    DistributedData::StoreMetaData meta;
    meta.tokenId = 1;
    meta.replicaPath = "/data/replica/a";

    EXPECT_TRUE(delegate.Init(meta, 0, false, "", ""));
    EXPECT_EQ(delegate.tokenId_, 7);
}

/**
 * @tc.name: RdbDelegateInitReplicaPathChangeReopens
 * @tc.desc: Init releases the old handle and resets the state when the replica path changes
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataShareCommonTest, RdbDelegateInitReplicaPathChangeReopens, TestSize.Level1)
{
    RdbDelegate delegate;
    delegate.isInited_ = true;
    delegate.replicaPath_ = "/data/replica/a";
    delegate.tokenId_ = 7;
    DistributedData::StoreMetaData meta;
    meta.tokenId = 1;
    meta.replicaPath = "/data/replica/b";

    // The reopen path runs first (state reset), then Init fails on the invalid empty dataDir.
    EXPECT_FALSE(delegate.Init(meta, 0, false, "", ""));
    EXPECT_FALSE(delegate.isInited_);
    EXPECT_EQ(delegate.replicaPath_, "/data/replica/a");
}

/**
 * @tc.name: RdbDelegateInitBinlogFileSizeChangeReopens
 * @tc.desc: Init releases the old handle when binlogFileSize changes even if replicaPath is unchanged
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataShareCommonTest, RdbDelegateInitBinlogFileSizeChangeReopens, TestSize.Level1)
{
    RdbDelegate delegate;
    delegate.isInited_ = true;
    delegate.replicaPath_ = "/data/replica/a";
    delegate.binlogFileSize_ = 64 * 1024;
    delegate.tokenId_ = 7;
    DistributedData::StoreMetaData meta;
    meta.tokenId = 1;
    meta.replicaPath = "/data/replica/a";
    meta.binlogFileSize = 1024 * 1024;

    EXPECT_FALSE(delegate.Init(meta, 0, false, "", ""));
    EXPECT_FALSE(delegate.isInited_);
}

/**
 * @tc.name: DBDelegateCreateFailedInitErasesCache
 * @tc.desc: a failed Create clears the cached entry so the next call rebuilds the delegate
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataShareCommonTest, DBDelegateCreateFailedInitErasesCache, TestSize.Level1)
{
    DistributedData::StoreMetaData base;
    base.user = "0";
    base.tokenId = 1;
    base.storeId = "replica_cache_guard_test";

    auto cachedStore = std::make_shared<RdbDelegate>();
    DBDelegate::stores_.Compute(base.tokenId,
        [&base, &cachedStore](auto &, std::map<std::string, std::shared_ptr<DBDelegate::Entity>> &stores) {
            stores[base.storeId] = std::make_shared<DBDelegate::Entity>(cachedStore, base);
            return true;
        });

    // Hits the cached entry, fails Init on the empty dataDir, and must clear the entry.
    EXPECT_EQ(DBDelegate::Create(base, "", "", 0), nullptr);

    bool emptied = false;
    DBDelegate::stores_.Compute(base.tokenId,
        [&base, &emptied](auto &, std::map<std::string, std::shared_ptr<DBDelegate::Entity>> &stores) {
            emptied = stores.find(base.storeId) == stores.end();
            return true;
        });
    EXPECT_TRUE(emptied);
}

/**
 * @tc.name: DBDelegateTest001
 * @tc.desc: do nothing when delegate already inited
 * @tc.type: FUNC
 */
HWTEST_F(DataShareCommonTest, DBDelegateTest001, TestSize.Level0) {
    RdbDelegate delegate;
    DistributedData::StoreMetaData meta;
    meta.tokenId = 1;

    delegate.isInited_ = true;
    delegate.Init({}, 0, false, "extUri", "backup");

    EXPECT_TRUE(delegate.isInited_);
    EXPECT_EQ(delegate.tokenId_, 0);
    EXPECT_EQ(delegate.extUri_, "");
    EXPECT_EQ(delegate.backup_, "");
}

/**
 * @tc.name  : DBDelegateTest002
 * @tc.number: init members in delegate init
 * @tc.type: FUNC
 */
HWTEST_F(DataShareCommonTest, DBDelegateTest002, TestSize.Level0) {
    RdbDelegate delegate;
    DistributedData::StoreMetaData meta;
    meta.tokenId = 1;

    delegate.isInited_ = false;
    delegate.Init(meta, 0, false, "extUri", "backup");

    EXPECT_FALSE(delegate.isInited_);
    EXPECT_EQ(delegate.tokenId_, meta.tokenId);
    EXPECT_EQ(delegate.extUri_, "extUri");
    EXPECT_EQ(delegate.backup_, "backup");
}

/**
 * @tc.name: RdbDelegateInitSameDataDirSkipsReopen
 * @tc.desc: Init keeps the current handle when dataDir_ matches (all fields same)
 * @tc.type: FUNC
 * @tc.step:
 *   1. Set isInited_=true, dataDir_="/data/test/db", replicaPath_="/replica/a", binlogFileSize_=4096
 *   2. Call Init with meta having same dataDir, replicaPath, binlogFileSize
 *   3. Expect Init returns true (short-circuit), tokenId_ unchanged
 * @tc.author: agent
 */
HWTEST_F(DataShareCommonTest, RdbDelegateInitSameDataDirSkipsReopen, TestSize.Level1)
{
    RdbDelegate delegate;
    delegate.isInited_ = true;
    delegate.dataDir_ = "/data/test/el1/db";
    delegate.replicaPath_ = "/data/replica/a";
    delegate.binlogFileSize_ = 4096;
    delegate.tokenId_ = 7;
    DistributedData::StoreMetaData meta;
    meta.tokenId = 1;
    meta.dataDir = "/data/test/el1/db";
    meta.replicaPath = "/data/replica/a";
    meta.binlogFileSize = 4096;

    EXPECT_TRUE(delegate.Init(meta, 0, false, "", ""));
    EXPECT_EQ(delegate.tokenId_, 7);
    EXPECT_EQ(delegate.dataDir_, "/data/test/el1/db");
}

/**
 * @tc.name: RdbDelegateInitDataDirChangeReopens
 * @tc.desc: Init releases the old handle when dataDir_ differs even if replicaPath and binlogFileSize are unchanged
 * @tc.type: FUNC
 * @tc.step:
 *   1. Set isInited_=true, dataDir_="/data/test/account1/db", replicaPath_="/replica/a", binlogFileSize_=4096
 *   2. Call Init with meta.dataDir="" (differs), same replicaPath and binlogFileSize
 *   3. Expect Init returns false (reset triggered, reopen fails on empty dataDir), isInited_=false
 * @tc.author: agent
 */
HWTEST_F(DataShareCommonTest, RdbDelegateInitDataDirChangeReopens, TestSize.Level1)
{
    RdbDelegate delegate;
    delegate.isInited_ = true;
    delegate.dataDir_ = "/data/test/account1/db";
    delegate.replicaPath_ = "/data/replica/a";
    delegate.binlogFileSize_ = 4096;
    delegate.tokenId_ = 7;
    DistributedData::StoreMetaData meta;
    meta.tokenId = 1;
    meta.dataDir = ""; // differs from dataDir_ → short-circuit fails
    meta.replicaPath = "/data/replica/a"; // same
    meta.binlogFileSize = 4096; // same

    // dataDir differs → reset → Init fails on empty dataDir
    EXPECT_FALSE(delegate.Init(meta, 0, false, "", ""));
    EXPECT_FALSE(delegate.isInited_);
}

/**
 * @tc.name: DBDelegateDeleteErasesAccountVariants
 * @tc.desc: Delete erases storeId and all storeId/accountId prefix variants, preserves non-matching entries
 * @tc.type: FUNC
 * @tc.step:
 *   1. Insert storeId, storeId/1, storeId/2, and other_store into stores_ under a test tokenId
 *   2. Call DBDelegate::Delete with matching storeId
 *   3. Verify storeId, storeId/1, storeId/2 erased; other_store preserved; Delete returns true
 * @tc.author: agent
 */
HWTEST_F(DataShareCommonTest, DBDelegateDeleteErasesAccountVariants, TestSize.Level1)
{
    constexpr uint32_t testTokenId = 99990;
    DistributedData::StoreMetaData meta;
    meta.tokenId = testTokenId;
    meta.storeId = "test_store";
    meta.isEncrypt = false;

    auto cachedStore = std::make_shared<RdbDelegate>();
    DBDelegate::stores_.Compute(testTokenId,
        [&meta, &cachedStore](auto &, std::map<std::string, std::shared_ptr<DBDelegate::Entity>> &stores) {
            stores[meta.storeId] = std::make_shared<DBDelegate::Entity>(cachedStore, meta);
            stores[meta.storeId + "/1"] = std::make_shared<DBDelegate::Entity>(cachedStore, meta);
            stores[meta.storeId + "/2"] = std::make_shared<DBDelegate::Entity>(cachedStore, meta);
            stores["other_store"] = std::make_shared<DBDelegate::Entity>(cachedStore, meta);
            return true;
        });

    EXPECT_TRUE(DBDelegate::Delete(meta));

    bool storeIdErased = false;
    bool variant1Erased = false;
    bool variant2Erased = false;
    bool otherPreserved = false;
    DBDelegate::stores_.Compute(testTokenId,
        [&meta, &storeIdErased, &variant1Erased, &variant2Erased, &otherPreserved](
            auto &, std::map<std::string, std::shared_ptr<DBDelegate::Entity>> &stores) {
            storeIdErased = stores.find(meta.storeId) == stores.end();
            variant1Erased = stores.find(meta.storeId + "/1") == stores.end();
            variant2Erased = stores.find(meta.storeId + "/2") == stores.end();
            otherPreserved = stores.find("other_store") != stores.end();
            return true;
        });
    EXPECT_TRUE(storeIdErased);
    EXPECT_TRUE(variant1Erased);
    EXPECT_TRUE(variant2Erased);
    EXPECT_TRUE(otherPreserved);

    DBDelegate::stores_.Erase(testTokenId);
}

/**
 * @tc.name: DBDelegateDeleteAllErasedReturnsFalse
 * @tc.desc: Delete returns false when all entries under a tokenId are erased (stores empty)
 * @tc.type: FUNC
 * @tc.step:
 *   1. Insert only storeId and storeId/5 (both match prefix)
 *   2. Call DBDelegate::Delete → all erased → stores empty → returns false
 *   3. Verify tokenId entry removed from outer map
 * @tc.author: agent
 */
HWTEST_F(DataShareCommonTest, DBDelegateDeleteAllErasedReturnsFalse, TestSize.Level1)
{
    constexpr uint32_t testTokenId = 99991;
    DistributedData::StoreMetaData meta;
    meta.tokenId = testTokenId;
    meta.storeId = "solo_store";
    meta.isEncrypt = false;

    auto cachedStore = std::make_shared<RdbDelegate>();
    DBDelegate::stores_.Compute(testTokenId,
        [&meta, &cachedStore](auto &, std::map<std::string, std::shared_ptr<DBDelegate::Entity>> &stores) {
            stores[meta.storeId] = std::make_shared<DBDelegate::Entity>(cachedStore, meta);
            stores[meta.storeId + "/5"] = std::make_shared<DBDelegate::Entity>(cachedStore, meta);
            return true;
        });

    EXPECT_FALSE(DBDelegate::Delete(meta));

    EXPECT_FALSE(DBDelegate::stores_.Find(testTokenId).first);
}

/**
 * @tc.name: DBDelegateDeleteTokenIdNotFound
 * @tc.desc: Delete returns false when tokenId is not in the cache (ComputeIfPresent not called)
 * @tc.type: FUNC
 * @tc.step:
 *   1. Call DBDelegate::Delete with a tokenId not present in stores_
 *   2. Expect returns false (ComputeIfPresent returns false)
 * @tc.author: agent
 */
HWTEST_F(DataShareCommonTest, DBDelegateDeleteTokenIdNotFound, TestSize.Level1)
{
    constexpr uint32_t ghostTokenId = 99992;
    DistributedData::StoreMetaData meta;
    meta.tokenId = ghostTokenId;
    meta.storeId = "ghost_store";
    meta.isEncrypt = false;

    EXPECT_FALSE(DBDelegate::Delete(meta));
}

/**
 * @tc.name: DBDelegateDeleteEncryptStore
 * @tc.desc: Delete operates on storesEncrypt_ when metaData.isEncrypt is true
 * @tc.type: FUNC
 * @tc.step:
 *   1. Insert storeId and storeId/3 into storesEncrypt_ under a test tokenId
 *   2. Call DBDelegate::Delete with isEncrypt=true
 *   3. Verify all erased, returns false (stores empty)
 * @tc.author: agent
 */
HWTEST_F(DataShareCommonTest, DBDelegateDeleteEncryptStore, TestSize.Level1)
{
    constexpr uint32_t testTokenId = 99993;
    DistributedData::StoreMetaData meta;
    meta.tokenId = testTokenId;
    meta.storeId = "encrypt_store";
    meta.isEncrypt = true;

    auto cachedStore = std::make_shared<RdbDelegate>();
    DBDelegate::storesEncrypt_.Compute(testTokenId,
        [&meta, &cachedStore](auto &, std::map<std::string, std::shared_ptr<DBDelegate::Entity>> &stores) {
            stores[meta.storeId] = std::make_shared<DBDelegate::Entity>(cachedStore, meta);
            stores[meta.storeId + "/3"] = std::make_shared<DBDelegate::Entity>(cachedStore, meta);
            return true;
        });

    EXPECT_FALSE(DBDelegate::Delete(meta));

    EXPECT_FALSE(DBDelegate::storesEncrypt_.Find(testTokenId).first);
}

/**
 * @tc.name: DBDelegateDeleteNoVariantsLoopSkipped
 * @tc.desc: Delete with only bare storeId (no account variants) → loop body never executes → returns false
 * @tc.type: FUNC
 * @tc.step:
 *   1. Insert only storeId (no storeId/N variants) into stores_
 *   2. Call DBDelegate::Delete → bare erase empties stores → loop skipped → returns false
 * @tc.author: agent
 */
HWTEST_F(DataShareCommonTest, DBDelegateDeleteNoVariantsLoopSkipped, TestSize.Level1)
{
    constexpr uint32_t testTokenId = 99994;
    DistributedData::StoreMetaData meta;
    meta.tokenId = testTokenId;
    meta.storeId = "bare_only_store";
    meta.isEncrypt = false;

    auto cachedStore = std::make_shared<RdbDelegate>();
    DBDelegate::stores_.Compute(testTokenId,
        [&meta, &cachedStore](auto &, std::map<std::string, std::shared_ptr<DBDelegate::Entity>> &stores) {
            stores[meta.storeId] = std::make_shared<DBDelegate::Entity>(cachedStore, meta);
            return true;
        });

    EXPECT_FALSE(DBDelegate::Delete(meta));

    EXPECT_FALSE(DBDelegate::stores_.Find(testTokenId).first);
}
} // namespace OHOS::Test