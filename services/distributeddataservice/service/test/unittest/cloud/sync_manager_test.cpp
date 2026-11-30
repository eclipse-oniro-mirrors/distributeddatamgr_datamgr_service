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

#include <cstdint>
#include <memory>
#include <vector>
#define LOG_TAG "CloudSyncManagerTest"
#include "cloud/thermal_state.h"
#include "sync_manager.h"

#include <gtest/gtest.h>
#include <gmock/gmock.h>

#include "account/account_delegate.h"
#include "account_delegate_mock.h"
#include "cloud/cloud_info.h"
#include "cloud/schema_meta.h"
#include "log_print.h"
#include "metadata/meta_data_manager.h"
#include "metadata/store_meta_data.h"
#include "meta_data_manager_mock.h"
#include "network_delegate_mock.h"
#include "cloud/cloud_db_sync_config.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS::CloudData;
using namespace OHOS::DistributedData;

class MockThermalStateMonitor : public ThermalStateMonitor {
public:
    MOCK_METHOD(int32_t, Subscribe, (const std::string &, Observer), (override));
    MOCK_METHOD(int32_t, Unsubscribe, (const std::string &), (override));
    MOCK_METHOD(Snapshot, GetSnapshot, (), (const, override));
};

namespace OHOS::Test {
class CloudSyncManagerTest : public testing::Test {
public:
    static AccountDelegateMock *acctMock_;
    static std::shared_ptr<MetaDataManagerMock> metaMock_;
    static NetworkDelegateMock *networkMock_;
    std::shared_ptr<SyncManager> syncMgr_;

    static void SetUpTestSuite()
    {
        acctMock_ = new AccountDelegateMock();
        AccountDelegate::RegisterAccountInstance(acctMock_);
        metaMock_ = std::make_shared<MetaDataManagerMock>();
        BMetaDataManager::metaDataManager = metaMock_;
        ON_CALL(*metaMock_, LoadMeta(_, _, _)).WillByDefault(Return(false));
        networkMock_ = new NetworkDelegateMock();
        NetworkDelegate::RegisterNetworkInstance(networkMock_);
    }

    static void TearDownTestSuite()
    {
        BMetaDataManager::metaDataManager = nullptr;
        metaMock_.reset();
        AccountDelegate::instance_ = nullptr; // -fno-access-control
        delete acctMock_;
        acctMock_ = nullptr;
        NetworkDelegate::instance_ = nullptr;
        delete networkMock_;
        networkMock_ = nullptr;
    }

    void SetUp() override
    {
        syncMgr_ = std::make_shared<SyncManager>();
        ASSERT_NE(syncMgr_, nullptr);
        syncMgr_->thermalLevel_->store(0);
        syncMgr_->thermalStopped_.store(false);
        syncMgr_->kvApps_.clear(); // -fno-access-control: controlled state
        ON_CALL(*acctMock_, QueryUsers(_))
            .WillByDefault([](std::vector<int> &users) {
                users.clear();
                return false;
            });
        networkMock_->isNetworkAvailable_ = true;
        ON_CALL(*acctMock_, IsVerified(_)).WillByDefault(Return(true));
    }

    void TearDown() override
    {
        syncMgr_.reset();
        Mock::VerifyAndClearExpectations(acctMock_);
        Mock::VerifyAndClearExpectations(metaMock_.get());
    }

    void MarkKvApp(const std::string &bundle)
    {
        syncMgr_->kvApps_.insert(bundle); // -fno-access-control
    }

    void SetUsers(std::vector<int> users)
    {
        EXPECT_CALL(*acctMock_, QueryUsers(_))
            .WillRepeatedly([users](std::vector<int> &out) {
                out = users;
                return true;
            });
    }
};

AccountDelegateMock *CloudSyncManagerTest::acctMock_ = nullptr;
std::shared_ptr<MetaDataManagerMock> CloudSyncManagerTest::metaMock_ = nullptr;
NetworkDelegateMock *CloudSyncManagerTest::networkMock_ = nullptr;

namespace {
constexpr const char *BUNDLE_KV = "com.test.kvapp";
constexpr const char *BUNDLE_NON_KV = "com.test.notkvapp";
} // namespace

/*
 * T1: user != 0 -> early return false, user unchanged.
 * @tc.name: InitDefaultUser_001_NonZeroUserReturnsFalse
 * @tc.desc: non-zero user early returns false without touching users
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(CloudSyncManagerTest, InitDefaultUser_001_NonZeroUserReturnsFalse, TestSize.Level1)
{
    int32_t user = 100;
    bool ret = syncMgr_->InitDefaultUser(user, BUNDLE_NON_KV);
    EXPECT_FALSE(ret);
    EXPECT_EQ(user, 100);
}

/*
 * T2: non-kv app, users non-empty -> fallback to users[0].
 * @tc.name: InitDefaultUser_002_NonKvAppFallsBackToFirstUser
 * @tc.desc: non-kv app falls back to users[0] directly without scanning
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(CloudSyncManagerTest, InitDefaultUser_002_NonKvAppFallsBackToFirstUser, TestSize.Level1)
{
    SetUsers({ 100 });
    int32_t user = 0;
    bool ret = syncMgr_->InitDefaultUser(user, BUNDLE_NON_KV);
    EXPECT_TRUE(ret);
    EXPECT_EQ(user, 100); // fallback to users[0]
}

/*
 * T3: non-kv app, users[0]==0 -> fallback to users[0] (does not skip zero).
 * @tc.name: InitDefaultUser_003_NonKvAppZeroFirstFallsBackToZero
 * @tc.desc: non-kv app falls back to users[0] even when it is zero
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(CloudSyncManagerTest, InitDefaultUser_003_NonKvAppZeroFirstFallsBackToZero, TestSize.Level1)
{
    SetUsers({ 0, 100 });
    int32_t user = 0;
    bool ret = syncMgr_->InitDefaultUser(user, BUNDLE_NON_KV);
    EXPECT_TRUE(ret);
    EXPECT_EQ(user, 0); // fallback to users[0] (zero, not skipped)
}

/*
 * T4: non-kv app, users empty -> skip fallback, user stays 0.
 * @tc.name: InitDefaultUser_004_NonKvAppEmptyUsersKeepsZero
 * @tc.desc: non-kv app with empty users keeps user 0
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(CloudSyncManagerTest, InitDefaultUser_004_NonKvAppEmptyUsersKeepsZero, TestSize.Level2)
{
    SetUsers({});
    int32_t user = 0;
    bool ret = syncMgr_->InitDefaultUser(user, BUNDLE_NON_KV);
    EXPECT_TRUE(ret);
    EXPECT_EQ(user, 0);
}

/*
 * T5: kv app, users has 0 then 100, CloudInfo load fails -> skip 0, fail 100, fallback to users[0] (0).
 * @tc.name: InitDefaultUser_005_KvAppSkipsZeroNoCloudInfoFallsBack
 * @tc.desc: kv app skips user 0, fails CloudInfo for 100, falls back to users[0]
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(CloudSyncManagerTest, InitDefaultUser_005_KvAppSkipsZeroNoCloudInfoFallsBack, TestSize.Level2)
{
    MarkKvApp(BUNDLE_KV);
    SetUsers({ 0, 100 });
    // LoadMeta not pre-populated -> CloudInfo fails.
    int32_t user = 0;
    bool ret = syncMgr_->InitDefaultUser(user, BUNDLE_KV);
    EXPECT_TRUE(ret);
    EXPECT_EQ(user, 0); // fallback to users[0] (zero)
}

/*
 * T6: kv app, CloudInfo load fails -> continue -> fallback to users[0].
 * @tc.name: InitDefaultUser_006_KvAppNoCloudInfoFallsBack
 * @tc.desc: kv app with no CloudInfo meta falls back to users[0]
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(CloudSyncManagerTest, InitDefaultUser_006_KvAppNoCloudInfoFallsBack, TestSize.Level2)
{
    MarkKvApp(BUNDLE_KV);
    SetUsers({ 100 });
    // LoadMeta not pre-populated -> CloudInfo fails.
    int32_t user = 0;
    bool ret = syncMgr_->InitDefaultUser(user, BUNDLE_KV);
    EXPECT_TRUE(ret);
    EXPECT_EQ(user, 100); // fallback to users[0]
}

/*
 * T7: kv app, CloudInfo ok but Schema fails -> continue -> fallback to users[0].
 * @tc.name: InitDefaultUser_007_KvAppNoSchemaFallsBack
 * @tc.desc: kv app with CloudInfo but no Schema meta falls back to users[0]
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(CloudSyncManagerTest, InitDefaultUser_007_KvAppNoSchemaFallsBack, TestSize.Level2)
{
    MarkKvApp(BUNDLE_KV);
    SetUsers({ 100 });
    CloudInfo cloudInfo;
    cloudInfo.user = 100;
    EXPECT_CALL(*metaMock_, LoadMeta(cloudInfo.GetKey(), _, _)).WillRepeatedly(Return(true));
    auto schemaKey = CloudInfo::GetSchemaKey(100, BUNDLE_KV);
    EXPECT_CALL(*metaMock_, LoadMeta(schemaKey, _, _)).WillRepeatedly(Return(false));
    int32_t user = 0;
    bool ret = syncMgr_->InitDefaultUser(user, BUNDLE_KV);
    EXPECT_TRUE(ret);
    EXPECT_EQ(user, 100); // fallback to users[0]
}

/*
 * T8: kv app, both CloudInfo and Schema ok -> select candidate, return true.
 * @tc.name: InitDefaultUser_008_KvAppCloudInfoAndSchemaSelects
 * @tc.desc: kv app with both CloudInfo and Schema meta selects candidate
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(CloudSyncManagerTest, InitDefaultUser_008_KvAppCloudInfoAndSchemaSelects, TestSize.Level1)
{
    MarkKvApp(BUNDLE_KV);
    SetUsers({ 100 });
    CloudInfo cloudInfo;
    cloudInfo.user = 100;
    EXPECT_CALL(*metaMock_, LoadMeta(cloudInfo.GetKey(), _, _)).WillRepeatedly(Return(true));
    auto schemaKey = CloudInfo::GetSchemaKey(100, BUNDLE_KV);
    EXPECT_CALL(*metaMock_, LoadMeta(schemaKey, _, _)).WillRepeatedly(Return(true));
    int32_t user = 0;
    bool ret = syncMgr_->InitDefaultUser(user, BUNDLE_KV);
    EXPECT_TRUE(ret);
    EXPECT_EQ(user, 100); // selected (not fallback)
}

/*
 * T9: kv app, users empty -> skip fallback, user stays 0.
 * @tc.name: InitDefaultUser_009_KvAppEmptyUsersKeepsZero
 * @tc.desc: kv app with empty users keeps user 0
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(CloudSyncManagerTest, InitDefaultUser_009_KvAppEmptyUsersKeepsZero, TestSize.Level2)
{
    MarkKvApp(BUNDLE_KV);
    SetUsers({});
    int32_t user = 0;
    bool ret = syncMgr_->InitDefaultUser(user, BUNDLE_KV);
    EXPECT_TRUE(ret);
    EXPECT_EQ(user, 0);
}

/*
 * 温控相关 shared_ptr 成员初始化验证。
 * @tc.name: ThermalMembers_Initialized001
 * @tc.desc: 验证 thermalLevel_/thermalHandler_/thermalMutex_ 均为非空 shared_ptr
 * @tc.type: FUNC
 */
HWTEST_F(CloudSyncManagerTest, ThermalMembers_Initialized001, TestSize.Level1)
{
    EXPECT_NE(syncMgr_->thermalLevel_, nullptr);
    EXPECT_NE(syncMgr_->thermalHandler_, nullptr);
    EXPECT_NE(syncMgr_->thermalMutex_, nullptr);
    EXPECT_EQ(syncMgr_->thermalLevel_->load(), 0); // 初始值为 0
    EXPECT_FALSE(syncMgr_->thermalStopped_.load());
}

/*
 * thermalLevel_ shared_ptr 原子操作验证。
 * @tc.name: ThermalLevel_AtomicOps001
 * @tc.desc: 验证 thermalLevel_ 的 store/load/exchange 操作正常
 * @tc.type: FUNC
 */
HWTEST_F(CloudSyncManagerTest, ThermalLevel_AtomicOps001, TestSize.Level1)
{
    syncMgr_->thermalLevel_->store(5);
    EXPECT_EQ(syncMgr_->thermalLevel_->load(), 5);
    EXPECT_EQ(syncMgr_->thermalLevel_->exchange(3), 5);
    EXPECT_EQ(syncMgr_->thermalLevel_->load(), 3);
}

/*
 * OnThermalLevelChanged: level >= STOP 且未停止 → 停止同步。
 * @tc.name: OnThermalLevelChanged_StopWhenHigh001
 * @tc.desc: 温控达到停止档位且当前未停止时，应设置 thermalStopped_ 为 true
 * @tc.type: FUNC
 */
HWTEST_F(CloudSyncManagerTest, OnThermalLevelChanged_StopWhenHigh001, TestSize.Level1)
{
    SetUsers({});
    syncMgr_->thermalStopped_.store(false);
    syncMgr_->thermalLevel_->store(0);
    ThermalStateMonitor::Snapshot snapshot;
    snapshot.level = SyncManager::THERMAL_LEVEL_STOP; // 5
    syncMgr_->OnThermalLevelChanged(snapshot);
    EXPECT_TRUE(syncMgr_->thermalStopped_.load());
    EXPECT_EQ(syncMgr_->thermalLevel_->load(), 5);
}

/*
 * OnThermalLevelChanged: level >= STOP 且已停止 → 无操作。
 * @tc.name: OnThermalLevelChanged_NoOpWhenAlreadyStopped002
 * @tc.desc: 温控达到停止档位但已经处于停止状态时，不重复执行停止流程
 * @tc.type: FUNC
 */
HWTEST_F(CloudSyncManagerTest, OnThermalLevelChanged_NoOpWhenAlreadyStopped002, TestSize.Level1)
{
    syncMgr_->thermalStopped_.store(true);
    syncMgr_->thermalLevel_->store(5);
    ThermalStateMonitor::Snapshot snapshot;
    snapshot.level = 6; // 仍 >= STOP
    syncMgr_->OnThermalLevelChanged(snapshot);
    EXPECT_TRUE(syncMgr_->thermalStopped_.load()); // 仍停止
    EXPECT_EQ(syncMgr_->thermalLevel_->load(), 6); // level 已更新
}

/*
 * OnThermalLevelChanged: level <= RESUME 且已停止 → 恢复同步。
 * @tc.name: OnThermalLevelChanged_ResumeWhenLow003
 * @tc.desc: 温控降至恢复档位且当前已停止时，应设置 thermalStopped_ 为 false
 * @tc.type: FUNC
 */
HWTEST_F(CloudSyncManagerTest, OnThermalLevelChanged_ResumeWhenLow003, TestSize.Level1)
{
    syncMgr_->thermalStopped_.store(true);
    syncMgr_->thermalLevel_->store(5);
    ThermalStateMonitor::Snapshot snapshot;
    snapshot.level = SyncManager::THERMAL_LEVEL_RESUME; // 3
    syncMgr_->OnThermalLevelChanged(snapshot);
    EXPECT_FALSE(syncMgr_->thermalStopped_.load());
    EXPECT_EQ(syncMgr_->thermalLevel_->load(), 3);
}

/*
 * OnThermalLevelChanged: level <= RESUME 且未停止 → 无操作。
 * @tc.name: OnThermalLevelChanged_NoOpWhenNotStopped004
 * @tc.desc: 温控降至恢复档位但当前未停止时，不执行恢复流程
 * @tc.type: FUNC
 */
HWTEST_F(CloudSyncManagerTest, OnThermalLevelChanged_NoOpWhenNotStopped004, TestSize.Level1)
{
    syncMgr_->thermalStopped_.store(false);
    syncMgr_->thermalLevel_->store(3);
    ThermalStateMonitor::Snapshot snapshot;
    snapshot.level = 2; // <= RESUME
    syncMgr_->OnThermalLevelChanged(snapshot);
    EXPECT_FALSE(syncMgr_->thermalStopped_.load()); // 仍未停止
    EXPECT_EQ(syncMgr_->thermalLevel_->load(), 2);
}

/*
 * OnThermalLevelChanged: 中间值（RESUME < level < STOP）→ 无操作。
 * @tc.name: OnThermalLevelChanged_NoOpInMiddleRange005
 * @tc.desc: 温控处于恢复档位和停止档位之间时，不改变停止状态
 * @tc.type: FUNC
 */
HWTEST_F(CloudSyncManagerTest, OnThermalLevelChanged_NoOpInMiddleRange005, TestSize.Level1)
{
    syncMgr_->thermalStopped_.store(false);
    syncMgr_->thermalLevel_->store(3);
    ThermalStateMonitor::Snapshot snapshot;
    snapshot.level = 4; // RESUME(3) < 4 < STOP(5)
    syncMgr_->OnThermalLevelChanged(snapshot);
    EXPECT_FALSE(syncMgr_->thermalStopped_.load()); // 不改变
    EXPECT_EQ(syncMgr_->thermalLevel_->load(), 4); // level 已更新
}

/*
 * thermalHandler_ 在锁保护下设置和调用。
 * @tc.name: ThermalHandler_InvokeUnderLock001
 * @tc.desc: 验证 thermalHandler_ 可被设置，并在 thermalMutex_ 锁内安全调用
 * @tc.type: FUNC
 */
HWTEST_F(CloudSyncManagerTest, ThermalHandler_InvokeUnderLock001, TestSize.Level1)
{
    int32_t capturedLevel = -1;
    *syncMgr_->thermalHandler_ = [&capturedLevel](int32_t level) {
        capturedLevel = level;
    };
    std::function<void(int32_t)> localHandler;
    {
        std::lock_guard<std::mutex> lock(*syncMgr_->thermalMutex_);
        localHandler = *syncMgr_->thermalHandler_;
    }
    if (localHandler) {
        localHandler(42);
    }
    EXPECT_EQ(capturedLevel, 42);
    EXPECT_TRUE(static_cast<bool>(*syncMgr_->thermalHandler_)); // 仍非空
}

/*
 * thermalHandler_ 为空时锁外不调用。
 * @tc.name: ThermalHandler_NullNotInvoked002
 * @tc.desc: 验证 thermalHandler_ 为空 function 时，锁内拷贝后锁外 if 判断跳过调用
 * @tc.type: FUNC
 */
HWTEST_F(CloudSyncManagerTest, ThermalHandler_NullNotInvoked002, TestSize.Level1)
{
    *syncMgr_->thermalHandler_ = nullptr; // 显式置空
    int32_t capturedLevel = -1;
    std::function<void(int32_t)> localHandler;
    {
        std::lock_guard<std::mutex> lock(*syncMgr_->thermalMutex_);
        localHandler = *syncMgr_->thermalHandler_;
    }
    if (localHandler) {
        localHandler(42);
    }
    EXPECT_EQ(capturedLevel, -1); // 未被调用
    EXPECT_FALSE(static_cast<bool>(*syncMgr_->thermalHandler_)); // 仍为空
}

/*
 * 析构函数清除 thermalHandler_。
 * @tc.name: ThermalHandler_ClearedOnDestruct001
 * @tc.desc: 验证 SyncManager 析构时在锁内清除 thermalHandler_，捕获的 shared_ptr 副本应变为空
 * @tc.type: FUNC
 */
HWTEST_F(CloudSyncManagerTest, ThermalHandler_ClearedOnDestruct001, TestSize.Level1)
{
    auto handlerPtr = syncMgr_->thermalHandler_; // shared_ptr 副本，析构后仍存活
    auto mutexPtr = syncMgr_->thermalMutex_; // shared_ptr 副本，析构后仍存活
    *handlerPtr = [](int32_t) {};
    ASSERT_TRUE(static_cast<bool>(*handlerPtr)); // 析构前非空
    syncMgr_.reset(); // 触发析构
    {
        std::lock_guard<std::mutex> lock(*mutexPtr);
        EXPECT_FALSE(static_cast<bool>(*handlerPtr)); // 析构后应为空
    }
}

/*
 * StartThermalPolling: executor_ 为空时提前返回。
 * @tc.name: StartThermalPolling_NoExecutorReturnEarly001
 * @tc.desc: 验证未 Bind executor 时调用 StartThermalPolling 无副作用（提前返回）
 * @tc.type: FUNC
 */
HWTEST_F(CloudSyncManagerTest, StartThermalPolling_NoExecutorReturnEarly001, TestSize.Level1)
{
    syncMgr_->thermalPollTaskId_ = ExecutorPool::INVALID_TASK_ID;
    syncMgr_->StartThermalPolling(); // executor_ 未 Bind，为 nullptr
    EXPECT_EQ(syncMgr_->thermalPollTaskId_, ExecutorPool::INVALID_TASK_ID); // 未变更
}

/*
 * Bind 幂等：重复调用 Bind 应安全返回，不重复初始化温控。
 * @tc.name: Bind_Idempotent001
 * @tc.desc: 验证 Bind 重复调用时幂等返回 E_OK，executor_ 不被覆盖
 * @tc.type: FUNC
 */
HWTEST_F(CloudSyncManagerTest, Bind_Idempotent001, TestSize.Level1)
{
    auto executor = std::make_shared<ExecutorPool>(12, 5);
    EXPECT_EQ(syncMgr_->Bind(executor), E_OK);
    EXPECT_NE(syncMgr_->executor_, nullptr);
    auto firstExecutor = syncMgr_->executor_;
    EXPECT_EQ(syncMgr_->Bind(executor), E_OK); // 重复调用，幂等返回
    EXPECT_EQ(syncMgr_->executor_, firstExecutor); // executor_ 未被覆盖
}

/*
 * DispatchThermalStop executor_为空时同步回退。
 * @tc.name: DispatchThermalStop_NoExecutor001
 * @tc.desc: 验证executor_为nullptr时DispatchThermalStop同步执行不崩溃
 * @tc.type: FUNC
 */
HWTEST_F(CloudSyncManagerTest, DispatchThermalStop_NoExecutor001, TestSize.Level1)
{
    SetUsers({100});
    syncMgr_->thermalStopped_.store(true);
    syncMgr_->DispatchThermalStop(); // executor_ 为 nullptr，同步回退
    EXPECT_TRUE(syncMgr_->thermalStopped_.load());
}

/*
 * DispatchThermalResume executor_为空时同步回退。
 * @tc.name: DispatchThermalResume_NoExecutor001
 * @tc.desc: 验证executor_为nullptr时DispatchThermalResume同步执行，thermalStoppedSyncInfos_被清空
 * @tc.type: FUNC
 */
HWTEST_F(CloudSyncManagerTest, DispatchThermalResume_NoExecutor001, TestSize.Level1)
{
    syncMgr_->thermalStoppedSyncInfos_.Compute(100, [](auto &, auto &apps) {
        apps["com.test.app"].insert("store1");
        return true;
    });
    syncMgr_->thermalStopped_.store(true);
    SetUsers({100});
    syncMgr_->DispatchThermalResume(); // executor_==nullptr，同步回退
    EXPECT_TRUE(syncMgr_->thermalStoppedSyncInfos_.Empty());
}

/*
 * LoadThermalState 正常加载数据。
 * @tc.name: LoadThermalState_NormalData001
 * @tc.desc: 验证LoadThermalState从MetaDataManager加载ThermalState并恢复到成员变量
 * @tc.type: FUNC
 */
HWTEST_F(CloudSyncManagerTest, LoadThermalState_NormalData001, TestSize.Level1)
{
    EXPECT_CALL(*metaMock_, LoadMeta(_, _, _))
        .WillOnce([](const std::string &, Serializable &value, bool) {
            auto &state = static_cast<ThermalState &>(value);
            state.thermalStopped = true;
            state.thermalLevel = 5;
            StoppedAppInfo info;
            info.user = 100;
            info.bundleName = "com.test.app";
            info.storeId = "store1";
            state.stoppedApps.push_back(std::move(info));
            return true;
        });
    syncMgr_->LoadThermalState();
    EXPECT_TRUE(syncMgr_->thermalStopped_.load());
    EXPECT_EQ(syncMgr_->thermalLevel_->load(), 5);
    auto found = syncMgr_->thermalStoppedSyncInfos_.Find(100);
    ASSERT_TRUE(found.first);
    EXPECT_EQ(found.second["com.test.app"].count("store1"), 1u);
}

/*
 * LoadThermalState 无保存数据。
 * @tc.name: LoadThermalState_NoData001
 * @tc.desc: 验证LoadThermalState在LoadMeta返回false时保持默认值
 * @tc.type: FUNC
 */
HWTEST_F(CloudSyncManagerTest, LoadThermalState_NoData001, TestSize.Level1)
{
    EXPECT_CALL(*metaMock_, LoadMeta(_, _, _)).WillOnce(Return(false));
    syncMgr_->LoadThermalState();
    EXPECT_FALSE(syncMgr_->thermalStopped_.load());
    EXPECT_EQ(syncMgr_->thermalLevel_->load(), 0);
    EXPECT_TRUE(syncMgr_->thermalStoppedSyncInfos_.Empty());
}

/*
 * SaveThermalState MetaDataManager未初始化时SaveMeta返回false。
 * @tc.name: SaveThermalState_NotInited001
 * @tc.desc: 验证SaveThermalState在SaveMeta失败时不崩溃
 * @tc.type: FUNC
 */
HWTEST_F(CloudSyncManagerTest, SaveThermalState_NotInited001, TestSize.Level1)
{
    syncMgr_->thermalStopped_.store(true);
    syncMgr_->thermalLevel_->store(5);
    syncMgr_->SaveThermalState();
    EXPECT_TRUE(syncMgr_->thermalStopped_.load());
}

/*
 * DispatchTask executor 已设置时异步执行。
 * @tc.name: DispatchTask_WithExecutor001
 * @tc.desc: 验证 Bind executor 后 DispatchThermalStop 异步执行不崩溃
 * @tc.type: FUNC
 */
HWTEST_F(CloudSyncManagerTest, DispatchTask_WithExecutor001, TestSize.Level1)
{
    auto executor = std::make_shared<ExecutorPool>(4, 2);
    syncMgr_->Bind(executor);
    SetUsers({});
    syncMgr_->thermalStopped_.store(true);
    syncMgr_->DispatchThermalStop();
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    EXPECT_TRUE(syncMgr_->thermalStopped_.load());
}

/**
 * @tc.name: IsValidThermal001
 * @tc.desc: 验证autoSync且温控级别>=STOP时返回E_DEVICE_TEMPERATURE_TOO_HIGH
 * @tc.type: FUNC
 */
HWTEST_F(CloudSyncManagerTest, IsValidThermal001, TestSize.Level0)
{
    ON_CALL(*metaMock_, LoadMeta(_, _, _)).WillByDefault(Return(true));
    syncMgr_->thermalLevel_->store(5);
    SyncManager::SyncInfo info(0, BUNDLE_KV);
    CloudInfo cloud;
    cloud.user = 0;
    cloud.enableCloud = true;
    cloud.id = "testAccountId";
    CloudInfo::AppInfo appInfo;
    appInfo.bundleName = BUNDLE_KV;
    appInfo.cloudSwitch = true;
    cloud.apps.emplace(BUNDLE_KV, appInfo);
    auto result = syncMgr_->IsValid(info, cloud);
    EXPECT_EQ(result, E_DEVICE_TEMPERATURE_TOO_HIGH);
    syncMgr_->thermalLevel_->store(0);
    ON_CALL(*metaMock_, LoadMeta(_, _, _)).WillByDefault(Return(false));
}

/**
 * @tc.name: IsValidThermal002
 * @tc.desc: 验证autoSync且温控级别<STOP时正常通过返回E_OK
 * @tc.type: FUNC
 */
HWTEST_F(CloudSyncManagerTest, IsValidThermal002, TestSize.Level0)
{
    ON_CALL(*metaMock_, LoadMeta(_, _, _)).WillByDefault(Return(true));
    syncMgr_->thermalLevel_->store(3);
    SyncManager::SyncInfo info(0, BUNDLE_KV);
    CloudInfo cloud;
    cloud.user = 0;
    cloud.enableCloud = true;
    cloud.id = "testAccountId";
    CloudInfo::AppInfo appInfo;
    appInfo.bundleName = BUNDLE_KV;
    appInfo.cloudSwitch = true;
    cloud.apps.emplace(BUNDLE_KV, appInfo);
    auto result = syncMgr_->IsValid(info, cloud);
    EXPECT_EQ(result, E_OK);
    syncMgr_->thermalLevel_->store(0);
    ON_CALL(*metaMock_, LoadMeta(_, _, _)).WillByDefault(Return(false));
}

/**
 * @tc.name: IsValidThermal003
 * @tc.desc: 验证非autoSync时温控级别>=STOP不阻止同步返回E_OK
 * @tc.type: FUNC
 */
HWTEST_F(CloudSyncManagerTest, IsValidThermal003, TestSize.Level0)
{
    ON_CALL(*metaMock_, LoadMeta(_, _, _)).WillByDefault(Return(true));
    syncMgr_->thermalLevel_->store(5);
    SyncManager::SyncInfo info(0, BUNDLE_KV);
    info.mode_ = 0;
    CloudInfo cloud;
    cloud.user = 0;
    cloud.enableCloud = true;
    cloud.id = "testAccountId";
    CloudInfo::AppInfo appInfo;
    appInfo.bundleName = BUNDLE_KV;
    appInfo.cloudSwitch = true;
    cloud.apps.emplace(BUNDLE_KV, appInfo);
    auto result = syncMgr_->IsValid(info, cloud);
    EXPECT_EQ(result, E_OK);
    syncMgr_->thermalLevel_->store(0);
    ON_CALL(*metaMock_, LoadMeta(_, _, _)).WillByDefault(Return(false));
}

/**
 * @tc.name: ProcessSchemaForSync_DbNotInSyncInfo
 * @tc.desc: 验证database不在SyncInfo的tables_中时跳过该database
 * @tc.type: FUNC
 */
HWTEST_F(CloudSyncManagerTest, ProcessSchemaForSync_DbNotInSyncInfo, TestSize.Level0)
{
    SchemaMeta schema;
    schema.bundleName = BUNDLE_KV;
    DistributedData::Database db;
    db.name = "testDb";
    schema.databases.push_back(db);
    CloudInfo cloud;
    cloud.user = 0;
    cloud.enableCloud = true;
    CloudInfo::AppInfo appInfo;
    appInfo.bundleName = BUNDLE_KV;
    cloud.apps.emplace(BUNDLE_KV, appInfo);
    SyncManager::SyncInfo info(0, BUNDLE_KV);
    info.tables_["otherDb"] = {"table1"};
    SyncManager::TraceIds traceIds;
    bool isPostEvent = false;
    SyncManager::SyncSchemaContext schemaCtx = { false, traceIds, 1, isPostEvent };
    syncMgr_->ProcessSchemaForSync(schema, cloud, info, schemaCtx);
    EXPECT_FALSE(isPostEvent);
}

/**
 * @tc.name: ProcessSchemaForSync_TablesDisabled
 * @tc.desc: 验证database无表时FilterCloudEnabledTables返回false跳过该database
 * @tc.type: FUNC
 */
HWTEST_F(CloudSyncManagerTest, ProcessSchemaForSync_TablesDisabled, TestSize.Level0)
{
    ON_CALL(*metaMock_, LoadMeta(_, _, _))
        .WillByDefault([](const std::string &key, Serializable &value, bool) {
            if (key.find("CLOUD_DB_SYNC_CONFIG") != std::string::npos) {
                auto &dbConfig = reinterpret_cast<CloudDbSyncConfig &>(value);
                CloudDbSyncConfig::DbSyncConfig dbSync;
                dbSync.dbName = "testDb";
                dbSync.cloudSyncEnabled = true;
                dbConfig.dbConfigs.push_back(dbSync);
                return true;
            }
            return false;
        });
    SchemaMeta schema;
    schema.bundleName = BUNDLE_KV;
    DistributedData::Database db;
    db.name = "testDb";
    schema.databases.push_back(db);
    CloudInfo cloud;
    cloud.user = 0;
    cloud.enableCloud = true;
    CloudInfo::AppInfo appInfo;
    appInfo.bundleName = BUNDLE_KV;
    cloud.apps.emplace(BUNDLE_KV, appInfo);
    SyncManager::SyncInfo info(0, BUNDLE_KV);
    SyncManager::TraceIds traceIds;
    bool isPostEvent = false;
    SyncManager::SyncSchemaContext schemaCtx = { false, traceIds, 1, isPostEvent };
    syncMgr_->ProcessSchemaForSync(schema, cloud, info, schemaCtx);
    EXPECT_FALSE(isPostEvent);
    ON_CALL(*metaMock_, LoadMeta(_, _, _)).WillByDefault(Return(false));
}

/**
 * @tc.name: HandleSyncValidationFailed_Thermal
 * @tc.desc: 验证code为E_DEVICE_TEMPERATURE_TOO_HIGH时记录停止的同步信息
 * @tc.type: FUNC
 */
HWTEST_F(CloudSyncManagerTest, HandleSyncValidationFailed_Thermal, TestSize.Level0)
{
    SyncManager::SyncInfo info(0, BUNDLE_KV);
    SyncManager::CloudSyncInfos cloudSyncInfos;
    QueryKey key{ 0, "accountId", BUNDLE_KV, "store1" };
    cloudSyncInfos.emplace_back(key, 1);
    SyncManager::TraceIds traceIds;
    syncMgr_->HandleSyncValidationFailed(info, cloudSyncInfos, traceIds,
        E_DEVICE_TEMPERATURE_TOO_HIGH);
    bool found = false;
    syncMgr_->thermalStoppedSyncInfos_.ForEachCopies([&found](auto &user, auto &apps) {
        if (user == 0) {
            auto it = apps.find(BUNDLE_KV);
            if (it != apps.end() && it->second.count("store1") > 0) {
                found = true;
            }
        }
        return false;
    });
    EXPECT_TRUE(found);
    syncMgr_->thermalStoppedSyncInfos_.Clear();
}

/**
 * @tc.name: SubscribeThermalMonitor_NullMonitor
 * @tc.desc: 验证monitor为nullptr时提前返回不crash
 * @tc.type: FUNC
 */
HWTEST_F(CloudSyncManagerTest, SubscribeThermalMonitor_NullMonitor, TestSize.Level0)
{
    syncMgr_->SubscribeThermalMonitor();
    EXPECT_FALSE(*syncMgr_->thermalHandler_);
}

/**
 * @tc.name: SubscribeThermalMonitor_LevelChanged
 * @tc.desc: 验证savedLevel与实际level不同时触发OnThermalLevelChanged
 * @tc.type: FUNC
 */
HWTEST_F(CloudSyncManagerTest, SubscribeThermalMonitor_LevelChanged, TestSize.Level0)
{
    MockThermalStateMonitor mockMonitor;
    ThermalStateMonitor::instance_ = &mockMonitor;
    ON_CALL(mockMonitor, GetSnapshot()).WillByDefault(Return(ThermalStateMonitor::Snapshot{5}));
    ON_CALL(mockMonitor, Subscribe(_, _)).WillByDefault(Return(0));
    syncMgr_->thermalLevel_->store(0);
    syncMgr_->SubscribeThermalMonitor();
    EXPECT_TRUE(syncMgr_->thermalStopped_.load());
    syncMgr_->thermalStopped_.store(false);
    syncMgr_->thermalLevel_->store(0);
    ThermalStateMonitor::instance_ = nullptr;
}

/**
 * @tc.name: UnsubscribeThermalMonitor_NullMonitor
 * @tc.desc: 验证monitor为nullptr时提前返回不crash
 * @tc.type: FUNC
 */
HWTEST_F(CloudSyncManagerTest, UnsubscribeThermalMonitor_NullMonitor, TestSize.Level0)
{
    syncMgr_->UnsubscribeThermalMonitor();
    EXPECT_EQ(syncMgr_->thermalPollTaskId_, ExecutorPool::INVALID_TASK_ID);
}

/**
 * @tc.name: UnsubscribeThermalMonitor_WithMonitor
 * @tc.desc: 验证monitor非nullptr时调用Unsubscribe
 * @tc.type: FUNC
 */
HWTEST_F(CloudSyncManagerTest, UnsubscribeThermalMonitor_WithMonitor, TestSize.Level0)
{
    MockThermalStateMonitor mockMonitor;
    ThermalStateMonitor::instance_ = &mockMonitor;
    EXPECT_CALL(mockMonitor, Unsubscribe("SyncManager")).WillOnce(Return(0));
    syncMgr_->UnsubscribeThermalMonitor();
    ThermalStateMonitor::instance_ = nullptr;
}

/**
 * @tc.name: DispatchThermalStop_SelfNull
 * @tc.desc: 验证SyncManager销毁后task中weak_ptr.lock返回nullptr不crash
 * @tc.type: FUNC
 */
HWTEST_F(CloudSyncManagerTest, DispatchThermalStop_SelfNull, TestSize.Level0)
{
    auto executor = std::make_shared<ExecutorPool>(4, 2);
    {
        auto syncMgr = std::make_shared<SyncManager>();
        syncMgr->thermalLevel_->store(0);
        syncMgr->Bind(executor);
        syncMgr->DispatchThermalStop();
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
}

/**
 * @tc.name: DispatchThermalResume_SelfNull
 * @tc.desc: 验证SyncManager销毁后task中weak_ptr.lock返回nullptr不crash
 * @tc.type: FUNC
 */
HWTEST_F(CloudSyncManagerTest, DispatchThermalResume_SelfNull, TestSize.Level0)
{
    auto executor = std::make_shared<ExecutorPool>(4, 2);
    {
        auto syncMgr = std::make_shared<SyncManager>();
        syncMgr->thermalLevel_->store(0);
        syncMgr->Bind(executor);
        syncMgr->DispatchThermalResume();
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
}

/**
 * @tc.name: StartThermalPolling_WithExecutor
 * @tc.desc: 验证executor_非nullptr时Schedule轮询任务
 * @tc.type: FUNC
 */
HWTEST_F(CloudSyncManagerTest, StartThermalPolling_WithExecutor, TestSize.Level0)
{
    auto executor = std::make_shared<ExecutorPool>(4, 2);
    syncMgr_->executor_ = executor;
    syncMgr_->StartThermalPolling();
    EXPECT_NE(syncMgr_->thermalPollTaskId_, ExecutorPool::INVALID_TASK_ID);
    syncMgr_->StopThermalPolling();
    syncMgr_->executor_.reset();
}

/**
 * @tc.name: StopThermalPolling_WithTask
 * @tc.desc: 验证executor_非nullptr且taskId有效时Remove轮询任务
 * @tc.type: FUNC
 */
HWTEST_F(CloudSyncManagerTest, StopThermalPolling_WithTask, TestSize.Level0)
{
    auto executor = std::make_shared<ExecutorPool>(4, 2);
    syncMgr_->executor_ = executor;
    syncMgr_->StartThermalPolling();
    EXPECT_NE(syncMgr_->thermalPollTaskId_, ExecutorPool::INVALID_TASK_ID);
    syncMgr_->StopThermalPolling();
    EXPECT_EQ(syncMgr_->thermalPollTaskId_, ExecutorPool::INVALID_TASK_ID);
    syncMgr_->executor_.reset();
}

/**
 * @tc.name: StopThermalPolling_NoExecutor
 * @tc.desc: 验证executor_为nullptr时不执行Remove
 * @tc.type: FUNC
 */
HWTEST_F(CloudSyncManagerTest, StopThermalPolling_NoExecutor, TestSize.Level0)
{
    syncMgr_->StopThermalPolling();
    EXPECT_EQ(syncMgr_->thermalPollTaskId_, ExecutorPool::INVALID_TASK_ID);
}
} // namespace OHOS::Test
