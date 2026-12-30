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
#define LOG_TAG "DataShareSubscriberManagersTest"

#include <gtest/gtest.h>
#include <unistd.h>

#include "accesstoken_kit.h"
#include "data_share_service_impl.h"
#include "datashare_errno.h"
#include "data_proxy_observer.h"
#include "data_share_obs_proxy.h"
#include "hap_token_info.h"
#include "ipc_object_stub.h"
#include "ipc_skeleton.h"
#include "iservice_registry.h"
#include "log_print.h"
#include "message_option.h"
#include "message_parcel.h"
#include "proxy_data_subscriber_manager.h"
#include "published_data_subscriber_manager.h"
#include "rdb_subscriber_manager.h"
#include "scheduler_manager.h"
#include "subscriber_quota.h"
#include "system_ability_definition.h"
#include "token_setproc.h"

using namespace testing::ext;
using namespace OHOS::DataShare;
using namespace OHOS::DistributedData;
using namespace OHOS::Security::AccessToken;
std::string DATA_SHARE_URI_TEST = "datashare://com.acts.ohos.data.subscribermanagertest/test";
std::string DATA_SHARE_SUBSCRIBE_TEST_URI = "datashareproxy://com.acts.ohos.data.subscribermanagertest/test";
std::string BUNDLE_NAME_TEST = "ohos.subscribermanagertest.demo";
namespace OHOS::Test {
using OHOS::DataShare::LogLabel;
class PublishedDataObserverMockTest : public IDataProxyPublishedDataObserver {
public:
    sptr<IRemoteObject> AsObject() override
    {
        return nullptr;
    }

    void OnChangeFromPublishedData(PublishedDataChangeNode &changeNode) override
    {
    }
};

class RdbObserverMockTest : public IDataProxyRdbObserver {
public:
    sptr<IRemoteObject> AsObject() override
    {
        return nullptr;
    }

    void OnChangeFromRdb(RdbChangeNode &changeNode) override
    {
    }
};

class PublishedDataObserverWithObjectMock : public IDataProxyPublishedDataObserver {
public:
    explicit PublishedDataObserverWithObjectMock(const sptr<IRemoteObject> &object) : object_(object) {}

    sptr<IRemoteObject> AsObject() override
    {
        return object_;
    }

    void OnChangeFromPublishedData(PublishedDataChangeNode &changeNode) override
    {
    }

private:
    sptr<IRemoteObject> object_;
};

class ProxyDataObserverMockTest : public IProxyDataObserver {
public:
    explicit ProxyDataObserverMockTest(const sptr<IRemoteObject> &object = nullptr) : object_(object) {}

    sptr<IRemoteObject> AsObject() override
    {
        return object_;
    }

    void OnChangeFromProxyData(std::vector<DataProxyChangeInfo> &changeNode) override
    {
    }

private:
    sptr<IRemoteObject> object_;
};

class TestRemoteStub : public OHOS::IPCObjectStub {
public:
    TestRemoteStub() : IPCObjectStub(u"OHOS.Test.DataShareSubscriberManagersTest") {}

    ~TestRemoteStub() override = default;

    int OnRemoteRequest(uint32_t code, OHOS::MessageParcel &data, OHOS::MessageParcel &reply,
        OHOS::MessageOption &option) override
    {
        return 0;
    }
};

// IPCObjectStub::AddDeathRecipient always returns false, so subscriber managers can never
// populate observerRefs_ with TestRemoteStub. This subclass makes death-recipient
// registration succeed so the refcount branches are reachable, and counts calls for asserts.
class TestRemoteStubSupportDeath : public TestRemoteStub {
public:
    TestRemoteStubSupportDeath() : TestRemoteStub() {}

    ~TestRemoteStubSupportDeath() override = default;

    bool AddDeathRecipient(const sptr<IRemoteObject::DeathRecipient> &recipient) override
    {
        addDeathCount_++;
        return true;
    }

    bool RemoveDeathRecipient(const sptr<IRemoteObject::DeathRecipient> &recipient) override
    {
        removeDeathCount_++;
        return true;
    }

    int GetAddDeathCount() const
    {
        return addDeathCount_;
    }

    int GetRemoveDeathCount() const
    {
        return removeDeathCount_;
    }

private:
    int addDeathCount_ = 0;
    int removeDeathCount_ = 0;
};

class DataShareSubscriberManagersTest : public testing::Test {
public:
    static constexpr int64_t USER_TEST = 100;
    static constexpr int64_t TEST_SUB_ID = 100;
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp(){};
    void TearDown(){};
};

void DataShareSubscriberManagersTest::SetUpTestCase(void)
{
    HapInfoParams info = {
        .userID = USER_TEST,
        .bundleName = "ohos.subscribermanagertest.demo",
        .instIndex = 0,
        .appIDDesc = "ohos.subscribermanagertest.demo"
    };
    HapPolicyParams policy = {
        .apl = APL_NORMAL,
        .domain = "test.domain",
        .permList = {
            {
                .permissionName = "ohos.permission.test",
                .bundleName = "ohos.subscribermanagertest.demo",
                .grantMode = 1,
                .availableLevel = APL_NORMAL,
                .label = "label",
                .labelId = 1,
                .description = "ohos.subscribermanagertest.demo",
                .descriptionId = 1
            }
        },
        .permStateList = {
            {
                .permissionName = "ohos.permission.test",
                .isGeneral = true,
                .resDeviceID = { "local" },
                .grantStatus = { PermissionState::PERMISSION_GRANTED },
                .grantFlags = { 1 }
            }
        }
    };
    AccessTokenKit::AllocHapToken(info, policy);
    auto testTokenId = Security::AccessToken::AccessTokenKit::GetHapTokenID(
        info.userID, info.bundleName, info.instIndex);
    SetSelfTokenID(testTokenId);
}

void DataShareSubscriberManagersTest::TearDownTestCase(void)
{
    auto tokenId = AccessTokenKit::GetHapTokenID(USER_TEST, "ohos.subscribermanagertest.demo", 0);
    AccessTokenKit::DeleteToken(tokenId);
}

/**
* @tc.name: Add
* @tc.desc: test add and delete abnormal case
* @tc.type: FUNC
* @tc.require:SQL
*/
HWTEST_F(DataShareSubscriberManagersTest, Add, TestSize.Level1)
{
    auto context = std::make_shared<Context>(DATA_SHARE_URI_TEST);
    TemplateId tpltId;
    tpltId.subscriberId_ = TEST_SUB_ID;
    tpltId.bundleName_ = BUNDLE_NAME_TEST;
    PredicateTemplateNode node1("p1", "select name0 as name from TBL00");
    PredicateTemplateNode node2("p2", "select name1 as name from TBL00");
    std::vector<PredicateTemplateNode> nodes;
    nodes.emplace_back(node1);
    nodes.emplace_back(node2);
    Template tpl(nodes, "select name1 as name from TBL00");
    DataShare::Key key(DATA_SHARE_URI_TEST, tpltId.subscriberId_, tpltId.bundleName_);
    auto result = TemplateManager::GetInstance().Add(key, context->visitedUserId, tpl);
    EXPECT_EQ(result, DataShare::E_ERROR);
    result = TemplateManager::GetInstance().Delete(key, context->visitedUserId);
    EXPECT_EQ(result, DataShare::E_ERROR);
}

/**
* @tc.name: Key
* @tc.desc: test Key operator< subscriberId function
* @tc.type: FUNC
* @tc.require:SQL
*/
HWTEST_F(DataShareSubscriberManagersTest, Key, TestSize.Level1)
{
    DataShare::Key key1(DATA_SHARE_URI_TEST, TEST_SUB_ID, BUNDLE_NAME_TEST);
    DataShare::Key key2(DATA_SHARE_URI_TEST, 0, BUNDLE_NAME_TEST);

    EXPECT_FALSE(key1 < key2);
    EXPECT_TRUE(key2 < key1);
}

/**
* @tc.name: Delete
* @tc.desc: test Delete abnormal case
* @tc.type: FUNC
* @tc.require:SQL
*/
HWTEST_F(DataShareSubscriberManagersTest, Delete, TestSize.Level1)
{
    auto context = std::make_shared<Context>(DATA_SHARE_URI_TEST);
    DataShare::Key key(context->uri, TEST_SUB_ID, BUNDLE_NAME_TEST);
    uint32_t tokenId = AccessTokenKit::GetHapTokenID(USER_TEST, BUNDLE_NAME_TEST, USER_TEST);
    uint32_t pid = getpid();
    RdbSubscriberManager::GetInstance().Delete(tokenId, pid);
    auto result = RdbSubscriberManager::GetInstance().Delete(key, tokenId);
    EXPECT_EQ(result, E_SUBSCRIBER_NOT_EXIST);
}

/**
* @tc.name: Disable
* @tc.desc: test Disable Enable abnormal case
* @tc.type: FUNC
* @tc.require:SQL
*/
HWTEST_F(DataShareSubscriberManagersTest, Disable, TestSize.Level1)
{
    auto context = std::make_shared<Context>(DATA_SHARE_URI_TEST);
    TemplateId tpltId;
    tpltId.subscriberId_ = TEST_SUB_ID;
    tpltId.bundleName_ = BUNDLE_NAME_TEST;
    DataShare::Key key(context->uri, tpltId.subscriberId_, tpltId.bundleName_);
    uint32_t tokenId = AccessTokenKit::GetHapTokenID(USER_TEST, BUNDLE_NAME_TEST, USER_TEST);
    auto result = RdbSubscriberManager::GetInstance().Disable(key, tokenId);
    EXPECT_EQ(result, E_SUBSCRIBER_NOT_EXIST);

    result = RdbSubscriberManager::GetInstance().Enable(key, context);
    EXPECT_EQ(result, E_SUBSCRIBER_NOT_EXIST);
}

/**
* @tc.name: Emit
* @tc.desc: test Emit EmitByKey GetEnableObserverCount abnormal case
* @tc.type: FUNC
* @tc.require:SQL
*/
HWTEST_F(DataShareSubscriberManagersTest, Emit, TestSize.Level1)
{
    auto context = std::make_shared<Context>(DATA_SHARE_URI_TEST);
    RdbSubscriberManager::GetInstance().Emit(DATA_SHARE_URI_TEST, context);
    RdbSubscriberManager::GetInstance().Emit(DATA_SHARE_URI_TEST, TEST_SUB_ID, BUNDLE_NAME_TEST, context);
    TemplateId tpltId;
    tpltId.subscriberId_ = TEST_SUB_ID;
    tpltId.bundleName_ = BUNDLE_NAME_TEST;
    DataShare::Key key(context->uri, tpltId.subscriberId_, tpltId.bundleName_);
    DistributedData::StoreMetaData metaData;
    metaData.version = 1;
    metaData.tokenId = 0;
    metaData.dataDir = "rdbPath";
    RdbSubscriberManager::GetInstance().EmitByKey(key, USER_TEST, metaData);
    DataShare::Key keys("", 0, "");
    auto result = RdbSubscriberManager::GetInstance().GetEnableObserverCount(keys);
    EXPECT_EQ(result, 0);
}

/**
* @tc.name: EmitByKey
* @tc.desc: use storageManager to get a remote object and create a observer by it, use the observer to subscribe
            DATA_SHARE_SUBSCRIBE_TEST_URI , then call EmitByKey to emit by the key DATA_SHARE_SUBSCRIBE_TEST_URI
* @tc.type: FUNC
* @tc.require: None
*/
HWTEST_F(DataShareSubscriberManagersTest, EmitByKey, TestSize.Level1)
{
    auto context = std::make_shared<Context>(DATA_SHARE_SUBSCRIBE_TEST_URI);
    context->visitedUserId = USER_TEST;
    context->callerTokenId = GetSelfTokenID();
    DataShare::Key key(context->uri, TEST_SUB_ID, BUNDLE_NAME_TEST);
    std::string dataDir = "/data/service/el1/public/database/distributeddata/kvdb";
    std::shared_ptr<ExecutorPool> executors = std::make_shared<ExecutorPool>(1, 1);
    auto saManager = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(saManager, nullptr);
    int storageManagerSAId = 5003;
    auto remoteObj = saManager->GetSystemAbility(storageManagerSAId);
    ASSERT_NE(remoteObj, nullptr);
    sptr<IDataProxyRdbObserver> observer = new (std::nothrow)RdbObserverProxy(remoteObj);
    ASSERT_NE(observer, nullptr);
    auto ret1 = RdbSubscriberManager::GetInstance().Add(key, observer, context, executors);
    EXPECT_EQ(ret1, DataShare::E_OK);

    DistributedData::StoreMetaData metaData;
    RdbSubscriberManager::GetInstance().EmitByKey(key, USER_TEST, metaData);

    auto ret2 = RdbSubscriberManager::GetInstance().Delete(key, context->callerTokenId);
    EXPECT_EQ(ret2, DataShare::E_OK);
    RdbSubscriberManager::GetInstance().EmitByKey(key, USER_TEST, metaData);
}

/**
* @tc.name: IsNotifyOnEnabled
* @tc.desc: test IsNotifyOnEnabled PutInto SetObserversNotifiedOnEnabled abnormal case
* @tc.type: FUNC
* @tc.require:SQL
*/
HWTEST_F(DataShareSubscriberManagersTest, IsNotifyOnEnabled, TestSize.Level1)
{
    auto context = std::make_shared<Context>(DATA_SHARE_URI_TEST);
    TemplateId tpltId;
    tpltId.subscriberId_ = TEST_SUB_ID;
    tpltId.bundleName_ = BUNDLE_NAME_TEST;
    DataShare::PublishedDataKey key(context->uri, tpltId.bundleName_, tpltId.subscriberId_);
    sptr<IDataProxyPublishedDataObserver> observer;
    std::vector<PublishedDataSubscriberManager::ObserverNode> val;
    std::map<sptr<IDataProxyPublishedDataObserver>, std::vector<PublishedDataKey>> callbacks;
    PublishedDataSubscriberManager::GetInstance().PutInto(callbacks, val, key, observer, context->visitedUserId);
    std::vector<PublishedDataKey> publishedKeys;
    PublishedDataSubscriberManager::GetInstance().SetObserversNotifiedOnEnabled(publishedKeys);
    uint32_t tokenId = AccessTokenKit::GetHapTokenID(USER_TEST, BUNDLE_NAME_TEST, USER_TEST);
    DataShare::PublishedDataKey keys("", "", 0);
    auto result = PublishedDataSubscriberManager::GetInstance().IsNotifyOnEnabled(keys, tokenId);
    EXPECT_EQ(result, false);
}

/**
* @tc.name: PublishedDataKey
* @tc.desc: test PublishedDataKey operator< bundleName function
* @tc.type: FUNC
* @tc.require:SQL
*/
HWTEST_F(DataShareSubscriberManagersTest, PublishedDataKey, TestSize.Level1)
{
    DataShare::PublishedDataKey key1(DATA_SHARE_URI_TEST, "ohos.subscribermanagertest.demo", TEST_SUB_ID);
    DataShare::PublishedDataKey key2(DATA_SHARE_URI_TEST, "ohos.error.demo", TEST_SUB_ID);

    EXPECT_FALSE(key1 < key2);
    EXPECT_TRUE(key2 < key1);
}

/**
* @tc.name: EmitWhenEnableAndDisable
* @tc.desc: test Enable and then Disable case, Emit only Notify when enable
* @tc.type: FUNC
* @tc.require:
*/
HWTEST_F(DataShareSubscriberManagersTest, EmitWhenEnableAndDisable, TestSize.Level1)
{
    auto context = std::make_shared<Context>(DATA_SHARE_URI_TEST);
    uint32_t selfTokenId = GetSelfTokenID();
    context->callerTokenId = selfTokenId;
    DataShare::Key key(context->uri, TEST_SUB_ID, BUNDLE_NAME_TEST);
 
    auto saManager = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(saManager, nullptr);
    auto remoteObj = saManager->GetSystemAbility(STORAGE_MANAGER_MANAGER_ID);
    ASSERT_NE(remoteObj, nullptr);
    sptr<IDataProxyRdbObserver> observer = new (std::nothrow) RdbObserverProxy(remoteObj);
    std::shared_ptr<ExecutorPool> executorPool = std::make_shared<ExecutorPool>(1, 1);
    ASSERT_NE(executorPool, nullptr);
    auto result1 = RdbSubscriberManager::GetInstance().Add(key, observer, context, executorPool);
    EXPECT_EQ(result1, DataShare::E_OK);
 
    auto result2 = RdbSubscriberManager::GetInstance().Disable(key, selfTokenId);
    EXPECT_EQ(result2, DataShare::E_OK);
    RdbSubscriberManager::GetInstance().Emit(DATA_SHARE_URI_TEST, context);
    
    auto result3 = RdbSubscriberManager::GetInstance().Enable(key, context);
    EXPECT_EQ(result3, DataShare::E_OK);
    RdbSubscriberManager::GetInstance().Emit(DATA_SHARE_URI_TEST, context);
    auto result4 = RdbSubscriberManager::GetInstance().Delete(key, selfTokenId);
    EXPECT_EQ(result4, DataShare::E_OK);
}
 
/**
* @tc.name: NotFirstSubscribe
* @tc.desc: test not first subscribe case
* @tc.type: FUNC
* @tc.require:
*/
HWTEST_F(DataShareSubscriberManagersTest, NotFirstSubscribe, TestSize.Level1)
{
    auto context = std::make_shared<Context>(DATA_SHARE_URI_TEST);
    TemplateId tpltId;
    tpltId.subscriberId_ = TEST_SUB_ID;
    tpltId.bundleName_ = BUNDLE_NAME_TEST;
    DataShare::Key key(context->uri, tpltId.subscriberId_, tpltId.bundleName_);

    auto saManager = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(saManager, nullptr);
    auto remoteObj = saManager->GetSystemAbility(STORAGE_MANAGER_MANAGER_ID);
    ASSERT_NE(remoteObj, nullptr);
    sptr<IDataProxyRdbObserver> observer = new (std::nothrow)RdbObserverProxy(remoteObj);
    std::shared_ptr<ExecutorPool> executorPool = std::make_shared<ExecutorPool>(1, 1);
    ASSERT_NE(executorPool, nullptr);
    auto result = RdbSubscriberManager::GetInstance().Add(key, observer, context, executorPool);
    EXPECT_EQ(result, DataShare::E_OK);

    result = RdbSubscriberManager::GetInstance().Add(key, observer, context, executorPool);
    EXPECT_EQ(result, DataShare::E_OK);
}

/**
* @tc.name: NotNotifyAfterEnable
* @tc.desc: test Disable and then Enable case, Notify shouldn't be called after Enable
* @tc.type: FUNC
* @tc.require:
*/
HWTEST_F(DataShareSubscriberManagersTest, NotNotifyAfterEnable, TestSize.Level1)
{
    auto context = std::make_shared<Context>(DATA_SHARE_URI_TEST);
    uint32_t selfTokenId = GetSelfTokenID();
    context->callerTokenId = selfTokenId;
    DataShare::Key key(context->uri, TEST_SUB_ID, BUNDLE_NAME_TEST);

    auto saManager = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(saManager, nullptr);
    auto remoteObj = saManager->GetSystemAbility(STORAGE_MANAGER_MANAGER_ID);
    ASSERT_NE(remoteObj, nullptr);
    sptr<IDataProxyRdbObserver> observer = new (std::nothrow) RdbObserverProxy(remoteObj);
    std::shared_ptr<ExecutorPool> executorPool = std::make_shared<ExecutorPool>(1, 1);
    ASSERT_NE(executorPool, nullptr);
    auto result1 = RdbSubscriberManager::GetInstance().Add(key, observer, context, executorPool);
    EXPECT_EQ(result1, DataShare::E_OK);

    auto result2 = RdbSubscriberManager::GetInstance().Disable(key, selfTokenId);
    EXPECT_EQ(result2, DataShare::E_OK);

    auto result3 = RdbSubscriberManager::GetInstance().Enable(key, context);
    EXPECT_EQ(result3, DataShare::E_OK);
}

/**
* @tc.name: BuildChangeInfo001
* @tc.desc: Verify BuildChangeInfo for non-multiValues data
* @tc.type: FUNC
* @tc.require: MultiValues notification adaptation
*/
HWTEST_F(DataShareSubscriberManagersTest, BuildChangeInfo001, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest BuildChangeInfo001 start");
    DataShareProxyData data;
    data.uri_ = "datashareproxy://com.test/normal";
    data.value_ = std::string("hello");
    data.isMultiValues_ = false;

    auto result = ProxyDataSubscriberManager::BuildChangeInfo(
        DataShareObserver::ChangeType::INSERT, data);

    EXPECT_EQ(result.changeType_, DataShareObserver::ChangeType::INSERT);
    EXPECT_EQ(result.uri_, "datashareproxy://com.test/normal");
    EXPECT_EQ(std::get<std::string>(result.value_), "hello");
    EXPECT_FALSE(result.isMultiValues_);
    EXPECT_TRUE(result.multiValues_.empty());
    ZLOGI("DataShareSubscriberManagersTest BuildChangeInfo001 end");
}

/**
* @tc.name: BuildChangeInfo002
* @tc.desc: Verify BuildChangeInfo for multiValues with single app and single key
* @tc.type: FUNC
* @tc.require: MultiValues notification adaptation
*/
HWTEST_F(DataShareSubscriberManagersTest, BuildChangeInfo002, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest BuildChangeInfo002 start");
    DataShareProxyData data;
    data.uri_ = "datashareproxy://com.test/multi";
    data.value_ = std::string("");
    data.isMultiValues_ = true;
    data.multiValues_["app1"]["key1"] = DataProxyValue("value1");

    auto result = ProxyDataSubscriberManager::BuildChangeInfo(
        DataShareObserver::ChangeType::UPDATE, data);

    EXPECT_EQ(result.changeType_, DataShareObserver::ChangeType::UPDATE);
    EXPECT_EQ(result.uri_, "datashareproxy://com.test/multi");
    EXPECT_TRUE(result.isMultiValues_);
    ASSERT_EQ(result.multiValues_.size(), 1u);
    EXPECT_EQ(std::get<std::string>(result.multiValues_[0]), "value1");
    ZLOGI("DataShareSubscriberManagersTest BuildChangeInfo002 end");
}

/**
* @tc.name: BuildChangeInfo003
* @tc.desc: Verify BuildChangeInfo flattens multiValues from multiple apps into a single vector
* @tc.type: FUNC
* @tc.require: MultiValues notification adaptation
*/
HWTEST_F(DataShareSubscriberManagersTest, BuildChangeInfo003, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest BuildChangeInfo003 start");
    DataShareProxyData data;
    data.uri_ = "datashareproxy://com.test/multi";
    data.value_ = std::string("");
    data.isMultiValues_ = true;
    data.multiValues_["app1"]["key1"] = DataProxyValue("v1");
    data.multiValues_["app1"]["key2"] = DataProxyValue(42);
    data.multiValues_["app2"]["key3"] = DataProxyValue(true);

    auto result = ProxyDataSubscriberManager::BuildChangeInfo(
        DataShareObserver::ChangeType::DELETE, data);

    EXPECT_EQ(result.changeType_, DataShareObserver::ChangeType::DELETE);
    EXPECT_TRUE(result.isMultiValues_);
    ASSERT_EQ(result.multiValues_.size(), 3u);
    ZLOGI("DataShareSubscriberManagersTest BuildChangeInfo003 end");
}

/**
* @tc.name: BuildChangeInfo004
* @tc.desc: Verify BuildChangeInfo for multiValues with isMultiValues_=true but empty map
* @tc.type: FUNC
* @tc.require: MultiValues notification adaptation
*/
HWTEST_F(DataShareSubscriberManagersTest, BuildChangeInfo004, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest BuildChangeInfo004 start");
    DataShareProxyData data;
    data.uri_ = "datashareproxy://com.test/multi_empty";
    data.value_ = std::string("");
    data.isMultiValues_ = true;

    auto result = ProxyDataSubscriberManager::BuildChangeInfo(
        DataShareObserver::ChangeType::INSERT, data);

    EXPECT_TRUE(result.isMultiValues_);
    EXPECT_TRUE(result.multiValues_.empty());
    ZLOGI("DataShareSubscriberManagersTest BuildChangeInfo004 end");
}

/**
* @tc.name: AddPublishedDataSubscriberSameFirstCaller
* @tc.desc: add the same firstCallerTokenId twice, the second add should update the existing node
* @tc.type: FUNC
* @tc.require: deduplicate the subscriber with the same firstCallerTokenId
*/
HWTEST_F(DataShareSubscriberManagersTest, AddPublishedDataSubscriberSameFirstCaller, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest AddPublishedDataSubscriberSameFirstCaller start");
    PublishedDataKey key(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID);
    PublishedDataSubscriberManager::GetInstance().Clear();
    uint32_t firstCallerTokenId = 0x2001;
    sptr<PublishedDataObserverMockTest> observer1 = new (std::nothrow) PublishedDataObserverMockTest();
    ASSERT_NE(observer1, nullptr);

    auto result1 = PublishedDataSubscriberManager::GetInstance().Add(key, observer1, firstCallerTokenId, USER_TEST);
    EXPECT_EQ(result1, DataShare::E_OK);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(key), 1);

    sptr<PublishedDataObserverMockTest> observer2 = new (std::nothrow) PublishedDataObserverMockTest();
    ASSERT_NE(observer2, nullptr);
    auto result2 = PublishedDataSubscriberManager::GetInstance().Add(key, observer2, firstCallerTokenId, USER_TEST);
    EXPECT_EQ(result2, DataShare::E_OK);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(key), 1);
    PublishedDataSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest AddPublishedDataSubscriberSameFirstCaller end");
}

/**
* @tc.name: AddPublishedDataSubscriberDifferentFirstCallerTokenId
* @tc.desc: Add with different firstCallerTokenId, node count should increase
* @tc.type: FUNC
* @tc.require: new node branch of PublishedDataSubscriberManager::Add
*/
HWTEST_F(DataShareSubscriberManagersTest, AddPublishedDataSubscriberDifferentFirstCallerTokenId, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest AddPublishedDataSubscriberDifferentFirstCallerTokenId start");
    PublishedDataKey key(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID);
    PublishedDataSubscriberManager::GetInstance().Clear();
    uint32_t firstCallerTokenId1 = 0x2001;
    uint32_t firstCallerTokenId2 = 0x2002;

    sptr<PublishedDataObserverMockTest> observer1 = new (std::nothrow) PublishedDataObserverMockTest();
    ASSERT_NE(observer1, nullptr);

    auto result1 = PublishedDataSubscriberManager::GetInstance().Add(key, observer1, firstCallerTokenId1, USER_TEST);
    EXPECT_EQ(result1, DataShare::E_OK);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(key), 1);

    sptr<PublishedDataObserverMockTest> observer2 = new (std::nothrow) PublishedDataObserverMockTest();
    ASSERT_NE(observer2, nullptr);
    auto result2 = PublishedDataSubscriberManager::GetInstance().Add(key, observer2, firstCallerTokenId2, USER_TEST);
    EXPECT_EQ(result2, DataShare::E_OK);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(key), 2);

    PublishedDataSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest AddPublishedDataSubscriberDifferentFirstCallerTokenId end");
}

/**
* @tc.name: AddRdbSubscriberSameFirstCaller
* @tc.desc: add the same callerTokenId twice, the second add should update the existing node
* @tc.type: FUNC
* @tc.require: deduplicate the subscriber with the same callerTokenId
* @tc.author: agent
*/
HWTEST_F(DataShareSubscriberManagersTest, AddRdbSubscriberSameFirstCaller, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest AddRdbSubscriberSameFirstCaller start");
    DataShare::Key key(DATA_SHARE_SUBSCRIBE_TEST_URI, TEST_SUB_ID, BUNDLE_NAME_TEST);
    RdbSubscriberManager::GetInstance().Clear();
    uint32_t callerTokenId = 0x2001;
    auto executorPool = std::make_shared<ExecutorPool>(1, 1);
    ASSERT_NE(executorPool, nullptr);

    auto context1 = std::make_shared<Context>(DATA_SHARE_SUBSCRIBE_TEST_URI);
    context1->visitedUserId = USER_TEST;
    context1->callerTokenId = callerTokenId;
    sptr<RdbObserverMockTest> observer1 = new (std::nothrow) RdbObserverMockTest();
    ASSERT_NE(observer1, nullptr);

    auto result1 = RdbSubscriberManager::GetInstance().Add(key, observer1, context1, executorPool);
    EXPECT_EQ(result1, DataShare::E_OK);
    EXPECT_EQ(RdbSubscriberManager::GetInstance().GetEnableObserverCount(key), 1);

    auto context2 = std::make_shared<Context>(DATA_SHARE_SUBSCRIBE_TEST_URI);
    context2->visitedUserId = USER_TEST;
    context2->callerTokenId = callerTokenId;
    sptr<RdbObserverMockTest> observer2 = new (std::nothrow) RdbObserverMockTest();
    ASSERT_NE(observer2, nullptr);
    auto result2 = RdbSubscriberManager::GetInstance().Add(key, observer2, context2, executorPool);
    EXPECT_EQ(result2, DataShare::E_OK);
    EXPECT_EQ(RdbSubscriberManager::GetInstance().GetEnableObserverCount(key), 1);
    RdbSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest AddRdbSubscriberSameFirstCaller end");
}

/**
* @tc.name: AddRdbSubscriberDifferentFirstCallerTokenId
* @tc.desc: Add with different callerTokenId, node count should increase
* @tc.type: FUNC
* @tc.require: new node branch of RdbSubscriberManager::Add
* @tc.author: agent
*/
HWTEST_F(DataShareSubscriberManagersTest, AddRdbSubscriberDifferentFirstCallerTokenId, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest AddRdbSubscriberDifferentFirstCallerTokenId start");
    DataShare::Key key(DATA_SHARE_SUBSCRIBE_TEST_URI, TEST_SUB_ID, BUNDLE_NAME_TEST);
    RdbSubscriberManager::GetInstance().Clear();
    uint32_t callerTokenId1 = 0x2001;
    uint32_t callerTokenId2 = 0x2002;
    auto executorPool = std::make_shared<ExecutorPool>(1, 1);
    ASSERT_NE(executorPool, nullptr);

    auto context1 = std::make_shared<Context>(DATA_SHARE_SUBSCRIBE_TEST_URI);
    context1->visitedUserId = USER_TEST;
    context1->callerTokenId = callerTokenId1;
    sptr<RdbObserverMockTest> observer1 = new (std::nothrow) RdbObserverMockTest();
    ASSERT_NE(observer1, nullptr);

    auto result1 = RdbSubscriberManager::GetInstance().Add(key, observer1, context1, executorPool);
    EXPECT_EQ(result1, DataShare::E_OK);
    EXPECT_EQ(RdbSubscriberManager::GetInstance().GetEnableObserverCount(key), 1);

    auto context2 = std::make_shared<Context>(DATA_SHARE_SUBSCRIBE_TEST_URI);
    context2->visitedUserId = USER_TEST;
    context2->callerTokenId = callerTokenId2;
    sptr<RdbObserverMockTest> observer2 = new (std::nothrow) RdbObserverMockTest();
    ASSERT_NE(observer2, nullptr);
    auto result2 = RdbSubscriberManager::GetInstance().Add(key, observer2, context2, executorPool);
    EXPECT_EQ(result2, DataShare::E_OK);
    EXPECT_EQ(RdbSubscriberManager::GetInstance().GetEnableObserverCount(key), 2);

    RdbSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest AddRdbSubscriberDifferentFirstCallerTokenId end");
}

/**
* @tc.name: EmitAbortedWhenLoadDataInfoFailed
* @tc.desc: test Emit aborts when LoadConfigDataInfoStrategy failed, no scheduler task is started
* @tc.type: FUNC
* @tc.require:
*/
HWTEST_F(DataShareSubscriberManagersTest, EmitAbortedWhenLoadDataInfoFailed, TestSize.Level1)
{
    // Metadata of the proxy uri is absent in test env, LoadConfigDataInfoStrategy fails on emit.
    // Use a subscriber id not used by other cases to keep scheduler status clean.
    constexpr int64_t subscriberId = 200;
    auto context = std::make_shared<Context>(DATA_SHARE_SUBSCRIBE_TEST_URI);
    RdbSubscriberManager::GetInstance().Emit(DATA_SHARE_SUBSCRIBE_TEST_URI, context);
    RdbSubscriberManager::GetInstance().Emit(DATA_SHARE_SUBSCRIBE_TEST_URI, subscriberId, BUNDLE_NAME_TEST,
        context);
    DataShare::Key key(DATA_SHARE_SUBSCRIBE_TEST_URI, subscriberId, BUNDLE_NAME_TEST);
    // Emit should abort before SchedulerManager::Start, so the key is never registered.
    EXPECT_FALSE(SchedulerManager::GetInstance().GetSchedulerStatus(key));
}

/**
* @tc.name: PublishedDataKeyIsSameDataDiffTokenId
* @tc.desc: IsSameData returns true for same data fields but different tokenId, operator== returns false
* @tc.type: FUNC
* @tc.require: tokenId is part of PublishedDataKey identity but IsSameData ignores it
* @tc.author: agent
*/
HWTEST_F(DataShareSubscriberManagersTest, PublishedDataKeyIsSameDataDiffTokenId, TestSize.Level1)
{
    DataShare::PublishedDataKey key1(DATA_SHARE_URI_TEST, BUNDLE_NAME_TEST, TEST_SUB_ID, 0x2001);
    DataShare::PublishedDataKey key2(DATA_SHARE_URI_TEST, BUNDLE_NAME_TEST, TEST_SUB_ID, 0x2002);
    EXPECT_TRUE(key1.IsSameData(key2));
    EXPECT_FALSE(key1 == key2);
    EXPECT_TRUE(key1 != key2);
    EXPECT_TRUE(key1 < key2);
    EXPECT_FALSE(key2 < key1);
}

/**
* @tc.name: GetCountAcrossTokenIds
* @tc.desc: GetCount sums observers across different tokenId entries sharing the same published data
* @tc.type: FUNC
* @tc.require: GetCount uses IsSameData to count subscribers across callers
* @tc.author: agent
*/
HWTEST_F(DataShareSubscriberManagersTest, GetCountAcrossTokenIds, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest GetCountAcrossTokenIds start");
    PublishedDataSubscriberManager::GetInstance().Clear();
    PublishedDataKey key1(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID, 0x2001);
    PublishedDataKey key2(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID, 0x2002);
    sptr<PublishedDataObserverMockTest> observer1 = new (std::nothrow) PublishedDataObserverMockTest();
    ASSERT_NE(observer1, nullptr);
    sptr<PublishedDataObserverMockTest> observer2 = new (std::nothrow) PublishedDataObserverMockTest();
    ASSERT_NE(observer2, nullptr);

    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Add(key1, observer1, 0x2001, USER_TEST), DataShare::E_OK);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(key1), 1);

    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Add(key2, observer2, 0x2002, USER_TEST), DataShare::E_OK);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(key1), 2);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(key2), 2);

    PublishedDataSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest GetCountAcrossTokenIds end");
}

/**
* @tc.name: SetObserversNotifiedOnEnabledAcrossTokenIds
* @tc.desc: SetObserversNotifiedOnEnabled marks disabled observers across tokenId entries via IsSameData
* @tc.type: FUNC
* @tc.require: SetObserversNotifiedOnEnabled matches by IsSameData across callers
* @tc.author: agent
*/
HWTEST_F(DataShareSubscriberManagersTest, SetObserversNotifiedOnEnabledAcrossTokenIds, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest SetObserversNotifiedOnEnabledAcrossTokenIds start");
    PublishedDataSubscriberManager::GetInstance().Clear();
    PublishedDataKey key1(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID, 0x2001);
    PublishedDataKey key2(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID, 0x2002);
    sptr<PublishedDataObserverMockTest> observer1 = new (std::nothrow) PublishedDataObserverMockTest();
    ASSERT_NE(observer1, nullptr);
    sptr<PublishedDataObserverMockTest> observer2 = new (std::nothrow) PublishedDataObserverMockTest();
    ASSERT_NE(observer2, nullptr);

    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Add(key1, observer1, 0x2001, USER_TEST), DataShare::E_OK);
    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Add(key2, observer2, 0x2002, USER_TEST), DataShare::E_OK);
    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Disable(key1, 0x2001), DataShare::E_OK);
    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Disable(key2, 0x2002), DataShare::E_OK);

    std::vector<PublishedDataKey> publishedKeys;
    publishedKeys.emplace_back(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID);
    PublishedDataSubscriberManager::GetInstance().SetObserversNotifiedOnEnabled(publishedKeys);

    EXPECT_TRUE(PublishedDataSubscriberManager::GetInstance().IsNotifyOnEnabled(key1, 0x2001));
    EXPECT_TRUE(PublishedDataSubscriberManager::GetInstance().IsNotifyOnEnabled(key2, 0x2002));

    PublishedDataSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest SetObserversNotifiedOnEnabledAcrossTokenIds end");
}

/**
* @tc.name: PublishedDataKeyOperatorLessDiffSubscriberId
* @tc.desc: test PublishedDataKey operator< with different subscriberId to cover subscriberId comparison branches
* @tc.type: FUNC
* @tc.require: cover operator< subscriberId < and rhs.subscriberId < true branches
* @tc.author: agent
*/
HWTEST_F(DataShareSubscriberManagersTest, PublishedDataKeyOperatorLessDiffSubscriberId, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest PublishedDataKeyOperatorLessDiffSubscriberId start");
    constexpr int64_t lowSubId = 50;
    constexpr int64_t highSubId = 100;
    DataShare::PublishedDataKey keyLow(DATA_SHARE_URI_TEST, BUNDLE_NAME_TEST, lowSubId);
    DataShare::PublishedDataKey keyHigh(DATA_SHARE_URI_TEST, BUNDLE_NAME_TEST, highSubId);

    // keyLow.subscriberId < keyHigh.subscriberId → true
    EXPECT_TRUE(keyLow < keyHigh);
    // keyHigh.subscriberId > keyLow.subscriberId → rhs.subscriberId < subscriberId is true → returns false
    EXPECT_FALSE(keyHigh < keyLow);

    // Verify consistency of relational operators
    EXPECT_TRUE(keyHigh > keyLow);
    EXPECT_FALSE(keyLow > keyHigh);
    EXPECT_TRUE(keyLow <= keyHigh);
    EXPECT_TRUE(keyHigh >= keyLow);
    EXPECT_FALSE(keyLow == keyHigh);
    EXPECT_TRUE(keyLow != keyHigh);
    ZLOGI("DataShareSubscriberManagersTest PublishedDataKeyOperatorLessDiffSubscriberId end");
}

/**
* @tc.name: GetCountWithNonMatchingSubscriber
* @tc.desc: GetCount with a non-matching cache entry to cover IsSameData false branch
* @tc.type: FUNC
* @tc.require: cover GetCount if (cacheKey.IsSameData(key)) false branch
* @tc.author: agent
*/
HWTEST_F(DataShareSubscriberManagersTest, GetCountWithNonMatchingSubscriber, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest GetCountWithNonMatchingSubscriber start");
    PublishedDataSubscriberManager::GetInstance().Clear();

    PublishedDataKey key1(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID, 0x2001);
    PublishedDataKey key2("datashareproxy://com.acts.ohos.data.other/test", "ohos.other.demo", 200, 0x2002);
    sptr<PublishedDataObserverMockTest> observer1 = new (std::nothrow) PublishedDataObserverMockTest();
    ASSERT_NE(observer1, nullptr);
    sptr<PublishedDataObserverMockTest> observer2 = new (std::nothrow) PublishedDataObserverMockTest();
    ASSERT_NE(observer2, nullptr);

    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Add(key1, observer1, 0x2001, USER_TEST), DataShare::E_OK);
    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Add(key2, observer2, 0x2002, USER_TEST), DataShare::E_OK);

    // ForEach iterates both cache entries; key2 does not match key1 via IsSameData (covers false branch)
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(key1), 1);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(key2), 1);

    PublishedDataSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest GetCountWithNonMatchingSubscriber end");
}

/**
* @tc.name: SetObserversNotifiedOnEnabledNonMatchingAndDisabled
* @tc.desc: SetObserversNotifiedOnEnabled with a non-matching cache entry and a disabled node
* @tc.type: FUNC
* @tc.require: cover std::any_of false branch and !node.enabled true branch
* @tc.author: agent
*/
HWTEST_F(DataShareSubscriberManagersTest, SetObserversNotifiedOnEnabledNonMatchingAndDisabled, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest SetObserversNotifiedOnEnabledNonMatchingAndDisabled start");
    PublishedDataSubscriberManager::GetInstance().Clear();

    PublishedDataKey key1(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID, 0x2001);
    PublishedDataKey key2("datashareproxy://com.acts.ohos.data.other/test", "ohos.other.demo", 200, 0x2002);
    sptr<PublishedDataObserverMockTest> observer1 = new (std::nothrow) PublishedDataObserverMockTest();
    ASSERT_NE(observer1, nullptr);
    sptr<PublishedDataObserverMockTest> observer2 = new (std::nothrow) PublishedDataObserverMockTest();
    ASSERT_NE(observer2, nullptr);

    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Add(key1, observer1, 0x2001, USER_TEST), DataShare::E_OK);
    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Add(key2, observer2, 0x2002, USER_TEST), DataShare::E_OK);
    // Disable key1 so that !node.enabled is true when SetObserversNotifiedOnEnabled iterates
    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Disable(key1, 0x2001), DataShare::E_OK);

    // keys vector only matches key1, not key2
    std::vector<PublishedDataKey> publishedKeys;
    publishedKeys.emplace_back(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID);
    PublishedDataSubscriberManager::GetInstance().SetObserversNotifiedOnEnabled(publishedKeys);

    // key1 was disabled and matched → isNotifyOnEnabled set to true (covers line 237 true branch)
    EXPECT_TRUE(PublishedDataSubscriberManager::GetInstance().IsNotifyOnEnabled(key1, 0x2001));
    // key2 was not matched by any_of → isNotifyOnEnabled not set (covers line 235 false branch)
    EXPECT_FALSE(PublishedDataSubscriberManager::GetInstance().IsNotifyOnEnabled(key2, 0x2002));

    PublishedDataSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest SetObserversNotifiedOnEnabledNonMatchingAndDisabled end");
}

/**
* @tc.name: EmitPublishedDataWithCache
* @tc.desc: Emit with subscribers in cache to cover ForEach lambda branches in Emit
* @tc.type: FUNC
* @tc.require: cover Emit if (!key.IsSameData(data) || publishedResult.count(key) != 0) branches
* @tc.author: agent
*/
HWTEST_F(DataShareSubscriberManagersTest, EmitPublishedDataWithCache, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest EmitPublishedDataWithCache start");
    PublishedDataSubscriberManager::GetInstance().Clear();

    PublishedDataKey cacheKey(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID, 0x2001);
    sptr<PublishedDataObserverMockTest> observer = new (std::nothrow) PublishedDataObserverMockTest();
    ASSERT_NE(observer, nullptr);
    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Add(cacheKey, observer, 0x2001, USER_TEST),
        DataShare::E_OK);

    // keys vector contains a non-matching key first, then the matching key
    std::vector<PublishedDataKey> keys;
    keys.emplace_back("datashareproxy://com.acts.ohos.data.other/test", "ohos.other.demo", 200);
    keys.emplace_back(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID);

    // Emit iterates cache; for cacheKey, inner loop:
    //   - nonMatchingKey: !IsSameData true → continue (covers branch 1)
    //   - matchingKey: both conditions false → proceed to Query (covers branch 2 false + branch 4)
    PublishedDataSubscriberManager::GetInstance().Emit(keys, USER_TEST, BUNDLE_NAME_TEST);

    // Subscriber should still be in cache after Emit
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(cacheKey), 1);

    PublishedDataSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest EmitPublishedDataWithCache end");
}

/**
 * @tc.name: EmitWithUserIdMetaDataHasObserver
 * @tc.desc: Emit(proxyURI, userId, metaData, accountId) with matching observers → Notify called with accountId
 * @tc.type: FUNC
 * @tc.step:
 *   1. Add an observer to rdbCache_ with proxy URI
 *   2. Call Emit with same proxy URI and accountId=5
 *   3. Verify hasObserver true → Notify path exercised (Notify may fail on template, branch still covered)
 * @tc.author: agent
 */
HWTEST_F(DataShareSubscriberManagersTest, EmitWithUserIdMetaDataHasObserver, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest EmitWithUserIdMetaDataHasObserver start");
    RdbSubscriberManager::GetInstance().Clear();
    auto context = std::make_shared<Context>(DATA_SHARE_SUBSCRIBE_TEST_URI);
    context->visitedUserId = USER_TEST;
    context->callerTokenId = 0x2001;
    DataShare::Key key(DATA_SHARE_SUBSCRIBE_TEST_URI, TEST_SUB_ID, BUNDLE_NAME_TEST);
    auto executorPool = std::make_shared<ExecutorPool>(1, 1);
    ASSERT_NE(executorPool, nullptr);
    sptr<RdbObserverMockTest> observer = new (std::nothrow) RdbObserverMockTest();
    ASSERT_NE(observer, nullptr);
    auto result = RdbSubscriberManager::GetInstance().Add(key, observer, context, executorPool);
    EXPECT_EQ(result, DataShare::E_OK);
    EXPECT_EQ(RdbSubscriberManager::GetInstance().GetEnableObserverCount(key), 1);

    DistributedData::StoreMetaData metaData;
    metaData.tokenId = 0;
    metaData.dataDir = "rdbPath";
    // proxy URI with matching observer → hasObserver true → Notify called with accountId=5
    RdbSubscriberManager::GetInstance().Emit(DATA_SHARE_SUBSCRIBE_TEST_URI, USER_TEST, metaData, 5);

    RdbSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest EmitWithUserIdMetaDataHasObserver end");
}

/**
 * @tc.name: EmitWithUserIdMetaDataUriMismatch
 * @tc.desc: Emit(proxyURI, userId, metaData, accountId) with empty cache and with observers for a different URI
 *           → ForEach not called or key.uri != uri → skip, hasObserver stays false → early return
 * @tc.type: FUNC
 * @tc.step:
 *   1. Empty cache: call Emit with proxy URI → ForEach not called, hasObserver false → early return
 *   2. Add observer under a different proxy URI
 *   3. Call Emit with DATA_SHARE_SUBSCRIBE_TEST_URI → ForEach called, key.uri != uri → skip → early return
 *   4. Verify observer count unchanged (Emit did not modify cache)
 * @tc.author: agent
 */
HWTEST_F(DataShareSubscriberManagersTest, EmitWithUserIdMetaDataUriMismatch, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest EmitWithUserIdMetaDataUriMismatch start");
    RdbSubscriberManager::GetInstance().Clear();
    DistributedData::StoreMetaData metaData;
    metaData.tokenId = 0;
    metaData.dataDir = "rdbPath";

    RdbSubscriberManager::GetInstance().Emit(DATA_SHARE_SUBSCRIBE_TEST_URI, USER_TEST, metaData, 5);

    std::string otherUri = "datashareproxy://com.other.mismatch/test";
    auto context = std::make_shared<Context>(otherUri);
    context->visitedUserId = USER_TEST;
    context->callerTokenId = 0x2001;
    DataShare::Key key(otherUri, TEST_SUB_ID, BUNDLE_NAME_TEST);
    auto executorPool = std::make_shared<ExecutorPool>(1, 1);
    ASSERT_NE(executorPool, nullptr);
    sptr<RdbObserverMockTest> observer = new (std::nothrow) RdbObserverMockTest();
    ASSERT_NE(observer, nullptr);
    auto result = RdbSubscriberManager::GetInstance().Add(key, observer, context, executorPool);
    EXPECT_EQ(result, DataShare::E_OK);

    RdbSubscriberManager::GetInstance().Emit(DATA_SHARE_SUBSCRIBE_TEST_URI, USER_TEST, metaData, 5);

    EXPECT_EQ(RdbSubscriberManager::GetInstance().GetEnableObserverCount(key), 1);

    RdbSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest EmitWithUserIdMetaDataUriMismatch end");
}

/**
 * @tc.name: IsQuotaExceeded_BoundaryCount_CorrectDecision
 * @tc.desc: Verify IsQuotaExceeded decides per-caller and total limits independently
 * @tc.type: FUNC
 * @tc.require: subscriber quota limits
 * @tc.author: agent
 */
HWTEST_F(DataShareSubscriberManagersTest, IsQuotaExceeded_BoundaryCount_CorrectDecision, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest IsQuotaExceeded_BoundaryCount_CorrectDecision start");
    EXPECT_FALSE(IsQuotaExceeded(MAX_SUBSCRIPTIONS_PER_CALLER - 1, MAX_TOTAL_SUBSCRIPTIONS - 1));
    EXPECT_TRUE(IsQuotaExceeded(MAX_SUBSCRIPTIONS_PER_CALLER, 0));
    EXPECT_TRUE(IsQuotaExceeded(0, MAX_TOTAL_SUBSCRIPTIONS));
    EXPECT_TRUE(IsQuotaExceeded(MAX_SUBSCRIPTIONS_PER_CALLER + 1, MAX_TOTAL_SUBSCRIPTIONS + 1));
    ZLOGI("DataShareSubscriberManagersTest IsQuotaExceeded_BoundaryCount_CorrectDecision end");
}

/**
 * @tc.name: Add_CallerQuotaReached_ReturnErrorNoNewEntry
 * @tc.desc: Add rejects new nodes once the caller reaches MAX_SUBSCRIPTIONS_PER_CALLER
 * @tc.type: FUNC
 * @tc.require: OHPSIRT-2026-097139 subscriber quota
 * @tc.author: agent
 */
HWTEST_F(DataShareSubscriberManagersTest, Add_CallerQuotaReached_ReturnErrorNoNewEntry, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest Add_CallerQuotaReached_ReturnErrorNoNewEntry start");
    PublishedDataSubscriberManager::GetInstance().Clear();
    PublishedDataKey firstKey(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID);
    sptr<PublishedDataObserverMockTest> observer = new (std::nothrow) PublishedDataObserverMockTest();
    ASSERT_NE(observer, nullptr);
    for (uint64_t index = 0; index < MAX_SUBSCRIPTIONS_PER_CALLER; index++) {
        PublishedDataKey key(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID + index);
        ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Add(key, observer, 0x2001, USER_TEST),
            DataShare::E_OK);
    }
    PublishedDataKey overflowKey(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST,
        TEST_SUB_ID + MAX_SUBSCRIPTIONS_PER_CALLER);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().Add(overflowKey, observer, 0x2001, USER_TEST),
        DataShare::E_ERROR);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(overflowKey), 0);
    PublishedDataKey firstKeyDel(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID);
    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Delete(firstKeyDel, 0x2001), DataShare::E_OK);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().Add(overflowKey, observer, 0x2001, USER_TEST),
        DataShare::E_OK);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(overflowKey), 1);
    PublishedDataSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest Add_CallerQuotaReached_ReturnErrorNoNewEntry end");
}

/**
 * @tc.name: Add_QuotaFullResubscribeExistingKey_UpdateSuccess
 * @tc.desc: Re-subscribing an existing key at quota must refresh the node instead of being rejected
 * @tc.type: FUNC
 * @tc.require: OHPSIRT-2026-097139 subscriber quota
 * @tc.author: agent
 */
HWTEST_F(DataShareSubscriberManagersTest, Add_QuotaFullResubscribeExistingKey_UpdateSuccess, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest Add_QuotaFullResubscribeExistingKey_UpdateSuccess start");
    PublishedDataSubscriberManager::GetInstance().Clear();
    PublishedDataKey firstKey(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID);
    sptr<PublishedDataObserverMockTest> observer1 = new (std::nothrow) PublishedDataObserverMockTest();
    ASSERT_NE(observer1, nullptr);
    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Add(firstKey, observer1, 0x2001, USER_TEST),
        DataShare::E_OK);
    for (uint64_t index = 1; index < MAX_SUBSCRIPTIONS_PER_CALLER; index++) {
        PublishedDataKey key(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID + index);
        ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Add(key, observer1, 0x2001, USER_TEST),
            DataShare::E_OK);
    }
    sptr<PublishedDataObserverMockTest> observer2 = new (std::nothrow) PublishedDataObserverMockTest();
    ASSERT_NE(observer2, nullptr);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().Add(firstKey, observer2, 0x2001, USER_TEST),
        DataShare::E_OK);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(firstKey), 1);
    PublishedDataSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest Add_QuotaFullResubscribeExistingKey_UpdateSuccess end");
}

/**
 * @tc.name: Delete_UnsubscribeAtQuota_ResubscribeSuccess
 * @tc.desc: Unsubscribing frees quota so a subsequent new-key subscribe succeeds
 * @tc.type: FUNC
 * @tc.require: OHPSIRT-2026-097139 subscriber quota
 * @tc.author: agent
 */
HWTEST_F(DataShareSubscriberManagersTest, Delete_UnsubscribeAtQuota_ResubscribeSuccess, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest Delete_UnsubscribeAtQuota_ResubscribeSuccess start");
    PublishedDataSubscriberManager::GetInstance().Clear();
    sptr<PublishedDataObserverMockTest> observer = new (std::nothrow) PublishedDataObserverMockTest();
    ASSERT_NE(observer, nullptr);
    PublishedDataKey firstKey(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID);
    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Add(firstKey, observer, 0x2001, USER_TEST),
        DataShare::E_OK);
    for (uint64_t index = 1; index < MAX_SUBSCRIPTIONS_PER_CALLER; index++) {
        PublishedDataKey key(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID + index);
        ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Add(key, observer, 0x2001, USER_TEST),
            DataShare::E_OK);
    }
    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Delete(firstKey, 0x2001), DataShare::E_OK);
    PublishedDataKey newKey(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST,
        TEST_SUB_ID + MAX_SUBSCRIPTIONS_PER_CALLER);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().Add(newKey, observer, 0x2001, USER_TEST),
        DataShare::E_OK);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(newKey), 1);
    PublishedDataSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest Delete_UnsubscribeAtQuota_ResubscribeSuccess end");
}

/**
 * @tc.name: OnObserverDied_RemoteObjectDied_RemoveAllNodes
 * @tc.desc: OnObserverDied removes every node bound to the died remote object across keys
 * @tc.type: FUNC
 * @tc.require: OHPSIRT-2026-097139 observer death recovery
 * @tc.author: agent
 */
HWTEST_F(DataShareSubscriberManagersTest, OnObserverDied_RemoteObjectDied_RemoveAllNodes, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest OnObserverDied_RemoteObjectDied_RemoveAllNodes start");
    PublishedDataSubscriberManager::GetInstance().Clear();
    sptr<TestRemoteStub> remoteObj = new (std::nothrow) TestRemoteStub();
    ASSERT_NE(remoteObj, nullptr);
    sptr<PublishedDataObserverWithObjectMock> observer = new (std::nothrow)
        PublishedDataObserverWithObjectMock(remoteObj);
    ASSERT_NE(observer, nullptr);
    PublishedDataKey key1(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID);
    PublishedDataKey key2("datashareproxy://com.acts.ohos.data.subscribermanagertest/other", BUNDLE_NAME_TEST,
        TEST_SUB_ID);
    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Add(key1, observer, 0x2001, USER_TEST),
        DataShare::E_OK);
    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Add(key2, observer, 0x2002, USER_TEST),
        DataShare::E_OK);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(key1), 1);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(key2), 1);

    PublishedDataSubscriberManager::GetInstance().OnObserverDied(remoteObj);

    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(key1), 0);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(key2), 0);
    PublishedDataSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest OnObserverDied_RemoteObjectDied_RemoveAllNodes end");
}

/**
 * @tc.name: Delete_TokenId_UninstallCleanupAllEntries
 * @tc.desc: Delete(tokenId) removes every node the token registered regardless of pid
 * @tc.type: FUNC
 * @tc.require: OHPSIRT-2026-097139 uninstall cleanup
 * @tc.author: agent
 */
HWTEST_F(DataShareSubscriberManagersTest, Delete_TokenId_UninstallCleanupAllEntries, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest Delete_TokenId_UninstallCleanupAllEntries start");
    PublishedDataSubscriberManager::GetInstance().Clear();
    uint32_t callerTokenId = IPCSkeleton::GetCallingTokenID();
    sptr<PublishedDataObserverMockTest> observer = new (std::nothrow) PublishedDataObserverMockTest();
    ASSERT_NE(observer, nullptr);
    PublishedDataKey key1(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID, callerTokenId);
    PublishedDataKey key2("datashareproxy://com.acts.ohos.data.subscribermanagertest/other", BUNDLE_NAME_TEST,
        TEST_SUB_ID + 1, callerTokenId);
    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Add(key1, observer, 0x2001, USER_TEST),
        DataShare::E_OK);
    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Add(key2, observer, 0x2002, USER_TEST),
        DataShare::E_OK);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(key1), 1);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(key2), 1);

    PublishedDataSubscriberManager::GetInstance().Delete(callerTokenId);

    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(key1), 0);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(key2), 0);
    PublishedDataSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest Delete_TokenId_UninstallCleanupAllEntries end");
}

/**
 * @tc.name: ProxyAdd_CallerQuotaReached_ReturnErrorNoNewEntry
 * @tc.desc: ProxyDataSubscriberManager Add rejects new nodes once the caller reaches the quota
 * @tc.type: FUNC
 * @tc.require: OHPSIRT-2026-097139 subscriber quota
 * @tc.author: agent
 */
HWTEST_F(DataShareSubscriberManagersTest, ProxyAdd_CallerQuotaReached_ReturnErrorNoNewEntry,
    TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest ProxyAdd_CallerQuotaReached_ReturnErrorNoNewEntry start");
    ProxyDataSubscriberManager::GetInstance().Clear();
    BundleInfo callerBundleInfo = { BUNDLE_NAME_TEST, "appIdentifier", USER_TEST, 0, 0x3001 };
    sptr<ProxyDataObserverMockTest> observer = new (std::nothrow) ProxyDataObserverMockTest();
    ASSERT_NE(observer, nullptr);
    for (uint64_t index = 0; index < MAX_SUBSCRIPTIONS_PER_CALLER; index++) {
        ProxyDataKey key("datashareproxy://com.acts.ohos.data.subscribermanagertest/p" + std::to_string(index),
            BUNDLE_NAME_TEST);
        ASSERT_EQ(ProxyDataSubscriberManager::GetInstance().Add(key, observer, callerBundleInfo),
            DataProxyErrorCode::SUCCESS);
    }
    ProxyDataKey overflowKey(
        "datashareproxy://com.acts.ohos.data.subscribermanagertest/p_overflow", BUNDLE_NAME_TEST);
    EXPECT_EQ(ProxyDataSubscriberManager::GetInstance().Add(overflowKey, observer, callerBundleInfo),
        DataProxyErrorCode::INNER_ERROR);
    int32_t userId = USER_TEST;
    EXPECT_EQ(ProxyDataSubscriberManager::GetInstance().Delete(overflowKey, userId),
        DataProxyErrorCode::URI_NOT_EXIST);
    BundleInfo otherCallerBundleInfo = { BUNDLE_NAME_TEST, "appIdentifier", USER_TEST, 0, 0x4001 };
    EXPECT_EQ(ProxyDataSubscriberManager::GetInstance().Add(overflowKey, observer, otherCallerBundleInfo),
        DataProxyErrorCode::SUCCESS);
    ProxyDataSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest ProxyAdd_CallerQuotaReached_ReturnErrorNoNewEntry end");
}

/**
 * @tc.name: ProxyDelete_TokenId_UninstallCleanupAllEntries
 * @tc.desc: ProxyDataSubscriberManager Delete(tokenId) removes every node the token registered
 * @tc.type: FUNC
 * @tc.require: OHPSIRT-2026-097139 uninstall cleanup
 * @tc.author: agent
 */
HWTEST_F(DataShareSubscriberManagersTest, ProxyDelete_TokenId_UninstallCleanupAllEntries, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest ProxyDelete_TokenId_UninstallCleanupAllEntries start");
    ProxyDataSubscriberManager::GetInstance().Clear();
    BundleInfo callerBundleInfo = { BUNDLE_NAME_TEST, "appIdentifier", USER_TEST, 0, 0x3001 };
    sptr<ProxyDataObserverMockTest> observer = new (std::nothrow) ProxyDataObserverMockTest();
    ASSERT_NE(observer, nullptr);
    ProxyDataKey key1("datashareproxy://com.acts.ohos.data.subscribermanagertest/a", BUNDLE_NAME_TEST);
    ProxyDataKey key2("datashareproxy://com.acts.ohos.data.subscribermanagertest/b", BUNDLE_NAME_TEST);
    ASSERT_EQ(ProxyDataSubscriberManager::GetInstance().Add(key1, observer, callerBundleInfo),
        DataProxyErrorCode::SUCCESS);
    ASSERT_EQ(ProxyDataSubscriberManager::GetInstance().Add(key2, observer, callerBundleInfo),
        DataProxyErrorCode::SUCCESS);

    ProxyDataSubscriberManager::GetInstance().Delete(callerBundleInfo.tokenId);

    int32_t userId = USER_TEST;
    EXPECT_EQ(ProxyDataSubscriberManager::GetInstance().Delete(key1, userId), DataProxyErrorCode::URI_NOT_EXIST);
    EXPECT_EQ(ProxyDataSubscriberManager::GetInstance().Delete(key2, userId), DataProxyErrorCode::URI_NOT_EXIST);
    ProxyDataSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest ProxyDelete_TokenId_UninstallCleanupAllEntries end");
}

/**
 * @tc.name: ProxyOnObserverDied_RemoteObjectDied_RemoveAllNodes
 * @tc.desc: ProxyDataSubscriberManager OnObserverDied removes every node bound to the died object
 * @tc.type: FUNC
 * @tc.require: OHPSIRT-2026-097139 observer death recovery
 * @tc.author: agent
 */
HWTEST_F(DataShareSubscriberManagersTest, ProxyOnObserverDied_RemoteObjectDied_RemoveAllNodes,
    TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest ProxyOnObserverDied_RemoteObjectDied_RemoveAllNodes start");
    ProxyDataSubscriberManager::GetInstance().Clear();
    sptr<TestRemoteStub> remoteObj = new (std::nothrow) TestRemoteStub();
    ASSERT_NE(remoteObj, nullptr);
    sptr<ProxyDataObserverMockTest> observer = new (std::nothrow) ProxyDataObserverMockTest(remoteObj);
    ASSERT_NE(observer, nullptr);
    BundleInfo callerBundleInfo = { BUNDLE_NAME_TEST, "appIdentifier", USER_TEST, 0, 0x3001 };
    ProxyDataKey key1("datashareproxy://com.acts.ohos.data.subscribermanagertest/a", BUNDLE_NAME_TEST);
    ProxyDataKey key2("datashareproxy://com.acts.ohos.data.subscribermanagertest/b", BUNDLE_NAME_TEST);
    ASSERT_EQ(ProxyDataSubscriberManager::GetInstance().Add(key1, observer, callerBundleInfo),
        DataProxyErrorCode::SUCCESS);
    ASSERT_EQ(ProxyDataSubscriberManager::GetInstance().Add(key2, observer, callerBundleInfo),
        DataProxyErrorCode::SUCCESS);

    ProxyDataSubscriberManager::GetInstance().OnObserverDied(remoteObj);

    int32_t userId = USER_TEST;
    EXPECT_EQ(ProxyDataSubscriberManager::GetInstance().Delete(key1, userId), DataProxyErrorCode::URI_NOT_EXIST);
    EXPECT_EQ(ProxyDataSubscriberManager::GetInstance().Delete(key2, userId), DataProxyErrorCode::URI_NOT_EXIST);
    ProxyDataSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest ProxyOnObserverDied_RemoteObjectDied_RemoveAllNodes end");
}

/**
 * @tc.name: Add_SameObserverResubscribeExistingKey_NodeCountUnchanged
 * @tc.desc: Re-subscribing an existing key with the same observer refreshes the node and
 *           skips both death-notification register and unregister
 * @tc.type: FUNC
 * @tc.require: OHPSIRT-2026-097139 branch coverage
 * @tc.author: agent
 */
HWTEST_F(DataShareSubscriberManagersTest, Add_SameObserverResubscribeExistingKey_NodeCountUnchanged, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest Add_SameObserverResubscribeExistingKey_NodeCountUnchanged start");
    PublishedDataSubscriberManager::GetInstance().Clear();
    sptr<TestRemoteStubSupportDeath> remoteObj = new (std::nothrow) TestRemoteStubSupportDeath();
    ASSERT_NE(remoteObj, nullptr);
    sptr<PublishedDataObserverWithObjectMock> observer = new (std::nothrow)
        PublishedDataObserverWithObjectMock(remoteObj);
    ASSERT_NE(observer, nullptr);
    PublishedDataKey key(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID);
    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Add(key, observer, 0x2701, USER_TEST),
        DataShare::E_OK);
    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Add(key, observer, 0x2701, USER_TEST),
        DataShare::E_OK);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(key), 1);
    EXPECT_EQ(remoteObj->GetAddDeathCount(), 1);
    EXPECT_EQ(remoteObj->GetRemoveDeathCount(), 0);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().Delete(key, 0x2701), DataShare::E_OK);
    EXPECT_EQ(remoteObj->GetRemoveDeathCount(), 1);
    PublishedDataSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest Add_SameObserverResubscribeExistingKey_NodeCountUnchanged end");
}

/**
 * @tc.name: Add_ReplaceObserver_UnregisterOldRegisterNew
 * @tc.desc: Re-subscribing with a different observer unregisters the old death recipient
 *           and registers the new one
 * @tc.type: FUNC
 * @tc.require: OHPSIRT-2026-097139 branch coverage
 * @tc.author: agent
 */
HWTEST_F(DataShareSubscriberManagersTest, Add_ReplaceObserver_UnregisterOldRegisterNew, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest Add_ReplaceObserver_UnregisterOldRegisterNew start");
    PublishedDataSubscriberManager::GetInstance().Clear();
    sptr<TestRemoteStubSupportDeath> oldRemoteObj = new (std::nothrow) TestRemoteStubSupportDeath();
    ASSERT_NE(oldRemoteObj, nullptr);
    sptr<TestRemoteStubSupportDeath> newRemoteObj = new (std::nothrow) TestRemoteStubSupportDeath();
    ASSERT_NE(newRemoteObj, nullptr);
    sptr<PublishedDataObserverWithObjectMock> oldObserver = new (std::nothrow)
        PublishedDataObserverWithObjectMock(oldRemoteObj);
    ASSERT_NE(oldObserver, nullptr);
    sptr<PublishedDataObserverWithObjectMock> newObserver = new (std::nothrow)
        PublishedDataObserverWithObjectMock(newRemoteObj);
    ASSERT_NE(newObserver, nullptr);
    PublishedDataKey key(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID);
    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Add(key, oldObserver, 0x2801, USER_TEST),
        DataShare::E_OK);
    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Add(key, newObserver, 0x2801, USER_TEST),
        DataShare::E_OK);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(key), 1);
    EXPECT_EQ(oldRemoteObj->GetAddDeathCount(), 1);
    EXPECT_EQ(oldRemoteObj->GetRemoveDeathCount(), 1);
    EXPECT_EQ(newRemoteObj->GetAddDeathCount(), 1);
    EXPECT_EQ(newRemoteObj->GetRemoveDeathCount(), 0);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().Delete(key, 0x2801), DataShare::E_OK);
    EXPECT_EQ(newRemoteObj->GetRemoveDeathCount(), 1);
    PublishedDataSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest Add_ReplaceObserver_UnregisterOldRegisterNew end");
}

/**
 * @tc.name: Add_QuotaFullOtherCallerSubscribesExistingKey_ReturnErrorKeepEntry
 * @tc.desc: When the quota is full, subscribing a key already held by another first caller
 *           fails without wiping the existing entry
 * @tc.type: FUNC
 * @tc.require: OHPSIRT-2026-097139 branch coverage
 * @tc.author: agent
 */
HWTEST_F(DataShareSubscriberManagersTest, Add_QuotaFullOtherCallerSubscribesExistingKey_ReturnErrorKeepEntry,
    TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest Add_QuotaFullOtherCallerSubscribesExistingKey_ReturnErrorKeepEntry start");
    PublishedDataSubscriberManager::GetInstance().Clear();
    sptr<PublishedDataObserverMockTest> observer = new (std::nothrow) PublishedDataObserverMockTest();
    ASSERT_NE(observer, nullptr);
    PublishedDataKey firstKey(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID);
    for (uint64_t index = 0; index < MAX_SUBSCRIPTIONS_PER_CALLER; index++) {
        PublishedDataKey key(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID + index);
        ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Add(key, observer, 0x2901, USER_TEST),
            DataShare::E_OK);
    }
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().Add(firstKey, observer, 0x2999, USER_TEST),
        DataShare::E_ERROR);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(firstKey), 1);
    PublishedDataSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest Add_QuotaFullOtherCallerSubscribesExistingKey_ReturnErrorKeepEntry end");
}

/**
 * @tc.name: Add_NullObserver_SubscribeSuccessNoDeathRegistration
 * @tc.desc: Subscribing with a null observer still succeeds and deleting it later is safe
 * @tc.type: FUNC
 * @tc.require: OHPSIRT-2026-097139 branch coverage
 * @tc.author: agent
 */
HWTEST_F(DataShareSubscriberManagersTest, Add_NullObserver_SubscribeSuccessNoDeathRegistration, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest Add_NullObserver_SubscribeSuccessNoDeathRegistration start");
    PublishedDataSubscriberManager::GetInstance().Clear();
    PublishedDataKey key(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().Add(key, nullptr, 0x2A01, USER_TEST),
        DataShare::E_OK);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(key), 1);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().Delete(key, 0x2A01), DataShare::E_OK);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(key), 0);
    PublishedDataSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest Add_NullObserver_SubscribeSuccessNoDeathRegistration end");
}

/**
 * @tc.name: Delete_LastItem_UnregisterDeathNotification
 * @tc.desc: Unsubscribing one of two subscriptions keeps the death recipient; unsubscribing
 *           the last one removes it
 * @tc.type: FUNC
 * @tc.require: OHPSIRT-2026-097139 branch coverage
 * @tc.author: agent
 */
HWTEST_F(DataShareSubscriberManagersTest, Delete_LastItem_UnregisterDeathNotification, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest Delete_LastItem_UnregisterDeathNotification start");
    PublishedDataSubscriberManager::GetInstance().Clear();
    sptr<TestRemoteStubSupportDeath> remoteObj = new (std::nothrow) TestRemoteStubSupportDeath();
    ASSERT_NE(remoteObj, nullptr);
    sptr<PublishedDataObserverWithObjectMock> observer = new (std::nothrow)
        PublishedDataObserverWithObjectMock(remoteObj);
    ASSERT_NE(observer, nullptr);
    PublishedDataKey key1(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID);
    PublishedDataKey key2(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID + 1);
    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Add(key1, observer, 0x2B01, USER_TEST),
        DataShare::E_OK);
    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Add(key2, observer, 0x2B02, USER_TEST),
        DataShare::E_OK);
    EXPECT_EQ(remoteObj->GetAddDeathCount(), 1);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().Delete(key1, 0x2B01), DataShare::E_OK);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(key1), 0);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(key2), 1);
    EXPECT_EQ(remoteObj->GetRemoveDeathCount(), 0);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().Delete(key2, 0x2B02), DataShare::E_OK);
    EXPECT_EQ(remoteObj->GetRemoveDeathCount(), 1);
    PublishedDataSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest Delete_LastItem_UnregisterDeathNotification end");
}

/**
 * @tc.name: Delete_UnregisteredDeathObserver_UnsubscribeSuccess
 * @tc.desc: Unsubscribing an observer whose death-recipient registration failed is safe
 * @tc.type: FUNC
 * @tc.require: OHPSIRT-2026-097139 branch coverage
 * @tc.author: agent
 */
HWTEST_F(DataShareSubscriberManagersTest, Delete_UnregisteredDeathObserver_UnsubscribeSuccess, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest Delete_UnregisteredDeathObserver_UnsubscribeSuccess start");
    PublishedDataSubscriberManager::GetInstance().Clear();
    sptr<TestRemoteStub> remoteObj = new (std::nothrow) TestRemoteStub();
    ASSERT_NE(remoteObj, nullptr);
    sptr<PublishedDataObserverWithObjectMock> observer = new (std::nothrow)
        PublishedDataObserverWithObjectMock(remoteObj);
    ASSERT_NE(observer, nullptr);
    PublishedDataKey key(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID);
    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Add(key, observer, 0x2C01, USER_TEST),
        DataShare::E_OK);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(key), 1);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().Delete(key, 0x2C01), DataShare::E_OK);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(key), 0);
    PublishedDataSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest Delete_UnregisteredDeathObserver_UnsubscribeSuccess end");
}

/**
 * @tc.name: OnObserverDied_NullPtr_SubscriptionsUnchanged
 * @tc.desc: OnObserverDied with a null object returns directly and keeps subscriptions
 * @tc.type: FUNC
 * @tc.require: OHPSIRT-2026-097139 branch coverage
 * @tc.author: agent
 */
HWTEST_F(DataShareSubscriberManagersTest, OnObserverDied_NullPtr_SubscriptionsUnchanged, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest OnObserverDied_NullPtr_SubscriptionsUnchanged start");
    PublishedDataSubscriberManager::GetInstance().Clear();
    sptr<PublishedDataObserverMockTest> observer = new (std::nothrow) PublishedDataObserverMockTest();
    ASSERT_NE(observer, nullptr);
    PublishedDataKey key(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID);
    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Add(key, observer, 0x2D01, USER_TEST),
        DataShare::E_OK);
    PublishedDataSubscriberManager::GetInstance().OnObserverDied(nullptr);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(key), 1);
    PublishedDataSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest OnObserverDied_NullPtr_SubscriptionsUnchanged end");
}

/**
 * @tc.name: OnObserverDied_MixedObservers_CleanOnlyDiedEntries
 * @tc.desc: OnObserverDied removes only the nodes bound to the died object and keeps the
 *           null-observer node and other observers' nodes
 * @tc.type: FUNC
 * @tc.require: OHPSIRT-2026-097139 branch coverage
 * @tc.author: agent
 */
HWTEST_F(DataShareSubscriberManagersTest, OnObserverDied_MixedObservers_CleanOnlyDiedEntries, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest OnObserverDied_MixedObservers_CleanOnlyDiedEntries start");
    PublishedDataSubscriberManager::GetInstance().Clear();
    sptr<TestRemoteStub> diedObj = new (std::nothrow) TestRemoteStub();
    ASSERT_NE(diedObj, nullptr);
    sptr<TestRemoteStubSupportDeath> otherObj = new (std::nothrow) TestRemoteStubSupportDeath();
    ASSERT_NE(otherObj, nullptr);
    sptr<PublishedDataObserverWithObjectMock> diedObserver = new (std::nothrow)
        PublishedDataObserverWithObjectMock(diedObj);
    ASSERT_NE(diedObserver, nullptr);
    sptr<PublishedDataObserverWithObjectMock> otherObserver = new (std::nothrow)
        PublishedDataObserverWithObjectMock(otherObj);
    ASSERT_NE(otherObserver, nullptr);
    PublishedDataKey keyNull(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID);
    PublishedDataKey keyDied(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID + 1);
    PublishedDataKey keyOther(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID + 2);
    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Add(keyNull, nullptr, 0x2E01, USER_TEST),
        DataShare::E_OK);
    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Add(keyDied, diedObserver, 0x2E02, USER_TEST),
        DataShare::E_OK);
    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Add(keyOther, otherObserver, 0x2E03, USER_TEST),
        DataShare::E_OK);
    PublishedDataSubscriberManager::GetInstance().OnObserverDied(diedObj);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(keyNull), 1);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(keyDied), 0);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(keyOther), 1);
    PublishedDataSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest OnObserverDied_MixedObservers_CleanOnlyDiedEntries end");
}

/**
 * @tc.name: Clear_ActiveSubscriptions_UnregisterAllDeathRecipients
 * @tc.desc: Clear removes the death recipients of all registered observers
 * @tc.type: FUNC
 * @tc.require: OHPSIRT-2026-097139 branch coverage
 * @tc.author: agent
 */
HWTEST_F(DataShareSubscriberManagersTest, Clear_ActiveSubscriptions_UnregisterAllDeathRecipients, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest Clear_ActiveSubscriptions_UnregisterAllDeathRecipients start");
    PublishedDataSubscriberManager::GetInstance().Clear();
    sptr<TestRemoteStubSupportDeath> remoteObj = new (std::nothrow) TestRemoteStubSupportDeath();
    ASSERT_NE(remoteObj, nullptr);
    sptr<PublishedDataObserverWithObjectMock> observer = new (std::nothrow)
        PublishedDataObserverWithObjectMock(remoteObj);
    ASSERT_NE(observer, nullptr);
    PublishedDataKey key(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID);
    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Add(key, observer, 0x2F01, USER_TEST),
        DataShare::E_OK);
    EXPECT_EQ(remoteObj->GetAddDeathCount(), 1);
    PublishedDataSubscriberManager::GetInstance().Clear();
    EXPECT_EQ(remoteObj->GetRemoveDeathCount(), 1);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(key), 0);
    ZLOGI("DataShareSubscriberManagersTest Clear_ActiveSubscriptions_UnregisterAllDeathRecipients end");
}

/**
 * @tc.name: Delete_TokenId_FirstCallerUninstall_CleanupAllEntries
 * @tc.desc: Delete(tokenId) also matches nodes whose firstCallerTokenId equals the
 *           uninstalled token, and keeps other callers' nodes
 * @tc.type: FUNC
 * @tc.require: OHPSIRT-2026-097139 branch coverage
 * @tc.author: agent
 */
HWTEST_F(DataShareSubscriberManagersTest, Delete_TokenId_FirstCallerUninstall_CleanupAllEntries, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest Delete_TokenId_FirstCallerUninstall_CleanupAllEntries start");
    PublishedDataSubscriberManager::GetInstance().Clear();
    sptr<PublishedDataObserverMockTest> observer = new (std::nothrow) PublishedDataObserverMockTest();
    ASSERT_NE(observer, nullptr);
    PublishedDataKey key1(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID);
    PublishedDataKey key2(DATA_SHARE_SUBSCRIBE_TEST_URI, BUNDLE_NAME_TEST, TEST_SUB_ID + 1);
    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Add(key1, observer, 0x3001, USER_TEST),
        DataShare::E_OK);
    ASSERT_EQ(PublishedDataSubscriberManager::GetInstance().Add(key2, observer, 0x3002, USER_TEST),
        DataShare::E_OK);
    PublishedDataSubscriberManager::GetInstance().Delete(0x3001);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(key1), 0);
    EXPECT_EQ(PublishedDataSubscriberManager::GetInstance().GetCount(key2), 1);
    PublishedDataSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest Delete_TokenId_FirstCallerUninstall_CleanupAllEntries end");
}

/**
 * @tc.name: ProxyAdd_QuotaFullResubscribeExistingKey_ReturnErrorKeepEntry
 * @tc.desc: When the quota is full, re-subscribing an already subscribed key fails without
 *           wiping the existing entry
 * @tc.type: FUNC
 * @tc.require: OHPSIRT-2026-097139 branch coverage
 * @tc.author: agent
 */
HWTEST_F(DataShareSubscriberManagersTest, ProxyAdd_QuotaFullResubscribeExistingKey_ReturnErrorKeepEntry,
    TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest ProxyAdd_QuotaFullResubscribeExistingKey_ReturnErrorKeepEntry start");
    ProxyDataSubscriberManager::GetInstance().Clear();
    BundleInfo callerBundleInfo = { BUNDLE_NAME_TEST, "appIdentifier", USER_TEST, 0, 0x3101 };
    sptr<ProxyDataObserverMockTest> observer = new (std::nothrow) ProxyDataObserverMockTest();
    ASSERT_NE(observer, nullptr);
    for (uint64_t index = 0; index < MAX_SUBSCRIPTIONS_PER_CALLER; index++) {
        ProxyDataKey key("datashareproxy://com.acts.ohos.data.subscribermanagertest/p" + std::to_string(index),
            BUNDLE_NAME_TEST);
        ASSERT_EQ(ProxyDataSubscriberManager::GetInstance().Add(key, observer, callerBundleInfo),
            DataProxyErrorCode::SUCCESS);
    }
    ProxyDataKey firstKey("datashareproxy://com.acts.ohos.data.subscribermanagertest/p0", BUNDLE_NAME_TEST);
    EXPECT_EQ(ProxyDataSubscriberManager::GetInstance().Add(firstKey, observer, callerBundleInfo),
        DataProxyErrorCode::INNER_ERROR);
    int32_t userId = USER_TEST;
    EXPECT_EQ(ProxyDataSubscriberManager::GetInstance().Delete(firstKey, userId), DataProxyErrorCode::SUCCESS);
    ProxyDataSubscriberManager::GetInstance().Delete(0x3101);
    EXPECT_EQ(ProxyDataSubscriberManager::GetInstance().Delete(firstKey, userId),
        DataProxyErrorCode::URI_NOT_EXIST);
    ProxyDataSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest ProxyAdd_QuotaFullResubscribeExistingKey_ReturnErrorKeepEntry end");
}

/**
 * @tc.name: ProxyAdd_NullObserver_SubscribeSuccessNoDeathRegistration
 * @tc.desc: Subscribing with a null observer still succeeds and deleting it later is safe
 * @tc.type: FUNC
 * @tc.require: OHPSIRT-2026-097139 branch coverage
 * @tc.author: agent
 */
HWTEST_F(DataShareSubscriberManagersTest, ProxyAdd_NullObserver_SubscribeSuccessNoDeathRegistration, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest ProxyAdd_NullObserver_SubscribeSuccessNoDeathRegistration start");
    ProxyDataSubscriberManager::GetInstance().Clear();
    uint32_t callerTokenId = IPCSkeleton::GetCallingTokenID();
    BundleInfo callerBundleInfo = { BUNDLE_NAME_TEST, "appIdentifier", USER_TEST, 0, callerTokenId };
    ProxyDataKey key("datashareproxy://com.acts.ohos.data.subscribermanagertest/nullobserver",
        BUNDLE_NAME_TEST);
    EXPECT_EQ(ProxyDataSubscriberManager::GetInstance().Add(key, nullptr, callerBundleInfo),
        DataProxyErrorCode::SUCCESS);
    int32_t userId = USER_TEST;
    EXPECT_EQ(ProxyDataSubscriberManager::GetInstance().Delete(key, userId), DataProxyErrorCode::SUCCESS);
    EXPECT_EQ(ProxyDataSubscriberManager::GetInstance().Delete(key, userId),
        DataProxyErrorCode::URI_NOT_EXIST);
    ProxyDataSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest ProxyAdd_NullObserver_SubscribeSuccessNoDeathRegistration end");
}

/**
 * @tc.name: ProxyDelete_LastItem_UnregisterDeathNotification
 * @tc.desc: Unsubscribing one of two subscriptions keeps the death recipient; unsubscribing
 *           the last one removes it
 * @tc.type: FUNC
 * @tc.require: OHPSIRT-2026-097139 branch coverage
 * @tc.author: agent
 */
HWTEST_F(DataShareSubscriberManagersTest, ProxyDelete_LastItem_UnregisterDeathNotification, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest ProxyDelete_LastItem_UnregisterDeathNotification start");
    ProxyDataSubscriberManager::GetInstance().Clear();
    uint32_t callerTokenId = IPCSkeleton::GetCallingTokenID();
    BundleInfo callerBundleInfo = { BUNDLE_NAME_TEST, "appIdentifier", USER_TEST, 0, callerTokenId };
    sptr<TestRemoteStubSupportDeath> remoteObj = new (std::nothrow) TestRemoteStubSupportDeath();
    ASSERT_NE(remoteObj, nullptr);
    sptr<ProxyDataObserverMockTest> observer = new (std::nothrow) ProxyDataObserverMockTest(remoteObj);
    ASSERT_NE(observer, nullptr);
    ProxyDataKey key1("datashareproxy://com.acts.ohos.data.subscribermanagertest/a", BUNDLE_NAME_TEST);
    ProxyDataKey key2("datashareproxy://com.acts.ohos.data.subscribermanagertest/b", BUNDLE_NAME_TEST);
    ASSERT_EQ(ProxyDataSubscriberManager::GetInstance().Add(key1, observer, callerBundleInfo),
        DataProxyErrorCode::SUCCESS);
    ASSERT_EQ(ProxyDataSubscriberManager::GetInstance().Add(key2, observer, callerBundleInfo),
        DataProxyErrorCode::SUCCESS);
    EXPECT_EQ(remoteObj->GetAddDeathCount(), 1);
    int32_t userId = USER_TEST;
    EXPECT_EQ(ProxyDataSubscriberManager::GetInstance().Delete(key1, userId), DataProxyErrorCode::SUCCESS);
    EXPECT_EQ(remoteObj->GetRemoveDeathCount(), 0);
    EXPECT_EQ(ProxyDataSubscriberManager::GetInstance().Delete(key2, userId), DataProxyErrorCode::SUCCESS);
    EXPECT_EQ(remoteObj->GetRemoveDeathCount(), 1);
    EXPECT_EQ(ProxyDataSubscriberManager::GetInstance().Delete(key1, userId),
        DataProxyErrorCode::URI_NOT_EXIST);
    ProxyDataSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest ProxyDelete_LastItem_UnregisterDeathNotification end");
}

/**
 * @tc.name: ProxyDelete_TokenId_MultiCallersSameKey_CleanTargetOnly
 * @tc.desc: Delete(tokenId) removes only the uninstalled caller's node and keeps other
 *           callers' nodes in the same key
 * @tc.type: FUNC
 * @tc.require: OHPSIRT-2026-097139 branch coverage
 * @tc.author: agent
 */
HWTEST_F(DataShareSubscriberManagersTest, ProxyDelete_TokenId_MultiCallersSameKey_CleanTargetOnly, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest ProxyDelete_TokenId_MultiCallersSameKey_CleanTargetOnly start");
    ProxyDataSubscriberManager::GetInstance().Clear();
    sptr<ProxyDataObserverMockTest> observer = new (std::nothrow) ProxyDataObserverMockTest();
    ASSERT_NE(observer, nullptr);
    BundleInfo callerBundleInfoA = { BUNDLE_NAME_TEST, "appIdentifier", USER_TEST, 0, 0x3201 };
    BundleInfo callerBundleInfoB = { BUNDLE_NAME_TEST, "appIdentifier", USER_TEST, 0, 0x3202 };
    ProxyDataKey key("datashareproxy://com.acts.ohos.data.subscribermanagertest/multi", BUNDLE_NAME_TEST);
    ASSERT_EQ(ProxyDataSubscriberManager::GetInstance().Add(key, observer, callerBundleInfoA),
        DataProxyErrorCode::SUCCESS);
    ASSERT_EQ(ProxyDataSubscriberManager::GetInstance().Add(key, observer, callerBundleInfoB),
        DataProxyErrorCode::SUCCESS);
    ProxyDataSubscriberManager::GetInstance().Delete(0x3201);
    int32_t userId = USER_TEST;
    EXPECT_EQ(ProxyDataSubscriberManager::GetInstance().Delete(key, userId), DataProxyErrorCode::SUCCESS);
    ProxyDataSubscriberManager::GetInstance().Delete(0x3202);
    EXPECT_EQ(ProxyDataSubscriberManager::GetInstance().Delete(key, userId),
        DataProxyErrorCode::URI_NOT_EXIST);
    ProxyDataSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest ProxyDelete_TokenId_MultiCallersSameKey_CleanTargetOnly end");
}

/**
 * @tc.name: ProxyOnObserverDied_NullPtr_SubscriptionsUnchanged
 * @tc.desc: OnObserverDied with a null object returns directly and keeps subscriptions
 * @tc.type: FUNC
 * @tc.require: OHPSIRT-2026-097139 branch coverage
 * @tc.author: agent
 */
HWTEST_F(DataShareSubscriberManagersTest, ProxyOnObserverDied_NullPtr_SubscriptionsUnchanged, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest ProxyOnObserverDied_NullPtr_SubscriptionsUnchanged start");
    ProxyDataSubscriberManager::GetInstance().Clear();
    BundleInfo callerBundleInfo = { BUNDLE_NAME_TEST, "appIdentifier", USER_TEST, 0, 0x3301 };
    sptr<ProxyDataObserverMockTest> observer = new (std::nothrow) ProxyDataObserverMockTest();
    ASSERT_NE(observer, nullptr);
    ProxyDataKey key("datashareproxy://com.acts.ohos.data.subscribermanagertest/nulldeath", BUNDLE_NAME_TEST);
    ASSERT_EQ(ProxyDataSubscriberManager::GetInstance().Add(key, observer, callerBundleInfo),
        DataProxyErrorCode::SUCCESS);
    ProxyDataSubscriberManager::GetInstance().OnObserverDied(nullptr);
    int32_t userId = USER_TEST;
    EXPECT_EQ(ProxyDataSubscriberManager::GetInstance().Delete(key, userId), DataProxyErrorCode::SUCCESS);
    ProxyDataSubscriberManager::GetInstance().Delete(0x3301);
    ProxyDataSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest ProxyOnObserverDied_NullPtr_SubscriptionsUnchanged end");
}

/**
 * @tc.name: ProxyOnObserverDied_MixedObservers_CleanOnlyDiedEntries
 * @tc.desc: OnObserverDied removes only the nodes bound to the died object and keeps the
 *           null-observer node and other observers' nodes
 * @tc.type: FUNC
 * @tc.require: OHPSIRT-2026-097139 branch coverage
 * @tc.author: agent
 */
HWTEST_F(DataShareSubscriberManagersTest, ProxyOnObserverDied_MixedObservers_CleanOnlyDiedEntries, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest ProxyOnObserverDied_MixedObservers_CleanOnlyDiedEntries start");
    ProxyDataSubscriberManager::GetInstance().Clear();
    sptr<TestRemoteStub> diedObj = new (std::nothrow) TestRemoteStub();
    ASSERT_NE(diedObj, nullptr);
    sptr<TestRemoteStubSupportDeath> otherObj = new (std::nothrow) TestRemoteStubSupportDeath();
    ASSERT_NE(otherObj, nullptr);
    sptr<ProxyDataObserverMockTest> diedObserver = new (std::nothrow) ProxyDataObserverMockTest(diedObj);
    ASSERT_NE(diedObserver, nullptr);
    sptr<ProxyDataObserverMockTest> otherObserver = new (std::nothrow) ProxyDataObserverMockTest(otherObj);
    ASSERT_NE(otherObserver, nullptr);
    BundleInfo callerBundleInfoA = { BUNDLE_NAME_TEST, "appIdentifier", USER_TEST, 0, 0x3401 };
    BundleInfo callerBundleInfoB = { BUNDLE_NAME_TEST, "appIdentifier", USER_TEST, 0, 0x3402 };
    BundleInfo callerBundleInfoC = { BUNDLE_NAME_TEST, "appIdentifier", USER_TEST, 0, 0x3403 };
    ProxyDataKey keyNull("datashareproxy://com.acts.ohos.data.subscribermanagertest/n", BUNDLE_NAME_TEST);
    ProxyDataKey keyDied("datashareproxy://com.acts.ohos.data.subscribermanagertest/d", BUNDLE_NAME_TEST);
    ProxyDataKey keyOther("datashareproxy://com.acts.ohos.data.subscribermanagertest/o", BUNDLE_NAME_TEST);
    ASSERT_EQ(ProxyDataSubscriberManager::GetInstance().Add(keyNull, nullptr, callerBundleInfoA),
        DataProxyErrorCode::SUCCESS);
    ASSERT_EQ(ProxyDataSubscriberManager::GetInstance().Add(keyDied, diedObserver, callerBundleInfoB),
        DataProxyErrorCode::SUCCESS);
    ASSERT_EQ(ProxyDataSubscriberManager::GetInstance().Add(keyOther, otherObserver, callerBundleInfoC),
        DataProxyErrorCode::SUCCESS);
    ProxyDataSubscriberManager::GetInstance().OnObserverDied(diedObj);
    int32_t userId = USER_TEST;
    EXPECT_EQ(ProxyDataSubscriberManager::GetInstance().Delete(keyDied, userId),
        DataProxyErrorCode::URI_NOT_EXIST);
    EXPECT_EQ(ProxyDataSubscriberManager::GetInstance().Delete(keyNull, userId),
        DataProxyErrorCode::SUCCESS);
    EXPECT_EQ(ProxyDataSubscriberManager::GetInstance().Delete(keyOther, userId),
        DataProxyErrorCode::SUCCESS);
    ProxyDataSubscriberManager::GetInstance().Delete(0x3401);
    ProxyDataSubscriberManager::GetInstance().Delete(0x3403);
    ProxyDataSubscriberManager::GetInstance().Clear();
    ZLOGI("DataShareSubscriberManagersTest ProxyOnObserverDied_MixedObservers_CleanOnlyDiedEntries end");
}

/**
 * @tc.name: ProxyClear_ActiveSubscriptions_UnregisterAllDeathRecipients
 * @tc.desc: Clear removes the death recipients of all registered observers
 * @tc.type: FUNC
 * @tc.require: OHPSIRT-2026-097139 branch coverage
 * @tc.author: agent
 */
HWTEST_F(DataShareSubscriberManagersTest, ProxyClear_ActiveSubscriptions_UnregisterAllDeathRecipients, TestSize.Level1)
{
    ZLOGI("DataShareSubscriberManagersTest ProxyClear_ActiveSubscriptions_UnregisterAllDeathRecipients start");
    ProxyDataSubscriberManager::GetInstance().Clear();
    uint32_t callerTokenId = IPCSkeleton::GetCallingTokenID();
    BundleInfo callerBundleInfo = { BUNDLE_NAME_TEST, "appIdentifier", USER_TEST, 0, callerTokenId };
    sptr<TestRemoteStubSupportDeath> remoteObj = new (std::nothrow) TestRemoteStubSupportDeath();
    ASSERT_NE(remoteObj, nullptr);
    sptr<ProxyDataObserverMockTest> observer = new (std::nothrow) ProxyDataObserverMockTest(remoteObj);
    ASSERT_NE(observer, nullptr);
    ProxyDataKey key("datashareproxy://com.acts.ohos.data.subscribermanagertest/clear", BUNDLE_NAME_TEST);
    ASSERT_EQ(ProxyDataSubscriberManager::GetInstance().Add(key, observer, callerBundleInfo),
        DataProxyErrorCode::SUCCESS);
    EXPECT_EQ(remoteObj->GetAddDeathCount(), 1);
    ProxyDataSubscriberManager::GetInstance().Clear();
    EXPECT_EQ(remoteObj->GetRemoveDeathCount(), 1);
    int32_t userId = USER_TEST;
    EXPECT_EQ(ProxyDataSubscriberManager::GetInstance().Delete(key, userId),
        DataProxyErrorCode::URI_NOT_EXIST);
    ZLOGI("DataShareSubscriberManagersTest ProxyClear_ActiveSubscriptions_UnregisterAllDeathRecipients end");
}
} // namespace OHOS::Test