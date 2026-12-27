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
#define LOG_TAG "UdmfStoreCacheTest"

#include <gtest/gtest.h>
#include <memory>

#include "account_delegate_mock.h"
#include "runtime_store.h"
#include "store_cache.h"

using namespace testing::ext;
using namespace testing;
using namespace OHOS::UDMF;
using namespace OHOS::DistributedData;

namespace OHOS::Test {
namespace DistributedDataTest {
constexpr const char *DATA_HUB_INTENTION = "DataHub";

class UdmfStoreCacheTest : public testing::Test {
public:
    void SetUp() override
    {
        savedAccount_ = AccountDelegate::GetInstance();
        AccountDelegate::instance_ = &account_;
        StoreCache::GetInstance().stores_.Clear();
    }

    void TearDown() override
    {
        StoreCache::GetInstance().stores_.Clear();
        AccountDelegate::instance_ = savedAccount_;
    }

    StrictMock<AccountDelegateMock> account_;
    AccountDelegate *savedAccount_ = nullptr;
};

/**
 * @tc.name: GetStore_ZeroToken_ResolveForegroundUser
 * @tc.desc: Zero caller token falls back to the foreground user's store and does not query the token.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(UdmfStoreCacheTest, GetStore_ZeroToken_ResolveForegroundUser, TestSize.Level0)
{
    auto foregroundStore = std::make_shared<RuntimeStore>(DATA_HUB_INTENTION, 100);
    StoreCache::GetInstance().stores_.InsertOrAssign(std::string(DATA_HUB_INTENTION) + "100", foregroundStore);
    EXPECT_CALL(account_, GetUserByToken(_)).Times(0);
    EXPECT_CALL(account_, QueryForegroundUserId(_)).WillOnce(DoAll(SetArgReferee<0>(100), Return(true)));

    auto store = StoreCache::GetInstance().GetStore(DATA_HUB_INTENTION, 0);
    ASSERT_NE(store, nullptr);
    EXPECT_EQ(store.get(), foregroundStore.get());
}

/**
 * @tc.name: GetStore_NonSystemToken_ResolveCallerUser
 * @tc.desc: Non-system token resolves its own user store without consulting the foreground user.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(UdmfStoreCacheTest, GetStore_NonSystemToken_ResolveCallerUser, TestSize.Level0)
{
    auto callerStore = std::make_shared<RuntimeStore>(DATA_HUB_INTENTION, 101);
    StoreCache::GetInstance().stores_.InsertOrAssign(std::string(DATA_HUB_INTENTION) + "101", callerStore);
    EXPECT_CALL(account_, GetUserByToken(42)).WillOnce(Return(101));
    EXPECT_CALL(account_, QueryForegroundUserId(_)).Times(0);

    auto store = StoreCache::GetInstance().GetStore(DATA_HUB_INTENTION, 42);
    ASSERT_NE(store, nullptr);
    EXPECT_EQ(store.get(), callerStore.get());
}

/**
 * @tc.name: GetStore_SystemToken_FallbackToForeground
 * @tc.desc: System token (user 0) falls back to the foreground user's store.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(UdmfStoreCacheTest, GetStore_SystemToken_FallbackToForeground, TestSize.Level0)
{
    auto foregroundStore = std::make_shared<RuntimeStore>(DATA_HUB_INTENTION, 100);
    StoreCache::GetInstance().stores_.InsertOrAssign(std::string(DATA_HUB_INTENTION) + "100", foregroundStore);
    EXPECT_CALL(account_, GetUserByToken(42)).WillOnce(Return(0));
    EXPECT_CALL(account_, QueryForegroundUserId(_)).WillOnce(DoAll(SetArgReferee<0>(100), Return(true)));

    auto store = StoreCache::GetInstance().GetStore(DATA_HUB_INTENTION, 42);
    ASSERT_NE(store, nullptr);
    EXPECT_EQ(store.get(), foregroundStore.get());
}

/**
 * @tc.name: GetStore_GetUserByTokenFailed_ReturnNull
 * @tc.desc: Failing to resolve the caller's user returns nullptr and skips the foreground query.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(UdmfStoreCacheTest, GetStore_GetUserByTokenFailed_ReturnNull, TestSize.Level0)
{
    EXPECT_CALL(account_, GetUserByToken(42)).WillOnce(Return(-1));
    EXPECT_CALL(account_, QueryForegroundUserId(_)).Times(0);

    auto store = StoreCache::GetInstance().GetStore(DATA_HUB_INTENTION, 42);
    EXPECT_EQ(store, nullptr);
}

/**
 * @tc.name: GetStore_QueryForegroundFailed_ReturnNull
 * @tc.desc: Failing to resolve the foreground user for a zero token returns nullptr.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(UdmfStoreCacheTest, GetStore_QueryForegroundFailed_ReturnNull, TestSize.Level0)
{
    EXPECT_CALL(account_, QueryForegroundUserId(_)).WillOnce(Return(false));
    EXPECT_CALL(account_, GetUserByToken(_)).Times(0);

    auto store = StoreCache::GetInstance().GetStore(DATA_HUB_INTENTION, 0);
    EXPECT_EQ(store, nullptr);
}
} // namespace DistributedDataTest
} // namespace OHOS::Test