/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <atomic>
#include <cmath>
#include <thread>

#include <gtest/gtest.h>

#include "data_fabric_address_errors.h"
#include "data_fabric_address_test_utils.h"
#include "fakes/navigation_mock.h"
#include "navigation_common_utils.h"
#include "navigation_manager.h"

using namespace OHOS;
using namespace OHOS::DataFabricAddress;
using namespace NativePreferences;
using namespace testing;
using namespace testing::ext;
using DataFabricAddressTest::TestDataFabricAddressCallbackStub;

namespace {
// The test drives the manager directly, a fixed non-zero generation stands for the current
// subscription owner. The stale-teardown refusal and the fast-path identity check are covered by
// the service impl tests, which trace the generation from the cache to the manager.
constexpr uint64_t TEST_GENERATION = 1;
} // namespace

class DataFabricAddressNavigationManagerTest : public testing::Test {
public:
    void SetUp() override
    {
        auto &manager = NavigationManager::GetInstance();
        manager.state_ = NavigationManager::State::NOT_SUBSCRIBED;
        manager.activeGeneration_ = 0;
        DataFabricAddressTest::ResetNavigationDataCollectMock();
    }

    void TearDown() override
    {
        auto &manager = NavigationManager::GetInstance();
        manager.state_ = NavigationManager::State::NOT_SUBSCRIBED;
        manager.activeGeneration_ = 0;
        DataFabricAddressTest::ResetNavigationDataCollectMock();
    }
};

/**
 * @tc.name: DataFabricAddressNavigationManagerTest001
 * @tc.desc: Test subscribe action returns ok when the manager has been subscribed.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressNavigationManagerTest, DataFabricAddressNavigationManagerTest001, TestSize.Level0)
{
    auto &manager = NavigationManager::GetInstance();
    manager.state_ = NavigationManager::State::SUBSCRIBED;
    manager.activeGeneration_ = TEST_GENERATION;
    NativePreferences::LocationPoint homePoint = DataFabricAddressTest::MakeWgs84HomePoint();
    NativePreferences::LocationPoint companyPoint = DataFabricAddressTest::MakeWgs84CompanyPoint();
    sptr<NativePreferences::IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    int32_t result = manager.SubscribeNavigationManager(ActionType::SUBSCRIPTION, homePoint, companyPoint, callback,
        TEST_GENERATION);
    EXPECT_EQ(result, RUN_OK);
}

/**
 * @tc.name: DataFabricAddressNavigationManagerTest002
 * @tc.desc: Test subscribe action with a null callback returns internal error.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressNavigationManagerTest, DataFabricAddressNavigationManagerTest002, TestSize.Level0)
{
    auto &manager = NavigationManager::GetInstance();
    NativePreferences::LocationPoint homePoint = DataFabricAddressTest::MakeWgs84HomePoint();
    NativePreferences::LocationPoint companyPoint = DataFabricAddressTest::MakeWgs84CompanyPoint();
    int32_t result = manager.SubscribeNavigationManager(ActionType::SUBSCRIPTION, homePoint, companyPoint, nullptr,
        TEST_GENERATION);
    EXPECT_EQ(result, INTERNAL_EXCEPTION);
}

/**
 * @tc.name: DataFabricAddressNavigationManagerTest003
 * @tc.desc: Test update action returns abnormal when the manager has not been subscribed.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressNavigationManagerTest, DataFabricAddressNavigationManagerTest003, TestSize.Level0)
{
    auto &manager = NavigationManager::GetInstance();
    NativePreferences::LocationPoint homePoint = DataFabricAddressTest::MakeWgs84HomePoint();
    NativePreferences::LocationPoint companyPoint = DataFabricAddressTest::MakeWgs84CompanyPoint();
    int32_t result = manager.SubscribeNavigationManager(ActionType::UPDATE, homePoint, companyPoint, nullptr,
        TEST_GENERATION);
    EXPECT_EQ(result, ABNORMAL_OPERATION_EXCEPTION);
}

/**
 * @tc.name: DataFabricAddressNavigationManagerTest004
 * @tc.desc: Test update action updates the reference points when subscribed.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressNavigationManagerTest, DataFabricAddressNavigationManagerTest004, TestSize.Level0)
{
    auto &manager = NavigationManager::GetInstance();
    manager.state_ = NavigationManager::State::SUBSCRIBED;
    manager.activeGeneration_ = TEST_GENERATION;
    NativePreferences::LocationPoint homePoint = DataFabricAddressTest::MakeWgs84HomePoint();
    NativePreferences::LocationPoint companyPoint = DataFabricAddressTest::MakeWgs84CompanyPoint();
    int32_t result = manager.SubscribeNavigationManager(ActionType::UPDATE, homePoint, companyPoint, nullptr,
        TEST_GENERATION);
    EXPECT_EQ(result, RUN_OK);
}

/**
 * @tc.name: DataFabricAddressNavigationManagerTest005
 * @tc.desc: Test subscribe action with an invalid action type returns parameter error.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressNavigationManagerTest, DataFabricAddressNavigationManagerTest005, TestSize.Level0)
{
    auto &manager = NavigationManager::GetInstance();
    NativePreferences::LocationPoint homePoint = DataFabricAddressTest::MakeWgs84HomePoint();
    NativePreferences::LocationPoint companyPoint = DataFabricAddressTest::MakeWgs84CompanyPoint();
    int32_t result = manager.SubscribeNavigationManager(static_cast<ActionType>(100),
        homePoint, companyPoint, nullptr, TEST_GENERATION);
    EXPECT_EQ(result, PARAMETER_EXCEPTION);
}

/**
 * @tc.name: DataFabricAddressNavigationManagerTest006
 * @tc.desc: Test unsubscribe returns ok when the manager has not been subscribed and still tears the
 *           dependencies down, so a subscription left behind by a failed teardown is released by the retry.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressNavigationManagerTest, DataFabricAddressNavigationManagerTest006, TestSize.Level0)
{
    auto &manager = NavigationManager::GetInstance();
    int32_t result = manager.UnsubscribeNavigationManager(TEST_GENERATION);
    EXPECT_EQ(result, RUN_OK);
    EXPECT_EQ(manager.state_, NavigationManager::State::NOT_SUBSCRIBED);
    EXPECT_EQ(DataFabricAddressTest::GetPassiveLocationUnsubscribeCount(), 1);
    EXPECT_EQ(DataFabricAddressTest::GetLiveViewUnsubscribeCount(), 1);
}

/**
 * @tc.name: DataFabricAddressNavigationManagerTest007
 * @tc.desc: Test unsubscribe resets the subscribed state.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressNavigationManagerTest, DataFabricAddressNavigationManagerTest007, TestSize.Level0)
{
    auto &manager = NavigationManager::GetInstance();
    manager.state_ = NavigationManager::State::SUBSCRIBED;
    manager.activeGeneration_ = TEST_GENERATION;
    int32_t result = manager.UnsubscribeNavigationManager(TEST_GENERATION);
    EXPECT_EQ(result, NativePreferences::RUN_OK);
    EXPECT_EQ(manager.state_, NavigationManager::State::NOT_SUBSCRIBED);
}

/**
 * @tc.name: DataFabricAddressNavigationManagerTest008
 * @tc.desc: Test subscribe action subscribes both the live view monitor and the passive location handler.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationManagerTest, DataFabricAddressNavigationManagerTest008, TestSize.Level0)
{
    auto &manager = NavigationManager::GetInstance();
    NativePreferences::LocationPoint homePoint = DataFabricAddressTest::MakeWgs84HomePoint();
    NativePreferences::LocationPoint companyPoint = DataFabricAddressTest::MakeWgs84CompanyPoint();
    sptr<NativePreferences::IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    int32_t result = manager.SubscribeNavigationManager(ActionType::SUBSCRIPTION, homePoint, companyPoint, callback,
        TEST_GENERATION);
    EXPECT_EQ(result, RUN_OK);
    EXPECT_EQ(manager.state_, NavigationManager::State::SUBSCRIBED);
    EXPECT_EQ(DataFabricAddressTest::GetLiveViewSubscribeCount(), 1);
    EXPECT_EQ(DataFabricAddressTest::GetPassiveLocationSubscribeCount(), 1);
    NativePreferences::LocationPoint cachedHomePoint;
    NativePreferences::LocationPoint cachedCompanyPoint;
    EXPECT_TRUE(DataFabricAddressTest::GetLastReferenceLocation(cachedHomePoint, cachedCompanyPoint));
    EXPECT_DOUBLE_EQ(cachedHomePoint.latitude, homePoint.latitude);
    EXPECT_DOUBLE_EQ(cachedCompanyPoint.longitude, companyPoint.longitude);
}

/**
 * @tc.name: DataFabricAddressNavigationManagerTest009
 * @tc.desc: Test subscribe action fails when the live view monitor subscription fails.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationManagerTest, DataFabricAddressNavigationManagerTest009, TestSize.Level0)
{
    DataFabricAddressTest::SetLiveViewSubscribeResult(INTERNAL_EXCEPTION);
    auto &manager = NavigationManager::GetInstance();
    NativePreferences::LocationPoint homePoint = DataFabricAddressTest::MakeWgs84HomePoint();
    NativePreferences::LocationPoint companyPoint = DataFabricAddressTest::MakeWgs84CompanyPoint();
    sptr<NativePreferences::IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    int32_t result = manager.SubscribeNavigationManager(ActionType::SUBSCRIPTION, homePoint, companyPoint, callback,
        TEST_GENERATION);
    EXPECT_EQ(result, INTERNAL_EXCEPTION);
    EXPECT_EQ(manager.state_, NavigationManager::State::NOT_SUBSCRIBED);
    EXPECT_EQ(DataFabricAddressTest::GetPassiveLocationSubscribeCount(), 0);
}

/**
 * @tc.name: DataFabricAddressNavigationManagerTest010
 * @tc.desc: Test subscribe action fails when the passive location subscription fails.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationManagerTest, DataFabricAddressNavigationManagerTest010, TestSize.Level0)
{
    DataFabricAddressTest::SetPassiveLocationSubscribeResult(INTERNAL_EXCEPTION);
    auto &manager = NavigationManager::GetInstance();
    NativePreferences::LocationPoint homePoint = DataFabricAddressTest::MakeWgs84HomePoint();
    NativePreferences::LocationPoint companyPoint = DataFabricAddressTest::MakeWgs84CompanyPoint();
    sptr<NativePreferences::IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    int32_t result = manager.SubscribeNavigationManager(ActionType::SUBSCRIPTION, homePoint, companyPoint, callback,
        TEST_GENERATION);
    EXPECT_EQ(result, INTERNAL_EXCEPTION);
    EXPECT_EQ(manager.state_, NavigationManager::State::NOT_SUBSCRIBED);
    EXPECT_EQ(DataFabricAddressTest::GetLiveViewSubscribeCount(), 1);
    EXPECT_EQ(DataFabricAddressTest::GetPassiveLocationSubscribeCount(), 1);
    // The live view subscription of this action is rolled back.
    EXPECT_EQ(DataFabricAddressTest::GetLiveViewUnsubscribeCount(), 1);
}

/**
 * @tc.name: DataFabricAddressNavigationManagerTest011
 * @tc.desc: Test update action refreshes the reference points of the live view monitor.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationManagerTest, DataFabricAddressNavigationManagerTest011, TestSize.Level0)
{
    auto &manager = NavigationManager::GetInstance();
    manager.state_ = NavigationManager::State::SUBSCRIBED;
    manager.activeGeneration_ = TEST_GENERATION;
    NativePreferences::LocationPoint homePoint = { 30.5, 120.5 };
    NativePreferences::LocationPoint companyPoint = { 30.6, 120.6 };
    int32_t result = manager.SubscribeNavigationManager(ActionType::UPDATE, homePoint, companyPoint, nullptr,
        TEST_GENERATION);
    EXPECT_EQ(result, RUN_OK);
    NativePreferences::LocationPoint cachedHomePoint;
    NativePreferences::LocationPoint cachedCompanyPoint;
    EXPECT_TRUE(DataFabricAddressTest::GetLastReferenceLocation(cachedHomePoint, cachedCompanyPoint));
    EXPECT_DOUBLE_EQ(cachedHomePoint.latitude, homePoint.latitude);
    EXPECT_DOUBLE_EQ(cachedHomePoint.longitude, homePoint.longitude);
    EXPECT_DOUBLE_EQ(cachedCompanyPoint.latitude, companyPoint.latitude);
    EXPECT_DOUBLE_EQ(cachedCompanyPoint.longitude, companyPoint.longitude);
}

/**
 * @tc.name: DataFabricAddressNavigationManagerTest012
 * @tc.desc: Test unsubscribe resets the subscribed state when the passive location unsubscription fails but the
 * live view is still torn down.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationManagerTest, DataFabricAddressNavigationManagerTest012, TestSize.Level0)
{
    DataFabricAddressTest::SetPassiveLocationUnsubscribeResult(INTERNAL_EXCEPTION);
    auto &manager = NavigationManager::GetInstance();
    manager.state_ = NavigationManager::State::SUBSCRIBED;
    manager.activeGeneration_ = TEST_GENERATION;
    int32_t result = manager.UnsubscribeNavigationManager(TEST_GENERATION);
    EXPECT_EQ(result, INTERNAL_EXCEPTION);
    EXPECT_EQ(manager.state_, NavigationManager::State::NOT_SUBSCRIBED);
    EXPECT_EQ(DataFabricAddressTest::GetPassiveLocationUnsubscribeCount(), 1);
    EXPECT_EQ(DataFabricAddressTest::GetLiveViewUnsubscribeCount(), 1);
}

/**
 * @tc.name: DataFabricAddressNavigationManagerTest013
 * @tc.desc: Test unsubscribe resets the subscribed state when the live view unsubscription fails.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationManagerTest, DataFabricAddressNavigationManagerTest013, TestSize.Level0)
{
    DataFabricAddressTest::SetLiveViewUnsubscribeResult(INTERNAL_EXCEPTION);
    auto &manager = NavigationManager::GetInstance();
    manager.state_ = NavigationManager::State::SUBSCRIBED;
    manager.activeGeneration_ = TEST_GENERATION;
    int32_t result = manager.UnsubscribeNavigationManager(TEST_GENERATION);
    EXPECT_EQ(result, INTERNAL_EXCEPTION);
    EXPECT_EQ(manager.state_, NavigationManager::State::NOT_SUBSCRIBED);
    EXPECT_EQ(DataFabricAddressTest::GetPassiveLocationUnsubscribeCount(), 1);
    EXPECT_EQ(DataFabricAddressTest::GetLiveViewUnsubscribeCount(), 1);
}

/**
 * @tc.name: DataFabricAddressNavigationManagerTest014
 * @tc.desc: Test unsubscribe unsubscribes both the passive location handler and the live view monitor.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationManagerTest, DataFabricAddressNavigationManagerTest014, TestSize.Level0)
{
    auto &manager = NavigationManager::GetInstance();
    manager.state_ = NavigationManager::State::SUBSCRIBED;
    manager.activeGeneration_ = TEST_GENERATION;
    int32_t result = manager.UnsubscribeNavigationManager(TEST_GENERATION);
    EXPECT_EQ(result, RUN_OK);
    EXPECT_EQ(manager.state_, NavigationManager::State::NOT_SUBSCRIBED);
    EXPECT_EQ(DataFabricAddressTest::GetPassiveLocationUnsubscribeCount(), 1);
    EXPECT_EQ(DataFabricAddressTest::GetLiveViewUnsubscribeCount(), 1);
}

/**
 * @tc.name: DataFabricAddressNavigationManagerTest015
 * @tc.desc: Test subscribe action is idempotent and does not subscribe the dependencies twice.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationManagerTest, DataFabricAddressNavigationManagerTest015, TestSize.Level0)
{
    auto &manager = NavigationManager::GetInstance();
    manager.state_ = NavigationManager::State::SUBSCRIBED;
    manager.activeGeneration_ = TEST_GENERATION;
    NativePreferences::LocationPoint homePoint = DataFabricAddressTest::MakeWgs84HomePoint();
    NativePreferences::LocationPoint companyPoint = DataFabricAddressTest::MakeWgs84CompanyPoint();
    sptr<NativePreferences::IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    int32_t result = manager.SubscribeNavigationManager(ActionType::SUBSCRIPTION, homePoint, companyPoint, callback,
        TEST_GENERATION);
    EXPECT_EQ(result, RUN_OK);
    EXPECT_EQ(manager.state_, NavigationManager::State::SUBSCRIBED);
    EXPECT_EQ(DataFabricAddressTest::GetLiveViewSubscribeCount(), 0);
    EXPECT_EQ(DataFabricAddressTest::GetPassiveLocationSubscribeCount(), 0);
}

/**
 * @tc.name: DataFabricAddressNavigationManagerTest016
 * @tc.desc: Test subscribe action still returns internal error when rolling back the live view subscription fails.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationManagerTest, DataFabricAddressNavigationManagerTest016, TestSize.Level0)
{
    DataFabricAddressTest::SetPassiveLocationSubscribeResult(INTERNAL_EXCEPTION);
    DataFabricAddressTest::SetLiveViewUnsubscribeResult(INTERNAL_EXCEPTION);
    auto &manager = NavigationManager::GetInstance();
    NativePreferences::LocationPoint homePoint = DataFabricAddressTest::MakeWgs84HomePoint();
    NativePreferences::LocationPoint companyPoint = DataFabricAddressTest::MakeWgs84CompanyPoint();
    sptr<NativePreferences::IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    int32_t result = manager.SubscribeNavigationManager(ActionType::SUBSCRIPTION, homePoint, companyPoint, callback,
        TEST_GENERATION);
    EXPECT_EQ(result, INTERNAL_EXCEPTION);
    EXPECT_EQ(manager.state_, NavigationManager::State::NOT_SUBSCRIBED);
    EXPECT_EQ(DataFabricAddressTest::GetLiveViewSubscribeCount(), 1);
    EXPECT_EQ(DataFabricAddressTest::GetLiveViewUnsubscribeCount(), 1);
}

/**
 * @tc.name: DataFabricAddressNavigationManagerTest017
 * @tc.desc: Test a subscribe action retried after a rollback subscribes the dependencies again.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationManagerTest, DataFabricAddressNavigationManagerTest017, TestSize.Level0)
{
    DataFabricAddressTest::SetPassiveLocationSubscribeResult(INTERNAL_EXCEPTION);
    auto &manager = NavigationManager::GetInstance();
    NativePreferences::LocationPoint homePoint = DataFabricAddressTest::MakeWgs84HomePoint();
    NativePreferences::LocationPoint companyPoint = DataFabricAddressTest::MakeWgs84CompanyPoint();
    sptr<NativePreferences::IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    EXPECT_EQ(manager.SubscribeNavigationManager(ActionType::SUBSCRIPTION, homePoint, companyPoint, callback,
        TEST_GENERATION), INTERNAL_EXCEPTION);
    EXPECT_EQ(DataFabricAddressTest::GetLiveViewUnsubscribeCount(), 1);

    DataFabricAddressTest::SetPassiveLocationSubscribeResult(RUN_OK);
    EXPECT_EQ(manager.SubscribeNavigationManager(ActionType::SUBSCRIPTION, homePoint, companyPoint, callback,
        TEST_GENERATION), RUN_OK);
    EXPECT_EQ(manager.state_, NavigationManager::State::SUBSCRIBED);
    EXPECT_EQ(DataFabricAddressTest::GetLiveViewSubscribeCount(), 2);
    EXPECT_EQ(DataFabricAddressTest::GetPassiveLocationSubscribeCount(), 2);
    EXPECT_EQ(DataFabricAddressTest::GetLiveViewUnsubscribeCount(), 1);
}

/**
 * @tc.name: DataFabricAddressNavigationManagerTest018
 * @tc.desc: Test unsubscribe attempts both dependencies and resets the subscribed state when both unsubscriptions
 * fail.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationManagerTest, DataFabricAddressNavigationManagerTest018, TestSize.Level0)
{
    DataFabricAddressTest::SetPassiveLocationUnsubscribeResult(INTERNAL_EXCEPTION);
    DataFabricAddressTest::SetLiveViewUnsubscribeResult(INTERNAL_EXCEPTION);
    auto &manager = NavigationManager::GetInstance();
    manager.state_ = NavigationManager::State::SUBSCRIBED;
    manager.activeGeneration_ = TEST_GENERATION;
    int32_t result = manager.UnsubscribeNavigationManager(TEST_GENERATION);
    EXPECT_EQ(result, INTERNAL_EXCEPTION);
    EXPECT_EQ(manager.state_, NavigationManager::State::NOT_SUBSCRIBED);
    EXPECT_EQ(DataFabricAddressTest::GetPassiveLocationUnsubscribeCount(), 1);
    EXPECT_EQ(DataFabricAddressTest::GetLiveViewUnsubscribeCount(), 1);
}

/**
 * @tc.name: DataFabricAddressNavigationManagerTest019
 * @tc.desc: Test unsubscribe can be retried after a partial failure and finally resets the subscribed state.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationManagerTest, DataFabricAddressNavigationManagerTest019, TestSize.Level0)
{
    DataFabricAddressTest::SetPassiveLocationUnsubscribeResult(INTERNAL_EXCEPTION);
    auto &manager = NavigationManager::GetInstance();
    manager.state_ = NavigationManager::State::SUBSCRIBED;
    manager.activeGeneration_ = TEST_GENERATION;
    EXPECT_EQ(manager.UnsubscribeNavigationManager(TEST_GENERATION), INTERNAL_EXCEPTION);
    // A partial failure leaves the dependencies inconsistent, so the manager reports itself as not
    // subscribed and the next action rebuilds both dependencies.
    EXPECT_EQ(manager.state_, NavigationManager::State::NOT_SUBSCRIBED);
    // The generation is cleared with the state transition, the removed cache entry can no longer carry it.
    EXPECT_EQ(manager.activeGeneration_, 0u);
    EXPECT_EQ(DataFabricAddressTest::GetLiveViewUnsubscribeCount(), 1);

    DataFabricAddressTest::SetPassiveLocationUnsubscribeResult(RUN_OK);
    // The dependencies are retried even though the manager is no longer subscribed. The service cache
    // entry was already removed by the first unsubscribe, so the retry is explicit.
    EXPECT_EQ(manager.RetryUnsubscribeNavigationManager(), RUN_OK);
    EXPECT_EQ(manager.state_, NavigationManager::State::NOT_SUBSCRIBED);
    EXPECT_EQ(DataFabricAddressTest::GetPassiveLocationUnsubscribeCount(), 2);
    EXPECT_EQ(DataFabricAddressTest::GetLiveViewUnsubscribeCount(), 2);
}

/**
 * @tc.name: DataFabricAddressNavigationManagerTest020
 * @tc.desc: Test subscribe rebuilds both dependencies after a partial unsubscribe failure.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationManagerTest, DataFabricAddressNavigationManagerTest020, TestSize.Level0)
{
    DataFabricAddressTest::SetPassiveLocationUnsubscribeResult(INTERNAL_EXCEPTION);
    auto &manager = NavigationManager::GetInstance();
    manager.state_ = NavigationManager::State::SUBSCRIBED;
    manager.activeGeneration_ = TEST_GENERATION;
    EXPECT_EQ(manager.UnsubscribeNavigationManager(TEST_GENERATION), INTERNAL_EXCEPTION);
    EXPECT_EQ(manager.state_, NavigationManager::State::NOT_SUBSCRIBED);

    NativePreferences::LocationPoint homePoint = DataFabricAddressTest::MakeWgs84HomePoint();
    NativePreferences::LocationPoint companyPoint = DataFabricAddressTest::MakeWgs84CompanyPoint();
    sptr<NativePreferences::IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    EXPECT_EQ(manager.SubscribeNavigationManager(ActionType::SUBSCRIPTION, homePoint, companyPoint, callback,
        TEST_GENERATION), RUN_OK);
    EXPECT_EQ(manager.state_, NavigationManager::State::SUBSCRIBED);
    EXPECT_EQ(DataFabricAddressTest::GetLiveViewSubscribeCount(), 1);
    EXPECT_EQ(DataFabricAddressTest::GetPassiveLocationSubscribeCount(), 1);
}

/**
 * @tc.name: SubscribeNavigationManager_DependenciesInFlight_ManagerLockNotHeld
 * @tc.desc: Test the dependencies are subscribed while the manager lock is not held and the manager reports the
 * subscribing state meanwhile.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationManagerTest, SubscribeNavigationManager_DependenciesInFlight_ManagerLockNotHeld,
    TestSize.Level0)
{
    auto &manager = NavigationManager::GetInstance();
    bool lockAcquired = false;
    bool stateIsSubscribing = false;
    DataFabricAddressTest::SetNavigationDataCollectHook([&manager, &lockAcquired, &stateIsSubscribing]() {
        if (!manager.mutex_.try_lock()) {
            return;
        }
        lockAcquired = true;
        stateIsSubscribing = manager.state_ == NavigationManager::State::SUBSCRIBING;
        manager.mutex_.unlock();
    });
    NativePreferences::LocationPoint homePoint = DataFabricAddressTest::MakeWgs84HomePoint();
    NativePreferences::LocationPoint companyPoint = DataFabricAddressTest::MakeWgs84CompanyPoint();
    sptr<NativePreferences::IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    int32_t result = manager.SubscribeNavigationManager(ActionType::SUBSCRIPTION, homePoint, companyPoint, callback,
        TEST_GENERATION);
    EXPECT_EQ(result, RUN_OK);
    // The hook runs for the live view monitor and for the passive location handler.
    EXPECT_EQ(DataFabricAddressTest::GetNavigationDataCollectHookCallCount(), 2);
    EXPECT_TRUE(lockAcquired);
    EXPECT_TRUE(stateIsSubscribing);
}

/**
 * @tc.name: UnsubscribeNavigationManager_DependenciesInFlight_ManagerLockNotHeld
 * @tc.desc: Test the dependencies are unsubscribed while the manager lock is not held and the manager reports the
 * unsubscribing state meanwhile.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationManagerTest, UnsubscribeNavigationManager_DependenciesInFlight_ManagerLockNotHeld,
    TestSize.Level0)
{
    auto &manager = NavigationManager::GetInstance();
    manager.state_ = NavigationManager::State::SUBSCRIBED;
    manager.activeGeneration_ = TEST_GENERATION;
    bool lockAcquired = false;
    bool stateIsUnsubscribing = false;
    DataFabricAddressTest::SetNavigationDataCollectHook([&manager, &lockAcquired, &stateIsUnsubscribing]() {
        if (!manager.mutex_.try_lock()) {
            return;
        }
        lockAcquired = true;
        stateIsUnsubscribing = manager.state_ == NavigationManager::State::UNSUBSCRIBING;
        manager.mutex_.unlock();
    });
    int32_t result = manager.UnsubscribeNavigationManager(TEST_GENERATION);
    EXPECT_EQ(result, RUN_OK);
    // The hook runs for the passive location handler and for the live view monitor.
    EXPECT_EQ(DataFabricAddressTest::GetNavigationDataCollectHookCallCount(), 2);
    EXPECT_TRUE(lockAcquired);
    EXPECT_TRUE(stateIsUnsubscribing);
    EXPECT_EQ(manager.state_, NavigationManager::State::NOT_SUBSCRIBED);
}

/**
 * @tc.name: SubscribeNavigationManager_UpdateReferenceLocation_ManagerLockNotHeld
 * @tc.desc: Test the reference points are refreshed while the manager lock is not held.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationManagerTest, SubscribeNavigationManager_UpdateReferenceLocation_ManagerLockNotHeld,
    TestSize.Level0)
{
    auto &manager = NavigationManager::GetInstance();
    manager.state_ = NavigationManager::State::SUBSCRIBED;
    manager.activeGeneration_ = TEST_GENERATION;
    bool lockAcquired = false;
    bool stateIsSubscribed = false;
    DataFabricAddressTest::SetNavigationDataCollectHook([&manager, &lockAcquired, &stateIsSubscribed]() {
        if (!manager.mutex_.try_lock()) {
            return;
        }
        lockAcquired = true;
        stateIsSubscribed = manager.state_ == NavigationManager::State::SUBSCRIBED;
        manager.mutex_.unlock();
    });
    NativePreferences::LocationPoint homePoint = DataFabricAddressTest::MakeWgs84HomePoint();
    NativePreferences::LocationPoint companyPoint = DataFabricAddressTest::MakeWgs84CompanyPoint();
    int32_t result = manager.SubscribeNavigationManager(ActionType::UPDATE, homePoint, companyPoint, nullptr,
        TEST_GENERATION);
    EXPECT_EQ(result, RUN_OK);
    EXPECT_EQ(DataFabricAddressTest::GetNavigationDataCollectHookCallCount(), 1);
    EXPECT_TRUE(lockAcquired);
    EXPECT_TRUE(stateIsSubscribed);
}

class DataFabricAddressNavigationCommonUtilTest : public testing::Test {
public:
    void SetUp() override {}
    void TearDown() override {}
};

/**
 * @tc.name: DataFabricAddressNavigationCommonUtilTest001
 * @tc.desc: Test GetDistance with an invalid source latitude.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressNavigationCommonUtilTest, DataFabricAddressNavigationCommonUtilTest001, TestSize.Level0)
{
    NativePreferences::LocationPoint invalidPoint { 91.0, 121.0 };
    NativePreferences::LocationPoint validPoint = DataFabricAddressTest::MakeWgs84HomePoint();
    double distance = 0.0;
    EXPECT_FALSE(NavigationCommonUtil::GetDistance(invalidPoint, validPoint, distance));
    EXPECT_FALSE(NavigationCommonUtil::GetDistance(validPoint, invalidPoint, distance));
    EXPECT_DOUBLE_EQ(distance, 0.0);
}

/**
 * @tc.name: DataFabricAddressNavigationCommonUtilTest002
 * @tc.desc: Test GetDistance with an invalid target longitude.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressNavigationCommonUtilTest, DataFabricAddressNavigationCommonUtilTest002, TestSize.Level0)
{
    NativePreferences::LocationPoint validPoint = DataFabricAddressTest::MakeWgs84HomePoint();
    NativePreferences::LocationPoint invalidPoint { 31.0, 181.0 };
    double distance = 0.0;
    EXPECT_FALSE(NavigationCommonUtil::GetDistance(validPoint, invalidPoint, distance));
    EXPECT_FALSE(NavigationCommonUtil::GetDistance(invalidPoint, validPoint, distance));
    EXPECT_DOUBLE_EQ(distance, 0.0);
}

/**
 * @tc.name: DataFabricAddressNavigationCommonUtilTest003
 * @tc.desc: Test Gcj02ToWgs84 with an invalid input coordinate.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressNavigationCommonUtilTest, DataFabricAddressNavigationCommonUtilTest003, TestSize.Level0)
{
    NativePreferences::LocationPoint invalidPoint { 100.0, 121.0 };
    NativePreferences::LocationPoint outputPoint;
    NativePreferences::LocationPoint expectedPoint;
    EXPECT_FALSE(NavigationCommonUtil::Gcj02ToWgs84(invalidPoint, outputPoint));
    EXPECT_DOUBLE_EQ(outputPoint.latitude, expectedPoint.latitude);
    EXPECT_DOUBLE_EQ(outputPoint.longitude, expectedPoint.longitude);
}

/**
 * @tc.name: DataFabricAddressNavigationCommonUtilTest004
 * @tc.desc: Test Gcj02ToWgs84 with a valid input coordinate.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressNavigationCommonUtilTest, DataFabricAddressNavigationCommonUtilTest004, TestSize.Level0)
{
    NativePreferences::LocationPoint gcj02Point = DataFabricAddressTest::MakeWgs84HomePoint();
    NativePreferences::LocationPoint wgs84Point;
    EXPECT_TRUE(NavigationCommonUtil::Gcj02ToWgs84(gcj02Point, wgs84Point));
    EXPECT_TRUE(std::isfinite(wgs84Point.latitude));
    EXPECT_TRUE(std::isfinite(wgs84Point.longitude));
    EXPECT_GT(std::abs(wgs84Point.latitude - gcj02Point.latitude), 1e-6);
    EXPECT_NE(wgs84Point.longitude, gcj02Point.longitude);
}

/**
 * @tc.name: DataFabricAddressNavigationCommonUtilTest005
 * @tc.desc: Test TransformLat returns a finite offset value.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressNavigationCommonUtilTest, DataFabricAddressNavigationCommonUtilTest005, TestSize.Level0)
{
    double offset = NavigationCommonUtil::TransformLat(121.4737, 31.2304);
    double originOffset = NavigationCommonUtil::TransformLat(0.0, 0.0);
    EXPECT_TRUE(std::isfinite(offset));
    EXPECT_TRUE(std::isfinite(originOffset));
    EXPECT_NE(offset, originOffset);
    EXPECT_GT(std::abs(offset), std::abs(originOffset));
}

/**
 * @tc.name: DataFabricAddressNavigationCommonUtilTest006
 * @tc.desc: Test TransformLng returns a finite offset value.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressNavigationCommonUtilTest, DataFabricAddressNavigationCommonUtilTest006, TestSize.Level0)
{
    double offset = NavigationCommonUtil::TransformLng(121.4737, 31.2304);
    double originOffset = NavigationCommonUtil::TransformLng(0.0, 0.0);
    EXPECT_TRUE(std::isfinite(offset));
    EXPECT_TRUE(std::isfinite(originOffset));
    EXPECT_NE(offset, originOffset);
    EXPECT_GT(std::abs(offset), std::abs(originOffset));
}

/**
 * @tc.name: DataFabricAddressNavigationCommonUtilTest007
 * @tc.desc: Test CalculateGcj02Delta produces a non-zero finite delta.
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressNavigationCommonUtilTest, DataFabricAddressNavigationCommonUtilTest007, TestSize.Level0)
{
    double dlng = 0.0;
    double dlat = 0.0;
    NavigationCommonUtil::CalculateGcj02Delta(121.4737, 31.2304, dlng, dlat);
    EXPECT_TRUE(std::isfinite(dlng));
    EXPECT_TRUE(std::isfinite(dlat));
    EXPECT_NE(dlng, 0.0);
    EXPECT_NE(dlat, 0.0);
}

/**
 * @tc.name: DataFabricAddressNavigationCommonUtilTest008
 * @tc.desc: Test GetNowSecondTimestamp returns a positive second timestamp.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationCommonUtilTest, DataFabricAddressNavigationCommonUtilTest008, TestSize.Level0)
{
    int64_t firstTimestamp = NavigationCommonUtil::GetNowSecondTimestamp();
    int64_t secondTimestamp = NavigationCommonUtil::GetNowSecondTimestamp();
    int64_t thirdTimestamp = NavigationCommonUtil::GetNowSecondTimestamp();
    EXPECT_GT(firstTimestamp, 0);
    EXPECT_LE(firstTimestamp, secondTimestamp);
    EXPECT_LE(secondTimestamp, thirdTimestamp);
}

/**
 * @tc.name: DataFabricAddressNavigationCommonUtilTest010
 * @tc.desc: Test the default distance thresholds of the navigation commute scenario.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationCommonUtilTest, DataFabricAddressNavigationCommonUtilTest010, TestSize.Level0)
{
    EXPECT_DOUBLE_EQ(DEFAULT_MIN_SUPPORTED_COMMUTE_DISTANCE, 500.0);
    EXPECT_DOUBLE_EQ(DEFAULT_MAX_NAVIGATION_END_DISTANCE, 2000.0);
    EXPECT_DOUBLE_EQ(DEFAULT_MAX_WAYPOINT_COLLECT_DISTANCE, 2000.0);
    EXPECT_DOUBLE_EQ(DEFAULT_MAX_NAVIGATION_END_DISTANCE, DEFAULT_MAX_WAYPOINT_COLLECT_DISTANCE);
    EXPECT_GT(DEFAULT_MAX_NAVIGATION_END_DISTANCE, DEFAULT_MIN_SUPPORTED_COMMUTE_DISTANCE);
    EXPECT_GT(DEFAULT_MAX_WAYPOINT_COLLECT_DISTANCE, DEFAULT_MIN_SUPPORTED_COMMUTE_DISTANCE);
}

/**
 * @tc.name: DataFabricAddressNavigationCommonUtilTest011
 * @tc.desc: Test Gcj02ToWgs84 rejects the coordinate whose latitude is too close to the pole.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationCommonUtilTest, DataFabricAddressNavigationCommonUtilTest011, TestSize.Level0)
{
    // The cosine of the near-pole latitude collapses the longitude delta divisor.
    NativePreferences::LocationPoint polarPoint { 89.9999999999999, 121.0 };
    NativePreferences::LocationPoint wgs84Point;
    EXPECT_FALSE(NavigationCommonUtil::Gcj02ToWgs84(polarPoint, wgs84Point));
    NativePreferences::LocationPoint normalPoint { 31.0, 121.0 };
    NativePreferences::LocationPoint convertedPoint;
    EXPECT_TRUE(NavigationCommonUtil::Gcj02ToWgs84(normalPoint, convertedPoint));
    NativePreferences::LocationPoint invalidPoint;
    EXPECT_NE(convertedPoint.latitude, invalidPoint.latitude);
}

/**
 * @tc.name: OnLocatorRemoved_Subscribed_ReturnsTrueWithoutReset
 * @tc.desc: Test the locator removal only reports the active subscription. The location client owns the
 *           passive location recovery, so the manager state and the passive subscription are untouched.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationManagerTest, OnLocatorRemoved_Subscribed_ReturnsTrueWithoutReset, TestSize.Level0)
{
    auto &manager = NavigationManager::GetInstance();
    NativePreferences::LocationPoint homePoint = DataFabricAddressTest::MakeWgs84HomePoint();
    NativePreferences::LocationPoint companyPoint = DataFabricAddressTest::MakeWgs84CompanyPoint();
    sptr<NativePreferences::IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    ASSERT_EQ(manager.SubscribeNavigationManager(ActionType::SUBSCRIPTION, homePoint, companyPoint, callback,
        TEST_GENERATION), RUN_OK);
    ASSERT_EQ(manager.state_, NavigationManager::State::SUBSCRIBED);

    bool hadSubscription = manager.OnLocatorRemoved();

    EXPECT_TRUE(hadSubscription);
    EXPECT_EQ(manager.state_, NavigationManager::State::SUBSCRIBED);
    EXPECT_EQ(DataFabricAddressTest::GetPassiveLocationSubscribeCount(), 1);
    EXPECT_EQ(DataFabricAddressTest::GetLiveViewUnsubscribeCount(), 0);
    EXPECT_EQ(DataFabricAddressTest::GetPassiveLocationUnsubscribeCount(), 0);
}

/**
 * @tc.name: OnLocatorRemoved_NotSubscribed_ReturnsFalse
 * @tc.desc: Test the locator removal reports no active subscription when the manager is not subscribed.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationManagerTest, OnLocatorRemoved_NotSubscribed_ReturnsFalse, TestSize.Level0)
{
    auto &manager = NavigationManager::GetInstance();
    EXPECT_EQ(DataFabricAddressTest::GetLiveViewSubscribeCount(), 0);
    EXPECT_EQ(DataFabricAddressTest::GetPassiveLocationSubscribeCount(), 0);

    bool hadSubscription = manager.OnLocatorRemoved();

    EXPECT_FALSE(hadSubscription);
    EXPECT_EQ(manager.state_, NavigationManager::State::NOT_SUBSCRIBED);
    EXPECT_EQ(manager.activeGeneration_, 0u);
}

/**
 * @tc.name: OnLocatorRemoved_ThenUnsubscribe_TearsDownLiveView
 * @tc.desc: Test the unsubscribe after a locator removal still tears the live view and passive location
 *           down and resets the state.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationManagerTest, OnLocatorRemoved_ThenUnsubscribe_TearsDownLiveView, TestSize.Level0)
{
    auto &manager = NavigationManager::GetInstance();
    NativePreferences::LocationPoint homePoint = DataFabricAddressTest::MakeWgs84HomePoint();
    NativePreferences::LocationPoint companyPoint = DataFabricAddressTest::MakeWgs84CompanyPoint();
    sptr<NativePreferences::IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    ASSERT_EQ(manager.SubscribeNavigationManager(ActionType::SUBSCRIPTION, homePoint, companyPoint, callback,
        TEST_GENERATION), RUN_OK);
    ASSERT_TRUE(manager.OnLocatorRemoved());

    int32_t result = manager.UnsubscribeNavigationManager(TEST_GENERATION);

    EXPECT_EQ(result, RUN_OK);
    EXPECT_EQ(manager.state_, NavigationManager::State::NOT_SUBSCRIBED);
    EXPECT_EQ(DataFabricAddressTest::GetLiveViewUnsubscribeCount(), 1);
    EXPECT_EQ(DataFabricAddressTest::GetPassiveLocationUnsubscribeCount(), 1);
}

/**
 * @tc.name: OnGeofenceRemoved_Subscribed_ReportsActiveSubscription
 * @tc.desc: Test the geofence removal only reports the active subscription. The geofence service is
 *           loaded back by the data fabric static acts, the manager state is left untouched so that
 *           the restore can rebuild the live view subscription.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationManagerTest, OnGeofenceRemoved_Subscribed_ReportsActiveSubscription,
    TestSize.Level0)
{
    auto &manager = NavigationManager::GetInstance();
    NativePreferences::LocationPoint homePoint = DataFabricAddressTest::MakeWgs84HomePoint();
    NativePreferences::LocationPoint companyPoint = DataFabricAddressTest::MakeWgs84CompanyPoint();
    sptr<NativePreferences::IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    ASSERT_EQ(manager.SubscribeNavigationManager(ActionType::SUBSCRIPTION, homePoint, companyPoint, callback,
        TEST_GENERATION), RUN_OK);
    ASSERT_EQ(manager.state_, NavigationManager::State::SUBSCRIBED);

    bool hadSubscription = manager.OnGeofenceRemoved();

    EXPECT_TRUE(hadSubscription);
    EXPECT_EQ(manager.state_, NavigationManager::State::SUBSCRIBED);
    EXPECT_EQ(DataFabricAddressTest::GetLiveViewUnsubscribeCount(), 0);
    EXPECT_EQ(DataFabricAddressTest::GetPassiveLocationUnsubscribeCount(), 0);
}

/**
 * @tc.name: OnGeofenceRemoved_NotSubscribed_ReturnsFalse
 * @tc.desc: Test the geofence removal reports no active subscription when the manager is not subscribed.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationManagerTest, OnGeofenceRemoved_NotSubscribed_ReturnsFalse, TestSize.Level0)
{
    auto &manager = NavigationManager::GetInstance();
    EXPECT_EQ(DataFabricAddressTest::GetPassiveLocationSubscribeCount(), 0);

    bool hadSubscription = manager.OnGeofenceRemoved();

    EXPECT_FALSE(hadSubscription);
    EXPECT_EQ(manager.state_, NavigationManager::State::NOT_SUBSCRIBED);
    EXPECT_EQ(manager.activeGeneration_, 0u);
}

/**
 * @tc.name: GeofenceServiceOffline_SubscribedManager_ResubscribesDependencies
 * @tc.desc: Test a subscribe action on a subscribed manager whose geofence service was killed rebuilds
 *           the live view and passive location subscriptions instead of faking a success.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationManagerTest, GeofenceServiceOffline_SubscribedManager_ResubscribesDependencies,
    TestSize.Level0)
{
    auto &manager = NavigationManager::GetInstance();
    NativePreferences::LocationPoint homePoint = DataFabricAddressTest::MakeWgs84HomePoint();
    NativePreferences::LocationPoint companyPoint = DataFabricAddressTest::MakeWgs84CompanyPoint();
    sptr<NativePreferences::IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    ASSERT_EQ(manager.SubscribeNavigationManager(ActionType::SUBSCRIPTION, homePoint, companyPoint, callback,
        TEST_GENERATION), RUN_OK);
    ASSERT_EQ(DataFabricAddressTest::GetLiveViewSubscribeCount(), 1);

    DataFabricAddressTest::SetGeofenceServiceAlive(false);
    EXPECT_EQ(manager.SubscribeNavigationManager(ActionType::SUBSCRIPTION, homePoint, companyPoint, callback,
        TEST_GENERATION), RUN_OK);
    EXPECT_EQ(manager.state_, NavigationManager::State::SUBSCRIBED);
    EXPECT_EQ(DataFabricAddressTest::GetLiveViewSubscribeCount(), 2);
    EXPECT_EQ(DataFabricAddressTest::GetPassiveLocationSubscribeCount(), 2);
}

/**
 * @tc.name: UnsubscribeNavigationManager_StaleGeneration_SkipsTeardown
 * @tc.desc: Test the teardown of a replaced subscription is refused when its generation no longer
 *           matches the active one, so the dependencies and the state of the new subscription stay untouched.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationManagerTest, UnsubscribeNavigationManager_StaleGeneration_SkipsTeardown,
    TestSize.Level0)
{
    auto &manager = NavigationManager::GetInstance();
    // A new subscription advanced the active generation, the old owner retries the teardown.
    manager.state_ = NavigationManager::State::SUBSCRIBED;
    manager.activeGeneration_ = 2;

    int32_t result = manager.UnsubscribeNavigationManager(1);
    EXPECT_EQ(result, RUN_OK);
    EXPECT_EQ(manager.state_, NavigationManager::State::SUBSCRIBED);
    EXPECT_EQ(manager.activeGeneration_, 2u);
    EXPECT_EQ(DataFabricAddressTest::GetLiveViewUnsubscribeCount(), 0);
    EXPECT_EQ(DataFabricAddressTest::GetPassiveLocationUnsubscribeCount(), 0);
}

/**
 * @tc.name: RetryUnsubscribeNavigationManager_Subscribed_SkipsTeardown
 * @tc.desc: Test an explicit retry of a removed cache entry never tears down an active subscription.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationManagerTest, RetryUnsubscribeNavigationManager_Subscribed_SkipsTeardown,
    TestSize.Level0)
{
    auto &manager = NavigationManager::GetInstance();
    manager.state_ = NavigationManager::State::SUBSCRIBED;
    manager.activeGeneration_ = TEST_GENERATION;

    int32_t result = manager.RetryUnsubscribeNavigationManager();

    EXPECT_EQ(result, RUN_OK);
    EXPECT_EQ(manager.state_, NavigationManager::State::SUBSCRIBED);
    EXPECT_EQ(manager.activeGeneration_, TEST_GENERATION);
    EXPECT_EQ(DataFabricAddressTest::GetLiveViewUnsubscribeCount(), 0);
    EXPECT_EQ(DataFabricAddressTest::GetPassiveLocationUnsubscribeCount(), 0);
}

/**
 * @tc.name: UnsubscribeStaleCollections_ActiveGenerationInSet_TearsDown
 * @tc.desc: Test the stale cleanup tears the collection down when the active generation is one of the
 *           removed generations, even if it is not the highest one.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationManagerTest, UnsubscribeStaleCollections_ActiveGenerationInSet_TearsDown,
    TestSize.Level0)
{
    auto &manager = NavigationManager::GetInstance();
    manager.state_ = NavigationManager::State::SUBSCRIBED;
    manager.activeGeneration_ = 1;

    int32_t result = manager.UnsubscribeStaleCollections({ 2, 1 });

    EXPECT_EQ(result, RUN_OK);
    EXPECT_EQ(manager.state_, NavigationManager::State::NOT_SUBSCRIBED);
    EXPECT_EQ(manager.activeGeneration_, 0u);
    EXPECT_EQ(DataFabricAddressTest::GetLiveViewUnsubscribeCount(), 1);
    EXPECT_EQ(DataFabricAddressTest::GetPassiveLocationUnsubscribeCount(), 1);
}

/**
 * @tc.name: UnsubscribeStaleCollections_ActiveGenerationNotInSet_SkipsTeardown
 * @tc.desc: Test the stale cleanup skips the teardown when the manager is subscribed by a generation
 *           outside the removed set.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationManagerTest, UnsubscribeStaleCollections_ActiveGenerationNotInSet_SkipsTeardown,
    TestSize.Level0)
{
    auto &manager = NavigationManager::GetInstance();
    manager.state_ = NavigationManager::State::SUBSCRIBED;
    manager.activeGeneration_ = 1;

    int32_t result = manager.UnsubscribeStaleCollections({ 2, 3 });

    EXPECT_EQ(result, RUN_OK);
    EXPECT_EQ(manager.state_, NavigationManager::State::SUBSCRIBED);
    EXPECT_EQ(manager.activeGeneration_, 1u);
    EXPECT_EQ(DataFabricAddressTest::GetLiveViewUnsubscribeCount(), 0);
    EXPECT_EQ(DataFabricAddressTest::GetPassiveLocationUnsubscribeCount(), 0);
}

/**
 * @tc.name: SubscribeNavigationManager_GenerationAdvanced_ResubscribesWithNewCallback
 * @tc.desc: Test the fast path is refused when the subscription generation moved on, the new owner
 *           installs its own callback by rebuilding the dependencies instead of faking a success.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationManagerTest,
    SubscribeNavigationManager_GenerationAdvanced_ResubscribesWithNewCallback, TestSize.Level0)
{
    auto &manager = NavigationManager::GetInstance();
    NativePreferences::LocationPoint homePoint = DataFabricAddressTest::MakeWgs84HomePoint();
    NativePreferences::LocationPoint companyPoint = DataFabricAddressTest::MakeWgs84CompanyPoint();
    sptr<NativePreferences::IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();
    ASSERT_EQ(manager.SubscribeNavigationManager(ActionType::SUBSCRIPTION, homePoint, companyPoint, callback,
        TEST_GENERATION), RUN_OK);
    ASSERT_EQ(DataFabricAddressTest::GetLiveViewSubscribeCount(), 1);

    // The old owner is gone and a replacement subscription moves the generation on. The manager is
    // still in the SUBSCRIBED state of the old owner, the generation mismatch must refuse the fast
    // path and install the callback of the new owner by rebuilding the dependencies.
    EXPECT_EQ(manager.SubscribeNavigationManager(ActionType::SUBSCRIPTION, homePoint, companyPoint, callback,
        TEST_GENERATION + 1), RUN_OK);
    EXPECT_EQ(manager.state_, NavigationManager::State::SUBSCRIBED);
    EXPECT_EQ(manager.activeGeneration_, static_cast<uint64_t>(TEST_GENERATION + 1));
    EXPECT_EQ(DataFabricAddressTest::GetLiveViewSubscribeCount(), 2);
    EXPECT_EQ(DataFabricAddressTest::GetPassiveLocationSubscribeCount(), 2);
}

/**
 * @tc.name: StaleTeardownAndReplacementSubscription_BothOrders_KeepNewSubscription
 * @tc.desc: Test the two thread interleavings of a stale teardown and a replacement subscription. The
 *           manager serializes both actions on its lock, so only two orders exist: the teardown first,
 *           or the replacement first. Both must end with the new subscription alive, which is the
 *           property the generation fence exists to guarantee.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationManagerTest,
    StaleTeardownAndReplacementSubscription_BothOrders_KeepNewSubscription, TestSize.Level0)
{
    auto &manager = NavigationManager::GetInstance();
    NativePreferences::LocationPoint homePoint = DataFabricAddressTest::MakeWgs84HomePoint();
    NativePreferences::LocationPoint companyPoint = DataFabricAddressTest::MakeWgs84CompanyPoint();
    constexpr uint64_t oldGeneration = 1;
    constexpr uint64_t newGeneration = 2;

    // Order one: the stale teardown runs first and finishes, then the replacement subscription commits.
    {
        sptr<NativePreferences::IDataFabricAddressCallback> oldCallback = new TestDataFabricAddressCallbackStub();
        sptr<NativePreferences::IDataFabricAddressCallback> newCallback = new TestDataFabricAddressCallbackStub();
        ASSERT_EQ(manager.SubscribeNavigationManager(ActionType::SUBSCRIPTION, homePoint, companyPoint,
            oldCallback, oldGeneration), RUN_OK);
        ASSERT_EQ(manager.UnsubscribeNavigationManager(oldGeneration), RUN_OK);
        ASSERT_EQ(manager.state_, NavigationManager::State::NOT_SUBSCRIBED);
        EXPECT_EQ(manager.SubscribeNavigationManager(ActionType::SUBSCRIPTION, homePoint, companyPoint,
            newCallback, newGeneration), RUN_OK);
        EXPECT_EQ(manager.state_, NavigationManager::State::SUBSCRIBED);
        EXPECT_EQ(manager.activeGeneration_, newGeneration);
    }

    // Order two: the replacement subscription commits first, the stale teardown of the old owner runs
    // afterwards and must be refused instead of clearing the replacement.
    manager.state_ = NavigationManager::State::NOT_SUBSCRIBED;
    manager.activeGeneration_ = 0;
    sptr<NativePreferences::IDataFabricAddressCallback> oldCallback = new TestDataFabricAddressCallbackStub();
    sptr<NativePreferences::IDataFabricAddressCallback> newCallback = new TestDataFabricAddressCallbackStub();
    ASSERT_EQ(manager.SubscribeNavigationManager(ActionType::SUBSCRIPTION, homePoint, companyPoint,
        oldCallback, oldGeneration), RUN_OK);
    ASSERT_EQ(manager.SubscribeNavigationManager(ActionType::SUBSCRIPTION, homePoint, companyPoint,
        newCallback, newGeneration), RUN_OK);
    ASSERT_EQ(manager.activeGeneration_, newGeneration);
    const int32_t unsubscribeCountBeforeStale = DataFabricAddressTest::GetLiveViewUnsubscribeCount();

    EXPECT_EQ(manager.UnsubscribeNavigationManager(oldGeneration), RUN_OK);
    EXPECT_EQ(manager.state_, NavigationManager::State::SUBSCRIBED);
    EXPECT_EQ(manager.activeGeneration_, newGeneration);
    EXPECT_EQ(DataFabricAddressTest::GetLiveViewUnsubscribeCount(), unsubscribeCountBeforeStale);
}

/**
 * @tc.name: UnsubscribeRacingReplacementSubscription_KeepsCommittedGeneration
 * @tc.desc: Test a replacement subscription started while the old teardown is in progress. The teardown
 *           clears its generation atomically with the state transition, so the generation committed by
 *           the replacement after the teardown must not be overwritten.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationManagerTest,
    UnsubscribeRacingReplacementSubscription_KeepsCommittedGeneration, TestSize.Level0)
{
    auto &manager = NavigationManager::GetInstance();
    constexpr uint64_t oldGeneration = 1;
    constexpr uint64_t newGeneration = 2;
    NativePreferences::LocationPoint homePoint = DataFabricAddressTest::MakeWgs84HomePoint();
    NativePreferences::LocationPoint companyPoint = DataFabricAddressTest::MakeWgs84CompanyPoint();
    sptr<NativePreferences::IDataFabricAddressCallback> oldCallback = new TestDataFabricAddressCallbackStub();
    sptr<NativePreferences::IDataFabricAddressCallback> newCallback = new TestDataFabricAddressCallbackStub();
    ASSERT_EQ(manager.SubscribeNavigationManager(ActionType::SUBSCRIPTION, homePoint, companyPoint,
        oldCallback, oldGeneration), RUN_OK);

    std::atomic<bool> replacementStarted { false };
    std::thread replacement;
    DataFabricAddressTest::SetNavigationDataCollectHook([&manager, &replacementStarted, &replacement, homePoint,
        companyPoint, newCallback, newGeneration]() {
        // The hook runs while the teardown is in progress and the manager lock is released. The replacement
        // subscription below waits for the teardown to settle, then commits its own generation.
        if (!replacementStarted.exchange(true)) {
            replacement = std::thread([&manager, homePoint, companyPoint, newCallback, newGeneration]() {
                manager.SubscribeNavigationManager(ActionType::SUBSCRIPTION, homePoint, companyPoint,
                    newCallback, newGeneration);
            });
        }
    });

    EXPECT_EQ(manager.UnsubscribeNavigationManager(oldGeneration), RUN_OK);
    // The hook must have started the replacement, otherwise the test would not exercise the race.
    EXPECT_TRUE(replacement.joinable());
    if (replacement.joinable()) {
        replacement.join();
    }
    // The replacement committed after the teardown, its generation must survive the teardown reset.
    EXPECT_EQ(manager.state_, NavigationManager::State::SUBSCRIBED);
    EXPECT_EQ(manager.activeGeneration_, newGeneration);
}

/**
 * @tc.name: SubscribeNavigationManager_PassiveFailureThenRetry_Recovers
 * @tc.desc: Test a takeover which fails on the passive subscription leaves the manager not subscribed, and
 *           a following subscription of the previous owner rebuilds the collection.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationManagerTest,
    SubscribeNavigationManager_PassiveFailureThenRetry_Recovers, TestSize.Level0)
{
    auto &manager = NavigationManager::GetInstance();
    constexpr uint64_t firstGeneration = 1;
    constexpr uint64_t secondGeneration = 2;
    NativePreferences::LocationPoint homePoint = DataFabricAddressTest::MakeWgs84HomePoint();
    NativePreferences::LocationPoint companyPoint = DataFabricAddressTest::MakeWgs84CompanyPoint();
    sptr<NativePreferences::IDataFabricAddressCallback> firstCallback = new TestDataFabricAddressCallbackStub();
    sptr<NativePreferences::IDataFabricAddressCallback> secondCallback = new TestDataFabricAddressCallbackStub();
    ASSERT_EQ(manager.SubscribeNavigationManager(ActionType::SUBSCRIPTION, homePoint, companyPoint,
        firstCallback, firstGeneration), RUN_OK);
    ASSERT_EQ(manager.state_, NavigationManager::State::SUBSCRIBED);

    // The replacement moves the generation on, so it takes the slow path and fails on the passive location.
    DataFabricAddressTest::SetPassiveLocationSubscribeResult(INTERNAL_EXCEPTION);
    EXPECT_EQ(manager.SubscribeNavigationManager(ActionType::SUBSCRIPTION, homePoint, companyPoint,
        secondCallback, secondGeneration), INTERNAL_EXCEPTION);
    EXPECT_EQ(manager.state_, NavigationManager::State::NOT_SUBSCRIBED);

    // Re-subscribing the previous owner rebuilds the collection.
    DataFabricAddressTest::SetPassiveLocationSubscribeResult(RUN_OK);
    EXPECT_EQ(manager.SubscribeNavigationManager(ActionType::SUBSCRIPTION, homePoint, companyPoint,
        firstCallback, firstGeneration), RUN_OK);
    EXPECT_EQ(manager.state_, NavigationManager::State::SUBSCRIBED);
    EXPECT_EQ(manager.activeGeneration_, firstGeneration);
}

/**
 * @tc.name: SubscribeNavigationManager_FastPathConditions_AllCombinations
 * @tc.desc: Test all combinations of the fast path condition: subscription state, geofence alive and
 *           generation ownership decide whether the dependencies are resubscribed.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressNavigationManagerTest,
    SubscribeNavigationManager_FastPathConditions_AllCombinations, TestSize.Level0)
{
    auto &manager = NavigationManager::GetInstance();
    constexpr uint64_t currentGeneration = 1;
    constexpr uint64_t nextGeneration = 2;
    NativePreferences::LocationPoint homePoint = DataFabricAddressTest::MakeWgs84HomePoint();
    NativePreferences::LocationPoint companyPoint = DataFabricAddressTest::MakeWgs84CompanyPoint();
    sptr<NativePreferences::IDataFabricAddressCallback> callback = new TestDataFabricAddressCallbackStub();

    // Case 1: not subscribed, the slow path subscribes the dependencies.
    EXPECT_EQ(manager.SubscribeNavigationManager(ActionType::SUBSCRIPTION, homePoint, companyPoint, callback,
        currentGeneration), RUN_OK);
    EXPECT_EQ(manager.state_, NavigationManager::State::SUBSCRIBED);
    EXPECT_EQ(DataFabricAddressTest::GetLiveViewSubscribeCount(), 1);

    // Case 2: subscribed, geofence alive and same generation, the fast path keeps the dependencies.
    EXPECT_EQ(manager.SubscribeNavigationManager(ActionType::SUBSCRIPTION, homePoint, companyPoint, callback,
        currentGeneration), RUN_OK);
    EXPECT_EQ(DataFabricAddressTest::GetLiveViewSubscribeCount(), 1);

    // Case 3: subscribed, geofence alive and a different generation, the slow path resubscribes.
    EXPECT_EQ(manager.SubscribeNavigationManager(ActionType::SUBSCRIPTION, homePoint, companyPoint, callback,
        nextGeneration), RUN_OK);
    EXPECT_EQ(DataFabricAddressTest::GetLiveViewSubscribeCount(), 2);
    EXPECT_EQ(manager.activeGeneration_, nextGeneration);

    // Case 4: subscribed, geofence offline and same generation, the slow path resubscribes.
    DataFabricAddressTest::SetGeofenceServiceAlive(false);
    EXPECT_EQ(manager.SubscribeNavigationManager(ActionType::SUBSCRIPTION, homePoint, companyPoint, callback,
        nextGeneration), RUN_OK);
    EXPECT_EQ(DataFabricAddressTest::GetLiveViewSubscribeCount(), 3);

    // Case 5: subscribed, geofence offline and a different generation, the slow path resubscribes.
    EXPECT_EQ(manager.SubscribeNavigationManager(ActionType::SUBSCRIPTION, homePoint, companyPoint, callback,
        nextGeneration + 1), RUN_OK);
    EXPECT_EQ(DataFabricAddressTest::GetLiveViewSubscribeCount(), 4);
}
