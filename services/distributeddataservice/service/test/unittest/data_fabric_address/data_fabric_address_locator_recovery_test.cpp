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

#include <cstring>
#include <memory>
#include <string>

#include <gtest/gtest.h>

#include "data_fabric_address_errors.h"
#include "data_fabric_address_service_impl.h"
#include "data_fabric_address_test_utils.h"
#include "executor_pool.h"
#include "fakes/navigation_mock.h"
#include "location.h"
#include "location_mock.h"
#include "navigation_base_data.h"
#include "navigation_live_view_monitor.h"
#include "navigation_passive_location_handler.h"
#include "system_ability_definition.h"

using namespace OHOS;
using namespace OHOS::DataFabricAddress;
using namespace NativePreferences;
using namespace testing;
using namespace testing::ext;
using DataFabricAddressTest::TestDataFabricAddressCallbackStub;

namespace {
constexpr const char *GEOFENCE_LIB_NAME = "libgeofence_client.z.so";
constexpr const char *SUBSCRIBE_LIVE_VIEW_SYMBOL = "CSubscribeLiveView";
constexpr const char *UNSUBSCRIBE_LIVE_VIEW_SYMBOL = "CUnsubscribeLiveView";
constexpr int32_t TEST_NOTIFICATION_ID = 1;
constexpr int64_t TEST_TIMESTAMP = 1000;
constexpr double TEST_DISTANCE = 1000.0;
constexpr size_t TEST_EXECUTOR_MAX_THREADS = 2;
constexpr size_t TEST_EXECUTOR_MIN_THREADS = 1;

int32_t g_fakeSubscribeCount = 0;
int32_t g_fakeUnsubscribeCount = 0;

int32_t FakeSubscribeLiveView(const sptr<IRemoteObject> &observer)
{
    (void)observer;
    g_fakeSubscribeCount++;
    return 0;
}

int32_t FakeUnsubscribeLiveView()
{
    g_fakeUnsubscribeCount++;
    return 0;
}

LiveViewEvent MakeLiveViewEvent(LiveViewEventType eventType)
{
    LiveViewEvent event;
    event.eventType = eventType;
    event.bundleName = "com.example.navi";
    event.notificationId = TEST_NOTIFICATION_ID;
    event.timestamp = TEST_TIMESTAMP;
    return event;
}
} // namespace

extern "C" {
void *FakeDlopen(const char *fileName, int flag)
{
    (void)flag;
    if (fileName == nullptr || std::strstr(fileName, GEOFENCE_LIB_NAME) == nullptr) {
        return nullptr;
    }
    return reinterpret_cast<void *>(1);
}

void *FakeDlsym(void *handle, const char *symbol)
{
    (void)handle;
    if (symbol != nullptr && std::strcmp(symbol, SUBSCRIBE_LIVE_VIEW_SYMBOL) == 0) {
        return reinterpret_cast<void *>(&FakeSubscribeLiveView);
    }
    if (symbol != nullptr && std::strcmp(symbol, UNSUBSCRIBE_LIVE_VIEW_SYMBOL) == 0) {
        return reinterpret_cast<void *>(&FakeUnsubscribeLiveView);
    }
    return nullptr;
}

int FakeDlclose(void *handle)
{
    (void)handle;
    return 0;
}
}

class DataFabricAddressLocatorRecoveryTest : public testing::Test {
public:
    void SetUp() override
    {
        DataFabricAddressTest::ResetNavigationCommonUtilsMock();
        DataFabricAddressTest::ResetLocationMock();
        ResetLiveViewMonitor();
        ResetPassiveLocationHandler();
        ResetFactory();
        {
            std::lock_guard<std::mutex> lock(DataFabricAddressServiceImpl::binderInfoMutex_);
            DataFabricAddressServiceImpl::binderInfo_.executors = nullptr;
        }
        InitFactory();
        g_fakeSubscribeCount = 0;
        g_fakeUnsubscribeCount = 0;
    }

    void TearDown() override
    {
        ResetFactory();
        ResetLiveViewMonitor();
        ResetPassiveLocationHandler();
        {
            std::lock_guard<std::mutex> lock(DataFabricAddressServiceImpl::binderInfoMutex_);
            DataFabricAddressServiceImpl::binderInfo_.executors = nullptr;
        }
    }

protected:
    static void InitFactory()
    {
        DataFabricAddressServiceImpl::factory_.staticActs_->OnSystemAbilityAdded(LOCATION_LOCATOR_SA_ID, "");
    }

    static void ResetFactory()
    {
        DataFabricAddressServiceImpl::factory_.staticActs_->OnSystemAbilityRemoved(LOCATION_LOCATOR_SA_ID, "");
    }

    static void ResetLiveViewMonitor()
    {
        auto &monitor = NavigationLiveViewMonitor::GetInstance();
        monitor.isSubscribed_.store(false);
        monitor.isUnsubscribing_.store(false);
        monitor.geofenceServiceAlive_.store(false);
        monitor.ownerGeneration_ = 0;
        monitor.ownerObserverId_ = 0;
        monitor.observer_ = nullptr;
        monitor.callback_ = nullptr;
        monitor.homePoint_ = { NativePreferences::DEFAULT_INVALID_LAT_VALUE,
            NativePreferences::DEFAULT_INVALID_LNG_VALUE };
        monitor.companyPoint_ = { NativePreferences::DEFAULT_INVALID_LAT_VALUE,
            NativePreferences::DEFAULT_INVALID_LNG_VALUE };
    }

    static void ResetPassiveLocationHandler()
    {
        auto &handler = NavigationPassiveLocationHandler::GetInstance();
        handler.isSubscribed_.store(false);
        handler.stopFailed_.store(false);
        handler.passiveCallback_ = nullptr;
    }
};

/**
 * @tc.name: LocatorRecovery_OriginalListener_ReceivesPostRecoveryReport
 * @tc.desc: Test the callback registered before the locator restart still receives a navigation report
 *           when the locator delivers a new position after it is added again.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressLocatorRecoveryTest,
    LocatorRecovery_OriginalListener_ReceivesPostRecoveryReport, TestSize.Level0)
{
    DataFabricAddressTest::SetGetDistanceResults(true, TEST_DISTANCE, TEST_DISTANCE);
    DataFabricAddressTest::SetShortDistanceResult(false);
    DataFabricAddressTest::SetNowSecondTimestamp(TEST_TIMESTAMP);

    auto service = std::make_shared<DataFabricAddressServiceImpl>();
    auto executors = std::make_shared<ExecutorPool>(TEST_EXECUTOR_MAX_THREADS, TEST_EXECUTOR_MIN_THREADS);
    DistributedData::FeatureSystem::Feature::BindInfo bindInfo;
    bindInfo.executors = executors;
    ASSERT_EQ(service->OnBind(bindInfo), RUN_OK);
    sptr<TestDataFabricAddressCallbackStub> callback = new TestDataFabricAddressCallbackStub();
    NativePreferences::DataFabricAddressParams params = DataFabricAddressTest::MakeCommuteSubscriptionParams(
        DataFabricAddressTest::MakeWgs84HomePoint(), DataFabricAddressTest::MakeWgs84CompanyPoint());
    ASSERT_EQ(service->Subscribe(params, callback), RUN_OK);
    ASSERT_EQ(g_fakeSubscribeCount, 1);

    auto &monitor = NavigationLiveViewMonitor::GetInstance();
    ASSERT_TRUE(monitor.observer_ != nullptr);
    monitor.observer_->OnLiveViewChanged(MakeLiveViewEvent(LiveViewEventType::LIVE_VIEW_START));

    sptr<Location::ILocatorCallback> locatorCallback =
        DataFabricAddressTest::GetLastStartLocatingCallback();
    ASSERT_TRUE(locatorCallback != nullptr);

    DataFabricAddressServiceImpl::factory_.staticActs_->OnSystemAbilityRemoved(LOCATION_LOCATOR_SA_ID, "");
    EXPECT_FALSE(DataFabricAddressServiceImpl::factory_.IsInited());
    DataFabricAddressServiceImpl::factory_.staticActs_->OnSystemAbilityAdded(LOCATION_LOCATOR_SA_ID, "");
    EXPECT_TRUE(DataFabricAddressServiceImpl::factory_.IsInited());

    // The locator client re-delivers the position through the callback registered before the restart.
    locatorCallback->OnLocationReport(std::make_unique<Location::Location>(31.2304, 121.4737));
    locatorCallback->OnLocationReport(std::make_unique<Location::Location>(31.2204, 121.4137));
    locatorCallback->OnLocationReport(std::make_unique<Location::Location>(31.2104, 121.4037));

    monitor.observer_->OnLiveViewChanged(MakeLiveViewEvent(LiveViewEventType::LIVE_VIEW_END));

    ASSERT_EQ(callback->callCount, 1);
    EXPECT_EQ(callback->lastCode, StatusCode::SUCCESS);
    EXPECT_NE(callback->lastResult.find("\"startLatitude\":31.2304"), std::string::npos);
    EXPECT_NE(callback->lastResult.find("\"endLatitude\":31.2104"), std::string::npos);
    EXPECT_NE(callback->lastResult.find("\"latitude\":31.2204"), std::string::npos);
    EXPECT_FALSE(monitor.HasActiveNavigation());

    EXPECT_EQ(service->Unsubscribe(params), RUN_OK);
}
