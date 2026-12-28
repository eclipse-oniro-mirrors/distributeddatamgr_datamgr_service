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
#include <new>

#include <gtest/gtest.h>

#include "data_fabric_address_errors.h"
#include "data_fabric_address_test_utils.h"
#include "navigation_live_view_monitor.h"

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
constexpr double INVALID_REFERENCE_LAT = 100.0;
constexpr double INVALID_REFERENCE_LNG = 200.0;
constexpr uint64_t TEST_INITIAL_GENERATION = 1;
constexpr uint64_t TEST_EXISTING_GENERATION = 5;
int32_t g_subscribeCount = 0;
int32_t g_unsubscribeCount = 0;
bool g_failNothrowAllocation = false;

int32_t FakeSubscribeLiveView(const sptr<IRemoteObject> &observer)
{
    (void)observer;
    g_subscribeCount++;
    return 0;
}

int32_t FakeUnsubscribeLiveView()
{
    g_unsubscribeCount++;
    return 0;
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

// Replace the global nothrow allocation function so the observer allocation failure branch can be forced.
void *operator new(std::size_t size, const std::nothrow_t &) noexcept
{
    if (g_failNothrowAllocation && size == sizeof(LiveViewObserverImpl)) {
        return nullptr;
    }
    return ::operator new(size);
}

void operator delete(void *ptr, const std::nothrow_t &) noexcept
{
    ::operator delete(ptr);
}

class NavigationLiveViewBranchTest : public testing::Test {
public:
    void SetUp() override
    {
        ResetMonitor();
        g_subscribeCount = 0;
        g_unsubscribeCount = 0;
    }

    void TearDown() override
    {
        ResetMonitor();
    }

    static void ResetMonitor()
    {
        auto &monitor = NavigationLiveViewMonitor::GetInstance();
        monitor.isSubscribed_.store(false);
        monitor.isUnsubscribing_.store(false);
        monitor.geofenceServiceAlive_.store(false);
        monitor.ownerGeneration_ = 0;
        monitor.ownerObserverId_ = 0;
        monitor.observer_ = nullptr;
        monitor.callback_ = nullptr;
        monitor.homePoint_ = { INVALID_REFERENCE_LAT, INVALID_REFERENCE_LNG };
        monitor.companyPoint_ = { INVALID_REFERENCE_LAT, INVALID_REFERENCE_LNG };
    }

    static sptr<TestDataFabricAddressCallbackStub> MakeCallback()
    {
        return sptr<TestDataFabricAddressCallbackStub>(new TestDataFabricAddressCallbackStub());
    }

    static LocationPoint MakeHome()
    {
        return { 31.2304, 121.4737 };
    }

    static LocationPoint MakeCompany()
    {
        return { 31.2204, 121.4137 };
    }
};

/**
 * @tc.name: NavigationLiveViewBranchTest001
 * @tc.desc: Test live view subscribe rejects generation zero before loading the geofence api.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationLiveViewBranchTest, NavigationLiveViewBranchTest001, TestSize.Level0)
{
    auto &monitor = NavigationLiveViewMonitor::GetInstance();
    auto callback = MakeCallback();
    EXPECT_EQ(monitor.SubscribeNavigationLiveView(MakeHome(), MakeCompany(), callback, 0), INTERNAL_EXCEPTION);
    EXPECT_FALSE(monitor.isSubscribed_.load());
    EXPECT_EQ(monitor.ownerGeneration_, 0u);
    EXPECT_EQ(g_subscribeCount, 0);
}

/**
 * @tc.name: NavigationLiveViewBranchTest002
 * @tc.desc: Test subscribed monitor with zero owner generation allows owner check and reference update.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationLiveViewBranchTest, NavigationLiveViewBranchTest002, TestSize.Level0)
{
    auto &monitor = NavigationLiveViewMonitor::GetInstance();
    auto callback = MakeCallback();
    monitor.isSubscribed_.store(true);
    monitor.ownerGeneration_ = 0;
    monitor.callback_ = callback;
    monitor.observer_ = sptr<LiveViewObserverImpl>(new LiveViewObserverImpl(TEST_INITIAL_GENERATION));
    bool handled = true;
    uint64_t oldOwnerGeneration = 0;
    EXPECT_EQ(monitor.CheckSubscribedOwner(MakeHome(), MakeCompany(), callback, TEST_INITIAL_GENERATION,
        handled, oldOwnerGeneration), RUN_OK);
    EXPECT_FALSE(handled);
    LocationPoint newHome = { 32.0, 122.0 };
    monitor.UpdateReferenceLocation(newHome, MakeCompany(), TEST_INITIAL_GENERATION);
    EXPECT_DOUBLE_EQ(monitor.GetHomePoint().latitude, newHome.latitude);
    EXPECT_DOUBLE_EQ(monitor.GetCompanyPoint().longitude, MakeCompany().longitude);
}

/**
 * @tc.name: NavigationLiveViewBranchTest003
 * @tc.desc: Test stale live view subscribe is rejected before the geofence call when a newer owner exists.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationLiveViewBranchTest, NavigationLiveViewBranchTest003, TestSize.Level0)
{
    auto &monitor = NavigationLiveViewMonitor::GetInstance();
    auto callback = MakeCallback();
    monitor.isSubscribed_.store(true);
    monitor.ownerGeneration_ = TEST_EXISTING_GENERATION;
    monitor.callback_ = callback;
    monitor.observer_ = sptr<LiveViewObserverImpl>(new LiveViewObserverImpl(TEST_EXISTING_GENERATION));
    int32_t errorCode = RUN_OK;
    EXPECT_EQ(monitor.DoSubscribeNavigationLiveView(MakeHome(), MakeCompany(), callback,
        TEST_INITIAL_GENERATION, errorCode), INTERNAL_EXCEPTION);
    EXPECT_EQ(monitor.ownerGeneration_, TEST_EXISTING_GENERATION);
    EXPECT_TRUE(monitor.callback_.GetRefPtr() == callback.GetRefPtr());
    EXPECT_EQ(g_subscribeCount, 0);
}

/**
 * @tc.name: NavigationLiveViewBranchTest004
 * @tc.desc: Test direct unsubscribe clears state when the owner generation is still zero.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationLiveViewBranchTest, NavigationLiveViewBranchTest004, TestSize.Level0)
{
    auto &monitor = NavigationLiveViewMonitor::GetInstance();
    auto callback = MakeCallback();
    ASSERT_EQ(monitor.SubscribeNavigationLiveView(MakeHome(), MakeCompany(), callback,
        TEST_INITIAL_GENERATION), RUN_OK);
    monitor.ownerGeneration_ = 0;
    EXPECT_EQ(monitor.DoUnsubscribeNavigationLiveView(TEST_INITIAL_GENERATION), RUN_OK);
    EXPECT_FALSE(monitor.isSubscribed_.load());
    EXPECT_TRUE(monitor.observer_ == nullptr);
    EXPECT_TRUE(monitor.callback_ == nullptr);
    EXPECT_EQ(monitor.ownerGeneration_, 0u);
    EXPECT_EQ(g_unsubscribeCount, 1);
}

/**
 * @tc.name: NavigationLiveViewBranchTest005
 * @tc.desc: Test report drops a null observer and reports with the current owner observer.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationLiveViewBranchTest, NavigationLiveViewBranchTest005, TestSize.Level0)
{
    auto &monitor = NavigationLiveViewMonitor::GetInstance();
    auto callback = MakeCallback();
    ASSERT_EQ(monitor.SubscribeNavigationLiveView(MakeHome(), MakeCompany(), callback,
        TEST_INITIAL_GENERATION), RUN_OK);
    monitor.ReportNavigationData(StatusCode::SUCCESS, "null observer", TEST_INITIAL_GENERATION, 0);
    EXPECT_EQ(callback->callCount, 0);
    monitor.ReportNavigationData(StatusCode::SUCCESS, "owner report", TEST_INITIAL_GENERATION,
        monitor.ownerObserverId_);
    EXPECT_EQ(callback->callCount, 1);
    EXPECT_EQ(callback->lastResult, "owner report");
}

/**
 * @tc.name: NavigationLiveViewBranchTest006
 * @tc.desc: Test subscribe returns internal error when the nothrow observer allocation fails.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(NavigationLiveViewBranchTest, NavigationLiveViewBranchTest006, TestSize.Level0)
{
    auto &monitor = NavigationLiveViewMonitor::GetInstance();
    auto callback = MakeCallback();
    g_failNothrowAllocation = true;
    int32_t result = monitor.SubscribeNavigationLiveView(MakeHome(), MakeCompany(), callback, TEST_INITIAL_GENERATION);
    g_failNothrowAllocation = false;
    EXPECT_EQ(result, INTERNAL_EXCEPTION);
    EXPECT_FALSE(monitor.isSubscribed_.load());
    EXPECT_TRUE(monitor.observer_ == nullptr);
    EXPECT_TRUE(monitor.callback_ == nullptr);
    EXPECT_EQ(g_subscribeCount, 0);
}
