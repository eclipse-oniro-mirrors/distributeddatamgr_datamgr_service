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

#include "navigation_mock.h"

#include <functional>
#include <utility>
#include <vector>

#include "navigation_live_view_monitor.h"
#include "navigation_manager.h"

namespace {
int32_t g_subscribeResult = 0;
int32_t g_unsubscribeResult = 0;
int32_t g_unsubscribeManagerCount = 0;
uint64_t g_lastSubscribeGeneration = 0;
uint64_t g_lastUnsubscribeGeneration = 0;
std::vector<uint64_t> g_lastUnsubscribeGenerations;
bool g_lastUnsubscribeRetry = false;
OHOS::sptr<OHOS::NativePreferences::IDataFabricAddressCallback> g_lastSubscribeCallback;

std::vector<int32_t> g_subscribeActions;
std::function<void()> g_subscribeActionHook;
std::function<void()> g_unsubscribeActionHook;
bool g_locatorHadSubscription = false;
int32_t g_locatorRemovedCount = 0;
} // namespace

namespace OHOS {
namespace DataFabricAddress {
using namespace NativePreferences;

NavigationManager &NavigationManager::GetInstance()
{
    static NavigationManager instance;
    return instance;
}

int32_t NavigationManager::SubscribeNavigationManager(const ActionType& actionType,
    const LocationPoint &homePoint, const LocationPoint &companyPoint,
    const sptr<IDataFabricAddressCallback> &callback, uint64_t generation)
{
    g_lastSubscribeGeneration = generation;
    g_lastSubscribeCallback = callback;
    if (g_subscribeActionHook != nullptr) {
        g_subscribeActionHook();
    }
    g_subscribeActions.push_back(static_cast<int32_t>(actionType));
    return g_subscribeResult;
}

namespace {
void RecordUnsubscribe(const std::vector<uint64_t>& generations, uint64_t lastGeneration, bool retry)
{
    g_lastUnsubscribeGenerations = generations;
    g_lastUnsubscribeGeneration = lastGeneration;
    g_lastUnsubscribeRetry = retry;
    if (g_unsubscribeActionHook != nullptr) {
        g_unsubscribeActionHook();
    }
    g_unsubscribeManagerCount++;
}
} // namespace

int32_t NavigationManager::UnsubscribeNavigationManager(uint64_t generation)
{
    RecordUnsubscribe(std::vector<uint64_t> { generation }, generation, false);
    return g_unsubscribeResult;
}

int32_t NavigationManager::UnsubscribeStaleCollections(const std::vector<uint64_t>& generations)
{
    uint64_t highestGeneration = 0;
    for (uint64_t generation : generations) {
        if (generation > highestGeneration) {
            highestGeneration = generation;
        }
    }
    RecordUnsubscribe(generations, highestGeneration, false);
    return g_unsubscribeResult;
}

int32_t NavigationManager::RetryUnsubscribeNavigationManager()
{
    RecordUnsubscribe({}, 0, true);
    return g_unsubscribeResult;
}

bool NavigationManager::OnGeofenceRemoved()
{
    return g_locatorHadSubscription;
}

NavigationLiveViewMonitor &NavigationLiveViewMonitor::GetInstance()
{
    static NavigationLiveViewMonitor instance;
    return instance;
}

void NavigationLiveViewMonitor::SetGeofenceServiceAlive(bool alive)
{
    (void)alive;
}

bool NavigationManager::OnLocatorRemoved()
{
    g_locatorRemovedCount++;
    return g_locatorHadSubscription;
}
} // End of namespace DataFabricAddress

namespace DataFabricAddressTest {

void ResetNavigationManagerMock()
{
    g_subscribeResult = 0;
    g_unsubscribeResult = 0;
    g_unsubscribeManagerCount = 0;
    g_lastSubscribeGeneration = 0;
    g_lastUnsubscribeGeneration = 0;
    g_lastUnsubscribeGenerations.clear();
    g_lastUnsubscribeRetry = false;
    g_lastSubscribeCallback = nullptr;
    g_subscribeActions.clear();
    g_subscribeActionHook = nullptr;
    g_unsubscribeActionHook = nullptr;
    g_locatorHadSubscription = false;
    g_locatorRemovedCount = 0;
}

void SetSubscribeNavigationManagerResult(int32_t result)
{
    g_subscribeResult = result;
}

void SetSubscribeNavigationManagerHook(std::function<void()> hook)
{
    g_subscribeActionHook = std::move(hook);
}

void SetUnsubscribeNavigationManagerHook(std::function<void()> hook)
{
    g_unsubscribeActionHook = std::move(hook);
}

void SetUnsubscribeNavigationManagerResult(int32_t result)
{
    g_unsubscribeResult = result;
}

int32_t GetSubscribeActionCount()
{
    return static_cast<int32_t>(g_subscribeActions.size());
}

int32_t GetLastSubscribeAction()
{
    if (g_subscribeActions.empty()) {
        return -1;
    }
    return g_subscribeActions.back();
}

int32_t GetUnsubscribeManagerCallCount()
{
    return g_unsubscribeManagerCount;
}

uint64_t GetLastUnsubscribeGeneration()
{
    return g_lastUnsubscribeGeneration;
}

std::vector<uint64_t> GetLastUnsubscribeGenerations()
{
    return g_lastUnsubscribeGenerations;
}

bool GetLastUnsubscribeRetry()
{
    return g_lastUnsubscribeRetry;
}

uint64_t GetLastSubscribeGeneration()
{
    return g_lastSubscribeGeneration;
}

sptr<OHOS::NativePreferences::IDataFabricAddressCallback> GetLastSubscribeCallback()
{
    return g_lastSubscribeCallback;
}

void SetLocatorHadSubscription(bool hadSubscription)
{
    g_locatorHadSubscription = hadSubscription;
}

int32_t GetLocatorRemovedCount()
{
    return g_locatorRemovedCount;
}
} // End of namespace DataFabricAddressTest
} // End of namespace OHOS
