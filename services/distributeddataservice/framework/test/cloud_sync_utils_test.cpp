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
#include "cloud/asset_loader.h"
#include "cloud/cloud_db.h"
#include "cloud/cloud_last_sync_info.h"
#include "cloud/cloud_sync_utils.h"
#include "cloud/thermal_state.h"
#include "serializable/serializable.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS::DistributedData;

namespace OHOS::Test {
class CloudSyncUtilsTest : public testing::Test {
public:
    static void SetUpTestSuite() {}
    static void TearDownTestSuite() {}
    void SetUp() override {}
    void TearDown() override {}
};

HWTEST_F(CloudSyncUtilsTest, ConvertValidGeneralCode001, TestSize.Level0)
{
    EXPECT_EQ(CloudSyncUtils::ConvertValidGeneralCode(E_OK), E_OK);
    EXPECT_EQ(CloudSyncUtils::ConvertValidGeneralCode(E_ERROR), E_ERROR);
    EXPECT_EQ(CloudSyncUtils::ConvertValidGeneralCode(E_NETWORK_ERROR), E_NETWORK_ERROR);
    EXPECT_EQ(CloudSyncUtils::ConvertValidGeneralCode(E_CLOUD_DISABLED), E_CLOUD_DISABLED);
    EXPECT_EQ(CloudSyncUtils::ConvertValidGeneralCode(E_LOCKED_BY_OTHERS), E_LOCKED_BY_OTHERS);
    EXPECT_EQ(CloudSyncUtils::ConvertValidGeneralCode(E_RECODE_LIMIT_EXCEEDED), E_RECODE_LIMIT_EXCEEDED);
    EXPECT_EQ(CloudSyncUtils::ConvertValidGeneralCode(E_NO_SPACE_FOR_ASSET), E_NO_SPACE_FOR_ASSET);
    EXPECT_EQ(CloudSyncUtils::ConvertValidGeneralCode(E_BLOCKED_BY_NETWORK_STRATEGY),
        E_BLOCKED_BY_NETWORK_STRATEGY);
    EXPECT_EQ(CloudSyncUtils::ConvertValidGeneralCode(E_STOP_CLOUD_SYNC), E_STOP_CLOUD_SYNC);
    EXPECT_EQ(CloudSyncUtils::ConvertValidGeneralCode(E_DEVICE_TEMPERATURE_TOO_HIGH),
        E_DEVICE_TEMPERATURE_TOO_HIGH);
    EXPECT_EQ(CloudSyncUtils::ConvertValidGeneralCode(E_NO_LOCAL_SPACE_FOR_ASSET),
        E_NO_LOCAL_SPACE_FOR_ASSET);
    EXPECT_EQ(CloudSyncUtils::ConvertValidGeneralCode(E_BUSY), E_ERROR);
    EXPECT_EQ(CloudSyncUtils::ConvertValidGeneralCode(E_SYNC_TASK_MERGED), E_ERROR);
    EXPECT_EQ(CloudSyncUtils::ConvertValidGeneralCode(999), E_ERROR);
    EXPECT_EQ(CloudSyncUtils::ConvertValidGeneralCode(-1), E_ERROR);
}

HWTEST_F(CloudSyncUtilsTest, ConvertValidGeneralCodeBoundary001, TestSize.Level0)
{
    EXPECT_EQ(CloudSyncUtils::ConvertValidGeneralCode(E_NO_LOCAL_SPACE_FOR_ASSET),
        E_NO_LOCAL_SPACE_FOR_ASSET);
    EXPECT_EQ(CloudSyncUtils::ConvertValidGeneralCode(E_BUSY), E_ERROR);
    EXPECT_EQ(CloudSyncUtils::ConvertValidGeneralCode(-1), E_ERROR);
}

HWTEST_F(CloudSyncUtilsTest, GeneralErrorEnumValue001, TestSize.Level0)
{
    EXPECT_EQ(static_cast<int32_t>(E_DEVICE_TEMPERATURE_TOO_HIGH), 10);
    EXPECT_EQ(static_cast<int32_t>(E_NO_LOCAL_SPACE_FOR_ASSET), 9);
    EXPECT_EQ(static_cast<int32_t>(E_BUSY), 11);
    EXPECT_GT(E_DEVICE_TEMPERATURE_TOO_HIGH, E_STOP_CLOUD_SYNC);
    EXPECT_LT(E_DEVICE_TEMPERATURE_TOO_HIGH, E_BUSY);
    EXPECT_LT(E_NO_LOCAL_SPACE_FOR_ASSET, E_DEVICE_TEMPERATURE_TOO_HIGH);
    EXPECT_LT(E_NO_LOCAL_SPACE_FOR_ASSET, E_BUSY);
}

HWTEST_F(CloudSyncUtilsTest, ResolveDbCode001, TestSize.Level0)
{
    int32_t defaultDbCode = 999;
    // 非 override 仓详细码（不匹配 0x800015/0x80001C），返回默认值
    EXPECT_EQ(CloudSyncUtils::ResolveDbCode(10007, defaultDbCode), defaultDbCode);
    EXPECT_EQ(CloudSyncUtils::ResolveDbCode(0x400064, defaultDbCode), defaultDbCode);
    EXPECT_EQ(CloudSyncUtils::ResolveDbCode(0, defaultDbCode), defaultDbCode);
}

HWTEST_F(CloudSyncUtilsTest, ResolveDbCode002, TestSize.Level0)
{
    // override 仓网络错误 0x800015
    EXPECT_EQ(CloudSyncUtils::ResolveDbCode(CloudSyncUtils::ASSET_DOWNLOAD_NETWORK_ERROR, 999),
        E_NETWORK_ERROR);
}

HWTEST_F(CloudSyncUtilsTest, ResolveDbCode003, TestSize.Level0)
{
    // override 仓空间不足 0x80001C
    EXPECT_EQ(CloudSyncUtils::ResolveDbCode(CloudSyncUtils::ASSET_DOWNLOAD_LOCAL_SPACE_INSUFFICIENT, 999),
        E_NO_LOCAL_SPACE_FOR_ASSET);
}

HWTEST_F(CloudSyncUtilsTest, ResolveDbCode004, TestSize.Level0)
{
    int32_t defaultDbCode = 999;
    // override 仓其他错误码（非 0x800015/0x80001C），返回默认值
    EXPECT_EQ(CloudSyncUtils::ResolveDbCode(0x800063, defaultDbCode), defaultDbCode);
    EXPECT_EQ(CloudSyncUtils::ResolveDbCode(0x800000, defaultDbCode), defaultDbCode);
}

HWTEST_F(CloudSyncUtilsTest, CloudDBGetErrorDetail001, TestSize.Level0)
{
    CloudDB db;
    auto [code, message] = db.GetErrorDetail();
    EXPECT_EQ(code, E_OK);
    EXPECT_EQ(message, "");
}

HWTEST_F(CloudSyncUtilsTest, AssetLoaderGetErrorDetail001, TestSize.Level0)
{
    AssetLoader loader;
    auto [code, message] = loader.GetErrorDetail();
    EXPECT_EQ(code, E_OK);
    EXPECT_EQ(message, "");
}

HWTEST_F(CloudSyncUtilsTest, CloudLastSyncInfoMessage001, TestSize.Level0)
{
    CloudLastSyncInfo info;
    info.message = "{\"code\":10007,\"msg\":\"cloud disabled\"}";

    Serializable::json node;
    EXPECT_TRUE(info.Marshal(node));
    EXPECT_EQ(node["message"], "{\"code\":10007,\"msg\":\"cloud disabled\"}");

    CloudLastSyncInfo info2;
    EXPECT_TRUE(info2.Unmarshal(node));
    EXPECT_EQ(info2.message, "{\"code\":10007,\"msg\":\"cloud disabled\"}");
}

HWTEST_F(CloudSyncUtilsTest, CloudLastSyncInfoMessage002, TestSize.Level0)
{
    CloudLastSyncInfo info;
    EXPECT_EQ(info.message, "");

    Serializable::json node;
    EXPECT_TRUE(info.Marshal(node));
    EXPECT_EQ(node["message"], "");
}

HWTEST_F(CloudSyncUtilsTest, CloudLastSyncInfoMessage003, TestSize.Level0)
{
    Serializable::json oldNode;
    oldNode["id"] = "test_id";
    oldNode["storeId"] = "test_store";
    oldNode["code"] = 3;
    oldNode["syncStatus"] = 1;

    CloudLastSyncInfo info;
    EXPECT_TRUE(info.Unmarshal(oldNode));
    EXPECT_EQ(info.message, "");
    EXPECT_EQ(info.id, "test_id");
    EXPECT_EQ(info.code, 3);
}

HWTEST_F(CloudSyncUtilsTest, ThermalStateMarshal001, TestSize.Level0)
{
    ThermalState state;
    state.thermalStopped = true;
    state.thermalLevel = 5;
    StoppedAppInfo app1;
    app1.user = 100;
    app1.bundleName = "com.test.app";
    app1.storeId = "store1";
    state.stoppedApps.push_back(std::move(app1));
    StoppedAppInfo app2;
    app2.user = 100;
    app2.bundleName = "com.test.app";
    app2.storeId = "store2";
    state.stoppedApps.push_back(std::move(app2));
    StoppedAppInfo app3;
    app3.user = 101;
    app3.bundleName = "com.test.app2";
    app3.storeId = "store3";
    state.stoppedApps.push_back(std::move(app3));
    std::string jsonStr = state.Marshall().dump();
    EXPECT_FALSE(jsonStr.empty());

    ThermalState restored;
    EXPECT_TRUE(restored.Unmarshall(jsonStr));
    EXPECT_EQ(restored.thermalStopped, true);
    EXPECT_EQ(restored.thermalLevel, 5);
    EXPECT_EQ(restored.stoppedApps.size(), 3u);
    EXPECT_EQ(restored.stoppedApps[0].user, 100);
    EXPECT_EQ(restored.stoppedApps[0].bundleName, "com.test.app");
    EXPECT_EQ(restored.stoppedApps[0].storeId, "store1");
    EXPECT_EQ(restored.stoppedApps[2].user, 101);
    EXPECT_EQ(restored.stoppedApps[2].storeId, "store3");
}

HWTEST_F(CloudSyncUtilsTest, ThermalStateMarshal002, TestSize.Level0)
{
    ThermalState state;
    state.thermalStopped = false;
    state.thermalLevel = 3;
    std::string jsonStr = state.Marshall().dump();
    EXPECT_FALSE(jsonStr.empty());

    ThermalState restored;
    EXPECT_TRUE(restored.Unmarshall(jsonStr));
    EXPECT_EQ(restored.thermalStopped, false);
    EXPECT_EQ(restored.thermalLevel, 3);
    EXPECT_TRUE(restored.stoppedApps.empty());
}

HWTEST_F(CloudSyncUtilsTest, ThermalStateUnmarshal001, TestSize.Level0)
{
    ThermalState state;
    EXPECT_TRUE(state.Unmarshall("{}"));
    EXPECT_EQ(state.thermalStopped, false);
    EXPECT_EQ(state.thermalLevel, 0);
    EXPECT_TRUE(state.stoppedApps.empty());
}

HWTEST_F(CloudSyncUtilsTest, ThermalStateUnmarshal002, TestSize.Level0)
{
    std::string jsonStr = R"({"thermalStopped":true,"thermalLevel":5})";
    ThermalState state;
    EXPECT_TRUE(state.Unmarshall(jsonStr));
    EXPECT_EQ(state.thermalStopped, true);
    EXPECT_EQ(state.thermalLevel, 5);
    EXPECT_TRUE(state.stoppedApps.empty());
}

HWTEST_F(CloudSyncUtilsTest, ResolveMessage001, TestSize.Level0)
{
    // message 非空 → 原样返回
    EXPECT_EQ(CloudSyncUtils::ResolveMessage("hello", E_ERROR), "hello");
    // message 空 + code == E_OK → 返回空（不补充）
    EXPECT_EQ(CloudSyncUtils::ResolveMessage("", E_OK), "");
    // message 空 + code != E_OK → 返回 GetStoreErrorMessage(code)
    EXPECT_EQ(CloudSyncUtils::ResolveMessage("", E_NETWORK_ERROR),
        CloudSyncUtils::GetStoreErrorMessage(E_NETWORK_ERROR));
    EXPECT_EQ(CloudSyncUtils::ResolveMessage("", E_CLOUD_DISABLED),
        CloudSyncUtils::GetStoreErrorMessage(E_CLOUD_DISABLED));
}

HWTEST_F(CloudSyncUtilsTest, FormatErrorMsgWithCode001, TestSize.Level0)
{
    auto result = CloudSyncUtils::FormatErrorMsg(10007, "cloud disabled");
    EXPECT_EQ(result, "{\"code\":10007,\"msg\":\"cloud disabled\"}");

    result = CloudSyncUtils::FormatErrorMsg(10001, "store open failed");
    EXPECT_EQ(result, "{\"code\":10001,\"msg\":\"store open failed\"}");

    result = CloudSyncUtils::FormatErrorMsg(10999, "unknown error");
    EXPECT_EQ(result, "{\"code\":10999,\"msg\":\"unknown error\"}");
}

HWTEST_F(CloudSyncUtilsTest, FormatErrorMsgWithoutCode001, TestSize.Level0)
{
    auto result = CloudSyncUtils::FormatErrorMsg("network unavailable");
    EXPECT_EQ(result, "{\"code\":0,\"msg\":\"network unavailable\"}");

    result = CloudSyncUtils::FormatErrorMsg("thermal level too high, auto sync stopped");
    EXPECT_EQ(result, "{\"code\":0,\"msg\":\"thermal level too high, auto sync stopped\"}");
}

HWTEST_F(CloudSyncUtilsTest, FormatErrorMsgSpecialChars001, TestSize.Level0)
{
    std::string input = "bundle \"com.test.app\" not on";
    auto result = CloudSyncUtils::FormatErrorMsg(10007, input);
    auto parsed = Serializable::json::parse(result);
    EXPECT_EQ(parsed["code"], 10007);
    EXPECT_EQ(parsed["msg"], input);
}

HWTEST_F(CloudSyncUtilsTest, FormatErrorMsgSpecialChars002, TestSize.Level0)
{
    std::string input = "path: C:\\data\\store";
    auto result = CloudSyncUtils::FormatErrorMsg(input);
    auto parsed = Serializable::json::parse(result);
    EXPECT_EQ(parsed["code"], 0);
    EXPECT_EQ(parsed["msg"], input);
}

HWTEST_F(CloudSyncUtilsTest, FormatErrorMsgSpecialChars003, TestSize.Level0)
{
    std::string input = "line1\nline2";
    auto result = CloudSyncUtils::FormatErrorMsg(10001, input);
    auto parsed = Serializable::json::parse(result);
    EXPECT_EQ(parsed["code"], 10001);
    EXPECT_EQ(parsed["msg"], input);
}

HWTEST_F(CloudSyncUtilsTest, GetStoreErrorText001, TestSize.Level0)
{
    EXPECT_EQ(CloudSyncUtils::GetStoreErrorText(E_UNOPENED), "store open failed");
    EXPECT_EQ(CloudSyncUtils::GetStoreErrorText(E_SCREEN_LOCKED), "screen locked");
    EXPECT_EQ(CloudSyncUtils::GetStoreErrorText(E_USER_LOCKED), "user not verified");
    EXPECT_EQ(CloudSyncUtils::GetStoreErrorText(E_USER_DEACTIVATING), "user deactivating");
    EXPECT_EQ(CloudSyncUtils::GetStoreErrorText(E_NOT_SUPPORT), "cloud server not initialized");
    EXPECT_EQ(CloudSyncUtils::GetStoreErrorText(E_GET_CLOUD_USER_INFO), "cloud user info unavailable");
    EXPECT_EQ(CloudSyncUtils::GetStoreErrorText(E_CLOUD_DISABLED), "cloud disabled");
    EXPECT_EQ(CloudSyncUtils::GetStoreErrorText(E_NETWORK_ERROR), "network unavailable");
    EXPECT_EQ(CloudSyncUtils::GetStoreErrorText(E_BLOCKED_BY_NETWORK_STRATEGY), "blocked by network strategy");
    EXPECT_EQ(CloudSyncUtils::GetStoreErrorText(E_DEVICE_TEMPERATURE_TOO_HIGH), "device temperature too high");
    EXPECT_EQ(CloudSyncUtils::GetStoreErrorText(E_NO_LOCAL_SPACE_FOR_ASSET), "no local space for asset");
    EXPECT_EQ(CloudSyncUtils::GetStoreErrorText(E_ERROR), "unknown error");
    EXPECT_EQ(CloudSyncUtils::GetStoreErrorText(999), "unknown error");
}

HWTEST_F(CloudSyncUtilsTest, GetStoreErrorScene001, TestSize.Level0)
{
    EXPECT_EQ(CloudSyncUtils::GetStoreErrorScene(E_UNOPENED), 10001);
    EXPECT_EQ(CloudSyncUtils::GetStoreErrorScene(E_SCREEN_LOCKED), 10002);
    EXPECT_EQ(CloudSyncUtils::GetStoreErrorScene(E_USER_LOCKED), 10003);
    EXPECT_EQ(CloudSyncUtils::GetStoreErrorScene(E_USER_DEACTIVATING), 10004);
    EXPECT_EQ(CloudSyncUtils::GetStoreErrorScene(E_NOT_SUPPORT), 10005);
    EXPECT_EQ(CloudSyncUtils::GetStoreErrorScene(E_GET_CLOUD_USER_INFO), 10006);
    EXPECT_EQ(CloudSyncUtils::GetStoreErrorScene(E_CLOUD_DISABLED), 10007);
    EXPECT_EQ(CloudSyncUtils::GetStoreErrorScene(E_NETWORK_ERROR), 10999);
    EXPECT_EQ(CloudSyncUtils::GetStoreErrorScene(E_BLOCKED_BY_NETWORK_STRATEGY), 10999);
    EXPECT_EQ(CloudSyncUtils::GetStoreErrorScene(E_DEVICE_TEMPERATURE_TOO_HIGH), 10999);
    EXPECT_EQ(CloudSyncUtils::GetStoreErrorScene(E_NO_LOCAL_SPACE_FOR_ASSET), 10999);
    EXPECT_EQ(CloudSyncUtils::GetStoreErrorScene(E_ERROR), 10999);
    EXPECT_EQ(CloudSyncUtils::GetStoreErrorScene(999), 10999);
}

HWTEST_F(CloudSyncUtilsTest, GetStoreErrorMessage001, TestSize.Level0)
{
    auto msg = CloudSyncUtils::GetStoreErrorMessage(E_UNOPENED);
    EXPECT_EQ(msg, "{\"code\":10001,\"msg\":\"store open failed\"}");

    msg = CloudSyncUtils::GetStoreErrorMessage(E_CLOUD_DISABLED);
    EXPECT_EQ(msg, "{\"code\":10007,\"msg\":\"cloud disabled\"}");

    msg = CloudSyncUtils::GetStoreErrorMessage(E_NETWORK_ERROR);
    EXPECT_EQ(msg, "{\"code\":0,\"msg\":\"network unavailable\"}");

    msg = CloudSyncUtils::GetStoreErrorMessage(E_DEVICE_TEMPERATURE_TOO_HIGH);
    EXPECT_EQ(msg, "{\"code\":0,\"msg\":\"device temperature too high\"}");

    msg = CloudSyncUtils::GetStoreErrorMessage(E_ERROR);
    EXPECT_EQ(msg, "{\"code\":0,\"msg\":\"unknown error\"}");
}

HWTEST_F(CloudSyncUtilsTest, GetStoreErrorMessage_E_OK001, TestSize.Level0)
{
    auto msg = CloudSyncUtils::GetStoreErrorMessage(E_OK);
    EXPECT_EQ(msg, "{\"code\":0,\"msg\":\"unknown error\"}");
}
} // namespace OHOS::Test
