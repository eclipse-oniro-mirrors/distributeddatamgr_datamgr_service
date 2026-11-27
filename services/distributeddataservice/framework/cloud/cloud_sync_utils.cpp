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

#define LOG_TAG "CloudSyncUtils"
#include "cloud/cloud_sync_utils.h"

namespace OHOS::DistributedData {
std::string CloudSyncUtils::FormatErrorMsg(int32_t code, const std::string &msg)
{
    Serializable::json node;
    node["code"] = code;
    node["msg"] = msg;
    return node.dump();
}

std::string CloudSyncUtils::FormatErrorMsg(const std::string &msg)
{
    Serializable::json node;
    node["code"] = 0;
    node["msg"] = msg;
    return node.dump();
}

std::string CloudSyncUtils::GetStoreErrorText(int32_t code)
{
    switch (code) {
        case E_UNOPENED:
            return "store open failed";
        case E_SCREEN_LOCKED:
            return "screen locked";
        case E_USER_LOCKED:
            return "user not verified";
        case E_USER_DEACTIVATING:
            return "user deactivating";
        case E_NOT_SUPPORT:
            return "cloud server not initialized";
        case E_GET_CLOUD_USER_INFO:
            return "cloud user info unavailable";
        case E_CLOUD_DISABLED:
            return "cloud disabled";
        case E_NETWORK_ERROR:
            return "network unavailable";
        case E_BLOCKED_BY_NETWORK_STRATEGY:
            return "blocked by network strategy";
        case E_DEVICE_TEMPERATURE_TOO_HIGH:
            return "device temperature too high";
        case E_NO_LOCAL_SPACE_FOR_ASSET:
            return "no local space for asset";
        default:
            return "unknown error";
    }
}

int32_t CloudSyncUtils::GetStoreErrorScene(int32_t code)
{
    switch (code) {
        case E_UNOPENED:
            return SCENE_STORE_OPEN_FAILED;
        case E_SCREEN_LOCKED:
            return SCENE_SCREEN_LOCKED;
        case E_USER_LOCKED:
            return SCENE_USER_NOT_VERIFIED;
        case E_USER_DEACTIVATING:
            return SCENE_USER_DEACTIVATING;
        case E_NOT_SUPPORT:
            return SCENE_CLOUD_NOT_INIT;
        case E_GET_CLOUD_USER_INFO:
            return SCENE_CLOUD_USER_INFO;
        case E_CLOUD_DISABLED:
            return SCENE_CLOUD_DISABLED;
        default:
            return SCENE_UNKNOWN_ERROR;
    }
}

std::string CloudSyncUtils::GetStoreErrorMessage(int32_t code)
{
    int32_t scene = GetStoreErrorScene(code);
    std::string text = GetStoreErrorText(code);
    if (scene == SCENE_UNKNOWN_ERROR) {
        return FormatErrorMsg(text);
    }
    return FormatErrorMsg(scene, text);
}

std::string CloudSyncUtils::ResolveMessage(const std::string &message, int32_t code)
{
    if (!message.empty() || code == E_OK) {
        return message;
    }
    return GetStoreErrorMessage(code);
}
} // namespace OHOS::DistributedData
