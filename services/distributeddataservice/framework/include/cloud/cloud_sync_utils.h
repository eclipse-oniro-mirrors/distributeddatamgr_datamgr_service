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

#ifndef OHOS_DISTRIBUTED_DATA_SERVICES_FRAMEWORK_CLOUD_CLOUD_SYNC_UTILS_H
#define OHOS_DISTRIBUTED_DATA_SERVICES_FRAMEWORK_CLOUD_CLOUD_SYNC_UTILS_H

#include "error/general_error.h"
#include "serializable/serializable.h"
#include "visibility.h"

namespace OHOS::DistributedData {
class API_EXPORT CloudSyncUtils {
public:
    // override 仓详细错误码（含高位 SOURCE_OVERRIDE=0x800000）
    static constexpr uint32_t ASSET_DOWNLOAD_NETWORK_ERROR           = 0x800015; // 8388629
    static constexpr uint32_t ASSET_DOWNLOAD_LOCAL_SPACE_INSUFFICIENT = 0x80001C; // 8388636

    enum StoreErrorScene : int32_t {
        SCENE_STORE_OPEN_FAILED = 10001,
        SCENE_SCREEN_LOCKED = 10002,
        SCENE_USER_NOT_VERIFIED = 10003,
        SCENE_USER_DEACTIVATING = 10004,
        SCENE_CLOUD_NOT_INIT = 10005,
        SCENE_CLOUD_USER_INFO = 10006,
        SCENE_CLOUD_DISABLED = 10007,
        SCENE_CONFLICT_HANDLER_FAILED = 10008,
        SCENE_UNKNOWN_ERROR = 10999,
    };

    static int32_t ResolveDbCode(uint32_t rawDetailCode, int32_t defaultDbCode)
    {
        if (rawDetailCode == ASSET_DOWNLOAD_NETWORK_ERROR) {
            return GeneralError::E_NETWORK_ERROR;
        }
        if (rawDetailCode == ASSET_DOWNLOAD_LOCAL_SPACE_INSUFFICIENT) {
            return GeneralError::E_NO_LOCAL_SPACE_FOR_ASSET;
        }
        return defaultDbCode;
    }

    static int32_t ConvertValidGeneralCode(int32_t code)
    {
        return (code >= E_OK && code <= GENERAL_ERROR_MAX_VALID) ? code : E_ERROR;
    }

    API_EXPORT static std::string FormatErrorMsg(int32_t code, const std::string &msg);
    API_EXPORT static std::string FormatErrorMsg(const std::string &msg);
    API_EXPORT static std::string GetStoreErrorText(int32_t code);
    API_EXPORT static int32_t GetStoreErrorScene(int32_t code);
    API_EXPORT static std::string GetStoreErrorMessage(int32_t code);
    API_EXPORT static std::string ResolveMessage(const std::string &message, int32_t code);
};
} // namespace OHOS::DistributedData
#endif // OHOS_DISTRIBUTED_DATA_SERVICES_FRAMEWORK_CLOUD_CLOUD_SYNC_UTILS_H
