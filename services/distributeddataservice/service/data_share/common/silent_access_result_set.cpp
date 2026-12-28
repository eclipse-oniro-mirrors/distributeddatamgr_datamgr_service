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

#define LOG_TAG "SilentAccessResultSet"

#include "silent_access_result_set.h"

#include "dfx/xcollie.h"

namespace OHOS::DataShare {
namespace {
constexpr uint32_t XCOLLIE_TIMEOUT_SECONDS = 5;
}

int SilentAccessResultSet::GetRowCount(int &count)
{
    DistributedData::XCollie xcollie(std::string(LOG_TAG) + "::" + __FUNCTION__,
        DistributedData::XCollie::XCOLLIE_LOG | DistributedData::XCollie::XCOLLIE_RECOVERY, XCOLLIE_TIMEOUT_SECONDS);
    return DataShareResultSet::GetRowCount(count);
}

int SilentAccessResultSet::GetAllColumnNames(std::vector<std::string> &columnNames)
{
    DistributedData::XCollie xcollie(std::string(LOG_TAG) + "::" + __FUNCTION__,
        DistributedData::XCollie::XCOLLIE_LOG | DistributedData::XCollie::XCOLLIE_RECOVERY, XCOLLIE_TIMEOUT_SECONDS);
    return DataShareResultSet::GetAllColumnNames(columnNames);
}

bool SilentAccessResultSet::OnGo(int startRowIndex, int targetRowIndex, int *cachedIndex)
{
    DistributedData::XCollie xcollie(std::string(LOG_TAG) + "::" + __FUNCTION__,
        DistributedData::XCollie::XCOLLIE_LOG | DistributedData::XCollie::XCOLLIE_RECOVERY, XCOLLIE_TIMEOUT_SECONDS);
    return DataShareResultSet::OnGo(startRowIndex, targetRowIndex, cachedIndex);
}

int SilentAccessResultSet::Close()
{
    DistributedData::XCollie xcollie(std::string(LOG_TAG) + "::" + __FUNCTION__,
        DistributedData::XCollie::XCOLLIE_LOG | DistributedData::XCollie::XCOLLIE_RECOVERY, XCOLLIE_TIMEOUT_SECONDS);
    return DataShareResultSet::Close();
}
} // namespace OHOS::DataShare
