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

#ifndef DATASHARESERVICE_SUBSCRIBER_QUOTA_H
#define DATASHARESERVICE_SUBSCRIBER_QUOTA_H

#include <cstdint>
#include <sstream>
#include <string>

namespace OHOS::DataShare {
constexpr uint32_t MAX_SUBSCRIPTIONS_PER_CALLER = 200;

constexpr uint64_t MAX_TOTAL_SUBSCRIPTIONS = 10000;

inline bool IsQuotaExceeded(uint64_t callerCount, uint64_t totalCount)
{
    return callerCount >= MAX_SUBSCRIPTIONS_PER_CALLER || totalCount >= MAX_TOTAL_SUBSCRIPTIONS;
}

inline std::string FormatCallerTokenId(uint32_t tokenId)
{
    std::ostringstream stream;
    stream << "callerTokenId:0x" << std::hex << tokenId;
    return stream.str();
}
} // namespace OHOS::DataShare
#endif // DATASHARESERVICE_SUBSCRIBER_QUOTA_H
