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

#ifndef UDMF_TEST_COMMON_EVENT_MANAGER_H
#define UDMF_TEST_COMMON_EVENT_MANAGER_H

#include "common_event_data.h"
#include "common_event_publish_info.h"

namespace OHOS::EventFwk {
class CommonEventManager {
public:
    struct Publication {
        int calls = 0;
        int32_t result = 0;
        bool ordered = false;
        std::string action;
        std::string payload;
    };
    static Publication publication;

    static int32_t NewPublishCommonEvent(const CommonEventData &data, const CommonEventPublishInfo &info)
    {
        ++publication.calls;
        publication.ordered = info.IsOrdered();
        publication.action = data.GetWant().GetAction();
        publication.payload = data.GetWant().GetStringParam("auditData");
        return publication.result;
    }
};
inline CommonEventManager::Publication CommonEventManager::publication;
} // namespace OHOS::EventFwk
#endif // UDMF_TEST_COMMON_EVENT_MANAGER_H
