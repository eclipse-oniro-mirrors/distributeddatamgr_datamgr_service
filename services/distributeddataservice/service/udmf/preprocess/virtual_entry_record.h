/*
 * Copyright (c) 2022-2026 Huawei Device Co., Ltd.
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

#ifndef UDMF_VIRTUAL_ENTRY_RECORD_H
#define UDMF_VIRTUAL_ENTRY_RECORD_H

#include <memory>
#include <variant>

#include "unified_record.h"
#include "virtual_entry.h"

namespace OHOS::UDMF {
inline std::shared_ptr<Object> GetVirtualEntryDetails(const std::shared_ptr<UnifiedRecord> &record)
{
    if (record == nullptr || record->GetType() != FILE) {
        return nullptr;
    }
    auto fileEntry = record->GetEntry(GENERAL_FILE_URI);
    const auto *fileObject = std::get_if<std::shared_ptr<Object>>(&fileEntry);
    std::shared_ptr<Object> details;
    if (fileObject == nullptr || *fileObject == nullptr || !(*fileObject)->GetValue(DETAILS, details)) {
        return nullptr;
    }
    return details;
}

inline bool IsVirtualEntryRecord(const std::shared_ptr<UnifiedRecord> &record)
{
    auto details = GetVirtualEntryDetails(record);
    bool marker = false;
    return details != nullptr && details->GetValue(VIRTUAL_ENTRY_FLAG, marker) && marker;
}

inline void ClearVirtualEntryMarker(const std::shared_ptr<UnifiedRecord> &record)
{
    if (auto details = GetVirtualEntryDetails(record); details != nullptr) {
        details->value_.erase(VIRTUAL_ENTRY_FLAG);
    }
}
} // namespace OHOS::UDMF

#endif // UDMF_VIRTUAL_ENTRY_RECORD_H
