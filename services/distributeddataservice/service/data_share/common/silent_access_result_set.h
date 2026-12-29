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

#ifndef DATASHARESERVICE_SILENT_ACCESS_RESULT_SET_H
#define DATASHARESERVICE_SILENT_ACCESS_RESULT_SET_H

#include "datashare_result_set.h"

namespace OHOS::DataShare {
// Result set created only by the silent-access query path in the distributeddata service.
// The four entries below are exactly what ISharedResultSetStub dispatches for codes
// FUNC_GET_ROW_COUNT / FUNC_GET_ALL_COLUMN_NAMES / FUNC_ON_GO / FUNC_CLOSE, so every
// request from the consumer is guarded by an XCollie watchdog timer. All other virtuals
// keep the DataShareResultSet / DataShareAbsResultSet implementations (exported from
// libdatashare_common), so this class behaves exactly like its base.
class SilentAccessResultSet final : public DataShareResultSet {
public:
    using DataShareResultSet::DataShareResultSet;

    int GetRowCount(int &count) override;
    int GetAllColumnNames(std::vector<std::string> &columnNames) override;
    bool OnGo(int startRowIndex, int targetRowIndex, int *cachedIndex = nullptr) override;
    int Close() override;
};
} // namespace OHOS::DataShare
#endif // DATASHARESERVICE_SILENT_ACCESS_RESULT_SET_H
