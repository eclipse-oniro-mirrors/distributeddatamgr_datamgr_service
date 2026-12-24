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
#define LOG_TAG "AuditLoader"

#include "audit_loader.h"

#include <dlfcn.h>
#include <utility>

#include "log_print.h"
#include "temp_udata_loader.h"

namespace OHOS {
namespace UDMF {

using Creator = std::shared_ptr<OHOS::UDMF::IAuditHelper> (*)();

AuditLoader &AuditLoader::GetInstance()
{
    static AuditLoader loader;
    return loader;
}

std::shared_ptr<IAuditHelper> AuditLoader::GetAuditHelper()
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (auditHelper_ != nullptr) {
        return auditHelper_;
    }
    void *handler = dlopen("libudmf_audit.z.so", RTLD_LAZY);
    if (handler == nullptr) {
        const char *dlopenError = dlerror();
        ZLOGE("dlopen failed: %{public}s", dlopenError ? dlopenError : "unknown error");
        return nullptr;
    }
    (void)dlerror();
    auto creator = reinterpret_cast<Creator>(dlsym(handler, "CreateAuditHelper"));
    if (creator == nullptr) {
        ZLOGE("dlsym failed, %{public}s", dlerror());
        dlclose(handler);
        return nullptr;
    }
    auditHelper_ = creator();
    return auditHelper_;
}

void AuditLoader::ReportDragAuditEvent(const UnifiedData &unifiedData, int32_t userId, uint32_t tokenId,
    const std::shared_ptr<ExecutorPool> &executors)
{
    auto helper = GetAuditHelper();
    if (helper == nullptr) {
        ZLOGW("audit helper is nullptr");
        return;
    }
    if (executors == nullptr) {
        ZLOGE("Audit executor is unavailable");
        return;
    }
    auto runtime = unifiedData.GetRuntime();
    uint32_t sourceTokenId = runtime ? runtime->tokenId : 0;
    auto task = [helper, data = unifiedData, userId, tokenId, sourceTokenId]() {
        auto records = data.GetRecords();
        if (TempUDataLoader::IsTempUData(data)) {
            UnifiedData decoded;
            if (!TempUDataLoader::Decode(data, decoded, userId)) {
                ZLOGE("Restore temp unified data failed");
                return;
            }
            records = decoded.GetRecords();
        }
        auto count = records.size();
        auto readEntries = [records = std::move(records)](size_t index) -> std::shared_ptr<const AuditEntries> {
            if (index >= records.size() || !records[index]) {
                return nullptr;
            }
            return records[index]->GetEntries();
        };
        helper->ReportDragAuditEvent({ sourceTokenId, tokenId, userId, count, std::move(readEntries) });
    };
    if (executors->Execute(std::move(task)) == ExecutorPool::INVALID_TASK_ID) {
        ZLOGE("Audit task rejected");
    }
}
} // namespace UDMF
} // namespace OHOS
