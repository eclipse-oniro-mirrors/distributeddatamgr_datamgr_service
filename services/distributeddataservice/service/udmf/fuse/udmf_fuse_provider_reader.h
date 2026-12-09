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

#ifndef UDMF_FUSE_PROVIDER_READER_H
#define UDMF_FUSE_PROVIDER_READER_H

#include <chrono>
#include <cstdint>
#include <string>
#include <vector>

#include "iremote_object.h"

namespace OHOS::UDMF {
struct UdmfFuseProviderReadRequest {
    std::string sessionId;
    std::string id;
    int64_t offset = 0;
    int32_t length = 0;
};

// The Binder callback and the in-flight slot may outlive the FUSE backend.
int32_t ReadUdmfFuseProvider(const sptr<IRemoteObject> &provider, const UdmfFuseProviderReadRequest &request,
    const std::chrono::steady_clock::time_point &deadline, std::vector<uint8_t> &bytes);
void CancelUdmfFuseProvider(const sptr<IRemoteObject> &provider, const std::vector<std::string> &ids);
} // namespace OHOS::UDMF

#endif // UDMF_FUSE_PROVIDER_READER_H
