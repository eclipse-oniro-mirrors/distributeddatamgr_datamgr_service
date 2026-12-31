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

#include <fuzzer/FuzzedDataProvider.h>
#include "syncevent_fuzzer.h"
#include "cloud/cloud_event.h"
#include "cloud/sync_event.h"
#include "cloud/thermal_state.h"
#include "store/general_value.h"

using namespace OHOS::DistributedData;

namespace OHOS {
StoreInfo GenStoreInfo(FuzzedDataProvider &provider)
{
    StoreInfo storeInfo;
    storeInfo.tokenId = provider.ConsumeIntegral<uint32_t>();
    storeInfo.bundleName = provider.ConsumeRandomLengthString();
    storeInfo.storeName = provider.ConsumeRandomLengthString();
    storeInfo.instanceId = provider.ConsumeIntegral<int32_t>();
    storeInfo.user = provider.ConsumeIntegral<int32_t>();
    storeInfo.deviceId = provider.ConsumeRandomLengthString();
    storeInfo.syncId = provider.ConsumeIntegral<uint64_t>();
    storeInfo.path = provider.ConsumeRandomLengthString();
    return storeInfo;
}

SyncParam GenSyncParam(FuzzedDataProvider &provider)
{
    SyncParam param;
    param.mode = provider.ConsumeIntegral<int32_t>();
    param.wait = provider.ConsumeIntegral<int32_t>();
    param.isCompensation = provider.ConsumeBool();
    param.triggerMode = provider.ConsumeIntegral<int32_t>();
    param.prepareTraceId = provider.ConsumeRandomLengthString();
    param.user = provider.ConsumeIntegral<int32_t>();
    param.asyncDownloadAsset = provider.ConsumeBool();
    param.isRetry = provider.ConsumeBool();
    param.isDownloadOnly = provider.ConsumeBool();
    param.isEnablePredicate = provider.ConsumeBool();
    param.isFullSync = provider.ConsumeBool();
    param.assetConflictPolicy = provider.ConsumeIntegral<int32_t>();
    param.assetTempPath = provider.ConsumeRandomLengthString();
    param.assetDownloadOnDemand = provider.ConsumeBool();
    return param;
}

void SyncEventFuzz(FuzzedDataProvider &provider)
{
    StoreInfo storeInfo = GenStoreInfo(provider);

    // EventInfo 构造重载 1：逐字段构造（query 传 nullptr，async 传空 function）
    int32_t mode = provider.ConsumeIntegral<int32_t>();
    int32_t wait = provider.ConsumeIntegral<int32_t>();
    bool retry = provider.ConsumeBool();
    GenAsync async = [](const GenDetails &details) { (void)details; };
    SyncEvent::EventInfo info1(mode, wait, retry, nullptr, async);

    // EventInfo 构造重载 2：经 SyncParam 构造，覆盖 SyncParam 全字段拷贝路径
    SyncParam param = GenSyncParam(provider);
    SyncEvent::EventInfo info2(param, provider.ConsumeBool(), nullptr, async);

    // 移动构造
    SyncEvent::EventInfo infoMoved(std::move(info2));
    // 移动赋值（先构造再赋值，覆盖 operator=(EventInfo&&) 的正常分支）
    SyncEvent::EventInfo infoAssigned(mode, wait, retry, nullptr, async);
    infoAssigned = std::move(infoMoved);

    SyncEvent syncEvent(std::move(storeInfo), std::move(info1));

    // 全部 12 个 getter
    (void)syncEvent.GetEventId();
    (void)syncEvent.GetStoreInfo();
    (void)syncEvent.GetMode();
    (void)syncEvent.GetWait();
    (void)syncEvent.AutoRetry();
    (void)syncEvent.GetQuery();
    (void)syncEvent.GetAsyncDetail();
    (void)syncEvent.IsCompensation();
    (void)syncEvent.GetTriggerMode();
    (void)syncEvent.GetPrepareTraceId();
    (void)syncEvent.GetUser();
    (void)syncEvent.GetDownloadOnly();
    (void)syncEvent.GetEnablePredicate();
    (void)syncEvent.GetFullSync();
}

void ThermalStateFuzz(FuzzedDataProvider &provider)
{
    ThermalState state;
    state.thermalStopped = provider.ConsumeBool();
    state.thermalLevel = provider.ConsumeIntegral<int32_t>();
    uint8_t appCount = provider.ConsumeIntegralInRange<uint8_t>(0, 4);
    for (uint8_t i = 0; i < appCount; ++i) {
        StoppedAppInfo app(provider.ConsumeIntegral<int32_t>(),
                           provider.ConsumeRandomLengthString(),
                           provider.ConsumeRandomLengthString());
        state.stoppedApps.push_back(std::move(app));
    }

    // Marshall/Unmarshall（API_EXPORT），内部经虚表派发调用 API_LOCAL 的 Marshal/Unmarshal
    Serializable::json node = state.Marshall();
    ThermalState unmarshalled;
    // 用 replace 错误处理器，避免 fuzz 串含非法 UTF-8 时 strict 模式抛异常（-fno-exceptions 下 abort）
    unmarshalled.Unmarshall(node.dump(-1, ' ', false, Serializable::error_handler_t::replace));

    // Unmarshall 任意字符串，覆盖反序列化异常路径
    std::string jsonStr = provider.ConsumeRemainingBytesAsString();
    ThermalState fromStr;
    fromStr.Unmarshall(jsonStr);
}
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider provider(data, size);
    OHOS::SyncEventFuzz(provider);
    OHOS::ThermalStateFuzz(provider);
    return 0;
}
