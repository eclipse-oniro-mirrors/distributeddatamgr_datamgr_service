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
#include "cloudevent_fuzzer.h"
#include "cloud/cloud_event.h"
#include "cloud/cloud_lock_event.h"
#include "cloud/cloud_sync_finished_event.h"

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

void CloudEventFuzz(FuzzedDataProvider &provider)
{
    StoreInfo storeInfo = GenStoreInfo(provider);
    CallingInfo callingInfo;
    callingInfo.callingUid = provider.ConsumeIntegral<int32_t>();

    int32_t evtId = provider.ConsumeIntegralInRange<int32_t>(
        CloudEvent::FEATURE_INIT, CloudEvent::CLOUD_BUTT - 1);

    CloudEvent cloudEvent(evtId, storeInfo, callingInfo);
    (void)cloudEvent.GetEventId();
    (void)cloudEvent.GetStoreInfo();
    (void)cloudEvent.GetCallingInfo();
}

void CloudSyncFinishedEventFuzz(FuzzedDataProvider &provider)
{
    StoreInfo storeInfo = GenStoreInfo(provider);
    CloudLastSyncInfo syncInfo;
    syncInfo.id = provider.ConsumeRandomLengthString();
    syncInfo.storeId = provider.ConsumeRandomLengthString();
    syncInfo.startTime = provider.ConsumeIntegral<int64_t>();
    syncInfo.finishTime = provider.ConsumeIntegral<int64_t>();
    syncInfo.code = provider.ConsumeIntegral<int32_t>();
    syncInfo.syncStatus = provider.ConsumeIntegral<int32_t>();
    syncInfo.instanceId = provider.ConsumeIntegral<int32_t>();
    syncInfo.message = provider.ConsumeRandomLengthString();

    CloudSyncFinishedEvent finishedEvent(storeInfo, syncInfo);
    (void)finishedEvent.GetEventId();
    (void)finishedEvent.GetStoreInfo();
    (void)finishedEvent.GetSyncInfo();
}

void CloudLockEventFuzz(FuzzedDataProvider &provider)
{
    StoreInfo storeInfo = GenStoreInfo(provider);
    int32_t evtId = provider.ConsumeIntegralInRange<int32_t>(
        CloudEvent::LOCK_CLOUD_CONTAINER, CloudEvent::UNLOCK_CLOUD_CONTAINER);
    int32_t status = provider.ConsumeIntegral<int32_t>();
    uint32_t expiredTime = provider.ConsumeIntegral<uint32_t>();
    CloudLockEvent::Callback callback = [status, expiredTime](int32_t, uint32_t) {
        (void)status;
        (void)expiredTime;
    };

    CloudLockEvent lockEvent(evtId, storeInfo, callback);
    (void)lockEvent.GetEventId();
    (void)lockEvent.GetStoreInfo();
    (void)lockEvent.GetCallback();
}
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider provider(data, size);
    OHOS::CloudEventFuzz(provider);
    OHOS::CloudSyncFinishedEventFuzz(provider);
    OHOS::CloudLockEventFuzz(provider);
    return 0;
}
