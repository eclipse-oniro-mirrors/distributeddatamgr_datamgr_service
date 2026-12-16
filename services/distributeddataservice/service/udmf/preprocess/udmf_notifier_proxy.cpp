/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#define LOG_TAG "UDMFNotifierProxy"
#include "udmf_notifier_proxy.h"

#include "distributeddata_udmf_ipc_interface_code.h"
#include "log_print.h"
#include "message_parcel.h"
#include "message_option.h"
#include "udmf_types_util.h"
#include "utils/anonymous.h"

namespace OHOS {
namespace UDMF {
namespace {
template<typename T>
void SendNotification(const sptr<IRemoteObject> &remote, const std::u16string &descriptor,
    UdmfNotifierInterfaceCode code, const std::string &key, const T &payload)
{
    if (remote == nullptr) {
        ZLOGE("Delay callback is null");
        return;
    }
    MessageParcel request;
    if (!request.WriteInterfaceToken(descriptor) || !ITypesUtil::Marshal(request, key, payload)) {
        ZLOGE("status:%{public}d", E_WRITE_PARCEL_ERROR);
        return;
    }
    MessageParcel reply;
    MessageOption option(MessageOption::TF_ASYNC);
    auto result = remote->SendRequest(static_cast<uint32_t>(code), request, reply, option);
    if (result != 0) {
        ZLOGE("SendRequest failed, result = %{public}d!", result);
    }
}
} // namespace

UdmfNotifierProxy::UdmfNotifierProxy(const sptr<IRemoteObject> &impl)
    : IRemoteProxy<IUdmfNotifier>(impl)
{
    remote_ = Remote();
}

void UdmfNotifierProxy::HandleDelayObserver(const std::string &key, const DataLoadInfo &dataLoadInfo)
{
    SendNotification(remote_, GetDescriptor(), UdmfNotifierInterfaceCode::HANDLE_DELAY_OBSERVER, key, dataLoadInfo);
}

DelayDataCallbackProxy::DelayDataCallbackProxy(const sptr<IRemoteObject> &impl)
    : IRemoteProxy<IDelayDataCallback>(impl)
{
    remote_ = Remote();
}

void DelayDataCallbackProxy::DelayDataCallback(const std::string &key, const UnifiedData &data)
{
    SendNotification(remote_, GetDescriptor(), UdmfNotifierInterfaceCode::HANDLE_DELAY_DATA, key, data);
}
} // namespace UDMF
} // namespace OHOS
