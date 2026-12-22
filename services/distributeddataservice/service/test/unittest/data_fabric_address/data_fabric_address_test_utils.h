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

#ifndef DATA_FABRIC_ADDRESS_TEST_UTILS_H
#define DATA_FABRIC_ADDRESS_TEST_UTILS_H

#include <new>
#include <string>
#include <vector>

#include "data_fabric_address_callback.h"
#include "iremote_object.h"
#include "iremote_stub.h"
#include "message_option.h"
#include "message_parcel.h"

namespace OHOS {
namespace DataFabricAddressTest {

class TestCallbackRemote : public IRemoteObject {
public:
    TestCallbackRemote() : IRemoteObject(NativePreferences::IDataFabricAddressCallback::GetDescriptor()) {}
    ~TestCallbackRemote() override = default;

    int32_t GetObjectRefCount() override
    {
        return 0;
    }

    int SendRequest(uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) override
    {
        (void)code;
        (void)data;
        (void)reply;
        (void)option;
        return 0;
    }

    bool IsObjectDead() const override
    {
        return dead;
    }

    bool AddDeathRecipient(const sptr<DeathRecipient> &recipient) override
    {
        addCount++;
        lastRecipient = recipient;
        if (!addResult) {
            return false;
        }
        if (markDeadOnAdd) {
            dead = true;
        }
        recipients.push_back(recipient);
        return true;
    }

    bool RemoveDeathRecipient(const sptr<DeathRecipient> &recipient) override
    {
        removeCount++;
        (void)recipient;
        return true;
    }

    int Dump(int fd, const std::vector<std::u16string> &args) override
    {
        (void)fd;
        (void)args;
        return 0;
    }

    void SimulateDeath()
    {
        dead = true;
        if (lastRecipient != nullptr) {
            wptr<IRemoteObject> weakObject = sptr<IRemoteObject>(this);
            lastRecipient->OnRemoteDied(weakObject);
        }
    }

    bool addResult { true };
    bool markDeadOnAdd { false };
    bool dead { false };
    int32_t addCount { 0 };
    int32_t removeCount { 0 };
    sptr<DeathRecipient> lastRecipient { nullptr };
    std::vector<sptr<DeathRecipient>> recipients;
};

class TestDataFabricAddressCallbackStub : public IRemoteStub<NativePreferences::IDataFabricAddressCallback> {
public:
    TestDataFabricAddressCallbackStub()
    {
        remote_ = sptr<TestCallbackRemote>(new (std::nothrow) TestCallbackRemote());
    }

    void OnDataFabricAddressChanged(const NativePreferences::DataProcessingResponse &response) override
    {
        lastCode = response.code;
        lastResult = response.result;
        callCount++;
    }

    sptr<IRemoteObject> AsObject() override
    {
        return remote_;
    }

    TestCallbackRemote *GetTestRemote() const
    {
        return remote_.GetRefPtr();
    }

    NativePreferences::StatusCode lastCode = NativePreferences::StatusCode::FAILURE;
    std::string lastResult;
    int32_t callCount = 0;

private:
    sptr<TestCallbackRemote> remote_ { nullptr };
};

inline NativePreferences::DataFabricAddressParams MakeCommuteSubscriptionParams(
    const NativePreferences::LocationPoint &homePoint, const NativePreferences::LocationPoint &companyPoint)
{
    NativePreferences::DataFabricAddressParams params;
    params.scenarioType = NativePreferences::BusinessScenario::SCENARIO_NAVIGATION_COMMUTE;
    params.locationInfo.actionType = NativePreferences::ActionType::SUBSCRIPTION;
    params.locationInfo.points = {
        { NativePreferences::LabelType::HOME, NativePreferences::CoordinateSystemType::WGS84, homePoint },
        { NativePreferences::LabelType::COMPANY, NativePreferences::CoordinateSystemType::WGS84, companyPoint },
    };
    return params;
}

inline NativePreferences::DataFabricAddressParams MakeCommuteUpdateParams(
    const NativePreferences::LocationPoint &homePoint, const NativePreferences::LocationPoint &companyPoint)
{
    NativePreferences::DataFabricAddressParams params;
    params.scenarioType = NativePreferences::BusinessScenario::SCENARIO_NAVIGATION_COMMUTE;
    params.locationInfo.actionType = NativePreferences::ActionType::UPDATE;
    params.locationInfo.points = {
        { NativePreferences::LabelType::HOME, NativePreferences::CoordinateSystemType::WGS84, homePoint },
        { NativePreferences::LabelType::COMPANY, NativePreferences::CoordinateSystemType::WGS84, companyPoint },
    };
    return params;
}

inline NativePreferences::LocationPoint MakeWgs84HomePoint()
{
    return { 31.2304, 121.4737 };
}

inline NativePreferences::LocationPoint MakeWgs84CompanyPoint()
{
    return { 31.2204, 121.4137 };
}
} // End of namespace DataFabricAddressTest
} // End of namespace OHOS
#endif // DATA_FABRIC_ADDRESS_TEST_UTILS_H
