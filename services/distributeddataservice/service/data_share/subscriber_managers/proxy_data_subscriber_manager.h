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

#ifndef DATASHARESERVICE_PROXY_DATA_SUBSCRIBER_MANAGER_H
#define DATASHARESERVICE_PROXY_DATA_SUBSCRIBER_MANAGER_H

#include <map>
#include <mutex>

#include "bundle_mgr_proxy.h"
#include "concurrent_map.h"
#include "data_proxy_observer.h"
#include "dataproxy_handle_common.h"
#include "iremote_object.h"

namespace OHOS::DataShare {
struct ProxyDataKey {
    ProxyDataKey(const std::string &uri, const std::string &bundleName);
    bool operator<(const ProxyDataKey &rhs) const;
    bool operator>(const ProxyDataKey &rhs) const;
    bool operator<=(const ProxyDataKey &rhs) const;
    bool operator>=(const ProxyDataKey &rhs) const;
    bool operator==(const ProxyDataKey &rhs) const;
    bool operator!=(const ProxyDataKey &rhs) const;
    std::string uri;
    std::string bundleName;
};

class ProxyDataSubscriberManager {
public:
    static ProxyDataSubscriberManager &GetInstance();
    DataProxyErrorCode Add(const ProxyDataKey &key, const sptr<IProxyDataObserver> &observer,
        const BundleInfo &callerBundleInfo);
    DataProxyErrorCode Delete(const ProxyDataKey &key, const int32_t &userId);
    void Delete(uint32_t tokenId);
    void Emit(const std::vector<ProxyDataKey> &keys, const std::map<DataShareObserver::ChangeType,
        std::vector<DataShareProxyData>> &datas, const int32_t &userId);
    void Clear();

    void OnObserverDied(const sptr<IRemoteObject> &died);

private:
struct ObserverNode {
    ObserverNode(const sptr<IProxyDataObserver> &observer, const BundleInfo &callerBundleInfo);
    sptr<IProxyDataObserver> observer;
    uint32_t callerTokenId;
    std::string bundleName;
    std::string callerAppIdentifier;
    int32_t userId;
};

    class ObserverDeathRecipient : public IRemoteObject::DeathRecipient {
    public:
        ObserverDeathRecipient() = default;
        ~ObserverDeathRecipient() override = default;
        void OnRemoteDied(const wptr<IRemoteObject> &object) override;
    };

    bool CheckAllowList(const std::vector<std::string> &allowList,
        const std::string &callerAppIdentifier);
    static DataProxyChangeInfo BuildChangeInfo(const DataShareObserver::ChangeType &type,
        const DataShareProxyData &data);

    void RegisterObserverDeath(const sptr<IProxyDataObserver> &observer);
    void UnregisterObserverDeath(const sptr<IProxyDataObserver> &observer);
    ProxyDataSubscriberManager() = default;
    ConcurrentMap<ProxyDataKey, std::vector<ObserverNode>> ProxyDataCache_;
    std::mutex quotaMutex_;
    std::mutex deathMutex_;
    std::map<sptr<IRemoteObject>, uint32_t> observerRefs_;
    sptr<ObserverDeathRecipient> deathRecipient_;
};
} // namespace OHOS::DataShare
#endif // DATASHARESERVICE_PROXY_DATA_SUBSCRIBER_MANAGER_H
