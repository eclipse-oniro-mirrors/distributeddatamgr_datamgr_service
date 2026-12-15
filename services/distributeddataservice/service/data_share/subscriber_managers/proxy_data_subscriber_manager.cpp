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

#define LOG_TAG "ProxyDataSubscriberManager"

#include "proxy_data_subscriber_manager.h"

#include <cinttypes>

#include "dataproxy_handle_common.h"
#include "datashare_errno.h"
#include "hiview_fault_adapter.h"
#include "ipc_skeleton.h"
#include "log_print.h"
#include "proxy_data_manager.h"
#include "subscriber_quota.h"
#include "utils.h"
#include "utils/anonymous.h"

namespace OHOS::DataShare {
ProxyDataSubscriberManager &ProxyDataSubscriberManager::GetInstance()
{
    static ProxyDataSubscriberManager manager;
    return manager;
}

DataProxyErrorCode ProxyDataSubscriberManager::Add(const ProxyDataKey &key, const sptr<IProxyDataObserver> &observer,
    const BundleInfo &callerBundleInfo)
{
    uint64_t callerCount = 0;
    uint64_t totalCount = 0;
    bool quotaRejected = false;
    {
        std::lock_guard<std::mutex> quotaLock(quotaMutex_);
        ProxyDataCache_.ForEach(
            [&callerBundleInfo, &callerCount, &totalCount](const ProxyDataKey &cacheKey,
                std::vector<ObserverNode> &value) {
                totalCount += value.size();
                for (auto &node : value) {
                    if (node.callerTokenId == callerBundleInfo.tokenId) {
                        callerCount++;
                    }
                }
                return false;
            });
        bool quotaExceeded = IsQuotaExceeded(callerCount, totalCount);
        ProxyDataCache_.Compute(
            key, [&observer, &callerBundleInfo, quotaExceeded, &quotaRejected](const ProxyDataKey &key,
                std::vector<ObserverNode> &value) {
                ZLOGI("add proxy data subscriber, uri %{public}s",
                    URIUtils::Anonymous(key.uri).c_str());
                if (quotaExceeded) {
                    quotaRejected = true;
                    return !value.empty();
                }
                value.emplace_back(observer, callerBundleInfo);
                return true;
            });
    }
    if (quotaRejected) {
        ZLOGE("subscribe quota exceeded, uri %{public}s tokenId 0x%{public}x callerCount %{public}" PRIu64
            " totalCount %{public}" PRIu64, URIUtils::Anonymous(key.uri).c_str(), callerBundleInfo.tokenId,
            callerCount, totalCount);
        HiViewFaultAdapter::ReportDataFault({ HiViewFaultAdapter::subscriberExceedLimit,
            callerBundleInfo.bundleName, "", "", "SubscribeProxyData", E_ERROR,
            FormatCallerTokenId(callerBundleInfo.tokenId) });
        return DataProxyErrorCode::INNER_ERROR;
    }
    RegisterObserverDeath(observer);
    return SUCCESS;
}

DataProxyErrorCode ProxyDataSubscriberManager::Delete(const ProxyDataKey &key, const int32_t &userId)
{
    auto callerTokenId = IPCSkeleton::GetCallingTokenID();
    std::vector<sptr<IProxyDataObserver>> erasedObservers;
    auto result =
        ProxyDataCache_.ComputeIfPresent(key, [&userId, callerTokenId, &erasedObservers](const auto &key,
            std::vector<ObserverNode> &value) {
            for (auto it = value.begin(); it != value.end();) {
                if (it->callerTokenId == callerTokenId && it->userId == userId) {
                    ZLOGI("delete proxy data subscriber, uri %{public}s",
                        URIUtils::Anonymous(key.uri).c_str());
                    erasedObservers.emplace_back(it->observer);
                    it = value.erase(it);
                } else {
                    it++;
                }
            }
            return !value.empty();
        });
    for (auto &erasedObserver : erasedObservers) {
        UnregisterObserverDeath(erasedObserver);
    }
    return result ? SUCCESS : URI_NOT_EXIST;
}

void ProxyDataSubscriberManager::Delete(uint32_t tokenId)
{
    std::vector<sptr<IProxyDataObserver>> erasedObservers;
    ProxyDataCache_.EraseIf([&tokenId, &erasedObservers](const auto &key, std::vector<ObserverNode> &value) {
        for (auto it = value.begin(); it != value.end();) {
            if (it->callerTokenId == tokenId) {
                ZLOGI("erase subscriber on uninstall, uri is %{public}s, tokenId is 0x%{public}x",
                    URIUtils::Anonymous(key.uri).c_str(), tokenId);
                erasedObservers.emplace_back(it->observer);
                it = value.erase(it);
            } else {
                it++;
            }
        }
        return value.empty();
    });
    for (auto &erasedObserver : erasedObservers) {
        UnregisterObserverDeath(erasedObserver);
    }
}

void ProxyDataSubscriberManager::RegisterObserverDeath(const sptr<IProxyDataObserver> &observer)
{
    if (observer == nullptr) {
        return;
    }
    auto remoteObj = observer->AsObject();
    if (remoteObj == nullptr) {
        return;
    }
    std::lock_guard<std::mutex> lock(deathMutex_);
    if (deathRecipient_ == nullptr) {
        deathRecipient_ = new (std::nothrow)ObserverDeathRecipient();
        if (deathRecipient_ == nullptr) {
            return;
        }
    }
    auto it = observerRefs_.find(remoteObj);
    if (it != observerRefs_.end()) {
        it->second++;
        return;
    }
    if (!remoteObj->AddDeathRecipient(deathRecipient_)) {
        ZLOGW("AddDeathRecipient failed, no death notification for this observer");
        return;
    }
    observerRefs_.emplace(remoteObj, 1);
}

void ProxyDataSubscriberManager::UnregisterObserverDeath(const sptr<IProxyDataObserver> &observer)
{
    if (observer == nullptr) {
        return;
    }
    auto remoteObj = observer->AsObject();
    if (remoteObj == nullptr) {
        return;
    }
    std::lock_guard<std::mutex> lock(deathMutex_);
    auto it = observerRefs_.find(remoteObj);
    if (it == observerRefs_.end() || it->second == 0) {
        return;
    }
    if (--it->second == 0) {
        if (deathRecipient_ != nullptr) {
            remoteObj->RemoveDeathRecipient(deathRecipient_);
        }
        observerRefs_.erase(it);
    }
}

void ProxyDataSubscriberManager::OnObserverDied(const sptr<IRemoteObject> &died)
{
    if (died == nullptr) {
        return;
    }
    ProxyDataCache_.EraseIf([&died](const auto &key, std::vector<ObserverNode> &value) {
        for (auto it = value.begin(); it != value.end();) {
            if (it->observer != nullptr && it->observer->AsObject() == died) {
                ZLOGI("observer died, erase proxy data subscriber, uri %{public}s",
                    URIUtils::Anonymous(key.uri).c_str());
                it = value.erase(it);
            } else {
                it++;
            }
        }
        return value.empty();
    });
    std::lock_guard<std::mutex> lock(deathMutex_);
    observerRefs_.erase(died);
    if (deathRecipient_ != nullptr) {
        died->RemoveDeathRecipient(deathRecipient_);
    }
}

void ProxyDataSubscriberManager::ObserverDeathRecipient::OnRemoteDied(const wptr<IRemoteObject> &object)
{
    auto died = object.promote();
    if (died == nullptr) {
        return;
    }
    ProxyDataSubscriberManager::GetInstance().OnObserverDied(died);
}

bool ProxyDataSubscriberManager::CheckAllowList(const std::vector<std::string> &allowList,
    const std::string &callerAppIdentifier)
{
    for (const auto &item : allowList) {
        if (callerAppIdentifier == item || item == ALLOW_ALL) {
            return true;
        }
    }
    return false;
}

// if arg observer is not null, notify that observer only; otherwise notify all observers
DataProxyChangeInfo ProxyDataSubscriberManager::BuildChangeInfo(
    const DataShareObserver::ChangeType &type, const DataShareProxyData &data)
{
    if (data.isMultiValues_) {
        DataProxyChangeInfo changeInfo(type, data.uri_, data.value_, true);
        for (const auto &[appIdentifier, keyMap] : data.multiValues_) {
            for (const auto &[key, value] : keyMap) {
                changeInfo.multiValues_.push_back(value);
            }
        }
        return changeInfo;
    }
    return DataProxyChangeInfo(type, data.uri_, data.value_);
}

void ProxyDataSubscriberManager::Emit(const std::vector<ProxyDataKey> &keys,
    const std::map<DataShareObserver::ChangeType, std::vector<DataShareProxyData>> &datas, const int32_t &userId)
{
    std::map<sptr<IProxyDataObserver>, std::vector<DataProxyChangeInfo>> callbacks;
    for (auto typeIt = datas.begin(); typeIt != datas.end(); ++typeIt) {
        auto type = typeIt->first;
        for (const auto &data : typeIt->second) {
            std::string bundleName;
            URIUtils::GetBundleNameFromProxyURI(data.uri_, bundleName);
            auto it = ProxyDataCache_.Find(ProxyDataKey(data.uri_, bundleName));
            if (!it.first) {
                continue;
            }
            auto &observers = it.second;
            auto changeInfo = BuildChangeInfo(type, data);
            std::for_each(observers.begin(), observers.end(),
                [&callbacks, data, userId, bundleName, &type, &changeInfo, this](const auto &obs) {
                if ((CheckAllowList(data.allowList_, obs.callerAppIdentifier) ||
                    bundleName == obs.bundleName) && obs.userId == userId) {
                    callbacks[obs.observer].push_back(changeInfo);
                } else {
                    ZLOGE("no permission to receive notification");
                }
            });
        }
    }
    for (auto &[callback, changeInfo] : callbacks) {
        if (callback != nullptr) {
            callback->OnChangeFromProxyData(changeInfo);
        }
    }
}

void ProxyDataSubscriberManager::Clear()
{
    ProxyDataCache_.Clear();
    std::lock_guard<std::mutex> lock(deathMutex_);
    for (auto &[remoteObj, count] : observerRefs_) {
        if (remoteObj != nullptr && deathRecipient_ != nullptr) {
            remoteObj->RemoveDeathRecipient(deathRecipient_);
        }
    }
    observerRefs_.clear();
}

ProxyDataKey::ProxyDataKey(const std::string &uri, const std::string &bundle)
    : uri(uri), bundleName(bundle)
{
    /* private published data can use key as simple uri */
    /* etc: datashareproxy://{bundleName}/meeting can use meeting replaced */
    /* if key is normal uri, bundleName is from uri */
    if (URIUtils::IsDataProxyURI(uri)) {
        URIUtils::GetBundleNameFromProxyURI(uri, bundleName);
    }
}

bool ProxyDataKey::operator<(const ProxyDataKey &rhs) const
{
    return uri < rhs.uri;
}

bool ProxyDataKey::operator>(const ProxyDataKey &rhs) const
{
    return rhs < *this;
}

bool ProxyDataKey::operator<=(const ProxyDataKey &rhs) const
{
    return !(rhs < *this);
}

bool ProxyDataKey::operator>=(const ProxyDataKey &rhs) const
{
    return !(*this < rhs);
}

bool ProxyDataKey::operator==(const ProxyDataKey &rhs) const
{
    return uri == rhs.uri && bundleName == rhs.bundleName;
}

bool ProxyDataKey::operator!=(const ProxyDataKey &rhs) const
{
    return !(rhs == *this);
}

ProxyDataSubscriberManager::ObserverNode::ObserverNode(const sptr<IProxyDataObserver> &observer,
    const BundleInfo &callerBundleInfo) : observer(observer),
    callerTokenId(callerBundleInfo.tokenId), bundleName(callerBundleInfo.bundleName),
    callerAppIdentifier(callerBundleInfo.appIdentifier), userId(callerBundleInfo.userId)
{
}
} // namespace OHOS::DataShare
