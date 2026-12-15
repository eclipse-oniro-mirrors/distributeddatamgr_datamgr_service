/*
 * Copyright (c) 2023 Huawei Device Co., Ltd.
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
#define LOG_TAG "PublishedDataSubscriberManager"

#include "published_data_subscriber_manager.h"

#include <cinttypes>

#include "datashare_errno.h"
#include "hiview_fault_adapter.h"
#include "ipc_skeleton.h"
#include "general/load_config_data_info_strategy.h"
#include "log_print.h"
#include "published_data.h"
#include "subscriber_quota.h"
#include "utils.h"
#include "utils/anonymous.h"

namespace OHOS::DataShare {
PublishedDataSubscriberManager &PublishedDataSubscriberManager::GetInstance()
{
    static PublishedDataSubscriberManager manager;
    return manager;
}

int PublishedDataSubscriberManager::Add(const PublishedDataKey &key,
    const sptr<IDataProxyPublishedDataObserver> observer, uint32_t firstCallerTokenId, int32_t userId)
{
    uint32_t callerTokenId = IPCSkeleton::GetCallingTokenID();
    uint64_t callerCount = 0;
    uint64_t totalCount = 0;
    bool quotaRejected = false;
    sptr<IDataProxyPublishedDataObserver> replacedObserver = nullptr;
    {
        std::lock_guard<std::mutex> quotaLock(quotaMutex_);
        CountSubscriptions(callerTokenId, callerCount, totalCount);
        bool quotaExceeded = IsQuotaExceeded(callerCount, totalCount);
        publishedDataCache_.Compute(
            key, [&observer, &firstCallerTokenId, &callerTokenId, userId, quotaExceeded, &quotaRejected,
                &replacedObserver](const PublishedDataKey &key,
            std::vector<ObserverNode> &value) {
                ZLOGI("add publish subscriber, uri %{public}s tokenId 0x%{public}x",
                    URIUtils::Anonymous(key.key).c_str(), firstCallerTokenId);
                for (auto &node : value) {
                    if (node.firstCallerTokenId == firstCallerTokenId) {
                        replacedObserver = node.observer;
                        node.observer = observer;
                        node.enabled = true;
                        node.isNotifyOnEnabled = false;
                        node.callerTokenId = callerTokenId;
                        node.callerPid = static_cast<uint32_t>(IPCSkeleton::GetCallingPid());
                        node.userId = userId;
                        return true;
                    }
                }
                if (quotaExceeded) {
                    quotaRejected = true;
                    return !value.empty();
                }
                value.emplace_back(observer, firstCallerTokenId, callerTokenId,
                    IPCSkeleton::GetCallingPid(), userId);
                return true;
            });
    }
    if (quotaRejected) {
        ReportQuotaExceeded(key, callerTokenId, callerCount, totalCount);
        return E_ERROR;
    }
    if (replacedObserver == nullptr) {
        RegisterObserverDeath(observer);
    } else if (replacedObserver != observer) {
        UnregisterObserverDeath(replacedObserver);
        RegisterObserverDeath(observer);
    }
    return E_OK;
}

void PublishedDataSubscriberManager::CountSubscriptions(uint32_t callerTokenId, uint64_t &callerCount,
    uint64_t &totalCount)
{
    publishedDataCache_.ForEach(
        [&callerTokenId, &callerCount, &totalCount](const PublishedDataKey &cacheKey,
            std::vector<ObserverNode> &value) {
            totalCount += value.size();
            for (auto &node : value) {
                if (node.callerTokenId == callerTokenId) {
                    callerCount++;
                }
            }
            return false;
        });
}

void PublishedDataSubscriberManager::ReportQuotaExceeded(const PublishedDataKey &key, uint32_t callerTokenId,
    uint64_t callerCount, uint64_t totalCount)
{
    ZLOGE("subscribe quota exceeded, uri %{public}s tokenId 0x%{public}x callerCount %{public}" PRIu64
        " totalCount %{public}" PRIu64, URIUtils::Anonymous(key.key).c_str(), callerTokenId, callerCount,
        totalCount);
    HiViewFaultAdapter::ReportDataFault({ HiViewFaultAdapter::subscriberExceedLimit, key.bundleName, "", "",
        "SubscribePublishedData", E_ERROR, FormatCallerTokenId(callerTokenId) });
}

int PublishedDataSubscriberManager::Delete(const PublishedDataKey &key, uint32_t firstCallerTokenId)
{
    std::vector<sptr<IDataProxyPublishedDataObserver>> erasedObservers;
    auto result =
        publishedDataCache_.ComputeIfPresent(key, [&firstCallerTokenId, &erasedObservers](const auto &key,
            std::vector<ObserverNode> &value) {
            for (auto it = value.begin(); it != value.end();) {
                if (it->firstCallerTokenId == firstCallerTokenId) {
                    ZLOGI("delete publish subscriber, uri %{public}s tokenId 0x%{public}x",
                        URIUtils::Anonymous(key.key).c_str(), firstCallerTokenId);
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
    return result ? E_OK : E_SUBSCRIBER_NOT_EXIST;
}

void PublishedDataSubscriberManager::Delete(uint32_t callerTokenId, uint32_t callerPid)
{
    std::vector<sptr<IDataProxyPublishedDataObserver>> erasedObservers;
    publishedDataCache_.EraseIf(
        [&callerTokenId, &callerPid, &erasedObservers](const auto &key, std::vector<ObserverNode> &value) {
            for (auto it = value.begin(); it != value.end();) {
                if (it->callerTokenId == callerTokenId && it->callerPid == callerPid) {
                    ZLOGI("erase start, uri is %{public}s, tokenId is 0x%{public}x, pid is %{public}d",
                        URIUtils::Anonymous(key.key).c_str(), callerTokenId, callerPid);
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

void PublishedDataSubscriberManager::Delete(uint32_t tokenId)
{
    std::vector<sptr<IDataProxyPublishedDataObserver>> erasedObservers;
    publishedDataCache_.EraseIf(
        [&tokenId, &erasedObservers](const auto &key, std::vector<ObserverNode> &value) {
            for (auto it = value.begin(); it != value.end();) {
                if (it->callerTokenId == tokenId || it->firstCallerTokenId == tokenId) {
                    ZLOGI("erase subscriber on uninstall, uri is %{public}s, tokenId is 0x%{public}x",
                        URIUtils::Anonymous(key.key).c_str(), tokenId);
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

int PublishedDataSubscriberManager::Disable(const PublishedDataKey &key, uint32_t firstCallerTokenId)
{
    bool result =
        publishedDataCache_.ComputeIfPresent(key, [&firstCallerTokenId](const auto &key,
            std::vector<ObserverNode> &value) {
            for (auto it = value.begin(); it != value.end(); it++) {
                if (it->firstCallerTokenId == firstCallerTokenId) {
                    it->enabled = false;
                    it->isNotifyOnEnabled = false;
                }
            }
            return true;
        });
    if (!result) {
        ZLOGE("disable failed, uri is %{public}s, bundleName is %{public}s, subscriberId is %{public}" PRId64,
            URIUtils::Anonymous(key.key).c_str(), key.bundleName.c_str(), key.subscriberId);
    }
    return result ? E_OK : E_SUBSCRIBER_NOT_EXIST;
}

int PublishedDataSubscriberManager::Enable(const PublishedDataKey &key, uint32_t firstCallerTokenId)
{
    bool result =
        publishedDataCache_.ComputeIfPresent(key, [&firstCallerTokenId](const auto &key,
            std::vector<ObserverNode> &value) {
            for (auto it = value.begin(); it != value.end(); it++) {
                if (it->firstCallerTokenId == firstCallerTokenId) {
                    it->enabled = true;
                }
            }
            return true;
        });
    if (!result) {
        ZLOGE("enable failed, uri is %{public}s, bundleName is %{public}s, subscriberId is %{public}" PRId64,
            URIUtils::Anonymous(key.key).c_str(), key.bundleName.c_str(), key.subscriberId);
    }
    return result ? E_OK : E_SUBSCRIBER_NOT_EXIST;
}

// if arg observer is not null, notify that observer only; otherwise notify all observers
void PublishedDataSubscriberManager::Emit(const std::vector<PublishedDataKey> &keys, int32_t userId,
    const std::string &ownerBundleName, const sptr<IDataProxyPublishedDataObserver> observer)
{
    int32_t status;
    // key is bundleName, value is change node
    std::map<PublishedDataKey, PublishedDataNode::Data> publishedResult;
    std::map<sptr<IDataProxyPublishedDataObserver>, std::vector<PublishedDataKey>> callbacks;
    publishedDataCache_.ForEach([&keys, &status, &observer, &publishedResult, &callbacks, &userId, this](
        const PublishedDataKey &key, std::vector<ObserverNode> &val) {
        for (auto &data : keys) {
            if (!key.IsSameData(data) || publishedResult.count(key) != 0) {
                continue;
            }
            status = PublishedData::Query(
                Id(PublishedData::GenId(key.key, key.bundleName, key.subscriberId), userId), publishedResult[key]);
            if (status != E_OK) {
                ZLOGE("query fail %{public}s %{public}s %{public}" PRId64, data.bundleName.c_str(), data.key.c_str(),
                    data.subscriberId);
                publishedResult.erase(key);
                continue;
            }
            PutInto(callbacks, val, key, observer, userId);
            break;
        }
        return false;
    });
    PublishedDataChangeNode result;
    for (auto &[callback, keys] : callbacks) {
        result.datas_.clear();
        for (auto &key : keys) {
            if (publishedResult.count(key) != 0) {
                result.datas_.emplace_back(key.key, key.subscriberId, PublishedDataNode::MoveTo(publishedResult[key]));
            }
        }
        if (result.datas_.empty()) {
            continue;
        }
        result.ownerBundleName_ = ownerBundleName;
        callback->OnChangeFromPublishedData(result);
    }
}

void PublishedDataSubscriberManager::PutInto(
    std::map<sptr<IDataProxyPublishedDataObserver>, std::vector<PublishedDataKey>> &callbacks,
    const std::vector<ObserverNode> &val, const PublishedDataKey &key,
    const sptr<IDataProxyPublishedDataObserver> observer, int32_t userId)
{
    for (auto const &callback : val) {
        if (callback.enabled && callback.observer != nullptr) {
            // callback the observer, others do not call
            if (observer != nullptr && callback.observer != observer) {
                continue;
            }
            if (callback.userId != 0 && callback.userId != userId && userId != 0) {
                ZLOGE("Not across user publish, from %{public}d to %{public}d", userId, callback.userId);
                continue;
            }
            callbacks[callback.observer].emplace_back(key);
        }
    }
}

void PublishedDataSubscriberManager::RegisterObserverDeath(
    const sptr<IDataProxyPublishedDataObserver> &observer)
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

void PublishedDataSubscriberManager::UnregisterObserverDeath(
    const sptr<IDataProxyPublishedDataObserver> &observer)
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

void PublishedDataSubscriberManager::OnObserverDied(const sptr<IRemoteObject> &died)
{
    if (died == nullptr) {
        return;
    }
    publishedDataCache_.EraseIf([&died](const auto &key, std::vector<ObserverNode> &value) {
        for (auto it = value.begin(); it != value.end();) {
            if (it->observer != nullptr && it->observer->AsObject() == died) {
                ZLOGI("observer died, erase publish subscriber, uri %{public}s",
                    URIUtils::Anonymous(key.key).c_str());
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

void PublishedDataSubscriberManager::ObserverDeathRecipient::OnRemoteDied(const wptr<IRemoteObject> &object)
{
    auto died = object.promote();
    if (died == nullptr) {
        return;
    }
    PublishedDataSubscriberManager::GetInstance().OnObserverDied(died);
}

void PublishedDataSubscriberManager::Clear()
{
    publishedDataCache_.Clear();
    std::lock_guard<std::mutex> lock(deathMutex_);
    for (auto &[remoteObj, count] : observerRefs_) {
        if (remoteObj != nullptr && deathRecipient_ != nullptr) {
            remoteObj->RemoveDeathRecipient(deathRecipient_);
        }
    }
    observerRefs_.clear();
}

int PublishedDataSubscriberManager::GetCount(const PublishedDataKey &key)
{
    int count = 0;
    publishedDataCache_.ForEach([&key, &count](const auto &cacheKey, std::vector<ObserverNode> &value) {
        if (cacheKey.IsSameData(key)) {
            count += static_cast<int>(value.size());
        }
        return false;
    });
    return count;
}

bool PublishedDataSubscriberManager::IsNotifyOnEnabled(const PublishedDataKey &key, uint32_t callerTokenId)
{
    auto pair = publishedDataCache_.Find(key);
    if (!pair.first) {
        return false;
    }
    for (const auto &value : pair.second) {
        if (value.firstCallerTokenId == callerTokenId && value.isNotifyOnEnabled) {
            return true;
        }
    }
    return false;
}

void PublishedDataSubscriberManager::SetObserversNotifiedOnEnabled(const std::vector<PublishedDataKey> &keys)
{
    if (keys.empty()) {
        return;
    }
    publishedDataCache_.ForEach([&keys](const auto &key, std::vector<ObserverNode> &value) {
        if (std::any_of(keys.begin(), keys.end(), [&key](const auto &pkey) { return key.IsSameData(pkey); })) {
            for (auto &node : value) {
                if (!node.enabled) {
                    node.isNotifyOnEnabled = true;
                }
            }
        }
        return false;
    });
}

PublishedDataKey::PublishedDataKey(const std::string &key, const std::string &bundle, int64_t subscriberId,
    uint32_t tokenId)
    : key(key), bundleName(bundle), subscriberId(subscriberId), tokenId(tokenId)
{
    /* private published data can use key as simple uri */
    /* etc: datashareproxy://{bundleName}/meeting can use meeting replaced */
    /* if key is normal uri, bundleName is from uri */
    if (URIUtils::IsDataProxyURI(key)) {
        URIUtils::GetBundleNameFromProxyURI(key, bundleName);
    }
}

bool PublishedDataKey::operator<(const PublishedDataKey &rhs) const
{
    if (key < rhs.key) {
        return true;
    }
    if (rhs.key < key) {
        return false;
    }
    if (bundleName < rhs.bundleName) {
        return true;
    }
    if (rhs.bundleName < bundleName) {
        return false;
    }
    if (subscriberId < rhs.subscriberId) {
        return true;
    }
    if (rhs.subscriberId < subscriberId) {
        return false;
    }
    return tokenId < rhs.tokenId;
}

bool PublishedDataKey::operator>(const PublishedDataKey &rhs) const
{
    return rhs < *this;
}

bool PublishedDataKey::operator<=(const PublishedDataKey &rhs) const
{
    return !(rhs < *this);
}

bool PublishedDataKey::operator>=(const PublishedDataKey &rhs) const
{
    return !(*this < rhs);
}

bool PublishedDataKey::operator==(const PublishedDataKey &rhs) const
{
    return key == rhs.key && bundleName == rhs.bundleName && subscriberId == rhs.subscriberId &&
        tokenId == rhs.tokenId;
}

bool PublishedDataKey::operator!=(const PublishedDataKey &rhs) const
{
    return !(rhs == *this);
}

bool PublishedDataKey::IsSameData(const PublishedDataKey &rhs) const
{
    return key == rhs.key && bundleName == rhs.bundleName && subscriberId == rhs.subscriberId;
}

PublishedDataSubscriberManager::ObserverNode::ObserverNode(const sptr<IDataProxyPublishedDataObserver> &observer,
    uint32_t firstCallerTokenId, uint32_t callerTokenId, uint32_t callerPid, int32_t userId): observer(observer),
    firstCallerTokenId(firstCallerTokenId), callerTokenId(callerTokenId), callerPid(callerPid), userId(userId)
{
}
} // namespace OHOS::DataShare
