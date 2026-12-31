/*
 * Copyright (c) 2023-2024 Huawei Device Co., Ltd.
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
#define LOG_TAG "SyncManager"
#include "sync_manager.h"

#include <chrono>
#include <unordered_set>

#include "account/account_delegate.h"
#include "bootstrap.h"
#include "checker/checker_manager.h"
#include "cloud/cloud_lock_event.h"
#include "cloud/cloud_report.h"
#include "cloud/cloud_server.h"
#include "cloud/cloud_sync_finished_event.h"
#include "cloud/schema_meta.h"
#include "cloud_value_util.h"
#include "store/general_value.h"
#include "device_manager_adapter.h"
#include "dfx/dfx_types.h"
#include "dfx/reporter.h"
#include "eventcenter/event_center.h"
#include "log_print.h"
#include "metadata/meta_data_manager.h"
#include "network/network_delegate.h"
#include "screen/screen_manager.h"
#include "sync_config.h"
#include "sync_strategies/network_sync_strategy.h"
#include "thermal_state/thermal_state_monitor.h"
#include "user_delegate.h"
#include "utils/anonymous.h"
namespace OHOS::CloudData {
namespace {
constexpr const char *THERMAL_STATE_KEY = "CLOUD_THERMAL_SYNC_STATE";
}
using namespace DistributedData;
using namespace DistributedDataDfx;
using namespace DistributedKv;
using namespace SharingUtil;
using namespace std::chrono;
using Account = OHOS::DistributedData::AccountDelegate;
using DmAdapter = OHOS::DistributedData::DeviceManagerAdapter;
using Defer = EventCenter::Defer;
using DbConfig = DistributedData::CloudDbSyncConfig;
std::atomic<uint32_t> SyncManager::genId_ = 0;
constexpr int32_t SYSTEM_USER_ID = 0;
constexpr int32_t NETWORK_DISCONNECT_TIMEOUT_HOURS = 20;
static constexpr const char *FT_GET_STORE = "GET_STORE";
static constexpr const char *FT_CALLBACK = "CALLBACK";
SyncManager::SyncInfo::SyncInfo(
    int32_t user, const std::string &bundleName, const Store &store, const Tables &tables, int32_t triggerMode)
    : user_(user), bundleName_(bundleName), triggerMode_(triggerMode)
{
    if (!store.empty()) {
        tables_[store] = tables;
    }
    syncId_ = SyncManager::GenerateId(user);
}

SyncManager::SyncInfo::SyncInfo(int32_t user, const std::string &bundleName, const Stores &stores)
    : user_(user), bundleName_(bundleName)
{
    for (auto &store : stores) {
        tables_[store] = {};
    }
    syncId_ = SyncManager::GenerateId(user);
}

SyncManager::SyncInfo::SyncInfo(int32_t user, const std::string &bundleName, const MultiStoreTables &tables)
    : user_(user), bundleName_(bundleName), tables_(tables)
{
    tables_ = tables;
    syncId_ = SyncManager::GenerateId(user);
}

SyncManager::SyncInfo::SyncInfo(const Param &param)
    : user_(param.user), bundleName_(param.bundleName), triggerMode_(param.triggerMode)
{
    if (!param.store.empty()) {
        tables_[param.store] = param.tables;
    }
    syncId_ = SyncManager::GenerateId(param.user);
    prepareTraceId_ = param.prepareTraceId;
}

void SyncManager::SyncInfo::SetMode(int32_t mode)
{
    mode_ = mode;
}

void SyncManager::SyncInfo::SetWait(int32_t wait)
{
    wait_ = wait;
}

void SyncManager::SyncInfo::SetAsyncDetail(GenAsync asyncDetail)
{
    async_ = std::move(asyncDetail);
}

void SyncManager::SyncInfo::SetQuery(std::shared_ptr<GenQuery> query)
{
    query_ = query;
}

std::vector<std::string> SyncManager::SyncInfo::GetTables(const Database &database)
{
    if (query_ != nullptr) {
        return query_->GetTables();
    }
    auto it = tables_.find(database.name);
    if (it != tables_.end() && !it->second.empty()) {
        return it->second;
    }
    return database.GetTableNames();
}

void SyncManager::SyncInfo::SetCompensation(bool isCompensation)
{
    isCompensation_ = isCompensation;
}

void SyncManager::SyncInfo::SetTriggerMode(int32_t triggerMode)
{
    triggerMode_ = triggerMode;
}

void SyncManager::SyncInfo::SetDownloadOnly(bool isDownloadOnly)
{
    isDownloadOnly_ = isDownloadOnly;
}

void SyncManager::SyncInfo::SetEnablePredicate(bool isEnablePredicate)
{
    isEnablePredicate_ = isEnablePredicate;
}

void SyncManager::SyncInfo::SetFullSync(bool isFullSync)
{
    isFullSync_ = isFullSync;
}

void SyncManager::SyncInfo::SetError(int32_t code, const std::string &message) const
{
    if (async_) {
        GenDetails details;
        auto &detail = details[id_];
        detail.progress = GenProgress::SYNC_FINISH;
        detail.code = CloudSyncUtils::ConvertValidGeneralCode(code);
        detail.message = message;
        async_(std::move(details));
    }
}

std::shared_ptr<GenQuery> SyncManager::SyncInfo::GenerateQuery(const Tables &tables)
{
    if (query_ != nullptr && query_->GetTables().size() == 1) {
        return query_;
    }
    class SyncQuery final : public GenQuery {
    public:
        explicit SyncQuery(const std::vector<std::string> &tables) : tables_(tables) {}

        bool IsEqual(uint64_t tid) override
        {
            return false;
        }

        std::vector<std::string> GetTables() override
        {
            return tables_;
        }

    private:
        std::vector<std::string> tables_;
    };
    return std::make_shared<SyncQuery>(tables);
}

bool SyncManager::SyncInfo::Contains(const std::string &storeName) const
{
    return tables_.empty() || tables_.find(storeName) != tables_.end();
}

std::function<void(const Event &)> SyncManager::GetLockChangeHandler()
{
    return [](const Event &event) {
        auto &evt = static_cast<const CloudLockEvent &>(event);
        auto storeInfo = evt.GetStoreInfo();
        auto callback = evt.GetCallback();
        if (callback == nullptr) {
            ZLOGE("callback is nullptr. bundleName: %{public}s, storeName: %{public}s, user: %{public}d.",
                storeInfo.bundleName.c_str(), Anonymous::Change(storeInfo.storeName).c_str(), storeInfo.user);
            return;
        }
        CloudInfo cloud;
        cloud.user = storeInfo.user;
        SyncInfo info(storeInfo.user, storeInfo.bundleName);
        auto code = IsValid(info, cloud);
        if (code != E_OK) {
            return;
        }

        StoreMetaMapping meta(storeInfo);
        meta.deviceId = DmAdapter::GetInstance().GetLocalDevice().uuid;
        if (!MetaDataManager::GetInstance().LoadMeta(meta.GetKey(), meta, true)) {
            ZLOGE("no store mapping. bundleName: %{public}s, storeName: %{public}s, user: %{public}d.",
                storeInfo.bundleName.c_str(), Anonymous::Change(storeInfo.storeName).c_str(), storeInfo.user);
            return;
        }
        if (!meta.cloudPath.empty() && meta.dataDir != meta.cloudPath &&
            !MetaDataManager::GetInstance().LoadMeta(meta.GetCloudStoreMetaKey(), meta, true)) {
            ZLOGE("failed, no store meta. bundleName:%{public}s, storeId:%{public}s", meta.bundleName.c_str(),
                meta.GetStoreAlias().c_str());
            return;
        }
        auto [status, store] = GetStore(meta, storeInfo.user);
        if (store == nullptr) {
            ZLOGE("get store failed, status:%{public}d. bundleName: %{public}s, storeName: %{public}s, "
                "user: %{public}d.", status, storeInfo.bundleName.c_str(),
                Anonymous::Change(storeInfo.storeName).c_str(), storeInfo.user);
            return;
        }
        if (evt.GetEventId() == CloudEvent::LOCK_CLOUD_CONTAINER) {
            auto [result, expiredTime] = store->LockCloudDB();
            callback(result, expiredTime);
        } else {
            auto result = store->UnLockCloudDB();
            callback(result, 0);
        }
    };
}

SyncManager::SyncManager()
{
    EventCenter::GetInstance().Subscribe(CloudEvent::LOCK_CLOUD_CONTAINER, SyncManager::GetLockChangeHandler());
    EventCenter::GetInstance().Subscribe(CloudEvent::UNLOCK_CLOUD_CONTAINER, SyncManager::GetLockChangeHandler());
    EventCenter::GetInstance().Subscribe(CloudEvent::LOCAL_CHANGE, GetClientChangeHandler());
    EventCenter::GetInstance().Subscribe(CloudEvent::CLEAR_LAST_SYNC_INFO, GetClearLastSyncInfoHandler());
    syncStrategy_ = std::make_shared<NetworkSyncStrategy>();
    auto metaName = Bootstrap::GetInstance().GetProcessLabel();
    kvApps_.insert(std::move(metaName));
    auto stores = CheckerManager::GetInstance().GetStaticStores();
    for (auto &store : stores) {
        kvApps_.insert(std::move(store.bundleName));
    }
    stores = CheckerManager::GetInstance().GetDynamicStores();
    for (auto &store : stores) {
        kvApps_.insert(std::move(store.bundleName));
    }
}

SyncManager::~SyncManager()
{
    {
        std::lock_guard<std::mutex> lock(*thermalMutex_);
        alive_->store(false);
        (*thermalHandler_) = nullptr;
    }
    UnsubscribeThermalMonitor();
    if (executor_ != nullptr) {
        actives_.ForEachCopies([this](auto &syncId, auto &taskId) {
            executor_->Remove(taskId);
            return false;
        });
        executor_ = nullptr;
    }
}

int32_t SyncManager::Bind(std::shared_ptr<ExecutorPool> executor)
{
    if (executor_ != nullptr) {
        ZLOGW("executor already bound, ignore repeated Bind");
        return E_OK;
    }
    executor_ = executor;
    SubscribeThermalMonitor();
    CloudSyncStatAdapter::GetInstance().SetThreadPool(executor);
    return E_OK;
}

int32_t SyncManager::DoCloudSync(SyncInfo syncInfo)
{
    if (executor_ == nullptr) {
        return E_NOT_INIT;
    }
    auto syncId = GenerateId(syncInfo.user_);
    auto ref = GenSyncRef(syncId);
    actives_.Compute(syncId, [this, &ref, &syncInfo](const uint64_t &key, TaskId &taskId) mutable {
        taskId = executor_->Execute(GetSyncTask(0, true, ref, std::move(syncInfo)));
        return true;
    });
    return E_OK;
}

int32_t SyncManager::StopCloudSync(int32_t user)
{
    if (executor_ == nullptr) {
        return E_NOT_INIT;
    }
    actives_.ForEachCopies([this, user](auto &syncId, auto &taskId) {
        if (Compare(syncId, user) == 0) {
            executor_->Remove(taskId);
        }
        return false;
    });
    return E_OK;
}

GeneralError SyncManager::IsValid(SyncInfo &info, CloudInfo &cloud)
{
    if (!MetaDataManager::GetInstance().LoadMeta(cloud.GetKey(), cloud, true) ||
        (info.id_ != SyncInfo::DEFAULT_ID && cloud.id != info.id_)) {
        info.SetError(E_CLOUD_DISABLED,
            CloudSyncUtils::FormatErrorMsg(CloudSyncUtils::SCENE_CLOUD_DISABLED, "cloudInfo invalid"));
        ZLOGE("cloudInfo invalid:%{public}d, <syncId:%{public}s, metaId:%{public}s>", cloud.IsValid(),
            Anonymous::Change(info.id_).c_str(), Anonymous::Change(cloud.id).c_str());
        return E_CLOUD_DISABLED;
    }
    if (!cloud.enableCloud || (!info.bundleName_.empty() && !cloud.IsOn(info.bundleName_))) {
        info.SetError(E_CLOUD_DISABLED, CloudSyncUtils::FormatErrorMsg(CloudSyncUtils::SCENE_CLOUD_DISABLED,
            !cloud.enableCloud ? "cloud not enabled" : "bundle not on:" + info.bundleName_));
        if (!info.IsAutoSync()) {
            ZLOGE("enable:%{public}d, bundleName:%{public}s", cloud.enableCloud, info.bundleName_.c_str());
        } else {
            ZLOGD("enable:%{public}d, bundleName:%{public}s", cloud.enableCloud, info.bundleName_.c_str());
        }
        return E_CLOUD_DISABLED;
    }
    if (!NetworkDelegate::GetInstance()->IsNetworkAvailable()) {
        info.SetError(E_NETWORK_ERROR, CloudSyncUtils::FormatErrorMsg("network unavailable"));
        if (!info.IsAutoSync()) {
            ZLOGE("network unavailable, bundleName:%{public}s", info.bundleName_.c_str());
        } else {
            ZLOGD("network unavailable, bundleName:%{public}s", info.bundleName_.c_str());
        }
        return E_NETWORK_ERROR;
    }
    if (!Account::GetInstance()->IsVerified(info.user_)) {
        info.SetError(E_USER_LOCKED,
            CloudSyncUtils::FormatErrorMsg(CloudSyncUtils::SCENE_USER_NOT_VERIFIED, "user not verified"));
        if (!info.IsAutoSync()) {
            ZLOGE("user unverified, bundleName:%{public}s, user:%{public}d", info.bundleName_.c_str(), info.user_);
        } else {
            ZLOGD("user unverified, bundleName:%{public}s, user:%{public}d", info.bundleName_.c_str(), info.user_);
        }
        return E_USER_LOCKED;
    }
    if (info.IsAutoSync() && thermalLevel_->load() >= THERMAL_LEVEL_STOP) {
        info.SetError(E_DEVICE_TEMPERATURE_TOO_HIGH,
            CloudSyncUtils::FormatErrorMsg("thermal level too high, auto sync stopped"));
        ZLOGW("thermal level %{public}d >= %{public}d, stop auto sync, bundleName:%{public}s",
            thermalLevel_->load(), THERMAL_LEVEL_STOP, info.bundleName_.c_str());
        return E_DEVICE_TEMPERATURE_TOO_HIGH;
    }
    return E_OK;
}

std::function<void()> SyncManager::GetPostEventTask(const std::vector<SchemaMeta> &schemas, CloudInfo &cloud,
    SyncInfo &info, bool retry, const TraceIds &traceIds)
{
    return [this, &cloud, &info, &schemas, retry, &traceIds]() {
        bool isPostEvent = false;
        auto syncId = info.syncId_;
        SyncSchemaContext schemaCtx = { retry, traceIds, syncId, isPostEvent };
        for (auto &schema : schemas) {
            ProcessSchemaForSync(schema, cloud, info, schemaCtx);
        }
        if (!isPostEvent) {
            ZLOGE("schema is invalid, user: %{public}d", cloud.user);
            info.SetError(E_CLOUD_DISABLED,
                CloudSyncUtils::FormatErrorMsg(CloudSyncUtils::SCENE_CLOUD_DISABLED,
                    "schema is invalid, no database to sync"));
        }
    };
}

void SyncManager::ProcessSchemaForSync(const SchemaMeta &schema, CloudInfo &cloud, SyncInfo &info,
    SyncSchemaContext &ctx)
{
    std::string bundleName = schema.bundleName;
    std::string traceId = ctx.traceIds.count(bundleName) ? ctx.traceIds.at(bundleName) : "";
    if (!cloud.IsOn(bundleName)) {
        HandleSyncError({ cloud, bundleName, "", ctx.syncId, E_CLOUD_DISABLED,
            CloudSyncUtils::FormatErrorMsg(CloudSyncUtils::SCENE_CLOUD_DISABLED, "!IsOn:" + bundleName), traceId,
            info.triggerMode_ });
        return;
    }
    for (const auto &database : schema.databases) {
        if (!info.Contains(database.name) || !SyncConfig::IsDbEnable(info.user_, bundleName, database.name)) {
            HandleSyncError(
                { cloud, bundleName, database.name, ctx.syncId, E_CLOUD_DISABLED,
                    CloudSyncUtils::FormatErrorMsg(CloudSyncUtils::SCENE_CLOUD_DISABLED,
                        "!Contains:" + database.name), traceId, info.triggerMode_ });
            continue;
        }
        StoreInfo storeInfo = { 0, bundleName, database.name, cloud.apps[bundleName].instanceId, info.user_,
            "", ctx.syncId };
        auto status = syncStrategy_->CheckSyncAction(storeInfo);
        if (status != SUCCESS) {
            ZLOGW("Verification strategy failed, status:%{public}d. %{public}d:%{public}s:%{public}s", status,
                storeInfo.user, storeInfo.bundleName.c_str(), Anonymous::Change(storeInfo.storeName).c_str());
            std::string jsonMsg = CloudSyncUtils::GetStoreErrorMessage(status);
            HandleSyncError({ cloud, bundleName, database.name, ctx.syncId, status, jsonMsg, traceId,
                info.triggerMode_ });
            info.SetError(status, jsonMsg);
            continue;
        }

        auto tables = info.GetTables(database);
        if (!SyncConfig::FilterCloudEnabledTables(info.user_, bundleName, database.name, tables)) {
            HandleSyncError(
                { cloud, bundleName, database.name, ctx.syncId, E_CLOUD_DISABLED,
                    CloudSyncUtils::FormatErrorMsg(CloudSyncUtils::SCENE_CLOUD_DISABLED, "tableDisable"), traceId,
                    info.triggerMode_ });
            info.SetError(E_CLOUD_DISABLED,
                CloudSyncUtils::FormatErrorMsg(CloudSyncUtils::SCENE_CLOUD_DISABLED, "table disabled"));
            continue;
        }
        auto query = info.GenerateQuery(tables);

        SyncParam syncParam = { info.mode_, info.wait_, info.isCompensation_, info.triggerMode_, traceId,
            info.user_, false, true, info.isDownloadOnly_, info.isEnablePredicate_, info.isFullSync_};
        auto evt = std::make_unique<SyncEvent>(std::move(storeInfo),
            SyncEvent::EventInfo{ syncParam, ctx.retry, std::move(query), info.async_ });
        EventCenter::GetInstance().PostEvent(std::move(evt));
        ctx.isPostEvent = true;
    }
}

bool SyncManager::PrepareForCloudSync(SyncInfo &info, CloudInfo &cloud, CloudSyncInfos &cloudSyncInfos,
    TraceIds &traceIds)
{
    cloudSyncInfos = GetCloudSyncInfo(info, cloud);
    if (cloudSyncInfos.empty()) {
        ZLOGW("get cloud info failed, user:%{public}d, bundleName:%{public}s, autoSync:%{public}d",
            cloud.user, info.bundleName_.c_str(), info.IsAutoSync());
        info.SetError(E_CLOUD_DISABLED,
            CloudSyncUtils::FormatErrorMsg(CloudSyncUtils::SCENE_CLOUD_DISABLED, "cloud sync info empty"));
        CloudSyncStatAdapter::GetInstance().ReportStat(info.bundleName_, "",
            CloudSyncStatAdapter::ConvertTriggerMode(info.triggerMode_), false, 0);
        return false;
    }
    traceIds = SyncManager::GetPrepareTraceId(info, cloud);
    BatchReport(info.user_, traceIds, SyncStage::PREPARE, E_OK);
    UpdateStartSyncInfo(cloudSyncInfos);
    auto code = IsValid(info, cloud);
    if (code != E_OK) {
        HandleSyncValidationFailed(info, cloudSyncInfos, traceIds, code);
        return false;
    }
    return true;
}

void SyncManager::HandleSyncValidationFailed(const SyncInfo &info, const CloudSyncInfos &cloudSyncInfos,
    const TraceIds &traceIds, int32_t code)
{
    if (code == E_NETWORK_ERROR) {
        networkRecoveryManager_.RecordSyncApps(info.user_, info.bundleName_);
    }
    if (code == E_DEVICE_TEMPERATURE_TOO_HIGH) {
        for (const auto &[queryKey, syncId] : cloudSyncInfos) {
            auto user = queryKey.user;
            thermalStoppedSyncInfos_.Compute(user,
                [bundleName = queryKey.bundleName, storeId = queryKey.storeId](auto &, auto &apps) {
                    apps[bundleName].insert(storeId);
                    return true;
                });
        }
        SaveThermalState();
    }
    for (const auto &[queryKey, syncId] : cloudSyncInfos) {
        CloudSyncStatAdapter::GetInstance().ReportStat(queryKey.bundleName, queryKey.storeId,
            CloudSyncStatAdapter::ConvertTriggerMode(info.triggerMode_), false, 0);
    }
    BatchUpdateFinishState(cloudSyncInfos, code);
    BatchReport(info.user_, traceIds, SyncStage::END, code, "!IsValid");
}

ExecutorPool::Task SyncManager::GetSyncTask(int32_t times, bool retry, RefCount ref, SyncInfo &&syncInfo)
{
    times++;
    return [this, times, retry, keep = std::move(ref), info = std::move(syncInfo)]() mutable {
        activeInfos_.Erase(info.syncId_);
        bool createdByDefaultUser = InitDefaultUser(info.user_, info.bundleName_);
        CloudInfo cloud;
        cloud.user = info.user_;
        CloudSyncInfos cloudSyncInfos;
        TraceIds traceIds;
        if (!PrepareForCloudSync(info, cloud, cloudSyncInfos, traceIds)) {
            return;
        }
        auto retryer = GetRetryer(times, info, cloud.user);
        auto schemas = GetSchemaMeta(cloud, info);
        if (schemas.empty()) {
            UpdateSchema(info);
            schemas = GetSchemaMeta(cloud, info);
            if (schemas.empty()) {
                auto it = traceIds.find(info.bundleName_);
                retryer(RETRY_INTERVAL, E_RETRY_TIMEOUT, GenStore::CLOUD_ERR_OFFSET + E_CLOUD_DISABLED,
                    it == traceIds.end() ? "" : it->second, CloudErrorAction::ACTION_DEFAULT);
                BatchUpdateFinishState(cloudSyncInfos, E_CLOUD_DISABLED);
                BatchReport(info.user_, traceIds, SyncStage::END, E_CLOUD_DISABLED, "empty schema:" + info.bundleName_);
                return;
            }
        }
        Defer defer(GetSyncHandler(std::move(retryer)), CloudEvent::CLOUD_SYNC);
        if (createdByDefaultUser) {
            info.user_ = 0;
        }
        auto task = GetPostEventTask(schemas, cloud, info, retry, traceIds);
        task();
    };
}

void SyncManager::StartCloudSync(const DistributedData::SyncEvent &evt, const StoreMetaData &meta,
    const AutoCache::Store &store, Retryer retryer, DistributedData::GenDetails &details)
{
    auto &storeInfo = evt.GetStoreInfo();
    GenAsync async = evt.GetAsyncDetail();
    auto prepareTraceId = evt.GetPrepareTraceId();
    auto user = evt.GetUser();
    auto &detail = details[SyncInfo::DEFAULT_ID];
    ReportSyncEvent(evt, BizState::BEGIN, E_OK);
    SyncCallbackContext ctx = { storeInfo, evt.GetTriggerMode(), prepareTraceId, user,
        std::chrono::steady_clock::now() };
    SyncParam syncParam = { evt.GetMode(), evt.GetWait(), evt.IsCompensation(), MODE_DEFAULT, prepareTraceId };
    syncParam.asyncDownloadAsset = meta.asyncDownloadAsset;
    bool isEnablePredicate = evt.GetEnablePredicate();
    if (!meta.autoSyncSwitch && isEnablePredicate) {
        syncParam.isEnablePredicate = isEnablePredicate;
    }
    syncParam.isDownloadOnly = evt.GetDownloadOnly();
    syncParam.isFullSync = evt.GetFullSync();
    syncParam.assetConflictPolicy = meta.assetConflictPolicy;
    syncParam.assetTempPath = meta.assetTempPath;
    syncParam.assetDownloadOnDemand = meta.assetDownloadOnDemand;

    auto [status, dbCode] = store->Sync({ SyncInfo::DEFAULT_ID }, *(evt.GetQuery()),
        evt.AutoRetry() ? RetryCallback(retryer, ctx) : GetCallback(async, ctx), syncParam);
    if (status != E_OK) {
        std::string jsonMsg = CloudSyncUtils::GetStoreErrorMessage(status);
        if (async) {
            detail.code = CloudSyncUtils::ConvertValidGeneralCode(status);
            detail.message = jsonMsg;
            async(std::move(details));
        }
        UpdateFinishSyncInfo({ storeInfo.user, GetAccountId(storeInfo.user), storeInfo.bundleName,
            storeInfo.storeName }, storeInfo.syncId, CloudSyncUtils::ConvertValidGeneralCode(status), jsonMsg);
        auto latencyMs = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - ctx.startTime).count();
        CloudSyncStatAdapter::GetInstance().ReportStat(storeInfo.bundleName, storeInfo.storeName,
            CloudSyncStatAdapter::ConvertTriggerMode(evt.GetTriggerMode()), false,
            static_cast<uint64_t>(std::max<int64_t>(0, latencyMs)));
        if (status != GeneralError::E_NOT_SUPPORT) {
            auto code = dbCode == 0 ? GenStore::CLOUD_ERR_OFFSET + status : dbCode;
            ReportSyncEvent(evt, BizState::END, code);
        }
    }
}

std::function<void(const Event &)> SyncManager::GetSyncHandler(Retryer retryer)
{
    return [this, retryer](const Event &event) {
        auto &evt = static_cast<const SyncEvent &>(event);
        auto &storeInfo = evt.GetStoreInfo();
        GenAsync async = evt.GetAsyncDetail();
        auto prepareTraceId = evt.GetPrepareTraceId();
        GenDetails details;
        auto &detail = details[SyncInfo::DEFAULT_ID];
        detail.progress = GenProgress::SYNC_FINISH;
        auto exCallback = GetExCallback(async, details, storeInfo, prepareTraceId, evt.GetTriggerMode());
        auto [hasMeta, meta] = GetMetaData(storeInfo);
        if (!hasMeta) {
            return exCallback(E_UNOPENED,
                CloudSyncUtils::FormatErrorMsg(CloudSyncUtils::SCENE_STORE_OPEN_FAILED,
                    "store metadata not found in meta db"));
        }
        auto [code, store] = GetStore(meta, storeInfo.user);
        if (code == E_SCREEN_LOCKED) {
            AddCompensateSync(meta);
        }
        if (store == nullptr) {
            ZLOGE("get store failed, status:%{public}d, storeId:%{public}s, prepareTraceId:%{public}s",
                code, meta.GetStoreAlias().c_str(), prepareTraceId.c_str());
            return exCallback(E_UNOPENED,
                CloudSyncUtils::FormatErrorMsg(CloudSyncUtils::SCENE_STORE_OPEN_FAILED,
                    CloudSyncUtils::GetStoreErrorText(code)));
        }
        if (!meta.enableCloud) {
            ZLOGW("meta.enableCloud is false, storeId:%{public}s, prepareTraceId:%{public}s",
                meta.GetStoreAlias().c_str(), prepareTraceId.c_str());
            return exCallback(E_CLOUD_DISABLED,
                CloudSyncUtils::FormatErrorMsg(CloudSyncUtils::SCENE_CLOUD_DISABLED, "cloud disabled"));
        }
        if (meta.customSwitch) {
            auto ret = SetCloudConflictHandler(store);
            if (ret != E_OK) {
                return exCallback(E_DB_ERROR,
                    CloudSyncUtils::FormatErrorMsg(CloudSyncUtils::SCENE_CONFLICT_HANDLER_FAILED,
                        CloudSyncUtils::GetStoreErrorText(ret)));
            }
        }
        ZLOGI("database:<%{public}d:%{public}s:%{public}s:%{public}s> sync start, aDA?[%{public}d], "
            "mode?[%{public}d], isAutoSync?[%{public}d]",
            storeInfo.user, storeInfo.bundleName.c_str(), meta.GetStoreAlias().c_str(), prepareTraceId.c_str(),
            meta.asyncDownloadAsset, evt.GetTriggerMode(),
            GenStore::GetHighMode(evt.GetMode()) == GenStore::AUTO_SYNC_MODE ? 1 : 0);
        StartCloudSync(evt, meta, store, retryer, details);
    };
}

void SyncManager::ReportSyncEvent(const SyncEvent &evt, BizState bizState, int32_t code)
{
    auto &storeInfo = evt.GetStoreInfo();
    if (bizState == BizState::BEGIN) {
        RadarReporter::Report({storeInfo.bundleName.c_str(), CLOUD_SYNC, TRIGGER_SYNC,
            storeInfo.syncId, evt.GetTriggerMode()}, "GetSyncHandler", bizState);
    } else {
        RadarReporter::Report({storeInfo.bundleName.c_str(), CLOUD_SYNC, FINISH_SYNC,
            storeInfo.syncId, evt.GetTriggerMode(), code}, "GetSyncHandler", bizState);
    }
    SyncStage syncStage = (bizState == BizState::BEGIN) ? SyncStage::START : SyncStage::END;
    SyncManager::Report({evt.GetUser(), storeInfo.bundleName, evt.GetPrepareTraceId(), syncStage, code,
        "GetSyncHandler"});
}

std::function<void(const Event &)> SyncManager::GetClientChangeHandler()
{
    return [this](const Event &event) {
        if (executor_ == nullptr) {
            return;
        }
        auto &evt = static_cast<const SyncEvent &>(event);
        auto store = evt.GetStoreInfo();
        SyncInfo syncInfo(store.user, store.bundleName, store.storeName);
        syncInfo.SetMode(evt.GetMode());
        syncInfo.SetWait(evt.GetWait());
        syncInfo.SetAsyncDetail(evt.GetAsyncDetail());
        syncInfo.SetQuery(evt.GetQuery());
        syncInfo.SetCompensation(evt.IsCompensation());
        syncInfo.SetTriggerMode(evt.GetTriggerMode());
        syncInfo.SetDownloadOnly(evt.GetDownloadOnly());
        syncInfo.SetEnablePredicate(evt.GetEnablePredicate());
        syncInfo.SetFullSync(evt.GetFullSync());
        auto times = evt.AutoRetry() ? RETRY_TIMES - CLIENT_RETRY_TIMES : RETRY_TIMES;
        executor_->Execute(GetSyncTask(times, evt.AutoRetry(), RefCount(), std::move(syncInfo)));
    };
}

std::function<void(const Event &)> SyncManager::GetClearLastSyncInfoHandler()
{
    return [this, alive = alive_](const Event &event) {
        if (!alive->load()) {
            return;
        }
        auto &evt = static_cast<const CloudEvent &>(event);
        auto &storeInfo = evt.GetStoreInfo();
        CloudInfo cloudInfo;
        cloudInfo.user = storeInfo.user;
        if (!MetaDataManager::GetInstance().LoadMeta(cloudInfo.GetKey(), cloudInfo, true)) {
            ZLOGW("no cloud info meta, user:%{public}d, bundleName:%{public}s", storeInfo.user,
                storeInfo.bundleName.c_str());
            return;
        }
        ClearLastSyncInfo(storeInfo.user, cloudInfo.id, storeInfo.bundleName);
    };
}

void SyncManager::Report(
    const std::string &faultType, const std::string &bundleName, int32_t errCode, const std::string &appendix)
{
    ArkDataFaultMsg msg = { .faultType = faultType,
        .bundleName = bundleName,
        .moduleName = ModuleName::CLOUD_SERVER,
        .errorType = errCode + GenStore::CLOUD_ERR_OFFSET,
        .appendixMsg = appendix };
    Reporter::GetInstance()->CloudSyncFault()->Report(msg);
}

bool SyncManager::HandleRetryFinished(const SyncInfo &info, int32_t user, int32_t code, int32_t dbCode,
    const std::string &prepareTraceId)
{
    if (code == E_OK || code == E_SYNC_TASK_MERGED) {
        return true;
    }
    if (code == E_NETWORK_ERROR) {
        networkRecoveryManager_.RecordSyncApps(user, info.bundleName_);
    }
    info.SetError(code, CloudSyncUtils::GetStoreErrorMessage(code));
    RadarReporter::Report({ info.bundleName_.c_str(), CLOUD_SYNC, FINISH_SYNC, info.syncId_, info.triggerMode_,
                            dbCode },
        "GetRetryer", BizState::END);
    SyncManager::Report({ user, info.bundleName_, prepareTraceId, SyncStage::END,
        dbCode == GenStore::DB_ERR_OFFSET ? 0 : dbCode, "GetRetryer finish" });
    CloudSyncStatAdapter::GetInstance().ReportStat(info.bundleName_, "",
        CloudSyncStatAdapter::ConvertTriggerMode(info.triggerMode_), false, 0);
    Report(FT_CALLBACK, info.bundleName_, static_cast<int32_t>(Fault::CSF_GS_CLOUD_SYNC),
        "code=" + std::to_string(code) + ",dbCode=" + std::to_string(static_cast<int32_t>(dbCode)));
    return true;
}

SyncManager::Retryer SyncManager::GetRetryer(int32_t times, const SyncInfo &syncInfo, int32_t user)
{
    if (times >= RETRY_TIMES) {
        return [this, user, info = SyncInfo(syncInfo)](Duration, int32_t code, int32_t dbCode,
                   const std::string &prepareTraceId, CloudErrorAction cloudAction) mutable {
            return HandleRetryFinished(info, user, code, dbCode, prepareTraceId);
        };
    }
    return [this, times, user, info = SyncInfo(syncInfo)](Duration interval, int32_t code, int32_t dbCode,
               const std::string &prepareTraceId, CloudErrorAction cloudAction) mutable {
        if (code == E_OK || code == E_SYNC_TASK_MERGED) {
            return true;
        }
        if (code != E_NETWORK_ERROR &&
            cloudAction != CloudErrorAction::ACTION_RETRY_SYNC_TASK) {
            info.SetError(code, CloudSyncUtils::GetStoreErrorMessage(code));
            RadarReporter::Report({ info.bundleName_.c_str(), CLOUD_SYNC, FINISH_SYNC, info.syncId_, info.triggerMode_,
                                    dbCode },
                "GetRetryer", BizState::END);
            SyncManager::Report({ user, info.bundleName_, prepareTraceId, SyncStage::END,
                dbCode == GenStore::DB_ERR_OFFSET ? 0 : dbCode, "GetRetryer continue" });
            CloudSyncStatAdapter::GetInstance().ReportStat(info.bundleName_, "",
                CloudSyncStatAdapter::ConvertTriggerMode(info.triggerMode_), false, 0);
            Report(FT_CALLBACK, info.bundleName_, static_cast<int32_t>(Fault::CSF_GS_CLOUD_SYNC),
                   "code=" + std::to_string(code) + ",dbCode=" + std::to_string(static_cast<int32_t>(dbCode)));
            return true;
        }

        if (executor_ == nullptr) {
            return false;
        }
        activeInfos_.ComputeIfAbsent(info.syncId_, [this, times, interval, &info](uint64_t key) mutable {
            auto syncId = GenerateId(info.user_);
            auto ref = GenSyncRef(syncId);
            actives_.Compute(syncId, [this, times, interval, &ref, &info](const uint64_t &key, TaskId &value) mutable {
                value = executor_->Schedule(interval, GetSyncTask(times, true, ref, std::move(info)));
                return true;
            });
            return syncId;
        });
        return true;
    };
}

uint64_t SyncManager::GenerateId(int32_t user)
{
    uint64_t syncId = static_cast<uint64_t>(user) & 0xFFFFFFFF;
    return (syncId << MV_BIT) | (++genId_);
}

RefCount SyncManager::GenSyncRef(uint64_t syncId)
{
    return RefCount([syncId, this]() {
        actives_.Erase(syncId);
    });
}

int32_t SyncManager::Compare(uint64_t syncId, int32_t user)
{
    uint64_t inner = static_cast<uint64_t>(user) & 0xFFFFFFFF;
    return (syncId & USER_MARK) == (inner << MV_BIT);
}

void SyncManager::UpdateSchema(const SyncManager::SyncInfo &syncInfo)
{
    StoreInfo storeInfo;
    storeInfo.user = syncInfo.user_;
    storeInfo.bundleName = syncInfo.bundleName_;
    EventCenter::GetInstance().PostEvent(std::make_unique<CloudEvent>(CloudEvent::GET_SCHEMA, storeInfo));
}

std::map<uint32_t, GeneralStore::BindInfo> SyncManager::GetBindInfos(const StoreMetaData &meta,
    const std::vector<int32_t> &users, const Database &schemaDatabase)
{
    auto instance = CloudServer::GetInstance();
    if (instance == nullptr) {
        ZLOGD("not support cloud sync");
        return {};
    }
    std::map<uint32_t, GeneralStore::BindInfo> bindInfos;
    for (auto &activeUser : users) {
        if (activeUser == 0) {
            continue;
        }
        auto cloudDB = instance->ConnectCloudDB(meta.bundleName, activeUser, schemaDatabase);
        if (cloudDB == nullptr) {
            ZLOGE("failed, no cloud DB <%{public}d:0x%{public}x %{public}s<->%{public}s>", meta.tokenId, activeUser,
                Anonymous::Change(schemaDatabase.name).c_str(), Anonymous::Change(schemaDatabase.alias).c_str());
            Report(FT_GET_STORE, meta.bundleName, static_cast<int32_t>(Fault::CSF_CONNECT_CLOUD_DB),
                "ConnectCloudDB failed, database=" + schemaDatabase.name);
            return {};
        }
        if (meta.storeType >= StoreMetaData::StoreType::STORE_KV_BEGIN &&
            meta.storeType <= StoreMetaData::StoreType::STORE_KV_END) {
            bindInfos.insert_or_assign(activeUser, GeneralStore::BindInfo{ std::move(cloudDB), nullptr });
            continue;
        }
        auto assetLoader = instance->ConnectAssetLoader(meta.bundleName, activeUser, schemaDatabase);
        if (assetLoader == nullptr) {
            ZLOGE("failed, no cloud DB <%{public}d:0x%{public}x %{public}s<->%{public}s>", meta.tokenId, activeUser,
                Anonymous::Change(schemaDatabase.name).c_str(), Anonymous::Change(schemaDatabase.alias).c_str());
            Report(FT_GET_STORE, meta.bundleName, static_cast<int32_t>(Fault::CSF_CONNECT_CLOUD_ASSET_LOADER),
                "ConnectAssetLoader failed, database=" + schemaDatabase.name);
            return {};
        }
        bindInfos.insert_or_assign(activeUser, GeneralStore::BindInfo{ std::move(cloudDB), std::move(assetLoader) });
    }
    return bindInfos;
}

std::pair<int32_t, AutoCache::Store> SyncManager::GetStore(const StoreMetaData &meta, int32_t user, bool mustBind)
{
    if (user != 0 && !Account::GetInstance()->IsVerified(user)) {
        ZLOGW("user:%{public}d is locked!", user);
        return { E_USER_LOCKED, nullptr };
    }
    if (CloudServer::GetInstance() == nullptr) {
        return { E_NOT_SUPPORT, nullptr };
    }
    auto [status, store] = AutoCache::GetInstance().GetDBStore(meta);
    if (status == E_SCREEN_LOCKED) {
        return { E_SCREEN_LOCKED, nullptr };
    } else if (store == nullptr) {
        return { status, nullptr };
    }
    auto infos = GetCloudInfos(user);
    if (infos.empty()) {
        ZLOGE("invalid cloud users, bundleName:%{public}s", meta.bundleName.c_str());
        return { E_GET_CLOUD_USER_INFO, nullptr };
    }
    UserBindInfo bindInfos;
    bool hasSuccess = false;
    for (auto &info : infos) {
        auto ret = FillUserBindInfos(store, meta, mustBind, info, bindInfos);
        if (ret != E_OK) {
            ZLOGW("get bind infos failed, bundleName:%{public}s user:%{public}d", meta.bundleName.c_str(), info.user);
            status = ret;
        } else {
            hasSuccess = true;
        }
    }
    status = hasSuccess ? E_OK : status;
    BindInfos(store, bindInfos, meta.storeId);
    return { status, store };
}

std::vector<CloudInfo> SyncManager::GetCloudInfos(int32_t user)
{
    std::vector<CloudInfo> infos;
    if (user == SYSTEM_USER_ID) {
        std::vector<int32_t> users;
        AccountDelegate::GetInstance()->QueryForegroundUsers(users);
        if (users.empty()) {
            return infos;
        }
        for (int32_t infoUser : users) {
            if (AccountDelegate::GetInstance()->IsLoginAccount(infoUser)) {
                CloudInfo info;
                info.user = infoUser;
                infos.emplace_back(info);
            }
        }
    } else {
        CloudInfo info;
        info.user = user;
        infos.emplace_back(info);
    }
    return infos;
}

void SyncManager::RefreshE2eeEnable(const std::string &schemaKey, SchemaMeta &schemaMeta)
{
    if (!schemaMeta.e2eeEnable || schemaMeta.databases.size() != 1 || schemaMeta.databases[0].e2eeEnable) {
        return;
    }
    schemaMeta.databases[0].e2eeEnable = schemaMeta.e2eeEnable;
    MetaDataManager::GetInstance().SaveMeta(schemaKey, schemaMeta, true);
}

int32_t SyncManager::FillUserBindInfos(const AutoCache::Store &store, const StoreMetaData &meta,
    bool mustBind, CloudInfo &info, UserBindInfo &infos)
{
    GeneralStore::CloudConfig config;
    if (MetaDataManager::GetInstance().LoadMeta(info.GetKey(), info, true)) {
        config.maxNumber = info.maxNumber;
        config.maxSize = info.maxSize;
    }
    if (store->IsBound(info.user, info.id)) {
        return E_OK;
    }
    SchemaMeta schemaMeta;
    std::string schemaKey = info.GetSchemaKey(meta.bundleName, meta.instanceId);
    if (!MetaDataManager::GetInstance().LoadMeta(schemaKey, schemaMeta, true)) {
        ZLOGE("failed, no schema bundleName:%{public}s, storeId:%{public}s", meta.bundleName.c_str(),
            meta.GetStoreAlias().c_str());
        return E_GET_APP_SCHEMA;
    }
    RefreshE2eeEnable(schemaKey, schemaMeta);
    auto dbMeta = schemaMeta.GetDataBase(meta.storeId);
    config.isSupportEncrypt = dbMeta.e2eeEnable;
    std::vector<int32_t> users = { info.user };
    std::map<uint32_t, GeneralStore::BindInfo> bindInfos = GetBindInfos(meta, users, dbMeta);
    if (mustBind && bindInfos.size() != users.size()) {
        return E_NOT_INIT;
    }
    for (const auto &[user, bindInfo] : bindInfos) {
        infos[user] = std::make_tuple(schemaMeta, bindInfo, config, info.id);
    }
    return E_OK;
}

void SyncManager::BindInfos(const AutoCache::Store &store, const UserBindInfo &userBindInfo,
    const std::string &storeId)
{
    std::map<uint32_t, std::tuple<Database, GeneralStore::BindInfo, std::string>> bindInfos;
    GeneralStore::CloudConfig config;
    for (const auto &[user, item] : userBindInfo) {
        auto [schemaMeta, bindInfo, userConfig, id] = item;
        auto dbMeta = schemaMeta.GetDataBase(storeId);
        bindInfos[user] = std::make_tuple(dbMeta, bindInfo, id);
        config.maxNumber = config.maxNumber == 0 ? userConfig.maxNumber:
            std::min(config.maxNumber, userConfig.maxNumber);
        config.maxSize = config.maxSize == 0 ? userConfig.maxSize :
            std::min(config.maxSize, userConfig.maxSize);
        config.isSupportEncrypt = config.isSupportEncrypt || dbMeta.e2eeEnable;
    }
    store->Bind(bindInfos, config);
}

void SyncManager::Report(const ReportParam &reportParam)
{
    auto cloudReport = CloudReport::GetInstance();
    if (cloudReport == nullptr) {
        return;
    }
    cloudReport->Report(reportParam);
}

SyncManager::TraceIds SyncManager::GetPrepareTraceId(const SyncInfo &info, const CloudInfo &cloud)
{
    TraceIds traceIds;
    if (!info.prepareTraceId_.empty()) {
        traceIds.emplace(info.bundleName_, info.prepareTraceId_);
        return traceIds;
    }
    auto cloudReport = CloudReport::GetInstance();
    if (cloudReport == nullptr) {
        return traceIds;
    }
    if (info.bundleName_.empty()) {
        for (const auto &it : cloud.apps) {
            traceIds.emplace(it.first, cloudReport->GetPrepareTraceId(info.user_));
        }
    } else {
        traceIds.emplace(info.bundleName_, cloudReport->GetPrepareTraceId(info.user_));
    }
    return traceIds;
}

bool SyncManager::NeedGetCloudInfo(CloudInfo &cloud)
{
    return (!MetaDataManager::GetInstance().LoadMeta(cloud.GetKey(), cloud, true) || !cloud.enableCloud) &&
           NetworkDelegate::GetInstance()->IsNetworkAvailable() && Account::GetInstance()->IsLoginAccount();
}

std::vector<std::string> SyncManager::GetStoresIntersection(const SyncInfo::Stores &schemaStores,
    const std::map<std::string, SyncInfo::Tables> &requestedTables)
{
    std::unordered_set<std::string> schemaSet(schemaStores.begin(), schemaStores.end());
    std::vector<std::string> result;
    for (const auto &[requestedStore, _] : requestedTables) {
        if (schemaSet.find(requestedStore) != schemaSet.end()) {
            result.push_back(requestedStore);
        }
    }
    return result;
}

std::vector<std::tuple<QueryKey, uint64_t>> SyncManager::GetCloudSyncInfo(const SyncInfo &info, CloudInfo &cloud)
{
    std::vector<std::tuple<QueryKey, uint64_t>> cloudSyncInfos;
    if (NeedGetCloudInfo(cloud)) {
        ZLOGI("get cloud info from server, user: %{public}d.", cloud.user);
        auto instance = CloudServer::GetInstance();
        if (instance == nullptr) {
            return cloudSyncInfos;
        }
        int32_t errCode = SUCCESS;
        std::tie(errCode, cloud) = instance->GetServerInfo(cloud.user, false);
        if (!cloud.IsValid()) {
            ZLOGE("cloud is empty, user: %{public}d", cloud.user);
            return cloudSyncInfos;
        }
        CloudInfo oldInfo;
        if (!MetaDataManager::GetInstance().LoadMeta(cloud.GetKey(), oldInfo, true) || oldInfo != cloud) {
            MetaDataManager::GetInstance().SaveMeta(cloud.GetKey(), cloud, true);
        }
    }
    auto schemaKey = CloudInfo::GetSchemaKey(cloud.user, info.bundleName_);
    SchemaMeta schemaMeta;
    if (!MetaDataManager::GetInstance().LoadMeta(schemaKey, schemaMeta, true)) {
        ZLOGE("load schema fail, bundleName: %{public}s, user %{public}d", info.bundleName_.c_str(), info.user_);
        return cloudSyncInfos;
    }
    auto stores = schemaMeta.GetStores();

    if (!info.tables_.empty()) {
        stores = GetStoresIntersection(stores, info.tables_);
        if (stores.empty()) {
            ZLOGE("Requested store not found in schema. bundleName:%{public}s, user:%{public}d",
                info.bundleName_.c_str(), info.user_);
            return cloudSyncInfos;
        }
    }
    for (auto &storeId : stores) {
        QueryKey queryKey{ cloud.user, cloud.id, info.bundleName_, std::move(storeId) };
        cloudSyncInfos.emplace_back(std::make_tuple(std::move(queryKey), info.syncId_));
    }
    return cloudSyncInfos;
}

std::pair<int32_t, CloudLastSyncInfo> SyncManager::GetLastResults(std::map<SyncId, CloudLastSyncInfo> &infos)
{
    auto iter = infos.rbegin();
    if (iter != infos.rend() && iter->second.code != INVALID_SYNC_CODE) {
        return { SUCCESS, iter->second };
    }
    return { E_ERROR, {} };
}

bool SyncManager::NeedSaveSyncInfo(const QueryKey &queryKey)
{
    if (queryKey.accountId.empty()) {
        return false;
    }
    return kvApps_.find(queryKey.bundleName) == kvApps_.end();
}

std::pair<int32_t, std::map<std::string, CloudLastSyncInfo>> SyncManager::QueryLastSyncInfo(
    const std::vector<QueryKey> &queryKeys)
{
    std::map<std::string, CloudLastSyncInfo> lastSyncInfoMap;
    for (const auto &queryKey : queryKeys) {
        std::string storeId = queryKey.storeId;
        QueryKey key{ queryKey.user, queryKey.accountId, queryKey.bundleName, queryKey.storeId };
        lastSyncInfos_.ComputeIfPresent(
            key, [&storeId, &lastSyncInfoMap](auto &key, std::map<SyncId, CloudLastSyncInfo> &vals) {
                auto [status, syncInfo] = GetLastResults(vals);
                if (status == SUCCESS) {
                    lastSyncInfoMap.insert(std::make_pair(std::move(storeId), std::move(syncInfo)));
                }
                return !vals.empty();
            });
        if (lastSyncInfoMap.find(queryKey.storeId) != lastSyncInfoMap.end()) {
            continue;
        }
        auto [status, syncInfo] = SyncManager::GetLastSyncInfoFromMeta(queryKey);
        if (status == SUCCESS) {
            lastSyncInfoMap.insert(std::make_pair(std::move(syncInfo.storeId), std::move(syncInfo)));
        }
    }
    return { SUCCESS, lastSyncInfoMap };
}

std::pair<int32_t, std::map<std::string, CloudLastSyncInfo>> SyncManager::QueryLastSyncInfo(
    int32_t user, const std::string &id, const BundleInfo &bundleInfo)
{
    auto &bundleName = bundleInfo.bundleName;
    std::map<std::string, CloudLastSyncInfo> lastSyncInfoMap;
    if (bundleName.empty()) {
        return { CloudService::INVALID_ARGUMENT, lastSyncInfoMap };
    }
    std::string accountId = id;
    std::string schemaKey = CloudInfo::GetSchemaKey(user, bundleName);
    SchemaMeta schemaMeta;
    if (!MetaDataManager::GetInstance().LoadMeta(schemaKey, schemaMeta, true) || schemaMeta.databases.empty()) {
        return { CloudService::ERROR, lastSyncInfoMap };
    }

    for (const auto &database : schemaMeta.databases) {
        std::string storeId = database.name;
        if (!bundleInfo.storeId.empty() && bundleInfo.storeId != storeId) {
            continue;
        }
        QueryKey queryKey{ user, accountId, bundleName, storeId };

        bool found = false;
        lastSyncInfos_.ComputeIfPresent(
            queryKey, [&storeId, &lastSyncInfoMap, &found](auto &key, std::map<SyncId, CloudLastSyncInfo> &vals) {
                auto [status, syncInfo] = GetLastResults(vals);
                if (status == SUCCESS) {
                    lastSyncInfoMap.insert(std::make_pair(std::move(storeId), std::move(syncInfo)));
                    found = true;
                }
                return !vals.empty();
            });

        if (found) {
            continue;
        }

        auto [status, syncInfo] = SyncManager::GetLastSyncInfoFromMeta(queryKey);
        if (status == SUCCESS) {
            lastSyncInfoMap.insert(std::make_pair(std::move(syncInfo.storeId), std::move(syncInfo)));
        }
    }
    return { SUCCESS, lastSyncInfoMap };
}

void SyncManager::UpdateStartSyncInfo(const std::vector<std::tuple<QueryKey, uint64_t>> &cloudSyncInfos)
{
    int64_t startTime = duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
    for (const auto &[queryKey, syncId] : cloudSyncInfos) {
        if (!NeedSaveSyncInfo(queryKey)) {
            continue;
        }
        lastSyncInfos_.Compute(queryKey, [id = syncId, startTime](auto &key, std::map<SyncId, CloudLastSyncInfo> &val) {
            CloudLastSyncInfo syncInfo;
            syncInfo.id = key.accountId;
            syncInfo.storeId = key.storeId;
            syncInfo.startTime = startTime;
            syncInfo.code = 0;

            StoreInfo storeInfo;
            storeInfo.user = key.user;
            storeInfo.bundleName = key.bundleName;
            storeInfo.storeName = key.storeId;
            auto evt = std::make_unique<CloudSyncFinishedEvent>(storeInfo, syncInfo);
            EventCenter::GetInstance().PostEvent(std::move(evt));
            ZLOGI("UpdateStartSyncInfo bundleName:%{public}s, user=%{public}d, storeId=%{public}s, syncId=%{public}"
                PRIu64, key.bundleName.c_str(), key.user, Anonymous::Change(key.storeId).c_str(), id);
            val[id] = std::move(syncInfo);
            return !val.empty();
        });
    }
}

void SyncManager::UpdateFinishSyncInfo(const QueryKey &queryKey, uint64_t syncId, int32_t code,
    const std::string &message)
{
    if (!NeedSaveSyncInfo(queryKey)) {
        return;
    }
    lastSyncInfos_.ComputeIfPresent(queryKey, [syncId, code, &message](auto &key,
        std::map<SyncId, CloudLastSyncInfo> &val) {
        auto now = duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
        ZLOGI("UpdateFinishSyncInfo bundleName:%{public}s, user=%{public}d, storeId=%{public}s, syncId=%{public}"
            PRIu64, key.bundleName.c_str(), key.user, Anonymous::Change(key.storeId).c_str(), syncId);
        for (auto iter = val.begin(); iter != val.end();) {
            bool isExpired = ((now - iter->second.startTime) >= EXPIRATION_TIME);
            if (iter->first != syncId && isExpired) {
                iter = val.erase(iter);
            } else if (iter->first == syncId) {
                iter->second.finishTime = duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
                iter->second.code = CloudSyncUtils::ConvertValidGeneralCode(code);
                iter->second.syncStatus = SyncStatus::FINISHED;
                iter->second.message = message;
                SaveLastSyncInfo(key, std::move(iter->second));
                iter = val.erase(iter);
            } else {
                iter++;
            }
        }
        return true;
    });
}

std::function<void(const GenDetails &result)> SyncManager::GetCallback(const GenAsync &async,
    const SyncCallbackContext &ctx)
{
    return [this, async, ctx](const GenDetails &result) {
        if (async != nullptr) {
            async(ConvertGenDetailsCode(result));
        }

        if (result.empty()) {
            ZLOGE("result is empty");
            return;
        }

        if (result.begin()->second.progress != GenProgress::SYNC_FINISH) {
            return;
        }

        int32_t dbCode = (result.begin()->second.dbCode == GenStore::DB_ERR_OFFSET) ? 0 : result.begin()->second.dbCode;
        int32_t code = result.begin()->second.code;
        RadarReporter::Report({ ctx.storeInfo.bundleName.c_str(), CLOUD_SYNC, FINISH_SYNC, ctx.storeInfo.syncId,
                                ctx.triggerMode, dbCode, result.begin()->second.changeCount },
            "GetCallback", BizState::END);
        SyncManager::Report({ ctx.user, ctx.storeInfo.bundleName, ctx.prepareTraceId, SyncStage::END, dbCode,
            "GetCallback" });
        auto latencyMs = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - ctx.startTime).count();
        CloudSyncStatAdapter::GetInstance().ReportStat(ctx.storeInfo.bundleName, ctx.storeInfo.storeName,
            CloudSyncStatAdapter::ConvertTriggerMode(ctx.triggerMode), code == E_OK,
            static_cast<uint64_t>(std::max<int64_t>(0, latencyMs)));
        if (dbCode != 0) {
            Report(FT_CALLBACK, ctx.storeInfo.bundleName, static_cast<int32_t>(Fault::CSF_GS_CLOUD_SYNC),
                "callback failed, dbCode=" + std::to_string(dbCode));
        }
        auto id = GetAccountId(ctx.storeInfo.user);
        if (id.empty()) {
            ZLOGD("account id is empty");
            return;
        }
        std::string msg = CloudSyncUtils::ResolveMessage(result.begin()->second.message, code);
        UpdateFinishSyncInfo({ ctx.user, id, ctx.storeInfo.bundleName, ctx.storeInfo.storeName },
            ctx.storeInfo.syncId, code, msg);
    };
}

std::string SyncManager::GetAccountId(int32_t user)
{
    CloudInfo cloudInfo;
    cloudInfo.user = user;
    if (!MetaDataManager::GetInstance().LoadMeta(cloudInfo.GetKey(), cloudInfo, true)) {
        ZLOGE("not exist meta, user:%{public}d.", cloudInfo.user);
        return "";
    }
    return cloudInfo.id;
}

ExecutorPool::Duration SyncManager::GetInterval(int32_t code)
{
    switch (code) {
        case E_LOCKED_BY_OTHERS:
            return LOCKED_INTERVAL;
        case E_BUSY:
            return BUSY_INTERVAL;
        default:
            return RETRY_INTERVAL;
    }
}

std::vector<SchemaMeta> SyncManager::GetSchemaMeta(const CloudInfo &cloud, const SyncInfo &info)
{
    std::vector<SchemaMeta> schemas;
    auto key = cloud.GetSchemaPrefix(info.bundleName_);
    MetaDataManager::GetInstance().LoadMeta(key, schemas, true);
    if (info.bundleName_.empty()) {
        return schemas;
    }
    
    auto newEnd = std::remove_if(schemas.begin(), schemas.end(),
        [&info](SchemaMeta &schema) {
            auto &dbs = schema.databases;
            dbs.erase(std::remove_if(dbs.begin(), dbs.end(),
                [&info](const Database &db) {
                    return !info.Contains(db.name);
                }), dbs.end());
            
            return dbs.empty();
        });
    
    schemas.erase(newEnd, schemas.end());
    return schemas;
}

std::function<void(int32_t, const std::string &)> SyncManager::GetExCallback(const GenAsync &async,
    GenDetails details, StoreInfo storeInfo, std::string prepareTraceId, int32_t triggerMode)
{
    return [this, async, details = std::move(details), storeInfo = std::move(storeInfo),
        prepareTraceId = std::move(prepareTraceId), triggerMode](int32_t code,
        const std::string &msg) mutable {
        CloudSyncStatAdapter::GetInstance().ReportStat(storeInfo.bundleName, storeInfo.storeName,
            CloudSyncStatAdapter::ConvertTriggerMode(triggerMode), false, 0);
        return DoExceptionalCallback(async, details, storeInfo, {0, "", prepareTraceId, SyncStage::END, code, msg});
    };
}

void SyncManager::DoExceptionalCallback(const GenAsync &async, GenDetails &details, const StoreInfo &storeInfo,
    const ReportParam &param)
{
    if (async) {
        details[SyncInfo::DEFAULT_ID].code = CloudSyncUtils::ConvertValidGeneralCode(param.errCode);
        details[SyncInfo::DEFAULT_ID].message = param.message;
        async(details);
    }
    QueryKey queryKey{ storeInfo.user, GetAccountId(storeInfo.user), storeInfo.bundleName, storeInfo.storeName };
    UpdateFinishSyncInfo(queryKey, storeInfo.syncId, param.errCode, param.message);
    SyncManager::Report({ storeInfo.user, storeInfo.bundleName, param.prepareTraceId, SyncStage::END,
        param.errCode, param.message });
}

bool SyncManager::InitDefaultUser(int32_t &user, const std::string &bundleName)
{
    if (user != 0) {
        return false;
    }
    std::vector<int32_t> users;
    AccountDelegate::GetInstance()->QueryUsers(users);
    bool isKvApp = kvApps_.find(bundleName) != kvApps_.end();
    if (isKvApp) {
        for (auto candidate : users) {
            if (candidate == 0) {
                continue;
            }
            CloudInfo cloudInfo;
            cloudInfo.user = candidate;
            if (!MetaDataManager::GetInstance().LoadMeta(cloudInfo.GetKey(), cloudInfo, true)) {
                continue;
            }
            auto schemaKey = CloudInfo::GetSchemaKey(candidate, bundleName);
            SchemaMeta schemaMeta;
            if (!MetaDataManager::GetInstance().LoadMeta(schemaKey, schemaMeta, true)) {
                continue;
            }
            user = candidate;
            return true;
        }
    }
    if (!users.empty()) {
        user = users[0];
        ZLOGW("InitDefaultUser fallback to users[0]:%{public}d bundleName:%{public}s", user, bundleName.c_str());
    }
    return true;
}

std::function<void(const DistributedData::GenDetails &result)> SyncManager::RetryCallback(Retryer retryer,
    const SyncCallbackContext &ctx)
{
    return [this, retryer, ctx](const GenDetails &details) {
        if (details.empty()) {
            ZLOGE("retry, details empty");
            return;
        }
        int32_t code = details.begin()->second.code;
        int32_t dbCode = details.begin()->second.dbCode;
        if (details.begin()->second.progress == GenProgress::SYNC_FINISH) {
            auto user = ctx.storeInfo.user;
            QueryKey queryKey{ user, GetAccountId(user), ctx.storeInfo.bundleName, ctx.storeInfo.storeName };
            std::string msg = CloudSyncUtils::ResolveMessage(details.begin()->second.message, code);
            UpdateFinishSyncInfo(queryKey, ctx.storeInfo.syncId, code, msg);
            if (code == E_OK) {
                RadarReporter::Report({ ctx.storeInfo.bundleName.c_str(), CLOUD_SYNC, FINISH_SYNC,
                                        ctx.storeInfo.syncId, ctx.triggerMode, code,
                                        details.begin()->second.changeCount },
                    "RetryCallback", BizState::END);
                SyncManager::Report({ user, ctx.storeInfo.bundleName, ctx.prepareTraceId, SyncStage::END,
                    dbCode == GenStore::DB_ERR_OFFSET ? 0 : dbCode, "RetryCallback" });
                auto latencyMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - ctx.startTime).count();
                CloudSyncStatAdapter::GetInstance().ReportStat(ctx.storeInfo.bundleName, ctx.storeInfo.storeName,
                    CloudSyncStatAdapter::ConvertTriggerMode(ctx.triggerMode), true,
                    static_cast<uint64_t>(std::max<int64_t>(0, latencyMs)));
            }
        }
        retryer(GetInterval(code), code, dbCode, ctx.prepareTraceId, details.begin()->second.cloudAction);
    };
}

void SyncManager::BatchUpdateFinishState(const std::vector<std::tuple<QueryKey, uint64_t>> &cloudSyncInfos,
    int32_t code)
{
    std::string msg = CloudSyncUtils::GetStoreErrorMessage(code);
    for (const auto &[queryKey, syncId] : cloudSyncInfos) {
        UpdateFinishSyncInfo(queryKey, syncId, code, msg);
    }
}

void SyncManager::BatchReport(int32_t userId, const TraceIds &traceIds, SyncStage syncStage, int32_t errCode,
    const std::string &message)
{
    for (const auto &[bundle, id] : traceIds) {
        SyncManager::Report({ userId, bundle, id, syncStage, errCode, message });
    }
}

std::string SyncManager::GetPath(const StoreMetaData &meta)
{
    StoreMetaMapping mapping(meta);
    MetaDataManager::GetInstance().LoadMeta(mapping.GetKey(), mapping, true);
    return mapping.cloudPath.empty() ? mapping.dataDir : mapping.cloudPath;
}

std::pair<bool, StoreMetaData> SyncManager::GetMetaData(const StoreInfo &storeInfo)
{
    StoreMetaData meta(storeInfo);
    meta.deviceId = DmAdapter::GetInstance().GetLocalDevice().uuid;
    meta.dataDir = GetPath(meta);
    if (!meta.dataDir.empty() && MetaDataManager::GetInstance().LoadMeta(meta.GetKey(), meta, true)) {
        return { true, meta };
    }
    meta.user = "0"; // check if it is a public store.
    meta.dataDir = GetPath(meta);
    if (meta.dataDir.empty() || !MetaDataManager::GetInstance().LoadMeta(meta.GetKey(), meta, true)) {
        ZLOGE("failed, no store meta. bundleName:%{public}s, storeId:%{public}s", meta.bundleName.c_str(),
            meta.GetStoreAlias().c_str());
        return { false, meta };
    }
    StoreMetaDataLocal localMetaData;
    if (!MetaDataManager::GetInstance().LoadMeta(meta.GetKeyLocal(), localMetaData, true) || !localMetaData.isPublic) {
        ZLOGE("failed, no store LocalMeta. bundleName:%{public}s, storeId:%{public}s", meta.bundleName.c_str(),
            meta.GetStoreAlias().c_str());
        return { false, meta };
    }
    return { true, meta };
}

void SyncManager::OnScreenUnlocked(int32_t user)
{
    std::vector<SyncInfo> infos;
    compensateSyncInfos_.ComputeIfPresent(user,
        [&infos](auto &userId, const std::map<std::string, std::set<std::string>> &apps) {
            for (const auto &[bundle, storeIds] : apps) {
                std::vector<std::string> stores(storeIds.begin(), storeIds.end());
                infos.push_back(SyncInfo(userId, bundle, stores));
            }
            return false;
        });
    compensateSyncInfos_.ComputeIfPresent(SYSTEM_USER_ID,
        [&infos](auto &userId, const std::map<std::string, std::set<std::string>> &apps) {
            for (const auto &[bundle, storeIds] : apps) {
                std::vector<std::string> stores(storeIds.begin(), storeIds.end());
                infos.push_back(SyncInfo(userId, bundle, stores));
            }
            return false;
        });
    for (auto &info : infos) {
        info.SetTriggerMode(MODE_UNLOCK);
        DoCloudSync(info);
    }
}

void SyncManager::CleanCompensateSync(int32_t userId)
{
    compensateSyncInfos_.Erase(userId);
}

void SyncManager::ClearLastSyncInfo(int32_t user, const std::string &accountId, const std::string &bundleName)
{
    ZLOGI("ClearLastSyncInfo for bundleName:%{public}s, user:%{public}d, accountId:%{public}s", bundleName.c_str(),
        user, Anonymous::Change(accountId).c_str());

    lastSyncInfos_.EraseIf([user, &accountId, &bundleName](const QueryKey &key, std::map<SyncId, CloudLastSyncInfo> &) {
        if (key.user != user || key.accountId != accountId) {
            return false;
        }
        return bundleName.empty() || key.bundleName == bundleName;
    });
    ClearLastSyncInfoMeta(user, bundleName);
}

void SyncManager::ClearLastSyncInfoMeta(int32_t user, const std::string &bundleName)
{
    if (bundleName.empty()) {
        CloudInfo cloudInfo;
        cloudInfo.user = user;
        if (!MetaDataManager::GetInstance().LoadMeta(cloudInfo.GetKey(), cloudInfo, true)) {
            ZLOGW("no cloud info meta, user:%{public}d", user);
            return;
        }
        for (const auto &[bundle, _] : cloudInfo.apps) {
            ClearLastSyncInfoMeta(user, bundle);
        }
        return;
    }
    std::vector<CloudLastSyncInfo> infos;
    if (!MetaDataManager::GetInstance().LoadMeta(CloudLastSyncInfo::GetKey(user, bundleName, ""), infos, true)) {
        ZLOGW("load last sync info failed, user:%{public}d, bundleName:%{public}s", user, bundleName.c_str());
        return;
    }
    if (infos.empty()) {
        return;
    }
    std::vector<std::string> keys;
    keys.reserve(infos.size());
    for (const auto &info : infos) {
        keys.push_back(CloudLastSyncInfo::GetKey(user, bundleName, info.storeId));
    }
    if (!MetaDataManager::GetInstance().DelMeta(keys, true)) {
        ZLOGW("del last sync info failed, user:%{public}d, bundleName:%{public}s, size:%{public}zu", user,
            bundleName.c_str(), keys.size());
    }
}

void SyncManager::AddCompensateSync(const StoreMetaData &meta)
{
    compensateSyncInfos_.Compute(std::atoi(meta.user.c_str()),
        [&meta](auto &, std::map<std::string, std::set<std::string>> &apps) {
            apps[meta.bundleName].insert(meta.storeId);
            return true;
        });
}

std::pair<int32_t, CloudLastSyncInfo> SyncManager::GetLastSyncInfoFromMeta(const QueryKey &queryKey)
{
    CloudLastSyncInfo lastSyncInfo;
    if (!MetaDataManager::GetInstance().LoadMeta(CloudLastSyncInfo::GetKey(queryKey.user, queryKey.bundleName,
        queryKey.storeId), lastSyncInfo, true)) {
        ZLOGE("load last sync info fail, bundleName: %{public}s, user:%{public}d",
              queryKey.bundleName.c_str(), queryKey.user);
        return { E_ERROR, lastSyncInfo };
    }
    if (queryKey.accountId != lastSyncInfo.id || (!queryKey.storeId.empty() &&
        queryKey.storeId != lastSyncInfo.storeId)) {
        return { E_ERROR, lastSyncInfo };
    }
    return { SUCCESS, std::move(lastSyncInfo) };
}

void SyncManager::SaveLastSyncInfo(const QueryKey &queryKey, CloudLastSyncInfo &&info)
{
    if (!MetaDataManager::GetInstance().SaveMeta(CloudLastSyncInfo::GetKey(queryKey.user,
        queryKey.bundleName, queryKey.storeId), info, true)) {
        ZLOGE("save cloud last info fail, bundleName: %{public}s, user:%{public}d",
              queryKey.bundleName.c_str(), queryKey.user);
    }
    StoreInfo storeInfo;
    storeInfo.user = queryKey.user;
    storeInfo.bundleName = queryKey.bundleName;
    storeInfo.storeName = queryKey.storeId;

    auto evt = std::make_unique<CloudSyncFinishedEvent>(storeInfo, info);
    EventCenter::GetInstance().PostEvent(std::move(evt));
}

GenDetails SyncManager::ConvertGenDetailsCode(const GenDetails &details)
{
    GenDetails newDetails;
    for (const auto &it : details) {
        GenProgressDetail detail = it.second;
        detail.code = CloudSyncUtils::ConvertValidGeneralCode(detail.code);
        newDetails.emplace(std::make_pair(it.first, std::move(detail)));
    }
    return newDetails;
}

void SyncManager::OnNetworkDisconnected()
{
    networkRecoveryManager_.OnNetworkDisconnected();
}

void SyncManager::OnNetworkConnected(const std::vector<int32_t> &users)
{
    networkRecoveryManager_.OnNetworkConnected(users);
}

void SyncManager::NetworkRecoveryManager::OnNetworkDisconnected()
{
    ZLOGI("network disconnected.");
    std::lock_guard<std::mutex> lock(eventMutex_);
    currentEvent_ = std::make_unique<NetWorkEvent>();
    currentEvent_->disconnectTime = std::chrono::system_clock::now();
}

void SyncManager::NetworkRecoveryManager::OnNetworkConnected(const std::vector<int32_t> &users)
{
    std::unique_ptr<NetWorkEvent> event;
    {
        std::lock_guard<std::mutex> lock(eventMutex_);
        if (currentEvent_ == nullptr) {
            ZLOGE("network connected, but currentEvent_ is not initialized.");
            return;
        }
        event = std::move(currentEvent_);
    }
    auto now = std::chrono::system_clock::now();
    auto duration = now - event->disconnectTime;
    auto hours = std::chrono::duration_cast<std::chrono::hours>(duration).count();
    bool timeout = (hours > NETWORK_DISCONNECT_TIMEOUT_HOURS);
    for (auto user : users) {
        const auto &syncApps = timeout ? GetAppList(user) : event->syncApps[user];
        for (const auto &bundleName : syncApps) {
            ZLOGI("sync start bundleName:%{public}s, user:%{public}d", bundleName.c_str(), user);
            syncManager_.DoCloudSync(SyncInfo(user, bundleName, "", {}, MODE_ONLINE));
        }
    }
    ZLOGI("network connected success, network disconnect duration :%{public}ld hours", hours);
}

void SyncManager::NetworkRecoveryManager::RecordSyncApps(const int32_t user, const std::string &bundleName)
{
    std::lock_guard<std::mutex> lock(eventMutex_);
    if (currentEvent_ != nullptr) {
        auto &syncApps = currentEvent_->syncApps[user];
        if (std::find(syncApps.begin(), syncApps.end(), bundleName) == syncApps.end()) {
            syncApps.push_back(bundleName);
            ZLOGI("record sync user:%{public}d, bundleName:%{public}s", user, bundleName.c_str());
        }
    }
}

std::vector<std::string> SyncManager::NetworkRecoveryManager::GetAppList(const int32_t user)
{
    CloudInfo cloud;
    cloud.user = user;
    if (!MetaDataManager::GetInstance().LoadMeta(cloud.GetKey(), cloud, true)) {
        ZLOGE("load cloud info fail, user:%{public}d", user);
        return {};
    }
    const size_t totalCount = cloud.apps.size();
    std::vector<std::string> appList;
    appList.reserve(totalCount);
    std::unordered_set<std::string> uniqueSet;
    uniqueSet.reserve(totalCount);
    auto addApp = [&appList, &uniqueSet](std::string bundleName) {
        if (uniqueSet.insert(bundleName).second) {
            appList.push_back(std::move(bundleName));
        }
    };
    auto stores = CheckerManager::GetInstance().GetDynamicStores();
    auto staticStores = CheckerManager::GetInstance().GetStaticStores();
    stores.insert(stores.end(), staticStores.begin(), staticStores.end());
    for (const auto &store : stores) {
        addApp(std::move(store.bundleName));
    }
    for (const auto &[_, app] : cloud.apps) {
        addApp(std::move(app.bundleName));
    }
    return appList;
}

int32_t SyncManager::SetCloudConflictHandler(const AutoCache::Store &store)
{
    if (store == nullptr) {
        ZLOGE("Store is null");
        return E_DB_ERROR;
    }

    auto instance = CloudServer::GetInstance();
    if (instance == nullptr) {
        ZLOGE("CloudServer instance is null");
        return E_DB_ERROR;
    }

    auto handler = instance->GetConflictHandler();
    if (handler == nullptr) {
        ZLOGE("Conflict handler is null");
        return E_DB_ERROR;
    }

    return store->SetCloudConflictHandler(handler);
}

void SyncManager::HandleSyncError(const ErrorContext &context)
{
    CloudSyncStatAdapter::GetInstance().ReportStat(context.bundleName, context.dbName,
        CloudSyncStatAdapter::ConvertTriggerMode(context.triggerMode), false, 0);
    UpdateFinishSyncInfo({ context.cloud.user, context.cloud.id, context.bundleName, context.dbName }, context.syncId,
        context.errorCode, context.reason);
    SyncManager::Report(
        { context.cloud.user, context.bundleName, context.traceId, SyncStage::END, context.errorCode, context.reason });
}

void SyncManager::SubscribeThermalMonitor()
{
    auto *monitor = ThermalStateMonitor::GetInstance();
    if (monitor == nullptr) {
        ZLOGW("ThermalStateMonitor is null, thermal control disabled");
        return;
    }
    LoadThermalState();
    auto weakPtr = weak_from_this();
    {
        std::lock_guard<std::mutex> lock(*thermalMutex_);
        *thermalHandler_ = [weakPtr](int32_t level) {
            auto self = weakPtr.lock();
            if (self == nullptr) {
                return;
            }
            ThermalStateMonitor::Snapshot snapshot;
            snapshot.level = level;
            self->OnThermalLevelChanged(snapshot);
        };
    }
    monitor->Subscribe("SyncManager",
        [alive = alive_, handler = thermalHandler_, mutex = thermalMutex_](
            const ThermalStateMonitor::Snapshot &snapshot) {
            std::function<void(int32_t)> localHandler;
            {
                std::lock_guard<std::mutex> lock(*mutex);
                if (!alive->load()) {
                    return;
                }
                localHandler = *handler;
            }
            if (localHandler) {
                localHandler(snapshot.level);
            }
        });
    auto snapshot = monitor->GetSnapshot();
    int32_t savedLevel;
    {
        std::lock_guard<std::mutex> lock(*thermalMutex_);
        savedLevel = thermalLevel_->load();
    }
    ZLOGI("SubscribeThermalMonitor, saved level:%{public}d, actual level:%{public}d", savedLevel, snapshot.level);
    if (savedLevel != snapshot.level) {
        OnThermalLevelChanged(snapshot);
    }
    StartThermalPolling();
}

void SyncManager::UnsubscribeThermalMonitor()
{
    StopThermalPolling();
    auto *monitor = ThermalStateMonitor::GetInstance();
    if (monitor == nullptr) {
        return;
    }
    monitor->Unsubscribe("SyncManager");
}

void SyncManager::OnThermalLevelChanged(const ThermalStateMonitor::Snapshot &snapshot)
{
    int32_t oldLevel = thermalLevel_->exchange(snapshot.level);
    ZLOGI("thermal level changed: %{public}d -> %{public}d", oldLevel, snapshot.level);
    if (snapshot.level >= THERMAL_LEVEL_STOP) {
        if (!thermalStopped_.exchange(true)) {
            ZLOGW("thermal level %{public}d >= %{public}d, stopping auto sync",
                snapshot.level, THERMAL_LEVEL_STOP);
            DispatchThermalStop();
        }
    } else if (snapshot.level <= THERMAL_LEVEL_RESUME) {
        if (thermalStopped_.exchange(false)) {
            ZLOGI("thermal level %{public}d <= %{public}d, resuming auto sync",
                snapshot.level, THERMAL_LEVEL_RESUME);
            DispatchThermalResume();
        }
    }
}

void SyncManager::DispatchTask(std::function<void()> task)
{
    if (executor_ != nullptr) {
        executor_->Execute(std::move(task));
    } else {
        task();
    }
}

void SyncManager::DispatchThermalStop()
{
    auto weakPtr = weak_from_this();
    DispatchTask([weakPtr]() {
        auto self = weakPtr.lock();
        if (self == nullptr) {
            return;
        }
        std::vector<int32_t> users;
        AccountDelegate::GetInstance()->QueryUsers(users);
        for (auto user : users) {
            self->StopCloudSync(user);
        }
        self->SaveThermalState();
    });
}

void SyncManager::DispatchThermalResume()
{
    auto weakPtr = weak_from_this();
    DispatchTask([weakPtr]() {
        auto self = weakPtr.lock();
        if (self == nullptr) {
            return;
        }
        self->ResumeThermalStoppedSync();
    });
}

void SyncManager::ResumeThermalStoppedSync()
{
    thermalStoppedSyncInfos_.ForEachCopies([this](auto &user, auto &apps) {
        for (const auto &[bundleName, stores] : apps) {
            for (const auto &storeId : stores) {
                ZLOGI("thermal resume sync, user:%{public}d, bundleName:%{public}s, storeId:%{public}s",
                    user, bundleName.c_str(), Anonymous::Change(storeId).c_str());
                DoCloudSync(SyncInfo(user, bundleName, storeId, {}, MODE_THERMAL));
            }
        }
        return false;
    });
    thermalStoppedSyncInfos_.Clear();
    SaveThermalState();
}

std::string SyncManager::GetThermalStateKey()
{
    return THERMAL_STATE_KEY;
}

void SyncManager::SaveThermalState()
{
    ThermalState state;
    state.thermalStopped = thermalStopped_.load();
    state.thermalLevel = thermalLevel_->load();
    thermalStoppedSyncInfos_.ForEachCopies([&state](auto &user, auto &apps) {
        for (const auto &[bundleName, stores] : apps) {
            for (const auto &storeId : stores) {
                state.stoppedApps.emplace_back(user, bundleName, storeId);
            }
        }
        return false;
    });
    if (!MetaDataManager::GetInstance().SaveMeta(GetThermalStateKey(), state, true)) {
        ZLOGE("SaveThermalState failed, stopped:%{public}d, level:%{public}d", thermalStopped_.load(),
            thermalLevel_->load());
        return;
    }
    ZLOGI("SaveThermalState stopped:%{public}d, level:%{public}d", thermalStopped_.load(), thermalLevel_->load());
}

void SyncManager::LoadThermalState()
{
    ThermalState state;
    if (!MetaDataManager::GetInstance().LoadMeta(GetThermalStateKey(), state, true)) {
        ZLOGD("LoadThermalState: no saved state");
        return;
    }
    thermalStopped_.store(state.thermalStopped);
    thermalLevel_->store(state.thermalLevel);
    for (const auto &item : state.stoppedApps) {
        thermalStoppedSyncInfos_.Compute(item.user, [&item](auto &, auto &target) {
            target[item.bundleName].insert(item.storeId);
            return true;
        });
    }
    ZLOGI("LoadThermalState stopped:%{public}d, level:%{public}d", state.thermalStopped, state.thermalLevel);
}

void SyncManager::StartThermalPolling()
{
    if (executor_ == nullptr) {
        return;
    }
    thermalPollTaskId_ = executor_->Schedule(
        [thermalLevel = thermalLevel_, alive = alive_, handler = thermalHandler_, mutex = thermalMutex_]() {
            auto *monitor = ThermalStateMonitor::GetInstance();
            if (monitor == nullptr) {
                return;
            }
            auto snapshot = monitor->GetSnapshot();
            int32_t currentLevel = thermalLevel->load();
            if (snapshot.level == currentLevel) {
                return;
            }
            ZLOGW("thermal poll detected level drift: stored=%{public}d, actual=%{public}d",
                currentLevel, snapshot.level);
            std::function<void(int32_t)> localHandler;
            {
                std::lock_guard<std::mutex> lock(*mutex);
                if (!alive->load()) {
                    return;
                }
                localHandler = *handler;
            }
            if (localHandler) {
                localHandler(snapshot.level);
            }
        }, THERMAL_POLL_INTERVAL);
}

void SyncManager::StopThermalPolling()
{
    if (executor_ != nullptr && thermalPollTaskId_ != ExecutorPool::INVALID_TASK_ID) {
        executor_->Remove(thermalPollTaskId_);
        thermalPollTaskId_ = ExecutorPool::INVALID_TASK_ID;
    }
}
} // namespace OHOS::CloudData