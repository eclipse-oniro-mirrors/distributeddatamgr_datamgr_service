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

#ifndef OHOS_DISTRIBUTED_DATA_SERVICES_CLOUD_SYNC_MANAGER_H
#define OHOS_DISTRIBUTED_DATA_SERVICES_CLOUD_SYNC_MANAGER_H

#include <atomic>
#include <functional>
#include <memory>
#include <mutex>

#include "cloud/cloud_conflict_handler.h"
#include "cloud/cloud_event.h"
#include "cloud/cloud_info.h"
#include "cloud/cloud_last_sync_info.h"
#include "cloud/thermal_state.h"
#include "cloud/sync_event.h"
#include "cloud/sync_strategy.h"
#include "cloud_types.h"
#include "concurrent_map.h"
#include "dfx/cloud_sync_stat_adapter.h"
#include "dfx/radar_reporter.h"
#include "eventcenter/event.h"
#include "executor_pool.h"
#include "metadata/store_meta_data_local.h"
#include "store/auto_cache.h"
#include "store/general_store.h"
#include "store/general_value.h"
#include "thermal_state/thermal_state_monitor.h"
#include "cloud/cloud_sync_utils.h"
#include "utils/ref_count.h"

#include <chrono>

namespace OHOS::CloudData {
class SyncManager : public std::enable_shared_from_this<SyncManager> {
public:
    using CloudLastSyncInfo = DistributedData::CloudLastSyncInfo;
    using GenAsync = DistributedData::GenAsync;
    using GenStore = DistributedData::GeneralStore;
    using GenQuery = DistributedData::GenQuery;
    using RefCount = DistributedData::RefCount;
    using CloudSyncInfos = std::vector<std::tuple<QueryKey, uint64_t>>;
    using AutoCache = DistributedData::AutoCache;
    using StoreMetaData = DistributedData::StoreMetaData;
    using SchemaMeta = DistributedData::SchemaMeta;
    using TraceIds = std::map<std::string, std::string>;
    using SyncStage = DistributedData::SyncStage;
    using ReportParam = DistributedData::ReportParam;
    using Database = DistributedData::Database;
    class SyncInfo final {
    public:
        using Store = std::string;
        using Stores = std::vector<Store>;
        using Tables = std::vector<std::string>;
        struct Param {
            int32_t user;
            std::string bundleName;
            Store store;
            Tables tables;
            int32_t triggerMode = 0;
            std::string prepareTraceId;
        };
        using MultiStoreTables = std::map<Store, Tables>;
        explicit SyncInfo(int32_t user, const std::string &bundleName = "", const Store &store = "",
            const Tables &tables = {}, int32_t triggerMode = 0);
        SyncInfo(int32_t user, const std::string &bundleName, const Stores &stores);
        SyncInfo(int32_t user, const std::string &bundleName, const MultiStoreTables &tables);
        explicit SyncInfo(const Param &param);
        void SetMode(int32_t mode);
        void SetWait(int32_t wait);
        void SetAsyncDetail(GenAsync asyncDetail);
        void SetQuery(std::shared_ptr<GenQuery> query);
        void SetError(int32_t code, const std::string &message) const;
        void SetCompensation(bool isCompensation);
        void SetTriggerMode(int32_t triggerMode);
        void SetPrepareTraceId(const std::string &prepareTraceId);
        void SetDownloadOnly(bool isDownloadOnly);
        void SetEnablePredicate(bool isEnablePredicate);
        void SetFullSync(bool isFullSync);

        std::shared_ptr<GenQuery> GenerateQuery(const Tables &tables);
        bool Contains(const std::string &storeName) const;
        std::vector<std::string> GetTables(const Database &database);
        bool IsAutoSync() const
        {
            return GenStore::GetHighMode(mode_) == GenStore::AUTO_SYNC_MODE;
        }
        static constexpr const char *DEFAULT_ID = "default";

    private:
        friend SyncManager;
        uint64_t syncId_ = 0;
        int32_t mode_ = GenStore::MixMode(GenStore::CLOUD_TIME_FIRST, GenStore::AUTO_SYNC_MODE);
        int32_t user_ = 0;
        int32_t wait_ = 0;
        std::string id_ = DEFAULT_ID;
        std::string bundleName_;
        std::map<std::string, Tables> tables_;
        GenAsync async_;
        std::shared_ptr<GenQuery> query_;
        bool isCompensation_ = false;
        int32_t triggerMode_ = 0;
        std::string prepareTraceId_;
        bool isDownloadOnly_ = false;
        bool isEnablePredicate_ = false;
        bool isFullSync_ = false;
    };
    SyncManager();
    ~SyncManager();
    static void Report(const ReportParam &reportParam);
    static std::pair<int32_t, AutoCache::Store> GetStore(const StoreMetaData &meta, int32_t user, bool mustBind = true);
    int32_t Bind(std::shared_ptr<ExecutorPool> executor);
    int32_t DoCloudSync(SyncInfo syncInfo);
    int32_t StopCloudSync(int32_t user = 0);
    std::pair<int32_t, std::map<std::string, CloudLastSyncInfo>> QueryLastSyncInfo(
        const std::vector<QueryKey> &queryKeys);
    std::pair<int32_t, std::map<std::string, CloudLastSyncInfo>> QueryLastSyncInfo(
        int32_t user, const std::string &id, const BundleInfo &bundleInfo);
    void OnScreenUnlocked(int32_t user);
    void CleanCompensateSync(int32_t userId);
    static std::string GetPath(const StoreMetaData &meta);
    void OnNetworkDisconnected();
    void OnNetworkConnected(const std::vector<int32_t> &users);
    void ClearLastSyncInfo(int32_t user, const std::string &accountId, const std::string &bundleName = "");
    void OnThermalLevelChanged(const DistributedData::ThermalStateMonitor::Snapshot &snapshot);
    void DispatchThermalStop();
    void DispatchThermalResume();

private:
    void DispatchTask(std::function<void()> task);
    class NetworkRecoveryManager {
    public:
        explicit NetworkRecoveryManager(SyncManager &syncManager) : syncManager_(syncManager)
        {
        }
        void OnNetworkDisconnected();
        void OnNetworkConnected(const std::vector<int32_t> &users);
        void RecordSyncApps(const int32_t user, const std::string &bundleName);

    private:
        std::vector<std::string> GetAppList(const int32_t user);
        struct NetWorkEvent {
            std::chrono::system_clock::time_point disconnectTime;
            std::map<int32_t, std::vector<std::string>> syncApps;
        };
        std::mutex eventMutex_;
        std::unique_ptr<NetWorkEvent> currentEvent_;
        SyncManager &syncManager_;
    };
    using Event = DistributedData::Event;
    using Task = ExecutorPool::Task;
    using TaskId = ExecutorPool::TaskId;
    using Duration = ExecutorPool::Duration;
    using CloudErrorAction = DistributedData::CloudErrorAction;
    using ThermalStateMonitor = DistributedData::ThermalStateMonitor;
    using Retryer =
        std::function<bool(Duration interval, int32_t status, int32_t dbCode, const std::string &prepareTraceId,
            CloudErrorAction cloudAction)>;
    using CloudInfo = DistributedData::CloudInfo;
    using StoreInfo = DistributedData::StoreInfo;
    using SyncStrategy = DistributedData::SyncStrategy;
    using SyncId = uint64_t;
    using GeneralError = DistributedData::GeneralError;
    using GenProgress = DistributedData::GenProgress;
    using GenDetails = DistributedData::GenDetails;
    using CloudConflictHandler = DistributedData::CloudConflictHandler;

    static constexpr ExecutorPool::Duration RETRY_INTERVAL = std::chrono::seconds(10);  // second
    static constexpr ExecutorPool::Duration LOCKED_INTERVAL = std::chrono::seconds(30); // second
    static constexpr ExecutorPool::Duration BUSY_INTERVAL = std::chrono::seconds(180);  // second
    static constexpr int32_t RETRY_TIMES = 6;                                           // normal retry
    static constexpr int32_t CLIENT_RETRY_TIMES = 3;                                    // normal retry
    static constexpr uint64_t USER_MARK = 0xFFFFFFFF00000000;                           // high 32 bit
    static constexpr int32_t MV_BIT = 32;
    static constexpr int32_t EXPIRATION_TIME = 6 * 60 * 60 * 1000;                      // 6 hours
    static constexpr int32_t INVALID_SYNC_CODE = -1;                                    // sentinel: no valid result
    static constexpr int32_t THERMAL_LEVEL_STOP = 5;
    static constexpr int32_t THERMAL_LEVEL_RESUME = 3;
    static constexpr ExecutorPool::Duration THERMAL_POLL_INTERVAL = std::chrono::seconds(30); // thermal poll interval

    static uint64_t GenerateId(int32_t user);
    static ExecutorPool::Duration GetInterval(int32_t code);
    static std::map<uint32_t, GenStore::BindInfo> GetBindInfos(
        const StoreMetaData &meta, const std::vector<int32_t> &users, const DistributedData::Database &schemaDatabase);
    static std::string GetAccountId(int32_t user);
    static std::vector<std::tuple<QueryKey, uint64_t>> GetCloudSyncInfo(const SyncInfo &info, CloudInfo &cloud);
    bool PrepareForCloudSync(SyncInfo &info, CloudInfo &cloud, CloudSyncInfos &cloudSyncInfos, TraceIds &traceIds);
    void HandleSyncValidationFailed(const SyncInfo &info, const CloudSyncInfos &cloudSyncInfos,
        const TraceIds &traceIds, int32_t code);
    static std::vector<SchemaMeta> GetSchemaMeta(const CloudInfo &cloud, const SyncInfo &info);
    static bool NeedGetCloudInfo(CloudInfo &cloud);
    static GeneralError IsValid(SyncInfo &info, CloudInfo &cloud);
    static std::function<void(const Event &)> GetLockChangeHandler();
    static TraceIds GetPrepareTraceId(const SyncInfo &info, const CloudInfo &cloud);
    static void Report(
        const std::string &faultType, const std::string &bundleName, int32_t errCode, const std::string &appendix);
    static std::pair<int32_t, CloudLastSyncInfo> GetLastResults(std::map<SyncId, CloudLastSyncInfo> &infos);
    static std::pair<int32_t, CloudLastSyncInfo> GetLastSyncInfoFromMeta(const QueryKey &queryKey);
    static void SaveLastSyncInfo(const QueryKey &queryKey, CloudLastSyncInfo &&info);
    static void ClearLastSyncInfoMeta(int32_t user, const std::string &bundleName = "");
    static void BatchReport(int32_t userId, const TraceIds &traceIds, SyncStage syncStage, int32_t errCode,
        const std::string &message = "");
    static void ReportSyncEvent(const DistributedData::SyncEvent &evt, DistributedDataDfx::BizState bizState,
        int32_t code);
    bool HandleRetryFinished(const SyncInfo &info, int32_t user, int32_t code, int32_t dbCode,
        const std::string &prepareTraceId);
    Task GetSyncTask(int32_t times, bool retry, RefCount ref, SyncInfo &&syncInfo);
    void UpdateSchema(const SyncInfo &syncInfo);
    std::function<void(const Event &)> GetSyncHandler(Retryer retryer);
    std::function<void(const Event &)> GetClientChangeHandler();
    std::function<void(const Event &)> GetClearLastSyncInfoHandler();
    Retryer GetRetryer(int32_t times, const SyncInfo &syncInfo, int32_t user);
    RefCount GenSyncRef(uint64_t syncId);
    int32_t Compare(uint64_t syncId, int32_t user);
    void UpdateStartSyncInfo(const CloudSyncInfos &cloudSyncInfos);
    void UpdateFinishSyncInfo(const QueryKey &queryKey, uint64_t syncId, int32_t code,
        const std::string &message = "");
    struct SyncCallbackContext {
        StoreInfo storeInfo;
        int32_t triggerMode = 0;
        std::string prepareTraceId;
        int32_t user = 0;
        std::chrono::steady_clock::time_point startTime;
    };
    std::function<void(const DistributedData::GenDetails &result)> GetCallback(const GenAsync &async,
        const SyncCallbackContext &ctx);
    std::function<void(int32_t, const std::string &)> GetExCallback(const GenAsync &async, GenDetails details,
        StoreInfo storeInfo, std::string prepareTraceId, int32_t triggerMode);
    std::function<void()> GetPostEventTask(const std::vector<SchemaMeta> &schemas, CloudInfo &cloud, SyncInfo &info,
        bool retry, const TraceIds &traceIds);
    struct SyncSchemaContext {
        bool retry;
        const TraceIds &traceIds;
        uint64_t syncId;
        bool &isPostEvent;
    };
    void ProcessSchemaForSync(const SchemaMeta &schema, CloudInfo &cloud, SyncInfo &info,
        SyncSchemaContext &ctx);
    void DoExceptionalCallback(const GenAsync &async, GenDetails &details, const StoreInfo &storeInfo,
        const ReportParam &param);
    bool InitDefaultUser(int32_t &user, const std::string &bundleName);
    std::function<void(const DistributedData::GenDetails &result)> RetryCallback(Retryer retryer,
        const SyncCallbackContext &ctx);
    void BatchUpdateFinishState(const CloudSyncInfos &cloudSyncInfos, int32_t code);
    bool NeedSaveSyncInfo(const QueryKey &queryKey);
    void StartCloudSync(const DistributedData::SyncEvent &evt, const StoreMetaData &meta,
        const AutoCache::Store &store, Retryer retryer, DistributedData::GenDetails &details);
    std::pair<bool, StoreMetaData> GetMetaData(const StoreInfo &storeInfo);
    void AddCompensateSync(const StoreMetaData &meta);
    static DistributedData::GenDetails ConvertGenDetailsCode(const GenDetails &details);
    int32_t SetCloudConflictHandler(const AutoCache::Store &store);
    static std::vector<CloudInfo> GetCloudInfos(int32_t user);
    using UserBindInfo =
        std::map<uint32_t, std::tuple<SchemaMeta, DistributedData::GeneralStore::BindInfo,
        DistributedData::GeneralStore::CloudConfig, std::string>>;
    static int32_t FillUserBindInfos(const AutoCache::Store &store, const StoreMetaData &meta,
        bool mustBind, CloudInfo &info, UserBindInfo &infos);
    static void RefreshE2eeEnable(const std::string &schemaKey, SchemaMeta &schemaMeta);

    static std::vector<std::string> GetStoresIntersection(const SyncInfo::Stores &schemaStores,
        const std::map<std::string, SyncInfo::Tables> &requestedTables);
    static void BindInfos(const AutoCache::Store &store, const UserBindInfo &userBindInfo,
        const std::string &storeId);

    struct ErrorContext {
        const CloudInfo &cloud;
        std::string bundleName;
        std::string dbName;
        uint64_t syncId;
        int32_t errorCode;
        std::string reason;
        std::string traceId;
        int32_t triggerMode = 0;
    };
    void HandleSyncError(const ErrorContext &context);

    void SubscribeThermalMonitor();
    void UnsubscribeThermalMonitor();
    void ResumeThermalStoppedSync();
    void SaveThermalState();
    void LoadThermalState();
    void StartThermalPolling();
    void StopThermalPolling();
    static std::string GetThermalStateKey();
    static std::atomic<uint32_t> genId_;
    std::shared_ptr<ExecutorPool> executor_;
    ConcurrentMap<uint64_t, TaskId> actives_;
    ConcurrentMap<uint64_t, uint64_t> activeInfos_;
    std::shared_ptr<SyncStrategy> syncStrategy_;
    ConcurrentMap<QueryKey, std::map<SyncId, CloudLastSyncInfo>> lastSyncInfos_;
    std::shared_ptr<std::atomic<bool>> alive_ = std::make_shared<std::atomic<bool>>(true);
    std::set<std::string> kvApps_;
    ConcurrentMap<int32_t, std::map<std::string, std::set<std::string>>> compensateSyncInfos_;
    NetworkRecoveryManager networkRecoveryManager_{ *this };
    inline static std::shared_ptr<std::atomic<int32_t>> thermalLevel_ = std::make_shared<std::atomic<int32_t>>(0);
    std::atomic<bool> thermalStopped_{ false };
    ConcurrentMap<int32_t, std::map<std::string, std::set<std::string>>> thermalStoppedSyncInfos_;
    TaskId thermalPollTaskId_ = ExecutorPool::INVALID_TASK_ID;
    std::shared_ptr<std::function<void(int32_t)>> thermalHandler_ = std::make_shared<std::function<void(int32_t)>>();
    std::shared_ptr<std::mutex> thermalMutex_ = std::make_shared<std::mutex>();
};
} // namespace OHOS::CloudData
#endif // OHOS_DISTRIBUTED_DATA_SERVICES_CLOUD_SYNC_MANAGER_H