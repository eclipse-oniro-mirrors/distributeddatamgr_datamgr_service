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

#include "audit_loader.h"

#include <gtest/gtest.h>

#include "temp_udata_loader.h"

using namespace testing::ext;

namespace OHOS::UDMF {
namespace {
constexpr uint32_t SOURCE_ID = 17;
constexpr uint32_t TARGET_ID = 19;
constexpr int32_t USER_ID = 100;

struct AuditHelperMock : IAuditHelper {
    AuditEvent last;
    int reports = 0;

    void ReportDragAuditEvent(const AuditEvent &event) override
    {
        last = event;
        ++reports;
    }
};

struct LibraryMock {
    bool openFails = false;
    bool symbolMissing = false;
    int opens = 0;
    int closes = 0;
    int creations = 0;
    std::shared_ptr<AuditHelperMock> helper;
};
LibraryMock g_library;

std::shared_ptr<IAuditHelper> CreateHelper()
{
    ++g_library.creations;
    return g_library.helper;
}
} // namespace

extern "C" void *FakeDlopen(const char *name, int)
{
    ++g_library.opens;
    return !g_library.openFails && std::string(name) == "libudmf_audit.z.so" ? &g_library : nullptr;
}

extern "C" void *FakeDlsym(void *handle, const char *symbol)
{
    if (handle != &g_library || g_library.symbolMissing || std::string(symbol) != "CreateAuditHelper") {
        return nullptr;
    }
    return reinterpret_cast<void *>(&CreateHelper);
}

extern "C" int FakeDlclose(void *handle)
{
    if (handle == &g_library) {
        ++g_library.closes;
    }
    return 0;
}

extern "C" char *FakeDlerror()
{
    static char error[] = "mock loader error";
    return g_library.openFails || g_library.symbolMissing ? error : nullptr;
}

namespace {
class AuditLoaderTest : public testing::Test {
public:
    void SetUp() override
    {
        g_library.helper = std::make_shared<AuditHelperMock>();
    }

    void TearDown() override
    {
        loader.auditHelper_.reset();
        g_library = {};
        TempUDataLoader::temporary = false;
        TempUDataLoader::decodedUser = -1;
        TempUDataLoader::restored.reset();
    }

    AuditLoader &loader = AuditLoader::GetInstance();
    std::shared_ptr<ExecutorPool> pool = std::make_shared<ExecutorPool>();
    UnifiedData data;
};

/**
 * @tc.name: ReportDragAuditEvent_OpenFailure_RetriesNextCall
 * @tc.desc: A failed open must not schedule work or poison later attempts.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(AuditLoaderTest, ReportDragAuditEvent_OpenFailure_RetriesNextCall, TestSize.Level1)
{
    g_library.openFails = true;
    loader.ReportDragAuditEvent(data, USER_ID, TARGET_ID, pool);
    EXPECT_EQ(pool->attempts, 0);
    EXPECT_EQ(g_library.closes, 0);
    g_library.openFails = false;
    loader.ReportDragAuditEvent(data, USER_ID, TARGET_ID, pool);
    EXPECT_EQ(g_library.opens, 2);
    EXPECT_EQ(pool->attempts, 1);
}

/**
 * @tc.name: ReportDragAuditEvent_MissingSymbol_ClosesHandle
 * @tc.desc: Close the opened library if the factory cannot be resolved.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(AuditLoaderTest, ReportDragAuditEvent_MissingSymbol_ClosesHandle, TestSize.Level1)
{
    g_library.symbolMissing = true;
    loader.ReportDragAuditEvent(data, USER_ID, TARGET_ID, pool);
    EXPECT_EQ(g_library.closes, 1);
    EXPECT_EQ(g_library.creations, 0);
    EXPECT_EQ(pool->attempts, 0);
}

/**
 * @tc.name: ReportDragAuditEvent_NullFactoryResult_SkipsTask
 * @tc.desc: Skip submission when the factory returns no helper.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(AuditLoaderTest, ReportDragAuditEvent_NullFactoryResult_SkipsTask, TestSize.Level1)
{
    g_library.helper.reset();
    loader.ReportDragAuditEvent(data, USER_ID, TARGET_ID, pool);
    EXPECT_EQ(g_library.creations, 1);
    EXPECT_EQ(pool->attempts, 0);
}

/**
 * @tc.name: ReportDragAuditEvent_ExecutorUnavailable_DoesNotReport
 * @tc.desc: Reuse the helper after a missing executor and handle task rejection.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(AuditLoaderTest, ReportDragAuditEvent_ExecutorUnavailable_DoesNotReport, TestSize.Level1)
{
    loader.ReportDragAuditEvent(data, USER_ID, TARGET_ID, nullptr);
    ASSERT_EQ(g_library.creations, 1);
    pool->reject = true;
    loader.ReportDragAuditEvent(data, USER_ID, TARGET_ID, pool);
    EXPECT_EQ(g_library.opens, 1);
    EXPECT_EQ(g_library.creations, 1);
    EXPECT_EQ(pool->attempts, 1);
    EXPECT_FALSE(pool->pending);
    EXPECT_EQ(g_library.helper->reports, 0);
}

/**
 * @tc.name: ReportDragAuditEvent_DeferredTask_PreservesRecords
 * @tc.desc: Read captured records after the caller changes its data.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(AuditLoaderTest, ReportDragAuditEvent_DeferredTask_PreservesRecords, TestSize.Level1)
{
    Runtime runtime{};
    runtime.tokenId = SOURCE_ID;
    data.SetRuntime(runtime);
    auto record = std::make_shared<UnifiedRecord>(UDType::PLAIN_TEXT, std::string("drag"));
    data.SetRecords({ record, nullptr });
    loader.ReportDragAuditEvent(data, USER_ID, TARGET_ID, pool);
    data.SetRecords({});
    EXPECT_EQ(g_library.helper->reports, 0);
    ASSERT_TRUE(pool->pending);
    pool->pending();
    ASSERT_EQ(g_library.helper->reports, 1);
    const auto &event = g_library.helper->last;
    EXPECT_EQ(event.sourceTokenId, SOURCE_ID);
    EXPECT_EQ(event.targetTokenId, TARGET_ID);
    EXPECT_EQ(event.userId, USER_ID);
    ASSERT_EQ(event.recordCount, 2U);
    ASSERT_TRUE(event.readEntries);
    auto entries = event.readEntries(0);
    ASSERT_NE(entries, nullptr);
    EXPECT_EQ(entries->count(record->GetUtdId()), 1U);
    EXPECT_EQ(event.readEntries(1), nullptr);
    EXPECT_EQ(event.readEntries(2), nullptr);
    EXPECT_EQ(TempUDataLoader::decodedUser, -1);
}

/**
 * @tc.name: ReportDragAuditEvent_TempDecodeFailed_SkipsReport
 * @tc.desc: Do not forward temporary data on a decode failure.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(AuditLoaderTest, ReportDragAuditEvent_TempDecodeFailed_SkipsReport, TestSize.Level1)
{
    TempUDataLoader::temporary = true;
    loader.ReportDragAuditEvent(data, USER_ID, TARGET_ID, pool);
    ASSERT_TRUE(pool->pending);
    pool->pending();
    EXPECT_EQ(TempUDataLoader::decodedUser, USER_ID);
    EXPECT_EQ(g_library.helper->reports, 0);
}

/**
 * @tc.name: ReportDragAuditEvent_TempDecoded_UsesRestoredRecord
 * @tc.desc: Use decoded data and a zero source token without runtime metadata.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(AuditLoaderTest, ReportDragAuditEvent_TempDecoded_UsesRestoredRecord, TestSize.Level1)
{
    TempUDataLoader::temporary = true;
    TempUDataLoader::restored = std::make_shared<UnifiedRecord>(UDType::PLAIN_TEXT, std::string("restored"));
    loader.ReportDragAuditEvent(data, USER_ID, TARGET_ID, pool);
    ASSERT_TRUE(pool->pending);
    pool->pending();
    EXPECT_EQ(TempUDataLoader::decodedUser, USER_ID);
    ASSERT_EQ(g_library.helper->reports, 1);
    const auto &event = g_library.helper->last;
    EXPECT_EQ(event.sourceTokenId, 0U);
    ASSERT_EQ(event.recordCount, 1U);
    ASSERT_TRUE(event.readEntries);
    auto entries = event.readEntries(0);
    ASSERT_NE(entries, nullptr);
    EXPECT_EQ(entries->count(TempUDataLoader::restored->GetUtdId()), 1U);
}
} // namespace
} // namespace OHOS::UDMF
