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
#define LOG_TAG "AuditHelperTest"

#include <gtest/gtest.h>

#include <nlohmann/json.hpp>

#include "application_defined_record.h"
#include "audit_helper.h"
#include "common_event_manager.h"
#include "folder.h"
#include "log_print.h"
#include "plain_text.h"
#include "temp_udata_loader.h"
#include "text.h"
#include "unified_data.h"
#include "unified_meta.h"
#include "want.h"

using namespace testing::ext;
using namespace OHOS::UDMF;
using namespace OHOS;

namespace OHOS::Test {
constexpr uint32_t SOURCE_ID = 17;
constexpr uint32_t TARGET_ID = 19;
constexpr int32_t USER_ID = 100;
constexpr size_t AUDIT_LIMIT = 10 * 1024;
constexpr size_t DEPTH_LIMIT = 64;

using AuditEntries = std::map<std::string, ValueType>;

static std::shared_ptr<UnifiedRecord> MakeRecord(const AuditEntries &entries)
{
    auto record = std::make_shared<UnifiedRecord>();
    *record->GetInnerEntries() = entries;
    return record;
}

static std::string BuildPayload(const std::vector<std::shared_ptr<UnifiedRecord>> &records)
{
    return AuditHelper::BuildAuditData(records, SOURCE_ID, TARGET_ID, USER_ID);
}

static nlohmann::json BuildAuditRecord(const AuditEntries &entries)
{
    return nlohmann::json::parse(BuildPayload({ MakeRecord(entries) })).at("content").at("entries").at(0);
}

class UnreadRecord : public UnifiedRecord {
public:
    UnreadRecord() : UnifiedRecord(UDType::PLAIN_TEXT, std::string("unused"))
    {
    }

    void InitObject() override
    {
        read = true;
        UnifiedRecord::InitObject();
    }

    bool read = false;
};

class AuditHelperTest : public testing::Test {
public:
    void TearDown() override
    {
        publication = {};
        TempUDataLoader::temporary = false;
        TempUDataLoader::decodedUser = -1;
        TempUDataLoader::restored.reset();
    }

    std::shared_ptr<ExecutorPool> pool = std::make_shared<ExecutorPool>();
    EventFwk::CommonEventManager::Publication &publication = EventFwk::CommonEventManager::publication;
};

/**
* @tc.name: ConvertValueToJson001
* @tc.desc: Test ConvertValueToJson with int32_t value
* @tc.type: FUNC
* @tc.author: agent
*/
HWTEST_F(AuditHelperTest, ConvertValueToJson001, TestSize.Level1)
{
    ZLOGI("ConvertValueToJson001 begin.");

    int32_t testValue = 12345;
    ValueType value = testValue;

    auto json = BuildAuditRecord({ { "key", value } }).at("key");
    EXPECT_TRUE(json.is_number_integer());
    EXPECT_EQ(json.get<int32_t>(), testValue);

    ZLOGI("ConvertValueToJson001 end.");
}

/**
* @tc.name: ConvertValueToJson002
* @tc.desc: Test ConvertValueToJson with int64_t value
* @tc.type: FUNC
* @tc.author: agent
*/
HWTEST_F(AuditHelperTest, ConvertValueToJson002, TestSize.Level1)
{
    ZLOGI("ConvertValueToJson002 begin.");

    int64_t testValue = 1234567890123LL;
    ValueType value = testValue;

    auto json = BuildAuditRecord({ { "key", value } }).at("key");
    EXPECT_TRUE(json.is_number_integer());
    EXPECT_EQ(json.get<int64_t>(), testValue);

    ZLOGI("ConvertValueToJson002 end.");
}

/**
* @tc.name: ConvertValueToJson003
* @tc.desc: Test ConvertValueToJson with double value
* @tc.type: FUNC
* @tc.author: agent
*/
HWTEST_F(AuditHelperTest, ConvertValueToJson003, TestSize.Level1)
{
    ZLOGI("ConvertValueToJson003 begin.");

    double testValue = 3.14159;
    ValueType value = testValue;

    auto json = BuildAuditRecord({ { "key", value } }).at("key");
    EXPECT_TRUE(json.is_number_float());
    EXPECT_DOUBLE_EQ(json.get<double>(), testValue);

    ZLOGI("ConvertValueToJson003 end.");
}

/**
* @tc.name: ConvertValueToJson004
* @tc.desc: Test ConvertValueToJson with bool value
* @tc.type: FUNC
* @tc.author: agent


*/
HWTEST_F(AuditHelperTest, ConvertValueToJson004, TestSize.Level1)
{
    ZLOGI("ConvertValueToJson004 begin.");

    bool testValue = true;
    ValueType value = testValue;

    auto json = BuildAuditRecord({ { "key", value } }).at("key");
    EXPECT_TRUE(json.is_boolean());
    EXPECT_EQ(json.get<bool>(), testValue);

    ZLOGI("ConvertValueToJson004 end.");
}

/**
* @tc.name: ConvertValueToJson005
* @tc.desc: Test ConvertValueToJson with string value
* @tc.type: FUNC
* @tc.author: agent
*/
HWTEST_F(AuditHelperTest, ConvertValueToJson005, TestSize.Level1)
{
    ZLOGI("ConvertValueToJson005 begin.");

    std::string testValue = "test string value";
    ValueType value = testValue;

    auto json = BuildAuditRecord({ { "key", value } }).at("key");
    EXPECT_TRUE(json.is_string());
    EXPECT_EQ(json.get<std::string>(), testValue);

    ZLOGI("ConvertValueToJson005 end.");
}

/**
* @tc.name: ConvertValueToJson006
* @tc.desc: Test ConvertValueToJson with vector<uint8_t> value
* @tc.type: FUNC
* @tc.author: agent
*/
HWTEST_F(AuditHelperTest, ConvertValueToJson006, TestSize.Level1)
{
    ZLOGI("ConvertValueToJson006 begin.");

    std::vector<uint8_t> testValue = {0x01, 0x02, 0x03, 0x04, 0x05};
    ValueType value = testValue;

    auto json = BuildAuditRecord({ { "key", value } }).at("key");
    ASSERT_TRUE(json.at("bytes").is_array());
    auto bytes = json.at("bytes").get<std::vector<uint8_t>>();
    EXPECT_EQ(bytes.size(), testValue.size());
    for (size_t i = 0; i < testValue.size(); ++i) {
        EXPECT_EQ(bytes[i], testValue[i]);
    }

    ZLOGI("ConvertValueToJson006 end.");
}

/**
* @tc.name: ConvertValueToJson007
* @tc.desc: Test ConvertValueToJson with monostate (empty) value
* @tc.type: FUNC
* @tc.author: agent
*/
HWTEST_F(AuditHelperTest, ConvertValueToJson007, TestSize.Level1)
{
    ZLOGI("ConvertValueToJson007 begin.");

    std::monostate testValue;
    ValueType value = testValue;

    auto json = BuildAuditRecord({ { "key", value } }).at("key");
    EXPECT_TRUE(json.is_null());

    ZLOGI("ConvertValueToJson007 end.");
}

/**
* @tc.name: ConvertEntriesToJson001
* @tc.desc: Test ConvertEntriesToJson with multiple entries
* @tc.type: FUNC
* @tc.author: agent
*/
HWTEST_F(AuditHelperTest, ConvertEntriesToJson001, TestSize.Level1)
{
    ZLOGI("ConvertEntriesToJson001 begin.");

    std::map<std::string, ValueType> entries;
    entries.insert(std::make_pair("int_key", int32_t(123)));
    entries.insert(std::make_pair("string_key", std::string("test value")));
    entries.insert(std::make_pair("bool_key", true));
    entries.insert(std::make_pair("double_key", 3.14));

    auto json = BuildAuditRecord(entries);
    EXPECT_TRUE(json.is_object());
    EXPECT_EQ(json.size(), 4);
    EXPECT_TRUE(json.contains("int_key"));
    EXPECT_TRUE(json.contains("string_key"));
    EXPECT_TRUE(json.contains("bool_key"));
    EXPECT_TRUE(json.contains("double_key"));

    ZLOGI("ConvertEntriesToJson001 end.");
}

/**
* @tc.name: ConvertEntriesToJson002
* @tc.desc: Test ConvertEntriesToJson with empty entries
* @tc.type: FUNC
* @tc.author: agent
*/
HWTEST_F(AuditHelperTest, ConvertEntriesToJson002, TestSize.Level1)
{
    ZLOGI("ConvertEntriesToJson002 begin.");

    std::map<std::string, ValueType> entries;

    auto json = BuildAuditRecord(entries);
    EXPECT_TRUE(json.is_object());
    EXPECT_TRUE(json.empty());

    ZLOGI("ConvertEntriesToJson002 end.");
}

/**
* @tc.name: ConvertEntriesToJson003
* @tc.desc: Test ConvertEntriesToJson with various value types
* @tc.type: FUNC
* @tc.author: agent
*/
HWTEST_F(AuditHelperTest, ConvertEntriesToJson003, TestSize.Level1)
{
    ZLOGI("ConvertEntriesToJson003 begin.");

    std::map<std::string, ValueType> entries;
    entries.insert(std::make_pair("int32_val", int32_t(2147483647)));
    entries.insert(std::make_pair("int64_val", int64_t(9223372036854775807LL)));
    entries.insert(std::make_pair("double_val", 2.718281828459045));
    entries.insert(std::make_pair("bool_val", false));
    entries.insert(std::make_pair("string_val", "complex test string with special chars: !@#$%^&*()"));
    entries.insert(std::make_pair("bytes_val", std::string("bytes_value")));

    auto json = BuildAuditRecord(entries);
    EXPECT_TRUE(json.is_object());
    EXPECT_EQ(json.size(), 6);
    EXPECT_TRUE(json.contains("int32_val"));
    EXPECT_TRUE(json.contains("int64_val"));
    EXPECT_TRUE(json.contains("double_val"));
    EXPECT_TRUE(json.contains("bool_val"));
    EXPECT_TRUE(json.contains("string_val"));
    EXPECT_TRUE(json.contains("bytes_val"));

    ZLOGI("ConvertEntriesToJson003 end.");
}

/**
* @tc.name: ConvertRecordToJson001
* @tc.desc: Test ConvertRecordToJson with text record
* @tc.type: FUNC
* @tc.author: agent
*/
HWTEST_F(AuditHelperTest, ConvertRecordToJson001, TestSize.Level1)
{
    ZLOGI("ConvertRecordToJson001 begin.");

    auto text = std::make_shared<Text>();
    UDDetails details;
    details.insert(std::make_pair("key1", "value1"));
    details.insert(std::make_pair("key2", int32_t(456)));
    text->SetDetails(details);

    auto json = nlohmann::json::parse(BuildPayload({ text }))["content"]["entries"][0];
    EXPECT_TRUE(json.is_object());

    ZLOGI("ConvertRecordToJson001 end.");
}

/**
* @tc.name: ConvertRecordToJson002
* @tc.desc: Test ConvertRecordToJson with plain text record
* @tc.type: FUNC
* @tc.author: agent
*/
HWTEST_F(AuditHelperTest, ConvertRecordToJson002, TestSize.Level1)
{
    ZLOGI("ConvertRecordToJson002 begin.");

    auto plainText = std::make_shared<PlainText>();
    plainText->SetContent("test content");
    plainText->SetAbstract("test abstract");

    auto json = nlohmann::json::parse(BuildPayload({ plainText }))["content"]["entries"][0];
    EXPECT_TRUE(json.is_object());

    ZLOGI("ConvertRecordToJson002 end.");
}

/**
* @tc.name: ConvertRecordToJson003
* @tc.desc: Test ConvertRecordToJson with file record
* @tc.type: FUNC
* @tc.author: agent
*/
HWTEST_F(AuditHelperTest, ConvertRecordToJson003, TestSize.Level1)
{
    ZLOGI("ConvertRecordToJson003 begin.");

    auto file = std::make_shared<File>();
    file->SetUri("file:///data/test.txt");
    file->SetRemoteUri("file:///data/remote/test.txt");

    auto json = nlohmann::json::parse(BuildPayload({ file }))["content"]["entries"][0];
    EXPECT_TRUE(json.is_object());

    ZLOGI("ConvertRecordToJson003 end.");
}

/**
* @tc.name: ConvertRecordToJson004
* @tc.desc: Test ConvertRecordToJson with application defined record
* @tc.type: FUNC
* @tc.author: agent
*/
HWTEST_F(AuditHelperTest, ConvertRecordToJson004, TestSize.Level1)
{
    ZLOGI("ConvertRecordToJson004 begin.");

    auto appRecord = std::make_shared<ApplicationDefinedRecord>();
    appRecord->SetApplicationDefinedType("custom.app.record");
    std::vector<uint8_t> rawData = {0x01, 0x02, 0x03, 0x04};
    appRecord->SetRawData(rawData);

    auto json = nlohmann::json::parse(BuildPayload({ appRecord }))["content"]["entries"][0];
    EXPECT_TRUE(json.is_object());

    ZLOGI("ConvertRecordToJson004 end.");
}

/**
* @tc.name: ConvertWantToJson001
* @tc.desc: Test ConvertWantToJson with valid Want object
* @tc.type: FUNC
* @tc.author: agent
*/
HWTEST_F(AuditHelperTest, ConvertWantToJson001, TestSize.Level1)
{
    ZLOGI("ConvertWantToJson001 begin.");

    auto want = std::make_shared<OHOS::AAFwk::Want>();
    want->SetAction("test.action");
    want->SetElementName("test.bundle", "TestAbility");
    want->SetModuleName("entry");
    want->AddEntity("entity.test");
    want->SetParam("key", std::string("test.value"));
    want->SetType("test/type");
    want->SetUri("http://test.uri");

    auto json = BuildAuditRecord({ { "key", want } }).at("key");
    EXPECT_TRUE(json.is_object());
    EXPECT_TRUE(json.contains("action"));
    EXPECT_EQ(json.at("bundleName"), "test.bundle");
    EXPECT_EQ(json.at("abilityName"), "TestAbility");
    EXPECT_EQ(json.at("moduleName"), "entry");
    EXPECT_EQ(json.at("entities"), nlohmann::json::array({ "entity.test" }));
    EXPECT_EQ(json.at("parameters"), nlohmann::json::parse(want->ToString()).at("parameters"));
    EXPECT_EQ(json.at("element").at("uri"), want->GetElement().GetURI());
    EXPECT_FALSE(json.contains("bundle"));
    EXPECT_TRUE(json.contains("type"));
    EXPECT_TRUE(json.contains("uri"));

    ZLOGI("ConvertWantToJson001 end.");
}

/**
* @tc.name: ConvertWantToJson002
* @tc.desc: Test ConvertWantToJson with nullptr
* @tc.type: FUNC
* @tc.author: agent
*/
HWTEST_F(AuditHelperTest, ConvertWantToJson002, TestSize.Level1)
{
    ZLOGI("ConvertWantToJson002 begin.");

    std::shared_ptr<OHOS::AAFwk::Want> want = nullptr;

    auto json = BuildAuditRecord({ { "key", want } }).at("key");
    EXPECT_TRUE(json.is_null());

    ZLOGI("ConvertWantToJson002 end.");
}

/**
 * @tc.name: ConvertValueToJson_PixelMapPlaceholder
 * @tc.desc: Test ConvertValueToJson returns a placeholder without touching the pixelmap
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(AuditHelperTest, ConvertValueToJson_PixelMapPlaceholder, TestSize.Level1)
{
    ZLOGI("ConvertValueToJson_PixelMapPlaceholder begin.");

    std::shared_ptr<OHOS::Media::PixelMap> pixelMap = nullptr;
    ValueType value = pixelMap;

    auto json = BuildAuditRecord({ { "key", value } }).at("key");
    EXPECT_TRUE(json.is_string());
    EXPECT_EQ(json.get<std::string>(), std::string("[PixelMap]"));

    ZLOGI("ConvertValueToJson_PixelMapPlaceholder end.");
}

/**
* @tc.name: ConvertObjectToJson001
* @tc.desc: Test ConvertObjectToJson with valid Object
* @tc.type: FUNC
* @tc.author: agent
*/
HWTEST_F(AuditHelperTest, ConvertObjectToJson001, TestSize.Level1)
{
    ZLOGI("ConvertObjectToJson001 begin.");

    auto object = std::make_shared<Object>();
    object->value_["key1"] = std::string("value1");
    object->value_["key2"] = int32_t(123);
    object->value_["key3"] = true;

    AuditEntries entries;
    entries["object"] = object;
    auto json = nlohmann::json::parse(BuildPayload({ MakeRecord(entries) }))["content"]["entries"][0]["object"];
    EXPECT_TRUE(json.is_object());
    EXPECT_TRUE(json.contains("key1"));
    EXPECT_TRUE(json.contains("key2"));
    EXPECT_TRUE(json.contains("key3"));

    ZLOGI("ConvertObjectToJson001 end.");
}

/**
 * @tc.name: ReportDragAuditEvent_ValidRecords_PublishesOrderedEvent
 * @tc.desc: Verify the action, metadata and record order received by the publisher.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(AuditHelperTest, ReportDragAuditEvent_ValidRecords_PublishesOrderedEvent, TestSize.Level1)
{
    UnifiedData input;
    Runtime runtime{};
    runtime.tokenId = SOURCE_ID;
    input.SetRuntime(runtime);
    input.SetRecords({ MakeRecord({ { "text", std::string("drag") } }), nullptr });
    AuditHelper::ReportDragAuditEvent(input, USER_ID, TARGET_ID, pool);
    input.SetRecords({});
    EXPECT_EQ(publication.calls, 0);
    ASSERT_TRUE(pool->pending);
    pool->pending();
    EXPECT_EQ(TempUDataLoader::decodedUser, -1);
    ASSERT_EQ(publication.calls, 1);
    EXPECT_TRUE(publication.ordered);
    EXPECT_EQ(publication.action, "usual.event.DRAG_AUDIT");
    const auto data = nlohmann::json::parse(publication.payload);
    EXPECT_EQ(data.at("sourceTokenId"), SOURCE_ID);
    EXPECT_EQ(data.at("targetTokenId"), TARGET_ID);
    EXPECT_EQ(data.at("userId"), USER_ID);
    EXPECT_GT(data.at("happenTime").get<int64_t>(), 0);
    const auto &records = data.at("content").at("entries");
    ASSERT_EQ(records.size(), 2U);
    EXPECT_EQ(records.at(0).at("text"), "drag");
    EXPECT_EQ(records.at(1), nlohmann::json::object());
}

/**
 * @tc.name: ReportDragAuditEvent_NestedRecords_PreservesPublishedContent
 * @tc.desc: Verify record order, nested fields and value types in the published audit payload.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(AuditHelperTest, ReportDragAuditEvent_NestedRecords_PreservesPublishedContent, TestSize.Level1)
{
    constexpr size_t recordCount = 3;
    constexpr int32_t valueStep = 100;
    UnifiedData input;
    for (size_t index = 0; index < recordCount; ++index) {
        auto details = std::make_shared<Object>();
        details->value_["key1"] = "entry_value_" + std::to_string(index);
        details->value_["key2"] = static_cast<int32_t>(index * valueStep);
        auto record = std::make_shared<Object>();
        record->value_["type"] = static_cast<int32_t>(index + 1);
        record->value_["index"] = static_cast<int32_t>(index);
        record->value_["value"] = "value_" + std::to_string(index);
        record->value_["entries"] = details;
        input.AddRecord(MakeRecord({ { "record", record } }));
    }
    AuditHelper::ReportDragAuditEvent(input, USER_ID, TARGET_ID, pool);
    ASSERT_TRUE(pool->pending);
    pool->pending();
    ASSERT_EQ(publication.calls, 1);
    const auto data = nlohmann::json::parse(publication.payload);
    const auto &records = data.at("content").at("entries");
    ASSERT_EQ(records.size(), recordCount);
    for (size_t i = 0; i < records.size(); ++i) {
        SCOPED_TRACE(i);
        const auto &record = records.at(i).at("record");
        EXPECT_EQ(record.at("type"), i + 1);
        EXPECT_EQ(record.at("index"), i);
        EXPECT_EQ(record.at("value"), "value_" + std::to_string(i));
        const auto &details = record.at("entries");
        EXPECT_EQ(details.at("key1"), "entry_value_" + std::to_string(i));
        EXPECT_TRUE(details.at("key2").is_number_integer());
        EXPECT_EQ(details.at("key2"), i * valueStep);
    }
}

/**
 * @tc.name: ReportDragAuditEvent_PublishFailure_DoesNotRetry
 * @tc.desc: An event without records is published only once on failure.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(AuditHelperTest, ReportDragAuditEvent_PublishFailure_DoesNotRetry, TestSize.Level1)
{
    publication.result = -1;
    AuditHelper::ReportDragAuditEvent(UnifiedData(), USER_ID, TARGET_ID, pool);
    ASSERT_TRUE(pool->pending);
    pool->pending();
    ASSERT_EQ(publication.calls, 1);
    const auto data = nlohmann::json::parse(publication.payload);
    EXPECT_EQ(data.at("content").at("entries"), nlohmann::json::array());
}

/**
 * @tc.name: ReportDragAuditEvent_ExecutorUnavailable_SkipsPublication
 * @tc.desc: Skip publication when the executor is missing or rejects the task.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(AuditHelperTest, ReportDragAuditEvent_ExecutorUnavailable_SkipsPublication, TestSize.Level1)
{
    UnifiedData input;
    AuditHelper::ReportDragAuditEvent(input, USER_ID, TARGET_ID, nullptr);
    pool->reject = true;
    AuditHelper::ReportDragAuditEvent(input, USER_ID, TARGET_ID, pool);
    EXPECT_EQ(pool->attempts, 1);
    EXPECT_FALSE(pool->pending);
    EXPECT_EQ(publication.calls, 0);
}

/**
 * @tc.name: ReportDragAuditEvent_TempDecodeFailed_SkipsPublication
 * @tc.desc: Do not publish temporary data when restoration fails.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(AuditHelperTest, ReportDragAuditEvent_TempDecodeFailed_SkipsPublication, TestSize.Level1)
{
    TempUDataLoader::temporary = true;
    AuditHelper::ReportDragAuditEvent(UnifiedData(), USER_ID, TARGET_ID, pool);
    ASSERT_TRUE(pool->pending);
    pool->pending();
    EXPECT_EQ(TempUDataLoader::decodedUser, USER_ID);
    EXPECT_EQ(publication.calls, 0);
}

/**
 * @tc.name: ReportDragAuditEvent_TempDecoded_PublishesRestoredRecord
 * @tc.desc: Use decoded data and a zero source token without runtime metadata.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(AuditHelperTest, ReportDragAuditEvent_TempDecoded_PublishesRestoredRecord, TestSize.Level1)
{
    TempUDataLoader::temporary = true;
    TempUDataLoader::restored = MakeRecord({ { "text", std::string("restored") } });
    AuditHelper::ReportDragAuditEvent(UnifiedData(), USER_ID, TARGET_ID, pool);
    ASSERT_TRUE(pool->pending);
    pool->pending();
    EXPECT_EQ(TempUDataLoader::decodedUser, USER_ID);
    ASSERT_EQ(publication.calls, 1);
    auto event = nlohmann::json::parse(publication.payload);
    EXPECT_EQ(event.at("sourceTokenId"), 0U);
    EXPECT_EQ(event.at("content").at("entries").at(0).at("text"), "restored");
}

/**
 * @tc.name: ReportDragAuditEvent_InvalidGraph_SkipsPublication
 * @tc.desc: Reject a cyclic record before calling the event service.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(AuditHelperTest, ReportDragAuditEvent_InvalidGraph_SkipsPublication, TestSize.Level1)
{
    auto child = std::make_shared<Object>();
    UnifiedData input;
    input.AddRecord(MakeRecord({ { "object", child } }));
    AuditHelper::ReportDragAuditEvent(input, USER_ID, TARGET_ID, pool);
    ASSERT_TRUE(pool->pending);
    child->value_["self"] = child;
    pool->pending();
    child->value_.clear();
    EXPECT_EQ(publication.calls, 0);
}

/**
 * @tc.name: BuildAuditData_InvalidUtf8Expansion_KeepsPreviousRecord
 * @tc.desc: Stop when replacement characters expand a record beyond the remaining budget.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(AuditHelperTest, BuildAuditData_InvalidUtf8Expansion_KeepsPreviousRecord, TestSize.Level1)
{
    auto first = MakeRecord({ { "text", std::string("first") } });
    auto invalid = MakeRecord({ { "text", std::string(AUDIT_LIMIT / 2, '\xFF') } });
    auto tail = std::make_shared<UnreadRecord>();
    const auto data = nlohmann::json::parse(BuildPayload({ first, invalid, tail }));
    const auto &records = data.at("content").at("entries");
    EXPECT_FALSE(tail->read);
    ASSERT_EQ(records.size(), 1U);
    EXPECT_EQ(records.at(0).at("text"), "first");
}

/**
* @tc.name: MultiRecordLimitTest001
* @tc.desc: Test multiple records cumulative size limit
* @tc.type: FUNC
* @tc.author: agent
*/
HWTEST_F(AuditHelperTest, MultiRecordLimitTest001, TestSize.Level1)
{
    ZLOGI("MultiRecordLimitTest001 begin.");

    UnifiedData data;
    for (int i = 0; i < 20; i++) {
        auto text = std::make_shared<Text>();
        UDDetails details;
        details.insert(std::make_pair("data", std::string(5 * 1024, 'X')));
        text->SetDetails(details);
        data.AddRecord(text);
    }

    auto payload = BuildPayload(data.GetRecords());
    ASSERT_FALSE(payload.empty());
    EXPECT_LE(payload.size(), AUDIT_LIMIT);
    EXPECT_FALSE(nlohmann::json::parse(payload)["content"]["entries"].empty());

    ZLOGI("MultiRecordLimitTest001 end.");
}

/**
* @tc.name: BinaryLimitTest001
* @tc.desc: Test binary data size limit
* @tc.type: FUNC
* @tc.author: agent
*/
HWTEST_F(AuditHelperTest, BinaryLimitTest001, TestSize.Level1)
{
    ZLOGI("BinaryLimitTest001 begin.");

    std::vector<uint8_t> largeBytes(20 * 1024, 0xFF);
    ValueType value = largeBytes;

    auto json = BuildAuditRecord({ { "key", value } }).at("key");
    const auto &bytes = json.at("bytes");
    ASSERT_FALSE(bytes.empty());
    EXPECT_LT(bytes.size(), largeBytes.size());
    EXPECT_EQ(bytes.back(), 255);

    ZLOGI("BinaryLimitTest001 end.");
}

/**
* @tc.name: JsonTypePreservationTest001
* @tc.desc: Test content.entries always preserves object/array type
* @tc.type: FUNC
* @tc.author: agent
*/
HWTEST_F(AuditHelperTest, JsonTypePreservationTest001, TestSize.Level1)
{
    ZLOGI("JsonTypePreservationTest001 begin.");

    std::map<std::string, ValueType> entries;
    for (int i = 0; i < 30; i++) {
        entries["key_" + std::to_string(i)] = std::string(1 * 1024, 'Z');
    }

    auto json = BuildAuditRecord(entries);
    EXPECT_TRUE(json.is_object());
    EXPECT_FALSE(json.is_string());
    EXPECT_FALSE(json.is_array());

    ZLOGI("JsonTypePreservationTest001 end.");
}

/**
* @tc.name: ConvertRecordToJson_NullRecord_EmptyObject
* @tc.desc: Test ConvertRecordToJson with nullptr record returns empty object without crash
* @tc.type: FUNC
* @tc.author: agent
*/
HWTEST_F(AuditHelperTest, ConvertRecordToJson_NullRecord_EmptyObject, TestSize.Level1)
{
    ZLOGI("ConvertRecordToJson_NullRecord_EmptyObject begin.");

    auto json = nlohmann::json::parse(BuildPayload({ nullptr }))["content"]["entries"][0];
    EXPECT_TRUE(json.is_object());
    EXPECT_TRUE(json.empty());

    ZLOGI("ConvertRecordToJson_NullRecord_EmptyObject end.");
}

/**
 * @tc.name: BuildAuditData_SharedObjects_PreservesAuditSchema
 * @tc.desc: Keep both aliases and retain the audit-specific record format.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(AuditHelperTest, BuildAuditData_SharedObjects_PreservesAuditSchema, TestSize.Level1)
{
    auto child = std::make_shared<Object>();
    child->value_["text"] = std::string("hello");
    child->value_["nullObject"] = std::shared_ptr<Object>();
    child->value_["emptyObject"] = std::make_shared<Object>();
    AuditEntries entries;
    entries["one"] = child;
    entries["two"] = child;
    auto payload = BuildPayload({ MakeRecord(entries) });
    auto root = nlohmann::json::parse(payload);
    EXPECT_EQ(root["sourceTokenId"], SOURCE_ID);
    EXPECT_EQ(root["targetTokenId"], TARGET_ID);
    EXPECT_EQ(root["userId"], USER_ID);
    EXPECT_GT(root["happenTime"].get<int64_t>(), 0);
    const auto &record = root["content"]["entries"][0];
    EXPECT_FALSE(record.contains("utdId"));
    EXPECT_EQ(record.at("one").at("text"), "hello");
    EXPECT_TRUE(record.at("one").at("nullObject").is_null());
    EXPECT_EQ(record.at("one").at("emptyObject"), nlohmann::json::object());
    EXPECT_EQ(record.at("two"), record.at("one"));
}

/**
 * @tc.name: BuildAuditData_CycleInSecondRecord_DiscardsEntireEvent
 * @tc.desc: A cycle must suppress even a previously encoded valid record.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(AuditHelperTest, BuildAuditData_CycleInSecondRecord_DiscardsEntireEvent, TestSize.Level1)
{
    auto first = MakeRecord({ { "text", std::string("valid") } });
    auto child = std::make_shared<Object>();
    child->value_["self"] = child;
    auto records = std::vector{ first, MakeRecord({ { "object", child } }) };
    auto payload = BuildPayload(records);
    child->value_.erase("self");
    EXPECT_TRUE(payload.empty());
    EXPECT_FALSE(BuildPayload(records).empty());
}

/**
 * @tc.name: BuildAuditData_DepthLimit_RejectsValueBeyondLimit
 * @tc.desc: A path of 64 objects fits, but another value below it is invalid.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(AuditHelperTest, BuildAuditData_DepthLimit_RejectsValueBeyondLimit, TestSize.Level1)
{
    AuditEntries entries;
    auto node = std::make_shared<Object>();
    entries["root"] = node;
    for (size_t i = 1; i < DEPTH_LIMIT; ++i) {
        auto child = std::make_shared<Object>();
        node->value_["child"] = child;
        node = child;
    }
    EXPECT_FALSE(BuildPayload({ MakeRecord(entries) }).empty());
    node->value_["leaf"] = true;
    EXPECT_TRUE(BuildPayload({ MakeRecord(entries) }).empty());
}

/**
 * @tc.name: BuildAuditData_LargeRecords_StopsReadingAtBudget
 * @tc.desc: Stop requesting records once the cumulative size exceeds the audit limit.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(AuditHelperTest, BuildAuditData_LargeRecords_StopsReadingAtBudget, TestSize.Level1)
{
    AuditEntries entries;
    const std::string text(AUDIT_LIMIT / 2, 'x');
    entries["text"] = text;
    auto record = MakeRecord(entries);
    auto unused = std::make_shared<UnreadRecord>();
    auto payload = BuildPayload({ record, record, unused });
    EXPECT_FALSE(unused->read);
    EXPECT_EQ(payload.size(), AUDIT_LIMIT);
    auto records = nlohmann::json::parse(payload)["content"]["entries"];
    ASSERT_EQ(records.size(), 2u);
    EXPECT_EQ(records[0]["text"], text);
    auto tail = records[1]["text"].get<std::string>();
    EXPECT_FALSE(tail.empty());
    EXPECT_LT(tail.size(), text.size());
    EXPECT_EQ(tail, std::string(tail.size(), 'x'));
}

/**
 * @tc.name: BuildAuditData_OversizedKeyBeforePixelMap_KeepsNestedPlaceholder
 * @tc.desc: A skipped audit entry must not suppress later values or add SG-specific fields.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(AuditHelperTest, BuildAuditData_OversizedKeyBeforePixelMap_KeepsNestedPlaceholder, TestSize.Level1)
{
    auto child = std::make_shared<Object>();
    child->value_["pixels"] = std::shared_ptr<Media::PixelMap>();
    AuditEntries entries;
    entries[std::string(AUDIT_LIMIT, 'a')] = true;
    entries["image"] = child;
    auto root = nlohmann::json::parse(BuildPayload({ MakeRecord(entries) }));
    const auto &record = root.at("content").at("entries").at(0);
    ASSERT_EQ(record.size(), 1u);
    EXPECT_EQ(record.at("image").at("pixels"), "[PixelMap]");
}

/**
 * @tc.name: BuildAuditData_NestedEscapedText_UsesWholeEventBudget
 * @tc.desc: Preserve escapes and cut only at complete UTF-8 character boundaries.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(AuditHelperTest, BuildAuditData_NestedEscapedText_UsesWholeEventBudget, TestSize.Level1)
{
    auto child = std::make_shared<Object>();
    AuditEntries entries;
    entries["nested"] = child;
    std::string prefix = "\"\\\n";
    prefix.push_back('\0');
    child->value_["text"] = prefix;
    size_t overhead = BuildPayload({ MakeRecord(entries) }).size();
    ASSERT_LT(overhead, AUDIT_LIMIT - 1);
    prefix.append(AUDIT_LIMIT - 1 - overhead, 'x');
    for (const auto &suffix : { "", "y", "yz", "中" }) {
        child->value_["text"] = prefix + suffix;
        auto payload = BuildPayload({ MakeRecord(entries) });
        bool fitsByte = suffix[0] == 'y';
        EXPECT_EQ(payload.size(), fitsByte ? AUDIT_LIMIT : AUDIT_LIMIT - 1);
        auto root = nlohmann::json::parse(payload);
        EXPECT_EQ(root["content"]["entries"][0]["nested"]["text"], fitsByte ? prefix + "y" : prefix);
    }
}

/**
 * @tc.name: BuildAuditData_MixedBinaryWidths_KeepsLongestPrefix
 * @tc.desc: Include the binary wrapper, decimal digits and commas in the same event budget.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(AuditHelperTest, BuildAuditData_MixedBinaryWidths_KeepsLongestPrefix, TestSize.Level1)
{
    AuditEntries entries;
    std::vector<uint8_t> bytes{ 9, 10, 99, 100, 255 };
    entries["bytes"] = bytes;
    entries["a"] = std::string();
    auto overhead = BuildPayload({ MakeRecord(entries) }).size();
    ASSERT_LT(overhead, AUDIT_LIMIT);
    entries["a"] = std::string(AUDIT_LIMIT - overhead, 'x');
    std::get<std::vector<uint8_t>>(entries["bytes"]).push_back(0);
    auto payload = BuildPayload({ MakeRecord(entries) });
    EXPECT_EQ(payload.size(), AUDIT_LIMIT);
    auto root = nlohmann::json::parse(payload);
    EXPECT_EQ(root["content"]["entries"][0]["bytes"]["bytes"], nlohmann::json(bytes));
}

/**
 * @tc.name: BuildAuditData_OversizedWant_KeepsStructuredAction
 * @tc.desc: An escaped action is shortened without introducing the SG wrapper.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(AuditHelperTest, BuildAuditData_OversizedWant_KeepsStructuredAction, TestSize.Level1)
{
    auto want = std::make_shared<AAFwk::Want>();
    want->SetAction(std::string(AUDIT_LIMIT, '"'));
    AuditEntries entries;
    entries["want"] = want;
    auto payload = BuildPayload({ MakeRecord(entries) });
    EXPECT_LE(payload.size(), AUDIT_LIMIT);
    EXPECT_GE(payload.size(), AUDIT_LIMIT - 1);
    auto value = nlohmann::json::parse(payload)["content"]["entries"][0]["want"];
    ASSERT_EQ(value.size(), 1u);
    auto action = value.at("action").get<std::string>();
    EXPECT_FALSE(action.empty());
    EXPECT_EQ(action, std::string(action.size(), '"'));
}

/**
 * @tc.name: BuildAuditData_LargeWantExtras_KeepsOnlyCompleteItems
 * @tc.desc: Keep the first entity and omit the oversized entity and parameter string.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(AuditHelperTest, BuildAuditData_LargeWantExtras_KeepsOnlyCompleteItems, TestSize.Level1)
{
    auto want = std::make_shared<AAFwk::Want>();
    want->AddEntity("first");
    want->AddEntity(std::string(AUDIT_LIMIT + 1, 'z'));
    want->SetParam("large", std::string(AUDIT_LIMIT + 1, 'x'));
    AuditEntries entries;
    entries["want"] = want;
    auto payload = BuildPayload({ MakeRecord(entries) });
    ASSERT_LE(payload.size(), AUDIT_LIMIT);
    auto value = nlohmann::json::parse(payload)["content"]["entries"][0]["want"];
    EXPECT_EQ(value.at("entities"), nlohmann::json::array({ "first" }));
    EXPECT_FALSE(value.contains("parameters"));
}
} // namespace OHOS::Test
