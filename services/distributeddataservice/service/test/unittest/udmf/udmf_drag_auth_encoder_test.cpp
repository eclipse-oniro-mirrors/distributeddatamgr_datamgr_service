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

#include <gtest/gtest.h>

#include "drag_auth_event_encoder.h"
#include "unified_data.h"
#include "want.h"
using namespace testing::ext;
namespace OHOS::UDMF {
constexpr uint32_t SOURCE_ID = 17;
constexpr uint32_t TARGET_ID = 19;
constexpr int32_t SMALL_VALUE = 7;
constexpr size_t ESCAPED_NUL_BYTES = sizeof(R"(\u0000)") - 1;
constexpr size_t OVERSIZED_NUL_COUNT = DRAG_AUTH_MAX_CONTENT_BYTES / ESCAPED_NUL_BYTES + 1;

class UdmfDragAuthEncoderTest : public testing::Test {};
/**
 * @tc.name: Build_RealUnifiedData_PreservesIdentityAndAllEntries
 * @tc.desc: Verify the receiver-side event contract through public interfaces.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(UdmfDragAuthEncoderTest, Build_RealUnifiedData_PreservesIdentityAndAllEntries, TestSize.Level1)
{
    auto data = std::make_shared<UnifiedData>();
    auto record = std::make_shared<UnifiedRecord>(UDType::PLAIN_TEXT, std::string("hello\"\n"));
    auto extra = std::make_shared<Object>();
    extra->value_["uri"] = std::string("file://test/document");
    extra->value_["count"] = int64_t(42);
    record->AddEntry("application.test.extra", extra);
    data->AddRecord(record);
    DragAuthContext context{ true, SOURCE_ID, TARGET_ID, data };
    DragAuthEvent event;
    ASSERT_EQ(CreateDragAuthEventBuilder()->Build(context, event), AuthBuildStatus::SUCCESS);
    EXPECT_EQ(event.eventId, DRAG_AUTH_EVENT_ID);
    EXPECT_EQ(event.version, "1.0");
    auto json = DistributedData::Serializable::json::parse(event.jsonContent);
    EXPECT_EQ(json["sourceTokenId"], SOURCE_ID);
    EXPECT_EQ(json["targetTokenId"], TARGET_ID);
    ASSERT_EQ(json["content"]["entries"].size(), 1u);
    const auto &entries = json["content"]["entries"][0]["entries"];
    EXPECT_EQ(entries[record->GetUtdId()][VALUE_TYPE], "hello\"\n");
    EXPECT_EQ(entries["application.test.extra"]["count"], 42);
    EXPECT_EQ(entries["application.test.extra"]["uri"], "file://test/document");
}
/**
 * @tc.name: Build_InvalidUtf8Expansion_RejectsOversizedRecord
 * @tc.desc: Reject a record when UTF-8 replacement expands it beyond the remaining budget.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(UdmfDragAuthEncoderTest, Build_InvalidUtf8Expansion_RejectsOversizedRecord, TestSize.Level1)
{
    auto data = std::make_shared<UnifiedData>();
    data->AddRecord(std::make_shared<UnifiedRecord>(UDType::PLAIN_TEXT,
        std::string(DRAG_AUTH_MAX_CONTENT_BYTES / 2, '\xFF')));
    DragAuthContext context{ true, SOURCE_ID, TARGET_ID, data };
    DragAuthEvent event;
    EXPECT_EQ(CreateDragAuthEventBuilder()->Build(context, event), AuthBuildStatus::INVALID_ENCODING);
    EXPECT_TRUE(event.jsonContent.empty());
}

/**
 * @tc.name: Build_ExactProductionBudget_OneExtraByteIsTruncated
 * @tc.desc: Verify the receiver-side event contract through public interfaces.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(UdmfDragAuthEncoderTest, Build_ExactProductionBudget_OneExtraByteIsTruncated, TestSize.Level1)
{
    auto makeData = [](size_t length) {
        auto data = std::make_shared<UnifiedData>();
        data->AddRecord(std::make_shared<UnifiedRecord>(UDType::PLAIN_TEXT, std::string(length, 'x')));
        return data;
    };
    DragAuthContext context{ true, SOURCE_ID, TARGET_ID, makeData(0) };
    auto builder = CreateDragAuthEventBuilder();
    DragAuthEvent event;
    ASSERT_EQ(builder->Build(context, event), AuthBuildStatus::SUCCESS);
    auto overhead = event.jsonContent.size();
    ASSERT_LT(overhead, DRAG_AUTH_MAX_CONTENT_BYTES);
    context.data = makeData(DRAG_AUTH_MAX_CONTENT_BYTES - overhead - 1);
    ASSERT_EQ(builder->Build(context, event), AuthBuildStatus::SUCCESS);
    EXPECT_EQ(event.jsonContent.size(), DRAG_AUTH_MAX_CONTENT_BYTES - 1);
    context.data = makeData(DRAG_AUTH_MAX_CONTENT_BYTES - overhead);
    ASSERT_EQ(builder->Build(context, event), AuthBuildStatus::SUCCESS);
    EXPECT_EQ(event.jsonContent.size(), DRAG_AUTH_MAX_CONTENT_BYTES);
    auto accepted = event.jsonContent;
    context.data = makeData(DRAG_AUTH_MAX_CONTENT_BYTES - overhead + 1);
    EXPECT_EQ(builder->Build(context, event), AuthBuildStatus::SUCCESS);
    EXPECT_EQ(event.jsonContent, accepted);
    EXPECT_EQ(DistributedData::Serializable::json::parse(event.jsonContent)["content"]["entries"].size(), 1u);
}
/**
 * @tc.name: Build_BinaryAndNullValues_PreservesContent
 * @tc.desc: Verify the receiver-side event contract through public interfaces.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(UdmfDragAuthEncoderTest, Build_BinaryAndNullValues_PreservesContent, TestSize.Level1)
{
    auto object = std::make_shared<Object>();
    object->value_["bytes"] = std::vector<uint8_t>{ 0, 127, 255 };
    object->value_["nullable"] = nullptr;
    object->value_["enabled"] = true;
    auto data = std::make_shared<UnifiedData>();
    auto record = std::make_shared<UnifiedRecord>(UDType::PLAIN_TEXT, object);
    data->AddRecord(record);
    DragAuthContext context{ true, SOURCE_ID, TARGET_ID, data };
    DragAuthEvent event;
    ASSERT_EQ(CreateDragAuthEventBuilder()->Build(context, event), AuthBuildStatus::SUCCESS);
    auto json = DistributedData::Serializable::json::parse(event.jsonContent);
    auto value = json["content"]["entries"][0]["entries"][record->GetUtdId()];
    EXPECT_EQ(value["bytes"]["bytes"][2], 255);
    EXPECT_TRUE(value["nullable"].is_null());
    EXPECT_EQ(value["enabled"], true);
}
/**
 * @tc.name: Build_NullOrLargeRecord_RejectsNullAndTruncatesLarge
 * @tc.desc: Verify the receiver-side event contract through public interfaces.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(UdmfDragAuthEncoderTest, Build_NullOrLargeRecord_RejectsNullAndTruncatesLarge, TestSize.Level1)
{
    auto builder = CreateDragAuthEventBuilder();
    DragAuthContext context{ true, SOURCE_ID, TARGET_ID, nullptr };
    DragAuthEvent event{ 0, "old", "old" };
    EXPECT_EQ(builder->Build(context, event), AuthBuildStatus::INVALID_DATA);
    auto data = std::make_shared<UnifiedData>();
    data->AddRecord(std::make_shared<UnifiedRecord>(UDType::PLAIN_TEXT, std::string(10241, 'x')));
    context.data = data;
    EXPECT_EQ(builder->Build(context, event), AuthBuildStatus::SUCCESS);
    EXPECT_LE(event.jsonContent.size(), DRAG_AUTH_MAX_CONTENT_BYTES);
    auto preview = DistributedData::Serializable::json::parse(event.jsonContent);
    EXPECT_FALSE(preview["content"]["entries"].empty());
    EXPECT_EQ(data->GetRecords()[0]->GetSize(), 10241);
}
/**
 * @tc.name: Build_WantAndNullHandles_PreservesTypedValues
 * @tc.desc: Verify the receiver-side event contract through public interfaces.
 * @tc.type: FUNC
 * @tc.author: agent
 */

HWTEST_F(UdmfDragAuthEncoderTest, Build_WantAndNullHandles_PreservesTypedValues, TestSize.Level1)
{
    auto want = std::make_shared<AAFwk::Want>();
    want->SetAction("test.drag.action");
    want->SetElementName("test.bundle", "TestAbility");
    want->SetModuleName("entry");
    want->AddEntity("entity.test");
    want->SetParam("key", std::string("test.value"));
    auto object = std::make_shared<Object>();
    object->value_["want"] = want;
    object->value_["noWant"] = std::shared_ptr<AAFwk::Want>();
    object->value_["noPixels"] = std::shared_ptr<Media::PixelMap>();
    object->value_["noObject"] = std::shared_ptr<Object>();
    object->value_["fraction"] = 1.5;
    auto record = std::make_shared<UnifiedRecord>(UDType::PLAIN_TEXT, object);
    auto data = std::make_shared<UnifiedData>();
    data->AddRecord(record);
    DragAuthEvent event;
    ASSERT_EQ(CreateDragAuthEventBuilder()->Build({ true, SOURCE_ID, TARGET_ID, data }, event),
        AuthBuildStatus::SUCCESS);
    auto json = DistributedData::Serializable::json::parse(event.jsonContent);
    const auto &value = json["content"]["entries"][0]["entries"][record->GetUtdId()];
    auto expected = DistributedData::Serializable::json::parse(want->ToString());
    expected["moduleName"] = "entry";
    expected["element"]["uri"] = want->GetElement().GetURI();
    EXPECT_EQ(value.at("want"), expected);
    EXPECT_TRUE(value["noWant"].is_null());
    EXPECT_EQ(value["noPixels"], "[PixelMap]");
    EXPECT_TRUE(value["noObject"].is_null());
    EXPECT_EQ(value["fraction"], 1.5);
}
/**
 * @tc.name: Build_PixelMapAtBudgetBoundary_KeepsOnlyCompletePlaceholder
 * @tc.desc: Charge the quoted placeholder to the SG event budget without truncating it.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(UdmfDragAuthEncoderTest, Build_PixelMapAtBudgetBoundary_KeepsOnlyCompletePlaceholder, TestSize.Level1)
{
    auto object = std::make_shared<Object>();
    object->value_["a"] = std::string();
    object->value_["pixels"] = std::shared_ptr<Media::PixelMap>();
    auto record = std::make_shared<UnifiedRecord>(UDType::PLAIN_TEXT, object);
    auto data = std::make_shared<UnifiedData>();
    data->AddRecord(record);
    auto builder = CreateDragAuthEventBuilder();
    DragAuthEvent event;
    DragAuthContext context{ true, SOURCE_ID, TARGET_ID, data };
    ASSERT_EQ(builder->Build(context, event), AuthBuildStatus::SUCCESS);
    ASSERT_LT(event.jsonContent.size(), DRAG_AUTH_MAX_CONTENT_BYTES);
    auto available = DRAG_AUTH_MAX_CONTENT_BYTES - event.jsonContent.size();
    object->value_["a"] = std::string(available, 'x');
    ASSERT_EQ(builder->Build(context, event), AuthBuildStatus::SUCCESS);
    EXPECT_EQ(event.jsonContent.size(), DRAG_AUTH_MAX_CONTENT_BYTES);
    auto json = DistributedData::Serializable::json::parse(event.jsonContent);
    EXPECT_EQ(json["content"]["entries"][0]["entries"][record->GetUtdId()]["pixels"], "[PixelMap]");
    object->value_["a"] = std::string(available + 1, 'x');
    object->value_["z"] = SMALL_VALUE;
    ASSERT_EQ(builder->Build(context, event), AuthBuildStatus::SUCCESS);
    json = DistributedData::Serializable::json::parse(event.jsonContent);
    const auto &entries = json["content"]["entries"][0]["entries"][record->GetUtdId()];
    EXPECT_TRUE(entries.contains("a"));
    EXPECT_FALSE(entries.contains("pixels"));
    EXPECT_EQ(entries.at("z"), SMALL_VALUE);
    EXPECT_LE(event.jsonContent.size(), DRAG_AUTH_MAX_CONTENT_BYTES);
}

/**
 * @tc.name: Build_MultipleRecords_AggregateLimitKeepsPrefix
 * @tc.desc: Verify the receiver-side event contract through public interfaces.
 * @tc.type: FUNC
 * @tc.author: agent
 */

HWTEST_F(UdmfDragAuthEncoderTest, Build_MultipleRecords_AggregateLimitKeepsPrefix, TestSize.Level1)
{
    auto data = std::make_shared<UnifiedData>();
    data->AddRecord(std::make_shared<UnifiedRecord>(UDType::PLAIN_TEXT, std::string(6000, 'a')));
    data->AddRecord(std::make_shared<UnifiedRecord>(UDType::PLAIN_TEXT, std::string(6000, 'b')));
    DragAuthEvent event{ 0, "old", "unchanged" };
    EXPECT_EQ(CreateDragAuthEventBuilder()->Build({ true, SOURCE_ID, TARGET_ID, data }, event),
        AuthBuildStatus::SUCCESS);
    EXPECT_LE(event.jsonContent.size(), DRAG_AUTH_MAX_CONTENT_BYTES);
    auto preview = DistributedData::Serializable::json::parse(event.jsonContent);
    EXPECT_EQ(preview["content"]["entries"].size(), 2u);
    EXPECT_EQ(data->GetRecords().size(), 2u);
}
/**
 * @tc.name: Build_EscapingExpansion_UsesSerializedByteLimit
 * @tc.desc: Verify the receiver-side event contract through public interfaces.
 * @tc.type: FUNC
 * @tc.author: agent
 */

HWTEST_F(UdmfDragAuthEncoderTest, Build_EscapingExpansion_UsesSerializedByteLimit, TestSize.Level1)
{
    auto data = std::make_shared<UnifiedData>();
    data->AddRecord(std::make_shared<UnifiedRecord>(UDType::PLAIN_TEXT, std::string(OVERSIZED_NUL_COUNT, '\0')));
    DragAuthEvent event{ 0, "old", "unchanged" };
    EXPECT_EQ(CreateDragAuthEventBuilder()->Build({ true, SOURCE_ID, TARGET_ID, data }, event),
        AuthBuildStatus::SUCCESS);
    EXPECT_LE(event.jsonContent.size(), DRAG_AUTH_MAX_CONTENT_BYTES);
    auto json = DistributedData::Serializable::json::parse(event.jsonContent);
    ASSERT_EQ(json["content"]["entries"].size(), 1u);
    auto preview = json["content"]["entries"][0]["entries"][data->GetRecords()[0]->GetUtdId()][VALUE_TYPE];
    ASSERT_TRUE(preview.is_string());
    EXPECT_LT(preview.get<std::string>().size(), OVERSIZED_NUL_COUNT);
    EXPECT_LT(DRAG_AUTH_MAX_CONTENT_BYTES - event.jsonContent.size(), ESCAPED_NUL_BYTES);
}
/**
 * @tc.name: Build_InvalidRecordsAndMetadata_FailsWithoutPartialEvent
 * @tc.desc: Verify the receiver-side event contract through public interfaces.
 * @tc.type: FUNC
 * @tc.author: agent
 */

HWTEST_F(UdmfDragAuthEncoderTest, Build_InvalidRecordsAndMetadata_FailsWithoutPartialEvent, TestSize.Level1)
{
    auto builder = CreateDragAuthEventBuilder();
    auto data = std::make_shared<UnifiedData>();
    data->SetRecords({ nullptr });
    DragAuthEvent event{ 0, "old", "unchanged" };
    EXPECT_EQ(builder->Build({ true, SOURCE_ID, TARGET_ID, data }, event), AuthBuildStatus::INVALID_DATA);
    auto record = std::make_shared<UnifiedRecord>(UDType::PLAIN_TEXT, std::string("content"));
    record->SetUtdId(std::string(DRAG_AUTH_MAX_CONTENT_BYTES + 1, 't'));
    data->SetRecords({ record });
    EXPECT_EQ(builder->Build({ true, SOURCE_ID, TARGET_ID, data }, event),
        AuthBuildStatus::SUCCESS);
    EXPECT_LE(event.jsonContent.size(), DRAG_AUTH_MAX_CONTENT_BYTES);
    record = std::make_shared<UnifiedRecord>(UDType::PLAIN_TEXT, std::string("x"));
    data->SetRecords(std::vector<std::shared_ptr<UnifiedRecord>>(DRAG_AUTH_MAX_CONTENT_BYTES / 2 + 1, record));
    EXPECT_EQ(builder->Build({ true, SOURCE_ID, TARGET_ID, data }, event),
        AuthBuildStatus::SUCCESS);
    EXPECT_LE(event.jsonContent.size(), DRAG_AUTH_MAX_CONTENT_BYTES);
}
/**
 * @tc.name: Build_DeepObjectsAndEscapedKeys_TruncatesKeyAndRejectsDepth
 * @tc.desc: Verify the receiver-side event contract through public interfaces.
 * @tc.type: FUNC
 * @tc.author: agent
 */

HWTEST_F(UdmfDragAuthEncoderTest, Build_DeepObjectsAndEscapedKeys_TruncatesKeyAndRejectsDepth, TestSize.Level1)
{
    auto data = std::make_shared<UnifiedData>();
    auto object = std::make_shared<Object>();
    object->value_[std::string(OVERSIZED_NUL_COUNT, '\0')] = std::string("value");
    object->value_["z"] = SMALL_VALUE;
    auto record = std::make_shared<UnifiedRecord>(UDType::PLAIN_TEXT, object);
    data->SetRecords({ record });
    DragAuthEvent event{ 0, "old", "unchanged" };
    auto builder = CreateDragAuthEventBuilder();
    EXPECT_EQ(builder->Build({ true, SOURCE_ID, TARGET_ID, data }, event),
        AuthBuildStatus::SUCCESS);
    EXPECT_LE(event.jsonContent.size(), DRAG_AUTH_MAX_CONTENT_BYTES);
    auto json = DistributedData::Serializable::json::parse(event.jsonContent);
    const auto &kept = json["content"]["entries"][0]["entries"][record->GetUtdId()];
    ASSERT_EQ(kept.size(), 1u);
    EXPECT_EQ(kept.at("z"), SMALL_VALUE);
    object = std::make_shared<Object>();
    auto node = object;
    for (size_t i = 0; i < 66; ++i) {
        auto child = std::make_shared<Object>();
        node->value_["child"] = child;
        node = child;
    }
    record = std::make_shared<UnifiedRecord>(UDType::PLAIN_TEXT, object);
    data->SetRecords({ record });
    EXPECT_EQ(builder->Build({ true, SOURCE_ID, TARGET_ID, data }, event), AuthBuildStatus::INVALID_ENCODING);
}

namespace {
// An untrusted/derived record can report a misleading raw size. The encoder must still bound every value.
class SizedAuthRecord : public UnifiedRecord {
public:
    explicit SizedAuthRecord(const ValueType &value, int64_t size = 0) : UnifiedRecord(PLAIN_TEXT, value), size_(size)
    {
    }
    int64_t GetSize() override
    {
        return size_;
    }

private:
    int64_t size_;
};
} // namespace
/**
 * @tc.name: Build_NegativeAndOversizedReportedSize_RejectsNegativeOnly
 * @tc.desc: Verify public behavior, failure propagation and observable state.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(UdmfDragAuthEncoderTest, Build_NegativeAndOversizedReportedSize_RejectsNegativeOnly, TestSize.Level1)
{
    for (int64_t size : { -1, 10241 }) {
        auto data = std::make_shared<UnifiedData>();
        data->AddRecord(std::make_shared<SizedAuthRecord>(std::string("small"), size));
        DragAuthEvent event{ 1, "unchanged", "sentinel" };
        auto status = CreateDragAuthEventBuilder()->Build({ true, 1, 2, data }, event);
        EXPECT_EQ(status, size < 0 ? AuthBuildStatus::INVALID_ENCODING : AuthBuildStatus::SUCCESS);
        EXPECT_EQ(event.eventId, size < 0 ? 1 : DRAG_AUTH_EVENT_ID);
    }
}
/**
 * @tc.name: Build_MisleadingSourceSize_StillChecksStringBinaryAndWant
 * @tc.desc: Verify public behavior, failure propagation and observable state.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(UdmfDragAuthEncoderTest, Build_MisleadingSourceSize_StillChecksStringBinaryAndWant, TestSize.Level1)
{
    auto want = std::make_shared<AAFwk::Want>();
    want->SetParam("oversized", std::string(10241, 'w'));
    std::vector<ValueType> values = { std::string(10241, 'x'), std::vector<uint8_t>(10241, 255), want };
    for (const auto &value : values) {
        auto data = std::make_shared<UnifiedData>();
        data->AddRecord(std::make_shared<SizedAuthRecord>(value));
        DragAuthEvent event{ 1, "unchanged", "sentinel" };
        EXPECT_EQ(CreateDragAuthEventBuilder()->Build({ true, 1, 2, data }, event), AuthBuildStatus::SUCCESS);
        EXPECT_LE(event.jsonContent.size(), DRAG_AUTH_MAX_CONTENT_BYTES);
    }
}
/**
 * @tc.name: Build_LargeBinary_PreservesPreviewPrefixAndOriginalValue
 * @tc.desc: Binary expansion is bounded without modifying the dragged record.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(UdmfDragAuthEncoderTest, Build_LargeBinary_PreservesPreviewPrefixAndOriginalValue, TestSize.Level1)
{
    auto bytes = std::vector<uint8_t>(100 * 1024, 0x7f);
    auto record = std::make_shared<UnifiedRecord>(UDType::PLAIN_TEXT, bytes);
    auto data = std::make_shared<UnifiedData>();
    data->AddRecord(record);
    DragAuthEvent event;
    ASSERT_EQ(CreateDragAuthEventBuilder()->Build({ true, 1, 2, data }, event), AuthBuildStatus::SUCCESS);
    ASSERT_LE(event.jsonContent.size(), DRAG_AUTH_MAX_CONTENT_BYTES);
    auto preview = DistributedData::Serializable::json::parse(event.jsonContent);
    auto value = preview["content"]["entries"][0]["entries"][record->GetUtdId()][VALUE_TYPE];
    ASSERT_FALSE(value["bytes"].empty());
    EXPECT_LT(value["bytes"].size(), bytes.size());
    EXPECT_EQ(value["bytes"][0], 0x7f);
    EXPECT_EQ(std::get<std::vector<uint8_t>>(record->GetOriginValue()).size(), bytes.size());
}
/**
 * @tc.name: Build_Utf8Boundary_KeepsValidPreview
 * @tc.desc: A truncated multibyte string remains valid UTF-8 and valid JSON.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(UdmfDragAuthEncoderTest, Build_Utf8Boundary_KeepsValidPreview, TestSize.Level1)
{
    std::string text;
    for (size_t i = 0; i < 4000; ++i) {
        text += "中";
    }
    auto record = std::make_shared<UnifiedRecord>(UDType::PLAIN_TEXT, text);
    auto data = std::make_shared<UnifiedData>();
    data->AddRecord(record);
    DragAuthEvent event;
    ASSERT_EQ(CreateDragAuthEventBuilder()->Build({ true, 1, 2, data }, event), AuthBuildStatus::SUCCESS);
    auto preview = DistributedData::Serializable::json::parse(event.jsonContent);
    auto value = preview["content"]["entries"][0]["entries"][record->GetUtdId()][VALUE_TYPE];
    ASSERT_TRUE(value.is_string());
    EXPECT_EQ(value.get<std::string>().size() % 3, 0u);
    EXPECT_LT(value.get<std::string>().size(), text.size());
    EXPECT_LE(event.jsonContent.size(), DRAG_AUTH_MAX_CONTENT_BYTES);
}
/**
 * @tc.name: Build_CyclicObject_RejectsAndReleasesCycle
 * @tc.desc: Verify public behavior, failure propagation and observable state.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(UdmfDragAuthEncoderTest, Build_CyclicObject_RejectsAndReleasesCycle, TestSize.Level1)
{
    auto object = std::make_shared<Object>();
    object->value_["self"] = object;
    auto data = std::make_shared<UnifiedData>();
    data->AddRecord(std::make_shared<SizedAuthRecord>(object));
    DragAuthEvent event{ 1, "unchanged", "sentinel" };
    auto status = CreateDragAuthEventBuilder()->Build({ true, 1, 2, data }, event);
    object->value_.clear();
    EXPECT_EQ(status, AuthBuildStatus::INVALID_ENCODING);
    EXPECT_EQ(event.jsonContent, "sentinel");
}
/**
 * @tc.name: Build_OversizedEntryKeyAndRecordOverhead_ProducesBoundedPreview
 * @tc.desc: Verify public behavior, failure propagation and observable state.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(UdmfDragAuthEncoderTest, Build_OversizedEntryKeyAndRecordOverhead_ProducesBoundedPreview, TestSize.Level1)
{
    auto object = std::make_shared<Object>();
    object->value_[std::string(10241, 'k')] = int32_t(1);
    auto record = std::make_shared<SizedAuthRecord>(object);
    auto data = std::make_shared<UnifiedData>();
    data->AddRecord(record);
    DragAuthEvent event{ 1, "unchanged", "sentinel" };
    EXPECT_EQ(CreateDragAuthEventBuilder()->Build({ true, 1, 2, data }, event), AuthBuildStatus::SUCCESS);
    object->value_.clear();
    record->SetUtdId(std::string(10240, '\n'));
    EXPECT_EQ(CreateDragAuthEventBuilder()->Build({ true, 1, 2, data }, event), AuthBuildStatus::SUCCESS);
    EXPECT_LE(event.jsonContent.size(), DRAG_AUTH_MAX_CONTENT_BYTES);
}
/**
 * @tc.name: Build_AliasedAcyclicObjectsAndNumericTypes_EncodeWithoutFalseCycle
 * @tc.desc: Verify public behavior, failure propagation and observable state.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(UdmfDragAuthEncoderTest, Build_AliasedAcyclicObjectsAndNumericTypes_EncodeWithoutFalseCycle, TestSize.Level1)
{
    auto child = std::make_shared<Object>();
    child->value_["i32"] = int32_t(-7);
    child->value_["i64"] = int64_t(5000000001);
    child->value_["double"] = double(1.25);
    child->value_["nullObject"] = std::shared_ptr<Object>();
    child->value_["emptyObject"] = std::make_shared<Object>();
    auto parent = std::make_shared<Object>();
    parent->value_["first"] = child;
    parent->value_["second"] = child;
    auto record = std::make_shared<SizedAuthRecord>(parent);
    auto data = std::make_shared<UnifiedData>();
    data->AddRecord(record);
    DragAuthEvent event;
    ASSERT_EQ(CreateDragAuthEventBuilder()->Build({ true, 0, UINT32_MAX, data }, event), AuthBuildStatus::SUCCESS);
    auto json = DistributedData::Serializable::json::parse(event.jsonContent);
    auto node = json["content"]["entries"][0]["entries"][record->GetUtdId()];
    EXPECT_EQ(node["first"], node["second"]);
    EXPECT_EQ(node["first"]["i32"], -7);
    EXPECT_EQ(node["first"]["i64"], 5000000001LL);
    EXPECT_EQ(node["first"]["double"], 1.25);
    EXPECT_TRUE(node.at("first").at("nullObject").is_null());
    EXPECT_EQ(node.at("first").at("emptyObject"), DistributedData::Serializable::json::object());
    EXPECT_EQ(json["targetTokenId"], UINT32_MAX);
}

/**
 * @tc.name: Build_InvalidUtf8_RejectsInsteadOfReplacing
 * @tc.desc: Preserve SG validation when a preview contains invalid UTF-8.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(UdmfDragAuthEncoderTest, Build_InvalidUtf8_RejectsInsteadOfReplacing, TestSize.Level1)
{
    auto data = std::make_shared<UnifiedData>();
    auto object = std::make_shared<Object>();
    object->value_[std::string(DRAG_AUTH_MAX_CONTENT_BYTES, 'a')] = true;
    object->value_["z"] = std::string("x\xFF");
    data->AddRecord(std::make_shared<UnifiedRecord>(UDType::PLAIN_TEXT, object));
    DragAuthEvent event{ 1, "old", "unchanged" };
    auto status = CreateDragAuthEventBuilder()->Build({ true, SOURCE_ID, TARGET_ID, data }, event);
    EXPECT_EQ(status, AuthBuildStatus::INVALID_ENCODING);
    EXPECT_EQ(event.jsonContent, "unchanged");
}
} // namespace OHOS::UDMF
