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

#include "drag_data_encoder.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <limits>

#include "want.h"

using namespace testing::ext;

namespace OHOS::UDMF::DragDataEncoder {
namespace {
using Entries = std::map<std::string, ValueType>;
class DragDataEncoderTest : public testing::Test {};

/**
 * @tc.name: EncodeEntries_InsufficientBraces_LeavesBudgetUntouched
 * @tc.desc: Reject a budget that cannot even hold an empty record.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DragDataEncoderTest, EncodeEntries_InsufficientBraces_LeavesBudgetUntouched, TestSize.Level1)
{
    for (size_t remaining : { 0U, 1U }) {
        const size_t initial = remaining;
        Json output;
        EXPECT_EQ(EncodeEntries({}, output, remaining), Status::TRUNCATED);
        EXPECT_EQ(remaining, initial);
        EXPECT_TRUE(output.is_null());
    }
}

/**
 * @tc.name: EncodeEntries_MixedValues_ChargesSerializedBytes
 * @tc.desc: Compare every small budget with the compact JSON size including escapes and separators.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DragDataEncoderTest, EncodeEntries_MixedValues_ChargesSerializedBytes, TestSize.Level1)
{
    auto nested = std::make_shared<Object>();
    nested->value_["flag"] = true;
    nested->value_["number"] = std::numeric_limits<int64_t>::min();
    const Entries entries = { { "a", std::string("\"\\\b\f\n\r\t") + '\0' + "中文😀" },
        { "b\n", std::vector<uint8_t>{ 0, 9, 10, 99, 100, 255 } }, { "c", nested }, { "d", std::shared_ptr<Object>{} },
        { "e", std::shared_ptr<AAFwk::Want>{} }, { "f", -1.25 }, { "g", std::numeric_limits<int32_t>::max() } };
    Json output;
    constexpr size_t SMALL_BUDGET_LIMIT = 256;
    for (size_t budget = OBJECT_BYTES; budget <= SMALL_BUDGET_LIMIT; ++budget) {
        SCOPED_TRACE(budget);
        size_t remaining = budget;
        ASSERT_EQ(EncodeEntries(entries, output, remaining), Status::COMPLETE);
        ASSERT_LE(remaining, budget);
        EXPECT_EQ(output.dump().size(), budget - remaining);
    }
    ASSERT_EQ(output.size(), entries.size());
    EXPECT_EQ(output.at("a"), std::get<std::string>(entries.at("a")));
    EXPECT_EQ(output.at("c").at("number"), std::numeric_limits<int64_t>::min());
    EXPECT_TRUE(output.at("d").is_null());
    EXPECT_TRUE(output.at("e").is_null());
}

/**
 * @tc.name: EncodeEntries_UnaffordableValue_SkipsWithoutChargingKey
 * @tc.desc: Leave room for a later small member when only one byte remains for the first value.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DragDataEncoderTest, EncodeEntries_UnaffordableValue_SkipsWithoutChargingKey, TestSize.Level1)
{
    const std::vector<ValueType> values = { std::string("x"), std::vector<uint8_t>{ 1 }, std::make_shared<Object>(),
        std::make_shared<AAFwk::Want>(), false };
    const Json expected = { { "b", 1 } };
    for (const auto &value : values) {
        size_t remaining = expected.dump().size();
        Json output;
        ASSERT_EQ(EncodeEntries({ { "a", value }, { "b", 1 } }, output, remaining), Status::COMPLETE);
        EXPECT_EQ(output, expected);
        EXPECT_EQ(remaining, 0U);
    }
}

/**
 * @tc.name: EncodeEntries_Utf8AtLimit_RefundsIncompleteCharacter
 * @tc.desc: Check all four cut positions of a UTF-8 character near 10 KiB.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DragDataEncoderTest, EncodeEntries_Utf8AtLimit_RefundsIncompleteCharacter, TestSize.Level1)
{
    const size_t limit = MAX_CONTENT_BYTES;
    const size_t overhead = Json({ { "text", "" } }).dump().size();
    constexpr size_t partialBytes = sizeof("😀") - 2;
    const std::string prefix(limit - overhead - partialBytes, 'x');
    const Entries entries = { { "text", prefix + "😀" } };
    for (size_t budget = limit - partialBytes; budget <= limit + 1; ++budget) {
        size_t remaining = budget;
        Json output;
        ASSERT_EQ(EncodeEntries(entries, output, remaining), Status::COMPLETE);
        EXPECT_EQ(output.at("text"), budget <= limit ? prefix : prefix + "😀");
        EXPECT_EQ(output.dump().size() + remaining, budget);
    }
}

/**
 * @tc.name: EncodeEntries_NestedBinaryAtLimit_MatchesSerializedSize
 * @tc.desc: Verify byte widths, separators and nested object overhead near the production limit.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DragDataEncoderTest, EncodeEntries_NestedBinaryAtLimit_MatchesSerializedSize, TestSize.Level1)
{
    std::vector<uint8_t> bytes;
    for (size_t i = 0; i < MAX_CONTENT_BYTES; ++i) {
        bytes.push_back(static_cast<uint8_t>(i));
    }
    auto nested = std::make_shared<Object>();
    nested->value_["bytes"] = bytes;
    const Entries entries = { { "a", std::string("中文\n") }, { "b", nested } };
    constexpr size_t margin = sizeof(",255") - 1;
    for (size_t budget = MAX_CONTENT_BYTES - margin; budget <= MAX_CONTENT_BYTES + margin; ++budget) {
        SCOPED_TRACE(budget);
        size_t remaining = budget;
        Json output;
        ASSERT_EQ(EncodeEntries(entries, output, remaining), Status::COMPLETE);
        const auto &prefix = output.at("b").at("bytes").get_binary();
        ASSERT_FALSE(prefix.empty());
        ASSERT_LT(prefix.size(), bytes.size());
        EXPECT_TRUE(std::equal(prefix.begin(), prefix.end(), bytes.begin()));
        EXPECT_EQ(output.dump().size() + remaining, budget);
        EXPECT_LT(remaining, 1 + std::to_string(bytes[prefix.size()]).size());
    }
}

/**
 * @tc.name: EncodeEntries_WantFieldTruncated_KeepsValidPrefix
 * @tc.desc: Truncate a non-action field at a character boundary and preserve the action.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DragDataEncoderTest, EncodeEntries_WantFieldTruncated_KeepsValidPrefix, TestSize.Level1)
{
    auto want = std::make_shared<AAFwk::Want>();
    want->SetAction("open");
    want->SetElementName("bundle", "a\n中文");
    const Json expected = { { "w", { { "action", "open" }, { "abilityName", "a\n" } } } };
    size_t remaining = expected.dump().size() + 2;
    Json output;
    ASSERT_EQ(EncodeEntries({ { "w", want } }, output, remaining), Status::COMPLETE);
    EXPECT_EQ(output, expected);
    EXPECT_EQ(remaining, 2U);
}

/**
 * @tc.name: EncodeEntries_MultipleWantEntities_KeepsWholeItems
 * @tc.desc: Check escaped entity and parameter boundaries against the actual serialized Want.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DragDataEncoderTest, EncodeEntries_MultipleWantEntities_KeepsWholeItems, TestSize.Level1)
{
    auto want = std::make_shared<AAFwk::Want>();
    want->SetAction("open");
    want->SetElementName("bundle", "ability");
    want->AddEntity("first");
    want->AddEntity("second\n");
    want->AddEntity("third");
    want->SetParam("key", std::string("value"));
    const Entries entries = { { "w", want } };
    size_t remaining = MAX_CONTENT_BYTES;
    Json full;
    ASSERT_EQ(EncodeEntries(entries, full, remaining), Status::COMPLETE);
    ASSERT_EQ(full.at("w").at("entities"), Json(want->GetEntities()));
    ASSERT_EQ(full.at("w").at("entities").size(), 3U);
    ASSERT_TRUE(full.at("w").contains("parameters"));
    const size_t fullSize = full.dump().size();
    auto partial = full;
    partial["w"].erase("parameters");
    const auto withoutParams = partial;
    partial["w"]["entities"].erase(2);
    const size_t twoEntities = partial.dump().size();
    for (size_t budget = OBJECT_BYTES; budget <= fullSize; ++budget) {
        SCOPED_TRACE(budget);
        remaining = budget;
        Json output;
        ASSERT_EQ(EncodeEntries(entries, output, remaining), Status::COMPLETE);
        ASSERT_LE(remaining, budget);
        EXPECT_EQ(output.dump().size(), budget - remaining);
        if (budget == twoEntities - 1) {
            EXPECT_EQ(output.at("w").at("entities"), Json::array({ want->GetEntities().front() }));
        } else if (budget == twoEntities) {
            EXPECT_EQ(output, partial);
        } else if (budget == fullSize - 1) {
            EXPECT_EQ(output, withoutParams);
        } else if (budget == fullSize) {
            EXPECT_EQ(output, full);
        }
    }
}
} // namespace
} // namespace OHOS::UDMF::DragDataEncoder
