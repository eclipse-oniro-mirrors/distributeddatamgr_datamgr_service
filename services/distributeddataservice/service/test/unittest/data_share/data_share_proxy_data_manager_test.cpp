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

#define LOG_TAG "DataShareProxyDataMgrTest"

#include <gtest/gtest.h>
#include <unistd.h>

#include "data_share_profile_config.h"
#include "dataproxy_handle_common.h"
#include "datashare_errno.h"
#include "datashare_observer.h"
#include "executor_pool.h"
#include "log_print.h"
#include "proxy_data_manager.h"

namespace OHOS::Test {
using namespace testing::ext;
using namespace OHOS::DataShare;
class DataShareProxyDataMgrTest : public testing::Test {
public:
    static void SetUpTestCase(void){};
    static void TearDownTestCase(void){};
    void SetUp(){};
    void TearDown(){};
};

/**
* @tc.name: CheckAndCorrectProxyData001
* @tc.desc: Verify CheckAndCorrectProxyData behavior with invalid and valid maxValueLength
* @tc.type: FUNC
* @tc.precon: PublishedProxyData is ready and DataProxyConfig is initialized
* @tc.step:
*   1. Set maxValueLength to invalid value (-1), expect CheckAndCorrectProxyData return false
*   2. Set maxValueLength to MAX_LENGTH_4K, expect CheckAndCorrectProxyData return true
* @tc.expect:
*   1. Return false when maxValueLength is invalid
*   2. Return true when maxValueLength is valid
*/
HWTEST_F(DataShareProxyDataMgrTest, CheckAndCorrectProxyData001, TestSize.Level1)
{
    ZLOGI("DataShareProxyDataMgrTest GetDataShareSAConfigInfo001 start");
    DataShareProxyData proxyData;
    proxyData.uri_ = "datashareproxy://com.test/test";
    proxyData.value_ = "normal value";
    proxyData.allowList_ = {"app1"};
    DataProxyConfig config;
    config.type_ = DataProxyType::SHARED_CONFIG;
    // invalid maxValueLength
    config.maxValueLength_ = static_cast<DataProxyMaxValueLength>(-1);
    bool result = PublishedProxyData::CheckAndCorrectProxyData(proxyData, config);
    EXPECT_FALSE(result);

    config.maxValueLength_ = DataProxyMaxValueLength::MAX_LENGTH_4K;
    result = PublishedProxyData::CheckAndCorrectProxyData(proxyData, config);
    EXPECT_TRUE(result);
    ZLOGI("DataShareProxyDataMgrTest CheckAndCorrectProxyData001 end");
}

/**
* @tc.name: CheckAndCorrectProxyData002
* @tc.desc: Verify CheckAndCorrectProxyData behavior with string value at boundary and exceeding limit
* @tc.type: FUNC
* @tc.precon: PublishedProxyData is ready and DataProxyConfig is initialized with MAX_LENGTH_4K
* @tc.step:
    *   1. Set string value to exactly 4096 bytes (MAX_LENGTH_4K), expect return true
*   2. Set string value to 4097 bytes (MAX_LENGTH_4K + 1), expect return false
* @tc.expect:
*   1. Return true when string size equals MAX_LENGTH_4K
*   2. Return false when string size exceeds MAX_LENGTH_4K
*/
HWTEST_F(DataShareProxyDataMgrTest, CheckAndCorrectProxyData002, TestSize.Level1)
{
    ZLOGI("DataShareProxyDataMgrTest CheckAndCorrectProxyData002 start");
    DataShareProxyData proxyData;
    proxyData.uri_ = "datashareproxy://com.test/test";
    proxyData.value_ = std::string(4096, 'a');
    proxyData.allowList_ = {"app1"};

    DataProxyConfig config;
    config.type_ = DataProxyType::SHARED_CONFIG;
    config.maxValueLength_ = DataProxyMaxValueLength::MAX_LENGTH_4K;

    bool result = PublishedProxyData::CheckAndCorrectProxyData(proxyData, config);
    EXPECT_TRUE(result);

    proxyData.value_ = std::string(4097, 'a');
    result = PublishedProxyData::CheckAndCorrectProxyData(proxyData, config);
    EXPECT_FALSE(result);
    ZLOGI("DataShareProxyDataMgrTest CheckAndCorrectProxyData002 end");
}

/**
* @tc.name: CheckAndCorrectProxyData003
* @tc.desc: Verify CheckAndCorrectProxyData behavior with int type value
* @tc.type: FUNC
* @tc.precon: PublishedProxyData is ready and DataProxyConfig is initialized
* @tc.step:
*   1. Set value to int type (12345), expect return true
* @tc.expect:
*   1. Return true because int type does not require length check
*/
HWTEST_F(DataShareProxyDataMgrTest, CheckAndCorrectProxyData003, TestSize.Level1)
{
    ZLOGI("DataShareProxyDataMgrTest CheckAndCorrectProxyData003 start");
    DataShareProxyData proxyData;
    proxyData.uri_ = "datashareproxy://com.test/test";
    proxyData.value_ = 12345;
    proxyData.allowList_ = {"app1"};
    
    DataProxyConfig config;
    config.type_ = DataProxyType::SHARED_CONFIG;
    config.maxValueLength_ = DataProxyMaxValueLength::MAX_LENGTH_4K;
    
    bool result = PublishedProxyData::CheckAndCorrectProxyData(proxyData, config);
    EXPECT_TRUE(result);
    ZLOGI("DataShareProxyDataMgrTest CheckAndCorrectProxyData003 end");
}

/**
* @tc.name: CheckAndCorrectProxyData004
* @tc.desc: Verify CheckAndCorrectProxyData behavior with URI exceeding limit
* @tc.type: FUNC
* @tc.precon: PublishedProxyData is ready and DataProxyConfig is initialized
* @tc.step:
*   1. Set URI to size URI_MAX_SIZE + 1, expect return false
* @tc.expect:
*   1. Return false when URI size exceeds URI_MAX_SIZE
*/
HWTEST_F(DataShareProxyDataMgrTest, CheckAndCorrectProxyData004, TestSize.Level1)
{
    ZLOGI("DataShareProxyDataMgrTest CheckAndCorrectProxyData004 start");
    DataShareProxyData proxyData;
    proxyData.uri_ = "datashareproxy://com.test/" + std::string(URI_MAX_SIZE + 1, 'a');
    proxyData.value_ = "normal value";
    proxyData.allowList_ = {"app1"};
    
    DataProxyConfig config;
    config.type_ = DataProxyType::SHARED_CONFIG;
    config.maxValueLength_ = DataProxyMaxValueLength::MAX_LENGTH_4K;
    
    bool result = PublishedProxyData::CheckAndCorrectProxyData(proxyData, config);
    EXPECT_FALSE(result);
    ZLOGI("DataShareProxyDataMgrTest CheckAndCorrectProxyData004 end");
}

/**
* @tc.name: CheckAndCorrectProxyData005
* @tc.desc: Verify CheckAndCorrectProxyData behavior with appIdentifier exceeding limit
* @tc.type: FUNC
* @tc.precon: PublishedProxyData is ready and DataProxyConfig is initialized
* @tc.step:
*   1. Set allowList with 3 entries, second entry exceeds APPIDENTIFIER_MAX_SIZE
*   2. Call CheckAndCorrectProxyData, expect return true
*   3. Verify that the oversized appIdentifier is removed from allowList
* @tc.expect:
*   1. Return true
*   2. allowList size reduced to 2
*   3. Oversized appIdentifier is removed, valid ones remain
*/
HWTEST_F(DataShareProxyDataMgrTest, CheckAndCorrectProxyData005, TestSize.Level1)
{
    ZLOGI("DataShareProxyDataMgrTest CheckAndCorrectProxyData005 start");
    DataShareProxyData proxyData;
    proxyData.uri_ = "datashareproxy://com.test/test";
    proxyData.value_ = "normal value";
    proxyData.allowList_ = {
        "app1",
        std::string(APPIDENTIFIER_MAX_SIZE + 1, 'a'),
        "app2"
    };
    
    DataProxyConfig config;
    config.type_ = DataProxyType::SHARED_CONFIG;
    config.maxValueLength_ = DataProxyMaxValueLength::MAX_LENGTH_4K;
    
    bool result = PublishedProxyData::CheckAndCorrectProxyData(proxyData, config);
    EXPECT_TRUE(result);
    EXPECT_EQ(proxyData.allowList_.size(), 2);
    EXPECT_EQ(proxyData.allowList_[0], "app1");
    EXPECT_EQ(proxyData.allowList_[1], "app2");
    ZLOGI("DataShareProxyDataMgrTest CheckAndCorrectProxyData005 end");
}

/**
* @tc.name: UpdateProxyDataList001
* @tc.desc: Verify UpdateProxyDataList behavior with null delegate and empty database
* @tc.type: FUNC
* @tc.precon: PublishedProxyData is ready and BundleInfo is initialized
* @tc.step:
*   1. Call UpdateProxyDataList with nullptr delegate
*   2. Verify return INNER_ERROR
*   3. Initialize KvDBDelegate with test path and executor pool
*   4. Call UpdateProxyDataList with valid delegate but empty database
*   5. Verify return INNER_ERROR
* @tc.expect:
*   1. Return INNER_ERROR when delegate is nullptr
*   2. Return INNER_ERROR when database query returns empty result
*/
HWTEST_F(DataShareProxyDataMgrTest, UpdateProxyDataList001, TestSize.Level1)
{
    ZLOGI("DataShareProxyDataMgrTest UpdateProxyDataList001 start");
    std::string uri = "datashareproxy://com.test/test";
    BundleInfo callerBundleInfo;
    callerBundleInfo.bundleName = "com.test";
    callerBundleInfo.userId = 100;
    callerBundleInfo.tokenId = 1001;

    // test delegate == nullptr
    int32_t result = PublishedProxyData::UpdateProxyDataList(nullptr, uri, callerBundleInfo);
    EXPECT_EQ(result, INNER_ERROR);
    std::shared_ptr<ExecutorPool> executors = std::make_shared<ExecutorPool>(1, 1);
    std::string path = "path/to/your/db";
    auto delegate = KvDBDelegate::GetInstance(path, executors);
    ASSERT_NE(delegate, nullptr);

    int32_t errCode = PublishedProxyData::UpdateProxyDataList(delegate, uri, callerBundleInfo);
    EXPECT_EQ(errCode, INNER_ERROR);
    ZLOGI("DataShareProxyDataMgrTest UpdateProxyDataList001 end");
}

/**
* @tc.name: VerifyPermission001
* @tc.desc: Verify VerifyPermission behavior when caller is publisher (tokenId match)
* @tc.type: FUNC
* @tc.precon: PublishedProxyData and BundleInfo are initialized
* @tc.step:
*   1. Create ProxyDataNode with tokenId = 1001
*   2. Create BundleInfo with same tokenId = 1001
*   3. Call VerifyPermission, expect return true
* @tc.expect:
*   1. Return true when caller tokenId matches data tokenId (publisher access)
*/
HWTEST_F(DataShareProxyDataMgrTest, VerifyPermission001, TestSize.Level1)
{
    ZLOGI("DataShareProxyDataMgrTest VerifyPermission001 start");
    // Publisher access: tokenId match
    ProxyDataNode data;
    data.tokenId = 1001;
    data.proxyData.uri = "datashareproxy://com.test.publisher/config";
    data.proxyData.value = "test_value";
    data.proxyData.allowList = {};  // Empty allowList, but publisher can still access

    BundleInfo callerBundleInfo;
    callerBundleInfo.bundleName = "com.test.publisher";
    callerBundleInfo.appIdentifier = "1234567890123456789";
    callerBundleInfo.userId = 100;
    callerBundleInfo.tokenId = 1001;  // Same as data.tokenId

    bool result = PublishedProxyData::VerifyPermission(callerBundleInfo, data);
    EXPECT_TRUE(result);
    ZLOGI("DataShareProxyDataMgrTest VerifyPermission001 end");
}

/**
* @tc.name: VerifyPermission002
* @tc.desc: Verify VerifyPermission behavior with allowList=["all"] (lowercase)
* @tc.type: FUNC
* @tc.precon: PublishedProxyData and BundleInfo are initialized
* @tc.step:
*   1. Create ProxyDataNode with allowList=["all"]
*   2. Create BundleInfo with different tokenId (non-publisher)
*   3. Call VerifyPermission, expect return true
* @tc.expect:
*   1. Return true when allowList contains "all" wildcard
*/
HWTEST_F(DataShareProxyDataMgrTest, VerifyPermission002, TestSize.Level1)
{
    ZLOGI("DataShareProxyDataMgrTest VerifyPermission002 start");
    // allowList=["all"] - global public config
    ProxyDataNode data;
    data.tokenId = 1001;
    data.proxyData.uri = "datashareproxy://com.test.publisher/config";
    data.proxyData.value = "test_value";
    data.proxyData.allowList = {"all"};  // Lowercase "all" wildcard

    BundleInfo callerBundleInfo;
    callerBundleInfo.bundleName = "com.other.subscriber";
    callerBundleInfo.appIdentifier = "9999999999999999999";  // Different app
    callerBundleInfo.userId = 100;
    callerBundleInfo.tokenId = 2002;  // Different tokenId (non-publisher)

    bool result = PublishedProxyData::VerifyPermission(callerBundleInfo, data);
    EXPECT_TRUE(result);
    ZLOGI("DataShareProxyDataMgrTest VerifyPermission002 end");
}

/**
* @tc.name: VerifyPermission003
* @tc.desc: Verify VerifyPermission behavior with allowList=["all", "xxx"] (mixed)
* @tc.type: FUNC
* @tc.precon: PublishedProxyData and BundleInfo are initialized
* @tc.step:
*   1. Create ProxyDataNode with allowList=["all", "specific_id"]
*   2. Create BundleInfo with random appIdentifier (not in list)
*   3. Call VerifyPermission, expect return true (because "all" is present)
* @tc.expect:
*   1. Return true when allowList contains "all" even with other specific identifiers
*/
HWTEST_F(DataShareProxyDataMgrTest, VerifyPermission003, TestSize.Level1)
{
    ZLOGI("DataShareProxyDataMgrTest VerifyPermission003 start");
    // allowList=["all", "xxx"] - mixed allowList
    ProxyDataNode data;
    data.tokenId = 1001;
    data.proxyData.uri = "datashareproxy://com.test.publisher/config";
    data.proxyData.value = "test_value";
    data.proxyData.allowList = {"all", "1111111111111111111", "2222222222222222222"};

    BundleInfo callerBundleInfo;
    callerBundleInfo.bundleName = "com.random.app";
    callerBundleInfo.appIdentifier = "8888888888888888888";  // Not in allowList
    callerBundleInfo.userId = 100;
    callerBundleInfo.tokenId = 3003;  // Different tokenId

    bool result = PublishedProxyData::VerifyPermission(callerBundleInfo, data);
    EXPECT_TRUE(result);
    ZLOGI("DataShareProxyDataMgrTest VerifyPermission003 end");
}

/**
* @tc.name: VerifyPermission004
* @tc.desc: Verify VerifyPermission behavior with allowList=["ALL"] (uppercase - case sensitive)
* @tc.type: FUNC
* @tc.precon: PublishedProxyData and BundleInfo are initialized
* @tc.step:
*   1. Create ProxyDataNode with allowList=["ALL"] (uppercase)
*   2. Create BundleInfo with different tokenId and appIdentifier
*   3. Call VerifyPermission, expect return false (uppercase "ALL" is not wildcard)
* @tc.expect:
*   1. Return false because "ALL" (uppercase) is treated as regular appIdentifier
*/
HWTEST_F(DataShareProxyDataMgrTest, VerifyPermission004, TestSize.Level1)
{
    ZLOGI("DataShareProxyDataMgrTest VerifyPermission004 start");
    // allowList=["ALL"] - uppercase, should NOT work as wildcard
    ProxyDataNode data;
    data.tokenId = 1001;
    data.proxyData.uri = "datashareproxy://com.test.publisher/config";
    data.proxyData.value = "test_value";
    data.proxyData.allowList = {"ALL"};  // Uppercase - not a wildcard

    BundleInfo callerBundleInfo;
    callerBundleInfo.bundleName = "com.other.subscriber";
    callerBundleInfo.appIdentifier = "9999999999999999999";
    callerBundleInfo.userId = 100;
    callerBundleInfo.tokenId = 2002;

    bool result = PublishedProxyData::VerifyPermission(callerBundleInfo, data);
    EXPECT_FALSE(result);
    ZLOGI("DataShareProxyDataMgrTest VerifyPermission004 end");
}

/**
* @tc.name: VerifyPermission005
* @tc.desc: Verify VerifyPermission behavior with allowList=["All"] (mixed case - case sensitive)
* @tc.type: FUNC
* @tc.precon: PublishedProxyData and BundleInfo are initialized
* @tc.step:
*   1. Create ProxyDataNode with allowList=["All"] (mixed case)
*   2. Create BundleInfo with different tokenId and appIdentifier
*   3. Call VerifyPermission, expect return false (mixed case "All" is not wildcard)
* @tc.expect:
*   1. Return false because "All" (mixed case) is treated as regular appIdentifier
*/
HWTEST_F(DataShareProxyDataMgrTest, VerifyPermission005, TestSize.Level1)
{
    ZLOGI("DataShareProxyDataMgrTest VerifyPermission005 start");
    // allowList=["All"] - mixed case, should NOT work as wildcard
    ProxyDataNode data;
    data.tokenId = 1001;
    data.proxyData.uri = "datashareproxy://com.test.publisher/config";
    data.proxyData.value = "test_value";
    data.proxyData.allowList = {"All"};  // Mixed case - not a wildcard

    BundleInfo callerBundleInfo;
    callerBundleInfo.bundleName = "com.other.subscriber";
    callerBundleInfo.appIdentifier = "9999999999999999999";
    callerBundleInfo.userId = 100;
    callerBundleInfo.tokenId = 2002;

    bool result = PublishedProxyData::VerifyPermission(callerBundleInfo, data);
    EXPECT_FALSE(result);
    ZLOGI("DataShareProxyDataMgrTest VerifyPermission005 end");
}

/**
* @tc.name: VerifyPermission006
* @tc.desc: Verify VerifyPermission behavior with empty allowList (private config)
* @tc.type: FUNC
* @tc.precon: PublishedProxyData and BundleInfo are initialized
* @tc.step:
*   1. Create ProxyDataNode with allowList=[] (empty)
*   2. Create BundleInfo with different tokenId (non-publisher)
*   3. Call VerifyPermission, expect return false
* @tc.expect:
*   1. Return false when allowList is empty and caller is not publisher
*/
HWTEST_F(DataShareProxyDataMgrTest, VerifyPermission006, TestSize.Level1)
{
    ZLOGI("DataShareProxyDataMgrTest VerifyPermission006 start");
    // allowList=[] - private config, publisher only
    ProxyDataNode data;
    data.tokenId = 1001;
    data.proxyData.uri = "datashareproxy://com.test.publisher/private";
    data.proxyData.value = "private_value";
    data.proxyData.allowList = {};  // Empty - only publisher can access

    BundleInfo callerBundleInfo;
    callerBundleInfo.bundleName = "com.other.subscriber";
    callerBundleInfo.appIdentifier = "9999999999999999999";
    callerBundleInfo.userId = 100;
    callerBundleInfo.tokenId = 2002;  // Different tokenId (non-publisher)

    bool result = PublishedProxyData::VerifyPermission(callerBundleInfo, data);
    EXPECT_FALSE(result);
    ZLOGI("DataShareProxyDataMgrTest VerifyPermission006 end");
}

/**
* @tc.name: VerifyPermission007
* @tc.desc: Verify VerifyPermission behavior with specific appIdentifier in allowList (match)
* @tc.type: FUNC
* @tc.precon: PublishedProxyData and BundleInfo are initialized
* @tc.step:
*   1. Create ProxyDataNode with allowList=["specific_id"]
*   2. Create BundleInfo with matching appIdentifier
*   3. Call VerifyPermission, expect return true
* @tc.expect:
*   1. Return true when caller appIdentifier matches entry in allowList
*/
HWTEST_F(DataShareProxyDataMgrTest, VerifyPermission007, TestSize.Level1)
{
    ZLOGI("DataShareProxyDataMgrTest VerifyPermission007 start");
    // allowList with specific appIdentifier - match case
    ProxyDataNode data;
    data.tokenId = 1001;
    data.proxyData.uri = "datashareproxy://com.test.publisher/config";
    data.proxyData.value = "test_value";
    data.proxyData.allowList = {"1234567890123456789", "2345678901234567890"};

    BundleInfo callerBundleInfo;
    callerBundleInfo.bundleName = "com.authorized.subscriber";
    callerBundleInfo.appIdentifier = "1234567890123456789";  // Matches first entry
    callerBundleInfo.userId = 100;
    callerBundleInfo.tokenId = 2002;  // Different tokenId (non-publisher)

    bool result = PublishedProxyData::VerifyPermission(callerBundleInfo, data);
    EXPECT_TRUE(result);
    ZLOGI("DataShareProxyDataMgrTest VerifyPermission007 end");
}

/**
* @tc.name: VerifyPermission008
* @tc.desc: Verify VerifyPermission behavior with specific appIdentifier in allowList (no match)
* @tc.type: FUNC
* @tc.precon: PublishedProxyData and BundleInfo are initialized
* @tc.step:
*   1. Create ProxyDataNode with allowList=["specific_id"]
*   2. Create BundleInfo with different appIdentifier (not in list)
*   3. Call VerifyPermission, expect return false
* @tc.expect:
*   1. Return false when caller appIdentifier does not match any entry in allowList
*/
HWTEST_F(DataShareProxyDataMgrTest, VerifyPermission008, TestSize.Level1)
{
    ZLOGI("DataShareProxyDataMgrTest VerifyPermission008 start");
    // allowList with specific appIdentifier - no match case
    ProxyDataNode data;
    data.tokenId = 1001;
    data.proxyData.uri = "datashareproxy://com.test.publisher/config";
    data.proxyData.value = "test_value";
    data.proxyData.allowList = {"1111111111111111111", "2222222222222222222"};

    BundleInfo callerBundleInfo;
    callerBundleInfo.bundleName = "com.unauthorized.subscriber";
    callerBundleInfo.appIdentifier = "9999999999999999999";  // Not in allowList
    callerBundleInfo.userId = 100;
    callerBundleInfo.tokenId = 2002;  // Different tokenId

    bool result = PublishedProxyData::VerifyPermission(callerBundleInfo, data);
    EXPECT_FALSE(result);
    ZLOGI("DataShareProxyDataMgrTest VerifyPermission008 end");
}

/**
* @tc.name: VerifyPermission009
* @tc.desc: Verify VerifyPermission behavior with publisher access and allowList=["all"]
* @tc.type: FUNC
* @tc.precon: PublishedProxyData and BundleInfo are initialized
* @tc.step:
*   1. Create ProxyDataNode with tokenId=1001 and allowList=["all"]
*   2. Create BundleInfo with matching tokenId (publisher)
*   3. Call VerifyPermission, expect return true (publisher always has access)
* @tc.expect:
*   1. Return true when caller is publisher (tokenId match), regardless of allowList
*/
HWTEST_F(DataShareProxyDataMgrTest, VerifyPermission009, TestSize.Level1)
{
    ZLOGI("DataShareProxyDataMgrTest VerifyPermission009 start");
    // Publisher access with allowList=["all"] - should always succeed
    ProxyDataNode data;
    data.tokenId = 1001;
    data.proxyData.uri = "datashareproxy://com.test.publisher/config";
    data.proxyData.value = "test_value";
    data.proxyData.allowList = {"all"};

    BundleInfo callerBundleInfo;
    callerBundleInfo.bundleName = "com.test.publisher";
    callerBundleInfo.appIdentifier = "1234567890123456789";
    callerBundleInfo.userId = 100;
    callerBundleInfo.tokenId = 1001;  // Same as data.tokenId (publisher)

    bool result = PublishedProxyData::VerifyPermission(callerBundleInfo, data);
    EXPECT_TRUE(result);
    ZLOGI("DataShareProxyDataMgrTest VerifyPermission009 end");
}

/**
* @tc.name: VerifyPermission010
* @tc.desc: Verify VerifyPermission behavior with allowList=["all", "ALL"] (lowercase + uppercase)
* @tc.type: FUNC
* @tc.precon: PublishedProxyData and BundleInfo are initialized
* @tc.step:
*   1. Create ProxyDataNode with allowList=["all", "ALL"] (both cases)
*   2. Create BundleInfo with different tokenId and appIdentifier
*   3. Call VerifyPermission, expect return true (lowercase "all" works)
* @tc.expect:
*   1. Return true because lowercase "all" is present, even with uppercase "ALL"
*/
HWTEST_F(DataShareProxyDataMgrTest, VerifyPermission010, TestSize.Level1)
{
    ZLOGI("DataShareProxyDataMgrTest VerifyPermission010 start");
    // allowList=["all", "ALL"] - mixed case, lowercase "all" should work
    ProxyDataNode data;
    data.tokenId = 1001;
    data.proxyData.uri = "datashareproxy://com.test.publisher/config";
    data.proxyData.value = "test_value";
    data.proxyData.allowList = {"all", "ALL"};

    BundleInfo callerBundleInfo;
    callerBundleInfo.bundleName = "com.other.subscriber";
    callerBundleInfo.appIdentifier = "9999999999999999999";
    callerBundleInfo.userId = 100;
    callerBundleInfo.tokenId = 2002;

    bool result = PublishedProxyData::VerifyPermission(callerBundleInfo, data);
    EXPECT_TRUE(result);
    ZLOGI("DataShareProxyDataMgrTest VerifyPermission010 end");
}

// ============================================================================
// Multi-Value Mode Unit Tests
// ============================================================================

/**
 * @tc.name: CheckValueAndTotalLimits001
 * @tc.desc: Verify single value within limit and total within limit returns SUCCESS
 * @tc.type: FUNC
 * @tc.step:
 *   1. String of 100 chars, currentTotal=0, maxValueLength=4096 -> SUCCESS
 *   2. String of 4096 chars, currentTotal=0, maxValueLength=4096 -> SUCCESS (exact boundary)
 *   3. String of 96 chars, currentTotal=4000, maxValueLength=4096 -> SUCCESS (total=4096)
 */
HWTEST_F(DataShareProxyDataMgrTest, CheckValueAndTotalLimits001, TestSize.Level1)
{
    ZLOGI("CheckValueAndTotalLimits001 start");
    DataProxyValue val100 = std::string(100, 'a');
    EXPECT_EQ(PublishedProxyData::CheckValueAndTotalLimits(val100, 0, 4096), OHOS::DataShare::SUCCESS);

    DataProxyValue val4096 = std::string(4096, 'a');
    EXPECT_EQ(PublishedProxyData::CheckValueAndTotalLimits(val4096, 0, 4096), OHOS::DataShare::SUCCESS);

    DataProxyValue val96 = std::string(96, 'a');
    EXPECT_EQ(PublishedProxyData::CheckValueAndTotalLimits(val96, 4000, 4096), OHOS::DataShare::SUCCESS);
    ZLOGI("CheckValueAndTotalLimits001 end");
}

/**
 * @tc.name: CheckValueAndTotalLimits002
 * @tc.desc: Verify OVER_LIMIT when value or total exceeds limits
 * @tc.type: FUNC
 * @tc.step:
 *   1. String of 4097 chars -> OVER_LIMIT (exceeds MAX_SINGLE_MULTIVALUE_LENGTH)
 *   2. String of 100 chars with currentTotal=4000 -> OVER_LIMIT (4100 > 4096)
 *   3. String of 4096 chars with currentTotal=1 -> OVER_LIMIT (4097 > 4096)
 */
HWTEST_F(DataShareProxyDataMgrTest, CheckValueAndTotalLimits002, TestSize.Level1)
{
    ZLOGI("CheckValueAndTotalLimits002 start");
    DataProxyValue val4097 = std::string(4097, 'a');
    EXPECT_EQ(PublishedProxyData::CheckValueAndTotalLimits(val4097, 0, 4096), OVER_LIMIT);

    DataProxyValue val100 = std::string(100, 'a');
    EXPECT_EQ(PublishedProxyData::CheckValueAndTotalLimits(val100, 4000, 4096), OVER_LIMIT);

    DataProxyValue val4096 = std::string(4096, 'a');
    EXPECT_EQ(PublishedProxyData::CheckValueAndTotalLimits(val4096, 1, 4096), OVER_LIMIT);
    ZLOGI("CheckValueAndTotalLimits002 end");
}

/**
 * @tc.name: CheckValueAndTotalLimits003
 * @tc.desc: Verify limits with MAX_LENGTH_100K configuration
 * @tc.type: FUNC
 * @tc.step:
 *   1. String 4096 chars, total=98000, max=102400 -> SUCCESS (102096 <= 102400)
 *   2. String 4096 chars, total=99000, max=102400 -> OVER_LIMIT (103096 > 102400)
 */
HWTEST_F(DataShareProxyDataMgrTest, CheckValueAndTotalLimits003, TestSize.Level1)
{
    ZLOGI("CheckValueAndTotalLimits003 start");
    DataProxyValue val4096 = std::string(4096, 'a');
    EXPECT_EQ(PublishedProxyData::CheckValueAndTotalLimits(val4096, 98000, 102400), OHOS::DataShare::SUCCESS);

    DataProxyValue val4096b = std::string(4096, 'a');
    EXPECT_EQ(PublishedProxyData::CheckValueAndTotalLimits(val4096b, 99000, 102400), OVER_LIMIT);
    ZLOGI("CheckValueAndTotalLimits003 end");
}

/**
 * @tc.name: CanInsertMultiValues001
 * @tc.desc: Verify publisher and trusted app can insert
 * @tc.type: FUNC
 * @tc.step:
 *   1. Publisher (tokenId match) with empty trustProviders -> true
 *   2. Non-publisher with appIdentifier in trustProviders -> true
 *   3. Non-publisher with trustProviders=["all"] -> true
 */
HWTEST_F(DataShareProxyDataMgrTest, CanInsertMultiValues001, TestSize.Level1)
{
    ZLOGI("CanInsertMultiValues001 start");
    ProxyDataNode data;
    data.tokenId = 1001;
    data.proxyData.trustProviders = {};

    BundleInfo publisher;
    publisher.tokenId = 1001;
    publisher.appIdentifier = "app1";
    EXPECT_TRUE(PublishedProxyData::CanInsertMultiValues(publisher, data));

    data.proxyData.trustProviders = {"app2", "app3"};
    BundleInfo trustedApp;
    trustedApp.tokenId = 2002;
    trustedApp.appIdentifier = "app2";
    EXPECT_TRUE(PublishedProxyData::CanInsertMultiValues(trustedApp, data));

    data.proxyData.trustProviders = {"all"};
    BundleInfo anyApp;
    anyApp.tokenId = 3003;
    anyApp.appIdentifier = "random_app";
    EXPECT_TRUE(PublishedProxyData::CanInsertMultiValues(anyApp, data));
    ZLOGI("CanInsertMultiValues001 end");
}

/**
 * @tc.name: CanInsertMultiValues002
 * @tc.desc: Verify non-trusted and non-publisher cannot insert
 * @tc.type: FUNC
 * @tc.step:
 *   1. Non-publisher not in trustProviders -> false
 *   2. Non-publisher with empty trustProviders -> false
 */
HWTEST_F(DataShareProxyDataMgrTest, CanInsertMultiValues002, TestSize.Level1)
{
    ZLOGI("CanInsertMultiValues002 start");
    ProxyDataNode data;
    data.tokenId = 1001;
    data.proxyData.trustProviders = {"app2"};

    BundleInfo untrustedApp;
    untrustedApp.tokenId = 2002;
    untrustedApp.appIdentifier = "app3";
    EXPECT_FALSE(PublishedProxyData::CanInsertMultiValues(untrustedApp, data));

    data.proxyData.trustProviders = {};
    BundleInfo nonPublisher;
    nonPublisher.tokenId = 2002;
    nonPublisher.appIdentifier = "app1";
    EXPECT_FALSE(PublishedProxyData::CanInsertMultiValues(nonPublisher, data));
    ZLOGI("CanInsertMultiValues002 end");
}

/**
 * @tc.name: CanModifyMultiValue001
 * @tc.desc: Verify publisher and key owner can modify
 * @tc.type: FUNC
 * @tc.step:
 *   1. Publisher (tokenId match) can modify any key -> true
 *   2. Key owner (appIdentifier match) can modify own key -> true
 *   3. Non-owner non-publisher cannot modify -> false
 *   4. Key not found -> false
 */
HWTEST_F(DataShareProxyDataMgrTest, CanModifyMultiValue001, TestSize.Level1)
{
    ZLOGI("CanModifyMultiValue001 start");
    ProxyDataNode data;
    data.tokenId = 1001;
    data.proxyData.multiValues["app1"]["key1"] = std::string("v");

    BundleInfo publisher;
    publisher.tokenId = 1001;
    publisher.appIdentifier = "app_other";
    EXPECT_TRUE(PublishedProxyData::CanModifyMultiValue(data, "key1", publisher));

    BundleInfo owner;
    owner.tokenId = 2002;
    owner.appIdentifier = "app1";
    EXPECT_TRUE(PublishedProxyData::CanModifyMultiValue(data, "key1", owner));

    BundleInfo stranger;
    stranger.tokenId = 2002;
    stranger.appIdentifier = "app2";
    EXPECT_FALSE(PublishedProxyData::CanModifyMultiValue(data, "key1", stranger));

    EXPECT_FALSE(PublishedProxyData::CanModifyMultiValue(data, "key_nonexistent", publisher));
    ZLOGI("CanModifyMultiValue001 end");
}

/**
 * @tc.name: IsConfigCompatible001
 * @tc.desc: Verify mode compatibility matrix for all ProxyDataUpsertMode combinations
 * @tc.type: FUNC
 * @tc.step:
 *   1. NORMAL_PUBLISH on non-multi -> true, on multi -> false
 *   2. PUBLISH_MULTIVALUES on non-multi -> true, on multi -> true
 *   3. PUT_MULTIVALUES on non-multi -> false, on multi -> true
 *   4. REMOVE_MULTIVALUES on non-multi -> false, on multi -> true
 */
HWTEST_F(DataShareProxyDataMgrTest, IsConfigCompatible001, TestSize.Level1)
{
    ZLOGI("IsConfigCompatible001 start");
    EXPECT_TRUE(PublishedProxyData::IsConfigCompatible(NORMAL_PUBLISH, false));
    EXPECT_FALSE(PublishedProxyData::IsConfigCompatible(NORMAL_PUBLISH, true));

    EXPECT_TRUE(PublishedProxyData::IsConfigCompatible(PUBLISH_MULTIVALUES, false));
    EXPECT_TRUE(PublishedProxyData::IsConfigCompatible(PUBLISH_MULTIVALUES, true));

    EXPECT_FALSE(PublishedProxyData::IsConfigCompatible(PUT_MULTIVALUES, false));
    EXPECT_TRUE(PublishedProxyData::IsConfigCompatible(PUT_MULTIVALUES, true));

    EXPECT_FALSE(PublishedProxyData::IsConfigCompatible(REMOVE_MULTIVALUES, false));
    EXPECT_TRUE(PublishedProxyData::IsConfigCompatible(REMOVE_MULTIVALUES, true));
    ZLOGI("IsConfigCompatible001 end");
}

/**
 * @tc.name: BuildInitMultiValues001
 * @tc.desc: Verify BuildInitMultiValues with empty multiValues sets flags correctly
 * @tc.type: FUNC
 * @tc.step:
 *   1. Create DataShareProxyData with empty multiValues_, maxValueLength=4K
 *   2. Call BuildInitMultiValues("com.test.publisher")
 *   3. Verify SUCCESS, isMultiValues_=true, value_="", multiValues_ still empty
 */
HWTEST_F(DataShareProxyDataMgrTest, BuildInitMultiValues001, TestSize.Level1)
{
    ZLOGI("BuildInitMultiValues001 start");
    DataShareProxyData data;
    data.multiValues_.clear();
    data.maxValueLength_ = DataProxyMaxValueLength::MAX_LENGTH_4K;

    int32_t ret = PublishedProxyData::BuildInitMultiValues(data, "com.test.publisher");
    EXPECT_EQ(ret, OHOS::DataShare::SUCCESS);
    EXPECT_TRUE(data.isMultiValues_);
    EXPECT_EQ(std::get<std::string>(data.value_), "");
    EXPECT_TRUE(data.multiValues_.empty());
    ZLOGI("BuildInitMultiValues001 end");
}

/**
 * @tc.name: BuildInitMultiValues002
 * @tc.desc: Verify placeholder merge and size validation
 * @tc.type: FUNC
 * @tc.step:
 *   1. Set multiValues under "appIdentifier" placeholder with 2 keys totaling < 4096
 *   2. Call BuildInitMultiValues, expect SUCCESS
 *   3. Verify data merged under real appIdentifier, placeholder gone
 *   4. Set oversized values (3000 + 2000 > 4096), expect OVER_LIMIT
 */
HWTEST_F(DataShareProxyDataMgrTest, BuildInitMultiValues002, TestSize.Level1)
{
    ZLOGI("BuildInitMultiValues002 start");
    DataShareProxyData data;
    data.multiValues_["appIdentifier"]["1"] = std::string("v1");
    data.multiValues_["appIdentifier"]["2"] = std::string("v2");
    data.maxValueLength_ = DataProxyMaxValueLength::MAX_LENGTH_4K;

    int32_t ret = PublishedProxyData::BuildInitMultiValues(data, "com.test.publisher");
    EXPECT_EQ(ret, OHOS::DataShare::SUCCESS);
    EXPECT_EQ(data.multiValues_.size(), 1u);
    EXPECT_EQ(data.multiValues_.count("com.test.publisher"), 1u);
    EXPECT_EQ(data.multiValues_["com.test.publisher"].size(), 2u);

    DataShareProxyData overData;
    overData.multiValues_["appIdentifier"]["1"] = std::string(3000, 'a');
    overData.multiValues_["appIdentifier"]["2"] = std::string(2000, 'b');
    overData.maxValueLength_ = DataProxyMaxValueLength::MAX_LENGTH_4K;
    EXPECT_EQ(PublishedProxyData::BuildInitMultiValues(overData, "com.test.publisher"), OVER_LIMIT);
    ZLOGI("BuildInitMultiValues002 end");
}

/**
 * @tc.name: BuildInitMultiValues003
 * @tc.desc: Verify total size exactly at boundary succeeds
 * @tc.type: FUNC
 * @tc.step:
 *   1. Set multiValues totaling exactly 4096 bytes (2000 + 2096)
 *   2. Call BuildInitMultiValues, expect SUCCESS
 *   3. Verify merged data is under real appIdentifier
 */
HWTEST_F(DataShareProxyDataMgrTest, BuildInitMultiValues003, TestSize.Level1)
{
    ZLOGI("BuildInitMultiValues003 start");
    DataShareProxyData data;
    data.multiValues_["appIdentifier"]["1"] = std::string(2000, 'a');
    data.multiValues_["appIdentifier"]["2"] = std::string(2096, 'b');
    data.maxValueLength_ = DataProxyMaxValueLength::MAX_LENGTH_4K;

    int32_t ret = PublishedProxyData::BuildInitMultiValues(data, "com.test.publisher");
    EXPECT_EQ(ret, OHOS::DataShare::SUCCESS);
    EXPECT_EQ(data.multiValues_["com.test.publisher"].size(), 2u);
    EXPECT_EQ(std::get<std::string>(data.multiValues_["com.test.publisher"]["1"]).size(), 2000u);
    ZLOGI("BuildInitMultiValues003 end");
}

/**
 * @tc.name: BuildMultiValuesAfterPut001
 * @tc.desc: Verify insert new key, update existing key, and new appIdentifier creation
 * @tc.type: FUNC
 * @tc.step:
 *   1. Insert new key "k2" into existing app1 -> both k1 and k2 present
 *   2. Update existing key "k1" -> value overwritten
 *   3. Insert into new appIdentifier "app2" -> both apps present
 */
HWTEST_F(DataShareProxyDataMgrTest, BuildMultiValuesAfterPut001, TestSize.Level1)
{
    ZLOGI("BuildMultiValuesAfterPut001 start");
    ProxyDataNode existing;
    existing.proxyData.uri = "datashareproxy://com.test/test";
    existing.proxyData.isMultiValues = true;
    existing.proxyData.maxValueLength = DataProxyMaxValueLength::MAX_LENGTH_4K;
    existing.proxyData.multiValues["app1"]["k1"] = std::string("old");

    BundleInfo caller1;
    caller1.appIdentifier = "app1";
    auto r1 = PublishedProxyData::BuildMultiValuesAfterPut(
        existing, "k2", DataProxyValue(std::string("new")), caller1);
    EXPECT_EQ(r1.multiValues_["app1"].size(), 2u);
    EXPECT_EQ(std::get<std::string>(r1.multiValues_["app1"]["k2"]), "new");

    auto r2 = PublishedProxyData::BuildMultiValuesAfterPut(
        existing, "k1", DataProxyValue(std::string("updated")), caller1);
    EXPECT_EQ(std::get<std::string>(r2.multiValues_["app1"]["k1"]), "updated");

    BundleInfo caller2;
    caller2.appIdentifier = "app2";
    auto r3 = PublishedProxyData::BuildMultiValuesAfterPut(
        existing, "k2", DataProxyValue(std::string("v2")), caller2);
    EXPECT_EQ(r3.multiValues_.size(), 2u);
    EXPECT_EQ(std::get<std::string>(r3.multiValues_["app2"]["k2"]), "v2");
    ZLOGI("BuildMultiValuesAfterPut001 end");
}

/**
 * @tc.name: BuildMultiValuesAfterRemove001
 * @tc.desc: Verify remove key, cross-app isolation, and last-key cleanup
 * @tc.type: FUNC
 * @tc.step:
 *   1. Remove "k1" from app1 with 2 keys -> k2 remains
 *   2. Remove from app1 does not affect app2's data
 *   3. Remove last key from app1 -> app1's map becomes empty
 */
HWTEST_F(DataShareProxyDataMgrTest, BuildMultiValuesAfterRemove001, TestSize.Level1)
{
    ZLOGI("BuildMultiValuesAfterRemove001 start");
    ProxyDataNode existing;
    existing.proxyData.uri = "datashareproxy://com.test/test";
    existing.proxyData.isMultiValues = true;
    existing.proxyData.maxValueLength = DataProxyMaxValueLength::MAX_LENGTH_4K;
    existing.proxyData.multiValues["app1"]["k1"] = std::string("v1");
    existing.proxyData.multiValues["app1"]["k2"] = std::string("v2");

    BundleInfo caller1;
    caller1.appIdentifier = "app1";
    auto r1 = PublishedProxyData::BuildMultiValuesAfterRemove(existing, "k1", caller1);
    EXPECT_EQ(r1.multiValues_["app1"].size(), 1u);
    EXPECT_EQ(r1.multiValues_["app1"].count("k1"), 0u);

    existing.proxyData.multiValues["app2"]["k3"] = std::string("v3");
    auto r2 = PublishedProxyData::BuildMultiValuesAfterRemove(existing, "k1", caller1);
    EXPECT_EQ(r2.multiValues_["app2"].size(), 1u);
    EXPECT_EQ(std::get<std::string>(r2.multiValues_["app2"]["k3"]), "v3");

    ProxyDataNode singleKey;
    singleKey.proxyData.multiValues["app1"]["k1"] = std::string("v1");
    auto r3 = PublishedProxyData::BuildMultiValuesAfterRemove(singleKey, "k1", caller1);
    EXPECT_TRUE(r3.multiValues_["app1"].empty());
    ZLOGI("BuildMultiValuesAfterRemove001 end");
}

/**
 * @tc.name: BuildMultiValuesAfterRemove002
 * @tc.desc: Verify metadata preservation after remove
 * @tc.type: FUNC
 * @tc.step:
 *   1. Set full metadata (uri, allowList, trustProviders, maxValueLength=100K)
 *   2. Call BuildMultiValuesAfterRemove
 *   3. Verify all metadata copied, isMultiValues_=true, value_=""
 */
HWTEST_F(DataShareProxyDataMgrTest, BuildMultiValuesAfterRemove002, TestSize.Level1)
{
    ZLOGI("BuildMultiValuesAfterRemove002 start");
    ProxyDataNode existing;
    existing.proxyData.uri = "datashareproxy://com.test/test";
    existing.proxyData.allowList = {"app2", "app3"};
    existing.proxyData.trustProviders = {"app2"};
    existing.proxyData.isMultiValues = true;
    existing.proxyData.maxValueLength = DataProxyMaxValueLength::MAX_LENGTH_100K;
    existing.proxyData.multiValues["app1"]["k1"] = std::string("v1");

    BundleInfo caller;
    caller.appIdentifier = "app1";
    auto result = PublishedProxyData::BuildMultiValuesAfterRemove(existing, "k1", caller);

    EXPECT_EQ(result.uri_, "datashareproxy://com.test/test");
    EXPECT_EQ(result.allowList_.size(), 2u);
    EXPECT_EQ(result.trustProviders_.size(), 1u);
    EXPECT_TRUE(result.isMultiValues_);
    EXPECT_EQ(result.maxValueLength_, DataProxyMaxValueLength::MAX_LENGTH_100K);
    EXPECT_EQ(std::get<std::string>(result.value_), "");
    ZLOGI("BuildMultiValuesAfterRemove002 end");
}

/**
 * @tc.name: CheckAndCorrectProxyData006
 * @tc.desc: Verify CheckAndCorrectProxyData with multi-value modes and MAX_LENGTH_100K
 * @tc.type: FUNC
 * @tc.step:
 *   1. PUBLISH_MULTIVALUES mode with valid data -> true
 *   2. PUT_MULTIVALUES mode with valid data -> true
 *   3. MAX_LENGTH_100K with string=102400 -> true, string=102401 -> false
 */
HWTEST_F(DataShareProxyDataMgrTest, CheckAndCorrectProxyData006, TestSize.Level1)
{
    ZLOGI("CheckAndCorrectProxyData006 start");
    DataShareProxyData proxyData;
    proxyData.uri_ = "datashareproxy://com.test/test";
    proxyData.value_ = "";
    proxyData.allowList_ = {"app1"};
    proxyData.isMultiValues_ = true;

    DataProxyConfig config4k;
    config4k.type_ = DataProxyType::SHARED_CONFIG;
    config4k.maxValueLength_ = DataProxyMaxValueLength::MAX_LENGTH_4K;
    EXPECT_TRUE(PublishedProxyData::CheckAndCorrectProxyData(proxyData, config4k, PUBLISH_MULTIVALUES));
    EXPECT_TRUE(PublishedProxyData::CheckAndCorrectProxyData(proxyData, config4k, PUT_MULTIVALUES));

    DataProxyConfig config100k;
    config100k.type_ = DataProxyType::SHARED_CONFIG;
    config100k.maxValueLength_ = DataProxyMaxValueLength::MAX_LENGTH_100K;
    proxyData.value_ = std::string(102400, 'a');
    EXPECT_TRUE(PublishedProxyData::CheckAndCorrectProxyData(proxyData, config100k));
    proxyData.value_ = std::string(102401, 'a');
    EXPECT_FALSE(PublishedProxyData::CheckAndCorrectProxyData(proxyData, config100k));
    ZLOGI("CheckAndCorrectProxyData006 end");
}

/**
 * @tc.name: CheckAndCorrectProxyData007
 * @tc.desc: Verify CheckAndCorrectProxyData sanitizes oversized trustProviders entries
 * @tc.type: FUNC
 * @tc.step:
 *   1. Set trustProviders with one entry exceeding APPIDENTIFIER_MAX_SIZE
 *   2. Call CheckAndCorrectProxyData -> true
 *   3. Verify oversized entry removed, valid entries preserved (size=2)
 */
HWTEST_F(DataShareProxyDataMgrTest, CheckAndCorrectProxyData007, TestSize.Level1)
{
    ZLOGI("CheckAndCorrectProxyData007 start");
    DataShareProxyData proxyData;
    proxyData.uri_ = "datashareproxy://com.test/test";
    proxyData.value_ = "value";
    proxyData.allowList_ = {"app1"};
    proxyData.trustProviders_ = {
        "app1",
        std::string(APPIDENTIFIER_MAX_SIZE + 1, 'x'),
        "app2"
    };

    DataProxyConfig config;
    config.type_ = DataProxyType::SHARED_CONFIG;
    config.maxValueLength_ = DataProxyMaxValueLength::MAX_LENGTH_4K;

    bool result = PublishedProxyData::CheckAndCorrectProxyData(proxyData, config);
    EXPECT_TRUE(result);
    EXPECT_EQ(proxyData.trustProviders_.size(), 2u);
    EXPECT_EQ(proxyData.trustProviders_[0], "app1");
    EXPECT_EQ(proxyData.trustProviders_[1], "app2");
    ZLOGI("CheckAndCorrectProxyData007 end");
}

// ============================================================================
// GetValueLength Unit Tests
// ============================================================================

/**
 * @tc.name: GetValueLength001
 * @tc.desc: Verify GetValueLength with int64_t values
 * @tc.type: FUNC
 * @tc.step:
 *   1. int64_t 0 -> length of "0" = 1
 *   2. int64_t 12345 -> length of "12345" = 5
 *   3. int64_t -999 -> length of "-999" = 4
 *   4. int64_t INT64_MAX -> length of its string representation
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, GetValueLength001, TestSize.Level1)
{
    ZLOGI("GetValueLength001 start");
    EXPECT_EQ(PublishedProxyData::GetValueLength(DataProxyValue(int64_t(0))), 1u);
    EXPECT_EQ(PublishedProxyData::GetValueLength(DataProxyValue(int64_t(12345))), 5u);
    EXPECT_EQ(PublishedProxyData::GetValueLength(DataProxyValue(int64_t(-999))), 4u);
    EXPECT_EQ(PublishedProxyData::GetValueLength(DataProxyValue(int64_t(INT64_MAX))),
        std::to_string(INT64_MAX).size());
    ZLOGI("GetValueLength001 end");
}

/**
 * @tc.name: GetValueLength002
 * @tc.desc: Verify GetValueLength with double values
 * @tc.type: FUNC
 * @tc.step:
 *   1. double 3.14 -> length of std::to_string(3.14)
 *   2. double 0.0 -> length of std::to_string(0.0)
 *   3. double -1.5 -> length of std::to_string(-1.5)
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, GetValueLength002, TestSize.Level1)
{
    ZLOGI("GetValueLength002 start");
    EXPECT_EQ(PublishedProxyData::GetValueLength(DataProxyValue(double(3.14))),
        std::to_string(3.14).size());
    EXPECT_EQ(PublishedProxyData::GetValueLength(DataProxyValue(double(0.0))),
        std::to_string(0.0).size());
    EXPECT_EQ(PublishedProxyData::GetValueLength(DataProxyValue(double(-1.5))),
        std::to_string(-1.5).size());
    ZLOGI("GetValueLength002 end");
}

/**
 * @tc.name: GetValueLength003
 * @tc.desc: Verify GetValueLength with string values
 * @tc.type: FUNC
 * @tc.step:
 *   1. Empty string -> 0
 *   2. Short string "hello" -> 5
 *   3. Long string of 1000 chars -> 1000
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, GetValueLength003, TestSize.Level1)
{
    ZLOGI("GetValueLength003 start");
    EXPECT_EQ(PublishedProxyData::GetValueLength(DataProxyValue(std::string(""))), 0u);
    EXPECT_EQ(PublishedProxyData::GetValueLength(DataProxyValue(std::string("hello"))), 5u);
    EXPECT_EQ(PublishedProxyData::GetValueLength(DataProxyValue(std::string(1000, 'x'))), 1000u);
    ZLOGI("GetValueLength003 end");
}

/**
 * @tc.name: GetValueLength004
 * @tc.desc: Verify GetValueLength with bool values
 * @tc.type: FUNC
 * @tc.step:
 *   1. bool true -> 4 (length of "true")
 *   2. bool false -> 5 (length of "false")
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, GetValueLength004, TestSize.Level1)
{
    ZLOGI("GetValueLength004 start");
    EXPECT_EQ(PublishedProxyData::GetValueLength(DataProxyValue(true)), 4u);
    EXPECT_EQ(PublishedProxyData::GetValueLength(DataProxyValue(false)), 5u);
    ZLOGI("GetValueLength004 end");
}

// ============================================================================
// CalculateCurrentTotal Unit Tests
// ============================================================================

/**
 * @tc.name: CalculateCurrentTotal001
 * @tc.desc: Verify CalculateCurrentTotal with empty multiValues returns 0
 * @tc.type: FUNC
 * @tc.step:
 *   1. Create ProxyDataNode with empty multiValues
 *   2. Call CalculateCurrentTotal, expect 0
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, CalculateCurrentTotal001, TestSize.Level1)
{
    ZLOGI("CalculateCurrentTotal001 start");
    ProxyDataNode data;
    EXPECT_EQ(PublishedProxyData::CalculateCurrentTotal(data), 0u);
    ZLOGI("CalculateCurrentTotal001 end");
}

/**
 * @tc.name: CalculateCurrentTotal002
 * @tc.desc: Verify CalculateCurrentTotal with single app and single key
 * @tc.type: FUNC
 * @tc.step:
 *   1. Set multiValues["app1"]["k1"] = "hello" (5 bytes)
 *   2. Call CalculateCurrentTotal, expect 5
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, CalculateCurrentTotal002, TestSize.Level1)
{
    ZLOGI("CalculateCurrentTotal002 start");
    ProxyDataNode data;
    data.proxyData.multiValues["app1"]["k1"] = std::string("hello");
    EXPECT_EQ(PublishedProxyData::CalculateCurrentTotal(data), 5u);
    ZLOGI("CalculateCurrentTotal002 end");
}

/**
 * @tc.name: CalculateCurrentTotal003
 * @tc.desc: Verify CalculateCurrentTotal with multiple apps, multiple keys, mixed types
 * @tc.type: FUNC
 * @tc.step:
 *   1. app1: k1="abc"(3) + k2=int64_t(42)->"42"(2) = 5
 *   2. app2: k3=bool(true)->4 + k4=string(10,'x')->10 = 14
 *   3. Total = 5 + 14 = 19
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, CalculateCurrentTotal003, TestSize.Level1)
{
    ZLOGI("CalculateCurrentTotal003 start");
    ProxyDataNode data;
    data.proxyData.multiValues["app1"]["k1"] = std::string("abc");
    data.proxyData.multiValues["app1"]["k2"] = int64_t(42);
    data.proxyData.multiValues["app2"]["k3"] = true;
    data.proxyData.multiValues["app2"]["k4"] = std::string(10, 'x');
    EXPECT_EQ(PublishedProxyData::CalculateCurrentTotal(data), 19u);
    ZLOGI("CalculateCurrentTotal003 end");
}

// ============================================================================
// CheckValueAndTotalLimits Additional Tests (non-string types)
// ============================================================================

/**
 * @tc.name: CheckValueAndTotalLimits004
 * @tc.desc: Verify int64_t values always pass single-value check (length < 4096)
 * @tc.type: FUNC
 * @tc.step:
 *   1. int64_t 0, currentTotal=0, max=4096 -> SUCCESS
 *   2. int64_t INT64_MAX, currentTotal=0, max=4096 -> SUCCESS
 *   3. int64_t -1, currentTotal=4090, max=4096 -> SUCCESS (total 4093 <= 4096)
 *   4. int64_t 123, currentTotal=4096, max=4096 -> OVER_LIMIT (total 4099 > 4096)
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, CheckValueAndTotalLimits004, TestSize.Level1)
{
    ZLOGI("CheckValueAndTotalLimits004 start");
    EXPECT_EQ(PublishedProxyData::CheckValueAndTotalLimits(
        DataProxyValue(int64_t(0)), 0, 4096), OHOS::DataShare::SUCCESS);
    EXPECT_EQ(PublishedProxyData::CheckValueAndTotalLimits(
        DataProxyValue(int64_t(INT64_MAX)), 0, 4096), OHOS::DataShare::SUCCESS);
    EXPECT_EQ(PublishedProxyData::CheckValueAndTotalLimits(
        DataProxyValue(int64_t(-1)), 4090, 4096), OHOS::DataShare::SUCCESS);
    EXPECT_EQ(PublishedProxyData::CheckValueAndTotalLimits(
        DataProxyValue(int64_t(123)), 4096, 4096), OVER_LIMIT);
    ZLOGI("CheckValueAndTotalLimits004 end");
}

/**
 * @tc.name: CheckValueAndTotalLimits005
 * @tc.desc: Verify double values always pass single-value check (length < 4096)
 * @tc.type: FUNC
 * @tc.step:
 *   1. double 3.14, currentTotal=0, max=4096 -> SUCCESS
 *   2. double 0.0, currentTotal=4092, max=4096 -> SUCCESS
 *   3. double 1.0, currentTotal=4096, max=4096 -> OVER_LIMIT (exceeds total)
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, CheckValueAndTotalLimits005, TestSize.Level1)
{
    ZLOGI("CheckValueAndTotalLimits005 start");
    EXPECT_EQ(PublishedProxyData::CheckValueAndTotalLimits(
        DataProxyValue(double(3.14)), 0, 4096), OHOS::DataShare::SUCCESS);
    EXPECT_EQ(PublishedProxyData::CheckValueAndTotalLimits(
        DataProxyValue(double(0.0)), 4092, 4096), OHOS::DataShare::SUCCESS);
    EXPECT_EQ(PublishedProxyData::CheckValueAndTotalLimits(
        DataProxyValue(double(1.0)), 4096, 4096), OVER_LIMIT);
    ZLOGI("CheckValueAndTotalLimits005 end");
}

/**
 * @tc.name: CheckValueAndTotalLimits006
 * @tc.desc: Verify bool values always pass single-value check (4 or 5 bytes < 4096)
 * @tc.type: FUNC
 * @tc.step:
 *   1. bool true (4 bytes), currentTotal=0, max=4096 -> SUCCESS
 *   2. bool false (5 bytes), currentTotal=4091, max=4096 -> SUCCESS
 *   3. bool true, currentTotal=4096, max=4096 -> OVER_LIMIT (4+4096 > 4096)
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, CheckValueAndTotalLimits006, TestSize.Level1)
{
    ZLOGI("CheckValueAndTotalLimits006 start");
    EXPECT_EQ(PublishedProxyData::CheckValueAndTotalLimits(
        DataProxyValue(true), 0, 4096), OHOS::DataShare::SUCCESS);
    EXPECT_EQ(PublishedProxyData::CheckValueAndTotalLimits(
        DataProxyValue(false), 4091, 4096), OHOS::DataShare::SUCCESS);
    EXPECT_EQ(PublishedProxyData::CheckValueAndTotalLimits(
        DataProxyValue(true), 4096, 4096), OVER_LIMIT);
    ZLOGI("CheckValueAndTotalLimits006 end");
}

/**
 * @tc.name: CheckValueAndTotalLimits007
 * @tc.desc: Verify empty string passes single-value check but contributes 0 to total
 * @tc.type: FUNC
 * @tc.step:
 *   1. Empty string, currentTotal=0, max=4096 -> SUCCESS (0 <= 4096)
 *   2. Empty string, currentTotal=4096, max=4096 -> SUCCESS (0+4096 <= 4096)
 *   3. String of 4096 chars, currentTotal=0, max=100K -> SUCCESS
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, CheckValueAndTotalLimits007, TestSize.Level1)
{
    ZLOGI("CheckValueAndTotalLimits007 start");
    EXPECT_EQ(PublishedProxyData::CheckValueAndTotalLimits(
        DataProxyValue(std::string("")), 0, 4096), OHOS::DataShare::SUCCESS);
    EXPECT_EQ(PublishedProxyData::CheckValueAndTotalLimits(
        DataProxyValue(std::string("")), 4096, 4096), OHOS::DataShare::SUCCESS);
    EXPECT_EQ(PublishedProxyData::CheckValueAndTotalLimits(
        DataProxyValue(std::string(4096, 'a')), 0, 102400), OHOS::DataShare::SUCCESS);
    ZLOGI("CheckValueAndTotalLimits007 end");
}

// ============================================================================
// CheckAndCorrectProxyData Additional Tests (non-string values, edge cases)
// ============================================================================

/**
 * @tc.name: CheckAndCorrectProxyData008
 * @tc.desc: Verify CheckAndCorrectProxyData with double value type
 * @tc.type: FUNC
 * @tc.step:
 *   1. Set value to double 3.14, maxValueLength=4K -> true
 *   2. Verify maxValueLength_ is set from config
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, CheckAndCorrectProxyData008, TestSize.Level1)
{
    ZLOGI("CheckAndCorrectProxyData008 start");
    DataShareProxyData proxyData;
    proxyData.uri_ = "datashareproxy://com.test/test";
    proxyData.value_ = double(3.14);
    proxyData.allowList_ = {"app1"};

    DataProxyConfig config;
    config.type_ = DataProxyType::SHARED_CONFIG;
    config.maxValueLength_ = DataProxyMaxValueLength::MAX_LENGTH_4K;

    bool result = PublishedProxyData::CheckAndCorrectProxyData(proxyData, config);
    EXPECT_TRUE(result);
    EXPECT_EQ(proxyData.maxValueLength_, DataProxyMaxValueLength::MAX_LENGTH_4K);
    ZLOGI("CheckAndCorrectProxyData008 end");
}

/**
 * @tc.name: CheckAndCorrectProxyData009
 * @tc.desc: Verify CheckAndCorrectProxyData with bool value type
 * @tc.type: FUNC
 * @tc.step:
 *   1. Set value to bool true, maxValueLength=4K -> true
 *   2. Set value to bool false, maxValueLength=100K -> true
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, CheckAndCorrectProxyData009, TestSize.Level1)
{
    ZLOGI("CheckAndCorrectProxyData009 start");
    DataShareProxyData proxyData;
    proxyData.uri_ = "datashareproxy://com.test/test";
    proxyData.value_ = true;
    proxyData.allowList_ = {"app1"};

    DataProxyConfig config;
    config.type_ = DataProxyType::SHARED_CONFIG;
    config.maxValueLength_ = DataProxyMaxValueLength::MAX_LENGTH_4K;
    EXPECT_TRUE(PublishedProxyData::CheckAndCorrectProxyData(proxyData, config));

    proxyData.value_ = false;
    config.maxValueLength_ = DataProxyMaxValueLength::MAX_LENGTH_100K;
    EXPECT_TRUE(PublishedProxyData::CheckAndCorrectProxyData(proxyData, config));
    EXPECT_EQ(proxyData.maxValueLength_, DataProxyMaxValueLength::MAX_LENGTH_100K);
    ZLOGI("CheckAndCorrectProxyData009 end");
}

/**
 * @tc.name: CheckAndCorrectProxyData010
 * @tc.desc: Verify CheckAndCorrectProxyData truncates allowList to ALLOW_LIST_MAX_COUNT
 * @tc.type: FUNC
 * @tc.step:
 *   1. Set allowList with ALLOW_LIST_MAX_COUNT + 5 valid entries
 *   2. Call CheckAndCorrectProxyData -> true
 *   3. Verify allowList truncated to ALLOW_LIST_MAX_COUNT
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, CheckAndCorrectProxyData010, TestSize.Level1)
{
    ZLOGI("CheckAndCorrectProxyData010 start");
    DataShareProxyData proxyData;
    proxyData.uri_ = "datashareproxy://com.test/test";
    proxyData.value_ = "value";
    std::vector<std::string> bigList(static_cast<size_t>(ALLOW_LIST_MAX_COUNT) + 5, "app");
    proxyData.allowList_ = bigList;

    DataProxyConfig config;
    config.type_ = DataProxyType::SHARED_CONFIG;
    config.maxValueLength_ = DataProxyMaxValueLength::MAX_LENGTH_4K;

    bool result = PublishedProxyData::CheckAndCorrectProxyData(proxyData, config);
    EXPECT_TRUE(result);
    EXPECT_EQ(proxyData.allowList_.size(), static_cast<size_t>(ALLOW_LIST_MAX_COUNT));
    ZLOGI("CheckAndCorrectProxyData010 end");
}

/**
 * @tc.name: CheckAndCorrectProxyData011
 * @tc.desc: Verify CheckAndCorrectProxyData with int value type and empty allowList
 * @tc.type: FUNC
 * @tc.step:
 *   1. Set value to int64_t 42, empty allowList, maxValueLength=4K -> true
 *   2. Verify allowList remains empty
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, CheckAndCorrectProxyData011, TestSize.Level1)
{
    ZLOGI("CheckAndCorrectProxyData011 start");
    DataShareProxyData proxyData;
    proxyData.uri_ = "datashareproxy://com.test/test";
    proxyData.value_ = int64_t(42);
    proxyData.allowList_ = {};

    DataProxyConfig config;
    config.type_ = DataProxyType::SHARED_CONFIG;
    config.maxValueLength_ = DataProxyMaxValueLength::MAX_LENGTH_4K;

    bool result = PublishedProxyData::CheckAndCorrectProxyData(proxyData, config);
    EXPECT_TRUE(result);
    EXPECT_TRUE(proxyData.allowList_.empty());
    ZLOGI("CheckAndCorrectProxyData011 end");
}

/**
 * @tc.name: CheckAndCorrectProxyData012
 * @tc.desc: Verify CheckAndCorrectProxyData with string at exact 100K boundary
 * @tc.type: FUNC
 * @tc.step:
 *   1. String of 102400 chars with MAX_LENGTH_100K -> true
 *   2. String of 102401 chars with MAX_LENGTH_100K -> false
 *   3. String of 102400 chars with MAX_LENGTH_4K -> false (exceeds 4K)
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, CheckAndCorrectProxyData012, TestSize.Level1)
{
    ZLOGI("CheckAndCorrectProxyData012 start");
    DataShareProxyData proxyData;
    proxyData.uri_ = "datashareproxy://com.test/test";
    proxyData.allowList_ = {"app1"};

    DataProxyConfig config100k;
    config100k.type_ = DataProxyType::SHARED_CONFIG;
    config100k.maxValueLength_ = DataProxyMaxValueLength::MAX_LENGTH_100K;

    proxyData.value_ = std::string(102400, 'a');
    EXPECT_TRUE(PublishedProxyData::CheckAndCorrectProxyData(proxyData, config100k));

    proxyData.value_ = std::string(102401, 'a');
    EXPECT_FALSE(PublishedProxyData::CheckAndCorrectProxyData(proxyData, config100k));

    DataProxyConfig config4k;
    config4k.type_ = DataProxyType::SHARED_CONFIG;
    config4k.maxValueLength_ = DataProxyMaxValueLength::MAX_LENGTH_4K;
    proxyData.value_ = std::string(102400, 'a');
    EXPECT_FALSE(PublishedProxyData::CheckAndCorrectProxyData(proxyData, config4k));
    ZLOGI("CheckAndCorrectProxyData012 end");
}

// ============================================================================
// BuildInitMultiValues Additional Tests
// ============================================================================

/**
 * @tc.name: BuildInitMultiValues004
 * @tc.desc: Verify single value exceeding 4096 is rejected even when total < maxValueLength(100K)
 * @tc.type: FUNC
 * @tc.step:
 *   1. Single value of 5000 bytes (> 4096 but < 102400), max=100K -> OVER_LIMIT
 *   2. Two values each 4096 (total 8192 < 102400), max=100K -> SUCCESS
 *   3. One value 4097 + one value 100 (total 4197 < 102400), max=100K -> OVER_LIMIT
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, BuildInitMultiValues004, TestSize.Level1)
{
    ZLOGI("BuildInitMultiValues004 start");
    DataShareProxyData overSingle;
    overSingle.multiValues_["placeholder"]["k1"] = std::string(5000, 'a');
    overSingle.maxValueLength_ = DataProxyMaxValueLength::MAX_LENGTH_100K;
    EXPECT_EQ(PublishedProxyData::BuildInitMultiValues(overSingle, "com.test.publisher"), OVER_LIMIT);

    DataShareProxyData validData;
    validData.multiValues_["placeholder"]["k1"] = std::string(4096, 'a');
    validData.multiValues_["placeholder"]["k2"] = std::string(4096, 'b');
    validData.maxValueLength_ = DataProxyMaxValueLength::MAX_LENGTH_100K;
    EXPECT_EQ(PublishedProxyData::BuildInitMultiValues(validData, "com.test.publisher"),
        OHOS::DataShare::SUCCESS);
    EXPECT_EQ(validData.multiValues_["com.test.publisher"].size(), 2u);

    DataShareProxyData mixedData;
    mixedData.multiValues_["placeholder"]["k1"] = std::string(4097, 'a');
    mixedData.multiValues_["placeholder"]["k2"] = std::string(100, 'b');
    mixedData.maxValueLength_ = DataProxyMaxValueLength::MAX_LENGTH_100K;
    EXPECT_EQ(PublishedProxyData::BuildInitMultiValues(mixedData, "com.test.publisher"), OVER_LIMIT);
    ZLOGI("BuildInitMultiValues004 end");
}

/**
 * @tc.name: BuildInitMultiValues005
 * @tc.desc: Verify single value exactly 4096 succeeds under MAX_LENGTH_100K
 * @tc.type: FUNC
 * @tc.step:
 *   1. Single value of 4096 bytes, max=100K -> SUCCESS
 *   2. Verify merged under real appIdentifier, value size = 4096
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, BuildInitMultiValues005, TestSize.Level1)
{
    ZLOGI("BuildInitMultiValues005 start");
    DataShareProxyData data;
    data.multiValues_["placeholder"]["boundary"] = std::string(4096, 'a');
    data.maxValueLength_ = DataProxyMaxValueLength::MAX_LENGTH_100K;

    int32_t ret = PublishedProxyData::BuildInitMultiValues(data, "com.test.publisher");
    EXPECT_EQ(ret, OHOS::DataShare::SUCCESS);
    EXPECT_EQ(data.multiValues_.count("com.test.publisher"), 1u);
    EXPECT_EQ(std::get<std::string>(data.multiValues_["com.test.publisher"]["boundary"]).size(), 4096u);
    ZLOGI("BuildInitMultiValues005 end");
}

/**
 * @tc.name: BuildInitMultiValues006
 * @tc.desc: Verify multiple placeholder groups merge into single appIdentifier
 * @tc.type: FUNC
 * @tc.step:
 *   1. Set multiValues under 3 different placeholder ids
 *   2. Call BuildInitMultiValues, expect SUCCESS
 *   3. Verify all merged under real appIdentifier, placeholders gone
 *   4. Verify total keys = sum of keys from all placeholders
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, BuildInitMultiValues006, TestSize.Level1)
{
    ZLOGI("BuildInitMultiValues006 start");
    DataShareProxyData data;
    data.multiValues_["ph1"]["k1"] = std::string("v1");
    data.multiValues_["ph1"]["k2"] = std::string("v2");
    data.multiValues_["ph2"]["k3"] = std::string("v3");
    data.multiValues_["ph3"]["k4"] = int64_t(42);
    data.maxValueLength_ = DataProxyMaxValueLength::MAX_LENGTH_4K;

    int32_t ret = PublishedProxyData::BuildInitMultiValues(data, "com.test.publisher");
    EXPECT_EQ(ret, OHOS::DataShare::SUCCESS);
    EXPECT_EQ(data.multiValues_.size(), 1u);
    EXPECT_EQ(data.multiValues_.count("com.test.publisher"), 1u);
    EXPECT_EQ(data.multiValues_["com.test.publisher"].size(), 4u);
    EXPECT_EQ(std::get<std::string>(data.multiValues_["com.test.publisher"]["k1"]), "v1");
    EXPECT_EQ(std::get<int64_t>(data.multiValues_["com.test.publisher"]["k4"]), 42);
    EXPECT_EQ(data.multiValues_.count("ph1"), 0u);
    EXPECT_EQ(data.multiValues_.count("ph2"), 0u);
    EXPECT_EQ(data.multiValues_.count("ph3"), 0u);
    ZLOGI("BuildInitMultiValues006 end");
}

/**
 * @tc.name: BuildInitMultiValues007
 * @tc.desc: Verify mixed value types (string, int, double, bool) all pass check
 * @tc.type: FUNC
 * @tc.step:
 *   1. Set 4 values of different types, all within 4096 single limit and 4K total
 *   2. Call BuildInitMultiValues -> SUCCESS
 *   3. Verify all values preserved with correct types after merge
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, BuildInitMultiValues007, TestSize.Level1)
{
    ZLOGI("BuildInitMultiValues007 start");
    DataShareProxyData data;
    data.multiValues_["ph"]["skey"] = std::string("str_val");
    data.multiValues_["ph"]["ikey"] = int64_t(999);
    data.multiValues_["ph"]["dkey"] = double(2.5);
    data.multiValues_["ph"]["bkey"] = true;
    data.maxValueLength_ = DataProxyMaxValueLength::MAX_LENGTH_4K;

    int32_t ret = PublishedProxyData::BuildInitMultiValues(data, "com.test.publisher");
    EXPECT_EQ(ret, OHOS::DataShare::SUCCESS);
    auto &merged = data.multiValues_["com.test.publisher"];
    EXPECT_EQ(merged.size(), 4u);
    EXPECT_EQ(std::get<std::string>(merged["skey"]), "str_val");
    EXPECT_EQ(std::get<int64_t>(merged["ikey"]), 999);
    EXPECT_EQ(std::get<double>(merged["dkey"]), 2.5);
    EXPECT_EQ(std::get<bool>(merged["bkey"]), true);
    ZLOGI("BuildInitMultiValues007 end");
}

/**
 * @tc.name: BuildInitMultiValues008
 * @tc.desc: Verify duplicate keys across placeholders: last one wins (map merge semantics)
 * @tc.type: FUNC
 * @tc.step:
 *   1. Set same key "k1" under two different placeholders with different values
 *   2. Call BuildInitMultiValues -> SUCCESS
 *   3. Verify only one entry for "k1" exists (map merge, last wins)
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, BuildInitMultiValues008, TestSize.Level1)
{
    ZLOGI("BuildInitMultiValues008 start");
    DataShareProxyData data;
    data.multiValues_["ph1"]["k1"] = std::string("first");
    data.multiValues_["ph2"]["k1"] = std::string("second");
    data.maxValueLength_ = DataProxyMaxValueLength::MAX_LENGTH_4K;

    int32_t ret = PublishedProxyData::BuildInitMultiValues(data, "com.test.publisher");
    EXPECT_EQ(ret, OHOS::DataShare::SUCCESS);
    EXPECT_EQ(data.multiValues_["com.test.publisher"].size(), 1u);
    EXPECT_EQ(data.multiValues_.count("com.test.publisher"), 1u);
    ZLOGI("BuildInitMultiValues008 end");
}

/**
 * @tc.name: BuildInitMultiValues009
 * @tc.desc: Verify total exceeds maxValueLength with 100K config and many small values
 * @tc.type: FUNC
 * @tc.step:
 *   1. Set 25 values of 4096 bytes each (total 102400 = exactly MAX_LENGTH_100K) -> SUCCESS
 *   2. Set 26 values of 4096 bytes each (total 106496 > 102400) -> OVER_LIMIT
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, BuildInitMultiValues009, TestSize.Level1)
{
    ZLOGI("BuildInitMultiValues009 start");
    DataShareProxyData exactData;
    for (int i = 0; i < 25; i++) {
        exactData.multiValues_["ph"]["k" + std::to_string(i)] = std::string(4096, 'a');
    }
    exactData.maxValueLength_ = DataProxyMaxValueLength::MAX_LENGTH_100K;
    EXPECT_EQ(PublishedProxyData::BuildInitMultiValues(exactData, "pub"), OHOS::DataShare::SUCCESS);

    DataShareProxyData overData;
    for (int i = 0; i < 26; i++) {
        overData.multiValues_["ph"]["k" + std::to_string(i)] = std::string(4096, 'a');
    }
    overData.maxValueLength_ = DataProxyMaxValueLength::MAX_LENGTH_100K;
    EXPECT_EQ(PublishedProxyData::BuildInitMultiValues(overData, "pub"), OVER_LIMIT);
    ZLOGI("BuildInitMultiValues009 end");
}

/**
 * @tc.name: BuildInitMultiValues010
 * @tc.desc: Verify flags are set correctly when multiValues is non-empty and values are valid
 * @tc.type: FUNC
 * @tc.step:
 *   1. Set one valid value, maxValueLength=4K
 *   2. Call BuildInitMultiValues -> SUCCESS
 *   3. Verify isMultiValues_=true, value_="", multiValues_ under correct appIdentifier
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, BuildInitMultiValues010, TestSize.Level1)
{
    ZLOGI("BuildInitMultiValues010 start");
    DataShareProxyData data;
    data.multiValues_["placeholder"]["key"] = std::string("value");
    data.maxValueLength_ = DataProxyMaxValueLength::MAX_LENGTH_4K;
    data.isMultiValues_ = false;
    data.value_ = "initial";

    int32_t ret = PublishedProxyData::BuildInitMultiValues(data, "com.test.publisher");
    EXPECT_EQ(ret, OHOS::DataShare::SUCCESS);
    EXPECT_TRUE(data.isMultiValues_);
    EXPECT_EQ(std::get<std::string>(data.value_), "");
    EXPECT_EQ(data.multiValues_.count("com.test.publisher"), 1u);
    EXPECT_EQ(data.multiValues_.count("placeholder"), 0u);
    ZLOGI("BuildInitMultiValues010 end");
}

// ============================================================================
// BuildMultiValuesAfterPut Additional Tests
// ============================================================================

/**
 * @tc.name: BuildMultiValuesAfterPut002
 * @tc.desc: Verify metadata preservation after Put operation
 * @tc.type: FUNC
 * @tc.step:
 *   1. Set full metadata (uri, allowList, trustProviders, maxValueLength=100K)
 *   2. Call BuildMultiValuesAfterPut with new key
 *   3. Verify all metadata copied, isMultiValues_=true, value_=""
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, BuildMultiValuesAfterPut002, TestSize.Level1)
{
    ZLOGI("BuildMultiValuesAfterPut002 start");
    ProxyDataNode existing;
    existing.proxyData.uri = "datashareproxy://com.test/test";
    existing.proxyData.allowList = {"app2", "app3"};
    existing.proxyData.trustProviders = {"app2"};
    existing.proxyData.isMultiValues = true;
    existing.proxyData.maxValueLength = DataProxyMaxValueLength::MAX_LENGTH_100K;
    existing.proxyData.multiValues["app1"]["k1"] = std::string("v1");

    BundleInfo caller;
    caller.appIdentifier = "app1";
    auto result = PublishedProxyData::BuildMultiValuesAfterPut(
        existing, "k2", DataProxyValue(std::string("v2")), caller);

    EXPECT_EQ(result.uri_, "datashareproxy://com.test/test");
    EXPECT_EQ(result.allowList_.size(), 2u);
    EXPECT_EQ(result.trustProviders_.size(), 1u);
    EXPECT_TRUE(result.isMultiValues_);
    EXPECT_EQ(result.maxValueLength_, DataProxyMaxValueLength::MAX_LENGTH_100K);
    EXPECT_EQ(std::get<std::string>(result.value_), "");
    EXPECT_EQ(std::get<std::string>(result.multiValues_["app1"]["k2"]), "v2");
    EXPECT_EQ(std::get<std::string>(result.multiValues_["app1"]["k1"]), "v1");
    ZLOGI("BuildMultiValuesAfterPut002 end");
}

/**
 * @tc.name: BuildMultiValuesAfterPut003
 * @tc.desc: Verify Put with int and bool value types preserves type
 * @tc.type: FUNC
 * @tc.step:
 *   1. Put int64_t value into existing app
 *   2. Put bool value into new app
 *   3. Verify types preserved in result
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, BuildMultiValuesAfterPut003, TestSize.Level1)
{
    ZLOGI("BuildMultiValuesAfterPut003 start");
    ProxyDataNode existing;
    existing.proxyData.isMultiValues = true;
    existing.proxyData.maxValueLength = DataProxyMaxValueLength::MAX_LENGTH_4K;
    existing.proxyData.multiValues["app1"]["k1"] = std::string("v1");

    BundleInfo caller1;
    caller1.appIdentifier = "app1";
    auto r1 = PublishedProxyData::BuildMultiValuesAfterPut(
        existing, "k2", DataProxyValue(int64_t(42)), caller1);
    EXPECT_EQ(std::get<int64_t>(r1.multiValues_["app1"]["k2"]), 42);

    BundleInfo caller2;
    caller2.appIdentifier = "app2";
    auto r2 = PublishedProxyData::BuildMultiValuesAfterPut(
        existing, "k3", DataProxyValue(true), caller2);
    EXPECT_EQ(std::get<bool>(r2.multiValues_["app2"]["k3"]), true);
    EXPECT_EQ(r2.multiValues_.size(), 2u);
    ZLOGI("BuildMultiValuesAfterPut003 end");
}

// ============================================================================
// BuildMultiValuesAfterRemove Additional Tests
// ============================================================================

/**
 * @tc.name: BuildMultiValuesAfterRemove003
 * @tc.desc: Verify removing non-existent key does not modify multiValues
 * @tc.type: FUNC
 * @tc.step:
 *   1. Set multiValues with key "k1" under "app1"
 *   2. Call BuildMultiValuesAfterRemove with non-existent key "k_nonexistent"
 *   3. Verify result still contains "k1", structure unchanged
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, BuildMultiValuesAfterRemove003, TestSize.Level1)
{
    ZLOGI("BuildMultiValuesAfterRemove003 start");
    ProxyDataNode existing;
    existing.proxyData.uri = "datashareproxy://com.test/test";
    existing.proxyData.isMultiValues = true;
    existing.proxyData.maxValueLength = DataProxyMaxValueLength::MAX_LENGTH_4K;
    existing.proxyData.multiValues["app1"]["k1"] = std::string("v1");
    existing.proxyData.multiValues["app1"]["k2"] = std::string("v2");

    BundleInfo caller;
    caller.appIdentifier = "app1";
    auto result = PublishedProxyData::BuildMultiValuesAfterRemove(existing, "nonexistent", caller);
    EXPECT_EQ(result.multiValues_["app1"].size(), 2u);
    EXPECT_EQ(std::get<std::string>(result.multiValues_["app1"]["k1"]), "v1");
    EXPECT_EQ(std::get<std::string>(result.multiValues_["app1"]["k2"]), "v2");
    ZLOGI("BuildMultiValuesAfterRemove003 end");
}

/**
 * @tc.name: BuildMultiValuesAfterRemove004
 * @tc.desc: Verify removing key from one app does not affect other apps
 * @tc.type: FUNC
 * @tc.step:
 *   1. Set multiValues with "k1" under "app1" and "k1" under "app2"
 *   2. Remove "k1" as caller from "app1"
 *   3. Verify "app1" loses "k1" but "app2" retains "k1"
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, BuildMultiValuesAfterRemove004, TestSize.Level1)
{
    ZLOGI("BuildMultiValuesAfterRemove004 start");
    ProxyDataNode existing;
    existing.proxyData.isMultiValues = true;
    existing.proxyData.maxValueLength = DataProxyMaxValueLength::MAX_LENGTH_4K;
    existing.proxyData.multiValues["app1"]["k1"] = std::string("v1");
    existing.proxyData.multiValues["app2"]["k1"] = std::string("v2");

    BundleInfo caller;
    caller.appIdentifier = "app1";
    auto result = PublishedProxyData::BuildMultiValuesAfterRemove(existing, "k1", caller);
    EXPECT_EQ(result.multiValues_["app1"].count("k1"), 0u);
    EXPECT_EQ(result.multiValues_["app2"].count("k1"), 1u);
    EXPECT_EQ(std::get<std::string>(result.multiValues_["app2"]["k1"]), "v2");
    ZLOGI("BuildMultiValuesAfterRemove004 end");
}

// ============================================================================
// CanInsertMultiValues Additional Tests
// ============================================================================

/**
 * @tc.name: CanInsertMultiValues003
 * @tc.desc: Verify uppercase "ALL" in trustProviders is NOT treated as wildcard
 * @tc.type: FUNC
 * @tc.step:
 *   1. Set trustProviders=["ALL"], caller is non-publisher
 *   2. Call CanInsertMultiValues -> false (case sensitive)
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, CanInsertMultiValues003, TestSize.Level1)
{
    ZLOGI("CanInsertMultiValues003 start");
    ProxyDataNode data;
    data.tokenId = 1001;
    data.proxyData.trustProviders = {"ALL"};

    BundleInfo nonPublisher;
    nonPublisher.tokenId = 2002;
    nonPublisher.appIdentifier = "random";
    EXPECT_FALSE(PublishedProxyData::CanInsertMultiValues(nonPublisher, data));
    ZLOGI("CanInsertMultiValues003 end");
}

/**
 * @tc.name: CanInsertMultiValues004
 * @tc.desc: Verify publisher can insert even when trustProviders is non-empty and doesn't match
 * @tc.type: FUNC
 * @tc.step:
 *   1. Set trustProviders=["app2"], caller is publisher (tokenId match)
 *   2. Call CanInsertMultiValues -> true (publisher always can insert)
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, CanInsertMultiValues004, TestSize.Level1)
{
    ZLOGI("CanInsertMultiValues004 start");
    ProxyDataNode data;
    data.tokenId = 1001;
    data.proxyData.trustProviders = {"app2", "app3"};

    BundleInfo publisher;
    publisher.tokenId = 1001;
    publisher.appIdentifier = "app1";
    EXPECT_TRUE(PublishedProxyData::CanInsertMultiValues(publisher, data));
    ZLOGI("CanInsertMultiValues004 end");
}

// ============================================================================
// CanModifyMultiValue Additional Tests
// ============================================================================

/**
 * @tc.name: CanModifyMultiValue002
 * @tc.desc: Verify key found in multiple apps: first match determines permission
 * @tc.type: FUNC
 * @tc.step:
 *   1. Set "k1" under "app1" and "app2"
 *   2. Caller from "app2" -> true (appIdentifier match on second app)
 *   3. Caller from "app3" (neither publisher nor app owner) -> false
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, CanModifyMultiValue002, TestSize.Level1)
{
    ZLOGI("CanModifyMultiValue002 start");
    ProxyDataNode data;
    data.tokenId = 1001;
    data.proxyData.multiValues["app1"]["k1"] = std::string("v1");
    data.proxyData.multiValues["app2"]["k1"] = std::string("v2");

    BundleInfo app2Caller;
    app2Caller.tokenId = 2002;
    app2Caller.appIdentifier = "app2";
    EXPECT_TRUE(PublishedProxyData::CanModifyMultiValue(data, "k1", app2Caller));

    BundleInfo stranger;
    stranger.tokenId = 2002;
    stranger.appIdentifier = "app3";
    EXPECT_FALSE(PublishedProxyData::CanModifyMultiValue(data, "k1", stranger));
    ZLOGI("CanModifyMultiValue002 end");
}

/**
 * @tc.name: CanModifyMultiValue003
 * @tc.desc: Verify CanModifyMultiValue with empty multiValues returns false for any key
 * @tc.type: FUNC
 * @tc.step:
 *   1. Create ProxyDataNode with empty multiValues
 *   2. Call CanModifyMultiValue with any key -> false
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, CanModifyMultiValue003, TestSize.Level1)
{
    ZLOGI("CanModifyMultiValue003 start");
    ProxyDataNode data;
    data.tokenId = 1001;

    BundleInfo publisher;
    publisher.tokenId = 1001;
    publisher.appIdentifier = "app1";
    EXPECT_FALSE(PublishedProxyData::CanModifyMultiValue(data, "any_key", publisher));
    ZLOGI("CanModifyMultiValue003 end");
}

// ============================================================================
// VerifyPermission Additional Tests
// ============================================================================

/**
 * @tc.name: VerifyPermission011
 * @tc.desc: Verify VerifyPermission with multiple appIdentifiers, caller matches last entry
 * @tc.type: FUNC
 * @tc.step:
 *   1. Set allowList with 3 entries, caller matches the 3rd
 *   2. Call VerifyPermission -> true
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, VerifyPermission011, TestSize.Level1)
{
    ZLOGI("VerifyPermission011 start");
    ProxyDataNode data;
    data.tokenId = 1001;
    data.proxyData.uri = "datashareproxy://com.test/config";
    data.proxyData.value = "val";
    data.proxyData.allowList = {"111", "222", "333"};

    BundleInfo caller;
    caller.tokenId = 2002;
    caller.appIdentifier = "333";
    EXPECT_TRUE(PublishedProxyData::VerifyPermission(caller, data));
    ZLOGI("VerifyPermission011 end");
}

/**
 * @tc.name: VerifyPermission012
 * @tc.desc: Verify VerifyPermission with very large allowList (boundary at ALLOW_LIST_MAX_COUNT)
 * @tc.type: FUNC
 * @tc.step:
 *   1. Set allowList with ALLOW_LIST_MAX_COUNT entries, caller matches last
 *   2. Call VerifyPermission -> true
 *   3. Set caller appIdentifier not in list -> false
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, VerifyPermission012, TestSize.Level1)
{
    ZLOGI("VerifyPermission012 start");
    ProxyDataNode data;
    data.tokenId = 1001;
    data.proxyData.uri = "datashareproxy://com.test/config";
    data.proxyData.value = "val";
    std::vector<std::string> bigList(static_cast<size_t>(ALLOW_LIST_MAX_COUNT), "id");
    bigList.back() = "target_id";
    data.proxyData.allowList = bigList;

    BundleInfo matchCaller;
    matchCaller.tokenId = 2002;
    matchCaller.appIdentifier = "target_id";
    EXPECT_TRUE(PublishedProxyData::VerifyPermission(matchCaller, data));

    BundleInfo noMatchCaller;
    noMatchCaller.tokenId = 2002;
    noMatchCaller.appIdentifier = "not_in_list";
    EXPECT_FALSE(PublishedProxyData::VerifyPermission(noMatchCaller, data));
    ZLOGI("VerifyPermission012 end");
}

// ============================================================================
// IsConfigCompatible Additional Tests
// ============================================================================

/**
 * @tc.name: IsConfigCompatible002
 * @tc.desc: Verify IsConfigCompatible returns correct result for all mode/type pairs
 * @tc.type: FUNC
 * @tc.step:
 *   1. NORMAL_PUBLISH on non-multi -> true; on multi -> false
 *   2. PUBLISH_MULTIVALUES on non-multi -> true; on multi -> true
 *   3. PUT_MULTIVALUES on non-multi -> false; on multi -> true
 *   4. REMOVE_MULTIVALUES on non-multi -> false; on multi -> true
 *   5. Verify all 8 combinations in one test
 * @tc.author: agent
 */
HWTEST_F(DataShareProxyDataMgrTest, IsConfigCompatible002, TestSize.Level1)
{
    ZLOGI("IsConfigCompatible002 start");
    EXPECT_TRUE(PublishedProxyData::IsConfigCompatible(NORMAL_PUBLISH, false));
    EXPECT_FALSE(PublishedProxyData::IsConfigCompatible(NORMAL_PUBLISH, true));
    EXPECT_TRUE(PublishedProxyData::IsConfigCompatible(PUBLISH_MULTIVALUES, false));
    EXPECT_TRUE(PublishedProxyData::IsConfigCompatible(PUBLISH_MULTIVALUES, true));
    EXPECT_FALSE(PublishedProxyData::IsConfigCompatible(PUT_MULTIVALUES, false));
    EXPECT_TRUE(PublishedProxyData::IsConfigCompatible(PUT_MULTIVALUES, true));
    EXPECT_FALSE(PublishedProxyData::IsConfigCompatible(REMOVE_MULTIVALUES, false));
    EXPECT_TRUE(PublishedProxyData::IsConfigCompatible(REMOVE_MULTIVALUES, true));
    ZLOGI("IsConfigCompatible002 end");
}

} // namespace OHOS::Test