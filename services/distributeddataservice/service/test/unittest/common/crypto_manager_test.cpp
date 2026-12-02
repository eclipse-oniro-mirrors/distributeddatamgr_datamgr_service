/*
 * Copyright (c) 2022 Huawei Device Co., Ltd.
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

#include "crypto/crypto_manager.h"

#include <random>

#include "gtest/gtest.h"

#include "access_token.h"
#include "accesstoken_kit.h"
#include "crypto_huks_mock.h"
#include "hks_api.h"
#include "hks_param.h"
#include "metadata/meta_data_manager.h"
#include "metadata/meta_data_saver.h"
#include "metadata/secret_key_meta_data.h"
#include "metadata/store_meta_data.h"
#include "mock/db_store_mock.h"
#include "nativetoken_kit.h"
#include "token_setproc.h"

namespace OHOS::Test {
using namespace testing::ext;
using namespace OHOS::DistributedData;
using namespace OHOS::Security::AccessToken;

static constexpr int32_t KEY_LENGTH = 32;
static constexpr int32_t NONCE_SIZE = 12;
static constexpr int32_t INVALID_AREA = -1;
static constexpr int32_t TEST_USERID_NUM = 100;
static constexpr const char *TEST_USERID = "100";
static constexpr const char *TEST_BUNDLE_NAME = "test_application";
static constexpr const char *TEST_STORE_NAME = "test_store";
static constexpr const char *ROOT_KEY_ALIAS = "distributed_db_root_key";
static constexpr const char *PROCESS_NAME = "distributeddata";

class CryptoManagerTest : public testing::Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp() {}
    void TearDown();

    static void SetNativeTokenIdFromProcess(const std::string &process);
    static std::vector<uint8_t> Random(int32_t len);
    static void DeleteRootKey(int32_t area);
    static uint32_t GetStorageLevel(int32_t area);

    static std::shared_ptr<DBStoreMock> dbStoreMock_;
    static std::vector<uint8_t> randomKey;
    static std::vector<uint8_t> vecRootKeyAlias;
    static std::vector<uint8_t> nonce;
    static std::vector<std::string> savedKeys_;
};

std::shared_ptr<DBStoreMock> CryptoManagerTest::dbStoreMock_;
std::vector<uint8_t> CryptoManagerTest::randomKey;
std::vector<uint8_t> CryptoManagerTest::vecRootKeyAlias;
std::vector<uint8_t> CryptoManagerTest::nonce;
std::vector<std::string> CryptoManagerTest::savedKeys_;

void CryptoManagerTest::SetNativeTokenIdFromProcess(const std::string &process)
{
    std::string dumpInfo;
    AtmToolsParamInfo info;
    info.processName = process;
    AccessTokenKit::DumpTokenInfo(info, dumpInfo);
    size_t pos = dumpInfo.find("\"tokenID\": ");
    if (pos == std::string::npos) {
        return;
    }
    pos += std::string("\"tokenID\": ").length();
    std::string numStr;
    while (pos < dumpInfo.length() && std::isdigit(dumpInfo[pos])) {
        numStr += dumpInfo[pos];
        ++pos;
    }
    std::istringstream iss(numStr);
    AccessTokenID tokenID;
    iss >> tokenID;
    SetSelfTokenID(tokenID);
}

void CryptoManagerTest::SetUpTestCase(void)
{
    SetNativeTokenIdFromProcess(PROCESS_NAME);

    // Initialize MetaDataManager to ensure SaveMeta operations succeed
    dbStoreMock_ = std::make_shared<DBStoreMock>();
    MetaDataManager::GetInstance().Initialize(dbStoreMock_, nullptr, "");

    randomKey = Random(KEY_LENGTH);
    vecRootKeyAlias = std::vector<uint8_t>(ROOT_KEY_ALIAS, ROOT_KEY_ALIAS + strlen(ROOT_KEY_ALIAS));
    nonce = Random(NONCE_SIZE);
}

void CryptoManagerTest::TearDownTestCase(void)
{
    randomKey.assign(randomKey.size(), 0);
    nonce.assign(nonce.size(), 0);
    DeleteRootKey(CryptoManager::Area::EL1);
    DeleteRootKey(CryptoManager::Area::EL2);
    DeleteRootKey(CryptoManager::Area::EL4);
}

void CryptoManagerTest::TearDown()
{
    // Fault switches must never leak into the next test case.
    CryptoHksMock::ResetAll();
    for (const auto& key : savedKeys_) {
        MetaDataManager::GetInstance().DelMeta(key, false);
    }
    savedKeys_.clear();
}

std::vector<uint8_t> CryptoManagerTest::Random(int32_t len)
{
    std::random_device randomDevice;
    std::uniform_int_distribution<int> distribution(0, std::numeric_limits<uint8_t>::max());
    std::vector<uint8_t> key(len);
    for (uint32_t i = 0; i < len; i++) {
        key[i] = static_cast<uint8_t>(distribution(randomDevice));
    }
    return key;
}

uint32_t CryptoManagerTest::GetStorageLevel(int32_t area)
{
    if (area == CryptoManager::Area::EL2 || area == CryptoManager::Area::EL3 ||
        area == CryptoManager::Area::EL5) {
        return HKS_AUTH_STORAGE_LEVEL_CE;
    }
    if (area == CryptoManager::Area::EL4) {
        return HKS_AUTH_STORAGE_LEVEL_ECE;
    }
    return HKS_AUTH_STORAGE_LEVEL_DE;
}

void CryptoManagerTest::DeleteRootKey(int32_t area)
{
    struct HksParamSet *params = nullptr;
    if (HksInitParamSet(&params) != HKS_SUCCESS) {
        return;
    }
    auto storageLevel = GetStorageLevel(area);
    std::vector<HksParam> hksParam = {
        { .tag = HKS_TAG_ALGORITHM, .uint32Param = HKS_ALG_AES },
        { .tag = HKS_TAG_KEY_SIZE, .uint32Param = HKS_AES_KEY_SIZE_256 },
        { .tag = HKS_TAG_PURPOSE, .uint32Param = HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT },
        { .tag = HKS_TAG_DIGEST, .uint32Param = 0 },
        { .tag = HKS_TAG_PADDING, .uint32Param = HKS_PADDING_NONE },
        { .tag = HKS_TAG_BLOCK_MODE, .uint32Param = HKS_MODE_GCM },
        { .tag = HKS_TAG_AUTH_STORAGE_LEVEL, .uint32Param = storageLevel },
    };
    if (storageLevel > HKS_AUTH_STORAGE_LEVEL_DE) {
        hksParam.emplace_back(HksParam { .tag = HKS_TAG_SPECIFIC_USER_ID, .int32Param = TEST_USERID_NUM });
    }
    if (HksAddParams(params, hksParam.data(), hksParam.size()) != HKS_SUCCESS) {
        HksFreeParamSet(&params);
        return;
    }
    if (HksBuildParamSet(&params) != HKS_SUCCESS) {
        HksFreeParamSet(&params);
        return;
    }
    struct HksBlob keyName = { uint32_t(vecRootKeyAlias.size()), const_cast<uint8_t *>(vecRootKeyAlias.data()) };
    (void)HksDeleteKey(&keyName, params);
    HksFreeParamSet(&params);
}

/**
* @tc.name: GenerateRootKeyTest001
* @tc.desc: generate the root key of DE
* @tc.type: FUNC
*/
HWTEST_F(CryptoManagerTest, GenerateRootKeyTest001, TestSize.Level0)
{
    auto errCode = CryptoManager::GetInstance().GenerateRootKey();
    EXPECT_EQ(errCode, CryptoManager::ErrCode::SUCCESS);

    errCode = CryptoManager::GetInstance().CheckRootKey();
    ASSERT_EQ(errCode, CryptoManager::ErrCode::SUCCESS);
}

/**
* @tc.name: EncryptAndDecryptTest001
* @tc.desc: encrypt random key and decrypt with EL1
* @tc.type: FUNC
*/
HWTEST_F(CryptoManagerTest, EncryptAndDecryptTest001, TestSize.Level0)
{
    auto errCode = CryptoManager::GetInstance().GenerateRootKey();
    ASSERT_EQ(errCode, CryptoManager::ErrCode::SUCCESS);
    CryptoManager::CryptoParams encryptParams = { .area = CryptoManager::Area::EL1, .userId = TEST_USERID };
    auto encryptKey = CryptoManager::GetInstance().Encrypt(randomKey, encryptParams);
    ASSERT_FALSE(encryptKey.empty());
    ASSERT_FALSE(encryptParams.nonce.empty());

    CryptoManager::CryptoParams decryptParams = { .area = CryptoManager::Area::EL1, .userId = TEST_USERID,
        .nonce = encryptParams.nonce };
    auto decryptKey = CryptoManager::GetInstance().Decrypt(encryptKey, decryptParams);
    ASSERT_FALSE(decryptKey.empty());
    for (auto i = 0; i < KEY_LENGTH; ++i) {
        ASSERT_EQ(decryptKey[i], randomKey[i]);
    }
    decryptKey.assign(encryptKey.size(), 0);
}

/**
* @tc.name: EncryptAndDecryptTest002
* @tc.desc: encrypt random key and decrypt with EL2
* @tc.type: FUNC
*/
HWTEST_F(CryptoManagerTest, EncryptAndDecryptTest002, TestSize.Level0)
{
    CryptoManager::CryptoParams encryptParams = { .area = CryptoManager::Area::EL2, .userId = TEST_USERID };
    auto encryptKey = CryptoManager::GetInstance().Encrypt(randomKey, encryptParams);
    ASSERT_FALSE(encryptKey.empty());
    ASSERT_FALSE(encryptParams.nonce.empty());

    CryptoManager::CryptoParams decryptParams = { .area = CryptoManager::Area::EL2, .userId = TEST_USERID,
        .nonce = encryptParams.nonce };
    auto decryptKey = CryptoManager::GetInstance().Decrypt(encryptKey, decryptParams);
    ASSERT_FALSE(decryptKey.empty());
    for (auto i = 0; i < KEY_LENGTH; ++i) {
        ASSERT_EQ(decryptKey[i], randomKey[i]);
    }
    decryptKey.assign(encryptKey.size(), 0);
}

/**
* @tc.name: EncryptAndDecryptTest003
* @tc.desc: encrypt random key and decrypt with EL3
* @tc.type: FUNC
*/
HWTEST_F(CryptoManagerTest, EncryptAndDecryptTest003, TestSize.Level0)
{
    CryptoManager::CryptoParams encryptParams = { .area = CryptoManager::Area::EL3, .userId = TEST_USERID };
    auto encryptKey = CryptoManager::GetInstance().Encrypt(randomKey, encryptParams);
    ASSERT_FALSE(encryptKey.empty());
    ASSERT_FALSE(encryptParams.nonce.empty());

    CryptoManager::CryptoParams decryptParams = { .area = CryptoManager::Area::EL3, .userId = TEST_USERID,
        .nonce = encryptParams.nonce };
    auto decryptKey = CryptoManager::GetInstance().Decrypt(encryptKey, decryptParams);
    ASSERT_FALSE(decryptKey.empty());
    for (auto i = 0; i < KEY_LENGTH; ++i) {
        ASSERT_EQ(decryptKey[i], randomKey[i]);
    }
    decryptKey.assign(encryptKey.size(), 0);
}

/**
* @tc.name: EncryptAndDecryptTest004
* @tc.desc: encrypt random key and decrypt with EL4
* @tc.type: FUNC
*/
HWTEST_F(CryptoManagerTest, EncryptAndDecryptTest004, TestSize.Level0)
{
    CryptoManager::CryptoParams encryptParams = { .area = CryptoManager::Area::EL4, .userId = TEST_USERID };
    auto encryptKey = CryptoManager::GetInstance().Encrypt(randomKey, encryptParams);
    ASSERT_FALSE(encryptKey.empty());
    ASSERT_FALSE(encryptParams.nonce.empty());

    CryptoManager::CryptoParams decryptParams = { .area = CryptoManager::Area::EL4, .userId = TEST_USERID,
        .nonce = encryptParams.nonce };
    auto decryptKey = CryptoManager::GetInstance().Decrypt(encryptKey, decryptParams);
    ASSERT_FALSE(decryptKey.empty());
    for (auto i = 0; i < KEY_LENGTH; ++i) {
        ASSERT_EQ(decryptKey[i], randomKey[i]);
    }
    decryptKey.assign(encryptKey.size(), 0);
}

/**
* @tc.name: DecryptLegacyLevelTest002
* @tc.desc: decrypt EL4-encrypted key (legacy ECE level) as EL5 falls back to ECE
* @tc.type: FUNC
* @tc.author: agent
*/
HWTEST_F(CryptoManagerTest, Decrypt_LegacyECELevelForEL5_ReturnsPlaintext, TestSize.Level0)
{
    CryptoManager::CryptoParams encryptParams = { .area = CryptoManager::Area::EL4, .userId = TEST_USERID };
    auto encryptKey = CryptoManager::GetInstance().Encrypt(randomKey, encryptParams);
    ASSERT_FALSE(encryptKey.empty());
    ASSERT_FALSE(encryptParams.nonce.empty());

    CryptoManager::CryptoParams decryptParams = {
        .area = CryptoManager::Area::EL5, .userId = TEST_USERID, .nonce = encryptParams.nonce
    };
    auto decryptKey = CryptoManager::GetInstance().Decrypt(encryptKey, decryptParams);
    ASSERT_FALSE(decryptKey.empty());
    for (auto i = 0; i < KEY_LENGTH; ++i) {
        ASSERT_EQ(decryptKey[i], randomKey[i]);
    }
    decryptKey.assign(encryptKey.size(), 0);
}

/**
* @tc.name: EncryptAndDecryptTest005
* @tc.desc: encrypt random key and decrypt with INVALID_AREA
* @tc.type: FUNC
*/
HWTEST_F(CryptoManagerTest, EncryptAndDecryptTest005, TestSize.Level0)
{
    CryptoManager::CryptoParams encryptParams = { .area = INVALID_AREA, .userId = TEST_USERID };
    auto encryptKey = CryptoManager::GetInstance().Encrypt(randomKey, encryptParams);
    ASSERT_FALSE(encryptKey.empty());
    ASSERT_FALSE(encryptParams.nonce.empty());

    CryptoManager::CryptoParams decryptParams = { .area = encryptParams.area, .userId = TEST_USERID,
        .nonce = encryptParams.nonce };
    auto decryptKey = CryptoManager::GetInstance().Decrypt(encryptKey, decryptParams);
    ASSERT_FALSE(decryptKey.empty());
    for (auto i = 0; i < KEY_LENGTH; ++i) {
        ASSERT_EQ(decryptKey[i], randomKey[i]);
    }
    decryptKey.assign(encryptKey.size(), 0);
}

/**
* @tc.name: EncryptAndDecryptTest006
* @tc.desc: encrypt random key and decrypt with EL1 and key alias
* @tc.type: FUNC
*/
HWTEST_F(CryptoManagerTest, EncryptAndDecryptTest006, TestSize.Level0)
{
    CryptoManager::CryptoParams encryptParams = { .area = CryptoManager::Area::EL1, .userId = TEST_USERID,
        .keyAlias = vecRootKeyAlias };
    auto encryptKey = CryptoManager::GetInstance().Encrypt(randomKey, encryptParams);
    ASSERT_FALSE(encryptKey.empty());
    ASSERT_FALSE(encryptParams.nonce.empty());

    CryptoManager::CryptoParams decryptParams = { .area = encryptParams.area, .userId = TEST_USERID,
        .keyAlias = vecRootKeyAlias, .nonce = encryptParams.nonce };
    auto decryptKey = CryptoManager::GetInstance().Decrypt(encryptKey, decryptParams);
    ASSERT_FALSE(decryptKey.empty());
    for (auto i = 0; i < KEY_LENGTH; ++i) {
        ASSERT_EQ(decryptKey[i], randomKey[i]);
    }
    decryptKey.assign(encryptKey.size(), 0);
}

/**
* @tc.name: EncryptAndDecryptTest007
* @tc.desc: encrypt random key and decrypt with EL1 and nonce value
* @tc.type: FUNC
*/
HWTEST_F(CryptoManagerTest, EncryptAndDecryptTest007, TestSize.Level0)
{
    CryptoManager::CryptoParams encryptParams = { .area = CryptoManager::Area::EL1, .userId = TEST_USERID,
        .nonce = nonce };
    auto encryptKey = CryptoManager::GetInstance().Encrypt(randomKey, encryptParams);
    ASSERT_FALSE(encryptKey.empty());

    CryptoManager::CryptoParams decryptParams = { .area = encryptParams.area, .userId = TEST_USERID,
        .keyAlias = vecRootKeyAlias, .nonce = encryptParams.nonce };
    auto decryptKey = CryptoManager::GetInstance().Decrypt(encryptKey, decryptParams);
    ASSERT_FALSE(decryptKey.empty());
    for (auto i = 0; i < KEY_LENGTH; ++i) {
        ASSERT_EQ(decryptKey[i], randomKey[i]);
    }
    decryptKey.assign(encryptKey.size(), 0);
}

/**
* @tc.name: UpdateSecretMetaTest001
* @tc.desc: update meta with invalid params
* @tc.type: FUNC
*/
HWTEST_F(CryptoManagerTest, UpdateSecretMetaTest001, TestSize.Level0)
{
    std::vector<uint8_t> password;
    StoreMetaData metaData;
    SecretKeyMetaData secretKey;
    CryptoManager::GetInstance().UpdateSecretMeta(password, metaData, "", secretKey);
    ASSERT_TRUE(secretKey.sKey.empty());

    secretKey.nonce = nonce;
    secretKey.area = CryptoManager::Area::EL1;
    CryptoManager::GetInstance().UpdateSecretMeta(randomKey, metaData, "", secretKey);
    ASSERT_TRUE(secretKey.sKey.empty());
}

/**
* @tc.name: UpdateSecretMetaTest002
* @tc.desc: update meta with area EL1
* @tc.type: FUNC
*/
HWTEST_F(CryptoManagerTest, UpdateSecretMetaTest002, TestSize.Level0)
{
    auto errCode = CryptoManager::GetInstance().GenerateRootKey();
    ASSERT_EQ(errCode, CryptoManager::ErrCode::SUCCESS);
    SecretKeyMetaData secretKey;
    StoreMetaData metaData;
    metaData.bundleName = TEST_BUNDLE_NAME;
    metaData.storeId = TEST_STORE_NAME;
    metaData.user = TEST_USERID;
    metaData.area = CryptoManager::Area::EL1;
    CryptoManager::GetInstance().UpdateSecretMeta(randomKey, metaData, metaData.GetSecretKey(), secretKey);
    ASSERT_FALSE(secretKey.sKey.empty());
    ASSERT_FALSE(secretKey.nonce.empty());
    ASSERT_EQ(secretKey.area, metaData.area);
}

/**
* @tc.name: UpdateSecretMetaTest003
* @tc.desc: update meta with area EL2
* @tc.type: FUNC
*/
HWTEST_F(CryptoManagerTest, UpdateSecretMetaTest003, TestSize.Level0)
{
    SecretKeyMetaData secretKey;
    StoreMetaData metaData;
    metaData.bundleName = TEST_BUNDLE_NAME;
    metaData.storeId = TEST_STORE_NAME;
    metaData.user = TEST_USERID;
    metaData.area = CryptoManager::Area::EL2;
    CryptoManager::GetInstance().UpdateSecretMeta(randomKey, metaData, metaData.GetSecretKey(), secretKey);
    ASSERT_FALSE(secretKey.sKey.empty());
    ASSERT_FALSE(secretKey.nonce.empty());
    ASSERT_EQ(secretKey.area, metaData.area);
}

/**
* @tc.name: UpdateSecretMetaTest004
* @tc.desc: update meta with area EL3
* @tc.type: FUNC
*/
HWTEST_F(CryptoManagerTest, UpdateSecretMetaTest004, TestSize.Level0)
{
    SecretKeyMetaData secretKey;
    StoreMetaData metaData;
    metaData.bundleName = TEST_BUNDLE_NAME;
    metaData.storeId = TEST_STORE_NAME;
    metaData.user = TEST_USERID;
    metaData.area = CryptoManager::Area::EL3;
    CryptoManager::GetInstance().UpdateSecretMeta(randomKey, metaData, metaData.GetSecretKey(), secretKey);
    ASSERT_FALSE(secretKey.sKey.empty());
    ASSERT_FALSE(secretKey.nonce.empty());
    ASSERT_EQ(secretKey.area, metaData.area);
}

/**
* @tc.name: UpdateSecretMetaTest005
* @tc.desc: update meta with area EL4
* @tc.type: FUNC
*/
HWTEST_F(CryptoManagerTest, UpdateSecretMetaTest005, TestSize.Level0)
{
    SecretKeyMetaData secretKey;
    StoreMetaData metaData;
    metaData.bundleName = TEST_BUNDLE_NAME;
    metaData.storeId = TEST_STORE_NAME;
    metaData.user = TEST_USERID;
    metaData.area = CryptoManager::Area::EL4;
    CryptoManager::GetInstance().UpdateSecretMeta(randomKey, metaData, metaData.GetSecretKey(), secretKey);
    ASSERT_FALSE(secretKey.sKey.empty());
    ASSERT_FALSE(secretKey.nonce.empty());
    ASSERT_EQ(secretKey.area, metaData.area);
}

/**
 * @tc.name: UpdateSecretMetaTest006
 * @tc.desc: Test UpdateSecretMeta with MetaDataSaver parameter - batch save mode
 * @tc.type: FUNC
 */
HWTEST_F(CryptoManagerTest, UpdateSecretMetaTest006, TestSize.Level0)
{
    auto errCode = CryptoManager::GetInstance().GenerateRootKey();
    ASSERT_EQ(errCode, CryptoManager::ErrCode::SUCCESS);

    SecretKeyMetaData secretKey;
    StoreMetaData metaData;
    metaData.bundleName = TEST_BUNDLE_NAME;
    metaData.storeId = std::string(TEST_STORE_NAME) + "_batch";
    metaData.user = TEST_USERID;
    metaData.area = CryptoManager::Area::EL1;

    // Test with MetaDataSaver for batch saving (local table)
    MetaDataSaver saver(true);
    CryptoManager::GetInstance().UpdateSecretMeta(randomKey, metaData, metaData.GetSecretKey(), secretKey, saver);

    ASSERT_FALSE(secretKey.sKey.empty());
    ASSERT_FALSE(secretKey.nonce.empty());
    ASSERT_EQ(secretKey.area, metaData.area);

    // Verify saver has the entry
    EXPECT_EQ(saver.Size(), 1u);

    // Saver destructor will automatically flush
    savedKeys_.push_back(metaData.GetSecretKey());
}

/**
 * @tc.name: UpdateSecretMetaTest007
 * @tc.desc: Test UpdateSecretMeta with MetaDataSaver and empty password
 * @tc.type: FUNC
 */
HWTEST_F(CryptoManagerTest, UpdateSecretMetaTest007, TestSize.Level0)
{
    std::vector<uint8_t> emptyPassword;
    SecretKeyMetaData secretKey;
    StoreMetaData metaData;
    metaData.area = CryptoManager::Area::EL1;

    MetaDataSaver saver(true);
    CryptoManager::GetInstance().UpdateSecretMeta(emptyPassword, metaData, "", secretKey, saver);

    // Should not add anything when password is empty
    EXPECT_TRUE(secretKey.sKey.empty());
    EXPECT_EQ(saver.Size(), 0u);
}

/**
 * @tc.name: UpdateSecretMetaTest008
 * @tc.desc: Test UpdateSecretMeta with MetaDataSaver when nonce exists and area >= 0
 * @tc.type: FUNC
 */
HWTEST_F(CryptoManagerTest, UpdateSecretMetaTest008, TestSize.Level0)
{
    SecretKeyMetaData secretKey;
    secretKey.nonce = nonce;
    secretKey.area = CryptoManager::Area::EL1;

    StoreMetaData metaData;
    metaData.area = CryptoManager::Area::EL2;

    MetaDataSaver saver(true);
    CryptoManager::GetInstance().UpdateSecretMeta(randomKey, metaData, "", secretKey, saver);

    // Should not update when nonce exists and area >= 0
    EXPECT_TRUE(secretKey.sKey.empty());
    EXPECT_EQ(saver.Size(), 0u);
}

/**
 * @tc.name: UpdateSecretMetaTest009
 * @tc.desc: Test UpdateSecretMeta backward compatibility (without saver) uses internal saver
 * @tc.type: FUNC
 */
HWTEST_F(CryptoManagerTest, UpdateSecretMetaTest009, TestSize.Level0)
{
    auto errCode = CryptoManager::GetInstance().GenerateRootKey();
    ASSERT_EQ(errCode, CryptoManager::ErrCode::SUCCESS);

    SecretKeyMetaData secretKey;
    StoreMetaData metaData;
    metaData.bundleName = std::string(TEST_BUNDLE_NAME) + "_compat";
    metaData.storeId = TEST_STORE_NAME;
    metaData.user = TEST_USERID;
    metaData.area = CryptoManager::Area::EL1;

    // Call version without MetaDataSaver - should use internal saver
    CryptoManager::GetInstance().UpdateSecretMeta(randomKey, metaData, metaData.GetSecretKey(), secretKey);

    ASSERT_FALSE(secretKey.sKey.empty());
    ASSERT_FALSE(secretKey.nonce.empty());
    ASSERT_EQ(secretKey.area, metaData.area);

    savedKeys_.push_back(metaData.GetSecretKey());
}

/**
* @tc.name: UpdateSecretMetaMigrateTest002
* @tc.desc: legacy EL5 secret key is migrated to the current CE level after readback
* @tc.type: FUNC
* @tc.author: agent
*/
HWTEST_F(CryptoManagerTest, UpdateSecretMeta_MigrateLegacyEL5_OneTimeSave, TestSize.Level0)
{
    // Simulate a legacy EL5 store whose sKey was encrypted under the old ECE level.
    CryptoManager::CryptoParams legacyEncryptParams = { .area = CryptoManager::Area::EL4, .userId = TEST_USERID };
    auto legacyKey = CryptoManager::GetInstance().Encrypt(randomKey, legacyEncryptParams);
    ASSERT_FALSE(legacyKey.empty());
    ASSERT_FALSE(legacyEncryptParams.nonce.empty());

    SecretKeyMetaData secretKey;
    secretKey.sKey = legacyKey;
    secretKey.nonce = legacyEncryptParams.nonce;
    secretKey.area = CryptoManager::Area::EL5;

    StoreMetaData metaData;
    metaData.bundleName = TEST_BUNDLE_NAME;
    metaData.storeId = std::string(TEST_STORE_NAME) + "_migrate_el5";
    metaData.user = TEST_USERID;
    metaData.area = CryptoManager::Area::EL5;
    auto metaKey = metaData.GetSecretKey();

    CryptoManager::CryptoParams decryptParams = {
        .area = CryptoManager::Area::EL5, .userId = TEST_USERID, .nonce = secretKey.nonce
    };
    auto password = CryptoManager::GetInstance().Decrypt(secretKey.sKey, decryptParams);
    ASSERT_FALSE(password.empty());

    MetaDataSaver saver1(true);
    CryptoManager::GetInstance().UpdateSecretMeta(password, metaData, metaKey, secretKey, saver1);
    EXPECT_EQ(saver1.Size(), 1u);
    EXPECT_NE(secretKey.sKey, legacyKey);
    EXPECT_EQ(secretKey.area, CryptoManager::Area::EL5);
    EXPECT_TRUE(secretKey.isMigrated);
    savedKeys_.push_back(metaKey);

    CryptoManager::CryptoParams newParams = {
        .area = CryptoManager::Area::EL5, .userId = TEST_USERID, .nonce = secretKey.nonce
    };
    auto recovered = CryptoManager::GetInstance().Decrypt(secretKey.sKey, newParams);
    ASSERT_FALSE(recovered.empty());
    for (auto i = 0; i < KEY_LENGTH; ++i) {
        ASSERT_EQ(recovered[i], randomKey[i]);
    }
    recovered.assign(recovered.size(), 0);
    password.assign(password.size(), 0);

    MetaDataSaver saver2(true);
    CryptoManager::GetInstance().UpdateSecretMeta(randomKey, metaData, metaKey, secretKey, saver2);
    EXPECT_EQ(saver2.Size(), 0u);
}

/**
 * @tc.name: UpdateSecretMeta_IsMigratedEL5_EarlyReturnNoSave
 * @tc.desc: EL5 store with isMigrated=true takes the idempotent early return of UpdateSecretMeta,
 *           no metadata save and no re-encrypt
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(CryptoManagerTest, UpdateSecretMeta_IsMigratedEL5_EarlyReturnNoSave, TestSize.Level0)
{
    // Simulate an EL5 store already encrypted (and migrated) under the current CE level.
    CryptoManager::CryptoParams encryptParams = { .area = CryptoManager::Area::EL5, .userId = TEST_USERID };
    auto currentKey = CryptoManager::GetInstance().Encrypt(randomKey, encryptParams);
    ASSERT_FALSE(currentKey.empty());
    ASSERT_FALSE(encryptParams.nonce.empty());

    SecretKeyMetaData secretKey;
    secretKey.sKey = currentKey;
    secretKey.nonce = encryptParams.nonce;
    secretKey.area = CryptoManager::Area::EL5;
    secretKey.isMigrated = true;

    StoreMetaData metaData;
    metaData.bundleName = TEST_BUNDLE_NAME;
    metaData.user = TEST_USERID;
    metaData.area = CryptoManager::Area::EL5;

    MetaDataSaver saver(true);
    CryptoManager::GetInstance().UpdateSecretMeta(randomKey, metaData, "", secretKey, saver);
    EXPECT_EQ(saver.Size(), 0u);
    EXPECT_TRUE(secretKey.isMigrated);
    EXPECT_EQ(secretKey.area, CryptoManager::Area::EL5);
}

/**
 * @tc.name: SecretKeyMeta_IsMigrated_UnmarshalTolerant
 * @tc.desc: isMigrated stays false (and Unmarshal succeeds) when the key is missing or not boolean,
 *           and a marshalled true value survives the Marshal/Unmarshal round trip
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(CryptoManagerTest, SecretKeyMeta_IsMigrated_UnmarshalTolerant, TestSize.Level0)
{
    // missing key: stays default false, Unmarshal succeeds
    SecretKeyMetaData noFlag;
    ASSERT_TRUE(noFlag.Unmarshal(Serializable::ToJson(R"({"sKey":[1,2,3],"nonce":[4],"storeType":1,"area":4})")));
    EXPECT_FALSE(noFlag.isMigrated);

    // non-boolean value: stays false, Unmarshal does not fail
    SecretKeyMetaData badFlag;
    ASSERT_TRUE(badFlag.Unmarshal(
        Serializable::ToJson(R"({"sKey":[1],"nonce":[2],"storeType":1,"area":4,"isMigrated":"yes"})")));
    EXPECT_FALSE(badFlag.isMigrated);

    // boolean true: parsed
    SecretKeyMetaData trueFlag;
    ASSERT_TRUE(trueFlag.Unmarshal(
        Serializable::ToJson(R"({"sKey":[1],"nonce":[2],"storeType":1,"area":4,"isMigrated":true})")));
    EXPECT_TRUE(trueFlag.isMigrated);

    // round trip: marshalled flag survives Marshal/Unmarshal
    SecretKeyMetaData origin;
    origin.sKey = { 1, 2, 3 };
    origin.nonce = { 4 };
    origin.storeType = 1;
    origin.area = 4;
    origin.isMigrated = true;
    Serializable::json node;
    ASSERT_TRUE(origin.Marshal(node));
    SecretKeyMetaData decoded;
    ASSERT_TRUE(decoded.Unmarshal(node));
    EXPECT_TRUE(decoded.isMigrated);
}

/**
 * @tc.name: Decrypt_PrepareRootKeyFail_ReturnsEmpty
 * @tc.desc: PrepareRootKey reports an unexpected error (HksKeyExist fails with a non "not exist"
 *           error), so DecryptWithLevel bails out before decrypting and Decrypt returns empty
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(CryptoManagerTest, Decrypt_PrepareRootKeyFail_ReturnsEmpty, TestSize.Level0)
{
    CryptoHksMock::SetKeyExistFail(true);
    CryptoManager::CryptoParams decryptParams = { .area = CryptoManager::Area::EL2, .userId = TEST_USERID };
    auto decryptKey = CryptoManager::GetInstance().Decrypt({ 1, 2, 3 }, decryptParams);
    // CE level and its legacy level coincide, so no retry happens after the failure
    EXPECT_TRUE(decryptKey.empty());
}

/**
 * @tc.name: Decrypt_InitParamSetFail_ReturnsEmpty
 * @tc.desc: HksInitParamSet failure makes DecryptWithLevel return empty before building params
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(CryptoManagerTest, Decrypt_InitParamSetFail_ReturnsEmpty, TestSize.Level0)
{
    CryptoHksMock::SetInitParamSetFail(true);
    CryptoManager::CryptoParams decryptParams = { .area = CryptoManager::Area::EL1, .userId = TEST_USERID };
    auto decryptKey = CryptoManager::GetInstance().Decrypt({ 1, 2, 3 }, decryptParams);
    // DE level skips root key preparation, so the failure is reached right after it
    EXPECT_TRUE(decryptKey.empty());
}

/**
 * @tc.name: Decrypt_AddHksParamsFail_ReturnsEmpty
 * @tc.desc: HksAddParams failure makes AddHksParams return false and DecryptWithLevel return empty
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(CryptoManagerTest, Decrypt_AddHksParamsFail_ReturnsEmpty, TestSize.Level0)
{
    CryptoHksMock::SetAddParamsFail(true);
    CryptoManager::CryptoParams decryptParams = { .area = CryptoManager::Area::EL1, .userId = TEST_USERID };
    auto decryptKey = CryptoManager::GetInstance().Decrypt({ 1, 2, 3 }, decryptParams);
    EXPECT_TRUE(decryptKey.empty());
}

/**
 * @tc.name: Decrypt_BuildParamSetFail_ReturnsEmpty
 * @tc.desc: HksBuildParamSet failure makes DecryptWithLevel free the params and return empty
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(CryptoManagerTest, Decrypt_BuildParamSetFail_ReturnsEmpty, TestSize.Level0)
{
    CryptoHksMock::SetBuildParamSetFail(true);
    CryptoManager::CryptoParams decryptParams = { .area = CryptoManager::Area::EL1, .userId = TEST_USERID };
    auto decryptKey = CryptoManager::GetInstance().Decrypt({ 1, 2, 3 }, decryptParams);
    EXPECT_TRUE(decryptKey.empty());
}

/**
 * @tc.name: UpdateSecretMeta_LegacyNegativeArea_RencryptsCurrentLevel
 * @tc.desc: metadata with a non-empty nonce but an invalid area (< 0) skips the early return
 *           and is re-encrypted at the level carried by StoreMetaData
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(CryptoManagerTest, UpdateSecretMeta_LegacyNegativeArea_RencryptsCurrentLevel, TestSize.Level0)
{
    StoreMetaData metaData;
    metaData.bundleName = TEST_BUNDLE_NAME;
    metaData.storeId = std::string(TEST_STORE_NAME) + "_neg_area";
    metaData.user = TEST_USERID;
    metaData.area = CryptoManager::Area::EL3;
    auto metaKey = metaData.GetSecretKey();

    SecretKeyMetaData secretKey;
    secretKey.sKey = Random(KEY_LENGTH); // stale ciphertext, never equals a fresh one
    secretKey.nonce = nonce;             // non-empty nonce
    secretKey.area = INVALID_AREA;       // invalid area forces the update path
    auto staleKey = secretKey.sKey;

    MetaDataSaver saver(true);
    CryptoManager::GetInstance().UpdateSecretMeta(randomKey, metaData, metaKey, secretKey, saver);

    EXPECT_EQ(saver.Size(), 1u);
    EXPECT_EQ(secretKey.area, CryptoManager::Area::EL3);
    EXPECT_FALSE(secretKey.sKey.empty());
    EXPECT_NE(secretKey.sKey, staleKey);
    EXPECT_TRUE(secretKey.isMigrated);
    savedKeys_.push_back(metaKey);
}

/**
 * @tc.name: UpdateSecretMeta_MigrateEqualCiphertext_OnlyFlagSaved
 * @tc.desc: clone-style staging key already encrypted at the current level only lacks the flag;
 *           re-encryption with the stored nonce reproduces the same ciphertext, so the update
 *           is idempotent and only isMigrated is persisted once
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(CryptoManagerTest, UpdateSecretMeta_MigrateEqualCiphertext_OnlyFlagSaved, TestSize.Level0)
{
    CryptoManager::CryptoParams encryptParams = { .area = CryptoManager::Area::EL5, .userId = TEST_USERID };
    auto currentKey = CryptoManager::GetInstance().Encrypt(randomKey, encryptParams);
    ASSERT_FALSE(currentKey.empty());
    ASSERT_FALSE(encryptParams.nonce.empty());

    SecretKeyMetaData secretKey;
    secretKey.sKey = currentKey;
    secretKey.nonce = encryptParams.nonce;
    secretKey.area = CryptoManager::Area::EL5;
    secretKey.isMigrated = false;

    StoreMetaData metaData;
    metaData.bundleName = TEST_BUNDLE_NAME;
    metaData.storeId = std::string(TEST_STORE_NAME) + "_equal_flag";
    metaData.user = TEST_USERID;
    metaData.area = CryptoManager::Area::EL5;
    auto metaKey = metaData.GetSecretKey();

    MetaDataSaver saver(true);
    CryptoManager::GetInstance().UpdateSecretMeta(randomKey, metaData, metaKey, secretKey, saver);

    EXPECT_EQ(saver.Size(), 1u);
    EXPECT_TRUE(secretKey.isMigrated);
    // sKey and nonce stay untouched: the ciphertext is reproduced byte by byte
    EXPECT_EQ(secretKey.sKey, currentKey);
    EXPECT_EQ(secretKey.nonce, encryptParams.nonce);
    savedKeys_.push_back(metaKey);
}

/**
 * @tc.name: UpdateSecretMeta_MigrateEmptyNonce_RencryptsCurrentLevel
 * @tc.desc: legacy EL5 metadata without a nonce goes through the full migration path:
 *           a fresh nonce is generated and the key is re-encrypted at the current level
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(CryptoManagerTest, UpdateSecretMeta_MigrateEmptyNonce_RencryptsCurrentLevel, TestSize.Level0)
{
    CryptoManager::CryptoParams legacyEncryptParams = { .area = CryptoManager::Area::EL4, .userId = TEST_USERID };
    auto legacyKey = CryptoManager::GetInstance().Encrypt(randomKey, legacyEncryptParams);
    ASSERT_FALSE(legacyKey.empty());

    SecretKeyMetaData secretKey;
    secretKey.sKey = legacyKey;
    secretKey.nonce = {};
    secretKey.area = CryptoManager::Area::EL5;
    secretKey.isMigrated = false;

    StoreMetaData metaData;
    metaData.bundleName = TEST_BUNDLE_NAME;
    metaData.storeId = std::string(TEST_STORE_NAME) + "_empty_nonce";
    metaData.user = TEST_USERID;
    metaData.area = CryptoManager::Area::EL5;
    auto metaKey = metaData.GetSecretKey();

    MetaDataSaver saver(true);
    CryptoManager::GetInstance().UpdateSecretMeta(randomKey, metaData, metaKey, secretKey, saver);

    EXPECT_EQ(saver.Size(), 1u);
    EXPECT_TRUE(secretKey.isMigrated);
    EXPECT_FALSE(secretKey.nonce.empty());
    EXPECT_EQ(secretKey.area, CryptoManager::Area::EL5);
    EXPECT_NE(secretKey.sKey, legacyKey);
    savedKeys_.push_back(metaKey);
}

} // namespace OHOS::Test