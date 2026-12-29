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

#include <fuzzer/FuzzedDataProvider.h>
#include "serializable_fuzzer.h"
#include "serializable/serializable.h"

using namespace OHOS::DistributedData;

namespace OHOS {
// 用于触发 Serializable 实例方法 Marshall/Unmarshall 与 GetValue(Serializable&) 重载
class FuzzSerializable final : public Serializable {
public:
    int32_t value = 0;
    bool Marshal(json &node) const override
    {
        return SetValue(node[GET_NAME(value)], value);
    }
    bool Unmarshal(const json &node) override
    {
        return GetValue(node, GET_NAME(value), value);
    }

    // GetSubNode 是 Serializable 的 protected 静态成员，借派生类作用域桥接以便 fuzzer 覆盖其分支
    static const json &WrapGetSubNode(const json &node, const std::string &name)
    {
        return Serializable::GetSubNode(node, name);
    }
};

// fuzz 输入字节最大长度与 json array 最大元素数
static constexpr size_t MAX_BYTES_LENGTH = 64;
static constexpr size_t MAX_BYTES_COUNT = 32;

void BuildJsonNode(FuzzedDataProvider &provider, Serializable::json &node)
{
    node["str"] = provider.ConsumeRandomLengthString();
    node["u32"] = provider.ConsumeIntegral<uint32_t>();
    node["i32"] = provider.ConsumeIntegral<int32_t>();
    node["i64"] = provider.ConsumeIntegral<int64_t>();
    node["u64"] = provider.ConsumeIntegral<uint64_t>();
    node["u16"] = provider.ConsumeIntegral<uint16_t>();
    node["bool"] = provider.ConsumeBool();
    node["dbl"] = provider.ConsumeFloatingPoint<double>();
    auto bytesRaw = provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, MAX_BYTES_LENGTH));
    std::vector<uint8_t> bytesVec(bytesRaw.begin(), bytesRaw.end());
    // 用显式 array 构造，确保 GetValue(vector<uint8_t>) 走 is_array 成功路径
    Serializable::json bytesArr = Serializable::json::array();
    for (size_t i = 0; i < bytesVec.size() && i < MAX_BYTES_COUNT; ++i) {
        bytesArr[i] = static_cast<int>(bytesVec[i]);
    }
    node["bytes"] = bytesArr;
    Serializable::json subObj;
    subObj[GET_NAME(value)] = provider.ConsumeIntegral<int32_t>();
    node["obj"] = subObj;
}

void FuzzGetSetValues(const Serializable::json &node, Serializable::json &setNode, FuzzedDataProvider &provider)
{
    // GetValue 全部 10 个重载（含类型匹配与不匹配分支）
    std::string strVal;
    (void)Serializable::GetValue(node, "str", strVal);
    uint32_t u32Val = 0;
    (void)Serializable::GetValue(node, "u32", u32Val);
    int32_t i32Val = 0;
    (void)Serializable::GetValue(node, "i32", i32Val);
    int64_t i64Val = 0;
    (void)Serializable::GetValue(node, "i64", i64Val);
    uint64_t u64Val = 0;
    (void)Serializable::GetValue(node, "u64", u64Val);
    uint16_t u16Val = 0;
    (void)Serializable::GetValue(node, "u16", u16Val);
    bool boolVal = false;
    (void)Serializable::GetValue(node, "bool", boolVal);
    // bool 重载的 is_number_unsigned 分支：对数字字段取 bool
    (void)Serializable::GetValue(node, "u32", boolVal);
    double dblVal = 0.0;
    (void)Serializable::GetValue(node, "dbl", dblVal);
    std::vector<uint8_t> bytesVal;
    (void)Serializable::GetValue(node, "bytes", bytesVal);
    FuzzSerializable fsVal;
    (void)Serializable::GetValue(node, "obj", fsVal);
    // name 为空：GetSubNode 返回 node 本身；name 不存在：返回 jsonNull
    (void)Serializable::GetValue(node, "", strVal);
    (void)Serializable::GetValue(node, "nonexistent", strVal);

    // SetValue 全部非模板重载 + 模板 bool 重载
    (void)Serializable::SetValue(setNode["str"], strVal);
    (void)Serializable::SetValue(setNode["u32"], u32Val);
    (void)Serializable::SetValue(setNode["i32"], i32Val);
    (void)Serializable::SetValue(setNode["i64"], i64Val);
    (void)Serializable::SetValue(setNode["dbl"], dblVal);
    (void)Serializable::SetValue(setNode["u64"], u64Val);
    (void)Serializable::SetValue(setNode["u16"], u16Val);
    (void)Serializable::SetValue(setNode["bytes"], bytesVal);
    (void)Serializable::SetValue(setNode["obj"], fsVal);
    bool newBool = provider.ConsumeBool();
    (void)Serializable::SetValue(setNode["bool"], newBool);
}

void FuzzGetSubNode(const Serializable::json &node)
{
    // 全部分支：discarded / null / name.empty / find==end / 命中
    // json() 默认构造为 null 类型（非 discarded）；discarded 只能由 parse 失败得到
    auto discarded = Serializable::json::parse(std::string("{{invalid"), nullptr, false);
    (void)FuzzSerializable::WrapGetSubNode(discarded, "any");            // is_discarded → jsonNull
    (void)FuzzSerializable::WrapGetSubNode(Serializable::json(), "any"); // is_null → jsonNull
    (void)FuzzSerializable::WrapGetSubNode(node, "");                    // name.empty → 返回 node 本身
    (void)FuzzSerializable::WrapGetSubNode(node, "nonexistent");         // find==end → jsonNull
    (void)FuzzSerializable::WrapGetSubNode(node, "str");                 // 命中
}

void FuzzJsonUtils(FuzzedDataProvider &provider)
{
    // ToJson / IsJson：随机字符串触发"丢首字符重试" fallback 分支
    std::string jsonStr = provider.ConsumeRandomLengthString();
    auto parsed = Serializable::ToJson(jsonStr);
    (void)parsed;
    (void)Serializable::IsJson(jsonStr);
    (void)Serializable::IsJson(std::string());
    (void)Serializable::ToJson(std::string());

    // 实例方法 Marshall/Unmarshall
    FuzzSerializable fs;
    fs.value = provider.ConsumeIntegral<int32_t>();
    Serializable::json marshallNode = fs.Marshall();
    // 用 replace 错误处理器，与 Serializable::Marshall 一致，避免 strict 模式对非法 UTF-8 抛异常
    (void)marshallNode.dump(-1, ' ', false, Serializable::error_handler_t::replace);
    FuzzSerializable fsFromStr;
    (void)fsFromStr.Unmarshall(jsonStr);
}

void SerializableFuzz(FuzzedDataProvider &provider)
{
    Serializable::json node;
    BuildJsonNode(provider, node);
    Serializable::json setNode;
    FuzzGetSetValues(node, setNode, provider);
    FuzzGetSubNode(node);
    FuzzJsonUtils(provider);
}
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider provider(data, size);
    OHOS::SerializableFuzz(provider);
    return 0;
}
