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

#ifndef DISTRIBUTED_RDB_RDB_RESULT_SET_SLOT_H
#define DISTRIBUTED_RDB_RDB_RESULT_SET_SLOT_H

#include <atomic>
#include <cstdint>
#include <utility>

namespace OHOS::DistributedRdb {
// Max count of remote query result sets resident in service memory at the same time.
constexpr int32_t MAX_OPEN_RESULT_SETS = 32;
// Move-only admission token for remote query result sets resident in service memory. Create one before executing
// a remote query; it is given back when the token is surrendered or destroyed, whichever happens first. Copy is
// deleted and the held flag is atomic so concurrent surrender attempts release exactly one reservation.
class RdbResultSetSlot final {
public:
    // Reserve one open-result-set slot; returns RDB_ERROR with an empty token when the limit is reached.
    static std::pair<int32_t, RdbResultSetSlot> Create();
    RdbResultSetSlot() = default;
    ~RdbResultSetSlot();
    RdbResultSetSlot(RdbResultSetSlot &&other) noexcept;
    RdbResultSetSlot &operator=(RdbResultSetSlot &&other) noexcept;
    RdbResultSetSlot(const RdbResultSetSlot &) = delete;
    RdbResultSetSlot &operator=(const RdbResultSetSlot &) = delete;
    explicit operator bool() const;
    // Give back the reserved slot before the token is destroyed. Safe to call concurrently; only the call that
    // flips the held flag releases the reservation.
    void Surrender();

private:
    std::atomic<bool> held_{ false };
};
} // namespace OHOS::DistributedRdb
#endif // DISTRIBUTED_RDB_RDB_RESULT_SET_SLOT_H
