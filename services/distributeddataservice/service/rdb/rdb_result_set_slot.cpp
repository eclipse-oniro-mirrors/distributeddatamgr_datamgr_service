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
#define LOG_TAG "RdbResultSetSlot"

#include "rdb_result_set_slot.h"

#include <atomic>

#include "log_print.h"

namespace OHOS::DistributedRdb {
namespace {
std::atomic<int32_t> g_openResultSets { 0 };
}

RdbResultSetSlot RdbResultSetSlot::Reserve()
{
    RdbResultSetSlot slot;
    int32_t current = g_openResultSets.load();
    while (current < MAX_OPEN_RESULT_SETS) {
        if (g_openResultSets.compare_exchange_weak(current, current + 1)) {
            slot.held_ = true;
            break;
        }
    }
    return slot;
}

RdbResultSetSlot::~RdbResultSetSlot()
{
    Surrender();
}

RdbResultSetSlot::RdbResultSetSlot(RdbResultSetSlot &&other) noexcept : held_(other.held_)
{
    other.held_ = false;
}

RdbResultSetSlot &RdbResultSetSlot::operator=(RdbResultSetSlot &&other) noexcept
{
    if (this != &other) {
        Surrender();
        held_ = other.held_;
        other.held_ = false;
    }
    return *this;
}

RdbResultSetSlot::operator bool() const
{
    return held_;
}

void RdbResultSetSlot::Surrender()
{
    if (!held_) {
        return;
    }
    held_ = false;
    int32_t current = g_openResultSets.load();
    while (current > 0) {
        if (g_openResultSets.compare_exchange_weak(current, current - 1)) {
            return;
        }
    }
    ZLOGE("Open result set count is already zero, release is ignored");
}
} // namespace OHOS::DistributedRdb
