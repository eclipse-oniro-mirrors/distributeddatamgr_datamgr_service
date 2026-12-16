/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#ifndef UDMF_DELAY_CALLBACK_WATCH_H
#define UDMF_DELAY_CALLBACK_WATCH_H

#include <atomic>
#include "iremote_object.h"

namespace OHOS::UDMF {
// Each registration owns its own recipient, including retries on the same remote.
class DelayCallbackWatch final {
public:
    DelayCallbackWatch(const sptr<IRemoteObject> &remote, void (*purge)()) : remote_(remote)
    {
        if (remote_ != nullptr && remote_->IsProxyObject()) {
            recipient_ = new Recipient(purge);
            if (!remote_->AddDeathRecipient(recipient_)) {
                recipient_->dead = true;
            }
        }
    }

    ~DelayCallbackWatch()
    {
        if (recipient_ != nullptr && !IsDead()) {
            remote_->RemoveDeathRecipient(recipient_);
        }
    }

    DelayCallbackWatch(const DelayCallbackWatch &) = delete;
    DelayCallbackWatch &operator=(const DelayCallbackWatch &) = delete;

    bool IsDead() const
    {
        return recipient_ != nullptr && recipient_->dead.load();
    }

private:
    struct Recipient final : IRemoteObject::DeathRecipient {
        explicit Recipient(void (*purge)()) : purge_(purge) {}
        void OnRemoteDied(const wptr<IRemoteObject> &) override
        {
            dead = true;
            purge_();
        }
        std::atomic<bool> dead{ false };
        void (*purge_)();
    };
    sptr<IRemoteObject> remote_;
    sptr<Recipient> recipient_;
};
} // namespace OHOS::UDMF
#endif // UDMF_DELAY_CALLBACK_WATCH_H
