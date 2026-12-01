#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include "ProtocolConstants.h"
#include "UptimeClock.h"
#include "concurrency/Lock.h"
#include "concurrency/LockGuard.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace kynoplan
{

constexpr size_t INGRESS_MAILBOX_SLOTS = 4;

// Frames handed from the BLE task (MeshModule::handleReceived) to the main loop: a copy only, nothing decoded there.
// When full the newest frame is dropped; the client times out and retries (SPEC 3.7).
class IngressMailbox
{
  public:
    struct Frame {
        uint8_t data[MAX_FRAME_BYTES];
        uint8_t len;
        uint32_t linkGen;   // the BLE link generation the frame arrived on; stale ones are discarded
        uint32_t connGen;   // the BLE connection (per-connection Hello throttles)
        uint32_t ingressMs; // the frame's instant (SPEC 10.4): Time::getMillis() at the push
    };
    static_assert(MAX_FRAME_BYTES <= UINT8_MAX, "Frame::len");

    // Stamped under the lock, so a reader that saw no frame in oldestIngressMs() sees none stamped before that look.
    bool push(const uint8_t *data, size_t len, uint32_t linkGen, uint32_t connGen)
    {
        if (len > MAX_FRAME_BYTES)
            return false;
        concurrency::LockGuard g(&lock_);
        if (count_ == INGRESS_MAILBOX_SLOTS)
            return false;
        Frame &f = slots_[(head_ + count_) % INGRESS_MAILBOX_SLOTS];
        memcpy(f.data, data, len);
        f.len = (uint8_t)len;
        f.linkGen = linkGen;
        f.connGen = connGen;
        f.ingressMs = Time::getMillis();
        count_++;
        return true;
    }

    // The ingress instant of the oldest queued frame; false if none is queued.
    bool oldestIngressMs(uint32_t &out)
    {
        concurrency::LockGuard g(&lock_);
        if (count_ == 0)
            return false;
        out = slots_[head_].ingressMs;
        return true;
    }

    bool pop(Frame &out)
    {
        concurrency::LockGuard g(&lock_);
        if (count_ == 0)
            return false;
        Frame &f = slots_[head_];
        out = f;
        memset(&f, 0, sizeof(f));
        head_ = (head_ + 1) % INGRESS_MAILBOX_SLOTS;
        count_--;
        return true;
    }

    size_t size()
    {
        concurrency::LockGuard g(&lock_);
        return count_;
    }

  private:
    concurrency::Lock lock_;
    Frame slots_[INGRESS_MAILBOX_SLOTS] = {};
    size_t head_ = 0;
    size_t count_ = 0;
};

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
