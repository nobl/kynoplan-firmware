#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include "Platform.h"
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

// Frames handed from the BLE task (the MeshService::handleToRadio() client-frame tap) to the main loop: a copy only.
// When full the newest frame is dropped; the client times out and retries (SPEC 3.7).
class IngressMailbox
{
  public:
    struct Frame {
        uint8_t data[MAX_FRAME_BYTES + 1]; // one more: an oversized kpRx write keeps a length decodeFrame() refuses
        uint8_t len;
        Carrier carrier;
        bool phoneUp;       // the BLE PhoneAPI was configured (want_config) when a port-300 frame arrived
        uint32_t linkGen;   // the generation of its carrier the frame arrived on; stale ones are discarded
        uint32_t connGen;   // the BLE connection (per-connection Hello throttles)
        uint32_t ingressMs; // the frame's instant (SPEC 10.4): Time::getMillis() at the push
    };
    static_assert(MAX_FRAME_BYTES + 1 <= UINT8_MAX, "Frame::len");

    // Stamped under the lock, so a reader that saw no frame in oldestIngressMs() sees none stamped before that look.
    // GATT accepts up to GATT_WRITE_MAX_BYTES and keeps the first MAX_FRAME_BYTES + 1 of an oversized one (3.1a).
    bool push(const uint8_t *data, size_t len, uint32_t linkGen, uint32_t connGen, Carrier carrier = Carrier::PORT300,
              bool phoneUp = true)
    {
        if (len > (carrier == Carrier::GATT ? GATT_WRITE_MAX_BYTES : MAX_FRAME_BYTES))
            return false;
        if (len > MAX_FRAME_BYTES)
            len = MAX_FRAME_BYTES + 1;
        concurrency::LockGuard g(&lock_);
        if (count_ == INGRESS_MAILBOX_SLOTS)
            return false;
        Frame &f = slots_[(head_ + count_) % INGRESS_MAILBOX_SLOTS];
        memcpy(f.data, data, len);
        f.len = (uint8_t)len;
        f.carrier = carrier;
        f.phoneUp = phoneUp;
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
