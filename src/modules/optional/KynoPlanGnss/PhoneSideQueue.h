#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include "ProtocolConstants.h"
#include "concurrency/Lock.h"
#include "concurrency/LockGuard.h"
#include <atomic>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace kynoplan
{

constexpr size_t PHONE_SIDE_QUEUE_SLOTS = 3;

// Port-300 frames for the BLE PhoneAPI only (SPEC 3.4 Routing): the main loop pushes, the BLE PhoneAPI pulls after the
// shared toPhoneQueue is empty. A link event flushes it; a push for a link generation that is no longer current is refused.
class PhoneSideQueue
{
  public:
    struct Slot {
        uint8_t data[MAX_FRAME_BYTES];
        uint8_t len;
        uint32_t id; // MeshPacket id, drawn on the main loop at the push
    };
    static_assert(MAX_FRAME_BYTES <= UINT8_MAX, "Slot::len");

    // Refused when full, oversized, or when `linkGen` no longer equals `currentLinkGen` (read under the lock, so a flush
    // after the link event and this push are ordered: a frame of the old link never lands after the flush).
    bool push(const uint8_t *data, size_t len, uint32_t id, uint32_t linkGen, const std::atomic<uint32_t> &currentLinkGen)
    {
        if (len > MAX_FRAME_BYTES)
            return false;
        concurrency::LockGuard g(&lock_);
        if (count_ == PHONE_SIDE_QUEUE_SLOTS || currentLinkGen.load() != linkGen)
            return false;
        Slot &s = slots_[(head_ + count_) % PHONE_SIDE_QUEUE_SLOTS];
        memcpy(s.data, data, len);
        s.len = (uint8_t)len;
        s.id = id;
        count_++;
        delivered_ = false;
        return true;
    }

    // Copies the oldest frame out and removes it; false if empty. `remaining` is the depth after the pop.
    bool pop(uint8_t *out, size_t cap, size_t &len, uint32_t &id, size_t &remaining)
    {
        concurrency::LockGuard g(&lock_);
        if (count_ == 0 || cap < slots_[head_].len)
            return false;
        Slot &s = slots_[head_];
        len = s.len;
        id = s.id;
        memcpy(out, s.data, len);
        memset(&s, 0, sizeof(s));
        head_ = (head_ + 1) % PHONE_SIDE_QUEUE_SLOTS;
        remaining = --count_;
        return true;
    }

    // A read found nothing to pop. ATT allows one outstanding read, so every frame popped before it has been received.
    void noteEmptyRead()
    {
        concurrency::LockGuard g(&lock_);
        if (count_ == 0)
            delivered_ = true;
    }
    // Nothing queued, and every popped frame was followed by an empty read (or flushed).
    bool delivered()
    {
        concurrency::LockGuard g(&lock_);
        return delivered_;
    }

    void flush()
    {
        concurrency::LockGuard g(&lock_);
        memset(slots_, 0, sizeof(slots_));
        head_ = count_ = 0;
        delivered_ = true;
    }

    size_t size()
    {
        concurrency::LockGuard g(&lock_);
        return count_;
    }
    bool empty() { return size() == 0; }
    bool hasSpace() { return size() < PHONE_SIDE_QUEUE_SLOTS; }

  private:
    concurrency::Lock lock_;
    Slot slots_[PHONE_SIDE_QUEUE_SLOTS] = {};
    size_t head_ = 0;
    size_t count_ = 0;
    bool delivered_ = true;
};

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
