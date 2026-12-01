#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include <atomic>
#include <stddef.h>

namespace kynoplan
{

// Packets the main loop allocates for another task's pull: the static packetPool's alloc() takes no lock, so only
// the main loop allocates. take() and put() are lock-free and safe from any task.
template <typename T, size_t N> class PacketStash
{
  public:
    // Main loop: until at least n packets are held (n <= N). False if alloc() ran dry first.
    template <typename Alloc, typename Release> bool fill(size_t n, Alloc alloc, Release release)
    {
        for (size_t i = 0; i < N && held() < n; i++) {
            if (slots_[i].load())
                continue;
            T *p = alloc();
            if (!p)
                return false;
            T *expected = nullptr;
            if (!slots_[i].compare_exchange_strong(expected, p))
                release(p); // a put() refilled this slot meanwhile
        }
        return held() >= n;
    }

    // One held packet, or nullptr.
    T *take()
    {
        for (std::atomic<T *> &s : slots_)
            if (T *p = s.exchange(nullptr))
                return p;
        return nullptr;
    }

    // An untouched packet from take() back into a free slot; false = no slot, the caller releases it.
    bool put(T *p)
    {
        for (std::atomic<T *> &s : slots_) {
            T *expected = nullptr;
            if (s.compare_exchange_strong(expected, p))
                return true;
        }
        return false;
    }

    // Main loop: every held packet to release().
    template <typename Release> void drain(Release release)
    {
        for (std::atomic<T *> &s : slots_)
            if (T *p = s.exchange(nullptr))
                release(p);
    }

    size_t held() const
    {
        size_t n = 0;
        for (const std::atomic<T *> &s : slots_)
            n += s.load() != nullptr;
        return n;
    }

  private:
    std::atomic<T *> slots_[N] = {};
};

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
