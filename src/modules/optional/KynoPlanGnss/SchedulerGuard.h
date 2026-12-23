#pragma once

#include <stdint.h>

// RAII scheduler suspension around one CC310 call: the BLE task cannot then spin on a library lock the loop holds.
// Policy supplies static suspend(), resume() and, with KYNOPLAN_GNSS_DIAG, stamp() and usSince(stamp).

// Leaf-only: an inner guard is counted and leaves the outer's suspension in place. Inside: no blocking, allocation,
// logging, mutex.

// The shared state is read and written only while the scheduler is suspended, so callers on different tasks are safe.
// Policy::suspend()/resume() must nest, as vTaskSuspendAll()/xTaskResumeAll() do.
#if defined(KYNOPLAN_GNSS_DIAG) && KYNOPLAN_GNSS_DIAG
#define KP_SCHED_GUARD_STATS 1
#else
#define KP_SCHED_GUARD_STATS 0
#endif

namespace kynoplan::crypto
{
struct SchedulerGuardStats {
    uint32_t guards = 0;
    uint32_t nested = 0;
    uint32_t maxUs = 0;
};

template <class Policy> class SchedulerGuard
{
  public:
    SchedulerGuard()
    {
        Policy::suspend(); // first: no task can then run between reading and writing `active`
        owner_ = !state().active;
        if (!owner_) {
            state().stats.nested++;
            return;
        }
        state().active = true;
#if KP_SCHED_GUARD_STATS
        start_ = Policy::stamp(); // after suspend: the tick count is frozen while suspended, the policy must not use it
#endif
    }

    ~SchedulerGuard()
    {
        if (owner_) {
#if KP_SCHED_GUARD_STATS
            const uint32_t us = Policy::usSince(start_);
            SchedulerGuardStats &s = state().stats;
            s.guards++;
            if (us > s.maxUs)
                s.maxUs = us;
#endif
            state().active = false;
        }
        Policy::resume();
    }

    SchedulerGuard(const SchedulerGuard &) = delete;
    SchedulerGuard &operator=(const SchedulerGuard &) = delete;

    static bool active() { return state().active; }
    static const SchedulerGuardStats &stats() { return state().stats; }
    static void resetForTest() { state() = State(); }

  private:
    struct State {
        bool active = false;
        SchedulerGuardStats stats;
    };
    static State &state()
    {
        static State s;
        return s;
    }

    bool owner_ = false;
#if KP_SCHED_GUARD_STATS
    uint32_t start_ = 0;
#endif
};

// Runs f() under one guard and returns its result.
template <class Policy, class F> auto runGuarded(F &&f) -> decltype(f())
{
    SchedulerGuard<Policy> g;
    return f();
}
} // namespace kynoplan::crypto
