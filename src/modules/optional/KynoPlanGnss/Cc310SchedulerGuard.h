#pragma once

// The scheduler guard for CC310 library calls on the nRF52, shared by every guarded caller (one guard state).
#if defined(KYNOPLAN_GNSS_STREAM) && defined(ARCH_NRF52)

#include "FreeRTOS.h"
#include "SchedulerGuard.h"
#include "task.h"
#include <Arduino.h>

namespace kynoplan::crypto
{
struct Cc310SchedulerPolicy {
    static void suspend() { vTaskSuspendAll(); }
    static void resume() { (void)xTaskResumeAll(); }
#if KP_SCHED_GUARD_STATS
    // The cycle counter (the tick count is frozen while suspended), enabled without a reset and restored afterwards:
    // left on, micros() would read CYCCNT / 64 and wrap every 67 s.
    static uint32_t stamp()
    {
        Saved &s = saved();
        s.trace = CoreDebug->DEMCR & CoreDebug_DEMCR_TRCENA_Msk;
        CoreDebug->DEMCR |= CoreDebug_DEMCR_TRCENA_Msk;
        s.counter = DWT->CTRL & DWT_CTRL_CYCCNTENA_Msk;
        DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk;
        return DWT->CYCCNT;
    }
    static uint32_t usSince(uint32_t start)
    {
        const uint32_t cycles = DWT->CYCCNT - start;
        const Saved &s = saved();
        if (!s.counter)
            DWT->CTRL &= ~DWT_CTRL_CYCCNTENA_Msk;
        if (!s.trace)
            CoreDebug->DEMCR &= ~CoreDebug_DEMCR_TRCENA_Msk;
        return cycles / (SystemCoreClock / 1000000U);
    }

  private:
    struct Saved {
        bool trace = false;   // TRCENA was set before stamp()
        bool counter = false; // CYCCNTENA was set before stamp()
    };
    static Saved &saved()
    {
        static Saved s;
        return s;
    }
#endif
};
} // namespace kynoplan::crypto

#endif
