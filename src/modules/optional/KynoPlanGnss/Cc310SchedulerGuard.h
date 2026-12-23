#pragma once

// Scheduler guard for nRF52 CC310 library calls; KP_CC310_GUARDED is the plain call without KYNOPLAN_GNSS_STREAM.
// No deadlock: the library lock spins, its users (loop and BLE task) differ in priority, and no library call blocks.
#if defined(KYNOPLAN_GNSS_STREAM)

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace kynoplan::crypto
{
// The library uses a message in place only if it is 4-byte aligned and in RAM (from CC310_RAM_BASE up), and otherwise
// mallocs a copy, which must not happen under the guard. Returns msg, its copy in buf, or nullptr if buf is too small.
constexpr uintptr_t CC310_RAM_BASE = 0x20000000;
inline const uint8_t *cc310InPlace(const uint8_t *msg, size_t len, uint8_t *buf, size_t bufLen)
{
    if (len == 0 || (((uintptr_t)msg & 3) == 0 && (uintptr_t)msg >= CC310_RAM_BASE))
        return msg;
    if (len > bufLen)
        return nullptr;
    memcpy(buf, msg, len);
    return buf;
}
} // namespace kynoplan::crypto

#endif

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

#define KP_CC310_GUARDED(...) kynoplan::crypto::runGuarded<kynoplan::crypto::Cc310SchedulerPolicy>([&]() { return __VA_ARGS__; })

#else

#define KP_CC310_GUARDED(...) __VA_ARGS__

#endif
