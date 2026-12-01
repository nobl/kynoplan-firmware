#if defined(KYNOPLAN_GNSS_STREAM)

#include "EnrollCooldown.h"

namespace kynoplan
{

void EnrollCooldown::recordFailure(uint32_t nowMs)
{
    if (++failures_ < ENROLL_COOLDOWN_FAILURES)
        return;
    failures_ = 0;
    active_ = true;
    startMs_ = nowMs;
}

void EnrollCooldown::clear()
{
    failures_ = 0;
    active_ = false;
}

uint32_t EnrollCooldown::remainingMs(uint32_t nowMs)
{
    if (!active_)
        return 0;
    const uint32_t elapsed = nowMs - startMs_;
    if (elapsed >= ENROLL_COOLDOWN_MS) {
        active_ = false; // expired: a later wrap of the elapsed time cannot revive it
        return 0;
    }
    return ENROLL_COOLDOWN_MS - elapsed;
}

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
