#if defined(KYNOPLAN_GNSS_STREAM)

#include "LedHeartbeat.h"

namespace kynoplan
{

LedHeartbeat ledHeartbeat;

void LedHeartbeat::noteFix(uint32_t nowMs)
{
    seen_ = true;
    lastFixMs_ = nowMs;
}

bool LedHeartbeat::fixed(uint32_t nowMs) const
{
    return seen_ && (uint32_t)(nowMs - lastFixMs_) < LED_FIX_LOST_MS;
}

LedStep LedHeartbeat::step(uint32_t nowMs)
{
    switch (phase_) {
    case 1:
        if (double_) {
            phase_ = 2;
            return {false, LED_DOUBLE_GAP_MS - LED_FLASH_MS};
        }
        phase_ = 0;
        return {false, LED_CYCLE_MS - LED_FLASH_MS};
    case 2:
        phase_ = 3;
        return {true, LED_FLASH_MS};
    case 3:
        phase_ = 0;
        return {false, LED_CYCLE_MS - LED_DOUBLE_GAP_MS - LED_FLASH_MS};
    default:
        forgetLostFix(nowMs);
        double_ = fixed(nowMs);
        phase_ = 1;
        return {true, LED_FLASH_MS};
    }
}

void LedHeartbeat::forgetLostFix(uint32_t nowMs)
{
    if (!fixed(nowMs))
        seen_ = false;
}

bool LedHeartbeat::drive(bool running, bool discharging, uint32_t nowMs, LedStep &out)
{
    forgetLostFix(nowMs); // every run, also while the heartbeat is off or stock
    if (!running)
        restart();
    if (!running || !discharging)
        return false;
    out = step(nowMs);
    return true;
}

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
