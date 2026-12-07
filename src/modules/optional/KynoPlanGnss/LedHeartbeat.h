#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include <stdint.h>

// Green heartbeat pattern of StatusLEDModule: the stock single flash, or a double flash while the receiver has a fix.
// Pure: the caller supplies the clock and writes the LED.
namespace kynoplan
{

constexpr uint32_t LED_FLASH_MS = 1;        // stock on-time (StatusLEDModule's my_interval = 1)
constexpr uint32_t LED_CYCLE_MS = 1000;     // stock cycle: 1 ms on, 999 ms off
constexpr uint32_t LED_DOUBLE_GAP_MS = 200; // start of the first flash to the start of the second
constexpr uint32_t LED_FIX_LOST_MS = 3000;  // no valid fix this long ends the double flash

struct LedStep {
    bool on;           // LED level to write now
    uint32_t nextInMs; // run again after this
};

class LedHeartbeat
{
  public:
    // A measured fix (GnssEpoch::valid) was seen at nowMs.
    void noteFix(uint32_t nowMs);
    // Next LED level and delay. The fix decision is taken at the start of each cycle, so a cycle is never cut short.
    LedStep step(uint32_t nowMs);
    // The heartbeat is not running (charging, disabled, critical): the next step starts a new cycle.
    void restart() { phase_ = 0; }

  private:
    bool fixed(uint32_t nowMs) const;
    uint8_t phase_ = 0; // 0 cycle start, 1 first flash lit, 2 gap, 3 second flash lit
    bool double_ = false;
    bool seen_ = false;
    uint32_t lastFixMs_ = 0;
};

// Shared by the GPS drain (noteFix) and StatusLEDModule (step); both run on the main loop.
extern LedHeartbeat ledHeartbeat;

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
