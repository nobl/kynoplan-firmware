#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include <stdint.h>

// SPEC 6.2 HOLD from (pressed, nowMs) samples: recognised at the 1000 ms tick while still pressed, not at the release.
// Pure: the caller decides what each event means.
namespace kynoplan
{

class Gesture
{
  public:
    enum class Event : uint8_t {
        NONE,
        PRESS,   // press edge
        TICK,    // held for 1000 ms: the HOLD (and its haptic tick)
        RELEASE, // release edge, whether or not the press reached the tick
    };

    // At most one event per sample.
    Event sample(bool pressed, uint32_t nowMs);
    bool pressed() const { return pressed_; }

  private:
    bool pressed_ = false;
    bool ticked_ = false;
    uint32_t pressedAtMs_ = 0;
};

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
