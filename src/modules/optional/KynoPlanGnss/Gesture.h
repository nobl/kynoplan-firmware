#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include <stdint.h>

// SPEC 6.2 button gestures from (pressed, nowMs) samples: HOLD = released in [1000, 2000) ms, HOLD_TWICE = a HOLD
// less than 5000 ms after the previous HOLD's release. Pure: the caller decides what each event means.
namespace kynoplan
{

class Gesture
{
  public:
    enum class Event : uint8_t {
        NONE,
        PRESS,      // press edge
        TICK,       // held for 1000 ms: the haptic tick
        ESCAPE,     // held for 3900 ms: aborts an owned attempt
        HOLD,       // release edge of a HOLD
        HOLD_TWICE, // release edge of a HOLD that completes a HOLD_TWICE
        RELEASE,    // any other release edge
    };

    // At most one event per sample; a sample that skips past both 1000 and 3900 ms gives ESCAPE.
    Event sample(bool pressed, uint32_t nowMs);
    bool pressed() const { return pressed_; }

  private:
    bool pressed_ = false;
    bool ticked_ = false;
    bool escaped_ = false;
    bool haveHold_ = false;
    uint32_t pressedAtMs_ = 0;
    uint32_t lastHoldMs_ = 0;
};

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
