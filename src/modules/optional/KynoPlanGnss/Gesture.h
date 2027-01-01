#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include "ProtocolConstants.h"
#include <stdint.h>

// SPEC 6.2 HOLD from (pressed, nowMs) samples: the 1000 ms tick while still pressed, then how the press was let go.
// Pure: the caller decides what each event means.
namespace kynoplan
{

// A release shorter than this is contact bounce: it neither ends the press nor starts a new one.
constexpr uint32_t RELEASE_DEBOUNCE_MS = 40;

class Gesture
{
  public:
    enum class Event : uint8_t {
        NONE,
        PRESS,   // press edge
        TICK,    // held for 1000 ms: a commit acts, otherwise the cue to let go
        RELEASE, // the release has lasted RELEASE_DEBOUNCE_MS, whether or not the press reached the tick
    };

    // At most one event per sample.
    Event sample(bool pressed, uint32_t nowMs);
    bool pressed() const { return pressed_; }
    // The last sample ended a press that had its tick and lasted less than HOLD_MAX_MS, up to the release edge. True
    // with RELEASE, or with the PRESS that follows a release no sample confirmed.
    bool letGo() const { return letGo_; }
    // On a released sample: the last press lasted HOLD_MAX_MS or more, from its first released sample on.
    bool releasedLong() const { return releasedAtMs_ - pressedAtMs_ >= HOLD_MAX_MS; } // wrap-safe

  private:
    void endPress();

    bool pressed_ = false;
    bool ticked_ = false;
    bool releasing_ = false; // released since releasedAtMs_, not yet for RELEASE_DEBOUNCE_MS
    bool letGo_ = false;
    uint32_t pressedAtMs_ = 0;
    uint32_t releasedAtMs_ = 0;
};

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
