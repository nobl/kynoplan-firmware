#if defined(KYNOPLAN_GNSS_STREAM)

#include "Gesture.h"
#include "ProtocolConstants.h"

namespace kynoplan
{

Gesture::Event Gesture::sample(bool pressed, uint32_t nowMs)
{
    if (pressed && !pressed_) {
        pressed_ = true;
        ticked_ = false;
        escaped_ = false;
        pressedAtMs_ = nowMs;
        return Event::PRESS;
    }
    const uint32_t heldMs = nowMs - pressedAtMs_; // unsigned: wrap-safe
    if (pressed) {
        if (!escaped_ && heldMs >= HOLD_ESCAPE_MS) {
            escaped_ = true;
            ticked_ = true;
            return Event::ESCAPE;
        }
        if (!ticked_ && heldMs >= HOLD_TICK_MS) {
            ticked_ = true;
            return Event::TICK;
        }
        return Event::NONE;
    }
    if (!pressed_)
        return Event::NONE;
    pressed_ = false;
    if (heldMs < HOLD_TICK_MS || heldMs >= HOLD_RELEASE_MAX_MS)
        return Event::RELEASE;
    const bool twice = haveHold_ && nowMs - lastHoldMs_ < HOLD_TWICE_WINDOW_MS;
    // A completed HOLD_TWICE starts over, so a third HOLD is a plain HOLD again.
    haveHold_ = !twice;
    lastHoldMs_ = nowMs;
    return twice ? Event::HOLD_TWICE : Event::HOLD;
}

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
