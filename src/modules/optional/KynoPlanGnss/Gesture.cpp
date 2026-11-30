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
        pressedAtMs_ = nowMs;
        return Event::PRESS;
    }
    if (pressed) {
        if (!ticked_ && nowMs - pressedAtMs_ >= HOLD_TICK_MS) { // unsigned: wrap-safe
            ticked_ = true;
            return Event::TICK;
        }
        return Event::NONE;
    }
    if (!pressed_)
        return Event::NONE;
    pressed_ = false;
    return Event::RELEASE;
}

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
