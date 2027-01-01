#if defined(KYNOPLAN_GNSS_STREAM)

#include "Gesture.h"
#include "ProtocolConstants.h"

namespace kynoplan
{

void Gesture::endPress()
{
    pressed_ = false;
    releasing_ = false;
    letGo_ = ticked_ && releasedAtMs_ - pressedAtMs_ < HOLD_MAX_MS; // unsigned: wrap-safe
}

Gesture::Event Gesture::sample(bool pressed, uint32_t nowMs)
{
    letGo_ = false;
    if (pressed && pressed_ && releasing_ && nowMs - releasedAtMs_ >= RELEASE_DEBOUNCE_MS)
        endPress(); // the release lasted, unsampled: this is a new press
    if (pressed && !pressed_) {
        pressed_ = true;
        releasing_ = false;
        ticked_ = false;
        pressedAtMs_ = nowMs;
        return Event::PRESS;
    }
    if (pressed) {
        releasing_ = false;                                     // a bounce: the press goes on from its first edge
        if (!ticked_ && nowMs - pressedAtMs_ >= HOLD_TICK_MS) { // unsigned: wrap-safe
            ticked_ = true;
            return Event::TICK;
        }
        return Event::NONE;
    }
    if (!pressed_)
        return Event::NONE;
    if (!releasing_) {
        releasing_ = true;
        releasedAtMs_ = nowMs;
    }
    if (nowMs - releasedAtMs_ < RELEASE_DEBOUNCE_MS)
        return Event::NONE;
    endPress();
    return Event::RELEASE;
}

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
