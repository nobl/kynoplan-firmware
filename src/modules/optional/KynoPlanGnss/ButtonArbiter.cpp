#if defined(KYNOPLAN_GNSS_STREAM)

#include "ButtonArbiter.h"

namespace kynoplan
{

Gesture::Event ButtonArbiter::sample(bool down, uint32_t nowMs, bool established)
{
    const Gesture::Event ev = gesture_.sample(down, nowMs);
    letGo_ = gesture_.letGo() && !committed_;
    if (ev == Gesture::Event::PRESS) {
        latched_ = false;
        committed_ = false;
    }
    if (gesture_.pressed() && established)
        latched_ = true; // a press at WAITING_FOR_HOLD stays owned even if the transaction ends before its release
    owned_ = latched_ || established;
    if (ev == Gesture::Event::RELEASE)
        latched_ = false; // the release sample itself is still owned
    return ev;
}

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
