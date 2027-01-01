#if defined(KYNOPLAN_GNSS_STREAM)

#include "ButtonArbiter.h"

namespace kynoplan
{

Gesture::Event ButtonArbiter::sample(bool down, uint32_t nowMs, bool established)
{
    const Gesture::Event ev = gesture_.sample(down, nowMs);
    letGo_ = gesture_.letGo() && !committed_;
    if (ev == Gesture::Event::PRESS)
        pressEdge(established);
    // ButtonThread reports clicks and the shutdown only after the release: owning a short press from there swallows its
    // click, and a long one stays free for the polls the stock long release takes.
    owned_ = latched_ || (established && !down && !gesture_.releasedLong());
    if (ev == Gesture::Event::RELEASE)
        latched_ = false; // the release sample itself is still owned
    return ev;
}

void ButtonArbiter::pressEdge(bool established)
{
    latched_ = established; // stays owned even if the transaction ends before its release
    committed_ = false;
    owned_ = established;
}

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
