#if defined(KYNOPLAN_GNSS_STREAM)

#include "ButtonArbiter.h"

namespace kynoplan
{

ButtonArbiter::Result ButtonArbiter::sample(bool down, uint32_t nowMs, const View &v)
{
    Result r{Decision::NONE, false};
    const bool established = v.txActive && v.txEstablished;
    const Gesture::Event ev = gesture_.sample(down, nowMs);
    if (ev == Gesture::Event::PRESS) {
        edgeGeneration_ = v.txGeneration;
        edgeEstablished_ = established;
        latched_ = false;
    } else if (ev == Gesture::Event::TICK) {
        r.decision = decide(v);
        if (r.decision == Decision::COMMIT || r.decision == Decision::CANCEL)
            latched_ = true;
    }
    if (gesture_.pressed() && established)
        latched_ = true; // a press at WAITING_FOR_HOLD stays owned even if the transaction ends before its release
    r.owned = latched_ || established;
    if (ev == Gesture::Event::RELEASE)
        latched_ = false; // the release sample itself is still owned
    return r;
}

ButtonArbiter::Decision ButtonArbiter::decide(const View &v) const
{
    if (edgeEstablished_ && v.txActive && v.txEstablished && v.txGeneration == edgeGeneration_)
        return Decision::COMMIT;
    if (v.streamRunning)
        return Decision::IGNORED_STREAM;
    if (v.txActive)
        return Decision::CANCEL;
    return v.linkUp ? Decision::RELEASE : Decision::NO_LINK;
}

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
