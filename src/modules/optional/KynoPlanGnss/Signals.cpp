#if defined(KYNOPLAN_GNSS_STREAM)

#include "Signals.h"
#include "ProtocolConstants.h"

namespace kynoplan
{

namespace
{
struct Cue {
    uint32_t atMs;
    HapticCue cue;
};

// The cues of s in time order, for an output without pattern() (no DRV2605; the native fakes); false past the last.
bool cueOf(Signal s, size_t i, Cue &out)
{
    switch (s) {
    case Signal::SUCCESS:
        out = {i == 0 ? 0 : SUCCESS_SECOND_PULSE_MS, HapticCue::SHORT};
        return i < 2;
    case Signal::FAILURE:
        out = {i == 0 ? 0 : FAILURE_SECOND_PULSE_MS, HapticCue::LONG};
        return i < 2;
    default:
        return false;
    }
}
} // namespace

void SignalPlayer::play(Signal s, uint32_t nowMs)
{
    startMs_ = nowMs;
    cuesDone_ = 0;
    driverPattern_ = (s == Signal::SUCCESS && out_.pattern(HapticPattern::SUCCESS)) ||
                     (s == Signal::FAILURE && out_.pattern(HapticPattern::FAILURE));
    signal_ = driverPattern_ ? Signal::NONE : s;
    update(nowMs);
}

void SignalPlayer::stop()
{
    signal_ = Signal::NONE;
    if (driverPattern_)
        out_.stopPattern();
    driverPattern_ = false;
}

uint32_t SignalPlayer::update(uint32_t nowMs)
{
    const uint32_t elapsed = nowMs - startMs_;
    Cue c;
    while (cueOf(signal_, cuesDone_, c)) {
        if (c.atMs > elapsed)
            return c.atMs - elapsed;
        out_.haptic(c.cue);
        cuesDone_++;
    }
    signal_ = Signal::NONE;
    return IDLE;
}

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
