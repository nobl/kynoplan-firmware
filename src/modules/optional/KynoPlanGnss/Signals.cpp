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

// The haptic cues of s in time order; false past the last one.
bool cueOf(Signal s, size_t i, Cue &out)
{
    switch (s) {
    case Signal::ARMED:
    case Signal::SUCCESS:
        out = {0, HapticCue::SHORT};
        return i == 0;
    case Signal::ARMED_REPLACE_ALL:
        out = {0, HapticCue::LONG};
        return i == 0;
    case Signal::FAILURE:
        out = {i == 0 ? 0 : FAILURE_SECOND_PULSE_MS, HapticCue::LONG};
        return i < 2;
    default:
        return false;
    }
}
} // namespace

uint32_t SignalPlayer::codeCycleMs(uint8_t first, uint8_t second)
{
    return CODE_MARKER_MS + CODE_MARKER_GAP_MS + (first + second) * (CODE_BLINK_ON_MS + CODE_BLINK_OFF_MS) + CODE_GROUP_PAUSE_MS +
           CODE_CYCLE_PAUSE_MS;
}

void SignalPlayer::play(Signal s, uint32_t nowMs, uint8_t first, uint8_t second)
{
    signal_ = s;
    startMs_ = nowMs;
    first_ = first;
    second_ = second;
    cuesDone_ = 0;
    update(nowMs);
}

void SignalPlayer::stop()
{
    signal_ = Signal::NONE;
    setLed(false);
}

void SignalPlayer::setLed(bool on)
{
    if (ledKnown_ && ledOn_ == on)
        return;
    ledKnown_ = true;
    ledOn_ = on;
    out_.setLed(on);
}

bool SignalPlayer::repeats() const
{
    return signal_ == Signal::ARMED || signal_ == Signal::ARMED_REPLACE_ALL || signal_ == Signal::CODE;
}

size_t SignalPlayer::segmentCount() const
{
    switch (signal_) {
    case Signal::ARMED:
    case Signal::ARMED_REPLACE_ALL:
        return 2;
    case Signal::CODE:
        return 4 + 2 * (size_t)first_ + 2 * (size_t)second_;
    case Signal::FAILURE:
        return 2 * FAILURE_BLINKS;
    case Signal::SUCCESS:
        return 1;
    default:
        return 0;
    }
}

SignalPlayer::Segment SignalPlayer::segment(size_t i) const
{
    switch (signal_) {
    case Signal::ARMED:
    case Signal::ARMED_REPLACE_ALL:
        return i == 0 ? Segment{ARMED_PULSE_ON_MS, true} : Segment{ARMED_PULSE_OFF_MS, false};
    case Signal::FAILURE:
        return Segment{FAILURE_BLINK_MS, i % 2 == 0};
    case Signal::SUCCESS:
        return Segment{SUCCESS_STEADY_MS, true};
    default:
        break;
    }
    // CODE: marker, gap, first x (on, off), group pause, second x (on, off), cycle pause.
    const size_t secondStart = 3 + 2 * (size_t)first_;
    if (i == 0)
        return Segment{CODE_MARKER_MS, true};
    if (i == 1)
        return Segment{CODE_MARKER_GAP_MS, false};
    if (i < secondStart - 1)
        return (i - 2) % 2 == 0 ? Segment{CODE_BLINK_ON_MS, true} : Segment{CODE_BLINK_OFF_MS, false};
    if (i == secondStart - 1)
        return Segment{CODE_GROUP_PAUSE_MS, false};
    if (i < secondStart + 2 * (size_t)second_)
        return (i - secondStart) % 2 == 0 ? Segment{CODE_BLINK_ON_MS, true} : Segment{CODE_BLINK_OFF_MS, false};
    return Segment{CODE_CYCLE_PAUSE_MS, false};
}

uint32_t SignalPlayer::update(uint32_t nowMs)
{
    if (signal_ == Signal::NONE)
        return IDLE;
    const uint32_t elapsed = nowMs - startMs_;
    uint32_t next = IDLE;
    Cue c;
    while (cueOf(signal_, cuesDone_, c)) {
        if (c.atMs > elapsed) {
            next = c.atMs - elapsed;
            break;
        }
        out_.haptic(c.cue);
        cuesDone_++;
    }
    const size_t n = segmentCount();
    uint32_t total = 0;
    for (size_t i = 0; i < n; i++)
        total += segment(i).ms;
    if (total == 0 || (!repeats() && elapsed >= total)) {
        stop();
        return IDLE;
    }
    const uint32_t pos = repeats() ? elapsed % total : elapsed;
    uint32_t end = 0;
    for (size_t i = 0; i < n; i++) {
        const Segment s = segment(i);
        end += s.ms;
        if (pos < end) {
            setLed(s.on);
            const uint32_t left = end - pos;
            return left < next ? left : next;
        }
    }
    return next; // not reached: pos < total
}

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
