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

void SignalPlayer::play(Signal s, uint32_t nowMs, uint8_t first, uint8_t second, uint32_t tag)
{
    signal_ = s;
    startMs_ = nowMs;
    first_ = first;
    second_ = second;
    cuesDone_ = 0;
    segIndex_ = 0;
    segStartMs_ = nowMs;
    tag_ = tag;
    shown_ = false;
    shownAtMs_ = 0;
    update(nowMs);
}

bool SignalPlayer::codeShown(uint32_t tag, uint32_t &atMs) const
{
    if (signal_ != Signal::CODE || tag_ != tag || !shown_)
        return false;
    atMs = shownAtMs_;
    return true;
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
        return i == 0 ? Segment{ARMED_PULSE_ON_MS, true, false} : Segment{ARMED_PULSE_OFF_MS, false, false};
    case Signal::FAILURE:
        return Segment{FAILURE_BLINK_MS, i % 2 == 0, false};
    case Signal::SUCCESS:
        return Segment{SUCCESS_STEADY_MS, true, false};
    default:
        break;
    }
    // CODE: marker, gap, first x (on, off), group pause, second x (on, off), cycle pause.
    const size_t secondStart = 3 + 2 * (size_t)first_;
    if (i == 0)
        return Segment{CODE_MARKER_MS, true, false};
    if (i == 1)
        return Segment{CODE_MARKER_GAP_MS, false, false};
    if (i < secondStart - 1)
        return (i - 2) % 2 == 0 ? Segment{CODE_BLINK_ON_MS, true, true} : Segment{CODE_BLINK_OFF_MS, false, true};
    if (i == secondStart - 1)
        return Segment{CODE_GROUP_PAUSE_MS, false, false};
    if (i < secondStart + 2 * (size_t)second_)
        return (i - secondStart) % 2 == 0 ? Segment{CODE_BLINK_ON_MS, true, true} : Segment{CODE_BLINK_OFF_MS, false, true};
    return Segment{CODE_CYCLE_PAUSE_MS, false, false};
}

uint32_t SignalPlayer::update(uint32_t nowMs)
{
    if (signal_ == Signal::NONE)
        return IDLE;
    const uint32_t elapsed = nowMs - startMs_;
    uint32_t nextCue = IDLE;
    Cue c;
    while (cueOf(signal_, cuesDone_, c)) {
        if (c.atMs > elapsed) {
            nextCue = c.atMs - elapsed;
            break;
        }
        out_.haptic(c.cue);
        cuesDone_++;
    }
    const size_t n = segmentCount();
    if (n == 0) {
        stop();
        return IDLE;
    }
    // Segment by segment, ends anchored to the start; a repeating signal never skips a whole segment.
    for (;;) {
        const uint32_t ms = segment(segIndex_).ms;
        const uint32_t into = nowMs - segStartMs_;
        if (into < ms)
            break;
        size_t next = segIndex_ + 1;
        if (next == n) {
            if (!repeats()) {
                stop();
                return IDLE;
            }
            next = 0;
        }
        const Segment upcoming = segment(next);
        const uint32_t late = into - ms;
        if (repeats() && (late >= upcoming.ms || (upcoming.blink && late > CODE_BLINK_LATE_MAX_MS))) {
            // A stall would skip a segment or cut a blink short: restart from the marker, that cycle does not count.
            segIndex_ = 0;
            segStartMs_ = nowMs;
            break;
        }
        segStartMs_ += ms;
        segIndex_ = next;
        if (signal_ == Signal::CODE && segIndex_ == n - 1 && !shown_) {
            shown_ = true; // marker and both groups shown in one pass: the cycle pause began at its anchored start
            shownAtMs_ = segStartMs_;
        }
    }
    const Segment s = segment(segIndex_);
    setLed(s.on);
    const uint32_t left = s.ms - (nowMs - segStartMs_);
    return left < nextCue ? left : nextCue;
}

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
