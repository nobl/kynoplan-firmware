#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include "Platform.h"
#include <stdint.h>

// SPEC 6.2/6.3 owner signals as LED segments anchored to their start time, so a late update() never drifts a cycle; a
// stall that would skip a segment of a repeating signal, or cut a code blink by over 50 ms, restarts it from the top.
namespace kynoplan
{

enum class Signal : uint8_t {
    NONE,
    ARMED,             // 1 s on / 1 s off, repeated; SHORT pulse at start
    ARMED_REPLACE_ALL, // the same LED; LONG pulse at start
    CODE,              // 6.3 comparison code, repeated
    FAILURE,           // 10 x (100 on / 100 off); LONG pulses at 0 and 1000 ms (also the lockout refusal)
    SUCCESS,           // 3 s on; SHORT pulse at start
};

class SignalPlayer
{
  public:
    static constexpr uint32_t IDLE = UINT32_MAX;

    explicit SignalPlayer(SignalOutput &out) : out_(out) {}

    // Replaces whatever plays; first/second (1..4) are the CODE blink groups, tag names the attempt the CODE belongs to.
    void play(Signal s, uint32_t nowMs, uint8_t first = 0, uint8_t second = 0, uint32_t tag = 0);
    // True once the CODE tagged tag has shown its marker and both groups in one pass without a stall; atMs = the
    // scheduled end of that pass (the last blink's off), independent of when update() noticed it.
    bool codeShown(uint32_t tag, uint32_t &atMs) const;
    // LED off, nothing playing.
    void stop();
    void cue(HapticCue c) { out_.haptic(c); }
    // Applies what is due at nowMs; ms until the next LED edge or cue, IDLE when nothing plays.
    uint32_t update(uint32_t nowMs);
    Signal current() const { return signal_; }

    // One CODE cycle: 6000 + 600 * (first + second) ms, 7.2 s for "1 then 1" to 10.8 s for "4 then 4".
    static uint32_t codeCycleMs(uint8_t first, uint8_t second);

  private:
    struct Segment {
        uint32_t ms;
        bool on;
        bool blink; // a CODE group's on or off: it must not be cut short
    };
    size_t segmentCount() const;
    Segment segment(size_t i) const;
    bool repeats() const;
    void setLed(bool on);

    SignalOutput &out_;
    Signal signal_ = Signal::NONE;
    uint32_t startMs_ = 0;
    uint8_t first_ = 0;
    uint8_t second_ = 0;
    uint8_t cuesDone_ = 0;
    size_t segIndex_ = 0;
    uint32_t segStartMs_ = 0;
    uint32_t tag_ = 0;
    bool shown_ = false;
    uint32_t shownAtMs_ = 0;
    bool ledKnown_ = false;
    bool ledOn_ = false;
};

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
