#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include "Platform.h"
#include <stdint.h>

// SPEC 6.2 owner signals, haptic only: each is a short sequence of cues anchored to its start time.
namespace kynoplan
{

enum class Signal : uint8_t {
    NONE,
    SUCCESS, // SHORT pulses at 0 and 300 ms (distinct from the single TICK)
    FAILURE, // LONG pulses at 0 and 1000 ms
};

class SignalPlayer
{
  public:
    static constexpr uint32_t IDLE = UINT32_MAX;

    explicit SignalPlayer(SignalOutput &out) : out_(out) {}

    // Replaces whatever plays; the first cue is due at once. A driver that plays the whole pattern (pattern()) gets it
    // in one call and no cues follow.
    void play(Signal s, uint32_t nowMs);
    void stop();
    void cue(HapticCue c) { out_.haptic(c); }
    // Plays the cues due at nowMs; ms until the next one, IDLE when nothing plays.
    uint32_t update(uint32_t nowMs);
    Signal current() const { return signal_; }

  private:
    SignalOutput &out_;
    Signal signal_ = Signal::NONE;
    uint32_t startMs_ = 0;
    uint8_t cuesDone_ = 0;
    bool driverPattern_ = false; // the last play() went to out_.pattern(): stop() must reach the driver
};

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
