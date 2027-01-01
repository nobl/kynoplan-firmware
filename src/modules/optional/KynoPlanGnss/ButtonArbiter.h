#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include "Gesture.h"
#include <stdint.h>

// SPEC 3.4 / 6.2 step 4 ownership of the user button samples; the HOLD precedence is LinkPolicy's, and the engine
// claims the press when its tick commits the transaction or its release cancels one. Main loop only.
namespace kynoplan
{

class ButtonArbiter
{
  public:
    // One sample. established: the transaction is at WAITING_FOR_HOLD now (after the timers due at this sample).
    Gesture::Event sample(bool down, uint32_t nowMs, bool established);
    // Decides the new press's ownership; again after the same sample's letGo() acted, which can end the transaction.
    void pressEdge(bool established);
    // The tick committed: this press is owned up to and including its release sample, and letting go does nothing more.
    void claimCommit()
    {
        latched_ = true;
        committed_ = true;
        owned_ = true;
    }
    // The release sample cancelled the transaction: only this sample is owned, so a press held on for the shutdown
    // never is.
    void claimRelease() { owned_ = true; }
    // The last sample let go of a HOLD that did not commit (Gesture::letGo()): what releases or cancels acts now.
    bool letGo() const { return letGo_; }
    // True (6.2 step 4): a press made at WAITING_FOR_HOLD up to its release, a claimed sample, and every released sample
    // at WAITING_FOR_HOLD, except after a press of HOLD_MAX_MS or more until the next one.
    bool owned() const { return owned_; }
    bool pressed() const { return gesture_.pressed(); }

  private:
    Gesture gesture_;
    bool latched_ = false;   // this press is owned until its release
    bool committed_ = false; // this press committed at its tick
    bool letGo_ = false;
    bool owned_ = false;
};

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
