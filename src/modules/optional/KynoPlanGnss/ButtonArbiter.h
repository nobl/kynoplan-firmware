#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include "Gesture.h"
#include <stdint.h>

// SPEC 3.4 / 6.2 step 4 ownership of the user button samples; the HOLD precedence is LinkPolicy's, and the engine
// claims the press when the tick commits or cancels the transaction. Main loop only.
namespace kynoplan
{

class ButtonArbiter
{
  public:
    // One sample. established: the transaction is at WAITING_FOR_HOLD now (after the timers due at this sample).
    Gesture::Event sample(bool down, uint32_t nowMs, bool established);
    // The tick committed or cancelled the transaction: this press is owned up to and including its release sample.
    void claim()
    {
        latched_ = true;
        owned_ = true;
    }
    // True (6.2 step 4): every sample while a transaction is established, and a press made at WAITING_FOR_HOLD or
    // claimed, up to its release. A plain HOLD outside a transaction is never owned.
    bool owned() const { return owned_; }
    bool pressed() const { return gesture_.pressed(); }

  private:
    Gesture gesture_;
    bool latched_ = false; // this press is owned until its release
    bool owned_ = false;
};

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
