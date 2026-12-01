#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include "Gesture.h"
#include <stdint.h>

// SPEC 3.4 HOLD precedence over the user button samples. Pure: the caller supplies the engine state at each sample and
// executes the decision. The transaction rules (1, and the cancel in 3) use the snapshot taken at the press edge; the
// stream rule (2) uses the state at the tick (RC2). Main loop only.
namespace kynoplan
{

class ButtonArbiter
{
  public:
    // The engine at this sample, after its due timers (a transaction expired at this instant is gone).
    struct View {
        uint32_t txGeneration; // EnrollTransaction::generation()
        bool txActive;
        bool txEstablished; // WAITING_FOR_HOLD
        bool streamRunning; // the live session's stream is STARTING or STREAMING
        bool linkUp;        // a BLE link is up (an active transaction implies one)
    };
    enum class Decision : uint8_t {
        NONE,           // not a HOLD tick
        COMMIT,         // rule 1: established at the press edge and still the same transaction
        IGNORED_STREAM, // rule 2: a stream runs at the tick; nothing happens, nothing is signalled (Q8)
        CANCEL,         // rule 3 with a transaction: CANCELLED{RELEASED_BY_BUTTON}, then the link is released
        RELEASE,        // rule 3 without a transaction: the plain link release (observed, not owned; Q2)
        NO_LINK,        // rule 4: nothing
    };
    struct Result {
        Decision decision;
        // True: the press belongs to the enrollment and nothing else may act on it (6.2 step 4). Every sample while a
        // transaction is established, and a press that was pressed at WAITING_FOR_HOLD, committed or cancelled, up to
        // and including its release sample.
        bool owned;
    };

    Result sample(bool down, uint32_t nowMs, const View &v);
    bool pressed() const { return gesture_.pressed(); }

  private:
    Decision decide(const View &v) const;

    Gesture gesture_;
    uint32_t edgeGeneration_ = 0;
    bool edgeEstablished_ = false;
    bool latched_ = false; // this press is owned until its release
};

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
