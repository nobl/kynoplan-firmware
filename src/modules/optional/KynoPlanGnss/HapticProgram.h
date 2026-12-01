#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include "Platform.h"
#include "ProtocolConstants.h"
#include <stdint.h>

// SPEC 6.2 owner signals as DRV2605 waveform-sequencer programs (registers 0x04-0x0B): each slot is a library effect
// (1..123) or a wait (bit 7 set, bits 6:0 in 10 ms steps); a 0 slot ends the sequence. The chip times the whole
// pattern, so the main loop never does. Effect ids and nominal durations are starting values, to be tuned on HW (H5).
namespace kynoplan
{

constexpr uint8_t HAPTIC_SLOTS = 8;
constexpr uint8_t HAPTIC_WAIT = 0x80;
constexpr uint8_t HAPTIC_WAIT_MAX_STEPS = 0x7f;
constexpr uint32_t HAPTIC_WAIT_STEP_MS = 10;

constexpr uint8_t HAPTIC_TICK_EFFECT = 1;   // library 1: strong click 100%
constexpr uint8_t HAPTIC_SHORT_EFFECT = 47; // library 1: buzz 1 100%
constexpr uint8_t HAPTIC_LONG_EFFECT = 15;  // library 1: 750 ms alert 100%
constexpr uint32_t HAPTIC_SHORT_NOMINAL_MS = 100;
constexpr uint32_t HAPTIC_LONG_NOMINAL_MS = 750;

// The wait slot that puts the second pulse `offsetMs` after the start of a first pulse lasting `pulseMs`.
constexpr uint8_t hapticWaitSlot(uint32_t offsetMs, uint32_t pulseMs)
{
    return (uint8_t)(HAPTIC_WAIT | ((offsetMs - pulseMs) / HAPTIC_WAIT_STEP_MS));
}
static_assert(SUCCESS_SECOND_PULSE_MS > HAPTIC_SHORT_NOMINAL_MS &&
                  (SUCCESS_SECOND_PULSE_MS - HAPTIC_SHORT_NOMINAL_MS) / HAPTIC_WAIT_STEP_MS <= HAPTIC_WAIT_MAX_STEPS,
              "the SUCCESS gap fits one wait slot");
static_assert(FAILURE_SECOND_PULSE_MS > HAPTIC_LONG_NOMINAL_MS &&
                  (FAILURE_SECOND_PULSE_MS - HAPTIC_LONG_NOMINAL_MS) / HAPTIC_WAIT_STEP_MS <= HAPTIC_WAIT_MAX_STEPS,
              "the FAILURE gap fits one wait slot");

struct HapticProgram {
    uint8_t count = 0; // slots used, without the 0 terminator (written after them when count < HAPTIC_SLOTS)
    uint8_t slots[HAPTIC_SLOTS] = {};
};

// TICK: one strong click. SHORT / LONG: one pulse (the cue fallback).
HapticProgram hapticProgram(HapticCue cue);
// SUCCESS: SHORT, wait, SHORT. FAILURE: LONG, wait, LONG.
HapticProgram hapticProgram(HapticPattern pattern);

// The calls the Adafruit_DRV2605 driver offers (internal-trigger mode, set up in main.cpp).
struct HapticDriver {
    virtual ~HapticDriver() {}
    virtual void stop() = 0;
    virtual void setWaveform(uint8_t slot, uint8_t w) = 0;
    virtual void go() = 0;
};

// Stops what plays, writes every used slot and the terminator, then starts it. All of them every time: the
// ExternalNotificationModule shares the driver and leaves its own slots behind.
void playHapticProgram(HapticDriver &driver, const HapticProgram &program);

// What ExternalNotificationModule::triggerVibraOutput() writes before its go(): effect 16 in slots 0, 2, 4, 6 and 0 in
// 1, 3, 5, 7. Its nag cycle later calls a bare go() (ExternalNotificationModule.cpp runOnce and setExternalState) that
// replays whatever the slots hold, so every KynoPlan program is followed by these slots again.
constexpr uint8_t UPSTREAM_VIBRA_EFFECT = 16;
HapticProgram upstreamVibraProgram();
// Nominal playing time of a program (effects at their nominal duration, waits exact).
uint32_t hapticProgramMs(const HapticProgram &program);
constexpr uint32_t HAPTIC_RESTORE_MARGIN_MS = 250; // past the nominal end; effect durations are nominal (H5)

// The KynoPlan side of the shared DRV2605: plays a program, then rewrites the upstream slots (no stop, no go) once it
// has ended, or at once when stopped. Main loop.
class HapticSequencer
{
  public:
    explicit HapticSequencer(HapticDriver &driver) : driver_(driver) {}
    void play(const HapticProgram &program, uint32_t nowMs);
    // Stops the chip and restores the upstream slots now (factory reset).
    void stop();
    // Restores the upstream slots once due; ms until then, UINT32_MAX when nothing is pending.
    uint32_t poll(uint32_t nowMs);
    bool restorePending() const { return pending_; }

  private:
    void restore();
    HapticDriver &driver_;
    bool pending_ = false;
    uint32_t dueMs_ = 0;
};

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
