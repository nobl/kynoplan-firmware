#if defined(KYNOPLAN_GNSS_STREAM)

#include "HapticProgram.h"
#include "mesh/Throttle.h"

namespace kynoplan
{

namespace
{
HapticProgram programOf(const uint8_t *slots, uint8_t count)
{
    HapticProgram p;
    p.count = count;
    for (uint8_t i = 0; i < count; i++)
        p.slots[i] = slots[i];
    return p;
}
} // namespace

HapticProgram hapticProgram(HapticCue cue)
{
    const uint8_t effect = cue == HapticCue::TICK    ? HAPTIC_TICK_EFFECT
                           : cue == HapticCue::SHORT ? HAPTIC_SHORT_EFFECT
                                                     : HAPTIC_LONG_EFFECT;
    return programOf(&effect, 1);
}

HapticProgram hapticProgram(HapticPattern pattern)
{
    if (pattern == HapticPattern::SUCCESS) {
        const uint8_t s[] = {HAPTIC_SHORT_EFFECT, hapticWaitSlot(SUCCESS_SECOND_PULSE_MS, HAPTIC_SHORT_NOMINAL_MS),
                             HAPTIC_SHORT_EFFECT};
        return programOf(s, sizeof(s));
    }
    const uint8_t f[] = {HAPTIC_LONG_EFFECT, hapticWaitSlot(FAILURE_SECOND_PULSE_MS, HAPTIC_LONG_NOMINAL_MS), HAPTIC_LONG_EFFECT};
    return programOf(f, sizeof(f));
}

void playHapticProgram(HapticDriver &driver, const HapticProgram &program)
{
    driver.stop();
    for (uint8_t i = 0; i < program.count && i < HAPTIC_SLOTS; i++)
        driver.setWaveform(i, program.slots[i]);
    if (program.count < HAPTIC_SLOTS)
        driver.setWaveform(program.count, 0);
    driver.go();
}

HapticProgram upstreamVibraProgram()
{
    const uint8_t s[HAPTIC_SLOTS] = {UPSTREAM_VIBRA_EFFECT, 0, UPSTREAM_VIBRA_EFFECT, 0,
                                     UPSTREAM_VIBRA_EFFECT, 0, UPSTREAM_VIBRA_EFFECT, 0};
    return programOf(s, HAPTIC_SLOTS);
}

uint32_t hapticProgramMs(const HapticProgram &program)
{
    uint32_t ms = 0;
    for (uint8_t i = 0; i < program.count && i < HAPTIC_SLOTS; i++) {
        const uint8_t w = program.slots[i];
        if (w & HAPTIC_WAIT)
            ms += (uint32_t)(w & HAPTIC_WAIT_MAX_STEPS) * HAPTIC_WAIT_STEP_MS;
        else if (w == HAPTIC_LONG_EFFECT)
            ms += HAPTIC_LONG_NOMINAL_MS;
        else if (w != 0)
            ms += HAPTIC_SHORT_NOMINAL_MS; // TICK and SHORT
    }
    return ms;
}

void HapticSequencer::play(const HapticProgram &program, uint32_t nowMs)
{
    playHapticProgram(driver_, program);
    pending_ = true;
    dueMs_ = nowMs + hapticProgramMs(program) + HAPTIC_RESTORE_MARGIN_MS;
}

void HapticSequencer::stop()
{
    driver_.stop();
    restore();
}

uint32_t HapticSequencer::poll(uint32_t nowMs)
{
    if (!pending_)
        return UINT32_MAX;
    if (!Throttle::deadlinePassedAt(nowMs, dueMs_))
        return dueMs_ - nowMs;
    restore();
    return UINT32_MAX;
}

// Slots only: a stop or go here would cut or start an upstream buzz.
void HapticSequencer::restore()
{
    const HapticProgram up = upstreamVibraProgram();
    for (uint8_t i = 0; i < HAPTIC_SLOTS; i++)
        driver_.setWaveform(i, up.slots[i]);
    pending_ = false;
}

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
