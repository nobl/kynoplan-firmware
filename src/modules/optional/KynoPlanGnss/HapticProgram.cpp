#if defined(KYNOPLAN_GNSS_STREAM)

#include "HapticProgram.h"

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

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
