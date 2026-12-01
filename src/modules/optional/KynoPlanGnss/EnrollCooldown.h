#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include <stdint.h>

namespace kynoplan
{

// SPEC 7.4 / 10.4: the 3rd counted failure starts a deadline timer of ENROLL_COOLDOWN_MS.
constexpr uint32_t ENROLL_COOLDOWN_FAILURES = 3;
constexpr uint32_t ENROLL_COOLDOWN_MS = 60000;

// SPEC 7.4 cooldown, device-wide and RAM only: a reboot, a success and a factory reset clear it. Only a failed Proof
// signature counts; the 3rd starts [s, s + ENROLL_COOLDOWN_MS) and resets the counter. Main loop only.
class EnrollCooldown
{
  public:
    void recordFailure(uint32_t nowMs);
    void clear();
    // The remaining ms (retry_after_ms, lockout_remaining_ms): >= 1 while the cooldown runs, 0 from s + ENROLL_COOLDOWN_MS
    // or without one. Elapsed form; the engine's poll() ends it in time, before the elapsed time could wrap.
    uint32_t remainingMs(uint32_t nowMs);
    uint32_t failures() const { return failures_; }

  private:
    uint32_t failures_ = 0;
    bool active_ = false;
    uint32_t startMs_ = 0;
};

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
