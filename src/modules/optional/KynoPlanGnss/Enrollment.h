#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include "EnrollmentStore.h"
#include "FrameCodec.h"
#include "Gesture.h"
#include "Platform.h"
#include "ProtocolConstants.h"
#include "Signals.h"
#include "Transcripts.h"
#include <stddef.h>
#include <stdint.h>

namespace kynoplan
{

// SPEC 6.2-6.4, 7.4, 13: arming by gesture, one attempt per arming, the comparison code, and the persistent failure counter.
// Main loop only. Entropy draw order per BeginEnrollment: random(4) enrollment_id (big-endian, redrawn while 0),
// random(16) device_nonce.
class Enrollment
{
  public:
    enum class State : uint8_t { IDLE, ARMED, WAIT_REVEAL, WAIT_CONFIRM, CONFIRMED };
    struct ButtonResult {
        bool owned;     // the button belongs to the enrollment (no other button action)
        bool confirmed; // this sample confirmed the code: the caller pushes AuthorizationStatus{CONFIRMED}
    };

    Enrollment(EnrollmentStore &store, Clock &clock, Entropy &entropy, SignalOutput &signals);
    ~Enrollment();
    Enrollment(const Enrollment &) = delete;
    Enrollment &operator=(const Enrollment &) = delete;

    // gestureMs is the button clock; canArm = healthy and accepting enrollment (nothing at all happens otherwise in IDLE).
    ButtonResult onButton(bool pressed, uint32_t gestureMs, bool canArm);
    // Requests after the engine's availability and version checks. ERROR_NONE = answer with `out` (Begin) or with the
    // AuthorizationStatus (Reveal); any other code is the Error to send.
    kynoplan_gnss_v0_ErrorCode begin(uint32_t protocolVersion, const kynoplan_gnss_v0_BeginEnrollment &req,
                                     kynoplan_gnss_v0_EnrollmentPending &out, RejectStage &why);
    kynoplan_gnss_v0_ErrorCode reveal(const kynoplan_gnss_v0_RevealEnrollment &req, RejectStage &why);
    void complete(const kynoplan_gnss_v0_CompleteEnrollment &req, kynoplan_gnss_v0_EnrollmentResult &out, RejectStage &why);
    // A Reveal or Complete the codec refused (3.6): a failed step, so it ends a pending attempt.
    void onMalformedStep();
    // BLE config restart, disconnect or another connection: ends a pending attempt (bound to its link); an arming survives.
    void onLinkChange();
    // Factory reset seen on the main loop: ends an arming or attempt (the latched store counts nothing).
    void onFactoryReset();
    // Ends an attempt whose 60/45/15 s window has run out, and the 60 s ended-status display; also run by onButton()
    // and, through the engine, before every frame.
    void expire(uint32_t nowMs);
    // expire(), then the signals; ms until the next deadline or LED edge, SignalPlayer::IDLE if none.
    uint32_t poll(uint32_t nowMs);
    // enrollment_state, enrollment_id and armed_for_replace_all.
    void fillStatus(kynoplan_gnss_v0_AuthorizationStatus &s) const;

    State state() const { return state_; }
    bool attemptPending() const { return state_ != State::IDLE && state_ != State::ARMED; }
    bool armedForReplaceAll() const { return replaceAll_; }
#if defined(PIO_UNIT_TESTING)
    // The pending attempt's code has been shown in full once: from here a new press can confirm it.
    bool codeShown() const
    {
        uint32_t at;
        return state_ == State::WAIT_CONFIRM && player_.codeShown(attemptGen_, at);
    }
#endif

  private:
    void arm(uint32_t nowMs, bool replaceAll);
    // Every end without success: failure counted (except a Reveal of the key already enrolled), failure signal, disarmed (6.2).
    void endAttempt(kynoplan_gnss_v0_EnrollmentState shown, uint32_t nowMs, bool counted = true);
    void wipeAttempt();
    // The current press began in this attempt, at or after its code was shown in full (SPEC 6.2 step 4).
    bool pressConfirms() const;
    bool idMatches(uint32_t id) const { return id == enrollmentId_; }

    EnrollmentStore &store_;
    Clock &clock_;
    Entropy &entropy_;
    SignalPlayer player_;
    Gesture gesture_;

    State state_ = State::IDLE;
    bool replaceAll_ = false;
    bool pressOwned_ = false;
    // Bumped at every Begin, Reveal and end: a press or a shown code belongs to exactly one attempt.
    uint32_t attemptGen_ = 1;
    struct PressStamp {
        uint32_t atMs; // clock_.nowMs() at the press edge
        uint32_t gen;  // attemptGen_ at the press edge
    } press_ = {0, 0};
    uint32_t deadlineMs_ = 0; // of the current state; meaningful while state_ != IDLE
    // A normal Begin waits until a second HOLD can no longer upgrade the arming, so that HOLD never meets a code.
    uint32_t beginAllowedAtMs_ = 0;
    kynoplan_gnss_v0_EnrollmentState ended_ = kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_NONE;
    uint32_t endedUntilMs_ = 0;
    bool refusedShown_ = false;
    uint32_t refusedAtMs_ = 0; // when the last refusal was shown: compared as elapsed time, never as a deadline

    // The attempt, from BeginEnrollment on.
    uint32_t protocolVersion_ = 0;
    uint32_t enrollmentId_ = 0;
    uint8_t commitment_[COMMITMENT_BYTES] = {};
    uint8_t label_[LABEL_MAX_BYTES] = {};
    size_t labelLen_ = 0;
    uint8_t deviceNonce_[NONCE_BYTES] = {};
    uint8_t clientPub_[PUBLIC_KEY_BYTES] = {};
    uint8_t sasNonce_[NONCE_BYTES] = {};

    uint8_t e_[ENROLL_TRANSCRIPT_MAX] = {};
    uint8_t msg_[ENROLL_DEVICE_MESSAGE_MAX] = {};
};

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
