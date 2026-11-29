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
    // BLE config restart, disconnect or another connection (Q11): ends a pending attempt; an arming survives.
    void onLinkChange();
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

  private:
    void arm(uint32_t nowMs, bool replaceAll);
    // Every end without success: failure counted, failure signal, disarmed (6.2).
    void endAttempt(kynoplan_gnss_v0_EnrollmentState shown, uint32_t nowMs);
    void wipeAttempt();
    bool idMatches(uint32_t id) const { return id == enrollmentId_; }

    EnrollmentStore &store_;
    Clock &clock_;
    Entropy &entropy_;
    SignalPlayer player_;
    Gesture gesture_;

    State state_ = State::IDLE;
    bool replaceAll_ = false;
    bool pressOwned_ = false;
    uint32_t deadlineMs_ = 0; // of the current state; meaningful while state_ != IDLE
    kynoplan_gnss_v0_EnrollmentState ended_ = kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_NONE;
    uint32_t endedUntilMs_ = 0;
    bool refusedShown_ = false;
    uint32_t refusedAtMs_ = 0;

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
