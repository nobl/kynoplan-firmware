#if defined(KYNOPLAN_GNSS_STREAM)

#include "Enrollment.h"
#include "Handshake.h"
#include "mesh/Throttle.h"
#include <string.h>

namespace kynoplan
{

namespace
{
constexpr int ENROLLMENT_ID_DRAWS = 8;

uint32_t remainingUntil(uint32_t now, uint32_t deadline)
{
    return Throttle::deadlinePassedAt(now, deadline) ? 0 : deadline - now;
}
} // namespace

Enrollment::Enrollment(EnrollmentStore &store, Clock &clock, Entropy &entropy, SignalOutput &signals)
    : store_(store), clock_(clock), entropy_(entropy), player_(signals)
{
}

Enrollment::~Enrollment()
{
    wipeAttempt();
}

void Enrollment::wipeAttempt()
{
    protocolVersion_ = 0;
    enrollmentId_ = 0;
    labelLen_ = 0;
    crypto::secureWipe(commitment_, sizeof(commitment_));
    crypto::secureWipe(label_, sizeof(label_));
    crypto::secureWipe(deviceNonce_, sizeof(deviceNonce_));
    crypto::secureWipe(clientPub_, sizeof(clientPub_));
    crypto::secureWipe(sasNonce_, sizeof(sasNonce_));
    crypto::secureWipe(e_, sizeof(e_));
    crypto::secureWipe(msg_, sizeof(msg_));
}

void Enrollment::arm(uint32_t nowMs, bool replaceAll)
{
    state_ = State::ARMED;
    replaceAll_ = replaceAll;
    deadlineMs_ = nowMs + ARMING_TIMEOUT_MS;
    beginAllowedAtMs_ = nowMs + HOLD_TWICE_WINDOW_MS;
    ended_ = kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_NONE;
    player_.play(replaceAll ? Signal::ARMED_REPLACE_ALL : Signal::ARMED, nowMs);
}

void Enrollment::endAttempt(kynoplan_gnss_v0_EnrollmentState shown, uint32_t nowMs, bool counted)
{
    if (state_ == State::IDLE)
        return; // nothing armed: an unauthenticated frame never moves the counter
    if (counted)
        store_.recordFailure(clock_.uptimeS());
    attemptGen_++;
    state_ = State::IDLE;
    replaceAll_ = false;
    wipeAttempt();
    ended_ = shown;
    endedUntilMs_ = nowMs + ENDED_STATUS_SHOWN_MS;
    player_.play(Signal::FAILURE, nowMs);
}

Enrollment::ButtonResult Enrollment::onButton(bool pressed, uint32_t gestureMs, bool canArm)
{
    const uint32_t now = clock_.nowMs();
    expire(now);         // a window that has run out is over before this sample, poll() or not
    player_.update(now); // what the owner has been shown up to this sample
    ButtonResult r = {false, false};
    const Gesture::Event ev = gesture_.sample(pressed, gestureMs);
    if (ev == Gesture::Event::PRESS) {
        pressOwned_ = state_ != State::IDLE;
        press_ = {now, attemptGen_};
    }
    const bool engaged = state_ != State::IDLE || canArm;

    switch (ev) {
    case Gesture::Event::TICK:
        if (engaged)
            player_.cue(HapticCue::TICK);
        break;
    case Gesture::Event::ESCAPE:
        if (pressOwned_)
            endAttempt(kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_ABORTED, now);
        break;
    case Gesture::Event::HOLD:
    case Gesture::Event::HOLD_TWICE:
        if (state_ == State::IDLE) {
            if (!canArm || pressOwned_)
                break; // a press that began during the ended attempt never arms the next one
            if (store_.lockoutRemainingS(clock_.uptimeS()) > 0) {
                // SPEC 13: one owner-visible refusal per 10 s; elapsed form, so a refusal 24.8+ days later is still shown
                if (!refusedShown_ || now - refusedAtMs_ >= REFUSED_SIGNAL_MIN_INTERVAL_MS) {
                    refusedShown_ = true;
                    refusedAtMs_ = now;
                    player_.play(Signal::FAILURE, now);
                }
                break;
            }
            arm(now, false);
        } else if (state_ == State::ARMED) {
            if (ev == Gesture::Event::HOLD_TWICE && !replaceAll_) {
                replaceAll_ = true; // the 60 s arming window keeps running
                player_.play(Signal::ARMED_REPLACE_ALL, now);
            }
        } else if (state_ == State::WAIT_CONFIRM && pressConfirms()) {
            // An earlier press is ignored silently; HOLD_TWICE counts as a HOLD.
            state_ = State::CONFIRMED;
            deadlineMs_ = now + COMPLETE_TIMEOUT_MS;
            player_.stop();
            player_.cue(HapticCue::TICK);
            r.confirmed = true;
        }
        break;
    default:
        break;
    }

    r.owned = state_ != State::IDLE || pressOwned_;
    if (!pressed)
        pressOwned_ = false;
    return r;
}

bool Enrollment::pressConfirms() const
{
    uint32_t shownAtMs;
    return press_.gen == attemptGen_ && player_.codeShown(attemptGen_, shownAtMs) &&
           Throttle::deadlinePassedAt(press_.atMs, shownAtMs);
}

kynoplan_gnss_v0_ErrorCode Enrollment::begin(uint32_t protocolVersion, const kynoplan_gnss_v0_BeginEnrollment &req,
                                             kynoplan_gnss_v0_EnrollmentPending &out, RejectStage &why)
{
    const uint32_t now = clock_.nowMs();
    if (req.client_commitment.size != COMMITMENT_BYTES) {
        why = RejectStage::FIELD_LENGTH; // 3.6: a required field missing, no state change
        return kynoplan_gnss_v0_ErrorCode_ERROR_MALFORMED;
    }
    if (attemptPending()) {
        why = RejectStage::ENROLLMENT_STATE; // a second Begin ends the pending attempt
        endAttempt(kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_ABORTED, now);
        return kynoplan_gnss_v0_ErrorCode_ERROR_ENROLLMENT_BUSY;
    }
    if (state_ != State::ARMED || req.replace_all != replaceAll_ ||
        (!replaceAll_ && !Throttle::deadlinePassedAt(now, beginAllowedAtMs_))) {
        why = RejectStage::ARMED_CHECK; // arming kept; a normal arming takes Begin 5 s after its HOLD
        return kynoplan_gnss_v0_ErrorCode_ERROR_NOT_ARMED;
    }
    if (!req.replace_all && store_.slotsUsed() >= ENROLLMENT_SLOTS) {
        why = RejectStage::SLOTS_FULL; // arming kept
        return kynoplan_gnss_v0_ErrorCode_ERROR_SLOTS_FULL;
    }

    uint32_t id = 0;
    for (int i = 0; i < ENROLLMENT_ID_DRAWS && id == 0; i++) {
        uint8_t b[4];
        if (!entropy_.random(b, sizeof(b)))
            break;
        id = (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3];
    }
    uint8_t nonce[NONCE_BYTES];
    if (id == 0 || !entropy_.random(nonce, sizeof(nonce))) {
        crypto::secureWipe(nonce, sizeof(nonce));
        why = RejectStage::NONE;
        return kynoplan_gnss_v0_ErrorCode_ERROR_INTERNAL;
    }

    state_ = State::WAIT_REVEAL; // the arming deadline also bounds the wait for Reveal
    attemptGen_++;
    protocolVersion_ = protocolVersion;
    enrollmentId_ = id;
    memcpy(commitment_, req.client_commitment.bytes, COMMITMENT_BYTES);
    labelLen_ = strnlen(req.label, LABEL_MAX_BYTES);
    memcpy(label_, req.label, labelLen_);
    memcpy(deviceNonce_, nonce, NONCE_BYTES);
    crypto::secureWipe(nonce, sizeof(nonce));

    out = kynoplan_gnss_v0_EnrollmentPending_init_zero;
    out.enrollment_id = id;
    out.device_identity_key.size = PUBLIC_KEY_BYTES;
    memcpy(out.device_identity_key.bytes, store_.identityPublic(), PUBLIC_KEY_BYTES);
    out.device_nonce.size = NONCE_BYTES;
    memcpy(out.device_nonce.bytes, deviceNonce_, NONCE_BYTES);
    out.confirm_timeout_ms = CONFIRM_TIMEOUT_MS;
    out.gesture = kynoplan_gnss_v0_ConfirmGesture_CONFIRM_GESTURE_HOLD; // 6.2: HOLD confirms in both modes
    return kynoplan_gnss_v0_ErrorCode_ERROR_NONE;
}

kynoplan_gnss_v0_ErrorCode Enrollment::reveal(const kynoplan_gnss_v0_RevealEnrollment &req, RejectStage &why)
{
    const uint32_t now = clock_.nowMs();
    const kynoplan_gnss_v0_EnrollmentState aborted = kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_ABORTED;
    if (!attemptPending()) {
        why = RejectStage::ENROLLMENT_STATE; // no attempt to end
        return kynoplan_gnss_v0_ErrorCode_ERROR_ENROLLMENT_EXPIRED;
    }
    if (state_ != State::WAIT_REVEAL || !idMatches(req.enrollment_id)) {
        why = RejectStage::ENROLLMENT_STATE; // another enrollment_id, or a second Reveal
        endAttempt(aborted, now);
        return kynoplan_gnss_v0_ErrorCode_ERROR_ENROLLMENT_EXPIRED;
    }
    if (req.client_public_key.size != PUBLIC_KEY_BYTES || req.client_sas_nonce.size != NONCE_BYTES) {
        why = RejectStage::FIELD_LENGTH;
        endAttempt(aborted, now);
        return kynoplan_gnss_v0_ErrorCode_ERROR_MALFORMED;
    }
    uint8_t expected[COMMITMENT_BYTES];
    bool match =
        enrollCommitment(req.client_public_key.bytes, req.client_sas_nonce.bytes, label_, labelLen_, replaceAll_, expected) &&
        crypto::constantTimeEqual(expected, commitment_, COMMITMENT_BYTES);
    crypto::secureWipe(expected, sizeof(expected));
    if (!match) {
        why = RejectStage::COMMITMENT;
        endAttempt(aborted, now);
        return kynoplan_gnss_v0_ErrorCode_ERROR_COMMITMENT_MISMATCH;
    }
    if (!crypto::p256PublicKeyValid(req.client_public_key.bytes, PUBLIC_KEY_BYTES)) {
        why = RejectStage::VALIDATE_POINT;
        endAttempt(aborted, now);
        return kynoplan_gnss_v0_ErrorCode_ERROR_MALFORMED;
    }
    uint8_t keyId[KEY_ID_BYTES];
    shortKeyId(req.client_public_key.bytes, keyId);
    if (const EnrollmentSlot *enrolled = store_.find(keyId)) {
        why = RejectStage::KEY_COLLISION;
        // The very key already enrolled (an app re-enrolling itself) shows no code, so it is no SAS guess: the attempt
        // ends visibly as any refused Reveal, but it is not counted toward the lockout (7.4). Another key is counted.
        const bool sameKey = memcmp(enrolled->clientPublicKey, req.client_public_key.bytes, PUBLIC_KEY_BYTES) == 0;
        endAttempt(aborted, now, !sameKey);
        return kynoplan_gnss_v0_ErrorCode_ERROR_KEY_ID_COLLISION;
    }

    memcpy(clientPub_, req.client_public_key.bytes, PUBLIC_KEY_BYTES);
    memcpy(sasNonce_, req.client_sas_nonce.bytes, NONCE_BYTES);
    const ComparisonCode code = comparisonCode(clientPub_, store_.identityPublic(), sasNonce_, deviceNonce_, replaceAll_);
    state_ = State::WAIT_CONFIRM;
    attemptGen_++;                          // the code's inputs are fixed from here: it belongs to this generation only
    deadlineMs_ = now + CONFIRM_TIMEOUT_MS; // 6.2: the window starts with the code display
    player_.play(Signal::CODE, now, code.first, code.second, attemptGen_);
    return kynoplan_gnss_v0_ErrorCode_ERROR_NONE;
}

void Enrollment::complete(const kynoplan_gnss_v0_CompleteEnrollment &req, kynoplan_gnss_v0_EnrollmentResult &out,
                          RejectStage &why)
{
    const uint32_t now = clock_.nowMs();
    out = kynoplan_gnss_v0_EnrollmentResult_init_zero;
    out.slots_total = ENROLLMENT_SLOTS;
    kynoplan_gnss_v0_ErrorCode err = kynoplan_gnss_v0_ErrorCode_ERROR_NONE;
    if (!attemptPending()) {
        why = RejectStage::ENROLLMENT_STATE;
        out.error = kynoplan_gnss_v0_ErrorCode_ERROR_ENROLLMENT_EXPIRED;
        out.slots_used = (uint32_t)store_.slotsUsed();
        return; // nothing to end
    }
    if (!idMatches(req.enrollment_id)) {
        why = RejectStage::ENROLLMENT_STATE;
        err = kynoplan_gnss_v0_ErrorCode_ERROR_ENROLLMENT_EXPIRED;
    } else if (state_ != State::CONFIRMED) {
        why = RejectStage::ENROLLMENT_STATE; // premature: the owner has not confirmed
        err = kynoplan_gnss_v0_ErrorCode_ERROR_ENROLLMENT_NOT_CONFIRMED;
    } else if (req.client_signature.size != SIGNATURE_BYTES) {
        why = RejectStage::FIELD_LENGTH;
        err = kynoplan_gnss_v0_ErrorCode_ERROR_MALFORMED;
    }

    size_t eLen = 0;
    if (err == kynoplan_gnss_v0_ErrorCode_ERROR_NONE) {
        eLen = enrollmentTranscript(protocolVersion_, enrollmentId_, store_.identityPublic(), deviceNonce_, clientPub_, sasNonce_,
                                    commitment_, label_, labelLen_, replaceAll_, e_);
        const size_t clientLen = enrollClientMessage(e_, eLen, msg_);
        if (eLen == 0 || clientLen == 0 || !crypto::ecdsaVerify(clientPub_, msg_, clientLen, req.client_signature.bytes)) {
            why = RejectStage::VERIFY_SIGNATURE;
            err = kynoplan_gnss_v0_ErrorCode_ERROR_AUTH_FAILED;
        }
    }
    if (err == kynoplan_gnss_v0_ErrorCode_ERROR_NONE) {
        const size_t deviceLen = enrollDeviceMessage(e_, eLen, req.client_signature.bytes, msg_);
        uint8_t priv[crypto::P256_SCALAR_LEN];
        bool signedOk = deviceLen != 0 && store_.copyIdentityPrivate(priv) &&
                        crypto::ecdsaSign(priv, store_.identityPublic(), msg_, deviceLen, out.device_signature.bytes);
        crypto::secureWipe(priv, sizeof(priv));
        if (!signedOk) {
            why = RejectStage::NONE;
            err = kynoplan_gnss_v0_ErrorCode_ERROR_INTERNAL;
        }
    }
    if (err == kynoplan_gnss_v0_ErrorCode_ERROR_NONE) {
        EnrollmentSlot slot = {};
        memcpy(slot.clientPublicKey, clientPub_, PUBLIC_KEY_BYTES);
        shortKeyId(clientPub_, slot.keyId);
        memcpy(slot.label, label_, labelLen_);
        slot.labelLen = (uint8_t)labelLen_;
        slot.enrolledUnixS = clock_.unixTimeS();
        switch (store_.addSlot(slot, replaceAll_)) { // also resets the failure counter
        case EnrollResult::OK:
            break;
        case EnrollResult::ERROR_STORAGE:
            err = kynoplan_gnss_v0_ErrorCode_ERROR_STORAGE;
            break;
        case EnrollResult::ERROR_KEY_ID_COLLISION:
            err = kynoplan_gnss_v0_ErrorCode_ERROR_KEY_ID_COLLISION;
            break;
        case EnrollResult::ERROR_SLOTS_FULL:
            err = kynoplan_gnss_v0_ErrorCode_ERROR_SLOTS_FULL;
            break;
        default:
            err = kynoplan_gnss_v0_ErrorCode_ERROR_INTERNAL;
            break;
        }
        if (err == kynoplan_gnss_v0_ErrorCode_ERROR_NONE) {
            out.ok = true;
            out.key_id.size = KEY_ID_BYTES;
            memcpy(out.key_id.bytes, slot.keyId, KEY_ID_BYTES);
            out.device_signature.size = SIGNATURE_BYTES;
            out.device_id.size = DEVICE_ID_BYTES;
            shortKeyId(store_.identityPublic(), out.device_id.bytes);
        }
        crypto::secureWipe(&slot, sizeof(slot));
    }

    if (err != kynoplan_gnss_v0_ErrorCode_ERROR_NONE) {
        crypto::secureWipe(out.device_signature.bytes, sizeof(out.device_signature.bytes)); // 3.6: absent on failure
        out.error = err;
        endAttempt(kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_ABORTED, now);
    } else {
        attemptGen_++;
        state_ = State::IDLE;
        replaceAll_ = false;
        wipeAttempt();
        player_.play(Signal::SUCCESS, now);
    }
    out.slots_used = (uint32_t)store_.slotsUsed();
}

void Enrollment::onMalformedStep()
{
    if (attemptPending())
        endAttempt(kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_ABORTED, clock_.nowMs());
}

void Enrollment::onLinkChange()
{
    if (attemptPending())
        endAttempt(kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_ABORTED, clock_.nowMs());
}

void Enrollment::onFactoryReset()
{
    if (state_ != State::IDLE)
        endAttempt(kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_ABORTED, clock_.nowMs());
}

void Enrollment::expire(uint32_t nowMs)
{
    if (state_ != State::IDLE && Throttle::deadlinePassedAt(nowMs, deadlineMs_))
        endAttempt(kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_EXPIRED, nowMs);
    if (ended_ != kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_NONE && Throttle::deadlinePassedAt(nowMs, endedUntilMs_))
        ended_ = kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_NONE;
}

uint32_t Enrollment::poll(uint32_t nowMs)
{
    expire(nowMs);
    uint32_t next = player_.update(nowMs);
    if (state_ != State::IDLE) {
        uint32_t r = remainingUntil(nowMs, deadlineMs_);
        next = r < next ? r : next;
    }
    if (ended_ != kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_NONE) {
        uint32_t r = remainingUntil(nowMs, endedUntilMs_);
        next = r < next ? r : next;
    }
    return next;
}

void Enrollment::fillStatus(kynoplan_gnss_v0_AuthorizationStatus &s) const
{
    switch (state_) {
    case State::ARMED:
        s.enrollment_state = kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_ARMED;
        s.armed_for_replace_all = replaceAll_; // meaningful only while ARMED
        break;
    case State::WAIT_REVEAL:
        s.enrollment_state = kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_WAITING_FOR_REVEAL;
        break;
    case State::WAIT_CONFIRM:
        s.enrollment_state = kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_WAITING_FOR_CONFIRMATION;
        break;
    case State::CONFIRMED:
        s.enrollment_state = kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_CONFIRMED;
        break;
    default:
        s.enrollment_state = ended_;
        break;
    }
    if (attemptPending())
        s.enrollment_id = enrollmentId_;
}

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
