#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include "ProtocolConstants.h"
#include "Transcripts.h"
#include <stddef.h>
#include <stdint.h>

// SPEC 6.2-6.4: the device's single BLE enrollment transaction, INITIAL and ADD_PHONE alike (no approval). State and
// transcript only; ProtocolEngine does the checks, the frames, the store and the cooldown. Main loop only.
namespace kynoplan
{

class EnrollTransaction
{
  public:
    enum class State : uint8_t { NONE, CHALLENGED, WAITING_FOR_HOLD };

    struct Begin {
        uint32_t transactionId; // non-zero
        uint8_t mode;           // EnrollmentMode INITIAL (1) or ADD_PHONE (2)
        uint32_t nodeNum;
        const uint8_t *hardwareId;  // HARDWARE_ID_BYTES
        const uint8_t *clientPub;   // PUBLIC_KEY_BYTES
        const uint8_t *clientNonce; // NONCE_BYTES
        const uint8_t *deviceNonce; // NONCE_BYTES
        const uint8_t *label;
        size_t labelLen; // <= LABEL_MAX_BYTES
        uint32_t nowMs;  // the Begin's instant: the 120 s deadline starts here (10.4)
    };

    ~EnrollTransaction() { end(); }

    // Builds U and the device signature over it (scratch: ENROLL_DEVICE_MESSAGE_MAX_BYTES). False: nothing started.
    bool start(const Begin &b, const uint8_t devicePriv[crypto::P256_SCALAR_LEN], const uint8_t devicePub[PUBLIC_KEY_BYTES],
               uint8_t *scratch);
    // 6.2 step 3: client_signature over "KPGNSS-v1/ble-enroll-client" 0x00 || U || device_signature with the candidate key
    // (scratch: ENROLL_CLIENT_MESSAGE_MAX_BYTES).
    bool proofVerifies(const uint8_t sig[SIGNATURE_BYTES], uint8_t *scratch) const;
    void establish() { state_ = State::WAITING_FOR_HOLD; }
    // Ends it (any reason) and wipes it; a new generation.
    void end();

    // [Begin, Begin + 120 000): expired at the deadline itself (Throttle::deadlinePassedAt).
    bool expiredAt(uint32_t nowMs) const;
    uint32_t msUntilDeadline(uint32_t nowMs) const;

    State state() const { return state_; }
    bool active() const { return state_ != State::NONE; }
    bool established() const { return state_ == State::WAITING_FOR_HOLD; }
    // Changes at every start and end: a press-edge snapshot names one transaction (ENR-2), never a replacement.
    uint32_t generation() const { return generation_; }
    uint32_t id() const { return id_; }
    uint8_t mode() const { return mode_; }
    const uint8_t *clientPublicKey() const { return clientPub_; }
    const uint8_t *label() const { return label_; }
    size_t labelLen() const { return labelLen_; }
    const uint8_t *deviceSignature() const { return deviceSig_; }
    const uint8_t *transcript() const { return u_; }
    size_t transcriptLen() const { return uLen_; }

  private:
    State state_ = State::NONE;
    uint32_t generation_ = 0;
    uint32_t id_ = 0;
    uint8_t mode_ = 0;
    uint32_t deadlineMs_ = 0;
    uint8_t clientPub_[PUBLIC_KEY_BYTES] = {};
    uint8_t label_[LABEL_MAX_BYTES] = {};
    size_t labelLen_ = 0;
    uint8_t u_[ENROLL_TRANSCRIPT_MAX_BYTES] = {};
    size_t uLen_ = 0;
    uint8_t deviceSig_[SIGNATURE_BYTES] = {};
};

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
