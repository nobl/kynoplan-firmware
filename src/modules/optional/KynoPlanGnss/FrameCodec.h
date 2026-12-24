#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include "generated/kynoplan_gnss.pb.h"
#include <stddef.h>
#include <stdint.h>

namespace kynoplan
{
// Where a received frame was refused; rejectStageName() gives the fixtures' `stage` value.
enum class RejectStage : uint8_t {
    NONE = 0,
    FRAME_SIZE,   // 3.5
    DECODE,       // protobuf or nanopb buffer maxima
    FIELD_LENGTH, // 3.6
    REQUEST_ID,   // 8.4 order from here to DIRECTION
    VERSION,
    SESSION_CHECK,
    COUNTER_CHECK,
    CIPHERTEXT_LENGTH,
    DECRYPT,
    PADDING,
    DIRECTION,
    VALIDATE_POINT,    // 7.5
    UNKNOWN_KEY,       // 7.1
    STREAM_STATE,      // 9.1
    VERIFY_SIGNATURE,  // 7.2, 6.5
    RATE_LIMIT,        // 7.4
    AVAILABILITY,      // 4.2: unhealthy, REBROADCAST_MODE, or not AVAILABLE for a stream
    HANDSHAKE_STATE,   // 7.1: no pending handshake, other session_id or expired
    BODY,              // 6.4.2 step 4, 12: unknown, reserved or device -> client body
    PRESENCE,          // 3.6: a field the body needs is absent
    MODE,              // 3.6: EnrollBegin.mode UNSPECIFIED or unknown
    LINK_DOWN,         // device-local: a ClientHello no answer could reach (no crypto, no throttle state)
    LOCKOUT,           // 7.4: an EnrollBegin during the enrollment cooldown
    MODE_PRECONDITION, // 6.2 step 1, 6.3 step 1: ALREADY_ENROLLED, NOT_ENROLLED, KEY_ID_COLLISION, SLOTS_FULL
    TRANSACTION,       // 6.4.1: an EnrollProof for no live transaction (EXPIRED) or an established one (BUSY)
    TRANSPORT,         // v1.2 3.11: a frame on the path its connection is not latched to
    COUNT,
};

const char *rejectStageName(RejectStage stage);

// Received Frame: 3.5 size, then nanopb decode. The 3.6 lengths come after the version (frameFieldLengthsValid()),
// and SecureEnvelope.ciphertext is left to the 8.4 order.
bool decodeFrame(const uint8_t *data, size_t len, kynoplan_gnss_v1_Frame &out, RejectStage &why);
// The body (oneof field number) of a frame decodeFrame() refused: the last one at the top level, 0 if none parses.
pb_size_t peekFrameBodyTag(const uint8_t *data, size_t len);
// Decrypted, unpadded SecureMessage: nanopb decode, then 3.6 lengths.
bool decodeSecureMessage(const uint8_t *data, size_t len, kynoplan_gnss_v1_SecureMessage &out, RejectStage &why);

// Canonical encoding (3.6a); false if it does not fit `cap` or exceeds 233 (3.5) resp. 159 (8.6) bytes.
bool encodeFrame(const kynoplan_gnss_v1_Frame &frame, uint8_t *out, size_t cap, size_t &len);
bool encodeSecureMessage(const kynoplan_gnss_v1_SecureMessage &msg, uint8_t *out, size_t cap, size_t &len);

// 3.6: every present (non-empty) field has its exact length; strings and repeated fields within their maxima.
bool frameFieldLengthsValid(const kynoplan_gnss_v1_Frame &frame);
// False for a decoded EnrollBegin whose label holds a 0x00 byte: U binds the wire bytes (6.4.3), nanopb's C string ends
// at the first 0x00. data/len are the frame decodeFrame() accepted into `frame`.
bool frameLabelsExact(const kynoplan_gnss_v1_Frame &frame, const uint8_t *data, size_t len);
bool secureMessageFieldLengthsValid(const kynoplan_gnss_v1_SecureMessage &msg);

// 3.6b sender rule: an Error carries only code, plus retry_after_ms for RATE_LIMITED and the version range for
// VERSION_UNSUPPORTED. Receivers ignore extra fields, so decode does not apply it.
bool errorFieldsValid(const kynoplan_gnss_v1_Error &error);
} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
