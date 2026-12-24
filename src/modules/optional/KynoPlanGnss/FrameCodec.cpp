#if defined(KYNOPLAN_GNSS_STREAM)

#include "FrameCodec.h"
#include "EnrollmentStore.h"
#include "ProtocolConstants.h"
#include <pb_decode.h>
#include <pb_encode.h>
#include <string.h>

namespace kynoplan
{

// The generated buffers must hold exactly the 3.6 maxima, and the largest message must fit its carrier.
static_assert(sizeof(kynoplan_gnss_v1_EnrollBegin::label) == LABEL_MAX_BYTES + 1, "label buffer");
static_assert(sizeof(kynoplan_gnss_v1_EnrollmentInfo::label) == LABEL_MAX_BYTES + 1, "label buffer");
static_assert(sizeof(kynoplan_gnss_v1_Capabilities::device_model) == DEVICE_MODEL_MAX_BYTES + 1, "model buffer");
static_assert(sizeof(kynoplan_gnss_v1_Capabilities::firmware_version) == FIRMWARE_VERSION_MAX_BYTES + 1, "fw buffer");
static_assert(sizeof(kynoplan_gnss_v1_Capabilities::supported_period_ms) / sizeof(uint32_t) == SUPPORTED_PERIODS_MAX,
              "period count");
static_assert(sizeof(kynoplan_gnss_v1_Enrollments::enrollments) / sizeof(kynoplan_gnss_v1_EnrollmentInfo) == ENROLLMENTS_MAX,
              "enrollment count");
static_assert(sizeof(kynoplan_gnss_v1_SecureEnvelope_ciphertext_t::bytes) == CIPHERTEXT_BYTES, "ciphertext buffer");
static_assert(kynoplan_gnss_v1_Frame_size <= MAX_FRAME_BYTES, "3.5: largest Frame exceeds 233 bytes");
static_assert(kynoplan_gnss_v1_SecureMessage_size <= MAX_SECURE_MESSAGE_BYTES, "8.6: largest SecureMessage > 159");
static_assert(ENROLL_PUBKEY_LEN == PUBLIC_KEY_BYTES && ENROLL_KEY_ID_LEN == KEY_ID_BYTES && ENROLL_LABEL_MAX == LABEL_MAX_BYTES &&
                  ENROLL_SLOT_COUNT == ENROLLMENT_SLOTS,
              "EnrollmentStore and SPEC 3.6 disagree");
static_assert(ENROLLMENT_TRANSPORTS == kynoplan_gnss_v1_TransportFlag_TRANSPORT_FLAG_BLE, "4.2: BLE only");
static_assert(AVAILABLE_FIELDS ==
                  (kynoplan_gnss_v1_SampleField_SAMPLE_FIELD_FIX_UTC | kynoplan_gnss_v1_SampleField_SAMPLE_FIELD_LAT_LON |
                   kynoplan_gnss_v1_SampleField_SAMPLE_FIELD_ALT_MSL | kynoplan_gnss_v1_SampleField_SAMPLE_FIELD_GEOID_SEP |
                   kynoplan_gnss_v1_SampleField_SAMPLE_FIELD_SPEED | kynoplan_gnss_v1_SampleField_SAMPLE_FIELD_COURSE |
                   kynoplan_gnss_v1_SampleField_SAMPLE_FIELD_HDOP | kynoplan_gnss_v1_SampleField_SAMPLE_FIELD_SATS_USED |
                   kynoplan_gnss_v1_SampleField_SAMPLE_FIELD_GGA_QUALITY),
              "4.3: the nine fields the X1 fills");
static_assert(AVAILABLE_FIELDS_WITH_ACCURACY == (AVAILABLE_FIELDS | kynoplan_gnss_v1_SampleField_SAMPLE_FIELD_H_ACCURACY |
                                                 kynoplan_gnss_v1_SampleField_SAMPLE_FIELD_V_ACCURACY) &&
                  AVAILABLE_FIELDS_WITH_ACCURACY == 2047,
              "4.3 (v1.1): 2047 with the receiver estimates");

namespace
{
const char *const STAGE_NAMES[] = {
    "none",          "frame_size",        "decode",     "field_length",      "request_id",      "version",        "session_check",
    "counter_check", "ciphertext_length", "decrypt",    "padding",           "direction",       "validate_point", "unknown_key",
    "stream_state",  "verify_signature",  "rate_limit", "availability",      "handshake_state", "body",           "presence",
    "mode",          "link_down",         "lockout",    "mode_precondition", "transaction",     "transport",
};
static_assert(sizeof(STAGE_NAMES) / sizeof(STAGE_NAMES[0]) == (size_t)RejectStage::COUNT, "one name per stage");

// proto3 bytes have no presence: an empty field is absent, any other length must be exact.
template <typename B> bool exactOrAbsent(const B &field, size_t exact)
{
    return field.size == 0 || field.size == exact;
}

template <size_t N> bool stringWithin(const char (&s)[N], size_t maxBytes)
{
    return strnlen(s, N) <= maxBytes;
}

bool isFrameBody(uint32_t tag)
{
    switch (tag) {
    case kynoplan_gnss_v1_Frame_get_capabilities_tag:
    case kynoplan_gnss_v1_Frame_capabilities_tag:
    case kynoplan_gnss_v1_Frame_get_authorization_status_tag:
    case kynoplan_gnss_v1_Frame_authorization_status_tag:
    case kynoplan_gnss_v1_Frame_client_hello_tag:
    case kynoplan_gnss_v1_Frame_device_challenge_tag:
    case kynoplan_gnss_v1_Frame_client_auth_tag:
    case kynoplan_gnss_v1_Frame_error_tag:
    case kynoplan_gnss_v1_Frame_enroll_begin_tag:
    case kynoplan_gnss_v1_Frame_enroll_challenge_tag:
    case kynoplan_gnss_v1_Frame_enroll_proof_tag:
    case kynoplan_gnss_v1_Frame_enroll_status_tag:
    case kynoplan_gnss_v1_Frame_enroll_result_tag:
    case kynoplan_gnss_v1_Frame_secure_tag:
        return true;
    default:
        return false;
    }
}

bool encodeTo(const pb_msgdesc_t *fields, const void *msg, uint8_t *out, size_t cap, size_t limit, size_t &len)
{
    pb_ostream_t os = pb_ostream_from_buffer(out, cap);
    if (!pb_encode(&os, fields, msg) || os.bytes_written > limit)
        return false;
    len = os.bytes_written;
    return true;
}
} // namespace

const char *rejectStageName(RejectStage stage)
{
    size_t i = (size_t)stage;
    return i < (size_t)RejectStage::COUNT ? STAGE_NAMES[i] : "unknown";
}

bool frameFieldLengthsValid(const kynoplan_gnss_v1_Frame &f)
{
    const auto &b = f.body;
    switch (f.which_body) {
    case kynoplan_gnss_v1_Frame_capabilities_tag:
        return stringWithin(b.capabilities.device_model, DEVICE_MODEL_MAX_BYTES) &&
               stringWithin(b.capabilities.firmware_version, FIRMWARE_VERSION_MAX_BYTES) &&
               b.capabilities.supported_period_ms_count <= SUPPORTED_PERIODS_MAX;
    case kynoplan_gnss_v1_Frame_authorization_status_tag:
        return exactOrAbsent(b.authorization_status.device_id, DEVICE_ID_BYTES);
    case kynoplan_gnss_v1_Frame_enroll_begin_tag:
        return exactOrAbsent(b.enroll_begin.client_public_key, PUBLIC_KEY_BYTES) &&
               exactOrAbsent(b.enroll_begin.client_nonce, NONCE_BYTES) && stringWithin(b.enroll_begin.label, LABEL_MAX_BYTES);
    case kynoplan_gnss_v1_Frame_enroll_challenge_tag:
        return exactOrAbsent(b.enroll_challenge.device_identity_key, PUBLIC_KEY_BYTES) &&
               exactOrAbsent(b.enroll_challenge.device_nonce, NONCE_BYTES) &&
               exactOrAbsent(b.enroll_challenge.device_signature, SIGNATURE_BYTES);
    case kynoplan_gnss_v1_Frame_enroll_proof_tag:
        return exactOrAbsent(b.enroll_proof.client_signature, SIGNATURE_BYTES);
    case kynoplan_gnss_v1_Frame_enroll_result_tag:
        return exactOrAbsent(b.enroll_result.key_id, KEY_ID_BYTES);
    case kynoplan_gnss_v1_Frame_client_hello_tag:
        return exactOrAbsent(b.client_hello.key_id, KEY_ID_BYTES) &&
               exactOrAbsent(b.client_hello.client_ephemeral_key, PUBLIC_KEY_BYTES) &&
               exactOrAbsent(b.client_hello.client_nonce, NONCE_BYTES);
    case kynoplan_gnss_v1_Frame_device_challenge_tag:
        return exactOrAbsent(b.device_challenge.device_ephemeral_key, PUBLIC_KEY_BYTES) &&
               exactOrAbsent(b.device_challenge.device_nonce, NONCE_BYTES) &&
               exactOrAbsent(b.device_challenge.device_signature, SIGNATURE_BYTES);
    case kynoplan_gnss_v1_Frame_client_auth_tag:
        return exactOrAbsent(b.client_auth.client_signature, SIGNATURE_BYTES);
    default:
        return true; // secure: ciphertext length is the 8.4 ciphertext_length stage, after the session checks
    }
}

// The wire length of the label nanopb kept: the last one of the EnrollBegin bodies since the last other body (a
// repeated submessage merges, a change of oneof member starts it afresh).
static size_t enrollBeginLabelWireBytes(const uint8_t *data, size_t len)
{
    pb_istream_t is = pb_istream_from_buffer(data, len);
    size_t label = 0;
    pb_wire_type_t type;
    uint32_t tag;
    bool eof;
    while (pb_decode_tag(&is, &type, &tag, &eof)) {
        if (type != PB_WT_STRING || tag != kynoplan_gnss_v1_Frame_enroll_begin_tag) {
            if (type == PB_WT_STRING && isFrameBody(tag))
                label = 0;
            if (!pb_skip_field(&is, type))
                break;
            continue;
        }
        pb_istream_t body;
        if (!pb_make_string_substream(&is, &body))
            break;
        while (pb_decode_tag(&body, &type, &tag, &eof)) {
            if (type == PB_WT_STRING && tag == kynoplan_gnss_v1_EnrollBegin_label_tag) {
                pb_istream_t s;
                if (!pb_make_string_substream(&body, &s))
                    break;
                label = s.bytes_left;
                if (!pb_close_string_substream(&body, &s))
                    break;
            } else if (!pb_skip_field(&body, type)) {
                break;
            }
        }
        if (!pb_close_string_substream(&is, &body))
            break;
    }
    return label;
}

bool frameLabelsExact(const kynoplan_gnss_v1_Frame &f, const uint8_t *data, size_t len)
{
    if (f.which_body != kynoplan_gnss_v1_Frame_enroll_begin_tag)
        return true;
    return enrollBeginLabelWireBytes(data, len) == strnlen(f.body.enroll_begin.label, sizeof(f.body.enroll_begin.label));
}

bool secureMessageFieldLengthsValid(const kynoplan_gnss_v1_SecureMessage &m)
{
    const auto &b = m.body;
    switch (m.which_body) {
    case kynoplan_gnss_v1_SecureMessage_revoke_enrollment_tag:
        return exactOrAbsent(b.revoke_enrollment.key_id, KEY_ID_BYTES);
    case kynoplan_gnss_v1_SecureMessage_rotate_client_key_tag:
        return exactOrAbsent(b.rotate_client_key.new_client_public_key, PUBLIC_KEY_BYTES) &&
               exactOrAbsent(b.rotate_client_key.new_key_signature, SIGNATURE_BYTES);
    case kynoplan_gnss_v1_SecureMessage_enrollments_tag:
        if (b.enrollments.enrollments_count > ENROLLMENTS_MAX)
            return false;
        for (pb_size_t i = 0; i < b.enrollments.enrollments_count; i++) {
            const kynoplan_gnss_v1_EnrollmentInfo &e = b.enrollments.enrollments[i];
            if (!exactOrAbsent(e.key_id, KEY_ID_BYTES) || !stringWithin(e.label, LABEL_MAX_BYTES))
                return false;
        }
        return true;
    default:
        return true;
    }
}

bool errorFieldsValid(const kynoplan_gnss_v1_Error &e)
{
    bool retryOk = e.retry_after_ms == 0 || e.code == kynoplan_gnss_v1_ErrorCode_ERROR_RATE_LIMITED;
    bool versionOk = (e.supported_version_min == 0 && e.supported_version_max == 0) ||
                     e.code == kynoplan_gnss_v1_ErrorCode_ERROR_VERSION_UNSUPPORTED;
    return retryOk && versionOk;
}

bool decodeFrame(const uint8_t *data, size_t len, kynoplan_gnss_v1_Frame &out, RejectStage &why)
{
    if (len > MAX_FRAME_BYTES) {
        why = RejectStage::FRAME_SIZE;
        return false;
    }
    pb_istream_t is = pb_istream_from_buffer(data, len);
    if (!pb_decode(&is, kynoplan_gnss_v1_Frame_fields, &out)) {
        why = RejectStage::DECODE;
        return false;
    }
    why = RejectStage::NONE;
    return true;
}

pb_size_t peekFrameBodyTag(const uint8_t *data, size_t len)
{
    pb_istream_t is = pb_istream_from_buffer(data, len);
    pb_size_t body = 0;
    pb_wire_type_t type;
    uint32_t tag;
    bool eof;
    // The header of a body field counts even if its content is cut off: it says what the client sent.
    while (pb_decode_tag(&is, &type, &tag, &eof)) {
        if (type == PB_WT_STRING && isFrameBody(tag))
            body = (pb_size_t)tag;
        if (!pb_skip_field(&is, type))
            break;
    }
    return body;
}

bool decodeSecureMessage(const uint8_t *data, size_t len, kynoplan_gnss_v1_SecureMessage &out, RejectStage &why)
{
    pb_istream_t is = pb_istream_from_buffer(data, len);
    if (!pb_decode(&is, kynoplan_gnss_v1_SecureMessage_fields, &out)) {
        why = RejectStage::DECODE;
        return false;
    }
    if (!secureMessageFieldLengthsValid(out)) {
        why = RejectStage::FIELD_LENGTH;
        return false;
    }
    why = RejectStage::NONE;
    return true;
}

bool encodeFrame(const kynoplan_gnss_v1_Frame &frame, uint8_t *out, size_t cap, size_t &len)
{
    return encodeTo(kynoplan_gnss_v1_Frame_fields, &frame, out, cap, MAX_FRAME_BYTES, len);
}

bool encodeSecureMessage(const kynoplan_gnss_v1_SecureMessage &msg, uint8_t *out, size_t cap, size_t &len)
{
    return encodeTo(kynoplan_gnss_v1_SecureMessage_fields, &msg, out, cap, MAX_SECURE_MESSAGE_BYTES, len);
}

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
