// Conformance of the KynoPlan GNSS wire codec with the contract fixtures (kynoplan-protocol, tag contract-v0.1):
// decodeFrame(), decodeSecureMessage(), encodeFrame(), encodeSecureMessage(), frameFieldLengthsValid(),
// secureMessageFieldLengthsValid(), errorFieldsValid() and rejectStageName() in
// src/modules/optional/KynoPlanGnss/FrameCodec.cpp, over the nanopb code generated from the vendored schema
// (src/modules/optional/KynoPlanGnss/generated/, proto/regen.py). The vectors are KpProtocolVectors.h, exported from
// the tag by kynoplan-protocol/tools/export_c_protocol_vectors.py; regenerate, never edit.
//
// Contract pinned here:
//  - SPEC 3.6a: every protobuf.json vector (30 Frame, 35 SecureMessage, 2 StreamSample) encodes from its field values
//    to exactly the fixture bytes, and decoding the bytes and encoding again gives the same bytes. The Android client
//    and the reference implementation are checked against the same bytes, so a byte of difference is an interop break
//    (and for encrypted traffic a changed plaintext, so a changed ciphertext);
//  - SPEC 3.5: a Frame of 233 bytes is decoded, 234 is refused at stage frame_size before any parsing;
//  - SPEC 3.6: a present byte field must have its exact length (keys 65, signatures 64, commitment 32, nonces 16,
//    key_id/device_id 8), an empty one is absent; label, device_model and firmware_version stay within 16/32/40
//    bytes of valid UTF-8 and the repeated fields within 8/4 entries, checked by the codec itself and not only by
//    the nanopb buffer sizes. SecureEnvelope.ciphertext is the exception: SPEC 8.4 checks its length only after the
//    request_id, version, session and counter checks, so a 175-byte ciphertext must pass the pre-session decode;
//  - SPEC 3.6b: an Error carries code, plus retry_after_ms only for RATE_LIMITED and the version range only for
//    VERSION_UNSUPPORTED. The two encoding_only fixtures carry all fields and must fail that check (they exist to pin
//    the encoding, not as frames a device may send), every other Error fixture must pass it;
//  - every pre_session_decode vector of negative.json is refused at its fixture stage or one of its alt_stages, and
//    every device-side stage name in negative.json is a RejectStage name, so later stages report the fixture names.
//
// Regressions guarded: a non-canonical encoder (unpacked repeated fields, emitted defaults, dropped empty oneof
// members, optional zeros omitted); a decoder that rejects valid input or accepts a truncated varint; the 233 limit
// off by one; a short key, nonce or signature accepted; a length check on the ciphertext that moves the 8.4 stage
// order (ciphertext_175 would be reported as field_length instead of ciphertext_length); invalid UTF-8 labels
// accepted; an Error with fields the contract forbids passing the sender check; stage names drifting from the fixture
// names.
//
// Without KYNOPLAN_GNSS_STREAM (the default coverage env) the module is not compiled at all, so this suite runs one
// case instead: neither the codec nor the nanopb descriptors must be linked into an unflagged build. That pins the
// flag-only guards of FrameCodec.cpp and KpProtoPb.cpp; the regression guarded is the module creeping back into every
// unflagged env. The full suite runs in [env:coverage-kynoplan].
#include "Arduino.h" // declares setup()/loop() with the linkage the framework's main() calls
#include "TestUtil.h"
#if defined(KYNOPLAN_GNSS_STREAM)
#include "modules/optional/KynoPlanGnss/FrameCodec.h"
#include "modules/optional/KynoPlanGnss/ProtocolConstants.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdint.h>
// After the generated .pb.h (FrameCodec.h): the vectors fill its structs.
#include "KpProtocolVectors.h"
#include <unity.h>

using namespace kynoplan;

namespace
{
typedef kynoplan_gnss_v0_Frame Frame;
typedef kynoplan_gnss_v0_SecureMessage SecureMessage;

template <typename T, size_t N> constexpr size_t countOf(const T (&)[N])
{
    return N;
}

bool sameBytes(const uint8_t *a, size_t an, KpBytes b)
{
    return an == b.size && (an == 0 || memcmp(a, b.data, an) == 0);
}

template <typename B> void setLen(B &field, size_t n)
{
    field.size = (pb_size_t)n;
    memset(field.bytes, 0x04, n);
}

// SecureMessage{sample} wire prefix: field 32, wire type 2 (varint 0x82 0x02), then a one-byte length.
const uint8_t SAMPLE_TAG[] = {0x82, 0x02};

bool stageIn(RejectStage got, const char *stage, const char *const *alts, size_t altCount)
{
    const char *name = rejectStageName(got);
    if (strcmp(name, stage) == 0)
        return true;
    for (size_t i = 0; i < altCount; i++)
        if (strcmp(name, alts[i]) == 0)
            return true;
    return false;
}

// A Frame {protocol_version 1, request_id 1, get_capabilities {}} padded to `total` bytes with an unknown field 1000.
size_t paddedFrame(uint8_t *out, size_t total)
{
    const uint8_t head[] = {0x08, 0x01, 0x10, 0x01, 0x52, 0x00, 0xc2, 0x3e};
    memcpy(out, head, sizeof(head));
    size_t n = total - sizeof(head) - 2; // two-byte length varint (n >= 128)
    out[sizeof(head)] = (uint8_t)(0x80 | (n & 0x7f));
    out[sizeof(head) + 1] = (uint8_t)(n >> 7);
    memset(out + sizeof(head) + 2, 0, n);
    return total;
}

const KpNegative *negative(const char *name)
{
    for (size_t i = 0; i < countOf(NEGATIVES); i++)
        if (strcmp(NEGATIVES[i].name, name) == 0)
            return &NEGATIVES[i];
    TEST_FAIL_MESSAGE(name);
    return nullptr;
}

struct FrameField {
    const char *name;
    void (*set)(Frame &f, size_t n);
    size_t exact;
};

struct MessageField {
    const char *name;
    void (*set)(SecureMessage &m, size_t n);
    size_t exact;
};

#define FRAME_FIELD(msg, field, exact)                                                                                           \
    {#msg "." #field,                                                                                                            \
     [](Frame &f, size_t n) {                                                                                                    \
         f.which_body = kynoplan_gnss_v0_Frame_##msg##_tag;                                                                      \
         setLen(f.body.msg.field, n);                                                                                            \
     },                                                                                                                          \
     exact}

#define MESSAGE_FIELD(msg, field, exact)                                                                                         \
    {#msg "." #field,                                                                                                            \
     [](SecureMessage &m, size_t n) {                                                                                            \
         m.which_body = kynoplan_gnss_v0_SecureMessage_##msg##_tag;                                                              \
         setLen(m.body.msg.field, n);                                                                                            \
     },                                                                                                                          \
     exact}

const FrameField FRAME_FIELDS[] = {
    FRAME_FIELD(authorization_status, device_id, DEVICE_ID_BYTES),
    FRAME_FIELD(begin_enrollment, client_commitment, COMMITMENT_BYTES),
    FRAME_FIELD(enrollment_pending, device_identity_key, PUBLIC_KEY_BYTES),
    FRAME_FIELD(enrollment_pending, device_nonce, NONCE_BYTES),
    FRAME_FIELD(reveal_enrollment, client_public_key, PUBLIC_KEY_BYTES),
    FRAME_FIELD(reveal_enrollment, client_sas_nonce, NONCE_BYTES),
    FRAME_FIELD(complete_enrollment, client_signature, SIGNATURE_BYTES),
    FRAME_FIELD(enrollment_result, key_id, KEY_ID_BYTES),
    FRAME_FIELD(enrollment_result, device_signature, SIGNATURE_BYTES),
    FRAME_FIELD(enrollment_result, device_id, DEVICE_ID_BYTES),
    FRAME_FIELD(client_hello, key_id, KEY_ID_BYTES),
    FRAME_FIELD(client_hello, client_ephemeral_key, PUBLIC_KEY_BYTES),
    FRAME_FIELD(client_hello, client_nonce, NONCE_BYTES),
    FRAME_FIELD(device_challenge, device_ephemeral_key, PUBLIC_KEY_BYTES),
    FRAME_FIELD(device_challenge, device_nonce, NONCE_BYTES),
    FRAME_FIELD(device_challenge, device_signature, SIGNATURE_BYTES),
    FRAME_FIELD(client_auth, client_signature, SIGNATURE_BYTES),
};

const MessageField MESSAGE_FIELDS[] = {
    MESSAGE_FIELD(revoke_enrollment, key_id, KEY_ID_BYTES),
    MESSAGE_FIELD(rotate_client_key, new_client_public_key, PUBLIC_KEY_BYTES),
    MESSAGE_FIELD(rotate_client_key, new_key_signature, SIGNATURE_BYTES),
};

// Encodes the frame and runs the received bytes through decodeFrame(); returns the reject stage.
RejectStage roundTripFrame(const Frame &f)
{
    uint8_t buf[MAX_FRAME_BYTES];
    size_t len = 0;
    TEST_ASSERT_TRUE(encodeFrame(f, buf, sizeof(buf), len));
    Frame out;
    RejectStage why = RejectStage::COUNT;
    decodeFrame(buf, len, out, why);
    return why;
}

RejectStage roundTripMessage(const SecureMessage &m)
{
    uint8_t buf[MAX_SECURE_MESSAGE_BYTES];
    size_t len = 0;
    TEST_ASSERT_TRUE(encodeSecureMessage(m, buf, sizeof(buf), len));
    SecureMessage out;
    RejectStage why = RejectStage::COUNT;
    decodeSecureMessage(buf, len, out, why);
    return why;
}
} // namespace

void setUp(void) {}
void tearDown(void) {}

// The counts pin that the exporter emitted every fixture vector; a short table would let the loops below pass.
static void test_vector_tables_complete(void)
{
    TEST_ASSERT_EQUAL_UINT32(30, countOf(PB_FRAME_VECTORS));
    TEST_ASSERT_EQUAL_UINT32(35, countOf(PB_SECURE_MESSAGE_VECTORS));
    TEST_ASSERT_EQUAL_UINT32(2, countOf(PB_STREAM_SAMPLE_VECTORS));
    size_t encodingOnly = 0;
    for (const auto &v : PB_FRAME_VECTORS)
        encodingOnly += v.encodingOnly;
    for (const auto &v : PB_SECURE_MESSAGE_VECTORS)
        encodingOnly += v.encodingOnly;
    TEST_ASSERT_EQUAL_UINT32(2, encodingOnly);
    size_t preSession = 0;
    for (const auto &n : NEGATIVES)
        preSession += strcmp(n.category, "pre_session_decode") == 0;
    TEST_ASSERT_EQUAL_UINT32(10, preSession);
}

static void test_protobuf_frame_vectors_encode_and_roundTrip_byteExact(void)
{
    for (const auto &v : PB_FRAME_VECTORS) {
        Frame f;
        v.fill(f);
        uint8_t buf[MAX_FRAME_BYTES];
        size_t len = 0;
        TEST_ASSERT_TRUE_MESSAGE(encodeFrame(f, buf, sizeof(buf), len), v.name);
        TEST_ASSERT_TRUE_MESSAGE(sameBytes(buf, len, v.bytes), v.name);

        Frame d;
        RejectStage why = RejectStage::COUNT;
        TEST_ASSERT_TRUE_MESSAGE(decodeFrame(v.bytes.data, v.bytes.size, d, why), v.name);
        TEST_ASSERT_TRUE_MESSAGE(why == RejectStage::NONE, v.name);
        len = 0;
        TEST_ASSERT_TRUE_MESSAGE(encodeFrame(d, buf, sizeof(buf), len), v.name);
        TEST_ASSERT_TRUE_MESSAGE(sameBytes(buf, len, v.bytes), v.name);
    }
}

static void test_protobuf_secureMessage_vectors_encode_and_roundTrip_byteExact(void)
{
    for (const auto &v : PB_SECURE_MESSAGE_VECTORS) {
        SecureMessage m;
        v.fill(m);
        uint8_t buf[MAX_SECURE_MESSAGE_BYTES];
        size_t len = 0;
        TEST_ASSERT_TRUE_MESSAGE(encodeSecureMessage(m, buf, sizeof(buf), len), v.name);
        TEST_ASSERT_TRUE_MESSAGE(sameBytes(buf, len, v.bytes), v.name);

        SecureMessage d;
        RejectStage why = RejectStage::COUNT;
        TEST_ASSERT_TRUE_MESSAGE(decodeSecureMessage(v.bytes.data, v.bytes.size, d, why), v.name);
        TEST_ASSERT_TRUE_MESSAGE(why == RejectStage::NONE, v.name);
        len = 0;
        TEST_ASSERT_TRUE_MESSAGE(encodeSecureMessage(d, buf, sizeof(buf), len), v.name);
        TEST_ASSERT_TRUE_MESSAGE(sameBytes(buf, len, v.bytes), v.name);
    }
}

// A StreamSample only travels inside SecureMessage.sample, so it is checked through that wrapper.
static void test_protobuf_streamSample_vectors_encode_and_roundTrip_byteExact(void)
{
    for (const auto &v : PB_STREAM_SAMPLE_VECTORS) {
        TEST_ASSERT_TRUE(v.bytes.size < 128);
        uint8_t wrapped[MAX_SECURE_MESSAGE_BYTES];
        memcpy(wrapped, SAMPLE_TAG, sizeof(SAMPLE_TAG));
        wrapped[sizeof(SAMPLE_TAG)] = (uint8_t)v.bytes.size;
        memcpy(wrapped + sizeof(SAMPLE_TAG) + 1, v.bytes.data, v.bytes.size);
        KpBytes want{wrapped, sizeof(SAMPLE_TAG) + 1 + v.bytes.size};

        SecureMessage m = kynoplan_gnss_v0_SecureMessage_init_zero;
        m.which_body = kynoplan_gnss_v0_SecureMessage_sample_tag;
        v.fill(m.body.sample);
        uint8_t buf[MAX_SECURE_MESSAGE_BYTES];
        size_t len = 0;
        TEST_ASSERT_TRUE_MESSAGE(encodeSecureMessage(m, buf, sizeof(buf), len), v.name);
        TEST_ASSERT_TRUE_MESSAGE(sameBytes(buf, len, want), v.name);

        SecureMessage d;
        RejectStage why = RejectStage::COUNT;
        TEST_ASSERT_TRUE_MESSAGE(decodeSecureMessage(want.data, want.size, d, why), v.name);
        TEST_ASSERT_TRUE_MESSAGE(why == RejectStage::NONE, v.name);
        len = 0;
        TEST_ASSERT_TRUE_MESSAGE(encodeSecureMessage(d, buf, sizeof(buf), len), v.name);
        TEST_ASSERT_TRUE_MESSAGE(sameBytes(buf, len, want), v.name);
    }
}

static void test_encodingOnly_vectors_fail_errorPresence_others_pass(void)
{
    size_t errors = 0, refused = 0;
    for (const auto &v : PB_FRAME_VECTORS) {
        Frame f;
        v.fill(f);
        if (f.which_body != kynoplan_gnss_v0_Frame_error_tag) {
            TEST_ASSERT_FALSE_MESSAGE(v.encodingOnly, v.name);
            continue;
        }
        errors++;
        bool ok = errorFieldsValid(f.body.error);
        TEST_ASSERT_TRUE_MESSAGE(ok != v.encodingOnly, v.name);
        refused += !ok;
    }
    for (const auto &v : PB_SECURE_MESSAGE_VECTORS) {
        SecureMessage m;
        v.fill(m);
        if (m.which_body != kynoplan_gnss_v0_SecureMessage_error_tag) {
            TEST_ASSERT_FALSE_MESSAGE(v.encodingOnly, v.name);
            continue;
        }
        errors++;
        bool ok = errorFieldsValid(m.body.error);
        TEST_ASSERT_TRUE_MESSAGE(ok != v.encodingOnly, v.name);
        refused += !ok;
    }
    TEST_ASSERT_EQUAL_UINT32(6, errors);
    TEST_ASSERT_EQUAL_UINT32(2, refused);
}

// The encoding_only fixtures are RATE_LIMITED with a version range, so they only exercise one half of the rule.
static void test_errorFieldsValid_each_half_of_3_6b(void)
{
    kynoplan_gnss_v0_Error e = kynoplan_gnss_v0_Error_init_zero;
    e.code = kynoplan_gnss_v0_ErrorCode_ERROR_MALFORMED;
    TEST_ASSERT_TRUE(errorFieldsValid(e));
    e.retry_after_ms = 1;
    TEST_ASSERT_FALSE(errorFieldsValid(e));

    e = kynoplan_gnss_v0_Error_init_zero;
    e.code = kynoplan_gnss_v0_ErrorCode_ERROR_MALFORMED;
    e.supported_version_max = 1;
    TEST_ASSERT_FALSE(errorFieldsValid(e));
    e.supported_version_max = 0;
    e.supported_version_min = 1;
    TEST_ASSERT_FALSE(errorFieldsValid(e));

    e = kynoplan_gnss_v0_Error_init_zero;
    e.code = kynoplan_gnss_v0_ErrorCode_ERROR_RATE_LIMITED;
    e.retry_after_ms = 1500;
    TEST_ASSERT_TRUE(errorFieldsValid(e));
    e.supported_version_min = 1;
    TEST_ASSERT_FALSE(errorFieldsValid(e));

    e = kynoplan_gnss_v0_Error_init_zero;
    e.code = kynoplan_gnss_v0_ErrorCode_ERROR_VERSION_UNSUPPORTED;
    e.supported_version_min = PROTOCOL_VERSION_MIN;
    e.supported_version_max = PROTOCOL_VERSION_MAX;
    TEST_ASSERT_TRUE(errorFieldsValid(e));
    e.retry_after_ms = 1;
    TEST_ASSERT_FALSE(errorFieldsValid(e));
}

static void test_preSessionDecode_negatives_rejected_at_fixture_stage(void)
{
    size_t checked = 0;
    for (const auto &n : NEGATIVES) {
        if (strcmp(n.category, "pre_session_decode") != 0)
            continue;
        checked++;
        Frame f;
        RejectStage why = RejectStage::NONE;
        TEST_ASSERT_FALSE_MESSAGE(decodeFrame(n.inputFrame.data, n.inputFrame.size, f, why), n.name);
        char msg[96];
        snprintf(msg, sizeof(msg), "%s: got %s, want %s", n.name, rejectStageName(why), n.stage);
        TEST_ASSERT_TRUE_MESSAGE(stageIn(why, n.stage, n.altStages, n.altStagesCount), msg);
    }
    TEST_ASSERT_EQUAL_UINT32(10, checked);
}

// Stages a device reports; the others in negative.json are client-side checks (client aborts, owner compares).
static void test_rejectStage_names_cover_device_side_negatives(void)
{
    const char *const clientSide[] = {"verify_signature", "signature_format", "client_freshness", "owner_comparison"};
    for (const auto &n : NEGATIVES) {
        bool client = false;
        for (const char *c : clientSide)
            client |= strcmp(n.stage, c) == 0;
        if (client)
            continue;
        const char *names[8] = {n.stage};
        size_t count = 1;
        for (size_t i = 0; i < n.altStagesCount && count < countOf(names); i++)
            names[count++] = n.altStages[i];
        for (size_t i = 0; i < count; i++) {
            bool found = false;
            for (size_t s = 1; s < (size_t)RejectStage::COUNT; s++)
                found |= strcmp(rejectStageName((RejectStage)s), names[i]) == 0;
            TEST_ASSERT_TRUE_MESSAGE(found, names[i]);
        }
    }
}

static void test_frameSize_233_decoded_234_rejected_at_frameSize(void)
{
    uint8_t buf[MAX_FRAME_BYTES + 1];
    Frame f;
    RejectStage why = RejectStage::COUNT;
    TEST_ASSERT_TRUE(decodeFrame(buf, paddedFrame(buf, MAX_FRAME_BYTES), f, why));
    TEST_ASSERT_TRUE(why == RejectStage::NONE);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v0_Frame_get_capabilities_tag, f.which_body);
    TEST_ASSERT_FALSE(decodeFrame(buf, paddedFrame(buf, MAX_FRAME_BYTES + 1), f, why));
    TEST_ASSERT_EQUAL_STRING("frame_size", rejectStageName(why));
}

// Each present byte field: exact length accepted, absent (0) accepted, one short or a single byte refused.
static void test_fieldLength_exact_lengths_every_frame_field(void)
{
    for (const auto &field : FRAME_FIELDS) {
        const size_t lengths[] = {field.exact, 0, field.exact - 1, 1};
        for (size_t i = 0; i < countOf(lengths); i++) {
            Frame f = kynoplan_gnss_v0_Frame_init_zero;
            f.protocol_version = PROTOCOL_VERSION;
            f.request_id = 7;
            field.set(f, lengths[i]);
            RejectStage want = i < 2 ? RejectStage::NONE : RejectStage::FIELD_LENGTH;
            char msg[96];
            snprintf(msg, sizeof(msg), "%s with %u bytes", field.name, (unsigned)lengths[i]);
            TEST_ASSERT_EQUAL_STRING_MESSAGE(rejectStageName(want), rejectStageName(roundTripFrame(f)), msg);
        }
    }
}

static void test_fieldLength_exact_lengths_every_secureMessage_field(void)
{
    for (const auto &field : MESSAGE_FIELDS) {
        const size_t lengths[] = {field.exact, 0, field.exact - 1, 1};
        for (size_t i = 0; i < countOf(lengths); i++) {
            SecureMessage m = kynoplan_gnss_v0_SecureMessage_init_zero;
            m.request_id = 7;
            field.set(m, lengths[i]);
            RejectStage want = i < 2 ? RejectStage::NONE : RejectStage::FIELD_LENGTH;
            char msg[96];
            snprintf(msg, sizeof(msg), "%s with %u bytes", field.name, (unsigned)lengths[i]);
            TEST_ASSERT_EQUAL_STRING_MESSAGE(rejectStageName(want), rejectStageName(roundTripMessage(m)), msg);
        }
    }
    // Every entry of Enrollments, not only the first.
    SecureMessage m = kynoplan_gnss_v0_SecureMessage_init_zero;
    m.which_body = kynoplan_gnss_v0_SecureMessage_enrollments_tag;
    m.body.enrollments.enrollments_count = ENROLLMENTS_MAX;
    for (size_t i = 0; i < ENROLLMENTS_MAX; i++)
        setLen(m.body.enrollments.enrollments[i].key_id, KEY_ID_BYTES);
    TEST_ASSERT_EQUAL_STRING("none", rejectStageName(roundTripMessage(m)));
    setLen(m.body.enrollments.enrollments[ENROLLMENTS_MAX - 1].key_id, KEY_ID_BYTES - 1);
    TEST_ASSERT_EQUAL_STRING("field_length", rejectStageName(roundTripMessage(m)));
}

// nanopb's buffers already stop longer values at decode; 3.6 makes the limits normative, so the codec checks them too.
static void test_fieldLength_maxima_checked_by_codec_not_only_nanopb(void)
{
    Frame f = kynoplan_gnss_v0_Frame_init_zero;
    f.which_body = kynoplan_gnss_v0_Frame_begin_enrollment_tag;
    memset(f.body.begin_enrollment.label, 'L', LABEL_MAX_BYTES);
    TEST_ASSERT_TRUE(frameFieldLengthsValid(f));
    memset(f.body.begin_enrollment.label, 'L', sizeof(f.body.begin_enrollment.label)); // 17 bytes, no terminator
    TEST_ASSERT_FALSE(frameFieldLengthsValid(f));

    f = kynoplan_gnss_v0_Frame_init_zero;
    f.which_body = kynoplan_gnss_v0_Frame_capabilities_tag;
    memset(f.body.capabilities.device_model, 'M', DEVICE_MODEL_MAX_BYTES);
    memset(f.body.capabilities.firmware_version, 'V', FIRMWARE_VERSION_MAX_BYTES);
    f.body.capabilities.supported_period_ms_count = SUPPORTED_PERIODS_MAX;
    TEST_ASSERT_TRUE(frameFieldLengthsValid(f));
    f.body.capabilities.supported_period_ms_count = SUPPORTED_PERIODS_MAX + 1;
    TEST_ASSERT_FALSE(frameFieldLengthsValid(f));
    f.body.capabilities.supported_period_ms_count = SUPPORTED_PERIODS_MAX;
    memset(f.body.capabilities.device_model, 'M', sizeof(f.body.capabilities.device_model));
    TEST_ASSERT_FALSE(frameFieldLengthsValid(f));
    memset(f.body.capabilities.device_model, 0, sizeof(f.body.capabilities.device_model));
    memset(f.body.capabilities.firmware_version, 'V', sizeof(f.body.capabilities.firmware_version));
    TEST_ASSERT_FALSE(frameFieldLengthsValid(f));

    SecureMessage m = kynoplan_gnss_v0_SecureMessage_init_zero;
    m.which_body = kynoplan_gnss_v0_SecureMessage_enrollments_tag;
    m.body.enrollments.enrollments_count = ENROLLMENTS_MAX;
    memset(m.body.enrollments.enrollments[1].label, 'L', LABEL_MAX_BYTES);
    TEST_ASSERT_TRUE(secureMessageFieldLengthsValid(m));
    memset(m.body.enrollments.enrollments[1].label, 'L', sizeof(m.body.enrollments.enrollments[1].label));
    TEST_ASSERT_FALSE(secureMessageFieldLengthsValid(m));
    memset(m.body.enrollments.enrollments[1].label, 0, sizeof(m.body.enrollments.enrollments[1].label));
    m.body.enrollments.enrollments_count = ENROLLMENTS_MAX + 1;
    TEST_ASSERT_FALSE(secureMessageFieldLengthsValid(m));
}

// Frame{1, 1, begin_enrollment{label = <one byte>}}: 'A' is a valid label, 0xFF is not UTF-8 (PB_VALIDATE_UTF8).
static void test_label_invalid_utf8_rejected_at_decode(void)
{
    uint8_t frame[] = {0x08, 0x01, 0x10, 0x01, 0x72, 0x03, 0x12, 0x01, 'A'};
    Frame f;
    RejectStage why = RejectStage::COUNT;
    TEST_ASSERT_TRUE(decodeFrame(frame, sizeof(frame), f, why));
    TEST_ASSERT_EQUAL_STRING("A", f.body.begin_enrollment.label);
    frame[sizeof(frame) - 1] = 0xff;
    TEST_ASSERT_FALSE(decodeFrame(frame, sizeof(frame), f, why));
    TEST_ASSERT_EQUAL_STRING("decode", rejectStageName(why));

    f.body.begin_enrollment.label[0] = (char)0xff;
    uint8_t buf[MAX_FRAME_BYTES];
    size_t len = 0;
    TEST_ASSERT_FALSE(encodeFrame(f, buf, sizeof(buf), len));
}

// SPEC 8.4 checks the ciphertext length after request_id, version, session and counter, so the pre-session decode must
// not: ciphertext_175 passes it (its stage is ciphertext_length), ciphertext_177 exceeds the nanopb buffer (decode).
static void test_secureFrame_ciphertextLength_left_to_8_4_order(void)
{
    const KpNegative *shortCt = negative("ciphertext_175");
    Frame f;
    RejectStage why = RejectStage::COUNT;
    TEST_ASSERT_TRUE(decodeFrame(shortCt->inputFrame.data, shortCt->inputFrame.size, f, why));
    TEST_ASSERT_EQUAL(kynoplan_gnss_v0_Frame_secure_tag, f.which_body);
    TEST_ASSERT_EQUAL_UINT32(CIPHERTEXT_BYTES - 1, f.body.secure.ciphertext.size);

    const KpNegative *longCt = negative("ciphertext_177");
    TEST_ASSERT_FALSE(decodeFrame(longCt->inputFrame.data, longCt->inputFrame.size, f, why));
    TEST_ASSERT_TRUE(stageIn(why, longCt->stage, longCt->altStages, longCt->altStagesCount));
}

void setup()
{
    initializeTestEnvironment();
    UNITY_BEGIN();
    RUN_TEST(test_vector_tables_complete);
    RUN_TEST(test_protobuf_frame_vectors_encode_and_roundTrip_byteExact);
    RUN_TEST(test_protobuf_secureMessage_vectors_encode_and_roundTrip_byteExact);
    RUN_TEST(test_protobuf_streamSample_vectors_encode_and_roundTrip_byteExact);
    RUN_TEST(test_encodingOnly_vectors_fail_errorPresence_others_pass);
    RUN_TEST(test_errorFieldsValid_each_half_of_3_6b);
    RUN_TEST(test_preSessionDecode_negatives_rejected_at_fixture_stage);
    RUN_TEST(test_rejectStage_names_cover_device_side_negatives);
    RUN_TEST(test_frameSize_233_decoded_234_rejected_at_frameSize);
    RUN_TEST(test_fieldLength_exact_lengths_every_frame_field);
    RUN_TEST(test_fieldLength_exact_lengths_every_secureMessage_field);
    RUN_TEST(test_fieldLength_maxima_checked_by_codec_not_only_nanopb);
    RUN_TEST(test_label_invalid_utf8_rejected_at_decode);
    RUN_TEST(test_secureFrame_ciphertextLength_left_to_8_4_order);
    exit(UNITY_END());
}

void loop() {}

#else // !KYNOPLAN_GNSS_STREAM

// Weak references: they resolve to null unless the module objects are linked into this binary.
#include <stdint.h>
#include <unity.h>
namespace kynoplan
{
enum class RejectStage : uint8_t;
const char *rejectStageName(RejectStage stage) __attribute__((weak));
} // namespace kynoplan
struct pb_msgdesc_s;
extern "C" const pb_msgdesc_s kynoplan_gnss_v0_Frame_msg __attribute__((weak));

void setUp(void) {}
void tearDown(void) {}

// rejectStageName() lives in FrameCodec.cpp and the Frame descriptor in KpProtoPb.cpp.
static void test_frame_codec_not_linked_without_flag(void)
{
    TEST_ASSERT_TRUE_MESSAGE(&kynoplan::rejectStageName == nullptr, "FrameCodec linked into an unflagged build");
    TEST_ASSERT_TRUE_MESSAGE(&kynoplan_gnss_v0_Frame_msg == nullptr, "nanopb descriptors linked into an unflagged build");
}

void setup()
{
    initializeTestEnvironment();
    UNITY_BEGIN();
    RUN_TEST(test_frame_codec_not_linked_without_flag);
    exit(UNITY_END());
}

void loop() {}

#endif // KYNOPLAN_GNSS_STREAM
