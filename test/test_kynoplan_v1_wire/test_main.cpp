// Conformance of the KynoPlan GNSS v1.0 wire codec, transcripts, encrypted channel and protocol engine with the v1
// copies of the v0 contract fixture files (kynoplan-protocol, tag contract-v1.0, fixtures/v1/: protobuf.json,
// handshake.json, envelopes.json, negative.json, trace_synthetic.json, trace_stream_rules.json, stream_rules.json).
// Under test: decodeFrame(), decodeSecureMessage(), encodeFrame(), encodeSecureMessage(), frameFieldLengthsValid(),
// secureMessageFieldLengthsValid(), errorFieldsValid() and rejectStageName() in
// src/modules/optional/KynoPlanGnss/FrameCodec.cpp, over the nanopb code generated from the vendored v1 schema
// (generated/, proto/regen.py); the byte builders of Transcripts.cpp (labels KPGNSS-v1/...); SecureChannel,
// padMessage() and unpadMessage() in SecureChannel.cpp; ProtocolEngine (ProtocolEngine.cpp, Handshake.cpp) and Stream
// (Stream.cpp). The vectors are the V1_* tables of test/support/KpProtocolVectorsV1.h, exported from the tag by
// kynoplan-protocol/tools/export_c_v1_vectors.py; regenerate, never edit. The Android client and the reference
// implementation are checked against the same bytes, so a byte of difference is an interop break.
//
// Contract pinned here:
//  - completeness: every table of the seven files has its fixture row count, and each replay test counts the rows it
//    replayed, so a short export or a skipped row fails instead of letting a loop pass vacuously;
//  - SPEC 3.6a: every protobuf.json vector (30 Frame, 38 SecureMessage, 2 StreamSample) encodes from its field values
//    to exactly the fixture bytes, and decoding the bytes and encoding again gives the same bytes (for encrypted
//    traffic a changed plaintext is a changed ciphertext);
//  - SPEC 3.5: a Frame of 233 bytes is decoded, 234 is refused at stage frame_size before any parsing;
//  - SPEC 3.6 / 6.4.2: decodeFrame() is the size check plus the nanopb decode only (a value above a nanopb buffer
//    fails at decode); the exact byte-field lengths (keys 65, signatures 64, nonces 16, key_id/device_id 8, an empty
//    field is absent) are frameFieldLengthsValid(), which the engine applies after the version and body checks
//    (ERROR_MALFORMED, stage field_length). label, device_model and firmware_version stay within 16/32/40 bytes of
//    valid UTF-8 and the repeated fields within 8/4 entries, checked by the codec itself and not only by the nanopb
//    buffer sizes; decodeSecureMessage() checks the SecureMessage lengths. SecureEnvelope.ciphertext is left to the
//    8.4 order, so a 175-byte ciphertext passes the Frame decode;
//  - SPEC 3.6b: an Error carries code, plus retry_after_ms only for RATE_LIMITED and the version range only for
//    VERSION_UNSUPPORTED. The two encoding_only fixtures carry all fields and must fail that check (they exist to pin
//    the encoding, not as frames a device may send), every other Error fixture must pass it;
//  - negative.json, every row: each pre_session_decode frame is refused by the codec and by the engine
//    (ERROR_MALFORMED) at its fixture stage or an alt_stage; each reserved_body frame (v0 enrollment Frame fields 14-17
//    and 22, which nanopb skips, so the body reads as none) gets exactly the fixture ERROR_UNSUPPORTED_MESSAGE frame at
//    stage body; each reserved_secure_body envelope (SecureMessage fields 19-21 and 36) passes 8.4 inside the session
//    and gets exactly the fixture encrypted ERROR_UNSUPPORTED_MESSAGE at d2c counter 2, stage body, session kept; each
//    point_validation point in EnrollBegin and ClientHello gets ERROR_MALFORMED at the fixture stage (field_length for
//    the 33-byte compressed point) and in RotateClientKey is refused at that stage with the slot unchanged; the
//    signature and downgrade rows (client-side checks) fail the firmware's own ecdsaVerify(); every device-side stage
//    name is a RejectStage name, so the engine reports the fixture names;
//  - SPEC 7.2/7.3/6.5 (handshake.json): H, C, both auth signed messages, TH and the rotate signed message
//    (KPGNSS-v1/rotate; the fixture new_key_signature verifies over it) are byte-exact, and every handshake frame is
//    the encoding of its field values. These are the bytes the device signs and verifies, so any difference fails
//    every handshake;
//  - SPEC 8.1/8.6 (envelopes.json): nonce, AAD (KPGNSS-v1/frame, negotiated version 0x00010000) and padded plaintext
//    of all 8 envelopes are byte-exact, SecureChannel seals each fixture SecureMessage under its counter to exactly the
//    201-byte fixture frame and opens each frame back to the fixture SecureMessage in the other role, including
//    counter 2^31 - 1;
//  - SPEC 8.4 (negative.json secure_receive, all 20): each envelope is refused at its fixture stage or an alt_stage,
//    the consecutive-failure counter rises by exactly one (zero for session_check), the last accepted and next send
//    counters do not move, the session survives and its keys still open a valid frame. ciphertext_177 already fails
//    the Frame decode, before the channel sees it; its top-level body still reads as `secure`, and counted through
//    SecureChannel::countUndecodable() it moves the failure counter by exactly one too (what the engine does with a
//    session live: drop silently, count). The sender_padding vector (a 160-byte SecureMessage) cannot be padded;
//  - SPEC 7/8.5 through ProtocolEngine, on a store seeded with addSlot() (client_static enrolled; v1 has no radio
//    enrollment to run) and an Entropy that plays back the fixture's session_id, device_nonce and device ephemeral key:
//    for both handshake.json vectors the engine answers the fixture ClientHello with exactly the fixture DeviceChallenge
//    (the device signature is RFC 6979, so byte-exact via micro-ecc), accepts the fixture ClientAuth, and seals
//    SessionEstablished (201 bytes) under the fixture keys - for handshake_v1_0 byte-equal to envelopes.json[0]; the
//    ephemeral private key is gone afterwards. The handshake_v1_0_version_range vector (client max 0x00010001) puts
//    device_version_max = 0x00010002 into C, which the engine only does through its PIO_UNIT_TESTING seam (the accepted
//    range stays [0x00010000, 0x00010000]). The rotation envelope is accepted (Ack, counter 2, slot rotated to the
//    fixture key_id), negative unknown_key_id gets the fixture DeviceChallenge and then AUTH_FAILED at stage
//    unknown_key, and set_stream_rate_not_streaming gets the fixture response frame byte for byte;
//  - SPEC 9 through ProtocolEngine and Stream (Stream.cpp), trace_synthetic.json: all four scenarios replayed on the
//    test clock (Time::setTestMillis, device_ms = 500000 + t), with both fixture handshakes, the scripted stream_ids,
//    an epoch every second including the pre-stream and disconnect ones, and the phone queue occupied in the windows
//    of the timeline notes (6990-8100 ms, 9990 ms on). Every device->client frame - SessionEstablished, STARTING with
//    receiver_state FIX, each sample with its epoch_counter, age_ms and dropped_total (seq 7 superseded, seq 10 handed
//    off by StopStream with age 305), STOPPED, the identical STOPPED for the retried StopStream, and the received =
//    false frames - is byte-exact and in order; the KeepAlive while streaming and the busy-queue polls send nothing;
//    every samples row either is the sample of the d2c event at its session and counter (received as the row says)
//    or, not handed off, appears in no event;
//  - SPEC 9.1/9.3 through ProtocolEngine and Stream, trace_stream_rules.json: all four scenarios replayed with
//    exactly the stream_model receiver epochs, the main loop polling when poll() asks and after every frame, and the
//    phone queue drained only at each sample's event instant. RECEIVER_SILENT heartbeats must be produced at the
//    earliest permitted instant (more than 3000 ms after the stream start, the last epoch - selected or not - or the
//    last heartbeat; none for a gap of exactly 3000 ms), repeat the last epoch_counter and carry no optional field;
//    StartStream while streaming (also a retry with the same request_id after a lost STARTING) is a rate update with
//    the same stream_id and no id draw, an unsupported period is refused with nothing changed, and a rate update does
//    not restart the heartbeat timer. Every device->client frame is byte-exact and in order, and the replay matches
//    stream_model (heartbeat instants, selected epochs, periods, start/end), the samples rows and client_view;
//  - SPEC 9.5 (stream_rules.json epoch_interval): measured_epoch_interval_ms is the median of the last 15 epochs'
//    fix time-of-day deltas modulo one day, an even count's middle pair averaged and rounded down, 0 below two epochs;
//  - SPEC 9.3/9.4 (receiver_silent_view, receiver_silent_accounting): those messages round-trip byte-exact through
//    the codec, the heartbeat sender rule classifies them as the fixture does, and the client view and interruption
//    bounds follow from ignoring a heartbeat's fix fields;
//  - SPEC 9.1/3.6b (stream_control): StartStream from STOPPED while NO_GNSS gets the fixture's encrypted
//    ERROR_UNAVAILABLE, and with an unsupported period ERROR_RATE_UNSUPPORTED (period checked first), byte for byte.
//
// Regressions guarded: a non-canonical encoder (unpacked repeated fields, emitted defaults, dropped empty oneof
// members, optional zeros omitted); a decoder that rejects valid input or accepts a truncated varint; the 233 limit
// off by one; a short key, nonce or signature accepted; a field-length check moved back into decodeFrame() (ahead of
// the version and body checks) or dropped from the engine; a length check on the ciphertext that moves the 8.4 stage
// order (ciphertext_175 would be reported as field_length instead of ciphertext_length); invalid UTF-8 labels
// accepted; an Error with fields the contract forbids passing the sender check; stage names drifting from the fixture
// names; a reserved v0 enrollment body that is answered as anything but UNSUPPORTED_MESSAGE (or not at all), or a
// reserved SecureMessage body dropped at direction instead of answered; an invalid point accepted or reported at
// another stage; a v0 label, protocol_version 1 or the 199-byte v0 frame in any transcript, AAD or envelope; a
// transcript field missing, swapped, little-endian or hashed where the contract wants raw bytes (or the reverse); a
// label without its 0x00 byte; the AAD built from the received Frame.protocol_version instead of the negotiated one; a
// receive order that checks the session or counter after decrypting; a rejected envelope that advances the replay
// window or ends the session early; the engine drawing its randomness in another order or endianness than the
// fixtures, building C or the device message from the wrong values, deriving keys the client does not, or sealing
// SessionEstablished with another counter or request_id; a stream that seals at production instead of hand-off
// (age_ms and counters shift), counts pre-stream epochs, ignores the phone queue, sends a superseded sample, acks a
// KeepAlive while streaming, or re-measures the STOPPED status on a retry; a heartbeat timer that is restarted by a
// rate update, not restarted by an unselected epoch, fires at 3000 ms instead of after it, or is only checked at the
// 250 ms streaming poll; a heartbeat with fix fields or a fresh epoch_counter; StartStream while streaming drawing a
// new stream_id or resetting the stream; availability checked before the period; a median that is not modulo one day,
// rounds up, or spans more or fewer than 15 epochs; a fixture row silently skipped by a replay loop.
//
// Without KYNOPLAN_GNSS_STREAM (the default coverage env) the module is not compiled at all, so this suite runs one
// case instead: neither the codec nor the nanopb descriptors must be linked into an unflagged build (probed through
// named symbols: rejectStageName() and the v1 descriptor kynoplan_gnss_v1_Frame_msg, which the flagged suite proves
// resolve). That pins the flag-only guards of FrameCodec.cpp and KpProtoPb.cpp; the regression guarded is the module
// creeping back into every unflagged env. The full suite runs in [env:coverage-kynoplan].
#include "Arduino.h" // declares setup()/loop() with the linkage the framework's main() calls
#include "TestUtil.h"

// kynoplan::rejectStageName() (FrameCodec.cpp) by its mangled name, and the nanopb Frame descriptor (KpProtoPb.cpp).
extern "C" void kpProbeRejectStageName() __asm__("_ZN8kynoplan15rejectStageNameENS_11RejectStageE") __attribute__((weak));
extern "C" const char kpProbeFrameMsg __asm__("kynoplan_gnss_v1_Frame_msg") __attribute__((weak));

#if defined(KYNOPLAN_GNSS_STREAM)
#include "UptimeClock.h"
#include "modules/optional/KynoPlanGnss/FrameCodec.h"
#include "modules/optional/KynoPlanGnss/ProtocolConstants.h"
#include "modules/optional/KynoPlanGnss/ProtocolEngine.h"
#include "modules/optional/KynoPlanGnss/SecureChannel.h"
#include "modules/optional/KynoPlanGnss/Transcripts.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <memory>
#include <pb_decode.h>
#include <stdint.h>
#include <vector>
// After the generated .pb.h (FrameCodec.h): the vectors fill its structs.
#include "support/KpProtocolVectorsV1.h"
#include <unity.h>

using namespace kynoplan;

namespace
{
typedef kynoplan_gnss_v1_Frame Frame;
typedef kynoplan_gnss_v1_SecureMessage SecureMessage;

template <typename T, size_t N> constexpr size_t countOf(const T (&)[N])
{
    return N;
}

bool sameBytes(const uint8_t *a, size_t an, KpV1Bytes b)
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

// A Frame {protocol_version 0x00010000, request_id 1, get_capabilities {}} padded to `total` bytes with an unknown
// field 1000.
size_t paddedFrame(uint8_t *out, size_t total)
{
    const uint8_t head[] = {0x08, 0x80, 0x80, 0x04, 0x10, 0x01, 0x52, 0x00, 0xc2, 0x3e};
    memcpy(out, head, sizeof(head));
    size_t n = total - sizeof(head) - 2; // two-byte length varint (n >= 128)
    out[sizeof(head)] = (uint8_t)(0x80 | (n & 0x7f));
    out[sizeof(head) + 1] = (uint8_t)(n >> 7);
    memset(out + sizeof(head) + 2, 0, n);
    return total;
}

const KpV1Negative *negative(const char *name)
{
    for (size_t i = 0; i < countOf(V1_NEGATIVES); i++)
        if (strcmp(V1_NEGATIVES[i].name, name) == 0)
            return &V1_NEGATIVES[i];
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
         f.which_body = kynoplan_gnss_v1_Frame_##msg##_tag;                                                                      \
         setLen(f.body.msg.field, n);                                                                                            \
     },                                                                                                                          \
     exact}

#define MESSAGE_FIELD(msg, field, exact)                                                                                         \
    {#msg "." #field,                                                                                                            \
     [](SecureMessage &m, size_t n) {                                                                                            \
         m.which_body = kynoplan_gnss_v1_SecureMessage_##msg##_tag;                                                              \
         setLen(m.body.msg.field, n);                                                                                            \
     },                                                                                                                          \
     exact}

const FrameField FRAME_FIELDS[] = {
    FRAME_FIELD(authorization_status, device_id, DEVICE_ID_BYTES),
    FRAME_FIELD(enroll_begin, client_public_key, PUBLIC_KEY_BYTES),
    FRAME_FIELD(enroll_begin, client_nonce, NONCE_BYTES),
    FRAME_FIELD(enroll_challenge, device_identity_key, PUBLIC_KEY_BYTES),
    FRAME_FIELD(enroll_challenge, device_nonce, NONCE_BYTES),
    FRAME_FIELD(enroll_challenge, device_signature, SIGNATURE_BYTES),
    FRAME_FIELD(enroll_proof, client_signature, SIGNATURE_BYTES),
    FRAME_FIELD(enroll_result, key_id, KEY_ID_BYTES),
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

// Encodes the frame and runs the received bytes through decodeFrame(), which must accept them (it checks no field
// length), then frameFieldLengthsValid() as the engine does after the version and body; returns the reject stage.
RejectStage roundTripFrame(const Frame &f)
{
    uint8_t buf[MAX_FRAME_BYTES];
    size_t len = 0;
    TEST_ASSERT_TRUE(encodeFrame(f, buf, sizeof(buf), len));
    Frame out;
    RejectStage why = RejectStage::COUNT;
    TEST_ASSERT_TRUE(decodeFrame(buf, len, out, why));
    TEST_ASSERT_TRUE(why == RejectStage::NONE);
    return frameFieldLengthsValid(out) ? RejectStage::NONE : RejectStage::FIELD_LENGTH;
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

const KpV1MirrorTestKey &testKey(const char *name)
{
    for (const auto &k : V1_TEST_KEYS)
        if (strcmp(k.name, name) == 0)
            return k;
    TEST_FAIL_MESSAGE(name);
    return V1_TEST_KEYS[0];
}

const uint8_t *pubOf(const char *name)
{
    const KpV1MirrorTestKey &k = testKey(name);
    TEST_ASSERT_EQUAL_UINT32(PUBLIC_KEY_BYTES, k.publicKey.size);
    return k.publicKey.data;
}

const KpV1MirrorHandshake &handshake(const char *name)
{
    for (const auto &h : V1_HANDSHAKES)
        if (strcmp(h.name, name) == 0)
            return h;
    TEST_FAIL_MESSAGE(name);
    return V1_HANDSHAKES[0];
}

const KpV1MirrorEnvelope &envelope(const char *name)
{
    for (const auto &e : V1_ENVELOPES)
        if (strcmp(e.name, name) == 0)
            return e;
    TEST_FAIL_MESSAGE(name);
    return V1_ENVELOPES[0];
}

void expectBytes(const uint8_t *got, size_t gotLen, KpV1Bytes want, const char *what)
{
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(want.size, gotLen, what);
    TEST_ASSERT_EQUAL_MEMORY_MESSAGE(want.data, got, want.size, what);
}

// The role whose channel seals in the envelope's direction (dir 2 = device->client).
SecureChannel::Role senderRole(uint32_t dirByte)
{
    return dirByte == (uint32_t)Direction::D2C ? SecureChannel::Role::DEVICE : SecureChannel::Role::CLIENT;
}

SecureChannel::Role receiverRole(uint32_t dirByte)
{
    return dirByte == (uint32_t)Direction::D2C ? SecureChannel::Role::CLIENT : SecureChannel::Role::DEVICE;
}

bool beginSession(SecureChannel &ch, const KpV1MirrorSession &s, SecureChannel::Role role, uint32_t sessionId, uint32_t version)
{
    TEST_ASSERT_EQUAL_UINT32(16, s.kC2d.size);
    TEST_ASSERT_EQUAL_UINT32(16, s.kD2c.size);
    return ch.begin(sessionId, version, s.kC2d.data, s.kD2c.data, role);
}
} // namespace

void setUp(void) {}
void tearDown(void) {}

static size_t negativesIn(const char *category)
{
    size_t n = 0;
    for (const auto &v : V1_NEGATIVES)
        n += strcmp(v.category, category) == 0;
    return n;
}

// The counts pin that the exporter emitted every fixture vector of the seven files; a short table would let the loops
// below pass. Each replay test also counts the rows it replayed against these numbers.
static void test_vector_tables_complete(void)
{
    // protobuf.json
    TEST_ASSERT_EQUAL_UINT32(30, countOf(V1_PB_FRAME_VECTORS));
    TEST_ASSERT_EQUAL_UINT32(38, countOf(V1_PB_SECURE_MESSAGE_VECTORS));
    TEST_ASSERT_EQUAL_UINT32(2, countOf(V1_PB_STREAM_SAMPLE_VECTORS));
    size_t encodingOnly = 0;
    for (const auto &v : V1_PB_FRAME_VECTORS)
        encodingOnly += v.encodingOnly;
    for (const auto &v : V1_PB_SECURE_MESSAGE_VECTORS)
        encodingOnly += v.encodingOnly;
    TEST_ASSERT_EQUAL_UINT32(2, encodingOnly);
    // handshake.json
    TEST_ASSERT_EQUAL_UINT32(7, countOf(V1_TEST_KEYS));
    TEST_ASSERT_EQUAL_UINT32(2, countOf(V1_HANDSHAKES));
    TEST_ASSERT_EQUAL_UINT32(3 * countOf(V1_HANDSHAKES), countOf(V1_MIRROR_HANDSHAKE_FRAMES));
    TEST_ASSERT_EQUAL_UINT32(1, countOf(V1_ROTATIONS));
    // envelopes.json
    TEST_ASSERT_EQUAL_UINT32(8, countOf(V1_ENVELOPES));
    TEST_ASSERT_EQUAL_STRING("handshake_v1_0", V1_ENVELOPE_SESSION.handshake);
    // negative.json: every row falls in one of these categories, each replayed by the test named.
    TEST_ASSERT_EQUAL_UINT32(54, countOf(V1_NEGATIVES));
    TEST_ASSERT_EQUAL_STRING("handshake_v1_0", V1_NEGATIVE_SESSION.handshake);
    const struct {
        const char *category;
        size_t rows;
    } categories[] = {
        {"secure_receive", 20},      // test_secureReceive_negatives_hit_stage_and_count_exactly
        {"pre_session_decode", 10},  // test_preSessionDecode_negatives_rejected_at_fixture_stage and the engine twin
        {"point_validation", 6},     // test_engine_pointValidation_negatives_malformed_at_fixture_stage
        {"signature", 5},            // test_clientSide_signature_negatives_fail_ecdsaVerify
        {"handshake", 2},            // unknown_key_id: engine; downgrade_tampered_capabilities: client-side ecdsaVerify
        {"state_rule", 1},           // test_engine_setStreamRate_not_streaming_response_byteExact
        {"sender_padding", 1},       // test_senderPadding_negative_refused
        {"reserved_body", 5},        // test_engine_reservedBody_negatives_unsupported_byteExact
        {"reserved_secure_body", 4}, // test_engine_reservedSecureBody_negatives_unsupported_byteExact
    };
    size_t total = 0;
    for (const auto &c : categories) {
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(c.rows, negativesIn(c.category), c.category);
        total += c.rows;
    }
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_NEGATIVES), total);
    // trace_synthetic.json
    TEST_ASSERT_EQUAL_UINT32(4, countOf(V1_TRACE_SCENARIOS));
    TEST_ASSERT_EQUAL_UINT32(6, countOf(V1_TRACE_SESSIONS));
    TEST_ASSERT_EQUAL_UINT32(25, countOf(V1_TRACE_TIMELINE));
    TEST_ASSERT_EQUAL_UINT32(68, countOf(V1_TRACE_EVENTS));
    TEST_ASSERT_EQUAL_UINT32(40, countOf(V1_TRACE_SAMPLES));
    // trace_stream_rules.json
    TEST_ASSERT_EQUAL_UINT32(4, countOf(V1_STREAM_TRACE_SCENARIOS));
    TEST_ASSERT_EQUAL_UINT32(4, countOf(V1_STREAM_TRACE_SESSIONS));
    TEST_ASSERT_EQUAL_UINT32(63, countOf(V1_STREAM_TRACE_EVENTS));
    TEST_ASSERT_EQUAL_UINT32(28, countOf(V1_STREAM_TRACE_SAMPLES));
    TEST_ASSERT_EQUAL_UINT32(27, countOf(V1_STREAM_TRACE_EPOCHS));
    TEST_ASSERT_EQUAL_UINT32(8, countOf(V1_STREAM_TRACE_PERIODS));
    TEST_ASSERT_EQUAL_UINT32(7, countOf(V1_STREAM_TRACE_HEARTBEATS));
    TEST_ASSERT_EQUAL_UINT32(28, countOf(V1_STREAM_TRACE_CLIENT_VIEW));
    // stream_rules.json
    TEST_ASSERT_EQUAL_UINT32(11, countOf(V1_EPOCH_INTERVALS));
    TEST_ASSERT_EQUAL_UINT32(2, countOf(V1_SILENT_VIEWS));
    TEST_ASSERT_EQUAL_UINT32(4, countOf(V1_SILENT_VIEW_MESSAGES));
    TEST_ASSERT_EQUAL_UINT32(4, countOf(V1_SILENT_VIEW_CLIENT_VIEW));
    TEST_ASSERT_EQUAL_UINT32(1, countOf(V1_SILENT_ACCOUNTING));
    TEST_ASSERT_EQUAL_UINT32(3, countOf(V1_SILENT_ACCOUNTING_MESSAGES));
    TEST_ASSERT_EQUAL_UINT32(1, countOf(V1_SILENT_ACCOUNTING_INTERRUPTIONS));
    TEST_ASSERT_EQUAL_UINT32(2, countOf(V1_STREAM_CONTROL));
}

static void test_protobuf_frame_vectors_encode_and_roundTrip_byteExact(void)
{
    for (const auto &v : V1_PB_FRAME_VECTORS) {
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
    for (const auto &v : V1_PB_SECURE_MESSAGE_VECTORS) {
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
    for (const auto &v : V1_PB_STREAM_SAMPLE_VECTORS) {
        TEST_ASSERT_TRUE(v.bytes.size < 128);
        uint8_t wrapped[MAX_SECURE_MESSAGE_BYTES];
        memcpy(wrapped, SAMPLE_TAG, sizeof(SAMPLE_TAG));
        wrapped[sizeof(SAMPLE_TAG)] = (uint8_t)v.bytes.size;
        memcpy(wrapped + sizeof(SAMPLE_TAG) + 1, v.bytes.data, v.bytes.size);
        KpV1Bytes want{wrapped, sizeof(SAMPLE_TAG) + 1 + v.bytes.size};

        SecureMessage m = kynoplan_gnss_v1_SecureMessage_init_zero;
        m.which_body = kynoplan_gnss_v1_SecureMessage_sample_tag;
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
    for (const auto &v : V1_PB_FRAME_VECTORS) {
        Frame f;
        v.fill(f);
        if (f.which_body != kynoplan_gnss_v1_Frame_error_tag) {
            TEST_ASSERT_FALSE_MESSAGE(v.encodingOnly, v.name);
            continue;
        }
        errors++;
        bool ok = errorFieldsValid(f.body.error);
        TEST_ASSERT_TRUE_MESSAGE(ok != v.encodingOnly, v.name);
        refused += !ok;
    }
    for (const auto &v : V1_PB_SECURE_MESSAGE_VECTORS) {
        SecureMessage m;
        v.fill(m);
        if (m.which_body != kynoplan_gnss_v1_SecureMessage_error_tag) {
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
    kynoplan_gnss_v1_Error e = kynoplan_gnss_v1_Error_init_zero;
    e.code = kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED;
    TEST_ASSERT_TRUE(errorFieldsValid(e));
    e.retry_after_ms = 1;
    TEST_ASSERT_FALSE(errorFieldsValid(e));

    e = kynoplan_gnss_v1_Error_init_zero;
    e.code = kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED;
    e.supported_version_max = 1;
    TEST_ASSERT_FALSE(errorFieldsValid(e));
    e.supported_version_max = 0;
    e.supported_version_min = 1;
    TEST_ASSERT_FALSE(errorFieldsValid(e));

    e = kynoplan_gnss_v1_Error_init_zero;
    e.code = kynoplan_gnss_v1_ErrorCode_ERROR_RATE_LIMITED;
    e.retry_after_ms = 1500;
    TEST_ASSERT_TRUE(errorFieldsValid(e));
    e.supported_version_min = 1;
    TEST_ASSERT_FALSE(errorFieldsValid(e));

    e = kynoplan_gnss_v1_Error_init_zero;
    e.code = kynoplan_gnss_v1_ErrorCode_ERROR_VERSION_UNSUPPORTED;
    e.supported_version_min = PROTOCOL_VERSION_MIN;
    e.supported_version_max = PROTOCOL_VERSION_MAX;
    TEST_ASSERT_TRUE(errorFieldsValid(e));
    e.retry_after_ms = 1;
    TEST_ASSERT_FALSE(errorFieldsValid(e));
}

static void test_preSessionDecode_negatives_rejected_at_fixture_stage(void)
{
    size_t checked = 0;
    for (const auto &n : V1_NEGATIVES) {
        if (strcmp(n.category, "pre_session_decode") != 0)
            continue;
        checked++;
        Frame f;
        RejectStage why = RejectStage::NONE;
        // decodeFrame() checks no field length: a short field decodes and frameFieldLengthsValid() refuses it.
        if (decodeFrame(n.inputFrame.data, n.inputFrame.size, f, why)) {
            TEST_ASSERT_FALSE_MESSAGE(frameFieldLengthsValid(f), n.name);
            why = RejectStage::FIELD_LENGTH;
        }
        char msg[96];
        snprintf(msg, sizeof(msg), "%s: got %s, want %s", n.name, rejectStageName(why), n.stage);
        TEST_ASSERT_TRUE_MESSAGE(stageIn(why, n.stage, n.altStages, n.altStagesCount), msg);
    }
    TEST_ASSERT_EQUAL_UINT32(10, checked);
}

// Stages a device reports; the others in negative.json are client-side checks (the client aborts the handshake).
static void test_rejectStage_names_cover_device_side_negatives(void)
{
    const char *const clientSide[] = {"verify_signature", "signature_format"};
    for (const auto &n : V1_NEGATIVES) {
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
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_Frame_get_capabilities_tag, f.which_body);
    TEST_ASSERT_FALSE(decodeFrame(buf, paddedFrame(buf, MAX_FRAME_BYTES + 1), f, why));
    TEST_ASSERT_EQUAL_STRING("frame_size", rejectStageName(why));
}

// Each present byte field: exact length accepted, absent (0) accepted, one short or a single byte refused.
static void test_fieldLength_exact_lengths_every_frame_field(void)
{
    for (const auto &field : FRAME_FIELDS) {
        const size_t lengths[] = {field.exact, 0, field.exact - 1, 1};
        for (size_t i = 0; i < countOf(lengths); i++) {
            Frame f = kynoplan_gnss_v1_Frame_init_zero;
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
            SecureMessage m = kynoplan_gnss_v1_SecureMessage_init_zero;
            m.request_id = 7;
            field.set(m, lengths[i]);
            RejectStage want = i < 2 ? RejectStage::NONE : RejectStage::FIELD_LENGTH;
            char msg[96];
            snprintf(msg, sizeof(msg), "%s with %u bytes", field.name, (unsigned)lengths[i]);
            TEST_ASSERT_EQUAL_STRING_MESSAGE(rejectStageName(want), rejectStageName(roundTripMessage(m)), msg);
        }
    }
    // Every entry of Enrollments, not only the first.
    SecureMessage m = kynoplan_gnss_v1_SecureMessage_init_zero;
    m.which_body = kynoplan_gnss_v1_SecureMessage_enrollments_tag;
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
    Frame f = kynoplan_gnss_v1_Frame_init_zero;
    f.which_body = kynoplan_gnss_v1_Frame_enroll_begin_tag;
    memset(f.body.enroll_begin.label, 'L', LABEL_MAX_BYTES);
    TEST_ASSERT_TRUE(frameFieldLengthsValid(f));
    memset(f.body.enroll_begin.label, 'L', sizeof(f.body.enroll_begin.label)); // 17 bytes, no terminator
    TEST_ASSERT_FALSE(frameFieldLengthsValid(f));

    f = kynoplan_gnss_v1_Frame_init_zero;
    f.which_body = kynoplan_gnss_v1_Frame_capabilities_tag;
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

    SecureMessage m = kynoplan_gnss_v1_SecureMessage_init_zero;
    m.which_body = kynoplan_gnss_v1_SecureMessage_enrollments_tag;
    m.body.enrollments.enrollments_count = ENROLLMENTS_MAX;
    memset(m.body.enrollments.enrollments[1].label, 'L', LABEL_MAX_BYTES);
    TEST_ASSERT_TRUE(secureMessageFieldLengthsValid(m));
    memset(m.body.enrollments.enrollments[1].label, 'L', sizeof(m.body.enrollments.enrollments[1].label));
    TEST_ASSERT_FALSE(secureMessageFieldLengthsValid(m));
    memset(m.body.enrollments.enrollments[1].label, 0, sizeof(m.body.enrollments.enrollments[1].label));
    m.body.enrollments.enrollments_count = ENROLLMENTS_MAX + 1;
    TEST_ASSERT_FALSE(secureMessageFieldLengthsValid(m));
}

// Frame{0x00010000, 1, enroll_begin{label = <one byte>}}, the label its last byte: 'A' is a valid label, 0xFF is not
// UTF-8 (PB_VALIDATE_UTF8). Built by the encoder: hand-written v0 bytes would now hit a reserved field nanopb skips.
static void test_label_invalid_utf8_rejected_at_decode(void)
{
    Frame f = kynoplan_gnss_v1_Frame_init_zero;
    f.protocol_version = PROTOCOL_VERSION;
    f.request_id = 1;
    f.which_body = kynoplan_gnss_v1_Frame_enroll_begin_tag;
    strcpy(f.body.enroll_begin.label, "A");
    uint8_t frame[MAX_FRAME_BYTES];
    size_t len = 0;
    TEST_ASSERT_TRUE(encodeFrame(f, frame, sizeof(frame), len));
    TEST_ASSERT_EQUAL_UINT8('A', frame[len - 1]);
    RejectStage why = RejectStage::COUNT;
    TEST_ASSERT_TRUE(decodeFrame(frame, len, f, why));
    TEST_ASSERT_EQUAL_STRING("A", f.body.enroll_begin.label);
    frame[len - 1] = 0xff;
    TEST_ASSERT_FALSE(decodeFrame(frame, len, f, why));
    TEST_ASSERT_EQUAL_STRING("decode", rejectStageName(why));

    f.body.enroll_begin.label[0] = (char)0xff;
    uint8_t buf[MAX_FRAME_BYTES];
    TEST_ASSERT_FALSE(encodeFrame(f, buf, sizeof(buf), len));
}

// SPEC 8.4 checks the ciphertext length after request_id, version, session and counter, so the pre-session decode must
// not: ciphertext_175 passes it (its stage is ciphertext_length), ciphertext_177 exceeds the nanopb buffer (decode).
static void test_secureFrame_ciphertextLength_left_to_8_4_order(void)
{
    const KpV1Negative *shortCt = negative("ciphertext_175");
    Frame f;
    RejectStage why = RejectStage::COUNT;
    TEST_ASSERT_TRUE(decodeFrame(shortCt->inputFrame.data, shortCt->inputFrame.size, f, why));
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_Frame_secure_tag, f.which_body);
    TEST_ASSERT_EQUAL_UINT32(CIPHERTEXT_BYTES - 1, f.body.secure.ciphertext.size);

    const KpV1Negative *longCt = negative("ciphertext_177");
    TEST_ASSERT_FALSE(decodeFrame(longCt->inputFrame.data, longCt->inputFrame.size, f, why));
    TEST_ASSERT_TRUE(stageIn(why, longCt->stage, longCt->altStages, longCt->altStagesCount));
}

// Every test key is a matching P-256 pair, so the engine replays below sign and agree with the fixture's own keys.
static void test_handshake_test_keys_are_valid_pairs(void)
{
    for (const auto &k : V1_TEST_KEYS) {
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(32, k.privateScalar.size, k.name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(PUBLIC_KEY_BYTES, k.publicKey.size, k.name);
        TEST_ASSERT_TRUE_MESSAGE(crypto::p256KeyPairMatches(k.privateScalar.data, k.publicKey.data), k.name);
    }
}

// Each handshake frame is the canonical encoding of its field values (3.6a), the frames the engine replays below.
static void test_handshake_frames_encode_byteExact(void)
{
    for (const auto &v : V1_MIRROR_HANDSHAKE_FRAMES) {
        TEST_ASSERT_TRUE_MESSAGE(v.vector < countOf(V1_HANDSHAKES), v.name);
        Frame f;
        v.value(f);
        uint8_t buf[MAX_FRAME_BYTES];
        size_t len = 0;
        TEST_ASSERT_TRUE_MESSAGE(encodeFrame(f, buf, sizeof(buf), len), v.name);
        TEST_ASSERT_TRUE_MESSAGE(sameBytes(buf, len, v.frame), v.name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(PROTOCOL_VERSION, f.protocol_version, v.name);
    }
}

static void test_handshake_H_C_signed_messages_and_TH_byteExact(void)
{
    for (const auto &v : V1_HANDSHAKES) {
        // The fixture signatures verify over the rebuilt messages: the device's under its identity, the client's under
        // its static key.
        TEST_ASSERT_TRUE_MESSAGE(crypto::ecdsaVerify(pubOf(v.deviceKey), v.deviceSignedMessage.data, v.deviceSignedMessage.size,
                                                     v.deviceSignature.data),
                                 v.name);
        TEST_ASSERT_TRUE_MESSAGE(crypto::ecdsaVerify(pubOf(v.clientKey), v.clientSignedMessage.data, v.clientSignedMessage.size,
                                                     v.clientSignature.data),
                                 v.name);
        uint8_t h[HELLO_TRANSCRIPT_BYTES], c[CHALLENGE_TRANSCRIPT_BYTES];
        helloTranscript(v.keyId.data, pubOf(v.clientEphemeralKey), v.clientNonce.data, v.clientVersionMax, h);
        expectBytes(h, sizeof(h), v.H, v.name);
        challengeTranscript(v.sessionId, pubOf(v.deviceEphemeralKey), v.deviceNonce.data, v.selectedVersion, v.deviceVersionMax,
                            (uint8_t)v.cryptoSuite, c);
        expectBytes(c, sizeof(c), v.C, v.name);

        uint8_t dev[AUTH_DEVICE_MESSAGE_BYTES], cli[AUTH_CLIENT_MESSAGE_BYTES];
        authDeviceMessage(pubOf(v.deviceKey), h, c, dev);
        expectBytes(dev, sizeof(dev), v.deviceSignedMessage, v.name);
        authClientMessage(pubOf(v.deviceKey), pubOf(v.clientKey), h, c, v.deviceSignature.data, cli);
        expectBytes(cli, sizeof(cli), v.clientSignedMessage, v.name);

        uint8_t th[crypto::SHA256_LEN];
        transcriptHash(pubOf(v.deviceKey), pubOf(v.clientKey), h, c, v.deviceSignature.data, v.clientSignature.data, th);
        expectBytes(th, sizeof(th), v.TH, v.name);
    }
}

static void test_rotation_signed_message_byteExact(void)
{
    for (const auto &r : V1_ROTATIONS) {
        const KpV1MirrorHandshake &hs = handshake(r.session);
        uint8_t msg[ROTATE_MESSAGE_BYTES];
        rotateMessage(pubOf(hs.deviceKey), pubOf(r.oldClientKey), pubOf(r.newClientKey), hs.TH.data, msg);
        expectBytes(msg, sizeof(msg), r.signedMessage, r.name);
        const char label[] = "KPGNSS-v1/rotate"; // with its 0x00 byte
        TEST_ASSERT_EQUAL_MEMORY_MESSAGE(label, msg, sizeof(label), r.name);
        TEST_ASSERT_TRUE_MESSAGE(crypto::ecdsaVerify(pubOf(r.newClientKey), msg, sizeof(msg), r.newKeySignature.data), r.name);
        uint8_t newId[KEY_ID_BYTES];
        shortKeyId(pubOf(r.newClientKey), newId);
        expectBytes(newId, sizeof(newId), r.newKeyId, r.name);

        // The rotate envelope the engine replay sends carries exactly this key and signature.
        SecureMessage m;
        envelope("rotate_client_key_c2d_2").decrypted(m);
        TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_rotate_client_key_tag, m.which_body);
        expectBytes(m.body.rotate_client_key.new_client_public_key.bytes, m.body.rotate_client_key.new_client_public_key.size,
                    testKey(r.newClientKey).publicKey, r.name);
        expectBytes(m.body.rotate_client_key.new_key_signature.bytes, m.body.rotate_client_key.new_key_signature.size,
                    r.newKeySignature, r.name);
    }
}

static void test_envelopes_nonce_aad_and_padding_byteExact(void)
{
    TEST_ASSERT_EQUAL_UINT32(PROTOCOL_VERSION, V1_ENVELOPE_SESSION.negotiatedVersion);
    const char label[] = "KPGNSS-v1/frame"; // with its 0x00 byte
    for (const auto &v : V1_ENVELOPES) {
        TEST_ASSERT_EQUAL_MEMORY_MESSAGE(label, v.aad.data, sizeof(label), v.name);
        Direction dir = (Direction)v.dirByte;
        uint8_t nonce[CCM_NONCE_BYTES], aad[ENVELOPE_AAD_BYTES], padded[PLAINTEXT_BYTES];
        envelopeNonce(dir, V1_ENVELOPE_SESSION.sessionId, v.counter, nonce);
        expectBytes(nonce, sizeof(nonce), v.nonce, v.name);
        envelopeAad(V1_ENVELOPE_SESSION.negotiatedVersion, dir, V1_ENVELOPE_SESSION.sessionId, v.counter, aad);
        expectBytes(aad, sizeof(aad), v.aad, v.name);
        TEST_ASSERT_TRUE_MESSAGE(padMessage(v.secureMessage.data, v.secureMessage.size, padded), v.name);
        expectBytes(padded, sizeof(padded), v.paddedPlaintext, v.name);
        size_t len = 0;
        TEST_ASSERT_TRUE_MESSAGE(unpadMessage(padded, len), v.name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(v.secureMessage.size, len, v.name);
    }
}

static void test_envelopes_seal_byteExact(void)
{
    for (const auto &v : V1_ENVELOPES) {
        SecureChannel ch;
        TEST_ASSERT_TRUE(beginSession(ch, V1_ENVELOPE_SESSION, senderRole(v.dirByte), V1_ENVELOPE_SESSION.sessionId,
                                      V1_ENVELOPE_SESSION.negotiatedVersion));
        ch.setCountersForTest(v.counter, 0);
        SecureMessage m;
        v.decrypted(m);
        uint8_t frame[SECURE_FRAME_BYTES];
        TEST_ASSERT_TRUE_MESSAGE(ch.seal(m, frame), v.name);
        expectBytes(frame, sizeof(frame), v.frame, v.name);
        TEST_ASSERT_EQUAL_UINT64_MESSAGE((uint64_t)v.counter + 1, ch.nextSendCounter(), v.name);
    }
}

static void test_envelopes_open_byteExact(void)
{
    for (const auto &v : V1_ENVELOPES) {
        SecureChannel ch;
        TEST_ASSERT_TRUE(beginSession(ch, V1_ENVELOPE_SESSION, receiverRole(v.dirByte), V1_ENVELOPE_SESSION.sessionId,
                                      V1_ENVELOPE_SESSION.negotiatedVersion));
        Frame f;
        RejectStage why = RejectStage::COUNT;
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(SECURE_FRAME_BYTES, v.frame.size, v.name);
        TEST_ASSERT_TRUE_MESSAGE(decodeFrame(v.frame.data, v.frame.size, f, why), v.name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_Frame_secure_tag, f.which_body, v.name);
        expectBytes(f.body.secure.ciphertext.bytes, f.body.secure.ciphertext.size, v.ciphertext, v.name);
        SecureMessage out;
        TEST_ASSERT_TRUE_MESSAGE(ch.open(f, out, why), v.name);
        TEST_ASSERT_EQUAL_STRING_MESSAGE("none", rejectStageName(why), v.name);
        uint8_t buf[MAX_SECURE_MESSAGE_BYTES];
        size_t len = 0;
        TEST_ASSERT_TRUE_MESSAGE(encodeSecureMessage(out, buf, sizeof(buf), len), v.name);
        expectBytes(buf, len, v.secureMessage, v.name);
        TEST_ASSERT_EQUAL_UINT64_MESSAGE(v.counter, ch.lastAcceptedCounter(), v.name);
    }
}

static void test_secureReceive_negatives_hit_stage_and_count_exactly(void)
{
    size_t checked = 0;
    for (const auto &n : V1_NEGATIVES) {
        if (strcmp(n.category, "secure_receive") != 0)
            continue;
        checked++;
        TEST_ASSERT_TRUE_MESSAGE(n.hasReceiver && !n.accept, n.name);
        bool d2c = strcmp(n.receiverDirection, "d2c") == 0;
        TEST_ASSERT_TRUE_MESSAGE(d2c || strcmp(n.receiverDirection, "c2d") == 0, n.name);
        SecureChannel ch;
        TEST_ASSERT_TRUE_MESSAGE(beginSession(ch, V1_NEGATIVE_SESSION,
                                              d2c ? SecureChannel::Role::CLIENT : SecureChannel::Role::DEVICE,
                                              n.receiverSessionId, n.receiverNegotiatedVersion),
                                 n.name);
        uint64_t last = n.hasReceiverLastAcceptedCounter ? n.receiverLastAcceptedCounter : 0;
        ch.setCountersForTest(1, last);

        char msg[96];
        Frame f;
        RejectStage why = RejectStage::NONE;
        if (!decodeFrame(n.inputFrame.data, n.inputFrame.size, f, why)) {
            // Refused by the Frame decode, before the channel: only ciphertext_177 (oversize buffer) is expected here.
            snprintf(msg, sizeof(msg), "%s: Frame decode %s, want %s", n.name, rejectStageName(why), n.stage);
            TEST_ASSERT_TRUE_MESSAGE(stageIn(why, n.stage, n.altStages, n.altStagesCount), msg);
            TEST_ASSERT_EQUAL_STRING_MESSAGE("ciphertext_177", n.name, msg);
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_Frame_secure_tag,
                                             peekFrameBodyTag(n.inputFrame.data, n.inputFrame.size), msg);
            ch.countUndecodable();
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, ch.consecutiveFailures(), msg);
        } else {
            SecureMessage out;
            TEST_ASSERT_FALSE_MESSAGE(ch.open(f, out, why), n.name);
            snprintf(msg, sizeof(msg), "%s: got %s, want %s", n.name, rejectStageName(why), n.stage);
            TEST_ASSERT_TRUE_MESSAGE(stageIn(why, n.stage, n.altStages, n.altStagesCount), msg);
            uint32_t counted = why == RejectStage::SESSION_CHECK ? 0 : 1;
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(counted, ch.consecutiveFailures(), msg);
            TEST_ASSERT_EQUAL(0, out.which_body);
        }
        TEST_ASSERT_TRUE_MESSAGE(ch.active(), n.name);
        TEST_ASSERT_EQUAL_UINT64_MESSAGE(last, ch.lastAcceptedCounter(), n.name);
        TEST_ASSERT_EQUAL_UINT64_MESSAGE(1, ch.nextSendCounter(), n.name);

        // No other state changed: the same keys and window still accept a valid envelope.
        const KpV1MirrorEnvelope &valid = envelope(d2c ? "sample_all_fields_d2c_5" : "keep_alive_c2d_max_counter");
        TEST_ASSERT_TRUE(valid.counter > last);
        TEST_ASSERT_TRUE(decodeFrame(valid.frame.data, valid.frame.size, f, why));
        SecureMessage out;
        TEST_ASSERT_TRUE_MESSAGE(ch.open(f, out, why), n.name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, ch.consecutiveFailures(), n.name);
    }
    TEST_ASSERT_EQUAL_UINT32(20, checked);
}

static void test_senderPadding_negative_refused(void)
{
    size_t checked = 0;
    for (const auto &n : V1_NEGATIVES) {
        if (strcmp(n.category, "sender_padding") != 0)
            continue;
        checked++;
        TEST_ASSERT_EQUAL_STRING("padding", n.stage);
        TEST_ASSERT_EQUAL_UINT32(PLAINTEXT_BYTES, n.secureMessage.size);
        uint8_t out[PLAINTEXT_BYTES];
        TEST_ASSERT_FALSE_MESSAGE(padMessage(n.secureMessage.data, n.secureMessage.size, out), n.name);
        // One byte shorter is the largest message a sender may pad.
        TEST_ASSERT_TRUE(padMessage(n.secureMessage.data, n.secureMessage.size - 1, out));
    }
    TEST_ASSERT_EQUAL_UINT32(1, checked);
}

// ---- S3: the handshake and session dispatcher replayed against the fixtures (ProtocolEngine.cpp, Handshake.cpp)

namespace
{
class MemStorage : public EnrollmentStorage
{
  public:
    uint8_t data[1024];
    size_t len = 0;
    bool exists = false;
    ReadStatus read(uint8_t *buf, size_t cap, size_t &n) override
    {
        n = 0;
        if (!exists)
            return ReadStatus::MISSING;
        n = len < cap ? len : cap;
        memcpy(buf, data, n);
        return ReadStatus::OK;
    }
    bool write(const uint8_t *buf, size_t n) override
    {
        if (n > sizeof(data))
            return false;
        memcpy(data, buf, n);
        len = n;
        exists = true;
        return true;
    }
    bool remove() override
    {
        exists = false;
        len = 0;
        return true;
    }
};

// Stands still: no test here depends on time passing outside the trace replays, which use TraceClock.
struct FixedClock : Clock {
    uint32_t ms = 1000;
    uint32_t nowMs() override { return ms; }
    uint32_t monotonicMs() override { return ms; }
    uint32_t uptimeS() override { return 1; }
    uint32_t unixTimeS() override { return 0; }
};

// Plays back one handshake's device-side randomness in the engine's documented draw order: the 4-byte draw is the
// session_id, the 16-byte draw the device nonce.
struct ScriptedEntropy : Entropy {
    uint32_t sessionId = 0;
    const uint8_t *deviceNonce = nullptr;
    const KpV1MirrorTestKey *ephemeral = nullptr;
    int draws = 0;
    bool random(uint8_t *out, size_t n) override
    {
        draws++;
        if (n == 4) {
            out[0] = sessionId >> 24;
            out[1] = sessionId >> 16;
            out[2] = sessionId >> 8;
            out[3] = sessionId;
            return true;
        }
        TEST_ASSERT_EQUAL_UINT32(NONCE_BYTES, n);
        memcpy(out, deviceNonce, n);
        return true;
    }
    bool ephemeralKeyPair(uint8_t priv[32], uint8_t pub[65]) override
    {
        memcpy(priv, ephemeral->privateScalar.data, 32);
        memcpy(pub, ephemeral->publicKey.data, 65);
        return true;
    }
};

struct RecordingTransport : PhoneTransport {
    uint8_t last[MAX_FRAME_BYTES];
    size_t lastLen = 0;
    int sent = 0;
    bool linkUp() override { return true; }
    bool queueEmpty() override { return true; }
    bool sendFrame(const uint8_t *frame, size_t len) override
    {
        memcpy(last, frame, len);
        lastLen = len;
        sent++;
        return true;
    }
    uint32_t nodeNum() override { return 1; }
    bool hardwareId(uint8_t out[8]) override
    {
        memset(out, 0x1e, 8);
        return true;
    }
};

// AVAILABLE unless a test sets another value (stream_rules.json stream_control: NO_GNSS).
struct AvailableStatus : DeviceStatus {
    Availability value = kynoplan_gnss_v1_Availability_AVAILABILITY_AVAILABLE;
    Availability availability() override { return value; }
};

struct NoSignals : SignalOutput {
    void haptic(HapticCue) override {}
};

// A device holding the fixture identity with client_static enrolled, seeded through the store (v1 has no radio
// enrollment to run).
struct Device {
    MemStorage storage;
    EnrollmentStore store{storage};
    FixedClock clock;
    ScriptedEntropy entropy;
    RecordingTransport transport;
    AvailableStatus status;
    NoSignals signals;
    ProtocolEngine engine{store, clock, entropy, transport, status, signals};

    Device()
    {
        const KpV1MirrorTestKey &id = testKey("device_identity");
        TEST_ASSERT_EQUAL(LoadStatus::MISSING, store.load(1));
        TEST_ASSERT_EQUAL(EnrollResult::OK, store.setIdentity(id.privateScalar.data, id.publicKey.data));
        EnrollmentSlot slot = {};
        memcpy(slot.clientPublicKey, pubOf("client_static"), PUBLIC_KEY_BYTES);
        shortKeyId(slot.clientPublicKey, slot.keyId);
        TEST_ASSERT_EQUAL(EnrollResult::OK, store.addSlot(slot, false));
        TEST_ASSERT_TRUE(engine.begin());
    }
    void feed(KpV1Bytes b) { engine.onFrame(b.data, b.size, 1); }
    void script(const KpV1MirrorHandshake &v)
    {
        entropy.sessionId = v.sessionId;
        entropy.deviceNonce = v.deviceNonce.data;
        entropy.ephemeral = &testKey(v.deviceEphemeralKey);
    }
};

bool containsKey(const ProtocolEngine &e, KpV1Bytes key)
{
    const uint8_t *p = reinterpret_cast<const uint8_t *>(&e);
    for (size_t i = 0; i + key.size <= sizeof(e); i++)
        if (memcmp(p + i, key.data, key.size) == 0)
            return true;
    return false;
}

const KpV1MirrorFrameVector &handshakeFrame(uint32_t vector, const char *name)
{
    for (const auto &f : V1_MIRROR_HANDSHAKE_FRAMES)
        if (f.vector == vector && strcmp(f.name, name) == 0)
            return f;
    TEST_FAIL_MESSAGE(name);
    return V1_MIRROR_HANDSHAKE_FRAMES[0];
}

void expectSent(Device &d, KpV1Bytes want, const char *what)
{
    TEST_ASSERT_EQUAL_INT_MESSAGE(1, d.transport.sent, what);
    expectBytes(d.transport.last, d.transport.lastLen, want, what);
    d.transport.sent = 0;
}

// Runs the fixture handshake through the engine; DeviceChallenge must be the fixture frame byte for byte.
void runHandshake(Device &d, uint32_t index)
{
    const KpV1MirrorHandshake &v = V1_HANDSHAKES[index];
    d.script(v);
    d.engine.setDeviceVersionMaxForTest(v.deviceVersionMax);
    d.feed(handshakeFrame(index, "client_hello").frame);
    expectSent(d, handshakeFrame(index, "device_challenge").frame, v.name);
    d.feed(handshakeFrame(index, "client_auth").frame);
    TEST_ASSERT_TRUE_MESSAGE(d.engine.sessionLive(), v.name);
}

// Encodes f and hands it to the engine on the fixture connection.
void feedFrame(Device &d, const Frame &f)
{
    uint8_t buf[MAX_FRAME_BYTES];
    size_t len = 0;
    TEST_ASSERT_TRUE(encodeFrame(f, buf, sizeof(buf), len));
    d.engine.onFrame(buf, len, 1);
}

// The one plaintext frame the engine sent, decoded.
Frame takePlain(Device &d, const char *what)
{
    TEST_ASSERT_EQUAL_INT_MESSAGE(1, d.transport.sent, what);
    d.transport.sent = 0;
    Frame f;
    RejectStage why;
    TEST_ASSERT_TRUE_MESSAGE(decodeFrame(d.transport.last, d.transport.lastLen, f, why), what);
    return f;
}

SecureMessage openSent(Device &d, const uint8_t *kC2d, const uint8_t *kD2c, uint32_t sessionId, uint64_t counter)
{
    TEST_ASSERT_EQUAL_INT(1, d.transport.sent);
    d.transport.sent = 0;
    Frame f;
    RejectStage why;
    TEST_ASSERT_TRUE(decodeFrame(d.transport.last, d.transport.lastLen, f, why));
    TEST_ASSERT_EQUAL_UINT64(counter, f.body.secure.counter);
    SecureChannel client;
    TEST_ASSERT_TRUE(client.begin(sessionId, PROTOCOL_VERSION, kC2d, kD2c, SecureChannel::Role::CLIENT));
    SecureMessage m;
    TEST_ASSERT_TRUE_MESSAGE(client.open(f, m, why), rejectStageName(why));
    return m;
}
} // namespace

// SPEC 7.2/7.3/8.5 handshake_v1_0: DeviceChallenge (RFC 6979 signature via micro-ecc) and SessionEstablished
// (envelopes.json[0], d2c counter 1, request_id 22, 201 bytes) byte-exact from the engine; the key schedule gives the
// fixture keys.
static void test_engine_handshake_v1_0_challenge_and_sessionEstablished_byteExact(void)
{
    const KpV1MirrorHandshake &v = handshake("handshake_v1_0");
    uint8_t keyId[KEY_ID_BYTES];
    shortKeyId(pubOf("client_static"), keyId);
    expectBytes(keyId, sizeof(keyId), v.keyId, "key_id = H256(client_public_key)[0..8]");
    uint8_t kC2d[16], kD2c[16];
    TEST_ASSERT_TRUE(deriveSessionKeys(v.Z.data, v.clientNonce.data, v.deviceNonce.data, v.TH.data, kC2d, kD2c));
    expectBytes(kC2d, sizeof(kC2d), v.kC2d, "k_c2d");
    expectBytes(kD2c, sizeof(kD2c), v.kD2c, "k_d2c");

    Device d;
    runHandshake(d, 0);
    const KpV1MirrorEnvelope &established = envelope("session_established_d2c_1");
    TEST_ASSERT_EQUAL_UINT32(SECURE_FRAME_BYTES, d.transport.lastLen);
    expectSent(d, established.frame, established.name);
    TEST_ASSERT_FALSE(containsKey(d.engine, testKey(v.deviceEphemeralKey).privateScalar));
}

// handshake_v1_0_version_range (client max 0x00010001, device max 0x00010002 in C, selected 0x00010000): challenge
// byte-exact, session keys = fixture.
static void test_engine_handshake_v1_0_version_range_challenge_byteExact_and_keys(void)
{
    const KpV1MirrorHandshake &v = handshake("handshake_v1_0_version_range");
    TEST_ASSERT_EQUAL_UINT32(PROTOCOL_VERSION, v.selectedVersion);
    TEST_ASSERT_TRUE(v.clientVersionMax > PROTOCOL_VERSION && v.deviceVersionMax > v.clientVersionMax);
    Device d;
    runHandshake(d, 1);
    TEST_ASSERT_EQUAL_UINT32(SECURE_FRAME_BYTES, d.transport.lastLen);
    SecureMessage m = openSent(d, v.kC2d.data, v.kD2c.data, v.sessionId, 1);
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_session_established_tag, m.which_body);
    TEST_ASSERT_EQUAL_UINT32(v.clientAuthRequestId, m.request_id);
}

// rotate_in_handshake_v1_0: the envelope rotate_client_key_c2d_2 (the fixture's signature over the KPGNSS-v1/rotate
// message) is accepted (Ack, d2c counter 2, its request_id) and the slot now holds client_new under its fixture key_id.
static void test_engine_rotation_fixture_accepted(void)
{
    const KpV1Rotation &r = V1_ROTATIONS[0];
    TEST_ASSERT_EQUAL_STRING("handshake_v1_0", r.session);
    Device d;
    runHandshake(d, 0);
    d.transport.sent = 0;
    const KpV1MirrorEnvelope &rotate = envelope("rotate_client_key_c2d_2");
    SecureMessage req;
    rotate.decrypted(req);
    d.feed(rotate.frame);
    const KpV1MirrorSession &s = V1_ENVELOPE_SESSION;
    SecureMessage m = openSent(d, s.kC2d.data, s.kD2c.data, s.sessionId, 2);
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_ack_tag, m.which_body);
    TEST_ASSERT_EQUAL_UINT32(req.request_id, m.request_id);
    TEST_ASSERT_TRUE(m.request_id != 0);
    const EnrollmentSlot *slot = d.store.find(r.newKeyId.data);
    TEST_ASSERT_NOT_NULL(slot);
    TEST_ASSERT_EQUAL_MEMORY(pubOf(r.newClientKey), slot->clientPublicKey, PUBLIC_KEY_BYTES);
    TEST_ASSERT_NULL(d.store.find(handshake(r.session).keyId.data));
    // SPEC 3.4 released key: LinkPolicy now knows the session by its new key (a HOLD releases it, and the old one)
    const uint8_t *policyKey = d.engine.linkPolicyForTest().sessionKeyId();
    TEST_ASSERT_NOT_NULL_MESSAGE(policyKey, "the session is still live in LinkPolicy");
    TEST_ASSERT_EQUAL_MEMORY_MESSAGE(r.newKeyId.data, policyKey, KEY_ID_BYTES, "LinkPolicy's session key is the rotated one");
}

// negative.json unknown_key_id: the Hello with an unenrolled key_id gets the fixture's DeviceChallenge (same C,
// device signature byte-exact), and the attacker's ClientAuth gets AUTH_FAILED at stage unknown_key.
static void test_engine_unknownKeyId_challenged_then_authFailed(void)
{
    const KpV1Negative &n = *negative("unknown_key_id");
    TEST_ASSERT_EQUAL_UINT32(HELLO_TRANSCRIPT_BYTES, n.H.size);
    TEST_ASSERT_EQUAL_UINT32(CHALLENGE_TRANSCRIPT_BYTES, n.C.size);
    Device d;
    // The device holds exactly the fixture's enrolled key_ids (client_static), none of them the hello's.
    TEST_ASSERT_EQUAL_UINT32(n.enrolledKeyIdsCount, d.store.slotsUsed());
    for (size_t i = 0; i < n.enrolledKeyIdsCount; i++)
        TEST_ASSERT_NOT_NULL(d.store.find(n.enrolledKeyIds[i].data));
    TEST_ASSERT_NULL(d.store.find(n.keyId.data));
    const uint8_t *c = n.C.data;
    d.entropy.sessionId = (uint32_t)c[0] << 24 | (uint32_t)c[1] << 16 | (uint32_t)c[2] << 8 | c[3];
    d.entropy.deviceNonce = c + 4 + PUBLIC_KEY_BYTES;
    for (const auto &k : V1_TEST_KEYS)
        if (memcmp(k.publicKey.data, c + 4, PUBLIC_KEY_BYTES) == 0)
            d.entropy.ephemeral = &k;
    TEST_ASSERT_NOT_NULL(d.entropy.ephemeral);

    Frame hello = kynoplan_gnss_v1_Frame_init_zero;
    hello.protocol_version = PROTOCOL_VERSION;
    hello.request_id = 21;
    hello.which_body = kynoplan_gnss_v1_Frame_client_hello_tag;
    auto &h = hello.body.client_hello;
    h.key_id.size = KEY_ID_BYTES;
    memcpy(h.key_id.bytes, n.H.data, KEY_ID_BYTES);
    expectBytes(h.key_id.bytes, KEY_ID_BYTES, n.keyId, "key_id in H");
    h.client_ephemeral_key.size = PUBLIC_KEY_BYTES;
    memcpy(h.client_ephemeral_key.bytes, n.H.data + KEY_ID_BYTES, PUBLIC_KEY_BYTES);
    h.client_nonce.size = NONCE_BYTES;
    memcpy(h.client_nonce.bytes, n.H.data + KEY_ID_BYTES + PUBLIC_KEY_BYTES, NONCE_BYTES);
    const uint8_t *vmax = n.H.data + HELLO_TRANSCRIPT_BYTES - 4;
    h.client_version_max = (uint32_t)vmax[0] << 24 | (uint32_t)vmax[1] << 16 | (uint32_t)vmax[2] << 8 | vmax[3];
    uint8_t buf[MAX_FRAME_BYTES];
    size_t len = 0;
    TEST_ASSERT_TRUE(encodeFrame(hello, buf, sizeof(buf), len));
    d.engine.onFrame(buf, len, 1);

    TEST_ASSERT_EQUAL_INT(1, d.transport.sent);
    d.transport.sent = 0;
    Frame dc;
    RejectStage why;
    TEST_ASSERT_TRUE(decodeFrame(d.transport.last, d.transport.lastLen, dc, why));
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_device_challenge_tag, dc.which_body);
    expectBytes(dc.body.device_challenge.device_signature.bytes, dc.body.device_challenge.device_signature.size,
                n.deviceSignature, "device_signature over the fixture H and C");

    Frame auth = kynoplan_gnss_v1_Frame_init_zero;
    auth.protocol_version = PROTOCOL_VERSION;
    auth.request_id = 22;
    auth.which_body = kynoplan_gnss_v1_Frame_client_auth_tag;
    auth.body.client_auth.session_id = d.entropy.sessionId;
    auth.body.client_auth.client_signature.size = SIGNATURE_BYTES;
    memcpy(auth.body.client_auth.client_signature.bytes, n.clientSignature.data, SIGNATURE_BYTES);
    TEST_ASSERT_TRUE(encodeFrame(auth, buf, sizeof(buf), len));
    d.engine.onFrame(buf, len, 1);
    TEST_ASSERT_EQUAL_INT(1, d.transport.sent);
    Frame err;
    TEST_ASSERT_TRUE(decodeFrame(d.transport.last, d.transport.lastLen, err, why));
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_error_tag, err.which_body);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ErrorCode_ERROR_AUTH_FAILED, err.body.error.code);
    TEST_ASSERT_EQUAL_STRING(n.stage, rejectStageName(d.engine.lastRejectStage()));
    TEST_ASSERT_FALSE(d.engine.sessionLive());
}

// negative.json set_stream_rate_not_streaming: the encrypted UNSUPPORTED_MESSAGE response (d2c counter 2) byte-exact.
static void test_engine_setStreamRate_not_streaming_response_byteExact(void)
{
    const KpV1Negative &n = *negative("set_stream_rate_not_streaming");
    Device d;
    runHandshake(d, 0);
    d.transport.sent = 0;
    d.feed(n.inputFrame);
    expectSent(d, n.responseFrame, n.name);
    TEST_ASSERT_EQUAL_STRING(n.stage, rejectStageName(d.engine.lastRejectStage()));
    TEST_ASSERT_TRUE(d.engine.sessionLive());
}

// ---- negative.json rows the engine answers (ProtocolEngine.cpp, SPEC 6.4.2 order), and the client-side rows

namespace
{
// True if the encoded message carries field `number` (length-delimited) at its top level: a reserved body nanopb skips.
bool hasTopLevelField(KpV1Bytes b, uint32_t number)
{
    pb_istream_t is = pb_istream_from_buffer(b.data, b.size);
    pb_wire_type_t type;
    uint32_t tag;
    bool eof;
    bool found = false;
    while (pb_decode_tag(&is, &type, &tag, &eof)) {
        found |= tag == number && type == PB_WT_STRING;
        if (!pb_skip_field(&is, type))
            return false;
    }
    return found && eof;
}
} // namespace

// pre_session_decode through the engine: each frame gets ERROR_MALFORMED at its fixture stage or an alt_stage. An
// undecodable frame has no trustworthy request_id (3.6b), so its Error carries 0; a field_length one echoes it.
static void test_engine_preSessionDecode_negatives_malformed(void)
{
    size_t checked = 0;
    for (const auto &n : V1_NEGATIVES) {
        if (strcmp(n.category, "pre_session_decode") != 0)
            continue;
        checked++;
        TEST_ASSERT_EQUAL_STRING_MESSAGE("ERROR_MALFORMED", n.response, n.name);
        Device d;
        d.feed(n.inputFrame);
        Frame err = takePlain(d, n.name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_Frame_error_tag, err.which_body, n.name);
        TEST_ASSERT_EQUAL_MESSAGE(kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED, err.body.error.code, n.name);
        char msg[112];
        snprintf(msg, sizeof(msg), "%s: engine stage %s, want %s", n.name, rejectStageName(d.engine.lastRejectStage()), n.stage);
        TEST_ASSERT_TRUE_MESSAGE(stageIn(d.engine.lastRejectStage(), n.stage, n.altStages, n.altStagesCount), msg);
        Frame in;
        RejectStage why = RejectStage::NONE;
        const bool decoded = decodeFrame(n.inputFrame.data, n.inputFrame.size, in, why);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(decoded ? in.request_id : 0, err.request_id, n.name);
        TEST_ASSERT_FALSE_MESSAGE(d.engine.sessionLive(), n.name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, d.store.slotsUsed(), n.name);
    }
    TEST_ASSERT_EQUAL_UINT32(10, checked);
}

// reserved_body: a v0 enrollment body (Frame field 14-17 or 22, reserved in v1) is skipped by nanopb, so the frame
// decodes with no body; after the version check the engine answers exactly the fixture ERROR_UNSUPPORTED_MESSAGE
// frame (request_id echoed) at stage body, and nothing about the enrolled phone changes.
static void test_engine_reservedBody_negatives_unsupported_byteExact(void)
{
    size_t checked = 0;
    for (const auto &n : V1_NEGATIVES) {
        if (strcmp(n.category, "reserved_body") != 0)
            continue;
        checked++;
        TEST_ASSERT_EQUAL_STRING_MESSAGE("ERROR_UNSUPPORTED_MESSAGE", n.response, n.name);
        TEST_ASSERT_TRUE_MESSAGE(n.hasReservedFieldNumber, n.name);
        TEST_ASSERT_TRUE_MESSAGE(n.transportsCount == 1 && strcmp(n.transports[0], "ble") == 0, n.name);
        TEST_ASSERT_TRUE_MESSAGE(hasTopLevelField(n.inputFrame, n.reservedFieldNumber), n.name);
        Frame f;
        RejectStage why = RejectStage::COUNT;
        TEST_ASSERT_TRUE_MESSAGE(decodeFrame(n.inputFrame.data, n.inputFrame.size, f, why), n.name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, f.which_body, n.name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(PROTOCOL_VERSION, f.protocol_version, n.name);

        Device d;
        d.feed(n.inputFrame);
        expectSent(d, n.responseFrame, n.name);
        TEST_ASSERT_EQUAL_STRING_MESSAGE(n.stage, rejectStageName(d.engine.lastRejectStage()), n.name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, d.store.slotsUsed(), n.name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, d.engine.cooldownForTest().failures(), n.name);
    }
    TEST_ASSERT_EQUAL_UINT32(5, checked);
}

// reserved_secure_body: inside the handshake_v1_0 session a SecureMessage carrying only a reserved field (19-21, 36)
// decodes with no body, passes 8.4 (no direction rule for it) and gets exactly the fixture encrypted
// ERROR_UNSUPPORTED_MESSAGE at d2c counter 2, stage body; the session stays up.
static void test_engine_reservedSecureBody_negatives_unsupported_byteExact(void)
{
    TEST_ASSERT_EQUAL_UINT32(V1_HANDSHAKES[0].sessionId, V1_NEGATIVE_SESSION.sessionId);
    expectBytes(V1_HANDSHAKES[0].kC2d.data, V1_HANDSHAKES[0].kC2d.size, V1_NEGATIVE_SESSION.kC2d, "negative session k_c2d");
    expectBytes(V1_HANDSHAKES[0].kD2c.data, V1_HANDSHAKES[0].kD2c.size, V1_NEGATIVE_SESSION.kD2c, "negative session k_d2c");
    size_t checked = 0;
    for (const auto &n : V1_NEGATIVES) {
        if (strcmp(n.category, "reserved_secure_body") != 0)
            continue;
        checked++;
        TEST_ASSERT_EQUAL_STRING_MESSAGE("ERROR_UNSUPPORTED_MESSAGE", n.response, n.name);
        TEST_ASSERT_TRUE_MESSAGE(n.hasReceiver && strcmp(n.receiverDirection, "c2d") == 0, n.name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(V1_NEGATIVE_SESSION.sessionId, n.receiverSessionId, n.name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(PROTOCOL_VERSION, n.receiverNegotiatedVersion, n.name);
        TEST_ASSERT_TRUE_MESSAGE(n.hasReservedFieldNumber, n.name);
        TEST_ASSERT_TRUE_MESSAGE(hasTopLevelField(n.inputSecureMessage, n.reservedFieldNumber), n.name);
        SecureMessage in;
        RejectStage why = RejectStage::COUNT;
        TEST_ASSERT_TRUE_MESSAGE(decodeSecureMessage(n.inputSecureMessage.data, n.inputSecureMessage.size, in, why), n.name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, in.which_body, n.name);
        TEST_ASSERT_TRUE_MESSAGE(n.hasResponseCounter && n.responseCounter == 2, n.name);
        SecureMessage resp;
        n.responseDecrypted(resp);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_SecureMessage_error_tag, resp.which_body, n.name);
        TEST_ASSERT_EQUAL_MESSAGE(kynoplan_gnss_v1_ErrorCode_ERROR_UNSUPPORTED_MESSAGE, resp.body.error.code, n.name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(in.request_id, resp.request_id, n.name);

        Device d;
        runHandshake(d, 0);
        d.transport.sent = 0;
        d.feed(n.inputFrame);
        expectSent(d, n.responseFrame, n.name);
        TEST_ASSERT_EQUAL_STRING_MESSAGE(n.stage, rejectStageName(d.engine.lastRejectStage()), n.name);
        TEST_ASSERT_TRUE_MESSAGE(d.engine.sessionLive(), n.name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, d.engine.channelForTest().consecutiveFailures(), n.name);
    }
    TEST_ASSERT_EQUAL_UINT32(4, checked);
}

// point_validation, every applies_to use: EnrollBegin.client_public_key and ClientHello.client_ephemeral_key get
// ERROR_MALFORMED (request_id echoed) at the fixture stage with nothing stored or started. RotateClientKey inside the
// session is refused at that stage with the slot unchanged: a 65-byte point by rotate() with an encrypted
// ERROR_MALFORMED, the 33-byte one already by the SecureMessage field lengths, which 8.4 drops silently and counts.
// DeviceChallenge.device_ephemeral_key is the client's check, so there the point only has to fail p256PublicKeyValid().
static void test_engine_pointValidation_negatives_malformed_at_fixture_stage(void)
{
    const KpV1MirrorSession &s = V1_NEGATIVE_SESSION;
    size_t checked = 0;
    for (const auto &n : V1_NEGATIVES) {
        if (strcmp(n.category, "point_validation") != 0)
            continue;
        checked++;
        TEST_ASSERT_TRUE_MESSAGE(n.point.size > 0 && n.point.size <= PUBLIC_KEY_BYTES, n.name);
        TEST_ASSERT_FALSE_MESSAGE(crypto::p256PublicKeyValid(n.point.data, n.point.size), n.name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(4, n.appliesToCount, n.name);
        for (size_t a = 0; a < n.appliesToCount; a++) {
            const char *use = n.appliesTo[a];
            char what[112];
            snprintf(what, sizeof(what), "%s in %s", n.name, use);
            if (strcmp(use, "DeviceChallenge.device_ephemeral_key") == 0)
                continue; // client side: p256PublicKeyValid() above
            Device d;
            if (strcmp(use, "RotateClientKey.new_client_public_key") == 0) {
                runHandshake(d, 0);
                d.transport.sent = 0;
                SecureMessage m = kynoplan_gnss_v1_SecureMessage_init_zero;
                m.request_id = 31;
                m.which_body = kynoplan_gnss_v1_SecureMessage_rotate_client_key_tag;
                auto &r = m.body.rotate_client_key;
                r.new_client_public_key.size = (pb_size_t)n.point.size;
                memcpy(r.new_client_public_key.bytes, n.point.data, n.point.size);
                setLen(r.new_key_signature, SIGNATURE_BYTES);
                SecureChannel client;
                TEST_ASSERT_TRUE(beginSession(client, s, SecureChannel::Role::CLIENT, s.sessionId, s.negotiatedVersion));
                uint8_t frame[SECURE_FRAME_BYTES];
                TEST_ASSERT_TRUE_MESSAGE(client.seal(m, frame), what);
                d.engine.onFrame(frame, sizeof(frame), 1);
                char msg[160];
                snprintf(msg, sizeof(msg), "%s: stage %s, want %s", what, rejectStageName(d.engine.lastRejectStage()), n.stage);
                TEST_ASSERT_TRUE_MESSAGE(stageIn(d.engine.lastRejectStage(), n.stage, n.altStages, n.altStagesCount), msg);
                if (n.point.size == PUBLIC_KEY_BYTES) {
                    SecureMessage e = openSent(d, s.kC2d.data, s.kD2c.data, s.sessionId, 2);
                    TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_SecureMessage_error_tag, e.which_body, what);
                    TEST_ASSERT_EQUAL_MESSAGE(kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED, e.body.error.code, what);
                    TEST_ASSERT_EQUAL_UINT32_MESSAGE(31, e.request_id, what);
                } else {
                    TEST_ASSERT_EQUAL_INT_MESSAGE(0, d.transport.sent, what);
                    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, d.engine.channelForTest().consecutiveFailures(), what);
                }
                TEST_ASSERT_TRUE_MESSAGE(d.engine.sessionLive(), what);
                TEST_ASSERT_NOT_NULL_MESSAGE(d.store.find(V1_HANDSHAKES[0].keyId.data), what);
                TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, d.store.slotsUsed(), what);
                continue;
            }
            Frame f = kynoplan_gnss_v1_Frame_init_zero;
            f.protocol_version = PROTOCOL_VERSION;
            f.request_id = 30;
            if (strcmp(use, "EnrollBegin.client_public_key") == 0) {
                f.which_body = kynoplan_gnss_v1_Frame_enroll_begin_tag;
                auto &b = f.body.enroll_begin;
                b.client_public_key.size = (pb_size_t)n.point.size;
                memcpy(b.client_public_key.bytes, n.point.data, n.point.size);
                setLen(b.client_nonce, NONCE_BYTES);
                b.mode = kynoplan_gnss_v1_EnrollmentMode_ENROLLMENT_MODE_INITIAL;
            } else {
                TEST_ASSERT_EQUAL_STRING_MESSAGE("ClientHello.client_ephemeral_key", use, what);
                f.which_body = kynoplan_gnss_v1_Frame_client_hello_tag;
                auto &h = f.body.client_hello;
                h.key_id.size = KEY_ID_BYTES;
                memcpy(h.key_id.bytes, V1_HANDSHAKES[0].keyId.data, KEY_ID_BYTES);
                h.client_ephemeral_key.size = (pb_size_t)n.point.size;
                memcpy(h.client_ephemeral_key.bytes, n.point.data, n.point.size);
                setLen(h.client_nonce, NONCE_BYTES);
                h.client_version_max = PROTOCOL_VERSION;
            }
            feedFrame(d, f);
            Frame err = takePlain(d, what);
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_Frame_error_tag, err.which_body, what);
            TEST_ASSERT_EQUAL_MESSAGE(kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED, err.body.error.code, what);
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(30, err.request_id, what);
            char msg[160];
            snprintf(msg, sizeof(msg), "%s: stage %s, want %s", what, rejectStageName(d.engine.lastRejectStage()), n.stage);
            TEST_ASSERT_TRUE_MESSAGE(stageIn(d.engine.lastRejectStage(), n.stage, n.altStages, n.altStagesCount), msg);
            TEST_ASSERT_EQUAL_INT_MESSAGE(0, d.entropy.draws, what); // no session_id, nonce or key for a refused hello
            TEST_ASSERT_FALSE_MESSAGE(d.engine.sessionLive(), what);
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, d.store.slotsUsed(), what);
        }
    }
    TEST_ASSERT_EQUAL_UINT32(6, checked);
}

// signature rows and downgrade_tampered_capabilities: client-side checks (the client aborts the handshake), replayed
// with the firmware's own verifier, which the device uses for ClientAuth and RotateClientKey: no fixture signature
// verifies over its message, and the signature_format ones already fail the scalar range check.
static void test_clientSide_signature_negatives_fail_ecdsaVerify(void)
{
    size_t checked = 0;
    for (const auto &n : V1_NEGATIVES) {
        const bool signature = strcmp(n.category, "signature") == 0;
        if (!signature && strcmp(n.name, "downgrade_tampered_capabilities") != 0)
            continue;
        checked++;
        const KpV1Bytes message = signature ? n.message : n.clientVerifiedMessage;
        const KpV1Bytes sig = signature ? n.signature : n.deviceSignature;
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(PUBLIC_KEY_BYTES, n.publicKey.size, n.name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(SIGNATURE_BYTES, sig.size, n.name);
        TEST_ASSERT_TRUE_MESSAGE(message.size > 0, n.name);
        TEST_ASSERT_FALSE_MESSAGE(crypto::ecdsaVerify(n.publicKey.data, message.data, message.size, sig.data), n.name);
        const bool format = strcmp(n.stage, "signature_format") == 0;
        TEST_ASSERT_TRUE_MESSAGE(format || strcmp(n.stage, "verify_signature") == 0, n.name);
        TEST_ASSERT_EQUAL_MESSAGE(!format, crypto::p256SignatureScalarsValid(sig.data), n.name);
        if (!signature) // the device signed its own C; the client rebuilt C from the tampered Capabilities
            TEST_ASSERT_FALSE_MESSAGE(
                n.deviceC.size == n.clientC.size && memcmp(n.deviceC.data, n.clientC.data, n.deviceC.size) == 0, n.name);
    }
    TEST_ASSERT_EQUAL_UINT32(6, checked);
}

// ---- S5: the stream through the engine (ProtocolEngine.cpp, Stream.cpp) replayed against trace_synthetic.json

namespace
{
constexpr uint32_t TRACE_MONO_OFFSET = 500000; // trace t_ms 0 = device_ms 500000 (sample seq 1: t 1000, device_ms 501000)
constexpr int64_t TRACE_FIX_UTC_AT_0 = INT64_C(1780308000000); // seq 1: fix_utc_ms 1780308001000 at t 1000
constexpr uint32_t TRACE_EPOCH_COUNTER_AT_0 = 100; // assembler epochs since boot, so epoch_counter must subtract a base
constexpr uint32_t TRACE_BUSY_POLL_MS = 10;        // the main loop polls while the queue is occupied

void setTraceTime(uint32_t tMs)
{
    Time::setTestMillis(TRACE_MONO_OFFSET + tMs);
}

// Clock::nowMs() and monotonicMs() as the glue reads them, both from the test clock.
struct TraceClock : Clock {
    uint32_t nowMs() override { return Time::getMillis(); }
    uint32_t monotonicMs() override { return (uint32_t)Time::getMillisMonotonic(); }
    uint32_t uptimeS() override { return 1; }
    uint32_t unixTimeS() override { return 0; }
};

// ScriptedEntropy plus one scripted stream_id: the next 4-byte draw after StartStream is queued.
struct TraceEntropy : ScriptedEntropy {
    uint32_t streamId = 0;
    int streamDraws = 0;
    bool random(uint8_t *out, size_t n) override
    {
        if (n == 4 && streamId != 0) {
            out[0] = streamId >> 24;
            out[1] = streamId >> 16;
            out[2] = streamId >> 8;
            out[3] = streamId;
            streamId = 0;
            streamDraws++;
            return true;
        }
        return ScriptedEntropy::random(out, n);
    }
};

// The phone queue: occupied in the timeline's windows [from, to) (to = UINT32_MAX: until the end).
struct BusyWindow {
    uint32_t from;
    uint32_t to;
};

struct TraceTransport : PhoneTransport {
    std::deque<std::vector<uint8_t>> sent;
    std::vector<BusyWindow> busy;
    uint32_t tMs = 0;
    bool gated = false; // trace_stream_rules: occupied except while `open` (a sample's hand-off instant)
    bool open = false;
    bool linkUp() override { return true; }
    bool queueEmpty() override
    {
        if (gated)
            return open;
        for (const BusyWindow &w : busy)
            if (tMs >= w.from && tMs < w.to)
                return false;
        return true;
    }
    bool sendFrame(const uint8_t *frame, size_t len) override
    {
        sent.emplace_back(frame, frame + len);
        return true;
    }
    uint32_t nodeNum() override { return 1; }
    bool hardwareId(uint8_t out[8]) override
    {
        memset(out, 0x1e, 8);
        return true;
    }
};

struct TraceDevice {
    MemStorage storage;
    EnrollmentStore store{storage};
    TraceClock clock;
    TraceEntropy entropy;
    TraceTransport transport;
    AvailableStatus status;
    NoSignals signals;
    ProtocolEngine engine{store, clock, entropy, transport, status, signals};
    uint32_t connGen = 1;

    TraceDevice()
    {
        const KpV1MirrorTestKey &id = testKey("device_identity");
        TEST_ASSERT_EQUAL(LoadStatus::MISSING, store.load(1));
        TEST_ASSERT_EQUAL(EnrollResult::OK, store.setIdentity(id.privateScalar.data, id.publicKey.data));
        EnrollmentSlot slot = {};
        memcpy(slot.clientPublicKey, pubOf("client_static"), PUBLIC_KEY_BYTES);
        shortKeyId(slot.clientPublicKey, slot.keyId);
        TEST_ASSERT_EQUAL(EnrollResult::OK, store.addSlot(slot, false));
        TEST_ASSERT_TRUE(engine.begin());
    }
    void feed(KpV1Bytes b) { engine.onFrame(b.data, b.size, connGen); }
    std::vector<uint8_t> take(const char *what)
    {
        TEST_ASSERT_FALSE_MESSAGE(transport.sent.empty(), what);
        std::vector<uint8_t> b = transport.sent.front();
        transport.sent.pop_front();
        return b;
    }
};

GnssEpoch epochOf(const kynoplan_gnss_v1_StreamSample &s, uint32_t epochCounter, uint32_t deviceMs, int64_t fixUtcMs, bool valid);

// The receiver epoch completed at trace time tMs: the produced sample's fields where the fixture has one (its kind
// decides valid), otherwise a fix like seq 4's (pre-stream and disconnect epochs), or no fix after the scenario's last
// sample (only the frozen status may then report FIX).
GnssEpoch traceEpoch(uint32_t scenario, uint32_t tMs, bool afterLastSample)
{
    const uint32_t deviceMs = TRACE_MONO_OFFSET + tMs;
    kynoplan_gnss_v1_StreamSample s = kynoplan_gnss_v1_StreamSample_init_zero;
    bool found = false;
    for (const auto &p : V1_TRACE_SAMPLES) {
        if (p.scenario != scenario)
            continue;
        kynoplan_gnss_v1_StreamSample c;
        p.sample(c);
        if (c.device_ms == deviceMs) {
            s = c;
            found = true;
        }
    }
    if (!found) {
        for (const auto &p : V1_TRACE_SAMPLES)
            if (p.scenario == scenario && p.seq == 4)
                p.sample(s);
        s.fix_utc_ms = TRACE_FIX_UTC_AT_0 + tMs;
        if (afterLastSample)
            s.kind = kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NO_FIX;
    }
    TEST_ASSERT_TRUE(s.has_fix_utc_ms);
    TEST_ASSERT_EQUAL_INT64(TRACE_FIX_UTC_AT_0 + tMs, s.fix_utc_ms);
    return epochOf(s, TRACE_EPOCH_COUNTER_AT_0 + tMs / 1000, deviceMs, s.fix_utc_ms,
                   s.kind == kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NEW_FIX);
}

// A receiver epoch carrying the fix fields of sample s (its fix kind decided by valid), completed at deviceMs.
GnssEpoch epochOf(const kynoplan_gnss_v1_StreamSample &s, uint32_t epochCounter, uint32_t deviceMs, int64_t fixUtcMs, bool valid)
{
    GnssEpoch e = {};
    e.epochCounter = epochCounter;
    e.fixUtcMs = fixUtcMs;
    e.utcTodMs = (uint32_t)(fixUtcMs % MS_PER_DAY);
    e.hasDate = true;
    e.deviceMsFirstByte = deviceMs - 120;
    e.deviceMsComplete = deviceMs;
    e.valid = valid;
    e.hasGga = e.hasGgaQuality = s.has_gga_quality;
    e.ggaQuality = (uint8_t)s.gga_quality;
    e.hasRmc = true;
    e.rmcStatus = e.valid ? 'A' : 'V';
    e.hasPosition = e.valid;
    e.latE7 = s.lat_e7;
    e.lonE7 = s.lon_e7;
    e.hasAltitude = s.has_alt_msl_cm;
    e.altMslCm = s.alt_msl_cm;
    e.hasGeoidSep = s.has_geoid_sep_cm;
    e.geoidSepCm = s.geoid_sep_cm;
    e.hasSpeed = s.has_speed_mm_s;
    e.speedMmS = s.speed_mm_s;
    e.hasCourse = s.has_course_cdeg;
    e.courseCdeg = (uint16_t)s.course_cdeg;
    e.hasHdop = s.has_hdop_x100;
    e.hdopX100 = (uint16_t)s.hdop_x100;
    e.hasSats = s.has_sats_used;
    e.satsUsed = (uint8_t)s.sats_used;
    e.closeReason = GnssEpochClose::COMPLETE;
    return e;
}

// Q15: the queue-busy windows of the timeline notes ("... enters the phone queue; the phone reads it only at t=8100",
// "another mesh packet occupies the phone queue" - never read again).
std::vector<BusyWindow> busyWindows(uint32_t scenario)
{
    std::vector<BusyWindow> w;
    for (const auto &n : V1_TRACE_TIMELINE) {
        if (n.scenario != scenario || !strstr(n.note, "phone queue") || strstr(n.note, "produced"))
            continue;
        const char *until = strstr(n.note, "reads it only at t=");
        w.push_back(BusyWindow{n.tMs, until ? (uint32_t)atoi(until + strlen("reads it only at t=")) : UINT32_MAX});
    }
    return w;
}

std::vector<uint32_t> disconnectTimes(uint32_t scenario)
{
    std::vector<uint32_t> t;
    for (const auto &n : V1_TRACE_TIMELINE)
        if (n.scenario == scenario && strstr(n.note, "BLE disconnect"))
            t.push_back(n.tMs);
    return t;
}

const KpV1TraceSession &traceSession(uint32_t scenario, const char *name)
{
    for (const auto &s : V1_TRACE_SESSIONS)
        if (s.scenario == scenario && strcmp(s.name, name) == 0)
            return s;
    TEST_FAIL_MESSAGE(name);
    return V1_TRACE_SESSIONS[0];
}

uint32_t handshakeIndex(const char *name)
{
    for (uint32_t i = 0; i < countOf(V1_HANDSHAKES); i++)
        if (strcmp(V1_HANDSHAKES[i].name, name) == 0)
            return i;
    TEST_FAIL_MESSAGE(name);
    return 0;
}

// Same canonical encoding (3.6a) inside SecureMessage.sample: every field equal, optional presence included.
bool sameSample(const kynoplan_gnss_v1_StreamSample &a, const kynoplan_gnss_v1_StreamSample &b)
{
    SecureMessage ma = kynoplan_gnss_v1_SecureMessage_init_zero, mb = kynoplan_gnss_v1_SecureMessage_init_zero;
    ma.which_body = mb.which_body = kynoplan_gnss_v1_SecureMessage_sample_tag;
    ma.body.sample = a;
    mb.body.sample = b;
    uint8_t ba[MAX_SECURE_MESSAGE_BYTES], bb[MAX_SECURE_MESSAGE_BYTES];
    size_t la = 0, lb = 0;
    TEST_ASSERT_TRUE(encodeSecureMessage(ma, ba, sizeof(ba), la));
    TEST_ASSERT_TRUE(encodeSecureMessage(mb, bb, sizeof(bb), lb));
    return la == lb && memcmp(ba, bb, la) == 0;
}

struct TraceReplay {
    uint32_t scenario;
    TraceDevice d;
    std::vector<uint32_t> disconnects;
    uint32_t lastSampleMs = 0;
    uint32_t nowT = 0;
    bool started = false;
    char what[96];
    size_t notesRead = 0, sessionsReplayed = 0, eventsReplayed = 0, samplesReplayed = 0;

    explicit TraceReplay(uint32_t sc) : scenario(sc)
    {
        for (const auto &n : V1_TRACE_TIMELINE)
            notesRead += n.scenario == sc; // the script: busy windows and disconnects are taken from these notes
        d.transport.busy = busyWindows(sc);
        disconnects = disconnectTimes(sc);
        for (const auto &p : V1_TRACE_SAMPLES)
            if (p.scenario == sc) {
                kynoplan_gnss_v1_StreamSample s;
                p.sample(s);
                lastSampleMs = s.device_ms - TRACE_MONO_OFFSET;
            }
    }

    void at(uint32_t t)
    {
        setTraceTime(t);
        d.transport.tMs = t;
    }

    // Every millisecond up to and including t: the epoch of each whole second, the disconnects, and a main-loop poll
    // every 10 ms while the phone queue is occupied, which must send nothing (9.6: a sample never displaces it).
    void advanceTo(uint32_t t)
    {
        for (uint32_t ms = started ? nowT + 1 : 0; ms <= t; ms++) {
            at(ms);
            if (ms % 1000 == 0)
                d.engine.onEpoch(traceEpoch(scenario, ms, ms > lastSampleMs));
            for (uint32_t dt : disconnects)
                if (dt == ms) {
                    d.engine.onLinkEvent(ProtocolEngine::LinkEvent::NEW_CONNECTION);
                    d.connGen++;
                }
            if (ms % TRACE_BUSY_POLL_MS == 0 && !d.transport.queueEmpty()) {
                size_t before = d.transport.sent.size();
                d.engine.poll();
                snprintf(what, sizeof(what), "%s: sent while the phone queue is busy, t=%u", V1_TRACE_SCENARIOS[scenario].name,
                         (unsigned)ms);
                TEST_ASSERT_EQUAL_UINT32_MESSAGE(before, d.transport.sent.size(), what);
            }
        }
        nowT = t;
        started = true;
    }

    // The fixture handshake of session `name` at the current time: DeviceChallenge byte-exact, SessionEstablished
    // queued (the trace's key-confirmation event compares it).
    void handshakeFor(const char *name)
    {
        const KpV1TraceSession &ts = traceSession(scenario, name);
        uint32_t index = handshakeIndex(ts.handshake);
        const KpV1MirrorHandshake &v = V1_HANDSHAKES[index];
        TEST_ASSERT_EQUAL_UINT32(ts.sessionId, v.sessionId);
        TEST_ASSERT_EQUAL_UINT32(PROTOCOL_VERSION, ts.negotiatedVersion);
        sessionsReplayed++;
        expectBytes(v.kC2d.data, v.kC2d.size, ts.kC2d, "trace session k_c2d = handshake k_c2d");
        expectBytes(v.kD2c.data, v.kD2c.size, ts.kD2c, "trace session k_d2c = handshake k_d2c");
        d.entropy.sessionId = v.sessionId;
        d.entropy.deviceNonce = v.deviceNonce.data;
        d.entropy.ephemeral = &testKey(v.deviceEphemeralKey);
        d.engine.setDeviceVersionMaxForTest(v.deviceVersionMax);
        d.feed(handshakeFrame(index, "client_hello").frame);
        std::vector<uint8_t> dc = d.take(v.name);
        expectBytes(dc.data(), dc.size(), handshakeFrame(index, "device_challenge").frame, v.name);
        d.feed(handshakeFrame(index, "client_auth").frame);
        TEST_ASSERT_TRUE_MESSAGE(d.engine.sessionLive(), v.name);
    }

    void run()
    {
        std::vector<const KpV1TraceEvent *> evs;
        for (const auto &e : V1_TRACE_EVENTS)
            if (e.scenario == scenario)
                evs.push_back(&e);
        TEST_ASSERT_TRUE(evs.size() > 0);
        size_t d2c = 0;
        for (size_t i = 0; i < evs.size(); i++) {
            const KpV1TraceEvent &ev = *evs[i];
            SecureMessage m;
            ev.decrypted(m);
            snprintf(what, sizeof(what), "%s event %u (t=%u, counter %u)", V1_TRACE_SCENARIOS[scenario].name, (unsigned)i,
                     (unsigned)ev.tMs, (unsigned)ev.counter);
            if (ev.dir == 1) {
                // The device handles a request at the time of the first frame it causes (StopStream at 10300 hands
                // off seq 10 with age_ms 305); a KeepAlive while streaming causes none and is handled on arrival.
                const bool keepAlive = m.which_body == kynoplan_gnss_v1_SecureMessage_keep_alive_tag;
                TEST_ASSERT_TRUE_MESSAGE(keepAlive || (i + 1 < evs.size() && evs[i + 1]->dir == 2), what);
                advanceTo(keepAlive ? ev.tMs : evs[i + 1]->tMs);
                if (m.which_body == kynoplan_gnss_v1_SecureMessage_start_stream_tag) {
                    SecureMessage reply;
                    evs[i + 1]->decrypted(reply);
                    TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_SecureMessage_stream_status_tag, reply.which_body, what);
                    d.entropy.streamId = reply.body.stream_status.stream_id; // scripted stream_id
                }
                int draws = d.entropy.streamDraws;
                d.feed(ev.frame);
                if (m.which_body == kynoplan_gnss_v1_SecureMessage_start_stream_tag)
                    TEST_ASSERT_EQUAL_INT_MESSAGE(draws + 1, d.entropy.streamDraws, what);
                if (keepAlive) {
                    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, d.transport.sent.size(), what); // 3.6b: no Ack while streaming
                    TEST_ASSERT_TRUE_MESSAGE(d.engine.sessionLive(), what);
                }
                continue;
            }
            advanceTo(ev.tMs);
            if (d.transport.sent.empty()) {
                if (m.which_body == kynoplan_gnss_v1_SecureMessage_session_established_tag)
                    handshakeFor(ev.session);
                else
                    d.engine.poll(); // the sample hand-off
            }
            std::vector<uint8_t> got = d.take(what);
            expectBytes(got.data(), got.size(), ev.frame, what); // received = false frames too: the loss is in transport
            d2c++;
        }
        snprintf(what, sizeof(what), "%s: frames beyond the trace", V1_TRACE_SCENARIOS[scenario].name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, d.transport.sent.size(), what);
        TEST_ASSERT_TRUE(d2c > 0);
        eventsReplayed = evs.size();
        checkSamples(evs);
    }

    // Each samples row against the replayed events: a handed-off sample is exactly the sample of the d2c event at its
    // session and counter (whose frame the engine produced byte for byte), received as the row says; a superseded one
    // is in no event.
    void checkSamples(const std::vector<const KpV1TraceEvent *> &evs)
    {
        for (const auto &p : V1_TRACE_SAMPLES) {
            if (p.scenario != scenario)
                continue;
            snprintf(what, sizeof(what), "%s sample stream %u seq %u", V1_TRACE_SCENARIOS[scenario].name, (unsigned)p.streamId,
                     (unsigned)p.seq);
            kynoplan_gnss_v1_StreamSample want;
            p.sample(want);
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(p.streamId, want.stream_id, what);
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(p.seq, want.seq, what);
            const KpV1TraceEvent *match = nullptr;
            for (const KpV1TraceEvent *e : evs) {
                SecureMessage m;
                e->decrypted(m);
                if (e->dir == 2 && m.which_body == kynoplan_gnss_v1_SecureMessage_sample_tag &&
                    m.body.sample.stream_id == p.streamId && m.body.sample.seq == p.seq) {
                    TEST_ASSERT_NULL_MESSAGE(match, what);
                    match = e;
                    TEST_ASSERT_TRUE_MESSAGE(sameSample(want, m.body.sample), what);
                }
            }
            TEST_ASSERT_EQUAL_MESSAGE(p.handedOff, match != nullptr, what);
            TEST_ASSERT_EQUAL_MESSAGE(p.handedOff, p.hasD2cCounter, what);
            if (match) {
                TEST_ASSERT_EQUAL_STRING_MESSAGE(p.session, match->session, what);
                TEST_ASSERT_EQUAL_UINT32_MESSAGE(p.d2cCounter, match->counter, what);
                TEST_ASSERT_EQUAL_MESSAGE(p.received, match->received, what);
            } else {
                TEST_ASSERT_FALSE_MESSAGE(p.received, what);
                TEST_ASSERT_NOT_NULL_MESSAGE(p.reason, what);
            }
            samplesReplayed++;
        }
    }
};
} // namespace

// trace_synthetic.json, all four scenarios replayed through the engine: the fixture handshakes (scripted entropy) give
// session A (handshake_v1_0) and B (handshake_v1_0_version_range, after the 4500 ms disconnect), the scripted
// stream_ids are the next 4-byte draw after StartStream, an epoch completes every whole second from t = 0 (device_ms =
// 500000 + t; the pre-stream and disconnect epochs make every STARTING status say FIX), and the phone queue is occupied
// in the timeline windows (6990-8100 ms and from 9990 ms on), where polls every 10 ms send nothing. Every
// device->client frame of the trace - SessionEstablished, STARTING, each sample with its age_ms and dropped_total,
// STOPPED and the retried STOPPED, and the received = false ones - is the engine's frame byte for byte and in order,
// and nothing else is sent; every samples row matches its event. All rows of the five tables are replayed.
static void test_engine_trace_scenarios_byteExact(void)
{
    size_t notes = 0, sessions = 0, events = 0, samples = 0;
    for (uint32_t sc = 0; sc < countOf(V1_TRACE_SCENARIOS); sc++) {
        Time::resetMonotonicForTests(); // each scenario restarts the clock at t = 0
        std::unique_ptr<TraceReplay> r(new TraceReplay(sc));
        r->run();
        TEST_ASSERT_FALSE_MESSAGE(r->d.engine.wantsReceiverAwake(), V1_TRACE_SCENARIOS[sc].name); // every trace ends STOPPED
        notes += r->notesRead;
        sessions += r->sessionsReplayed;
        events += r->eventsReplayed;
        samples += r->samplesReplayed;
    }
    Time::useRealClock();
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_TRACE_TIMELINE), notes);
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_TRACE_SESSIONS), sessions);
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_TRACE_EVENTS), events);
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_TRACE_SAMPLES), samples);
}

// ---- trace_stream_rules.json and stream_rules.json (Stream.cpp, ProtocolEngine.cpp)

namespace
{
constexpr uint32_t STREAM_TRACE_EPOCH_COUNTER_AT_0 = 100; // assembler counter of the epoch before stream epoch_counter 1

const char *sampleKindName(kynoplan_gnss_v1_SampleKind k)
{
    switch (k) {
    case kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NEW_FIX:
        return "SAMPLE_KIND_NEW_FIX";
    case kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NO_FIX:
        return "SAMPLE_KIND_NO_FIX";
    case kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_RECEIVER_SILENT:
        return "SAMPLE_KIND_RECEIVER_SILENT";
    default:
        return "SAMPLE_KIND_UNSPECIFIED";
    }
}

Availability availabilityNamed(const char *name)
{
    if (strcmp(name, "AVAILABILITY_AVAILABLE") == 0)
        return kynoplan_gnss_v1_Availability_AVAILABILITY_AVAILABLE;
    if (strcmp(name, "AVAILABILITY_NO_GNSS") == 0)
        return kynoplan_gnss_v1_Availability_AVAILABILITY_NO_GNSS;
    TEST_FAIL_MESSAGE(name);
    return kynoplan_gnss_v1_Availability_AVAILABILITY_UNSPECIFIED;
}

const char *errorName(kynoplan_gnss_v1_ErrorCode code)
{
    switch (code) {
    case kynoplan_gnss_v1_ErrorCode_ERROR_UNAVAILABLE:
        return "ERROR_UNAVAILABLE";
    case kynoplan_gnss_v1_ErrorCode_ERROR_RATE_UNSUPPORTED:
        return "ERROR_RATE_UNSUPPORTED";
    default:
        return "other";
    }
}

// The fixtures' client_view model (SPEC 9.3): NEW_FIX sets fix state, last fix time and position; NO_FIX only the fix
// state; RECEIVER_SILENT carries no GNSS data and changes nothing, whatever fix fields it carries.
struct ClientModel {
    const char *fixState = nullptr;
    bool hasLastFix = false;
    uint64_t lastFix = 0;
    bool hasPosition = false;
    int32_t lat = 0;
    int32_t lon = 0;

    bool apply(const kynoplan_gnss_v1_StreamSample &s) // true = the sample carries GNSS data
    {
        if (s.kind == kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NEW_FIX) {
            fixState = "fix";
            if (s.has_fix_utc_ms) {
                hasLastFix = true;
                lastFix = (uint64_t)s.fix_utc_ms;
            }
            if (s.has_lat_e7 && s.has_lon_e7) {
                hasPosition = true;
                lat = s.lat_e7;
                lon = s.lon_e7;
            }
            return true;
        }
        if (s.kind == kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NO_FIX) {
            fixState = "no_fix";
            return true;
        }
        return false;
    }
};

template <typename V>
void expectClientView(const ClientModel &c, const kynoplan_gnss_v1_StreamSample &s, bool gnss, const V &want)
{
    char what[96];
    snprintf(what, sizeof(what), "client_view vector %u seq %u", (unsigned)want.vector, (unsigned)want.seq);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(want.seq, s.seq, what);
    TEST_ASSERT_EQUAL_STRING_MESSAGE(want.kind, sampleKindName(s.kind), what);
    TEST_ASSERT_EQUAL_MESSAGE(want.gnssData, gnss, what);
    if (want.fixState)
        TEST_ASSERT_EQUAL_STRING_MESSAGE(want.fixState, c.fixState ? c.fixState : "(null)", what);
    else
        TEST_ASSERT_NULL_MESSAGE(c.fixState, what);
    TEST_ASSERT_EQUAL_MESSAGE(want.hasLastFixUtcMs, c.hasLastFix, what);
    if (want.hasLastFixUtcMs)
        TEST_ASSERT_EQUAL_UINT64_MESSAGE(want.lastFixUtcMs, c.lastFix, what);
    TEST_ASSERT_EQUAL_MESSAGE(want.hasLatE7, c.hasPosition, what);
    TEST_ASSERT_EQUAL_MESSAGE(want.hasLonE7, c.hasPosition, what);
    if (want.hasLatE7) {
        TEST_ASSERT_EQUAL_INT32_MESSAGE((int32_t)want.latE7, c.lat, what);
        TEST_ASSERT_EQUAL_INT32_MESSAGE((int32_t)want.lonE7, c.lon, what);
    }
}

// fill() encodes to exactly `bytes`, and `bytes` decode and re-encode to themselves (3.6a), through the firmware codec.
void expectSecureMessageByteExact(KpV1Bytes bytes, void (*fill)(SecureMessage &), const char *what)
{
    SecureMessage m;
    fill(m);
    uint8_t buf[MAX_SECURE_MESSAGE_BYTES];
    size_t len = 0;
    TEST_ASSERT_TRUE_MESSAGE(encodeSecureMessage(m, buf, sizeof(buf), len), what);
    TEST_ASSERT_TRUE_MESSAGE(sameBytes(buf, len, bytes), what);
    SecureMessage d;
    RejectStage why = RejectStage::COUNT;
    TEST_ASSERT_TRUE_MESSAGE(decodeSecureMessage(bytes.data, bytes.size, d, why), what);
    len = 0;
    TEST_ASSERT_TRUE_MESSAGE(encodeSecureMessage(d, buf, sizeof(buf), len), what);
    TEST_ASSERT_TRUE_MESSAGE(sameBytes(buf, len, bytes), what);
}

// SPEC 9.3 sender rule for a heartbeat: RECEIVER_SILENT carries no optional field.
bool senderConforms(const kynoplan_gnss_v1_StreamSample &s)
{
    if (s.kind != kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_RECEIVER_SILENT)
        return true;
    return !(s.has_fix_utc_ms || s.has_lat_e7 || s.has_lon_e7 || s.has_alt_msl_cm || s.has_geoid_sep_cm || s.has_speed_mm_s ||
             s.has_course_cdeg || s.has_hdop_x100 || s.has_sats_used || s.has_gga_quality);
}

// One trace_stream_rules.json scenario on the test clock (device_ms = 500000 + t). The receiver delivers exactly the
// stream_model epochs (plus one fix at t = 0 when the STARTING status reports a receiver state, i.e. a pre-stream
// epoch); the main loop polls when the engine's poll() return says so and right after every frame; the phone queue is
// occupied except at each sample event's instant, so production time (heartbeat instants, epoch completion) and
// hand-off time (age_ms) are both the fixture's.
struct StreamTraceReplay {
    uint32_t scenario;
    TraceDevice d;
    std::vector<const KpV1StreamTraceEvent *> evs;
    bool preStreamEpoch = false;
    kynoplan_gnss_v1_StreamSample firstFix = kynoplan_gnss_v1_StreamSample_init_zero;
    uint32_t nowT = 0;
    uint32_t nextPollT = 0;
    bool started = false;
    std::vector<kynoplan_gnss_v1_StreamSample> received; // the samples of the d2c events, in order
    std::vector<KpV1StreamPeriod> periods;               // accepted StartStream / SetStreamRate periods
    uint32_t startT = 0, stopT = 0;
    char what[112];
    size_t sessionsReplayed = 0, epochsFed = 0, samplesReplayed = 0, heartbeatsChecked = 0, periodsChecked = 0, viewsChecked = 0;

    explicit StreamTraceReplay(uint32_t sc) : scenario(sc)
    {
        d.transport.gated = true;
        for (const auto &e : V1_STREAM_TRACE_EVENTS)
            if (e.scenario == sc)
                evs.push_back(&e);
        bool seenStarting = false, seenFix = false;
        for (const KpV1StreamTraceEvent *e : evs) {
            SecureMessage m;
            e->decrypted(m);
            if (!seenStarting && m.which_body == kynoplan_gnss_v1_SecureMessage_stream_status_tag &&
                m.body.stream_status.state == kynoplan_gnss_v1_StreamState_STREAM_STATE_STARTING) {
                seenStarting = true;
                preStreamEpoch = m.body.stream_status.receiver_state != kynoplan_gnss_v1_ReceiverState_RECEIVER_STATE_UNKNOWN;
            }
        }
        for (const auto &p : V1_STREAM_TRACE_SAMPLES) {
            if (p.scenario != sc || seenFix)
                continue;
            p.sample(firstFix);
            seenFix = firstFix.kind == kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NEW_FIX;
        }
        TEST_ASSERT_TRUE_MESSAGE(seenStarting && seenFix, V1_STREAM_TRACE_SCENARIOS[sc].name);
    }

    // The fix fields of stream epoch ep: its produced sample's where it was selected, otherwise the first fix's.
    GnssEpoch epochFor(const KpV1StreamEpoch &ep)
    {
        const bool valid = strcmp(ep.kind, "NEW_FIX") == 0;
        kynoplan_gnss_v1_StreamSample s = firstFix;
        bool found = false;
        for (const auto &p : V1_STREAM_TRACE_SAMPLES) {
            if (p.scenario != scenario)
                continue;
            kynoplan_gnss_v1_StreamSample c;
            p.sample(c);
            if (c.kind != kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_RECEIVER_SILENT && c.epoch_counter == ep.epochCounter) {
                s = c;
                found = true;
            }
        }
        TEST_ASSERT_EQUAL_MESSAGE(ep.selected, found, "stream_model selected = a sample with that epoch_counter");
        TEST_ASSERT_TRUE_MESSAGE(valid || found, "an unselected NO_FIX epoch has no fields in the fixture");
        if (found) {
            TEST_ASSERT_EQUAL_STRING(ep.kind, sampleKindName(s.kind) + strlen("SAMPLE_KIND_"));
            TEST_ASSERT_EQUAL_INT64((int64_t)ep.fixUtcMs, s.fix_utc_ms);
            TEST_ASSERT_EQUAL_UINT32(TRACE_MONO_OFFSET + ep.tMs, s.device_ms);
        }
        return epochOf(s, STREAM_TRACE_EPOCH_COUNTER_AT_0 + ep.epochCounter, TRACE_MONO_OFFSET + ep.tMs, (int64_t)ep.fixUtcMs,
                       valid);
    }

    // A main-loop poll while the phone queue is occupied: it may produce (heartbeat) but never sends.
    void pollBusy(uint32_t ms)
    {
        const size_t before = d.transport.sent.size();
        const uint32_t next = d.engine.poll();
        snprintf(what, sizeof(what), "%s: sent while the phone queue is busy, t=%u", V1_STREAM_TRACE_SCENARIOS[scenario].name,
                 (unsigned)ms);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(before, d.transport.sent.size(), what);
        nextPollT = ms + (next ? next : 1);
    }

    void advanceTo(uint32_t t)
    {
        for (uint32_t ms = started ? nowT + 1 : 0; ms <= t; ms++) {
            setTraceTime(ms);
            d.transport.tMs = ms;
            if (ms == 0 && preStreamEpoch)
                d.engine.onEpoch(epochOf(firstFix, STREAM_TRACE_EPOCH_COUNTER_AT_0, TRACE_MONO_OFFSET, TRACE_FIX_UTC_AT_0, true));
            for (const auto &ep : V1_STREAM_TRACE_EPOCHS)
                if (ep.scenario == scenario && ep.tMs == ms) {
                    d.engine.onEpoch(epochFor(ep));
                    epochsFed++;
                }
            if (ms >= nextPollT)
                pollBusy(ms);
        }
        nowT = t;
        started = true;
    }

    void handshakeA()
    {
        const KpV1StreamTraceSession *ts = nullptr;
        for (const auto &s : V1_STREAM_TRACE_SESSIONS)
            if (s.scenario == scenario && strcmp(s.name, "A") == 0)
                ts = &s;
        TEST_ASSERT_NOT_NULL(ts);
        const uint32_t index = handshakeIndex(ts->handshake);
        const KpV1MirrorHandshake &v = V1_HANDSHAKES[index];
        TEST_ASSERT_EQUAL_UINT32(ts->sessionId, v.sessionId);
        TEST_ASSERT_EQUAL_UINT32(PROTOCOL_VERSION, ts->negotiatedVersion);
        sessionsReplayed++;
        expectBytes(v.kC2d.data, v.kC2d.size, ts->kC2d, "trace session k_c2d = handshake k_c2d");
        expectBytes(v.kD2c.data, v.kD2c.size, ts->kD2c, "trace session k_d2c = handshake k_d2c");
        d.entropy.sessionId = v.sessionId;
        d.entropy.deviceNonce = v.deviceNonce.data;
        d.entropy.ephemeral = &testKey(v.deviceEphemeralKey);
        d.engine.setDeviceVersionMaxForTest(v.deviceVersionMax);
        d.feed(handshakeFrame(index, "client_hello").frame);
        std::vector<uint8_t> dc = d.take(v.name);
        expectBytes(dc.data(), dc.size(), handshakeFrame(index, "device_challenge").frame, v.name);
        d.feed(handshakeFrame(index, "client_auth").frame);
        TEST_ASSERT_TRUE_MESSAGE(d.engine.sessionLive(), v.name);
    }

    void expectNext(const KpV1StreamTraceEvent &ev)
    {
        std::vector<uint8_t> got = d.take(what);
        expectBytes(got.data(), got.size(), ev.frame, what); // received = false frames too: the loss is in transport
    }

    // A request is handled at its own t_ms (the stream start and a rate update count from there, 9.1/9.3); its
    // response, the next d2c event with the same request_id, must be the one frame it causes.
    void request(size_t &i)
    {
        const KpV1StreamTraceEvent &ev = *evs[i];
        SecureMessage m;
        ev.decrypted(m);
        advanceTo(ev.tMs);
        const KpV1StreamTraceEvent *resp = nullptr;
        SecureMessage reply = kynoplan_gnss_v1_SecureMessage_init_zero;
        if (i + 1 < evs.size() && evs[i + 1]->dir == 2) {
            evs[i + 1]->decrypted(reply);
            if (m.request_id != 0 && reply.request_id == m.request_id)
                resp = evs[i + 1];
        }
        const bool start = m.which_body == kynoplan_gnss_v1_SecureMessage_start_stream_tag;
        const bool fresh = start && !d.engine.wantsReceiverAwake();
        if (fresh) {
            TEST_ASSERT_NOT_NULL_MESSAGE(resp, what);
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_SecureMessage_stream_status_tag, reply.which_body, what);
            d.entropy.streamId = reply.body.stream_status.stream_id; // scripted stream_id
            startT = ev.tMs;
        }
        if (m.which_body == kynoplan_gnss_v1_SecureMessage_stop_stream_tag)
            stopT = ev.tMs;
        const int draws = d.entropy.streamDraws;
        d.feed(ev.frame);
        TEST_ASSERT_EQUAL_INT_MESSAGE(draws + (fresh ? 1 : 0), d.entropy.streamDraws, what); // a rate update draws no id
        if (resp) {
            expectNext(*resp);
            const bool accepted = reply.which_body == kynoplan_gnss_v1_SecureMessage_stream_status_tag;
            if (accepted && (start || m.which_body == kynoplan_gnss_v1_SecureMessage_set_stream_rate_tag))
                periods.push_back(KpV1StreamPeriod{scenario, ev.tMs,
                                                   start ? m.body.start_stream.requested_period_ms
                                                         : m.body.set_stream_rate.requested_period_ms});
            i++;
        }
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, d.transport.sent.size(), what); // KeepAlive while streaming: nothing
        TEST_ASSERT_TRUE_MESSAGE(d.engine.sessionLive(), what);
        pollBusy(ev.tMs); // the glue polls after every frame
    }

    void run()
    {
        TEST_ASSERT_TRUE(evs.size() > 0);
        for (size_t i = 0; i < evs.size(); i++) {
            const KpV1StreamTraceEvent &ev = *evs[i];
            SecureMessage m;
            ev.decrypted(m);
            snprintf(what, sizeof(what), "%s event %u (t=%u, counter %u)", V1_STREAM_TRACE_SCENARIOS[scenario].name, (unsigned)i,
                     (unsigned)ev.tMs, (unsigned)ev.counter);
            if (ev.dir == 1) {
                request(i);
                continue;
            }
            advanceTo(ev.tMs);
            if (m.which_body == kynoplan_gnss_v1_SecureMessage_session_established_tag) {
                handshakeA();
            } else {
                TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_SecureMessage_sample_tag, m.which_body, what);
                d.transport.open = true; // the phone queue drains: the pending sample is sealed now
                const uint32_t next = d.engine.poll();
                d.transport.open = false;
                nextPollT = ev.tMs + (next ? next : 1);
                received.push_back(m.body.sample);
            }
            expectNext(ev);
        }
        snprintf(what, sizeof(what), "%s: frames beyond the trace", V1_STREAM_TRACE_SCENARIOS[scenario].name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, d.transport.sent.size(), what);
    }

    // stream_model, scenario bounds and client_view against what was replayed.
    void checkModel()
    {
        const KpV1StreamTraceScenario &s = V1_STREAM_TRACE_SCENARIOS[scenario];
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(s.startTMs, startT, s.name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(s.endTMs, stopT, s.name);
        std::vector<uint32_t> heartbeats;
        for (const auto &r : received) {
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(s.streamId, r.stream_id, s.name);
            if (r.kind == kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_RECEIVER_SILENT) {
                TEST_ASSERT_TRUE_MESSAGE(senderConforms(r), s.name);
                heartbeats.push_back(r.device_ms - TRACE_MONO_OFFSET);
            }
        }
        // Each samples row is the sample of the d2c event at its counter (the engine's frame, byte for byte).
        for (const auto &p : V1_STREAM_TRACE_SAMPLES) {
            if (p.scenario != scenario)
                continue;
            kynoplan_gnss_v1_StreamSample want;
            p.sample(want);
            const KpV1StreamTraceEvent *match = nullptr;
            for (const KpV1StreamTraceEvent *e : evs) {
                SecureMessage m;
                e->decrypted(m);
                if (e->dir == 2 && m.which_body == kynoplan_gnss_v1_SecureMessage_sample_tag &&
                    m.body.sample.stream_id == p.streamId && m.body.sample.seq == p.seq) {
                    TEST_ASSERT_NULL_MESSAGE(match, s.name);
                    match = e;
                    TEST_ASSERT_TRUE_MESSAGE(sameSample(want, m.body.sample), s.name);
                }
            }
            TEST_ASSERT_TRUE_MESSAGE(p.handedOff && match != nullptr, s.name);
            TEST_ASSERT_EQUAL_STRING_MESSAGE(p.session, match->session, s.name);
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(p.d2cCounter, match->counter, s.name);
            TEST_ASSERT_EQUAL_MESSAGE(p.received, match->received, s.name);
            samplesReplayed++;
        }
        size_t h = 0;
        for (const auto &hb : V1_STREAM_TRACE_HEARTBEATS)
            if (hb.scenario == scenario) {
                TEST_ASSERT_TRUE_MESSAGE(h < heartbeats.size(), s.name);
                TEST_ASSERT_EQUAL_UINT32_MESSAGE(hb.tMs, heartbeats[h++], s.name);
            }
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(heartbeats.size(), h, s.name);
        heartbeatsChecked = h;
        size_t p = 0;
        for (const auto &want : V1_STREAM_TRACE_PERIODS)
            if (want.scenario == scenario) {
                TEST_ASSERT_TRUE_MESSAGE(p < periods.size(), s.name);
                TEST_ASSERT_EQUAL_UINT32_MESSAGE(want.tMs, periods[p].tMs, s.name);
                TEST_ASSERT_EQUAL_UINT32_MESSAGE(want.periodMs, periods[p++].periodMs, s.name);
            }
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(periods.size(), p, s.name);
        periodsChecked = p;
        ClientModel c;
        size_t v = 0;
        for (const auto &want : V1_STREAM_TRACE_CLIENT_VIEW)
            if (want.vector == scenario) {
                TEST_ASSERT_TRUE_MESSAGE(v < received.size(), s.name);
                const bool gnss = c.apply(received[v]);
                expectClientView(c, received[v++], gnss, want);
            }
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(received.size(), v, s.name);
        viewsChecked = v;
    }
};
} // namespace

// trace_stream_rules.json, all four scenarios through the engine: RECEIVER_SILENT heartbeats produced at the earliest
// permitted instants (more than 3000 ms after the stream start, the last epoch selected or not, or the last heartbeat;
// none for a gap of exactly 3000 ms), each repeating the last epoch_counter and carrying no optional field; StartStream
// while streaming as a rate update with the same stream_id and no new id draw (also when retried with the same
// request_id after a lost STARTING), an unsupported period refused with nothing changed, and rate updates that do not
// restart the heartbeat timer. Every device->client frame is the fixture frame byte for byte and in order; the replayed
// samples then match stream_model (heartbeat instants, selected epochs, periods, start/end), the samples rows and
// client_view. All rows of the eight tables are replayed.
static void test_engine_stream_rules_trace_scenarios_byteExact(void)
{
    size_t sessions = 0, events = 0, epochs = 0, samples = 0, heartbeats = 0, periods = 0, views = 0;
    for (uint32_t sc = 0; sc < countOf(V1_STREAM_TRACE_SCENARIOS); sc++) {
        Time::resetMonotonicForTests();
        std::unique_ptr<StreamTraceReplay> r(new StreamTraceReplay(sc));
        r->run();
        TEST_ASSERT_FALSE_MESSAGE(r->d.engine.wantsReceiverAwake(), V1_STREAM_TRACE_SCENARIOS[sc].name); // ends STOPPED
        r->checkModel();
        sessions += r->sessionsReplayed;
        events += r->evs.size();
        epochs += r->epochsFed;
        samples += r->samplesReplayed;
        heartbeats += r->heartbeatsChecked;
        periods += r->periodsChecked;
        views += r->viewsChecked;
    }
    Time::useRealClock();
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_STREAM_TRACE_SESSIONS), sessions);
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_STREAM_TRACE_EVENTS), events);
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_STREAM_TRACE_EPOCHS), epochs);
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_STREAM_TRACE_SAMPLES), samples);
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_STREAM_TRACE_HEARTBEATS), heartbeats);
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_STREAM_TRACE_PERIODS), periods);
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_STREAM_TRACE_CLIENT_VIEW), views);
}

// stream_rules.json epoch_interval (SPEC 9.5): measured_epoch_interval_ms of the live StreamStatus after the stream's
// epochs - the median of the deltas of the last 15 epochs, each modulo 86 400 000 (midnight), an even count's mean of
// the middle two rounded down, 0 for fewer than two epochs.
static void test_stream_epoch_interval_vectors_exact(void)
{
    struct OneId : Entropy {
        bool random(uint8_t *out, size_t n) override
        {
            memset(out, 0x5a, n);
            return true;
        }
        bool ephemeralKeyPair(uint8_t *, uint8_t *) override { return false; }
    } entropy;
    const Availability avail = kynoplan_gnss_v1_Availability_AVAILABILITY_AVAILABLE;
    for (const auto &v : V1_EPOCH_INTERVALS) {
        std::unique_ptr<kynoplan::Stream> s(new kynoplan::Stream(entropy)); // not Arduino's Stream
        RejectStage why = RejectStage::NONE;
        TEST_ASSERT_EQUAL_MESSAGE(kynoplan_gnss_v1_ErrorCode_ERROR_NONE, s->start(1000, avail, 0, why), v.name);
        for (size_t i = 0; i < v.epochFixTodMsCount; i++) {
            GnssEpoch e = {};
            e.epochCounter = (uint32_t)i + 1;
            e.utcTodMs = v.epochFixTodMs[i];
            e.deviceMsComplete = 1000 * ((uint32_t)i + 1);
            s->onEpoch(e, avail);
        }
        // The fixture's own window: the last 15 epochs' deltas.
        const size_t first = v.epochFixTodMsCount > MEDIAN_INTERVAL_EPOCHS ? v.epochFixTodMsCount - MEDIAN_INTERVAL_EPOCHS : 0;
        const size_t deltas = v.epochFixTodMsCount > first + 1 ? v.epochFixTodMsCount - first - 1 : 0;
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(deltas, v.windowDeltasMsCount, v.name);
        for (size_t i = 0; i < deltas; i++)
            TEST_ASSERT_EQUAL_UINT32_MESSAGE((v.epochFixTodMs[first + i + 1] + MS_PER_DAY - v.epochFixTodMs[first + i]) %
                                                 MS_PER_DAY,
                                             v.windowDeltasMs[i], v.name);
        kynoplan_gnss_v1_StreamStatus st;
        s->fillStatus(1000 * ((uint32_t)v.epochFixTodMsCount + 1), avail, st);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(v.expectedMs, st.measured_epoch_interval_ms, v.name);
    }
}

// stream_rules.json receiver_silent_view (SPEC 9.3 receiver rule): every message round-trips byte-exact through the
// codec; sender_conforms is the heartbeat sender rule (a RECEIVER_SILENT with any optional field does not conform, the
// device's own heartbeats are checked against it in the trace replay); every message is accepted and the client view
// after each one is the fixture's, a RECEIVER_SILENT never touching fix state, last fix or position.
static void test_stream_receiver_silent_view_vectors(void)
{
    size_t messages = 0, views = 0;
    for (uint32_t vec = 0; vec < countOf(V1_SILENT_VIEWS); vec++) {
        ClientModel c;
        std::vector<kynoplan_gnss_v1_StreamSample> msgs;
        std::vector<bool> gnss;
        for (const auto &m : V1_SILENT_VIEW_MESSAGES) {
            if (m.vector != vec)
                continue;
            expectSecureMessageByteExact(m.secureMessage, m.decrypted, V1_SILENT_VIEWS[vec].name);
            SecureMessage sm;
            m.decrypted(sm);
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_SecureMessage_sample_tag, sm.which_body, V1_SILENT_VIEWS[vec].name);
            TEST_ASSERT_EQUAL_MESSAGE(m.senderConforms, senderConforms(sm.body.sample), V1_SILENT_VIEWS[vec].name);
            TEST_ASSERT_TRUE_MESSAGE(m.receiverAccepts, V1_SILENT_VIEWS[vec].name);
            msgs.push_back(sm.body.sample);
        }
        size_t i = 0;
        for (const auto &want : V1_SILENT_VIEW_CLIENT_VIEW)
            if (want.vector == vec) {
                TEST_ASSERT_TRUE_MESSAGE(i < msgs.size(), V1_SILENT_VIEWS[vec].name);
                const bool g = c.apply(msgs[i]);
                expectClientView(c, msgs[i++], g, want);
            }
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(msgs.size(), i, V1_SILENT_VIEWS[vec].name);
        messages += msgs.size();
        views += i;
    }
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_SILENT_VIEW_MESSAGES), messages);
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_SILENT_VIEW_CLIENT_VIEW), views);
}

// stream_rules.json receiver_silent_accounting (SPEC 9.4): the messages round-trip byte-exact, and the interruption
// between stream A and B is bounded by receive times because A's last sample is a RECEIVER_SILENT, whose fix_utc_ms is
// ignored (fix-time bounds need both sides).
static void test_stream_receiver_silent_accounting_vectors(void)
{
    size_t messages = 0, interruptions = 0;
    for (uint32_t vec = 0; vec < countOf(V1_SILENT_ACCOUNTING); vec++) {
        std::vector<KpV1SilentAccountingInterruption> got;
        bool havePrev = false, prevFixTime = false;
        uint32_t prevId = 0;
        for (const auto &m : V1_SILENT_ACCOUNTING_MESSAGES) {
            if (m.vector != vec)
                continue;
            messages++;
            expectSecureMessageByteExact(m.secureMessage, m.decrypted, V1_SILENT_ACCOUNTING[vec].name);
            SecureMessage sm;
            m.decrypted(sm);
            const kynoplan_gnss_v1_StreamSample &s = sm.body.sample;
            const bool fixTime = s.kind != kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_RECEIVER_SILENT && s.has_fix_utc_ms;
            if (havePrev && s.stream_id != prevId)
                got.push_back(KpV1SilentAccountingInterruption{vec, prevId, s.stream_id, !(prevFixTime && fixTime)});
            havePrev = true;
            prevId = s.stream_id;
            prevFixTime = fixTime;
        }
        size_t i = 0;
        for (const auto &want : V1_SILENT_ACCOUNTING_INTERRUPTIONS)
            if (want.vector == vec) {
                TEST_ASSERT_TRUE_MESSAGE(i < got.size(), V1_SILENT_ACCOUNTING[vec].name);
                TEST_ASSERT_EQUAL_UINT32(want.afterStreamId, got[i].afterStreamId);
                TEST_ASSERT_EQUAL_UINT32(want.beforeStreamId, got[i].beforeStreamId);
                TEST_ASSERT_EQUAL(want.receiveTime, got[i++].receiveTime);
            }
        TEST_ASSERT_EQUAL_UINT32(got.size(), i);
        TEST_ASSERT_EQUAL_STRING(got.empty() ? "complete" : "complete_with_interruptions",
                                 V1_SILENT_ACCOUNTING[vec].classification);
        interruptions += i;
    }
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_SILENT_ACCOUNTING_MESSAGES), messages);
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_SILENT_ACCOUNTING_INTERRUPTIONS), interruptions);
}

// stream_rules.json stream_control (SPEC 9.1, 3.6b) through the engine, in the envelopes.json session: StartStream from
// STOPPED while NO_GNSS gets the fixture's encrypted ERROR_UNAVAILABLE, and with an unsupported period
// ERROR_RATE_UNSUPPORTED (the period is checked before availability), byte for byte at d2c counter 2; no stream starts.
static void test_engine_stream_control_vectors_byteExact(void)
{
    for (const auto &v : V1_STREAM_CONTROL) {
        Device d;
        runHandshake(d, 0);
        d.transport.sent = 0;
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, v.requestCounter, v.name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(2, v.responseCounter, v.name);
        expectSecureMessageByteExact(v.requestSecureMessage, v.requestDecrypted, v.name);
        expectSecureMessageByteExact(v.responseSecureMessage, v.responseDecrypted, v.name);
        SecureMessage resp;
        v.responseDecrypted(resp);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_SecureMessage_error_tag, resp.which_body, v.name);
        TEST_ASSERT_EQUAL_STRING_MESSAGE(v.expectedError, errorName(resp.body.error.code), v.name);
        d.status.value = availabilityNamed(v.availability);
        d.feed(v.requestFrame);
        expectSent(d, v.responseFrame, v.name);
        TEST_ASSERT_FALSE_MESSAGE(d.engine.wantsReceiverAwake(), v.name);
        TEST_ASSERT_TRUE_MESSAGE(d.engine.sessionLive(), v.name);
    }
}

// The flagged half of the unflagged probe: the names it checks are the real symbols.
static void test_unflagged_probe_symbols_resolve_here(void)
{
    TEST_ASSERT_TRUE(&kpProbeRejectStageName != nullptr);
    TEST_ASSERT_TRUE(&kpProbeFrameMsg != nullptr);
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
    RUN_TEST(test_handshake_test_keys_are_valid_pairs);
    RUN_TEST(test_handshake_frames_encode_byteExact);
    RUN_TEST(test_handshake_H_C_signed_messages_and_TH_byteExact);
    RUN_TEST(test_rotation_signed_message_byteExact);
    RUN_TEST(test_envelopes_nonce_aad_and_padding_byteExact);
    RUN_TEST(test_envelopes_seal_byteExact);
    RUN_TEST(test_envelopes_open_byteExact);
    RUN_TEST(test_secureReceive_negatives_hit_stage_and_count_exactly);
    RUN_TEST(test_senderPadding_negative_refused);
    RUN_TEST(test_engine_handshake_v1_0_challenge_and_sessionEstablished_byteExact);
    RUN_TEST(test_engine_handshake_v1_0_version_range_challenge_byteExact_and_keys);
    RUN_TEST(test_engine_rotation_fixture_accepted);
    RUN_TEST(test_engine_unknownKeyId_challenged_then_authFailed);
    RUN_TEST(test_engine_setStreamRate_not_streaming_response_byteExact);
    RUN_TEST(test_engine_preSessionDecode_negatives_malformed);
    RUN_TEST(test_engine_reservedBody_negatives_unsupported_byteExact);
    RUN_TEST(test_engine_reservedSecureBody_negatives_unsupported_byteExact);
    RUN_TEST(test_engine_pointValidation_negatives_malformed_at_fixture_stage);
    RUN_TEST(test_clientSide_signature_negatives_fail_ecdsaVerify);
    RUN_TEST(test_engine_trace_scenarios_byteExact);
    RUN_TEST(test_engine_stream_rules_trace_scenarios_byteExact);
    RUN_TEST(test_stream_epoch_interval_vectors_exact);
    RUN_TEST(test_stream_receiver_silent_view_vectors);
    RUN_TEST(test_stream_receiver_silent_accounting_vectors);
    RUN_TEST(test_engine_stream_control_vectors_byteExact);
    RUN_TEST(test_unflagged_probe_symbols_resolve_here);
    exit(UNITY_END());
}

void loop() {}

#else // !KYNOPLAN_GNSS_STREAM

#include <unity.h>

void setUp(void) {}
void tearDown(void) {}

// rejectStageName() lives in FrameCodec.cpp and the Frame descriptor in KpProtoPb.cpp: the probes resolve to null.
static void test_frame_codec_not_linked_without_flag(void)
{
    TEST_ASSERT_TRUE_MESSAGE(&kpProbeRejectStageName == nullptr, "FrameCodec linked into an unflagged build");
    TEST_ASSERT_TRUE_MESSAGE(&kpProbeFrameMsg == nullptr, "nanopb descriptors linked into an unflagged build");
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
