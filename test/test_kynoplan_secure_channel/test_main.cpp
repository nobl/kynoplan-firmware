// Unit tests for the KynoPlan GNSS encrypted channel: SecureChannel, padMessage(), unpadMessage() and bodyAllowed() in
// src/modules/optional/KynoPlanGnss/SecureChannel.cpp (SPEC 8, kynoplan-protocol contract v1.0). The v1 contract
// fixtures are replayed byte for byte in test_kynoplan_v1_wire; this suite drives the rules the fixtures only
// sample - every boundary and every sequence - with synthetic keys, a CLIENT-role channel as the peer of a
// DEVICE-role one, and envelopes forged with the real CCM where an authentic but malformed plaintext is needed.
//
// Contract pinned here:
//  - SPEC 8.6 padding: msg || 0x80 || 0x00.. to exactly 160 bytes for 0..159-byte messages, 160 refused (and the
//    output wiped); the receiver strips trailing zeros only, then requires one 0x80, so a message that itself ends in
//    0x00 or 0x80 bytes survives, and an all-zero block or a non-zero byte after the marker is refused;
//  - SPEC 3.5 frame length: every sealed frame is exactly secureFrameBytes(negotiated version) bytes, 201 for
//    0x00010000, whatever the message size; a 199-byte v0-shaped frame (protocol_version 1) is refused at stage
//    version and moves no counter;
//  - SPEC 8.2/8.3 counters: the send counter starts at 1 and advances by one per sealed envelope; the receiver takes
//    any first counter in [1, 2^31-1], afterwards only one above the last accepted (gaps allowed), and refuses 0,
//    replays, stale counters and anything above max_counter - as a 64-bit value, so 2^32 + 1 is not read as 1. A
//    sender at max_counter seals once more and then ends the session instead of exceeding it;
//  - SPEC 8.4 failure limit: every rejected envelope counts towards the consecutive-failure counter (request_id,
//    version, counter, ciphertext length, decrypt, padding, decode, direction) except a session_id mismatch, which is
//    dropped without effect; a success resets the count and the third consecutive failure ends the session. A
//    rejection moves no counter: the last accepted counter only advances after the direction check, so a frame that
//    decrypts but fails later can be followed by a valid frame with the same counter. A secure frame the Frame codec
//    already refused (too large to decode, negative.json ciphertext_177) counts the same way through
//    countUndecodable(), which does nothing without a session;
//  - SPEC 8.4 direction and SPEC 12: a known body of the other direction is refused at stage direction, a body this
//    version does not know reaches the engine (which answers UNSUPPORTED_MESSAGE); a sender refuses to seal a body of
//    the other direction or no body at all, without spending a counter;
//  - keys and plaintext do not outlive their use: both directional keys disappear from the object when the session
//    ends (explicitly, by three failures, by counter exhaustion, by begin() of a new session, by destruction), and
//    no plaintext stays in the channel's scratch after a seal or an open.
//
// Regressions guarded: an undecodable secure frame not counted (unlimited free probes of a live session) or ending a
// session early; off-by-one padding (a 159-byte message refused, a 160-byte one accepted); stripping 0x80 or
// zeros from inside the message; a counter starting at 0 (proto3 omits it and the frame shrinks to 192 bytes); a frame
// length still fixed at the v0 199 bytes, or a v0-shaped frame accepted by a v1 session; replay
// accepted; a 32-bit counter truncation; a session that keeps sealing past 2^31-1 and so reuses a nonce after a
// wrap; a session_id mismatch counted (any BLE peer could end a session without knowing its id) or resetting the
// count; a failure counter that a success does not reset; the last accepted counter advanced by an envelope that was
// then rejected; key material left in RAM after teardown; decrypted plaintext left behind in member scratch.
//
// Without KYNOPLAN_GNSS_STREAM (the default coverage env) the module is not compiled at all, so this suite runs one
// case instead: SecureChannel and Transcripts must not be linked into an unflagged build (probed through mangled
// symbols, which the flagged suite proves resolve). That pins their flag-only guards; the regression guarded is the
// module creeping back into every unflagged env. The full suite runs in [env:coverage-kynoplan].
#include "Arduino.h" // declares setup()/loop() with the linkage the framework's main() calls
#include "TestUtil.h"

// Mangled names of kynoplan::unpadMessage() (SecureChannel.cpp) and kynoplan::envelopeNonce() (Transcripts.cpp).
extern "C" void kpProbeUnpadMessage() __asm__("_ZN8kynoplan12unpadMessageEPKhRm") __attribute__((weak));
extern "C" void kpProbeEnvelopeNonce() __asm__("_ZN8kynoplan13envelopeNonceENS_9DirectionEjmPh") __attribute__((weak));

#if defined(KYNOPLAN_GNSS_STREAM)
#include "modules/optional/KynoPlanGnss/SecureChannel.h"
#include <cstdlib>
#include <cstring>
#include <new>
#include <stdint.h>
#include <unity.h>

using namespace kynoplan;

namespace
{
typedef kynoplan_gnss_v1_Frame Frame;
typedef kynoplan_gnss_v1_SecureMessage SecureMessage;

const uint8_t K_C2D[16] = {0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f};
const uint8_t K_D2C[16] = {0xf1, 0xe2, 0xd3, 0xc4, 0xb5, 0xa6, 0x97, 0x88, 0x79, 0x6a, 0x5b, 0x4c, 0x3d, 0x2e, 0x1f, 0x00};
constexpr uint32_t SID = 0x5e551011;
constexpr uint32_t VER = PROTOCOL_VERSION;
// A recognisable payload, so the scratch scan can tell whether plaintext was left behind.
const uint8_t MARK[KEY_ID_BYTES] = {'P', 'L', 'A', 'I', 'N', 'T', 'X', 'T'};

bool containsBytes(const void *hay, size_t hayLen, const void *needle, size_t n)
{
    const uint8_t *h = static_cast<const uint8_t *>(hay);
    for (size_t i = 0; i + n <= hayLen; i++)
        if (memcmp(h + i, needle, n) == 0)
            return true;
    return false;
}

bool holdsKey(const SecureChannel &ch, const uint8_t *key)
{
    return containsBytes(&ch, sizeof(ch), key, 16);
}

SecureMessage keepAlive(uint32_t requestId)
{
    SecureMessage m = kynoplan_gnss_v1_SecureMessage_init_zero;
    m.request_id = requestId;
    m.which_body = kynoplan_gnss_v1_SecureMessage_keep_alive_tag;
    return m;
}

SecureMessage revokeMarked()
{
    SecureMessage m = kynoplan_gnss_v1_SecureMessage_init_zero;
    m.request_id = 9;
    m.which_body = kynoplan_gnss_v1_SecureMessage_revoke_enrollment_tag;
    m.body.revoke_enrollment.key_id.size = KEY_ID_BYTES;
    memcpy(m.body.revoke_enrollment.key_id.bytes, MARK, KEY_ID_BYTES);
    return m;
}

void startPair(SecureChannel &device, SecureChannel &client)
{
    TEST_ASSERT_TRUE(device.begin(SID, VER, K_C2D, K_D2C, SecureChannel::Role::DEVICE));
    TEST_ASSERT_TRUE(client.begin(SID, VER, K_C2D, K_D2C, SecureChannel::Role::CLIENT));
}

// Seals msg on `from` and decodes the SECURE_FRAME_BYTES (201) bytes as the receiver's ingress would; a shorter
// encoding would leave zero bytes (an invalid tag) at the end and fail the decode.
Frame sealed(SecureChannel &from, const SecureMessage &msg)
{
    uint8_t bytes[SECURE_FRAME_BYTES] = {};
    TEST_ASSERT_TRUE(from.seal(msg, bytes));
    Frame f;
    RejectStage why = RejectStage::COUNT;
    TEST_ASSERT_TRUE(decodeFrame(bytes, sizeof(bytes), f, why));
    return f;
}

// An authentic client->device envelope around an arbitrary 160-byte plaintext (the real CCM, SPEC 8.1 nonce/AAD).
Frame forge(const uint8_t plain[PLAINTEXT_BYTES], uint64_t counter)
{
    Frame f = kynoplan_gnss_v1_Frame_init_zero;
    f.protocol_version = VER;
    f.which_body = kynoplan_gnss_v1_Frame_secure_tag;
    f.body.secure.session_id = SID;
    f.body.secure.counter = counter;
    f.body.secure.ciphertext.size = CIPHERTEXT_BYTES;
    uint8_t nonce[CCM_NONCE_BYTES], aad[ENVELOPE_AAD_BYTES];
    envelopeNonce(Direction::C2D, SID, counter, nonce);
    envelopeAad(VER, Direction::C2D, SID, counter, aad);
    TEST_ASSERT_TRUE(
        crypto::aes128CcmEncrypt(K_C2D, nonce, aad, sizeof(aad), plain, PLAINTEXT_BYTES, f.body.secure.ciphertext.bytes));
    return f;
}

Frame forgeMessage(const SecureMessage &m, uint64_t counter)
{
    uint8_t plain[PLAINTEXT_BYTES];
    size_t len = 0;
    TEST_ASSERT_TRUE(encodeSecureMessage(m, plain, sizeof(plain), len));
    TEST_ASSERT_TRUE(padMessage(plain, len, plain));
    return forge(plain, counter);
}

RejectStage openStage(SecureChannel &ch, const Frame &f)
{
    SecureMessage out;
    RejectStage why = RejectStage::COUNT;
    bool ok = ch.open(f, out, why);
    TEST_ASSERT_EQUAL(ok, why == RejectStage::NONE);
    return why;
}

void expectStage(const char *want, RejectStage got)
{
    TEST_ASSERT_EQUAL_STRING(want, rejectStageName(got));
}

Frame tampered(Frame f)
{
    f.body.secure.ciphertext.bytes[0] ^= 0x01;
    return f;
}

Frame withSession(Frame f, uint32_t sid)
{
    f.body.secure.session_id = sid;
    return f;
}
} // namespace

void setUp(void) {}
void tearDown(void) {}

static void test_padMessage_lengths_0_158_159_padded_160_refused_and_wiped(void)
{
    uint8_t msg[PLAINTEXT_BYTES];
    memset(msg, 0x5a, sizeof(msg));
    const size_t lengths[] = {0, 158, 159};
    for (size_t len : lengths) {
        uint8_t out[PLAINTEXT_BYTES];
        memset(out, 0xee, sizeof(out));
        TEST_ASSERT_TRUE(padMessage(msg, len, out));
        if (len)
            TEST_ASSERT_EQUAL_MEMORY(msg, out, len);
        TEST_ASSERT_EQUAL_HEX8(PADDING_MARKER, out[len]);
        for (size_t i = len + 1; i < PLAINTEXT_BYTES; i++)
            TEST_ASSERT_EQUAL_HEX8(0x00, out[i]);
        size_t got = 999;
        TEST_ASSERT_TRUE(unpadMessage(out, got));
        TEST_ASSERT_EQUAL_UINT32(len, got);
    }
    uint8_t out[PLAINTEXT_BYTES];
    memset(out, 0xee, sizeof(out));
    TEST_ASSERT_FALSE(padMessage(msg, PLAINTEXT_BYTES, out));
    for (uint8_t b : out)
        TEST_ASSERT_EQUAL_HEX8(0x00, b);
}

// Padding in place (seal pads its own scratch) keeps the message bytes.
static void test_padMessage_in_place(void)
{
    uint8_t buf[PLAINTEXT_BYTES] = {0x08, 0x16, 0x72, 0x00};
    memset(buf + 4, 0xcc, sizeof(buf) - 4);
    TEST_ASSERT_TRUE(padMessage(buf, 4, buf));
    const uint8_t want[] = {0x08, 0x16, 0x72, 0x00, PADDING_MARKER, 0x00};
    TEST_ASSERT_EQUAL_MEMORY(want, buf, sizeof(want));
    TEST_ASSERT_EQUAL_HEX8(0x00, buf[PLAINTEXT_BYTES - 1]);
}

static void test_unpadMessage_message_ending_in_zero_or_marker_survives(void)
{
    // SessionEstablished ends in four 0x00 bytes of its fixed64 (envelopes.json[0]).
    const uint8_t zeros[] = {0x19, 0xff, 0xff, 0xff, 0x7f, 0x00, 0x00, 0x00, 0x00};
    const uint8_t markers[] = {0x80, 0x01, 0x80, 0x80};
    const struct {
        const uint8_t *msg;
        size_t len;
    } cases[] = {{zeros, sizeof(zeros)}, {markers, sizeof(markers)}};
    for (const auto &c : cases) {
        uint8_t p[PLAINTEXT_BYTES];
        TEST_ASSERT_TRUE(padMessage(c.msg, c.len, p));
        size_t got = 0;
        TEST_ASSERT_TRUE(unpadMessage(p, got));
        TEST_ASSERT_EQUAL_UINT32(c.len, got);
        TEST_ASSERT_EQUAL_MEMORY(c.msg, p, c.len);
    }
}

static void test_unpadMessage_refuses_all_zero_missing_marker_and_garbage_after_marker(void)
{
    uint8_t p[PLAINTEXT_BYTES] = {};
    size_t len = 0;
    TEST_ASSERT_FALSE(unpadMessage(p, len));

    p[0] = 0x08;
    p[1] = 0x01; // message without a marker
    TEST_ASSERT_FALSE(unpadMessage(p, len));

    p[2] = PADDING_MARKER;
    p[3] = 0x01; // non-zero byte after the marker
    TEST_ASSERT_FALSE(unpadMessage(p, len));

    memset(p, 0x00, sizeof(p));
    p[PLAINTEXT_BYTES - 1] = 0x01; // no trailing zeros, last byte not the marker
    TEST_ASSERT_FALSE(unpadMessage(p, len));
    p[PLAINTEXT_BYTES - 1] = PADDING_MARKER;
    TEST_ASSERT_TRUE(unpadMessage(p, len));
    TEST_ASSERT_EQUAL_UINT32(MAX_SECURE_MESSAGE_BYTES, len);
}

// Constant length (8.6): a one-field KeepAlive and the largest message seal to the same SECURE_FRAME_BYTES.
static void test_seal_every_frame_constant_length_counters_from_1(void)
{
    SecureChannel device, client;
    startPair(device, client);
    TEST_ASSERT_EQUAL_UINT64(1, client.nextSendCounter());
    for (uint64_t c = 1; c <= 3; c++) {
        Frame f = sealed(client, keepAlive((uint32_t)c));
        TEST_ASSERT_EQUAL_UINT64(c, f.body.secure.counter);
        TEST_ASSERT_EQUAL_UINT32(SID, f.body.secure.session_id);
        TEST_ASSERT_EQUAL_UINT32(VER, f.protocol_version);
        TEST_ASSERT_EQUAL_UINT32(0, f.request_id);
        TEST_ASSERT_EQUAL_UINT32(CIPHERTEXT_BYTES, f.body.secure.ciphertext.size);
    }
    TEST_ASSERT_EQUAL_UINT64(4, client.nextSendCounter());

    SecureMessage big = kynoplan_gnss_v1_SecureMessage_init_zero;
    big.request_id = 0xffffffff;
    big.which_body = kynoplan_gnss_v1_SecureMessage_enrollments_tag;
    big.body.enrollments.enrollments_count = ENROLLMENTS_MAX;
    for (auto &e : big.body.enrollments.enrollments) {
        e.key_id.size = KEY_ID_BYTES;
        memset(e.key_id.bytes, 0xab, KEY_ID_BYTES);
        memset(e.label, 'L', LABEL_MAX_BYTES);
        e.enrolled_unix_s = 0xffffffff;
        e.is_caller = true;
    }
    uint8_t msg[PLAINTEXT_BYTES];
    size_t msgLen = 0;
    TEST_ASSERT_TRUE(encodeSecureMessage(big, msg, sizeof(msg), msgLen));
    TEST_ASSERT_TRUE(msgLen > 150);
    Frame f = sealed(device, big);
    TEST_ASSERT_EQUAL_UINT64(1, f.body.secure.counter);
    TEST_ASSERT_EQUAL_UINT32(CIPHERTEXT_BYTES, f.body.secure.ciphertext.size);
    TEST_ASSERT_EQUAL_UINT64(2, device.nextSendCounter());
}

// SPEC 3.5: the length follows the negotiated version, 198 + |varint(version)|. The literals pin 201 for 0x00010000
// (and 199 for v0) so a constant that drifted back to the v0 size fails here, not only on the wire.
static void test_sealed_frame_is_exactly_secureFrameBytes_of_negotiated_version(void)
{
    TEST_ASSERT_EQUAL_HEX32(0x00010000, VER);
    TEST_ASSERT_EQUAL_UINT32(201, secureFrameBytes(VER));
    TEST_ASSERT_EQUAL_UINT32(201, SECURE_FRAME_BYTES);
    TEST_ASSERT_EQUAL_UINT32(199, secureFrameBytes(1));

    SecureChannel device, client;
    startPair(device, client);
    SecureMessage ack = kynoplan_gnss_v1_SecureMessage_init_zero;
    ack.which_body = kynoplan_gnss_v1_SecureMessage_ack_tag;
    struct {
        SecureChannel *from;
        SecureMessage msg;
    } cases[] = {{&client, keepAlive(1)}, {&device, ack}};
    for (const auto &c : cases) {
        uint8_t bytes[SECURE_FRAME_BYTES] = {};
        TEST_ASSERT_TRUE(c.from->seal(c.msg, bytes));
        Frame f;
        RejectStage why = RejectStage::COUNT;
        TEST_ASSERT_TRUE(decodeFrame(bytes, 201, f, why));
        TEST_ASSERT_EQUAL_UINT32(VER, f.protocol_version);
        uint8_t again[MAX_FRAME_BYTES];
        size_t len = 0;
        TEST_ASSERT_TRUE(encodeFrame(f, again, sizeof(again), len));
        TEST_ASSERT_EQUAL_UINT32(201, len);
        TEST_ASSERT_EQUAL_MEMORY(bytes, again, len);
        // One byte short truncates the ciphertext field: the 201 bytes are all frame, no slack.
        TEST_ASSERT_FALSE(decodeFrame(bytes, 200, f, why));
    }
}

// A 199-byte frame of the v0 shape (protocol_version 1, otherwise an authentic envelope) decodes, but a v1.0 session
// refuses it at stage version: it counts as one failure and consumes no counter, so the v1 frame with the same
// counter is still accepted afterwards (the control that the rejection is the version, not a broken envelope).
static void test_open_refuses_199_byte_v0_shaped_frame_at_version(void)
{
    SecureChannel device, client;
    startPair(device, client);
    Frame v1 = forgeMessage(keepAlive(1), 1);
    Frame v0 = v1;
    v0.protocol_version = 1;
    uint8_t bytes[MAX_FRAME_BYTES];
    size_t len = 0;
    TEST_ASSERT_TRUE(encodeFrame(v0, bytes, sizeof(bytes), len));
    TEST_ASSERT_EQUAL_UINT32(199, len);
    Frame rx;
    RejectStage why = RejectStage::COUNT;
    TEST_ASSERT_TRUE(decodeFrame(bytes, len, rx, why));
    TEST_ASSERT_EQUAL_UINT32(1, rx.protocol_version);
    expectStage("version", openStage(device, rx));
    TEST_ASSERT_TRUE(device.active());
    TEST_ASSERT_EQUAL_UINT32(1, device.consecutiveFailures());
    TEST_ASSERT_EQUAL_UINT64(0, device.lastAcceptedCounter());
    expectStage("none", openStage(device, v1));
    TEST_ASSERT_EQUAL_UINT64(1, device.lastAcceptedCounter());
}

static void test_open_accepts_first_counter_then_only_higher_with_gaps(void)
{
    SecureChannel device, client;
    startPair(device, client);
    sealed(client, keepAlive(1)); // counter 1 never delivered
    Frame f2 = sealed(client, keepAlive(2));
    Frame f3 = sealed(client, keepAlive(3));
    Frame f4 = sealed(client, keepAlive(4));

    expectStage("none", openStage(device, f2)); // a first counter above 1 is accepted
    TEST_ASSERT_EQUAL_UINT64(2, device.lastAcceptedCounter());
    expectStage("counter_check", openStage(device, f2)); // replay
    expectStage("none", openStage(device, f4));          // gap
    TEST_ASSERT_EQUAL_UINT64(4, device.lastAcceptedCounter());
    expectStage("counter_check", openStage(device, f3)); // stale
    TEST_ASSERT_TRUE(device.active());
    TEST_ASSERT_EQUAL_UINT32(1, device.consecutiveFailures()); // the replay's count was reset by f4
    TEST_ASSERT_EQUAL_UINT64(4, device.lastAcceptedCounter());
}

// Counter 0 cannot come from a conforming sender (proto3 would omit it); 2^31 is one above max_counter.
static void test_open_refuses_counter_0_and_above_max_as_64_bit(void)
{
    const uint64_t refused[] = {0, MAX_COUNTER + 1, (UINT64_C(1) << 32) + 1, UINT64_MAX};
    for (uint64_t counter : refused) {
        SecureChannel device, client;
        startPair(device, client);
        Frame f = sealed(client, keepAlive(1));
        f.body.secure.counter = counter;
        expectStage("counter_check", openStage(device, f));
        TEST_ASSERT_EQUAL_UINT64(0, device.lastAcceptedCounter());
    }
    SecureChannel device, client;
    startPair(device, client);
    client.setCountersForTest(MAX_COUNTER, 0);
    Frame f = sealed(client, keepAlive(1));
    TEST_ASSERT_EQUAL_UINT64(MAX_COUNTER, f.body.secure.counter);
    expectStage("none", openStage(device, f));
    TEST_ASSERT_EQUAL_UINT64(MAX_COUNTER, device.lastAcceptedCounter());
}

static void test_seal_at_max_counter_then_ends_session_instead_of_exceeding(void)
{
    SecureChannel device, client;
    startPair(device, client);
    device.setCountersForTest(MAX_COUNTER - 1, 0);
    SecureMessage ack = kynoplan_gnss_v1_SecureMessage_init_zero;
    ack.which_body = kynoplan_gnss_v1_SecureMessage_ack_tag;
    uint8_t frame[SECURE_FRAME_BYTES];
    TEST_ASSERT_TRUE(device.seal(ack, frame));
    TEST_ASSERT_TRUE(device.seal(ack, frame));
    TEST_ASSERT_TRUE(device.active());
    TEST_ASSERT_TRUE(holdsKey(device, K_D2C));
    memset(frame, 0xee, sizeof(frame));
    TEST_ASSERT_FALSE(device.seal(ack, frame));
    TEST_ASSERT_FALSE(device.active());
    for (uint8_t b : frame)
        TEST_ASSERT_EQUAL_HEX8(0x00, b);
    TEST_ASSERT_FALSE(holdsKey(device, K_D2C));
    TEST_ASSERT_FALSE(holdsKey(device, K_C2D));
    TEST_ASSERT_FALSE(device.seal(ack, frame));
}

static void test_seal_refuses_other_direction_and_absent_body_without_spending_a_counter(void)
{
    SecureChannel device, client;
    startPair(device, client);
    uint8_t frame[SECURE_FRAME_BYTES];
    TEST_ASSERT_FALSE(device.seal(keepAlive(1), frame)); // c2d body from the device
    SecureMessage none = kynoplan_gnss_v1_SecureMessage_init_zero;
    TEST_ASSERT_FALSE(device.seal(none, frame));
    TEST_ASSERT_EQUAL_UINT64(1, device.nextSendCounter());
    TEST_ASSERT_TRUE(device.active());

    SecureMessage sample = kynoplan_gnss_v1_SecureMessage_init_zero;
    sample.which_body = kynoplan_gnss_v1_SecureMessage_sample_tag;
    TEST_ASSERT_FALSE(client.seal(sample, frame)); // d2c body from the client
    TEST_ASSERT_EQUAL_UINT64(1, client.nextSendCounter());
}

static void test_three_consecutive_failures_end_session_and_wipe_keys(void)
{
    SecureChannel device, client;
    startPair(device, client);
    Frame bad = tampered(sealed(client, keepAlive(1)));
    expectStage("decrypt", openStage(device, bad));
    expectStage("decrypt", openStage(device, bad));
    TEST_ASSERT_TRUE(device.active());
    TEST_ASSERT_EQUAL_UINT32(2, device.consecutiveFailures());
    TEST_ASSERT_TRUE(holdsKey(device, K_C2D));
    expectStage("decrypt", openStage(device, bad));
    TEST_ASSERT_FALSE(device.active());
    TEST_ASSERT_FALSE(holdsKey(device, K_C2D));
    TEST_ASSERT_FALSE(holdsKey(device, K_D2C));
    // With the session gone even an authentic envelope is not for the current session.
    expectStage("session_check", openStage(device, sealed(client, keepAlive(2))));
}

// 8.4: a secure frame the Frame codec refused (negative.json ciphertext_177) is a decode-stage failure of the session:
// countUndecodable() counts it like any open() failure, a success resets it, the third ends the session and wipes the
// keys; without a session it does nothing.
static void test_countUndecodable_counts_towards_the_failure_limit(void)
{
    SecureChannel device, client;
    device.countUndecodable();
    TEST_ASSERT_EQUAL_UINT32(0, device.consecutiveFailures());
    startPair(device, client);
    device.countUndecodable();
    device.countUndecodable();
    TEST_ASSERT_EQUAL_UINT32(2, device.consecutiveFailures());
    expectStage("none", openStage(device, sealed(client, keepAlive(1))));
    TEST_ASSERT_EQUAL_UINT32(0, device.consecutiveFailures());
    device.countUndecodable();
    expectStage("decrypt", openStage(device, tampered(sealed(client, keepAlive(2)))));
    TEST_ASSERT_TRUE(device.active());
    device.countUndecodable();
    TEST_ASSERT_FALSE(device.active());
    TEST_ASSERT_FALSE(holdsKey(device, K_C2D));
    TEST_ASSERT_FALSE(holdsKey(device, K_D2C));
}

static void test_success_resets_failure_count(void)
{
    SecureChannel device, client;
    startPair(device, client);
    Frame bad = tampered(sealed(client, keepAlive(1)));
    expectStage("decrypt", openStage(device, bad));
    expectStage("decrypt", openStage(device, bad));
    expectStage("none", openStage(device, sealed(client, keepAlive(2))));
    TEST_ASSERT_EQUAL_UINT32(0, device.consecutiveFailures());
    bad = tampered(sealed(client, keepAlive(3)));
    expectStage("decrypt", openStage(device, bad));
    expectStage("decrypt", openStage(device, bad));
    TEST_ASSERT_TRUE(device.active());
    TEST_ASSERT_EQUAL_UINT32(2, device.consecutiveFailures());
}

// A session_id mismatch neither counts nor resets: fail, fail, mismatches, fail still ends the session.
static void test_sessionCheck_mismatch_neither_counted_nor_resetting(void)
{
    SecureChannel device, client;
    startPair(device, client);
    Frame bad = tampered(sealed(client, keepAlive(1)));
    Frame other = withSession(sealed(client, keepAlive(2)), SID + 1);
    expectStage("decrypt", openStage(device, bad));
    expectStage("decrypt", openStage(device, bad));
    for (int i = 0; i < 5; i++)
        expectStage("session_check", openStage(device, other));
    TEST_ASSERT_TRUE(device.active());
    TEST_ASSERT_EQUAL_UINT32(2, device.consecutiveFailures());
    TEST_ASSERT_EQUAL_UINT64(0, device.lastAcceptedCounter());
    expectStage("decrypt", openStage(device, bad));
    TEST_ASSERT_FALSE(device.active());
}

// One rejection per stage on a fresh session: the count rises by one, no counter moves, the session survives, and the
// same counter is still accepted afterwards (it was never consumed).
static void test_every_stage_but_sessionCheck_counts_once_and_moves_no_counter(void)
{
    struct Case {
        const char *stage;
        Frame frame;
    };
    uint8_t plain[PLAINTEXT_BYTES];

    SecureChannel builder, peer;
    startPair(builder, peer);
    Frame good = sealed(peer, keepAlive(1));

    Case cases[10];
    size_t n = 0;
    Frame f = good;
    f.request_id = 7;
    cases[n++] = {"request_id", f};
    f = good;
    f.protocol_version = VER + 1;
    cases[n++] = {"version", f};
    f = good;
    f.body.secure.counter = 0;
    cases[n++] = {"counter_check", f};
    f = good;
    f.body.secure.ciphertext.size = CIPHERTEXT_BYTES - 1;
    cases[n++] = {"ciphertext_length", f};
    cases[n++] = {"decrypt", tampered(good)};
    memset(plain, 0, sizeof(plain));
    plain[0] = 0x08;
    plain[1] = 0x01; // authentic, but no 0x80 marker
    cases[n++] = {"padding", forge(plain, 1)};
    memset(plain, 0, sizeof(plain));
    plain[0] = 0xff;
    plain[1] = 0xff;
    plain[2] = PADDING_MARKER; // truncated varint
    cases[n++] = {"decode", forge(plain, 1)};
    SecureMessage sample = kynoplan_gnss_v1_SecureMessage_init_zero;
    sample.which_body = kynoplan_gnss_v1_SecureMessage_sample_tag;
    cases[n++] = {"direction", forgeMessage(sample, 1)};
    SecureMessage shortKey = revokeMarked();
    shortKey.body.revoke_enrollment.key_id.size = KEY_ID_BYTES - 1;
    cases[n++] = {"field_length", forgeMessage(shortKey, 1)};
    f = good;
    f.which_body = kynoplan_gnss_v1_Frame_get_capabilities_tag;
    cases[n++] = {"decode", f};

    for (size_t i = 0; i < n; i++) {
        SecureChannel device, client;
        startPair(device, client);
        TEST_ASSERT_EQUAL_STRING_MESSAGE(cases[i].stage, rejectStageName(openStage(device, cases[i].frame)), cases[i].stage);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, device.consecutiveFailures(), cases[i].stage);
        TEST_ASSERT_EQUAL_UINT64_MESSAGE(0, device.lastAcceptedCounter(), cases[i].stage);
        TEST_ASSERT_EQUAL_UINT64_MESSAGE(1, device.nextSendCounter(), cases[i].stage);
        TEST_ASSERT_TRUE_MESSAGE(device.active(), cases[i].stage);
        expectStage("none", openStage(device, good));
        TEST_ASSERT_EQUAL_UINT64(1, device.lastAcceptedCounter());
    }

    SecureChannel device, client;
    startPair(device, client);
    expectStage("session_check", openStage(device, withSession(good, SID + 1)));
    TEST_ASSERT_EQUAL_UINT32(0, device.consecutiveFailures());
}

// SPEC 12: an authentic message whose body this version does not know reaches the engine; the rejected output is
// zeroed so a caller cannot act on a half-decoded message.
static void test_open_passes_unknown_body_and_zeroes_rejected_output(void)
{
    SecureChannel device, client;
    startPair(device, client);
    uint8_t plain[PLAINTEXT_BYTES] = {0x08, 0x05, 0xc0, 0x06, 0x01, PADDING_MARKER}; // request_id 5, field 104 = 1
    SecureMessage out;
    RejectStage why = RejectStage::COUNT;
    TEST_ASSERT_TRUE(device.open(forge(plain, 1), out, why));
    TEST_ASSERT_EQUAL_UINT32(5, out.request_id);
    TEST_ASSERT_EQUAL(0, out.which_body);

    SecureMessage sample = kynoplan_gnss_v1_SecureMessage_init_zero;
    sample.request_id = 77;
    sample.which_body = kynoplan_gnss_v1_SecureMessage_sample_tag;
    sample.body.sample.seq = 3;
    TEST_ASSERT_FALSE(device.open(forgeMessage(sample, 2), out, why));
    expectStage("direction", why);
    TEST_ASSERT_EQUAL_UINT32(0, out.request_id);
    TEST_ASSERT_EQUAL(0, out.which_body);
    TEST_ASSERT_EQUAL_UINT32(0, out.body.sample.seq);
}

static void test_bodyAllowed_direction_table(void)
{
    const pb_size_t c2d[] = {
        kynoplan_gnss_v1_SecureMessage_start_stream_tag,      kynoplan_gnss_v1_SecureMessage_set_stream_rate_tag,
        kynoplan_gnss_v1_SecureMessage_get_stream_status_tag, kynoplan_gnss_v1_SecureMessage_stop_stream_tag,
        kynoplan_gnss_v1_SecureMessage_keep_alive_tag,        kynoplan_gnss_v1_SecureMessage_list_enrollments_tag,
        kynoplan_gnss_v1_SecureMessage_revoke_enrollment_tag, kynoplan_gnss_v1_SecureMessage_rotate_client_key_tag,
        kynoplan_gnss_v1_SecureMessage_end_session_tag,
    };
    const pb_size_t d2c[] = {
        kynoplan_gnss_v1_SecureMessage_session_established_tag,
        kynoplan_gnss_v1_SecureMessage_stream_status_tag,
        kynoplan_gnss_v1_SecureMessage_sample_tag,
        kynoplan_gnss_v1_SecureMessage_enrollments_tag,
        kynoplan_gnss_v1_SecureMessage_ack_tag,
        kynoplan_gnss_v1_SecureMessage_error_tag,
        kynoplan_gnss_v1_SecureMessage_session_ended_tag,
    };
    for (pb_size_t t : c2d) {
        TEST_ASSERT_TRUE(bodyAllowed(t, Direction::C2D));
        TEST_ASSERT_FALSE(bodyAllowed(t, Direction::D2C));
    }
    for (pb_size_t t : d2c) {
        TEST_ASSERT_TRUE(bodyAllowed(t, Direction::D2C));
        TEST_ASSERT_FALSE(bodyAllowed(t, Direction::C2D));
    }
    TEST_ASSERT_TRUE(bodyAllowed(0, Direction::C2D));
    TEST_ASSERT_TRUE(bodyAllowed(0, Direction::D2C));
}

static void test_open_without_session_is_sessionCheck(void)
{
    SecureChannel device, client;
    TEST_ASSERT_TRUE(client.begin(SID, VER, K_C2D, K_D2C, SecureChannel::Role::CLIENT));
    expectStage("session_check", openStage(device, sealed(client, keepAlive(1))));
    TEST_ASSERT_FALSE(device.active());
    uint8_t frame[SECURE_FRAME_BYTES];
    TEST_ASSERT_FALSE(device.seal(keepAlive(1), frame));
}

static void test_begin_refuses_zero_id_or_version_and_restarts_counters(void)
{
    SecureChannel device, client;
    TEST_ASSERT_FALSE(device.begin(0, VER, K_C2D, K_D2C));
    TEST_ASSERT_FALSE(device.active());
    TEST_ASSERT_FALSE(device.begin(SID, 0, K_C2D, K_D2C));
    TEST_ASSERT_FALSE(device.active());

    startPair(device, client);
    expectStage("none", openStage(device, sealed(client, keepAlive(1))));
    expectStage("decrypt", openStage(device, tampered(sealed(client, keepAlive(2)))));
    SecureMessage ack = kynoplan_gnss_v1_SecureMessage_init_zero;
    ack.which_body = kynoplan_gnss_v1_SecureMessage_ack_tag;
    uint8_t frame[SECURE_FRAME_BYTES];
    TEST_ASSERT_TRUE(device.seal(ack, frame));

    const uint8_t k2[16] = {0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00, 0x99, 0x88, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    TEST_ASSERT_TRUE(device.begin(SID + 1, VER, k2, k2));
    TEST_ASSERT_EQUAL_UINT32(SID + 1, device.sessionId());
    TEST_ASSERT_EQUAL_UINT64(1, device.nextSendCounter());
    TEST_ASSERT_EQUAL_UINT64(0, device.lastAcceptedCounter());
    TEST_ASSERT_EQUAL_UINT32(0, device.consecutiveFailures());
    TEST_ASSERT_FALSE(holdsKey(device, K_C2D));
    TEST_ASSERT_FALSE(holdsKey(device, K_D2C));
    TEST_ASSERT_TRUE(holdsKey(device, k2));
}

static void test_end_and_destructor_wipe_both_keys(void)
{
    SecureChannel device;
    TEST_ASSERT_TRUE(device.begin(SID, VER, K_C2D, K_D2C));
    TEST_ASSERT_TRUE(holdsKey(device, K_C2D)); // the scan sees a live key
    TEST_ASSERT_TRUE(holdsKey(device, K_D2C));
    device.end();
    TEST_ASSERT_FALSE(device.active());
    TEST_ASSERT_FALSE(holdsKey(device, K_C2D));
    TEST_ASSERT_FALSE(holdsKey(device, K_D2C));
    TEST_ASSERT_EQUAL_UINT32(0, device.sessionId());
    TEST_ASSERT_EQUAL_UINT64(0, device.nextSendCounter());

    alignas(SecureChannel) static uint8_t storage[sizeof(SecureChannel)];
    SecureChannel *ch = new (storage) SecureChannel();
    TEST_ASSERT_TRUE(ch->begin(SID, VER, K_C2D, K_D2C));
    TEST_ASSERT_TRUE(containsBytes(storage, sizeof(storage), K_C2D, 16));
    ch->~SecureChannel();
    TEST_ASSERT_FALSE(containsBytes(storage, sizeof(storage), K_C2D, 16));
    TEST_ASSERT_FALSE(containsBytes(storage, sizeof(storage), K_D2C, 16));
}

static void test_no_plaintext_left_in_scratch_after_seal_or_open(void)
{
    SecureChannel device, client;
    startPair(device, client);
    Frame f = sealed(client, revokeMarked());
    TEST_ASSERT_FALSE(containsBytes(&client, sizeof(client), MARK, sizeof(MARK)));
    SecureMessage out;
    RejectStage why = RejectStage::COUNT;
    TEST_ASSERT_TRUE(device.open(f, out, why));
    TEST_ASSERT_EQUAL_MEMORY(MARK, out.body.revoke_enrollment.key_id.bytes, sizeof(MARK));
    TEST_ASSERT_FALSE(containsBytes(&device, sizeof(device), MARK, sizeof(MARK)));

    // Also when the envelope decrypts and is then refused.
    SecureMessage marked = revokeMarked();
    marked.body.revoke_enrollment.key_id.size = KEY_ID_BYTES - 1;
    marked.body.revoke_enrollment.key_id.bytes[KEY_ID_BYTES - 1] = 0;
    expectStage("field_length", openStage(device, forgeMessage(marked, 5)));
    TEST_ASSERT_FALSE(containsBytes(&device, sizeof(device), MARK, KEY_ID_BYTES - 1));
}

// The flagged half of the unflagged probe: the mangled names it checks are the real symbols.
static void test_unflagged_probe_symbols_resolve_here(void)
{
    TEST_ASSERT_TRUE(&kpProbeUnpadMessage != nullptr);
    TEST_ASSERT_TRUE(&kpProbeEnvelopeNonce != nullptr);
}

void setup()
{
    initializeTestEnvironment();
    UNITY_BEGIN();
    RUN_TEST(test_padMessage_lengths_0_158_159_padded_160_refused_and_wiped);
    RUN_TEST(test_padMessage_in_place);
    RUN_TEST(test_unpadMessage_message_ending_in_zero_or_marker_survives);
    RUN_TEST(test_unpadMessage_refuses_all_zero_missing_marker_and_garbage_after_marker);
    RUN_TEST(test_seal_every_frame_constant_length_counters_from_1);
    RUN_TEST(test_sealed_frame_is_exactly_secureFrameBytes_of_negotiated_version);
    RUN_TEST(test_open_refuses_199_byte_v0_shaped_frame_at_version);
    RUN_TEST(test_open_accepts_first_counter_then_only_higher_with_gaps);
    RUN_TEST(test_open_refuses_counter_0_and_above_max_as_64_bit);
    RUN_TEST(test_seal_at_max_counter_then_ends_session_instead_of_exceeding);
    RUN_TEST(test_seal_refuses_other_direction_and_absent_body_without_spending_a_counter);
    RUN_TEST(test_three_consecutive_failures_end_session_and_wipe_keys);
    RUN_TEST(test_success_resets_failure_count);
    RUN_TEST(test_sessionCheck_mismatch_neither_counted_nor_resetting);
    RUN_TEST(test_every_stage_but_sessionCheck_counts_once_and_moves_no_counter);
    RUN_TEST(test_open_passes_unknown_body_and_zeroes_rejected_output);
    RUN_TEST(test_bodyAllowed_direction_table);
    RUN_TEST(test_open_without_session_is_sessionCheck);
    RUN_TEST(test_begin_refuses_zero_id_or_version_and_restarts_counters);
    RUN_TEST(test_end_and_destructor_wipe_both_keys);
    RUN_TEST(test_no_plaintext_left_in_scratch_after_seal_or_open);
    RUN_TEST(test_countUndecodable_counts_towards_the_failure_limit);
    RUN_TEST(test_unflagged_probe_symbols_resolve_here);
    exit(UNITY_END());
}

void loop() {}

#else // !KYNOPLAN_GNSS_STREAM

#include <unity.h>

void setUp(void) {}
void tearDown(void) {}

// The probes resolve to null unless the module objects are linked into this binary.
static void test_secure_channel_not_linked_without_flag(void)
{
    TEST_ASSERT_TRUE_MESSAGE(&kpProbeUnpadMessage == nullptr, "SecureChannel linked into an unflagged build");
    TEST_ASSERT_TRUE_MESSAGE(&kpProbeEnvelopeNonce == nullptr, "Transcripts linked into an unflagged build");
}

void setup()
{
    initializeTestEnvironment();
    UNITY_BEGIN();
    RUN_TEST(test_secure_channel_not_linked_without_flag);
    exit(UNITY_END());
}

void loop() {}

#endif // KYNOPLAN_GNSS_STREAM
