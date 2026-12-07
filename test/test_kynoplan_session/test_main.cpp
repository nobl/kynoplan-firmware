// Unit tests for the KynoPlan GNSS protocol dispatcher: ProtocolEngine and fillCapabilities() in
// src/modules/optional/KynoPlanGnss/ProtocolEngine.cpp, with the key schedule and dummy key of Handshake.cpp (SPEC 3.6-3.8,
// 4, 5, 6.4.2, 7, 8.4-8.7, 12 of kynoplan-protocol tag contract-v1.0). The engine runs against fakes of its platform
// interfaces (clock, entropy, phone transport, availability, haptics) and a real EnrollmentStore on in-memory storage;
// enrolled phones are seeded with EnrollmentStore::addSlot(), never through an enrollment flow. The client side of every
// v1 handshake and envelope (protocol_version 0x00010000, 201-byte secure frames) is built here with the real crypto, so
// a passing handshake proves both sides agree on H, C, both signatures, TH and the keys. The byte-exact fixture replays
// live in test_kynoplan_v1_wire and test_kynoplan_v1_enroll.
//
// Contract pinned here:
//  - SPEC 4 / 6.4.2 pre-session order: size and decode, then the version, then the body, then the 3.6 field lengths,
//    then the body's rules. GetCapabilities is answered for any protocol_version and changes nothing; every other
//    request (GetAuthorizationStatus included) needs protocol_version 0x00010000, else Error{VERSION_UNSUPPORTED} with
//    the range [0x00010000, 0x00010000], request_id echoed, before the body or a field length is looked at (v0's
//    version 1 too); an undecodable frame gets Error{MALFORMED} with request_id 0, a decoded frame with a bad field
//    length gets it with its own request_id; no body, a reserved v0 enrollment number (14-17, 22) or a device->client
//    body (a received Error included) gets UNSUPPORTED_MESSAGE at stage body; a secure frame without a session is
//    dropped silently; nothing is ever sent unprompted outside a session (no handshake expiry message; the session
//    timeout's only frame is SessionEnded{IDLE}, sealed in that session before its teardown, SPEC 8.8). Unhealthy
//    (begin() failed or never ran) or REBROADCAST_MODE refuse Hello, Auth, EnrollBegin and EnrollProof with
//    ERROR_UNAVAILABLE; NO_GNSS still allows a session;
//  - SPEC 6.4.2 EnrollBegin / EnrollProof beside a session (the transaction itself is test_kynoplan_v1_enroll): a
//    missing field is MALFORMED at presence, mode UNSPECIFIED at mode, an off-curve key at validate_point, a wrong
//    length at field_length, a field over its nanopb buffer at decode (request_id 0); a well-formed INITIAL Begin on an
//    enrolled device is ALREADY_ENROLLED, a Proof for no transaction ERROR_ENROLLMENT_EXPIRED. None of them stores,
//    counts a failure, or touches a live session or a pending handshake;
//  - SPEC 4.3 / 9.3 (contract v1.1 draft): available_fields is 2047 while setReceiverAccuracy(true) (the receiver
//    accepted GST this power session) and 511 otherwise, at every GetCapabilities, and a sample carries an epoch's
//    h/v_accuracy_dm only under the same state; the derivation and fixture bytes are test_kynoplan_accuracy;
//  - SPEC 8.4 / negative ciphertext_177: a secure frame too large for the Frame decode is, with a session live,
//    dropped silently and counted towards the 3-failure limit (the third ends the session); without one it is an
//    undecodable frame (MALFORMED, request_id 0);
//  - poll() asks for 10 s when nothing is due (the EnrollmentStore tick step, no 1 Hz idle wake), otherwise the nearest
//    handshake or session deadline;
//  - SPEC 7.1 / 7.4 handshake throttles, per BLE connection: the point validation (6.4.2 step 6) comes before the rate
//    limits, so an invalid-point Hello inside the spacing or after three failures is MALFORMED; a malformed Hello
//    (missing or wrong-length field, invalid point) gets MALFORMED and changes nothing, not even the 2 s spacing (7.1 /
//    10.4: the spacing runs from the accepted Hello; the phase-4 invalid-point spacing is reverted) and is not counted;
//    the 2 s spacing is measured from the last challenged Hello, so no idle time (2^31 ms and more) leaves it stuck; a
//    second Hello within 2 s gets RATE_LIMITED with the exact remaining wait and leaves the pending handshake alone; a
//    new Hello replaces the pending one without counting a failure; a ClientAuth with nothing pending or for another
//    (replaced) session_id gets AUTH_FAILED and neither discards nor counts against the pending handshake (7.1); three
//    failures (bad signature, unknown key, 10 s expiry) make every further Hello RATE_LIMITED with no
//    retry_after_ms - a close alone (LinkEvent::CLOSED, a ToRadio disconnect) keeps the count and the spacing, a
//    config restart (3.4, contract-v1.0.2) clears the count and keeps the spacing, a new connection (event or
//    generation) clears both;
//  - SPEC 7.1 unknown key_id: still challenged, and ClientAuth still costs exactly one verification - against the
//    fixed dummy key - before AUTH_FAILED, even when the signature is valid for the dummy key;
//  - SPEC 7.1/8.5 the 10 s handshake window ([0, 9999] ms accepted, 10000 refused) and SessionEstablished sealed with
//    d2c counter 1, echoing the ClientAuth request_id, under keys the client derives on its own;
//  - SPEC 5 / 8.3 / 8.4 / 9.7 session lifecycle: 30 s without a valid client envelope ends it (a valid envelope at
//    29 999 ms restarts the 30 s; the timeout seals SessionEnded{IDLE}, request_id 0, as the session's last envelope),
//    as do EndSession (Ack sealed first), a link event (no SessionEnded), three consecutive envelope
//    failures and counter exhaustion (no frame sent); afterwards the old envelopes are dropped silently and neither
//    keys nor TH nor the ephemeral private key remain in the engine. A replacing handshake keeps nothing of the old
//    session: its envelopes, failure count and retransmit cache are gone. A new Hello never touches the live session;
//  - SPEC 3.6b / 6.5 / 8.7 / 12 in-session requests: KeepAlive is acked (stream STOPPED), ListEnrollments marks the
//    caller, RevokeEnrollment (other, unknown, malformed, all-others, own key -> Ack then teardown, ERROR_STORAGE on a
//    failed write), RotateClientKey (valid signature over the 6.5 message with this session's TH accepted and the
//    caller's identity updated; bad signature, invalid point and collision refused), an unknown body answered with an
//    encrypted UNSUPPORTED_MESSAGE; Revoke and Rotate retried with the same request_id get the identical response under
//    the next counter without being executed again (proved by changing the store between the two), the cache holds
//    the last 4 such ids, and idempotent requests are executed again. A retried EndSession arrives after the session
//    ended and is dropped silently;
//  - review DEF-002: a factory reset latch, set from any task, is acted on at the engine's next main-loop entry: store
//    RAM and file wiped, the live session and its stream and a pending handshake ended, nothing sent; until then the
//    calling task has touched nothing;
//  - review IMP-006: begin() failing on a READ_ERROR load is retried from poll() 1 s later, each wait doubling up to
//    10 min, until a read works (healthy, same identity); a CORRUPT load is never retried;
//  - review DEF-402: a failed first identity write on a MISSING store is retried the same way until a write holds;
//  - review IMP-402: a ClientAuth without its signature is MALFORMED (6.4.2 step 6) before the availability check.
//
// Regressions guarded: discovery refused for an unknown version (a newer client could never learn the range);
// VERSION_UNSUPPORTED without its range; GetAuthorizationStatus re-exempted from the version check; the field-length
// check moved before the version (a v0 client then gets MALFORMED instead of the range); a reserved v0 enrollment body
// treated as known; an enrollment request that stores, counts a failure or disturbs a session or handshake before a
// transaction exists; the request_id of a garbled frame echoed; an Error sent to the device left unanswered; a
// malformed or rate-limited Hello moving the throttle or killing the pending handshake, an invalid-point Hello starting
// the spacing again or counted as a failure (three bad points would lock the connection); the 2 s window off by one or
// without retry_after_ms; a superseded Hello counted (three retries would lock the connection); a config restart
// keeping the failure count or clearing the spacing (contrary to fixture
// config_restart_resets_failures_keeps_hello_spacing), a close alone clearing either (DEF-101), or a new connection
// keeping them; a session timeout without SessionEnded{IDLE}, with it sealed after the
// teardown (never sent) or under another counter, or a SessionEnded on a link event; the unknown-key path
// skipping the verification (a timing oracle for enrollment) or trusting its result; the 10 s or 30 s boundary off by
// one or not wrap-safe; a session that survives its 3rd failure or counter exhaustion with its keys; a retransmitted
// Revoke/Rotate executed twice; the retransmit cache, the failure count or old keys surviving into the next session; a
// session or stream that keeps serving after a factory reset, or a reset wiping RAM on the BLE task (a data race); an
// oversize secure frame answered with a plaintext MALFORMED inside a session (an oracle) or not counted; the Hello spacing
// stored as a deadline (refusing Hellos for ~24.8 days after a long idle); point validation run before the throttles;
// the 1 Hz idle wake; a transient read error disabling the module until reboot, or its retry unbounded or extended to
// a corrupt file; a failed first identity write never retried; an absent ClientAuth signature answered UNAVAILABLE.
//
// Without KYNOPLAN_GNSS_STREAM (the default coverage env) the module is not compiled at all, so this suite runs one
// case instead: ProtocolEngine and Handshake must not be linked into an unflagged build (probed through mangled
// symbols, which the flagged suite proves resolve). That pins their flag-only guards; the regression guarded is the
// module creeping back into every unflagged env. The full suite runs in [env:coverage-kynoplan].
#include "Arduino.h" // declares setup()/loop() with the linkage the framework's main() calls
#include "TestUtil.h"

// Mangled names of kynoplan::fillCapabilities() (ProtocolEngine.cpp) and kynoplan::deriveSessionKeys() (Handshake.cpp).
extern "C" void kpProbeFillCapabilities() __asm__(
    "_ZN8kynoplan16fillCapabilitiesE30_kynoplan_gnss_v1_AvailabilityjR30_kynoplan_gnss_v1_Capabilities") __attribute__((weak));
extern "C" void kpProbeDeriveSessionKeys() __asm__("_ZN8kynoplan17deriveSessionKeysEPKhS1_S1_S1_PhS2_") __attribute__((weak));

#if defined(KYNOPLAN_GNSS_STREAM)
#include "modules/optional/KynoPlanGnss/ProtocolEngine.h"
#include <cstdlib>
#include <cstring>
#include <deque>
#include <memory>
#include <stdint.h>
#include <unity.h>
#include <vector>

using namespace kynoplan;

namespace
{
typedef kynoplan_gnss_v1_Frame Frame;
typedef kynoplan_gnss_v1_SecureMessage SecureMessage;
typedef std::vector<uint8_t> Bytes;

constexpr uint32_t T0 = 0xFFFFF000u; // every timer test crosses the 32-bit wrap
constexpr uint32_t CONN = 7;
constexpr uint32_t POLL_IDLE = 10000; // poll() with nothing due

class MemStorage : public EnrollmentStorage
{
  public:
    Bytes data;
    bool exists = false;
    bool failWrite = false;
    bool failRead = false;
    int writes = 0;
    int reads = 0;
    ReadStatus read(uint8_t *buf, size_t cap, size_t &n) override
    {
        n = 0;
        reads++;
        if (failRead)
            return ReadStatus::ERROR;
        if (!exists)
            return ReadStatus::MISSING;
        n = data.size() < cap ? data.size() : cap;
        memcpy(buf, data.data(), n);
        return ReadStatus::OK;
    }
    bool write(const uint8_t *buf, size_t len) override
    {
        if (failWrite)
            return false;
        data.assign(buf, buf + len);
        exists = true;
        writes++;
        return true;
    }
    bool remove() override
    {
        data.clear();
        exists = false;
        return true;
    }
};

struct FakeClock : Clock {
    uint32_t ms = T0;
    uint32_t nowMs() override { return ms; }
    uint32_t monotonicMs() override { return ms; }
    uint32_t unixTimeS() override { return 0; }
};

// Deterministic random bytes from a counter; real key pairs (the last private key is kept for the wipe checks).
// Scripted 4-byte draws, when queued, are used for the session_id draws first.
struct FakeEntropy : Entropy {
    uint32_t next = 0x01020304;
    bool fail = false;
    std::deque<uint32_t> sessionIds;
    uint8_t lastPriv[32] = {};
    bool random(uint8_t *out, size_t n) override
    {
        if (fail)
            return false;
        if (n == 4 && !sessionIds.empty()) {
            uint32_t v = sessionIds.front();
            sessionIds.pop_front();
            out[0] = v >> 24;
            out[1] = v >> 16;
            out[2] = v >> 8;
            out[3] = v;
            return true;
        }
        for (size_t i = 0; i < n; i++) {
            next = next * 1103515245u + 12345u;
            out[i] = (uint8_t)(next >> 16);
        }
        return true;
    }
    bool ephemeralKeyPair(uint8_t priv[32], uint8_t pub[65]) override
    {
        if (fail || !crypto::p256GenerateKeyPair(priv, pub))
            return false;
        memcpy(lastPriv, priv, 32);
        return true;
    }
};

struct FakeTransport : PhoneTransport {
    std::deque<Bytes> sent;
    bool up = true;
    bool linkUp() override { return up; }
    bool queueEmpty() override { return true; }
    bool sendFrame(const uint8_t *frame, size_t len) override
    {
        sent.emplace_back(frame, frame + len);
        return true;
    }
    uint32_t nodeNum() override { return 0x12345678; }
    bool hardwareId(uint8_t out[8]) override
    {
        memset(out, 0x1e, 8);
        return true;
    }
};

struct FakeStatus : DeviceStatus {
    Availability value = kynoplan_gnss_v1_Availability_AVAILABILITY_AVAILABLE;
    Availability availability() override { return value; }
};

struct FakeSignals : SignalOutput {
    void haptic(HapticCue) override {}
};

struct KeyPair {
    uint8_t priv[32];
    uint8_t pub[65];
    uint8_t keyId[8];
    void generate()
    {
        TEST_ASSERT_TRUE(crypto::p256GenerateKeyPair(priv, pub));
        shortKeyId(pub, keyId);
    }
};

struct Rig {
    MemStorage storage;
    EnrollmentStore store{storage};
    FakeClock clock;
    FakeEntropy entropy;
    FakeTransport transport;
    FakeStatus status;
    FakeSignals signals;
    KeyPair device;
    ProtocolEngine engine{store, clock, entropy, transport, status, signals};
};

std::unique_ptr<Rig> rig;

void enroll(const KeyPair &k, const char *label = "phone")
{
    EnrollmentSlot s = {};
    memcpy(s.clientPublicKey, k.pub, 65);
    memcpy(s.keyId, k.keyId, 8);
    s.labelLen = (uint8_t)strlen(label);
    memcpy(s.label, label, s.labelLen);
    s.enrolledUnixS = 1700000000u;
    TEST_ASSERT_EQUAL(EnrollResult::OK, rig->store.addSlot(s, false));
}

// A healthy engine whose store holds a fresh identity (begin() reloads it from the in-memory file).
void freshRig(bool begin = true)
{
    rig.reset(new Rig());
    rig->device.generate();
    TEST_ASSERT_EQUAL(LoadStatus::MISSING, rig->store.load());
    TEST_ASSERT_EQUAL(EnrollResult::OK, rig->store.setIdentity(rig->device.priv, rig->device.pub));
    if (begin)
        TEST_ASSERT_TRUE(rig->engine.begin());
}

void feed(const Bytes &b, uint32_t conn = CONN)
{
    rig->engine.onFrame(b.data(), b.size(), conn);
}

Bytes encode(const Frame &f)
{
    uint8_t buf[MAX_FRAME_BYTES];
    size_t len = 0;
    TEST_ASSERT_TRUE(encodeFrame(f, buf, sizeof(buf), len));
    return Bytes(buf, buf + len);
}

Frame frameOf(pb_size_t tag, uint32_t rid, uint32_t version = PROTOCOL_VERSION)
{
    Frame f = kynoplan_gnss_v1_Frame_init_zero;
    f.protocol_version = version;
    f.request_id = rid;
    f.which_body = tag;
    return f;
}

size_t sentCount()
{
    return rig->transport.sent.size();
}

Frame take()
{
    TEST_ASSERT_FALSE_MESSAGE(rig->transport.sent.empty(), "no frame sent");
    Bytes b = rig->transport.sent.front();
    rig->transport.sent.pop_front();
    Frame f;
    RejectStage why;
    TEST_ASSERT_TRUE(decodeFrame(b.data(), b.size(), f, why));
    return f;
}

void expectNothingSent()
{
    TEST_ASSERT_EQUAL_UINT32(0, sentCount());
}

void expectError(kynoplan_gnss_v1_ErrorCode code, uint32_t rid, uint32_t retryAfter = 0)
{
    Frame f = take();
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_error_tag, f.which_body);
    TEST_ASSERT_EQUAL_UINT32(PROTOCOL_VERSION, f.protocol_version);
    TEST_ASSERT_EQUAL_UINT32(rid, f.request_id);
    TEST_ASSERT_EQUAL(code, f.body.error.code);
    TEST_ASSERT_EQUAL_UINT32(retryAfter, f.body.error.retry_after_ms);
    TEST_ASSERT_TRUE(errorFieldsValid(f.body.error));
    expectNothingSent();
}

const char *stage()
{
    return rejectStageName(rig->engine.lastRejectStage());
}

// The client side of SPEC 7 and 8.
struct PeerClient {
    KeyPair key;
    KeyPair eph;
    uint8_t nonce[16];
    uint32_t sessionId = 0;
    uint8_t h[HELLO_TRANSCRIPT_BYTES];
    uint8_t c[CHALLENGE_TRANSCRIPT_BYTES];
    uint8_t devEph[65];
    uint8_t devNonce[16];
    uint8_t devSig[64];
    uint8_t th[32];
    uint8_t kC2d[16];
    uint8_t kD2c[16];
    SecureChannel ch;

    PeerClient()
    {
        key.generate();
        for (int i = 0; i < 16; i++)
            nonce[i] = (uint8_t)(0xA0 + i);
    }
};

Bytes helloFrame(PeerClient &cl, uint32_t rid = 21, uint32_t version = PROTOCOL_VERSION)
{
    cl.eph.generate();
    Frame f = frameOf(kynoplan_gnss_v1_Frame_client_hello_tag, rid, version);
    auto &h = f.body.client_hello;
    h.key_id.size = 8;
    memcpy(h.key_id.bytes, cl.key.keyId, 8);
    h.client_ephemeral_key.size = 65;
    memcpy(h.client_ephemeral_key.bytes, cl.eph.pub, 65);
    h.client_nonce.size = 16;
    memcpy(h.client_nonce.bytes, cl.nonce, 16);
    h.client_version_max = PROTOCOL_VERSION;
    return encode(f);
}

// Sends a Hello and checks the challenge like a client: signature against the device identity.
void hello(PeerClient &cl, uint32_t rid = 21)
{
    feed(helloFrame(cl, rid));
    Frame f = take();
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_device_challenge_tag, f.which_body);
    TEST_ASSERT_EQUAL_UINT32(rid, f.request_id);
    const auto &dc = f.body.device_challenge;
    TEST_ASSERT_NOT_EQUAL(0, dc.session_id);
    TEST_ASSERT_EQUAL_UINT32(HANDSHAKE_EXPIRES_MS, dc.expires_ms);
    cl.sessionId = dc.session_id;
    memcpy(cl.devEph, dc.device_ephemeral_key.bytes, 65);
    memcpy(cl.devNonce, dc.device_nonce.bytes, 16);
    memcpy(cl.devSig, dc.device_signature.bytes, 64);
    helloTranscript(cl.key.keyId, cl.eph.pub, cl.nonce, PROTOCOL_VERSION, cl.h);
    challengeTranscript(cl.sessionId, cl.devEph, cl.devNonce, PROTOCOL_VERSION, PROTOCOL_VERSION_MAX, 1, cl.c);
    uint8_t msg[AUTH_DEVICE_MESSAGE_BYTES];
    authDeviceMessage(rig->device.pub, cl.h, cl.c, msg);
    TEST_ASSERT_TRUE_MESSAGE(crypto::ecdsaVerify(rig->device.pub, msg, sizeof(msg), cl.devSig), "device signature");
}

// The handshake state of src (SecureChannel is not copyable).
void copyHandshake(PeerClient &dst, const PeerClient &src)
{
    dst.key = src.key;
    dst.eph = src.eph;
    memcpy(dst.nonce, src.nonce, sizeof(dst.nonce));
    dst.sessionId = src.sessionId;
    memcpy(dst.h, src.h, sizeof(dst.h));
    memcpy(dst.c, src.c, sizeof(dst.c));
    memcpy(dst.devEph, src.devEph, sizeof(dst.devEph));
    memcpy(dst.devNonce, src.devNonce, sizeof(dst.devNonce));
    memcpy(dst.devSig, src.devSig, sizeof(dst.devSig));
}

Bytes encodeMsg(const SecureMessage &m)
{
    uint8_t buf[MAX_SECURE_MESSAGE_BYTES];
    size_t len = 0;
    TEST_ASSERT_TRUE(encodeSecureMessage(m, buf, sizeof(buf), len));
    return Bytes(buf, buf + len);
}

// ClientAuth signed with signer over the message built for signerPub (the client's own key unless overridden).
Bytes authFrame(PeerClient &cl, uint32_t rid = 22, const uint8_t *signerPriv = nullptr, const uint8_t *signerPub = nullptr,
                uint8_t *sigOut = nullptr)
{
    const uint8_t *priv = signerPriv ? signerPriv : cl.key.priv;
    const uint8_t *pub = signerPub ? signerPub : cl.key.pub;
    uint8_t msg[AUTH_CLIENT_MESSAGE_BYTES];
    authClientMessage(rig->device.pub, pub, cl.h, cl.c, cl.devSig, msg);
    Frame f = frameOf(kynoplan_gnss_v1_Frame_client_auth_tag, rid);
    f.body.client_auth.session_id = cl.sessionId;
    f.body.client_auth.client_signature.size = 64;
    TEST_ASSERT_TRUE(crypto::ecdsaSign(priv, pub, msg, sizeof(msg), f.body.client_auth.client_signature.bytes));
    if (sigOut)
        memcpy(sigOut, f.body.client_auth.client_signature.bytes, 64);
    return encode(f);
}

SecureMessage openResponse(PeerClient &cl, uint64_t *counter = nullptr)
{
    Frame f = take();
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_secure_tag, f.which_body);
    if (counter)
        *counter = f.body.secure.counter;
    SecureMessage m;
    RejectStage why;
    TEST_ASSERT_TRUE_MESSAGE(cl.ch.open(f, m, why), rejectStageName(why));
    return m;
}

// Full handshake; afterwards the client channel holds the keys it derived itself.
void connect(PeerClient &cl, uint32_t authRid = 22)
{
    hello(cl);
    uint8_t sig[64];
    feed(authFrame(cl, authRid, nullptr, nullptr, sig));
    uint8_t z[32];
    TEST_ASSERT_TRUE(crypto::ecdh(cl.eph.priv, cl.devEph, z));
    transcriptHash(rig->device.pub, cl.key.pub, cl.h, cl.c, cl.devSig, sig, cl.th);
    TEST_ASSERT_TRUE(deriveSessionKeys(z, cl.nonce, cl.devNonce, cl.th, cl.kC2d, cl.kD2c));
    TEST_ASSERT_TRUE(cl.ch.begin(cl.sessionId, PROTOCOL_VERSION, cl.kC2d, cl.kD2c, SecureChannel::Role::CLIENT));
    uint64_t counter = 0;
    SecureMessage m = openResponse(cl, &counter);
    TEST_ASSERT_EQUAL_UINT64(1, counter);
    TEST_ASSERT_EQUAL_UINT32(authRid, m.request_id);
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_session_established_tag, m.which_body);
    TEST_ASSERT_EQUAL_UINT32(SESSION_TIMEOUT_MS, m.body.session_established.session_timeout_ms);
    TEST_ASSERT_EQUAL_UINT32(KEEPALIVE_INTERVAL_MS, m.body.session_established.keepalive_interval_ms);
    TEST_ASSERT_EQUAL_UINT64(MAX_COUNTER, m.body.session_established.max_counter);
    expectNothingSent();
    TEST_ASSERT_TRUE(rig->engine.sessionLive());
}

SecureMessage msgOf(pb_size_t tag, uint32_t rid)
{
    SecureMessage m = kynoplan_gnss_v1_SecureMessage_init_zero;
    m.request_id = rid;
    m.which_body = tag;
    return m;
}

Bytes sealed(PeerClient &cl, const SecureMessage &m)
{
    uint8_t frame[SECURE_FRAME_BYTES];
    TEST_ASSERT_TRUE(cl.ch.seal(m, frame));
    return Bytes(frame, frame + sizeof(frame));
}

// An authentic c2d envelope around arbitrary SecureMessage bytes, under the client channel's next counter.
Bytes forged(PeerClient &cl, const uint8_t *msg, size_t len)
{
    uint8_t plain[PLAINTEXT_BYTES];
    memcpy(plain, msg, len);
    TEST_ASSERT_TRUE(padMessage(plain, len, plain));
    uint64_t counter = cl.ch.nextSendCounter();
    cl.ch.setCountersForTest(counter + 1, cl.ch.lastAcceptedCounter());
    Frame f = frameOf(kynoplan_gnss_v1_Frame_secure_tag, 0);
    f.body.secure.session_id = cl.sessionId;
    f.body.secure.counter = counter;
    f.body.secure.ciphertext.size = CIPHERTEXT_BYTES;
    uint8_t nonce[CCM_NONCE_BYTES], aad[ENVELOPE_AAD_BYTES];
    envelopeNonce(Direction::C2D, cl.sessionId, counter, nonce);
    envelopeAad(PROTOCOL_VERSION, Direction::C2D, cl.sessionId, counter, aad);
    TEST_ASSERT_TRUE(
        crypto::aes128CcmEncrypt(cl.kC2d, nonce, aad, sizeof(aad), plain, PLAINTEXT_BYTES, f.body.secure.ciphertext.bytes));
    return encode(f);
}

void send(PeerClient &cl, const SecureMessage &m)
{
    feed(sealed(cl, m));
}

// Sends m and returns the single response.
SecureMessage request(PeerClient &cl, const SecureMessage &m, uint64_t *counter = nullptr)
{
    send(cl, m);
    SecureMessage r = openResponse(cl, counter);
    expectNothingSent();
    TEST_ASSERT_EQUAL_UINT32(m.request_id, r.request_id);
    return r;
}

// SPEC 8.8: the idle timeout's notice, a push sealed in the session under d2c counter `counter`, then nothing more.
void expectSessionEndedIdle(PeerClient &cl, uint64_t counter)
{
    uint64_t got = 0;
    SecureMessage m = openResponse(cl, &got);
    TEST_ASSERT_EQUAL_UINT64(counter, got);
    TEST_ASSERT_EQUAL_UINT32(0, m.request_id);
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_session_ended_tag, m.which_body);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SessionEndReason_SESSION_END_REASON_IDLE, m.body.session_ended.reason);
    expectNothingSent();
}

void expectAck(const SecureMessage &r)
{
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_ack_tag, r.which_body);
}

void expectSecureError(const SecureMessage &r, kynoplan_gnss_v1_ErrorCode code)
{
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_error_tag, r.which_body);
    TEST_ASSERT_EQUAL(code, r.body.error.code);
    TEST_ASSERT_TRUE(errorFieldsValid(r.body.error));
}

SecureMessage keepAlive(uint32_t rid)
{
    return msgOf(kynoplan_gnss_v1_SecureMessage_keep_alive_tag, rid);
}

SecureMessage revokeMsg(uint32_t rid, const uint8_t *keyId, bool allOthers = false)
{
    SecureMessage m = msgOf(kynoplan_gnss_v1_SecureMessage_revoke_enrollment_tag, rid);
    if (keyId) {
        m.body.revoke_enrollment.key_id.size = 8;
        memcpy(m.body.revoke_enrollment.key_id.bytes, keyId, 8);
    }
    m.body.revoke_enrollment.revoke_all_others = allOthers;
    return m;
}

SecureMessage rotateMsg(PeerClient &cl, uint32_t rid, const KeyPair &next)
{
    SecureMessage m = msgOf(kynoplan_gnss_v1_SecureMessage_rotate_client_key_tag, rid);
    auto &r = m.body.rotate_client_key;
    r.new_client_public_key.size = 65;
    memcpy(r.new_client_public_key.bytes, next.pub, 65);
    uint8_t msg[ROTATE_MESSAGE_BYTES];
    rotateMessage(rig->device.pub, cl.key.pub, next.pub, cl.th, msg);
    r.new_key_signature.size = 64;
    TEST_ASSERT_TRUE(crypto::ecdsaSign(next.priv, next.pub, msg, sizeof(msg), r.new_key_signature.bytes));
    return m;
}

kynoplan_gnss_v1_SessionState sessionState()
{
    feed(encode(frameOf(kynoplan_gnss_v1_Frame_get_authorization_status_tag, 99)));
    Frame f = take();
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_authorization_status_tag, f.which_body);
    return f.body.authorization_status.session_state;
}

bool engineHolds(const void *needle, size_t n)
{
    const uint8_t *h = reinterpret_cast<const uint8_t *>(&rig->engine);
    for (size_t i = 0; i + n <= sizeof(ProtocolEngine); i++)
        if (memcmp(h + i, needle, n) == 0)
            return true;
    return false;
}

// Ends the pending handshake of cl with one counted failure: a bad signature on the pending handshake (7.1, 7.4).
void failOnce(PeerClient &cl, uint32_t rid)
{
    Frame f = frameOf(kynoplan_gnss_v1_Frame_client_auth_tag, rid);
    f.body.client_auth.session_id = cl.sessionId;
    f.body.client_auth.client_signature.size = 64;
    memset(f.body.client_auth.client_signature.bytes, 0x11, 64);
    feed(encode(f));
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_AUTH_FAILED, rid);
    TEST_ASSERT_EQUAL_STRING("verify_signature", rejectStageName(rig->engine.lastRejectStage()));
}

void advance(uint32_t ms)
{
    rig->clock.ms += ms;
}

// Hand-written protobuf, so a bytes field can exceed its nanopb max_size (what a hostile client can send).
void putVarint(Bytes &b, uint64_t v)
{
    while (v >= 0x80) {
        b.push_back((uint8_t)(v | 0x80));
        v >>= 7;
    }
    b.push_back((uint8_t)v);
}

void putVarintField(Bytes &b, uint32_t field, uint64_t v)
{
    putVarint(b, (uint64_t)field << 3);
    putVarint(b, v);
}

void putBytesField(Bytes &b, uint32_t field, const Bytes &v)
{
    putVarint(b, (uint64_t)field << 3 | 2);
    putVarint(b, v.size());
    b.insert(b.end(), v.begin(), v.end());
}

// A Frame {protocol_version, request_id, body} around an already encoded body submessage.
Bytes rawFrame(pb_size_t bodyTag, uint32_t rid, const Bytes &body, uint32_t version = PROTOCOL_VERSION)
{
    Bytes f;
    putVarintField(f, kynoplan_gnss_v1_Frame_protocol_version_tag, version);
    putVarintField(f, kynoplan_gnss_v1_Frame_request_id_tag, rid);
    putBytesField(f, bodyTag, body);
    return f;
}

// A sealed 201-byte v1 secure frame with one byte appended to its ciphertext: 177 bytes, over the 176-byte nanopb
// buffer, so the Frame decode fails (negative ciphertext_177). The layout is fixed: every field present, fixed-width
// ids, protocol_version 0x00010000 as the 3-byte varint 80 80 04.
Bytes oversizeCiphertext(Bytes f)
{
    TEST_ASSERT_EQUAL_UINT32(SECURE_FRAME_BYTES, f.size());
    const uint8_t header[] = {0x08, 0x80, 0x80, 0x04, 0xf2, 0x01, 0xc1, 0x01, 0x0d};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(header, f.data(), sizeof(header));
    TEST_ASSERT_EQUAL_HEX8(0x1a, f[22]);
    TEST_ASSERT_EQUAL_HEX8(0xb0, f[23]);
    TEST_ASSERT_EQUAL_HEX8(0x01, f[24]);
    f[6] = 0xc2;  // SecureEnvelope length 193 -> 194
    f[23] = 0xb1; // ciphertext length 176 -> 177
    f.push_back(0x5a);
    return f;
}

// A well-formed EnrollBegin (6.4.2 steps 1-6 pass): a valid candidate key, a nonce, a label and mode INITIAL.
Frame enrollBeginFrame(uint32_t rid, uint32_t version = PROTOCOL_VERSION)
{
    KeyPair candidate;
    candidate.generate();
    Frame f = frameOf(kynoplan_gnss_v1_Frame_enroll_begin_tag, rid, version);
    auto &b = f.body.enroll_begin;
    b.client_public_key.size = 65;
    memcpy(b.client_public_key.bytes, candidate.pub, 65);
    b.client_nonce.size = 16;
    memset(b.client_nonce.bytes, 0x5c, 16);
    strcpy(b.label, "phone");
    b.mode = kynoplan_gnss_v1_EnrollmentMode_ENROLLMENT_MODE_INITIAL;
    return f;
}

// A well-formed EnrollProof for a transaction id no transaction has.
Frame enrollProofFrame(uint32_t rid, uint32_t version = PROTOCOL_VERSION)
{
    Frame f = frameOf(kynoplan_gnss_v1_Frame_enroll_proof_tag, rid, version);
    f.body.enroll_proof.transaction_id = 0x0badcafe;
    f.body.enroll_proof.client_signature.size = 64;
    memset(f.body.enroll_proof.client_signature.bytes, 0x44, 64);
    return f;
}

// Hand-written EnrollBegin / EnrollProof bodies, so a bytes field can exceed its nanopb buffer.
Bytes enrollBeginBody(size_t keyLen, size_t nonceLen)
{
    Bytes key(keyLen, 0x11), nonce(nonceLen, 0x22), body;
    key[0] = 0x04;
    putBytesField(body, kynoplan_gnss_v1_EnrollBegin_client_public_key_tag, key);
    putBytesField(body, kynoplan_gnss_v1_EnrollBegin_client_nonce_tag, nonce);
    putVarintField(body, kynoplan_gnss_v1_EnrollBegin_mode_tag, kynoplan_gnss_v1_EnrollmentMode_ENROLLMENT_MODE_INITIAL);
    return body;
}

Bytes enrollProofBody(size_t sigLen)
{
    Bytes body;
    putVarintField(body, kynoplan_gnss_v1_EnrollProof_transaction_id_tag, 0x0badcafe);
    putBytesField(body, kynoplan_gnss_v1_EnrollProof_client_signature_tag, Bytes(sigLen, 0x44));
    return body;
}

// Everything an enrollment request could have changed: slots, failure counter, file writes, handshake and session.
struct EngineState {
    size_t slots;
    uint32_t failures;
    int writes;
    bool pending;
    bool live;
};

EngineState engineState()
{
    return {rig->store.slotsUsed(), rig->engine.cooldownForTest().failures(), rig->storage.writes, rig->engine.handshakePending(),
            rig->engine.sessionLive()};
}

void expectSameState(const EngineState &before)
{
    const EngineState now = engineState();
    TEST_ASSERT_EQUAL_UINT32(before.slots, now.slots);
    TEST_ASSERT_EQUAL_UINT32(before.failures, now.failures);
    TEST_ASSERT_EQUAL(before.writes, now.writes);
    TEST_ASSERT_EQUAL(before.pending, now.pending);
    TEST_ASSERT_EQUAL(before.live, now.live);
}
} // namespace

void setUp(void)
{
    freshRig();
}
void tearDown(void)
{
    rig.reset();
    EnrollmentStore::setFactoryResetTarget(nullptr);
    EnrollmentStore::clearFactoryResetLatchForTest(); // process-wide, like the device's until-reboot latch
}

// ---- pre-session

static void test_getCapabilities_answered_for_any_version_with_x1_values(void)
{
    const uint32_t versions[] = {0, 1, 2, PROTOCOL_VERSION, 0x00010001, 0x00020000};
    for (uint32_t v : versions) {
        feed(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 0x01020304, v)));
        Frame f = take();
        TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_capabilities_tag, f.which_body);
        TEST_ASSERT_EQUAL_UINT32(0x01020304, f.request_id);
        TEST_ASSERT_EQUAL_UINT32(PROTOCOL_VERSION, f.protocol_version);
        const auto &c = f.body.capabilities;
        TEST_ASSERT_EQUAL_UINT32(PROTOCOL_VERSION, c.protocol_version_min);
        TEST_ASSERT_EQUAL_UINT32(PROTOCOL_VERSION, c.protocol_version_max);
        TEST_ASSERT_EQUAL_UINT32(3, c.supported_period_ms_count);
        TEST_ASSERT_EQUAL_UINT32(1000, c.supported_period_ms[0]);
        TEST_ASSERT_EQUAL_UINT32(2000, c.supported_period_ms[1]);
        TEST_ASSERT_EQUAL_UINT32(5000, c.supported_period_ms[2]);
        TEST_ASSERT_EQUAL(kynoplan_gnss_v1_RateEffect_RATE_EFFECT_DELIVERY_ONLY, c.rate_effect);
        TEST_ASSERT_EQUAL_UINT32(511, c.available_fields);
        TEST_ASSERT_EQUAL(kynoplan_gnss_v1_CryptoSuite_CRYPTO_SUITE_P256_HKDF_SHA256_AES128CCM, c.crypto_suite);
        TEST_ASSERT_EQUAL_UINT32(233, c.max_frame_bytes);
        TEST_ASSERT_EQUAL_UINT32(4, c.enrollment_slots_total);
        TEST_ASSERT_EQUAL(kynoplan_gnss_v1_Availability_AVAILABILITY_AVAILABLE, c.availability);
        TEST_ASSERT_EQUAL_UINT32(1000, c.receiver_native_period_ms);
        TEST_ASSERT_EQUAL_UINT32(2, c.enrollment_transports); // BLE
        TEST_ASSERT_TRUE(strlen(c.device_model) > 0 && strlen(c.device_model) <= 32);
        TEST_ASSERT_TRUE(strlen(c.firmware_version) > 0 && strlen(c.firmware_version) <= 40);
        expectNothingSent();
    }
    TEST_ASSERT_FALSE(rig->engine.handshakePending());
}

// SPEC 4.3 (v1.1): available_fields follows the receiver's GST answer of its current power session, at every read.
static void test_getCapabilities_availableFields_follow_receiver_accuracy(void)
{
    const bool accepted[] = {true, false, true};
    const uint32_t want[] = {2047, 511, 2047};
    for (size_t i = 0; i < 3; i++) {
        rig->engine.setReceiverAccuracy(accepted[i]);
        TEST_ASSERT_EQUAL_UINT32(want[i], rig->engine.availableFields());
        feed(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 7 + (uint32_t)i)));
        Frame f = take();
        TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_capabilities_tag, f.which_body);
        TEST_ASSERT_EQUAL_UINT32(want[i], f.body.capabilities.available_fields);
        expectNothingSent();
    }
}

// SPEC 9.3 (v1.1) through the engine: an epoch's receiver estimates reach the sealed sample only while the receiver
// accepted GST, with the same mask the Capabilities response advertises.
static void test_stream_sample_carries_estimates_only_while_receiver_accuracy_on(void)
{
    PeerClient cl;
    enroll(cl.key);
    connect(cl);
    SecureMessage start = msgOf(kynoplan_gnss_v1_SecureMessage_start_stream_tag, 40);
    start.body.start_stream.requested_period_ms = 1000;
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_stream_status_tag, request(cl, start).which_body);

    const bool accepted[] = {true, false};
    for (size_t i = 0; i < 2; i++) {
        advance(1000);
        rig->engine.setReceiverAccuracy(accepted[i]);
        GnssEpoch e = {};
        e.valid = e.hasGga = e.hasRmc = e.hasPosition = e.hasDate = true;
        e.utcTodMs = 36942000 + 1000 * (uint32_t)i;
        e.fixUtcMs = INT64_C(1780308942000) + 1000 * (int64_t)i;
        e.epochCounter = 1 + (uint32_t)i;
        e.deviceMsFirstByte = e.deviceMsComplete = rig->clock.ms;
        e.latE7 = 473769123;
        e.lonE7 = -1225012345;
        e.hasHAccuracy = e.hasVAccuracy = true;
        e.hAccuracyDm = 67;
        e.vAccuracyDm = 118;
        rig->engine.onEpoch(e);
        rig->engine.poll();
        SecureMessage m = openResponse(cl);
        TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_sample_tag, m.which_body);
        const auto &s = m.body.sample;
        TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NEW_FIX, s.kind);
        TEST_ASSERT_EQUAL(accepted[i], s.has_h_accuracy_dm);
        TEST_ASSERT_EQUAL(accepted[i], s.has_v_accuracy_dm);
        if (accepted[i]) {
            TEST_ASSERT_EQUAL_UINT32(67, s.h_accuracy_dm);
            TEST_ASSERT_EQUAL_UINT32(118, s.v_accuracy_dm);
        }
    }
}

static void test_getAuthorizationStatus_reports_slots_device_id_lockout_and_session(void)
{
    PeerClient cl;
    enroll(cl.key);
    feed(encode(frameOf(kynoplan_gnss_v1_Frame_get_authorization_status_tag, 5)));
    Frame f = take();
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_authorization_status_tag, f.which_body);
    TEST_ASSERT_EQUAL_UINT32(5, f.request_id);
    TEST_ASSERT_EQUAL_UINT32(PROTOCOL_VERSION, f.protocol_version);
    const auto &s = f.body.authorization_status;
    TEST_ASSERT_EQUAL_UINT32(1, s.slots_used);
    TEST_ASSERT_EQUAL_UINT32(4, s.slots_total);
    uint8_t devId[8];
    shortKeyId(rig->device.pub, devId);
    TEST_ASSERT_EQUAL_UINT32(8, s.device_id.size);
    TEST_ASSERT_EQUAL_MEMORY(devId, s.device_id.bytes, 8);
    TEST_ASSERT_EQUAL_UINT32(0, s.lockout_remaining_ms);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SessionState_SESSION_STATE_NONE, s.session_state);
    hello(cl);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SessionState_SESSION_STATE_HANDSHAKE, sessionState());
    feed(authFrame(cl));
    take();
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SessionState_SESSION_STATE_ESTABLISHED, sessionState());
}

// The version check of one refused frame: VERSION_UNSUPPORTED with the v1 range, request_id echoed, stage version.
static void expectVersionRefused(uint32_t rid)
{
    Frame f = take();
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_error_tag, f.which_body);
    TEST_ASSERT_EQUAL_UINT32(PROTOCOL_VERSION, f.protocol_version);
    TEST_ASSERT_EQUAL_UINT32(rid, f.request_id);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ErrorCode_ERROR_VERSION_UNSUPPORTED, f.body.error.code);
    TEST_ASSERT_EQUAL_UINT32(PROTOCOL_VERSION, f.body.error.supported_version_min);
    TEST_ASSERT_EQUAL_UINT32(PROTOCOL_VERSION, f.body.error.supported_version_max);
    TEST_ASSERT_TRUE(errorFieldsValid(f.body.error));
    TEST_ASSERT_EQUAL_STRING("version", stage());
    expectNothingSent();
}

// The version rule runs first, before the body and the field lengths are looked at: an unknown body, a v0-shaped
// frame with a wrong field length and every client body at another version (v0's 1 included) are
// VERSION_UNSUPPORTED; GetAuthorizationStatus is no longer exempt. Nothing changes state.
static void test_version_rule_every_request_but_getCapabilities_needs_v1_0_and_gets_the_range(void)
{
    PeerClient cl;
    enroll(cl.key);
    const EngineState before = engineState();
    const uint32_t bad[] = {0, 1, 2, 0x00010001, 0x00020000};
    for (uint32_t v : bad) {
        feed(helloFrame(cl, 31, v));
        expectVersionRefused(31);
        TEST_ASSERT_FALSE(rig->engine.handshakePending());

        feed(encode(frameOf(0, 32, v)));
        expectVersionRefused(32);
        feed(encode(frameOf(kynoplan_gnss_v1_Frame_get_authorization_status_tag, 33, v)));
        expectVersionRefused(33);
        feed(encode(enrollBeginFrame(34, v)));
        expectVersionRefused(34);
        feed(encode(enrollProofFrame(35, v)));
        expectVersionRefused(35);
        feed(encode(frameOf(kynoplan_gnss_v1_Frame_device_challenge_tag, 36, v)));
        expectVersionRefused(36);
        Frame shortSig = frameOf(kynoplan_gnss_v1_Frame_client_auth_tag, 37, v);
        shortSig.body.client_auth.client_signature.size = 63; // field_length at the right version
        feed(encode(shortSig));
        expectVersionRefused(37);
    }
    expectSameState(before);
    // A refused Hello does not occupy the 2 s spacing: version 0x00010000 right away is challenged.
    hello(cl);
}

static void test_undecodable_frame_malformed_with_request_id_0_bad_length_echoes_it(void)
{
    const Bytes truncated = {0x08, 0x01, 0x10, 0x84, 0x86}; // request_id varint cut off
    feed(truncated);
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED, 0);
    TEST_ASSERT_EQUAL_STRING("decode", stage());

    Bytes big(234, 0);
    feed(big);
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED, 0);
    TEST_ASSERT_EQUAL_STRING("frame_size", stage());

    Frame f = frameOf(kynoplan_gnss_v1_Frame_client_auth_tag, 0x0a0b0c);
    f.body.client_auth.client_signature.size = 63;
    feed(encode(f));
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED, 0x0a0b0c);
    TEST_ASSERT_EQUAL_STRING("field_length", stage());
    TEST_ASSERT_FALSE(rig->engine.handshakePending());
}

// 6.4.2 step 4: no body, a reserved v0 enrollment number (14-17, 22: nanopb skips it, so no body) or a device ->
// client body, Error included (6.4.1), is UNSUPPORTED_MESSAGE at stage body, request_id echoed.
static void test_unknown_reserved_and_device_to_client_bodies_unsupported(void)
{
    feed(encode(frameOf(0, 41)));
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_UNSUPPORTED_MESSAGE, 41);
    TEST_ASSERT_EQUAL_STRING("body", stage());
    const pb_size_t reserved[] = {14, 15, 16, 17, 22};
    for (pb_size_t t : reserved) {
        feed(rawFrame(t, 40 + t, Bytes{0x08, 0x01}));
        expectError(kynoplan_gnss_v1_ErrorCode_ERROR_UNSUPPORTED_MESSAGE, 40 + t);
        TEST_ASSERT_EQUAL_STRING("body", stage());
    }
    const pb_size_t deviceBodies[] = {
        kynoplan_gnss_v1_Frame_capabilities_tag,     kynoplan_gnss_v1_Frame_authorization_status_tag,
        kynoplan_gnss_v1_Frame_device_challenge_tag, kynoplan_gnss_v1_Frame_enroll_challenge_tag,
        kynoplan_gnss_v1_Frame_enroll_status_tag,    kynoplan_gnss_v1_Frame_enroll_result_tag};
    for (pb_size_t t : deviceBodies) {
        feed(encode(frameOf(t, 42)));
        expectError(kynoplan_gnss_v1_ErrorCode_ERROR_UNSUPPORTED_MESSAGE, 42);
        TEST_ASSERT_EQUAL_STRING("body", stage());
    }
    Frame e = frameOf(kynoplan_gnss_v1_Frame_error_tag, 43);
    e.body.error.code = kynoplan_gnss_v1_ErrorCode_ERROR_UNSUPPORTED_MESSAGE;
    feed(encode(e));
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_UNSUPPORTED_MESSAGE, 43);
    TEST_ASSERT_EQUAL_STRING("body", stage());
}

static void test_secure_frame_without_session_dropped_silently(void)
{
    PeerClient cl;
    uint8_t k[16] = {1};
    TEST_ASSERT_TRUE(cl.ch.begin(0x1234, PROTOCOL_VERSION, k, k, SecureChannel::Role::CLIENT));
    send(cl, keepAlive(3));
    expectNothingSent();
    TEST_ASSERT_EQUAL_STRING("session_check", stage());
}

// Nothing unsolicited outside a session (3.8): the handshake expiry sends nothing; the only timer frame is the session
// timeout's SessionEnded{IDLE} (8.8), sealed in that session (d2c counter 2 after SessionEstablished) before its keys go.
static void test_timers_send_only_sessionEnded_idle_in_the_session(void)
{
    PeerClient a, b;
    enroll(a.key);
    enroll(b.key);
    connect(a);
    advance(HELLO_MIN_INTERVAL_MS);
    hello(b);
    for (int i = 0; i < 40; i++) {
        advance(1000);
        rig->engine.poll();
    }
    TEST_ASSERT_FALSE(rig->engine.sessionLive());
    TEST_ASSERT_FALSE(rig->engine.handshakePending());
    expectSessionEndedIdle(a, 2);
}

static void test_unhealthy_or_rebroadcast_refuses_handshake_and_enrollment_no_gnss_allows(void)
{
    PeerClient cl;
    freshRig(false); // begin() never ran: fail closed
    enroll(cl.key);
    feed(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 1)));
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_Availability_AVAILABILITY_UNSPECIFIED, take().body.capabilities.availability);
    feed(helloFrame(cl, 2));
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_UNAVAILABLE, 2);
    TEST_ASSERT_EQUAL_STRING("availability", stage());
    feed(encode(enrollBeginFrame(3)));
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_UNAVAILABLE, 3);
    TEST_ASSERT_EQUAL_STRING("availability", stage());

    freshRig();
    enroll(cl.key);
    rig->status.value = kynoplan_gnss_v1_Availability_AVAILABILITY_REBROADCAST_MODE;
    feed(helloFrame(cl, 4));
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_UNAVAILABLE, 4);
    Frame a = frameOf(kynoplan_gnss_v1_Frame_client_auth_tag, 5);
    a.body.client_auth.client_signature.size = 64;
    feed(encode(a));
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_UNAVAILABLE, 5);
    feed(encode(enrollProofFrame(6)));
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_UNAVAILABLE, 6);
    TEST_ASSERT_FALSE(rig->engine.handshakePending());

    rig->status.value = kynoplan_gnss_v1_Availability_AVAILABILITY_NO_GNSS;
    connect(cl);
}

// 6.4.2 steps 5-7 for EnrollBegin / EnrollProof beside a live session and a pending handshake: a missing field is
// MALFORMED at presence, mode UNSPECIFIED at mode, an off-curve key at validate_point, a wrong length at field_length;
// a well-formed INITIAL Begin is ALREADY_ENROLLED at mode_precondition and a Proof for no transaction EXPIRED. Every answer
// echoes the request_id and nothing changes: no slot, no failure counted, no write, the session and the pending
// handshake untouched. The fixture rows of the same rules are replayed in test_kynoplan_v1_enroll.
static void test_enroll_begin_and_proof_refused_without_state_change(void)
{
    PeerClient a, b;
    enroll(a.key);
    enroll(b.key);
    connect(a);
    advance(HELLO_MIN_INTERVAL_MS);
    hello(b);
    const EngineState before = engineState();

    feed(encode(enrollBeginFrame(11)));
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_ALREADY_ENROLLED, 11);
    TEST_ASSERT_EQUAL_STRING("mode_precondition", stage());
    feed(encode(enrollProofFrame(12)));
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_ENROLLMENT_EXPIRED, 12);
    TEST_ASSERT_EQUAL_STRING("transaction", stage());

    struct Case {
        Frame f;
        const char *stage;
    };
    Case cases[] = {{enrollBeginFrame(13), "presence"},     {enrollBeginFrame(14), "presence"},
                    {enrollBeginFrame(15), "mode"},         {enrollBeginFrame(16), "validate_point"},
                    {enrollBeginFrame(17), "field_length"}, {enrollProofFrame(18), "presence"},
                    {enrollProofFrame(19), "presence"},     {enrollProofFrame(20), "field_length"}};
    cases[0].f.body.enroll_begin.client_public_key.size = 0;
    cases[1].f.body.enroll_begin.client_nonce.size = 0;
    cases[2].f.body.enroll_begin.mode = kynoplan_gnss_v1_EnrollmentMode_ENROLLMENT_MODE_UNSPECIFIED;
    cases[3].f.body.enroll_begin.client_public_key.bytes[64] ^= 0x01;
    cases[4].f.body.enroll_begin.client_nonce.size = 15;
    cases[5].f.body.enroll_proof.transaction_id = 0;
    cases[6].f.body.enroll_proof.client_signature.size = 0;
    cases[7].f.body.enroll_proof.client_signature.size = 63;
    for (const Case &c : cases) {
        feed(encode(c.f));
        expectError(kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED, c.f.request_id);
        TEST_ASSERT_EQUAL_STRING(c.stage, stage());
    }
    expectSameState(before);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SessionState_SESSION_STATE_ESTABLISHED, sessionState());
    expectAck(request(a, keepAlive(21)));
    feed(authFrame(b, 22)); // the pending handshake still completes
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_secure_tag, take().which_body);
}

static Availability capabilitiesAvailability()
{
    feed(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 1)));
    return take().body.capabilities.availability;
}

// Steps the clock along what poll() reports until untilMs after t0; the offsets from t0 at which the store was read.
static std::vector<uint32_t> pollReads(uint32_t t0, uint32_t untilMs)
{
    std::vector<uint32_t> at;
    int reads = rig->storage.reads;
    while (rig->clock.ms - t0 < untilMs) {
        const uint32_t n = rig->engine.poll();
        if (rig->storage.reads != reads)
            at.push_back(rig->clock.ms - t0);
        reads = rig->storage.reads;
        const uint32_t left = untilMs - (rig->clock.ms - t0);
        advance(n == 0 ? 1 : n < left ? n : left);
    }
    return at;
}

// Review IMP-006: a READ_ERROR from begin() (the filesystem failed to read an existing file) may be transient, so poll()
// runs begin() again 1 s later, each wait doubling (2, 4, ... 512 s) up to 10 min, the engine failing closed (UNSPECIFIED,
// nothing sent) meanwhile; the first retry that reads the file makes it healthy again with the identity it had. A CORRUPT
// file is final: never read again, the engine stays UNSPECIFIED. Regressions: a one-off read error disabling the module
// until a reboot, a retry on every poll (flash and CPU), or a retried CORRUPT load.
static void test_read_error_load_retried_from_poll_with_backoff_corrupt_never(void)
{
    rig->storage.failRead = true;
    const uint32_t t0 = rig->clock.ms;
    TEST_ASSERT_FALSE(rig->engine.begin());
    TEST_ASSERT_EQUAL(LoadStatus::READ_ERROR, rig->store.lastLoadStatus());
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_Availability_AVAILABILITY_UNSPECIFIED, capabilitiesAvailability());
    const std::vector<uint32_t> at = pollReads(t0, 1623000 + 1);
    const uint32_t want[] = {1000, 3000, 7000, 15000, 31000, 63000, 127000, 255000, 511000, 1023000, 1623000};
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(sizeof(want) / sizeof(want[0]), at.size(), "retries");
    for (size_t i = 0; i < at.size(); i++)
        TEST_ASSERT_EQUAL_UINT32(want[i], at[i]);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_Availability_AVAILABILITY_UNSPECIFIED, capabilitiesAvailability());
    expectNothingSent();

    rig->storage.failRead = false; // the next retry, 600 s after the last, reads the file
    pollReads(t0, 2223000 - 1);
    TEST_ASSERT_EQUAL(LoadStatus::READ_ERROR, rig->store.lastLoadStatus());
    pollReads(t0, 2223000 + 1);
    TEST_ASSERT_EQUAL(LoadStatus::OK, rig->store.lastLoadStatus());
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_Availability_AVAILABILITY_AVAILABLE, capabilitiesAvailability());
    TEST_ASSERT_EQUAL_MEMORY(rig->device.pub, rig->store.identityPublic(), 65);
    PeerClient cl;
    enroll(cl.key);
    connect(cl);

    freshRig();
    rig->storage.data[10] ^= 0x01;
    const uint32_t t1 = rig->clock.ms;
    TEST_ASSERT_FALSE(rig->engine.begin());
    TEST_ASSERT_EQUAL(LoadStatus::CORRUPT, rig->store.lastLoadStatus());
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, pollReads(t1, 30 * 60 * 1000).size(), "a CORRUPT load was retried");
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_Availability_AVAILABILITY_UNSPECIFIED, capabilitiesAvailability());
}

// Review DEF-402: on a MISSING store (first boot, the boot after a factory reset) begin() mints the identity and writes
// it; a write that fails leaves the store MISSING with no identity. poll() retries that like a READ_ERROR (1 s, then
// doubling), so the first write that holds makes the engine healthy with the identity persisted, without a reboot.
// Regression: a failed first identity write keeping the module at AVAILABILITY_UNSPECIFIED until the next reboot.
static void test_failed_first_identity_write_retried_from_poll(void)
{
    rig.reset(new Rig());
    rig->storage.failWrite = true;
    const uint32_t t0 = rig->clock.ms;
    TEST_ASSERT_FALSE(rig->engine.begin());
    TEST_ASSERT_EQUAL(LoadStatus::MISSING, rig->store.lastLoadStatus());
    TEST_ASSERT_FALSE(rig->store.hasIdentity());
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_Availability_AVAILABILITY_UNSPECIFIED, capabilitiesAvailability());
    const std::vector<uint32_t> failing = pollReads(t0, 3000 + 1);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(2, failing.size(), "retried at 1 s and 3 s while the write fails");
    TEST_ASSERT_EQUAL_UINT32(1000, failing[0]);
    TEST_ASSERT_EQUAL_UINT32(3000, failing[1]);
    TEST_ASSERT_EQUAL_INT(0, rig->storage.writes);

    rig->storage.failWrite = false; // the next retry, 4 s after the last, writes the identity
    const std::vector<uint32_t> at = pollReads(t0, 7000 + 1);
    TEST_ASSERT_EQUAL_UINT32(1, at.size());
    TEST_ASSERT_EQUAL_UINT32(7000, at[0]);
    TEST_ASSERT_EQUAL_INT(1, rig->storage.writes);
    TEST_ASSERT_TRUE(rig->store.hasIdentity());
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_Availability_AVAILABILITY_AVAILABLE, capabilitiesAvailability());
    EnrollmentStore reread(rig->storage);
    TEST_ASSERT_EQUAL(LoadStatus::OK, reread.load());
    TEST_ASSERT_TRUE(reread.hasIdentity());
    TEST_ASSERT_EQUAL_MEMORY_MESSAGE(rig->store.identityPublic(), reread.identityPublic(), 65, "the identity persisted");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, pollReads(rig->clock.ms, 30 * 60 * 1000).size(), "healthy: no further retry");
}

// Review IMP-402, SPEC 6.4.2: the presence check (step 6) precedes availability (step 7), so a ClientAuth without its
// signature is MALFORMED at field_length also on an unhealthy (CORRUPT store) device. Regression: an absent signature
// answered ERROR_UNAVAILABLE because the availability check ran first.
static void test_client_auth_without_signature_malformed_before_availability(void)
{
    rig->storage.data[10] ^= 0x01;
    TEST_ASSERT_FALSE(rig->engine.begin());
    TEST_ASSERT_EQUAL(LoadStatus::CORRUPT, rig->store.lastLoadStatus());
    feed(encode(frameOf(kynoplan_gnss_v1_Frame_client_auth_tag, 31))); // session_id and signature absent
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED, 31);
    TEST_ASSERT_EQUAL_STRING("field_length", stage());
    Frame a = frameOf(kynoplan_gnss_v1_Frame_client_auth_tag, 32);
    a.body.client_auth.client_signature.size = 64;
    feed(encode(a));
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_UNAVAILABLE, 32);
    TEST_ASSERT_EQUAL_STRING("availability", stage());
}

// Review DEF-002: a factory reset latched from another task (NodeDB::factoryReset() on the BLE task) touches nothing
// there; the engine's next main-loop entry (poll) wipes the store's RAM and file and ends the live session, its stream
// and a pending handshake. Afterwards the old session's envelopes are dropped silently and a Hello is refused.
static void test_factory_reset_tears_down_session_stream_and_handshake_on_next_poll(void)
{
    PeerClient cl, other;
    enroll(cl.key);
    connect(cl);
    SecureMessage start = msgOf(kynoplan_gnss_v1_SecureMessage_start_stream_tag, 40);
    start.body.start_stream.requested_period_ms = 1000;
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_stream_status_tag, request(cl, start).which_body);
    TEST_ASSERT_TRUE(rig->engine.wantsReceiverAwake());
    advance(HELLO_MIN_INTERVAL_MS);
    hello(other); // a second phone's handshake, pending beside the live session
    TEST_ASSERT_TRUE(rig->engine.handshakePending());

    EnrollmentStore::setFactoryResetTarget(&rig->store);
    EnrollmentStore::onFactoryReset();
    TEST_ASSERT_TRUE_MESSAGE(rig->store.hasIdentity(), "RAM wiped on the calling task");
    TEST_ASSERT_TRUE(rig->engine.sessionLive());

    rig->engine.poll();
    TEST_ASSERT_FALSE_MESSAGE(rig->engine.sessionLive(), "session survives the reset");
    TEST_ASSERT_FALSE_MESSAGE(rig->engine.wantsReceiverAwake(), "stream survives the reset");
    TEST_ASSERT_FALSE(rig->engine.handshakePending());
    TEST_ASSERT_FALSE(rig->store.hasIdentity());
    TEST_ASSERT_EQUAL_UINT32(0, rig->store.slotsUsed());
    TEST_ASSERT_FALSE(rig->storage.exists);
    expectNothingSent();
    send(cl, keepAlive(41));
    expectNothingSent();
    advance(HELLO_MIN_INTERVAL_MS);
    feed(helloFrame(other, 42));
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_UNAVAILABLE, 42);
    // No new identity before the reboot completes the reset: a restarted engine fails closed and writes nothing.
    TEST_ASSERT_FALSE(rig->engine.begin());
    TEST_ASSERT_FALSE(rig->store.hasIdentity());
    TEST_ASSERT_FALSE(rig->storage.exists);
}

// ---- handshake

static void test_hello_missing_field_or_invalid_point_malformed_without_state_change(void)
{
    PeerClient cl;
    enroll(cl.key);
    Bytes good = helloFrame(cl, 51);
    Frame f;
    RejectStage why;
    TEST_ASSERT_TRUE(decodeFrame(good.data(), good.size(), f, why));
    Frame missing = f;
    missing.body.client_hello.client_nonce.size = 0;
    feed(encode(missing));
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED, 51);
    TEST_ASSERT_FALSE(rig->engine.handshakePending());
    // A pending handshake survives a malformed Hello (missing field or refused point).
    hello(cl, 52);
    uint32_t sid = cl.sessionId;
    advance(HELLO_MIN_INTERVAL_MS);
    feed(encode(missing));
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED, 51);
    Frame offCurve = f;
    offCurve.body.client_hello.client_ephemeral_key.bytes[64] ^= 0x01;
    feed(encode(offCurve));
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED, 51);
    TEST_ASSERT_EQUAL_STRING("validate_point", stage());
    TEST_ASSERT_TRUE(rig->engine.handshakePending());
    feed(authFrame(cl));
    TEST_ASSERT_EQUAL_UINT32(sid, cl.sessionId);
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_secure_tag, take().which_body);
}

static void test_hello_rate_limit_one_per_2s_with_exact_retry_after_pending_untouched(void)
{
    PeerClient cl;
    enroll(cl.key);
    hello(cl, 1);
    PeerClient first;
    copyHandshake(first, cl);

    advance(1);
    feed(helloFrame(cl, 2));
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_RATE_LIMITED, 2, HELLO_MIN_INTERVAL_MS - 1);
    TEST_ASSERT_EQUAL_STRING("rate_limit", stage());
    advance(HELLO_MIN_INTERVAL_MS - 2); // 1999 ms after the first
    feed(helloFrame(cl, 3));
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_RATE_LIMITED, 3, 1);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SessionState_SESSION_STATE_HANDSHAKE, sessionState());

    // The rate-limited Hellos left the first handshake intact: it still authenticates.
    feed(authFrame(first));
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_secure_tag, take().which_body);
    TEST_ASSERT_TRUE(rig->engine.sessionLive());

    advance(1); // exactly 2000 ms after the first
    hello(cl, 4);
}

static void test_new_hello_replaces_pending_without_counting_a_failure(void)
{
    PeerClient cl;
    enroll(cl.key);
    uint32_t first = 0;
    for (int i = 0; i < 5; i++) { // four replacements would be a lockout if counted
        hello(cl, 60 + i);
        if (i == 0)
            first = cl.sessionId;
        advance(HELLO_MIN_INTERVAL_MS);
    }
    PeerClient old;
    copyHandshake(old, cl);
    old.sessionId = first;
    feed(authFrame(old, 70));
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_AUTH_FAILED, 70);
    TEST_ASSERT_EQUAL_STRING("handshake_state", stage());
    // 7.1: a ClientAuth for a replaced handshake neither discards nor counts against the pending one.
    TEST_ASSERT_TRUE(rig->engine.handshakePending());
    TEST_ASSERT_EQUAL_UINT32(0, rig->engine.helloFailuresForTest());
    advance(HELLO_MIN_INTERVAL_MS);
    connect(cl);
}

// SPEC 3.4 / 7.1 / 7.4 (contract-v1.0.2, fixture config_restart_resets_failures_keeps_hello_spacing): a close without
// a new connection or config restart (a ToRadio disconnect) keeps the count and the spacing (DEF-101); a config restart
// clears the count but keeps the spacing of the last accepted Hello; a new connection clears both.
static void test_three_failures_lock_hello_close_keeps_both_config_restart_clears_count_connection_clears_both(void)
{
    using LE = ProtocolEngine::LinkEvent;
    for (LE clears : {LE::CONFIG_RESTART, LE::NEW_CONNECTION}) {
        freshRig();
        PeerClient cl;
        enroll(cl.key);
        for (int i = 0; i < 3; i++) {
            hello(cl, 80 + i);
            failOnce(cl, 90 + i);
            if (i == 1)
                rig->engine.onLinkEvent(LE::CLOSED); // a close alone: keeps the count
            advance(HELLO_MIN_INTERVAL_MS);
        }
        feed(helloFrame(cl, 99));
        expectError(kynoplan_gnss_v1_ErrorCode_ERROR_RATE_LIMITED, 99, 0);
        rig->engine.onLinkEvent(LE::CLOSED);
        advance(60000);
        feed(helloFrame(cl, 100));
        expectError(kynoplan_gnss_v1_ErrorCode_ERROR_RATE_LIMITED, 100, 0);
        TEST_ASSERT_FALSE(rig->engine.handshakePending());
        // Discovery is never rate-limited.
        feed(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 101)));
        TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_capabilities_tag, take().which_body);

        // Both events clear the count; the spacing of an accepted Hello survives a close.
        rig->engine.onLinkEvent(clears);
        TEST_ASSERT_EQUAL_UINT32(0, rig->engine.helloFailuresForTest());
        hello(cl, 102);
        advance(1);
        rig->engine.onLinkEvent(LE::CLOSED);
        feed(helloFrame(cl, 103));
        expectError(kynoplan_gnss_v1_ErrorCode_ERROR_RATE_LIMITED, 103, HELLO_MIN_INTERVAL_MS - 1);
        rig->engine.onLinkEvent(clears);
        if (clears == LE::NEW_CONNECTION) {
            connect(cl); // 1 ms after the accepted Hello: the spacing went with the connection
            continue;
        }
        // v1.0.2: a config restart keeps it, measured from the accepted Hello, up to the last millisecond.
        feed(helloFrame(cl, 104));
        expectError(kynoplan_gnss_v1_ErrorCode_ERROR_RATE_LIMITED, 104, HELLO_MIN_INTERVAL_MS - 1);
        advance(HELLO_MIN_INTERVAL_MS - 2);
        feed(helloFrame(cl, 105));
        expectError(kynoplan_gnss_v1_ErrorCode_ERROR_RATE_LIMITED, 105, 1);
        TEST_ASSERT_EQUAL_UINT32(0, rig->engine.helloFailuresForTest()); // a refused Hello is not a failure
        advance(1);
        connect(cl);
    }
}

// Two failures stay below the limit; a new connection generation (without the close event) also starts clean.
static void test_failure_count_is_per_connection_generation(void)
{
    PeerClient cl;
    enroll(cl.key);
    for (int i = 0; i < 2; i++) {
        hello(cl, 110 + i);
        failOnce(cl, 120 + i);
        advance(HELLO_MIN_INTERVAL_MS);
    }
    hello(cl, 112);
    failOnce(cl, 122);
    advance(HELLO_MIN_INTERVAL_MS);
    feed(helloFrame(cl, 113));
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_RATE_LIMITED, 113, 0);
    feed(helloFrame(cl, 114), CONN + 1);
    Frame f = take();
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_device_challenge_tag, f.which_body);
}

static void test_handshake_window_9999_accepted(void)
{
    PeerClient cl;
    enroll(cl.key);
    hello(cl);
    advance(HANDSHAKE_EXPIRES_MS - 1);
    TEST_ASSERT_EQUAL_UINT32(1, rig->engine.poll());
    feed(authFrame(cl));
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_secure_tag, take().which_body);
}

static void test_handshake_expires_at_10000_and_expiry_counts_as_failure(void)
{
    PeerClient cl;
    enroll(cl.key);
    for (int i = 0; i < 3; i++) {
        hello(cl, 130 + i);
        advance(HANDSHAKE_EXPIRES_MS);
        if (i == 0) {
            feed(authFrame(cl, 140)); // late ClientAuth
            expectError(kynoplan_gnss_v1_ErrorCode_ERROR_AUTH_FAILED, 140);
        } else {
            TEST_ASSERT_EQUAL_UINT32(POLL_IDLE, rig->engine.poll());
        }
        TEST_ASSERT_FALSE(rig->engine.handshakePending());
    }
    // Three expiries = 3 failures: the late Auth found nothing pending, so that expiry counted once, not twice.
    feed(helloFrame(cl, 150));
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_RATE_LIMITED, 150, 0);
}

// SPEC 7.1: an unknown key_id is challenged, and ClientAuth verifies once, against the dummy key, then fails.
static void test_unknown_key_challenged_verifies_dummy_then_auth_failed(void)
{
    PeerClient stranger; // not enrolled
    PeerClient other;
    enroll(other.key);
    hello(stranger);
    uint32_t before = rig->engine.clientVerifiesForTest();
    feed(authFrame(stranger, 160));
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_AUTH_FAILED, 160);
    TEST_ASSERT_EQUAL_STRING("unknown_key", stage());
    TEST_ASSERT_EQUAL_UINT32(before + 1, rig->engine.clientVerifiesForTest());
    TEST_ASSERT_EQUAL_MEMORY(HANDSHAKE_DUMMY_KEY, rig->engine.lastVerifyKeyForTest(), 65);
    TEST_ASSERT_TRUE(crypto::p256PublicKeyValid(HANDSHAKE_DUMMY_KEY, 65));

    // A signature that verifies against the dummy key (private key 1) still fails. An engine that trusted the dummy
    // verification would continue past the unknown-key check with no slot and crash here instead of answering.
    advance(HELLO_MIN_INTERVAL_MS);
    hello(stranger);
    uint8_t one[32] = {};
    one[31] = 1;
    feed(authFrame(stranger, 161, one, HANDSHAKE_DUMMY_KEY));
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_AUTH_FAILED, 161);
    TEST_ASSERT_FALSE(rig->engine.sessionLive());

    // The enrolled key costs the same single verification, against its own key.
    advance(HELLO_MIN_INTERVAL_MS);
    rig->engine.onLinkEvent(ProtocolEngine::LinkEvent::NEW_CONNECTION);
    before = rig->engine.clientVerifiesForTest();
    connect(other);
    TEST_ASSERT_EQUAL_UINT32(before + 1, rig->engine.clientVerifiesForTest());
    TEST_ASSERT_EQUAL_MEMORY(other.key.pub, rig->engine.lastVerifyKeyForTest(), 65);
}

static void test_known_key_bad_signature_auth_failed(void)
{
    PeerClient cl, impostor;
    enroll(cl.key);
    hello(cl);
    feed(authFrame(cl, 170, impostor.key.priv, impostor.key.pub));
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_AUTH_FAILED, 170);
    TEST_ASSERT_EQUAL_STRING("verify_signature", stage());
    TEST_ASSERT_FALSE(rig->engine.handshakePending());
    TEST_ASSERT_FALSE(rig->engine.sessionLive());
}

static void test_session_id_redrawn_when_zero_or_equal_to_live(void)
{
    PeerClient a, b;
    enroll(a.key);
    enroll(b.key);
    rig->entropy.sessionIds = {0, 0x11111111};
    connect(a);
    TEST_ASSERT_EQUAL_UINT32(0x11111111, a.sessionId);
    advance(HELLO_MIN_INTERVAL_MS);
    rig->entropy.sessionIds = {0x11111111, 0x22222222};
    hello(b);
    TEST_ASSERT_EQUAL_UINT32(0x22222222, b.sessionId);
}

static void test_rng_failure_internal_error_no_pending(void)
{
    PeerClient cl;
    enroll(cl.key);
    rig->entropy.fail = true;
    feed(helloFrame(cl, 7));
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_INTERNAL, 7);
    TEST_ASSERT_FALSE(rig->engine.handshakePending());
}

// ---- session lifecycle

static void test_session_established_and_ephemeral_private_key_wiped(void)
{
    PeerClient cl;
    enroll(cl.key);
    connect(cl, 0x00abcdef);
    TEST_ASSERT_FALSE(engineHolds(rig->entropy.lastPriv, 32));
    TEST_ASSERT_TRUE(engineHolds(cl.kD2c, 16)); // the scan can see the live keys
}

static void test_keepAlive_acked_and_unknown_body_encrypted_unsupported(void)
{
    PeerClient cl;
    enroll(cl.key);
    connect(cl);
    expectAck(request(cl, keepAlive(200)));
    // request_id 201, then field 50 (a body v1.0 does not define) as an empty message.
    const uint8_t unknown[] = {0x08, 201, 0x01, 0x92, 0x03, 0x00};
    feed(forged(cl, unknown, sizeof(unknown)));
    SecureMessage r = openResponse(cl);
    TEST_ASSERT_EQUAL_UINT32(201, r.request_id);
    expectSecureError(r, kynoplan_gnss_v1_ErrorCode_ERROR_UNSUPPORTED_MESSAGE);
    TEST_ASSERT_EQUAL_STRING("body", stage());
    TEST_ASSERT_TRUE(rig->engine.sessionLive());
}

static void test_session_ends_30s_after_last_valid_envelope(void)
{
    PeerClient cl;
    enroll(cl.key);
    connect(cl);
    advance(SESSION_TIMEOUT_MS - 1);
    TEST_ASSERT_EQUAL_UINT32(1, rig->engine.poll());
    expectAck(request(cl, keepAlive(1))); // restarts the 30 s
    advance(SESSION_TIMEOUT_MS - 1);
    rig->engine.poll();
    TEST_ASSERT_TRUE(rig->engine.sessionLive());
    // An envelope that fails to open does not restart the timer.
    Bytes bad = sealed(cl, keepAlive(2));
    bad[bad.size() - 1] ^= 0x01;
    feed(bad);
    expectNothingSent();
    advance(1);
    rig->engine.poll();
    TEST_ASSERT_FALSE(rig->engine.sessionLive());
    expectSessionEndedIdle(cl, 3); // after SessionEstablished (1) and the Ack (2)
    send(cl, keepAlive(3));
    expectNothingSent();
    TEST_ASSERT_EQUAL_STRING("session_check", stage());
    TEST_ASSERT_FALSE(engineHolds(cl.kD2c, 16));
}

// Idle, poll() asks for the 10 s store tick and nothing sooner (no 1 Hz wake); otherwise the nearest deadline.
static void test_poll_returns_nearest_deadline_idle_10000(void)
{
    TEST_ASSERT_EQUAL_UINT32(POLL_IDLE, rig->engine.poll());
    advance(0x80000000u);
    TEST_ASSERT_EQUAL_UINT32(POLL_IDLE, rig->engine.poll());
    PeerClient cl;
    enroll(cl.key);
    connect(cl);
    advance(SESSION_TIMEOUT_MS - 400);
    TEST_ASSERT_EQUAL_UINT32(400, rig->engine.poll());
    advance(1);
    PeerClient b;
    enroll(b.key);
    hello(b);
    TEST_ASSERT_EQUAL_UINT32(399, rig->engine.poll());
    advance(399);
    TEST_ASSERT_EQUAL_UINT32(9601, rig->engine.poll()); // session gone, handshake 9601 ms away
    TEST_ASSERT_FALSE(rig->engine.sessionLive());
    TEST_ASSERT_TRUE(rig->engine.handshakePending());
}

static void test_endSession_acks_first_then_tears_down_and_wipes(void)
{
    PeerClient cl;
    enroll(cl.key);
    connect(cl);
    uint64_t counter = 0;
    expectAck(request(cl, msgOf(kynoplan_gnss_v1_SecureMessage_end_session_tag, 300), &counter));
    TEST_ASSERT_EQUAL_UINT64(2, counter);
    TEST_ASSERT_FALSE(rig->engine.sessionLive());
    TEST_ASSERT_FALSE(engineHolds(cl.kD2c, 16));
    TEST_ASSERT_FALSE(engineHolds(cl.kC2d, 16));
    TEST_ASSERT_FALSE(engineHolds(cl.th, 32));
    // The retry of a lost EndSession Ack finds no session (keys gone): dropped silently, nothing re-executed.
    send(cl, msgOf(kynoplan_gnss_v1_SecureMessage_end_session_tag, 300));
    expectNothingSent();
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SessionState_SESSION_STATE_NONE, sessionState());
}

// Every link event ends the session and the pending handshake without a SessionEnded (8.8: IDLE only at the timeout).
static void test_link_events_end_session_and_pending_handshake(void)
{
    using LE = ProtocolEngine::LinkEvent;
    for (LE ev : {LE::CLOSED, LE::CONFIG_RESTART, LE::NEW_CONNECTION}) {
        freshRig();
        PeerClient a, b;
        enroll(a.key);
        enroll(b.key);
        connect(a);
        advance(HELLO_MIN_INTERVAL_MS);
        hello(b);
        rig->engine.onLinkEvent(ev);
        expectNothingSent();
        TEST_ASSERT_FALSE(rig->engine.sessionLive());
        TEST_ASSERT_FALSE(rig->engine.handshakePending());
        TEST_ASSERT_FALSE(engineHolds(a.kD2c, 16));
        send(a, keepAlive(1));
        expectNothingSent();
        feed(authFrame(b, 5));
        expectError(kynoplan_gnss_v1_ErrorCode_ERROR_AUTH_FAILED, 5);
    }
}

static void test_three_consecutive_envelope_failures_end_session(void)
{
    PeerClient cl;
    enroll(cl.key);
    connect(cl);
    for (int i = 0; i < 3; i++) {
        TEST_ASSERT_TRUE(rig->engine.sessionLive());
        Bytes bad = sealed(cl, keepAlive(10 + i));
        bad[40] ^= 0x01;
        feed(bad);
        expectNothingSent();
        TEST_ASSERT_EQUAL_STRING("decrypt", stage());
    }
    TEST_ASSERT_FALSE(rig->engine.sessionLive());
    TEST_ASSERT_FALSE(engineHolds(cl.kD2c, 16));
    TEST_ASSERT_FALSE(engineHolds(cl.th, 32));
    send(cl, keepAlive(20));
    expectNothingSent();
}

// 8.3: at max_counter the device seals once more, then ends the session instead of sending.
static void test_counter_exhaustion_ends_session_without_sending(void)
{
    PeerClient cl;
    enroll(cl.key);
    connect(cl);
    SecureChannel &ch = rig->engine.channelForTest();
    ch.setCountersForTest(MAX_COUNTER, ch.lastAcceptedCounter());
    uint64_t counter = 0;
    expectAck(request(cl, keepAlive(1), &counter));
    TEST_ASSERT_EQUAL_UINT64(MAX_COUNTER, counter);
    send(cl, keepAlive(2));
    expectNothingSent();
    TEST_ASSERT_FALSE(rig->engine.sessionLive());
    TEST_ASSERT_FALSE(engineHolds(cl.th, 32));
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SessionState_SESSION_STATE_NONE, sessionState());
}

static void test_new_hello_during_session_leaves_it_live(void)
{
    PeerClient a, b;
    enroll(a.key);
    enroll(b.key);
    connect(a);
    advance(HELLO_MIN_INTERVAL_MS);
    hello(b);
    expectAck(request(a, keepAlive(5)));
    failOnce(b, 6);
    expectAck(request(a, keepAlive(7)));
}

// A replacing handshake keeps nothing: old envelopes, the failure count and the retransmit cache are gone.
static void test_replaced_session_keeps_no_state(void)
{
    PeerClient a, b, victim;
    enroll(a.key);
    enroll(b.key);
    enroll(victim.key);
    connect(a);
    expectAck(request(a, revokeMsg(77, victim.key.keyId)));
    Bytes bad = sealed(a, keepAlive(8));
    bad[40] ^= 0x01;
    feed(bad);
    feed(bad);
    TEST_ASSERT_EQUAL_UINT32(2, rig->engine.channelForTest().consecutiveFailures());

    advance(HELLO_MIN_INTERVAL_MS);
    connect(b);
    TEST_ASSERT_EQUAL_UINT32(0, rig->engine.channelForTest().consecutiveFailures());
    TEST_ASSERT_FALSE(engineHolds(a.kD2c, 16));
    send(a, keepAlive(9));
    expectNothingSent();
    TEST_ASSERT_EQUAL_STRING("session_check", stage());
    // request_id 77 is not in the new session's cache: the Revoke runs and finds nothing.
    expectSecureError(request(b, revokeMsg(77, victim.key.keyId)), kynoplan_gnss_v1_ErrorCode_ERROR_UNKNOWN_KEY);
    // One failure in the new session does not end it (no count carried over).
    feed(bad);
    expectAck(request(b, keepAlive(10)));
}

// ---- in-session requests

static void test_listEnrollments_reports_slots_and_marks_caller(void)
{
    PeerClient cl, other;
    enroll(other.key, "tablet");
    enroll(cl.key, "Hündin-Pixel8"); // UTF-8 label survives
    connect(cl);
    SecureMessage r = request(cl, msgOf(kynoplan_gnss_v1_SecureMessage_list_enrollments_tag, 400));
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_enrollments_tag, r.which_body);
    TEST_ASSERT_EQUAL_UINT32(2, r.body.enrollments.enrollments_count);
    const auto &e0 = r.body.enrollments.enrollments[0];
    const auto &e1 = r.body.enrollments.enrollments[1];
    TEST_ASSERT_EQUAL_MEMORY(other.key.keyId, e0.key_id.bytes, 8);
    TEST_ASSERT_EQUAL_STRING("tablet", e0.label);
    TEST_ASSERT_FALSE(e0.is_caller);
    TEST_ASSERT_EQUAL_MEMORY(cl.key.keyId, e1.key_id.bytes, 8);
    TEST_ASSERT_EQUAL_STRING("Hündin-Pixel8", e1.label);
    TEST_ASSERT_TRUE(e1.is_caller);
    TEST_ASSERT_EQUAL_UINT32(1700000000u, e1.enrolled_unix_s);
}

static void test_revoke_other_unknown_malformed_and_storage_failure(void)
{
    PeerClient cl, other, third;
    enroll(cl.key);
    enroll(other.key);
    enroll(third.key);
    connect(cl);
    expectAck(request(cl, revokeMsg(1, other.key.keyId)));
    TEST_ASSERT_NULL(rig->store.find(other.key.keyId));
    expectSecureError(request(cl, revokeMsg(2, other.key.keyId)), kynoplan_gnss_v1_ErrorCode_ERROR_UNKNOWN_KEY);
    expectSecureError(request(cl, revokeMsg(3, nullptr)), kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED);
    rig->storage.failWrite = true;
    expectSecureError(request(cl, revokeMsg(4, third.key.keyId)), kynoplan_gnss_v1_ErrorCode_ERROR_STORAGE);
    TEST_ASSERT_NOT_NULL(rig->store.find(third.key.keyId));
    TEST_ASSERT_TRUE(rig->engine.sessionLive());
}

static void test_revoke_all_others_keeps_caller_and_session(void)
{
    PeerClient cl, a, b;
    enroll(a.key);
    enroll(cl.key);
    enroll(b.key);
    connect(cl);
    expectAck(request(cl, revokeMsg(5, nullptr, true)));
    TEST_ASSERT_EQUAL_UINT32(1, rig->store.slotsUsed());
    TEST_ASSERT_NOT_NULL(rig->store.find(cl.key.keyId));
    TEST_ASSERT_TRUE(rig->engine.sessionLive());
}

static void test_self_revoke_acks_then_ends_session(void)
{
    PeerClient cl;
    enroll(cl.key);
    connect(cl);
    expectAck(request(cl, revokeMsg(6, cl.key.keyId)));
    TEST_ASSERT_NULL(rig->store.find(cl.key.keyId));
    TEST_ASSERT_FALSE(rig->engine.sessionLive());
    TEST_ASSERT_FALSE(engineHolds(cl.kD2c, 16));
    send(cl, revokeMsg(6, cl.key.keyId)); // the retry: no session any more
    expectNothingSent();
}

static void test_rotate_accepted_updates_caller_refuses_bad_signature_point_and_collision(void)
{
    PeerClient cl, other;
    enroll(cl.key, "mine");
    enroll(other.key);
    connect(cl);
    KeyPair next;
    next.generate();

    SecureMessage forged = rotateMsg(cl, 1, next);
    forged.body.rotate_client_key.new_key_signature.bytes[10] ^= 0x01;
    expectSecureError(request(cl, forged), kynoplan_gnss_v1_ErrorCode_ERROR_AUTH_FAILED);
    SecureMessage offCurve = rotateMsg(cl, 2, next);
    offCurve.body.rotate_client_key.new_client_public_key.bytes[64] ^= 0x01;
    expectSecureError(request(cl, offCurve), kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED);
    expectSecureError(request(cl, rotateMsg(cl, 3, other.key)), kynoplan_gnss_v1_ErrorCode_ERROR_KEY_ID_COLLISION);
    TEST_ASSERT_NOT_NULL(rig->store.find(cl.key.keyId));

    expectAck(request(cl, rotateMsg(cl, 4, next)));
    TEST_ASSERT_NULL(rig->store.find(cl.key.keyId));
    const EnrollmentSlot *s = rig->store.find(next.keyId);
    TEST_ASSERT_NOT_NULL(s);
    TEST_ASSERT_EQUAL_MEMORY(next.pub, s->clientPublicKey, 65);
    TEST_ASSERT_EQUAL_UINT8(4, s->labelLen);
    TEST_ASSERT_TRUE(rig->engine.sessionLive());
    // The session now speaks for the new key: it is the caller in the list, and a second rotation is signed over it.
    SecureMessage r = request(cl, msgOf(kynoplan_gnss_v1_SecureMessage_list_enrollments_tag, 5));
    for (pb_size_t i = 0; i < r.body.enrollments.enrollments_count; i++)
        TEST_ASSERT_EQUAL(memcmp(r.body.enrollments.enrollments[i].key_id.bytes, next.keyId, 8) == 0,
                          r.body.enrollments.enrollments[i].is_caller);
    memcpy(&cl.key, &next, sizeof(KeyPair));
    KeyPair third;
    third.generate();
    expectAck(request(cl, rotateMsg(cl, 6, third)));
    TEST_ASSERT_NOT_NULL(rig->store.find(third.keyId));
}

// 8.7: a repeated Revoke/Rotate request_id gets the identical response under the next counter, not re-executed.
static void test_retransmit_cache_repeats_revoke_and_rotate_without_reexecuting(void)
{
    PeerClient cl, victim;
    enroll(cl.key);
    enroll(victim.key);
    connect(cl);

    uint64_t c1 = 0, c2 = 0;
    SecureMessage first = request(cl, revokeMsg(500, victim.key.keyId), &c1);
    expectAck(first);
    enroll(victim.key); // a re-execution would revoke it again
    int writes = rig->storage.writes;
    SecureMessage again = request(cl, revokeMsg(500, victim.key.keyId), &c2);
    TEST_ASSERT_EQUAL_UINT64(c1 + 1, c2);
    TEST_ASSERT_TRUE(encodeMsg(first) == encodeMsg(again));
    TEST_ASSERT_NOT_NULL(rig->store.find(victim.key.keyId));
    TEST_ASSERT_EQUAL(writes, rig->storage.writes);

    // A cached error is repeated too, even though the key exists now.
    PeerClient ghost;
    expectSecureError(request(cl, revokeMsg(501, ghost.key.keyId)), kynoplan_gnss_v1_ErrorCode_ERROR_UNKNOWN_KEY);
    enroll(ghost.key);
    expectSecureError(request(cl, revokeMsg(501, ghost.key.keyId)), kynoplan_gnss_v1_ErrorCode_ERROR_UNKNOWN_KEY);
    TEST_ASSERT_NOT_NULL(rig->store.find(ghost.key.keyId));

    KeyPair next;
    next.generate();
    SecureMessage rot = rotateMsg(cl, 502, next);
    expectAck(request(cl, rot, &c1));
    writes = rig->storage.writes;
    // Re-executed, the old signature no longer matches the (rotated) caller key and the new key_id collides.
    expectAck(request(cl, rot, &c2));
    TEST_ASSERT_EQUAL_UINT64(c1 + 1, c2);
    TEST_ASSERT_EQUAL(writes, rig->storage.writes);

    // The same request_id with another body is a different request.
    SecureMessage list = request(cl, msgOf(kynoplan_gnss_v1_SecureMessage_list_enrollments_tag, 500));
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_enrollments_tag, list.which_body);
}

// ---- review remediation: undecodable steps and secure frames, throttle order and wrap

// SPEC 8.4 / negative.json ciphertext_177: an oversize secure frame fails the Frame decode, so it never reaches the
// channel. With a session live it is still a secure frame: dropped silently, counted towards the 3-failure limit, and
// the third ends the session. Without a session it is an undecodable pre-session frame: Error{MALFORMED}, request_id 0.
static void test_oversize_secure_frame_in_session_dropped_silently_and_counted(void)
{
    PeerClient none;
    uint8_t k[16] = {1};
    TEST_ASSERT_TRUE(none.ch.begin(0x1234, PROTOCOL_VERSION, k, k, SecureChannel::Role::CLIENT));
    feed(oversizeCiphertext(sealed(none, keepAlive(1))));
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED, 0);
    TEST_ASSERT_EQUAL_STRING("decode", stage());

    PeerClient cl;
    enroll(cl.key);
    connect(cl);
    for (uint32_t i = 1; i <= 2; i++) {
        feed(oversizeCiphertext(sealed(cl, keepAlive(30 + i))));
        expectNothingSent();
        TEST_ASSERT_EQUAL_STRING("decode", stage());
        TEST_ASSERT_EQUAL_UINT32(i, rig->engine.channelForTest().consecutiveFailures());
        TEST_ASSERT_TRUE(rig->engine.sessionLive());
    }
    expectAck(request(cl, keepAlive(33))); // a valid envelope resets the count
    TEST_ASSERT_EQUAL_UINT32(0, rig->engine.channelForTest().consecutiveFailures());
    for (int i = 0; i < 3; i++) {
        feed(oversizeCiphertext(sealed(cl, keepAlive(40 + i))));
        expectNothingSent();
    }
    TEST_ASSERT_FALSE(rig->engine.sessionLive());
    TEST_ASSERT_FALSE(engineHolds(cl.kD2c, 16));
}

// SPEC 3.6 / 6.4.2: an EnrollBegin or EnrollProof field over its nanopb buffer (67-byte key, 17-byte nonce, 65-byte
// signature) fails the decode: Error{MALFORMED} with request_id 0 (undecodable), whatever the version, since decode
// comes first. A 66-byte key still fits the padded nanopb struct (PB_BYTES_ARRAY_T(65) is 68 bytes), so it decodes and
// is refused at field_length with its request_id echoed - at v1.0 only: the same frame at v0's version 1 is
// VERSION_UNSUPPORTED (version before field lengths). Nothing is counted or stored: an unauthenticated frame never
// moves the failure counter.
static void test_oversize_enrollment_field_malformed_at_decode_or_field_length_nothing_counted(void)
{
    struct Case {
        pb_size_t tag;
        size_t keyLen, nonceLen, sigLen;
        const char *stage;
        uint32_t rid;
    };
    const Case cases[] = {{kynoplan_gnss_v1_Frame_enroll_begin_tag, 66, 16, 0, "field_length", 201},
                          {kynoplan_gnss_v1_Frame_enroll_begin_tag, 67, 16, 0, "decode", 0},
                          {kynoplan_gnss_v1_Frame_enroll_begin_tag, 65, 17, 0, "decode", 0},
                          {kynoplan_gnss_v1_Frame_enroll_proof_tag, 0, 0, 65, "decode", 0}};
    const EngineState before = engineState();
    for (const Case &c : cases) {
        const Bytes body =
            c.tag == kynoplan_gnss_v1_Frame_enroll_begin_tag ? enrollBeginBody(c.keyLen, c.nonceLen) : enrollProofBody(c.sigLen);
        feed(rawFrame(c.tag, 201, body));
        TEST_ASSERT_EQUAL_STRING(c.stage, stage());
        expectError(kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED, c.rid);
    }
    feed(rawFrame(kynoplan_gnss_v1_Frame_enroll_begin_tag, 202, enrollBeginBody(67, 16), 1));
    TEST_ASSERT_EQUAL_STRING("decode", stage());
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED, 0);
    feed(rawFrame(kynoplan_gnss_v1_Frame_enroll_begin_tag, 203, enrollBeginBody(66, 16), 1));
    expectVersionRefused(203);
    expectSameState(before);
}

// SPEC 7.4 spacing measured from the last answered Hello, not as a stored deadline: 2^31 + 1 ms after the 2 s window
// closed a deadline compare would read the window as still ahead (the far side of the 32-bit wrap) and refuse the
// Hello for another ~24.8 days. No poll() runs in between, as on an idle link.
static void test_hello_spacing_not_stuck_after_2_31_ms_idle(void)
{
    PeerClient cl;
    enroll(cl.key);
    hello(cl, 1);
    advance(HELLO_MIN_INTERVAL_MS + 0x80000000u + 1);
    hello(cl, 2);
    advance(1); // the new Hello started a new window
    feed(helloFrame(cl, 3));
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_RATE_LIMITED, 3, HELLO_MIN_INTERVAL_MS - 1);
}

// SPEC 6.4.2 step 6 before step 7, 7.1: point validation is part of a well-formed Hello, so it comes before the rate
// limits. Inside the 2 s spacing and after three failures an invalid-point Hello gets MALFORMED (stage validate_point),
// leaves the pending handshake alone and moves no throttle: a valid Hello right after it still gets the spacing's exact
// remaining wait. Kills the earlier throttles-first order (RATE_LIMITED for an off-curve point).
static void test_hello_point_validated_before_the_rate_limits(void)
{
    PeerClient cl, bad;
    enroll(cl.key);
    Bytes b = helloFrame(bad, 7);
    Frame f;
    RejectStage why;
    TEST_ASSERT_TRUE(decodeFrame(b.data(), b.size(), f, why));
    f.body.client_hello.client_ephemeral_key.bytes[64] ^= 0x01;
    const Bytes offCurve = encode(f);

    hello(cl, 1);
    advance(1);
    feed(offCurve);
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED, 7);
    TEST_ASSERT_EQUAL_STRING("validate_point", stage());
    TEST_ASSERT_TRUE(rig->engine.handshakePending());
    feed(helloFrame(cl, 8));
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_RATE_LIMITED, 8, HELLO_MIN_INTERVAL_MS - 1);
    TEST_ASSERT_EQUAL_STRING("rate_limit", stage());

    advance(HELLO_MIN_INTERVAL_MS);
    for (int i = 0; i < 3; i++) {
        hello(cl, 10 + i);
        failOnce(cl, 20 + i);
        advance(HELLO_MIN_INTERVAL_MS);
    }
    feed(offCurve);
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED, 7);
    TEST_ASSERT_EQUAL_STRING("validate_point", stage());
    TEST_ASSERT_EQUAL_UINT32(3, rig->engine.helloFailuresForTest());
    feed(helloFrame(cl, 9));
    expectError(kynoplan_gnss_v1_ErrorCode_ERROR_RATE_LIMITED, 9, 0);
}

// SPEC 7.1 / 10.4: the 2 s spacing runs from the accepted ClientHello only. A Hello whose point fails validation gets
// MALFORMED and is no accepted Hello: it starts no spacing and counts no failure, so a valid Hello at the same instant is
// challenged, also after four refused points in a row, and the session is established. Regression guarded: the phase-4
// invalid-point spacing (a refused point making the next valid Hello RATE_LIMITED, contrary to 7.1 / 10.4) or a refused
// point counted as a failure (three bad points would lock the connection).
static void test_invalid_point_hellos_start_no_spacing_and_count_nothing(void)
{
    PeerClient cl, bad;
    enroll(cl.key);
    Bytes b = helloFrame(bad, 7);
    Frame f;
    RejectStage why;
    TEST_ASSERT_TRUE(decodeFrame(b.data(), b.size(), f, why));
    f.body.client_hello.client_ephemeral_key.bytes[64] ^= 0x01;
    const Bytes offCurve = encode(f);

    for (int i = 0; i < 4; i++) {
        feed(offCurve); // every one validated: no spacing from the one before
        expectError(kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED, 7);
        TEST_ASSERT_EQUAL_STRING("validate_point", stage());
    }
    TEST_ASSERT_EQUAL_UINT32(0, rig->engine.helloFailuresForTest());
    connect(cl); // the same instant as the last refused point
}

// The flagged half of the unflagged probe: the mangled names it checks are the real symbols, so a signature change
// cannot turn the unflagged case into a probe of a name that never exists.
static void test_unflagged_probe_symbols_resolve_here(void)
{
    TEST_ASSERT_TRUE(&kpProbeFillCapabilities != nullptr);
    TEST_ASSERT_TRUE(&kpProbeDeriveSessionKeys != nullptr);
}

static void test_retransmit_cache_holds_last_4_and_idempotent_requests_reexecute(void)
{
    PeerClient cl;
    enroll(cl.key);
    connect(cl);
    PeerClient ghosts[5];
    for (int i = 0; i < 5; i++)
        expectSecureError(request(cl, revokeMsg(600 + i, ghosts[i].key.keyId)), kynoplan_gnss_v1_ErrorCode_ERROR_UNKNOWN_KEY);
    enroll(ghosts[0].key);
    enroll(ghosts[1].key);
    // 601 is still cached; 600 fell out of the 4-entry cache and runs again.
    expectSecureError(request(cl, revokeMsg(601, ghosts[1].key.keyId)), kynoplan_gnss_v1_ErrorCode_ERROR_UNKNOWN_KEY);
    expectAck(request(cl, revokeMsg(600, ghosts[0].key.keyId)));

    SecureMessage list = msgOf(kynoplan_gnss_v1_SecureMessage_list_enrollments_tag, 610);
    TEST_ASSERT_EQUAL_UINT32(2, request(cl, list).body.enrollments.enrollments_count);
    enroll(ghosts[2].key);
    TEST_ASSERT_EQUAL_UINT32(3, request(cl, list).body.enrollments.enrollments_count);
}

void setup()
{
    initializeTestEnvironment();
    UNITY_BEGIN();
    RUN_TEST(test_getCapabilities_answered_for_any_version_with_x1_values);
    RUN_TEST(test_getCapabilities_availableFields_follow_receiver_accuracy);
    RUN_TEST(test_stream_sample_carries_estimates_only_while_receiver_accuracy_on);
    RUN_TEST(test_getAuthorizationStatus_reports_slots_device_id_lockout_and_session);
    RUN_TEST(test_version_rule_every_request_but_getCapabilities_needs_v1_0_and_gets_the_range);
    RUN_TEST(test_undecodable_frame_malformed_with_request_id_0_bad_length_echoes_it);
    RUN_TEST(test_unknown_reserved_and_device_to_client_bodies_unsupported);
    RUN_TEST(test_secure_frame_without_session_dropped_silently);
    RUN_TEST(test_timers_send_only_sessionEnded_idle_in_the_session);
    RUN_TEST(test_unhealthy_or_rebroadcast_refuses_handshake_and_enrollment_no_gnss_allows);
    RUN_TEST(test_enroll_begin_and_proof_refused_without_state_change);
    RUN_TEST(test_read_error_load_retried_from_poll_with_backoff_corrupt_never);
    RUN_TEST(test_failed_first_identity_write_retried_from_poll);
    RUN_TEST(test_client_auth_without_signature_malformed_before_availability);
    RUN_TEST(test_factory_reset_tears_down_session_stream_and_handshake_on_next_poll);
    RUN_TEST(test_hello_missing_field_or_invalid_point_malformed_without_state_change);
    RUN_TEST(test_hello_rate_limit_one_per_2s_with_exact_retry_after_pending_untouched);
    RUN_TEST(test_invalid_point_hellos_start_no_spacing_and_count_nothing);
    RUN_TEST(test_new_hello_replaces_pending_without_counting_a_failure);
    RUN_TEST(test_three_failures_lock_hello_close_keeps_both_config_restart_clears_count_connection_clears_both);
    RUN_TEST(test_failure_count_is_per_connection_generation);
    RUN_TEST(test_handshake_window_9999_accepted);
    RUN_TEST(test_handshake_expires_at_10000_and_expiry_counts_as_failure);
    RUN_TEST(test_unknown_key_challenged_verifies_dummy_then_auth_failed);
    RUN_TEST(test_known_key_bad_signature_auth_failed);
    RUN_TEST(test_session_id_redrawn_when_zero_or_equal_to_live);
    RUN_TEST(test_rng_failure_internal_error_no_pending);
    RUN_TEST(test_session_established_and_ephemeral_private_key_wiped);
    RUN_TEST(test_keepAlive_acked_and_unknown_body_encrypted_unsupported);
    RUN_TEST(test_session_ends_30s_after_last_valid_envelope);
    RUN_TEST(test_poll_returns_nearest_deadline_idle_10000);
    RUN_TEST(test_endSession_acks_first_then_tears_down_and_wipes);
    RUN_TEST(test_link_events_end_session_and_pending_handshake);
    RUN_TEST(test_three_consecutive_envelope_failures_end_session);
    RUN_TEST(test_counter_exhaustion_ends_session_without_sending);
    RUN_TEST(test_new_hello_during_session_leaves_it_live);
    RUN_TEST(test_replaced_session_keeps_no_state);
    RUN_TEST(test_listEnrollments_reports_slots_and_marks_caller);
    RUN_TEST(test_revoke_other_unknown_malformed_and_storage_failure);
    RUN_TEST(test_revoke_all_others_keeps_caller_and_session);
    RUN_TEST(test_self_revoke_acks_then_ends_session);
    RUN_TEST(test_rotate_accepted_updates_caller_refuses_bad_signature_point_and_collision);
    RUN_TEST(test_retransmit_cache_repeats_revoke_and_rotate_without_reexecuting);
    RUN_TEST(test_retransmit_cache_holds_last_4_and_idempotent_requests_reexecute);
    RUN_TEST(test_oversize_secure_frame_in_session_dropped_silently_and_counted);
    RUN_TEST(test_oversize_enrollment_field_malformed_at_decode_or_field_length_nothing_counted);
    RUN_TEST(test_hello_spacing_not_stuck_after_2_31_ms_idle);
    RUN_TEST(test_hello_point_validated_before_the_rate_limits);
    RUN_TEST(test_unflagged_probe_symbols_resolve_here);
    exit(UNITY_END());
}

void loop() {}

#else // !KYNOPLAN_GNSS_STREAM

#include <unity.h>

void setUp(void) {}
void tearDown(void) {}

// The probes resolve to null unless the module objects are linked into this binary.
static void test_protocol_engine_not_linked_without_flag(void)
{
    TEST_ASSERT_TRUE_MESSAGE(&kpProbeFillCapabilities == nullptr, "ProtocolEngine linked into an unflagged build");
    TEST_ASSERT_TRUE_MESSAGE(&kpProbeDeriveSessionKeys == nullptr, "Handshake linked into an unflagged build");
}

void setup()
{
    initializeTestEnvironment();
    UNITY_BEGIN();
    RUN_TEST(test_protocol_engine_not_linked_without_flag);
    exit(UNITY_END());
}

void loop() {}

#endif // KYNOPLAN_GNSS_STREAM
