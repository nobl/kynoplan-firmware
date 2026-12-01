// Conformance of the KynoPlan GNSS v1 enrollment surface, part 1: everything of fixtures/v1/ble_enrollment.json
// (kynoplan-protocol tag contract-v1.0, exported as test/support/KpProtocolVectorsV1.h) that needs no enrollment
// transaction, plus the physical-input building blocks the transaction will use.
//
// Under test: ProtocolEngine::onFrame() / handlePlain() / handleEnrollment() / enrollmentFieldsStage() and
// fillCapabilities() (src/modules/optional/KynoPlanGnss/ProtocolEngine.cpp), decodeFrame() and
// frameFieldLengthsValid() (FrameCodec.cpp), the handshake transcripts and key schedule (Transcripts.cpp,
// Handshake.cpp), SecureChannel::open() (SecureChannel.cpp), Gesture::sample() (Gesture.cpp) and SignalPlayer
// (Signals.cpp), with the real crypto, a real EnrollmentStore on in-memory storage (slots seeded with addSlot()) and
// fakes for the clock, entropy, transport and haptics.
//
// Contract pinned here:
//  - SPEC 6.4.2 pre-session check order on the BLE link, every V1_PRE_SESSION row: size and decode, then the version
//    (only GetCapabilities answers any version; every answer carries 0x00010000 and the range [0x00010000,
//    0x00010000]), then the body (reserved v0 numbers and device -> client bodies: ERROR_UNSUPPORTED_MESSAGE), then
//    the 3.6 exact lengths, presence, mode and point validation (ERROR_MALFORMED). Each refusal is byte-exact, at the
//    fixture's stage, echoes the request id and changes no state. The rows on USB and LoRa are dropped at ingress
//    before the engine; they are replayed through the real PhoneAPI in test_kynoplan_local_only;
//  - the "accept" rows begin_on_ble and proof_on_ble pass steps 1-6. The transaction itself does not exist yet, so
//    step 7 answers ERROR_UNAVAILABLE (request id echoed, stage availability) and nothing is stored or started;
//  - two orderings no fixture row discriminates: a v0 frame whose field lengths are also wrong is refused at the
//    version, never at field_length; GetAuthorizationStatus at version 1 gets ERROR_VERSION_UNSUPPORTED (it is no
//    longer exempt; only GetCapabilities is);
//  - SPEC 4.2 Capabilities: enrollment_transports = BLE (2) and the v1 range, byte-exact against ble_only_on_ble
//    (the build-dependent device_model and firmware_version strings are taken from the fixture before the compare);
//  - SPEC 7.2/7.3/8.5 handshake_v1_0 through the engine: DeviceChallenge (RFC 6979) and the 201-byte
//    SessionEstablished byte-exact; H, C, both signed messages (labels KPGNSS-v1/auth-device, -client), TH and the
//    keys (KPGNSS-v1/key c2d, d2c) byte-exact; the v0-labelled device message does not verify (domain separation);
//  - SPEC 3.5/8.4 secure_receive v0_shape_frame_in_v1_session: a 199-byte frame with protocol_version 1 inside a v1
//    session is refused at the version stage; V1_SIZE_BUDGET: every row encodes to its fixture bytes within 233/159,
//    and the v1 secure frame is secureFrameBytes(0x00010000) = 201 bytes;
//  - SPEC 6.2 HOLD as a gesture: recognised at the tick after exactly 1000 ms held (999 nothing), once per press,
//    wrap-safe; RELEASE on every release edge. Haptic sequences: SUCCESS = SHORT at 0 and 300 ms, FAILURE = LONG at 0
//    and 1000 ms (299 / 999 nothing yet); no LED. Without a transaction the engine never owns the button and plays
//    nothing, however long it is held;
//  - SPEC 7.4/10.4 enrollment cooldown (EnrollCooldown.cpp; the transaction that records failed Proofs comes later):
//    the policy of lockout_timing.json (3, 60 000 ms, not persistent); no cooldown after 1 or 2 failures; the 3rd
//    starts [s, s + 60 000) and resets the counter; the remaining time is 1 at s + 59 999 and 0 at s + 60 000, across
//    the 32-bit wrap; clear() (a success) resets cooldown and counter. GetAuthorizationStatus reports it in
//    lockout_remaining_ms at the frame's instant; it is never written to the store, a reboot (a new engine over the
//    same storage) and a factory reset clear it;
//  - D1: begin() over a store file of VERSION 1 (v0 firmware) keeps the identity (the fixture DeviceChallenge byte
//    for byte) and drops the slots and counter in one write before any frame; the v0-enrolled key no longer
//    authenticates.
//
// Regressions guarded: the field-length check moved back before the version check (v0 clients then get
// ERROR_MALFORMED instead of the supported range), GetAuthorizationStatus re-exempted from the version check, a v1
// device answering v0 frames with its old version or range, a reserved v0 enrollment body treated as known, a v0 label
// left in any handshake label, a 199-byte secure frame length, enrollment_transports other than BLE, an enrollment
// body that creates state before the transaction exists, the HOLD tick off by one, SUCCESS indistinguishable from the
// TICK or FAILURE; a cooldown kept in static or persistent state, a counter not reset at the 3rd failure, a remaining
// time of 0 inside the cooldown or an off-by-one end, a factory reset that keeps it; a migration that keeps v0 slots,
// loses or regenerates the identity, or is deferred past the first frame.
//
// Without KYNOPLAN_GNSS_STREAM (the default coverage env) the module is not compiled at all, so this suite runs one
// case instead: Gesture and SignalPlayer must not be linked into an unflagged build (probed through their mangled
// symbols, which the flagged suite proves resolve).
#include "Arduino.h" // declares setup()/loop() with the linkage the framework's main() calls
#include "TestUtil.h"

// Mangled names of Gesture::sample(bool, uint32_t) and SignalPlayer::update(uint32_t).
extern "C" void kpProbeGestureSample() __asm__("_ZN8kynoplan7Gesture6sampleEbj") __attribute__((weak));
extern "C" void kpProbeSignalUpdate() __asm__("_ZN8kynoplan12SignalPlayer6updateEj") __attribute__((weak));

#if defined(KYNOPLAN_GNSS_STREAM)
#include "modules/optional/KynoPlanGnss/Gesture.h"
#include "modules/optional/KynoPlanGnss/ProtocolEngine.h"
#include "support/KpProtocolVectorsV1.h"
#include <ErriezCRC32.h>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <stdint.h>
#include <string>
#include <unity.h>
#include <vector>

using namespace kynoplan;

namespace
{
typedef kynoplan_gnss_v1_Frame Frame;
typedef kynoplan_gnss_v1_SecureMessage SecureMessage;
typedef std::vector<uint8_t> Bytes;

constexpr uint32_t T0 = 0xFFFFF000u; // the timing tests cross the 32-bit wrap

// Row counts of the tables this suite replays (table completeness: a row added at the tag must be handled here).
constexpr size_t PRE_SESSION_ROWS = 17;
constexpr size_t CAPABILITY_ROWS = 1;
constexpr size_t SECURE_RECEIVE_ROWS = 1;
constexpr size_t SIZE_BUDGET_ROWS = 10;
constexpr size_t HANDSHAKE_FRAME_ROWS = 3;

template <typename T, size_t N> constexpr size_t countOf(const T (&)[N])
{
    return N;
}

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

struct FakeClock : Clock {
    uint32_t ms = 1000;
    uint32_t nowMs() override { return ms; }
    uint32_t monotonicMs() override { return ms; }
    uint32_t uptimeS() override { return 1; }
    uint32_t unixTimeS() override { return 0; }
};

const KpV1TestKey &key(const char *name)
{
    for (const auto &k : V1_KEYS)
        if (strcmp(k.name, name) == 0)
            return k;
    TEST_FAIL_MESSAGE(name);
    return V1_KEYS[0];
}

// Plays back handshake_v1_0's device-side randomness in the engine's draw order: session_id, nonce, ephemeral key.
struct ScriptedEntropy : Entropy {
    uint32_t sessionId = 0;
    const uint8_t *deviceNonce = nullptr;
    const KpV1TestKey *ephemeral = nullptr;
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
        TEST_ASSERT_NOT_NULL(deviceNonce);
        memcpy(out, deviceNonce, n);
        return true;
    }
    bool ephemeralKeyPair(uint8_t priv[32], uint8_t pub[65]) override
    {
        draws++;
        TEST_ASSERT_NOT_NULL(ephemeral);
        memcpy(priv, ephemeral->privateScalar.data, 32);
        memcpy(pub, ephemeral->publicKey.data, 65);
        return true;
    }
};

struct RecordingTransport : PhoneTransport {
    std::vector<Bytes> sent;
    bool linkUp() override { return true; }
    bool queueEmpty() override { return true; }
    bool sendFrame(const uint8_t *frame, size_t len) override
    {
        sent.emplace_back(frame, frame + len);
        return true;
    }
    uint32_t nodeNum() override { return V1_DEVICE.nodeNum; }
};

struct AvailableStatus : DeviceStatus {
    Availability availability() override { return kynoplan_gnss_v1_Availability_AVAILABILITY_AVAILABLE; }
};

struct Cue {
    uint32_t atMs;
    HapticCue cue;
};

struct RecordingHaptics : SignalOutput {
    const uint32_t *clock = nullptr;
    std::vector<Cue> cues;
    void haptic(HapticCue c) override { cues.push_back(Cue{clock ? *clock : 0, c}); }
};

// The store file v0 firmware wrote (EnrollmentStore VERSION_V1): identity, slots and the persistent failure counter.
struct V1StoreImage {
    uint32_t magic;
    uint8_t version;
    uint8_t hasIdentity;
    uint8_t failureCount;
    uint8_t reserved;
    uint32_t lockoutRemainingS;
    uint8_t identityPriv[ENROLL_PRIVKEY_LEN];
    uint8_t identityPub[ENROLL_PUBKEY_LEN];
    EnrollmentSlot slots[ENROLL_SLOT_COUNT];
    uint32_t crc;
} __attribute__((packed));
static_assert(sizeof(V1StoreImage) == 493, "v1 store layout");

EnrollmentSlot clientStaticSlot()
{
    EnrollmentSlot slot = {};
    memcpy(slot.clientPublicKey, key("client_static").publicKey.data, PUBLIC_KEY_BYTES);
    shortKeyId(slot.clientPublicKey, slot.keyId);
    slot.flags = SLOT_FLAG_USED;
    return slot;
}

// A device holding the fixture identity with client_static enrolled through the store (no enrollment flow). With
// fromV1Image the storage instead holds the v0 firmware's file with that identity and slot, and begin() loads it.
struct Device {
    MemStorage storage;
    EnrollmentStore store{storage};
    FakeClock clock;
    ScriptedEntropy entropy;
    RecordingTransport transport;
    AvailableStatus status;
    RecordingHaptics haptics;
    ProtocolEngine engine{store, clock, entropy, transport, status, haptics};

    explicit Device(bool fromV1Image = false)
    {
        haptics.clock = &clock.ms;
        const KpV1TestKey &id = key("device_identity");
        if (fromV1Image) {
            V1StoreImage img = {};
            img.magic = EnrollmentStore::MAGIC;
            img.version = EnrollmentStore::VERSION_V1;
            img.hasIdentity = 1;
            img.failureCount = 4;
            img.lockoutRemainingS = 1200;
            memcpy(img.identityPriv, id.privateScalar.data, ENROLL_PRIVKEY_LEN);
            memcpy(img.identityPub, id.publicKey.data, ENROLL_PUBKEY_LEN);
            img.slots[0] = clientStaticSlot();
            img.crc = crc32Buffer(&img, offsetof(V1StoreImage, crc));
            memcpy(storage.data, &img, sizeof(img));
            storage.len = sizeof(img);
            storage.exists = true;
        } else {
            TEST_ASSERT_EQUAL(LoadStatus::MISSING, store.load(1));
            TEST_ASSERT_EQUAL(EnrollResult::OK, store.setIdentity(id.privateScalar.data, id.publicKey.data));
            TEST_ASSERT_EQUAL(EnrollResult::OK, store.addSlot(clientStaticSlot(), false));
        }
        TEST_ASSERT_TRUE(engine.begin());
    }
    void feed(KpV1Bytes b) { engine.onFrame(b.data, b.size, 1); }
    void feed(const Bytes &b) { engine.onFrame(b.data(), b.size(), 1); }
    Bytes take(const char *what)
    {
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, transport.sent.size(), what);
        Bytes b = transport.sent.front();
        transport.sent.clear();
        return b;
    }
    const char *stage() const { return rejectStageName(engine.lastRejectStage()); }
};

void expectBytes(const Bytes &got, KpV1Bytes want, const char *what)
{
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(want.size, got.size(), what);
    TEST_ASSERT_EQUAL_MEMORY_MESSAGE(want.data, got.data(), want.size, what);
}

void expectBytes(const uint8_t *got, size_t len, KpV1Bytes want, const char *what)
{
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(want.size, len, what);
    TEST_ASSERT_EQUAL_MEMORY_MESSAGE(want.data, got, want.size, what);
}

Frame decodeOk(const uint8_t *data, size_t len, const char *what)
{
    Frame f = kynoplan_gnss_v1_Frame_init_zero;
    RejectStage why = RejectStage::NONE;
    TEST_ASSERT_TRUE_MESSAGE(decodeFrame(data, len, f, why), what);
    return f;
}

Bytes encode(const Frame &f)
{
    uint8_t buf[MAX_FRAME_BYTES];
    size_t len = 0;
    TEST_ASSERT_TRUE(encodeFrame(f, buf, sizeof(buf), len));
    return Bytes(buf, buf + len);
}

Frame frameOf(pb_size_t tag, uint32_t requestId, uint32_t version = PROTOCOL_VERSION)
{
    Frame f = kynoplan_gnss_v1_Frame_init_zero;
    f.protocol_version = version;
    f.request_id = requestId;
    f.which_body = tag;
    return f;
}

// No state may change before a transaction exists: one slot, no session, no pending handshake, no stream.
void expectNoStateChange(Device &d, const char *what)
{
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, d.store.slotsUsed(), what);
    TEST_ASSERT_FALSE_MESSAGE(d.engine.sessionLive(), what);
    TEST_ASSERT_FALSE_MESSAGE(d.engine.handshakePending(), what);
    TEST_ASSERT_FALSE_MESSAGE(d.engine.wantsReceiverAwake(), what);
}

bool isEnrollmentBody(pb_size_t body)
{
    return body == kynoplan_gnss_v1_Frame_enroll_begin_tag || body == kynoplan_gnss_v1_Frame_enroll_proof_tag;
}
} // namespace

void setUp(void) {}
void tearDown(void)
{
    EnrollmentStore::clearFactoryResetLatchForTest(); // the cooldown reset case latches one; also after a failure
}

// Every row of the part-1 tables is replayed below; a row added at the tag fails here until it is handled.
static void test_v1_enroll_part1_tables_complete(void)
{
    TEST_ASSERT_EQUAL_UINT32(PRE_SESSION_ROWS, countOf(V1_PRE_SESSION));
    TEST_ASSERT_EQUAL_UINT32(CAPABILITY_ROWS, countOf(V1_CAPABILITIES));
    TEST_ASSERT_EQUAL_UINT32(SECURE_RECEIVE_ROWS, countOf(V1_SECURE_RECEIVE));
    TEST_ASSERT_EQUAL_UINT32(SIZE_BUDGET_ROWS, countOf(V1_SIZE_BUDGET));
    TEST_ASSERT_EQUAL_UINT32(HANDSHAKE_FRAME_ROWS, countOf(V1_HANDSHAKE_FRAMES));
    TEST_ASSERT_EQUAL_UINT32(PROTOCOL_VERSION, V1_PROTOCOL_VERSION);
    TEST_ASSERT_EQUAL_UINT32(SECURE_FRAME_BYTES, V1_SECURE_FRAME_BYTES);
    TEST_ASSERT_EQUAL_UINT32(ENROLLMENT_SLOTS, V1_DEVICE.slotsTotal);
}

// SPEC 6.4.2: every BLE row byte-exact at its stage; USB and LoRa rows are ingress drops (test_kynoplan_local_only).
static void test_preSession_rows_byteExact_at_fixture_stage(void)
{
    size_t ble = 0, ingress = 0;
    for (const KpV1PreSession &row : V1_PRE_SESSION) {
        if (row.transport != KP_V1_TRANSPORT_BLE) {
            TEST_ASSERT_EQUAL_MESSAGE(KP_V1_RESPONSE_DROP, row.response, row.name);
            TEST_ASSERT_EQUAL_STRING_MESSAGE("ingress", row.stage, row.name);
            ingress++;
            continue;
        }
        ble++;
        Device d;
        d.feed(row.inputFrame);
        if (row.response == KP_V1_RESPONSE_ERROR) {
            expectBytes(d.take(row.name), row.responseFrame, row.name);
            TEST_ASSERT_EQUAL_STRING_MESSAGE(row.stage, d.stage(), row.name);
        } else {
            TEST_ASSERT_EQUAL_MESSAGE(KP_V1_RESPONSE_ACCEPT, row.response, row.name);
            const Frame in = decodeOk(row.inputFrame.data, row.inputFrame.size, row.name);
            const Bytes out = d.take(row.name);
            const Frame f = decodeOk(out.data(), out.size(), row.name);
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(PROTOCOL_VERSION, f.protocol_version, row.name);
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(in.request_id, f.request_id, row.name);
            if (isEnrollmentBody(in.which_body)) {
                // Steps 1-6 passed; step 7 has no transaction to run yet.
                TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_Frame_error_tag, f.which_body, row.name);
                TEST_ASSERT_EQUAL_MESSAGE(kynoplan_gnss_v1_ErrorCode_ERROR_UNAVAILABLE, f.body.error.code, row.name);
                TEST_ASSERT_TRUE_MESSAGE(errorFieldsValid(f.body.error), row.name);
                TEST_ASSERT_EQUAL_STRING_MESSAGE("availability", d.stage(), row.name);
            } else {
                TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_Frame_get_capabilities_tag, in.which_body, row.name);
                TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_Frame_capabilities_tag, f.which_body, row.name);
                TEST_ASSERT_EQUAL_STRING_MESSAGE("none", d.stage(), row.name);
            }
        }
        expectNoStateChange(d, row.name);
    }
    TEST_ASSERT_EQUAL_UINT32(PRE_SESSION_ROWS, ble + ingress);
    TEST_ASSERT_EQUAL_UINT32(6, ingress);
}

// No fixture row has a v0 frame with a bad length: the version must still decide, so a v0 client learns the range.
static void test_v0_frame_with_bad_field_length_refused_at_version_not_field_length(void)
{
    Device d;
    Frame hello = frameOf(kynoplan_gnss_v1_Frame_client_hello_tag, 41, 1);
    hello.body.client_hello.key_id.size = KEY_ID_BYTES - 1; // decodes, but 3.6 needs 8
    d.feed(encode(hello));
    const Bytes out = d.take("v0 hello");
    const Frame f = decodeOk(out.data(), out.size(), "v0 hello");
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_error_tag, f.which_body);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ErrorCode_ERROR_VERSION_UNSUPPORTED, f.body.error.code);
    TEST_ASSERT_EQUAL_UINT32(PROTOCOL_VERSION, f.body.error.supported_version_min);
    TEST_ASSERT_EQUAL_UINT32(PROTOCOL_VERSION, f.body.error.supported_version_max);
    TEST_ASSERT_EQUAL_UINT32(41, f.request_id);
    TEST_ASSERT_EQUAL_STRING("version", d.stage());

    // The same frame at version 0x00010000 reaches the length check.
    hello.protocol_version = PROTOCOL_VERSION;
    d.feed(encode(hello));
    const Bytes out2 = d.take("v1 hello");
    const Frame g = decodeOk(out2.data(), out2.size(), "v1 hello");
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED, g.body.error.code);
    TEST_ASSERT_EQUAL_UINT32(41, g.request_id);
    TEST_ASSERT_EQUAL_STRING("field_length", d.stage());
    expectNoStateChange(d, "bad length");
}

// SPEC 6.4.2 step 3: only GetCapabilities answers any version; GetAuthorizationStatus is version-checked like the rest.
static void test_getAuthorizationStatus_not_exempt_from_version_check(void)
{
    Device d;
    d.feed(encode(frameOf(kynoplan_gnss_v1_Frame_get_authorization_status_tag, 51, 1)));
    const Bytes out = d.take("v0 status");
    const Frame f = decodeOk(out.data(), out.size(), "v0 status");
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_error_tag, f.which_body);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ErrorCode_ERROR_VERSION_UNSUPPORTED, f.body.error.code);
    TEST_ASSERT_EQUAL_UINT32(51, f.request_id);
    TEST_ASSERT_EQUAL_STRING("version", d.stage());

    d.feed(encode(frameOf(kynoplan_gnss_v1_Frame_get_authorization_status_tag, 52)));
    const Bytes out2 = d.take("v1 status");
    const Frame g = decodeOk(out2.data(), out2.size(), "v1 status");
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_authorization_status_tag, g.which_body);
    TEST_ASSERT_EQUAL_UINT32(52, g.request_id);
    TEST_ASSERT_EQUAL_UINT32(1, g.body.authorization_status.slots_used);
    TEST_ASSERT_EQUAL_UINT32(ENROLLMENT_SLOTS, g.body.authorization_status.slots_total);
    TEST_ASSERT_EQUAL_UINT32(DEVICE_ID_BYTES, g.body.authorization_status.device_id.size);
}

// A received Error is never answered (two peers cannot ping-pong errors), whatever its version.
static void test_received_error_frame_never_answered(void)
{
    Device d;
    Frame e = frameOf(kynoplan_gnss_v1_Frame_error_tag, 61);
    e.body.error.code = kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED;
    d.feed(encode(e));
    e.protocol_version = 1;
    d.feed(encode(e));
    TEST_ASSERT_EQUAL_UINT32(0, d.transport.sent.size());
}

// SPEC 4.2: ble_only_on_ble byte-exact once the build-dependent strings are the fixture's.
static void test_capabilities_ble_only_on_ble_byteExact(void)
{
    for (const KpV1Capabilities &row : V1_CAPABILITIES) {
        TEST_ASSERT_EQUAL(KP_V1_TRANSPORT_BLE, row.transport);
        TEST_ASSERT_EQUAL_UINT32(ENROLLMENT_TRANSPORTS, row.enrollmentTransports);
        Device d;
        d.feed(row.requestFrame);
        const Bytes out = d.take(row.name);
        Frame got = decodeOk(out.data(), out.size(), row.name);
        Frame want = kynoplan_gnss_v1_Frame_init_zero;
        row.responseValue(want);
        TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_capabilities_tag, got.which_body);
        TEST_ASSERT_EQUAL_UINT32(2, got.body.capabilities.enrollment_transports);
        memcpy(got.body.capabilities.device_model, want.body.capabilities.device_model,
               sizeof(got.body.capabilities.device_model));
        memcpy(got.body.capabilities.firmware_version, want.body.capabilities.firmware_version,
               sizeof(got.body.capabilities.firmware_version));
        expectBytes(encode(got), row.responseFrame, row.name);
    }
}

// SPEC 7.2/7.3: transcripts, signed messages, TH and keys of handshake_v1_0 from the firmware builders.
static void test_handshake_v1_transcripts_labels_and_keys_byteExact(void)
{
    const KpV1Handshake &v = V1_HANDSHAKE;
    TEST_ASSERT_EQUAL_UINT32(PROTOCOL_VERSION, v.selectedVersion);
    uint8_t keyId[KEY_ID_BYTES];
    shortKeyId(key(v.clientKey).publicKey.data, keyId);
    expectBytes(keyId, sizeof(keyId), v.keyId, "key_id");
    uint8_t h[HELLO_TRANSCRIPT_BYTES], c[CHALLENGE_TRANSCRIPT_BYTES];
    helloTranscript(v.keyId.data, key(v.clientEphemeralKey).publicKey.data, v.clientNonce.data, v.clientVersionMax, h);
    expectBytes(h, sizeof(h), v.H, "H");
    challengeTranscript(v.sessionId, key(v.deviceEphemeralKey).publicKey.data, v.deviceNonce.data, v.selectedVersion,
                        v.deviceVersionMax, (uint8_t)v.cryptoSuite, c);
    expectBytes(c, sizeof(c), v.C, "C");
    uint8_t dm[AUTH_DEVICE_MESSAGE_BYTES];
    authDeviceMessage(key(v.deviceKey).publicKey.data, h, c, dm);
    expectBytes(dm, sizeof(dm), v.deviceSignedMessage, "device signed message (KPGNSS-v1/auth-device)");
    uint8_t cm[AUTH_CLIENT_MESSAGE_BYTES];
    authClientMessage(key(v.deviceKey).publicKey.data, key(v.clientKey).publicKey.data, h, c, v.deviceSignature.data, cm);
    expectBytes(cm, sizeof(cm), v.clientSignedMessage, "client signed message (KPGNSS-v1/auth-client)");
    uint8_t th[crypto::SHA256_LEN];
    transcriptHash(key(v.deviceKey).publicKey.data, key(v.clientKey).publicKey.data, h, c, v.deviceSignature.data,
                   v.clientSignature.data, th);
    expectBytes(th, sizeof(th), v.TH, "TH");
    uint8_t kC2d[16], kD2c[16];
    TEST_ASSERT_TRUE(deriveSessionKeys(v.Z.data, v.clientNonce.data, v.deviceNonce.data, v.TH.data, kC2d, kD2c));
    expectBytes(kC2d, sizeof(kC2d), v.kC2d, "k_c2d (KPGNSS-v1/key c2d)");
    expectBytes(kD2c, sizeof(kD2c), v.kD2c, "k_d2c (KPGNSS-v1/key d2c)");
}

// SPEC 12: the v1 device signature verifies over the v1 message only, never over the same bytes with the v0 label.
static void test_v0_label_check_device_signature_does_not_verify(void)
{
    const KpV1Handshake &v = V1_HANDSHAKE;
    const uint8_t *devicePub = key(v.deviceKey).publicKey.data;
    TEST_ASSERT_TRUE(
        crypto::ecdsaVerify(devicePub, v.deviceSignedMessage.data, v.deviceSignedMessage.size, v.deviceSignature.data));
    TEST_ASSERT_FALSE(V1_V0_LABEL_CHECK.verifies);
    TEST_ASSERT_EQUAL(V1_V0_LABEL_CHECK.verifies, crypto::ecdsaVerify(devicePub, V1_V0_LABEL_CHECK.message.data,
                                                                      V1_V0_LABEL_CHECK.message.size, v.deviceSignature.data));
}

// SPEC 7.2/8.5 through the engine: DeviceChallenge and the 201-byte SessionEstablished byte for byte.
static void test_engine_handshake_v1_challenge_and_sessionEstablished_byteExact(void)
{
    const KpV1Handshake &v = V1_HANDSHAKE;
    Device d;
    d.entropy.sessionId = v.sessionId;
    d.entropy.deviceNonce = v.deviceNonce.data;
    d.entropy.ephemeral = &key(v.deviceEphemeralKey);
    d.engine.setDeviceVersionMaxForTest(v.deviceVersionMax);
    d.feed(V1_HANDSHAKE_FRAMES[0].frame);
    expectBytes(d.take("device_challenge"), V1_HANDSHAKE_FRAMES[1].frame, "device_challenge");
    d.feed(V1_HANDSHAKE_FRAMES[2].frame);
    TEST_ASSERT_TRUE(d.engine.sessionLive());
    const Bytes established = d.take("session_established");
    TEST_ASSERT_EQUAL_UINT32(SECURE_FRAME_BYTES, established.size());
    TEST_ASSERT_EQUAL_UINT32(secureFrameBytes(PROTOCOL_VERSION), established.size());
    expectBytes(established, V1_SESSION_ESTABLISHED.frame, V1_SESSION_ESTABLISHED.name);
    TEST_ASSERT_EQUAL_STRING("client_hello", V1_HANDSHAKE_FRAMES[0].name);
    TEST_ASSERT_EQUAL_STRING("device_challenge", V1_HANDSHAKE_FRAMES[1].name);
    TEST_ASSERT_EQUAL_STRING("client_auth", V1_HANDSHAKE_FRAMES[2].name);
    TEST_ASSERT_EQUAL_UINT32(V1_SESSION.sessionId, v.sessionId);
}

// SPEC 3.5/8.4: a frame of the 199-byte v0 shape inside a v1 session is refused at the version stage.
static void test_secureReceive_v0_shape_frame_refused_at_version(void)
{
    for (const KpV1SecureReceive &row : V1_SECURE_RECEIVE) {
        TEST_ASSERT_EQUAL_UINT32(1, row.receiverDir); // c2d: the device receives
        TEST_ASSERT_FALSE(row.hasLastAcceptedCounter);
        TEST_ASSERT_EQUAL_UINT32(secureFrameBytes(1), row.inputFrame.size);
        SecureChannel ch;
        TEST_ASSERT_TRUE(ch.begin(row.sessionId, row.negotiatedVersion, V1_SESSION.kC2d.data, V1_SESSION.kD2c.data,
                                  SecureChannel::Role::DEVICE));
        const Frame f = decodeOk(row.inputFrame.data, row.inputFrame.size, row.name);
        SecureMessage m;
        RejectStage why = RejectStage::NONE;
        TEST_ASSERT_EQUAL_MESSAGE(row.accept, ch.open(f, m, why), row.name);
        TEST_ASSERT_EQUAL_STRING_MESSAGE(row.stage, rejectStageName(why), row.name);
        TEST_ASSERT_EQUAL_UINT32(1, ch.consecutiveFailures());
    }
}

// SPEC 6.4.7: every size-budget row encodes to its fixture bytes within the 3.5 / 8.6 limits.
static void test_sizeBudget_rows_within_limits_byteExact(void)
{
    size_t secureFrames = 0;
    for (const KpV1SizeBudget &row : V1_SIZE_BUDGET) {
        if (row.value) {
            Frame f = kynoplan_gnss_v1_Frame_init_zero;
            row.value(f);
            const Bytes b = encode(f);
            expectBytes(b, row.frame, row.name);
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(row.specBytes, b.size(), row.name);
            TEST_ASSERT_TRUE_MESSAGE(b.size() <= MAX_FRAME_BYTES, row.name);
        } else if (row.decrypted) {
            SecureMessage m = kynoplan_gnss_v1_SecureMessage_init_zero;
            row.decrypted(m);
            uint8_t buf[MAX_SECURE_MESSAGE_BYTES];
            size_t len = 0;
            TEST_ASSERT_TRUE_MESSAGE(encodeSecureMessage(m, buf, sizeof(buf), len), row.name);
            expectBytes(buf, len, row.secureMessage, row.name);
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(row.specBytes, len, row.name);
        } else {
            TEST_ASSERT_TRUE_MESSAGE(row.hasSecureFrameLen, row.name);
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(SECURE_FRAME_BYTES, row.secureFrameLen, row.name);
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(row.specBytes, secureFrameBytes(PROTOCOL_VERSION), row.name);
            secureFrames++;
        }
    }
    TEST_ASSERT_EQUAL_UINT32(1, secureFrames);
}

// SPEC 6.2: the HOLD is the tick at exactly 1000 ms held (999 nothing), once per press, across the 32-bit wrap.
static void test_gesture_hold_tick_999_nothing_1000_tick_once(void)
{
    Gesture g;
    TEST_ASSERT_EQUAL(Gesture::Event::PRESS, g.sample(true, T0));
    TEST_ASSERT_EQUAL(Gesture::Event::NONE, g.sample(true, T0 + 999));
    TEST_ASSERT_EQUAL(Gesture::Event::TICK, g.sample(true, T0 + 1000));
    TEST_ASSERT_EQUAL(Gesture::Event::NONE, g.sample(true, T0 + 1001));
    TEST_ASSERT_EQUAL(Gesture::Event::NONE, g.sample(true, T0 + 60000));
    TEST_ASSERT_EQUAL(Gesture::Event::RELEASE, g.sample(false, T0 + 60001));
    TEST_ASSERT_EQUAL(Gesture::Event::NONE, g.sample(false, T0 + 60002));
    TEST_ASSERT_FALSE(g.pressed());
}

// A release before the tick is a RELEASE without a TICK; the next press starts its own 1000 ms.
static void test_gesture_short_press_no_tick_next_press_restarts(void)
{
    Gesture g;
    TEST_ASSERT_EQUAL(Gesture::Event::PRESS, g.sample(true, T0));
    TEST_ASSERT_EQUAL(Gesture::Event::RELEASE, g.sample(false, T0 + 999));
    TEST_ASSERT_EQUAL(Gesture::Event::PRESS, g.sample(true, T0 + 1500));
    TEST_ASSERT_EQUAL(Gesture::Event::NONE, g.sample(true, T0 + 2499));
    TEST_ASSERT_EQUAL(Gesture::Event::TICK, g.sample(true, T0 + 2500));
    TEST_ASSERT_TRUE(g.pressed());
}

// A sample that jumps straight past the tick still gives exactly one TICK.
static void test_gesture_late_sample_still_one_tick(void)
{
    Gesture g;
    g.sample(true, T0);
    TEST_ASSERT_EQUAL(Gesture::Event::TICK, g.sample(true, T0 + 5000));
    TEST_ASSERT_EQUAL(Gesture::Event::NONE, g.sample(true, T0 + 5001));
}

namespace
{
struct PlayerRig {
    uint32_t ms = T0;
    RecordingHaptics out;
    SignalPlayer player{out};
    PlayerRig() { out.clock = &ms; }
};
} // namespace

// SUCCESS: SHORT at 0 and at 300 ms (299 nothing yet), then idle.
static void test_haptic_success_short_at_0_and_300(void)
{
    PlayerRig r;
    r.player.play(Signal::SUCCESS, r.ms);
    TEST_ASSERT_EQUAL_UINT32(1, r.out.cues.size());
    TEST_ASSERT_EQUAL(HapticCue::SHORT, r.out.cues[0].cue);
    r.ms += 299;
    TEST_ASSERT_EQUAL_UINT32(1, r.player.update(r.ms));
    TEST_ASSERT_EQUAL_UINT32(1, r.out.cues.size());
    r.ms += 1;
    TEST_ASSERT_EQUAL_UINT32(SignalPlayer::IDLE, r.player.update(r.ms));
    TEST_ASSERT_EQUAL_UINT32(2, r.out.cues.size());
    TEST_ASSERT_EQUAL(HapticCue::SHORT, r.out.cues[1].cue);
    TEST_ASSERT_EQUAL_UINT32(T0 + 300, r.out.cues[1].atMs);
    TEST_ASSERT_EQUAL(Signal::NONE, r.player.current());
    TEST_ASSERT_EQUAL_UINT32(SignalPlayer::IDLE, r.player.update(r.ms + 5000));
    TEST_ASSERT_EQUAL_UINT32(2, r.out.cues.size());
}

// FAILURE: LONG at 0 and at 1000 ms (999 nothing yet); a late update plays the due cue once.
static void test_haptic_failure_long_at_0_and_1000(void)
{
    PlayerRig r;
    r.player.play(Signal::FAILURE, r.ms);
    TEST_ASSERT_EQUAL_UINT32(1, r.out.cues.size());
    TEST_ASSERT_EQUAL(HapticCue::LONG, r.out.cues[0].cue);
    TEST_ASSERT_EQUAL_UINT32(FAILURE_SECOND_PULSE_MS, r.player.update(r.ms));
    TEST_ASSERT_EQUAL_UINT32(1, r.player.update(r.ms + 999));
    TEST_ASSERT_EQUAL_UINT32(1, r.out.cues.size());
    TEST_ASSERT_EQUAL_UINT32(SignalPlayer::IDLE, r.player.update(r.ms + 4000));
    TEST_ASSERT_EQUAL_UINT32(2, r.out.cues.size());
    TEST_ASSERT_EQUAL(HapticCue::LONG, r.out.cues[1].cue);
    TEST_ASSERT_EQUAL_UINT32(SignalPlayer::IDLE, r.player.update(r.ms + 8000));
    TEST_ASSERT_EQUAL_UINT32(2, r.out.cues.size());
}

// play() replaces what plays; stop() ends it; the single TICK cue is distinct from both sequences.
static void test_haptic_replace_stop_and_tick(void)
{
    PlayerRig r;
    r.player.play(Signal::FAILURE, r.ms);
    r.player.play(Signal::SUCCESS, r.ms + 10);
    r.player.update(r.ms + 1000); // FAILURE's second pulse never comes
    TEST_ASSERT_EQUAL_UINT32(3, r.out.cues.size());
    TEST_ASSERT_EQUAL(HapticCue::LONG, r.out.cues[0].cue);
    TEST_ASSERT_EQUAL(HapticCue::SHORT, r.out.cues[1].cue);
    TEST_ASSERT_EQUAL(HapticCue::SHORT, r.out.cues[2].cue);
    r.player.play(Signal::SUCCESS, r.ms + 2000);
    r.player.stop();
    TEST_ASSERT_EQUAL_UINT32(SignalPlayer::IDLE, r.player.update(r.ms + 3000));
    TEST_ASSERT_EQUAL_UINT32(4, r.out.cues.size());
    r.player.cue(HapticCue::TICK);
    TEST_ASSERT_EQUAL(HapticCue::TICK, r.out.cues[4].cue);
}

// No transaction exists: the engine never owns the button and plays nothing, however long the hold.
static void test_engine_never_owns_button_without_transaction(void)
{
    Device d;
    d.clock.ms = T0;
    TEST_ASSERT_FALSE(d.engine.onButton(true, d.clock.ms));
    for (int i = 0; i < 500; i++) {
        d.clock.ms += 10;
        TEST_ASSERT_FALSE(d.engine.onButton(true, d.clock.ms));
        d.engine.poll();
    }
    TEST_ASSERT_FALSE(d.engine.onButton(false, d.clock.ms));
    TEST_ASSERT_EQUAL_UINT32(0, d.haptics.cues.size());
    TEST_ASSERT_EQUAL_UINT32(0, d.transport.sent.size());
    expectNoStateChange(d, "hold");
}

// ---- SPEC 7.4 enrollment cooldown (EnrollCooldown) and store D1 migration (stage S2)

// lockout_remaining_ms of a GetAuthorizationStatus fed at the device clock's current instant.
uint32_t statusLockoutMs(Device &d, ProtocolEngine &engine)
{
    const Bytes in = encode(frameOf(kynoplan_gnss_v1_Frame_get_authorization_status_tag, 70));
    engine.onFrame(in.data(), in.size(), 1);
    const Bytes out = d.take("authorization status");
    const Frame f = decodeOk(out.data(), out.size(), "authorization status");
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_authorization_status_tag, f.which_body);
    return f.body.authorization_status.lockout_remaining_ms;
}

uint32_t statusLockoutMs(Device &d)
{
    return statusLockoutMs(d, d.engine);
}

// The constants are the fixture policy of lockout_timing.json: 3 counted failures, 60 000 ms, not persistent.
static void test_cooldown_constants_match_lockout_timing_policy(void)
{
    TEST_ASSERT_EQUAL_UINT32(V1_LOCKOUT_POLICY.countedFailuresBeforeCooldown, ENROLL_COOLDOWN_FAILURES);
    TEST_ASSERT_EQUAL_UINT32(V1_LOCKOUT_POLICY.cooldownMs, ENROLL_COOLDOWN_MS);
    TEST_ASSERT_FALSE(V1_LOCKOUT_POLICY.persistent);
}

// SPEC 7.4/10.4: no cooldown after 1 or 2 failures; the 3rd starts [s, s + 60 000) and resets the counter. The
// remaining time is 60 000 at s, 1 at s + 59 999 (never 0 while it runs), 0 at s + 60 000. Across the 32-bit wrap.
static void test_cooldown_third_failure_starts_60000_ms_and_resets_counter(void)
{
    EnrollCooldown c;
    const uint32_t s = T0 + 0x800; // s + 60 000 lies past the wrap
    c.recordFailure(s - 2000);
    TEST_ASSERT_EQUAL_UINT32(1, c.failures());
    TEST_ASSERT_EQUAL_UINT32(0, c.remainingMs(s - 2000));
    c.recordFailure(s - 1000);
    TEST_ASSERT_EQUAL_UINT32(2, c.failures());
    TEST_ASSERT_EQUAL_UINT32(0, c.remainingMs(s - 1000));
    c.recordFailure(s);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, c.failures(), "counter not reset by the 3rd failure");
    TEST_ASSERT_EQUAL_UINT32(60000, c.remainingMs(s));
    TEST_ASSERT_EQUAL_UINT32(30000, c.remainingMs(s + 30000));
    TEST_ASSERT_EQUAL_UINT32(1, c.remainingMs(s + 59999));
    TEST_ASSERT_EQUAL_UINT32(0, c.remainingMs(s + 60000));
    // Expired for good at s + 60 000 itself: once the elapsed time wraps 2^32 later, the same offsets read as expired,
    // not as a new cooldown.
    TEST_ASSERT_EQUAL_UINT32(0, c.remainingMs(s + 10));
    TEST_ASSERT_EQUAL_UINT32(0, c.remainingMs(s + 60001));

    // The counter restarted at 0: one more failure starts nothing, the next round needs 3 again and is 60 s again.
    const uint32_t s2 = s + 70000;
    c.recordFailure(s2 - 2);
    c.recordFailure(s2 - 1);
    TEST_ASSERT_EQUAL_UINT32(0, c.remainingMs(s2 - 1));
    c.recordFailure(s2);
    TEST_ASSERT_EQUAL_UINT32(60000, c.remainingMs(s2));
    TEST_ASSERT_EQUAL_UINT32(1, c.remainingMs(s2 + 59999));
    TEST_ASSERT_EQUAL_UINT32(0, c.remainingMs(s2 + 60000));
}

// SPEC 7.4: a successful enrollment (clear()) resets both the running cooldown and the counter.
static void test_cooldown_clear_resets_cooldown_and_counter(void)
{
    EnrollCooldown c;
    for (int i = 0; i < 3; i++)
        c.recordFailure(T0);
    TEST_ASSERT_EQUAL_UINT32(60000, c.remainingMs(T0));
    c.recordFailure(T0 + 1);
    c.clear();
    TEST_ASSERT_EQUAL_UINT32(0, c.remainingMs(T0 + 2));
    TEST_ASSERT_EQUAL_UINT32(0, c.failures());
    c.recordFailure(T0 + 3);
    c.recordFailure(T0 + 4);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, c.remainingMs(T0 + 4), "clear() kept a failure");
    c.recordFailure(T0 + 5);
    TEST_ASSERT_EQUAL_UINT32(60000, c.remainingMs(T0 + 5));
}

// SPEC 7.4/10.4 through the engine: AuthorizationStatus.lockout_remaining_ms is the cooldown's remaining time at the
// frame's instant (1 at s + 59 999, 0 at s + 60 000). RAM only (CD-1): recording failures writes nothing, and the
// next boot (a fresh engine loading the same storage) reports 0. A factory reset clears it (SPEC 6.5).
static void test_engine_reports_cooldown_in_authorization_status_ram_only(void)
{
    Device d;
    d.clock.ms = T0;
    TEST_ASSERT_EQUAL_UINT32(0, statusLockoutMs(d));
    const Bytes fileBefore(d.storage.data, d.storage.data + d.storage.len);
    for (int i = 0; i < 3; i++)
        d.engine.cooldownForTest().recordFailure(T0);
    TEST_ASSERT_TRUE_MESSAGE(fileBefore == Bytes(d.storage.data, d.storage.data + d.storage.len), "cooldown persisted");
    TEST_ASSERT_EQUAL_UINT32(60000, statusLockoutMs(d));
    d.clock.ms = T0 + 59999;
    TEST_ASSERT_EQUAL_UINT32(1, statusLockoutMs(d));
    d.clock.ms = T0 + 60000;
    TEST_ASSERT_EQUAL_UINT32(0, statusLockoutMs(d));

    // Reboot: a new engine over the same storage starts without a cooldown.
    d.clock.ms = T0 + 70000;
    for (int i = 0; i < 3; i++)
        d.engine.cooldownForTest().recordFailure(d.clock.ms);
    TEST_ASSERT_EQUAL_UINT32(60000, statusLockoutMs(d));
    {
        ProtocolEngine rebooted{d.store, d.clock, d.entropy, d.transport, d.status, d.haptics};
        TEST_ASSERT_TRUE(rebooted.begin());
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, statusLockoutMs(d, rebooted), "cooldown survived the reboot");
        TEST_ASSERT_EQUAL_UINT32(0, rebooted.cooldownForTest().failures());
    }

    // Factory reset: the engine's next main-loop pass clears the running cooldown and the counter.
    d.engine.cooldownForTest().recordFailure(d.clock.ms);
    EnrollmentStore::latchFactoryResetForTest();
    d.engine.poll();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, statusLockoutMs(d), "factory reset kept the cooldown");
    TEST_ASSERT_EQUAL_UINT32(0, d.engine.cooldownForTest().failures());
}

// D1 (store VERSION 1 -> 2): begin() over the v0 firmware's file keeps the identity and drops every slot and the
// counter in one write, before any frame. The handshake then signs with the kept identity (the fixture's
// DeviceChallenge byte for byte) but the v0-enrolled client_static no longer authenticates, and no cooldown is set.
static void test_v1_store_migrated_by_begin_keeps_identity_and_no_v0_slot_authenticates(void)
{
    const KpV1Handshake &v = V1_HANDSHAKE;
    Device d(true);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(489, d.storage.len, "not migrated before the first frame");
    TEST_ASSERT_EQUAL_UINT8(EnrollmentStore::VERSION, d.storage.data[4]);
    TEST_ASSERT_EQUAL_UINT32(0, d.store.slotsUsed());
    TEST_ASSERT_EQUAL_MEMORY(key("device_identity").publicKey.data, d.store.identityPublic(), PUBLIC_KEY_BYTES);
    EnrollmentStore reread(d.storage);
    TEST_ASSERT_EQUAL(LoadStatus::OK, reread.load(1));
    TEST_ASSERT_EQUAL_UINT32(0, reread.slotsUsed());
    TEST_ASSERT_EQUAL_MEMORY(key("device_identity").publicKey.data, reread.identityPublic(), PUBLIC_KEY_BYTES);

    d.entropy.sessionId = v.sessionId;
    d.entropy.deviceNonce = v.deviceNonce.data;
    d.entropy.ephemeral = &key(v.deviceEphemeralKey);
    d.engine.setDeviceVersionMaxForTest(v.deviceVersionMax);
    d.feed(V1_HANDSHAKE_FRAMES[0].frame);
    expectBytes(d.take("device_challenge"), V1_HANDSHAKE_FRAMES[1].frame, "challenge by the migrated identity");
    d.feed(V1_HANDSHAKE_FRAMES[2].frame);
    TEST_ASSERT_FALSE_MESSAGE(d.engine.sessionLive(), "a v0 slot authenticated after the migration");
    d.transport.sent.clear();
    TEST_ASSERT_EQUAL_UINT32(0, statusLockoutMs(d));
}

// The flagged half of the unflagged probe: the mangled names it checks are the real symbols.
static void test_unflagged_probe_symbols_resolve_here(void)
{
    TEST_ASSERT_TRUE(&kpProbeGestureSample != nullptr);
    TEST_ASSERT_TRUE(&kpProbeSignalUpdate != nullptr);
}

void setup()
{
    initializeTestEnvironment();
    UNITY_BEGIN();
    RUN_TEST(test_v1_enroll_part1_tables_complete);
    RUN_TEST(test_preSession_rows_byteExact_at_fixture_stage);
    RUN_TEST(test_v0_frame_with_bad_field_length_refused_at_version_not_field_length);
    RUN_TEST(test_getAuthorizationStatus_not_exempt_from_version_check);
    RUN_TEST(test_received_error_frame_never_answered);
    RUN_TEST(test_capabilities_ble_only_on_ble_byteExact);
    RUN_TEST(test_handshake_v1_transcripts_labels_and_keys_byteExact);
    RUN_TEST(test_v0_label_check_device_signature_does_not_verify);
    RUN_TEST(test_engine_handshake_v1_challenge_and_sessionEstablished_byteExact);
    RUN_TEST(test_secureReceive_v0_shape_frame_refused_at_version);
    RUN_TEST(test_sizeBudget_rows_within_limits_byteExact);
    RUN_TEST(test_gesture_hold_tick_999_nothing_1000_tick_once);
    RUN_TEST(test_gesture_short_press_no_tick_next_press_restarts);
    RUN_TEST(test_gesture_late_sample_still_one_tick);
    RUN_TEST(test_haptic_success_short_at_0_and_300);
    RUN_TEST(test_haptic_failure_long_at_0_and_1000);
    RUN_TEST(test_haptic_replace_stop_and_tick);
    RUN_TEST(test_engine_never_owns_button_without_transaction);
    RUN_TEST(test_cooldown_constants_match_lockout_timing_policy);
    RUN_TEST(test_cooldown_third_failure_starts_60000_ms_and_resets_counter);
    RUN_TEST(test_cooldown_clear_resets_cooldown_and_counter);
    RUN_TEST(test_engine_reports_cooldown_in_authorization_status_ram_only);
    RUN_TEST(test_v1_store_migrated_by_begin_keeps_identity_and_no_v0_slot_authenticates);
    RUN_TEST(test_unflagged_probe_symbols_resolve_here);
    exit(UNITY_END());
}

void loop() {}

#else // !KYNOPLAN_GNSS_STREAM

#include <unity.h>

void setUp(void) {}
void tearDown(void) {}

// Gesture::sample() lives in Gesture.cpp, SignalPlayer::update() in Signals.cpp.
static void test_gesture_and_signals_not_linked_without_flag(void)
{
    TEST_ASSERT_TRUE_MESSAGE(&kpProbeGestureSample == nullptr, "Gesture linked into an unflagged build");
    TEST_ASSERT_TRUE_MESSAGE(&kpProbeSignalUpdate == nullptr, "SignalPlayer linked into an unflagged build");
}

void setup()
{
    initializeTestEnvironment();
    UNITY_BEGIN();
    RUN_TEST(test_gesture_and_signals_not_linked_without_flag);
    exit(UNITY_END());
}

void loop() {}

#endif // KYNOPLAN_GNSS_STREAM
