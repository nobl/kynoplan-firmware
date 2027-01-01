// Conformance of the KynoPlan GNSS v1 enrollment surface against fixtures/v1/ble_enrollment.json, lockout_timing.json and
// enrollment_recovery.json (kynoplan-protocol tag contract-v1.0, exported as test/support/KpProtocolVectorsV1.h).
//
// Under test: ProtocolEngine::onFrame() / handlePlain() / handleEnrollment() / handleBegin() / handleProof() /
// onButton() / commitHold() / applyLink() / expireTransaction() / applyFactoryReset() and fillCapabilities()
// (src/modules/optional/KynoPlanGnss/ProtocolEngine.cpp), EnrollTransaction (EnrollTransaction.cpp), ButtonArbiter
// (ButtonArbiter.cpp), the HOLD precedence of LinkPolicy (LinkPolicy.cpp), enrollTranscript() / enrollDeviceMessage() /
// enrollClientMessage() (Transcripts.cpp), decodeFrame() and frameFieldLengthsValid() (FrameCodec.cpp), the handshake transcripts
// and key schedule (Transcripts.cpp, Handshake.cpp), SecureChannel::open() (SecureChannel.cpp), Gesture::sample() (Gesture.cpp)
// and SignalPlayer (Signals.cpp), with the real crypto, a real EnrollmentStore on in-memory storage (slots seeded with addSlot(),
// reboots rebuild engine and store over the same bytes) and fakes for the clock, entropy (an ordered draw queue: a swapped draw
// order fails), transport, haptics and the LinkControl drop, all writing one ordered effect log. These fixtures model the
// enrollment state only (their notes): a link after a rule 3 HOLD starts without the release window, which
// test_kynoplan_v1_release replays. The fixtures predate contract v1.2's AuthorizationStatus.node_num (6.6):
// expectBytes() checks it is the device's node number and compares the rest byte for byte.
//
// Part 2 (the transaction, stage S4) pins:
//  - every ble_enrollment flow (25), lockout_timing flow (7) and enrollment_recovery flow (14): each output byte for
//    byte and in order, every `after` field (the 7.4 counter and cooldown, the enrolled key ids in slot order, the
//    transaction id and establishment, the signing identity), the device draws consumed exactly when a Challenge is
//    sent (a refused Begin draws nothing), a commit at the HOLD's tick with nothing more at its release, every other
//    HOLD's outputs only at its release, and a drop only at a rule 3 HOLD. Untimed
//    fixtures run on synthetic instants (2 000 ms apart, a PRESS 1 000 ms before its HOLD tick); lockout_timing runs on
//    its uptime instants, a HOLD at t being a press at max(previous step, t - 1 000) and its tick 1 000 ms later;
//  - the transcripts table (U, both ble-enroll labels, RFC 6979 device signature, H256(U), key_id) and the device side
//    of the client checks (a device signature binds the device's own U only, not the USB-era label);
//  - ENR-3 order: the committing HOLD's tick (6.2 step 5), then durable write, success haptic, EnrollResult; a failed
//    write is the tick, FAILURE then Result{STORAGE} with
//    nothing stored, and a reboot keeps exactly what was durably written;
//  - ownership: owned on every sample at WAITING_FOR_HOLD and through a committing 4 s hold to its release; not owned
//    at NONE, and at CHALLENGED only on the sample whose release cancels (a press held on for the stock shutdown never
//    is); a press begun before establishment is owned only once let go before 2 s; a plain HOLD without a transaction is never
//    owned (Q2) and, with the link up, releases it with nothing sent (rule 3 through LinkPolicy, stage S5b);
//  - when a HOLD acts: a commit at the 1 000 ms tick; everything that releases or cancels when the button is let go
//    1 000 to 1 999 ms after the press edge, and never from 2 000 ms on (that press is the stock shutdown's). The tick
//    still gives the haptic cue to let go;
//  - the HOLD precedence: rule 1 needs the same transaction established at the press edge and the tick (a replacement
//    established during the press is cancelled, not committed); rule 2 at the release (a stream started during the press
//    holds the HOLD back silently, one stopped during the press does not); rule 3 sends CANCELLED{RELEASED_BY_BUTTON}
//    (push), SessionEnded{RELEASED_BY_BUTTON} if a session is live, then asks for the drop;
//  - Q6 (device_id under 8 bytes: Begin ERROR_UNAVAILABLE, no draw), the zero transaction_id redraw, the 120 s deadline
//    at the button and in poll()'s due time, CANCELLED{FACTORY_RESET} only while the link is up, and the 6.3 re-check
//    at the HOLD (SLOTS_FULL before any write; INITIAL with a slot present -> ALREADY_ENROLLED);
//  - review DEF-401: a Begin label holding a 0x00 byte is MALFORMED at field_length before any draw (U binds the wire
//    bytes, 6.4.3).
//
// Regressions guarded by part 2: a snapshot taken at the tick instead of the press edge, a dropped same-transaction
// check, a commit at the release, a release or cancel at the tick or after a 2 s press, a haptic or Result before the
// write, a removed re-check, a failed Proof not counted or a timeout / replacement / KEY_ID_COLLISION counted, U with
// fields swapped or the label length missing, the draw order swapped, a CANCELLED echoing the request id, ownership dropped at
// the commit, a stale S1 ERROR_UNAVAILABLE; a rule 3 release without its haptic tick (SPEC 6.2 step 5) or a tick for a timer drop
// before rule 4; a Begin that draws or signs while its Challenge cannot be sent, or replaces a live transaction then; a cooldown
// that expires only lazily and reads as running again after the millis() wrap; a Frame{error} sent to the device left unanswered.
//
// Part 1 pins:
//  - SPEC 6.4.2 pre-session check order on the BLE link, every V1_PRE_SESSION row: size and decode, then the version
//    (only GetCapabilities answers any version; every answer carries 0x00010000 and the range [0x00010000,
//    0x00010000]), then the body (reserved v0 numbers and device -> client bodies: ERROR_UNSUPPORTED_MESSAGE), then
//    the 3.6 exact lengths, presence, mode and point validation (ERROR_MALFORMED). Each refusal is byte-exact, at the
//    fixture's stage, echoes the request id and changes no state. The rows on USB and LoRa are dropped at ingress
//    before the engine; they are replayed through the real PhoneAPI in test_kynoplan_local_only;
//  - the "accept" rows begin_on_ble and proof_on_ble pass steps 1-6 and get step 7's answer on a device with
//    client_static enrolled: the Begin ALREADY_ENROLLED / KEY_ID_COLLISION at mode_precondition with no draw, the Proof
//    ERROR_ENROLLMENT_EXPIRED at transaction; nothing is stored, started or counted;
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
//    wrap-safe; RELEASE once a release has lasted RELEASE_DEBOUNCE_MS (a shorter one is bounce). Haptic sequences: SUCCESS =
//    SHORT at 0 and 300 ms, FAILURE = LONG at 0 and 1000 ms (299 / 999 nothing yet); no LED. Without a transaction the engine
//    never owns the button and plays nothing, however long it is held;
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
#include <algorithm>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <map>
#include <memory>
#include <pb_encode.h>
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

// One ordered log of the device's observable effects (ENR-3 order): "write", "haptic:<cue>", "send:<body>", "drop".
typedef std::vector<std::string> EffectLog;

class MemStorage : public EnrollmentStorage
{
  public:
    uint8_t data[1024];
    size_t len = 0;
    bool exists = false;
    EffectLog *log = nullptr;
    bool failWrites = false; // a write that does not hold: the previous content stays (EnrollmentStorage contract)
    int writes = 0;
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
        writes++;
        if (log)
            log->push_back("write");
        if (n > sizeof(data) || failWrites)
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

Bytes u32be(uint32_t v)
{
    return Bytes{(uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v};
}

// Plays back device-side randomness. With `queue` / `keys` filled (the fixture flows), every draw takes the next entry
// and must have its size, so a swapped draw order fails; otherwise handshake_v1_0's values by size (part 1).
struct ScriptedEntropy : Entropy {
    uint32_t sessionId = 0;
    const uint8_t *deviceNonce = nullptr;
    const KpV1TestKey *ephemeral = nullptr;
    int draws = 0;
    std::deque<Bytes> queue;
    std::deque<const KpV1TestKey *> keys;
    bool random(uint8_t *out, size_t n) override
    {
        draws++;
        if (!queue.empty()) {
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(queue.front().size(), n, "draw order: next scripted draw has another size");
            memcpy(out, queue.front().data(), n);
            queue.pop_front();
            return true;
        }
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
        if (!keys.empty()) {
            memcpy(priv, keys.front()->privateScalar.data, 32);
            memcpy(pub, keys.front()->publicKey.data, 65);
            keys.pop_front();
            return true;
        }
        TEST_ASSERT_NOT_NULL(ephemeral);
        memcpy(priv, ephemeral->privateScalar.data, 32);
        memcpy(pub, ephemeral->publicKey.data, 65);
        return true;
    }
};

// The body name of a plaintext frame, or "secure" (the ENR-3 log entry of a send).
std::string bodyName(const uint8_t *data, size_t len)
{
    Frame f = kynoplan_gnss_v1_Frame_init_zero;
    RejectStage why = RejectStage::NONE;
    if (!decodeFrame(data, len, f, why))
        return "undecodable";
    switch (f.which_body) {
    case kynoplan_gnss_v1_Frame_enroll_challenge_tag:
        return "challenge";
    case kynoplan_gnss_v1_Frame_enroll_status_tag:
        return f.body.enroll_status.state == kynoplan_gnss_v1_EnrollState_ENROLL_STATE_CANCELLED ? "cancelled" : "status";
    case kynoplan_gnss_v1_Frame_enroll_result_tag:
        return f.body.enroll_result.ok ? "result_ok" : "result_fail";
    case kynoplan_gnss_v1_Frame_secure_tag:
        return "secure";
    case kynoplan_gnss_v1_Frame_error_tag:
        return "error";
    default:
        return "other";
    }
}

struct RecordingTransport : PhoneTransport {
    std::vector<Bytes> sent;
    EffectLog *log = nullptr;
    bool up = true;
    bool hwidOk = true;
    bool linkUp() override { return up; }
    bool queueEmpty() override { return true; }
    bool sendFrame(const uint8_t *frame, size_t len) override
    {
        sent.emplace_back(frame, frame + len);
        if (log)
            log->push_back("send:" + bodyName(frame, len));
        return true;
    }
    uint32_t nodeNum() override { return V1_DEVICE.nodeNum; }
    bool hardwareId(uint8_t out[8]) override
    {
        memcpy(out, V1_DEVICE.hardwareId.data, 8);
        return hwidOk;
    }
};

// The BLE link: every peer unresolved (these fixtures model no peers); a drop takes the link down, so the next frame
// arrives on a new connection.
struct RecordingDrop : LinkControl {
    int drops = 0;
    EffectLog *log = nullptr;
    bool *linkDown = nullptr;
    bool *transportUp = nullptr;
    bool peerIdentityAtConnect(const PeerIdentity *, PeerIdentity &) override { return false; }
    bool bondedIdentityNow(PeerIdentity &) override { return false; }
    void requestDrop() override
    {
        drops++;
        if (log)
            log->push_back("drop");
        if (linkDown)
            *linkDown = true;
        if (transportUp)
            *transportUp = false;
    }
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
    EffectLog *log = nullptr;
    void haptic(HapticCue c) override
    {
        cues.push_back(Cue{clock ? *clock : 0, c});
        if (log)
            log->push_back(c == HapticCue::TICK ? "haptic:tick" : c == HapticCue::SHORT ? "haptic:short" : "haptic:long");
    }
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
            TEST_ASSERT_EQUAL(LoadStatus::MISSING, store.load());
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

Bytes withoutNodeNum(const Bytes &frame, const char *what);

// A device frame against a v1.1 fixture frame: an AuthorizationStatus carries node_num (field 10, contract v1.2 6.6),
// which these fixtures predate; it must be the device's node number, and the rest stays byte-exact.
void expectBytes(const Bytes &got, KpV1Bytes want, const char *what)
{
    const Bytes cmp = withoutNodeNum(got, what);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(want.size, cmp.size(), what);
    TEST_ASSERT_EQUAL_MEMORY_MESSAGE(want.data, cmp.data(), want.size, what);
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

Bytes withoutNodeNum(const Bytes &frame, const char *what)
{
    Frame f = kynoplan_gnss_v1_Frame_init_zero;
    RejectStage why = RejectStage::NONE;
    if (!decodeFrame(frame.data(), frame.size(), f, why) || f.which_body != kynoplan_gnss_v1_Frame_authorization_status_tag)
        return frame;
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(V1_DEVICE.nodeNum, f.body.authorization_status.node_num, what);
    f.body.authorization_status.node_num = 0;
    return encode(f);
}

Frame frameOf(pb_size_t tag, uint32_t requestId, uint32_t version = PROTOCOL_VERSION)
{
    Frame f = kynoplan_gnss_v1_Frame_init_zero;
    f.protocol_version = version;
    f.request_id = requestId;
    f.which_body = tag;
    return f;
}

// A refused frame changes nothing: one slot, no transaction, no session, no pending handshake, no stream.
void expectNoStateChange(Device &d, const char *what)
{
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, d.store.slotsUsed(), what);
    TEST_ASSERT_FALSE_MESSAGE(d.engine.transactionForTest().active(), what);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, d.engine.cooldownForTest().failures(), what);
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
                // Steps 1-6 passed, so step 7 (the body's rules) answers. With client_static enrolled and no transaction:
                // an INITIAL Begin is ALREADY_ENROLLED, an ADD_PHONE Begin of client_static KEY_ID_COLLISION, a Proof EXPIRED.
                kynoplan_gnss_v1_ErrorCode want = kynoplan_gnss_v1_ErrorCode_ERROR_ENROLLMENT_EXPIRED;
                const char *wantStage = "transaction";
                if (in.which_body == kynoplan_gnss_v1_Frame_enroll_begin_tag) {
                    wantStage = "mode_precondition";
                    const bool initial = in.body.enroll_begin.mode == kynoplan_gnss_v1_EnrollmentMode_ENROLLMENT_MODE_INITIAL;
                    TEST_ASSERT_TRUE_MESSAGE(initial || memcmp(in.body.enroll_begin.client_public_key.bytes,
                                                               key("client_static").publicKey.data, PUBLIC_KEY_BYTES) == 0,
                                             "test premise: the row's Begin is refused at step 7");
                    want = initial ? kynoplan_gnss_v1_ErrorCode_ERROR_ALREADY_ENROLLED
                                   : kynoplan_gnss_v1_ErrorCode_ERROR_KEY_ID_COLLISION;
                }
                TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_Frame_error_tag, f.which_body, row.name);
                TEST_ASSERT_EQUAL_MESSAGE(want, f.body.error.code, row.name);
                TEST_ASSERT_TRUE_MESSAGE(errorFieldsValid(f.body.error), row.name);
                TEST_ASSERT_EQUAL_STRING_MESSAGE(wantStage, d.stage(), row.name);
                TEST_ASSERT_EQUAL_INT_MESSAGE(0, d.entropy.draws, row.name); // a refused Begin draws nothing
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

// SPEC 6.4.1 / 6.4.2 step 4: an Error is a device -> client body, so one sent to the device is refused like any other
// such body (reference v1_pre_session: "error" is not in V1_DEVICE_RX_BODIES), after the version step. No fixture row
// sends an Error. Kills the earlier silent drop and a drop placed before the version check.
static void test_received_error_frame_answered_unsupported_message_after_version(void)
{
    Device d;
    Frame e = frameOf(kynoplan_gnss_v1_Frame_error_tag, 31);
    d.feed(encode(e));
    const uint8_t want[] = {0x08, 0x80, 0x80, 0x04, 0x10, 0x1f, 0xaa, 0x01, 0x02, 0x08, 0x03};
    const Bytes out = d.take("v1 error");
    TEST_ASSERT_EQUAL_UINT32(sizeof(want), out.size());
    TEST_ASSERT_EQUAL_MEMORY(want, out.data(), sizeof(want));
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ErrorCode_ERROR_UNSUPPORTED_MESSAGE,
                      decodeOk(out.data(), out.size(), "v1").body.error.code);
    TEST_ASSERT_EQUAL_STRING("body", d.stage());

    e.protocol_version = 1;
    d.feed(encode(e));
    const Bytes out2 = d.take("v0 error");
    const Frame g = decodeOk(out2.data(), out2.size(), "v0 error");
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ErrorCode_ERROR_VERSION_UNSUPPORTED, g.body.error.code);
    TEST_ASSERT_EQUAL_UINT32(31, g.request_id);
    TEST_ASSERT_EQUAL_STRING("version", d.stage());
    expectNoStateChange(d, "error body");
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
    TEST_ASSERT_EQUAL(Gesture::Event::NONE, g.sample(false, T0 + 60001));
    TEST_ASSERT_EQUAL(Gesture::Event::RELEASE, g.sample(false, T0 + 60001 + RELEASE_DEBOUNCE_MS));
    TEST_ASSERT_EQUAL(Gesture::Event::NONE, g.sample(false, T0 + 60002 + RELEASE_DEBOUNCE_MS));
    TEST_ASSERT_FALSE(g.pressed());
}

// A release before the tick is a RELEASE without a TICK; the next press starts its own 1000 ms.
static void test_gesture_short_press_no_tick_next_press_restarts(void)
{
    Gesture g;
    TEST_ASSERT_EQUAL(Gesture::Event::PRESS, g.sample(true, T0));
    TEST_ASSERT_EQUAL(Gesture::Event::NONE, g.sample(false, T0 + 999));
    TEST_ASSERT_EQUAL(Gesture::Event::RELEASE, g.sample(false, T0 + 999 + RELEASE_DEBOUNCE_MS));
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

// V-06 (review #4 RISK-401): the X1 button is sampled every 10 ms without debounce, and Gesture took the first released
// sample as the release, so contact bounce ended a press and its next pressed sample was a fresh PRESS edge. Under test:
// Gesture::sample() reports RELEASE only once the released state has lasted RELEASE_DEBOUNCE_MS (30..50 ms); a shorter
// release neither ends the press nor makes a new edge, and the tick still counts from the first edge. A release that
// lasted but went unsampled (sparse samples) is still a release: the next pressed sample is a PRESS. Kills a RELEASE
// on the first released sample, a bounce that restarts the 1000 ms, and a debounce that swallows real releases.
static void test_gesture_release_shorter_than_debounce_is_a_bounce(void)
{
    TEST_ASSERT_TRUE(RELEASE_DEBOUNCE_MS >= 30 && RELEASE_DEBOUNCE_MS <= 50);
    Gesture g;
    TEST_ASSERT_EQUAL(Gesture::Event::PRESS, g.sample(true, T0));
    TEST_ASSERT_EQUAL(Gesture::Event::NONE, g.sample(false, T0 + 400));
    TEST_ASSERT_EQUAL(Gesture::Event::NONE, g.sample(false, T0 + 400 + RELEASE_DEBOUNCE_MS - 1));
    TEST_ASSERT_TRUE_MESSAGE(g.pressed(), "a bounce ended the press");
    TEST_ASSERT_EQUAL_MESSAGE(Gesture::Event::NONE, g.sample(true, T0 + 400 + RELEASE_DEBOUNCE_MS - 1),
                              "a bounce made a new press edge");
    TEST_ASSERT_EQUAL(Gesture::Event::NONE, g.sample(true, T0 + 999));
    TEST_ASSERT_EQUAL_MESSAGE(Gesture::Event::TICK, g.sample(true, T0 + 1000), "the tick counts from the first edge");

    // A second bounce restarts the debounce from its own first released sample.
    TEST_ASSERT_EQUAL(Gesture::Event::NONE, g.sample(false, T0 + 2000));
    TEST_ASSERT_EQUAL(Gesture::Event::NONE, g.sample(true, T0 + 2010));
    TEST_ASSERT_EQUAL(Gesture::Event::NONE, g.sample(false, T0 + 2020));
    TEST_ASSERT_EQUAL(Gesture::Event::NONE, g.sample(false, T0 + 2020 + RELEASE_DEBOUNCE_MS - 1));
    TEST_ASSERT_EQUAL(Gesture::Event::RELEASE, g.sample(false, T0 + 2020 + RELEASE_DEBOUNCE_MS));

    // Control: a release that lasted, seen only by its first sample, then a press: a new edge with its own 1000 ms.
    TEST_ASSERT_EQUAL(Gesture::Event::PRESS, g.sample(true, T0 + 3000));
    TEST_ASSERT_EQUAL(Gesture::Event::NONE, g.sample(false, T0 + 3100));
    TEST_ASSERT_EQUAL_MESSAGE(Gesture::Event::PRESS, g.sample(true, T0 + 3100 + RELEASE_DEBOUNCE_MS),
                              "a lasting release was taken for a bounce");
    TEST_ASSERT_EQUAL(Gesture::Event::NONE, g.sample(true, T0 + 4099 + RELEASE_DEBOUNCE_MS));
    TEST_ASSERT_EQUAL(Gesture::Event::TICK, g.sample(true, T0 + 4100 + RELEASE_DEBOUNCE_MS));
}

// Gesture::letGo(), the instant a releasing HOLD acts: true on exactly the sample that ends a press which had its tick
// and lasted less than HOLD_MAX_MS from press edge to release edge, across the 32-bit wrap. The debounce and a late
// confirming sample do not count into the press; a bounce does. Kills an off-by-one at 2000 ms, a duration measured to
// the confirming sample, letGo() without a tick or left set, and a HOLD lost when the next press comes before any
// sample confirmed the release.
static void test_gesture_let_go_only_from_tick_to_below_2000_ms(void)
{
    const struct {
        uint32_t heldMs;
        uint32_t confirmAfterMs;
        bool letGo;
    } rows[] = {{1000, RELEASE_DEBOUNCE_MS, true},  {1500, RELEASE_DEBOUNCE_MS, true},
                {1999, RELEASE_DEBOUNCE_MS, true},  {1999, 500, true},
                {2000, RELEASE_DEBOUNCE_MS, false}, {2001, RELEASE_DEBOUNCE_MS, false},
                {60000, RELEASE_DEBOUNCE_MS, false}};
    for (const auto &r : rows) {
        char msg[60];
        snprintf(msg, sizeof(msg), "held %u ms, confirmed after %u", (unsigned)r.heldMs, (unsigned)r.confirmAfterMs);
        Gesture g;
        g.sample(true, T0);
        TEST_ASSERT_EQUAL(Gesture::Event::TICK, g.sample(true, T0 + HOLD_TICK_MS));
        TEST_ASSERT_FALSE_MESSAGE(g.letGo(), "not at the tick");
        g.sample(false, T0 + r.heldMs);
        TEST_ASSERT_FALSE_MESSAGE(g.letGo(), "not before the release is confirmed");
        TEST_ASSERT_EQUAL_MESSAGE(Gesture::Event::RELEASE, g.sample(false, T0 + r.heldMs + r.confirmAfterMs), msg);
        TEST_ASSERT_EQUAL_MESSAGE(r.letGo, g.letGo(), msg);
        g.sample(false, T0 + r.heldMs + r.confirmAfterMs + 10);
        TEST_ASSERT_FALSE_MESSAGE(g.letGo(), "one sample only");

        // The same release confirmed by nothing but the next press.
        Gesture q;
        q.sample(true, T0);
        q.sample(true, T0 + HOLD_TICK_MS);
        q.sample(false, T0 + r.heldMs);
        TEST_ASSERT_EQUAL_MESSAGE(Gesture::Event::PRESS, q.sample(true, T0 + r.heldMs + r.confirmAfterMs), msg);
        TEST_ASSERT_EQUAL_MESSAGE(r.letGo, q.letGo(), msg);
        q.sample(true, T0 + r.heldMs + r.confirmAfterMs + 10);
        TEST_ASSERT_FALSE_MESSAGE(q.letGo(), "one sample only");
    }

    Gesture shortPress;
    shortPress.sample(true, T0);
    shortPress.sample(false, T0 + 999);
    TEST_ASSERT_EQUAL(Gesture::Event::RELEASE, shortPress.sample(false, T0 + 999 + RELEASE_DEBOUNCE_MS));
    TEST_ASSERT_FALSE_MESSAGE(shortPress.letGo(), "no tick, no HOLD");

    Gesture bounced;
    bounced.sample(true, T0);
    bounced.sample(true, T0 + HOLD_TICK_MS);
    bounced.sample(false, T0 + 1990);
    bounced.sample(true, T0 + 2000);
    bounced.sample(false, T0 + 2010);
    TEST_ASSERT_EQUAL(Gesture::Event::RELEASE, bounced.sample(false, T0 + 2010 + RELEASE_DEBOUNCE_MS));
    TEST_ASSERT_FALSE_MESSAGE(bounced.letGo(), "a bounce at 1990 ms does not end the press");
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
    TEST_ASSERT_EQUAL(LoadStatus::OK, reread.load());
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

// ---- Part 2: the BLE enrollment transaction and the HOLD (stage S4)

namespace
{
constexpr size_t FLOW_ROWS = 25;
constexpr size_t TRANSCRIPT_ROWS = 4;
constexpr size_t CLIENT_CHECK_ROWS = 10;
constexpr size_t LOCKOUT_FLOW_ROWS = 7;
constexpr size_t RECOVERY_FLOW_ROWS = 14;

template <size_t N> const KpV1TestKey &keyIn(const KpV1TestKey (&table)[N], const char *name)
{
    for (const auto &k : table)
        if (strcmp(k.name, name) == 0)
            return k;
    TEST_FAIL_MESSAGE(name);
    return table[0];
}

EnrollmentSlot slotOf(const KpV1TestKey &k)
{
    EnrollmentSlot slot = {};
    memcpy(slot.clientPublicKey, k.publicKey.data, PUBLIC_KEY_BYTES);
    shortKeyId(slot.clientPublicKey, slot.keyId);
    slot.flags = SLOT_FLAG_USED;
    return slot;
}

// A device that can reboot: engine and store are rebuilt over the same storage, everything RAM-only is lost.
struct Rig {
    EffectLog log;
    MemStorage storage;
    FakeClock clock;
    ScriptedEntropy entropy;
    RecordingTransport transport;
    AvailableStatus status;
    RecordingHaptics haptics;
    RecordingDrop drop;
    std::unique_ptr<EnrollmentStore> store;
    std::unique_ptr<ProtocolEngine> engine;
    uint32_t conn = 1;
    bool linkDown = false;

    Rig(const KpV1TestKey &identity, const std::vector<const KpV1TestKey *> &enrolled)
    {
        storage.log = &log;
        transport.log = &log;
        haptics.log = &log;
        haptics.clock = &clock.ms;
        drop.log = &log;
        drop.linkDown = &linkDown;
        drop.transportUp = &transport.up;
        {
            EnrollmentStore seed(storage);
            TEST_ASSERT_EQUAL(LoadStatus::MISSING, seed.load());
            TEST_ASSERT_EQUAL(EnrollResult::OK, seed.setIdentity(identity.privateScalar.data, identity.publicKey.data));
            for (const KpV1TestKey *k : enrolled)
                TEST_ASSERT_EQUAL(EnrollResult::OK, seed.addSlot(slotOf(*k), false));
        }
        boot();
        log.clear();
    }
    ~Rig()
    {
        engine.reset();
        store.reset();
    }
    void boot()
    {
        engine.reset();
        store.reset(new EnrollmentStore(storage));
        engine.reset(new ProtocolEngine(*store, clock, entropy, transport, status, haptics));
        engine->setLinkControl(&drop);
        TEST_ASSERT_TRUE(engine->begin());
    }
    // Power cycle: the link, the transaction and the 7.4 cooldown are gone; a factory reset completes.
    void reboot(const KpV1TestKey *newIdentity)
    {
        EnrollmentStore::clearFactoryResetLatchForTest();
        if (newIdentity)
            entropy.keys.push_back(newIdentity);
        transport.up = false;
        linkDown = true;
        boot();
        TEST_ASSERT_TRUE_MESSAGE(entropy.keys.empty(), "the new identity was generated at boot");
    }
    // A new link at the clock's instant. These fixtures model the enrollment state only; the release window of a rule 3
    // HOLD before it is v1/device_timing_traces.json's (test_kynoplan_v1_release), so it is forgotten here (fixture notes).
    void ensureLink()
    {
        if (!linkDown)
            return;
        conn++;
        transport.up = true;
        linkDown = false;
        engine->forgetReleaseWindowForTest();
        engine->onLinkEvent(ProtocolEngine::LinkEvent::NEW_CONNECTION);
    }
    void frame(const uint8_t *data, size_t len, uint32_t t)
    {
        clock.ms = t;
        ensureLink();
        engine->onFrame(data, len, conn, t);
    }
    void frame(KpV1Bytes b, uint32_t t) { frame(b.data, b.size, t); }
    void frame(const Bytes &b, uint32_t t) { frame(b.data(), b.size(), t); }
    bool button(bool pressed, uint32_t t)
    {
        clock.ms = t;
        return engine->onButton(pressed, t);
    }
    // Press at pressAt, the tick at pressAt + 1000 and let go in the same instant, the release confirmed
    // RELEASE_DEBOUNCE_MS later; true if every sample was owned.
    bool hold(uint32_t pressAt)
    {
        bool owned = button(true, pressAt);
        owned = button(true, pressAt + HOLD_TICK_MS) && owned;
        owned = button(false, pressAt + HOLD_TICK_MS) && owned;
        return button(false, pressAt + HOLD_TICK_MS + RELEASE_DEBOUNCE_MS) && owned;
    }
    void disconnect()
    {
        transport.up = false;
        linkDown = true;
        engine->onLinkEvent(ProtocolEngine::LinkEvent::DISCONNECTED);
    }
    void configRestart()
    {
        ensureLink();
        engine->onLinkEvent(ProtocolEngine::LinkEvent::CONFIG_RESTART);
    }
    void factoryReset(uint32_t t)
    {
        EnrollmentStore::latchFactoryResetForTest();
        clock.ms = t;
        engine->poll(t, false, 0);
    }
    std::vector<Bytes> takeSent()
    {
        std::vector<Bytes> s;
        s.swap(transport.sent);
        return s;
    }
    // A live session of handshake_v1_0 (client_static), its SessionEstablished taken.
    void establishFixtureSession()
    {
        const KpV1Handshake &v = V1_HANDSHAKE;
        entropy.queue.push_back(u32be(v.sessionId));
        entropy.queue.push_back(Bytes(v.deviceNonce.data, v.deviceNonce.data + v.deviceNonce.size));
        entropy.keys.push_back(&keyIn(V1_KEYS, v.deviceEphemeralKey));
        engine->setDeviceVersionMaxForTest(v.deviceVersionMax);
        frame(V1_HANDSHAKE_FRAMES[0].frame, clock.ms);
        frame(V1_HANDSHAKE_FRAMES[2].frame, clock.ms);
        TEST_ASSERT_TRUE(engine->sessionLive());
        const std::vector<Bytes> s = takeSent();
        TEST_ASSERT_EQUAL_UINT32(2, s.size());
        expectBytes(s[1], V1_SESSION_ESTABLISHED.frame, "SessionEstablished");
        log.clear();
    }
};

// One fixture step in the form all three fixture files share.
struct Step {
    enum Kind : uint8_t {
        FRAME,
        PRESS,
        HOLD,
        TIMEOUT,
        TIMER,
        DISCONNECT,
        CONFIG_RESTART,
        REBOOT,
        FACTORY_RESET,
        EXPIRED_HS,
        NO_LINK
    };
    Kind kind;
    const char *note;
    KpV1Transport transport;
    KpV1Bytes input;
    bool timed;
    uint32_t t;
    bool txDraw;
    uint32_t txId;
    bool sessionDraw;
    uint32_t sessionId;
    const char *ephemeral;
    KpV1Bytes nonce;
    const KpV1Output *outputs;
    uint32_t outputCount;
    uint32_t afterFailures;
    bool hasAfterLockout;
    uint32_t afterLockout;
    const KpV1Bytes *afterKeys;
    size_t afterKeyCount;
    uint32_t afterTxId;
    bool afterEstablished;
    const char *afterIdentity; // lockout only
    const char *newIdentity;   // REBOOT after a factory reset
    bool hasBeforeReboot;
    uint32_t beforeRebootFailures;
    uint32_t beforeRebootLockout;
    uint32_t scenarioT; // lockout_timing t_ms (uptime restarts at a reboot, scenario time does not); 0 otherwise
};

Step::Kind kindOf(KpV1StepKind k)
{
    switch (k) {
    case KP_V1_STEP_FRAME:
    case KP_V1_STEP_SESSION:
        return Step::FRAME;
    case KP_V1_STEP_HOLD:
        return Step::HOLD;
    case KP_V1_STEP_PRESS:
        return Step::PRESS;
    case KP_V1_STEP_TIMEOUT:
        return Step::TIMEOUT;
    case KP_V1_STEP_BLE_DISCONNECT:
        return Step::DISCONNECT;
    default:
        return Step::CONFIG_RESTART;
    }
}

Step stepOf(const KpV1Step &s)
{
    return Step{kindOf(s.kind),
                s.note,
                s.transport,
                s.inputFrame,
                false,
                0,
                s.hasDraws,
                s.drawTransactionId,
                false,
                0,
                nullptr,
                s.drawDeviceNonce,
                V1_OUTPUTS + s.firstOutput,
                s.outputCount,
                s.afterFailures,
                false,
                0,
                s.afterEnrolledKeyIds,
                s.afterEnrolledKeyIdsCount,
                s.afterTransactionId,
                s.afterEstablished,
                nullptr,
                nullptr,
                false,
                0,
                0,
                0};
}

Step stepOf(const KpV1LockoutStep &s)
{
    static const Step::Kind kinds[] = {Step::FRAME,          Step::HOLD,   Step::TIMER,        Step::DISCONNECT,
                                       Step::CONFIG_RESTART, Step::REBOOT, Step::FACTORY_RESET};
    return Step{kinds[s.kind],
                s.note,
                s.transport,
                s.inputFrame,
                true,
                s.uptimeMs,
                s.hasDraws,
                s.drawTransactionId,
                false,
                0,
                nullptr,
                s.drawDeviceNonce,
                V1_LOCKOUT_OUTPUTS + s.firstOutput,
                s.outputCount,
                s.afterFailures,
                true,
                s.afterLockoutRemainingMs,
                s.afterEnrolledKeyIds,
                s.afterEnrolledKeyIdsCount,
                s.afterTransactionId,
                s.afterEstablished,
                s.afterDeviceIdentityKey,
                s.newIdentityKey,
                s.hasBeforeReboot,
                s.beforeRebootFailures,
                s.beforeRebootLockoutRemainingMs,
                s.tMs};
}

Step stepOf(const KpV1RecoveryStep &s)
{
    static const Step::Kind kinds[] = {Step::FRAME,      Step::HOLD,           Step::TIMEOUT,
                                       Step::DISCONNECT, Step::CONFIG_RESTART, Step::EXPIRED_HS,
                                       Step::REBOOT,     Step::FACTORY_RESET,  Step::NO_LINK};
    return Step{kinds[s.kind],
                s.note,
                s.transport,
                s.inputFrame,
                false,
                0,
                s.hasDrawTransactionId,
                s.drawTransactionId,
                s.hasDrawSessionId,
                s.drawSessionId,
                s.drawDeviceEphemeralKey,
                s.drawDeviceNonce,
                V1_RECOVERY_OUTPUTS + s.firstOutput,
                s.outputCount,
                s.afterFailures,
                false,
                0,
                s.afterEnrolledKeyIds,
                s.afterEnrolledKeyIdsCount,
                s.afterTransactionId,
                s.afterEstablished,
                nullptr,
                s.newIdentityKey,
                false,
                0,
                0,
                0};
}

struct Counts {
    size_t steps = 0, outputs = 0, holds = 0, presses = 0, challenges = 0;
};

// Replays one flow against a Rig: every output byte-exact and in order, every `after` field, every device draw consumed
// exactly when a Challenge is sent (a refused Begin draws nothing). Untimed fixtures get synthetic instants 2 000 ms
// apart; a PRESS is followed by its HOLD tick 1 000 ms later with the steps between them inside that second. A timed
// cancelling HOLD less than a HOLD away from both its neighbours is pressed before the step that precedes it, so that
// its confirmed release, where it acts, falls on the fixture's instant.
template <size_t N>
void replayFlow(Rig &rig, const char *flow, const std::vector<Step> &steps, const KpV1TestKey (&keys)[N], Counts &counts)
{
    constexpr uint32_t ACTS_AFTER_MS = HOLD_TICK_MS + RELEASE_DEBOUNCE_MS; // a releasing HOLD let go at its tick
    // A commit (its only answer is the EnrollResult) acts at the tick, everything else at the confirmed release.
    auto commits = [](const Step &s) {
        return s.outputCount && bodyName(s.outputs[0].frame.data, s.outputs[0].frame.size).compare(0, 6, "result") == 0;
    };
    auto pressedEarly = [&](size_t h) {
        return h > 0 && h + 1 < steps.size() && steps[h].timed && steps[h].kind == Step::HOLD && steps[h].outputCount &&
               !commits(steps[h]) && std::max(steps[h - 1].t, steps[h].t - HOLD_TICK_MS) + ACTS_AFTER_MS > steps[h + 1].t;
    };
    uint32_t now = rig.clock.ms;
    uint32_t beginAt = now;
    bool pressPending = false;
    uint32_t pressAt = 0;
    uint32_t prevScenarioT = 0;
    for (size_t i = 0; i < steps.size(); i++) {
        const Step &s = steps[i];
        char msg[200];
        snprintf(msg, sizeof(msg), "%s step %u (%s)", flow, (unsigned)i, s.note ? s.note : "");
        const uint32_t prev = now;
        if (s.timed)
            now = s.t;
        else if (pressPending)
            now = s.kind == Step::HOLD ? pressAt + HOLD_TICK_MS : now + 100;
        else if (s.kind == Step::TIMEOUT)
            now = beginAt + ENROLL_TRANSACTION_MS;
        else if (s.kind == Step::EXPIRED_HS)
            now += HANDSHAKE_EXPIRES_MS;
        else
            now += 2000;
        if (pressedEarly(i + 1)) {
            pressAt = steps[i + 1].t - ACTS_AFTER_MS;
            TEST_ASSERT_TRUE_MESSAGE(prev <= pressAt && pressAt <= now, "harness: the press fits before one step only");
            rig.button(true, pressAt);
            pressPending = true;
        }

        rig.entropy.queue.clear();
        rig.entropy.keys.clear();
        if (s.txDraw) {
            rig.entropy.queue.push_back(u32be(s.txId));
            rig.entropy.queue.push_back(Bytes(s.nonce.data, s.nonce.data + s.nonce.size));
        }
        if (s.sessionDraw) {
            rig.entropy.queue.push_back(u32be(s.sessionId));
            rig.entropy.queue.push_back(Bytes(s.nonce.data, s.nonce.data + s.nonce.size));
            rig.entropy.keys.push_back(&keyIn(keys, s.ephemeral));
        }
        const size_t queued = rig.entropy.queue.size();
        counts.steps++;

        switch (s.kind) {
        case Step::FRAME:
            if (s.transport == KP_V1_TRANSPORT_BLE)
                rig.frame(s.input, now);
            else
                rig.clock.ms = now; // USB / LoRa: dropped at ingress (test_kynoplan_local_only), never reaches the engine
            break;
        case Step::PRESS:
            // Owned exactly when the transaction is established at the press edge (6.2 step 4).
            TEST_ASSERT_EQUAL_MESSAGE(rig.engine->transactionForTest().established(), rig.button(true, now), msg);
            pressPending = true;
            pressAt = now;
            counts.presses++;
            break;
        case Step::HOLD: {
            counts.holds++;
            if (!pressPending) {
                uint32_t press = now - HOLD_TICK_MS;
                if (!s.timed)
                    press = prev + 1;
                else if (press < prev)
                    press = prev; // the press edge comes after the previous step (wrap-free: fixture instants are small)
                rig.button(true, press);
                now = press + HOLD_TICK_MS;
                if (s.timed && i + 1 < steps.size())
                    TEST_ASSERT_TRUE_MESSAGE(now <= steps[i + 1].t, "harness: the tick fits before the next step");
            }
            const uint32_t tick = pressedEarly(i) ? now - RELEASE_DEBOUNCE_MS : now;
            const bool confirmFits = !s.timed || i + 1 == steps.size() || tick + RELEASE_DEBOUNCE_MS <= steps[i + 1].t;
            // The HOLD right after the 120 s timeout has no room: it must stay behind the timeout and answers nothing.
            TEST_ASSERT_TRUE_MESSAGE(commits(s) || !s.outputCount || confirmFits,
                                     "harness: the release fits before the next step");
            rig.button(true, tick);
            rig.button(false, tick);
            const size_t logAtTick = rig.log.size();
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(commits(s) ? s.outputCount : 0, rig.transport.sent.size(), msg);
            TEST_ASSERT_EQUAL_INT_MESSAGE(0, rig.drop.drops, msg);
            if (confirmFits)
                rig.button(false, tick + RELEASE_DEBOUNCE_MS);
            if (commits(s))
                TEST_ASSERT_EQUAL_UINT32_MESSAGE(logAtTick, rig.log.size(), msg);
            pressPending = false;
            break;
        }
        case Step::TIMEOUT:
            rig.clock.ms = now - 1;
            rig.engine->poll(now - 1, false, 0);
            TEST_ASSERT_TRUE_MESSAGE(rig.transport.sent.empty(), "nothing at Begin + 119 999");
            // fallthrough
        case Step::TIMER:
        case Step::EXPIRED_HS:
            rig.clock.ms = now;
            rig.engine->poll(now, false, 0);
            break;
        case Step::DISCONNECT:
            rig.clock.ms = now;
            rig.disconnect();
            break;
        case Step::CONFIG_RESTART:
            rig.clock.ms = now;
            rig.configRestart();
            break;
        case Step::REBOOT:
            if (s.hasBeforeReboot) { // at the reboot's instant on the old boot's uptime
                const uint32_t upBefore = prev + (s.scenarioT - prevScenarioT);
                TEST_ASSERT_EQUAL_UINT32_MESSAGE(s.beforeRebootFailures, rig.engine->cooldownForTest().failures(), msg);
                TEST_ASSERT_EQUAL_UINT32_MESSAGE(s.beforeRebootLockout, rig.engine->cooldownForTest().remainingMs(upBefore), msg);
            }
            rig.clock.ms = now;
            rig.reboot(s.newIdentity ? &keyIn(keys, s.newIdentity) : nullptr);
            break;
        case Step::FACTORY_RESET:
            rig.factoryReset(now);
            break;
        case Step::NO_LINK:
            break; // client side: phone B cannot connect, nothing reaches the device
        }

        // Outputs, byte for byte and in order (lost outputs are sent; the loss is the link's).
        const std::vector<Bytes> sent = rig.takeSent();
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(s.outputCount, sent.size(), msg);
        bool challenged = false;
        for (uint32_t o = 0; o < s.outputCount; o++) {
            const KpV1Output &want = s.outputs[o];
            TEST_ASSERT_EQUAL_MESSAGE(KP_V1_TRANSPORT_BLE, want.transport, msg);
            expectBytes(sent[o], want.frame, msg);
            const std::string name = bodyName(sent[o].data(), sent[o].size());
            challenged = challenged || name == "challenge";
            if (name == "challenge")
                beginAt = now;
            counts.outputs++;
        }
        counts.challenges += challenged ? 1 : 0;
        const bool handshakeChallenge = s.sessionDraw && !sent.empty();
        if (queued)
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(challenged || handshakeChallenge ? 0 : queued, rig.entropy.queue.size(), msg);

        // after: the 7.4 counter (and cooldown), the enrolled keys in slot order, the transaction, the signing identity.
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(s.afterFailures, rig.engine->cooldownForTest().failures(), msg);
        if (s.hasAfterLockout)
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(s.afterLockout, rig.engine->cooldownForTest().remainingMs(now), msg);
        EnrollmentSlot slots[ENROLL_SLOT_COUNT];
        const size_t n = rig.store->list(slots, ENROLL_SLOT_COUNT);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(s.afterKeyCount, n, msg);
        for (size_t k = 0; k < n && k < s.afterKeyCount; k++)
            TEST_ASSERT_EQUAL_MEMORY_MESSAGE(s.afterKeys[k].data, slots[k].keyId, KEY_ID_BYTES, msg);
        const EnrollTransaction &txn = rig.engine->transactionForTest();
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(s.afterTxId, txn.active() ? txn.id() : 0, msg);
        TEST_ASSERT_EQUAL_MESSAGE(s.afterEstablished, txn.established(), msg);
        if (s.afterIdentity && rig.store->hasIdentity())
            TEST_ASSERT_EQUAL_MEMORY_MESSAGE(keyIn(keys, s.afterIdentity).publicKey.data, rig.store->identityPublic(),
                                             PUBLIC_KEY_BYTES, msg);
        if (s.afterIdentity && !rig.store->hasIdentity())
            TEST_ASSERT_EQUAL_MESSAGE(Step::FACTORY_RESET, s.kind, msg); // wiped until the next boot generates one
        // Nothing on the button is ever counted, and only a rule 3 HOLD drops the link.
        if (s.kind != Step::HOLD)
            TEST_ASSERT_EQUAL_INT_MESSAGE(0, rig.drop.drops, msg);
        rig.drop.drops = 0;
        prevScenarioT = s.scenarioT;
    }
}
} // namespace

// Every row of the part-2 tables is replayed below.
static void test_v1_enroll_part2_tables_complete(void)
{
    TEST_ASSERT_EQUAL_UINT32(FLOW_ROWS, countOf(V1_FLOWS));
    TEST_ASSERT_EQUAL_UINT32(TRANSCRIPT_ROWS, countOf(V1_TRANSCRIPTS));
    TEST_ASSERT_EQUAL_UINT32(CLIENT_CHECK_ROWS, countOf(V1_CLIENT_CHECKS));
    TEST_ASSERT_EQUAL_UINT32(LOCKOUT_FLOW_ROWS, countOf(V1_LOCKOUT_FLOWS));
    TEST_ASSERT_EQUAL_UINT32(RECOVERY_FLOW_ROWS, countOf(V1_RECOVERY_FLOWS));
    TEST_ASSERT_EQUAL_UINT32(ENROLL_TRANSACTION_MS, V1_DEVICE.transactionTimeoutMs);
    TEST_ASSERT_EQUAL_UINT32(ENROLL_TRANSACTION_MS, V1_LOCKOUT_DEVICE.transactionTimeoutMs);
    TEST_ASSERT_EQUAL_UINT32(ENROLL_TRANSACTION_MS, V1_RECOVERY_DEVICE.transactionTimeoutMs);
    TEST_ASSERT_EQUAL_MEMORY(V1_DEVICE.hardwareId.data, V1_LOCKOUT_DEVICE.hardwareId.data, HARDWARE_ID_BYTES);
    TEST_ASSERT_EQUAL_MEMORY(V1_DEVICE.hardwareId.data, V1_RECOVERY_DEVICE.hardwareId.data, HARDWARE_ID_BYTES);
    TEST_ASSERT_EQUAL_UINT32(V1_DEVICE.nodeNum, V1_LOCKOUT_DEVICE.nodeNum);
    TEST_ASSERT_EQUAL_UINT32(V1_DEVICE.nodeNum, V1_RECOVERY_DEVICE.nodeNum);
}

// SPEC 6.4.3: U, both signed messages (labels KPGNSS-v1/ble-enroll-device, -client), the RFC 6979 device signature,
// H256(U) and key_id from the firmware builders, byte for byte; the client signature verifies over the client message.
static void test_transcripts_U_labels_and_signatures_byteExact(void)
{
    for (const KpV1Transcript &t : V1_TRANSCRIPTS) {
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(PROTOCOL_VERSION, t.protocolVersion, t.name);
        const KpV1TestKey &device = key(t.deviceKey);
        uint8_t u[ENROLL_TRANSCRIPT_MAX_BYTES];
        const size_t uLen = enrollTranscript(t.protocolVersion, t.transactionId, (uint8_t)t.mode, t.nodeNum, t.hardwareId.data,
                                             t.deviceIdentityKey.data, t.deviceNonce.data, t.clientPublicKey.data,
                                             t.clientNonce.data, t.labelUtf8.data, t.labelUtf8.size, u);
        expectBytes(u, uLen, t.U, t.name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(ENROLL_TRANSCRIPT_MIN_BYTES + t.labelUtf8.size, uLen, t.name);
        uint8_t dm[ENROLL_DEVICE_MESSAGE_MAX_BYTES];
        expectBytes(dm, enrollDeviceMessage(u, uLen, dm), t.deviceSignedMessage, t.name);
        uint8_t sig[SIGNATURE_BYTES];
        TEST_ASSERT_TRUE(crypto::ecdsaSign(device.privateScalar.data, device.publicKey.data, t.deviceSignedMessage.data,
                                           t.deviceSignedMessage.size, sig));
        expectBytes(sig, sizeof(sig), t.deviceSignature, t.name);
        uint8_t cm[ENROLL_CLIENT_MESSAGE_MAX_BYTES];
        expectBytes(cm, enrollClientMessage(u, uLen, t.deviceSignature.data, cm), t.clientSignedMessage, t.name);
        TEST_ASSERT_TRUE_MESSAGE(crypto::ecdsaVerify(t.clientPublicKey.data, t.clientSignedMessage.data,
                                                     t.clientSignedMessage.size, t.clientSignature.data),
                                 t.name);
        uint8_t h[crypto::SHA256_LEN];
        crypto::sha256(u, uLen, h);
        expectBytes(h, sizeof(h), t.transcriptHash, t.name);
        uint8_t kid[KEY_ID_BYTES];
        shortKeyId(t.clientPublicKey.data, kid);
        expectBytes(kid, sizeof(kid), t.keyId, t.name);
        TEST_ASSERT_EQUAL_MEMORY_MESSAGE(device.publicKey.data, t.deviceIdentityKey.data, PUBLIC_KEY_BYTES, t.name);
    }
}

// The device side of the client checks: a device_signature verifies over the device's own U only, never over the U a
// client built from a tampered value, and never under the USB-era label; the Challenge carries the device's node_num
// and a device_id under 8 bytes makes enrollment unavailable (Q6), so no U is ever built from a short id.
static void test_clientChecks_device_signature_binds_device_U_only(void)
{
    size_t withU = 0;
    for (const KpV1ClientCheck &c : V1_CLIENT_CHECKS) {
        TEST_ASSERT_FALSE_MESSAGE(c.clientVerifies, c.name);
        if (c.deviceU.size == 0)
            continue;
        withU++;
        uint8_t m[ENROLL_DEVICE_MESSAGE_MAX_BYTES];
        size_t n = enrollDeviceMessage(c.deviceU.data, c.deviceU.size, m);
        const bool usbEra = c.deviceSignedMessage.size != 0;
        TEST_ASSERT_EQUAL_MESSAGE(!usbEra, crypto::ecdsaVerify(c.deviceIdentityKey.data, m, n, c.deviceSignature.data), c.name);
        if (usbEra)
            TEST_ASSERT_TRUE_MESSAGE(crypto::ecdsaVerify(c.deviceIdentityKey.data, c.deviceSignedMessage.data,
                                                         c.deviceSignedMessage.size, c.deviceSignature.data),
                                     c.name);
        n = enrollDeviceMessage(c.clientU.data, c.clientU.size, m);
        TEST_ASSERT_FALSE_MESSAGE(crypto::ecdsaVerify(c.deviceIdentityKey.data, m, n, c.deviceSignature.data), c.name);
    }
    TEST_ASSERT_EQUAL_UINT32(8, withU);
}

// SPEC 6.2-6.4 and 3.4 rules 1 and 3: all 25 ble_enrollment flows through the engine.
static void test_bleEnrollment_flows_byteExact_every_after_field(void)
{
    Counts counts;
    for (const KpV1Flow &f : V1_FLOWS) {
        std::vector<const KpV1TestKey *> enrolled;
        for (size_t k = 0; k < f.initialEnrolledKeysCount; k++)
            enrolled.push_back(&key(f.initialEnrolledKeys[k]));
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(ENROLLMENT_SLOTS, f.slotsTotal, f.name);
        Rig rig(key("device_identity"), enrolled);
        if (f.hasSession)
            rig.establishFixtureSession();
        std::vector<Step> steps;
        for (uint32_t i = 0; i < f.stepCount; i++) {
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(&f - V1_FLOWS, V1_STEPS[f.firstStep + i].flow, f.name);
            steps.push_back(stepOf(V1_STEPS[f.firstStep + i]));
        }
        replayFlow(rig, f.name, steps, V1_KEYS, counts);
    }
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_STEPS), counts.steps);
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_OUTPUTS), counts.outputs);
    TEST_ASSERT_EQUAL_UINT32(2, counts.presses);
}

// SPEC 7.4 / 10.4: all lockout_timing flows on the device's uptime clock (reboots restart it at 0).
static void test_lockoutTiming_flows_byteExact_every_after_field(void)
{
    Counts counts;
    for (const KpV1LockoutFlow &f : V1_LOCKOUT_FLOWS) {
        std::vector<const KpV1TestKey *> enrolled;
        for (size_t k = 0; k < f.initialEnrolledKeysCount; k++)
            enrolled.push_back(&keyIn(V1_LOCKOUT_KEYS, f.initialEnrolledKeys[k]));
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, f.initialFailures, f.name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, f.initialLockoutRemainingMs, f.name);
        TEST_ASSERT_FALSE_MESSAGE(f.hasSession, f.name);
        Rig rig(keyIn(V1_LOCKOUT_KEYS, f.initialDeviceIdentityKey), enrolled);
        rig.clock.ms = 0;
        std::vector<Step> steps;
        for (uint32_t i = 0; i < f.stepCount; i++)
            steps.push_back(stepOf(V1_LOCKOUT_STEPS[f.firstStep + i]));
        replayFlow(rig, f.name, steps, V1_LOCKOUT_KEYS, counts);
        EnrollmentStore::clearFactoryResetLatchForTest();
    }
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_LOCKOUT_STEPS), counts.steps);
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_LOCKOUT_OUTPUTS), counts.outputs);
}

// SPEC 6.2 Lost result: all enrollment_recovery flows, the BLE verification handshakes included (session_id, nonce and
// ephemeral key from the fixture's draws; SessionEstablished byte-exact).
static void test_enrollmentRecovery_flows_byteExact_every_after_field(void)
{
    Counts counts;
    for (const KpV1RecoveryFlow &f : V1_RECOVERY_FLOWS) {
        std::vector<const KpV1TestKey *> enrolled;
        for (size_t k = 0; k < f.initialEnrolledKeysCount; k++)
            enrolled.push_back(&keyIn(V1_RECOVERY_KEYS, f.initialEnrolledKeys[k]));
        Rig rig(keyIn(V1_RECOVERY_KEYS, "device_identity"), enrolled);
        std::vector<Step> steps;
        for (uint32_t i = 0; i < f.stepCount; i++)
            steps.push_back(stepOf(V1_RECOVERY_STEPS[f.firstStep + i]));
        replayFlow(rig, f.name, steps, V1_RECOVERY_KEYS, counts);
        EnrollmentStore::clearFactoryResetLatchForTest();
    }
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_RECOVERY_STEPS), counts.steps);
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_RECOVERY_OUTPUTS), counts.outputs);
}

namespace
{
// An INITIAL transaction of transcripts[0] (initial_ok) on an empty device, established at `at`, outputs taken.
void establishInitial(Rig &rig, uint32_t at)
{
    const KpV1Flow &f = V1_FLOWS[0];
    const KpV1Step &begin = V1_STEPS[f.firstStep];
    rig.entropy.queue.push_back(u32be(begin.drawTransactionId));
    rig.entropy.queue.push_back(Bytes(begin.drawDeviceNonce.data, begin.drawDeviceNonce.data + begin.drawDeviceNonce.size));
    rig.frame(begin.inputFrame, at);
    rig.frame(V1_STEPS[f.firstStep + 1].inputFrame, at);
    TEST_ASSERT_TRUE(rig.engine->transactionForTest().established());
    TEST_ASSERT_EQUAL_UINT32(2, rig.takeSent().size());
    rig.log.clear();
}

std::unique_ptr<Rig> emptyRig()
{
    return std::unique_ptr<Rig>(new Rig(key("device_identity"), {}));
}

Frame decodeSent(const Bytes &b)
{
    return decodeOk(b.data(), b.size(), "sent frame");
}
} // namespace

// SPEC 6.2 step 5 and ENR-3: the HOLD tick first (review DEF-404: the handler lets go at about 1 s, not after the
// durable write), then the durable write, the success haptic and EnrollResult; nothing at the release. Kills a missing
// tick, a success haptic or a Result before the write and a commit at the release.
static void test_commit_order_write_then_haptic_then_result(void)
{
    auto rig = emptyRig();
    establishInitial(*rig, 10000);
    TEST_ASSERT_TRUE(rig->button(true, 11000));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, rig->log.size(), "nothing at the press edge");
    TEST_ASSERT_TRUE(rig->button(true, 11999));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, rig->log.size(), "nothing at 999 ms");
    TEST_ASSERT_TRUE(rig->button(true, 12000));
    const EffectLog want = {"haptic:tick", "write", "haptic:short", "send:result_ok"};
    TEST_ASSERT_TRUE_MESSAGE(rig->log == want, "6.2 step 5 tick, then ENR-3 order: write, success haptic, Result");
    TEST_ASSERT_EQUAL_UINT32(1, rig->store->slotsUsed());
    TEST_ASSERT_TRUE(rig->button(false, 12500));
    rig->engine->poll(12300, false, 0);
    const EffectLog after = {"haptic:tick", "write", "haptic:short", "send:result_ok", "haptic:short"};
    TEST_ASSERT_TRUE_MESSAGE(rig->log == after, "the second SHORT 300 ms later; the release adds nothing");
    TEST_ASSERT_EQUAL_INT(0, rig->drop.drops);
    // Durable: a reboot right after keeps the slot (initial_reboot_after_durable_write).
    rig->reboot(nullptr);
    TEST_ASSERT_EQUAL_UINT32(1, rig->store->slotsUsed());
}

// ENR-3 failure path: a write that does not hold -> Result{STORAGE} after the FAILURE haptic, nothing stored, not
// counted; a reboot finds the store as before the write (the reboot-before-durable-write storage fault).
static void test_commit_failed_write_storage_result_nothing_stored(void)
{
    auto rig = emptyRig();
    establishInitial(*rig, 10000);
    rig->storage.failWrites = true;
    rig->hold(11000);
    const EffectLog want = {"haptic:tick", "write", "haptic:long", "send:result_fail"};
    TEST_ASSERT_TRUE_MESSAGE(rig->log == want, "HOLD tick, failed write, FAILURE, Result");
    const std::vector<Bytes> sent = rig->takeSent();
    const Frame r = decodeSent(sent[0]);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ErrorCode_ERROR_STORAGE, r.body.enroll_result.error);
    TEST_ASSERT_FALSE(r.body.enroll_result.ok);
    TEST_ASSERT_EQUAL_UINT32(0, r.request_id);
    TEST_ASSERT_EQUAL_UINT32(0, rig->store->slotsUsed());
    TEST_ASSERT_FALSE(rig->engine->transactionForTest().active());
    TEST_ASSERT_EQUAL_UINT32(0, rig->engine->cooldownForTest().failures());
    rig->storage.failWrites = false;
    rig->reboot(nullptr);
    TEST_ASSERT_EQUAL_UINT32(0, rig->store->slotsUsed());
}

namespace
{
// Flash behind the real AtomicFileStorage: operations numbered from 0; from powerLossAt on nothing reaches flash (the
// power went), and reboot() brings it back with what was durable.
class CrashFs : public FileOps
{
  public:
    std::map<std::string, Bytes> files;
    int ops = 0;
    int powerLossAt = -1;
    int renameAt = -1; // the operation that made the last write durable
    void lock() override {}
    void unlock() override {}
    FileStat stat(const char *p) override
    {
        if (!step())
            return FileStat::ERROR;
        return files.count(p) ? FileStat::FOUND : FileStat::NOT_FOUND;
    }
    bool mkdir(const char *) override { return step(); }
    bool remove(const char *p) override { return step() && files.erase(p) > 0; }
    bool create(const char *p, const uint8_t *buf, size_t len) override
    {
        if (!step())
            return false;
        files[p].assign(buf, buf + len);
        return true;
    }
    EnrollmentStorage::ReadStatus read(const char *p, uint8_t *buf, size_t cap, size_t &n) override
    {
        n = 0;
        if (!step())
            return EnrollmentStorage::ReadStatus::ERROR;
        auto it = files.find(p);
        if (it == files.end())
            return EnrollmentStorage::ReadStatus::MISSING;
        n = it->second.size() < cap ? it->second.size() : cap;
        memcpy(buf, it->second.data(), n);
        return EnrollmentStorage::ReadStatus::OK;
    }
    bool rename(const char *from, const char *to) override
    {
        const int k = ops;
        if (!step() || !files.count(from))
            return false;
        files[to] = files[from];
        files.erase(from);
        renameAt = k;
        return true;
    }
    void reboot()
    {
        powerLossAt = -1;
        ops = 0;
    }

  private:
    bool step()
    {
        const int k = ops++;
        return powerLossAt < 0 || k < powerLossAt;
    }
};
} // namespace

// ENR-3 with the real atomic write (enrollment_recovery initial_reboot_before / after_durable_write): the power goes
// at every operation of the HOLD's write in turn, then the device boots over the same flash. Before the rename
// nothing is stored (the leftover temporary copy is rolled back at boot, the identity is kept) and no Result{ok} was
// ever sent; from the rename on the slot is there after the boot. Kills a Result or success haptic ahead of the
// durable write and a commit that survives an interrupted write.
static void test_power_loss_at_every_write_operation_of_the_commit(void)
{
    const KpV1Flow &f = V1_FLOWS[0];
    const KpV1Step &begin = V1_STEPS[f.firstStep];
    bool sawBefore = false, sawAfter = false;
    for (int k = 0; k < 16; k++) {
        CrashFs fs;
        AtomicFileStorage storage(fs);
        {
            EnrollmentStore seed(storage);
            TEST_ASSERT_EQUAL(LoadStatus::MISSING, seed.load());
            TEST_ASSERT_EQUAL(EnrollResult::OK,
                              seed.setIdentity(key("device_identity").privateScalar.data, key("device_identity").publicKey.data));
        }
        FakeClock clock;
        ScriptedEntropy entropy;
        RecordingTransport transport;
        AvailableStatus status;
        RecordingHaptics haptics;
        EffectLog log;
        transport.log = &log;
        haptics.log = &log;
        bool committedCleanly = false;
        {
            EnrollmentStore store(storage);
            ProtocolEngine engine(store, clock, entropy, transport, status, haptics);
            TEST_ASSERT_TRUE(engine.begin());
            entropy.queue.push_back(u32be(begin.drawTransactionId));
            entropy.queue.push_back(Bytes(begin.drawDeviceNonce.data, begin.drawDeviceNonce.data + begin.drawDeviceNonce.size));
            engine.onFrame(begin.inputFrame.data, begin.inputFrame.size, 1, 1000);
            engine.onFrame(V1_STEPS[f.firstStep + 1].inputFrame.data, V1_STEPS[f.firstStep + 1].inputFrame.size, 1, 1000);
            TEST_ASSERT_TRUE(engine.transactionForTest().established());
            log.clear();
            fs.renameAt = -1;
            fs.powerLossAt = fs.ops + k;
            engine.onButton(true, 2000);
            engine.onButton(true, 3000);
            committedCleanly = fs.renameAt >= 0;
            const bool sentOk = std::find(log.begin(), log.end(), "send:result_ok") != log.end();
            const bool hapticOk = std::find(log.begin(), log.end(), "haptic:short") != log.end();
            TEST_ASSERT_TRUE_MESSAGE(!sentOk || committedCleanly, "Result{ok} without a durable write");
            TEST_ASSERT_TRUE_MESSAGE(!hapticOk || committedCleanly, "success haptic without a durable write");
        }
        fs.reboot();
        EnrollmentStore rebooted(storage);
        ProtocolEngine engine(rebooted, clock, entropy, transport, status, haptics);
        TEST_ASSERT_TRUE(engine.begin());
        TEST_ASSERT_FALSE_MESSAGE(fs.files.count(ENROLLMENT_FILE_TMP_PATH), "the temporary copy is rolled back at boot");
        TEST_ASSERT_EQUAL_MEMORY(key("device_identity").publicKey.data, rebooted.identityPublic(), PUBLIC_KEY_BYTES);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(committedCleanly ? 1 : 0, rebooted.slotsUsed(), "stored exactly if durable");
        sawBefore = sawBefore || !committedCleanly;
        sawAfter = sawAfter || committedCleanly; // k past the write's last operation: no power loss at all
    }
    TEST_ASSERT_TRUE(sawBefore);
    TEST_ASSERT_TRUE(sawAfter);
}

// Ownership: a 4 s hold that committed stays owned on every sample up to and including its release (no stock long
// press or shutdown can start), and the next press, with no transaction left, is not owned. Kills ownership dropped at
// the commit.
static void test_ownership_commit_press_owned_until_release_4s(void)
{
    auto rig = emptyRig();
    establishInitial(*rig, 10000);
    TEST_ASSERT_TRUE_MESSAGE(rig->button(false, 10500), "an idle sample at WAITING_FOR_HOLD is owned");
    uint32_t t = 11000;
    for (; t <= 15000; t += 50)
        TEST_ASSERT_TRUE_MESSAGE(rig->button(true, t), "owned through the 4 s hold");
    TEST_ASSERT_EQUAL_UINT32(1, rig->store->slotsUsed());
    TEST_ASSERT_TRUE_MESSAGE(rig->button(false, t), "the release sample is owned");
    TEST_ASSERT_TRUE_MESSAGE(rig->button(false, t + RELEASE_DEBOUNCE_MS), "the sample that confirms the release is owned");
    TEST_ASSERT_FALSE(rig->button(false, t + 50));
    TEST_ASSERT_FALSE_MESSAGE(rig->button(true, t + 100), "the next press: no transaction, not owned");
    TEST_ASSERT_FALSE(rig->button(true, t + 5000));
    TEST_ASSERT_FALSE(rig->button(false, t + 5050));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, rig->store->slotsUsed(), "one press, one commit");
}

// Ownership at NONE and CHALLENGED. A plain HOLD with no transaction is observed, not
// owned (Q2); before the first frame there is no link (rule 4), so it sends and drops nothing (the plain release with a
// link is test_plain_hold_releases_the_link_unowned). A press at CHALLENGED held on past 2 s is never owned, so
// ButtonThread's own long press can still switch the tracker off, and it cancels nothing; one let go in time cancels on
// the sample that confirms its release, and only that sample is owned (no stock click). Kills a claim at the tick, which
// kept the shutdown from a press held at CHALLENGED, a cancel without its claim, and a claim that outlives the press.
static void test_ownership_none_and_challenged_not_owned_plain_hold_not_owned(void)
{
    auto rig = emptyRig();
    for (uint32_t t = 1000; t <= 6000; t += 50)
        TEST_ASSERT_FALSE_MESSAGE(rig->button(true, t), "a plain HOLD outside a transaction is never owned");
    TEST_ASSERT_FALSE(rig->button(false, 6050));
    TEST_ASSERT_EQUAL_UINT32(0, rig->log.size());
    TEST_ASSERT_EQUAL_INT(0, rig->drop.drops);

    const KpV1Step &begin = V1_STEPS[V1_FLOWS[0].firstStep];
    rig->entropy.queue.push_back(u32be(begin.drawTransactionId));
    rig->entropy.queue.push_back(Bytes(begin.drawDeviceNonce.data, begin.drawDeviceNonce.data + begin.drawDeviceNonce.size));
    rig->frame(begin.inputFrame, 7000);
    rig->takeSent();
    rig->log.clear();
    TEST_ASSERT_FALSE_MESSAGE(rig->button(false, 7100), "an idle sample at CHALLENGED is not owned");
    TEST_ASSERT_FALSE_MESSAGE(rig->button(true, 8000), "a press at CHALLENGED is not owned");
    TEST_ASSERT_FALSE(rig->button(true, 8999));
    for (uint32_t t = 9000; t <= 13000; t += 50)
        TEST_ASSERT_FALSE_MESSAGE(rig->button(true, t), "a press held on at CHALLENGED is the stock shutdown's");
    TEST_ASSERT_FALSE(rig->button(false, 13050));
    TEST_ASSERT_FALSE(rig->button(false, 13050 + RELEASE_DEBOUNCE_MS));
    const EffectLog cueOnly = {"haptic:tick"};
    TEST_ASSERT_TRUE_MESSAGE(rig->log == cueOnly, "held past 2 s: the cue, nothing cancelled, no drop");
    TEST_ASSERT_TRUE(rig->engine->transactionForTest().active());
    rig->log.clear();

    TEST_ASSERT_FALSE(rig->button(true, 14000));
    TEST_ASSERT_FALSE_MESSAGE(rig->button(true, 15000), "the tick claims nothing");
    TEST_ASSERT_FALSE(rig->button(false, 15500));
    TEST_ASSERT_TRUE_MESSAGE(rig->log == cueOnly, "nothing cancelled before the release is confirmed");
    TEST_ASSERT_TRUE_MESSAGE(rig->button(false, 15500 + RELEASE_DEBOUNCE_MS), "the cancelling release is owned");
    TEST_ASSERT_FALSE_MESSAGE(rig->button(false, 15550), "and nothing after it");
    const EffectLog want = {"haptic:tick", "send:cancelled", "drop"};
    TEST_ASSERT_TRUE_MESSAGE(rig->log == want, "rule 3: the cue, then CANCELLED and the drop at the release");
    const Frame c = decodeSent(rig->takeSent()[0]);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_CancelReason_CANCEL_REASON_RELEASED_BY_BUTTON, c.body.enroll_status.reason);
    TEST_ASSERT_EQUAL_UINT32(begin.drawTransactionId, c.body.enroll_status.transaction_id);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, c.request_id, "a push, never the Begin's request id");
    TEST_ASSERT_EQUAL_UINT32(0, rig->engine->cooldownForTest().failures());
}

// SPEC 3.4 rule 3 without a transaction: with the link up and nothing on it, a HOLD gives the haptic tick at 1 000 ms
// (6.2 step 5: "press until the haptic tick", so the handler lets go before the stock long press) and releases the link
// once the button is let go - no frame (nothing to cancel, no session), the drop, and the 120 s window from that
// release. It is never owned (the stock long press stays reachable). Kills a plain HOLD that does nothing, one that
// releases at the tick, one that claims the press, and a release without its tick.
static void test_plain_hold_releases_the_link_unowned(void)
{
    auto rig = emptyRig();
    rig->frame(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 5)), 1000); // the link is up
    rig->takeSent();
    rig->log.clear();
    TEST_ASSERT_FALSE(rig->button(true, 2000));
    TEST_ASSERT_FALSE(rig->button(true, 2999));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, rig->log.size(), "nothing before the tick");
    TEST_ASSERT_FALSE_MESSAGE(rig->button(true, 3000), "the tick is not owned");
    TEST_ASSERT_FALSE(rig->button(true, 3490));
    TEST_ASSERT_FALSE(rig->button(false, 3500));
    TEST_ASSERT_EQUAL_INT_MESSAGE(0, rig->drop.drops, "no drop before the release is confirmed");
    TEST_ASSERT_FALSE_MESSAGE(rig->button(false, 3500 + RELEASE_DEBOUNCE_MS), "the releasing sample is not owned");
    const EffectLog want = {"haptic:tick", "drop"};
    TEST_ASSERT_TRUE_MESSAGE(rig->log == want, "the tick, then the drop: no frame");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, rig->haptics.cues.size(), "one tick, at the HOLD tick");
    TEST_ASSERT_EQUAL_UINT32(3000, rig->haptics.cues[0].atMs);
    TEST_ASSERT_TRUE(rig->takeSent().empty());
    TEST_ASSERT_TRUE(rig->engine->linkPolicyForTest().windowOpen());
    TEST_ASSERT_EQUAL_UINT32(3500 + RELEASE_DEBOUNCE_MS + RELEASE_WINDOW_MS, rig->engine->linkPolicyForTest().windowUntilMs());
}

// Owner finding: a press held to switch the tracker off must not release the link on its way there. Through the engine
// with a live session, at an ordinary instant and across the millis() wrap: let go from the tick up to 1 999 ms the HOLD
// sends SessionEnded and drops the link, but only after the button is let go; at 2 000 ms and longer there is the cue at
// the tick and nothing else (no frame, no drop, no window, the session lives), and no sample is owned, so the stock
// shutdown goes on. Kills a release at the tick, a missing upper limit, one off by one, one that counts the debounce into
// the press, and a wrapping comparison.
static void test_hold_releases_only_when_let_go_before_2000_ms(void)
{
    const struct {
        uint32_t heldMs;
        bool releases;
    } rows[] = {{1000, true}, {1500, true}, {1999, true}, {2000, false}, {2001, false}, {4500, false}};
    for (const uint32_t pressAt : {(uint32_t)50000, (uint32_t)(0u - 1500u)})
        for (const auto &r : rows) {
            char msg[60];
            snprintf(msg, sizeof(msg), "pressed at %u, held %u ms", (unsigned)pressAt, (unsigned)r.heldMs);
            Rig rig(key("device_identity"), {&key("client_static")});
            rig.clock.ms = pressAt - 500;
            rig.establishFixtureSession();
            TEST_ASSERT_FALSE(rig.button(true, pressAt));
            TEST_ASSERT_FALSE(rig.button(true, pressAt + HOLD_TICK_MS));
            TEST_ASSERT_FALSE(rig.button(true, pressAt + r.heldMs - 1));
            TEST_ASSERT_FALSE(rig.button(false, pressAt + r.heldMs));
            const EffectLog cue = {"haptic:tick"};
            TEST_ASSERT_TRUE_MESSAGE(rig.log == cue, msg);
            TEST_ASSERT_TRUE_MESSAGE(rig.engine->sessionLive(), msg);
            TEST_ASSERT_FALSE_MESSAGE(rig.button(false, pressAt + r.heldMs + RELEASE_DEBOUNCE_MS), msg);
            const EffectLog released = {"haptic:tick", "send:secure", "drop"};
            TEST_ASSERT_TRUE_MESSAGE(rig.log == (r.releases ? released : cue), msg);
            TEST_ASSERT_EQUAL_MESSAGE(!r.releases, rig.engine->sessionLive(), msg);
            TEST_ASSERT_EQUAL_MESSAGE(r.releases, rig.engine->linkPolicyForTest().windowOpen(), msg);
            TEST_ASSERT_EQUAL_MESSAGE(!r.releases, rig.engine->linkPolicyForTest().linkUp(), msg);
        }
}

// The button is pressed again before any sample confirmed the release (ButtonThread samples up to 100 ms apart): the
// HOLD that was let go still releases the link on that sample, and the new press belongs to the stock button, also when
// the HOLD cancelled a transaction. Kills a HOLD lost to a quick second press, and a claim that takes the new press.
static void test_hold_let_go_before_a_quick_second_press_still_cancels(void)
{
    auto rig = emptyRig();
    const KpV1Step &begin = V1_STEPS[V1_FLOWS[0].firstStep];
    rig->entropy.queue.push_back(u32be(begin.drawTransactionId));
    rig->entropy.queue.push_back(Bytes(begin.drawDeviceNonce.data, begin.drawDeviceNonce.data + begin.drawDeviceNonce.size));
    rig->frame(begin.inputFrame, 7000);
    rig->takeSent();
    rig->log.clear();
    rig->button(true, 8000);
    rig->button(true, 9000);
    rig->button(false, 9200);
    TEST_ASSERT_FALSE_MESSAGE(rig->button(true, 9200 + RELEASE_DEBOUNCE_MS), "the second press is not owned");
    const EffectLog want = {"haptic:tick", "send:cancelled", "drop"};
    TEST_ASSERT_TRUE_MESSAGE(rig->log == want, "the HOLD let go before it cancels");
    TEST_ASSERT_FALSE(rig->button(true, 9300));
}

namespace
{
// INITIAL Begin, the press 100 ms later at pressAt while CHALLENGED, its Proof 100 ms into the press: established.
std::unique_ptr<Rig> pressedBeforeEstablishment(uint32_t pressAt)
{
    auto rig = emptyRig();
    const KpV1Flow &f = V1_FLOWS[0];
    const KpV1Step &begin = V1_STEPS[f.firstStep];
    rig->entropy.queue.push_back(u32be(begin.drawTransactionId));
    rig->entropy.queue.push_back(Bytes(begin.drawDeviceNonce.data, begin.drawDeviceNonce.data + begin.drawDeviceNonce.size));
    rig->frame(begin.inputFrame, pressAt - 100);
    TEST_ASSERT_FALSE(rig->button(true, pressAt));
    rig->frame(V1_STEPS[f.firstStep + 1].inputFrame, pressAt + 100);
    TEST_ASSERT_TRUE(rig->engine->transactionForTest().established());
    rig->takeSent();
    rig->log.clear();
    return rig;
}
} // namespace

// A press that began before its transaction was established, held through the establishment. It never commits (6.2 step
// 5), and held to 2 000 ms or more it must still reach the stock shutdown: no sample is owned while it is down, nor
// after its release, where OneButton needs several polls to report the long release; nothing is cancelled. Let go
// earlier, it is owned from the first released sample (6.2 step 4): the stock click fires only after the release, so it
// is swallowed, and from the tick on rule 3 cancels. Kills an establishment that takes over a running press, a release
// sample owned after a shutdown press, and a short press whose click gets through.
static void test_press_before_establishment_reaches_shutdown_short_one_is_swallowed(void)
{
    const uint32_t p = 20000;
    for (const uint32_t held : {300u, 1500u, 1999u, 2000u, 4500u}) {
        char msg[40];
        snprintf(msg, sizeof(msg), "held %u ms", (unsigned)held);
        auto rig = pressedBeforeEstablishment(p);
        for (uint32_t t = 110; t < held; t += 10)
            TEST_ASSERT_FALSE_MESSAGE(rig->button(true, p + t), msg);
        const bool shutdown = held >= 2000;
        for (const uint32_t after : {0u, 10u, 20u, 30u, RELEASE_DEBOUNCE_MS})
            TEST_ASSERT_EQUAL_MESSAGE(!shutdown, rig->button(false, p + held + after), msg);
        const bool cancels = held >= HOLD_TICK_MS && !shutdown;
        TEST_ASSERT_EQUAL_INT_MESSAGE(cancels ? 1 : 0, rig->drop.drops, msg);
        TEST_ASSERT_EQUAL_MESSAGE(!cancels, rig->engine->transactionForTest().established(), msg);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(cancels ? 1 : 0, rig->takeSent().size(), msg);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, rig->store->slotsUsed(), msg);
        TEST_ASSERT_EQUAL_MESSAGE(held == 300, rig->button(false, p + held + 100), msg);
        // The next press is made at WAITING_FOR_HOLD: owned from its edge, as any other.
        TEST_ASSERT_EQUAL_MESSAGE(!cancels, rig->button(true, p + held + 1000), msg);
    }
}

// The same press with a contact bounce at 1 500 ms, below the 2 000 ms limit. The bounced released sample may be owned
// (it looks like a short release), but the press goes on, so no pressed sample after it is: ButtonThread starts the press
// afresh there and can still reach the shutdown. Kills an ownership judged by the last release edge alone, which the
// bounce leaves short until the button is really let go.
static void test_bounce_in_a_press_before_establishment_keeps_shutdown(void)
{
    const uint32_t p = 20000;
    auto rig = pressedBeforeEstablishment(p);
    for (uint32_t t = 110; t < 1500; t += 10)
        TEST_ASSERT_FALSE(rig->button(true, p + t));
    rig->button(false, p + 1500);
    for (uint32_t t = 1510; t < 6000; t += 10)
        TEST_ASSERT_FALSE_MESSAGE(rig->button(true, p + t), "the bounce handed the press to the engine");
    for (const uint32_t after : {0u, 10u, 20u, 30u, RELEASE_DEBOUNCE_MS})
        TEST_ASSERT_FALSE_MESSAGE(rig->button(false, p + 6000 + after), "the stock long release was lost");
    const EffectLog cue = {"haptic:tick"};
    TEST_ASSERT_TRUE_MESSAGE(rig->log == cue, "held past 2 s: nothing cancelled");
    TEST_ASSERT_TRUE(rig->engine->transactionForTest().established());
}

// The second press comes before any sample confirmed the release of a HOLD that began before establishment: the same
// sample first cancels the transaction, so the new press finds none and is the stock button's to its end. Kills an
// ownership decided before the cancel, which kept the second press from a click or a shutdown.
static void test_second_press_after_a_cancelling_hold_is_not_owned(void)
{
    const uint32_t p = 20000;
    auto rig = pressedBeforeEstablishment(p);
    TEST_ASSERT_FALSE(rig->button(true, p + 1000));
    rig->button(false, p + 1200);
    const uint32_t second = p + 1200 + RELEASE_DEBOUNCE_MS;
    for (uint32_t t = 0; t <= 4500; t += 50)
        TEST_ASSERT_FALSE_MESSAGE(rig->button(true, second + t), "the second press belongs to the stock button");
    TEST_ASSERT_FALSE(rig->button(false, second + 4550));
    const EffectLog want = {"haptic:tick", "send:cancelled", "drop"};
    TEST_ASSERT_TRUE_MESSAGE(rig->log == want, "the first HOLD cancels once; the second press does nothing");
}

// A HOLD releases the link it was held on. With no link at the tick (no cue), or with that link gone and another phone
// connected before the button is let go, the release does nothing: no drop, no window, the new link stays. Control: the
// same link at tick and release is released. Kills a release that takes whatever link is up, which dropped a phone that
// had just connected and refused it for 120 s.
static void test_hold_releases_only_the_link_of_its_tick(void)
{
    const Bytes caps = encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 5));
    for (int c = 0; c < 3; c++) {
        static const char *const names[] = {"no link at the tick", "another link since the tick", "control: the same link"};
        auto rig = emptyRig();
        if (c > 0)
            rig->frame(caps, 1000);
        rig->log.clear();
        rig->button(true, 2000);
        rig->button(true, 3000);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(c > 0 ? 1 : 0, rig->haptics.cues.size(), names[c]);
        if (c == 1) {
            rig->clock.ms = 3100;
            rig->disconnect();
            // Not through ensureLink(): it starts a fresh LinkPolicy, which would forget the tick's link by itself.
            rig->conn++;
            rig->transport.up = true;
            rig->linkDown = false;
            rig->engine->onLinkEvent(ProtocolEngine::LinkEvent::NEW_CONNECTION, 3150);
        }
        rig->frame(caps, 3200);
        TEST_ASSERT_TRUE_MESSAGE(rig->engine->linkPolicyForTest().linkUp(), names[c]);
        rig->button(false, 3500);
        rig->button(false, 3500 + RELEASE_DEBOUNCE_MS);
        TEST_ASSERT_EQUAL_INT_MESSAGE(c == 2 ? 1 : 0, rig->drop.drops, names[c]);
        TEST_ASSERT_EQUAL_MESSAGE(c == 2, rig->engine->linkPolicyForTest().windowOpen(), names[c]);
        TEST_ASSERT_EQUAL_MESSAGE(c != 2, rig->engine->linkPolicyForTest().linkUp(), names[c]);
    }
}

// SPEC 6.2 step 5 / 3.4: every rule 3 release ticks exactly once at the HOLD tick, before its frames (a session-only
// release: tick, SessionEnded, drop), while a HOLD that releases nothing stays silent. Rule 4 after a timer drop is the
// discriminating case: the tick fires the expired admission deadline first (DROP_LINK, ADMISSION_TIMEOUT) and then finds no
// link, so the drop is the timer's and no tick may play. Rule 1 (the tick, then SUCCESS) and rule 2 (nothing) are pinned by
// test_commit_order_write_then_haptic_then_result and test_rule2_stream_at_release_ignores_hold_stopped_during_press_cancels.
// Kills a tick for any DROP_LINK, a second tick from the cancel path, and a release without a tick.
static void test_rule3_release_ticks_once_timer_drop_before_rule4_is_silent(void)
{
    Rig rig(key("device_identity"), {&key("client_static")});
    rig.establishFixtureSession();
    rig.hold(rig.clock.ms + 100);
    const EffectLog want = {"haptic:tick", "send:secure", "drop"};
    TEST_ASSERT_TRUE_MESSAGE(rig.log == want, "session-only release: tick, SessionEnded, drop");
    TEST_ASSERT_TRUE(rig.engine->linkPolicyForTest().windowOpen());

    // A new link inside the window (its admission deadline armed), never admitted; the HOLD comes after the deadline.
    const uint32_t at = rig.clock.ms + 1000;
    rig.conn++;
    rig.transport.up = true;
    rig.linkDown = false;
    rig.engine->onLinkEvent(ProtocolEngine::LinkEvent::NEW_CONNECTION, at);
    TEST_ASSERT_TRUE(rig.engine->linkPolicyForTest().admissionArmed());
    rig.log.clear();
    rig.haptics.cues.clear();
    rig.button(true, at + ADMISSION_MS - HOLD_TICK_MS);
    // A frame queued 1 ms before the deadline keeps onButton()'s own timer pass short of it (10.4 horizon), so the
    // admission drop is fired at the tick itself, before its decision.
    rig.clock.ms = at + ADMISSION_MS;
    rig.engine->onButton(true, at + ADMISSION_MS, true, at + ADMISSION_MS - 1);
    rig.button(false, at + ADMISSION_MS);
    rig.button(false, at + ADMISSION_MS + RELEASE_DEBOUNCE_MS);
    const EffectLog timer = {"drop"};
    TEST_ASSERT_TRUE_MESSAGE(rig.log == timer, "the admission drop only: rule 4 plays nothing");
    TEST_ASSERT_EQUAL_UINT32(0, rig.haptics.cues.size());
}

// ENR-2, same transaction: a press at WAITING_FOR_HOLD of transaction A, then a replacement B that is established before
// the tick. The tick must not commit B (its press edge came before B existed): rule 3 cancels B when the button is let
// go. Kills a commit condition that checks only "established at the edge and now".
static void test_press_edge_on_replaced_transaction_never_commits_the_new_one(void)
{
    auto rig = emptyRig();
    establishInitial(*rig, 10000);
    TEST_ASSERT_TRUE(rig->button(true, 11000));
    const KpV1Flow &r = V1_FLOWS[8]; // press_edge_after_waiting_for_hold_commits: another transaction of the same key
    const KpV1Step &begin = V1_STEPS[r.firstStep];
    rig->entropy.queue.push_back(u32be(begin.drawTransactionId));
    rig->entropy.queue.push_back(Bytes(begin.drawDeviceNonce.data, begin.drawDeviceNonce.data + begin.drawDeviceNonce.size));
    rig->frame(begin.inputFrame, 11100);
    rig->frame(V1_STEPS[r.firstStep + 1].inputFrame, 11200);
    TEST_ASSERT_TRUE(rig->engine->transactionForTest().established());
    TEST_ASSERT_EQUAL_UINT32(begin.drawTransactionId, rig->engine->transactionForTest().id());
    rig->takeSent();
    TEST_ASSERT_TRUE(rig->button(true, 12000));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, rig->store->slotsUsed(), "a press before B was established committed B");
    TEST_ASSERT_TRUE_MESSAGE(rig->takeSent().empty(), "nothing cancelled while the button is held");
    TEST_ASSERT_TRUE(rig->button(false, 12100));
    TEST_ASSERT_TRUE_MESSAGE(rig->button(false, 12100 + RELEASE_DEBOUNCE_MS), "the cancelling release is owned");
    TEST_ASSERT_EQUAL_UINT32(0, rig->store->slotsUsed());
    const std::vector<Bytes> sent = rig->takeSent();
    TEST_ASSERT_EQUAL_UINT32(1, sent.size());
    const Frame c = decodeSent(sent[0]);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_CancelReason_CANCEL_REASON_RELEASED_BY_BUTTON, c.body.enroll_status.reason);
    TEST_ASSERT_EQUAL_UINT32(begin.drawTransactionId, c.body.enroll_status.transaction_id);
}

// V-06 (review #4 RISK-401) through the engine: a press made while the transaction is CHALLENGED, held past its
// establishment, may not commit it (3.4: the HOLD follows establishment). Before the debounce, one released 10 ms
// sample after establishment ended that press and the next pressed sample was a new edge, so the bounce turned it into
// a press made at WAITING_FOR_HOLD whose tick committed. Under test: ProtocolEngine::onButton() through ButtonArbiter
// and Gesture: the bounce at +400/+410 keeps the first edge, so the tick at +1000 only cues and the release at +1510
// cancels (rule 3: CANCELLED, drop); nothing commits. Control: a release of 50 ms is real, the next press is a new edge
// after establishment, and its tick commits. Kills a release taken from a single released sample.
static void test_release_bounce_after_establishment_never_commits(void)
{
    for (int bounce = 1; bounce >= 0; bounce--) {
        auto rig = emptyRig();
        const KpV1Flow &f = V1_FLOWS[0];
        const KpV1Step &begin = V1_STEPS[f.firstStep];
        rig->entropy.queue.push_back(u32be(begin.drawTransactionId));
        rig->entropy.queue.push_back(Bytes(begin.drawDeviceNonce.data, begin.drawDeviceNonce.data + begin.drawDeviceNonce.size));
        const uint32_t b = 20000;
        rig->frame(begin.inputFrame, b - 100);
        rig->takeSent();
        rig->button(true, b);
        rig->frame(V1_STEPS[f.firstStep + 1].inputFrame, b + 300);
        TEST_ASSERT_TRUE(rig->engine->transactionForTest().established());
        rig->takeSent();
        rig->log.clear();
        rig->button(true, b + 390);
        const uint32_t releasedUntil = bounce ? b + 400 : b + 450; // released samples at +400 .. this
        for (uint32_t t = b + 400; t <= releasedUntil; t += 10)
            rig->button(false, t);
        const uint32_t pressedAgain = releasedUntil + 10;
        for (uint32_t t = pressedAgain; t <= b + 1500; t += 10)
            rig->button(true, t);
        rig->button(false, b + 1510);
        rig->button(false, b + 1510 + RELEASE_DEBOUNCE_MS);
        if (bounce) {
            const EffectLog want = {"haptic:tick", "send:cancelled", "drop"};
            TEST_ASSERT_TRUE_MESSAGE(rig->log == want, "the bounce: the first edge's tick, then rule 3, no commit");
            TEST_ASSERT_EQUAL_UINT32(1, rig->haptics.cues.size());
            TEST_ASSERT_EQUAL_UINT32(b + HOLD_TICK_MS, rig->haptics.cues[0].atMs);
            TEST_ASSERT_EQUAL_UINT32(0, rig->store->slotsUsed());
            const Frame c = decodeSent(rig->takeSent().at(0));
            TEST_ASSERT_EQUAL(kynoplan_gnss_v1_CancelReason_CANCEL_REASON_RELEASED_BY_BUTTON, c.body.enroll_status.reason);
        } else {
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, rig->store->slotsUsed(), "control: a 50 ms release, then a HOLD commits");
            TEST_ASSERT_EQUAL_INT(0, rig->drop.drops);
        }
    }
}

// Rule 3 beside a live session (REL-7): CANCELLED, then SessionEnded{RELEASED_BY_BUTTON} sealed in the session, then the
// drop; the session ends, the stored enrollments do not change.
static void test_rule3_with_live_session_sessionEnded_before_drop(void)
{
    Rig rig(key("device_identity"), {&key("client_static")});
    rig.establishFixtureSession();
    const KpV1Flow &f = V1_FLOWS[3]; // add_phone_ok_hold
    const KpV1Step &begin = V1_STEPS[f.firstStep];
    rig.entropy.queue.push_back(u32be(begin.drawTransactionId));
    rig.entropy.queue.push_back(Bytes(begin.drawDeviceNonce.data, begin.drawDeviceNonce.data + begin.drawDeviceNonce.size));
    rig.frame(begin.inputFrame, rig.clock.ms + 100);
    rig.takeSent();
    rig.log.clear();
    rig.hold(rig.clock.ms + 100);
    const EffectLog want = {"haptic:tick", "send:cancelled", "send:secure", "drop"};
    TEST_ASSERT_TRUE_MESSAGE(rig.log == want, "CANCELLED, SessionEnded, then the drop");
    TEST_ASSERT_FALSE(rig.engine->sessionLive());
    const std::vector<Bytes> sent = rig.takeSent();
    TEST_ASSERT_EQUAL_UINT32(SECURE_FRAME_BYTES, sent[1].size());
    SecureChannel client;
    TEST_ASSERT_TRUE(client.begin(V1_SESSION.sessionId, PROTOCOL_VERSION, V1_SESSION.kC2d.data, V1_SESSION.kD2c.data,
                                  SecureChannel::Role::CLIENT));
    SecureMessage m;
    RejectStage why = RejectStage::NONE;
    TEST_ASSERT_TRUE(client.open(decodeSent(sent[1]), m, why));
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_session_ended_tag, m.which_body);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SessionEndReason_SESSION_END_REASON_RELEASED_BY_BUTTON, m.body.session_ended.reason);
    TEST_ASSERT_EQUAL_UINT32(1, rig.store->slotsUsed());
}

// RC2, rule 2 when the HOLD would act: with a CHALLENGED transaction, a stream that runs when the button is let go (also
// one started during the press) holds the HOLD back: nothing sent, no haptic (Q8), not owned, the transaction stays. One
// started after the tick, when the cue to let go has already played, holds it back all the same. A stream stopped during
// the press does not: rule 3 cancels. Kills a rule 2 that is decided at the press edge or at the tick.
static void test_rule2_stream_at_release_ignores_hold_stopped_during_press_cancels(void)
{
    Rig rig(key("device_identity"), {&key("client_static")});
    rig.establishFixtureSession();
    SecureChannel client;
    TEST_ASSERT_TRUE(client.begin(V1_SESSION.sessionId, PROTOCOL_VERSION, V1_SESSION.kC2d.data, V1_SESSION.kD2c.data,
                                  SecureChannel::Role::CLIENT));
    uint32_t rid = 100;
    auto sendSecure = [&](pb_size_t tag, uint32_t at) {
        SecureMessage m = kynoplan_gnss_v1_SecureMessage_init_zero;
        m.request_id = ++rid;
        m.which_body = tag;
        if (tag == kynoplan_gnss_v1_SecureMessage_start_stream_tag) {
            m.body.start_stream.requested_period_ms = 1000;
            rig.entropy.queue.push_back(u32be(0x0a0b0c00 + rid)); // the stream_id draw, a fresh one per stream
        }
        uint8_t f[SECURE_FRAME_BYTES];
        TEST_ASSERT_TRUE(client.seal(m, f));
        rig.frame(f, sizeof(f), at);
        const std::vector<Bytes> s = rig.takeSent();
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, s.size(), "one StreamStatus");
        SecureMessage resp;
        RejectStage why = RejectStage::NONE;
        TEST_ASSERT_TRUE_MESSAGE(client.open(decodeSent(s[0]), resp, why), rejectStageName(why));
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_SecureMessage_stream_status_tag, resp.which_body,
                                         std::to_string((int)resp.body.error.code).c_str());
    };
    const KpV1Step &begin = V1_STEPS[V1_FLOWS[3].firstStep];
    rig.entropy.queue.push_back(u32be(begin.drawTransactionId));
    rig.entropy.queue.push_back(Bytes(begin.drawDeviceNonce.data, begin.drawDeviceNonce.data + begin.drawDeviceNonce.size));
    uint32_t t = rig.clock.ms + 100;
    rig.frame(begin.inputFrame, t);
    rig.takeSent();
    // Started during the press: ignored, and no cue at the tick.
    TEST_ASSERT_FALSE(rig.button(true, t + 100));
    sendSecure(kynoplan_gnss_v1_SecureMessage_start_stream_tag, t + 200);
    TEST_ASSERT_TRUE(rig.engine->wantsReceiverAwake());
    rig.log.clear();
    TEST_ASSERT_FALSE_MESSAGE(rig.button(true, t + 1100), "an ignored HOLD is not owned");
    TEST_ASSERT_FALSE(rig.button(false, t + 1200));
    TEST_ASSERT_FALSE(rig.button(false, t + 1200 + RELEASE_DEBOUNCE_MS));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, rig.log.size(), "ignored: nothing sent, no haptic, no drop");
    TEST_ASSERT_EQUAL_UINT32(begin.drawTransactionId, rig.engine->transactionForTest().id());
    // Running at the press and at the release: ignored.
    rig.hold(t + 1500);
    TEST_ASSERT_EQUAL_UINT32(0, rig.log.size());
    TEST_ASSERT_TRUE(rig.engine->transactionForTest().active());
    // Started between the tick and the release: the cue has played, the release does nothing.
    sendSecure(kynoplan_gnss_v1_SecureMessage_stop_stream_tag, t + 2700);
    rig.log.clear();
    TEST_ASSERT_FALSE(rig.button(true, t + 3000));
    TEST_ASSERT_FALSE(rig.button(true, t + 4000));
    const EffectLog cue = {"haptic:tick"};
    TEST_ASSERT_TRUE_MESSAGE(rig.log == cue, "no stream at the tick: the cue");
    sendSecure(kynoplan_gnss_v1_SecureMessage_start_stream_tag, t + 4200);
    rig.log.clear();
    TEST_ASSERT_FALSE(rig.button(false, t + 4500));
    TEST_ASSERT_FALSE(rig.button(false, t + 4500 + RELEASE_DEBOUNCE_MS));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, rig.log.size(), "a stream running at the release: ignored");
    TEST_ASSERT_TRUE(rig.engine->transactionForTest().active());
    // Stopped during the press: rule 3 cancels.
    TEST_ASSERT_FALSE(rig.button(true, t + 6000));
    sendSecure(kynoplan_gnss_v1_SecureMessage_stop_stream_tag, t + 6100);
    TEST_ASSERT_FALSE(rig.engine->wantsReceiverAwake());
    rig.log.clear();
    TEST_ASSERT_FALSE(rig.button(true, t + 7000));
    TEST_ASSERT_TRUE(rig.engine->transactionForTest().active());
    TEST_ASSERT_FALSE(rig.button(false, t + 7100));
    TEST_ASSERT_TRUE(rig.button(false, t + 7100 + RELEASE_DEBOUNCE_MS));
    TEST_ASSERT_FALSE(rig.engine->transactionForTest().active());
    TEST_ASSERT_EQUAL_STRING("send:cancelled", rig.log.at(1).c_str());
}

// Q6: a device_id under 8 bytes makes EnrollBegin ERROR_UNAVAILABLE (request id echoed, stage availability): no draw,
// no transaction, a live one untouched.
static void test_short_device_id_begin_unavailable_no_draw(void)
{
    auto rig = emptyRig();
    rig->transport.hwidOk = false;
    const KpV1Step &begin = V1_STEPS[V1_FLOWS[0].firstStep];
    rig->frame(begin.inputFrame, 1000);
    const Frame e = decodeSent(rig->takeSent().at(0));
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ErrorCode_ERROR_UNAVAILABLE, e.body.error.code);
    TEST_ASSERT_EQUAL_UINT32(31, e.request_id);
    TEST_ASSERT_EQUAL_STRING("availability", rejectStageName(rig->engine->lastRejectStage()));
    TEST_ASSERT_EQUAL_INT(0, rig->entropy.draws);
    TEST_ASSERT_FALSE(rig->engine->transactionForTest().active());
}

// A Begin whose Challenge cannot be sent (linkUp() false: no BLE link, a drop pending, a full side queue) costs no
// draw and no signature, as handleHello() does, and leaves a live transaction alone: no CANCELLED{REPLACED}, the same
// transaction id. Bounds a Begin flood to the answers the link can carry. Kills a Begin that signs (draws) before the
// link check or replaces the live transaction first.
static void test_begin_with_link_down_draws_and_signs_nothing_live_transaction_kept(void)
{
    auto rig = emptyRig();
    const KpV1Step &begin = V1_STEPS[V1_FLOWS[0].firstStep];
    rig->transport.up = false;
    rig->frame(begin.inputFrame, 1000);
    TEST_ASSERT_TRUE(rig->takeSent().empty());
    TEST_ASSERT_EQUAL_STRING("link_down", rejectStageName(rig->engine->lastRejectStage()));
    TEST_ASSERT_EQUAL_INT(0, rig->entropy.draws);
    TEST_ASSERT_FALSE(rig->engine->transactionForTest().active());

    rig->transport.up = true;
    rig->entropy.queue.push_back(u32be(begin.drawTransactionId));
    rig->entropy.queue.push_back(Bytes(begin.drawDeviceNonce.data, begin.drawDeviceNonce.data + begin.drawDeviceNonce.size));
    rig->frame(begin.inputFrame, 2000);
    expectBytes(rig->takeSent().at(0), V1_OUTPUTS[begin.firstOutput].frame, "Challenge with the link up");
    const int draws = rig->entropy.draws;
    rig->transport.up = false;
    rig->frame(begin.inputFrame, 3000);
    TEST_ASSERT_EQUAL_INT_MESSAGE(draws, rig->entropy.draws, "a replacing Begin drew with the link down");
    TEST_ASSERT_TRUE(rig->engine->transactionForTest().active());
    TEST_ASSERT_EQUAL_UINT32(begin.drawTransactionId, rig->engine->transactionForTest().id());
    TEST_ASSERT_TRUE(rig->takeSent().empty());
}

// SPEC 7.4 cooldown across the 32-bit wrap: poll() ends an expired cooldown, so a Begin long afterwards whose instant has
// wrapped back inside [s, s + 60 000) of the old start (here s = 0, the Begin at 10) is not refused. Without the expiry
// in poll() only the next query clears it, and a query 2^32 ms later reads it as running again. Kills a cooldown that
// expires lazily only.
static void test_cooldown_expired_by_poll_survives_the_millis_wrap(void)
{
    auto rig = emptyRig();
    for (uint32_t i = 0; i < ENROLL_COOLDOWN_FAILURES; i++)
        rig->engine->cooldownForTest().recordFailure(0);
    rig->engine->poll(ENROLL_COOLDOWN_MS - 1, false, 0);
    TEST_ASSERT_EQUAL_UINT32(1, rig->engine->cooldownForTest().remainingMs(ENROLL_COOLDOWN_MS - 1)); // still running
    rig->engine->poll(ENROLL_COOLDOWN_MS, false, 0);
    const KpV1Step &begin = V1_STEPS[V1_FLOWS[0].firstStep];
    rig->entropy.queue.push_back(u32be(begin.drawTransactionId));
    rig->entropy.queue.push_back(Bytes(begin.drawDeviceNonce.data, begin.drawDeviceNonce.data + begin.drawDeviceNonce.size));
    rig->frame(begin.inputFrame, 10); // 2^32 + 10 ms after the start
    expectBytes(rig->takeSent().at(0), V1_OUTPUTS[begin.firstOutput].frame, "Challenge, not RATE_LIMITED");
}

// Draw order per Begin: random(4) transaction_id big-endian, redrawn while 0, then random(16) device_nonce; the
// Challenge carries the second id and the transcript is bound to it (the Proof of initial_ok still verifies).
static void test_begin_redraws_zero_transaction_id(void)
{
    auto rig = emptyRig();
    const KpV1Step &begin = V1_STEPS[V1_FLOWS[0].firstStep];
    rig->entropy.queue.push_back(u32be(0));
    rig->entropy.queue.push_back(u32be(begin.drawTransactionId));
    rig->entropy.queue.push_back(Bytes(begin.drawDeviceNonce.data, begin.drawDeviceNonce.data + begin.drawDeviceNonce.size));
    rig->frame(begin.inputFrame, 1000);
    TEST_ASSERT_EQUAL_UINT32(0, rig->entropy.queue.size());
    expectBytes(rig->takeSent().at(0), V1_OUTPUTS[begin.firstOutput].frame, "Challenge after a zero draw");
}

// 10.4 at the button: a press at WAITING_FOR_HOLD whose tick falls at or after Begin + 120 000 commits nothing; the
// timeout is pushed first, and the press stays owned until its release.
static void test_tick_after_transaction_deadline_commits_nothing(void)
{
    auto rig = emptyRig();
    establishInitial(*rig, 10000);
    TEST_ASSERT_TRUE(rig->button(true, 10000 + ENROLL_TRANSACTION_MS - 500));
    TEST_ASSERT_TRUE_MESSAGE(rig->button(true, 10000 + ENROLL_TRANSACTION_MS + 500), "owned until the release");
    TEST_ASSERT_EQUAL_UINT32(0, rig->store->slotsUsed());
    const std::vector<Bytes> sent = rig->takeSent();
    TEST_ASSERT_EQUAL_UINT32(1, sent.size());
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_CancelReason_CANCEL_REASON_TIMEOUT, decodeSent(sent[0]).body.enroll_status.reason);
    TEST_ASSERT_TRUE(rig->button(false, 10000 + ENROLL_TRANSACTION_MS + 600));
    TEST_ASSERT_TRUE(rig->button(false, 10000 + ENROLL_TRANSACTION_MS + 600 + RELEASE_DEBOUNCE_MS));
    TEST_ASSERT_FALSE(rig->button(false, 10000 + ENROLL_TRANSACTION_MS + 700));
}

// 10.4 at the button with a frame queued: a Proof that arrived at Begin + 119 999 and still waits in the mailbox when a
// press is sampled at Begin + 120 001 is handled first (the deadline fires only up to the queued frame's instant), so
// it gets WAITING_FOR_HOLD, not ERROR_ENROLLMENT_EXPIRED; the deadline then fires at the next sample. Without a queued
// frame the same press expires the transaction at once. Kills a button path that expires at the sample's instant.
static void test_button_deadline_waits_for_queued_proof(void)
{
    const KpV1Flow &f = V1_FLOWS[0];
    const KpV1Step &begin = V1_STEPS[f.firstStep];
    const KpV1Bytes proof = V1_STEPS[f.firstStep + 1].inputFrame;
    for (int queued = 1; queued >= 0; queued--) {
        auto rig = emptyRig();
        rig->entropy.queue.push_back(u32be(begin.drawTransactionId));
        rig->entropy.queue.push_back(Bytes(begin.drawDeviceNonce.data, begin.drawDeviceNonce.data + begin.drawDeviceNonce.size));
        const uint32_t s = 10000;
        rig->frame(begin.inputFrame, s);
        rig->takeSent();
        const uint32_t proofAt = s + ENROLL_TRANSACTION_MS - 1;
        rig->clock.ms = s + ENROLL_TRANSACTION_MS + 1;
        TEST_ASSERT_FALSE(rig->engine->onButton(true, s + ENROLL_TRANSACTION_MS + 1, queued != 0, proofAt));
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(queued ? 0 : 1, rig->transport.sent.size(), "no timeout past the queued Proof");
        rig->takeSent();
        rig->engine->onFrame(proof.data, proof.size, rig->conn, proofAt); // the main loop pops the Proof
        const Frame r = decodeSent(rig->takeSent().at(0));
        if (queued) {
            TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_enroll_status_tag, r.which_body);
            TEST_ASSERT_EQUAL(kynoplan_gnss_v1_EnrollState_ENROLL_STATE_WAITING_FOR_HOLD, r.body.enroll_status.state);
            // The next sample (nothing queued) fires the deadline: CANCELLED{TIMEOUT}, nothing committed at the tick.
            rig->button(true, s + ENROLL_TRANSACTION_MS + 1 + HOLD_TICK_MS);
            const Frame c = decodeSent(rig->takeSent().at(0));
            TEST_ASSERT_EQUAL(kynoplan_gnss_v1_CancelReason_CANCEL_REASON_TIMEOUT, c.body.enroll_status.reason);
            TEST_ASSERT_EQUAL_UINT32(0, rig->store->slotsUsed());
        } else {
            TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ErrorCode_ERROR_ENROLLMENT_EXPIRED, r.body.error.code);
        }
        rig->button(false, s + ENROLL_TRANSACTION_MS + 2000);
    }
}

// poll() wakes for the transaction deadline: its due time is the remaining time to Begin + 120 000, not the 10 s idle.
static void test_poll_due_time_includes_transaction_deadline(void)
{
    auto rig = emptyRig();
    establishInitial(*rig, 10000);
    TEST_ASSERT_EQUAL_UINT32(1, rig->engine->poll(10000 + ENROLL_TRANSACTION_MS - 1, false, 0));
    TEST_ASSERT_TRUE(rig->engine->transactionForTest().active());
    rig->engine->poll(10000 + ENROLL_TRANSACTION_MS, false, 0);
    TEST_ASSERT_FALSE(rig->engine->transactionForTest().active());
}

// SPEC 6.5: a factory reset during a CHALLENGED transaction pushes CANCELLED{FACTORY_RESET} while the link is up; with
// the link down nothing is sent; either way nothing is stored or counted.
static void test_factory_reset_cancels_transaction_only_while_link_up(void)
{
    for (int up = 0; up < 2; up++) {
        auto rig = emptyRig();
        const KpV1Step &begin = V1_STEPS[V1_FLOWS[0].firstStep];
        rig->entropy.queue.push_back(u32be(begin.drawTransactionId));
        rig->entropy.queue.push_back(Bytes(begin.drawDeviceNonce.data, begin.drawDeviceNonce.data + begin.drawDeviceNonce.size));
        rig->frame(begin.inputFrame, 1000);
        rig->takeSent();
        rig->transport.up = up != 0;
        rig->factoryReset(2000);
        const std::vector<Bytes> sent = rig->takeSent();
        TEST_ASSERT_EQUAL_UINT32(up ? 1 : 0, sent.size());
        if (up) {
            const Frame c = decodeSent(sent[0]);
            TEST_ASSERT_EQUAL(kynoplan_gnss_v1_CancelReason_CANCEL_REASON_FACTORY_RESET, c.body.enroll_status.reason);
            TEST_ASSERT_EQUAL_UINT32(0, c.request_id);
        }
        TEST_ASSERT_FALSE(rig->engine->transactionForTest().active());
        rig.reset();
        EnrollmentStore::clearFactoryResetLatchForTest();
    }
}

// The 6.3 re-check at the HOLD for every slot used: Result{SLOTS_FULL}, not counted, nothing stored; also for INITIAL
// (a slot appearing during the transaction, which one transaction per device makes unreachable on the wire).
static void test_hold_recheck_slots_full_and_initial_slot_present(void)
{
    {
        Rig rig(key("device_identity"), {&key("client_static"), &key("phone_c"), &key("phone_d")});
        const KpV1Step &begin = V1_STEPS[V1_FLOWS[3].firstStep]; // add_phone_ok_hold (client_new)
        rig.entropy.queue.push_back(u32be(begin.drawTransactionId));
        rig.entropy.queue.push_back(Bytes(begin.drawDeviceNonce.data, begin.drawDeviceNonce.data + begin.drawDeviceNonce.size));
        rig.frame(begin.inputFrame, 1000);
        const std::vector<Bytes> c = rig.takeSent();
        TEST_ASSERT_EQUAL_STRING("challenge", bodyName(c.at(0).data(), c[0].size()).c_str());
    }
    // The fixture Proof binds slots_used of its own Challenge only through U (not at all), so seed after establishment.
    Rig rig(key("device_identity"), {&key("client_static")});
    const KpV1Flow &f = V1_FLOWS[3];
    const KpV1Step &begin = V1_STEPS[f.firstStep];
    rig.entropy.queue.push_back(u32be(begin.drawTransactionId));
    rig.entropy.queue.push_back(Bytes(begin.drawDeviceNonce.data, begin.drawDeviceNonce.data + begin.drawDeviceNonce.size));
    rig.frame(begin.inputFrame, 1000);
    rig.frame(V1_STEPS[f.firstStep + 1].inputFrame, 1000);
    TEST_ASSERT_TRUE(rig.engine->transactionForTest().established());
    for (const char *k : {"phone_c", "phone_d", "phone_e"})
        TEST_ASSERT_EQUAL(EnrollResult::OK, rig.store->addSlot(slotOf(key(k)), false));
    rig.takeSent();
    rig.log.clear();
    const int writes = rig.storage.writes;
    rig.hold(2000);
    const std::vector<Bytes> sent = rig.takeSent();
    const Frame r = decodeSent(sent.at(0));
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ErrorCode_ERROR_SLOTS_FULL, r.body.enroll_result.error);
    TEST_ASSERT_EQUAL_INT_MESSAGE(writes, rig.storage.writes, "the re-check refuses before any write");
    TEST_ASSERT_EQUAL_UINT32(0, rig.engine->cooldownForTest().failures());
    const EffectLog wantFull = {"haptic:tick", "haptic:long", "send:result_fail"};
    TEST_ASSERT_TRUE_MESSAGE(rig.log == wantFull, "the HOLD tick, then FAILURE and the Result; no write");

    auto initial = emptyRig();
    establishInitial(*initial, 1000);
    TEST_ASSERT_EQUAL(EnrollResult::OK, initial->store->addSlot(slotOf(key("phone_c")), false));
    initial->hold(2000);
    const Frame a = decodeSent(initial->takeSent().at(0));
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ErrorCode_ERROR_ALREADY_ENROLLED, a.body.enroll_result.error);
    TEST_ASSERT_EQUAL_UINT32(1, initial->store->slotsUsed());
}

namespace
{
// add_phone_ok_hold's EnrollBegin (client_new, request id 0x4242) with the label bytes appended raw to its body; every
// other byte as the canonical encoding.
Bytes beginWithRawLabel(const Bytes &label)
{
    const KpV1Step &begin = V1_STEPS[V1_FLOWS[3].firstStep];
    Frame f = decodeOk(begin.inputFrame.data, begin.inputFrame.size, "add_phone_ok_hold Begin");
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_enroll_begin_tag, f.which_body);
    kynoplan_gnss_v1_EnrollBegin body = f.body.enroll_begin;
    memset(body.label, 0, sizeof(body.label));
    uint8_t sub[MAX_FRAME_BYTES];
    pb_ostream_t os = pb_ostream_from_buffer(sub, sizeof(sub));
    TEST_ASSERT_TRUE(pb_encode(&os, kynoplan_gnss_v1_EnrollBegin_fields, &body));
    Bytes inner(sub, sub + os.bytes_written);
    inner.push_back(0x1A); // field 3 (label), length-delimited
    inner.push_back((uint8_t)label.size());
    inner.insert(inner.end(), label.begin(), label.end());
    Frame header = frameOf(0, 0x4242);
    Bytes out = encode(header);
    out.push_back(0xBA); // field 23 (enroll_begin), length-delimited: varint key 186
    out.push_back(0x01);
    TEST_ASSERT_LESS_THAN_UINT32(128, inner.size());
    out.push_back((uint8_t)inner.size());
    out.insert(out.end(), inner.begin(), inner.end());
    return out;
}
} // namespace

// Review DEF-401, SPEC 6.4.3: U binds the label bytes exactly as sent, while nanopb's char[17] ends at the first 0x00.
// An EnrollBegin whose label holds a 0x00 (41 00 42, also a trailing 41 00) is refused ERROR_MALFORMED at field_length,
// echoing the request id, before any draw: no transaction, nothing counted or stored. The control (41 42 43 in the same
// hand-made frame) is challenged, so the refusal is the NUL's. Regression: the device building U and the stored label
// from the shorter strnlen length (its Challenge signature then fails on the client).
static void test_enroll_begin_label_with_nul_malformed_no_draw(void)
{
    for (const Bytes &label : {Bytes{0x41, 0x00, 0x42}, Bytes{0x41, 0x00}}) {
        Rig rig(key("device_identity"), {&key("client_static")});
        const int writes = rig.storage.writes;
        rig.frame(beginWithRawLabel(label), 1000);
        const std::vector<Bytes> sent = rig.takeSent();
        TEST_ASSERT_EQUAL_UINT32(1, sent.size());
        const Frame e = decodeSent(sent[0]);
        TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_error_tag, e.which_body);
        TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED, e.body.error.code);
        TEST_ASSERT_EQUAL_UINT32(0x4242, e.request_id);
        TEST_ASSERT_EQUAL_STRING("field_length", rejectStageName(rig.engine->lastRejectStage()));
        TEST_ASSERT_EQUAL_INT_MESSAGE(0, rig.entropy.draws, "refused before any draw");
        TEST_ASSERT_FALSE(rig.engine->transactionForTest().active());
        TEST_ASSERT_EQUAL_UINT32(0, rig.engine->cooldownForTest().failures());
        TEST_ASSERT_EQUAL_UINT32(1, rig.store->slotsUsed());
        TEST_ASSERT_EQUAL_INT(writes, rig.storage.writes);
    }
    Rig rig(key("device_identity"), {&key("client_static")});
    const KpV1Step &begin = V1_STEPS[V1_FLOWS[3].firstStep];
    rig.entropy.queue.push_back(u32be(begin.drawTransactionId));
    rig.entropy.queue.push_back(Bytes(begin.drawDeviceNonce.data, begin.drawDeviceNonce.data + begin.drawDeviceNonce.size));
    rig.frame(beginWithRawLabel(Bytes{0x41, 0x42, 0x43}), 1000);
    const std::vector<Bytes> sent = rig.takeSent();
    TEST_ASSERT_EQUAL_UINT32(1, sent.size());
    TEST_ASSERT_EQUAL_STRING("challenge", bodyName(sent[0].data(), sent[0].size()).c_str());
    TEST_ASSERT_EQUAL_UINT32(3, rig.engine->transactionForTest().labelLen());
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
    RUN_TEST(test_received_error_frame_answered_unsupported_message_after_version);
    RUN_TEST(test_capabilities_ble_only_on_ble_byteExact);
    RUN_TEST(test_handshake_v1_transcripts_labels_and_keys_byteExact);
    RUN_TEST(test_v0_label_check_device_signature_does_not_verify);
    RUN_TEST(test_engine_handshake_v1_challenge_and_sessionEstablished_byteExact);
    RUN_TEST(test_secureReceive_v0_shape_frame_refused_at_version);
    RUN_TEST(test_sizeBudget_rows_within_limits_byteExact);
    RUN_TEST(test_gesture_hold_tick_999_nothing_1000_tick_once);
    RUN_TEST(test_gesture_short_press_no_tick_next_press_restarts);
    RUN_TEST(test_gesture_late_sample_still_one_tick);
    RUN_TEST(test_gesture_let_go_only_from_tick_to_below_2000_ms);
    RUN_TEST(test_gesture_release_shorter_than_debounce_is_a_bounce);
    RUN_TEST(test_haptic_success_short_at_0_and_300);
    RUN_TEST(test_haptic_failure_long_at_0_and_1000);
    RUN_TEST(test_haptic_replace_stop_and_tick);
    RUN_TEST(test_engine_never_owns_button_without_transaction);
    RUN_TEST(test_cooldown_constants_match_lockout_timing_policy);
    RUN_TEST(test_cooldown_third_failure_starts_60000_ms_and_resets_counter);
    RUN_TEST(test_cooldown_clear_resets_cooldown_and_counter);
    RUN_TEST(test_engine_reports_cooldown_in_authorization_status_ram_only);
    RUN_TEST(test_v1_store_migrated_by_begin_keeps_identity_and_no_v0_slot_authenticates);
    RUN_TEST(test_v1_enroll_part2_tables_complete);
    RUN_TEST(test_transcripts_U_labels_and_signatures_byteExact);
    RUN_TEST(test_clientChecks_device_signature_binds_device_U_only);
    RUN_TEST(test_bleEnrollment_flows_byteExact_every_after_field);
    RUN_TEST(test_lockoutTiming_flows_byteExact_every_after_field);
    RUN_TEST(test_enrollmentRecovery_flows_byteExact_every_after_field);
    RUN_TEST(test_commit_order_write_then_haptic_then_result);
    RUN_TEST(test_commit_failed_write_storage_result_nothing_stored);
    RUN_TEST(test_power_loss_at_every_write_operation_of_the_commit);
    RUN_TEST(test_ownership_commit_press_owned_until_release_4s);
    RUN_TEST(test_ownership_none_and_challenged_not_owned_plain_hold_not_owned);
    RUN_TEST(test_plain_hold_releases_the_link_unowned);
    RUN_TEST(test_hold_releases_only_when_let_go_before_2000_ms);
    RUN_TEST(test_hold_let_go_before_a_quick_second_press_still_cancels);
    RUN_TEST(test_press_before_establishment_reaches_shutdown_short_one_is_swallowed);
    RUN_TEST(test_bounce_in_a_press_before_establishment_keeps_shutdown);
    RUN_TEST(test_second_press_after_a_cancelling_hold_is_not_owned);
    RUN_TEST(test_hold_releases_only_the_link_of_its_tick);
    RUN_TEST(test_rule3_release_ticks_once_timer_drop_before_rule4_is_silent);
    RUN_TEST(test_press_edge_on_replaced_transaction_never_commits_the_new_one);
    RUN_TEST(test_release_bounce_after_establishment_never_commits);
    RUN_TEST(test_rule3_with_live_session_sessionEnded_before_drop);
    RUN_TEST(test_rule2_stream_at_release_ignores_hold_stopped_during_press_cancels);
    RUN_TEST(test_short_device_id_begin_unavailable_no_draw);
    RUN_TEST(test_begin_with_link_down_draws_and_signs_nothing_live_transaction_kept);
    RUN_TEST(test_cooldown_expired_by_poll_survives_the_millis_wrap);
    RUN_TEST(test_begin_redraws_zero_transaction_id);
    RUN_TEST(test_tick_after_transaction_deadline_commits_nothing);
    RUN_TEST(test_button_deadline_waits_for_queued_proof);
    RUN_TEST(test_poll_due_time_includes_transaction_deadline);
    RUN_TEST(test_factory_reset_cancels_transaction_only_while_link_up);
    RUN_TEST(test_hold_recheck_slots_full_and_initial_slot_present);
    RUN_TEST(test_enroll_begin_label_with_nul_malformed_no_draw);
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
