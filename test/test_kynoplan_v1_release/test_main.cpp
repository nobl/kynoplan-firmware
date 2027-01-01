// Conformance of the KynoPlan GNSS v1 single-link release and handover rules at the decision level: every
// release_traces entry of fixtures/v1/device_timing_traces.json (kynoplan-protocol tag contract-v1.0.2, release_traces
// unchanged since contract-v1.0, exported as
// test/support/KpProtocolVectorsV1.h: V1_RELEASE_TRACES / _STEPS / _OUTPUTS) replayed through LinkPolicy, plus the
// orderings and edges no trace discriminates.
//
// Under test: kynoplan::LinkPolicy (src/modules/optional/KynoPlanGnss/LinkPolicy.cpp), PeerIdentity (LinkControl.h)
// and its wiring in ProtocolEngine (onLinkEvent(), onButton(), applyLink(), expireTimers(), poll(), handleHello(),
// startSession(), handleStream(); ProtocolEngine.cpp). LinkPolicy is pure: each trace event becomes one call at the step's
// instant, and each step's device_events must equal the returned actions, kind and reason, in order; every `after` field (link
// up, session key_id, admitted, release window end, released key_id, released peer) must equal the policy's state after the step.
// The suite keeps the enrollment transaction's generation itself (a Begin starts a new one, the Proof keeps it), as
// the transaction owner will.
//
// Contract pinned here (SPEC 3.4 Release, HOLD precedence, handover window; 7.1 exception; 8.8; 10.4):
//  - (a) idle release 60 000 ms after a session on this link ended, [s, s+T): kept at +59 999, dropped at +60 000; a
//    ClientAuth before then cancels it; armed only after a SessionEstablished on the link, never on a stock-only link
//    and not by a BLE config restart;
//  - HOLD precedence: rule 1 (the same transaction at WAITING_FOR_HOLD at the press edge and still at the tick) before
//    rule 2 (a stream running when the HOLD acts, not at the edge) before rule 3 (release: CANCELLED, then
//    SessionEnded{RELEASED_BY_BUTTON} if a session is live, then the drop) before rule 4 (no link: nothing, no window).
//    A commit acts at the 1 000 ms tick; rules 2 to 4 act when the button is let go before 2 000 ms, so a press held on
//    for the shutdown releases nothing (the timing itself is pinned by test_kynoplan_v1_enroll);
//  - the window is 120 000 ms from the instant the HOLD acts, not from the physical drop; the released peer is refused at
//    CONNECTED; the released key is the live session's, else the cancelled transaction's candidate, else none (an
//    ended session releases no key); a ClientHello naming it drops the link with no answer; admission is a ClientAuth
//    with an enrolled key other than the released one within 30 000 ms of CONNECTED, an enrollment transaction does
//    not admit, and a link that connected inside the window keeps its deadline after the window ends.
//
// The same 14 traces through ProtocolEngine (stage S5b: LinkPolicy wired into the engine, LinkControl faked with the
// fixture's peer identities): every step's effects, frames and the drop, exactly and in order - the step's own answer
// (DeviceChallenge, SessionEstablished, the EndSession Ack, Challenge, CANCELLED{REPLACED}, WAITING_FOR_HOLD) followed by
// its device_events - and every `after` field read from the engine. Byte level:
//  - the five sealed SessionEnded outputs of V1_RELEASE_OUTPUTS (steps 2, 13, 45, 94: RELEASED_BY_BUTTON; 101: IDLE)
//    are the fixture frames byte for byte (d2c counter 2 of the synthetic session) and come before the drop; the IDLE
//    one is sent exactly once;
//  - steps 57, 67: EnrollStatus{CANCELLED, RELEASED_BY_BUTTON} of the live transaction, request_id 0, byte-exact, before
//    the drop; steps 16, 60: no DeviceChallenge and no Error, only the drop; step 48: the HOLD commits (EnrollResult ok);
//  - each trace runs twice: at the step instants, and with every frame-like input handled up to 50 ms late after a
//    poll with it still queued (events at their ingress instants: a ClientAuth at +29 999 popped late still admits).
// Fixture deviations of the engine replay: the fixtures put every HOLD at its tick, while the engine releases when the
// button is let go, so the press edge and the tick of a HOLD that does not commit come RELEASE_DEBOUNCE_MS earlier and its
// confirmed release falls on the fixture's instant; the synthetic session keys cannot come from a handshake, so a
// session_established step starts the session through establishSessionForTest() (the ClientAuth success path: the
// SessionEstablished send and LinkPolicy's sessionEstablished); stream_running / stream_stopped change the stream
// through setStreamForTest() without a StreamStatus (the fixture's SessionEnded is d2c counter 2, which a real
// StreamStatus would have used; the wire path of the stream rule is test_kynoplan_v1_enroll's rule 2 cases). Plus, in
// the engine: CONNECTED of the released peer with a frame queued drops before the frame; a real ClientHello/ClientAuth
// admits inside the window; a ToRadio disconnect (CLOSED) keeps the link, its admission deadline, an armed idle release
// and an admission already earned, while a physical DISCONNECTED ends the link; a HOLD at the session's idle deadline
// fires that deadline first; the idle release counts from the idle deadline; a rotated session releases both its keys;
// poll()'s due time includes the admission and idle-release deadlines and the window's end (review IMP-404); a malformed or
// off-curve ClientHello naming the released key is MALFORMED and drops nothing (7.1 applies to well-formed Hellos only). Stage
// S7: a factory reset that ends the session does not arm the idle release (SPEC 3.4 (a) is exhaustive, contract #46) and ends
// LinkPolicy's stream; the engine's own peer-identity copies (CONNECTED, HOLD) are wiped before the actions run (the IRK stays in
// RAM in LinkPolicy only).
//
// Regressions guarded: a release at the tick, rule order swapped, the stream checked at the press edge, the transaction
// checked at the tick,
// a released key from an ended session, a candidate key winning over a live session's, admission counted from the
// HOLD, an enrollment admitting, the idle release armed on a stock link or by a config restart or not cancelled by a
// ClientAuth, the window started at the physical drop, a window opened by a no-link HOLD, an off-by-one at any of
// the 30 000 / 60 000 / 120 000 edges, and a malformed Hello naming the released key that drops the link.
//
// Without KYNOPLAN_GNSS_STREAM (the default coverage env) the module is not compiled, so this suite runs one case:
// LinkPolicy must not be linked into an unflagged build (probed through its mangled symbol).
#include "Arduino.h" // declares setup()/loop() with the linkage the framework's main() calls
#include "TestUtil.h"

// Mangled name of kynoplan::LinkPolicy::advance(uint32_t).
extern "C" void kpProbeLinkPolicyAdvance() __asm__("_ZN8kynoplan10LinkPolicy7advanceEj") __attribute__((weak));

#if defined(KYNOPLAN_GNSS_STREAM)
#include "modules/optional/KynoPlanGnss/LinkPolicy.h"
#include "modules/optional/KynoPlanGnss/ProtocolEngine.h"
#include "modules/optional/KynoPlanGnss/generated/kynoplan_gnss.pb.h" // the vector header's message types
#include "support/KpProtocolVectorsV1.h"
#include "support/KynoPlanMemStorage.h"
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <memory>
#include <string>
#include <vector>

using namespace kynoplan;
using Kind = LinkAction::Kind;
using Why = LinkAction::Why;

void setUp(void) {}
void tearDown(void)
{
    EnrollmentStore::clearFactoryResetLatchForTest(); // the factory-reset cases latch it (static)
}

static const size_t TRACE_COUNT = sizeof(V1_RELEASE_TRACES) / sizeof(V1_RELEASE_TRACES[0]);
static const size_t STEP_COUNT = sizeof(V1_RELEASE_STEPS) / sizeof(V1_RELEASE_STEPS[0]);
static const size_t OUTPUT_COUNT = sizeof(V1_RELEASE_OUTPUTS) / sizeof(V1_RELEASE_OUTPUTS[0]);

static const uint8_t KEY_A[KEY_ID_BYTES] = {0xa1, 1, 1, 1, 1, 1, 1, 1};
static const uint8_t KEY_B[KEY_ID_BYTES] = {0xb2, 2, 2, 2, 2, 2, 2, 2};
static const uint8_t KEY_C[KEY_ID_BYTES] = {0xc3, 3, 3, 3, 3, 3, 3, 3};

static PeerIdentity peer(uint8_t tag)
{
    const uint8_t bytes[6] = {tag, 0x11, 0x22, 0x33, 0x44, 0x55};
    PeerIdentity p;
    p.set(bytes, sizeof(bytes));
    return p;
}

static const PeerIdentity PEER_A = peer(0xaa);
static const PeerIdentity PEER_B = peer(0xbb);
static const PeerIdentity UNRESOLVED;

// The fixture's (kind, reason) strings for an action.
static const char *kindName(Kind k)
{
    switch (k) {
    case Kind::CANCEL_TRANSACTION:
        return "transaction_cancelled";
    case Kind::SESSION_ENDED:
        return "session_ended";
    case Kind::DROP_LINK:
        return "drop_link";
    case Kind::HOLD_IGNORED:
    case Kind::HOLD_COMMITS: // the fixture's hold_ignored{enrollment_transaction}
        return "hold_ignored";
    }
    return "?";
}

static const char *whyName(const LinkAction &a)
{
    switch (a.why) {
    case Why::HOLD_BEFORE_WAITING_FOR_HOLD:
        return "hold_before_waiting_for_hold";
    case Why::RELEASED_BY_BUTTON:
        return a.kind == Kind::SESSION_ENDED ? "SESSION_END_REASON_RELEASED_BY_BUTTON" : "released_by_button";
    case Why::IDLE:
        return "SESSION_END_REASON_IDLE";
    case Why::IDLE_RELEASE:
        return "idle_release";
    case Why::ADMISSION_TIMEOUT:
        return "admission_timeout";
    case Why::RELEASED_KEY_ID:
        return "released_key_id";
    case Why::RELEASED_PEER:
        return "released_peer";
    case Why::NO_LINK:
        return "no_link";
    case Why::ENROLLMENT_TRANSACTION:
        return "enrollment_transaction";
    case Why::STREAM_RUNNING:
        return "stream_running";
    }
    return "?";
}

static void assertActions(const LinkActions &got, std::initializer_list<LinkAction> want, const char *what)
{
    char msg[160];
    snprintf(msg, sizeof(msg), "%s: action count", what);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(want.size(), got.count, msg);
    size_t i = 0;
    for (const LinkAction &w : want) {
        snprintf(msg, sizeof(msg), "%s: action %u is %s/%s, got %s/%s", what, (unsigned)i, kindName(w.kind), whyName(w),
                 kindName(got.items[i].kind), whyName(got.items[i]));
        TEST_ASSERT_TRUE_MESSAGE(got.items[i].kind == w.kind && got.items[i].why == w.why, msg);
        i++;
    }
}

static void assertBytesEqual(const KpV1Bytes &want, const uint8_t *got, size_t gotLen, const char *msg)
{
    if (want.size == 0) {
        TEST_ASSERT_TRUE_MESSAGE(got == nullptr || gotLen == 0, msg);
        return;
    }
    TEST_ASSERT_NOT_NULL_MESSAGE(got, msg);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(want.size, gotLen, msg);
    TEST_ASSERT_EQUAL_MEMORY_MESSAGE(want.data, got, want.size, msg);
}

static void assertSessionEndedOutputs(uint32_t stepIndex, const KpV1ReleaseStep &s, const LinkActions &got, const char *what)
{
    char msg[200];
    uint32_t ended = 0;
    for (uint8_t i = 0; i < got.count; i++) {
        if (got.items[i].kind != Kind::SESSION_ENDED)
            continue;
        ended++;
        snprintf(msg, sizeof(msg), "%s: SessionEnded output", what);
        TEST_ASSERT_EQUAL_UINT_MESSAGE(1, s.outputCount, msg);
        const KpV1ReleaseOutput &o = V1_RELEASE_OUTPUTS[s.firstOutput];
        TEST_ASSERT_EQUAL_UINT_MESSAGE(stepIndex, o.step, msg);
        kynoplan_gnss_v1_SecureMessage m;
        o.decrypted(m);
        TEST_ASSERT_EQUAL_UINT_MESSAGE(kynoplan_gnss_v1_SecureMessage_session_ended_tag, m.which_body, msg);
        const kynoplan_gnss_v1_SessionEndReason want =
            got.items[i].why == Why::IDLE ? kynoplan_gnss_v1_SessionEndReason_SESSION_END_REASON_IDLE
                                          : kynoplan_gnss_v1_SessionEndReason_SESSION_END_REASON_RELEASED_BY_BUTTON;
        TEST_ASSERT_EQUAL_INT_MESSAGE(want, m.body.session_ended.reason, msg);
    }
    snprintf(msg, sizeof(msg), "%s: outputs without a SessionEnded decision", what);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(ended, s.outputCount, msg);
}

// The trace's enrollment transaction as its owner tracks it: a Begin (CHALLENGED) is a new transaction, the Proof
// (WAITING_FOR_HOLD) keeps it unless none was running.
struct TraceTxn {
    TxnState state = TxnState::NONE;
    uint32_t generation = 0;
};

static void replayTrace(size_t traceIndex)
{
    const KpV1ReleaseTrace &t = V1_RELEASE_TRACES[traceIndex];
    LinkPolicy p;
    TraceTxn txn;
    PeerIdentity linkPeer; // the identity of the link that is up (what the glue reads from its bond at the HOLD)
    char what[200];
    for (uint32_t k = 0; k < t.stepCount; k++) {
        const uint32_t si = t.firstStep + k;
        const KpV1ReleaseStep &s = V1_RELEASE_STEPS[si];
        snprintf(what, sizeof(what), "%s step %u @%u (%s)", t.name, (unsigned)si, (unsigned)s.tMs, s.note);
        TEST_ASSERT_EQUAL_UINT_MESSAGE(traceIndex, s.trace, what);
        LinkActions got;
        switch (s.event) {
        case KP_V1_RELEASE_EVENT_CONNECTED: {
            PeerIdentity id;
            TEST_ASSERT_TRUE_MESSAGE(id.set(s.peerIdentity.data, s.peerIdentity.size), what);
            got = p.connected(s.tMs, id);
            linkPeer = p.linkUp() ? id : PeerIdentity();
            txn = TraceTxn();
            break;
        }
        case KP_V1_RELEASE_EVENT_DISCONNECTED:
            got = p.disconnected(s.tMs);
            break;
        case KP_V1_RELEASE_EVENT_CLIENT_HELLO:
            TEST_ASSERT_EQUAL_UINT_MESSAGE(KEY_ID_BYTES, s.keyId.size, what);
            got = p.clientHello(s.tMs, s.keyId.data);
            break;
        case KP_V1_RELEASE_EVENT_SESSION_ESTABLISHED:
            TEST_ASSERT_EQUAL_UINT_MESSAGE(KEY_ID_BYTES, s.keyId.size, what);
            got = p.sessionEstablished(s.tMs, s.keyId.data);
            break;
        case KP_V1_RELEASE_EVENT_SESSION_ENDED:
            got = p.sessionEnded(s.tMs, false);
            break;
        case KP_V1_RELEASE_EVENT_SESSION_IDLE_TIMEOUT:
            got = p.sessionEnded(s.tMs, true);
            break;
        case KP_V1_RELEASE_EVENT_STREAM_RUNNING:
            got = p.stream(s.tMs, true);
            break;
        case KP_V1_RELEASE_EVENT_STREAM_STOPPED:
            got = p.stream(s.tMs, false);
            break;
        case KP_V1_RELEASE_EVENT_TRANSACTION_CHALLENGED:
            TEST_ASSERT_EQUAL_UINT_MESSAGE(KEY_ID_BYTES, s.keyId.size, what);
            txn.state = TxnState::CHALLENGED;
            txn.generation++;
            got = p.transaction(s.tMs, txn.state, s.keyId.data, txn.generation);
            break;
        case KP_V1_RELEASE_EVENT_TRANSACTION_ESTABLISHED:
            TEST_ASSERT_EQUAL_UINT_MESSAGE(KEY_ID_BYTES, s.keyId.size, what);
            if (txn.state == TxnState::NONE)
                txn.generation++;
            txn.state = TxnState::WAITING_FOR_HOLD;
            got = p.transaction(s.tMs, txn.state, s.keyId.data, txn.generation);
            break;
        case KP_V1_RELEASE_EVENT_TRANSACTION_ENDED:
            txn.state = TxnState::NONE;
            got = p.transaction(s.tMs, txn.state, nullptr, txn.generation);
            break;
        case KP_V1_RELEASE_EVENT_HOLD:
            got = p.hold(s.tMs, linkPeer);
            break;
        case KP_V1_RELEASE_EVENT_TIMER:
            got = p.advance(s.tMs);
            break;
        case KP_V1_RELEASE_EVENT_PRESS:
            got = p.press(s.tMs);
            break;
        case KP_V1_RELEASE_EVENT_CONFIG_RESTART:
            got = p.configRestart(s.tMs);
            txn = TraceTxn();
            break;
        default:
            TEST_FAIL_MESSAGE(what);
        }
        if (!p.linkUp())
            linkPeer = PeerIdentity();

        // device_events, kind and reason, in order.
        char msg[300];
        snprintf(msg, sizeof(msg), "%s: device event count", what);
        TEST_ASSERT_EQUAL_UINT_MESSAGE(s.deviceEventCount, got.count, msg);
        const char *kinds[2] = {s.deviceEvent0Kind, s.deviceEvent1Kind};
        const char *whys[2] = {s.deviceEvent0Reason, s.deviceEvent1Reason};
        for (uint32_t e = 0; e < s.deviceEventCount && e < 2; e++) {
            snprintf(msg, sizeof(msg), "%s: event %u want %s/%s got %s/%s", what, (unsigned)e, kinds[e], whys[e],
                     kindName(got.items[e].kind), whyName(got.items[e]));
            TEST_ASSERT_EQUAL_STRING_MESSAGE(kinds[e], kindName(got.items[e].kind), msg);
            TEST_ASSERT_EQUAL_STRING_MESSAGE(whys[e], whyName(got.items[e]), msg);
        }
        assertSessionEndedOutputs(si, s, got, what);

        // Every `after` field.
        snprintf(msg, sizeof(msg), "%s: after.link", what);
        TEST_ASSERT_EQUAL_MESSAGE(s.afterLink, p.linkUp(), msg);
        snprintf(msg, sizeof(msg), "%s: after.session_key_id", what);
        assertBytesEqual(s.afterSessionKeyId, p.sessionKeyId(), p.sessionKeyId() ? KEY_ID_BYTES : 0, msg);
        snprintf(msg, sizeof(msg), "%s: after.admitted", what);
        TEST_ASSERT_EQUAL_MESSAGE(s.afterAdmitted, p.admitted(), msg);
        snprintf(msg, sizeof(msg), "%s: after.release_window_until_ms", what);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(s.afterReleaseWindowUntilMs, p.windowOpen() ? p.windowUntilMs() : 0, msg);
        snprintf(msg, sizeof(msg), "%s: after.released_key_id", what);
        assertBytesEqual(s.afterReleasedKeyId, p.releasedKeyId(), p.releasedKeyId() ? KEY_ID_BYTES : 0, msg);
        snprintf(msg, sizeof(msg), "%s: after.released_peer", what);
        const PeerIdentity &rp = p.releasedPeer();
        assertBytesEqual(s.afterReleasedPeer, p.windowOpen() && rp.resolved() ? rp.bytes : nullptr, p.windowOpen() ? rp.len : 0,
                         msg);
    }
}

// ---- table completeness

static void test_release_tables_complete(void)
{
    TEST_ASSERT_EQUAL_UINT(14, TRACE_COUNT);
    TEST_ASSERT_EQUAL_UINT(103, STEP_COUNT);
    TEST_ASSERT_EQUAL_UINT(5, OUTPUT_COUNT);
    uint32_t next = 0;
    for (size_t i = 0; i < TRACE_COUNT; i++) {
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(next, V1_RELEASE_TRACES[i].firstStep, V1_RELEASE_TRACES[i].name);
        TEST_ASSERT_TRUE_MESSAGE(V1_RELEASE_TRACES[i].stepCount > 0, V1_RELEASE_TRACES[i].name);
        next += V1_RELEASE_TRACES[i].stepCount;
    }
    TEST_ASSERT_EQUAL_UINT32(STEP_COUNT, next);
    // Every event kind occurs; every SessionEnded device event has exactly one output, and only those.
    bool seen[KP_V1_RELEASE_EVENT_CONFIG_RESTART + 1] = {};
    uint32_t outputs = 0;
    for (size_t i = 0; i < STEP_COUNT; i++) {
        const KpV1ReleaseStep &s = V1_RELEASE_STEPS[i];
        TEST_ASSERT_TRUE(s.event <= KP_V1_RELEASE_EVENT_CONFIG_RESTART);
        seen[s.event] = true;
        TEST_ASSERT_TRUE(s.deviceEventCount <= 2);
        uint32_t ended = 0;
        if (s.deviceEventCount > 0 && strcmp(s.deviceEvent0Kind, "session_ended") == 0)
            ended++;
        if (s.deviceEventCount > 1 && strcmp(s.deviceEvent1Kind, "session_ended") == 0)
            ended++;
        TEST_ASSERT_EQUAL_UINT32(ended, s.outputCount);
        if (s.outputCount) {
            TEST_ASSERT_EQUAL_UINT32(outputs, s.firstOutput);
            TEST_ASSERT_EQUAL_UINT32(i, V1_RELEASE_OUTPUTS[s.firstOutput].step);
        }
        outputs += s.outputCount;
    }
    TEST_ASSERT_EQUAL_UINT32(OUTPUT_COUNT, outputs);
    for (size_t e = 0; e <= KP_V1_RELEASE_EVENT_CONFIG_RESTART; e++)
        TEST_ASSERT_TRUE_MESSAGE(seen[e], "a release event kind no trace uses");
    TEST_ASSERT_EQUAL_UINT32(V1_TIMING_TIMERS.idleReleaseMs, IDLE_RELEASE_MS);
    TEST_ASSERT_EQUAL_UINT32(V1_TIMING_TIMERS.releaseWindowMs, RELEASE_WINDOW_MS);
    TEST_ASSERT_EQUAL_UINT32(V1_TIMING_TIMERS.admissionMs, ADMISSION_MS);
}

// ---- the 14 release traces, one case each

static void test_trace_hold_release_admission_edges(void)
{
    replayTrace(0);
}
static void test_trace_released_key_id_hello_dropped(void)
{
    replayTrace(1);
}
static void test_trace_idle_release_edges(void)
{
    replayTrace(2);
}
static void test_trace_stock_link_never_released(void)
{
    replayTrace(3);
}
static void test_trace_hold_ignored_during_stream(void)
{
    replayTrace(4);
}
static void test_trace_hold_during_enrollment_transaction(void)
{
    replayTrace(5);
}
static void test_trace_squatter_begin_then_hold_releases(void)
{
    replayTrace(6);
}
static void test_trace_press_edge_before_waiting_for_hold_releases(void)
{
    replayTrace(7);
}
static void test_trace_ended_session_link_released_peer_only(void)
{
    replayTrace(8);
}
static void test_trace_ended_session_and_left_nothing_refused(void)
{
    replayTrace(9);
}
static void test_trace_stream_started_during_press_hold_ignored(void)
{
    replayTrace(10);
}
static void test_trace_stream_stopped_during_press_hold_releases(void)
{
    replayTrace(11);
}
static void test_trace_config_restart_does_not_arm_idle_release(void)
{
    replayTrace(12);
}
static void test_trace_session_ended_idle(void)
{
    replayTrace(13);
}

// ---- the release traces through ProtocolEngine, byte for byte (stage S5b)

namespace
{
typedef kynoplan_gnss_v1_Frame Frame;
typedef kynoplan_gnss_v1_SecureMessage SecureMessage;
typedef std::vector<uint8_t> Bytes;
typedef std::vector<std::string> EffectLog; // "send:<body>" and "drop", in order

constexpr uint32_t LAG_MS = 50; // delivery lag of the lagged replay

const KpV1TestKey &v1Key(const char *name)
{
    for (const auto &k : V1_KEYS)
        if (strcmp(k.name, name) == 0)
            return k;
    TEST_FAIL_MESSAGE(name);
    return V1_KEYS[0];
}

// The fixture phone owning keyId (client_static = A, client_new = B, attacker_static = C).
const KpV1TestKey &phoneKey(const KpV1Bytes &keyId)
{
    for (const char *name : {"client_static", "client_new", "attacker_static"}) {
        const KpV1TestKey &k = v1Key(name);
        uint8_t id[KEY_ID_BYTES];
        shortKeyId(k.publicKey.data, id);
        if (keyId.size == KEY_ID_BYTES && memcmp(id, keyId.data, KEY_ID_BYTES) == 0)
            return k;
    }
    TEST_FAIL_MESSAGE("no fixture phone owns this key_id");
    return V1_KEYS[0];
}

std::string bodyName(const uint8_t *data, size_t len)
{
    Frame f = kynoplan_gnss_v1_Frame_init_zero;
    RejectStage why = RejectStage::NONE;
    if (!decodeFrame(data, len, f, why))
        return "undecodable";
    switch (f.which_body) {
    case kynoplan_gnss_v1_Frame_device_challenge_tag:
        return "device_challenge";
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

Frame decodeOk(const Bytes &b, const char *what)
{
    Frame f = kynoplan_gnss_v1_Frame_init_zero;
    RejectStage why = RejectStage::NONE;
    TEST_ASSERT_TRUE_MESSAGE(decodeFrame(b.data(), b.size(), f, why), what);
    return f;
}

Bytes encode(const Frame &f)
{
    uint8_t buf[MAX_FRAME_BYTES];
    size_t len = 0;
    TEST_ASSERT_TRUE(encodeFrame(f, buf, sizeof(buf), len));
    return Bytes(buf, buf + len);
}

Frame frameOf(pb_size_t tag, uint32_t requestId)
{
    Frame f = kynoplan_gnss_v1_Frame_init_zero;
    f.protocol_version = PROTOCOL_VERSION;
    f.request_id = requestId;
    f.which_body = tag;
    return f;
}

using kptest::MemStorage;

struct FakeClock : Clock {
    uint32_t ms = 0;
    uint32_t nowMs() override { return ms; }
    uint32_t monotonicMs() override { return ms; }
    uint32_t unixTimeS() override { return 0; }
};

// Every draw distinct and non-zero; the handshake's ephemeral key is device_ephemeral.
struct CountingEntropy : Entropy {
    uint32_t next = 0x51000001;
    bool random(uint8_t *out, size_t n) override
    {
        for (size_t i = 0; i < n; i++)
            out[i] = (uint8_t)((next >> (8 * (3 - i % 4))) + i);
        next++;
        return true;
    }
    bool ephemeralKeyPair(uint8_t priv[32], uint8_t pub[65]) override
    {
        const KpV1TestKey &k = v1Key("device_ephemeral");
        memcpy(priv, k.privateScalar.data, 32);
        memcpy(pub, k.publicKey.data, 65);
        return true;
    }
};

struct RecordingTransport : PhoneTransport {
    EffectLog *log = nullptr;
    std::vector<Bytes> sent;
    bool up = false;
    bool linkUp() override { return up; }
    bool queueEmpty() override { return true; }
    bool sendFrame(const uint8_t *frame, size_t len) override
    {
        sent.emplace_back(frame, frame + len);
        log->push_back("send:" + bodyName(frame, len));
        return true;
    }
    uint32_t nodeNum() override { return 0x1234abcd; }
    bool hardwareId(uint8_t out[8]) override
    {
        memset(out, 0x1e, 8);
        return true;
    }
};

struct AvailableStatus : DeviceStatus {
    Availability availability() override { return kynoplan_gnss_v1_Availability_AVAILABILITY_AVAILABLE; }
};

struct NoSignals : SignalOutput {
    void haptic(HapticCue) override {}
};

// The BLE link as the fixture's peers are: the identity at CONNECTED is the step's, the bond at the HOLD the current
// link's (what the glue reads from the bond).
// checkWipe (S7, IRK hygiene): the engine's identity object it filled is remembered, and at the drop that follows inside
// the same call (that object is still alive in the caller's frame) the fake records whether it was wiped to zero.
struct FakeLink : LinkControl {
    EffectLog *log = nullptr;
    PeerIdentity atConnect;
    PeerIdentity bonded;
    int connectLooks = 0;
    bool checkWipe = false;
    const PeerIdentity *filled = nullptr;
    std::vector<bool> wipedAtDrop;
    bool peerIdentityAtConnect(const PeerIdentity *, PeerIdentity &out) override
    {
        connectLooks++;
        out = atConnect;
        filled = checkWipe ? &out : nullptr;
        return atConnect.resolved();
    }
    bool bondedIdentityNow(PeerIdentity &out) override
    {
        out = bonded;
        filled = checkWipe ? &out : nullptr;
        return bonded.resolved();
    }
    void requestDrop() override
    {
        log->push_back("drop");
        if (checkWipe && filled) {
            const uint8_t *p = reinterpret_cast<const uint8_t *>(filled);
            bool zero = true;
            for (size_t i = 0; i < sizeof(PeerIdentity); i++)
                zero = zero && p[i] == 0;
            wipedAtDrop.push_back(zero);
        }
        filled = nullptr;
    }
};

// device_identity with the given phones enrolled, an engine with every fake wired.
struct EngineRig {
    EffectLog log;
    MemStorage storage;
    FakeClock clock;
    CountingEntropy entropy;
    RecordingTransport transport;
    AvailableStatus status;
    NoSignals signals;
    FakeLink link;
    std::unique_ptr<EnrollmentStore> store;
    std::unique_ptr<ProtocolEngine> engine;
    uint32_t conn = 0;

    explicit EngineRig(const std::vector<const KpV1TestKey *> &enrolled)
    {
        transport.log = &log;
        link.log = &log;
        {
            EnrollmentStore seed(storage);
            TEST_ASSERT_EQUAL(LoadStatus::MISSING, seed.load());
            const KpV1TestKey &id = v1Key("device_identity");
            TEST_ASSERT_EQUAL(EnrollResult::OK, seed.setIdentity(id.privateScalar.data, id.publicKey.data));
            for (const KpV1TestKey *k : enrolled) {
                EnrollmentSlot slot = {};
                memcpy(slot.clientPublicKey, k->publicKey.data, PUBLIC_KEY_BYTES);
                shortKeyId(slot.clientPublicKey, slot.keyId);
                slot.flags = SLOT_FLAG_USED;
                TEST_ASSERT_EQUAL(EnrollResult::OK, seed.addSlot(slot, false));
            }
        }
        store.reset(new EnrollmentStore(storage));
        engine.reset(new ProtocolEngine(*store, clock, entropy, transport, status, signals));
        engine->setLinkControl(&link);
        TEST_ASSERT_TRUE(engine->begin());
    }
    ~EngineRig()
    {
        engine.reset();
        store.reset();
    }
    void connect(uint32_t t, const PeerIdentity &peer)
    {
        clock.ms = t;
        link.atConnect = peer;
        conn++;
        transport.up = true;
        engine->onLinkEvent(ProtocolEngine::LinkEvent::NEW_CONNECTION, t);
        link.bonded = engine->linkPolicyForTest().linkUp() ? peer : PeerIdentity();
    }
    void frame(const Bytes &b, uint32_t t)
    {
        clock.ms = t;
        engine->onFrame(b.data(), b.size(), conn, t);
    }
    void take(EffectLog &l, std::vector<Bytes> &s)
    {
        l.swap(log);
        log.clear();
        s.swap(transport.sent);
        transport.sent.clear();
    }
};

Bytes helloFrame(const uint8_t keyId[KEY_ID_BYTES], const uint8_t nonce[NONCE_BYTES])
{
    Frame f = frameOf(kynoplan_gnss_v1_Frame_client_hello_tag, 21);
    kynoplan_gnss_v1_ClientHello &h = f.body.client_hello;
    h.key_id.size = KEY_ID_BYTES;
    memcpy(h.key_id.bytes, keyId, KEY_ID_BYTES);
    h.client_ephemeral_key.size = PUBLIC_KEY_BYTES;
    memcpy(h.client_ephemeral_key.bytes, v1Key("client_ephemeral").publicKey.data, PUBLIC_KEY_BYTES);
    h.client_nonce.size = NONCE_BYTES;
    memcpy(h.client_nonce.bytes, nonce, NONCE_BYTES);
    h.client_version_max = PROTOCOL_VERSION;
    return encode(f);
}

Bytes beginFrame(const KpV1TestKey &k, bool initial)
{
    Frame f = frameOf(kynoplan_gnss_v1_Frame_enroll_begin_tag, 31);
    kynoplan_gnss_v1_EnrollBegin &b = f.body.enroll_begin;
    b.client_public_key.size = PUBLIC_KEY_BYTES;
    memcpy(b.client_public_key.bytes, k.publicKey.data, PUBLIC_KEY_BYTES);
    b.client_nonce.size = NONCE_BYTES;
    memset(b.client_nonce.bytes, 0x4e, NONCE_BYTES);
    strcpy(b.label, "collar");
    b.mode = initial ? kynoplan_gnss_v1_EnrollmentMode_ENROLLMENT_MODE_INITIAL
                     : kynoplan_gnss_v1_EnrollmentMode_ENROLLMENT_MODE_ADD_PHONE;
    return encode(f);
}

// The Proof of the live transaction, signed by k over the device's own U and signature (6.2 step 3).
Bytes proofFrame(const ProtocolEngine &engine, const KpV1TestKey &k)
{
    const EnrollTransaction &txn = engine.transactionForTest();
    Frame f = frameOf(kynoplan_gnss_v1_Frame_enroll_proof_tag, 32);
    f.body.enroll_proof.transaction_id = txn.id();
    f.body.enroll_proof.client_signature.size = SIGNATURE_BYTES;
    uint8_t m[ENROLL_CLIENT_MESSAGE_MAX_BYTES];
    const size_t n = enrollClientMessage(txn.transcript(), txn.transcriptLen(), txn.deviceSignature(), m);
    TEST_ASSERT_TRUE(crypto::ecdsaSign(k.privateScalar.data, k.publicKey.data, m, n, f.body.enroll_proof.client_signature.bytes));
    return encode(f);
}

Bytes sealed(SecureChannel &client, pb_size_t tag, uint32_t requestId)
{
    SecureMessage m = kynoplan_gnss_v1_SecureMessage_init_zero;
    m.request_id = requestId;
    m.which_body = tag;
    uint8_t frame[SECURE_FRAME_BYTES];
    TEST_ASSERT_TRUE(client.seal(m, frame));
    return Bytes(frame, frame + secureFrameBytes(PROTOCOL_VERSION));
}

SecureMessage openWith(SecureChannel &client, const Bytes &b, const char *what)
{
    const Frame f = decodeOk(b, what);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_Frame_secure_tag, f.which_body, what);
    SecureMessage m = kynoplan_gnss_v1_SecureMessage_init_zero;
    RejectStage why = RejectStage::NONE;
    TEST_ASSERT_TRUE_MESSAGE(client.open(f, m, why), what);
    return m;
}

const KpV1ReleaseSession &sessionRow(uint32_t trace, const char *name)
{
    for (const auto &s : V1_RELEASE_SESSIONS)
        if (s.trace == trace && strcmp(s.name, name) == 0)
            return s;
    TEST_FAIL_MESSAGE(name);
    return V1_RELEASE_SESSIONS[0];
}

// The expected effect of each fixture device event.
std::string effectOf(const char *kind, const char *reason)
{
    if (strcmp(kind, "transaction_cancelled") == 0)
        return "send:cancelled";
    if (strcmp(kind, "session_ended") == 0)
        return "send:secure";
    if (strcmp(kind, "drop_link") == 0)
        return "drop";
    if (strcmp(kind, "hold_ignored") == 0 && strcmp(reason, "enrollment_transaction") == 0)
        return "send:result_ok"; // rule 1: the HOLD commits (v1/ble_enrollment.json)
    return "";
}

// Rule 1 acts at the tick, every other HOLD once its release is confirmed.
bool commitsAtTick(const KpV1ReleaseStep &s)
{
    return s.deviceEventCount && strcmp(s.deviceEvent0Reason, "enrollment_transaction") == 0;
}

struct TimelineEvent {
    uint32_t t;
    int32_t step; // V1_RELEASE_STEPS index, or -1: the press edge of the next HOLD (1 000 ms before its tick)
};

// Every step of trace ti through the engine at its instant (lag 0) or with each frame-like input popped up to LAG_MS
// late after a poll with it still queued. Each step's effects are exactly the step's own answer (the frame-level
// response a ClientHello, ClientAuth, EndSession, Begin or Proof gets) followed by its device_events, in order; every
// SessionEnded is the fixture's frame byte for byte, every CANCELLED a request_id 0 push of the live transaction.
void replayThroughEngine(size_t ti, uint32_t lag)
{
    const KpV1ReleaseTrace &tr = V1_RELEASE_TRACES[ti];
    std::vector<const KpV1TestKey *> enrolled; // the phones that complete a ClientAuth in this trace
    for (uint32_t k = 0; k < tr.stepCount; k++) {
        const KpV1ReleaseStep &s = V1_RELEASE_STEPS[tr.firstStep + k];
        if (s.event != KP_V1_RELEASE_EVENT_SESSION_ESTABLISHED)
            continue;
        const KpV1TestKey *p = &phoneKey(s.keyId);
        bool have = false;
        for (const KpV1TestKey *e : enrolled)
            have = have || e == p;
        if (!have)
            enrolled.push_back(p);
    }
    EngineRig rig(enrolled);

    std::vector<TimelineEvent> evs;
    for (uint32_t k = 0; k < tr.stepCount; k++) {
        const uint32_t si = tr.firstStep + k;
        const KpV1ReleaseStep &s = V1_RELEASE_STEPS[si];
        if (s.event == KP_V1_RELEASE_EVENT_HOLD && !(k > 0 && V1_RELEASE_STEPS[si - 1].event == KP_V1_RELEASE_EVENT_PRESS)) {
            const uint32_t pressAt = s.tMs - HOLD_TICK_MS - (commitsAtTick(s) ? 0 : RELEASE_DEBOUNCE_MS);
            size_t pos = 0;
            while (pos < evs.size() && evs[pos].t <= pressAt)
                pos++;
            evs.insert(evs.begin() + pos, TimelineEvent{pressAt, -1});
        }
        evs.push_back(TimelineEvent{s.tMs, (int32_t)si});
    }

    std::unique_ptr<SecureChannel> client;
    uint32_t txnId = 0;
    uint8_t txnKey[KEY_ID_BYTES] = {};
    char what[240];
    for (size_t e = 0; e < evs.size(); e++) {
        const uint32_t t = evs[e].t;
        if (evs[e].step < 0) {
            snprintf(what, sizeof(what), "%s%s press edge @%u", tr.name, lag ? " (lagged)" : "", (unsigned)t);
            rig.clock.ms = t;
            rig.engine->onButton(true, t);
            EffectLog l;
            std::vector<Bytes> sent;
            rig.take(l, sent);
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, l.size(), what);
            continue;
        }
        const uint32_t si = (uint32_t)evs[e].step;
        const KpV1ReleaseStep &s = V1_RELEASE_STEPS[si];
        snprintf(what, sizeof(what), "%s%s step %u @%u (%s)", tr.name, lag ? " (lagged)" : "", (unsigned)si, (unsigned)s.tMs,
                 s.note);
        const bool frameLike =
            s.event == KP_V1_RELEASE_EVENT_CLIENT_HELLO || s.event == KP_V1_RELEASE_EVENT_SESSION_ESTABLISHED ||
            s.event == KP_V1_RELEASE_EVENT_SESSION_ENDED || s.event == KP_V1_RELEASE_EVENT_TRANSACTION_CHALLENGED ||
            s.event == KP_V1_RELEASE_EVENT_TRANSACTION_ESTABLISHED;
        if (frameLike && lag) { // the main loop reaches the input late and polls first, the input still queued
            const uint32_t nextT = e + 1 < evs.size() ? evs[e + 1].t : t + lag;
            const uint32_t d = nextT - t < lag ? nextT - t : lag;
            if (d) {
                rig.clock.ms = t + d;
                rig.engine->poll(t + d, true, t);
            }
        }
        rig.clock.ms = t;

        EffectLog want;
        switch (s.event) {
        case KP_V1_RELEASE_EVENT_CONNECTED: {
            PeerIdentity id;
            TEST_ASSERT_TRUE_MESSAGE(id.set(s.peerIdentity.data, s.peerIdentity.size), what);
            rig.connect(t, id);
            client.reset();
            txnId = 0;
            break;
        }
        case KP_V1_RELEASE_EVENT_DISCONNECTED:
            rig.transport.up = false;
            rig.engine->onLinkEvent(ProtocolEngine::LinkEvent::DISCONNECTED, t);
            break;
        case KP_V1_RELEASE_EVENT_CLIENT_HELLO: {
            uint8_t nonce[NONCE_BYTES];
            memset(nonce, 0x3c, sizeof(nonce));
            rig.frame(helloFrame(s.keyId.data, nonce), t);
            if (!(s.deviceEventCount && strcmp(s.deviceEvent0Kind, "drop_link") == 0))
                want.push_back("send:device_challenge"); // 7.1: every well-formed Hello but the released key's
            break;
        }
        case KP_V1_RELEASE_EVENT_SESSION_ESTABLISHED: {
            const KpV1ReleaseSession &row = sessionRow((uint32_t)ti, s.session);
            client.reset(new SecureChannel());
            TEST_ASSERT_TRUE(
                client->begin(row.sessionId, row.negotiatedVersion, row.kC2d.data, row.kD2c.data, SecureChannel::Role::CLIENT));
            TEST_ASSERT_TRUE_MESSAGE(rig.engine->establishSessionForTest(row.sessionId, row.negotiatedVersion, row.kC2d.data,
                                                                         row.kD2c.data, s.keyId.data, 22, rig.conn, t),
                                     what);
            want.push_back("send:secure"); // SessionEstablished, d2c counter 1
            break;
        }
        case KP_V1_RELEASE_EVENT_SESSION_ENDED:
            TEST_ASSERT_NOT_NULL_MESSAGE(client.get(), what);
            rig.frame(sealed(*client, kynoplan_gnss_v1_SecureMessage_end_session_tag, 60), t);
            want.push_back("send:secure"); // its Ack
            break;
        case KP_V1_RELEASE_EVENT_SESSION_IDLE_TIMEOUT:
        case KP_V1_RELEASE_EVENT_TIMER:
            rig.engine->poll(t, false, 0);
            break;
        case KP_V1_RELEASE_EVENT_STREAM_RUNNING:
        case KP_V1_RELEASE_EVENT_STREAM_STOPPED:
            rig.engine->setStreamForTest(s.event == KP_V1_RELEASE_EVENT_STREAM_RUNNING, t);
            break;
        case KP_V1_RELEASE_EVENT_TRANSACTION_CHALLENGED:
        case KP_V1_RELEASE_EVENT_TRANSACTION_ESTABLISHED: {
            const KpV1TestKey &k = phoneKey(s.keyId);
            const bool begin =
                s.event == KP_V1_RELEASE_EVENT_TRANSACTION_CHALLENGED || !rig.engine->transactionForTest().active();
            if (begin) {
                if (rig.engine->transactionForTest().active())
                    want.push_back("send:cancelled"); // CANCELLED{REPLACED} before the new Challenge (not counted)
                rig.frame(beginFrame(k, rig.store->slotsUsed() == 0), t);
                want.push_back("send:challenge");
                txnId = rig.engine->transactionForTest().id();
                shortKeyId(k.publicKey.data, txnKey);
            }
            if (s.event == KP_V1_RELEASE_EVENT_TRANSACTION_ESTABLISHED) {
                rig.frame(proofFrame(*rig.engine, k), t);
                want.push_back("send:status"); // WAITING_FOR_HOLD
            }
            break;
        }
        case KP_V1_RELEASE_EVENT_TRANSACTION_ENDED:
            TEST_ASSERT_FALSE_MESSAGE(rig.engine->transactionForTest().active(), what); // the commit already ended it
            break;
        case KP_V1_RELEASE_EVENT_HOLD: {
            const uint32_t tick = commitsAtTick(s) ? t : t - RELEASE_DEBOUNCE_MS;
            rig.engine->onButton(true, tick);
            const size_t atTick = rig.log.size();
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(commitsAtTick(s) ? 1 : 0, atTick, what); // only a commit acts at the tick
            rig.engine->onButton(false, tick);
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(atTick, rig.log.size(), what); // nor before the release is confirmed
            rig.engine->onButton(false, tick + RELEASE_DEBOUNCE_MS);
            break;
        }
        case KP_V1_RELEASE_EVENT_PRESS: // every fixture press edge belongs to a HOLD that does not commit
            rig.engine->onButton(true, t - RELEASE_DEBOUNCE_MS);
            break;
        case KP_V1_RELEASE_EVENT_CONFIG_RESTART:
            rig.engine->onLinkEvent(ProtocolEngine::LinkEvent::CONFIG_RESTART, t);
            client.reset();
            break;
        default:
            TEST_FAIL_MESSAGE(what);
        }
        const char *kinds[2] = {s.deviceEvent0Kind, s.deviceEvent1Kind};
        const char *whys[2] = {s.deviceEvent0Reason, s.deviceEvent1Reason};
        for (uint32_t d = 0; d < s.deviceEventCount && d < 2; d++) {
            const std::string eff = effectOf(kinds[d], whys[d]);
            if (!eff.empty())
                want.push_back(eff);
        }

        EffectLog got;
        std::vector<Bytes> sent;
        rig.take(got, sent);
        char msg[400];
        std::string gotS, wantS;
        for (const auto &x : got)
            gotS += x + " ";
        for (const auto &x : want)
            wantS += x + " ";
        snprintf(msg, sizeof(msg), "%s: effects want [%s] got [%s]", what, wantS.c_str(), gotS.c_str());
        TEST_ASSERT_TRUE_MESSAGE(got == want, msg);

        // The frames, by what they are.
        uint32_t outputs = 0;
        for (const Bytes &b : sent) {
            const std::string name = bodyName(b.data(), b.size());
            const Frame f = decodeOk(b, what);
            if (name == "cancelled" && s.event == KP_V1_RELEASE_EVENT_HOLD) {
                // 3.4 rule 3: EnrollStatus{CANCELLED, RELEASED_BY_BUTTON}, a plaintext push of the live transaction.
                Frame w = frameOf(kynoplan_gnss_v1_Frame_enroll_status_tag, 0);
                w.body.enroll_status.transaction_id = txnId;
                w.body.enroll_status.state = kynoplan_gnss_v1_EnrollState_ENROLL_STATE_CANCELLED;
                w.body.enroll_status.reason = kynoplan_gnss_v1_CancelReason_CANCEL_REASON_RELEASED_BY_BUTTON;
                const Bytes wb = encode(w);
                TEST_ASSERT_EQUAL_UINT32_MESSAGE(wb.size(), b.size(), what);
                TEST_ASSERT_EQUAL_MEMORY_MESSAGE(wb.data(), b.data(), wb.size(), what);
                TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, f.request_id, what);
            } else if (name == "result_ok") {
                TEST_ASSERT_EQUAL_UINT32_MESSAGE(txnId, f.body.enroll_result.transaction_id, what);
                TEST_ASSERT_EQUAL_MEMORY_MESSAGE(txnKey, f.body.enroll_result.key_id.bytes, KEY_ID_BYTES, what);
                TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, f.request_id, what);
            } else if (name == "secure" &&
                       (s.event == KP_V1_RELEASE_EVENT_HOLD || s.event == KP_V1_RELEASE_EVENT_SESSION_IDLE_TIMEOUT)) {
                // 8.8: the fixture's sealed SessionEnded, byte for byte (d2c counter 2 of the synthetic session).
                TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, s.outputCount, what);
                const KpV1ReleaseOutput &o = V1_RELEASE_OUTPUTS[s.firstOutput];
                TEST_ASSERT_EQUAL_UINT32_MESSAGE(si, o.step, what);
                TEST_ASSERT_EQUAL_UINT64_MESSAGE(2, o.counter, what);
                TEST_ASSERT_EQUAL_UINT32_MESSAGE(o.frame.size, b.size(), what);
                TEST_ASSERT_EQUAL_MEMORY_MESSAGE(o.frame.data, b.data(), o.frame.size, what);
                outputs++;
            } else if (name == "secure") {
                const SecureMessage m = openWith(*client, b, what);
                const pb_size_t wantBody = s.event == KP_V1_RELEASE_EVENT_SESSION_ESTABLISHED
                                               ? kynoplan_gnss_v1_SecureMessage_session_established_tag
                                               : kynoplan_gnss_v1_SecureMessage_ack_tag;
                TEST_ASSERT_EQUAL_UINT32_MESSAGE(wantBody, m.which_body, what);
            } else if (name == "status") {
                TEST_ASSERT_EQUAL_MESSAGE(kynoplan_gnss_v1_EnrollState_ENROLL_STATE_WAITING_FOR_HOLD, f.body.enroll_status.state,
                                          what);
            } else if (name == "cancelled") {
                TEST_ASSERT_EQUAL_MESSAGE(kynoplan_gnss_v1_CancelReason_CANCEL_REASON_REPLACED, f.body.enroll_status.reason,
                                          what);
            }
        }
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(s.outputCount, outputs, what); // every fixture output, and only those

        // Every `after` field, from the engine's policy, and the engine's own session.
        const LinkPolicy &p = rig.engine->linkPolicyForTest();
        snprintf(msg, sizeof(msg), "%s: after.link", what);
        TEST_ASSERT_EQUAL_MESSAGE(s.afterLink, p.linkUp(), msg);
        snprintf(msg, sizeof(msg), "%s: after.session_key_id", what);
        assertBytesEqual(s.afterSessionKeyId, p.sessionKeyId(), p.sessionKeyId() ? KEY_ID_BYTES : 0, msg);
        TEST_ASSERT_EQUAL_MESSAGE(s.afterSessionKeyId.size != 0, rig.engine->sessionLive(), msg);
        snprintf(msg, sizeof(msg), "%s: after.admitted", what);
        TEST_ASSERT_EQUAL_MESSAGE(s.afterAdmitted, p.admitted(), msg);
        snprintf(msg, sizeof(msg), "%s: after.release_window_until_ms", what);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(s.afterReleaseWindowUntilMs, p.windowOpen() ? p.windowUntilMs() : 0, msg);
        snprintf(msg, sizeof(msg), "%s: after.released_key_id", what);
        assertBytesEqual(s.afterReleasedKeyId, p.releasedKeyId(), p.releasedKeyId() ? KEY_ID_BYTES : 0, msg);
        snprintf(msg, sizeof(msg), "%s: after.released_peer", what);
        const PeerIdentity &rp = p.releasedPeer();
        assertBytesEqual(s.afterReleasedPeer, p.windowOpen() && rp.resolved() ? rp.bytes : nullptr, p.windowOpen() ? rp.len : 0,
                         msg);
        if (!p.linkUp())
            rig.link.bonded = PeerIdentity();
    }
}

void replayBothWays(size_t ti)
{
    replayThroughEngine(ti, 0);
    replayThroughEngine(ti, LAG_MS);
}

// A HOLD whose confirmed release - the instant it acts, unless it commits - falls on actAt.
void holdActingAt(EngineRig &rig, uint32_t actAt)
{
    const uint32_t tick = actAt - RELEASE_DEBOUNCE_MS;
    rig.engine->onButton(true, tick - HOLD_TICK_MS);
    rig.engine->onButton(true, tick);
    rig.engine->onButton(false, tick);
    rig.engine->onButton(false, actAt);
}

// A's session (s1 of trace 0, synthetic keys) on A's link, released by a HOLD at holdAt: SessionEnded, then the drop.
void releaseThroughEngine(EngineRig &rig, uint32_t holdAt)
{
    const KpV1ReleaseSession &s1 = V1_RELEASE_SESSIONS[V1_RELEASE_TRACES[0].firstSession];
    rig.connect(holdAt - 5000, PEER_A);
    uint8_t a[KEY_ID_BYTES];
    shortKeyId(v1Key("client_static").publicKey.data, a);
    TEST_ASSERT_TRUE(rig.engine->establishSessionForTest(s1.sessionId, s1.negotiatedVersion, s1.kC2d.data, s1.kD2c.data, a, 22,
                                                         rig.conn, holdAt - 4000));
    holdActingAt(rig, holdAt);
    EffectLog l;
    std::vector<Bytes> sent;
    rig.take(l, sent);
    const EffectLog want = {"send:secure", "send:secure", "drop"};
    TEST_ASSERT_TRUE_MESSAGE(l == want, "SessionEstablished; SessionEnded, then the drop");
    TEST_ASSERT_TRUE(rig.engine->linkPolicyForTest().windowOpen());
}
} // namespace

static void test_engine_trace_hold_release_admission_edges(void)
{
    replayBothWays(0);
}
static void test_engine_trace_released_key_id_hello_dropped(void)
{
    replayBothWays(1);
}
static void test_engine_trace_idle_release_edges(void)
{
    replayBothWays(2);
}
static void test_engine_trace_stock_link_never_released(void)
{
    replayBothWays(3);
}
static void test_engine_trace_hold_ignored_during_stream(void)
{
    replayBothWays(4);
}
static void test_engine_trace_hold_during_enrollment_transaction(void)
{
    replayBothWays(5);
}
static void test_engine_trace_squatter_begin_then_hold_releases(void)
{
    replayBothWays(6);
}
static void test_engine_trace_press_edge_before_waiting_for_hold_releases(void)
{
    replayBothWays(7);
}
static void test_engine_trace_ended_session_link_released_peer_only(void)
{
    replayBothWays(8);
}
static void test_engine_trace_ended_session_and_left_nothing_refused(void)
{
    replayBothWays(9);
}
static void test_engine_trace_stream_started_during_press_hold_ignored(void)
{
    replayBothWays(10);
}
static void test_engine_trace_stream_stopped_during_press_hold_releases(void)
{
    replayBothWays(11);
}
static void test_engine_trace_config_restart_does_not_arm_idle_release(void)
{
    replayBothWays(12);
}
static void test_engine_trace_session_ended_idle(void)
{
    replayBothWays(13);
}

// SPEC 3.4 released peer, CONNECTED before frames: the released peer's link connects with its first frame already
// queued at the same instant. The engine handles the CONNECTED first (the glue's syncLink() runs before the pop) and
// drops the link there; the frame of that link is then discarded unanswered, and so is every later one. A new link of
// another peer is answered again. Kills a released-peer refusal that lets the link's frames through (a frame of a
// dropped link handled) and a drop decided only after the frame.
static void test_engine_released_peer_dropped_before_its_queued_frame(void)
{
    EngineRig rig({&v1Key("client_static")});
    releaseThroughEngine(rig, 10000);
    rig.connect(11000, PEER_A);
    rig.frame(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 7)), 11000);
    rig.frame(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 8)), 11500);
    EffectLog l;
    std::vector<Bytes> sent;
    rig.take(l, sent);
    const EffectLog want = {"drop"};
    TEST_ASSERT_TRUE_MESSAGE(l == want, "the drop at CONNECTED, nothing for its frames");
    TEST_ASSERT_TRUE(rig.engine->linkDroppedForTest());
    rig.connect(12000, PeerIdentity());
    rig.frame(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 9)), 12000);
    rig.take(l, sent);
    const EffectLog other = {"send:other"};
    TEST_ASSERT_TRUE_MESSAGE(l == other, "another link is answered");
}

// SPEC 7.1 / 6.4.2 step 6: the released-key exception applies to a well-formed ClientHello only. Inside the window a
// Hello naming the released key with a field missing, or with an off-curve ephemeral key, gets ERROR_MALFORMED and
// changes nothing (no drop, the link stays up), also when no answer can be sent (linkUp() false); the same Hello
// well-formed then drops the link unanswered. No fixture row sends a malformed Hello in a window. Kills the
// released-key check placed before the length or point check, and a point check skipped while the link is down.
static void test_engine_malformed_hello_naming_the_released_key_is_malformed_not_dropped(void)
{
    EngineRig rig({&v1Key("client_static")});
    releaseThroughEngine(rig, 10000);
    rig.connect(11000, PeerIdentity());
    uint8_t released[KEY_ID_BYTES];
    shortKeyId(v1Key("client_static").publicKey.data, released);
    uint8_t nonce[NONCE_BYTES];
    memset(nonce, 0x3d, sizeof(nonce));
    const Bytes good = helloFrame(released, nonce);
    Frame missing = decodeOk(good, "hello");
    missing.body.client_hello.client_nonce.size = 0;
    Frame offCurve = decodeOk(good, "hello");
    offCurve.body.client_hello.client_ephemeral_key.bytes[64] ^= 0x01;
    const EffectLog malformed = {"send:error"};
    const Frame *bad[] = {&missing, &offCurve};
    uint32_t t = 12000;
    for (const Frame *f : bad) {
        rig.frame(encode(*f), t += 100);
        EffectLog l;
        std::vector<Bytes> sent;
        rig.take(l, sent);
        TEST_ASSERT_TRUE_MESSAGE(l == malformed, "a malformed Hello is answered, not dropped");
        TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED, decodeOk(sent.at(0), "error").body.error.code);
        TEST_ASSERT_TRUE(rig.engine->linkPolicyForTest().linkUp());
        TEST_ASSERT_FALSE(rig.engine->linkDroppedForTest());
    }
    // An answer that cannot be sent (linkUp() false, e.g. a full side queue) still validates the point first.
    rig.transport.up = false;
    rig.frame(encode(offCurve), t += 100);
    EffectLog quiet;
    std::vector<Bytes> none;
    rig.take(quiet, none);
    TEST_ASSERT_TRUE_MESSAGE(quiet.empty(), "an off-curve Hello with no answer possible drops nothing");
    TEST_ASSERT_TRUE(rig.engine->linkPolicyForTest().linkUp());
    rig.transport.up = true;
    rig.frame(good, t + 100);
    EffectLog l;
    std::vector<Bytes> sent;
    rig.take(l, sent);
    const EffectLog dropped = {"drop"};
    TEST_ASSERT_TRUE_MESSAGE(l == dropped, "the well-formed Hello naming the released key drops the link unanswered");
}

// SPEC 3.4 admission through a real handshake: inside the window phone B (unresolved, enrolled, not the released key)
// completes ClientHello and ClientAuth through onFrame; the link is admitted and stays past its 30 s deadline. Kills a
// ClientAuth that does not report the session to LinkPolicy (the admission timeout would drop B).
static void test_engine_real_client_auth_admits_inside_the_window(void)
{
    EngineRig rig({&v1Key("client_static"), &v1Key("client_new")});
    releaseThroughEngine(rig, 10000);
    rig.connect(11000, PEER_B);
    const KpV1TestKey &b = v1Key("client_new");
    const KpV1TestKey &eph = v1Key("client_ephemeral");
    uint8_t keyId[KEY_ID_BYTES];
    shortKeyId(b.publicKey.data, keyId);
    uint8_t nonce[NONCE_BYTES];
    memset(nonce, 0x3c, sizeof(nonce));
    rig.frame(helloFrame(keyId, nonce), 12000);
    EffectLog l;
    std::vector<Bytes> sent;
    rig.take(l, sent);
    TEST_ASSERT_EQUAL_UINT32(1, sent.size());
    const Frame c = decodeOk(sent[0], "DeviceChallenge");
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_device_challenge_tag, c.which_body);
    const kynoplan_gnss_v1_DeviceChallenge &dc = c.body.device_challenge;
    uint8_t h[HELLO_TRANSCRIPT_BYTES], cc[CHALLENGE_TRANSCRIPT_BYTES], m[AUTH_CLIENT_MESSAGE_BYTES];
    helloTranscript(keyId, eph.publicKey.data, nonce, PROTOCOL_VERSION, h);
    challengeTranscript(dc.session_id, dc.device_ephemeral_key.bytes, dc.device_nonce.bytes, PROTOCOL_VERSION,
                        PROTOCOL_VERSION_MAX, (uint8_t)CRYPTO_SUITE, cc);
    authClientMessage(rig.store->identityPublic(), b.publicKey.data, h, cc, dc.device_signature.bytes, m);
    Frame a = frameOf(kynoplan_gnss_v1_Frame_client_auth_tag, 22);
    a.body.client_auth.session_id = dc.session_id;
    a.body.client_auth.client_signature.size = SIGNATURE_BYTES;
    TEST_ASSERT_TRUE(
        crypto::ecdsaSign(b.privateScalar.data, b.publicKey.data, m, sizeof(m), a.body.client_auth.client_signature.bytes));
    rig.frame(encode(a), 12500);
    TEST_ASSERT_TRUE_MESSAGE(rig.engine->sessionLive(), "the real handshake established B's session");
    TEST_ASSERT_TRUE(rig.engine->linkPolicyForTest().admitted());
    rig.take(l, sent);
    rig.engine->poll(11000 + ADMISSION_MS, false, 0);
    rig.take(l, sent);
    TEST_ASSERT_TRUE_MESSAGE(l.empty(), "an admitted link is not dropped at +30 000");
    TEST_ASSERT_TRUE(rig.engine->linkPolicyForTest().linkUp());
}

static void sessionOnLink(EngineRig &rig, uint32_t t, const PeerIdentity &p, SecureChannel &cl);

// A HOLD pressed at `pressAt`, let go at its tick, the release confirmed; the effects it produced.
static EffectLog holdThroughEngine(EngineRig &rig, uint32_t pressAt)
{
    holdActingAt(rig, pressAt + HOLD_TICK_MS + RELEASE_DEBOUNCE_MS);
    EffectLog l;
    std::vector<Bytes> sent;
    rig.take(l, sent);
    return l;
}

// SPEC 3.4 (CONNECTED is the link-up event, only a BLE disconnect ends the link) and 13 ("only a HOLD frees it"): a
// ToRadio disconnect (LinkEvent::CLOSED, the PhoneAPI close() without a physical disconnect) ends the session but not
// the link, so a HOLD still releases it (rule 3) and opens the window. Control: after a physical DISCONNECTED the same
// HOLD finds no link (rule 4: nothing, no window). Kills a CLOSED that calls LinkPolicy::disconnected() (a PIN-knowing
// peer writing `disconnect` could then keep the X1's only link against the owner's HOLD) and a DISCONNECTED that does not.
static void test_engine_toradio_disconnect_keeps_the_link_for_the_hold(void)
{
    {
        EngineRig rig({&v1Key("client_static")});
        rig.connect(1000, PEER_A);
        rig.engine->onLinkEvent(ProtocolEngine::LinkEvent::CLOSED, 2000);
        TEST_ASSERT_TRUE_MESSAGE(rig.engine->linkPolicyForTest().linkUp(), "a ToRadio disconnect keeps the link");
        const EffectLog want = {"drop"};
        TEST_ASSERT_TRUE_MESSAGE(holdThroughEngine(rig, 3000) == want, "the HOLD releases the link after a CLOSED");
        TEST_ASSERT_TRUE(rig.engine->linkPolicyForTest().windowOpen());
    }
    {
        EngineRig rig({&v1Key("client_static")});
        rig.connect(1000, PEER_A);
        rig.engine->onLinkEvent(ProtocolEngine::LinkEvent::DISCONNECTED, 2000);
        TEST_ASSERT_FALSE(rig.engine->linkPolicyForTest().linkUp());
        TEST_ASSERT_TRUE_MESSAGE(holdThroughEngine(rig, 3000).empty(), "after a physical disconnect: rule 4");
        TEST_ASSERT_FALSE(rig.engine->linkPolicyForTest().windowOpen());
    }
}

// SPEC 3.4 admission: a link that connected inside the window keeps its 30 000 ms deadline across a ToRadio disconnect
// (not dropped at 40 999, dropped at 41 000). Kills a CLOSED that wipes the armed admission (the new link would escape
// the handover lock-out by writing `disconnect` once).
static void test_engine_toradio_disconnect_keeps_the_admission_deadline(void)
{
    EngineRig rig({&v1Key("client_static")});
    releaseThroughEngine(rig, 10000);
    rig.connect(11000, PeerIdentity()); // admission until 41 000
    rig.engine->onLinkEvent(ProtocolEngine::LinkEvent::CLOSED, 12000);
    EffectLog l;
    std::vector<Bytes> sent;
    rig.engine->poll(40999, false, 0);
    rig.take(l, sent);
    TEST_ASSERT_TRUE(l.empty());
    rig.engine->poll(41000, false, 0);
    rig.take(l, sent);
    const EffectLog want = {"drop"};
    TEST_ASSERT_TRUE_MESSAGE(l == want, "the admission deadline from the CONNECTED survives the CLOSED");
}

// SPEC 3.4 (a): an idle release armed by an EndSession survives a later ToRadio disconnect and fires at +60 000, and
// the CLOSED arms nothing itself. Kills a CLOSED that clears the armed idle release.
static void test_engine_toradio_disconnect_keeps_the_idle_release(void)
{
    EngineRig rig({&v1Key("client_static")});
    SecureChannel cl;
    sessionOnLink(rig, 1000, PEER_A, cl);
    rig.frame(sealed(cl, kynoplan_gnss_v1_SecureMessage_end_session_tag, 60), 2000); // idle release at 62 000
    rig.engine->onLinkEvent(ProtocolEngine::LinkEvent::CLOSED, 3000);
    TEST_ASSERT_TRUE(rig.engine->linkPolicyForTest().idleReleaseArmed());
    TEST_ASSERT_EQUAL_UINT32(2000 + IDLE_RELEASE_MS, rig.engine->linkPolicyForTest().idleReleaseAtMs());
    EffectLog l;
    std::vector<Bytes> sent;
    rig.take(l, sent);
    rig.engine->poll(2000 + IDLE_RELEASE_MS - 1, false, 0);
    rig.take(l, sent);
    TEST_ASSERT_TRUE(l.empty());
    rig.engine->poll(2000 + IDLE_RELEASE_MS, false, 0);
    rig.take(l, sent);
    const EffectLog want = {"drop"};
    TEST_ASSERT_TRUE_MESSAGE(l == want, "the idle release fires after the CLOSED");

    EngineRig stock({&v1Key("client_static")});
    stock.connect(1000, PEER_A);
    stock.engine->onLinkEvent(ProtocolEngine::LinkEvent::CLOSED, 2000);
    TEST_ASSERT_FALSE_MESSAGE(stock.engine->linkPolicyForTest().idleReleaseArmed(), "a CLOSED arms no idle release");
}

// SPEC 3.4 admission ("a link that completed such a ClientAuth is not affected further"): phone B admitted inside the
// window, then a ToRadio disconnect and want_config on the same connection, is not dropped once its original 30 s
// deadline has passed. Kills the old want_config fallback that re-ran CONNECTED (a fresh, unadmitted link with the
// original deadline, dropped at the next poll).
static void test_engine_config_restart_after_toradio_disconnect_keeps_the_admission(void)
{
    EngineRig rig({&v1Key("client_static"), &v1Key("client_new")});
    releaseThroughEngine(rig, 10000);
    rig.connect(11000, PeerIdentity()); // admission until 41 000
    const KpV1ReleaseSession &s1 = V1_RELEASE_SESSIONS[V1_RELEASE_TRACES[0].firstSession];
    uint8_t b[KEY_ID_BYTES];
    shortKeyId(v1Key("client_new").publicKey.data, b);
    TEST_ASSERT_TRUE(rig.engine->establishSessionForTest(s1.sessionId, s1.negotiatedVersion, s1.kC2d.data, s1.kD2c.data, b, 22,
                                                         rig.conn, 20000));
    TEST_ASSERT_TRUE(rig.engine->linkPolicyForTest().admitted());
    rig.engine->onLinkEvent(ProtocolEngine::LinkEvent::CLOSED, 50000);
    rig.engine->onLinkEvent(ProtocolEngine::LinkEvent::CONFIG_RESTART, 51000);
    EffectLog l;
    std::vector<Bytes> sent;
    rig.take(l, sent);
    rig.engine->poll(51001, false, 0);
    rig.take(l, sent);
    TEST_ASSERT_TRUE_MESSAGE(l.empty(), "the admitted link is not dropped");
    TEST_ASSERT_TRUE(rig.engine->linkPolicyForTest().linkUp());
    TEST_ASSERT_TRUE(rig.engine->linkPolicyForTest().admitted());
}

// SPEC 10.4 (a timer due at an instant fires before the input) and 3.4 ("a session that had already ended (idle)
// releases no key"): a HOLD that acts at the session's idle deadline with no poll() in between first ends the
// session with SessionEnded{IDLE}, then releases the link with no released key. Kills an onButton() that fires only the
// transaction deadline (the client would get RELEASED_BY_BUTTON and wait 120 s, and its key would be released).
static void test_engine_hold_at_the_idle_deadline_fires_it_first(void)
{
    EngineRig rig({&v1Key("client_static")});
    SecureChannel cl;
    sessionOnLink(rig, 1000, PEER_A, cl); // the session from 1 500: idle at 31 500
    const uint32_t idleAt = 1500 + SESSION_TIMEOUT_MS;
    holdActingAt(rig, idleAt);
    EffectLog l;
    std::vector<Bytes> sent;
    rig.take(l, sent);
    // SessionEstablished from sessionOnLink(), then the idle notice and the release
    const EffectLog want = {"send:secure", "send:secure", "drop"};
    TEST_ASSERT_TRUE_MESSAGE(l == want, "SessionEnded, then the drop");
    TEST_ASSERT_EQUAL_UINT32(2, sent.size());
    openWith(cl, sent[0], "SessionEstablished");
    const SecureMessage ended = openWith(cl, sent[1], "the notice");
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_session_ended_tag, ended.which_body);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SessionEndReason_SESSION_END_REASON_IDLE, ended.body.session_ended.reason);
    TEST_ASSERT_TRUE(rig.engine->linkPolicyForTest().windowOpen());
    TEST_ASSERT_NULL_MESSAGE(rig.engine->linkPolicyForTest().releasedKeyId(), "an idle-ended session releases no key");
}

// SPEC 3.4 (a) idle release "60 s after an Enhanced session on this link ended": the idle timeout handled 500 ms late
// still arms the release at its own deadline + 60 000, not at the handling instant. Kills an idle release anchored at
// the poll instant.
static void test_engine_idle_release_counts_from_the_idle_deadline(void)
{
    EngineRig rig({&v1Key("client_static")});
    SecureChannel cl;
    sessionOnLink(rig, 1000, PEER_A, cl);
    const uint32_t idleAt = 1500 + SESSION_TIMEOUT_MS;
    rig.engine->poll(idleAt + 500, false, 0);
    TEST_ASSERT_FALSE(rig.engine->sessionLive());
    TEST_ASSERT_TRUE(rig.engine->linkPolicyForTest().idleReleaseArmed());
    TEST_ASSERT_EQUAL_UINT32(idleAt + IDLE_RELEASE_MS, rig.engine->linkPolicyForTest().idleReleaseAtMs());
}

// poll()'s due time includes the admission and idle-release deadlines, so the device drops on time, not up to the
// 10 s idle poll late. Kills a due time that ignores LinkPolicy's deadlines.
static void test_engine_poll_due_time_includes_admission_and_idle_release(void)
{
    EngineRig rig({&v1Key("client_static")});
    releaseThroughEngine(rig, 10000);
    rig.connect(11000, PeerIdentity());
    TEST_ASSERT_EQUAL_UINT32(3000, rig.engine->poll(11000 + ADMISSION_MS - 3000, false, 0));

    EngineRig idle({&v1Key("client_static")});
    idle.connect(1000, PEER_A);
    const KpV1ReleaseSession &s1 = V1_RELEASE_SESSIONS[V1_RELEASE_TRACES[0].firstSession];
    SecureChannel cl;
    TEST_ASSERT_TRUE(cl.begin(s1.sessionId, s1.negotiatedVersion, s1.kC2d.data, s1.kD2c.data, SecureChannel::Role::CLIENT));
    uint8_t a[KEY_ID_BYTES];
    shortKeyId(v1Key("client_static").publicKey.data, a);
    TEST_ASSERT_TRUE(idle.engine->establishSessionForTest(s1.sessionId, s1.negotiatedVersion, s1.kC2d.data, s1.kD2c.data, a, 22,
                                                          idle.conn, 1500));
    idle.frame(sealed(cl, kynoplan_gnss_v1_SecureMessage_end_session_tag, 60), 2000); // idle release at 62 000
    TEST_ASSERT_TRUE(idle.engine->linkPolicyForTest().idleReleaseArmed());
    TEST_ASSERT_EQUAL_UINT32(2000, idle.engine->poll(60000, false, 0));
}

// Review IMP-404: poll()'s due time also includes the handover window's end, so the released peer identity (its IRK)
// leaves RAM and the window closes at hold + 120 000, not up to the 10 s idle poll later. Nothing else is due then (no
// link, no session, no admission or idle release), so the 1 000 ms can only come from the window. Kills a due time
// that ignores the window end.
static void test_engine_poll_due_time_includes_the_window_end(void)
{
    EngineRig rig({&v1Key("client_static")});
    releaseThroughEngine(rig, 10000);
    const LinkPolicy &p = rig.engine->linkPolicyForTest();
    TEST_ASSERT_TRUE(p.releasedPeer().resolved());
    TEST_ASSERT_FALSE_MESSAGE(p.admissionArmed() || p.idleReleaseArmed() || rig.engine->sessionLive(),
                              "test premise: only the window is due");
    TEST_ASSERT_EQUAL_UINT32(1000, rig.engine->poll(10000 + RELEASE_WINDOW_MS - 1000, false, 0));
    TEST_ASSERT_TRUE(p.windowOpen());
    rig.engine->poll(10000 + RELEASE_WINDOW_MS, false, 0);
    TEST_ASSERT_FALSE(p.windowOpen());
    TEST_ASSERT_FALSE_MESSAGE(p.releasedPeer().resolved(), "the released peer is wiped at the window's end");
}

// A's live session (s1 of trace 0) on a link with identity `p`, from t; the client side of the channel in cl.
static void sessionOnLink(EngineRig &rig, uint32_t t, const PeerIdentity &p, SecureChannel &cl)
{
    const KpV1ReleaseSession &s1 = V1_RELEASE_SESSIONS[V1_RELEASE_TRACES[0].firstSession];
    rig.connect(t, p);
    TEST_ASSERT_TRUE(cl.begin(s1.sessionId, s1.negotiatedVersion, s1.kC2d.data, s1.kD2c.data, SecureChannel::Role::CLIENT));
    uint8_t a[KEY_ID_BYTES];
    shortKeyId(v1Key("client_static").publicKey.data, a);
    TEST_ASSERT_TRUE(rig.engine->establishSessionForTest(s1.sessionId, s1.negotiatedVersion, s1.kC2d.data, s1.kD2c.data, a, 22,
                                                         rig.conn, t + 500));
}

// SPEC 3.4 (a), agreed with Android (contract issue #46): the idle release's trigger list (EndSession, the idle
// timeout, the counter limit, 3 envelope failures, own-key revoke) is exhaustive, so a factory reset that ends the live
// session does NOT arm it: the stock link stays past +60 000. The reset also ends the stream for rule 2 (a HOLD after a
// reset during a stream releases the link), and an idle release armed before the reset by an EndSession still fires
// (the reset neither arms nor cancels). Control: an EndSession on the same rig shape arms it. Kills an engine that lets
// syncSession() report the reset's teardown to LinkPolicy as a session end (S5b behaviour) and a reset that leaves
// LinkPolicy's stream flag set.
static void test_engine_factory_reset_does_not_arm_the_idle_release(void)
{
    {
        EngineRig rig({&v1Key("client_static")});
        SecureChannel cl;
        sessionOnLink(rig, 1000, PEER_A, cl);
        EnrollmentStore::latchFactoryResetForTest(); // NodeDB::factoryReset() from any task
        rig.engine->poll(2000, false, 0);
        TEST_ASSERT_FALSE_MESSAGE(rig.engine->sessionLive(), "the reset ends the session (6.5)");
        TEST_ASSERT_TRUE(rig.engine->linkPolicyForTest().linkUp());
        TEST_ASSERT_NULL_MESSAGE(rig.engine->linkPolicyForTest().sessionKeyId(), "LinkPolicy knows the session is over");
        TEST_ASSERT_FALSE_MESSAGE(rig.engine->linkPolicyForTest().idleReleaseArmed(), "a factory reset arms no idle release");
        EffectLog l;
        std::vector<Bytes> sent;
        rig.take(l, sent);
        rig.engine->poll(2000 + IDLE_RELEASE_MS, false, 0);
        rig.engine->poll(2000 + 2 * IDLE_RELEASE_MS, false, 0);
        rig.take(l, sent);
        TEST_ASSERT_TRUE_MESSAGE(l.empty(), "the link is never idle-released after a reset");
        TEST_ASSERT_TRUE(rig.engine->linkPolicyForTest().linkUp());
        EnrollmentStore::clearFactoryResetLatchForTest();
    }
    {
        EngineRig rig({&v1Key("client_static")});
        SecureChannel cl;
        sessionOnLink(rig, 1000, PEER_A, cl);
        rig.engine->setStreamForTest(true, 1600);
        EnrollmentStore::latchFactoryResetForTest();
        rig.engine->poll(2000, false, 0);
        EffectLog l;
        std::vector<Bytes> sent;
        rig.take(l, sent);
        holdActingAt(rig, 4000);
        rig.take(l, sent);
        const EffectLog want = {"drop"};
        TEST_ASSERT_TRUE_MESSAGE(l == want, "the reset ended the stream: a HOLD releases (rule 3, no session left)");
        EnrollmentStore::clearFactoryResetLatchForTest();
    }
    {
        EngineRig rig({&v1Key("client_static")});
        SecureChannel cl;
        sessionOnLink(rig, 1000, PEER_A, cl);
        rig.frame(sealed(cl, kynoplan_gnss_v1_SecureMessage_end_session_tag, 60), 2000);
        TEST_ASSERT_TRUE_MESSAGE(rig.engine->linkPolicyForTest().idleReleaseArmed(), "control: EndSession arms it");
        EnrollmentStore::latchFactoryResetForTest();
        rig.engine->poll(3000, false, 0);
        TEST_ASSERT_TRUE_MESSAGE(rig.engine->linkPolicyForTest().idleReleaseArmed(), "the reset does not cancel it");
        EffectLog l;
        std::vector<Bytes> sent;
        rig.take(l, sent);
        rig.engine->poll(2000 + IDLE_RELEASE_MS, false, 0);
        rig.take(l, sent);
        const EffectLog want = {"drop"};
        TEST_ASSERT_TRUE_MESSAGE(l == want, "the EndSession's idle release still fires at +60 000");
        EnrollmentStore::clearFactoryResetLatchForTest();
    }
}

// A bonded peer identity with a distinctive IRK (identity address, then 16 IRK bytes), as BondIdentity packs it.
static PeerIdentity peerWithIrk()
{
    uint8_t b[23] = {0x00, 0xa6, 0x15, 0x2c, 0x7e, 0x91, 0x3d};
    for (uint8_t i = 0; i < 16; i++)
        b[7 + i] = (uint8_t)(0x5a ^ (i * 37 + 11));
    PeerIdentity p;
    TEST_ASSERT_TRUE(p.set(b, sizeof(b)));
    return p;
}

// S6b open item (a), RAM-only rule for the IRK (BondIdentity.h): the engine's own copy of a peer identity - the one
// LinkControl fills at CONNECTED (with a resolved RPA that is the released identity, IRK included) and the one read from
// the bond at the HOLD - is wiped with crypto::secureWipe() before the actions run, so at the drop it is already zero;
// LinkPolicy keeps the one released copy for the window. The fake records the engine's object and inspects it inside
// requestDrop(), while the engine's frame is still live. Kills a missing wipe at either site (connectLink(),
// holdLetGo()); the released copy itself is checked so the wipe cannot be satisfied by never reading the bond.
static void test_engine_wipes_its_peer_identity_copies(void)
{
    EngineRig rig({&v1Key("client_static")});
    const PeerIdentity a = peerWithIrk();
    SecureChannel cl;
    sessionOnLink(rig, 1000, a, cl);
    rig.link.checkWipe = true;
    holdActingAt(rig, 5000); // let go: the bond read, then the release
    rig.link.checkWipe = false;
    TEST_ASSERT_TRUE(rig.engine->linkPolicyForTest().releasedPeer().sameAs(a));
    TEST_ASSERT_EQUAL_MESSAGE(1, rig.link.wipedAtDrop.size(), "the HOLD released the link");
    TEST_ASSERT_TRUE_MESSAGE(rig.link.wipedAtDrop[0], "the HOLD path's identity copy is wiped before the drop");

    rig.link.checkWipe = true;
    rig.connect(6000, a); // A again: refused at CONNECTED
    rig.link.checkWipe = false;
    TEST_ASSERT_TRUE(rig.engine->linkDroppedForTest());
    TEST_ASSERT_EQUAL_MESSAGE(2, rig.link.wipedAtDrop.size(), "the released peer was refused at CONNECTED");
    TEST_ASSERT_TRUE_MESSAGE(rig.link.wipedAtDrop[1], "connectLink()'s identity copy is wiped before the drop");
}

// ---- edges and orderings the traces do not discriminate

// A releasing HOLD from a live session at t (A's link, A's key).
static void releaseA(LinkPolicy &p, uint32_t t)
{
    p.connected(t - 1000, PEER_A);
    p.sessionEstablished(t - 500, KEY_A);
    assertActions(p.hold(t, PEER_A), {{Kind::SESSION_ENDED, Why::RELEASED_BY_BUTTON}, {Kind::DROP_LINK, Why::RELEASED_BY_BUTTON}},
                  "release");
}

// SPEC 3.4 released key ("that session's key") with 6.5 rotation (the client keeps the old key until a handshake with
// the new one succeeds): a HOLD after RotateClientKey releases the session's current key and the one it was
// established with, so a ClientHello naming either is refused inside the window; any other key is not. Kills a policy
// that never hears of the rotation (only the old key refused) and one that forgets the old key (only the new one).
static void test_rotated_session_releases_both_keys(void)
{
    LinkPolicy p;
    p.connected(0, PEER_A);
    p.sessionEstablished(500, KEY_A);
    p.sessionKeyRotated(KEY_B);
    TEST_ASSERT_EQUAL_MEMORY(KEY_B, p.sessionKeyId(), KEY_ID_BYTES);
    assertActions(p.hold(2000, PEER_A),
                  {{Kind::SESSION_ENDED, Why::RELEASED_BY_BUTTON}, {Kind::DROP_LINK, Why::RELEASED_BY_BUTTON}}, "release");
    TEST_ASSERT_EQUAL_MEMORY(KEY_B, p.releasedKeyId(), KEY_ID_BYTES);
    p.connected(3000, PEER_B);
    assertActions(p.clientHello(3100, KEY_B), {{Kind::DROP_LINK, Why::RELEASED_KEY_ID}}, "the rotated-to key");
    p.connected(3200, PEER_B);
    assertActions(p.clientHello(3300, KEY_A), {{Kind::DROP_LINK, Why::RELEASED_KEY_ID}}, "the key the session began with");
    p.connected(3400, PEER_B);
    assertActions(p.clientHello(3500, KEY_C), {}, "another key");
    p.sessionEstablished(3600, KEY_C);
    assertActions(p.hold(4000, PEER_B),
                  {{Kind::SESSION_ENDED, Why::RELEASED_BY_BUTTON}, {Kind::DROP_LINK, Why::RELEASED_BY_BUTTON}},
                  "an unrotated session's release");
    p.connected(4100, PEER_A);
    assertActions(p.clientHello(4200, KEY_A), {}, "the new window releases only C");
}

static void test_window_ends_at_exactly_120000_after_the_hold(void)
{
    LinkPolicy p;
    releaseA(p, 10000);
    TEST_ASSERT_EQUAL_UINT32(130000, p.windowUntilMs());
    assertActions(p.connected(129999, PEER_A), {{Kind::DROP_LINK, Why::RELEASED_PEER}}, "peer at +119 999");
    assertActions(p.connected(129999, UNRESOLVED), {}, "unresolved at +119 999");
    assertActions(p.clientHello(129999, KEY_A), {{Kind::DROP_LINK, Why::RELEASED_KEY_ID}}, "key at +119 999");
    assertActions(p.connected(130000, PEER_A), {}, "peer at +120 000");
    TEST_ASSERT_FALSE(p.windowOpen());
    TEST_ASSERT_FALSE(p.admissionArmed());
    assertActions(p.clientHello(130001, KEY_A), {}, "key after the window");
}

static void test_hold_with_no_link_opens_no_window(void)
{
    LinkPolicy p;
    assertActions(p.hold(5000, PEER_A), {{Kind::HOLD_IGNORED, Why::NO_LINK}}, "no link");
    TEST_ASSERT_FALSE(p.windowOpen());
    assertActions(p.connected(5100, PEER_A), {}, "A reconnects");
    TEST_ASSERT_FALSE(p.admissionArmed());
    assertActions(p.advance(5100 + 3600000), {}, "no deadline");
}

static void test_session_ended_before_hold_releases_no_key(void)
{
    LinkPolicy p;
    p.connected(0, PEER_A);
    p.sessionEstablished(500, KEY_A);
    p.stream(600, true);
    p.sessionEnded(1000, false); // also ends the stream
    assertActions(p.hold(2000, PEER_A), {{Kind::DROP_LINK, Why::RELEASED_BY_BUTTON}}, "release, no SessionEnded");
    TEST_ASSERT_NULL(p.releasedKeyId());
    TEST_ASSERT_TRUE(p.releasedPeer().sameAs(PEER_A));
    p.connected(2500, UNRESOLVED);
    assertActions(p.clientHello(3000, KEY_A), {}, "A's key proceeds");
}

// Rule 1 before rule 2: the press belongs to an established transaction even while the session streams.
static void test_rule1_established_transaction_wins_over_running_stream(void)
{
    LinkPolicy p;
    p.connected(0, PEER_B);
    p.sessionEstablished(100, KEY_A);
    p.stream(200, true);
    p.transaction(300, TxnState::WAITING_FOR_HOLD, KEY_B, 1);
    p.press(1000);
    assertActions(p.hold(2000, PEER_B), {{Kind::HOLD_COMMITS, Why::ENROLLMENT_TRANSACTION}}, "rule 1");
    TEST_ASSERT_TRUE(p.linkUp());
}

// holdRule() is what the tick decides by: each rule in precedence order, and it changes nothing, so hold() at the release
// still finds the press edge and decides by the state then. Kills a tick decision that consumes the edge (the
// transaction established during the press would then commit) or that differs from hold()'s.
static void test_hold_rule_decides_nothing_and_matches_hold(void)
{
    using Rule = LinkPolicy::HoldRule;
    LinkPolicy p;
    TEST_ASSERT_TRUE(p.holdRule() == Rule::NO_LINK);
    p.connected(0, PEER_B);
    p.sessionEstablished(100, KEY_A);
    TEST_ASSERT_TRUE(p.holdRule() == Rule::RELEASES);
    p.stream(200, true);
    TEST_ASSERT_TRUE(p.holdRule() == Rule::STREAM_RUNNING);
    p.transaction(300, TxnState::CHALLENGED, KEY_B, 1);
    p.press(1000);
    p.transaction(1500, TxnState::WAITING_FOR_HOLD, KEY_B, 1);
    TEST_ASSERT_TRUE_MESSAGE(p.holdRule() == Rule::STREAM_RUNNING, "the press edge came before WAITING_FOR_HOLD");
    p.stream(2100, false);
    TEST_ASSERT_TRUE(p.holdRule() == Rule::RELEASES);
    TEST_ASSERT_TRUE(p.linkUp());
    assertActions(p.hold(2500, PEER_B),
                  {{Kind::CANCEL_TRANSACTION, Why::HOLD_BEFORE_WAITING_FOR_HOLD},
                   {Kind::SESSION_ENDED, Why::RELEASED_BY_BUTTON},
                   {Kind::DROP_LINK, Why::RELEASED_BY_BUTTON}},
                  "the edge survives holdRule()");
    p.disconnected(200000); // past the window
    p.connected(200100, PEER_B);
    p.transaction(200200, TxnState::WAITING_FOR_HOLD, KEY_B, 2);
    p.press(201000);
    TEST_ASSERT_TRUE(p.holdRule() == Rule::COMMITS);
}

// Rule 1 binds the transaction itself: a replacement during the press is not the transaction the press began on.
static void test_rule1_needs_the_same_transaction_at_edge_and_tick(void)
{
    LinkPolicy p;
    p.connected(0, PEER_B);
    p.transaction(100, TxnState::WAITING_FOR_HOLD, KEY_B, 1);
    p.press(1000);
    p.transaction(1200, TxnState::CHALLENGED, KEY_C, 2);
    p.transaction(1500, TxnState::WAITING_FOR_HOLD, KEY_C, 2);
    assertActions(p.hold(2000, PEER_B),
                  {{Kind::CANCEL_TRANSACTION, Why::HOLD_BEFORE_WAITING_FOR_HOLD}, {Kind::DROP_LINK, Why::RELEASED_BY_BUTTON}},
                  "a replaced transaction releases");
    TEST_ASSERT_EQUAL_MEMORY(KEY_C, p.releasedKeyId(), KEY_ID_BYTES);
}

// A live session and a CHALLENGED transaction: CANCELLED, then SessionEnded, then the drop; the session's key is
// the released one.
static void test_release_order_and_session_key_over_candidate(void)
{
    LinkPolicy p;
    p.connected(0, PEER_A);
    p.sessionEstablished(100, KEY_A);
    p.transaction(200, TxnState::CHALLENGED, KEY_C, 1);
    assertActions(p.hold(3000, PEER_A),
                  {{Kind::CANCEL_TRANSACTION, Why::HOLD_BEFORE_WAITING_FOR_HOLD},
                   {Kind::SESSION_ENDED, Why::RELEASED_BY_BUTTON},
                   {Kind::DROP_LINK, Why::RELEASED_BY_BUTTON}},
                  "rule 3 order");
    TEST_ASSERT_EQUAL_MEMORY(KEY_A, p.releasedKeyId(), KEY_ID_BYTES);
}

static void test_admission_deadline_outlives_the_window(void)
{
    LinkPolicy p;
    releaseA(p, 10000); // window until 130 000
    assertActions(p.connected(129999, PEER_B), {}, "B at the window's last instant");
    TEST_ASSERT_EQUAL_UINT32(159999, p.admissionDeadlineMs());
    assertActions(p.advance(130000), {}, "window over, deadline kept");
    TEST_ASSERT_FALSE(p.windowOpen());
    assertActions(p.advance(159998), {}, "+29 999");
    assertActions(p.advance(159999), {{Kind::DROP_LINK, Why::ADMISSION_TIMEOUT}}, "+30 000");
}

// The link is logically gone at the HOLD: the physical disconnect later (drain-then-drop) moves nothing, and a HOLD
// or ClientHello during the drain does nothing.
static void test_window_starts_at_the_hold_not_the_drop(void)
{
    LinkPolicy p;
    releaseA(p, 10000);
    assertActions(p.hold(10500, PEER_A), {{Kind::HOLD_IGNORED, Why::NO_LINK}}, "HOLD during the drain");
    assertActions(p.clientHello(10600, KEY_B), {}, "frame during the drain");
    assertActions(p.disconnected(10900), {}, "the physical drop");
    TEST_ASSERT_TRUE(p.windowOpen());
    TEST_ASSERT_EQUAL_UINT32(130000, p.windowUntilMs());
    TEST_ASSERT_EQUAL_MEMORY(KEY_A, p.releasedKeyId(), KEY_ID_BYTES);
}

// Admission needs a key other than the released one (the released key cannot normally get here: its Hello drops).
static void test_released_key_session_does_not_admit(void)
{
    LinkPolicy p;
    releaseA(p, 10000);
    p.connected(11000, UNRESOLVED);
    p.sessionEstablished(12000, KEY_A);
    TEST_ASSERT_FALSE(p.admitted());
    assertActions(p.advance(41000), {{Kind::DROP_LINK, Why::ADMISSION_TIMEOUT}}, "not admitted");
}

static void test_idle_release_not_armed_by_config_restart_or_stock_link(void)
{
    LinkPolicy p;
    p.connected(0, PEER_A);
    TEST_ASSERT_FALSE(p.idleReleaseArmed());
    p.sessionEstablished(500, KEY_A);
    p.configRestart(1000);
    TEST_ASSERT_FALSE(p.idleReleaseArmed());
    TEST_ASSERT_NULL(p.sessionKeyId());
    p.sessionEstablished(2000, KEY_A);
    p.sessionEnded(3000, false);
    TEST_ASSERT_TRUE(p.idleReleaseArmed());
    TEST_ASSERT_EQUAL_UINT32(63000, p.idleReleaseAtMs());
    p.sessionEstablished(62999, KEY_A);
    TEST_ASSERT_FALSE(p.idleReleaseArmed());
    assertActions(p.advance(63000), {}, "cancelled by ClientAuth");
}

// Deadlines across the 32-bit millisecond wrap.
static void test_deadlines_across_the_millis_wrap(void)
{
    LinkPolicy p;
    const uint32_t hold = 0xFFFFFFFFu - 1000;
    releaseA(p, hold);
    const uint32_t end = hold + RELEASE_WINDOW_MS; // wrapped
    // Before the wrap: a plain now >= deadline compare would already see the window and the admission as over.
    assertActions(p.connected(hold + 500, PEER_A), {{Kind::DROP_LINK, Why::RELEASED_PEER}}, "peer before the wrap");
    assertActions(p.connected(hold + 600, PEER_B), {}, "B before the wrap");
    assertActions(p.advance(hold + 900), {}, "B's wrapped admission deadline not yet due");
    TEST_ASSERT_TRUE(p.windowOpen());
    assertActions(p.advance(hold + 600 + ADMISSION_MS - 1), {}, "B at +29 999 after the wrap");
    assertActions(p.advance(hold + 600 + ADMISSION_MS), {{Kind::DROP_LINK, Why::ADMISSION_TIMEOUT}}, "B at +30 000");
    assertActions(p.connected(end - 1, PEER_A), {{Kind::DROP_LINK, Why::RELEASED_PEER}}, "peer just before the end");
    assertActions(p.connected(end - 1, PEER_B), {}, "B");
    assertActions(p.advance(end - 1 + ADMISSION_MS - 1), {}, "+29 999");
    assertActions(p.advance(end - 1 + ADMISSION_MS), {{Kind::DROP_LINK, Why::ADMISSION_TIMEOUT}}, "+30 000");
    TEST_ASSERT_FALSE(p.windowOpen());
}

// LinkActions holds at most CAPACITY actions (hold() adds three at most today). A fifth action is not silently lost:
// `overflowed` is set, and ProtocolEngine::applyLink() then drops the link (fails closed). Kills an add() that drops
// the action without a trace.
static void test_link_actions_overflow_is_flagged(void)
{
    LinkActions a;
    for (uint8_t i = 0; i < LinkActions::CAPACITY; i++)
        a.add(Kind::DROP_LINK, Why::IDLE_RELEASE);
    TEST_ASSERT_FALSE_MESSAGE(a.overflowed, "CAPACITY actions fit");
    a.add(Kind::CANCEL_TRANSACTION, Why::HOLD_BEFORE_WAITING_FOR_HOLD);
    TEST_ASSERT_TRUE_MESSAGE(a.overflowed, "the fifth is flagged");
    TEST_ASSERT_EQUAL_UINT8(LinkActions::CAPACITY, a.count);
}

// BondIdentity's RAM-only rule for KynoPlan's IRK copy: a factory reset inside a handover window ends the window at
// once and wipes the released identity (IRK included), instead of keeping it until the next expire(). Kills a
// factoryReset() that leaves the window or the released peer in RAM.
static void test_factory_reset_closes_the_window_and_wipes_the_released_peer(void)
{
    LinkPolicy p;
    releaseA(p, 10000);
    TEST_ASSERT_TRUE(p.windowOpen());
    TEST_ASSERT_TRUE(p.releasedPeer().resolved());
    p.factoryReset();
    TEST_ASSERT_FALSE(p.windowOpen());
    TEST_ASSERT_NULL(p.releasedKeyId());
    const PeerIdentity &rp = p.releasedPeer();
    const uint8_t *b = reinterpret_cast<const uint8_t *>(&rp);
    for (size_t i = 0; i < sizeof(PeerIdentity); i++)
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(0, b[i], "the released identity is wiped");
    assertActions(p.connected(11000, PEER_A), {}, "A is no longer refused");
}

static void test_peer_identity_equality(void)
{
    TEST_ASSERT_TRUE(PEER_A.sameAs(PEER_A));
    TEST_ASSERT_FALSE(PEER_A.sameAs(PEER_B));
    TEST_ASSERT_FALSE(UNRESOLVED.sameAs(UNRESOLVED));
    TEST_ASSERT_FALSE(UNRESOLVED.sameAs(PEER_A));
    PeerIdentity shortA;
    shortA.set(PEER_A.bytes, 5);
    TEST_ASSERT_FALSE(shortA.sameAs(PEER_A));
    uint8_t big[PEER_IDENTITY_MAX_BYTES + 1] = {};
    PeerIdentity tooBig;
    TEST_ASSERT_FALSE(tooBig.set(big, sizeof(big)));
    TEST_ASSERT_FALSE(tooBig.resolved());
}

// The flagged half of the unflagged probe: the mangled name it checks is the real symbol.
static void test_unflagged_probe_symbol_resolves_here(void)
{
    TEST_ASSERT_TRUE(&kpProbeLinkPolicyAdvance != nullptr);
}

void setup()
{
    initializeTestEnvironment();
    UNITY_BEGIN();
    RUN_TEST(test_release_tables_complete);
    RUN_TEST(test_trace_hold_release_admission_edges);
    RUN_TEST(test_trace_released_key_id_hello_dropped);
    RUN_TEST(test_trace_idle_release_edges);
    RUN_TEST(test_trace_stock_link_never_released);
    RUN_TEST(test_trace_hold_ignored_during_stream);
    RUN_TEST(test_trace_hold_during_enrollment_transaction);
    RUN_TEST(test_trace_squatter_begin_then_hold_releases);
    RUN_TEST(test_trace_press_edge_before_waiting_for_hold_releases);
    RUN_TEST(test_trace_ended_session_link_released_peer_only);
    RUN_TEST(test_trace_ended_session_and_left_nothing_refused);
    RUN_TEST(test_trace_stream_started_during_press_hold_ignored);
    RUN_TEST(test_trace_stream_stopped_during_press_hold_releases);
    RUN_TEST(test_trace_config_restart_does_not_arm_idle_release);
    RUN_TEST(test_trace_session_ended_idle);
    RUN_TEST(test_engine_trace_hold_release_admission_edges);
    RUN_TEST(test_engine_trace_released_key_id_hello_dropped);
    RUN_TEST(test_engine_trace_idle_release_edges);
    RUN_TEST(test_engine_trace_stock_link_never_released);
    RUN_TEST(test_engine_trace_hold_ignored_during_stream);
    RUN_TEST(test_engine_trace_hold_during_enrollment_transaction);
    RUN_TEST(test_engine_trace_squatter_begin_then_hold_releases);
    RUN_TEST(test_engine_trace_press_edge_before_waiting_for_hold_releases);
    RUN_TEST(test_engine_trace_ended_session_link_released_peer_only);
    RUN_TEST(test_engine_trace_ended_session_and_left_nothing_refused);
    RUN_TEST(test_engine_trace_stream_started_during_press_hold_ignored);
    RUN_TEST(test_engine_trace_stream_stopped_during_press_hold_releases);
    RUN_TEST(test_engine_trace_config_restart_does_not_arm_idle_release);
    RUN_TEST(test_engine_trace_session_ended_idle);
    RUN_TEST(test_engine_released_peer_dropped_before_its_queued_frame);
    RUN_TEST(test_engine_malformed_hello_naming_the_released_key_is_malformed_not_dropped);
    RUN_TEST(test_engine_real_client_auth_admits_inside_the_window);
    RUN_TEST(test_engine_toradio_disconnect_keeps_the_link_for_the_hold);
    RUN_TEST(test_engine_toradio_disconnect_keeps_the_admission_deadline);
    RUN_TEST(test_engine_toradio_disconnect_keeps_the_idle_release);
    RUN_TEST(test_engine_config_restart_after_toradio_disconnect_keeps_the_admission);
    RUN_TEST(test_engine_hold_at_the_idle_deadline_fires_it_first);
    RUN_TEST(test_engine_idle_release_counts_from_the_idle_deadline);
    RUN_TEST(test_rotated_session_releases_both_keys);
    RUN_TEST(test_engine_poll_due_time_includes_admission_and_idle_release);
    RUN_TEST(test_engine_poll_due_time_includes_the_window_end);
    RUN_TEST(test_engine_factory_reset_does_not_arm_the_idle_release);
    RUN_TEST(test_engine_wipes_its_peer_identity_copies);
    RUN_TEST(test_window_ends_at_exactly_120000_after_the_hold);
    RUN_TEST(test_hold_with_no_link_opens_no_window);
    RUN_TEST(test_session_ended_before_hold_releases_no_key);
    RUN_TEST(test_rule1_established_transaction_wins_over_running_stream);
    RUN_TEST(test_hold_rule_decides_nothing_and_matches_hold);
    RUN_TEST(test_rule1_needs_the_same_transaction_at_edge_and_tick);
    RUN_TEST(test_release_order_and_session_key_over_candidate);
    RUN_TEST(test_admission_deadline_outlives_the_window);
    RUN_TEST(test_window_starts_at_the_hold_not_the_drop);
    RUN_TEST(test_released_key_session_does_not_admit);
    RUN_TEST(test_idle_release_not_armed_by_config_restart_or_stock_link);
    RUN_TEST(test_deadlines_across_the_millis_wrap);
    RUN_TEST(test_link_actions_overflow_is_flagged);
    RUN_TEST(test_factory_reset_closes_the_window_and_wipes_the_released_peer);
    RUN_TEST(test_peer_identity_equality);
    RUN_TEST(test_unflagged_probe_symbol_resolves_here);
    exit(UNITY_END());
}

void loop() {}

#else // !KYNOPLAN_GNSS_STREAM

#include <unity.h>

void setUp(void) {}
void tearDown(void) {}

// LinkPolicy::advance() lives in LinkPolicy.cpp.
static void test_link_policy_not_linked_without_flag(void)
{
    TEST_ASSERT_TRUE_MESSAGE(&kpProbeLinkPolicyAdvance == nullptr, "LinkPolicy linked into an unflagged build");
}

void setup()
{
    initializeTestEnvironment();
    UNITY_BEGIN();
    RUN_TEST(test_link_policy_not_linked_without_flag);
    exit(UNITY_END());
}

void loop() {}

#endif // KYNOPLAN_GNSS_STREAM
