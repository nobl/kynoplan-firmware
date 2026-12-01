// Conformance of the KynoPlan GNSS v1 single-link release and handover rules at the decision level: every
// release_traces entry of fixtures/v1/device_timing_traces.json (kynoplan-protocol tag contract-v1.0.2, release_traces
// unchanged since contract-v1.0, exported as
// test/support/KpProtocolVectorsV1.h: V1_RELEASE_TRACES / _STEPS / _OUTPUTS) replayed through LinkPolicy, plus the
// orderings and edges no trace discriminates.
//
// Under test: kynoplan::LinkPolicy (src/modules/optional/KynoPlanGnss/LinkPolicy.cpp) and PeerIdentity
// (LinkControl.h). LinkPolicy is pure: each trace event becomes one call at the step's instant, and each step's
// device_events must equal the returned actions, kind and reason, in order; every `after` field (link up, session
// key_id, admitted, release window end, released key_id, released peer) must equal the policy's state after the step.
// The suite keeps the enrollment transaction's generation itself (a Begin starts a new one, the Proof keeps it), as
// the transaction owner will.
//
// Contract pinned here (SPEC 3.4 Release, HOLD precedence, handover window; 7.1 exception; 8.8; 10.4):
//  - (a) idle release 60 000 ms after a session on this link ended, [s, s+T): kept at +59 999, dropped at +60 000; a
//    ClientAuth before then cancels it; armed only after a SessionEstablished on the link, never on a stock-only link
//    and not by a BLE config restart;
//  - HOLD precedence: rule 1 (the same transaction at WAITING_FOR_HOLD at the press edge and still at the tick) before
//    rule 2 (a stream running at the tick, not at the edge) before rule 3 (release: CANCELLED, then
//    SessionEnded{RELEASED_BY_BUTTON} if a session is live, then the drop) before rule 4 (no link: nothing, no window);
//  - the window is 120 000 ms from the HOLD tick, not from the physical drop; the released peer is refused at
//    CONNECTED; the released key is the live session's, else the cancelled transaction's candidate, else none (an
//    ended session releases no key); a ClientHello naming it drops the link with no answer; admission is a ClientAuth
//    with an enrolled key other than the released one within 30 000 ms of CONNECTED, an enrollment transaction does
//    not admit, and a link that connected inside the window keeps its deadline after the window ends.
//
// Decision level only. The byte-level halves of these steps need the engine and are S5b's (wiring):
//  - the sealed SessionEnded pushes of V1_RELEASE_OUTPUTS (steps 2, 13, 45, 94: RELEASED_BY_BUTTON; 101: IDLE),
//    byte-exact (counter 2, the synthetic session keys), and sent before the drop; here only that each output belongs
//    to exactly the step that decides SESSION_ENDED, with the same reason;
//  - the plaintext EnrollStatus{CANCELLED, RELEASED_BY_BUTTON} push (request_id 0) before the drop at steps 57, 67;
//  - steps 16, 60: no DeviceChallenge and no Error frame leaves the device for the dropped ClientHello;
//  - step 48: the HOLD commits the transaction (S4, v1/ble_enrollment.json);
//  - CONNECTED of the released peer with its first frame already queued: the drop happens before the frame;
//  - events fed at their ingress stamps before advance(now), so a ClientAuth at +29 999 popped late still admits;
//  - SessionEnded{IDLE} sent once (S3's idle teardown and LinkPolicy::sessionEnded(idle) must not both send it).
//
// Regressions guarded: rule order swapped, the stream checked at the press edge, the transaction checked at the tick,
// a released key from an ended session, a candidate key winning over a live session's, admission counted from the
// HOLD, an enrollment admitting, the idle release armed on a stock link or by a config restart or not cancelled by a
// ClientAuth, the window started at the physical drop, a window opened by a no-link HOLD, and an off-by-one at any of
// the 30 000 / 60 000 / 120 000 edges.
//
// Without KYNOPLAN_GNSS_STREAM (the default coverage env) the module is not compiled, so this suite runs one case:
// LinkPolicy must not be linked into an unflagged build (probed through its mangled symbol).
#include "Arduino.h" // declares setup()/loop() with the linkage the framework's main() calls
#include "TestUtil.h"

// Mangled name of kynoplan::LinkPolicy::advance(uint32_t).
extern "C" void kpProbeLinkPolicyAdvance() __asm__("_ZN8kynoplan10LinkPolicy7advanceEj") __attribute__((weak));

#if defined(KYNOPLAN_GNSS_STREAM)
#include "modules/optional/KynoPlanGnss/LinkPolicy.h"
#include "modules/optional/KynoPlanGnss/generated/kynoplan_gnss.pb.h" // the vector header's message types
#include "support/KpProtocolVectorsV1.h"
#include <cstdio>
#include <cstring>
#include <initializer_list>

using namespace kynoplan;
using Kind = LinkAction::Kind;
using Why = LinkAction::Why;

void setUp(void) {}
void tearDown(void) {}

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

// ---- edges and orderings the traces do not discriminate

// A releasing HOLD from a live session at t (A's link, A's key).
static void releaseA(LinkPolicy &p, uint32_t t)
{
    p.connected(t - 1000, PEER_A);
    p.sessionEstablished(t - 500, KEY_A);
    assertActions(p.hold(t, PEER_A), {{Kind::SESSION_ENDED, Why::RELEASED_BY_BUTTON}, {Kind::DROP_LINK, Why::RELEASED_BY_BUTTON}},
                  "release");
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
    assertActions(p.hold(2000, PEER_B), {{Kind::HOLD_IGNORED, Why::ENROLLMENT_TRANSACTION}}, "rule 1");
    TEST_ASSERT_TRUE(p.linkUp());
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
    RUN_TEST(test_window_ends_at_exactly_120000_after_the_hold);
    RUN_TEST(test_hold_with_no_link_opens_no_window);
    RUN_TEST(test_session_ended_before_hold_releases_no_key);
    RUN_TEST(test_rule1_established_transaction_wins_over_running_stream);
    RUN_TEST(test_rule1_needs_the_same_transaction_at_edge_and_tick);
    RUN_TEST(test_release_order_and_session_key_over_candidate);
    RUN_TEST(test_admission_deadline_outlives_the_window);
    RUN_TEST(test_window_starts_at_the_hold_not_the_drop);
    RUN_TEST(test_released_key_session_does_not_admit);
    RUN_TEST(test_idle_release_not_armed_by_config_restart_or_stock_link);
    RUN_TEST(test_deadlines_across_the_millis_wrap);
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
