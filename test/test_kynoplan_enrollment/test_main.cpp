// Unit tests for KynoPlan GNSS enrollment: the state machine Enrollment (src/modules/optional/KynoPlanGnss/Enrollment.cpp),
// the button recogniser Gesture (Gesture.cpp), the owner-signal sequencer SignalPlayer (Signals.cpp) and their wiring
// into ProtocolEngine::onButton(), onFrame(), onLinkEvent(), poll() and fillAuthorizationStatus() (ProtocolEngine.cpp),
// against SPEC 5, 6.2-6.4, 7.4 and 13 of kynoplan-protocol tag contract-v0.1 (v0.1.2 editorial wording) and the
// firmware design defaults Q3-Q7 and Q11. The engine runs against fakes of its platform interfaces and a real
// EnrollmentStore on in-memory storage; the client side (commitment, Reveal, client signature, checking the device
// signature) is built here with the real crypto, and every LED edge and haptic cue is recorded with its time. The
// byte-exact replay of the enrollment.json flows lives in test_kynoplan_conformance.
//
// Contract pinned here:
//  - SPEC 6.2 HOLD: released after at least 1000 ms and before 2000 ms of holding (990 and 999 are too short, 2000 too
//    long; 1000 and 1999 arm), with one haptic TICK at exactly 1000 ms of holding; HOLD_TWICE: a second HOLD released
//    less than 5000 ms after the first one's release (4999 switches the arming to replace_all with a LONG pulse, 5000
//    does not); the switch does not restart the 60 s arming window. Nothing at all (no tick, no arming, no
//    ownership) happens while the device does not accept enrollment;
//  - SPEC 6.2 exclusive ownership: onButton() is false while idle (also for the press that arms, until its HOLD
//    completes on release), true from the arming release until the attempt ends, and a press that began while owned
//    stays owned until its release even if the attempt ends during it (design Q3: a hold of 3900 ms aborts, 3899
//    does not, and the shutdown hold is never handed back mid-press);
//  - SPEC 6.2 "aborts are visible and consume the arming", 7.4: every end without success - arming timeout
//    (59 999 ms still armed, 60 000 ends it), no Reveal before the arming deadline, a second Begin (BUSY), a Reveal
//    with another id, absent or wrong-length fields, a commitment mismatch, an invalid point or an enrolled key_id,
//    the 45 s confirmation timeout, a Complete that is premature, for another id, unsigned, badly signed or not
//    stored, the 15 s Complete window after CONFIRMED, a config restart, a disconnect, another connection and the
//    3.9 s escape hold - adds exactly one to the persistent failure counter, plays the failure signal (10 x 100 ms
//    blinks and two LONG pulses 1000 ms apart), disarms, releases the button and reports EXPIRED (timeouts) or ABORTED
//    for 60 s or until the next arming;
//  - SPEC 6.2 windows are hard limits: a frame or a button sample at a deadline finds the window over even when
//    nothing polled since (a Begin at exactly 60 000 ms gets NOT_ARMED, a HOLD released at exactly 45 000 ms after the
//    Reveal confirms nothing; 59 999 and 44 999 still succeed);
//  - and the paths that must not count: Begin while not armed, armed in the other replace_all mode (both
//    directions), with all 4 slots used (arming kept), or without its commitment; a link event while only armed
//    (Q11: arming is not bound to a connection); Reveal or Complete without an attempt. No unauthenticated frame
//    can move the counter without a physical arming;
//  - SPEC 7.4 / 13 lockout: after 3 failures a HOLD does not arm, the button is not taken, and the refusal (the
//    failure signal) is shown at most once per 10 s (9 999 ms later nothing, 10 000 ms later again, and again
//    2^31 + 10 001 ms later: elapsed time, not a stored deadline, review DEF-005); once the lockout has run out a HOLD
//    arms;
//  - SPEC 6.3 display: the code cycle is marker 1500 on, gap 1000, `first` x (300 on, 300 off), pause 1000,
//    `second` x (300 on, 300 off), pause 2500 - 6000 + 600 * (first + second) ms, 7200 for "1 then 1" and 10 800 for
//    "4 then 4" - repeated; the code the engine shows after Reveal is the one the client computes from its own nonce
//    and the device nonce of EnrollmentPending; armed = 1 s on / 1 s off with a SHORT (normal) or LONG (replace_all)
//    pulse; success = 3 s on with a SHORT pulse;
//  - SPEC 6.2-6.4 the protocol: EnrollmentPending carries a non-zero random enrollment_id (a 0 draw is redrawn), the
//    identity key, the device nonce, 45000 and HOLD in both modes; the confirming HOLD pushes AuthorizationStatus
//    {CONFIRMED} with request_id 0 (the only frame ever sent unprompted); EnrollmentResult carries key_id, device_id
//    and a device signature that verifies over "enroll-device" || E || client_signature, the slot holds key, label
//    and time, and success resets the failure counter; replace_all with all slots used leaves only the new key;
//    AuthorizationStatus reports ARMED (armed_for_replace_all only then), WAITING_FOR_REVEAL, WAITING_FOR_CONFIRMATION
//    and CONFIRMED with the pending enrollment_id;
//  - SPEC 6.2 step 4 / 13, review DEF-001 (contract issue #27): the second HOLD of a HOLD_TWICE can never confirm a
//    code. A normal arming answers BeginEnrollment(replace_all=false) with NOT_ARMED (arming kept, not counted) until
//    5000 ms after its HOLD release (4999 refused, 5000 accepted); a HOLD_TWICE upgrade ends that wait, so a replace_all
//    Begin is accepted at once (a supplementary control). The primary rule: a confirming hold counts only if its press
//    edge comes at or after the moment the player reports the code shown in full once (marker and both groups, one
//    pass, no stall: Reveal + codeCycleMs - 2500; 1 ms earlier ignored, exactly then confirms), and only within the
//    attempt whose code that was. Earlier presses - before the Reveal, in the marker, in the first group, held across
//    the moment, or the owner's late hold an attacker waited 5 s for - are ignored silently (no push, no failure, no
//    signal) and the attempt goes on; a HOLD_TWICE counts as a HOLD. A main-loop stall that would skip a whole segment
//    restarts the code from its marker and that cycle does not count (RISK-002), and so does an update that enters a
//    blink (its on, or the off between two blinks) more than 50 ms late, which would leave it under 250 ms (review
//    RISK-NEW-1); a poll at most 50 ms late only shortens that segment and costs nothing. A press of an attempt a
//    second Begin ended confirms nothing in it or the next attempt;
//  - review DEF-002: a factory reset latched from any task ends an arming or a pending attempt at the next main-loop
//    entry, and a HOLD after it confirms nothing;
//  - review IMP-004 / SPEC 6.5: a replace_all enrollment that revokes the live session's own key ends that session
//    right after the EnrollmentResult, as a self-revoke does; a normal enrollment leaves it live.
//
// Regressions guarded: an attacker's Begin(false) and Reveal slipped into the HOLD_TWICE gap so the owner's upgrade
// hold confirms an unseen code (DEF-001), the Begin wait off by one at 5000 ms or kept after the upgrade, a hold pressed
// before the code was shown in full confirming (also when released after it, or when the eligibility moment is off by
// one, taken at the release, computed from the clock, or reached across a stall that skipped a blink or cut one to a
// flash), an early press
// aborting and counting a failure instead of being ignored, a HOLD_TWICE ignored while a code is shown; a confirmation
// still possible after a factory reset; a HOLD window off by one at either end, or ticking late;
// HOLD_TWICE measured inclusively or from the press, or restarting the arming window; the button left to other actions while
// armed (a position ping or GPS toggle during enrollment), or taken while idle, or handed back mid-press (shutdown or a click
// from the rest of the press); an abort path that forgets the failure counter (the 7.4 lockout becomes bypassable by aborting in
// that way), the failure signal (aborts invisible to the owner) or the disarm; frames without an arming that count failures
// (remote lockout); a window enforced only from poll(), so a late Begin or HOLD slips in; a mismatching mode, a full store or a
// malformed Begin consuming the arming; a link event killing a bare arming, or a new connection not killing an attempt; the
// lockout not refusing arming, or refusing silently or on every press, or silently for 24.8 days after a wrap; a session
// left live on a key a replace_all revoked; a code cycle without its trailing off or pauses (wrong
// blink count or a cycle off the 7.2-10.8 s range the app animates), or the code built from swapped inputs; a result signed over
// the wrong bytes; a replace_all that keeps old slots; the CONFIRMED push sent with a request_id or from a timer.
//
// Without KYNOPLAN_GNSS_STREAM (the default coverage env) the module is not compiled at all, so this suite runs one
// case instead: Enrollment, Gesture and SignalPlayer must not be linked into an unflagged build (probed through their
// mangled symbols, which the flagged suite proves resolve). That pins their flag-only guards; the regression guarded
// is the module creeping back into every unflagged env. The full suite runs in [env:coverage-kynoplan].
#include "Arduino.h" // declares setup()/loop() with the linkage the framework's main() calls
#include "TestUtil.h"

// Mangled names of Enrollment::poll(uint32_t), Gesture::sample(bool, uint32_t) and SignalPlayer::update(uint32_t).
extern "C" void kpProbeEnrollmentPoll() __asm__("_ZN8kynoplan10Enrollment4pollEj") __attribute__((weak));
extern "C" void kpProbeGestureSample() __asm__("_ZN8kynoplan7Gesture6sampleEbj") __attribute__((weak));
extern "C" void kpProbeSignalUpdate() __asm__("_ZN8kynoplan12SignalPlayer6updateEj") __attribute__((weak));

#if defined(KYNOPLAN_GNSS_STREAM)
#include "modules/optional/KynoPlanGnss/ProtocolEngine.h"
#include "support/KynoPlanTestClient.h"
#include <cstdlib>
#include <cstring>
#include <deque>
#include <memory>
#include <stdint.h>
#include <string>
#include <unity.h>
#include <vector>

using namespace kynoplan;

namespace
{
typedef kynoplan_gnss_v0_Frame Frame;
typedef std::vector<uint8_t> Bytes;

constexpr uint32_t T0 = 0xFFFFF000u; // every timer test crosses the 32-bit wrap
constexpr uint32_t CONN = 7;

class MemStorage : public EnrollmentStorage
{
  public:
    Bytes data;
    bool exists = false;
    bool failWrite = false;
    ReadStatus read(uint8_t *buf, size_t cap, size_t &n) override
    {
        n = 0;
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
    uint32_t uptime = 100;
    uint32_t nowMs() override { return ms; }
    uint32_t monotonicMs() override { return ms; }
    uint32_t uptimeS() override { return uptime; }
    uint32_t unixTimeS() override { return 1750000000u; }
};

// Deterministic bytes from a counter; queued 4-byte draws (enrollment ids) are played back first.
struct FakeEntropy : Entropy {
    uint32_t next = 0x01020304;
    bool fail = false;
    std::deque<uint32_t> ids;
    bool random(uint8_t *out, size_t n) override
    {
        if (fail)
            return false;
        if (n == 4 && !ids.empty()) {
            uint32_t v = ids.front();
            ids.pop_front();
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
    bool ephemeralKeyPair(uint8_t priv[32], uint8_t pub[65]) override { return !fail && crypto::p256GenerateKeyPair(priv, pub); }
};

struct FakeTransport : PhoneTransport {
    std::deque<Bytes> sent;
    bool linkUp() override { return true; }
    bool queueEmpty() override { return true; }
    bool sendFrame(const uint8_t *frame, size_t len) override
    {
        sent.emplace_back(frame, frame + len);
        return true;
    }
    uint32_t nodeNum() override { return 0x12345678; }
};

struct FakeStatus : DeviceStatus {
    Availability value = kynoplan_gnss_v0_Availability_AVAILABILITY_AVAILABLE;
    Availability availability() override { return value; }
};

// '1' LED on, '0' LED off, 'T' tick, 'S' short, 'L' long, each with the clock at the call.
struct SignalEvent {
    uint32_t t;
    char kind;
};

struct RecordingSignals : SignalOutput {
    const uint32_t *clock = nullptr;
    std::vector<SignalEvent> log;
    void setLed(bool on) override { log.push_back({*clock, on ? '1' : '0'}); }
    void haptic(HapticCue c) override { log.push_back({*clock, c == HapticCue::TICK ? 'T' : c == HapticCue::SHORT ? 'S' : 'L'}); }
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
    RecordingSignals signals;
    KeyPair device;
    ProtocolEngine engine{store, clock, entropy, transport, status, signals};
    Rig() { signals.clock = &clock.ms; }
};

std::unique_ptr<Rig> rig;

void freshRig()
{
    rig.reset(new Rig());
    rig->device.generate();
    TEST_ASSERT_EQUAL(LoadStatus::MISSING, rig->store.load(100));
    TEST_ASSERT_EQUAL(EnrollResult::OK, rig->store.setIdentity(rig->device.priv, rig->device.pub));
    TEST_ASSERT_TRUE(rig->engine.begin());
}

uint32_t now()
{
    return rig->clock.ms;
}

// Advances the clock to exactly every deadline and LED edge the engine reports, polling at each.
void runFor(uint32_t ms)
{
    const uint32_t end = now() + ms;
    while (now() != end) {
        uint32_t n = rig->engine.poll();
        uint32_t left = end - now();
        uint32_t step = n == 0 ? 1 : n;
        rig->clock.ms += step < left ? step : left;
    }
    rig->engine.poll();
}

bool button(bool pressed)
{
    return rig->engine.onButton(pressed, now());
}

// Press, hold for ms with a sample (and poll) every 10 ms as ButtonThread does, release; returns ownership on release.
bool hold(uint32_t ms)
{
    button(true);
    const uint32_t start = now();
    while (now() - start < ms) {
        uint32_t left = ms - (now() - start);
        rig->clock.ms += left < 10 ? left : 10;
        button(true);
        rig->engine.poll();
    }
    return button(false);
}

Enrollment::State state()
{
    return rig->engine.enrollment().state();
}

uint32_t failures()
{
    return rig->store.failureCount();
}

uint32_t armedAtMs = 0; // release of the last arming HOLD

void arm()
{
    TEST_ASSERT_TRUE(hold(1500));
    armedAtMs = now();
    TEST_ASSERT_EQUAL(Enrollment::State::ARMED, state());
    TEST_ASSERT_FALSE(rig->engine.enrollment().armedForReplaceAll());
}

// A normal arming takes BeginEnrollment(replace_all=false) only 5000 ms after its HOLD; the app retries until then.
void waitBeginWindow()
{
    if (state() != Enrollment::State::ARMED || rig->engine.enrollment().armedForReplaceAll())
        return;
    const uint32_t since = now() - armedAtMs;
    if (since < HOLD_TWICE_WINDOW_MS)
        runFor(HOLD_TWICE_WINDOW_MS - since);
}

void armReplaceAll()
{
    arm();
    runFor(1000);
    TEST_ASSERT_TRUE(hold(1500));
    TEST_ASSERT_TRUE(rig->engine.enrollment().armedForReplaceAll());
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

Frame frameOf(pb_size_t tag, uint32_t rid)
{
    Frame f = kynoplan_gnss_v0_Frame_init_zero;
    f.protocol_version = PROTOCOL_VERSION;
    f.request_id = rid;
    f.which_body = tag;
    return f;
}

void expectNothingSent()
{
    TEST_ASSERT_EQUAL_UINT32(0, rig->transport.sent.size());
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

void expectError(kynoplan_gnss_v0_ErrorCode code, uint32_t rid)
{
    Frame f = take();
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v0_Frame_error_tag, f.which_body);
    TEST_ASSERT_EQUAL_UINT32(rid, f.request_id);
    TEST_ASSERT_EQUAL(code, f.body.error.code);
    TEST_ASSERT_TRUE(errorFieldsValid(f.body.error));
    expectNothingSent();
}

const char *stage()
{
    return rejectStageName(rig->engine.lastRejectStage());
}

kynoplan_gnss_v0_AuthorizationStatus status()
{
    feed(encode(frameOf(kynoplan_gnss_v0_Frame_get_authorization_status_tag, 99)));
    Frame f = take();
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v0_Frame_authorization_status_tag, f.which_body);
    return f.body.authorization_status;
}

// The client side of SPEC 6.2-6.4.
struct Phone {
    KeyPair key;
    uint8_t sasNonce[16];
    std::string label = "phone";
    bool replaceAll = false;
    uint32_t enrollmentId = 0;
    uint8_t deviceNonce[16] = {};
    uint8_t commitment[32] = {};
    uint8_t signature[64] = {};
    Phone()
    {
        key.generate();
        for (int i = 0; i < 16; i++)
            sasNonce[i] = (uint8_t)(0x30 + i);
    }
};

Bytes beginFrame(Phone &cl, uint32_t rid = 11)
{
    TEST_ASSERT_TRUE(enrollCommitment(cl.key.pub, cl.sasNonce, (const uint8_t *)cl.label.data(), cl.label.size(), cl.replaceAll,
                                      cl.commitment));
    Frame f = frameOf(kynoplan_gnss_v0_Frame_begin_enrollment_tag, rid);
    auto &b = f.body.begin_enrollment;
    b.client_commitment.size = 32;
    memcpy(b.client_commitment.bytes, cl.commitment, 32);
    memcpy(b.label, cl.label.data(), cl.label.size());
    b.replace_all = cl.replaceAll;
    return encode(f);
}

void beginOk(Phone &cl, uint32_t rid = 11)
{
    waitBeginWindow();
    feed(beginFrame(cl, rid));
    Frame f = take();
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v0_Frame_enrollment_pending_tag, f.which_body);
    TEST_ASSERT_EQUAL_UINT32(rid, f.request_id);
    const auto &p = f.body.enrollment_pending;
    TEST_ASSERT_NOT_EQUAL(0, p.enrollment_id);
    TEST_ASSERT_EQUAL_UINT32(65, p.device_identity_key.size);
    TEST_ASSERT_EQUAL_MEMORY(rig->device.pub, p.device_identity_key.bytes, 65);
    TEST_ASSERT_EQUAL_UINT32(16, p.device_nonce.size);
    TEST_ASSERT_EQUAL_UINT32(45000, p.confirm_timeout_ms);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v0_ConfirmGesture_CONFIRM_GESTURE_HOLD, p.gesture);
    cl.enrollmentId = p.enrollment_id;
    memcpy(cl.deviceNonce, p.device_nonce.bytes, 16);
    expectNothingSent();
    TEST_ASSERT_EQUAL(Enrollment::State::WAIT_REVEAL, state());
}

Bytes revealFrame(const Phone &cl, uint32_t rid = 12)
{
    Frame f = frameOf(kynoplan_gnss_v0_Frame_reveal_enrollment_tag, rid);
    auto &r = f.body.reveal_enrollment;
    r.enrollment_id = cl.enrollmentId;
    r.client_public_key.size = 65;
    memcpy(r.client_public_key.bytes, cl.key.pub, 65);
    r.client_sas_nonce.size = 16;
    memcpy(r.client_sas_nonce.bytes, cl.sasNonce, 16);
    return encode(f);
}

uint32_t revealAtMs = 0; // the last accepted Reveal

// Reveal to the end of the code's second group (the cycle pause begins) when nothing stalls: codeCycleMs - 2500.
uint32_t displayMs(const Phone &cl)
{
    ComparisonCode code = comparisonCode(cl.key.pub, rig->device.pub, cl.sasNonce, cl.deviceNonce, cl.replaceAll);
    return SignalPlayer::codeCycleMs(code.first, code.second) - CODE_CYCLE_PAUSE_MS;
}

void revealOk(const Phone &cl, uint32_t rid = 12)
{
    revealAtMs = now();
    feed(revealFrame(cl, rid));
    Frame f = take();
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v0_Frame_authorization_status_tag, f.which_body);
    TEST_ASSERT_EQUAL_UINT32(rid, f.request_id);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_WAITING_FOR_CONFIRMATION,
                      f.body.authorization_status.enrollment_state);
    TEST_ASSERT_EQUAL_UINT32(cl.enrollmentId, f.body.authorization_status.enrollment_id);
    TEST_ASSERT_FALSE(f.body.authorization_status.armed_for_replace_all);
    expectNothingSent();
}

// The confirming HOLD and its push: pressed once the code has been shown in full (polling every edge until then).
void confirm(const Phone &cl)
{
    const uint32_t since = now() - revealAtMs;
    if (since < displayMs(cl))
        runFor(displayMs(cl) - since);
    TEST_ASSERT_TRUE(rig->engine.enrollment().codeShown());
    TEST_ASSERT_TRUE(hold(1500));
    Frame f = take();
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v0_Frame_authorization_status_tag, f.which_body);
    TEST_ASSERT_EQUAL_UINT32(0, f.request_id);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_CONFIRMED, f.body.authorization_status.enrollment_state);
    TEST_ASSERT_EQUAL_UINT32(cl.enrollmentId, f.body.authorization_status.enrollment_id);
    expectNothingSent();
    TEST_ASSERT_EQUAL(Enrollment::State::CONFIRMED, state());
}

size_t transcriptOf(const Phone &cl, uint8_t e[ENROLL_TRANSCRIPT_MAX])
{
    return enrollmentTranscript(1, cl.enrollmentId, rig->device.pub, cl.deviceNonce, cl.key.pub, cl.sasNonce, cl.commitment,
                                (const uint8_t *)cl.label.data(), cl.label.size(), cl.replaceAll, e);
}

Bytes completeFrame(Phone &cl, uint32_t rid = 13)
{
    uint8_t e[ENROLL_TRANSCRIPT_MAX], msg[ENROLL_CLIENT_MESSAGE_MAX];
    size_t n = enrollClientMessage(e, transcriptOf(cl, e), msg);
    TEST_ASSERT_TRUE(crypto::ecdsaSign(cl.key.priv, cl.key.pub, msg, n, cl.signature));
    Frame f = frameOf(kynoplan_gnss_v0_Frame_complete_enrollment_tag, rid);
    f.body.complete_enrollment.enrollment_id = cl.enrollmentId;
    f.body.complete_enrollment.client_signature.size = 64;
    memcpy(f.body.complete_enrollment.client_signature.bytes, cl.signature, 64);
    return encode(f);
}

kynoplan_gnss_v0_EnrollmentResult result(uint32_t rid = 13)
{
    Frame f = take();
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v0_Frame_enrollment_result_tag, f.which_body);
    TEST_ASSERT_EQUAL_UINT32(rid, f.request_id);
    expectNothingSent();
    return f.body.enrollment_result;
}

void expectFailedResult(kynoplan_gnss_v0_ErrorCode code)
{
    kynoplan_gnss_v0_EnrollmentResult r = result();
    TEST_ASSERT_FALSE(r.ok);
    TEST_ASSERT_EQUAL(code, r.error);
    TEST_ASSERT_EQUAL_UINT32(0, r.key_id.size); // 3.6: absent on failure
    TEST_ASSERT_EQUAL_UINT32(0, r.device_signature.size);
    TEST_ASSERT_EQUAL_UINT32(0, r.device_id.size);
    TEST_ASSERT_EQUAL_UINT32(4, r.slots_total);
}

// Up to WAIT_CONFIRM (or CONFIRMED) with a fresh client.
void toWaitConfirm(Phone &cl)
{
    arm();
    beginOk(cl);
    revealOk(cl);
}

void enrollSlot(const KeyPair &k)
{
    EnrollmentSlot s = {};
    memcpy(s.clientPublicKey, k.pub, 65);
    memcpy(s.keyId, k.keyId, 8);
    TEST_ASSERT_EQUAL(EnrollResult::OK, rig->store.addSlot(s, false));
}

bool ledAt(uint32_t t)
{
    bool on = false;
    for (const auto &e : rig->signals.log)
        if ((e.kind == '0' || e.kind == '1') && (int32_t)(e.t - t) <= 0)
            on = e.kind == '1';
    return on;
}

// LED edges in (t0, t0 + span] and cues in [t0, t0 + span], as offsets from t0.
std::vector<SignalEvent> eventsAfter(uint32_t t0, uint32_t span)
{
    std::vector<SignalEvent> out;
    for (const auto &e : rig->signals.log) {
        uint32_t off = e.t - t0;
        bool led = e.kind == '0' || e.kind == '1';
        if (off <= span && (off > 0 || !led))
            out.push_back({off, e.kind});
    }
    return out;
}

// The events of a signal that starts with the cue `first` at t0: from the last such cue at t0 on (cues of the same
// millisecond before it, such as the arming SHORT or the confirming TICK, belong to what came before), LED edges in
// (t0, t0 + span], as offsets from t0.
std::vector<SignalEvent> signalFrom(uint32_t t0, char first, uint32_t span)
{
    const auto &log = rig->signals.log;
    size_t start = log.size();
    for (size_t i = 0; i < log.size(); i++)
        if (log[i].t == t0 && log[i].kind == first)
            start = i;
    TEST_ASSERT_TRUE_MESSAGE(start < log.size(), "signal starts with its cue");
    std::vector<SignalEvent> out;
    for (size_t i = start; i < log.size(); i++) {
        uint32_t off = log[i].t - t0;
        bool led = log[i].kind == '0' || log[i].kind == '1';
        if (off <= span && (off > 0 || !led))
            out.push_back({off, log[i].kind});
    }
    return out;
}

// SPEC 6.2 failure signal from t0: LED on, 10 blinks of 100 ms (on at 0, 200, ..., 1800; off at 100, ..., 1900), LONG
// at 0 and 1000 ms, nothing else for 2.1 s.
void expectFailureSignalFrom(uint32_t t0)
{
    runFor(2100 - (now() - t0));
    TEST_ASSERT_TRUE_MESSAGE(ledAt(t0), "failure signal starts with the LED on");
    std::vector<SignalEvent> ev = signalFrom(t0, 'L', 2100);
    std::vector<SignalEvent> want;
    want.push_back({0, 'L'});
    for (uint32_t k = 1; k <= 19; k++) {
        if (k == 10)
            want.push_back({1000, 'L'});
        want.push_back({100 * k, k % 2 ? '0' : '1'});
    }
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(want.size(), ev.size(), "failure signal events");
    for (size_t i = 0; i < want.size(); i++) {
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(want[i].t, ev[i].t, "failure signal timing");
        TEST_ASSERT_EQUAL_CHAR(want[i].kind, ev[i].kind);
    }
}

// Every abort: one more failure, failure signal from t0, disarmed, button released, the end shown in the status.
void expectAborted(uint32_t failuresBefore, uint32_t t0,
                   kynoplan_gnss_v0_EnrollmentState shown = kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_ABORTED)
{
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(failuresBefore + 1, failures(), "abort counted once");
    TEST_ASSERT_EQUAL(Enrollment::State::IDLE, state());
    expectFailureSignalFrom(t0);
    kynoplan_gnss_v0_AuthorizationStatus s = status();
    TEST_ASSERT_EQUAL(shown, s.enrollment_state);
    TEST_ASSERT_EQUAL_UINT32(0, s.enrollment_id);
    TEST_ASSERT_FALSE(s.armed_for_replace_all);
    TEST_ASSERT_FALSE_MESSAGE(button(true), "button released after the abort");
    TEST_ASSERT_FALSE(button(false));
    expectNothingSent();
}

uint32_t ledEdgeCount(uint32_t t0, uint32_t span, char kind)
{
    uint32_t n = 0;
    for (const auto &e : eventsAfter(t0, span))
        n += e.kind == kind;
    return n;
}
} // namespace

void setUp(void)
{
    freshRig();
}
void tearDown(void)
{
    EnrollmentStore::setFactoryResetTarget(nullptr);
    rig.reset();
    EnrollmentStore::clearFactoryResetLatchForTest(); // process-wide, like the device's until-reboot latch
}

// ---- gesture timing and ownership

static void test_hold_release_window_990_999_1000_1990_1999_2000(void)
{
    const uint32_t ms[] = {990, 999, 1000, 1990, 1999, 2000};
    const bool arms[] = {false, false, true, true, true, false};
    for (size_t i = 0; i < 6; i++) {
        freshRig();
        bool owned = hold(ms[i]);
        TEST_ASSERT_EQUAL_MESSAGE(arms[i], owned, "ownership on the release");
        TEST_ASSERT_EQUAL_MESSAGE(arms[i] ? Enrollment::State::ARMED : Enrollment::State::IDLE, state(), "armed");
        TEST_ASSERT_EQUAL_UINT32(0, failures());
    }
}

// The tick is emitted while still held, at exactly 1000 ms of holding, once; samples start before the wrap.
static void test_tick_at_1000ms_while_held_once(void)
{
    button(true);
    const uint32_t start = now();
    for (int i = 0; i < 199; i++) {
        rig->clock.ms += 10;
        button(true);
    }
    std::vector<SignalEvent> ev = eventsAfter(start, 2000);
    TEST_ASSERT_EQUAL_UINT32(1, ev.size());
    TEST_ASSERT_EQUAL_UINT32(1000, ev[0].t);
    TEST_ASSERT_EQUAL_CHAR('T', ev[0].kind);
    TEST_ASSERT_TRUE(button(false)); // released at 1990 ms: this release arms, and is the first owned sample
    TEST_ASSERT_EQUAL(Enrollment::State::ARMED, state());
    TEST_ASSERT_TRUE(button(true));
}

static void test_unavailable_device_ignores_the_gesture_completely(void)
{
    rig->status.value = kynoplan_gnss_v0_Availability_AVAILABILITY_REBROADCAST_MODE;
    const uint32_t t0 = now();
    TEST_ASSERT_FALSE(hold(1500));
    TEST_ASSERT_EQUAL(Enrollment::State::IDLE, state());
    TEST_ASSERT_EQUAL_UINT32(0, eventsAfter(t0, 5000).size());
}

static void test_holdTwice_4999_switches_to_replace_all_5000_does_not(void)
{
    const uint32_t gap[] = {4999, 5000};
    for (uint32_t g : gap) {
        freshRig();
        arm();
        const uint32_t armedAt = now(); // the first HOLD's release
        runFor(g - 1500);
        const uint32_t t1 = now();
        TEST_ASSERT_TRUE(hold(1500)); // released g ms after the first release
        bool twice = g == 4999;
        TEST_ASSERT_EQUAL(twice, rig->engine.enrollment().armedForReplaceAll());
        TEST_ASSERT_EQUAL(twice, status().armed_for_replace_all);
        TEST_ASSERT_EQUAL_UINT32(twice ? 1 : 0, ledEdgeCount(t1, 1500, 'L')); // LONG only for the switch
        // The arming window is not restarted by the switch: it still ends 60 000 ms after the first HOLD.
        runFor(60000 - (now() - armedAt) - 1);
        TEST_ASSERT_EQUAL(Enrollment::State::ARMED, state());
        runFor(1);
        TEST_ASSERT_EQUAL(Enrollment::State::IDLE, state());
        TEST_ASSERT_EQUAL_UINT32(1, failures());
    }
}

// Armed: LED on with a SHORT pulse at the arming release, then 1 s off / 1 s on; the switch to replace_all plays a
// LONG pulse. A completed HOLD_TWICE starts over: a third HOLD 1500 ms later is no second switch.
static void test_arming_signals_short_for_normal_long_for_replace_all(void)
{
    const uint32_t t0 = now();
    arm();
    const uint32_t armedAt = now();
    TEST_ASSERT_EQUAL_UINT32(1, ledEdgeCount(t0, 1500, 'T'));
    runFor(2000);
    std::vector<SignalEvent> ev = eventsAfter(armedAt, 2000);
    TEST_ASSERT_TRUE(ledAt(armedAt));
    TEST_ASSERT_EQUAL_UINT32(3, ev.size());
    TEST_ASSERT_EQUAL_CHAR('S', ev[0].kind);
    TEST_ASSERT_EQUAL_UINT32(0, ev[0].t);
    TEST_ASSERT_EQUAL_CHAR('0', ev[1].kind);
    TEST_ASSERT_EQUAL_UINT32(1000, ev[1].t);
    TEST_ASSERT_EQUAL_CHAR('1', ev[2].kind);
    TEST_ASSERT_EQUAL_UINT32(2000, ev[2].t);
    const uint32_t t1 = now();
    TEST_ASSERT_TRUE(hold(1500)); // released 3500 ms after the first
    TEST_ASSERT_EQUAL_UINT32(1, ledEdgeCount(t1, 1500, 'L'));
    TEST_ASSERT_EQUAL_UINT32(0, ledEdgeCount(t1, 1500, 'S'));
    const uint32_t t2 = now();
    TEST_ASSERT_TRUE(hold(1500));
    TEST_ASSERT_EQUAL_UINT32(0, ledEdgeCount(t2 + 1, 1499, 'L')); // t2 itself holds the switch's LONG
    TEST_ASSERT_TRUE(rig->engine.enrollment().armedForReplaceAll());
}

static void test_button_owned_exactly_from_arming_release_to_attempt_end(void)
{
    TEST_ASSERT_FALSE(button(true)); // idle: every sample belongs to ButtonThread
    rig->clock.ms += 500;
    TEST_ASSERT_FALSE(button(true));
    TEST_ASSERT_FALSE(button(false)); // 500 ms: no HOLD
    TEST_ASSERT_FALSE(button(false));
    arm();
    for (int i = 0; i < 3; i++) { // a short click while armed is swallowed
        TEST_ASSERT_TRUE(button(true));
        rig->clock.ms += 50;
        TEST_ASSERT_TRUE(button(false));
    }
    TEST_ASSERT_TRUE(button(false)); // idle samples too
    // A press that begins while owned stays owned through the arming timeout until it is released, and although
    // released as a HOLD (1000 ms) it does not arm the next attempt.
    runFor(60000 - 150 - 650);
    TEST_ASSERT_TRUE(button(true));
    runFor(1000);
    TEST_ASSERT_EQUAL(Enrollment::State::IDLE, state());
    TEST_ASSERT_TRUE(button(true));
    TEST_ASSERT_TRUE(button(false));
    TEST_ASSERT_EQUAL(Enrollment::State::IDLE, state());
    TEST_ASSERT_FALSE(button(true));
    TEST_ASSERT_FALSE(button(false));
}

// Q3: 3899 ms of holding while armed changes nothing, 3900 aborts (counted); the press stays swallowed to its release.
static void test_escape_hold_3900_aborts_counted_3899_does_not(void)
{
    arm();
    TEST_ASSERT_TRUE(hold(3899));
    TEST_ASSERT_EQUAL(Enrollment::State::ARMED, state());
    TEST_ASSERT_EQUAL_UINT32(0, failures());
    TEST_ASSERT_TRUE(button(true));
    const uint32_t start = now();
    while (now() - start < 3900) {
        rig->clock.ms += 10;
        TEST_ASSERT_TRUE_MESSAGE(button(true), "owned for the whole press");
    }
    const uint32_t t0 = now();
    TEST_ASSERT_EQUAL(Enrollment::State::IDLE, state());
    runFor(1000); // the user keeps holding (4.9 s, shutdown territory): still swallowed up to the release
    TEST_ASSERT_TRUE(button(true));
    TEST_ASSERT_TRUE(button(false));
    expectAborted(0, t0);
}

// Idle, the escape hold is ButtonThread's (shutdown): nothing happens here.
static void test_escape_hold_idle_ignored(void)
{
    TEST_ASSERT_FALSE(hold(5000));
    TEST_ASSERT_EQUAL(Enrollment::State::IDLE, state());
    TEST_ASSERT_EQUAL_UINT32(0, failures());
}

// ---- abort paths: each counts exactly one failure and shows the failure signal

static void test_abort_arming_timeout_59999_armed_60000_expired(void)
{
    arm();
    runFor(59999);
    TEST_ASSERT_EQUAL(Enrollment::State::ARMED, state());
    runFor(1);
    expectAborted(0, now(), kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_EXPIRED);
}

// The arming deadline also bounds the wait for Reveal after Begin.
static void test_abort_no_reveal_before_arming_deadline(void)
{
    Phone cl;
    arm();
    runFor(30000);
    beginOk(cl);
    runFor(29999);
    TEST_ASSERT_EQUAL(Enrollment::State::WAIT_REVEAL, state());
    runFor(1);
    expectAborted(0, now(), kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_EXPIRED);
}

static void test_abort_second_begin_busy(void)
{
    Phone cl, other;
    arm();
    beginOk(cl);
    feed(beginFrame(other, 21));
    const uint32_t t0 = now();
    expectError(kynoplan_gnss_v0_ErrorCode_ERROR_ENROLLMENT_BUSY, 21);
    expectAborted(0, t0);
}

static void test_abort_reveal_other_enrollment_id(void)
{
    Phone cl;
    arm();
    beginOk(cl);
    cl.enrollmentId ^= 1;
    feed(revealFrame(cl));
    const uint32_t t0 = now();
    expectError(kynoplan_gnss_v0_ErrorCode_ERROR_ENROLLMENT_EXPIRED, 12);
    TEST_ASSERT_EQUAL_STRING("enrollment_state", stage());
    expectAborted(0, t0);
}

static void test_abort_reveal_absent_fields_never_hashed(void)
{
    for (int field = 0; field < 2; field++) {
        freshRig();
        Phone cl;
        arm();
        beginOk(cl);
        Frame f = frameOf(kynoplan_gnss_v0_Frame_reveal_enrollment_tag, 12);
        f.body.reveal_enrollment.enrollment_id = cl.enrollmentId;
        if (field == 0) {
            f.body.reveal_enrollment.client_sas_nonce.size = 16;
            memcpy(f.body.reveal_enrollment.client_sas_nonce.bytes, cl.sasNonce, 16);
        } else {
            f.body.reveal_enrollment.client_public_key.size = 65;
            memcpy(f.body.reveal_enrollment.client_public_key.bytes, cl.key.pub, 65);
        }
        feed(encode(f));
        const uint32_t t0 = now();
        expectError(kynoplan_gnss_v0_ErrorCode_ERROR_MALFORMED, 12);
        TEST_ASSERT_EQUAL_STRING("field_length", stage());
        expectAborted(0, t0);
    }
}

// A wrong length is refused by the codec before dispatch (SPEC 3.6), and still ends the attempt: a failed Reveal.
static void test_abort_reveal_wrong_length_refused_by_codec(void)
{
    Phone cl;
    arm();
    beginOk(cl);
    Frame f = frameOf(kynoplan_gnss_v0_Frame_reveal_enrollment_tag, 12);
    f.body.reveal_enrollment.enrollment_id = cl.enrollmentId;
    f.body.reveal_enrollment.client_public_key.size = 33; // compressed point
    memcpy(f.body.reveal_enrollment.client_public_key.bytes, cl.key.pub, 33);
    f.body.reveal_enrollment.client_sas_nonce.size = 16;
    feed(encode(f));
    const uint32_t t0 = now();
    expectError(kynoplan_gnss_v0_ErrorCode_ERROR_MALFORMED, 12);
    TEST_ASSERT_EQUAL_STRING("field_length", stage());
    expectAborted(0, t0);
}

// The revealed key or nonce differs from the committed one.
static void test_abort_reveal_commitment_mismatch_key_or_nonce(void)
{
    for (int what = 0; what < 2; what++) {
        freshRig();
        Phone cl;
        arm();
        beginOk(cl);
        if (what == 0)
            cl.sasNonce[15] ^= 1;
        else
            cl.key.generate();
        feed(revealFrame(cl));
        const uint32_t t0 = now();
        expectError(kynoplan_gnss_v0_ErrorCode_ERROR_COMMITMENT_MISMATCH, 12);
        TEST_ASSERT_EQUAL_STRING("commitment", stage());
        expectAborted(0, t0);
    }
}

// The commitment hashes the label and replace_all the device received in Begin.
static void test_abort_reveal_commitment_over_begin_label_and_mode(void)
{
    for (int what = 0; what < 2; what++) {
        freshRig();
        Phone cl;
        cl.label = "Pixel";
        arm();
        // The Begin carries another label (or the commitment was made for replace_all) than the commitment covers.
        TEST_ASSERT_TRUE(enrollCommitment(cl.key.pub, cl.sasNonce, (const uint8_t *)"Pixel", 5, what == 1, cl.commitment));
        Frame b = frameOf(kynoplan_gnss_v0_Frame_begin_enrollment_tag, 11);
        b.body.begin_enrollment.client_commitment.size = 32;
        memcpy(b.body.begin_enrollment.client_commitment.bytes, cl.commitment, 32);
        strcpy(b.body.begin_enrollment.label, what == 0 ? "PixeL" : "Pixel");
        waitBeginWindow();
        feed(encode(b));
        Frame p = take();
        TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v0_Frame_enrollment_pending_tag, p.which_body);
        cl.enrollmentId = p.body.enrollment_pending.enrollment_id;
        feed(revealFrame(cl));
        const uint32_t t0 = now();
        expectError(kynoplan_gnss_v0_ErrorCode_ERROR_COMMITMENT_MISMATCH, 12);
        expectAborted(0, t0);
    }
}

static void test_abort_reveal_invalid_point(void)
{
    Phone cl;
    cl.key.pub[64] ^= 1; // off the curve; the commitment covers these exact bytes
    arm();
    beginOk(cl);
    feed(revealFrame(cl));
    const uint32_t t0 = now();
    expectError(kynoplan_gnss_v0_ErrorCode_ERROR_MALFORMED, 12);
    TEST_ASSERT_EQUAL_STRING("validate_point", stage());
    expectAborted(0, t0);
}

// SPEC 6.2 step 3 with a different key under an enrolled key_id: refused (KEY_ID_COLLISION), the attempt ends and is
// counted like every other failed Reveal.
static void test_abort_reveal_enrolled_key_id_collision(void)
{
    Phone cl;
    KeyPair other = cl.key;
    other.pub[1] ^= 1; // another key filed under cl's key_id (a truncated-hash collision)
    enrollSlot(other);
    arm();
    beginOk(cl);
    feed(revealFrame(cl));
    const uint32_t t0 = now();
    expectError(kynoplan_gnss_v0_ErrorCode_ERROR_KEY_ID_COLLISION, 12);
    TEST_ASSERT_EQUAL_STRING("key_id_collision", stage());
    expectAborted(0, t0);
}

// First-flash blocker (hardware plan): an app that re-enrolls the key it already has enrolled - same key, same key_id -
// gets KEY_ID_COLLISION and the attempt ends visibly (failure signal, ABORTED, disarmed, button released, slot
// unchanged), but it is not counted toward the 7.4 lockout: no code was shown, so nothing was guessed. Five such
// Reveals in a row (past the 3-failure lockout) leave the failure counter at 0, no lockout, and the device still arms.
// Guards the old behaviour, where repeated enrollment tests of one phone locked the device for 10 min and more.
static void test_reveal_of_the_already_enrolled_key_ends_the_attempt_uncounted(void)
{
    Phone cl;
    enrollSlot(cl.key);
    for (int i = 0; i < 5; i++) {
        arm();
        beginOk(cl);
        feed(revealFrame(cl));
        const uint32_t t0 = now();
        expectError(kynoplan_gnss_v0_ErrorCode_ERROR_KEY_ID_COLLISION, 12);
        TEST_ASSERT_EQUAL_STRING("key_id_collision", stage());
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, failures(), "the enrolled key's own Reveal is not a failure");
        TEST_ASSERT_EQUAL(Enrollment::State::IDLE, state());
        expectFailureSignalFrom(t0);
        TEST_ASSERT_EQUAL(kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_ABORTED, status().enrollment_state);
        TEST_ASSERT_FALSE_MESSAGE(button(true), "button released after the end");
        TEST_ASSERT_FALSE(button(false));
        expectNothingSent();
        TEST_ASSERT_EQUAL_UINT32(1, rig->store.slotsUsed());
        TEST_ASSERT_EQUAL_UINT32(0, rig->store.lockoutRemainingS(rig->clock.uptime));
        runFor(ENDED_STATUS_SHOWN_MS + 1);
    }
}

static void test_abort_confirmation_timeout_44999_45000(void)
{
    Phone cl;
    toWaitConfirm(cl);
    runFor(44999);
    TEST_ASSERT_EQUAL(Enrollment::State::WAIT_CONFIRM, state());
    runFor(1);
    expectAborted(0, now(), kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_EXPIRED);
}

static void test_abort_complete_premature_not_confirmed(void)
{
    Phone cl;
    toWaitConfirm(cl);
    feed(completeFrame(cl));
    const uint32_t t0 = now();
    expectFailedResult(kynoplan_gnss_v0_ErrorCode_ERROR_ENROLLMENT_NOT_CONFIRMED);
    expectAborted(0, t0);
    TEST_ASSERT_EQUAL_UINT32(0, rig->store.slotsUsed());
}

static void test_abort_complete_other_enrollment_id(void)
{
    Phone cl;
    toWaitConfirm(cl);
    confirm(cl);
    Bytes good = completeFrame(cl);
    cl.enrollmentId += 1;
    feed(completeFrame(cl));
    const uint32_t t0 = now();
    expectFailedResult(kynoplan_gnss_v0_ErrorCode_ERROR_ENROLLMENT_EXPIRED);
    expectAborted(0, t0);
    feed(good); // the attempt is over: the right Complete afterwards stores nothing and counts nothing
    expectFailedResult(kynoplan_gnss_v0_ErrorCode_ERROR_ENROLLMENT_EXPIRED);
    TEST_ASSERT_EQUAL_UINT32(1, failures());
    TEST_ASSERT_EQUAL_UINT32(0, rig->store.slotsUsed());
}

static void test_abort_complete_bad_or_absent_signature(void)
{
    for (int what = 0; what < 2; what++) {
        freshRig();
        Phone cl;
        toWaitConfirm(cl);
        confirm(cl);
        Frame f = frameOf(kynoplan_gnss_v0_Frame_complete_enrollment_tag, 13);
        f.body.complete_enrollment.enrollment_id = cl.enrollmentId;
        if (what == 0) {
            completeFrame(cl);     // a valid signature over E ...
            cl.signature[10] ^= 1; // ... with one bit flipped
            f.body.complete_enrollment.client_signature.size = 64;
            memcpy(f.body.complete_enrollment.client_signature.bytes, cl.signature, 64);
        }
        feed(encode(f));
        const uint32_t t0 = now();
        expectFailedResult(what == 0 ? kynoplan_gnss_v0_ErrorCode_ERROR_AUTH_FAILED : kynoplan_gnss_v0_ErrorCode_ERROR_MALFORMED);
        expectAborted(0, t0);
        TEST_ASSERT_EQUAL_UINT32(0, rig->store.slotsUsed());
    }
}

// Signed by the client's key, but over a transcript with another label: the device verifies its own E.
static void test_abort_complete_signature_over_other_transcript(void)
{
    Phone cl;
    toWaitConfirm(cl);
    confirm(cl);
    cl.label = "phonE";
    feed(completeFrame(cl));
    const uint32_t t0 = now();
    expectFailedResult(kynoplan_gnss_v0_ErrorCode_ERROR_AUTH_FAILED);
    TEST_ASSERT_EQUAL_STRING("verify_signature", stage());
    expectAborted(0, t0);
}

// The store write fails: ok = false, ERROR_STORAGE, nothing stored, and the failure is still counted (in RAM).
static void test_abort_complete_storage_failure(void)
{
    Phone cl;
    toWaitConfirm(cl);
    confirm(cl);
    rig->storage.failWrite = true;
    feed(completeFrame(cl));
    const uint32_t t0 = now();
    expectFailedResult(kynoplan_gnss_v0_ErrorCode_ERROR_STORAGE);
    expectAborted(0, t0);
    TEST_ASSERT_EQUAL_UINT32(0, rig->store.slotsUsed());
}

static void test_abort_complete_window_14999_15000_after_confirmed(void)
{
    Phone cl;
    toWaitConfirm(cl);
    confirm(cl);
    runFor(14999);
    TEST_ASSERT_EQUAL(Enrollment::State::CONFIRMED, state());
    runFor(1);
    expectAborted(0, now(), kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_EXPIRED);
}

// The windows are hard limits even when nothing polled since they ran out: a Begin arriving exactly at the arming
// deadline finds the arming expired (59 999 ms is still accepted), and a confirming HOLD released exactly at the 45 s
// deadline confirms nothing (44 999 ms still confirms).
static void test_deadlines_hold_for_frames_and_button_without_poll(void)
{
    for (uint32_t late = 0; late < 2; late++) {
        freshRig();
        Phone cl;
        arm();
        const uint32_t t0 = now() + 59999 + late;
        rig->clock.ms = t0;
        if (late) {
            feed(beginFrame(cl));
            expectError(kynoplan_gnss_v0_ErrorCode_ERROR_NOT_ARMED, 11);
            expectAborted(0, t0, kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_EXPIRED);
        } else {
            beginOk(cl);
            TEST_ASSERT_EQUAL_UINT32(0, failures());
        }
    }
    for (uint32_t late = 0; late < 2; late++) {
        freshRig();
        Phone cl;
        toWaitConfirm(cl);
        const uint32_t release = now() + 44999 + late;
        runFor(release - 1500 - now()); // the code was shown; the deadline itself is met by button samples only
        TEST_ASSERT_TRUE(button(true));
        while (release - now() > 10) {
            rig->clock.ms += 10;
            TEST_ASSERT_TRUE(button(true));
        }
        rig->clock.ms = release;
        TEST_ASSERT_TRUE_MESSAGE(button(false), "the press stays owned to its release");
        if (late) {
            expectAborted(0, release, kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_EXPIRED);
        } else {
            Frame f = take();
            TEST_ASSERT_EQUAL(kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_CONFIRMED,
                              f.body.authorization_status.enrollment_state);
            TEST_ASSERT_EQUAL(Enrollment::State::CONFIRMED, state());
            TEST_ASSERT_EQUAL_UINT32(0, failures());
        }
    }
}

// Q11: config restart, disconnect and another connection each end an attempt in every pending state.
static void test_abort_link_events_and_new_connection(void)
{
    for (int kind = 0; kind < 3; kind++) {
        for (int at = 0; at < 3; at++) {
            freshRig();
            Phone cl;
            arm();
            beginOk(cl);
            if (at >= 1)
                revealOk(cl);
            if (at == 2)
                confirm(cl);
            const uint32_t t0 = now();
            if (kind < 2) {
                rig->engine.onLinkEvent(kind == 1);
            } else {
                feed(encode(frameOf(kynoplan_gnss_v0_Frame_get_capabilities_tag, 5)), CONN + 1);
                take();
            }
            expectAborted(0, t0);
        }
    }
}

// ---- paths that must not count

static void test_begin_not_armed_or_mode_mismatch_keeps_state_and_counts_nothing(void)
{
    Phone cl;
    feed(beginFrame(cl));
    expectError(kynoplan_gnss_v0_ErrorCode_ERROR_NOT_ARMED, 11);
    TEST_ASSERT_EQUAL_STRING("armed_check", stage());
    TEST_ASSERT_EQUAL(Enrollment::State::IDLE, state());

    arm();
    cl.replaceAll = true; // armed normally, Begin asks for replace_all
    feed(beginFrame(cl));
    expectError(kynoplan_gnss_v0_ErrorCode_ERROR_NOT_ARMED, 11);
    TEST_ASSERT_EQUAL(Enrollment::State::ARMED, state());
    cl.replaceAll = false;
    beginOk(cl); // the arming was kept

    freshRig();
    Phone other;
    armReplaceAll();
    feed(beginFrame(other)); // armed for replace_all, Begin without it
    expectError(kynoplan_gnss_v0_ErrorCode_ERROR_NOT_ARMED, 11);
    TEST_ASSERT_EQUAL(Enrollment::State::ARMED, state());
    TEST_ASSERT_TRUE(rig->engine.enrollment().armedForReplaceAll());
    TEST_ASSERT_EQUAL_UINT32(0, failures());
}

static void test_begin_slots_full_keeps_arming(void)
{
    for (int i = 0; i < 4; i++) {
        KeyPair k;
        k.generate();
        enrollSlot(k);
    }
    Phone cl;
    arm();
    waitBeginWindow();
    feed(beginFrame(cl));
    expectError(kynoplan_gnss_v0_ErrorCode_ERROR_SLOTS_FULL, 11);
    TEST_ASSERT_EQUAL_STRING("slots_full", stage());
    TEST_ASSERT_EQUAL(Enrollment::State::ARMED, state());
    TEST_ASSERT_EQUAL_UINT32(0, failures());
}

static void test_begin_without_commitment_malformed_no_state_change(void)
{
    Phone cl;
    arm();
    Frame f = frameOf(kynoplan_gnss_v0_Frame_begin_enrollment_tag, 11);
    strcpy(f.body.begin_enrollment.label, "phone");
    feed(encode(f));
    expectError(kynoplan_gnss_v0_ErrorCode_ERROR_MALFORMED, 11);
    TEST_ASSERT_EQUAL(Enrollment::State::ARMED, state());
    beginOk(cl);
    feed(encode(f)); // also while an attempt is pending: malformed, not a second Begin
    expectError(kynoplan_gnss_v0_ErrorCode_ERROR_MALFORMED, 11);
    TEST_ASSERT_EQUAL(Enrollment::State::WAIT_REVEAL, state());
    TEST_ASSERT_EQUAL_UINT32(0, failures());
}

// Q11: arming is not bound to a connection.
static void test_link_events_keep_a_bare_arming(void)
{
    arm();
    rig->engine.onLinkEvent(false);
    rig->engine.onLinkEvent(true);
    feed(encode(frameOf(kynoplan_gnss_v0_Frame_get_capabilities_tag, 5)), CONN + 3);
    take();
    TEST_ASSERT_EQUAL(Enrollment::State::ARMED, state());
    TEST_ASSERT_EQUAL_UINT32(0, failures());
    Phone cl;
    beginOk(cl);
}

// Without an arming nothing an unauthenticated client sends can move the failure counter.
static void test_reveal_and_complete_without_attempt_count_nothing(void)
{
    Phone cl;
    for (int armed = 0; armed < 2; armed++) {
        if (armed)
            arm();
        cl.enrollmentId = 5;
        feed(revealFrame(cl));
        expectError(kynoplan_gnss_v0_ErrorCode_ERROR_ENROLLMENT_EXPIRED, 12);
        feed(completeFrame(cl));
        expectFailedResult(kynoplan_gnss_v0_ErrorCode_ERROR_ENROLLMENT_EXPIRED);
        Frame bad = frameOf(kynoplan_gnss_v0_Frame_reveal_enrollment_tag, 12);
        bad.body.reveal_enrollment.client_sas_nonce.size = 15;
        feed(encode(bad));
        expectError(kynoplan_gnss_v0_ErrorCode_ERROR_MALFORMED, 12);
        TEST_ASSERT_EQUAL(armed ? Enrollment::State::ARMED : Enrollment::State::IDLE, state());
        TEST_ASSERT_EQUAL_UINT32(0, failures());
    }
}

// A HOLD while waiting for Reveal or after CONFIRMED changes nothing.
static void test_hold_ignored_outside_arming_and_confirmation(void)
{
    Phone cl;
    arm();
    beginOk(cl);
    TEST_ASSERT_TRUE(hold(1500));
    TEST_ASSERT_EQUAL(Enrollment::State::WAIT_REVEAL, state());
    expectNothingSent();
    revealOk(cl);
    confirm(cl);
    TEST_ASSERT_TRUE(hold(1500));
    TEST_ASSERT_EQUAL(Enrollment::State::CONFIRMED, state());
    expectNothingSent();
}

// ---- the confirming hold (6.2 step 4, review DEF-001)

// The review attack: the owner's first HOLD of a HOLD_TWICE arms in normal mode, a client sends Begin(replace_all=false)
// inside the 5 s gap to Reveal before the second HOLD, which would then confirm a code the owner never saw. Begin(false)
// is refused with NOT_ARMED (arming kept, nothing counted) while a second HOLD can still arrive; the second HOLD upgrades
// to replace_all as usual and ends that wait, so the owner's replace_all Begin is accepted at once.
static void test_attack_begin_inside_holdTwice_gap_not_armed_second_hold_upgrades(void)
{
    Phone attacker, owner;
    owner.replaceAll = true;
    arm();
    feed(beginFrame(attacker, 31));
    expectError(kynoplan_gnss_v0_ErrorCode_ERROR_NOT_ARMED, 31);
    TEST_ASSERT_EQUAL_STRING("armed_check", stage());
    TEST_ASSERT_EQUAL(Enrollment::State::ARMED, state());
    runFor(1000);
    feed(beginFrame(attacker, 32)); // probing the gap changes nothing
    expectError(kynoplan_gnss_v0_ErrorCode_ERROR_NOT_ARMED, 32);
    TEST_ASSERT_EQUAL(Enrollment::State::ARMED, state());
    TEST_ASSERT_TRUE(hold(1500)); // released 2500 ms after the first: HOLD_TWICE
    TEST_ASSERT_TRUE(rig->engine.enrollment().armedForReplaceAll());
    expectNothingSent(); // no CONFIRMED push
    feed(beginFrame(attacker, 33));
    expectError(kynoplan_gnss_v0_ErrorCode_ERROR_NOT_ARMED, 33);
    const uint32_t t = now();
    beginOk(owner);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(t, now(), "replace_all Begin accepted without waiting");
    TEST_ASSERT_EQUAL_UINT32(0, failures());
}

// The wait for a normal Begin ends exactly 5000 ms after the arming release, where a second HOLD would no longer be a
// HOLD_TWICE: 4999 ms NOT_ARMED (arming kept, not counted), 5000 ms accepted.
static void test_normal_begin_refused_4999_accepted_5000_after_arming_release(void)
{
    const uint32_t gap[] = {4999, 5000};
    for (uint32_t g : gap) {
        freshRig();
        Phone cl;
        arm();
        runFor(g);
        if (g == 4999) {
            feed(beginFrame(cl));
            expectError(kynoplan_gnss_v0_ErrorCode_ERROR_NOT_ARMED, 11);
            TEST_ASSERT_EQUAL(Enrollment::State::ARMED, state());
            TEST_ASSERT_EQUAL_UINT32(0, failures());
            runFor(1);
        }
        beginOk(cl);
        TEST_ASSERT_EQUAL_UINT32(armedAtMs + 5000, now());
        TEST_ASSERT_EQUAL_UINT32(0, failures());
    }
}

// The rest of a press begun at the current time: samples every 10 ms with a poll each, then the release.
bool finishHold(uint32_t pressedAt, uint32_t ms = 1500)
{
    while (now() - pressedAt < ms) {
        rig->clock.ms += 10;
        TEST_ASSERT_TRUE(button(true));
        rig->engine.poll();
    }
    return button(false);
}

void expectIgnoredHold(uint32_t released)
{
    expectNothingSent();
    TEST_ASSERT_EQUAL(Enrollment::State::WAIT_CONFIRM, state());
    runFor(1000);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, ledEdgeCount(released, 1000, 'L'), "no failure signal");
    TEST_ASSERT_EQUAL(Enrollment::State::WAIT_CONFIRM, state());
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, failures(), "an early press is not a failure");
}

void expectConfirmedPush()
{
    Frame f = take();
    TEST_ASSERT_EQUAL(kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_CONFIRMED, f.body.authorization_status.enrollment_state);
    TEST_ASSERT_EQUAL(Enrollment::State::CONFIRMED, state());
}

// A confirming HOLD counts only if its press edge comes at or after the moment the device has shown the whole code once
// (marker, both groups and the last blink's off: Reveal + codeCycleMs - 2500 when nothing stalls). Earlier presses -
// before the Reveal, during the marker, during the first group, 1 ms before that moment - are ignored silently (no
// push, no failure, no signal) although released after it, and the attempt goes on; the next hold confirms. After the
// 1 ms-early hold that next hold's release completes a HOLD_TWICE, which counts as a HOLD. A press exactly at the
// moment confirms.
static void test_confirm_needs_press_at_or_after_full_code_shown_earlier_ignored(void)
{
    enum { BEFORE_REVEAL, MARKER, FIRST_GROUP, ONE_EARLY, EXACT };
    for (int c = BEFORE_REVEAL; c <= EXACT; c++) {
        freshRig();
        Phone cl;
        arm();
        beginOk(cl);
        if (c == BEFORE_REVEAL)
            TEST_ASSERT_TRUE(button(true));
        revealOk(cl);
        const uint32_t shown = displayMs(cl);
        const uint32_t at[] = {0, 100, 2600, shown - 1, shown};
        if (c != BEFORE_REVEAL) {
            runFor(at[c]);
            TEST_ASSERT_TRUE(button(true));
        }
        TEST_ASSERT_TRUE(finishHold(now()));
        if (c == EXACT) {
            expectConfirmedPush();
            continue;
        }
        expectIgnoredHold(now());
        confirm(cl);
        feed(completeFrame(cl));
        TEST_ASSERT_TRUE(result().ok);
        TEST_ASSERT_EQUAL_UINT32(0, failures());
    }
}

// Eligibility comes from what the player showed, not from the clock. A main-loop stall that would skip a whole segment
// of the code (here no poll from 2400 to 3150 ms after the Reveal: the first blink's on and off) restarts the cycle from
// the marker (RISK-002: no blink is lost), that cycle does not count, and a press at Reveal + the display time - which
// clock arithmetic would accept - is ignored; the code shown in full after the restart then counts. So does a shorter
// stall that would leave the first 300 ms blink on for less than 250 ms: the poll 51 ms or 299 ms late into it (2551,
// 2799 ms) restarts too (review RISK-NEW-1: a 1 ms flash would otherwise count as a blink). A poll at most 50 ms late
// into it (2550 ms) only shortens that blink and costs nothing.
static void test_main_loop_stall_restarts_code_from_marker_and_that_cycle_does_not_count(void)
{
    const uint32_t stalls[] = {150, 151, 399, 750}; // after 2400 ms: 50, 51 and 299 ms into the first blink, past it
    for (uint32_t extra : stalls) {
        const bool stall = extra > 150;
        freshRig();
        Phone cl;
        arm();
        beginOk(cl);
        revealOk(cl);
        const uint32_t shown = displayMs(cl);
        runFor(2400); // marker shown, in the gap before the first group
        rig->clock.ms += extra;
        rig->engine.poll();
        const uint32_t resumed = now();
        TEST_ASSERT_TRUE_MESSAGE(ledAt(resumed), stall ? "restarted at the marker" : "first blink, shortened");
        runFor(revealAtMs + shown - now());
        TEST_ASSERT_EQUAL_MESSAGE(stall, ledAt(resumed + 300), "a marker (1500 ms on), not a blink (off at 2800)");
        TEST_ASSERT_EQUAL(!stall, rig->engine.enrollment().codeShown());
        TEST_ASSERT_TRUE(button(true));
        TEST_ASSERT_TRUE(finishHold(now()));
        if (!stall) {
            expectConfirmedPush();
            continue;
        }
        TEST_ASSERT_FALSE(ledAt(resumed + 1500)); // the restarted marker lasted its 1500 ms
        expectIgnoredHold(now());
        runFor(resumed + shown - now());
        TEST_ASSERT_TRUE(rig->engine.enrollment().codeShown());
        TEST_ASSERT_TRUE(hold(1500));
        expectConfirmedPush();
    }
}

// An attacker who waits out the 5 s Begin refusal: the owner's late second hold, pressed 4000 ms after the arming release
// (too late for a HOLD_TWICE), is still down when Begin and Reveal arrive at 5000 ms. Its release confirms nothing, nor
// does a hold pressed while the code is still being shown; nothing is counted.
static void test_attacker_begin_after_5s_owner_late_hold_confirms_nothing(void)
{
    Phone attacker;
    arm();
    runFor(4000);
    TEST_ASSERT_TRUE(button(true));
    const uint32_t pressedAt = now();
    while (now() - armedAtMs < HOLD_TWICE_WINDOW_MS) {
        rig->clock.ms += 10;
        TEST_ASSERT_TRUE(button(true));
        rig->engine.poll();
    }
    beginOk(attacker);
    revealOk(attacker);
    TEST_ASSERT_TRUE(finishHold(pressedAt));
    expectIgnoredHold(now());
    TEST_ASSERT_TRUE(hold(1500)); // pressed about 2500 ms into the display
    expectIgnoredHold(now());
}

// One attempt, one code. A second Begin while the code is shown ends the attempt (BUSY, counted, 6.2), and a hold
// pressed after that code was shown in full but released after the attempt ended confirms nothing; the next attempt
// needs its own arming and its own full display before any press counts.
static void test_press_bound_to_its_attempt_begin_replaced_mid_display(void)
{
    Phone cl, intruder, next;
    arm();
    beginOk(cl);
    revealOk(cl);
    runFor(displayMs(cl));
    TEST_ASSERT_TRUE(rig->engine.enrollment().codeShown());
    TEST_ASSERT_TRUE(button(true)); // an eligible press of this attempt
    const uint32_t pressedAt = now();
    rig->clock.ms += 500;
    TEST_ASSERT_TRUE(button(true));
    feed(beginFrame(intruder, 21));
    expectError(kynoplan_gnss_v0_ErrorCode_ERROR_ENROLLMENT_BUSY, 21);
    TEST_ASSERT_EQUAL(Enrollment::State::IDLE, state());
    TEST_ASSERT_TRUE_MESSAGE(finishHold(pressedAt), "the press stays owned to its release");
    expectNothingSent();
    TEST_ASSERT_EQUAL(Enrollment::State::IDLE, state());
    TEST_ASSERT_EQUAL_UINT32(1, failures());
    runFor(3000);
    arm();
    beginOk(next);
    revealOk(next);
    TEST_ASSERT_FALSE(rig->engine.enrollment().codeShown());
    confirm(next);
    TEST_ASSERT_EQUAL_UINT32(1, failures());
}

// Review DEF-002 on the enrollment: a factory reset latched from any task ends an arming or a shown code at the next
// main-loop entry (here the next button sample), so a HOLD after it neither confirms nor arms, and the latched store
// keeps nothing.
static void test_factory_reset_ends_arming_or_attempt_and_confirms_nothing(void)
{
    for (int at = 0; at < 2; at++) {
        freshRig();
        Phone cl;
        arm();
        if (at) {
            beginOk(cl);
            revealOk(cl);
        }
        EnrollmentStore::setFactoryResetTarget(&rig->store);
        TEST_ASSERT_TRUE(EnrollmentStore::onFactoryReset());
        TEST_ASSERT_EQUAL(at ? Enrollment::State::WAIT_CONFIRM : Enrollment::State::ARMED, state()); // no RAM touched
        TEST_ASSERT_FALSE(hold(1500));
        expectNothingSent();
        TEST_ASSERT_EQUAL(Enrollment::State::IDLE, state());
        TEST_ASSERT_FALSE(rig->store.hasIdentity());
        TEST_ASSERT_FALSE(rig->storage.exists);
        EnrollmentStore::setFactoryResetTarget(nullptr);
        EnrollmentStore::clearFactoryResetLatchForTest();
    }
}

// ---- lockout (7.4, 13)

static void test_lockout_refuses_arming_refusal_signal_once_per_10s(void)
{
    for (int i = 0; i < 3; i++)
        rig->store.recordFailure(rig->clock.uptime);
    TEST_ASSERT_EQUAL_UINT32(600, rig->store.lockoutRemainingS(rig->clock.uptime));
    TEST_ASSERT_EQUAL_UINT32(600000, status().lockout_remaining_ms);

    TEST_ASSERT_FALSE(hold(1500));
    const uint32_t t0 = now();
    TEST_ASSERT_EQUAL(Enrollment::State::IDLE, state());
    expectFailureSignalFrom(t0);
    TEST_ASSERT_EQUAL_UINT32(3, failures()); // a refusal is not another failure

    runFor(10000 - 1500 - 2100 - 1);
    TEST_ASSERT_FALSE(hold(1500)); // released 9999 ms after the refusal: nothing shown
    TEST_ASSERT_EQUAL_UINT32(0, ledEdgeCount(t0 + 2101, 10000, '1'));
    TEST_ASSERT_EQUAL_UINT32(0, ledEdgeCount(t0 + 2101, 10000, 'L'));

    runFor(5000);
    TEST_ASSERT_FALSE(hold(1500)); // more than 10 s after the shown refusal: shown again
    const uint32_t t1 = now();
    expectFailureSignalFrom(t1);
    TEST_ASSERT_EQUAL(Enrollment::State::IDLE, state());
    TEST_ASSERT_FALSE(button(true));
    TEST_ASSERT_FALSE(button(false));

    rig->clock.uptime += 600; // the lockout has run out
    TEST_ASSERT_TRUE(hold(1500));
    TEST_ASSERT_EQUAL(Enrollment::State::ARMED, state());
}

// The 10 s refusal interval at its edge: 9999 ms after the shown refusal nothing, 10 000 ms after it again.
static void test_lockout_refusal_interval_9999_10000(void)
{
    const uint32_t gap[] = {9999, 10000};
    for (uint32_t g : gap) {
        freshRig();
        for (int i = 0; i < 3; i++)
            rig->store.recordFailure(rig->clock.uptime);
        TEST_ASSERT_FALSE(hold(1500));
        const uint32_t t0 = now();
        runFor(g - 1500);
        TEST_ASSERT_FALSE(hold(1500));
        const uint32_t t1 = now();
        TEST_ASSERT_EQUAL_UINT32(t0 + g, t1);
        runFor(1000);
        const bool shown = g == 10000;
        TEST_ASSERT_EQUAL_MESSAGE(shown, ledAt(t1), "refusal LED");
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(shown ? 2 : 0, ledEdgeCount(t1, 1000, 'L'), "refusal pulses");
    }
}

// Review DEF-005: the refusal interval is elapsed time, not a stored deadline. A refusal 2^31 + 10 001 ms after the last
// shown one (about 24.9 days of an unbroken lockout) is shown again; a deadline compare would read that far side of the
// wrap as 10 s still to come and hide every refusal for another 24.8 days.
static void test_lockout_refusal_shown_again_2pow31_plus_interval_plus_1ms_later(void)
{
    for (int i = 0; i < 3; i++)
        rig->store.recordFailure(rig->clock.uptime); // the lockout runs on uptime, which stays put here
    TEST_ASSERT_FALSE(hold(1500));
    const uint32_t t0 = now();
    expectFailureSignalFrom(t0);
    rig->clock.ms = t0 + 0x80000000u + REFUSED_SIGNAL_MIN_INTERVAL_MS + 1 - 1500;
    TEST_ASSERT_FALSE(hold(1500));
    const uint32_t t1 = now();
    TEST_ASSERT_EQUAL_UINT32(t0 + 0x80000000u + REFUSED_SIGNAL_MIN_INTERVAL_MS + 1, t1);
    runFor(1000);
    TEST_ASSERT_TRUE_MESSAGE(ledAt(t1), "refusal LED");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(2, ledEdgeCount(t1, 1000, 'L'), "refusal pulses");
}

// ---- signals (6.2, 6.3)

static void test_code_cycle_6000_plus_600_per_blink_7200_to_10800(void)
{
    TEST_ASSERT_EQUAL_UINT32(7200, SignalPlayer::codeCycleMs(1, 1));
    TEST_ASSERT_EQUAL_UINT32(10800, SignalPlayer::codeCycleMs(4, 4));
    for (uint8_t a = 1; a <= 4; a++) {
        for (uint8_t b = 1; b <= 4; b++) {
            RecordingSignals out;
            uint32_t t = T0;
            out.clock = &t;
            SignalPlayer p(out);
            p.play(Signal::CODE, t, a, b);
            const uint32_t cycle = 6000 + 600 * (a + b);
            // Walk two cycles exactly along the reported edges.
            const uint32_t end = T0 + 2 * cycle;
            while (t != end) {
                uint32_t n = p.update(t);
                TEST_ASSERT_NOT_EQUAL(SignalPlayer::IDLE, n);
                uint32_t left = end - t;
                t += n < left ? n : left;
            }
            std::vector<uint32_t> want; // LED edges of one cycle, from the marker
            want.push_back(0);
            want.push_back(1500);
            for (uint32_t i = 0; i < a; i++) {
                want.push_back(2500 + 600 * i);
                want.push_back(2800 + 600 * i);
            }
            const uint32_t g2 = 2500 + 600 * a + 1000;
            for (uint32_t i = 0; i < b; i++) {
                want.push_back(g2 + 600 * i);
                want.push_back(g2 + 300 + 600 * i);
            }
            TEST_ASSERT_EQUAL_UINT32(cycle, g2 + 600 * b + 2500);
            TEST_ASSERT_EQUAL_UINT32(2 * want.size(), out.log.size());
            for (size_t i = 0; i < out.log.size(); i++) {
                const size_t k = i % want.size();
                TEST_ASSERT_EQUAL_UINT32(want[k] + (i / want.size()) * cycle, out.log[i].t - T0);
                TEST_ASSERT_EQUAL_CHAR(k % 2 ? '0' : '1', out.log[i].kind);
            }
        }
    }
}

// Review RISK-NEW-1, on the player alone for "2 then 1" (display 5300 ms): an update that enters a blink's on (due at
// 2500) or the off between the first group's two blinks (due at 2800) more than 50 ms late would leave it under 250 ms,
// so the code restarts from the marker at that update and the cut pass is not reported shown; 50 ms late only shortens
// it, the next edge stays anchored and the pass counts at 5300. The off case guards two blinks merging into one, which
// miscounts the code as surely as a blink too short to see.
static void test_code_blink_entered_over_50ms_late_restarts_from_marker(void)
{
    struct Case {
        uint32_t dueMs;
        uint32_t lateMs;
        bool on;
    } cases[] = {{2500, 50, true}, {2500, 51, true}, {2500, 299, true}, {2800, 50, false}, {2800, 51, false}};
    for (const Case &c : cases) {
        RecordingSignals out;
        uint32_t t = T0;
        out.clock = &t;
        SignalPlayer p(out);
        p.play(Signal::CODE, t, 2, 1, 7);
        while (t != T0 + c.dueMs) { // exactly along the reported edges, stopping without the update at the due edge
            uint32_t n = p.update(t);
            uint32_t left = T0 + c.dueMs - t;
            t += n < left ? n : left;
        }
        t += c.lateMs;
        const uint32_t late = t;
        const uint32_t next = p.update(t);
        const bool restart = c.lateMs > CODE_BLINK_LATE_MAX_MS;
        bool ledOn = false;
        for (const auto &e : out.log)
            ledOn = e.kind == '1' ? true : e.kind == '0' ? false : ledOn;
        TEST_ASSERT_EQUAL_MESSAGE(restart || c.on, ledOn, restart ? "restart shows the marker" : "the blink segment, shortened");
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(restart ? CODE_MARKER_MS : 300 - c.lateMs, next, "next edge anchored");
        const uint32_t end = (restart ? late : T0) + 5300;
        uint32_t at = 0;
        while (t != end) {
            TEST_ASSERT_FALSE_MESSAGE(p.codeShown(7, at), "shown before its pass ended");
            uint32_t n = p.update(t);
            uint32_t left = end - t;
            t += n < left ? n : left;
        }
        p.update(t);
        TEST_ASSERT_TRUE(p.codeShown(7, at));
        TEST_ASSERT_EQUAL_UINT32(end, at);
    }
}

static void test_success_signal_3s_on_with_short_pulse(void)
{
    RecordingSignals out;
    uint32_t t = 1000;
    out.clock = &t;
    SignalPlayer p(out);
    p.play(Signal::SUCCESS, t);
    TEST_ASSERT_EQUAL_UINT32(3000, p.update(t));
    t += 2999;
    p.update(t);
    t += 1;
    TEST_ASSERT_EQUAL_UINT32(SignalPlayer::IDLE, p.update(t));
    TEST_ASSERT_EQUAL_UINT32(3, out.log.size());
    TEST_ASSERT_EQUAL_CHAR('S', out.log[0].kind);
    TEST_ASSERT_EQUAL_CHAR('1', out.log[1].kind);
    TEST_ASSERT_EQUAL_UINT32(1000, out.log[1].t);
    TEST_ASSERT_EQUAL_CHAR('0', out.log[2].kind);
    TEST_ASSERT_EQUAL_UINT32(4000, out.log[2].t);
}

// ---- successful enrollment

static void test_enroll_normal_end_to_end(void)
{
    rig->store.recordFailure(rig->clock.uptime);
    rig->store.recordFailure(rig->clock.uptime); // two earlier failures: success resets the counter (7.4)
    rig->entropy.ids.push_back(0);               // a 0 draw is redrawn
    rig->entropy.ids.push_back(0x1A2B3C4D);
    Phone cl;
    cl.label = "Pixel 8 test";
    arm();
    kynoplan_gnss_v0_AuthorizationStatus s = status();
    TEST_ASSERT_EQUAL(kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_ARMED, s.enrollment_state);
    TEST_ASSERT_EQUAL_UINT32(0, s.enrollment_id);
    beginOk(cl);
    TEST_ASSERT_EQUAL_UINT32(0x1A2B3C4D, cl.enrollmentId);
    s = status();
    TEST_ASSERT_EQUAL(kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_WAITING_FOR_REVEAL, s.enrollment_state);
    TEST_ASSERT_EQUAL_UINT32(cl.enrollmentId, s.enrollment_id);

    revealOk(cl);
    // The code shown is the one the client computes; one full cycle of it from the Reveal.
    const uint32_t t0 = now();
    ComparisonCode code = comparisonCode(cl.key.pub, rig->device.pub, cl.sasNonce, cl.deviceNonce, false);
    const uint32_t cycle = 6000 + 600 * (code.first + code.second);
    runFor(cycle);
    TEST_ASSERT_TRUE(ledAt(t0));                                                          // the marker
    TEST_ASSERT_EQUAL_UINT32(code.first + code.second + 1, ledEdgeCount(t0, cycle, '1')); // blinks + next marker
    TEST_ASSERT_TRUE(ledAt(t0 + 1499));
    TEST_ASSERT_FALSE(ledAt(t0 + 1500));
    TEST_ASSERT_EQUAL_UINT32(code.first, ledEdgeCount(t0, 2500 + 600 * code.first - 1, '1'));

    confirm(cl);
    TEST_ASSERT_FALSE(ledAt(now())); // the code stops
    feed(completeFrame(cl));
    const uint32_t tDone = now();
    kynoplan_gnss_v0_EnrollmentResult r = result();
    TEST_ASSERT_TRUE(r.ok);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v0_ErrorCode_ERROR_NONE, r.error);
    TEST_ASSERT_EQUAL_UINT32(8, r.key_id.size);
    TEST_ASSERT_EQUAL_MEMORY(cl.key.keyId, r.key_id.bytes, 8);
    uint8_t deviceId[8];
    shortKeyId(rig->device.pub, deviceId);
    TEST_ASSERT_EQUAL_UINT32(8, r.device_id.size);
    TEST_ASSERT_EQUAL_MEMORY(deviceId, r.device_id.bytes, 8);
    TEST_ASSERT_EQUAL_UINT32(1, r.slots_used);
    TEST_ASSERT_EQUAL_UINT32(4, r.slots_total);
    TEST_ASSERT_EQUAL_UINT32(64, r.device_signature.size);
    uint8_t e[ENROLL_TRANSCRIPT_MAX], msg[ENROLL_DEVICE_MESSAGE_MAX];
    size_t n = enrollDeviceMessage(e, transcriptOf(cl, e), cl.signature, msg);
    TEST_ASSERT_TRUE_MESSAGE(crypto::ecdsaVerify(rig->device.pub, msg, n, r.device_signature.bytes), "device signature");

    const EnrollmentSlot *slot = rig->store.find(cl.key.keyId);
    TEST_ASSERT_NOT_NULL(slot);
    TEST_ASSERT_EQUAL_MEMORY(cl.key.pub, slot->clientPublicKey, 65);
    TEST_ASSERT_EQUAL_UINT32(12, slot->labelLen);
    TEST_ASSERT_EQUAL_MEMORY("Pixel 8 test", slot->label, 12);
    TEST_ASSERT_EQUAL_UINT32(1750000000u, slot->enrolledUnixS);
    TEST_ASSERT_EQUAL_UINT32(0, failures());
    TEST_ASSERT_EQUAL(Enrollment::State::IDLE, state());

    // Success: 3 s on with a SHORT pulse; the button is ButtonThread's again; status back to NONE.
    runFor(3100);
    std::vector<SignalEvent> ev = signalFrom(tDone, 'S', 3100);
    TEST_ASSERT_TRUE(ledAt(tDone));
    TEST_ASSERT_EQUAL_UINT32(2, ev.size());
    TEST_ASSERT_EQUAL_CHAR('S', ev[0].kind);
    TEST_ASSERT_EQUAL_UINT32(0, ev[0].t);
    TEST_ASSERT_EQUAL_CHAR('0', ev[1].kind);
    TEST_ASSERT_EQUAL_UINT32(3000, ev[1].t);
    TEST_ASSERT_FALSE(button(true));
    TEST_ASSERT_FALSE(button(false));
    s = status();
    TEST_ASSERT_EQUAL(kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_NONE, s.enrollment_state);
    TEST_ASSERT_EQUAL_UINT32(0, s.enrollment_id);
    TEST_ASSERT_EQUAL_UINT32(1, s.slots_used);
}

// replace_all with all four slots used: allowed, and on success only the new key is left (6.5).
static void test_enroll_replace_all_with_full_store_leaves_only_new_key(void)
{
    KeyPair old[4];
    for (auto &k : old) {
        k.generate();
        enrollSlot(k);
    }
    Phone cl;
    cl.label = "";
    cl.replaceAll = true;
    armReplaceAll();
    kynoplan_gnss_v0_AuthorizationStatus s = status();
    TEST_ASSERT_EQUAL(kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_ARMED, s.enrollment_state);
    TEST_ASSERT_TRUE(s.armed_for_replace_all);
    beginOk(cl);
    TEST_ASSERT_FALSE(status().armed_for_replace_all); // only while ARMED
    revealOk(cl);
    confirm(cl);
    feed(completeFrame(cl));
    kynoplan_gnss_v0_EnrollmentResult r = result();
    TEST_ASSERT_TRUE(r.ok);
    TEST_ASSERT_EQUAL_UINT32(1, r.slots_used);
    TEST_ASSERT_EQUAL_UINT32(1, rig->store.slotsUsed());
    TEST_ASSERT_NOT_NULL(rig->store.find(cl.key.keyId));
    for (auto &k : old)
        TEST_ASSERT_NULL(rig->store.find(k.keyId));
}

// Review IMP-004 (SPEC 6.5): a live session whose own key a replace_all enrollment revokes ends as a self-revoke does,
// right after the EnrollmentResult went out: nothing else is sent, and its next envelope is dropped silently.
// Control: a normal enrollment revokes nothing, so the session stays live and its KeepAlive is acked.
static void test_replace_all_revoking_the_session_key_ends_the_session_after_the_result(void)
{
    for (int replaceAll = 0; replaceAll < 2; replaceAll++) {
        freshRig();
        kptest::Client session([](const Bytes &b) { feed(b); },
                               [] {
                                   TEST_ASSERT_FALSE_MESSAGE(rig->transport.sent.empty(), "no frame sent");
                                   Bytes b = rig->transport.sent.front();
                                   rig->transport.sent.pop_front();
                                   return b;
                               });
        EnrollmentSlot s = {};
        memcpy(s.clientPublicKey, session.key.pub, 65);
        memcpy(s.keyId, session.key.keyId, 8);
        TEST_ASSERT_EQUAL(EnrollResult::OK, rig->store.addSlot(s, false));
        session.connect(rig->device.pub);
        TEST_ASSERT_TRUE(rig->engine.sessionLive());

        Phone cl;
        cl.replaceAll = replaceAll != 0;
        if (cl.replaceAll)
            armReplaceAll();
        else
            arm();
        beginOk(cl);
        revealOk(cl);
        confirm(cl);
        feed(completeFrame(cl));
        TEST_ASSERT_TRUE(result().ok); // the result is the only frame sent
        TEST_ASSERT_EQUAL_MESSAGE(!cl.replaceAll, rig->store.find(session.key.keyId) != nullptr, "session key revoked");
        TEST_ASSERT_EQUAL_MESSAGE(!cl.replaceAll, rig->engine.sessionLive(), "session live after the result");
        const kynoplan_gnss_v0_SecureMessage ka = session.msgOf(kynoplan_gnss_v0_SecureMessage_keep_alive_tag);
        if (cl.replaceAll) {
            session.sendSecure(ka);
            expectNothingSent();
        } else {
            TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v0_SecureMessage_ack_tag, session.secureRequest(ka).which_body);
        }
    }
}

// The ABORTED/EXPIRED status is shown for 60 s after the end (59 999 still, 60 000 NONE), or until the next arming.
static void test_ended_status_60s_or_until_next_arming(void)
{
    Phone cl;
    arm();
    beginOk(cl);
    rig->engine.onLinkEvent(true);
    const uint32_t t0 = now();
    runFor(59999);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_ABORTED, status().enrollment_state);
    runFor(1);
    TEST_ASSERT_EQUAL_UINT32(t0 + 60000, now());
    TEST_ASSERT_EQUAL(kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_NONE, status().enrollment_state);

    arm();
    runFor(60000);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_EXPIRED, status().enrollment_state);
    arm();
    TEST_ASSERT_EQUAL(kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_ARMED, status().enrollment_state);
}

// Over a whole enrollment and its signals nothing is sent but the answers and the one CONFIRMED push.
static void test_only_the_confirmed_push_is_unprompted(void)
{
    Phone cl;
    arm();
    runFor(5000);
    expectNothingSent();
    beginOk(cl);
    revealOk(cl);
    runFor(20000);
    expectNothingSent();
    confirm(cl);
    runFor(10000);
    expectNothingSent();
    runFor(10000); // the 15 s Complete window ends: counted, but silent
    expectNothingSent();
    TEST_ASSERT_EQUAL_UINT32(1, failures());
}

// The flagged half of the unflagged probe: the mangled names it checks are the real symbols.
static void test_unflagged_probe_symbols_resolve_here(void)
{
    TEST_ASSERT_TRUE(&kpProbeEnrollmentPoll != nullptr);
    TEST_ASSERT_TRUE(&kpProbeGestureSample != nullptr);
    TEST_ASSERT_TRUE(&kpProbeSignalUpdate != nullptr);
}

void setup()
{
    initializeTestEnvironment();
    UNITY_BEGIN();
    RUN_TEST(test_hold_release_window_990_999_1000_1990_1999_2000);
    RUN_TEST(test_tick_at_1000ms_while_held_once);
    RUN_TEST(test_unavailable_device_ignores_the_gesture_completely);
    RUN_TEST(test_holdTwice_4999_switches_to_replace_all_5000_does_not);
    RUN_TEST(test_arming_signals_short_for_normal_long_for_replace_all);
    RUN_TEST(test_button_owned_exactly_from_arming_release_to_attempt_end);
    RUN_TEST(test_escape_hold_3900_aborts_counted_3899_does_not);
    RUN_TEST(test_escape_hold_idle_ignored);
    RUN_TEST(test_abort_arming_timeout_59999_armed_60000_expired);
    RUN_TEST(test_abort_no_reveal_before_arming_deadline);
    RUN_TEST(test_abort_second_begin_busy);
    RUN_TEST(test_abort_reveal_other_enrollment_id);
    RUN_TEST(test_abort_reveal_absent_fields_never_hashed);
    RUN_TEST(test_abort_reveal_wrong_length_refused_by_codec);
    RUN_TEST(test_abort_reveal_commitment_mismatch_key_or_nonce);
    RUN_TEST(test_abort_reveal_commitment_over_begin_label_and_mode);
    RUN_TEST(test_abort_reveal_invalid_point);
    RUN_TEST(test_abort_reveal_enrolled_key_id_collision);
    RUN_TEST(test_reveal_of_the_already_enrolled_key_ends_the_attempt_uncounted);
    RUN_TEST(test_abort_confirmation_timeout_44999_45000);
    RUN_TEST(test_abort_complete_premature_not_confirmed);
    RUN_TEST(test_abort_complete_other_enrollment_id);
    RUN_TEST(test_abort_complete_bad_or_absent_signature);
    RUN_TEST(test_abort_complete_signature_over_other_transcript);
    RUN_TEST(test_abort_complete_storage_failure);
    RUN_TEST(test_abort_complete_window_14999_15000_after_confirmed);
    RUN_TEST(test_deadlines_hold_for_frames_and_button_without_poll);
    RUN_TEST(test_abort_link_events_and_new_connection);
    RUN_TEST(test_begin_not_armed_or_mode_mismatch_keeps_state_and_counts_nothing);
    RUN_TEST(test_begin_slots_full_keeps_arming);
    RUN_TEST(test_begin_without_commitment_malformed_no_state_change);
    RUN_TEST(test_link_events_keep_a_bare_arming);
    RUN_TEST(test_reveal_and_complete_without_attempt_count_nothing);
    RUN_TEST(test_hold_ignored_outside_arming_and_confirmation);
    RUN_TEST(test_attack_begin_inside_holdTwice_gap_not_armed_second_hold_upgrades);
    RUN_TEST(test_normal_begin_refused_4999_accepted_5000_after_arming_release);
    RUN_TEST(test_confirm_needs_press_at_or_after_full_code_shown_earlier_ignored);
    RUN_TEST(test_main_loop_stall_restarts_code_from_marker_and_that_cycle_does_not_count);
    RUN_TEST(test_attacker_begin_after_5s_owner_late_hold_confirms_nothing);
    RUN_TEST(test_press_bound_to_its_attempt_begin_replaced_mid_display);
    RUN_TEST(test_factory_reset_ends_arming_or_attempt_and_confirms_nothing);
    RUN_TEST(test_lockout_refuses_arming_refusal_signal_once_per_10s);
    RUN_TEST(test_lockout_refusal_interval_9999_10000);
    RUN_TEST(test_lockout_refusal_shown_again_2pow31_plus_interval_plus_1ms_later);
    RUN_TEST(test_code_cycle_6000_plus_600_per_blink_7200_to_10800);
    RUN_TEST(test_code_blink_entered_over_50ms_late_restarts_from_marker);
    RUN_TEST(test_success_signal_3s_on_with_short_pulse);
    RUN_TEST(test_enroll_normal_end_to_end);
    RUN_TEST(test_enroll_replace_all_with_full_store_leaves_only_new_key);
    RUN_TEST(test_replace_all_revoking_the_session_key_ends_the_session_after_the_result);
    RUN_TEST(test_ended_status_60s_or_until_next_arming);
    RUN_TEST(test_only_the_confirmed_push_is_unprompted);
    RUN_TEST(test_unflagged_probe_symbols_resolve_here);
    exit(UNITY_END());
}

void loop() {}

#else // !KYNOPLAN_GNSS_STREAM

#include <unity.h>

void setUp(void) {}
void tearDown(void) {}

// Enrollment::poll() lives in Enrollment.cpp, Gesture::sample() in Gesture.cpp, SignalPlayer::update() in Signals.cpp.
static void test_enrollment_not_linked_without_flag(void)
{
    TEST_ASSERT_TRUE_MESSAGE(&kpProbeEnrollmentPoll == nullptr, "Enrollment linked into an unflagged build");
    TEST_ASSERT_TRUE_MESSAGE(&kpProbeGestureSample == nullptr, "Gesture linked into an unflagged build");
    TEST_ASSERT_TRUE_MESSAGE(&kpProbeSignalUpdate == nullptr, "SignalPlayer linked into an unflagged build");
}

void setup()
{
    initializeTestEnvironment();
    UNITY_BEGIN();
    RUN_TEST(test_enrollment_not_linked_without_flag);
    exit(UNITY_END());
}

void loop() {}

#endif // KYNOPLAN_GNSS_STREAM
