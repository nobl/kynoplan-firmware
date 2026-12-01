// Conformance of the KynoPlan GNSS device timers with contract v1.0 fixtures/v1/device_timing_traces.json (kynoplan-protocol
// tag contract-v1.0), part 1: the session_traces (6) and stream_traces (4) tables, replayed byte for byte through
// ProtocolEngine (src/modules/optional/KynoPlanGnss/ProtocolEngine.cpp) with Stream (Stream.cpp), SecureChannel and the
// handshake code. The vectors are the V1_TIMING_* tables of test/support/KpProtocolVectorsV1.h, exported from the tag by
// export_c_v1_vectors.py; regenerate, never edit. release_traces are stage S5 (LinkPolicy) and are not replayed here;
// only the SessionEnded{IDLE} bytes of release trace session_ended_idle are used (see the deviation below).
//
// Contract pinned here:
//  - SPEC 10.4 deadline timers: a window of T ms started at s covers [s, s + T); at s + T it has fired before any frame
//    of that instant is handled. A frame's instant is its ingress stamp: ProtocolEngine::onFrame(..., atMs) runs the
//    timers at atMs and starts new ones (pending handshake, idle timeout, Hello spacing) from atMs, and
//    poll(now, frameQueued, oldestIngressMs) fires deadlines only up to the oldest queued ingress stamp;
//  - session_traces, every step and every field: each input (plaintext Frame, sealed or corrupted envelope, timer, BLE
//    disconnect, BLE want_config restart) at its t_ms, the device draws (session_id, device nonce, device ephemeral key)
//    played back, every output frame byte-exact and in order and nothing else, the envelope result (accept / reject /
//    drop) and every `after` field (pending session id, live session id, handshake failures). Covered by name:
//    handshake_accept_at_9999 (ClientAuth at +9 999 accepted, the idle timer from the ClientAuth),
//    handshake_expired_at_10000 (+10 000 expired first, counted once), session_idle_edges (KeepAlives 29 999 ms apart
//    keep the session, a failed envelope does not restart the timer, +30 000 after the last valid one finds no session),
//    hello_spacing_edges (RATE_LIMITED with retry_after_ms 1000 and 1, a new challenge at +2 000, a ClientAuth for the
//    replaced handshake), handshake_failures_reconnect (three expiries lock the connection until a disconnect) and
//    config_restart_ends_session_and_throttles (want_config ends the session, the pending handshake and the throttles:
//    a Hello 1 001 ms after the last accepted one is challenged). Every V1_TIMING_SESSIONS row is checked: its keys open
//    the SessionEstablished the engine sealed for it;
//  - the same session traces replayed with delivery lag: the main loop takes each frame up to 50 ms after its ingress
//    (never past the next step), polling first at that later clock with the frame still queued; every output and
//    `after` field must be identical. This is what separates the ingress instant from the pop instant;
//  - SPEC 8.8 SessionEnded{IDLE} at the 30 s idle timeout: a push (request_id 0) sealed in the ending session under the
//    next d2c counter, its SecureMessage and padded plaintext equal to the release trace session_ended_idle output
//    (aa02020803), the whole 201-byte frame equal to the fixture session's own seal, sent before the teardown;
//  - stream_traces: all four scenarios (expiry at hand-off 1500 kept / 1501 dropped, StopStream with a pending sample at
//    1500 handed off before STOPPED and at 1501 dropped and counted, the stream whose only sample expires, and the
//    RECEIVER_SILENT cadence edges) with exactly the stream_model epochs, the phone queue free only at each sample
//    event's instant (checked against phone_queue_busy and handoff_delay_ms), every d2c frame byte-exact and in order,
//    and the replay matching produced_samples, heartbeat instants, periods, expected_accounting and client_view;
//  - completeness: each table's rows are counted as they are replayed, so a short export or a skipped row fails.
//
// Deviation from the fixture, reported to the contract (S3): session_traces' notes say timer_events "send nothing", and
// session_idle_edges step t = 90 098 lists no outputs, while SPEC 8.8 / 9.7 and release trace session_ended_idle require
// SessionEnded{IDLE} at the idle timeout. The replay therefore takes exactly one SessionEnded{IDLE} frame first at a step
// whose timer_events include session_idle_timeout (checked as above), then the fixture outputs byte-exact. That is the
// only such step in the six traces (counted).
//
// Regressions guarded: onFrame() judging a frame at the main loop's clock instead of its ingress stamp (fails the lag
// replay at +9 999); poll() expiring a deadline past a queued frame's instant; any deadline off by one (9 999 / 10 000,
// 29 999 / 30 000, 1 999 / 2 000); an expiry counted twice or not at all; a failed envelope restarting the idle timer;
// a config restart keeping the Hello spacing or failure count; a disconnect keeping them; no SessionEnded at the idle
// timeout, one sealed after the teardown (never sent), with a request_id, another reason or counter; the Hello spacing
// started by a refused Hello; the stream expiry, StopStream hand-off and heartbeat edges of the stream traces; a fixture
// row silently skipped.
//
// Without KYNOPLAN_GNSS_STREAM (the default coverage env) the module is not compiled, so this suite runs one case: the
// engine must not be linked (probed through the mangled name of ProtocolEngine::onFrame(), which the flagged suite
// proves resolves). The full suite runs in [env:coverage-kynoplan].
#include "Arduino.h" // declares setup()/loop() with the linkage the framework's main() calls
#include "TestUtil.h"

// kynoplan::ProtocolEngine::onFrame(const uint8_t *, size_t, uint32_t, uint32_t) by its mangled name.
extern "C" void kpProbeEngineOnFrame() __asm__("_ZN8kynoplan14ProtocolEngine7onFrameEPKhmjj") __attribute__((weak));

#if defined(KYNOPLAN_GNSS_STREAM)
#include "UptimeClock.h"
#include "modules/optional/KynoPlanGnss/FrameCodec.h"
#include "modules/optional/KynoPlanGnss/ProtocolConstants.h"
#include "modules/optional/KynoPlanGnss/ProtocolEngine.h"
#include "modules/optional/KynoPlanGnss/SecureChannel.h"
#include <cstdio>
#include <cstring>
#include <deque>
#include <memory>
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
typedef kynoplan_gnss_v1_StreamSample Sample;
typedef std::vector<uint8_t> Bytes;

constexpr uint32_t BASE_MS = 500000; // trace t_ms 0 = device_ms 500000 (stream traces: device_ms = 500000 + t_ms)
constexpr int64_t FIX_UTC_AT_0 = INT64_C(1780308000000); // 2026-06-01T10:00:00Z + t_ms
constexpr uint32_t EPOCH_COUNTER_AT_0 = 100;             // assembler epochs since boot before stream epoch_counter 1
constexpr uint32_t LAG_MS = 50;                          // delivery lag of the lagged session replay

template <typename T, size_t N> constexpr size_t countOf(const T (&)[N])
{
    return N;
}

void expectBytes(const uint8_t *got, size_t gotLen, KpV1Bytes want, const char *what)
{
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(want.size, gotLen, what);
    TEST_ASSERT_EQUAL_MEMORY_MESSAGE(want.data, got, want.size, what);
}

void setTime(uint32_t tMs)
{
    Time::setTestMillis(BASE_MS + tMs);
}

class MemStorage : public EnrollmentStorage
{
  public:
    Bytes data;
    bool exists = false;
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

// Clock::nowMs() and monotonicMs() as the glue reads them, both from the test clock.
struct TraceClock : Clock {
    uint32_t nowMs() override { return Time::getMillis(); }
    uint32_t monotonicMs() override { return (uint32_t)Time::getMillisMonotonic(); }
    uint32_t uptimeS() override { return 1; }
    uint32_t unixTimeS() override { return 0; }
};

// The device draws in the engine's order: the 4-byte draw is the session_id (or, once queued, the stream_id), the
// 16-byte draw the device nonce, then the ephemeral key pair.
struct ScriptedEntropy : Entropy {
    uint32_t sessionId = 0;
    const uint8_t *deviceNonce = nullptr;
    const uint8_t *ephPriv = nullptr;
    const uint8_t *ephPub = nullptr;
    uint32_t streamId = 0;
    int streamDraws = 0;
    bool random(uint8_t *out, size_t n) override
    {
        if (n == 4) {
            const uint32_t v = streamId ? streamId : sessionId;
            streamDraws += streamId ? 1 : 0;
            streamId = 0;
            out[0] = v >> 24;
            out[1] = v >> 16;
            out[2] = v >> 8;
            out[3] = v;
            return true;
        }
        TEST_ASSERT_EQUAL_UINT32(NONCE_BYTES, n);
        TEST_ASSERT_NOT_NULL(deviceNonce);
        memcpy(out, deviceNonce, n);
        return true;
    }
    bool ephemeralKeyPair(uint8_t priv[32], uint8_t pub[65]) override
    {
        TEST_ASSERT_NOT_NULL(ephPriv);
        memcpy(priv, ephPriv, 32);
        memcpy(pub, ephPub, 65);
        return true;
    }
};

struct TraceTransport : PhoneTransport {
    std::deque<Bytes> sent;
    bool gated = false; // stream traces: the phone queue is occupied except while `open`
    bool open = false;
    bool linkUp() override { return true; }
    bool queueEmpty() override { return !gated || open; }
    bool sendFrame(const uint8_t *frame, size_t len) override
    {
        sent.emplace_back(frame, frame + len);
        return true;
    }
    uint32_t nodeNum() override { return 1; }
};

struct AvailableStatus : DeviceStatus {
    Availability availability() override { return kynoplan_gnss_v1_Availability_AVAILABILITY_AVAILABLE; }
};

struct NoSignals : SignalOutput {
    void haptic(HapticCue) override {}
};

// The fixture identity with the fixture client enrolled through the store.
struct Device {
    MemStorage storage;
    EnrollmentStore store{storage};
    TraceClock clock;
    ScriptedEntropy entropy;
    TraceTransport transport;
    AvailableStatus status;
    NoSignals signals;
    ProtocolEngine engine{store, clock, entropy, transport, status, signals};
    uint32_t connGen = 1;

    Device(KpV1Bytes idPriv, KpV1Bytes idPub, KpV1Bytes clientPub)
    {
        TEST_ASSERT_EQUAL_UINT32(32, idPriv.size);
        TEST_ASSERT_EQUAL_UINT32(PUBLIC_KEY_BYTES, idPub.size);
        TEST_ASSERT_EQUAL_UINT32(PUBLIC_KEY_BYTES, clientPub.size);
        TEST_ASSERT_EQUAL(LoadStatus::MISSING, store.load(1));
        TEST_ASSERT_EQUAL(EnrollResult::OK, store.setIdentity(idPriv.data, idPub.data));
        EnrollmentSlot slot = {};
        memcpy(slot.clientPublicKey, clientPub.data, PUBLIC_KEY_BYTES);
        shortKeyId(slot.clientPublicKey, slot.keyId);
        TEST_ASSERT_EQUAL(EnrollResult::OK, store.addSlot(slot, false));
        TEST_ASSERT_TRUE(engine.begin());
    }
    // A frame at its ingress instant BASE_MS + tMs.
    void feed(KpV1Bytes b, uint32_t tMs) { engine.onFrame(b.data, b.size, connGen, BASE_MS + tMs); }
    Bytes take(const char *what)
    {
        TEST_ASSERT_FALSE_MESSAGE(transport.sent.empty(), what);
        Bytes b = transport.sent.front();
        transport.sent.pop_front();
        return b;
    }
};

const KpV1TestKey &timingKey(const char *name)
{
    for (const auto &k : V1_TIMING_KEYS)
        if (strcmp(k.name, name) == 0)
            return k;
    TEST_FAIL_MESSAGE(name);
    return V1_TIMING_KEYS[0];
}

const KpV1MirrorTestKey &mirrorKey(const char *name)
{
    for (const auto &k : V1_TEST_KEYS)
        if (strcmp(k.name, name) == 0)
            return k;
    TEST_FAIL_MESSAGE(name);
    return V1_TEST_KEYS[0];
}

// SPEC 8.8 SessionEnded{IDLE} as the release trace session_ended_idle carries it (the only fixture bytes of it).
const KpV1ReleaseOutput &sessionEndedIdleFixture()
{
    for (const auto &o : V1_RELEASE_OUTPUTS) {
        SecureMessage m;
        o.decrypted(m);
        if (strcmp(V1_RELEASE_TRACES[V1_RELEASE_STEPS[o.step].trace].name, "session_ended_idle") == 0 &&
            m.which_body == kynoplan_gnss_v1_SecureMessage_session_ended_tag &&
            m.body.session_ended.reason == kynoplan_gnss_v1_SessionEndReason_SESSION_END_REASON_IDLE)
            return o;
    }
    TEST_FAIL_MESSAGE("release trace session_ended_idle: no SessionEnded{IDLE} output");
    return V1_RELEASE_OUTPUTS[0];
}

Frame decodeFrameBytes(const Bytes &b, const char *what)
{
    Frame f;
    RejectStage why = RejectStage::NONE;
    TEST_ASSERT_TRUE_MESSAGE(decodeFrame(b.data(), b.size(), f, why), what);
    return f;
}

// ---- session_traces

struct SessionReplay {
    uint32_t index;
    const KpV1TimingSessionTrace &tr;
    uint32_t lag; // 0: every frame handled at its arrival, no poll before it
    std::unique_ptr<Device> d;
    uint64_t lastD2c = 0; // the last d2c counter output in the current session
    uint32_t clockMs = 0;
    size_t steps = 0, outputs = 0, sessions = 0, idleNotices = 0;
    char what[160];

    SessionReplay(uint32_t i, uint32_t lagMs) : index(i), tr(V1_TIMING_SESSION_TRACES[i]), lag(lagMs)
    {
        d.reset(new Device(timingKey(tr.deviceKey).privateScalar, timingKey(tr.deviceKey).publicKey,
                           timingKey(tr.clientKey).publicKey));
    }

    void advanceClock(uint32_t tMs)
    {
        TEST_ASSERT_TRUE_MESSAGE(tMs >= clockMs, "the replay clock never runs backwards");
        clockMs = tMs;
        setTime(tMs);
    }

    const KpV1TimingSession &sessionRow(uint32_t sessionId)
    {
        for (const auto &s : V1_TIMING_SESSIONS)
            if (s.trace == index && s.sessionId == sessionId)
                return s;
        TEST_FAIL_MESSAGE(what);
        return V1_TIMING_SESSIONS[0];
    }

    // The idle timeout's SessionEnded{IDLE} of session sessionId (see the header: not in the fixture's step outputs).
    void expectSessionEndedIdle(uint32_t sessionId)
    {
        const KpV1TimingSession &s = sessionRow(sessionId);
        const KpV1ReleaseOutput &ref = sessionEndedIdleFixture();
        Bytes got = d->take(what);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(SECURE_FRAME_BYTES, got.size(), what);
        // Byte-exact: the fixture session's own seal of the fixture message under the next counter.
        SecureMessage want;
        ref.decrypted(want);
        SecureChannel dev;
        TEST_ASSERT_TRUE(dev.begin(sessionId, s.negotiatedVersion, s.kC2d.data, s.kD2c.data, SecureChannel::Role::DEVICE));
        dev.setCountersForTest(lastD2c + 1, 0);
        uint8_t frame[SECURE_FRAME_BYTES];
        TEST_ASSERT_TRUE(dev.seal(want, frame));
        expectBytes(got.data(), got.size(), KpV1Bytes{frame, sizeof(frame)}, what);
        // And what the client reads: a push, reason IDLE, the fixture SecureMessage and padded plaintext.
        SecureChannel cl;
        TEST_ASSERT_TRUE(cl.begin(sessionId, s.negotiatedVersion, s.kC2d.data, s.kD2c.data, SecureChannel::Role::CLIENT));
        cl.setCountersForTest(1, lastD2c);
        Frame f = decodeFrameBytes(got, what);
        TEST_ASSERT_EQUAL_UINT64_MESSAGE(lastD2c + 1, f.body.secure.counter, what);
        SecureMessage m;
        RejectStage why = RejectStage::NONE;
        TEST_ASSERT_TRUE_MESSAGE(cl.open(f, m, why), rejectStageName(why));
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, m.request_id, what);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_SecureMessage_session_ended_tag, m.which_body, what);
        TEST_ASSERT_EQUAL_MESSAGE(kynoplan_gnss_v1_SessionEndReason_SESSION_END_REASON_IDLE, m.body.session_ended.reason, what);
        uint8_t enc[MAX_SECURE_MESSAGE_BYTES];
        size_t len = 0;
        TEST_ASSERT_TRUE(encodeSecureMessage(m, enc, sizeof(enc), len));
        expectBytes(enc, len, ref.secureMessage, what);
        uint8_t padded[PLAINTEXT_BYTES];
        TEST_ASSERT_TRUE(padMessage(enc, len, padded));
        expectBytes(padded, sizeof(padded), ref.paddedPlaintext, what);
        lastD2c++;
        idleNotices++;
    }

    void step(uint32_t i, uint32_t nextTMs)
    {
        const KpV1TimingStep &s = V1_TIMING_STEPS[i];
        snprintf(what, sizeof(what), "%s%s step %u (t=%u): %s", tr.name, lag ? " (lagged)" : "", (unsigned)(i - tr.firstStep),
                 (unsigned)s.tMs, s.note);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(index, s.trace, what);
        bool idleTimeout = false;
        for (size_t k = 0; k < s.timerEventsCount; k++) {
            const char *ev = s.timerEvents[k];
            TEST_ASSERT_TRUE_MESSAGE(strcmp(ev, "handshake_expired") == 0 || strcmp(ev, "session_idle_timeout") == 0, ev);
            if (strcmp(ev, "handshake_expired") == 0)
                TEST_ASSERT_NOT_EQUAL_MESSAGE(0, d->engine.pendingSessionIdForTest(), what);
            idleTimeout |= strcmp(ev, "session_idle_timeout") == 0;
        }
        const uint32_t liveBefore = d->engine.sessionIdForTest();
        TEST_ASSERT_TRUE_MESSAGE(!idleTimeout || liveBefore != 0, what);
        const bool isFrame = s.event == KP_V1_TIMING_EVENT_FRAME || s.event == KP_V1_TIMING_EVENT_ENVELOPE;
        const uint32_t delay = isFrame && lag ? (nextTMs - s.tMs < lag ? nextTMs - s.tMs : lag) : 0;
        advanceClock(s.tMs + delay);
        if (s.hasDraws) {
            const KpV1TestKey &eph = timingKey(s.drawDeviceEphemeralKey);
            d->entropy.sessionId = s.drawSessionId;
            d->entropy.deviceNonce = s.drawDeviceNonce.data;
            d->entropy.ephPriv = eph.privateScalar.data;
            d->entropy.ephPub = eph.publicKey.data;
        }
        switch (s.event) {
        case KP_V1_TIMING_EVENT_FRAME:
        case KP_V1_TIMING_EVENT_ENVELOPE:
            TEST_ASSERT_TRUE_MESSAGE(s.inputFrame.size > 0, what);
            if (delay) // the main loop reaches the frame late: it polls first, with the frame still queued
                d->engine.poll(BASE_MS + s.tMs + delay, true, BASE_MS + s.tMs);
            d->feed(s.inputFrame, s.tMs);
            break;
        case KP_V1_TIMING_EVENT_TIMER:
            d->engine.poll(BASE_MS + s.tMs, false, 0);
            break;
        case KP_V1_TIMING_EVENT_BLE_DISCONNECT: // the link is gone; the next frame is on a new connection
            d->engine.onLinkEvent(ProtocolEngine::LinkEvent::NEW_CONNECTION);
            d->connGen++;
            break;
        case KP_V1_TIMING_EVENT_BLE_CONFIG_RESTART:
            d->engine.onLinkEvent(ProtocolEngine::LinkEvent::CONFIG_RESTART);
            break;
        default:
            TEST_FAIL_MESSAGE(what);
        }
        if (idleTimeout)
            expectSessionEndedIdle(liveBefore);
        for (uint32_t o = s.firstOutput; o < s.firstOutput + s.outputCount; o++) {
            const KpV1Output &out = V1_TIMING_OUTPUTS[o];
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(i, out.step, what);
            TEST_ASSERT_EQUAL_MESSAGE(KP_V1_TRANSPORT_BLE, out.transport, what);
            Bytes got = d->take(what);
            expectBytes(got.data(), got.size(), out.frame, what);
            if (out.secure)
                lastD2c = out.counter;
            outputs++;
        }
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, d->transport.sent.size(), what); // nothing beyond the fixture's outputs
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(s.afterPendingSessionId, d->engine.pendingSessionIdForTest(), what);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(s.afterSessionId, d->engine.sessionIdForTest(), what);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(s.afterHandshakeFailures, d->engine.helloFailuresForTest(), what);
        if (s.result) {
            TEST_ASSERT_EQUAL_MESSAGE(KP_V1_TIMING_EVENT_ENVELOPE, s.event, what);
            const char *stage = rejectStageName(d->engine.lastRejectStage());
            if (strcmp(s.result, "accept") == 0)
                TEST_ASSERT_EQUAL_MESSAGE(RejectStage::NONE, d->engine.lastRejectStage(), what);
            else if (strcmp(s.result, "drop") == 0)
                TEST_ASSERT_EQUAL_STRING_MESSAGE("session_check", stage, what);
            else
                TEST_ASSERT_TRUE_MESSAGE(strcmp(s.result, "reject") == 0 && d->engine.lastRejectStage() != RejectStage::NONE &&
                                             d->engine.lastRejectStage() != RejectStage::SESSION_CHECK,
                                         what);
        }
        steps++;
    }

    // Every session row of the trace: its fixture keys open the SessionEstablished (d2c counter 1) the engine sealed.
    void checkSessions()
    {
        for (const auto &s : V1_TIMING_SESSIONS) {
            if (s.trace != index)
                continue;
            snprintf(what, sizeof(what), "%s session %s", tr.name, s.name);
            const KpV1Output *est = nullptr;
            for (const auto &o : V1_TIMING_OUTPUTS) {
                if (!o.secure || o.counter != 1 || V1_TIMING_STEPS[o.step].trace != index)
                    continue;
                Frame f = decodeFrameBytes(Bytes(o.frame.data, o.frame.data + o.frame.size), what);
                if (f.body.secure.session_id == s.sessionId)
                    est = &o;
            }
            TEST_ASSERT_NOT_NULL_MESSAGE(est, what);
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(PROTOCOL_VERSION, s.negotiatedVersion, what);
            SecureChannel cl;
            TEST_ASSERT_TRUE(cl.begin(s.sessionId, s.negotiatedVersion, s.kC2d.data, s.kD2c.data, SecureChannel::Role::CLIENT));
            Frame f = decodeFrameBytes(Bytes(est->frame.data, est->frame.data + est->frame.size), what);
            SecureMessage m;
            RejectStage why = RejectStage::NONE;
            TEST_ASSERT_TRUE_MESSAGE(cl.open(f, m, why), rejectStageName(why));
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_SecureMessage_session_established_tag, m.which_body, what);
            sessions++;
        }
    }

    void run()
    {
        TEST_ASSERT_TRUE(tr.synthetic);
        for (uint32_t i = tr.firstStep; i < tr.firstStep + tr.stepCount; i++) {
            const uint32_t next = i + 1 < tr.firstStep + tr.stepCount ? V1_TIMING_STEPS[i + 1].tMs : V1_TIMING_STEPS[i].tMs + lag;
            step(i, next);
        }
        checkSessions();
    }
};

struct SessionTotals {
    size_t steps = 0, outputs = 0, sessions = 0, idleNotices = 0;
};

SessionTotals replaySessionTraces(uint32_t lag)
{
    SessionTotals t;
    for (uint32_t i = 0; i < countOf(V1_TIMING_SESSION_TRACES); i++) {
        Time::resetMonotonicForTests();
        std::unique_ptr<SessionReplay> r(new SessionReplay(i, lag));
        r->run();
        t.steps += r->steps;
        t.outputs += r->outputs;
        t.sessions += r->sessions;
        t.idleNotices += r->idleNotices;
    }
    Time::useRealClock();
    return t;
}

// ---- stream_traces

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

// Same canonical encoding (3.6a) inside SecureMessage.sample: every field equal, optional presence included.
bool sameSample(const Sample &a, const Sample &b)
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

// The fixtures' client_view model (SPEC 9.3): NEW_FIX sets fix state, last fix time and position; NO_FIX only the fix
// state; RECEIVER_SILENT changes nothing.
struct ClientModel {
    const char *fixState = nullptr;
    bool hasLastFix = false;
    uint64_t lastFix = 0;
    bool hasPosition = false;
    int32_t lat = 0;
    int32_t lon = 0;

    bool apply(const Sample &s)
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

GnssEpoch epochOf(const Sample &s, uint32_t epochCounter, uint32_t deviceMs, int64_t fixUtcMs, bool valid)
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

uint32_t handshakeIndex(const char *name)
{
    for (uint32_t i = 0; i < countOf(V1_HANDSHAKES); i++)
        if (strcmp(V1_HANDSHAKES[i].name, name) == 0)
            return i;
    TEST_FAIL_MESSAGE(name);
    return 0;
}

const KpV1MirrorFrameVector &handshakeFrame(uint32_t vector, const char *name)
{
    for (const auto &f : V1_MIRROR_HANDSHAKE_FRAMES)
        if (f.vector == vector && strcmp(f.name, name) == 0)
            return f;
    TEST_FAIL_MESSAGE(name);
    return V1_MIRROR_HANDSHAKE_FRAMES[0];
}

// One stream trace on the test clock: the receiver delivers exactly the stream_model epochs (plus a fix at t = 0 when
// the STARTING status reports a receiver state); the main loop polls when poll() asks and after every frame; the phone
// queue is occupied except at each sample event's instant, so production time (epochs, heartbeats) and hand-off time
// (age_ms) are both the fixture's.
struct StreamReplay {
    uint32_t index;
    const KpV1TimingStreamTrace &tr;
    std::unique_ptr<Device> d;
    std::vector<const KpV1TimingStreamEvent *> evs;
    bool preStreamEpoch = false;
    Sample firstFix = kynoplan_gnss_v1_StreamSample_init_zero;
    uint32_t nowT = 0, nextPollT = 0;
    bool started = false;
    std::vector<Sample> received;           // the samples of the d2c events the client received, in order
    std::vector<uint32_t> sampleEventTimes; // the instants of the queue-gated hand-offs
    std::vector<KpV1TimingStreamPeriod> periods;
    kynoplan_gnss_v1_StreamStatus stopped = kynoplan_gnss_v1_StreamStatus_init_zero;
    bool haveStopped = false;
    uint32_t startT = 0, stopT = 0;
    char what[128];
    size_t sessionsReplayed = 0, epochsFed = 0, samplesReplayed = 0, heartbeatsChecked = 0, periodsChecked = 0, viewsChecked = 0,
           busyChecked = 0, accountingChecked = 0;

    explicit StreamReplay(uint32_t i) : index(i), tr(V1_TIMING_STREAM_TRACES[i])
    {
        d.reset(new Device(mirrorKey("device_identity").privateScalar, mirrorKey("device_identity").publicKey,
                           mirrorKey("client_static").publicKey));
        d->transport.gated = true;
        for (const auto &e : V1_TIMING_STREAM_EVENTS)
            if (e.trace == i)
                evs.push_back(&e);
        bool seenStarting = false, seenFix = false;
        for (const auto *e : evs) {
            SecureMessage m;
            e->decrypted(m);
            if (!seenStarting && m.which_body == kynoplan_gnss_v1_SecureMessage_stream_status_tag &&
                m.body.stream_status.state == kynoplan_gnss_v1_StreamState_STREAM_STATE_STARTING) {
                seenStarting = true;
                preStreamEpoch = m.body.stream_status.receiver_state != kynoplan_gnss_v1_ReceiverState_RECEIVER_STATE_UNKNOWN;
            }
        }
        for (const auto &p : V1_TIMING_STREAM_SAMPLES) {
            if (p.trace != i || seenFix)
                continue;
            p.sample(firstFix);
            seenFix = firstFix.kind == kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NEW_FIX;
        }
        TEST_ASSERT_TRUE_MESSAGE(seenStarting && seenFix, tr.name);
    }

    // The fix fields of stream epoch ep: its produced sample's where it was selected, otherwise the first fix's.
    GnssEpoch epochFor(const KpV1TimingStreamEpoch &ep)
    {
        const bool valid = strcmp(ep.kind, "NEW_FIX") == 0;
        Sample s = firstFix;
        bool found = false;
        for (const auto &p : V1_TIMING_STREAM_SAMPLES) {
            if (p.trace != index)
                continue;
            Sample c;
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
            TEST_ASSERT_EQUAL_UINT32(BASE_MS + ep.tMs, s.device_ms);
        }
        return epochOf(s, EPOCH_COUNTER_AT_0 + ep.epochCounter, BASE_MS + ep.tMs, (int64_t)ep.fixUtcMs, valid);
    }

    void pollBusy(uint32_t ms)
    {
        const size_t before = d->transport.sent.size();
        const uint32_t next = d->engine.poll(BASE_MS + ms, false, 0);
        snprintf(what, sizeof(what), "%s: sent while the phone queue is busy, t=%u", tr.name, (unsigned)ms);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(before, d->transport.sent.size(), what);
        nextPollT = ms + (next ? next : 1);
    }

    void advanceTo(uint32_t t)
    {
        for (uint32_t ms = started ? nowT + 1 : 0; ms <= t; ms++) {
            setTime(ms);
            if (ms == 0 && preStreamEpoch)
                d->engine.onEpoch(epochOf(firstFix, EPOCH_COUNTER_AT_0, BASE_MS, FIX_UTC_AT_0, true));
            for (const auto &ep : V1_TIMING_STREAM_EPOCHS)
                if (ep.trace == index && ep.tMs == ms) {
                    d->engine.onEpoch(epochFor(ep));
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
        const KpV1TimingSession *ts = nullptr;
        for (const auto &s : V1_TIMING_STREAM_SESSIONS)
            if (s.trace == index && strcmp(s.name, "A") == 0)
                ts = &s;
        TEST_ASSERT_NOT_NULL(ts);
        const uint32_t hi = handshakeIndex(ts->handshake);
        const KpV1MirrorHandshake &v = V1_HANDSHAKES[hi];
        TEST_ASSERT_EQUAL_UINT32(ts->sessionId, v.sessionId);
        TEST_ASSERT_EQUAL_UINT32(PROTOCOL_VERSION, ts->negotiatedVersion);
        expectBytes(v.kC2d.data, v.kC2d.size, ts->kC2d, "trace session k_c2d = handshake k_c2d");
        expectBytes(v.kD2c.data, v.kD2c.size, ts->kD2c, "trace session k_d2c = handshake k_d2c");
        d->entropy.sessionId = v.sessionId;
        d->entropy.deviceNonce = v.deviceNonce.data;
        d->entropy.ephPriv = mirrorKey(v.deviceEphemeralKey).privateScalar.data;
        d->entropy.ephPub = mirrorKey(v.deviceEphemeralKey).publicKey.data;
        d->engine.setDeviceVersionMaxForTest(v.deviceVersionMax);
        d->feed(handshakeFrame(hi, "client_hello").frame, nowT);
        Bytes dc = d->take(v.name);
        expectBytes(dc.data(), dc.size(), handshakeFrame(hi, "device_challenge").frame, v.name);
        d->feed(handshakeFrame(hi, "client_auth").frame, nowT);
        TEST_ASSERT_TRUE_MESSAGE(d->engine.sessionLive(), v.name);
        sessionsReplayed++;
    }

    void expectNext(const KpV1TimingStreamEvent &ev)
    {
        Bytes got = d->take(what);
        expectBytes(got.data(), got.size(), ev.frame, what); // received = false frames too: the loss is in transport
        SecureMessage m;
        ev.decrypted(m);
        if (m.which_body == kynoplan_gnss_v1_SecureMessage_sample_tag && ev.received)
            received.push_back(m.body.sample);
        if (m.which_body == kynoplan_gnss_v1_SecureMessage_stream_status_tag &&
            m.body.stream_status.state == kynoplan_gnss_v1_StreamState_STREAM_STATE_STOPPED) {
            stopped = m.body.stream_status;
            haveStopped = true;
        }
    }

    // A request is handled at its own t_ms; the frames it causes are the following d2c events up to its response (the
    // first with its request_id): StopStream hands off a pending sample before STOPPED. A KeepAlive while streaming
    // causes none.
    void request(size_t &i)
    {
        const KpV1TimingStreamEvent &ev = *evs[i];
        SecureMessage m;
        ev.decrypted(m);
        advanceTo(ev.tMs);
        size_t last = i;
        for (size_t j = i + 1; j < evs.size() && evs[j]->dir == 2; j++) {
            SecureMessage r;
            evs[j]->decrypted(r);
            if (m.request_id != 0 && r.request_id == m.request_id) {
                last = j;
                break;
            }
        }
        const bool start = m.which_body == kynoplan_gnss_v1_SecureMessage_start_stream_tag;
        const bool fresh = start && !d->engine.wantsReceiverAwake();
        if (fresh) {
            TEST_ASSERT_TRUE_MESSAGE(last > i, what);
            SecureMessage reply;
            evs[last]->decrypted(reply);
            d->entropy.streamId = reply.body.stream_status.stream_id; // scripted stream_id
            startT = ev.tMs;
        }
        if (m.which_body == kynoplan_gnss_v1_SecureMessage_stop_stream_tag)
            stopT = ev.tMs;
        const int draws = d->entropy.streamDraws;
        d->feed(ev.frame, ev.tMs);
        TEST_ASSERT_EQUAL_INT_MESSAGE(draws + (fresh ? 1 : 0), d->entropy.streamDraws, what);
        for (size_t j = i + 1; j <= last; j++)
            expectNext(*evs[j]);
        if (last > i) {
            SecureMessage reply;
            evs[last]->decrypted(reply);
            const bool accepted = reply.which_body == kynoplan_gnss_v1_SecureMessage_stream_status_tag;
            if (accepted && (start || m.which_body == kynoplan_gnss_v1_SecureMessage_set_stream_rate_tag))
                periods.push_back(KpV1TimingStreamPeriod{
                    index, ev.tMs, start ? m.body.start_stream.requested_period_ms : m.body.set_stream_rate.requested_period_ms});
            i = last;
        }
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, d->transport.sent.size(), what);
        TEST_ASSERT_TRUE_MESSAGE(d->engine.sessionLive(), what);
        pollBusy(ev.tMs); // the glue polls after every frame
    }

    void run()
    {
        TEST_ASSERT_TRUE(evs.size() > 0);
        for (size_t i = 0; i < evs.size(); i++) {
            const KpV1TimingStreamEvent &ev = *evs[i];
            SecureMessage m;
            ev.decrypted(m);
            snprintf(what, sizeof(what), "%s event %u (t=%u, counter %u)", tr.name, (unsigned)i, (unsigned)ev.tMs,
                     (unsigned)ev.counter);
            if (ev.dir == 1) {
                request(i);
                continue;
            }
            advanceTo(ev.tMs);
            if (m.which_body == kynoplan_gnss_v1_SecureMessage_session_established_tag) {
                handshakeA();
            } else {
                TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_SecureMessage_sample_tag, m.which_body, what);
                d->transport.open = true; // the phone queue drains: the pending sample is sealed now
                const uint32_t next = d->engine.poll(BASE_MS + ev.tMs, false, 0);
                d->transport.open = false;
                nextPollT = ev.tMs + (next ? next : 1);
                sampleEventTimes.push_back(ev.tMs);
            }
            expectNext(ev);
        }
        snprintf(what, sizeof(what), "%s: frames beyond the trace", tr.name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, d->transport.sent.size(), what);
    }

    bool busyAt(uint32_t t) const
    {
        for (const auto &b : V1_TIMING_STREAM_QUEUE_BUSY)
            if (b.trace == index && t >= b.fromTMs && t < b.toTMs)
                return true;
        return false;
    }

    // stream_model, produced_samples, accounting and client_view against what was replayed.
    void checkModel()
    {
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(tr.startTMs, startT, tr.name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(tr.endTMs, stopT, tr.name);
        // The gated queue is the fixture's: no hand-off inside a busy window, and with a hand-off delay each sample
        // left at the first instant >= its production + delay with the queue free.
        for (const auto &b : V1_TIMING_STREAM_QUEUE_BUSY)
            busyChecked += b.trace == index;
        for (uint32_t t : sampleEventTimes)
            TEST_ASSERT_FALSE_MESSAGE(busyAt(t), tr.name);
        std::vector<uint32_t> heartbeats;
        for (const auto &r : received) {
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(tr.streamId, r.stream_id, tr.name);
            if (r.kind == kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_RECEIVER_SILENT)
                heartbeats.push_back(r.device_ms - BASE_MS);
        }
        for (const auto &p : V1_TIMING_STREAM_SAMPLES) {
            if (p.trace != index)
                continue;
            snprintf(what, sizeof(what), "%s sample seq %u", tr.name, (unsigned)p.seq);
            Sample want;
            p.sample(want);
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(p.seq, want.seq, what);
            const KpV1TimingStreamEvent *match = nullptr;
            for (const auto *e : evs) {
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
                const bool gated = match->tMs != stopT;
                if (tr.hasHandoffDelayMs && gated && want.kind == kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NEW_FIX) {
                    uint32_t t = want.device_ms - BASE_MS + tr.handoffDelayMs;
                    while (busyAt(t))
                        t++;
                    TEST_ASSERT_EQUAL_UINT32_MESSAGE(t, match->tMs, what);
                }
            } else {
                TEST_ASSERT_FALSE_MESSAGE(p.received, what);
                TEST_ASSERT_NOT_NULL_MESSAGE(p.reason, what);
            }
            samplesReplayed++;
        }
        size_t h = 0;
        for (const auto &hb : V1_TIMING_STREAM_HEARTBEATS)
            if (hb.trace == index) {
                TEST_ASSERT_TRUE_MESSAGE(h < heartbeats.size(), tr.name);
                TEST_ASSERT_EQUAL_UINT32_MESSAGE(hb.tMs, heartbeats[h++], tr.name);
            }
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(heartbeats.size(), h, tr.name);
        heartbeatsChecked = h;
        size_t p = 0;
        for (const auto &want : V1_TIMING_STREAM_PERIODS)
            if (want.trace == index) {
                TEST_ASSERT_TRUE_MESSAGE(p < periods.size(), tr.name);
                TEST_ASSERT_EQUAL_UINT32_MESSAGE(want.tMs, periods[p].tMs, tr.name);
                TEST_ASSERT_EQUAL_UINT32_MESSAGE(want.periodMs, periods[p++].periodMs, tr.name);
            }
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(periods.size(), p, tr.name);
        periodsChecked = p;
        ClientModel c;
        size_t v = 0;
        for (const auto &want : V1_TIMING_STREAM_CLIENT_VIEW)
            if (want.trace == index) {
                TEST_ASSERT_TRUE_MESSAGE(v < received.size(), tr.name);
                const Sample &s = received[v++];
                const bool gnss = c.apply(s);
                TEST_ASSERT_EQUAL_UINT32_MESSAGE(want.seq, s.seq, tr.name);
                TEST_ASSERT_EQUAL_STRING_MESSAGE(want.kind, sampleKindName(s.kind), tr.name);
                TEST_ASSERT_EQUAL_MESSAGE(want.gnssData, gnss, tr.name);
                if (want.fixState)
                    TEST_ASSERT_EQUAL_STRING_MESSAGE(want.fixState, c.fixState ? c.fixState : "(null)", tr.name);
                else
                    TEST_ASSERT_NULL_MESSAGE(c.fixState, tr.name);
                TEST_ASSERT_EQUAL_MESSAGE(want.hasLastFixUtcMs, c.hasLastFix, tr.name);
                if (want.hasLastFixUtcMs)
                    TEST_ASSERT_EQUAL_UINT64_MESSAGE(want.lastFixUtcMs, c.lastFix, tr.name);
                TEST_ASSERT_EQUAL_MESSAGE(want.hasLatE7, c.hasPosition, tr.name);
                if (want.hasLatE7) {
                    TEST_ASSERT_EQUAL_INT32_MESSAGE(want.latE7, c.lat, tr.name);
                    TEST_ASSERT_EQUAL_INT32_MESSAGE(want.lonE7, c.lon, tr.name);
                }
            }
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(received.size(), v, tr.name);
        viewsChecked = v;
        // expected_accounting: the client's view of the stream from STARTING, the samples and STOPPED.
        TEST_ASSERT_TRUE_MESSAGE(haveStopped, tr.name);
        for (const auto &a : V1_TIMING_STREAM_ACCOUNTING) {
            if (a.trace != index)
                continue;
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(tr.streamId, a.streamId, tr.name);
            TEST_ASSERT_EQUAL_STRING_MESSAGE("stopped", a.end, tr.name);
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(a.lastSeq, stopped.last_seq, tr.name);
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(a.finalDroppedTotal, stopped.dropped_total, tr.name);
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(a.receivedSeqsCount, received.size(), tr.name);
            for (size_t k = 0; k < a.receivedSeqsCount; k++)
                TEST_ASSERT_EQUAL_UINT32_MESSAGE(a.receivedSeqs[k], received[k].seq, tr.name);
            std::vector<uint32_t> missing;
            for (uint32_t seq = 1; seq <= stopped.last_seq; seq++) {
                bool got = false;
                for (const auto &r : received)
                    got |= r.seq == seq;
                if (!got)
                    missing.push_back(seq);
            }
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(a.missingSeqsCount, missing.size(), tr.name);
            for (size_t k = 0; k < a.missingSeqsCount; k++)
                TEST_ASSERT_EQUAL_UINT32_MESSAGE(a.missingSeqs[k], missing[k], tr.name);
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, a.discardedSeqsCount, tr.name);
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, a.transportLosses, tr.name); // every handed-off frame was received
            TEST_ASSERT_TRUE_MESSAGE(a.accounted, tr.name);
            accountingChecked++;
        }
    }
};
} // namespace

void setUp(void) {}
void tearDown(void)
{
    Time::useRealClock();
}

// Every table of the two replayed parts has its fixture row count, the timers are the firmware's constants, and the
// release traces are counted as present but left to stage S5 (not replayed here).
static void test_timing_tables_complete_and_timers_match_the_firmware(void)
{
    TEST_ASSERT_EQUAL_UINT32(6, countOf(V1_TIMING_SESSION_TRACES));
    TEST_ASSERT_EQUAL_UINT32(4, countOf(V1_TIMING_STREAM_TRACES));
    TEST_ASSERT_EQUAL_UINT32(4, countOf(V1_TIMING_SESSIONS));
    TEST_ASSERT_EQUAL_UINT32(34, countOf(V1_TIMING_STEPS));
    TEST_ASSERT_EQUAL_UINT32(4, countOf(V1_TIMING_STREAM_SESSIONS));
    TEST_ASSERT_TRUE(countOf(V1_RELEASE_TRACES) > 0); // S5
    const KpV1TimingTimers &t = V1_TIMING_TIMERS;
    TEST_ASSERT_EQUAL_UINT32(HANDSHAKE_EXPIRES_MS, t.handshakeExpiresMs);
    TEST_ASSERT_EQUAL_UINT32(SESSION_TIMEOUT_MS, t.sessionTimeoutMs);
    TEST_ASSERT_EQUAL_UINT32(HELLO_MIN_INTERVAL_MS, t.helloSpacingMs);
    TEST_ASSERT_EQUAL_UINT32(HANDSHAKE_FAILURES_MAX, t.handshakeFailuresMax);
    TEST_ASSERT_EQUAL_UINT32(SAMPLE_EXPIRY_MS, t.sampleExpiryMs);
    TEST_ASSERT_EQUAL_UINT32(RECEIVER_SILENT_MS, t.receiverSilentMs);
    for (const auto &tr : V1_TIMING_SESSION_TRACES) { // every step of every trace is in exactly one trace
        TEST_ASSERT_TRUE(tr.firstStep + tr.stepCount <= countOf(V1_TIMING_STEPS));
        TEST_ASSERT_TRUE(tr.firstSession + tr.sessionCount <= countOf(V1_TIMING_SESSIONS));
    }
}

// session_traces, all six, every frame handled at its arrival with no poll before it: onFrame() itself fires the
// deadlines due at the frame's instant. Every output byte-exact (plus the SessionEnded{IDLE} of the deviation), every
// `after` field and envelope result; all rows of the steps, outputs and sessions tables replayed.
static void test_session_traces_byteExact_frames_judged_at_arrival(void)
{
    SessionTotals t = replaySessionTraces(0);
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_TIMING_STEPS), t.steps);
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_TIMING_OUTPUTS), t.outputs);
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_TIMING_SESSIONS), t.sessions);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, t.idleNotices, "exactly one step (session_idle_edges t=90098) ends a session idle");
}

// The same six traces with delivery lag (SPEC 10.4, plan TM-1): each frame is taken by the main loop up to 50 ms after
// its ingress stamp, after a poll at that later clock with the frame still queued. Identical outputs and `after`
// fields: a ClientAuth stamped at +9 999 and handled at +10 049 is accepted, a KeepAlive stamped 29 999 ms after the
// last valid envelope keeps the session.
static void test_session_traces_byteExact_with_delivery_lag(void)
{
    SessionTotals t = replaySessionTraces(LAG_MS);
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_TIMING_STEPS), t.steps);
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_TIMING_OUTPUTS), t.outputs);
    TEST_ASSERT_EQUAL_UINT32(1, t.idleNotices);
}

// stream_traces, all four, through the engine: every d2c frame byte-exact and in order, and the replay matching every
// produced_samples, heartbeat, period, queue-busy, expected_accounting and client_view row.
static void test_stream_traces_byteExact(void)
{
    size_t sessions = 0, events = 0, epochs = 0, samples = 0, heartbeats = 0, periods = 0, views = 0, busy = 0, accounting = 0,
           notes = 0;
    for (uint32_t i = 0; i < countOf(V1_TIMING_STREAM_TRACES); i++) {
        Time::resetMonotonicForTests();
        std::unique_ptr<StreamReplay> r(new StreamReplay(i));
        r->run();
        TEST_ASSERT_FALSE_MESSAGE(r->d->engine.wantsReceiverAwake(), V1_TIMING_STREAM_TRACES[i].name); // ends STOPPED
        r->checkModel();
        sessions += r->sessionsReplayed;
        events += r->evs.size();
        epochs += r->epochsFed;
        samples += r->samplesReplayed;
        heartbeats += r->heartbeatsChecked;
        periods += r->periodsChecked;
        views += r->viewsChecked;
        busy += r->busyChecked;
        accounting += r->accountingChecked;
        for (const auto &n : V1_TIMING_STREAM_TIMELINE)
            notes += n.trace == i; // the timeline restates the queue windows and drops checked above
    }
    Time::useRealClock();
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_TIMING_STREAM_SESSIONS), sessions);
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_TIMING_STREAM_EVENTS), events);
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_TIMING_STREAM_EPOCHS), epochs);
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_TIMING_STREAM_SAMPLES), samples);
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_TIMING_STREAM_HEARTBEATS), heartbeats);
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_TIMING_STREAM_PERIODS), periods);
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_TIMING_STREAM_CLIENT_VIEW), views);
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_TIMING_STREAM_QUEUE_BUSY), busy);
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_TIMING_STREAM_ACCOUNTING), accounting);
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_TIMING_STREAM_TIMELINE), notes);
}

// The flagged half of the unflagged probe: the mangled name it checks is the real symbol.
static void test_unflagged_probe_symbol_resolves_here(void)
{
    TEST_ASSERT_TRUE(&kpProbeEngineOnFrame != nullptr);
}

void setup()
{
    initializeTestEnvironment();
    UNITY_BEGIN();
    RUN_TEST(test_timing_tables_complete_and_timers_match_the_firmware);
    RUN_TEST(test_session_traces_byteExact_frames_judged_at_arrival);
    RUN_TEST(test_session_traces_byteExact_with_delivery_lag);
    RUN_TEST(test_stream_traces_byteExact);
    RUN_TEST(test_unflagged_probe_symbol_resolves_here);
    exit(UNITY_END());
}

void loop() {}

#else // KYNOPLAN_GNSS_STREAM
#include <unity.h>

void setUp(void) {}
void tearDown(void) {}

// Without the flag the engine must not be linked.
static void test_engine_not_linked_without_flag(void)
{
    TEST_ASSERT_NULL(kpProbeEngineOnFrame);
}

void setup()
{
    initializeTestEnvironment();
    UNITY_BEGIN();
    RUN_TEST(test_engine_not_linked_without_flag);
    exit(UNITY_END());
}

void loop() {}
#endif
