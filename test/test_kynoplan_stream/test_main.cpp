// Unit tests for the KynoPlan GNSS stream: Stream (src/modules/optional/KynoPlanGnss/Stream.cpp) and its wiring into
// ProtocolEngine (onEpoch(), poll(), the in-session stream requests, KeepAlive and teardown in ProtocolEngine.cpp), SPEC 9
// with 3.6b of kynoplan-protocol tag contract-v1.0 and the X1 values of 4.3. The engine runs against fakes of its
// platform interfaces (clock, entropy, transport, availability, haptics) with a real v1 session (protocol_version
// 0x00010000, 201-byte secure frames): the enrolled phone is seeded with EnrollmentStore::addSlot(), the client side of
// the handshake and every envelope is built here with the real crypto, so every sample and status below is what a
// client decrypts. Epochs are GnssEpoch records as NmeaEpochAssembler emits them; the NO_FIX case for estimated, manual
// and simulated fixes runs real NMEA through the assembler. The byte-exact fixture replays live in test_kynoplan_v1_wire.
//
// Contract pinned here:
//  - SPEC 9.1 control: StartStream from STOPPED answers StreamStatus{STARTING} with a new random non-zero stream_id
//    (a 0 draw or the previous stream's id is redrawn), the periods, DELIVERY_ONLY, the receiver state and the
//    availability, and keeps the receiver awake; a period outside [1000, 2000, 5000] is ERROR_RATE_UNSUPPORTED (no
//    rounding, no state change); anything but AVAILABLE is ERROR_UNAVAILABLE; StartStream while running behaves like
//    SetStreamRate (same stream_id, no draw, counters kept); SetStreamRate while STOPPED is ERROR_UNSUPPORTED_MESSAGE
//    with no state change, and while running applies from the next epoch; StopStream and GetStreamStatus while STOPPED
//    return the frozen status identical in every field (later epochs, a lost fix, a changed availability and time
//    change nothing), or {STOPPED, stream_id 0} when the session has had no stream; a session end interrupts the stream
//    without STOPPED and the next session starts with no stream;
//  - SPEC 9.2 decimation on the UTC second grid: 2000 ms selects even seconds, 5000 ms multiples of 5; epoch_counter
//    counts every receiver epoch from 1 at the first epoch after StartStream (pre-stream epochs excluded), seq counts
//    produced samples only; across midnight the grid, epoch_counter and the median interval continue;
//  - SPEC 9.3 kinds and fields, checked on every sample with a port of the reference implementation's
//    check_sample_fields (tools/reference/kpgnss.py): NEW_FIX carries lat/lon, fix_utc_ms only with a date, the rest
//    only when the receiver gave it; NO_FIX carries at most fix_utc_ms, sats_used, hdop_x100 and gga_quality, even when
//    the epoch had position, altitude, speed and course; dead reckoning (quality 6, mode E), manual (7, M) and
//    simulated (8, S) fixes are NO_FIX; RECEIVER_SILENT carries no optional field, device_ms = now, and comes when more
//    than 3000 ms pass without an epoch or a heartbeat (3000 no, 3001 yes, then every 3001 ms), receiver_state SILENT,
//    or OFF with NO_GNSS (Q10: the stream continues and reports the new availability);
//  - SPEC 9.3 expiry: a sample 1500 ms old at encryption is sent with age_ms 1500, at 1501 it is dropped and counted
//    and uses no envelope counter; no sent sample is ever stale (age_ms > 2000); a sample held back by the queue is
//    dropped the moment it expires, and poll() aims at that moment when it is nearer than 20 ms;
//  - send failures: sendFrame() false leaves the sample pending (no sampleSent()) and it is resent under the next
//    counter (one counter gap, no loss); a link that is down seals nothing; a failed StopStream hand-off counts the
//    sample as dropped;
//  - SPEC 9.4 epoch_counter continues when the assembler restarts its count mid-stream; gga_quality is present only
//    when the GGA carried a defined quality; the plaintext AuthorizationStatus stays ESTABLISHED while streaming (owner
//    decision, contract #29);
//  - SPEC 9.6 backpressure: nothing is handed off while the phone queue is occupied, at most one sample is pending, a
//    newer one replaces it (dropped_total + 1, counted once even if the replaced one had expired), dropped_total is
//    carried by every sample and the status; StopStream hands a pending sample off before STOPPED whatever the queue
//    holds, unless it expired (then counted), so STOPPED.last_seq and dropped_total are final;
//  - SPEC 3.6b / 9.7: KeepAlive gets no response while STARTING or STREAMING, an Ack while STOPPED;
//  - design 2.4: the median epoch interval over the last 15 epochs of the stream (0 with fewer than 2), receiver_state
//    UNKNOWN before any epoch, FIX / ACQUIRING per the last epoch, SILENT after 3000 ms without one; poll() returns 20
//    while a sample is pending, at most 250 while streaming and 10000 idle; epochs without a session send nothing;
//  - the four stream rules of kynoplan-protocol #24 (v0.1.3, kept in v1.0), each stated and tested explicitly:
//    (1) a RECEIVER_SILENT heartbeat is never a fix: none of lat_e7, lon_e7, alt_msl_cm, geoid_sep_cm, speed_mm_s,
//        course_cdeg, fix_utc_ms, sats_used, hdop_x100, gga_quality, even right after a full NEW_FIX; it repeats the
//        last epoch_counter without advancing it and leaves epochs_total, invalid_epochs_total, the median interval,
//        dropped_total and receiver_state SILENT unchanged (only seq / produced_total count it, 9.4);
//    (2) heartbeats are event-driven and minimal: only when more than 3000 ms have passed since the latest of
//        StartStream, the stream's last epoch and the last heartbeat; none while epochs arrive, also when decimation
//        suppresses the samples (1 Hz epochs for 20 s at period 5000: 4 samples, no heartbeat); at most one per 3 s
//        of silence however often poll() runs;
//    (3) measured_epoch_interval_ms with an even number of deltas is the mean of the two middle values rounded down
//        (1000 and 1001 -> 1000); fewer than 2 epochs -> 0;
//    (4) StartStream while streaming is a rate update only inside the authenticated session (same stream_id); a
//        StartStream sealed under the keys of an ended session (EndSession, link event, timeout) is dropped silently,
//        sends nothing and neither restarts nor alters a stream, also when it arrives inside the next session (not
//        an envelope failure there); Frame has no plaintext StartStream, and a secure frame without a session -
//        including one sealed under the right keys before ClientAuth - starts nothing.
//
// Regressions guarded: rounding an unsupported period, or starting while unavailable; a StartStream retry that starts
// a new stream (new stream_id, counters reset); SetStreamRate starting a stream; pre-stream epochs counted (the first
// epoch_counter not 1); decimation on the epoch index instead of the UTC second, or the selection taken from the
// stale period; a midnight that breaks the grid or yields a negative interval; NO_FIX leaking position, altitude,
// speed or course, or a DR fix reported as NEW_FIX; heartbeats too early, too late, or without the 3 s cadence;
// age_ms taken at production; an expiry boundary off by one; a dropped sample that uses a counter; more than one
// pending sample, or a sample sent into an occupied queue; an expired-and-replaced sample counted twice; StopStream
// losing the pending sample, sending it after STOPPED, or sending an expired one; a frozen status re-measured on retry;
// a KeepAlive Ack superseding a sample; a stream or its frozen status surviving the session; timers that break across
// the 32-bit wrap (the engine clock starts 4 s before it, the monotonic clock 6 s before it). From #24: a heartbeat
// that copies the last fix's position, time or satellites, advances epoch_counter, counts as an epoch or refreshes the
// receiver's last-epoch time; a silence timer reset only by selected (not decimated) epochs, or not by epochs at all;
// a heartbeat on every poll; an even median rounded up or taken as one middle value; an EndSession or a timeout that
// leaves the session keys usable, so a later StartStream under them starts or changes a stream. From the review: an
// expired sample counted only when the queue frees; an unsent sample marked sent (lost) or not resent; a mid-stream
// assembler restart silencing the stream; gga_quality reported as 0 when the receiver gave none; STREAMING leaked in
// plaintext.
//
// Without KYNOPLAN_GNSS_STREAM (the default coverage env) the module is not compiled at all, so this suite runs one
// case instead: Stream must not be linked into an unflagged build (probed through a mangled symbol, which the flagged
// suite proves resolves). That pins its flag-only guard; the regression guarded is the module creeping back into
// every unflagged env. The full suite runs in [env:coverage-kynoplan].
#include "Arduino.h" // declares setup()/loop() with the linkage the framework's main() calls
#include "TestUtil.h"

// Mangled name of kynoplan::Stream::sampleSent().
extern "C" void kpProbeStreamSampleSent() __asm__("_ZN8kynoplan6Stream10sampleSentEv") __attribute__((weak));

#if defined(KYNOPLAN_GNSS_STREAM)
#include "modules/optional/KynoPlanGnss/ProtocolEngine.h"
#include <cstdio>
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
typedef kynoplan_gnss_v1_Frame Frame;
typedef kynoplan_gnss_v1_SecureMessage SecureMessage;
typedef kynoplan_gnss_v1_StreamSample Sample;
typedef kynoplan_gnss_v1_StreamStatus Status;
typedef std::vector<uint8_t> Bytes;

constexpr uint32_t T0 = 0xFFFFF000u;    // engine clock: 4096 ms before the 32-bit wrap
constexpr uint32_t MONO_BEHIND = 2000u; // monotonic clock = engine clock - 2000 (a different basis, also wrapping)
constexpr uint32_t CONN = 3;
constexpr int64_t DAY_2026_11_27 = 20784;                                 // days since 1970-01-01
constexpr int64_t NOON_MS = DAY_2026_11_27 * MS_PER_DAY + 12 * 3600000LL; // a second divisible by 2 and 5
constexpr uint32_t STREAM_ID = 0x51A7E001;

const Availability AVAILABLE = kynoplan_gnss_v1_Availability_AVAILABILITY_AVAILABLE;
const Availability NO_GNSS = kynoplan_gnss_v1_Availability_AVAILABILITY_NO_GNSS;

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

struct FakeClock : Clock {
    uint32_t ms = T0;
    uint32_t nowMs() override { return ms; }
    uint32_t monotonicMs() override { return ms - MONO_BEHIND; }
    uint32_t uptimeS() override { return 100; }
    uint32_t unixTimeS() override { return 0; }
};

// Counter-based random bytes and real key pairs; queued 4-byte values are played back first (session and stream ids).
struct FakeEntropy : Entropy {
    uint32_t next = 0x01020304;
    std::deque<uint32_t> ids;
    int idDraws = 0;
    bool random(uint8_t *out, size_t n) override
    {
        if (n == 4 && !ids.empty()) {
            uint32_t v = ids.front();
            ids.pop_front();
            idDraws++;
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
    bool ephemeralKeyPair(uint8_t priv[32], uint8_t pub[65]) override { return crypto::p256GenerateKeyPair(priv, pub); }
};

struct FakeTransport : PhoneTransport {
    std::deque<Bytes> sent;
    bool queueFree = true; // false: a mesh packet occupies the shared phone queue
    bool up = true;        // false: the BLE link is down or a link event is still unseen
    int failSends = 0;     // the next n sendFrame() calls find no packet (nothing queued, false)
    bool linkUp() override { return up; }
    bool queueEmpty() override { return queueFree; }
    bool sendFrame(const uint8_t *frame, size_t len) override
    {
        if (failSends > 0) {
            failSends--;
            return false;
        }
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
    Availability value = AVAILABLE;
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

struct Client {
    KeyPair key;
    KeyPair eph;
    uint8_t nonce[16];
    uint32_t sessionId = 0;
    uint8_t h[HELLO_TRANSCRIPT_BYTES];
    uint8_t c[CHALLENGE_TRANSCRIPT_BYTES];
    uint8_t devEph[65];
    uint8_t devNonce[16];
    uint8_t devSig[64];
    uint64_t lastCounter = 0;
    SecureChannel ch;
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
    uint32_t epochCounter = 500; // assembler epochs since boot
    uint32_t rid = 100;
    Client client;
};

std::unique_ptr<Rig> rig;

uint32_t mono()
{
    return rig->clock.monotonicMs();
}

void advance(uint32_t ms)
{
    rig->clock.ms += ms;
}

Bytes encode(const Frame &f)
{
    uint8_t buf[MAX_FRAME_BYTES];
    size_t len = 0;
    TEST_ASSERT_TRUE(encodeFrame(f, buf, sizeof(buf), len));
    return Bytes(buf, buf + len);
}

void feed(const Bytes &b)
{
    rig->engine.onFrame(b.data(), b.size(), CONN);
}

Frame frameOf(pb_size_t tag, uint32_t rid)
{
    Frame f = kynoplan_gnss_v1_Frame_init_zero;
    f.protocol_version = PROTOCOL_VERSION;
    f.request_id = rid;
    f.which_body = tag;
    return f;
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

size_t sentCount()
{
    return rig->transport.sent.size();
}

void expectNothingSent()
{
    TEST_ASSERT_EQUAL_UINT32(0, sentCount());
}

// The device's next frame as the client opens it; also checks the counter advanced by exactly one.
SecureMessage openNext()
{
    Frame f = take();
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_secure_tag, f.which_body);
    TEST_ASSERT_EQUAL_UINT64(rig->client.lastCounter + 1, f.body.secure.counter);
    rig->client.lastCounter = f.body.secure.counter;
    SecureMessage m;
    RejectStage why;
    TEST_ASSERT_TRUE_MESSAGE(rig->client.ch.open(f, m, why), rejectStageName(why));
    return m;
}

// The client side of the handshake up to, not including, sending ClientAuth: hello, challenge, signature, and the
// session keys derived and installed in the client channel. Returns the ClientAuth frame.
Frame clientHelloAndKeys()
{
    Client &cl = rig->client;
    cl.ch.end();
    cl.lastCounter = 0;
    for (int i = 0; i < 16; i++)
        cl.nonce[i] = (uint8_t)(0xB0 + i);
    cl.eph.generate();
    Frame f = frameOf(kynoplan_gnss_v1_Frame_client_hello_tag, 21);
    auto &h = f.body.client_hello;
    h.key_id.size = 8;
    memcpy(h.key_id.bytes, cl.key.keyId, 8);
    h.client_ephemeral_key.size = 65;
    memcpy(h.client_ephemeral_key.bytes, cl.eph.pub, 65);
    h.client_nonce.size = 16;
    memcpy(h.client_nonce.bytes, cl.nonce, 16);
    h.client_version_max = PROTOCOL_VERSION;
    feed(encode(f));
    Frame dc = take();
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_device_challenge_tag, dc.which_body);
    cl.sessionId = dc.body.device_challenge.session_id;
    memcpy(cl.devEph, dc.body.device_challenge.device_ephemeral_key.bytes, 65);
    memcpy(cl.devNonce, dc.body.device_challenge.device_nonce.bytes, 16);
    memcpy(cl.devSig, dc.body.device_challenge.device_signature.bytes, 64);
    helloTranscript(cl.key.keyId, cl.eph.pub, cl.nonce, PROTOCOL_VERSION, cl.h);
    challengeTranscript(cl.sessionId, cl.devEph, cl.devNonce, PROTOCOL_VERSION, PROTOCOL_VERSION_MAX, 1, cl.c);

    uint8_t msg[AUTH_CLIENT_MESSAGE_BYTES];
    authClientMessage(rig->device.pub, cl.key.pub, cl.h, cl.c, cl.devSig, msg);
    Frame a = frameOf(kynoplan_gnss_v1_Frame_client_auth_tag, 22);
    a.body.client_auth.session_id = cl.sessionId;
    a.body.client_auth.client_signature.size = 64;
    TEST_ASSERT_TRUE(crypto::ecdsaSign(cl.key.priv, cl.key.pub, msg, sizeof(msg), a.body.client_auth.client_signature.bytes));
    uint8_t z[32], th[32], kC2d[16], kD2c[16];
    TEST_ASSERT_TRUE(crypto::ecdh(cl.eph.priv, cl.devEph, z));
    transcriptHash(rig->device.pub, cl.key.pub, cl.h, cl.c, cl.devSig, a.body.client_auth.client_signature.bytes, th);
    TEST_ASSERT_TRUE(deriveSessionKeys(z, cl.nonce, cl.devNonce, th, kC2d, kD2c));
    TEST_ASSERT_TRUE(cl.ch.begin(cl.sessionId, PROTOCOL_VERSION, kC2d, kD2c, SecureChannel::Role::CLIENT));
    return a;
}

// Sends ClientAuth and takes SessionEstablished; afterwards a live session.
void finishHandshake(const Frame &a)
{
    feed(encode(a));
    SecureMessage m = openNext();
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_session_established_tag, m.which_body);
    expectNothingSent();
    TEST_ASSERT_TRUE(rig->engine.sessionLive());
}

// The handshake from the client side (a fresh ephemeral key each time); afterwards a live session.
void connectClient()
{
    finishHandshake(clientHelloAndKeys());
}

// A device with an identity, the client enrolled and (connect) a live session.
void freshRig(bool connect = true)
{
    rig.reset(new Rig());
    rig->device.generate();
    TEST_ASSERT_EQUAL(LoadStatus::MISSING, rig->store.load(100));
    TEST_ASSERT_EQUAL(EnrollResult::OK, rig->store.setIdentity(rig->device.priv, rig->device.pub));
    Client &cl = rig->client;
    cl.key.generate();
    EnrollmentSlot s = {};
    memcpy(s.clientPublicKey, cl.key.pub, 65);
    memcpy(s.keyId, cl.key.keyId, 8);
    TEST_ASSERT_EQUAL(EnrollResult::OK, rig->store.addSlot(s, false));
    TEST_ASSERT_TRUE(rig->engine.begin());
    if (connect)
        connectClient();
}

SecureMessage msgOf(pb_size_t tag)
{
    SecureMessage m = kynoplan_gnss_v1_SecureMessage_init_zero;
    m.request_id = ++rig->rid;
    m.which_body = tag;
    return m;
}

// m sealed by the client channel as it is now (its keys, its next counter).
Bytes seal(const SecureMessage &m)
{
    uint8_t frame[SECURE_FRAME_BYTES];
    TEST_ASSERT_TRUE(rig->client.ch.seal(m, frame));
    return Bytes(frame, frame + sizeof(frame));
}

void send(const SecureMessage &m)
{
    feed(seal(m));
}

// Sends m and returns its single response (asserting nothing else was sent).
SecureMessage request(const SecureMessage &m)
{
    send(m);
    SecureMessage r = openNext();
    TEST_ASSERT_EQUAL_UINT32(m.request_id, r.request_id);
    expectNothingSent();
    return r;
}

SecureMessage startMsg(uint32_t period)
{
    SecureMessage m = msgOf(kynoplan_gnss_v1_SecureMessage_start_stream_tag);
    m.body.start_stream.requested_period_ms = period;
    return m;
}

SecureMessage rateMsg(uint32_t period)
{
    SecureMessage m = msgOf(kynoplan_gnss_v1_SecureMessage_set_stream_rate_tag);
    m.body.set_stream_rate.requested_period_ms = period;
    return m;
}

Status expectStatus(const SecureMessage &r)
{
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_stream_status_tag, r.which_body);
    return r.body.stream_status;
}

void expectSecureError(const SecureMessage &r, kynoplan_gnss_v1_ErrorCode code)
{
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_error_tag, r.which_body);
    TEST_ASSERT_EQUAL(code, r.body.error.code);
    TEST_ASSERT_TRUE(errorFieldsValid(r.body.error));
}

Status getStatus()
{
    return expectStatus(request(msgOf(kynoplan_gnss_v1_SecureMessage_get_stream_status_tag)));
}

// StartStream from STOPPED with the given stream_id scripted; returns the STARTING status.
Status startStream(uint32_t period = 1000, uint32_t streamId = STREAM_ID)
{
    rig->entropy.ids.push_back(streamId);
    Status s = expectStatus(request(startMsg(period)));
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_StreamState_STREAM_STATE_STARTING, s.state);
    TEST_ASSERT_EQUAL_UINT32(streamId, s.stream_id);
    return s;
}

// The reference implementation's check_sample_fields (kynoplan-protocol tools/reference/kpgnss.py, tag contract-v1.0):
// NEW_FIX needs lat_e7 and lon_e7; NO_FIX allows only fix_utc_ms, sats_used, hdop_x100, gga_quality; RECEIVER_SILENT no
// optional field; any other kind is refused.
void checkSampleFields(const Sample &s)
{
    const bool forbiddenForNoFix =
        s.has_lat_e7 || s.has_lon_e7 || s.has_alt_msl_cm || s.has_geoid_sep_cm || s.has_speed_mm_s || s.has_course_cdeg;
    const bool any = forbiddenForNoFix || s.has_fix_utc_ms || s.has_hdop_x100 || s.has_sats_used || s.has_gga_quality;
    switch (s.kind) {
    case kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NEW_FIX:
        TEST_ASSERT_TRUE_MESSAGE(s.has_lat_e7 && s.has_lon_e7, "sample_rules: NEW_FIX must carry lat_e7 and lon_e7");
        break;
    case kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NO_FIX:
        TEST_ASSERT_FALSE_MESSAGE(forbiddenForNoFix, "sample_rules: NO_FIX carries a forbidden field");
        break;
    case kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_RECEIVER_SILENT:
        TEST_ASSERT_FALSE_MESSAGE(any, "sample_rules: RECEIVER_SILENT carries optional fields");
        break;
    default:
        TEST_FAIL_MESSAGE("sample_rules: unknown sample kind");
    }
}

// The next frame must be a sample (request_id 0) that passes the 9.3 field rules and is not stale.
Sample takeSample()
{
    SecureMessage m = openNext();
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_sample_tag, m.which_body);
    TEST_ASSERT_EQUAL_UINT32(0, m.request_id);
    checkSampleFields(m.body.sample);
    TEST_ASSERT_TRUE_MESSAGE(m.body.sample.age_ms <= CLIENT_STALE_AGE_MS, "a stale sample was sent (9.3)");
    return m.body.sample;
}

// poll() at the current time; returns the single sample it hands off.
Sample pollSample()
{
    rig->engine.poll();
    Sample s = takeSample();
    expectNothingSent();
    return s;
}

// A measured fix at fixUtcMs with every field the receiver can give.
GnssEpoch fixEpoch(int64_t fixUtcMs)
{
    GnssEpoch e = {};
    e.fixUtcMs = fixUtcMs;
    e.utcTodMs = (uint32_t)(((fixUtcMs % MS_PER_DAY) + MS_PER_DAY) % MS_PER_DAY);
    e.hasDate = true;
    e.latE7 = 481173040;
    e.lonE7 = 115166667;
    e.altMslCm = 54540;
    e.geoidSepCm = 4690;
    e.speedMmS = 11524;
    e.courseCdeg = 8440;
    e.hdopX100 = 90;
    e.ggaQuality = 1;
    e.satsUsed = 12;
    e.rmcStatus = 'A';
    e.rmcMode = 'A';
    e.valid = e.hasGga = e.hasGgaQuality = e.hasRmc = e.hasPosition = e.hasAltitude = e.hasGeoidSep = true;
    e.hasHdop = e.hasSats = e.hasSpeed = e.hasCourse = true;
    return e;
}

// An epoch without a valid fix that still reports everything (status V): position, altitude, speed and course must
// not reach the sample.
GnssEpoch noFixEpoch(int64_t fixUtcMs)
{
    GnssEpoch e = fixEpoch(fixUtcMs);
    e.valid = false;
    e.rmcStatus = 'V';
    e.ggaQuality = 0;
    return e;
}

// Completes e now (monotonic stamp, next assembler counter) and hands it to the engine.
void feedEpoch(GnssEpoch e)
{
    e.epochCounter = ++rig->epochCounter;
    e.deviceMsFirstByte = mono() - 100;
    e.deviceMsComplete = mono();
    rig->engine.onEpoch(e);
}

// One fix per second from fixUtcMs: advances 1000 ms, completes the epoch, polls; returns the samples handed off.
std::vector<Sample> runSeconds(int64_t fixUtcMs, int seconds)
{
    std::vector<Sample> out;
    for (int i = 0; i < seconds; i++) {
        advance(1000);
        feedEpoch(fixEpoch(fixUtcMs + i * 1000LL));
        rig->engine.poll();
        while (sentCount() > 0)
            out.push_back(takeSample());
    }
    return out;
}

void keepSessionAlive()
{
    send(msgOf(kynoplan_gnss_v1_SecureMessage_keep_alive_tag)); // refreshes the 30 s timer; no Ack while streaming
    expectNothingSent();
}

Status stopStream(bool withSample = false, Sample *sample = nullptr)
{
    SecureMessage m = msgOf(kynoplan_gnss_v1_SecureMessage_stop_stream_tag);
    send(m);
    if (withSample) {
        Sample s = takeSample();
        if (sample)
            *sample = s;
    }
    SecureMessage r = openNext();
    TEST_ASSERT_EQUAL_UINT32(m.request_id, r.request_id);
    expectNothingSent();
    Status st = expectStatus(r);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_StreamState_STREAM_STATE_STOPPED, st.state);
    TEST_ASSERT_FALSE(rig->engine.wantsReceiverAwake());
    return st;
}

Bytes statusBytes(const Status &s)
{
    SecureMessage m = kynoplan_gnss_v1_SecureMessage_init_zero;
    m.which_body = kynoplan_gnss_v1_SecureMessage_stream_status_tag;
    m.body.stream_status = s;
    uint8_t buf[MAX_SECURE_MESSAGE_BYTES];
    size_t len = 0;
    TEST_ASSERT_TRUE(encodeSecureMessage(m, buf, sizeof(buf), len));
    return Bytes(buf, buf + len);
}
} // namespace

void setUp(void)
{
    freshRig();
}

void tearDown(void)
{
    rig.reset();
}

// ---- 9.1 control

// StartStream 1000 from STOPPED: STARTING with every status field, the receiver kept awake, one stream_id draw.
static void test_start_from_stopped_answers_starting_and_keeps_receiver_awake(void)
{
    feedEpoch(fixEpoch(NOON_MS)); // pre-stream: receiver_state is known before the stream
    TEST_ASSERT_FALSE(rig->engine.wantsReceiverAwake());
    Status s = startStream(1000);
    TEST_ASSERT_EQUAL_INT(1, rig->entropy.idDraws);
    TEST_ASSERT_EQUAL_UINT32(1000, s.requested_period_ms);
    TEST_ASSERT_EQUAL_UINT32(1000, s.accepted_period_ms);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_RateEffect_RATE_EFFECT_DELIVERY_ONLY, s.rate_effect);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ReceiverState_RECEIVER_STATE_FIX, s.receiver_state);
    TEST_ASSERT_EQUAL(AVAILABLE, s.availability);
    TEST_ASSERT_EQUAL_UINT32(0, s.last_seq);
    TEST_ASSERT_EQUAL_UINT32(0, s.epochs_total);
    TEST_ASSERT_EQUAL_UINT32(0, s.measured_epoch_interval_ms);
    TEST_ASSERT_TRUE(rig->engine.wantsReceiverAwake());
    Status g = getStatus();
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_StreamState_STREAM_STATE_STARTING, g.state);
}

// 9.1: no rounding - every period outside [1000, 2000, 5000] is RATE_UNSUPPORTED, draws nothing and starts nothing.
static void test_start_unsupported_period_refused_no_rounding(void)
{
    const uint32_t bad[] = {0, 999, 1001, 1500, 1999, 2001, 3000, 4999, 5001, 10000, 0xFFFFFFFFu};
    for (uint32_t p : bad) {
        expectSecureError(request(startMsg(p)), kynoplan_gnss_v1_ErrorCode_ERROR_RATE_UNSUPPORTED);
        TEST_ASSERT_FALSE(rig->engine.wantsReceiverAwake());
    }
    TEST_ASSERT_EQUAL_INT(0, rig->entropy.idDraws);
    Status s = getStatus();
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_StreamState_STREAM_STATE_STOPPED, s.state);
    TEST_ASSERT_EQUAL_UINT32(0, s.stream_id);
    for (uint32_t p : SUPPORTED_PERIODS_MS) {
        startStream(p, STREAM_ID + p);
        stopStream();
    }
}

// 4.2 / design 2.1: only AVAILABLE starts a stream; the session itself survives NO_GNSS and FIXED_POSITION.
static void test_start_refused_unless_available(void)
{
    const Availability refused[] = {NO_GNSS, kynoplan_gnss_v1_Availability_AVAILABILITY_FIXED_POSITION};
    for (Availability a : refused) {
        rig->status.value = a;
        expectSecureError(request(startMsg(1000)), kynoplan_gnss_v1_ErrorCode_ERROR_UNAVAILABLE);
        TEST_ASSERT_EQUAL_STRING("availability", rejectStageName(rig->engine.lastRejectStage()));
        TEST_ASSERT_FALSE(rig->engine.wantsReceiverAwake());
        TEST_ASSERT_TRUE(rig->engine.sessionLive());
    }
    TEST_ASSERT_EQUAL_INT(0, rig->entropy.idDraws);
    rig->status.value = AVAILABLE;
    startStream();
}

// 9.1: a 0 draw and the previous stream's id are redrawn; the next stream gets a new id.
static void test_stream_id_nonzero_and_new_per_stream(void)
{
    rig->entropy.ids.push_back(0);
    startStream(1000, 0x0A0B0C0D);
    TEST_ASSERT_EQUAL_INT(2, rig->entropy.idDraws);
    stopStream();
    rig->entropy.ids.push_back(0x0A0B0C0D); // the previous id
    startStream(1000, 0x0A0B0C0E);
    TEST_ASSERT_EQUAL_INT(4, rig->entropy.idDraws);
}

// 9.1: StartStream while running is SetStreamRate - same stream_id, no draw, seq and counters kept, new period from the
// next epoch; an unsupported period is refused and the stream runs on.
static void test_start_while_streaming_keeps_stream_id(void)
{
    startStream(1000);
    std::vector<Sample> a = runSeconds(NOON_MS + 1000, 3);
    TEST_ASSERT_EQUAL_UINT32(3, a.size());
    int draws = rig->entropy.idDraws;
    rig->entropy.ids.push_back(0x77777777);
    Status s = expectStatus(request(startMsg(2000)));
    TEST_ASSERT_EQUAL_INT(draws, rig->entropy.idDraws);
    rig->entropy.ids.clear();
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_StreamState_STREAM_STATE_STREAMING, s.state);
    TEST_ASSERT_EQUAL_UINT32(STREAM_ID, s.stream_id);
    TEST_ASSERT_EQUAL_UINT32(2000, s.requested_period_ms);
    TEST_ASSERT_EQUAL_UINT32(2000, s.accepted_period_ms);
    TEST_ASSERT_EQUAL_UINT32(3, s.last_seq);
    TEST_ASSERT_EQUAL_UINT32(3, s.epochs_total);
    expectSecureError(request(startMsg(3000)), kynoplan_gnss_v1_ErrorCode_ERROR_RATE_UNSUPPORTED);
    std::vector<Sample> b = runSeconds(NOON_MS + 4000, 4); // seconds 4..7: 4 and 6 selected
    TEST_ASSERT_EQUAL_UINT32(2, b.size());
    TEST_ASSERT_EQUAL_UINT32(STREAM_ID, b[0].stream_id);
    TEST_ASSERT_EQUAL_UINT32(4, b[0].seq);
    TEST_ASSERT_EQUAL_UINT32(4, b[0].epoch_counter);
    TEST_ASSERT_EQUAL_UINT32(5, b[1].seq);
    TEST_ASSERT_EQUAL_UINT32(6, b[1].epoch_counter);
}

// 9.1: SetStreamRate while STOPPED is UNSUPPORTED_MESSAGE (stage stream_state) and starts nothing; while running it
// applies from the next epoch and refuses an unsupported period.
static void test_set_rate_stopped_refused_running_applies_next_epoch(void)
{
    expectSecureError(request(rateMsg(1000)), kynoplan_gnss_v1_ErrorCode_ERROR_UNSUPPORTED_MESSAGE);
    TEST_ASSERT_EQUAL_STRING("stream_state", rejectStageName(rig->engine.lastRejectStage()));
    TEST_ASSERT_FALSE(rig->engine.wantsReceiverAwake());
    TEST_ASSERT_EQUAL_UINT32(0, getStatus().stream_id);
    TEST_ASSERT_EQUAL_INT(0, rig->entropy.idDraws);

    startStream(1000);
    TEST_ASSERT_EQUAL_UINT32(2, runSeconds(NOON_MS + 1000, 2).size()); // seconds 1, 2
    Status s = expectStatus(request(rateMsg(5000)));
    TEST_ASSERT_EQUAL_UINT32(STREAM_ID, s.stream_id);
    TEST_ASSERT_EQUAL_UINT32(5000, s.accepted_period_ms);
    expectSecureError(request(rateMsg(4000)), kynoplan_gnss_v1_ErrorCode_ERROR_RATE_UNSUPPORTED);
    TEST_ASSERT_EQUAL_UINT32(5000, getStatus().requested_period_ms);
    std::vector<Sample> v = runSeconds(NOON_MS + 3000, 8); // seconds 3..10: 5 and 10
    TEST_ASSERT_EQUAL_UINT32(2, v.size());
    TEST_ASSERT_EQUAL_INT64(NOON_MS + 5000, v[0].fix_utc_ms);
    TEST_ASSERT_EQUAL_INT64(NOON_MS + 10000, v[1].fix_utc_ms);
}

// ---- 9.2 decimation, counters, midnight

// 9.3/9.4: epoch_counter is 1 for the first epoch after StartStream however many epochs the assembler emitted before.
static void test_epoch_counter_starts_at_1_after_pre_stream_epochs(void)
{
    for (int i = 0; i < 5; i++) {
        advance(1000);
        feedEpoch(fixEpoch(NOON_MS - 5000 + i * 1000LL));
    }
    expectNothingSent(); // epochs without a stream send nothing
    startStream(1000);
    std::vector<Sample> v = runSeconds(NOON_MS + 1000, 3);
    TEST_ASSERT_EQUAL_UINT32(3, v.size());
    for (uint32_t i = 0; i < 3; i++) {
        TEST_ASSERT_EQUAL_UINT32(i + 1, v[i].seq);
        TEST_ASSERT_EQUAL_UINT32(i + 1, v[i].epoch_counter);
        TEST_ASSERT_EQUAL_UINT32(STREAM_ID, v[i].stream_id);
    }
    TEST_ASSERT_EQUAL_UINT32(3, getStatus().epochs_total);
}

// 9.2: 2000 ms selects the even UTC seconds, 5000 ms the multiples of 5; seq counts samples, epoch_counter every epoch,
// epochs_total all of them, and nothing decimated counts as dropped.
static void test_decimation_2000_and_5000_by_utc_second(void)
{
    startStream(2000);
    std::vector<Sample> v = runSeconds(NOON_MS + 1000, 10); // seconds 1..10
    TEST_ASSERT_EQUAL_UINT32(5, v.size());
    for (uint32_t i = 0; i < 5; i++) {
        TEST_ASSERT_EQUAL_UINT32(i + 1, v[i].seq);
        TEST_ASSERT_EQUAL_UINT32(2 * (i + 1), v[i].epoch_counter);
        TEST_ASSERT_EQUAL_INT64(NOON_MS + 2000LL * (i + 1), v[i].fix_utc_ms);
        TEST_ASSERT_EQUAL_UINT32(0, v[i].dropped_total);
    }
    Status s = stopStream();
    TEST_ASSERT_EQUAL_UINT32(5, s.last_seq);
    TEST_ASSERT_EQUAL_UINT32(5, s.produced_total);
    TEST_ASSERT_EQUAL_UINT32(10, s.epochs_total);
    TEST_ASSERT_EQUAL_UINT32(0, s.dropped_total);

    startStream(5000, STREAM_ID + 1);
    v = runSeconds(NOON_MS + 11000, 15); // seconds 11..25: 15, 20, 25
    TEST_ASSERT_EQUAL_UINT32(3, v.size());
    for (uint32_t i = 0; i < 3; i++) {
        TEST_ASSERT_EQUAL_UINT32(i + 1, v[i].seq);
        TEST_ASSERT_EQUAL_UINT32(5 * (i + 1), v[i].epoch_counter);
        TEST_ASSERT_EQUAL_INT64(NOON_MS + 15000 + 5000LL * i, v[i].fix_utc_ms);
    }
    TEST_ASSERT_EQUAL_UINT32(15, stopStream().epochs_total);
}

// 9.2/14.4 midnight: with a date the grid continues through 00:00:00 (2000 ms: 23:59:58, 00:00:00, 00:00:02), without
// one it is the time of day; epoch_counter and the median interval (1000, not -86399000) continue, also when the
// midnight delta is the stream's only one.
static void test_midnight_grid_counters_and_interval(void)
{
    const int64_t before = (DAY_2026_11_27 + 1) * MS_PER_DAY - 3000; // 23:59:57
    startStream(2000);
    std::vector<Sample> v = runSeconds(before, 6); // 23:59:57 .. 00:00:02
    TEST_ASSERT_EQUAL_UINT32(3, v.size());
    TEST_ASSERT_EQUAL_INT64(before + 1000, v[0].fix_utc_ms);
    TEST_ASSERT_EQUAL_INT64(before + 3000, v[1].fix_utc_ms); // midnight
    TEST_ASSERT_EQUAL_INT64(before + 5000, v[2].fix_utc_ms);
    TEST_ASSERT_EQUAL_UINT32(2, v[0].epoch_counter);
    TEST_ASSERT_EQUAL_UINT32(4, v[1].epoch_counter);
    TEST_ASSERT_EQUAL_UINT32(6, v[2].epoch_counter);
    TEST_ASSERT_EQUAL_UINT32(1000, stopStream().measured_epoch_interval_ms);

    startStream(5000, STREAM_ID + 1); // no date: the grid is utcTodMs, midnight = second 0
    for (int i = 0; i < 6; i++) {
        advance(1000);
        GnssEpoch e = fixEpoch(before + i * 1000LL);
        e.hasDate = false;
        e.fixUtcMs = 0;
        feedEpoch(e);
        rig->engine.poll();
    }
    Sample s = takeSample();
    expectNothingSent();
    TEST_ASSERT_FALSE(s.has_fix_utc_ms);
    TEST_ASSERT_EQUAL_UINT32(4, s.epoch_counter); // 00:00:00
    TEST_ASSERT_EQUAL_UINT32(1000, stopStream().measured_epoch_interval_ms);

    startStream(1000, STREAM_ID + 2); // the only delta is the one across midnight: 23:59:59.000 -> 00:00:00.000
    runSeconds(before + 2000, 2);
    TEST_ASSERT_EQUAL_UINT32(1000, stopStream().measured_epoch_interval_ms);
}

// 9.2 above 1 Hz (coordinator item 10; the X1 init now sets 1 Hz with PAIR050, this pins what a receiver that still
// ran faster would do): epochs at 10 Hz (x.000 .. x.900) with period 1000 give exactly one sample per UTC second, the
// first epoch of it (x.000); the other nine are decimated, not superseded, so dropped_total stays 0 with a free queue,
// and with the queue held for 3 s only the 2 samples of earlier seconds count as dropped (not 29). epochs_total counts
// every epoch. Guards selection by whole second alone, which hands every epoch of a selected second to the one-pending
// slot.
static void test_ten_hz_epochs_give_one_sample_per_selected_second(void)
{
    startStream(1000);
    std::vector<Sample> v;
    for (int s = 1; s <= 3; s++) {
        for (int t = 0; t < 10; t++) {
            advance(100);
            feedEpoch(fixEpoch(NOON_MS + s * 1000LL + t * 100LL));
            rig->engine.poll();
            while (sentCount() > 0)
                v.push_back(takeSample());
        }
    }
    TEST_ASSERT_EQUAL_UINT32(3, v.size());
    for (uint32_t i = 0; i < 3; i++) {
        TEST_ASSERT_EQUAL_UINT32(i + 1, v[i].seq);
        TEST_ASSERT_EQUAL_INT64(NOON_MS + 1000LL * (i + 1), v[i].fix_utc_ms);
        TEST_ASSERT_EQUAL_UINT32(10 * i + 1, v[i].epoch_counter);
        TEST_ASSERT_EQUAL_UINT32(0, v[i].dropped_total);
    }
    rig->transport.queueFree = false;
    for (int s = 4; s <= 6; s++) {
        for (int t = 0; t < 10; t++) {
            advance(100);
            feedEpoch(fixEpoch(NOON_MS + s * 1000LL + t * 100LL));
            rig->engine.poll();
        }
    }
    expectNothingSent();
    rig->transport.queueFree = true;
    Sample last = {};
    Status st = stopStream(true, &last); // second 6's sample, 900 ms old, is handed off before STOPPED
    TEST_ASSERT_EQUAL_UINT32(6, last.seq);
    TEST_ASSERT_EQUAL_INT64(NOON_MS + 6000, last.fix_utc_ms);
    TEST_ASSERT_EQUAL_UINT32(6, st.last_seq);
    TEST_ASSERT_EQUAL_UINT32(6, st.produced_total);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(2, st.dropped_total, "seconds 4 and 5 superseded, never 29");
    TEST_ASSERT_EQUAL_UINT32(60, st.epochs_total);
}

// ---- 9.3 kinds and fields

// NEW_FIX carries lat/lon always, fix_utc_ms only with a date and every other field only when the receiver gave it.
static void test_new_fix_fields_follow_receiver_presence(void)
{
    startStream(1000);
    advance(1000);
    feedEpoch(fixEpoch(NOON_MS + 1000));
    Sample s = pollSample();
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NEW_FIX, s.kind);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ReceiverState_RECEIVER_STATE_FIX, s.receiver_state);
    TEST_ASSERT_TRUE(s.has_fix_utc_ms && s.has_lat_e7 && s.has_lon_e7 && s.has_alt_msl_cm && s.has_geoid_sep_cm &&
                     s.has_speed_mm_s && s.has_course_cdeg && s.has_hdop_x100 && s.has_sats_used && s.has_gga_quality);
    TEST_ASSERT_EQUAL_INT64(NOON_MS + 1000, s.fix_utc_ms);
    TEST_ASSERT_EQUAL_INT32(481173040, s.lat_e7);
    TEST_ASSERT_EQUAL_INT32(115166667, s.lon_e7);
    TEST_ASSERT_EQUAL_INT32(54540, s.alt_msl_cm);
    TEST_ASSERT_EQUAL_INT32(4690, s.geoid_sep_cm);
    TEST_ASSERT_EQUAL_UINT32(11524, s.speed_mm_s);
    TEST_ASSERT_EQUAL_UINT32(8440, s.course_cdeg);
    TEST_ASSERT_EQUAL_UINT32(90, s.hdop_x100);
    TEST_ASSERT_EQUAL_UINT32(12, s.sats_used);
    TEST_ASSERT_EQUAL_UINT32(1, s.gga_quality);
    TEST_ASSERT_EQUAL_UINT32(mono(), s.device_ms);

    advance(1000);
    GnssEpoch e = fixEpoch(NOON_MS + 2000);
    e.hasDate = false;
    e.hasAltitude = e.hasGeoidSep = e.hasSpeed = e.hasCourse = e.hasHdop = e.hasSats = false;
    e.latE7 = 0; // a fix exactly on the equator is still sent (explicit presence)
    feedEpoch(e);
    s = pollSample();
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NEW_FIX, s.kind);
    TEST_ASSERT_TRUE(s.has_lat_e7 && s.has_lon_e7 && s.has_gga_quality);
    TEST_ASSERT_EQUAL_INT32(0, s.lat_e7);
    TEST_ASSERT_FALSE(s.has_fix_utc_ms || s.has_alt_msl_cm || s.has_geoid_sep_cm || s.has_speed_mm_s || s.has_course_cdeg ||
                      s.has_hdop_x100 || s.has_sats_used);
}

// NO_FIX carries only fix_utc_ms, sats_used, hdop_x100 and gga_quality - even when the epoch had position, altitude,
// speed and course; it counts as an invalid epoch and reports ACQUIRING.
static void test_no_fix_fields_never_position_altitude_speed_course(void)
{
    startStream(1000);
    advance(1000);
    feedEpoch(noFixEpoch(NOON_MS + 1000));
    Sample s = pollSample();
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NO_FIX, s.kind);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ReceiverState_RECEIVER_STATE_ACQUIRING, s.receiver_state);
    TEST_ASSERT_FALSE(s.has_lat_e7 || s.has_lon_e7 || s.has_alt_msl_cm || s.has_geoid_sep_cm || s.has_speed_mm_s ||
                      s.has_course_cdeg);
    TEST_ASSERT_TRUE(s.has_fix_utc_ms && s.has_sats_used && s.has_hdop_x100 && s.has_gga_quality);
    TEST_ASSERT_EQUAL_INT64(NOON_MS + 1000, s.fix_utc_ms);
    TEST_ASSERT_EQUAL_UINT32(0, s.gga_quality);
    TEST_ASSERT_EQUAL_UINT32(12, s.sats_used);
    TEST_ASSERT_EQUAL_UINT32(90, s.hdop_x100);

    advance(1000);
    GnssEpoch e = noFixEpoch(NOON_MS + 2000); // nothing at all but the time
    e.hasDate = e.hasGga = e.hasGgaQuality = e.hasSats = e.hasHdop = false;
    feedEpoch(e);
    s = pollSample();
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NO_FIX, s.kind);
    TEST_ASSERT_FALSE(s.has_fix_utc_ms || s.has_sats_used || s.has_hdop_x100 || s.has_gga_quality);
    Status st = getStatus();
    TEST_ASSERT_EQUAL_UINT32(2, st.epochs_total);
    TEST_ASSERT_EQUAL_UINT32(2, st.invalid_epochs_total);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ReceiverState_RECEIVER_STATE_ACQUIRING, st.receiver_state);
}

std::string nmea(const std::string &body)
{
    uint8_t sum = 0;
    for (char c : body)
        sum ^= (uint8_t)c;
    char tail[8];
    snprintf(tail, sizeof(tail), "*%02X\r\n", sum);
    return "$" + body + tail;
}

// 9.3 through the real assembler: dead reckoning (quality 6, mode E), manual (7, M) and simulated (8, S) positions are
// NO_FIX without position; the measured fix in between (quality 1, mode A) is NEW_FIX.
static void test_estimated_manual_simulated_fixes_are_no_fix(void)
{
    struct Case {
        int quality;
        char mode;
        kynoplan_gnss_v1_SampleKind kind;
    };
    const Case cases[] = {
        {6, 'E', kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NO_FIX}, {1, 'A', kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NEW_FIX},
        {7, 'M', kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NO_FIX}, {8, 'S', kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NO_FIX},
        {1, 'E', kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NO_FIX}, {6, 'A', kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NO_FIX}};
    NmeaEpochAssembler a;
    startStream(1000);
    int second = 10;
    for (const Case &c : cases) {
        advance(1000);
        char t[16], b[160];
        snprintf(t, sizeof(t), "1200%02d.00", second++);
        snprintf(b, sizeof(b), "GNGGA,%s,4807.038247,N,01131.000000,E,%d,12,0.90,545.40,M,46.90,M,,", t, c.quality);
        std::string s = nmea(b);
        snprintf(b, sizeof(b), "GNRMC,%s,A,4807.038247,N,01131.000000,E,22.40,84.40,271126,,,%c,V", t, c.mode);
        s += nmea(b);
        a.feed(s.data(), s.size(), mono() - 50);
        a.poll(mono());
        GnssEpoch e;
        TEST_ASSERT_TRUE(a.pop(e));
        e.deviceMsComplete = mono(); // emitted now
        rig->engine.onEpoch(e);
        Sample out = pollSample();
        TEST_ASSERT_EQUAL(c.kind, out.kind);
        TEST_ASSERT_TRUE(out.has_fix_utc_ms);
        TEST_ASSERT_EQUAL_UINT32((uint32_t)c.quality, out.gga_quality);
        TEST_ASSERT_EQUAL(c.kind == kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NEW_FIX, out.has_lat_e7);
    }
}

// ---- 9.3 RECEIVER_SILENT

// From StartStream with no epoch: nothing at 3000 ms, a heartbeat at 3001 (STARTING -> STREAMING), then every 3001 ms;
// no optional field, device_ms = now, epoch_counter 0, receiver_state SILENT. The engine clock crosses the wrap.
static void test_silence_heartbeat_after_3000_then_every_3001(void)
{
    startStream(1000);
    const uint32_t started = mono();
    advance(RECEIVER_SILENT_MS);
    rig->engine.poll();
    expectNothingSent();
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_StreamState_STREAM_STATE_STARTING, getStatus().state);
    advance(1);
    Sample s = pollSample();
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_RECEIVER_SILENT, s.kind);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ReceiverState_RECEIVER_STATE_SILENT, s.receiver_state);
    TEST_ASSERT_EQUAL_UINT32(started + 3001, s.device_ms);
    TEST_ASSERT_EQUAL_UINT32(0, s.age_ms);
    TEST_ASSERT_EQUAL_UINT32(1, s.seq);
    TEST_ASSERT_EQUAL_UINT32(0, s.epoch_counter);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_StreamState_STREAM_STATE_STREAMING, getStatus().state);
    for (uint32_t i = 2; i <= 4; i++) {
        advance(RECEIVER_SILENT_MS);
        rig->engine.poll();
        expectNothingSent();
        advance(1);
        s = pollSample();
        TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_RECEIVER_SILENT, s.kind);
        TEST_ASSERT_EQUAL_UINT32(i, s.seq);
    }
    Status st = getStatus();
    TEST_ASSERT_EQUAL_UINT32(4, st.last_seq);
    TEST_ASSERT_EQUAL_UINT32(0, st.epochs_total);
}

// An epoch restarts the 3 s silence; the heartbeat then carries the last epoch_counter and reports SILENT, or OFF when
// the GNSS became unavailable mid-stream (Q10: the stream continues and reports the new availability).
static void test_silence_measured_from_last_epoch_and_off_without_gnss(void)
{
    startStream(1000);
    advance(2000);
    feedEpoch(fixEpoch(NOON_MS + 1000));
    TEST_ASSERT_EQUAL_UINT32(1, pollSample().seq);
    advance(RECEIVER_SILENT_MS);
    rig->engine.poll();
    expectNothingSent();
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ReceiverState_RECEIVER_STATE_FIX, getStatus().receiver_state);
    advance(1);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ReceiverState_RECEIVER_STATE_SILENT, getStatus().receiver_state);
    Sample s = pollSample();
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_RECEIVER_SILENT, s.kind);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ReceiverState_RECEIVER_STATE_SILENT, s.receiver_state);
    TEST_ASSERT_EQUAL_UINT32(1, s.epoch_counter);

    rig->status.value = NO_GNSS;
    advance(RECEIVER_SILENT_MS + 1);
    s = pollSample();
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_RECEIVER_SILENT, s.kind);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ReceiverState_RECEIVER_STATE_OFF, s.receiver_state);
    Status st = getStatus();
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_StreamState_STREAM_STATE_STREAMING, st.state);
    TEST_ASSERT_EQUAL(NO_GNSS, st.availability);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ReceiverState_RECEIVER_STATE_OFF, st.receiver_state);
    TEST_ASSERT_TRUE(rig->engine.wantsReceiverAwake());
}

// #24 rule 1: a heartbeat after a full NEW_FIX is never a fix. It carries none of the optional fields (each presence
// flag checked by name), repeats the last epoch_counter on every heartbeat without advancing it, and leaves the epoch
// bookkeeping of StreamStatus alone: epochs_total, invalid_epochs_total, the median interval, dropped_total and a
// SILENT receiver_state; only seq / produced_total count it (9.4: every produced sample). The next epoch continues
// at last + 1 and its interval ignores the heartbeats.
static void test_heartbeat_after_fix_is_no_fix_and_keeps_epoch_bookkeeping(void)
{
    startStream(1000);
    advance(1000);
    feedEpoch(noFixEpoch(NOON_MS + 1000));
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NO_FIX, pollSample().kind);
    advance(1000);
    feedEpoch(fixEpoch(NOON_MS + 2000));
    Sample fix = pollSample();
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NEW_FIX, fix.kind);
    TEST_ASSERT_TRUE(fix.has_lat_e7 && fix.has_fix_utc_ms && fix.has_sats_used); // the last fix had everything
    const Status before = getStatus();
    TEST_ASSERT_EQUAL_UINT32(2, before.epochs_total);
    TEST_ASSERT_EQUAL_UINT32(1, before.invalid_epochs_total);
    TEST_ASSERT_EQUAL_UINT32(1000, before.measured_epoch_interval_ms);

    for (uint32_t i = 1; i <= 2; i++) {
        advance(RECEIVER_SILENT_MS + 1);
        Sample s = pollSample();
        TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_RECEIVER_SILENT, s.kind);
        TEST_ASSERT_FALSE(s.has_lat_e7);
        TEST_ASSERT_FALSE(s.has_lon_e7);
        TEST_ASSERT_FALSE(s.has_alt_msl_cm);
        TEST_ASSERT_FALSE(s.has_geoid_sep_cm);
        TEST_ASSERT_FALSE(s.has_speed_mm_s);
        TEST_ASSERT_FALSE(s.has_course_cdeg);
        TEST_ASSERT_FALSE(s.has_fix_utc_ms);
        TEST_ASSERT_FALSE(s.has_sats_used);
        TEST_ASSERT_FALSE(s.has_hdop_x100);
        TEST_ASSERT_FALSE(s.has_gga_quality);
        TEST_ASSERT_EQUAL_INT32(0, s.lat_e7);
        TEST_ASSERT_EQUAL_INT32(0, s.lon_e7);
        TEST_ASSERT_EQUAL_INT64(0, s.fix_utc_ms);
        TEST_ASSERT_EQUAL_UINT32(0, s.sats_used);
        TEST_ASSERT_EQUAL_UINT32(2, s.epoch_counter); // the last epoch's, on every heartbeat
        TEST_ASSERT_EQUAL_UINT32(2 + i, s.seq);
        Status st = getStatus();
        TEST_ASSERT_EQUAL_UINT32(before.epochs_total, st.epochs_total);
        TEST_ASSERT_EQUAL_UINT32(before.invalid_epochs_total, st.invalid_epochs_total);
        TEST_ASSERT_EQUAL_UINT32(before.measured_epoch_interval_ms, st.measured_epoch_interval_ms);
        TEST_ASSERT_EQUAL_UINT32(before.dropped_total, st.dropped_total);
        TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ReceiverState_RECEIVER_STATE_SILENT, st.receiver_state);
        TEST_ASSERT_EQUAL_UINT32(2 + i, st.last_seq);
        TEST_ASSERT_EQUAL_UINT32(2 + i, st.produced_total);
    }

    advance(1000);
    feedEpoch(fixEpoch(NOON_MS + 3000));
    Sample next = pollSample();
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NEW_FIX, next.kind);
    TEST_ASSERT_EQUAL_UINT32(3, next.epoch_counter);
    TEST_ASSERT_EQUAL_UINT32(5, next.seq);
    Status st = getStatus();
    TEST_ASSERT_EQUAL_UINT32(3, st.epochs_total);
    TEST_ASSERT_EQUAL_UINT32(1000, st.measured_epoch_interval_ms);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ReceiverState_RECEIVER_STATE_FIX, st.receiver_state);
}

// #24 rule 2: heartbeats are event-driven - none while epochs arrive, also when decimation suppresses the samples:
// epochs every 1000 ms for 20 s at period 5000 give exactly the 4 selected NEW_FIX samples (seconds 5, 10, 15, 20,
// seq 1..4) and no heartbeat, although 4 s pass between samples.
static void test_no_heartbeat_while_epochs_arrive_even_when_decimated(void)
{
    startStream(5000);
    std::vector<Sample> v = runSeconds(NOON_MS + 1000, 20);
    TEST_ASSERT_EQUAL_UINT32(4, v.size());
    for (uint32_t i = 0; i < 4; i++) {
        TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NEW_FIX, v[i].kind);
        TEST_ASSERT_EQUAL_UINT32(i + 1, v[i].seq);
        TEST_ASSERT_EQUAL_UINT32(5 * (i + 1), v[i].epoch_counter);
    }
    Status st = getStatus();
    TEST_ASSERT_EQUAL_UINT32(4, st.produced_total);
    TEST_ASSERT_EQUAL_UINT32(20, st.epochs_total);
    TEST_ASSERT_EQUAL_UINT32(0, st.dropped_total);
}

// #24 rule 2: polled every millisecond, the silence yields exactly one heartbeat per 3001 ms, measured from the latest
// of the last epoch and the last heartbeat (3001, 6002, 9003 ms after the epoch), and an epoch arriving between
// heartbeats restarts the 3 s: the next one comes 3001 ms after that epoch, not after the heartbeat.
static void test_heartbeat_at_most_one_per_3s_of_silence_under_dense_polling(void)
{
    startStream(1000);
    advance(2000);
    feedEpoch(fixEpoch(NOON_MS + 1000));
    TEST_ASSERT_EQUAL_UINT32(1, pollSample().seq);
    const uint32_t epochAt = mono();
    std::vector<Sample> beats;
    for (int ms = 0; ms < 10000; ms++) {
        advance(1);
        rig->engine.poll();
        while (sentCount() > 0)
            beats.push_back(takeSample());
    }
    TEST_ASSERT_EQUAL_UINT32(3, beats.size());
    for (uint32_t i = 0; i < 3; i++) {
        TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_RECEIVER_SILENT, beats[i].kind);
        TEST_ASSERT_EQUAL_UINT32(epochAt + 3001 * (i + 1), beats[i].device_ms);
        TEST_ASSERT_EQUAL_UINT32(2 + i, beats[i].seq);
    }

    keepSessionAlive();
    advance(1500); // 2497 ms after the last heartbeat
    feedEpoch(fixEpoch(NOON_MS + 2000));
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NEW_FIX, pollSample().kind);
    const uint32_t epoch2At = mono();
    beats.clear();
    for (int ms = 0; ms < 3001; ms++) {
        advance(1);
        rig->engine.poll();
        while (sentCount() > 0)
            beats.push_back(takeSample());
    }
    TEST_ASSERT_EQUAL_UINT32(1, beats.size());
    TEST_ASSERT_EQUAL_UINT32(epoch2At + 3001, beats[0].device_ms);
    TEST_ASSERT_EQUAL_UINT32(6, beats[0].seq);
}

// ---- 9.3 expiry, 9.6 backpressure

// A sample 1500 ms old at encryption is sent with age_ms 1500; at 1501 it is dropped, counted in the next sample, and
// used no envelope counter (openNext() checks the counters are consecutive).
static void test_expiry_1500_sent_1501_dropped_without_counter(void)
{
    startStream(1000);
    rig->transport.queueFree = false;
    advance(1000);
    feedEpoch(fixEpoch(NOON_MS + 1000));
    advance(SAMPLE_EXPIRY_MS);
    rig->engine.poll();
    expectNothingSent();
    rig->transport.queueFree = true;
    Sample s = pollSample();
    TEST_ASSERT_EQUAL_UINT32(1500, s.age_ms);
    TEST_ASSERT_EQUAL_UINT32(0, s.dropped_total);

    rig->transport.queueFree = false;
    advance(1000);
    feedEpoch(fixEpoch(NOON_MS + 2000));
    advance(SAMPLE_EXPIRY_MS + 1);
    rig->engine.poll();
    rig->transport.queueFree = true;
    rig->engine.poll();
    expectNothingSent(); // dropped, not sent late
    TEST_ASSERT_FALSE(rig->engine.stream().hasPending());
    advance(500);
    feedEpoch(fixEpoch(NOON_MS + 3000));
    s = pollSample();
    TEST_ASSERT_EQUAL_UINT32(3, s.seq);
    TEST_ASSERT_EQUAL_UINT32(1, s.dropped_total);
    TEST_ASSERT_EQUAL_UINT32(0, s.age_ms);
    TEST_ASSERT_EQUAL_UINT32(1, getStatus().dropped_total);
}

// 9.6: while the phone queue is occupied nothing is handed off, only the newest sample is kept (each replacement
// counted), and it goes out once the queue is empty, carrying dropped_total.
static void test_at_most_one_pending_newest_kept_drops_counted(void)
{
    startStream(1000);
    rig->transport.queueFree = false;
    for (int i = 1; i <= 4; i++) {
        advance(250);
        feedEpoch(fixEpoch(NOON_MS + i * 1000LL));
        for (int p = 0; p < 10; p++) {
            rig->engine.poll();
            advance(10);
        }
        expectNothingSent();
        TEST_ASSERT_TRUE(rig->engine.stream().hasPending());
    }
    Status st = getStatus();
    TEST_ASSERT_EQUAL_UINT32(4, st.last_seq);
    TEST_ASSERT_EQUAL_UINT32(3, st.dropped_total);
    rig->transport.queueFree = true;
    Sample s = pollSample();
    TEST_ASSERT_EQUAL_UINT32(4, s.seq);
    TEST_ASSERT_EQUAL_UINT32(4, s.epoch_counter);
    TEST_ASSERT_EQUAL_UINT32(3, s.dropped_total);
    TEST_ASSERT_EQUAL_UINT32(100, s.age_ms); // taken at encryption, not at production
    TEST_ASSERT_FALSE(rig->engine.stream().hasPending());
    rig->engine.poll();
    expectNothingSent(); // never re-sent
}

// A pending sample that expired and is then replaced counts once, not twice.
static void test_expired_then_replaced_counted_once(void)
{
    startStream(1000);
    rig->transport.queueFree = false;
    advance(1000);
    feedEpoch(fixEpoch(NOON_MS + 1000));
    advance(2000);
    rig->engine.poll();
    feedEpoch(fixEpoch(NOON_MS + 2000));
    rig->transport.queueFree = true;
    Sample s = pollSample();
    TEST_ASSERT_EQUAL_UINT32(2, s.seq);
    TEST_ASSERT_EQUAL_UINT32(1, s.dropped_total);
}

// 9.6: StopStream hands a pending sample off before STOPPED even with the queue occupied; STOPPED is final.
static void test_stop_hands_off_pending_before_stopped(void)
{
    startStream(1000);
    std::vector<Sample> v = runSeconds(NOON_MS + 1000, 2);
    TEST_ASSERT_EQUAL_UINT32(2, v.size());
    rig->transport.queueFree = false;
    advance(1000);
    feedEpoch(fixEpoch(NOON_MS + 3000));
    advance(305);
    rig->engine.poll();
    expectNothingSent();
    Sample s;
    Status st = stopStream(true, &s);
    TEST_ASSERT_EQUAL_UINT32(3, s.seq);
    TEST_ASSERT_EQUAL_UINT32(305, s.age_ms);
    TEST_ASSERT_EQUAL_UINT32(STREAM_ID, st.stream_id);
    TEST_ASSERT_EQUAL_UINT32(3, st.last_seq);
    TEST_ASSERT_EQUAL_UINT32(3, st.produced_total);
    TEST_ASSERT_EQUAL_UINT32(0, st.dropped_total);
    TEST_ASSERT_EQUAL_UINT32(3, st.epochs_total);
    TEST_ASSERT_EQUAL_UINT32(1000, st.measured_epoch_interval_ms);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ReceiverState_RECEIVER_STATE_FIX, st.receiver_state);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_RateEffect_RATE_EFFECT_DELIVERY_ONLY, st.rate_effect);
    TEST_ASSERT_EQUAL(AVAILABLE, st.availability);
    advance(1000);
    feedEpoch(fixEpoch(NOON_MS + 4000));
    rig->engine.poll();
    expectNothingSent(); // stopped: no more samples
}

// 9.6/9.3: a pending sample older than 1500 ms at StopStream is dropped and counted instead of sent.
static void test_stop_with_expired_pending_counts_it(void)
{
    startStream(1000);
    rig->transport.queueFree = false;
    advance(1000);
    feedEpoch(fixEpoch(NOON_MS + 1000));
    advance(SAMPLE_EXPIRY_MS + 1);
    Status st = stopStream(false);
    TEST_ASSERT_EQUAL_UINT32(1, st.last_seq);
    TEST_ASSERT_EQUAL_UINT32(1, st.dropped_total);
}

// 9.1: the frozen status - StopStream retried, GetStreamStatus - is identical in every field, whatever happens to the
// receiver, the availability and the clock afterwards; a new stream replaces it at its own stop.
static void test_frozen_status_identical_in_every_field(void)
{
    startStream(1000);
    runSeconds(NOON_MS + 1000, 3);
    advance(1000);
    feedEpoch(noFixEpoch(NOON_MS + 4000));
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NO_FIX, pollSample().kind);
    advance(1000);
    feedEpoch(fixEpoch(NOON_MS + 5000));
    pollSample();
    Status first = stopStream();
    const Bytes frozen = statusBytes(first);
    TEST_ASSERT_EQUAL_UINT32(5, first.epochs_total);
    TEST_ASSERT_EQUAL_UINT32(1, first.invalid_epochs_total);

    for (int i = 0; i < 4; i++) {
        advance(1000);
        feedEpoch(noFixEpoch(NOON_MS + 6000 + i * 1000LL));
    }
    advance(5000); // receiver now SILENT
    rig->status.value = NO_GNSS;
    Status retry = stopStream();
    TEST_ASSERT_TRUE(statusBytes(retry) == frozen);
    TEST_ASSERT_TRUE(statusBytes(getStatus()) == frozen);
    TEST_ASSERT_EQUAL(AVAILABLE, retry.availability);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ReceiverState_RECEIVER_STATE_FIX, retry.receiver_state);
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_ack_tag,
                             request(msgOf(kynoplan_gnss_v1_SecureMessage_keep_alive_tag)).which_body);
    expectSecureError(request(rateMsg(1000)), kynoplan_gnss_v1_ErrorCode_ERROR_UNSUPPORTED_MESSAGE);
    TEST_ASSERT_TRUE(statusBytes(getStatus()) == frozen);

    rig->status.value = AVAILABLE;
    startStream(2000, STREAM_ID + 9);
    Status second = stopStream();
    TEST_ASSERT_EQUAL_UINT32(STREAM_ID + 9, second.stream_id);
    TEST_ASSERT_EQUAL_UINT32(0, second.last_seq);
    TEST_ASSERT_TRUE(statusBytes(getStatus()) == statusBytes(second));
}

// 9.1: a session that never streamed answers {STOPPED, stream_id 0} to GetStreamStatus and StopStream.
static void test_no_stream_status_stopped_id_0(void)
{
    Status a = getStatus();
    Status b = stopStream();
    TEST_ASSERT_EQUAL_UINT32(0, a.stream_id);
    TEST_ASSERT_EQUAL_UINT32(0, a.last_seq);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_StreamState_STREAM_STATE_STOPPED, a.state);
    TEST_ASSERT_TRUE(statusBytes(a) == statusBytes(b));
}

// 3.6b/9.7: KeepAlive is not answered while STARTING or STREAMING (it still keeps the session), an Ack once STOPPED.
static void test_keepalive_no_ack_while_streaming(void)
{
    startStream(1000);
    keepSessionAlive(); // STARTING
    runSeconds(NOON_MS + 1000, 1);
    keepSessionAlive(); // STREAMING
    for (int i = 0; i < 4; i++) {
        advance(9000);
        keepSessionAlive();
        rig->engine.poll();
        while (sentCount())
            takeSample();
    }
    TEST_ASSERT_TRUE(rig->engine.sessionLive()); // 36 s with only KeepAlives: they refreshed the timer
    stopStream();
    SecureMessage r = request(msgOf(kynoplan_gnss_v1_SecureMessage_keep_alive_tag));
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_ack_tag, r.which_body);
}

// 5/10.2: a session end interrupts the stream without STOPPED, releases the receiver and takes the frozen status
// along; the next session starts with no stream, and a new stream gets a new id.
static void test_session_end_interrupts_stream_without_stopped(void)
{
    startStream(1000);
    rig->transport.queueFree = false;
    advance(1000);
    feedEpoch(fixEpoch(NOON_MS + 1000));
    TEST_ASSERT_TRUE(rig->engine.stream().hasPending());
    rig->engine.onLinkEvent(ProtocolEngine::LinkEvent::NEW_CONNECTION);
    expectNothingSent();
    TEST_ASSERT_FALSE(rig->engine.wantsReceiverAwake());
    TEST_ASSERT_FALSE(rig->engine.stream().hasPending());
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_StreamState_STREAM_STATE_STOPPED, rig->engine.stream().state());
    rig->transport.queueFree = true;
    advance(1000);
    feedEpoch(fixEpoch(NOON_MS + 2000));
    rig->engine.poll();
    expectNothingSent();

    connectClient(); // the reconnect: a new session on the same engine
    Status none = getStatus();
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_StreamState_STREAM_STATE_STOPPED, none.state);
    TEST_ASSERT_EQUAL_UINT32(0, none.stream_id);
    TEST_ASSERT_EQUAL_UINT32(0, none.last_seq);
    rig->entropy.ids.push_back(STREAM_ID); // the interrupted stream's id is redrawn
    startStream(1000, STREAM_ID + 1);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ReceiverState_RECEIVER_STATE_FIX, getStatus().receiver_state); // epoch kept
    advance(1000);
    feedEpoch(fixEpoch(NOON_MS + 3000));
    Sample s = pollSample();
    TEST_ASSERT_EQUAL_UINT32(1, s.seq);
    TEST_ASSERT_EQUAL_UINT32(1, s.epoch_counter);
    TEST_ASSERT_EQUAL_UINT32(0, s.dropped_total);

    rig->engine.onLinkEvent(ProtocolEngine::LinkEvent::CONFIG_RESTART); // a config restart ends it as well
    TEST_ASSERT_FALSE(rig->engine.sessionLive());
    TEST_ASSERT_FALSE(rig->engine.wantsReceiverAwake());
}

// A StartStream that reached the engine without a live session: dropped silently at the session check (8.4).
void expectDroppedWithoutSession()
{
    expectNothingSent();
    TEST_ASSERT_EQUAL_STRING(rejectStageName(RejectStage::SESSION_CHECK), rejectStageName(rig->engine.lastRejectStage()));
    TEST_ASSERT_FALSE(rig->engine.sessionLive());
    TEST_ASSERT_FALSE(rig->engine.wantsReceiverAwake());
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_StreamState_STREAM_STATE_STOPPED, rig->engine.stream().state());
}

// #24 rule 4: a StartStream sealed under the keys of a session that has ended - by EndSession, a link event (closed or
// config restart) or the 30 s timeout - is dropped silently: nothing is sent, no stream_id is drawn, the stream stays
// STOPPED and the receiver is released. It is sealed after the end, with the client channel's next counter, so only
// the missing session can reject it (not a stale counter).
static void test_start_under_ended_session_keys_dropped_silently(void)
{
    enum End { END_SESSION, LINK_CLOSED, CONFIG_RESTART, TIMEOUT };
    const End ends[] = {END_SESSION, LINK_CLOSED, CONFIG_RESTART, TIMEOUT};
    for (End end : ends) {
        freshRig();
        startStream(1000);
        TEST_ASSERT_EQUAL_UINT32(1, runSeconds(NOON_MS + 1000, 1).size());
        switch (end) {
        case END_SESSION:
            TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_ack_tag,
                                     request(msgOf(kynoplan_gnss_v1_SecureMessage_end_session_tag)).which_body);
            break;
        case LINK_CLOSED:
            rig->engine.onLinkEvent(ProtocolEngine::LinkEvent::CLOSED);
            break;
        case CONFIG_RESTART:
            rig->engine.onLinkEvent(ProtocolEngine::LinkEvent::CONFIG_RESTART);
            break;
        case TIMEOUT:
            advance(SESSION_TIMEOUT_MS + 1);
            rig->engine.poll(); // the timeout ends the session before any heartbeat, with SessionEnded{IDLE} (8.8)
            TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_session_ended_tag, openNext().which_body);
            break;
        }
        expectNothingSent();
        TEST_ASSERT_FALSE(rig->engine.sessionLive());
        const int draws = rig->entropy.idDraws;
        rig->entropy.ids.push_back(0x77777777);
        send(startMsg(2000));
        expectDroppedWithoutSession();
        TEST_ASSERT_EQUAL_INT(draws, rig->entropy.idDraws);
        advance(1000);
        feedEpoch(fixEpoch(NOON_MS + 2000));
        advance(RECEIVER_SILENT_MS + 1);
        rig->engine.poll();
        expectNothingSent(); // no sample, no heartbeat: nothing was started
    }
}

// #24 rule 4: a StartStream sealed under an ended session's keys and delivered inside the next session neither
// restarts nor alters that session's stream (same stream_id, period, counters, no draw), sends nothing, and does not
// count as an envelope failure: the session stays live.
static void test_start_under_old_session_keys_ignored_in_new_session(void)
{
    startStream(1000);
    runSeconds(NOON_MS + 1000, 2);
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_ack_tag,
                             request(msgOf(kynoplan_gnss_v1_SecureMessage_end_session_tag)).which_body);
    const Bytes stale = seal(startMsg(2000));
    connectClient();
    startStream(1000, STREAM_ID + 1);
    TEST_ASSERT_EQUAL_UINT32(2, runSeconds(NOON_MS + 3000, 2).size());
    const int draws = rig->entropy.idDraws;
    rig->entropy.ids.push_back(0x77777777);
    feed(stale);
    expectNothingSent();
    TEST_ASSERT_EQUAL_STRING(rejectStageName(RejectStage::SESSION_CHECK), rejectStageName(rig->engine.lastRejectStage()));
    TEST_ASSERT_TRUE(rig->engine.sessionLive());
    TEST_ASSERT_EQUAL_INT(draws, rig->entropy.idDraws);
    rig->entropy.ids.clear();
    Status st = getStatus();
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_StreamState_STREAM_STATE_STREAMING, st.state);
    TEST_ASSERT_EQUAL_UINT32(STREAM_ID + 1, st.stream_id);
    TEST_ASSERT_EQUAL_UINT32(1000, st.requested_period_ms);
    TEST_ASSERT_EQUAL_UINT32(2, st.last_seq);
    TEST_ASSERT_EQUAL_UINT32(2, st.epochs_total);
    std::vector<Sample> v = runSeconds(NOON_MS + 5000, 2); // still every epoch, the same stream
    TEST_ASSERT_EQUAL_UINT32(2, v.size());
    TEST_ASSERT_EQUAL_UINT32(STREAM_ID + 1, v[1].stream_id);
    TEST_ASSERT_EQUAL_UINT32(4, v[1].seq);
    TEST_ASSERT_EQUAL_UINT32(4, v[1].epoch_counter);
}

// #24 rule 4, pre-session: Frame has no StartStream case (it exists only inside SecureMessage), so a plaintext start is
// not expressible. The closest real attempts are dropped silently and start nothing: a secure frame with no session
// at all (an arbitrary client channel), and a StartStream sealed under the correct session keys but sent before
// ClientAuth. The session then established has no stream.
static void test_start_before_session_established_dropped_silently(void)
{
    freshRig(false);
    uint8_t k[16];
    memset(k, 0x5A, sizeof(k));
    TEST_ASSERT_TRUE(rig->client.ch.begin(0x1234, PROTOCOL_VERSION, k, k, SecureChannel::Role::CLIENT));
    send(startMsg(1000));
    expectDroppedWithoutSession();

    Frame auth = clientHelloAndKeys(); // DeviceChallenge received, ClientAuth not yet sent
    send(startMsg(1000));
    expectDroppedWithoutSession();
    finishHandshake(auth);
    Status st = getStatus();
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_StreamState_STREAM_STATE_STOPPED, st.state);
    TEST_ASSERT_EQUAL_UINT32(0, st.stream_id);
    TEST_ASSERT_FALSE(rig->engine.wantsReceiverAwake());
}

// design 2.4: the median of the utcTodMs deltas over the last 15 epochs of the stream; 0 with fewer than 2.
static void test_median_interval_last_15_epochs(void)
{
    startStream(5000);
    advance(1000);
    feedEpoch(fixEpoch(NOON_MS + 1000));
    TEST_ASSERT_EQUAL_UINT32(0, getStatus().measured_epoch_interval_ms);
    int64_t t = NOON_MS + 1000;
    // 14 deltas of 1200 ms, then 7 of 900 ms: the last 15 epochs give 7 x 1200 and 7 x 900 -> (900 + 1200) / 2.
    for (int i = 0; i < 14; i++) {
        advance(1000);
        t += 1200;
        feedEpoch(fixEpoch(t));
    }
    TEST_ASSERT_EQUAL_UINT32(1200, getStatus().measured_epoch_interval_ms);
    keepSessionAlive();
    for (int i = 0; i < 7; i++) {
        advance(1000);
        t += 900;
        feedEpoch(fixEpoch(t));
    }
    TEST_ASSERT_EQUAL_UINT32(1050, getStatus().measured_epoch_interval_ms);
    advance(1000);
    t += 900;
    feedEpoch(fixEpoch(t)); // 8 x 900, 6 x 1200: median 900
    TEST_ASSERT_EQUAL_UINT32(900, getStatus().measured_epoch_interval_ms);
}

// #24 rule 3: with an even number of deltas the median is the mean of the two middle values rounded DOWN - deltas
// 1000 and 1001 give 1000, not 1001 (nor the upper middle); 999, 1000, 1001, 1002 give 1000 as well. Fewer than 2
// epochs (none, one) give 0; a single delta is itself.
static void test_median_even_count_odd_sum_rounds_down(void)
{
    TEST_ASSERT_EQUAL_UINT32(0, startStream(5000).measured_epoch_interval_ms);
    int64_t t = NOON_MS + 1000;
    advance(1000);
    feedEpoch(fixEpoch(t));
    TEST_ASSERT_EQUAL_UINT32(0, getStatus().measured_epoch_interval_ms);
    const uint32_t deltas[] = {1000, 1001, 999, 1002};
    const uint32_t expected[] = {1000, 1000, 1000, 1000}; // 1 delta; 2 (odd sum); 3 (middle); 4 (odd sum)
    for (int i = 0; i < 4; i++) {
        advance(1000);
        t += deltas[i];
        feedEpoch(fixEpoch(t));
        TEST_ASSERT_EQUAL_UINT32(expected[i], getStatus().measured_epoch_interval_ms);
    }
    stopStream(rig->engine.stream().hasPending());
    startStream(5000, STREAM_ID + 1); // a fresh stream: back to 0, and 1001 / 1004 -> 1002 (odd sum 2005)
    TEST_ASSERT_EQUAL_UINT32(0, getStatus().measured_epoch_interval_ms);
    t = NOON_MS + 11000;
    const uint32_t deltas2[] = {1001, 1004};
    for (uint32_t d : deltas2) {
        advance(1000);
        feedEpoch(fixEpoch(t));
        t += d;
    }
    advance(1000);
    feedEpoch(fixEpoch(t));
    TEST_ASSERT_EQUAL_UINT32(1002, getStatus().measured_epoch_interval_ms);
}

// design 2.4 receiver_state: UNKNOWN before any epoch, FIX / ACQUIRING per the last epoch, SILENT after more than
// 3000 ms without one, OFF when the GNSS is unavailable.
static void test_receiver_state_unknown_fix_acquiring_silent_off(void)
{
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ReceiverState_RECEIVER_STATE_UNKNOWN, startStream(1000).receiver_state);
    advance(100);
    feedEpoch(noFixEpoch(NOON_MS + 1000));
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ReceiverState_RECEIVER_STATE_ACQUIRING, getStatus().receiver_state);
    feedEpoch(fixEpoch(NOON_MS + 2000));
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ReceiverState_RECEIVER_STATE_FIX, getStatus().receiver_state);
    advance(RECEIVER_SILENT_MS);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ReceiverState_RECEIVER_STATE_FIX, getStatus().receiver_state);
    advance(1);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ReceiverState_RECEIVER_STATE_SILENT, getStatus().receiver_state);
    rig->status.value = NO_GNSS;
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ReceiverState_RECEIVER_STATE_OFF, getStatus().receiver_state);
}

// design 2.4: poll() asks for 20 ms while a sample waits for the queue, at most 250 ms while streaming, and the
// heartbeat deadline when that is nearer.
static void test_poll_cadence_while_streaming(void)
{
    TEST_ASSERT_EQUAL_UINT32(10000, rig->engine.poll()); // idle: no 1 Hz wake
    startStream(1000);
    TEST_ASSERT_EQUAL_UINT32(250, rig->engine.poll());
    advance(2900);
    TEST_ASSERT_EQUAL_UINT32(101, rig->engine.poll()); // heartbeat at 3001
    rig->transport.queueFree = false;
    feedEpoch(fixEpoch(NOON_MS + 1000));
    TEST_ASSERT_EQUAL_UINT32(20, rig->engine.poll());
    rig->transport.queueFree = true;
    TEST_ASSERT_EQUAL_UINT32(250, rig->engine.poll());
    takeSample();
    stopStream();
    TEST_ASSERT_EQUAL_UINT32(10000, rig->engine.poll());
}

// Epochs before any session, and after the session ended, change nothing on the wire.
static void test_epochs_without_session_send_nothing(void)
{
    freshRig(false);
    for (int i = 0; i < 5; i++) {
        advance(1000);
        feedEpoch(fixEpoch(NOON_MS + i * 1000LL));
        rig->engine.poll();
    }
    expectNothingSent();
    TEST_ASSERT_FALSE(rig->engine.wantsReceiverAwake());
}

// ---- review remediation: expiry while held back, send failures, counter restart, gga_quality presence, status

// 9.3/9.6: a sample held back by an occupied queue is dropped and counted the moment it expires (age 1501), not when
// the queue frees or a newer sample replaces it; poll() asks for 20 ms, or the expiry when that is nearer.
static void test_expired_pending_dropped_while_held_back_poll_aims_at_expiry(void)
{
    startStream(1000);
    rig->transport.queueFree = false;
    advance(1000);
    feedEpoch(fixEpoch(NOON_MS + 1000));
    TEST_ASSERT_EQUAL_UINT32(20, rig->engine.poll());
    advance(SAMPLE_EXPIRY_MS - 10);
    TEST_ASSERT_EQUAL_UINT32(11, rig->engine.poll());
    advance(10); // age 1500: still sendable
    TEST_ASSERT_EQUAL_UINT32(1, rig->engine.poll());
    TEST_ASSERT_TRUE(rig->engine.stream().hasPending());
    advance(1);
    TEST_ASSERT_EQUAL_UINT32(250, rig->engine.poll());
    TEST_ASSERT_FALSE(rig->engine.stream().hasPending());
    expectNothingSent();
    Status st = getStatus();
    TEST_ASSERT_EQUAL_UINT32(1, st.dropped_total);
    TEST_ASSERT_EQUAL_UINT32(1, st.last_seq);
}

// sendFrame() false (no packet for the phone queue): the sealed sample is not sent, stays pending and goes out at the
// next poll under the next counter - the failed seal spent one, so the client sees a counter gap and no sample loss.
// A link that is down seals nothing at all (no gap) and the sample waits. StopStream whose hand-off fails counts the
// sample as dropped, so STOPPED stays consistent (last_seq produced, dropped_total + 1).
static void test_send_failure_or_link_down_keeps_sample_pending_stop_counts_failed_hand_off(void)
{
    startStream(1000);
    advance(1000);
    feedEpoch(fixEpoch(NOON_MS + 1000));
    rig->transport.failSends = 1;
    rig->engine.poll();
    expectNothingSent();
    TEST_ASSERT_TRUE(rig->engine.stream().hasPending()); // no sampleSent() for an unsent frame
    advance(5);
    rig->client.lastCounter++; // spent by the failed send
    Sample s = pollSample();
    TEST_ASSERT_EQUAL_UINT32(1, s.seq);
    TEST_ASSERT_EQUAL_UINT32(5, s.age_ms);
    TEST_ASSERT_EQUAL_UINT32(0, s.dropped_total);
    TEST_ASSERT_FALSE(rig->engine.stream().hasPending());

    rig->transport.up = false;
    advance(1000);
    feedEpoch(fixEpoch(NOON_MS + 2000));
    rig->engine.poll();
    expectNothingSent();
    TEST_ASSERT_TRUE(rig->engine.stream().hasPending());
    rig->transport.up = true;
    s = pollSample(); // openNext() checks the counter is the next one: nothing was sealed while the link was down
    TEST_ASSERT_EQUAL_UINT32(2, s.seq);

    rig->transport.queueFree = false;
    advance(1000);
    feedEpoch(fixEpoch(NOON_MS + 3000));
    rig->engine.poll();
    rig->transport.failSends = 1;
    SecureMessage stop = msgOf(kynoplan_gnss_v1_SecureMessage_stop_stream_tag);
    send(stop);
    rig->client.lastCounter++; // the failed hand-off
    SecureMessage r = openNext();
    TEST_ASSERT_EQUAL_UINT32(stop.request_id, r.request_id);
    expectNothingSent();
    Status st = expectStatus(r);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_StreamState_STREAM_STATE_STOPPED, st.state);
    TEST_ASSERT_EQUAL_UINT32(3, st.last_seq);
    TEST_ASSERT_EQUAL_UINT32(1, st.dropped_total);
    TEST_ASSERT_FALSE(rig->engine.stream().hasPending());
}

// 9.4: epoch_counter counts the stream's epochs, not the assembler's: when NmeaEpochAssembler::reset() restarts its
// count at 1 mid-stream, the stream's epoch_counter continues (4, 5) instead of every later epoch being taken for a
// pre-stream one (no sample at all until the assembler caught up with the old base).
static void test_epoch_counter_continues_across_an_assembler_restart(void)
{
    startStream(1000);
    TEST_ASSERT_EQUAL_UINT32(3, runSeconds(NOON_MS + 1000, 3).size());
    NmeaEpochAssembler restarted; // the glue's assembler after reset()
    for (uint32_t i = 0; i < 2; i++) {
        advance(1000);
        char t[16], b[160];
        snprintf(t, sizeof(t), "1200%02u.00", (unsigned)(4 + i));
        snprintf(b, sizeof(b), "GNGGA,%s,4807.038247,N,01131.000000,E,1,12,0.90,545.40,M,46.90,M,,", t);
        std::string sentences = nmea(b);
        snprintf(b, sizeof(b), "GNRMC,%s,A,4807.038247,N,01131.000000,E,22.40,84.40,271126,,,A,V", t);
        sentences += nmea(b);
        restarted.feed(sentences.data(), sentences.size(), mono() - 50);
        GnssEpoch e;
        TEST_ASSERT_TRUE(restarted.pop(e));
        TEST_ASSERT_EQUAL_UINT32(i + 1, e.epochCounter);
        e.deviceMsComplete = mono();
        rig->engine.onEpoch(e);
        Sample s = pollSample();
        TEST_ASSERT_EQUAL_UINT32(4 + i, s.epoch_counter);
        TEST_ASSERT_EQUAL_UINT32(4 + i, s.seq);
        TEST_ASSERT_EQUAL_INT64(NOON_MS + (4 + i) * 1000LL, s.fix_utc_ms);
    }
    TEST_ASSERT_EQUAL_UINT32(5, getStatus().epochs_total);
}

// 9.3: gga_quality is present only when the GGA carried a quality NMEA defines - an empty field or a 9 is absent, not
// a reported 0 (no fix); a reported 0 is present.
static void test_gga_quality_presence_follows_the_receiver(void)
{
    startStream(1000);
    advance(1000);
    GnssEpoch e = noFixEpoch(NOON_MS + 1000);
    e.hasGgaQuality = false; // the GGA came, its quality field did not
    feedEpoch(e);
    Sample s = pollSample();
    TEST_ASSERT_FALSE(s.has_gga_quality);
    TEST_ASSERT_TRUE(s.has_sats_used && s.has_hdop_x100);
    advance(1000);
    feedEpoch(noFixEpoch(NOON_MS + 2000));
    s = pollSample();
    TEST_ASSERT_TRUE(s.has_gga_quality);
    TEST_ASSERT_EQUAL_UINT32(0, s.gga_quality);
}

// Owner decision (contract #29 pending): the plaintext AuthorizationStatus says ESTABLISHED while a stream runs -
// STREAMING would tell any BLE observer that positions are flowing.
static void test_plaintext_authorization_status_stays_established_while_streaming(void)
{
    startStream(1000);
    runSeconds(NOON_MS + 1000, 2);
    TEST_ASSERT_TRUE(rig->engine.wantsReceiverAwake());
    feed(encode(frameOf(kynoplan_gnss_v1_Frame_get_authorization_status_tag, 77)));
    Frame f = take();
    expectNothingSent();
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_authorization_status_tag, f.which_body);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SessionState_SESSION_STATE_ESTABLISHED, f.body.authorization_status.session_state);
}

// The mangled name probed by the unflagged case resolves in this build.
static void test_unflagged_probe_symbol_resolves_here(void)
{
    TEST_ASSERT_TRUE(&kpProbeStreamSampleSent != nullptr);
}

void setup()
{
    initializeTestEnvironment();
    UNITY_BEGIN();
    RUN_TEST(test_start_from_stopped_answers_starting_and_keeps_receiver_awake);
    RUN_TEST(test_start_unsupported_period_refused_no_rounding);
    RUN_TEST(test_start_refused_unless_available);
    RUN_TEST(test_stream_id_nonzero_and_new_per_stream);
    RUN_TEST(test_start_while_streaming_keeps_stream_id);
    RUN_TEST(test_set_rate_stopped_refused_running_applies_next_epoch);
    RUN_TEST(test_epoch_counter_starts_at_1_after_pre_stream_epochs);
    RUN_TEST(test_decimation_2000_and_5000_by_utc_second);
    RUN_TEST(test_ten_hz_epochs_give_one_sample_per_selected_second);
    RUN_TEST(test_midnight_grid_counters_and_interval);
    RUN_TEST(test_new_fix_fields_follow_receiver_presence);
    RUN_TEST(test_no_fix_fields_never_position_altitude_speed_course);
    RUN_TEST(test_estimated_manual_simulated_fixes_are_no_fix);
    RUN_TEST(test_silence_heartbeat_after_3000_then_every_3001);
    RUN_TEST(test_silence_measured_from_last_epoch_and_off_without_gnss);
    RUN_TEST(test_heartbeat_after_fix_is_no_fix_and_keeps_epoch_bookkeeping);
    RUN_TEST(test_no_heartbeat_while_epochs_arrive_even_when_decimated);
    RUN_TEST(test_heartbeat_at_most_one_per_3s_of_silence_under_dense_polling);
    RUN_TEST(test_expiry_1500_sent_1501_dropped_without_counter);
    RUN_TEST(test_at_most_one_pending_newest_kept_drops_counted);
    RUN_TEST(test_expired_then_replaced_counted_once);
    RUN_TEST(test_stop_hands_off_pending_before_stopped);
    RUN_TEST(test_stop_with_expired_pending_counts_it);
    RUN_TEST(test_frozen_status_identical_in_every_field);
    RUN_TEST(test_no_stream_status_stopped_id_0);
    RUN_TEST(test_keepalive_no_ack_while_streaming);
    RUN_TEST(test_session_end_interrupts_stream_without_stopped);
    RUN_TEST(test_start_under_ended_session_keys_dropped_silently);
    RUN_TEST(test_start_under_old_session_keys_ignored_in_new_session);
    RUN_TEST(test_start_before_session_established_dropped_silently);
    RUN_TEST(test_median_interval_last_15_epochs);
    RUN_TEST(test_median_even_count_odd_sum_rounds_down);
    RUN_TEST(test_receiver_state_unknown_fix_acquiring_silent_off);
    RUN_TEST(test_poll_cadence_while_streaming);
    RUN_TEST(test_epochs_without_session_send_nothing);
    RUN_TEST(test_expired_pending_dropped_while_held_back_poll_aims_at_expiry);
    RUN_TEST(test_send_failure_or_link_down_keeps_sample_pending_stop_counts_failed_hand_off);
    RUN_TEST(test_epoch_counter_continues_across_an_assembler_restart);
    RUN_TEST(test_gga_quality_presence_follows_the_receiver);
    RUN_TEST(test_plaintext_authorization_status_stays_established_while_streaming);
    RUN_TEST(test_unflagged_probe_symbol_resolves_here);
    exit(UNITY_END());
}

void loop() {}

#else // !KYNOPLAN_GNSS_STREAM

#include <unity.h>

void setUp(void) {}
void tearDown(void) {}

// Stream::sampleSent() lives in Stream.cpp.
static void test_stream_not_linked_without_flag(void)
{
    TEST_ASSERT_TRUE_MESSAGE(&kpProbeStreamSampleSent == nullptr, "Stream linked into an unflagged build");
}

void setup()
{
    initializeTestEnvironment();
    UNITY_BEGIN();
    RUN_TEST(test_stream_not_linked_without_flag);
    exit(UNITY_END());
}

void loop() {}

#endif // KYNOPLAN_GNSS_STREAM
