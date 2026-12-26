// Unit tests for the KynoPlan GNSS contract v1.1 receiver accuracy estimates (h_accuracy_dm = 19, v_accuracy_dm = 20):
// gstEstimate() and the GST matching and bounded GST wait of NmeaEpochAssembler (NmeaEpochAssembler.cpp), the field
// gating in Stream::onEpoch() (Stream.cpp), the available_fields argument of fillCapabilities() (ProtocolEngine.cpp)
// and the receiver command sequence of ReceiverGst.h, against the sample_accuracy.json tables of
// test/support/KpProtocolVectorsV1.h (V1_ACC_*, exported from the contract v1.1 draft; regenerate, never edit).
//
// Contract pinned here:
//  - SPEC 9.3 derivation, every derivation row: h = round-half-up(10 * sqrt(LatD^2 + LonD^2)), v = round-half-up(10 *
//    AltD), limited to 1..100000, computed exactly on the whole decimal text, whatever its number of decimals (0.25 m
//    is a tie and rounds up, 0.249 m does not), an empty field giving no value, and a field that is not plain unsigned
//    decimal metres giving no value;
//  - the GST wait ends for the rest of a power session's GST silence after GST_MISSES_BEFORE_NO_WAIT missed GSTs in a
//    row, and comes back with a timed GST line or the next power session;
//  - SPEC 9.3 matching: a GST supplies the estimates only to a NEW_FIX epoch (GGA quality 1..5, RMC A, measured mode)
//    with the same UTC time of day, compared as a time (101542.00 and 101542.000 are the same second), from any talker,
//    whether it arrives before or after the epoch's GGA/RMC. NO_FIX epochs, dead reckoning and RECEIVER_SILENT
//    heartbeats never carry them, even though the receiver keeps printing GST without a fix;
//  - the GST wait: while GST is expected, a valid epoch with no GST yet is held and released by the same-UTC GST, by
//    poll() once GST_WAIT_MS have passed since its completion, by the next epoch (which never overtakes it), or by
//    setGstExpected(false) at the next poll(). Its device_ms stays the completion stamp, so the wait shows in age_ms.
//    Without GST expected, epochs leave exactly as before (no hold);
//  - SPEC 9.2 / 9.3 with the wait (review DEF-002): an epoch completed before StartStream and released after it is
//    receiver state only, so the stream's first sample is the next epoch (epoch_counter 1, nothing superseded);
//    one completed in the StartStream millisecond counts; the RECEIVER_SILENT clock never moves backwards;
//  - SPEC 9.3 / 4.3 samples and capabilities, every row: the fields Stream puts on each fixture epoch, under the
//    fixture mask, encode to exactly the fixture StreamSample bytes, and seal to exactly the fixture frame; the
//    Capabilities response carries 2047 with GST accepted and 511 without, byte for byte;
//  - SPEC 8.6: the worst-case sample with both fields still fits the size budget rows;
//  - receiver commands: GST on is $PAIR062,8,1 and only the success answer turns the estimates on, a refusal is not
//    retried, a missing answer gets a second command; the answer is read from the bytes fed to onByte() (never
//    awaited), and only from a $PAIR001,062 line begun after the command;
//  - ReceiverGstSession (one receiver power session): due RECEIVER_GST_SETTLE_MS after arm(), wrap-safe; a pair left
//    unanswered is due once more RECEIVER_GST_RETRY_MS later, then every RECEIVER_GST_SLOW_RETRY_MS until answered; an
//    acceptance or a refusal ends the retries; clear() (sleep) ends the estimates, any pending retry and any command
//    waiting for its answer. GPS.cpp's use of it (and the save order) is pinned in test_kynoplan_gps_tap.
//
// Regressions guarded: a derivation in floating point or through the 2-decimal parser (0.249 read as a tie); a cap,
// floor or empty-field rule missing; a GST compared as text, matched to another second, matched a day later, attached
// to a NO_FIX or dead-reckoning epoch, or dropped when it arrives before GGA/RMC; a wait that never ends, ends before
// the GST of the same drain, reorders epochs, restamps device_ms, or holds epochs while the receiver does not print GST;
// a held pre-start epoch counted as the stream's first sample, or pulling the silence clock back (false RECEIVER_SILENT);
// the fields sent under mask 511 or on NO_FIX; 2047 advertised without an accepted GST; a GST enable that trusts a
// refusal, a stale answer or another command's answer; a busy receiver left without GST for its whole power session,
// a refusal retried, a retry surviving a sleep.
//
// Without KYNOPLAN_GNSS_STREAM (the default coverage env) the module is not compiled at all, so this suite runs one
// case instead: gstEstimate() must not be linked into an unflagged build (probed through its mangled name, which the
// flagged suite proves resolves). The full suite runs in [env:coverage-kynoplan].
#include "Arduino.h" // declares setup()/loop() with the linkage the framework's main() calls
#include "TestUtil.h"

// Mangled name of kynoplan::gstEstimate(const char *, size_t, const char *, size_t, const char *, size_t).
extern "C" void kpProbeGstEstimate() __asm__("_ZN8kynoplan11gstEstimateEPKcmS1_mS1_m") __attribute__((weak));

#if defined(KYNOPLAN_GNSS_STREAM)
#include "modules/optional/KynoPlanGnss/FrameCodec.h"
#include "modules/optional/KynoPlanGnss/NmeaEpochAssembler.h"
#include "modules/optional/KynoPlanGnss/ProtocolConstants.h"
#include "modules/optional/KynoPlanGnss/ProtocolEngine.h"
#include "modules/optional/KynoPlanGnss/ReceiverGst.h"
#include "modules/optional/KynoPlanGnss/SecureChannel.h"
#include "modules/optional/KynoPlanGnss/Stream.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdint.h>
#include <string>
#include <vector>
// After the generated .pb.h (FrameCodec.h): the vectors fill its structs.
#include "support/KpProtocolVectorsV1.h"
#include <unity.h>

using namespace kynoplan;

namespace
{
typedef kynoplan_gnss_v1_StreamSample Sample;
constexpr const char *LATLON = "4722.614738,N,12230.074070,W";
constexpr uint32_t T0 = 50000; // drain stamp of the first epoch

template <typename T, size_t N> constexpr size_t countOf(const T (&)[N])
{
    return N;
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

std::string gga(const char *time, int quality = 1)
{
    char b[128];
    snprintf(b, sizeof(b), "GNGGA,%s,%s,%d,14,0.87,408.20,M,-30.21,M,,", time, LATLON, quality);
    return nmea(b);
}

std::string rmc(const char *time, const char *status = "A", const char *mode = "A")
{
    char b[128];
    snprintf(b, sizeof(b), "GNRMC,%s,%s,%s,2.43,275.50,010626,,,%s,V", time, status, LATLON, mode);
    return nmea(b);
}

std::string gst(const char *time, const char *latD, const char *lonD, const char *altD, const char *talker = "GN")
{
    char b[128];
    snprintf(b, sizeof(b), "%sGST,%s,2.3,23.4,12.6,153.5,%s,%s,%s", talker, time, latD, lonD, altD);
    return nmea(b);
}

void feedStr(NmeaEpochAssembler &a, const std::string &s, uint32_t ms)
{
    a.feed(s.data(), s.size(), ms);
}

std::vector<GnssEpoch> drain(NmeaEpochAssembler &a)
{
    std::vector<GnssEpoch> out;
    GnssEpoch e;
    while (a.pop(e))
        out.push_back(e);
    return out;
}

// An assembler that expects GST, with one valid GGA+RMC epoch of 10:15:42 completed in the drain stamped T0.
void fixAt(NmeaEpochAssembler &a, const char *time = "101542.00", uint32_t ms = T0)
{
    feedStr(a, gga(time), ms);
    feedStr(a, rmc(time), ms);
}

GnssEpoch only(NmeaEpochAssembler &a)
{
    std::vector<GnssEpoch> v = drain(a);
    TEST_ASSERT_EQUAL_UINT32(1, v.size());
    return v[0];
}

void expectEstimates(const GnssEpoch &e, bool hasH, uint32_t h, bool hasV, uint32_t v)
{
    TEST_ASSERT_EQUAL(hasH, e.hasHAccuracy);
    TEST_ASSERT_EQUAL(hasV, e.hasVAccuracy);
    if (hasH)
        TEST_ASSERT_EQUAL_UINT32(h, e.hAccuracyDm);
    if (hasV)
        TEST_ASSERT_EQUAL_UINT32(v, e.vAccuracyDm);
}

GstEstimate estimate(const char *lat, const char *lon, const char *alt)
{
    return gstEstimate(lat, strlen(lat), lon, strlen(lon), alt, strlen(alt));
}

uint8_t nmeaChecksum(const char *line, size_t &star)
{
    uint8_t sum = 0;
    size_t i = 1;
    for (; line[i] && line[i] != '*'; i++)
        sum ^= (uint8_t)line[i];
    star = i;
    return sum;
}

// Stream entropy: every 4-byte draw is the fixture's stream_id.
struct FixedEntropy : Entropy {
    uint32_t id = 1369956353;
    bool random(uint8_t *out, size_t n) override
    {
        for (size_t i = 0; i < n; i++)
            out[i] = (uint8_t)(id >> (8 * (3 - (i % 4))));
        return true;
    }
    bool ephemeralKeyPair(uint8_t *, uint8_t *) override { return false; }
};

constexpr Availability AVAILABLE = kynoplan_gnss_v1_Availability_AVAILABILITY_AVAILABLE;

// The sample a running 1 s stream produces from e under mask.
Sample sampleFrom(const GnssEpoch &e, uint32_t mask)
{
    FixedEntropy entropy;
    kynoplan::Stream s(entropy);
    RejectStage why = RejectStage::NONE;
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ErrorCode_ERROR_NONE, s.start(1000, AVAILABLE, e.deviceMsComplete - 1, why));
    s.onEpoch(e, AVAILABLE, mask);
    Sample out = kynoplan_gnss_v1_StreamSample_init_zero;
    TEST_ASSERT_EQUAL(kynoplan::Stream::Take::READY, s.takePending(e.deviceMsComplete, out));
    return out;
}

// A ReceiverGstSession and the lines its service() writes.
struct SessionRig {
    ReceiverGstSession s;
    std::vector<std::string> writes;
    void service(uint32_t nowMs)
    {
        s.service([this](const char *line) { writes.push_back(line); }, nowMs);
    }
    void read(const std::string &bytes)
    {
        for (char c : bytes)
            s.onByte(c);
    }
};

std::string gstAnswer(char result)
{
    return nmea(std::string("PAIR001,062,") + result);
}

bool sameBytes(const uint8_t *a, size_t an, KpV1Bytes b)
{
    return an == b.size && (an == 0 || memcmp(a, b.data, an) == 0);
}
} // namespace

void setUp(void) {}
void tearDown(void) {}

// --- SPEC 9.3 derivation ---

static void test_gstEstimate_every_derivation_row_exact(void)
{
    TEST_ASSERT_EQUAL_UINT32(12, countOf(V1_ACC_DERIVATION));
    for (const auto &r : V1_ACC_DERIVATION) {
        const GstEstimate g = estimate(r.gstLatD, r.gstLonD, r.gstAltD);
        TEST_ASSERT_EQUAL_MESSAGE(r.hasHAccuracyDm, g.hasH, r.name);
        TEST_ASSERT_EQUAL_MESSAGE(r.hasVAccuracyDm, g.hasV, r.name);
        if (r.hasHAccuracyDm)
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(r.hAccuracyDm, g.hDm, r.name);
        if (r.hasVAccuracyDm)
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(r.vAccuracyDm, g.vDm, r.name);
    }
}

// Exact ties on both sums: sqrt(0.21^2 + 0.28^2) = 0.35 m and 0.35 m = 3.5 dm both round up to 4; one 0.1 mm less
// rounds down; 0.05 m is the 0.5 dm tie, rounded up to 1 (also the floor).
static void test_gstEstimate_half_up_ties_exact_on_both_axes(void)
{
    GstEstimate g = estimate("0.21", "0.28", "0.35");
    TEST_ASSERT_TRUE(g.hasH && g.hasV);
    TEST_ASSERT_EQUAL_UINT32(4, g.hDm);
    TEST_ASSERT_EQUAL_UINT32(4, g.vDm);
    g = estimate("0.2099", "0.28", "0.3499");
    TEST_ASSERT_EQUAL_UINT32(3, g.hDm);
    TEST_ASSERT_EQUAL_UINT32(3, g.vDm);
    g = estimate("0.05", "0", "0.05");
    TEST_ASSERT_EQUAL_UINT32(1, g.hDm);
    TEST_ASSERT_EQUAL_UINT32(1, g.vDm);
    g = estimate("0.15", "0", "0.15"); // 1.5 dm
    TEST_ASSERT_EQUAL_UINT32(2, g.hDm);
    TEST_ASSERT_EQUAL_UINT32(2, g.vDm);
}

static void test_gstEstimate_limits_floor_1_cap_100000(void)
{
    GstEstimate g = estimate("0.0001", "0.0", "0.0001");
    TEST_ASSERT_EQUAL_UINT32(ACCURACY_MIN_DM, g.hDm);
    TEST_ASSERT_EQUAL_UINT32(ACCURACY_MIN_DM, g.vDm);
    g = estimate("9999.99", "0", "9999.99"); // 99999.9 dm
    TEST_ASSERT_EQUAL_UINT32(100000, g.hDm);
    TEST_ASSERT_EQUAL_UINT32(100000, g.vDm);
    g = estimate("9999.94", "0", "9999.94"); // 99999.4 dm
    TEST_ASSERT_EQUAL_UINT32(99999, g.hDm);
    TEST_ASSERT_EQUAL_UINT32(99999, g.vDm);
    g = estimate("7071.07", "7071.07", "10000.01"); // 100000.0 dm (h), just above 10 km (v)
    TEST_ASSERT_EQUAL_UINT32(100000, g.hDm);
    TEST_ASSERT_EQUAL_UINT32(100000, g.vDm);
    g = estimate("123456789012345678901234567890", "1", "99999999999999999999.5");
    TEST_ASSERT_TRUE(g.hasH && g.hasV);
    TEST_ASSERT_EQUAL_UINT32(100000, g.hDm);
    TEST_ASSERT_EQUAL_UINT32(100000, g.vDm);
}

// Only plain unsigned decimal metres are values; anything else is treated like an empty field.
static void test_gstEstimate_unparsable_or_empty_fields_give_no_value(void)
{
    const char *bad[] = {"", "-1.0", "+1.0", "1.0.0", "1,0", "abc", ".", "1e2", " 1.0", "1.0 "};
    for (const char *b : bad) {
        GstEstimate g = estimate(b, "1.0", b);
        TEST_ASSERT_FALSE_MESSAGE(g.hasH, b);
        TEST_ASSERT_FALSE_MESSAGE(g.hasV, b);
        g = estimate("1.0", b, "1.0");
        TEST_ASSERT_FALSE_MESSAGE(g.hasH, b);
        TEST_ASSERT_TRUE_MESSAGE(g.hasV, b);
    }
    GstEstimate g = estimate(".5", "5.", "12");
    TEST_ASSERT_TRUE(g.hasH && g.hasV);
    TEST_ASSERT_EQUAL_UINT32(50, g.hDm); // sqrt(0.25 + 25) = 5.0249 m
    TEST_ASSERT_EQUAL_UINT32(120, g.vDm);
}

// Review DEF-004: a metre field with more than 4 decimals is a value, derived exactly on all its digits, as the
// reference kpgnss.py (_metres: Fraction of the whole text) derives it. Expected values are the reference's. The
// pairs straddle h ties that only digits past the 4th (up to the 60th) decide: sqrt(0.0525) = 0.2291287847477920003...
// with LonD 0.1 is the 2.5 dm tie. Regressions: more than 4 decimals read as no value (the old behaviour), or digits
// past some precision truncated or rounded (2 instead of 3, or 3 instead of 2, on these rows).
static void test_gstEstimate_any_fraction_length_exact_like_the_reference(void)
{
    struct Row {
        const char *lat, *lon, *alt;
        uint32_t h, v;
    } rows[] = {
        {"0.22913", "0.1", "0.14999999", 3, 1},
        {"0.1767767", "0.1767767", "0.15", 3, 2},
        {"0.17677669", "0.17677669", "0.0499999999999", 2, 1},
        {"0.00001", "0", "0.00001", 1, 1},
        {"0.2291287847477920", "0.1", "0.25", 2, 3},
        {"0.2291287847477921", "0.1", "12.3456789", 3, 123},
        {"0.229128784747792000329402359686400424449222828838398595130362", "0.1", "1", 2, 10},
        {"0.229128784747792000329402359686400424449222828838398595130363", "0.1", "1", 3, 10},
        {"4.10000000", "5.30000000", "11.80000000", 67, 118},
        {"9999.99999999", "0", "10000.0000001", 100000, 100000},
        {"0.0000000001", "0", "0.0000000001", 1, 1},
    };
    for (const Row &r : rows) {
        const GstEstimate g = estimate(r.lat, r.lon, r.alt);
        TEST_ASSERT_TRUE_MESSAGE(g.hasH && g.hasV, r.lat);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(r.h, g.hDm, r.lat);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(r.v, g.vDm, r.alt);
    }
    // The same through a whole GST sentence, at a length the assembler's line still carries
    for (bool above : {false, true}) {
        NmeaEpochAssembler a;
        a.setGstExpected(true);
        fixAt(a);
        feedStr(a,
                gst("101542.00",
                    above ? "0.2291287847477920003294023596864004244493" : "0.2291287847477920003294023596864004244492", "0.1",
                    "1.0"),
                T0);
        expectEstimates(only(a), true, above ? 3 : 2, true, 10);
    }
}

// --- SPEC 9.3 matching ---

// The order on the X1's wire: GGA, RMC, then GST of the same second, all in one drain.
static void test_gst_after_fix_in_same_drain_attaches_without_wait(void)
{
    NmeaEpochAssembler a;
    a.setGstExpected(true);
    fixAt(a);
    TEST_ASSERT_EQUAL_UINT32(0, a.available()); // held for its GST
    feedStr(a, gst("101542.00", "4.1", "5.3", "11.8"), T0);
    const GnssEpoch e = only(a);
    expectEstimates(e, true, 67, true, 118);
    TEST_ASSERT_EQUAL_UINT32(T0, e.deviceMsComplete);
    TEST_ASSERT_EQUAL_UINT32(1, a.stats().gstMatched);
    TEST_ASSERT_EQUAL_UINT32(0, a.stats().gstMissed);
}

static void test_gst_before_fix_attaches_at_completion(void)
{
    NmeaEpochAssembler a;
    a.setGstExpected(true);
    feedStr(a, gst("101542.00", "4.1", "5.3", "11.8"), T0);
    fixAt(a);
    expectEstimates(only(a), true, 67, true, 118);
}

static void test_gst_any_talker_accepted(void)
{
    const char *talkers[] = {"GN", "GP", "GB", "GA", "GL"};
    for (const char *t : talkers) {
        NmeaEpochAssembler a;
        a.setGstExpected(true);
        fixAt(a);
        feedStr(a, gst("101542.00", "3.0", "4.0", "12.0", t), T0);
        std::vector<GnssEpoch> v = drain(a);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, v.size(), t);
        expectEstimates(v[0], true, 50, true, 120);
    }
}

// The draft compares times, not text: 101542.000 is the epoch's second, 101541.00 (the previous one) is not.
static void test_gst_utc_compared_as_time_not_text(void)
{
    NmeaEpochAssembler a;
    a.setGstExpected(true);
    fixAt(a);
    feedStr(a, gst("101542.000", "3.0", "4.0", "12.0"), T0);
    expectEstimates(only(a), true, 50, true, 120);

    NmeaEpochAssembler b;
    b.setGstExpected(true);
    feedStr(b, gst("101541.00", "3.0", "4.0", "12.0"), T0);
    fixAt(b);
    feedStr(b, gst("101541.00", "3.0", "4.0", "12.0"), T0);
    TEST_ASSERT_EQUAL_UINT32(0, b.available());
    b.poll(T0 + NmeaEpochAssembler::GST_WAIT_MS);
    expectEstimates(only(b), false, 0, false, 0);
    TEST_ASSERT_EQUAL_UINT32(1, b.stats().gstMissed);
}

// The receiver keeps printing GST without a fix: NO_FIX and dead reckoning leave at once, without estimates.
static void test_gst_never_attached_without_a_measured_fix(void)
{
    struct Case {
        int quality;
        const char *status;
        const char *mode;
    } cases[] = {{0, "V", "N"}, {6, "A", "E"}, {1, "V", "A"}, {7, "A", "M"}};
    for (const auto &c : cases) {
        NmeaEpochAssembler a;
        a.setGstExpected(true);
        feedStr(a, gst("101542.00", "36.0", "40.0", "45.0"), T0);
        feedStr(a, gga("101542.00", c.quality), T0);
        feedStr(a, rmc("101542.00", c.status, c.mode), T0);
        feedStr(a, gst("101542.00", "36.0", "40.0", "45.0"), T0);
        const GnssEpoch e = only(a);
        TEST_ASSERT_FALSE(e.valid);
        expectEstimates(e, false, 0, false, 0);
        TEST_ASSERT_EQUAL_UINT32(0, a.stats().gstMatched);
    }
}

static void test_gst_bad_checksum_ignored_and_counted(void)
{
    NmeaEpochAssembler a;
    a.setGstExpected(true);
    fixAt(a);
    std::string bad = gst("101542.00", "4.1", "5.3", "11.8");
    bad[bad.size() - 3] = bad[bad.size() - 3] == '0' ? '1' : '0';
    feedStr(a, bad, T0);
    TEST_ASSERT_EQUAL_UINT32(1, a.stats().checksumErrors);
    TEST_ASSERT_EQUAL_UINT32(0, a.available());
    a.poll(T0 + NmeaEpochAssembler::GST_WAIT_MS);
    expectEstimates(only(a), false, 0, false, 0);
}

static void test_gst_empty_fields_give_partial_or_no_estimates(void)
{
    NmeaEpochAssembler a;
    a.setGstExpected(true);
    fixAt(a);
    feedStr(a, gst("101542.00", "4.1", "5.3", ""), T0);
    expectEstimates(only(a), true, 67, false, 0);

    NmeaEpochAssembler b;
    b.setGstExpected(true);
    fixAt(b);
    feedStr(b, gst("101542.00", "", "", ""), T0);
    expectEstimates(only(b), false, 0, false, 0); // the GST of the second came: no reason to wait longer

    NmeaEpochAssembler c; // no time: matches nothing, not a bad sentence
    c.setGstExpected(true);
    fixAt(c);
    feedStr(c, gst("", "4.1", "5.3", "11.8"), T0);
    TEST_ASSERT_EQUAL_UINT32(0, c.available());
    TEST_ASSERT_EQUAL_UINT32(0, c.stats().badSentences);

    NmeaEpochAssembler d; // too few fields: a bad sentence
    d.setGstExpected(true);
    feedStr(d, nmea("GNGST,101542.00,2.3,23.4,12.6,153.5,4.1,5.3"), T0);
    TEST_ASSERT_EQUAL_UINT32(1, d.stats().badSentences);
}

// A GST stamped more than GST_MATCH_WINDOW_MS away never speaks for an epoch, even with the same time of day.
static void test_gst_a_day_old_does_not_match_the_same_time_of_day(void)
{
    NmeaEpochAssembler a;
    a.setGstExpected(true);
    feedStr(a, gst("101542.00", "4.1", "5.3", "11.8"), T0);
    const uint32_t later = T0 + NmeaEpochAssembler::GST_MATCH_WINDOW_MS + 1;
    fixAt(a, "101542.00", later);
    TEST_ASSERT_EQUAL_UINT32(0, a.available());
    a.poll(later + NmeaEpochAssembler::GST_WAIT_MS);
    expectEstimates(only(a), false, 0, false, 0);

    NmeaEpochAssembler b; // at the window's edge it still matches
    b.setGstExpected(true);
    feedStr(b, gst("101542.00", "4.1", "5.3", "11.8"), T0);
    fixAt(b, "101542.00", T0 + NmeaEpochAssembler::GST_MATCH_WINDOW_MS);
    expectEstimates(only(b), true, 67, true, 118);
}

// --- the GST wait ---

// The GST of a burst split across drains arrives with the next drain (about 200 ms later) and is used.
static void test_wait_gst_in_next_drain_used(void)
{
    NmeaEpochAssembler a;
    a.setGstExpected(true);
    fixAt(a);
    a.poll(T0 + 5);
    TEST_ASSERT_EQUAL_UINT32(0, a.available());
    a.poll(T0 + NmeaEpochAssembler::GST_WAIT_MS - 1);
    TEST_ASSERT_EQUAL_UINT32(0, a.available());
    feedStr(a, gst("101542.00", "4.1", "5.3", "11.8"), T0 + 210); // the next drain, before its poll()
    const GnssEpoch e = only(a);
    expectEstimates(e, true, 67, true, 118);
    TEST_ASSERT_EQUAL_UINT32(T0, e.deviceMsComplete); // age_ms includes the wait
    TEST_ASSERT_EQUAL_UINT32(0, a.stats().gstMissed);
}

// Once the bound has passed at a poll(), the epoch leaves without estimates; its late GST changes nothing.
static void test_wait_bound_releases_and_late_gst_dropped(void)
{
    NmeaEpochAssembler a;
    a.setGstExpected(true);
    fixAt(a);
    a.poll(T0 + NmeaEpochAssembler::GST_WAIT_MS - 1);
    TEST_ASSERT_EQUAL_UINT32(0, a.available());
    a.poll(T0 + NmeaEpochAssembler::GST_WAIT_MS);
    const GnssEpoch e = only(a);
    expectEstimates(e, false, 0, false, 0);
    TEST_ASSERT_EQUAL_UINT32(T0, e.deviceMsComplete);
    TEST_ASSERT_EQUAL_UINT32(1, a.stats().gstMissed);
    feedStr(a, gst("101542.00", "4.1", "5.3", "11.8"), T0 + 210);
    a.poll(T0 + 215);
    TEST_ASSERT_EQUAL_UINT32(0, a.available());
    TEST_ASSERT_EQUAL_UINT32(0, a.stats().gstMatched);
}

// The bound is shorter than the GPS drain interval, so a wait never outlasts the next drain.
static void test_wait_bound_shorter_than_one_drain(void)
{
    TEST_ASSERT_TRUE(NmeaEpochAssembler::GST_WAIT_MS > 0);
    TEST_ASSERT_TRUE(NmeaEpochAssembler::GST_WAIT_MS < 200);
    TEST_ASSERT_TRUE(NmeaEpochAssembler::GST_WAIT_MS + 200 < SAMPLE_EXPIRY_MS);
}

static void test_wait_held_epoch_leaves_before_the_next_one(void)
{
    NmeaEpochAssembler a;
    a.setGstExpected(true);
    fixAt(a, "101542.00", T0);
    fixAt(a, "101543.00", T0 + 60); // no poll in between
    feedStr(a, gst("101543.00", "3.0", "4.0", "12.0"), T0 + 60);
    std::vector<GnssEpoch> v = drain(a);
    TEST_ASSERT_EQUAL_UINT32(2, v.size());
    TEST_ASSERT_EQUAL_UINT32(1, v[0].epochCounter);
    expectEstimates(v[0], false, 0, false, 0);
    TEST_ASSERT_EQUAL_UINT32(2, v[1].epochCounter);
    expectEstimates(v[1], true, 50, true, 120);
}

static void test_wait_ends_when_gst_no_longer_expected(void)
{
    NmeaEpochAssembler a;
    a.setGstExpected(true);
    fixAt(a);
    a.setGstExpected(false); // the receiver went to sleep
    TEST_ASSERT_EQUAL_UINT32(0, a.available());
    a.poll(T0 + 1);
    expectEstimates(only(a), false, 0, false, 0);
}

// Without GST (refused, or not an Airoha receiver) every epoch leaves at completion, exactly as before v1.1.
static void test_no_wait_when_gst_not_expected(void)
{
    NmeaEpochAssembler a;
    fixAt(a);
    const GnssEpoch e = only(a);
    TEST_ASSERT_TRUE(e.valid);
    expectEstimates(e, false, 0, false, 0);
    TEST_ASSERT_EQUAL_UINT32(0, a.stats().gstMissed);

    NmeaEpochAssembler b; // the expectation survives reset()
    b.setGstExpected(true);
    b.reset();
    fixAt(b);
    TEST_ASSERT_EQUAL_UINT32(0, b.available());
}

// Review RISK-002: GST accepted at the start of the power session, then the receiver stops printing it. After
// GST_MISSES_BEFORE_NO_WAIT consecutive valid epochs released without their GST, valid epochs leave at completion (each
// still counted as missed) instead of each waiting out GST_WAIT_MS; a timed GST line brings the wait back.
// Regressions: every epoch of the rest of the session delayed by the wait (no stop), a stop after fewer misses, or a
// stop that a reappearing GST never lifts.
static void miss(NmeaEpochAssembler &a, const char *time, uint32_t ms)
{
    fixAt(a, time, ms);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, a.available(), time); // held for its GST
    a.poll(ms + NmeaEpochAssembler::GST_WAIT_MS);
    expectEstimates(only(a), false, 0, false, 0);
}

static void test_wait_stops_after_consecutive_missed_gsts_and_a_gst_line_resumes_it(void)
{
    NmeaEpochAssembler a;
    a.setGstExpected(true);
    miss(a, "101540.00", T0);
    fixAt(a, "101541.00", T0 + 1000); // a match resets the count
    feedStr(a, gst("101541.00", "4.1", "5.3", "11.8"), T0 + 1000);
    expectEstimates(only(a), true, 67, true, 118);
    miss(a, "101542.00", T0 + 2000);
    miss(a, "101543.00", T0 + 3000);
    miss(a, "101544.00", T0 + 4000);
    fixAt(a, "101545.00", T0 + 5000);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, a.available(), "still waiting after 3 missed GSTs");
    expectEstimates(only(a), false, 0, false, 0);
    TEST_ASSERT_EQUAL_UINT32(5, a.stats().gstMissed);

    feedStr(a, gst("101545.00", "4.1", "5.3", "11.8"), T0 + 5000); // GST is back, after its epoch left
    fixAt(a, "101546.00", T0 + 6000);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, a.available(), "a GST line did not bring the wait back");
    feedStr(a, gst("101546.00", "4.1", "5.3", "11.8"), T0 + 6000);
    expectEstimates(only(a), true, 67, true, 118);
}

// The next power session (GST expected again after a false) waits again, whatever the last one missed.
static void test_wait_stopped_by_misses_returns_with_the_next_power_session(void)
{
    NmeaEpochAssembler a;
    a.setGstExpected(true);
    miss(a, "101540.00", T0);
    miss(a, "101541.00", T0 + 1000);
    miss(a, "101542.00", T0 + 2000);
    fixAt(a, "101543.00", T0 + 3000);
    TEST_ASSERT_EQUAL_UINT32(1, drain(a).size()); // test premise: stopped
    a.setGstExpected(false);
    a.poll(T0 + 3500);
    a.setGstExpected(true);
    fixAt(a, "101550.00", T0 + 10000);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, a.available(), "a new power session did not wait for its GST");
}

// --- Stream gating ---

static void test_stream_fields_only_on_new_fix_under_their_bits(void)
{
    NmeaEpochAssembler a;
    a.setGstExpected(true);
    fixAt(a);
    feedStr(a, gst("101542.00", "4.1", "5.3", "11.8"), T0);
    GnssEpoch e = only(a);

    Sample s = sampleFrom(e, AVAILABLE_FIELDS_WITH_ACCURACY);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NEW_FIX, s.kind);
    TEST_ASSERT_TRUE(s.has_h_accuracy_dm && s.has_v_accuracy_dm);
    TEST_ASSERT_EQUAL_UINT32(67, s.h_accuracy_dm);
    TEST_ASSERT_EQUAL_UINT32(118, s.v_accuracy_dm);

    s = sampleFrom(e, AVAILABLE_FIELDS);
    TEST_ASSERT_FALSE(s.has_h_accuracy_dm || s.has_v_accuracy_dm);
    TEST_ASSERT_EQUAL_UINT32(0, s.h_accuracy_dm);
    TEST_ASSERT_EQUAL_UINT32(0, s.v_accuracy_dm);

    s = sampleFrom(e, AVAILABLE_FIELDS | kynoplan_gnss_v1_SampleField_SAMPLE_FIELD_H_ACCURACY);
    TEST_ASSERT_TRUE(s.has_h_accuracy_dm);
    TEST_ASSERT_FALSE(s.has_v_accuracy_dm);

    e.valid = false; // an epoch that somehow carries them: NO_FIX still never does
    s = sampleFrom(e, AVAILABLE_FIELDS_WITH_ACCURACY);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NO_FIX, s.kind);
    TEST_ASSERT_FALSE(s.has_h_accuracy_dm || s.has_v_accuracy_dm);
}

static void test_stream_receiver_silent_carries_no_estimates(void)
{
    FixedEntropy entropy;
    kynoplan::Stream s(entropy);
    RejectStage why = RejectStage::NONE;
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ErrorCode_ERROR_NONE, s.start(1000, AVAILABLE, T0, why));
    s.checkSilence(T0 + RECEIVER_SILENT_MS + 1, AVAILABLE);
    Sample out;
    TEST_ASSERT_EQUAL(kynoplan::Stream::Take::READY, s.takePending(T0 + RECEIVER_SILENT_MS + 1, out));
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_RECEIVER_SILENT, out.kind);
    TEST_ASSERT_FALSE(out.has_h_accuracy_dm || out.has_v_accuracy_dm);
}

// --- a held epoch released after StartStream ---

// An assembler expecting GST, with the 10:15:41 fix and its GST released at T0 - 1000 (pop it).
void fixWithGstBeforeT0(NmeaEpochAssembler &a)
{
    a.setGstExpected(true);
    fixAt(a, "101541.00", T0 - 1000);
    feedStr(a, gst("101541.00", "4.1", "5.3", "11.8"), T0 - 1000);
}

void startAt(kynoplan::Stream &s, uint32_t ms)
{
    RejectStage why = RejectStage::NONE;
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ErrorCode_ERROR_NONE, s.start(1000, AVAILABLE, ms, why));
}

// The held epoch completed before StartStream: released after it, it is receiver state only, so the stream's first
// sample is the next epoch, epoch_counter 1, with nothing superseded.
static void test_held_epoch_released_after_start_is_not_a_stream_sample(void)
{
    for (bool epochBeforeStart : {true, false}) {
        NmeaEpochAssembler a;
        FixedEntropy entropy;
        kynoplan::Stream s(entropy);
        if (epochBeforeStart) {
            fixWithGstBeforeT0(a); // an epoch the stream saw before StartStream: its base is known
            s.onEpoch(only(a), AVAILABLE, AVAILABLE_FIELDS_WITH_ACCURACY);
        } else {
            a.setGstExpected(true);
        }
        fixAt(a, "101542.00", T0);
        TEST_ASSERT_EQUAL_UINT32(0, a.available()); // held for its GST
        startAt(s, T0 + 50);
        a.poll(T0 + NmeaEpochAssembler::GST_WAIT_MS);
        const GnssEpoch held = only(a);
        TEST_ASSERT_EQUAL_UINT32(T0, held.deviceMsComplete);
        s.onEpoch(held, AVAILABLE, AVAILABLE_FIELDS_WITH_ACCURACY);
        TEST_ASSERT_FALSE_MESSAGE(s.hasPending(), "an epoch completed before StartStream became a sample");

        fixAt(a, "101543.00", T0 + 1000);
        feedStr(a, gst("101543.00", "4.1", "5.3", "11.8"), T0 + 1000);
        s.onEpoch(only(a), AVAILABLE, AVAILABLE_FIELDS_WITH_ACCURACY);
        Sample out = kynoplan_gnss_v1_StreamSample_init_zero;
        TEST_ASSERT_EQUAL(kynoplan::Stream::Take::READY, s.takePending(T0 + 1000, out));
        TEST_ASSERT_EQUAL_UINT32(1, out.epoch_counter);
        TEST_ASSERT_EQUAL_UINT32(T0 + 1000, out.device_ms);
        TEST_ASSERT_EQUAL_UINT32(0, out.dropped_total);
        kynoplan_gnss_v1_StreamStatus st;
        s.fillStatus(T0 + 1000, AVAILABLE, st);
        TEST_ASSERT_EQUAL_UINT32(1, st.epochs_total);
    }
}

// The silence clock starts at StartStream; a held epoch completed before it must not pull it back, so no
// RECEIVER_SILENT comes before 3 s after the start.
static void test_held_epoch_released_after_start_keeps_the_silence_clock(void)
{
    NmeaEpochAssembler a;
    FixedEntropy entropy;
    kynoplan::Stream s(entropy);
    fixWithGstBeforeT0(a);
    s.onEpoch(only(a), AVAILABLE, AVAILABLE_FIELDS_WITH_ACCURACY);
    fixAt(a, "101542.00", T0);
    const uint32_t start = T0 + 50;
    startAt(s, start);
    a.poll(T0 + NmeaEpochAssembler::GST_WAIT_MS);
    s.onEpoch(only(a), AVAILABLE, AVAILABLE_FIELDS_WITH_ACCURACY);
    s.checkSilence(start + RECEIVER_SILENT_MS, AVAILABLE);
    TEST_ASSERT_FALSE_MESSAGE(s.hasPending(), "RECEIVER_SILENT before 3 s after StartStream");
    s.checkSilence(start + RECEIVER_SILENT_MS + 1, AVAILABLE);
    Sample out = kynoplan_gnss_v1_StreamSample_init_zero;
    TEST_ASSERT_EQUAL(kynoplan::Stream::Take::READY, s.takePending(start + RECEIVER_SILENT_MS + 1, out));
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_RECEIVER_SILENT, out.kind);
    TEST_ASSERT_EQUAL_UINT32(0, out.epoch_counter);
    TEST_ASSERT_EQUAL_UINT32(0, out.dropped_total);
}

// The boundary: an epoch completed in the StartStream millisecond counts, one completed 1 ms earlier does not.
static void test_epoch_completed_at_the_start_ms_counts(void)
{
    for (uint32_t startDelay : {0u, 1u}) {
        NmeaEpochAssembler a;
        FixedEntropy entropy;
        kynoplan::Stream s(entropy);
        fixWithGstBeforeT0(a);
        s.onEpoch(only(a), AVAILABLE, AVAILABLE_FIELDS_WITH_ACCURACY);
        fixAt(a, "101542.00", T0);
        startAt(s, T0 + startDelay);
        a.poll(T0 + NmeaEpochAssembler::GST_WAIT_MS);
        s.onEpoch(only(a), AVAILABLE, AVAILABLE_FIELDS_WITH_ACCURACY);
        TEST_ASSERT_EQUAL(startDelay == 0, s.hasPending());
    }
}

// A heartbeat moved the silence clock to its own instant; an epoch completed 1 ms earlier and released after it is a
// stream epoch, but the silence clock keeps the later instant.
static void test_silence_clock_never_moves_backwards(void)
{
    NmeaEpochAssembler a;
    FixedEntropy entropy;
    kynoplan::Stream s(entropy);
    a.setGstExpected(true);
    const uint32_t start = T0 - RECEIVER_SILENT_MS - 1;
    startAt(s, start);
    fixAt(a, "101542.00", T0 - 1); // held
    s.checkSilence(T0, AVAILABLE); // the heartbeat at start + 3001
    Sample out = kynoplan_gnss_v1_StreamSample_init_zero;
    TEST_ASSERT_EQUAL(kynoplan::Stream::Take::READY, s.takePending(T0, out));
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_RECEIVER_SILENT, out.kind);
    s.sampleSent();
    a.poll(T0 - 1 + NmeaEpochAssembler::GST_WAIT_MS);
    s.onEpoch(only(a), AVAILABLE, AVAILABLE_FIELDS_WITH_ACCURACY);
    TEST_ASSERT_EQUAL(kynoplan::Stream::Take::READY, s.takePending(T0 - 1 + NmeaEpochAssembler::GST_WAIT_MS, out));
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NEW_FIX, out.kind);
    s.sampleSent();
    s.checkSilence(T0 + RECEIVER_SILENT_MS, AVAILABLE);
    TEST_ASSERT_FALSE_MESSAGE(s.hasPending(), "the silence clock moved back to the epoch's completion");
    TEST_ASSERT_EQUAL_UINT32(1, s.msUntilSilence(T0 + RECEIVER_SILENT_MS));
}

// --- fixtures: samples, capabilities, size budget ---

// Each samples row through the assembler (GGA, RMC, then its GST) and Stream under the row's mask; the estimates and
// kind Stream chose, put on the row's StreamSample, must give exactly its bytes, and the row's SecureMessage seals to
// exactly its frame.
static void test_fixture_samples_every_row_byteExact(void)
{
    TEST_ASSERT_EQUAL_UINT32(8, countOf(V1_ACC_SAMPLES));
    size_t replayed = 0;
    for (const auto &r : V1_ACC_SAMPLES) {
        NmeaEpochAssembler a;
        a.setGstExpected(r.availableFields == AVAILABLE_FIELDS_WITH_ACCURACY);
        feedStr(a, gga(r.epochUtc, (int)r.ggaQuality), T0);
        feedStr(a, rmc(r.epochUtc, r.rmcStatus, r.rmcMode), T0);
        if (r.hasGst)
            feedStr(a, gst(r.gstUtc, r.gstLatD, r.gstLonD, r.gstAltD), T0);
        a.poll(T0 + NmeaEpochAssembler::GST_WAIT_MS);
        std::vector<GnssEpoch> v = drain(a);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, v.size(), r.name);
        const Sample got = sampleFrom(v[0], r.availableFields);

        Sample want;
        r.sample(want);
        TEST_ASSERT_EQUAL_MESSAGE(want.kind, got.kind, r.name);
        TEST_ASSERT_EQUAL_MESSAGE(want.has_h_accuracy_dm, got.has_h_accuracy_dm, r.name);
        TEST_ASSERT_EQUAL_MESSAGE(want.has_v_accuracy_dm, got.has_v_accuracy_dm, r.name);
        Sample built = want;
        built.kind = got.kind;
        built.has_h_accuracy_dm = got.has_h_accuracy_dm;
        built.h_accuracy_dm = got.h_accuracy_dm;
        built.has_v_accuracy_dm = got.has_v_accuracy_dm;
        built.v_accuracy_dm = got.v_accuracy_dm;

        kynoplan_gnss_v1_SecureMessage m = kynoplan_gnss_v1_SecureMessage_init_zero;
        m.which_body = kynoplan_gnss_v1_SecureMessage_sample_tag;
        m.body.sample = built;
        uint8_t buf[MAX_SECURE_MESSAGE_BYTES];
        size_t len = 0;
        TEST_ASSERT_TRUE_MESSAGE(encodeSecureMessage(m, buf, sizeof(buf), len), r.name);
        TEST_ASSERT_TRUE_MESSAGE(sameBytes(buf, len, r.secureMessage), r.name);
        TEST_ASSERT_TRUE_MESSAGE(len == r.streamSample.size + 3 && memcmp(buf + 3, r.streamSample.data, len - 3) == 0, r.name);

        SecureChannel ch;
        TEST_ASSERT_TRUE(ch.begin(V1_ACC_SESSION.sessionId, V1_ACC_SESSION.negotiatedVersion, V1_ACC_SESSION.kC2d.data,
                                  V1_ACC_SESSION.kD2c.data, SecureChannel::Role::DEVICE));
        ch.setCountersForTest(r.counter, 0);
        uint8_t frame[SECURE_FRAME_BYTES];
        TEST_ASSERT_TRUE_MESSAGE(ch.seal(m, frame), r.name);
        TEST_ASSERT_TRUE_MESSAGE(sameBytes(frame, sizeof(frame), r.frame), r.name);
        replayed++;
    }
    TEST_ASSERT_EQUAL_UINT32(countOf(V1_ACC_SAMPLES), replayed);
}

static void test_fixture_capabilities_2047_with_gst_511_without_byteExact(void)
{
    TEST_ASSERT_EQUAL_UINT32(2, countOf(V1_ACC_CAPABILITIES));
    TEST_ASSERT_EQUAL_UINT32(2047, AVAILABLE_FIELDS_WITH_ACCURACY);
    for (const auto &r : V1_ACC_CAPABILITIES) {
        kynoplan_gnss_v1_Frame want;
        r.responseValue(want);
        kynoplan_gnss_v1_Frame f = want; // header, device_model and firmware_version are the fixture's
        fillCapabilities(AVAILABLE, r.gstAccepted ? AVAILABLE_FIELDS_WITH_ACCURACY : AVAILABLE_FIELDS, f.body.capabilities);
        memcpy(f.body.capabilities.device_model, want.body.capabilities.device_model, sizeof(f.body.capabilities.device_model));
        memcpy(f.body.capabilities.firmware_version, want.body.capabilities.firmware_version,
               sizeof(f.body.capabilities.firmware_version));
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(r.availableFields, f.body.capabilities.available_fields, r.name);
        uint8_t buf[MAX_FRAME_BYTES];
        size_t len = 0;
        TEST_ASSERT_TRUE_MESSAGE(encodeFrame(f, buf, sizeof(buf), len), r.name);
        TEST_ASSERT_TRUE_MESSAGE(sameBytes(buf, len, r.responseFrame), r.name);
    }
}

static void test_fixture_size_budget_rows_encode_and_fit(void)
{
    TEST_ASSERT_EQUAL_UINT32(2, countOf(V1_ACC_SIZE_BUDGET));
    for (const auto &r : V1_ACC_SIZE_BUDGET) {
        kynoplan_gnss_v1_SecureMessage m;
        r.decrypted(m);
        uint8_t buf[MAX_SECURE_MESSAGE_BYTES];
        size_t len = 0;
        TEST_ASSERT_TRUE_MESSAGE(encodeSecureMessage(m, buf, sizeof(buf), len), r.name);
        TEST_ASSERT_TRUE_MESSAGE(sameBytes(buf, len, r.secureMessage), r.name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(r.specBytes, len, r.name);
        TEST_ASSERT_TRUE_MESSAGE(len <= r.limitBytes, r.name);
        uint8_t padded[PLAINTEXT_BYTES];
        TEST_ASSERT_TRUE_MESSAGE(padMessage(buf, len, padded), r.name);
    }
}

// --- receiver commands (ReceiverGst.h) ---

static void test_receiver_command_literals_have_valid_checksums(void)
{
    const char *lines[] = {RECEIVER_GST_ON, RECEIVER_GST_OFF};
    for (const char *l : lines) {
        size_t star = 0;
        const uint8_t sum = nmeaChecksum(l, star);
        char want[8];
        snprintf(want, sizeof(want), "*%02X\r\n", sum);
        TEST_ASSERT_EQUAL_STRING_MESSAGE(want, l + star, l);
    }
    TEST_ASSERT_EQUAL_STRING("$PAIR062,8,1*37\r\n", RECEIVER_GST_ON);
    TEST_ASSERT_EQUAL_STRING("$PAIR062,8,0*36\r\n", RECEIVER_GST_OFF);
    TEST_ASSERT_EQUAL_STRING("$PAIR001,062,", RECEIVER_GST_ACK_PREFIX);
}

// The success answer, read among NMEA after the command, turns the estimates on: one command, no save, no retry.
static void test_enable_success_answer_turns_estimates_on_and_never_saves(void)
{
    SessionRig r;
    r.s.arm(0);
    r.service(RECEIVER_GST_SETTLE_MS);
    TEST_ASSERT_EQUAL_UINT32(1, r.writes.size());
    TEST_ASSERT_EQUAL_STRING(RECEIVER_GST_ON, r.writes[0].c_str());
    TEST_ASSERT_TRUE(r.s.awaiting);
    r.read(gga("101542.00") + gstAnswer('0') + rmc("101542.00"));
    TEST_ASSERT_TRUE(r.s.accepted);
    TEST_ASSERT_FALSE(r.s.awaiting);
    r.service(RECEIVER_GST_SETTLE_MS + RECEIVER_GST_RETRY_MS);
    TEST_ASSERT_EQUAL_UINT32(1, r.writes.size());
}

// Results 2..5 are final refusals; 1 (still processing) keeps waiting for the final answer.
static void test_enable_refusal_turns_estimates_off_without_retry(void)
{
    for (char result : {'2', '3', '4', '5'}) {
        SessionRig r;
        r.s.arm(0);
        r.service(RECEIVER_GST_SETTLE_MS);
        r.read(gstAnswer(result));
        TEST_ASSERT_FALSE(r.s.awaiting || r.s.accepted || r.s.pending);
        r.service(RECEIVER_GST_SETTLE_MS + 10 * RECEIVER_GST_RETRY_MS);
        TEST_ASSERT_EQUAL_UINT32(1, r.writes.size());
    }
    SessionRig r;
    r.s.arm(0);
    r.service(RECEIVER_GST_SETTLE_MS);
    r.read(gstAnswer('1'));
    TEST_ASSERT_TRUE_MESSAGE(r.s.awaiting, "'still processing' ended the wait");
    r.read(gstAnswer('0'));
    TEST_ASSERT_TRUE(r.s.accepted);
}

// No answer within RECEIVER_GST_ACK_WAIT_MS: a second command; none to it either: the pair is unanswered. An answer
// to the second command still counts; a late one after the pair ended does not.
static void test_enable_no_answer_retried_once_then_off(void)
{
    const uint32_t t0 = RECEIVER_GST_SETTLE_MS, wait = RECEIVER_GST_ACK_WAIT_MS;
    SessionRig r;
    r.s.arm(0);
    r.service(t0);
    r.service(t0 + wait - 1);
    TEST_ASSERT_EQUAL_UINT32(1, r.writes.size());
    r.service(t0 + wait);
    TEST_ASSERT_EQUAL_UINT32(RECEIVER_GST_ATTEMPTS, r.writes.size());
    for (const auto &w : r.writes)
        TEST_ASSERT_EQUAL_STRING(RECEIVER_GST_ON, w.c_str());
    r.service(t0 + 2 * wait);
    TEST_ASSERT_FALSE(r.s.awaiting);
    TEST_ASSERT_EQUAL((int)GstAnswer::UNANSWERED, (int)r.s.last);
    r.read(gstAnswer('0'));
    TEST_ASSERT_FALSE_MESSAGE(r.s.accepted, "an answer after the pair ended counted");

    SessionRig late;
    late.s.arm(0);
    late.service(t0);
    late.service(t0 + wait);
    late.read(gstAnswer('0'));
    TEST_ASSERT_TRUE(late.s.accepted);
    TEST_ASSERT_EQUAL_UINT32(2, late.writes.size());
}

// Only a line begun after the command is its answer: one already read, or in progress at the command, is not; an
// answer split across drains still is.
static void test_enable_answer_counts_only_from_a_line_begun_after_the_command(void)
{
    SessionRig r;
    r.s.arm(0);
    r.read(gstAnswer('0')); // before the command
    const std::string a = gstAnswer('0');
    r.read(a.substr(0, 5)); // a line in progress at the command
    r.service(RECEIVER_GST_SETTLE_MS);
    r.read(a.substr(5));
    TEST_ASSERT_FALSE_MESSAGE(r.s.accepted, "an answer begun before the command counted");
    r.read(a.substr(0, 9));
    r.read(a.substr(9));
    TEST_ASSERT_TRUE_MESSAGE(r.s.accepted, "an answer split across drains was missed");

    SessionRig other; // the answer to another command
    other.s.arm(0);
    other.service(RECEIVER_GST_SETTLE_MS);
    other.read(nmea("PAIR001,513,0") + nmea("PAIR001,0620,0") + nmea("PAIR001,062,01"));
    TEST_ASSERT_TRUE(other.s.awaiting);
}

// ReceiverGstSession: due exactly RECEIVER_GST_SETTLE_MS after arm(), also across the 32-bit wrap; accepted only on
// the success answer.
static void test_gst_session_is_due_after_the_settle_across_the_wrap(void)
{
    for (uint32_t armAt : {1000u, 0xFFFFFF00u}) {
        SessionRig r;
        TEST_ASSERT_FALSE(r.s.due(armAt));
        r.s.arm(armAt);
        TEST_ASSERT_FALSE(r.s.due(armAt + RECEIVER_GST_SETTLE_MS - 1));
        r.service(armAt + RECEIVER_GST_SETTLE_MS - 1);
        TEST_ASSERT_EQUAL_UINT32(0, r.writes.size());
        TEST_ASSERT_TRUE(r.s.due(armAt + RECEIVER_GST_SETTLE_MS));
        r.service(armAt + RECEIVER_GST_SETTLE_MS);
        r.service(armAt + RECEIVER_GST_SETTLE_MS + RECEIVER_GST_ACK_WAIT_MS - 1);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, r.writes.size(), "the answer window ended early across the wrap");
        r.read(gstAnswer('0'));
        TEST_ASSERT_TRUE(r.s.accepted);
        TEST_ASSERT_FALSE_MESSAGE(r.s.due(armAt + 60000), "an accepted session is due again");
    }
}

// After the early retry, unanswered pairs repeat every RECEIVER_GST_SLOW_RETRY_MS, also across the 32-bit wrap, until
// one is accepted or refused; nothing is sent after that.
static void test_gst_session_keeps_retrying_slowly_until_answered(void)
{
    for (uint32_t armAt : {0u, 0xFFFF0000u}) { // the second wraps between two slow retries
        for (char result : {'0', '3'}) {
            SessionRig r;
            r.s.arm(armAt);
            uint32_t at = armAt + RECEIVER_GST_SETTLE_MS;
            for (unsigned pair = 1; pair <= 5; pair++) {
                r.service(at - 1);
                TEST_ASSERT_EQUAL_UINT32_MESSAGE((pair - 1) * RECEIVER_GST_ATTEMPTS, r.writes.size(), "retried too early");
                for (unsigned i = 0; i <= RECEIVER_GST_ATTEMPTS; i++)
                    r.service(at + i * RECEIVER_GST_ACK_WAIT_MS);
                TEST_ASSERT_EQUAL_UINT32_MESSAGE(pair * RECEIVER_GST_ATTEMPTS, r.writes.size(), "the retries stopped");
                at += pair == 1 ? RECEIVER_GST_RETRY_MS : RECEIVER_GST_SLOW_RETRY_MS;
            }
            r.service(at);
            r.read(gstAnswer(result));
            TEST_ASSERT_EQUAL(result == '0', r.s.accepted);
            const size_t sent = r.writes.size();
            r.service(at + RECEIVER_GST_SLOW_RETRY_MS);
            r.service(at + 10 * RECEIVER_GST_SLOW_RETRY_MS);
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(sent, r.writes.size(), "retried after an answer");
        }
    }
}

// A refusal is final; arm() (the next power session) brings the early retry back and clear() (sleep) cancels a
// pending retry and a command waiting for its answer.
static void test_gst_session_retries_end_with_the_power_session(void)
{
    const uint32_t wait = RECEIVER_GST_ACK_WAIT_MS;
    SessionRig r;
    auto unansweredPair = [&r, wait](uint32_t at) {
        for (unsigned i = 0; i <= RECEIVER_GST_ATTEMPTS; i++)
            r.service(at + i * wait);
    };
    r.s.arm(0);
    unansweredPair(500);
    TEST_ASSERT_FALSE(r.s.accepted);
    TEST_ASSERT_FALSE(r.s.due(500 + RECEIVER_GST_RETRY_MS - 1));
    TEST_ASSERT_TRUE_MESSAGE(r.s.due(500 + RECEIVER_GST_RETRY_MS), "no retry after an unanswered pair");
    unansweredPair(500 + RECEIVER_GST_RETRY_MS);
    TEST_ASSERT_EQUAL_UINT32(2 * RECEIVER_GST_ATTEMPTS, r.writes.size());

    r.s.arm(100000);
    unansweredPair(100500);
    TEST_ASSERT_TRUE_MESSAGE(r.s.due(100500 + RECEIVER_GST_RETRY_MS), "a new power session gets its early retry back");
    unansweredPair(100500 + RECEIVER_GST_RETRY_MS);
    r.s.clear();
    TEST_ASSERT_FALSE_MESSAGE(r.s.due(100500 + RECEIVER_GST_RETRY_MS + RECEIVER_GST_SLOW_RETRY_MS),
                              "a sleep keeps the retry pending");

    r.s.arm(200000);
    r.service(200500);
    r.read(gstAnswer('3'));
    TEST_ASSERT_FALSE_MESSAGE(r.s.due(200500 + RECEIVER_GST_RETRY_MS), "a refusal was retried");

    r.s.arm(300000);
    r.service(300500);
    r.read(gstAnswer('0'));
    r.s.clear();
    TEST_ASSERT_FALSE_MESSAGE(r.s.accepted, "accepted outlives the power session");

    r.s.arm(400000);
    r.service(400500);
    r.s.clear();
    TEST_ASSERT_FALSE_MESSAGE(r.s.awaiting, "a sleep kept the command waiting");
    r.read(gstAnswer('0'));
    TEST_ASSERT_FALSE(r.s.accepted);
}

// The mangled name probed by the unflagged case resolves in this build.
static void test_unflagged_probe_symbol_resolves_here(void)
{
    TEST_ASSERT_TRUE(&kpProbeGstEstimate != nullptr);
}

void setup()
{
    initializeTestEnvironment();
    UNITY_BEGIN();
    RUN_TEST(test_gstEstimate_every_derivation_row_exact);
    RUN_TEST(test_gstEstimate_half_up_ties_exact_on_both_axes);
    RUN_TEST(test_gstEstimate_limits_floor_1_cap_100000);
    RUN_TEST(test_gstEstimate_unparsable_or_empty_fields_give_no_value);
    RUN_TEST(test_gstEstimate_any_fraction_length_exact_like_the_reference);
    RUN_TEST(test_gst_after_fix_in_same_drain_attaches_without_wait);
    RUN_TEST(test_gst_before_fix_attaches_at_completion);
    RUN_TEST(test_gst_any_talker_accepted);
    RUN_TEST(test_gst_utc_compared_as_time_not_text);
    RUN_TEST(test_gst_never_attached_without_a_measured_fix);
    RUN_TEST(test_gst_bad_checksum_ignored_and_counted);
    RUN_TEST(test_gst_empty_fields_give_partial_or_no_estimates);
    RUN_TEST(test_gst_a_day_old_does_not_match_the_same_time_of_day);
    RUN_TEST(test_wait_gst_in_next_drain_used);
    RUN_TEST(test_wait_bound_releases_and_late_gst_dropped);
    RUN_TEST(test_wait_bound_shorter_than_one_drain);
    RUN_TEST(test_wait_held_epoch_leaves_before_the_next_one);
    RUN_TEST(test_wait_ends_when_gst_no_longer_expected);
    RUN_TEST(test_no_wait_when_gst_not_expected);
    RUN_TEST(test_wait_stops_after_consecutive_missed_gsts_and_a_gst_line_resumes_it);
    RUN_TEST(test_wait_stopped_by_misses_returns_with_the_next_power_session);
    RUN_TEST(test_stream_fields_only_on_new_fix_under_their_bits);
    RUN_TEST(test_stream_receiver_silent_carries_no_estimates);
    RUN_TEST(test_held_epoch_released_after_start_is_not_a_stream_sample);
    RUN_TEST(test_held_epoch_released_after_start_keeps_the_silence_clock);
    RUN_TEST(test_epoch_completed_at_the_start_ms_counts);
    RUN_TEST(test_silence_clock_never_moves_backwards);
    RUN_TEST(test_fixture_samples_every_row_byteExact);
    RUN_TEST(test_fixture_capabilities_2047_with_gst_511_without_byteExact);
    RUN_TEST(test_fixture_size_budget_rows_encode_and_fit);
    RUN_TEST(test_receiver_command_literals_have_valid_checksums);
    RUN_TEST(test_enable_success_answer_turns_estimates_on_and_never_saves);
    RUN_TEST(test_enable_refusal_turns_estimates_off_without_retry);
    RUN_TEST(test_enable_no_answer_retried_once_then_off);
    RUN_TEST(test_gst_session_is_due_after_the_settle_across_the_wrap);
    RUN_TEST(test_gst_session_keeps_retrying_slowly_until_answered);
    RUN_TEST(test_gst_session_retries_end_with_the_power_session);
    RUN_TEST(test_enable_answer_counts_only_from_a_line_begun_after_the_command);
    RUN_TEST(test_unflagged_probe_symbol_resolves_here);
    exit(UNITY_END());
}

void loop() {}

#else // !KYNOPLAN_GNSS_STREAM

#include <unity.h>

void setUp(void) {}
void tearDown(void) {}

static void test_accuracy_derivation_not_linked_without_flag(void)
{
    TEST_ASSERT_TRUE_MESSAGE(&kpProbeGstEstimate == nullptr, "gstEstimate linked into an unflagged build");
}

void setup()
{
    initializeTestEnvironment();
    UNITY_BEGIN();
    RUN_TEST(test_accuracy_derivation_not_linked_without_flag);
    exit(UNITY_END());
}

void loop() {}

#endif // KYNOPLAN_GNSS_STREAM
