// KynoPlan GNSS stream tap in src/gps/GPS.cpp: kynoplanGnssOnNmeaByte() fed from GPS::whileActive(),
// kynoplanGnssOnDrainEnd() after every drain, kynoplanGnssWantsReceiverAwake() sampled once per GPS::runOnce()
// (sink registered through kynoplanGnssSetTap() in src/modules/optional/KynoPlanGnss/KynoPlanGnssHooks.cpp), and
// kynoplanGnssKick(), with which the module wakes the GPS thread on stream start.
//
// Why: the stream needs every NMEA byte the receiver produces, including between position fixes, but
// every GPS::publishUpdate() reaches PositionModule::handleNewPosition() -> trySmartBroadcast(), which
// can put a position on LoRa. So the tap must be invisible to the position logic: while a stream wants
// the receiver awake, GPS::down() parks it in GPS_IDLE instead of sleeping, and the IDLE drain hands the
// bytes to the tap only - never to the TinyGPS reader, never to publishUpdate(). The thread runs every
// <= GPS_THREAD_INTERVAL ms to drain, but its wake checks stay on the 5 s ticks the scheduler has
// without the tap, so up()/down() happen at the same instants.
//
// Each case drives GPS::runOnce() the way the OSThread scheduler does - advancing a virtual clock by
// each returned interval - against a scripted receiver that emits a GGA+RMC burst every second while
// its EN pin is high. The tap-active run is compared, event for event, with a run that has no tap.
//
// Regressions guarded:
//   - the tap misses bytes the drain consumed, or the reader stops getting them;
//   - with no stream, anything at all differs from a build without the tap;
//   - a stream does not stop the hard sleep, or the IDLE bytes are discarded instead of tapped;
//   - the IDLE bytes reach the TinyGPS reader, or the faster drain ticks move the wake checks: either
//     adds or moves publishUpdate() calls, i.e. extra LoRa position broadcasts;
//   - the receiver stays powered after the stream ends, or a stream starting mid-sleep starts a search;
//   - the warm lock times learned while the stream keeps the receiver powered outlive the stream: the prediction
//     stays short and every cold search after the stream starts late, moving post-stream publishes;
//   - the stream-mode drain interval loses upstream's 16 ms spread, so drains phase-lock to the 1 s bursts;
//   - a drain ends without kynoplanGnssOnDrainEnd(), so the epoch timeout is judged on a half-read UART;
//   - kynoplanGnssKick() does not reschedule the thread (stream start waits up to 5 s), or the kicked run moves
//     the 5 s wake-check phase and with it the next search.
//
// Receiver GST (Airoha $PAIR062,8; the hooks kynoplanGnssReceiverSaved/Powered/Service and ReceiverGst.h), with
// an AG3335 that answers each written line, guarded against: a configuration saved by setup() or the probe with GST
// still on (it would keep printing without a fix); GST commanded before the 500 ms settle, after setup's save answer
// (where no wake set the time) or after a wake; the accuracy flag outliving a sleep; a busy receiver (no answer) left
// without GST for the whole power session instead of retried 5 s later and then every 30 s, or retried after an answer
// or a sleep; setup() configuring a receiver no detection step has woken, which then ignores every command; the enable reading
// NMEA itself (bytes lost to the tap and TinyGPS) or waiting in runOnce() for the answer; an answer sent before the command, or
// before a sleep, taken as the command's; the tap's line in progress continued past the bytes setup's save wait read.
// GPS::setup() runs its Airoha branch once per process (a file static), so the setup case is registered first among these.
//
// Airoha wake and park over RTC_INT (GPS::airohaLockAwake(), GPS::airohaEnterSleep(), on the simulated pins GPS.h gives this
// env): a receiver woken from a park must be told to stay awake ($PAIR382,1) until it acks, or it may sleep again and leave a
// stream without NMEA. Guarded against: no lock on a wake, or GST armed before it; resends or a reset after the ack; no
// reset, or more than one, without an ack; a single lock after the reset; waits and resets on every wake of a receiver that
// never acks; a park with the lock still held.
//
// KYNOPLAN_GNSS_STREAM reaches GPS.cpp only in [env:coverage-kynoplan]; a #define here could not, as the
// src objects are compiled once per env. Under plain coverage only the baseline-harness cases run.
#include "MeshTypes.h" // before TestUtil.h
#include "TestUtil.h"
#include <unity.h>

#if defined(ARCH_PORTDUINO)

#include "GPSStatus.h"
#include "GpioLogic.h"
#include "Observer.h"
#include "PowerMon.h"
#include "UptimeClock.h"
#include "gps/GPS.h"
#include "gps/RTC.h"
#include "mesh/NodeDB.h"
#include "support/KynoPlanGpsShim.h"
#include "support/NmeaSentence.h"
#include <HardwareSerial.h>
#include <PortduinoGPIO.h>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#if defined(KYNOPLAN_GNSS_STREAM)
#include "modules/optional/KynoPlanGnss/KynoPlanGnssHooks.h"
#include "modules/optional/KynoPlanGnss/ReceiverGst.h"
#endif

namespace
{

class ScriptedSerial : public HardwareSerial
{
  public:
    void begin(unsigned long) override {}
    void begin(unsigned long, uint16_t) override {}
    void end() override {}
    int available() override
    {
        if (!held.empty() && Time::getMillis() - heldAtMs < 0x80000000u) {
            pending += held;
            held.clear();
        }
        const int n = (int)(pending.size() - pos);
        if (n == 0 && ticksWhenEmpty)
            Time::advanceTestMillis(1); // a blocking wait for an answer that never comes still times out
        return n;
    }
    int peek() override { return available() ? (uint8_t)pending[pos] : -1; }
    int read() override
    {
        if (!available())
            return -1;
        consumed += pending[pos];
        return (uint8_t)pending[pos++];
    }
    void flush() override {}
    size_t write(uint8_t c) override
    {
        written += (char)c;
        line += (char)c;
        if (c == '\n') {
            if (answer && saveAnswerDelayMs && line.rfind("$PAIR513", 0) == 0) {
                held = answer(line);
                heldAtMs = Time::getMillis() + saveAnswerDelayMs;
            } else if (answer) {
                pending += answer(line);
            }
            line.clear();
        }
        return 1;
    }
    operator bool() override { return true; }

    void append(const std::string &s) { pending += s; }
    void reset()
    {
        pending.clear();
        consumed.clear();
        written.clear();
        line.clear();
        held.clear();
        pos = 0;
        ticksWhenEmpty = false;
        answer = nullptr;
        saveAnswerDelayMs = 0;
    }
    std::string consumed;                                     // every byte anything read from the port, in order
    std::string written;                                      // every byte written to the receiver, in order
    bool ticksWhenEmpty = false;                              // available() on an empty port advances the test clock by 1 ms
    std::string (*answer)(const std::string &line) = nullptr; // the receiver's reply to each written line
    uint32_t saveAnswerDelayMs = 0;                           // the $PAIR513 answer arrives this much later

  private:
    std::string pending;
    std::string line;
    std::string held; // a delayed answer, readable from heldAtMs
    uint32_t heldAtMs = 0;
    size_t pos = 0;
};

// One second of receiver output: a fixed 3D fix, UTC 12:00:00 + second, 1 Jan 2030 (past any BUILD_EPOCH).
std::string burst(uint32_t second)
{
    char hms[16];
    snprintf(hms, sizeof(hms), "%02u%02u%02u.00", 12 + second / 3600 % 12, second / 60 % 60, second % 60);
    const std::string t = hms;
    return nmea("GPGGA," + t + ",4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,") +
           nmea("GPRMC," + t + ",A,4807.038,N,01131.000,E,000.0,000.0,010130,,,A");
}

// The same second before the first fix after power-on: time only, no position.
std::string noFixBurst(uint32_t second)
{
    char hms[16];
    snprintf(hms, sizeof(hms), "%02u%02u%02u.00", 12 + second / 3600 % 12, second / 60 % 60, second % 60);
    const std::string t = hms;
    return nmea("GPGGA," + t + ",,,,,0,00,99.9,,,,,,") + nmea("GPRMC," + t + ",V,,,,,,,010130,,,N");
}

enum : char { EV_PUBLISH = 'P', EV_UP = 'U', EV_DOWN = 'D' };
struct Event {
    uint32_t atMs;
    char kind;
    bool operator==(const Event &o) const { return atMs == o.atMs && kind == o.kind; }
};

struct Trace {
    std::vector<Event> events; // publishUpdate() notifications and scheduler wake/sleep decisions
    std::vector<GPSPowerState> states;
    uint32_t readerChars = 0;
    uint32_t idleBytesTapped = 0;
    bool consumedAllTapped = false;
    bool pinAlwaysOn = true;
    int32_t lastLatitude = 0;
    std::vector<uint32_t> stateAtMs;      // elapsed ms at which each entry of `states` began
    std::vector<int32_t> streamIntervals; // runOnce() intervals returned while held in GPS_IDLE for the stream
    bool drainEndAfterEveryByte = true;
};

constexpr uint32_t START_MS = 100000;
constexpr uint32_t UPDATE_INTERVAL_S = 30; // > GPS_UPDATE_ALWAYS_ON_THRESHOLD_MS, so the hold-then-sleep path runs

ScriptedSerial serial;
GpioVirtPin enablePin;
Trace *recording = nullptr;
std::string tapped;
bool streamWanted = false;
uint32_t coldStartMs = 0;       // receiver outputs no fix for this long after power-on
uint32_t kickAtMs = UINT32_MAX; // elapsed ms at which the scenario calls kynoplanGnssKick()
size_t bytesSinceDrainEnd = 0;  // bytes tapped since the last kynoplanGnssOnDrainEnd()

struct StatusRecorder {
    int onStatus(const meshtastic::GPSStatus *s)
    {
        recording->events.push_back({Time::getMillis(), EV_PUBLISH});
        recording->lastLatitude = s->getLatitude();
        return 0;
    }
} statusRecorder;

#if defined(KYNOPLAN_GNSS_STREAM)
void tapOnByte(char c, uint32_t)
{
    tapped += c;
    bytesSinceDrainEnd++;
}
void tapOnDrainEnd(uint32_t)
{
    bytesSinceDrainEnd = 0;
}
bool tapWantsAwake()
{
    return streamWanted;
}
#endif

using StreamScript = bool (*)(uint32_t elapsedMs); // what kynoplanGnssWantsReceiverAwake() answers, over time

// Runs the GPS thread for durationMs as the OSThread scheduler would. `script` null: no stream.
Trace runScenario(uint32_t durationMs, StreamScript script)
{
    Trace trace;
    recording = &trace;
    tapped.clear();
    serial.reset();
    streamWanted = false;
    bytesSinceDrainEnd = 0;
    randomSeed(1234);
    resetRTCStateForTests();
    Time::resetMonotonicForTests();
    Time::setTestMillis(START_MS);

    GpsTestShim *shim = new GpsTestShim();
    GpsTestShim::setSerial(&serial);
    shim->enablePin = &enablePin;
    shim->prime();
    CallbackObserver<StatusRecorder, const meshtastic::GPSStatus *> observer(&statusRecorder, &StatusRecorder::onStatus);
    observer.observe(&shim->newStatus);
    shim->enable();
    gps.reset(shim); // kynoplanGnssKick() reschedules the global GPS thread

    uint32_t nextBurstS = 0;
    bool wasPowered = false;
    uint32_t poweredSinceMs = 0;
    for (uint32_t now = START_MS; now - START_MS < durationMs;) {
        const uint32_t elapsed = now - START_MS;
        if (script)
            streamWanted = script(elapsed);
        const bool powered = enablePin.get() == GpioVirtPin::On;
        if (powered && !wasPowered)
            poweredSinceMs = elapsed;
        wasPowered = powered;
        for (; nextBurstS * 1000 <= elapsed; nextBurstS++) {
            if (powered)
                serial.append(elapsed - poweredSinceMs < coldStartMs ? noFixBurst(nextBurstS) : burst(nextBurstS));
        }
        const GPSPowerState before = shim->state();
        const size_t tappedBefore = tapped.size();
        const int32_t interval = shim->tick();
        const GPSPowerState after = shim->state();
        if (before == GPS_IDLE && after != GPS_ACTIVE)
            trace.idleBytesTapped += tapped.size() - tappedBefore;
        if (before != GPS_ACTIVE && after == GPS_ACTIVE)
            trace.events.push_back({now, EV_UP});
        if (before == GPS_ACTIVE && after != GPS_ACTIVE)
            trace.events.push_back({now, EV_DOWN});
        if (trace.states.empty() || trace.states.back() != after) {
            trace.states.push_back(after);
            trace.stateAtMs.push_back(elapsed);
        }
        if (enablePin.get() != GpioVirtPin::On)
            trace.pinAlwaysOn = false;
        if (bytesSinceDrainEnd != 0)
            trace.drainEndAfterEveryByte = false;
        if (before == GPS_IDLE && after == GPS_IDLE && streamWanted)
            trace.streamIntervals.push_back(interval);
        TEST_ASSERT_TRUE_MESSAGE(interval >= 0 && interval <= 5000, "GPS thread interval out of range");
        if (kickAtMs > elapsed && kickAtMs - elapsed <= (uint32_t)interval) {
            // The module starts the stream and kicks; the scheduler runs the thread at once if the kick rescheduled it
            now = START_MS + kickAtMs;
            Time::setTestMillis(now);
            if (script)
                streamWanted = script(kickAtMs);
#if defined(KYNOPLAN_GNSS_STREAM)
            shim->scheduleIn(GPS_THREAD_INTERVAL);
            kynoplanGnssKick();
#endif
            if (shim->scheduledInterval() == 0)
                continue;
            now = START_MS + elapsed + (uint32_t)interval;
        } else {
            now += (uint32_t)interval;
        }
        Time::setTestMillis(now);
    }

    trace.readerChars = shim->readerChars();
    trace.consumedAllTapped = !tapped.empty() && tapped == serial.consumed;
    observer.unobserve(&shim->newStatus);
    gps.release();
    shim->disable();
    delete shim;
    recording = nullptr;
    return trace;
}

bool contains(const std::vector<GPSPowerState> &states, GPSPowerState s)
{
    for (auto x : states)
        if (x == s)
            return true;
    return false;
}

size_t countKind(const Trace &t, char kind)
{
    size_t n = 0;
    for (const auto &e : t.events)
        n += e.kind == kind;
    return n;
}

void assertSameEvents(const Trace &expected, const Trace &actual)
{
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(expected.events.size(), actual.events.size(), "event count differs");
    for (size_t i = 0; i < expected.events.size(); i++) {
        char msg[64];
        snprintf(msg, sizeof(msg), "event %u (%c at %u ms)", (unsigned)i, expected.events[i].kind, expected.events[i].atMs);
        TEST_ASSERT_EQUAL_INT_MESSAGE(expected.events[i].kind, actual.events[i].kind, msg);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(expected.events[i].atMs, actual.events[i].atMs, msg);
    }
}

constexpr uint32_t SCENARIO_MS = 150 * 1000; // several lock -> hold -> publish -> sleep cycles

} // namespace

void setUp(void)
{
    config.position.gps_update_interval = UPDATE_INTERVAL_S;
    config.position.fixed_position = false;
    // DISABLED keeps publishUpdate() off positionModule (null here); newStatus still fires on every publish
    config.position.gps_mode = meshtastic_Config_PositionConfig_GpsMode_DISABLED;
    coldStartMs = 0;
    kickAtMs = UINT32_MAX;
#if defined(KYNOPLAN_GNSS_STREAM)
    kynoplanGnssSetTap(nullptr, nullptr);
#endif
}

void tearDown(void)
{
#if defined(KYNOPLAN_GNSS_STREAM)
    kynoplanGnssSetTap(nullptr, nullptr);
    kynoplanGnssSetLineLostTap(nullptr);
    kynoplanGnssSetReceiverAccuracyForTest(false);
#endif
    Time::useRealClock();
}

// The harness premise every comparison below rests on: without a stream the receiver locks, publishes
// and hard-sleeps on a cycle, several times per scenario.
void test_baseline_harness_cycles_through_hard_sleep(void)
{
    const Trace t = runScenario(SCENARIO_MS, nullptr);
    TEST_ASSERT_TRUE_MESSAGE(contains(t.states, GPS_HARDSLEEP), "baseline must hard-sleep");
    TEST_ASSERT_TRUE_MESSAGE(countKind(t, EV_DOWN) >= 3, "expected several search cycles");
    TEST_ASSERT_TRUE_MESSAGE(countKind(t, EV_PUBLISH) >= 3, "expected publishes");
    TEST_ASSERT_NOT_EQUAL_MESSAGE(0, t.lastLatitude, "the reader never produced a fix");
}

#if defined(KYNOPLAN_GNSS_STREAM)

bool neverWanted(uint32_t)
{
    return false;
}
bool alwaysWanted(uint32_t)
{
    return true;
}
// Wanted from the start, dropped 5 s into the first sleep (first down() is ~21 s in).
bool wantedUntil26s(uint32_t elapsedMs)
{
    return elapsedMs < 26000;
}
// Starts 3 s into the first hard sleep.
bool wantedFrom24s(uint32_t elapsedMs)
{
    return elapsedMs >= 24000;
}

void test_tap_receives_every_byte_the_drain_consumes(void)
{
    kynoplanGnssSetTap(tapOnByte, tapWantsAwake);
    const Trace t = runScenario(SCENARIO_MS, neverWanted);
    TEST_ASSERT_TRUE_MESSAGE(t.consumedAllTapped, "tap must see exactly the bytes read from the UART");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(serial.consumed.size(), t.readerChars, "TinyGPS must still get every byte");
    TEST_ASSERT_NOT_EQUAL_MESSAGE(0, t.lastLatitude, "the reader never produced a fix");
}

void test_no_stream_behaves_exactly_as_without_the_tap(void)
{
    const Trace without = runScenario(SCENARIO_MS, nullptr);
    kynoplanGnssSetTap(tapOnByte, tapWantsAwake);
    const Trace with = runScenario(SCENARIO_MS, neverWanted);
    assertSameEvents(without, with);
    TEST_ASSERT_TRUE_MESSAGE(without.states == with.states, "power state sequence differs");
    TEST_ASSERT_EQUAL_UINT32(without.readerChars, with.readerChars);
}

void test_stream_keeps_the_receiver_powered_and_tapped(void)
{
    kynoplanGnssSetTap(tapOnByte, tapWantsAwake);
    const Trace t = runScenario(SCENARIO_MS, alwaysWanted);
    TEST_ASSERT_FALSE_MESSAGE(contains(t.states, GPS_HARDSLEEP), "a stream must not hard-sleep the receiver");
    TEST_ASSERT_FALSE(contains(t.states, GPS_SOFTSLEEP));
    TEST_ASSERT_TRUE_MESSAGE(contains(t.states, GPS_IDLE), "between fixes the receiver idles");
    TEST_ASSERT_TRUE_MESSAGE(t.pinAlwaysOn, "receiver EN must stay high");
    TEST_ASSERT_TRUE_MESSAGE(t.idleBytesTapped > 0, "NMEA between fixes must reach the tap");
    TEST_ASSERT_TRUE_MESSAGE(t.consumedAllTapped, "no byte may be read without reaching the tap");
    TEST_ASSERT_LESS_THAN_UINT32_MESSAGE(serial.consumed.size(), t.readerChars, "IDLE bytes must not reach TinyGPS");
}

// The "no extra LoRa broadcasts" regression: same publishes, same wake and sleep decisions, same instants.
void test_stream_leaves_publishes_and_scheduler_decisions_identical(void)
{
    const Trace without = runScenario(SCENARIO_MS, nullptr);
    kynoplanGnssSetTap(tapOnByte, tapWantsAwake);
    const Trace with = runScenario(SCENARIO_MS, alwaysWanted);
    TEST_ASSERT_TRUE_MESSAGE(contains(without.states, GPS_HARDSLEEP), "test premise: the baseline sleeps");
    assertSameEvents(without, with);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(without.readerChars, with.readerChars, "TinyGPS input differs");
    TEST_ASSERT_EQUAL_INT32(without.lastLatitude, with.lastLatitude);
}

void test_stream_end_puts_the_receiver_back_to_sleep(void)
{
    const Trace without = runScenario(SCENARIO_MS, nullptr);
    kynoplanGnssSetTap(tapOnByte, tapWantsAwake);
    const Trace with = runScenario(SCENARIO_MS, wantedUntil26s);
    assertSameEvents(without, with);
    // IDLE (held) -> HARDSLEEP once the stream ends, without waiting for the next search
    TEST_ASSERT_TRUE_MESSAGE(with.states.size() >= 3, "expected ACTIVE, IDLE, HARDSLEEP");
    TEST_ASSERT_EQUAL(GPS_ACTIVE, with.states[0]);
    TEST_ASSERT_EQUAL(GPS_IDLE, with.states[1]);
    TEST_ASSERT_EQUAL(GPS_HARDSLEEP, with.states[2]);
}

void test_stream_start_during_sleep_wakes_without_a_search(void)
{
    const Trace without = runScenario(SCENARIO_MS, nullptr);
    kynoplanGnssSetTap(tapOnByte, tapWantsAwake);
    const Trace with = runScenario(SCENARIO_MS, wantedFrom24s);
    assertSameEvents(without, with);
    TEST_ASSERT_TRUE_MESSAGE(with.states.size() >= 3, "expected ACTIVE, HARDSLEEP, IDLE");
    TEST_ASSERT_EQUAL(GPS_HARDSLEEP, with.states[1]);
    TEST_ASSERT_EQUAL(GPS_IDLE, with.states[2]);
    TEST_ASSERT_TRUE_MESSAGE(with.idleBytesTapped > 0, "the woken receiver's NMEA must reach the tap");
}

// Upstream spreads ACTIVE drains over GPS_THREAD_INTERVAL + random(16) so they do not lock to the receiver's 1 s
// bursts and split GGA/RMC pairs the same way every second. Stream drains in GPS_IDLE keep that spread (from their
// own generator, so random() draws, and with them ACTIVE timing, stay as without the tap).
void test_stream_drain_interval_keeps_the_upstream_spread(void)
{
    kynoplanGnssSetTap(tapOnByte, tapWantsAwake);
    const Trace t = runScenario(SCENARIO_MS, alwaysWanted);
    bool seen[16] = {};
    size_t distinct = 0;
    for (int32_t i : t.streamIntervals) {
        TEST_ASSERT_TRUE_MESSAGE(i <= GPS_THREAD_INTERVAL + 15, "stream drain interval above the spread");
        if (i >= GPS_THREAD_INTERVAL && !seen[i - GPS_THREAD_INTERVAL]) {
            seen[i - GPS_THREAD_INTERVAL] = true;
            distinct++;
        }
    }
    TEST_ASSERT_GREATER_OR_EQUAL_UINT32_MESSAGE(8, distinct, "stream drains must spread over the 16 ms window");
}

// NmeaEpochAssembler::poll() runs from kynoplanGnssOnDrainEnd(); every tapped byte must be followed by one before the
// thread sleeps, or the epoch timeout is judged while part of the epoch is still unread.
void test_every_drain_is_followed_by_the_drain_end_hook(void)
{
    kynoplanGnssSetTap(tapOnByte, tapWantsAwake, tapOnDrainEnd);
    const Trace t = runScenario(SCENARIO_MS, alwaysWanted);
    TEST_ASSERT_TRUE(t.idleBytesTapped > 0);
    TEST_ASSERT_TRUE_MESSAGE(t.drainEndAfterEveryByte, "a drain ended without kynoplanGnssOnDrainEnd()");
}

// The module kicks the GPS thread when a stream starts 3 s into a hard sleep: the receiver must power up at that
// instant, not at the next 5 s tick, and the kicked run must neither start a search nor move the wake-check phase.
void test_kick_wakes_the_receiver_at_stream_start_and_keeps_the_schedule(void)
{
    const Trace without = runScenario(SCENARIO_MS, nullptr);
    kynoplanGnssSetTap(tapOnByte, tapWantsAwake);
    const Trace unkicked = runScenario(SCENARIO_MS, wantedFrom24s);
    TEST_ASSERT_TRUE(unkicked.states.size() >= 3);
    TEST_ASSERT_TRUE_MESSAGE(unkicked.stateAtMs[2] > 24000, "test premise: without a kick the wake waits for a tick");
    kickAtMs = 24000;
    const Trace with = runScenario(SCENARIO_MS, wantedFrom24s);
    TEST_ASSERT_TRUE(with.states.size() >= 3);
    TEST_ASSERT_EQUAL(GPS_HARDSLEEP, with.states[1]);
    TEST_ASSERT_EQUAL(GPS_IDLE, with.states[2]);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(24000, with.stateAtMs[2], "the kick must wake the receiver at once");
    assertSameEvents(without, with);
}

// Stream from the 2nd to the 5th search end, with a receiver that needs 20 s from power-on to its first fix. Searches
// 3-5 begin on a receiver the stream kept powered and lock at once. Learning them keeps the cadence during the stream,
// but the model they leave is a warm one: carried past the stream, it starts the cold post-stream searches late and
// moves every publish. GPS::down() restores the model saved when the stream first held the receiver, so after the
// stream the time from each search end to the next search start (60 s minus the prediction, on the 5 s tick grid)
// must be what it is without a stream.
bool wantedFromDown2ToDown5(uint32_t)
{
    const size_t downs = countKind(*recording, EV_DOWN);
    return downs >= 2 && downs < 5;
}

std::vector<uint32_t> gapsAfterDowns(const Trace &t)
{
    std::vector<uint32_t> gaps;
    for (size_t i = 0; i < t.events.size(); i++) {
        if (t.events[i].kind != EV_DOWN)
            continue;
        for (size_t j = i + 1; j < t.events.size(); j++) {
            if (t.events[j].kind == EV_UP) {
                gaps.push_back(t.events[j].atMs - t.events[i].atMs);
                break;
            }
        }
    }
    return gaps;
}

std::vector<uint32_t> searchDurations(const Trace &t)
{
    std::vector<uint32_t> d;
    uint32_t upAt = START_MS;
    for (const Event &e : t.events) {
        if (e.kind == EV_UP)
            upAt = e.atMs;
        else if (e.kind == EV_DOWN)
            d.push_back(e.atMs - upAt);
    }
    return d;
}

void test_searches_on_a_receiver_kept_warm_do_not_shorten_the_lock_prediction(void)
{
    config.position.gps_update_interval = 60;
    coldStartMs = 20000;
    constexpr uint32_t LONG_SCENARIO_MS = 600 * 1000;
    const Trace without = runScenario(LONG_SCENARIO_MS, nullptr);
    kynoplanGnssSetTap(tapOnByte, tapWantsAwake);
    const Trace with = runScenario(LONG_SCENARIO_MS, wantedFromDown2ToDown5);

    const std::vector<uint32_t> coldSearch = searchDurations(without), mixedSearch = searchDurations(with);
    const std::vector<uint32_t> coldGaps = gapsAfterDowns(without), mixedGaps = gapsAfterDowns(with);
    TEST_ASSERT_TRUE_MESSAGE(coldGaps.size() >= 7 && mixedGaps.size() >= 7, "expected 8 search cycles");
    TEST_ASSERT_TRUE(coldSearch.size() >= 5 && mixedSearch.size() >= 5);
    for (size_t i = 2; i < 5; i++) // test premise: the stream made searches 3-5 warm
        TEST_ASSERT_TRUE_MESSAGE(mixedSearch[i] + 10000 < coldSearch[i], "held search was not warm");
    for (size_t i = 5; i < 7; i++) {
        char msg[48];
        snprintf(msg, sizeof(msg), "sleep after search %u", (unsigned)i + 1);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(coldGaps[i], mixedGaps[i], msg);
    }
}

// Receiver GST (Airoha PAIR062,8): GPS::setup(), GPS::setPowerState(), GPS::runOnce() and GPS::probe() against a
// receiver that answers each written line. The port advances the test clock while a wait reads it empty, so an
// unanswered command times out as on the device.
const char *const GST_ACCEPTED = "$PAIR001,062,0*3F\r\n";
const char *const GST_REFUSED = "$PAIR001,062,3*3C\r\n";
std::string gstReply; // the answer to $PAIR062,8,1; empty: none
size_t linesLost = 0; // kynoplanGnssSetLineLostTap() calls
const char *const WAKE_LOCK = "$PAIR382,1*2E\r\n";
uint32_t wakeLocksIgnored = 0; // the receiver leaves this many WAKE_LOCK lines unanswered

void tapOnLineLost()
{
    linesLost++;
}

std::string answerReceiver(const std::string &line)
{
    if (line.rfind("$PAIR513", 0) == 0)
        return "$PAIR001,513,0*3C\r\n";
    if (line.rfind("$PAIR021*", 0) == 0)
        return "$PAIR021,AG3335,S,BASE*00\r\n";
    if (line.rfind(kynoplan::RECEIVER_GST_ON, 0) == 0)
        return gstReply;
    if (line == WAKE_LOCK) {
        if (wakeLocksIgnored == 0)
            return "$PAIR001,382,0*32\r\n";
        wakeLocksIgnored--;
    }
    if (line.rfind("$PAIR650,0", 0) == 0)
        return "$PAIR001,650,0*38\r\n";
    return "";
}

size_t writesOf(const char *line)
{
    size_t n = 0;
    for (size_t at = serial.written.find(line); at != std::string::npos; at = serial.written.find(line, at + 1))
        n++;
    return n;
}

size_t gstOnWrites()
{
    return writesOf(kynoplan::RECEIVER_GST_ON);
}

// The receiver's simulated RESETB: counts the pulses and notes how much had been written to the port at the last one.
struct ResetPin : SimGPIOPin {
    ResetPin() : SimGPIOPin(PIN_GPS_RESET, "GPS reset") {}
    void writePin(PinStatus s) override
    {
        if (s == HIGH) {
            pulses++;
            writtenBefore = serial.written.size();
            serial.append(lateAnswer);
            if (wakeLocksIgnored != 0)
                wakeLocksIgnored = ignoredAfter;
        }
    }
    static size_t pulses;
    static size_t writtenBefore;
    static uint32_t ignoredAfter;  // a pulse sets wakeLocksIgnored to this
    static std::string lateAnswer; // in the port when the receiver is reset
};
size_t ResetPin::pulses = 0;
size_t ResetPin::writtenBefore = 0;
uint32_t ResetPin::ignoredAfter = UINT32_MAX;
std::string ResetPin::lateAnswer;

// Clock frozen while the receiver powers and the thread sets up, so the GST settle starts at exactly START_MS; with a
// delayed save answer, setup()'s wait for it advances the clock by that much instead.
GpsTestShim *airohaReceiver(uint32_t saveAnswerDelayMs = 0)
{
    serial.reset();
    wakeLocksIgnored = 0;
    ResetPin::ignoredAfter = UINT32_MAX;
    ResetPin::lateAnswer.clear();
    serial.answer = answerReceiver;
    serial.saveAnswerDelayMs = saveAnswerDelayMs;
    serial.ticksWhenEmpty = saveAnswerDelayMs != 0;
    Time::resetMonotonicForTests();
    Time::setTestMillis(START_MS);
    kynoplanGnssSetReceiverAccuracyForTest(false);
    kynoplanGnssSetLineLostTap(tapOnLineLost);
    linesLost = 0;
    GpsTestShim *shim = new GpsTestShim();
    GpsTestShim::setSerial(&serial);
    shim->enablePin = &enablePin;
    shim->primeAiroha();
    gps.reset(shim);
    shim->enable();   // powered first, as at boot
    shim->runSetup(); // the first setup() of the run takes its Airoha branch; every later one returns at once
    serial.ticksWhenEmpty = true;
    return shim;
}

void releaseReceiver(GpsTestShim *shim)
{
    gps.release();
    shim->disable();
    delete shim;
    serial.reset();
}

void tickAt(GpsTestShim *shim, uint32_t elapsedMs)
{
    Time::setTestMillis(START_MS + elapsedMs);
    shim->tick();
}

// The GST service runs after the drain, whose empty reads advance this port's clock a few ms: a run meant to come
// just before a deadline is placed this far before it.
constexpr uint32_t DRAIN_MARGIN_MS = 10;

// The GST command's run at elapsedMs, then the next drain, which reads the answer the command got.
void enableAt(GpsTestShim *shim, uint32_t elapsedMs)
{
    tickAt(shim, elapsedMs);
    tickAt(shim, elapsedMs + GPS_THREAD_INTERVAL);
}

void powerAt(GpsTestShim *shim, GPSPowerState s, uint32_t elapsedMs)
{
    serial.ticksWhenEmpty = false; // the wake's buffer clear must not move the power-up instant
    Time::setTestMillis(START_MS + elapsedMs);
    shim->power(s);
    serial.ticksWhenEmpty = true;
}

// Parks the receiver, then wakes it with the clock running and `ignored` wake locks left unanswered. serial.written
// then holds only what the wake wrote. Returns how long the wake took on the test clock.
uint32_t wakeParkedReceiver(GpsTestShim *shim, uint32_t elapsedMs, uint32_t ignored, GPSPowerState wakeTo = GPS_IDLE)
{
    powerAt(shim, GPS_HARDSLEEP, elapsedMs - 10000);
    serial.written.clear();
    ResetPin::pulses = 0;
    wakeLocksIgnored = ignored;
    Time::setTestMillis(START_MS + elapsedMs);
    shim->power(wakeTo); // GPS_IDLE as a stream start does, GPS_ACTIVE as a search does
    return Time::getMillis() - (START_MS + elapsedMs);
}

// GPS::airohaLockAwake() from GPS::setPowerState(): the lock goes out until it is acked, and only then does the GST
// settle start. Regression: no lock, or GST armed before the wait and so commanded while the receiver is still waking.
void test_wake_locks_the_receiver_awake_before_gst(void)
{
    gstReply = GST_ACCEPTED;
    GpsTestShim *shim = airohaReceiver();
    kynoplanGnssSetTap(tapOnByte, tapWantsAwake);
    streamWanted = true;
    const uint32_t took = wakeParkedReceiver(shim, 20000, 5);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(6, writesOf(WAKE_LOCK), "the lock must be resent until it is acked");
    TEST_ASSERT_GREATER_THAN_UINT32_MESSAGE(2 * DRAIN_MARGIN_MS, took, "test premise: the lock took a while");
    TEST_ASSERT_EQUAL_UINT32(0, gstOnWrites());
    tickAt(shim, 20000 + took + kynoplan::RECEIVER_GST_SETTLE_MS - DRAIN_MARGIN_MS);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, gstOnWrites(), "GST was armed before the receiver was locked awake");
    enableAt(shim, 20000 + took + kynoplan::RECEIVER_GST_SETTLE_MS);
    TEST_ASSERT_EQUAL_UINT32(1, gstOnWrites());
    TEST_ASSERT_TRUE(kynoplanGnssReceiverAccuracy());
    releaseReceiver(shim);
}

// The ack ends the wake: no further lock and no reset, which would cost the receiver its warm start.
void test_wake_lock_ack_stops_the_resends(void)
{
    GpsTestShim *shim = airohaReceiver();
    wakeParkedReceiver(shim, 20000, 0);
    TEST_ASSERT_EQUAL_UINT32(1, writesOf(WAKE_LOCK));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, ResetPin::pulses, "an acked wake must not reset the receiver");
    releaseReceiver(shim);
}

// A receiver that never acks is reset once, between two runs of resends. The wait is bounded.
void test_unacked_wake_lock_resets_the_receiver_once(void)
{
    GpsTestShim *shim = airohaReceiver();
    const uint32_t took = wakeParkedReceiver(shim, 20000, UINT32_MAX);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, ResetPin::pulses, "expected exactly one reset");
    const size_t lockLen = strlen(WAKE_LOCK), before = ResetPin::writtenBefore / lockLen;
    TEST_ASSERT_GREATER_THAN_UINT32_MESSAGE(1, before, "the reset must come after resends");
    TEST_ASSERT_GREATER_THAN_UINT32_MESSAGE(before + 1, writesOf(WAKE_LOCK), "the lock must be resent after the reset");
    TEST_ASSERT_LESS_THAN_UINT32_MESSAGE(2500, took, "the wake must stay bounded");
    releaseReceiver(shim);
}

// A receiver still booting after the reset misses the first locks: they are resent until it acks. An ack already in the
// port at the reset answers an earlier lock. Regression: one lock after the reset, or that late ack counted as its answer.
void test_wake_lock_is_resent_after_the_reset_until_acked(void)
{
    GpsTestShim *shim = airohaReceiver();
    ResetPin::ignoredAfter = 3;
    ResetPin::lateAnswer = "$PAIR001,382,0*32\r\n";
    wakeParkedReceiver(shim, 20000, UINT32_MAX);
    TEST_ASSERT_EQUAL_UINT32(1, ResetPin::pulses);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(4, writesOf(WAKE_LOCK) - ResetPin::writtenBefore / strlen(WAKE_LOCK),
                                     "expected three unanswered locks and the acked one after the reset");
    releaseReceiver(shim);
}

// Three failed wakes in a row end the waits and resets: each later wake sends one lock and returns, until a drain reads
// an ack. Regression: every wake of a receiver that never acks blocks the thread, or an answering one never recovers.
void checkWakeBackoff(GPSPowerState wakeTo)
{
    GpsTestShim *shim = airohaReceiver();
    kynoplanGnssSetTap(tapOnByte, tapWantsAwake);
    streamWanted = wakeTo == GPS_IDLE;
    uint32_t at = 0;
    for (unsigned i = 0; i < 3; i++) {
        wakeParkedReceiver(shim, at += 20000, UINT32_MAX, wakeTo);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, ResetPin::pulses, "backed off before three failed wakes");
    }
    for (unsigned i = 0; i < 2; i++) { // unanswered, so the second is no different
        const uint32_t took = wakeParkedReceiver(shim, at += 20000, UINT32_MAX, wakeTo);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, writesOf(WAKE_LOCK), "expected a single lock");
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, ResetPin::pulses, "expected no reset");
        TEST_ASSERT_LESS_THAN_UINT32_MESSAGE(DRAIN_MARGIN_MS, took, "the wake waited");
        tickAt(shim, at + GPS_THREAD_INTERVAL);
    }
    wakeParkedReceiver(shim, at += 20000, 0, wakeTo);
    TEST_ASSERT_EQUAL_UINT32(1, writesOf(WAKE_LOCK));
    tickAt(shim, at + GPS_THREAD_INTERVAL); // reads the ack
    wakeParkedReceiver(shim, at += 20000, 1, wakeTo);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(2, writesOf(WAKE_LOCK), "an ack must bring the resends back");
    releaseReceiver(shim);
}

void test_wake_lock_backs_off_until_an_ack_in_a_stream(void)
{
    checkWakeBackoff(GPS_IDLE);
}

void test_wake_lock_backs_off_until_an_ack_in_a_search(void)
{
    checkWakeBackoff(GPS_ACTIVE);
}

// Only failed wakes in a row count: an acked one starts the count again.
void test_acked_wake_restarts_the_failed_wake_count(void)
{
    GpsTestShim *shim = airohaReceiver();
    uint32_t at = 0;
    for (const uint32_t ignored : {UINT32_MAX, UINT32_MAX, 0u, UINT32_MAX, UINT32_MAX})
        wakeParkedReceiver(shim, at += 20000, ignored);
    wakeParkedReceiver(shim, at += 20000, 1);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(2, writesOf(WAKE_LOCK), "backed off without three failures in a row");
    // An ack that only comes after the reset restarts the count too
    for (unsigned i = 0; i < 2; i++)
        wakeParkedReceiver(shim, at += 20000, UINT32_MAX);
    ResetPin::ignoredAfter = 0;
    wakeParkedReceiver(shim, at += 20000, UINT32_MAX);
    ResetPin::ignoredAfter = UINT32_MAX;
    for (unsigned i = 0; i < 2; i++)
        wakeParkedReceiver(shim, at += 20000, UINT32_MAX);
    wakeParkedReceiver(shim, at += 20000, 1);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(2, writesOf(WAKE_LOCK), "a post-reset ack did not restart the count");
    releaseReceiver(shim);
}

// GPS::airohaEnterSleep(): the lock would keep the receiver out of the backup mode $PAIR650 asks for, so it is released
// first.
void test_sleep_releases_the_wake_lock_first(void)
{
    GpsTestShim *shim = airohaReceiver();
    serial.written.clear();
    powerAt(shim, GPS_HARDSLEEP, 10000);
    const size_t release = serial.written.find("$PAIR382,0*2F\r\n"), park = serial.written.find("$PAIR650,0*25\r\n");
    TEST_ASSERT_TRUE(park != std::string::npos);
    TEST_ASSERT_TRUE_MESSAGE(release != std::string::npos && release < park, "parked with the sleep lock held");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, writesOf("$PAIR650,0*25\r\n"), "an acked $PAIR650 was resent");
    releaseReceiver(shim);
}

// GPS::setup(), Airoha branch: the saved configuration must not carry a GST turned on earlier in the power session
// (a saved GST keeps printing without a fix), so GST_OFF goes before the save; GST is then turned on for this session
// only, 500 ms after setup itself. At boot the receiver powers up before setup() has run (no wake arms GST then), so
// without its own wake time the command would go out at once instead of after the settle. The settle counts from the
// save's answer (review DEF-005): here the receiver answers the save 300 ms late, and a settle timed from before that
// wait would command GST 300 ms early, while the receiver may still be saving. The model is preset here, so no
// detection step has sent the wake command, as after a detection from the boot banner: setup() must send it itself.
void test_airoha_setup_saves_without_gst_and_enables_it_after_the_settle(void)
{
    gstReply = GST_ACCEPTED;
    GpsTestShim *shim = airohaReceiver(300);
    const uint32_t setupEnd = Time::getMillis() - START_MS;
    TEST_ASSERT_TRUE_MESSAGE(setupEnd >= 300, "test premise: setup() waited for the late save answer");
    const std::string &w = serial.written;
    const size_t rate = w.find("$PAIR050,1000"), off = w.find(kynoplan::RECEIVER_GST_OFF), save = w.find("$PAIR513");
    TEST_ASSERT_TRUE_MESSAGE(rate != std::string::npos, "test premise: the run's first setup() took the Airoha branch");
    const size_t wake = w.find("$PAIR382,1*2E\r\n"), constellations = w.find("$PAIR066");
    TEST_ASSERT_TRUE(constellations != std::string::npos);
    TEST_ASSERT_TRUE_MESSAGE(wake != std::string::npos && wake < constellations, "configured without a wake first");
    TEST_ASSERT_TRUE_MESSAGE(off != std::string::npos && rate < off && off < save, "GST off, then the save");
    TEST_ASSERT_EQUAL_UINT32(0, gstOnWrites());
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, linesLost, "the save's answer wait must drop the tap's line in progress");
    tickAt(shim, 300 + kynoplan::RECEIVER_GST_SETTLE_MS - DRAIN_MARGIN_MS);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, gstOnWrites(), "GST commanded before the settle after the save's answer");
    TEST_ASSERT_FALSE(kynoplanGnssReceiverAccuracy());
    enableAt(shim, setupEnd + kynoplan::RECEIVER_GST_SETTLE_MS);
    TEST_ASSERT_EQUAL_UINT32(1, gstOnWrites());
    TEST_ASSERT_TRUE(kynoplanGnssReceiverAccuracy());
    tickAt(shim, 20000);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, gstOnWrites(), "an accepted GST is commanded once per power session");
    releaseReceiver(shim);
}

// GPS::setPowerState(): the receiver's GST lasts one power session, so sleeping drops the accuracy flag at once
// (GetCapabilities and the epoch GST wait follow it), and every wake turns GST on again after the settle.
void test_sleep_ends_the_receiver_gst_and_each_wake_enables_it_again(void)
{
    gstReply = GST_ACCEPTED;
    GpsTestShim *shim = airohaReceiver();
    enableAt(shim, kynoplan::RECEIVER_GST_SETTLE_MS);
    TEST_ASSERT_TRUE(kynoplanGnssReceiverAccuracy());
    const size_t before = gstOnWrites();
    powerAt(shim, GPS_HARDSLEEP, 10000);
    TEST_ASSERT_FALSE_MESSAGE(kynoplanGnssReceiverAccuracy(), "GST ends with the power session");
    powerAt(shim, GPS_ACTIVE, 20000);
    tickAt(shim, 20000 + kynoplan::RECEIVER_GST_SETTLE_MS - DRAIN_MARGIN_MS);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(before, gstOnWrites(), "GST commanded before the settle after the wake");
    TEST_ASSERT_FALSE(kynoplanGnssReceiverAccuracy());
    enableAt(shim, 20000 + kynoplan::RECEIVER_GST_SETTLE_MS);
    TEST_ASSERT_EQUAL_UINT32(before + 1, gstOnWrites());
    TEST_ASSERT_TRUE(kynoplanGnssReceiverAccuracy());
    releaseReceiver(shim);
}

// GPS::probe(), Airoha step: it saves the receiver configuration, so it turns GST off first, as setup() does.
void test_probe_turns_receiver_gst_off_before_it_saves(void)
{
    GpsTestShim *shim = airohaReceiver();
    serial.written.clear();
    TEST_ASSERT_EQUAL(GNSS_MODEL_AG3335, shim->probeAirohaStep());
    const size_t off = serial.written.find(kynoplan::RECEIVER_GST_OFF), save = serial.written.find("$PAIR513");
    TEST_ASSERT_TRUE(save != std::string::npos);
    TEST_ASSERT_TRUE_MESSAGE(off != std::string::npos && off < save, "GST off, then the save");
    releaseReceiver(shim);
}

// A receiver busy at the settle (both commands of the pair unanswered) gets one more pair RECEIVER_GST_RETRY_MS later
// in the same power session, which turns GST on if it answers then; without it the session runs without estimates.
void test_unanswered_gst_is_retried_once_a_few_seconds_later(void)
{
    gstReply = "";
    GpsTestShim *shim = airohaReceiver();
    const uint32_t start = kynoplan::RECEIVER_GST_SETTLE_MS, wait = kynoplan::RECEIVER_GST_ACK_WAIT_MS;
    tickAt(shim, start);
    TEST_ASSERT_EQUAL_UINT32(1, gstOnWrites());
    tickAt(shim, start + wait - DRAIN_MARGIN_MS);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, gstOnWrites(), "second command before the answer window ended");
    tickAt(shim, start + wait);
    TEST_ASSERT_EQUAL_UINT32(kynoplan::RECEIVER_GST_ATTEMPTS, gstOnWrites());
    tickAt(shim, start + 2 * wait);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan::RECEIVER_GST_ATTEMPTS, gstOnWrites(), "a third command in the pair");
    TEST_ASSERT_FALSE(kynoplanGnssReceiverAccuracy());
    gstReply = GST_ACCEPTED;
    tickAt(shim, start + kynoplan::RECEIVER_GST_RETRY_MS - DRAIN_MARGIN_MS);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan::RECEIVER_GST_ATTEMPTS, gstOnWrites(), "retried too early");
    enableAt(shim, start + kynoplan::RECEIVER_GST_RETRY_MS);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan::RECEIVER_GST_ATTEMPTS + 1, gstOnWrites(), "no retry");
    TEST_ASSERT_TRUE(kynoplanGnssReceiverAccuracy());
    releaseReceiver(shim);
}

// Runs an unanswered pair begun at elapsedMs to its end.
void unansweredPairAt(GpsTestShim *shim, uint32_t elapsedMs)
{
    for (unsigned i = 0; i <= kynoplan::RECEIVER_GST_ATTEMPTS; i++)
        tickAt(shim, elapsedMs + i * kynoplan::RECEIVER_GST_ACK_WAIT_MS);
}

// A receiver that ignores the pair and its early retry gets a pair every RECEIVER_GST_SLOW_RETRY_MS in the same power
// session; once it answers one, GST is on and no more go out.
void test_unanswered_gst_recovers_later_in_the_same_power_session(void)
{
    gstReply = "";
    GpsTestShim *shim = airohaReceiver();
    const uint32_t pair = kynoplan::RECEIVER_GST_ATTEMPTS, slow = kynoplan::RECEIVER_GST_SLOW_RETRY_MS;
    const uint32_t early = kynoplan::RECEIVER_GST_SETTLE_MS + kynoplan::RECEIVER_GST_RETRY_MS;
    unansweredPairAt(shim, kynoplan::RECEIVER_GST_SETTLE_MS);
    unansweredPairAt(shim, early);
    TEST_ASSERT_EQUAL_UINT32(2 * pair, gstOnWrites());
    tickAt(shim, early + slow - DRAIN_MARGIN_MS);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(2 * pair, gstOnWrites(), "the slow retry came early");
    unansweredPairAt(shim, early + slow);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(3 * pair, gstOnWrites(), "no slow retry");
    TEST_ASSERT_FALSE(kynoplanGnssReceiverAccuracy());
    gstReply = GST_ACCEPTED;
    enableAt(shim, early + 2 * slow);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(3 * pair + 1, gstOnWrites(), "the slow retries stopped");
    TEST_ASSERT_TRUE(kynoplanGnssReceiverAccuracy());
    tickAt(shim, early + 4 * slow);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(3 * pair + 1, gstOnWrites(), "retried after the receiver accepted");
    TEST_ASSERT_EQUAL_MESSAGE(GPS_ACTIVE, shim->state(), "test premise: one power session throughout");
    releaseReceiver(shim);
}

// A slow retry falling due while the receiver sleeps is not sent; the wake starts over with its own pair and early
// retry.
void test_no_gst_retry_while_asleep_and_the_wake_starts_over(void)
{
    gstReply = "";
    GpsTestShim *shim = airohaReceiver();
    const uint32_t pair = kynoplan::RECEIVER_GST_ATTEMPTS;
    const uint32_t early = kynoplan::RECEIVER_GST_SETTLE_MS + kynoplan::RECEIVER_GST_RETRY_MS;
    unansweredPairAt(shim, kynoplan::RECEIVER_GST_SETTLE_MS);
    unansweredPairAt(shim, early);
    powerAt(shim, GPS_HARDSLEEP, 30000);
    tickAt(shim, early + kynoplan::RECEIVER_GST_SLOW_RETRY_MS);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(2 * pair, gstOnWrites(), "a retry was sent to a sleeping receiver");
    powerAt(shim, GPS_HARDSLEEP, 38000); // that run may have started a search
    powerAt(shim, GPS_ACTIVE, 40000);
    unansweredPairAt(shim, 40000 + kynoplan::RECEIVER_GST_SETTLE_MS);
    unansweredPairAt(shim, 40000 + early);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(4 * pair, gstOnWrites(), "the wake must bring the pair and its early retry back");
    releaseReceiver(shim);
}

// A sleep while a command waits for its answer ends the wait: the answer read after the wake does not count, and the
// wake's own command goes out after its settle.
void test_sleep_during_the_answer_wait_drops_the_command(void)
{
    gstReply = "";
    GpsTestShim *shim = airohaReceiver();
    tickAt(shim, kynoplan::RECEIVER_GST_SETTLE_MS);
    TEST_ASSERT_EQUAL_UINT32(1, gstOnWrites());
    powerAt(shim, GPS_HARDSLEEP, kynoplan::RECEIVER_GST_SETTLE_MS + 100);
    powerAt(shim, GPS_ACTIVE, 10000);
    serial.append(GST_ACCEPTED); // the late answer to the command before the sleep
    tickAt(shim, 10000 + kynoplan::RECEIVER_GST_SETTLE_MS - DRAIN_MARGIN_MS);
    TEST_ASSERT_FALSE_MESSAGE(kynoplanGnssReceiverAccuracy(), "an answer from the last power session counted");
    TEST_ASSERT_EQUAL_UINT32(1, gstOnWrites());
    tickAt(shim, 10000 + kynoplan::RECEIVER_GST_SETTLE_MS);
    TEST_ASSERT_EQUAL_UINT32(2, gstOnWrites());
    releaseReceiver(shim);
}

// An explicit refusal (PAIR001,062,2..5) is final for the power session: no retry.
void test_refused_gst_is_not_retried(void)
{
    gstReply = GST_REFUSED;
    GpsTestShim *shim = airohaReceiver();
    enableAt(shim, kynoplan::RECEIVER_GST_SETTLE_MS);
    TEST_ASSERT_EQUAL_UINT32(1, gstOnWrites());
    tickAt(shim, kynoplan::RECEIVER_GST_SETTLE_MS + kynoplan::RECEIVER_GST_ACK_WAIT_MS);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, gstOnWrites(), "a refusal got a second command");
    tickAt(shim, kynoplan::RECEIVER_GST_SETTLE_MS + kynoplan::RECEIVER_GST_RETRY_MS);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, gstOnWrites(), "a refusal was retried");
    TEST_ASSERT_FALSE(kynoplanGnssReceiverAccuracy());
    releaseReceiver(shim);
}

// Review DEF-001: the GST answer arrives among the receiver's NMEA, with a burst queued before the command and one
// right after its answer. The enable must read no byte itself: every byte read from the port in the power session
// reaches both the stream tap and the TinyGPS reader, and the answer still turns GST on. Regression: the answer
// wait reads (and throws away) whatever NMEA it waits through, so a whole epoch disappears for the stream and for
// upstream's position logic.
void test_gst_enable_leaves_every_nmea_byte_to_the_tap_and_the_reader(void)
{
    gstReply = std::string(GST_ACCEPTED) + burst(1);
    GpsTestShim *shim = airohaReceiver();
    kynoplanGnssSetTap(tapOnByte, tapWantsAwake);
    streamWanted = false;
    tapped.clear();
    serial.consumed.clear();
    const uint32_t readerBefore = shim->readerChars();
    tickAt(shim, kynoplan::RECEIVER_GST_SETTLE_MS - DRAIN_MARGIN_MS);
    TEST_ASSERT_EQUAL_UINT32(0, gstOnWrites());
    serial.append(burst(0));
    enableAt(shim, kynoplan::RECEIVER_GST_SETTLE_MS);
    TEST_ASSERT_TRUE(kynoplanGnssReceiverAccuracy());
    TEST_ASSERT_TRUE_MESSAGE(serial.consumed.find(burst(0)) != std::string::npos, "test premise: the bursts were read");
    TEST_ASSERT_TRUE(serial.consumed.find(burst(1)) != std::string::npos);
    TEST_ASSERT_TRUE_MESSAGE(tapped == serial.consumed, "the tap missed bytes the enable read");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(serial.consumed.size(), shim->readerChars() - readerBefore,
                                     "TinyGPS missed bytes the enable read");
    releaseReceiver(shim);
}

// Review DEF-002: a receiver that never answers. No GPS run may wait for the answer: each runOnce() returns with
// the clock where it found it (the port advances it 1 ms per empty read, so a drain costs a few ms), while the pair and
// its early retry still go out on time. Regression: a busy wait of up to 2 x 500 ms per pair that stalls the main loop.
void test_gst_enable_never_blocks_the_gps_thread(void)
{
    gstReply = "";
    GpsTestShim *shim = airohaReceiver();
    for (uint32_t at = kynoplan::RECEIVER_GST_SETTLE_MS - 100; at < 8000; at += 100) {
        tickAt(shim, at);
        char msg[48];
        snprintf(msg, sizeof(msg), "runOnce() at %u ms waited", (unsigned)at);
        TEST_ASSERT_LESS_THAN_UINT32_MESSAGE(START_MS + at + 20, Time::getMillis(), msg);
    }
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(2 * kynoplan::RECEIVER_GST_ATTEMPTS, gstOnWrites(), "the pair and its retry");
    releaseReceiver(shim);
}

// An answer already in the port when GST goes out (a late answer to an earlier PAIR062) is not the command's: it must
// not turn GST on. Regression: any $PAIR001,062,0 read after the command counted, whenever it was sent.
void test_gst_answer_read_before_the_command_does_not_count(void)
{
    gstReply = "";
    GpsTestShim *shim = airohaReceiver();
    tickAt(shim, kynoplan::RECEIVER_GST_SETTLE_MS - DRAIN_MARGIN_MS);
    TEST_ASSERT_EQUAL_UINT32(0, gstOnWrites());
    serial.append(GST_ACCEPTED);
    enableAt(shim, kynoplan::RECEIVER_GST_SETTLE_MS);
    TEST_ASSERT_EQUAL_UINT32(1, gstOnWrites());
    TEST_ASSERT_FALSE_MESSAGE(kynoplanGnssReceiverAccuracy(), "an answer sent before the command turned GST on");
    releaseReceiver(shim);
}

// A search that ends right after the GST command: the receiver stays powered in GPS_IDLE without a stream, and its
// answer is in the port at the next drain. That drain must still see the answer, while TinyGPS gets nothing, as an
// IDLE drain gives it nothing. Regression: the IDLE drain cleared the port, the answer was lost, and the receiver,
// kept powered between fixes, ran its power session without estimates.
void test_gst_answer_after_the_search_ends_still_counts(void)
{
    gstReply = std::string(GST_ACCEPTED) + burst(1);
    GpsTestShim *shim = airohaReceiver();
    tickAt(shim, kynoplan::RECEIVER_GST_SETTLE_MS);
    TEST_ASSERT_EQUAL_UINT32(1, gstOnWrites());
    TEST_ASSERT_FALSE(kynoplanGnssReceiverAccuracy());
    powerAt(shim, GPS_IDLE, kynoplan::RECEIVER_GST_SETTLE_MS + 10);
    const uint32_t readerBefore = shim->readerChars();
    serial.consumed.clear();
    tickAt(shim, kynoplan::RECEIVER_GST_SETTLE_MS + GPS_THREAD_INTERVAL);
    TEST_ASSERT_TRUE_MESSAGE(serial.consumed.find(GST_ACCEPTED) != std::string::npos, "test premise: answer read in IDLE");
    TEST_ASSERT_TRUE_MESSAGE(kynoplanGnssReceiverAccuracy(), "the answer read in GPS_IDLE was lost");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(readerBefore, shim->readerChars(), "an IDLE drain fed TinyGPS");
    TEST_ASSERT_EQUAL_UINT32(1, gstOnWrites());
    releaseReceiver(shim);
}

// The same IDLE drain with no answer pending reads the port as upstream's clearBuffer() does: no byte is looked at.
void test_idle_drain_without_a_pending_answer_clears_the_port(void)
{
    gstReply = GST_ACCEPTED;
    GpsTestShim *shim = airohaReceiver();
    enableAt(shim, kynoplan::RECEIVER_GST_SETTLE_MS);
    TEST_ASSERT_TRUE(kynoplanGnssReceiverAccuracy());
    powerAt(shim, GPS_IDLE, 2000);
    serial.append(burst(0));
    const uint32_t readerBefore = shim->readerChars();
    tickAt(shim, 2000 + GPS_THREAD_INTERVAL);
    TEST_ASSERT_EQUAL_UINT32(0, serial.available());
    TEST_ASSERT_EQUAL_UINT32(readerBefore, shim->readerChars());
    TEST_ASSERT_EQUAL_UINT32(1, gstOnWrites());
    releaseReceiver(shim);
}

#endif // KYNOPLAN_GNSS_STREAM

void setup()
{
    initializeTestEnvironment();
    if (!powerMon)
        powerMonInit();
    UNITY_BEGIN();
    RUN_TEST(test_baseline_harness_cycles_through_hard_sleep);
#if defined(KYNOPLAN_GNSS_STREAM)
    RUN_TEST(test_tap_receives_every_byte_the_drain_consumes);
    RUN_TEST(test_no_stream_behaves_exactly_as_without_the_tap);
    RUN_TEST(test_stream_keeps_the_receiver_powered_and_tapped);
    RUN_TEST(test_stream_leaves_publishes_and_scheduler_decisions_identical);
    RUN_TEST(test_stream_end_puts_the_receiver_back_to_sleep);
    RUN_TEST(test_stream_start_during_sleep_wakes_without_a_search);
    RUN_TEST(test_stream_drain_interval_keeps_the_upstream_spread);
    RUN_TEST(test_every_drain_is_followed_by_the_drain_end_hook);
    RUN_TEST(test_kick_wakes_the_receiver_at_stream_start_and_keeps_the_schedule);
    RUN_TEST(test_searches_on_a_receiver_kept_warm_do_not_shorten_the_lock_prediction);
    RUN_TEST(test_airoha_setup_saves_without_gst_and_enables_it_after_the_settle); // the run's only real setup()
    // The GPIO table owns the pin; gpioBind() claims real hardware, but this one is simulated
    gpioBind(new ResetPin());
    realHardware = false;
    RUN_TEST(test_wake_locks_the_receiver_awake_before_gst);
    RUN_TEST(test_wake_lock_ack_stops_the_resends);
    RUN_TEST(test_unacked_wake_lock_resets_the_receiver_once);
    RUN_TEST(test_wake_lock_is_resent_after_the_reset_until_acked);
    RUN_TEST(test_wake_lock_backs_off_until_an_ack_in_a_stream);
    RUN_TEST(test_wake_lock_backs_off_until_an_ack_in_a_search);
    RUN_TEST(test_acked_wake_restarts_the_failed_wake_count);
    RUN_TEST(test_sleep_releases_the_wake_lock_first);
    RUN_TEST(test_sleep_ends_the_receiver_gst_and_each_wake_enables_it_again);
    RUN_TEST(test_probe_turns_receiver_gst_off_before_it_saves);
    RUN_TEST(test_unanswered_gst_is_retried_once_a_few_seconds_later);
    RUN_TEST(test_unanswered_gst_recovers_later_in_the_same_power_session);
    RUN_TEST(test_no_gst_retry_while_asleep_and_the_wake_starts_over);
    RUN_TEST(test_refused_gst_is_not_retried);
    RUN_TEST(test_sleep_during_the_answer_wait_drops_the_command);
    RUN_TEST(test_gst_enable_leaves_every_nmea_byte_to_the_tap_and_the_reader);
    RUN_TEST(test_gst_enable_never_blocks_the_gps_thread);
    RUN_TEST(test_gst_answer_read_before_the_command_does_not_count);
    RUN_TEST(test_gst_answer_after_the_search_ends_still_counts);
    RUN_TEST(test_idle_drain_without_a_pending_answer_clears_the_port);
#endif
    exit(UNITY_END());
}

void loop() {}

#else

void setUp(void) {}
void tearDown(void) {}
void setup()
{
    initializeTestEnvironment();
    UNITY_BEGIN();
    exit(UNITY_END());
}
void loop() {}

#endif
