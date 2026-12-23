// KynoPlan status-LED heartbeat: kynoplan::LedHeartbeat (src/modules/optional/KynoPlanGnss/LedHeartbeat.cpp), the pattern
// StatusLEDModule::runOnce() walks for the Mesh-Tracker X1's green LED while the battery is not critical, and that
// wiring (src/modules/StatusLEDModule.cpp).
//
// Without a valid receiver fix the pattern must be the stock heartbeat exactly (1 ms on, 999 ms off, so the LED never
// looks dead); with one it is two 1 ms flashes 200 ms apart inside the same 1000 ms cycle. The fix decision is taken at
// the start of a cycle, the double flash starts at the first valid fix and ends only after LED_FIX_LOST_MS (3000 ms)
// without one, so a 1-2 s loss does not flicker.
//
// Regressions guarded: the no-fix pattern drifting from the stock one; a cycle longer or shorter than 1000 ms (extra
// wake-ups or a changed heartbeat rate); the double flash cut short or stretched by a fix arriving or lapsing mid-cycle;
// the debounce boundary off by one, applied only one way, or broken across the 32-bit clock wrap; a fix at ms 0 or an
// unset fix time read as a fix; a restart() (charging, charged, disabled, critical fast blink) that leaves the LED lit
// or a cycle half-run; a fix lost for good shown again 2^32 ms later (49.7 days), also when the pattern was not stepped
// meanwhile (review IMP-001); drive() stepping the pattern on critical (the stock heartbeat's case) or not restarting
// it while the heartbeat is off.
//
// The wiring cases run StatusLEDModule::runOnce() for each power state: the double flash only on battery, the stock
// heartbeat on critical, neither while charging, charged, disabled or in the critical fast blink (each of which restarts
// the pattern), and LedStep::on mapped to LED_STATE_ON. Regressions guarded: the pattern overriding one of those states,
// its step not reaching the charge LED or the thread's interval, or the stock heartbeat running as well as the pattern.
// Not reachable here: the pin write (no LED pin on the host). GnssEpoch::valid feeding noteFix() is pinned in
// test_kynoplan_module.
//
// Without KYNOPLAN_GNSS_STREAM the pattern is not compiled: one case probes that it is not linked.
#include "Arduino.h" // declares setup()/loop() with the linkage the framework's main() calls
#include "TestUtil.h"

// Mangled name of the object kynoplan::ledHeartbeat (LedHeartbeat.cpp).
extern "C" void kpProbeLedHeartbeat() __asm__("_ZN8kynoplan12ledHeartbeatE") __attribute__((weak));

#if defined(KYNOPLAN_GNSS_STREAM)
#include "NodeDB.h" // config
#include "UptimeClock.h"
#include "modules/StatusLEDModule.h"
#include "modules/optional/KynoPlanGnss/LedHeartbeat.h"
#include <memory>
#include <vector>

using namespace kynoplan;

// Drives the module as its thread does and reads the charge LED.
class StatusLEDModuleTestShim
{
  public:
    StatusLEDModule module;

    void power(bool usb, int percent)
    {
        using namespace meshtastic;
        PowerStatus status(OptTrue, usb ? OptTrue : OptFalse, OptFalse, 3900, (int8_t)percent);
        meshtastic::PowerStatus *const real = powerStatus;
        powerStatus = &status;
        const PowerStatus notice; // only its type is read, and only the default constructor sets it
        module.handleStatusUpdate(&notice);
        powerStatus = real;
    }
    void critical(bool fastBlink)
    {
        power(false, 3);
        module.POWER_LED_starttime = Time::getMillis(); // the next fast blink is 30 s away
        module.doing_fast_blink = fastBlink;
    }
    bool lit() const { return module.CHARGE_LED_state == LED_STATE_ON; }
    int32_t run() { return module.runOnce(); }
};

static std::unique_ptr<StatusLEDModuleTestShim> led;

void setUp(void)
{
    Time::setTestMillis(100000);
    ledHeartbeat = LedHeartbeat();
    config.device.led_heartbeat_disabled = false;
    led = std::make_unique<StatusLEDModuleTestShim>();
}
void tearDown(void)
{
    led.reset();
    config.device.led_heartbeat_disabled = false;
    Time::useRealClock();
}

namespace
{
struct Beat {
    bool on;
    uint32_t nextInMs;
};

// Walk `steps` steps from nowMs, advancing the clock by each step's delay as the scheduler does.
std::vector<Beat> walk(LedHeartbeat &h, uint32_t &nowMs, int steps)
{
    std::vector<Beat> out;
    for (int i = 0; i < steps; i++) {
        const LedStep s = h.step(nowMs);
        out.push_back({s.on, s.nextInMs});
        nowMs += s.nextInMs;
    }
    return out;
}

uint32_t total(const std::vector<Beat> &v)
{
    uint32_t t = 0;
    for (const Beat &b : v)
        t += b.nextInMs;
    return t;
}

void expectSingle(const std::vector<Beat> &v, size_t at)
{
    TEST_ASSERT_TRUE(v[at].on);
    TEST_ASSERT_EQUAL_UINT32(1, v[at].nextInMs);
    TEST_ASSERT_FALSE(v[at + 1].on);
    TEST_ASSERT_EQUAL_UINT32(999, v[at + 1].nextInMs);
}

void expectDouble(const std::vector<Beat> &v, size_t at)
{
    TEST_ASSERT_TRUE(v[at].on);
    TEST_ASSERT_EQUAL_UINT32(1, v[at].nextInMs);
    TEST_ASSERT_FALSE(v[at + 1].on);
    TEST_ASSERT_EQUAL_UINT32(199, v[at + 1].nextInMs);
    TEST_ASSERT_TRUE(v[at + 2].on);
    TEST_ASSERT_EQUAL_UINT32(1, v[at + 2].nextInMs);
    TEST_ASSERT_FALSE(v[at + 3].on);
    TEST_ASSERT_EQUAL_UINT32(799, v[at + 3].nextInMs);
}

// `steps` runs of the module, the clock advanced by each returned interval as the scheduler does.
std::vector<Beat> runModule(int steps)
{
    std::vector<Beat> out;
    for (int i = 0; i < steps; i++) {
        const int32_t next = led->run();
        out.push_back({led->lit(), (uint32_t)next});
        Time::advanceTestMillis(next);
    }
    return out;
}

void expectState(bool lit, int32_t nextInMs)
{
    TEST_ASSERT_EQUAL_INT32(nextInMs, led->run());
    TEST_ASSERT_EQUAL(lit, led->lit());
    Time::advanceTestMillis(nextInMs);
}
} // namespace

static void test_module_on_battery_walks_the_pattern_on_the_charge_led(void)
{
    led->power(false, 80);
    expectSingle(runModule(2), 0); // no fix yet
    ledHeartbeat.noteFix(Time::getMillis());
    expectDouble(runModule(4), 0);
}

static void test_module_on_critical_keeps_the_stock_heartbeat_despite_a_fix(void)
{
    led->critical(false);
    ledHeartbeat.noteFix(Time::getMillis());
    const auto v = runModule(4);
    expectSingle(v, 0);
    expectSingle(v, 2);
}

// Each state that stops the heartbeat keeps its own LED behaviour, and the pattern starts a new cycle afterwards.
static void test_module_states_without_a_heartbeat_override_and_restart_the_pattern(void)
{
    enum Stop { Charging, Charged, Disabled, FastBlink };
    for (Stop stop : {Charging, Charged, Disabled, FastBlink}) {
        led->power(false, 80);
        ledHeartbeat.noteFix(Time::getMillis());
        expectState(true, LED_FLASH_MS); // first flash of a double cycle: the pattern's next step is the gap
        switch (stop) {
        case Charging:
            led->power(true, 50);
            expectState(false, 1000); // toggled
            expectState(true, 1000);
            break;
        case Charged:
            led->power(true, 100);
            expectState(true, 1000);
            expectState(true, 1000);
            break;
        case Disabled:
            config.device.led_heartbeat_disabled = true;
            expectState(false, 1000);
            expectState(false, 1000);
            config.device.led_heartbeat_disabled = false;
            break;
        case FastBlink:
            led->critical(true);
            expectState(false, 250); // toggled from the lit flash
            expectState(true, 250);
            led->critical(false); // the blink is over; the module only ends it while critical
            break;
        }
        led->power(false, 80);
        ledHeartbeat.noteFix(Time::getMillis());
        expectDouble(runModule(4), 0);
    }
}

static void test_no_fix_is_the_stock_single_flash(void)
{
    LedHeartbeat h;
    uint32_t now = 5000;
    const auto v = walk(h, now, 6); // three cycles
    for (size_t c = 0; c < 3; c++)
        expectSingle(v, c * 2);
}

static void test_unset_fix_time_is_not_a_fix(void)
{
    LedHeartbeat h; // lastFixMs_ is 0 and now is 0: only the seen flag tells "no fix" from "fix just now"
    uint32_t now = 0;
    expectSingle(walk(h, now, 2), 0);
}

static void test_fix_gives_the_double_flash_in_the_same_cycle_length(void)
{
    LedHeartbeat h;
    uint32_t now = 5000;
    h.noteFix(now);
    const auto v = walk(h, now, 4);
    expectDouble(v, 0);
    TEST_ASSERT_EQUAL_UINT32(1000, total(v));
}

static void test_single_cycle_is_1000_ms(void)
{
    LedHeartbeat h;
    uint32_t now = 0;
    TEST_ASSERT_EQUAL_UINT32(1000, total(walk(h, now, 2)));
}

static void test_fix_arriving_mid_cycle_waits_for_the_next_cycle(void)
{
    LedHeartbeat h;
    uint32_t now = 5000;
    auto v = walk(h, now, 1); // first flash lit
    h.noteFix(now);
    auto rest = walk(h, now, 1);
    v.insert(v.end(), rest.begin(), rest.end());
    expectSingle(v, 0);
    TEST_ASSERT_EQUAL_UINT32(1000, total(v));
    expectDouble(walk(h, now, 4), 0);
}

static void test_fix_lapsing_mid_double_flash_finishes_the_cycle(void)
{
    LedHeartbeat h;
    uint32_t now = 5000;
    h.noteFix(now);
    auto v = walk(h, now, 1); // first flash lit: the cycle is decided double
    now += 5000;              // the fix lapses before the step that ends that flash; the clock is read only at a cycle start
    auto rest = walk(h, now, 3);
    v.insert(v.end(), rest.begin(), rest.end());
    expectDouble(v, 0);
    TEST_ASSERT_EQUAL_UINT32(1000, total(v));
    expectSingle(walk(h, now, 2), 0);
}

static void test_double_flash_ends_exactly_after_3_s_without_a_fix(void)
{
    LedHeartbeat h;
    uint32_t now = 10000;
    h.noteFix(10000);
    now = 10000 + LED_FIX_LOST_MS - 1;
    expectDouble(walk(h, now, 4), 0);
    LedHeartbeat g;
    g.noteFix(10000);
    now = 10000 + LED_FIX_LOST_MS;
    expectSingle(walk(g, now, 2), 0);
}

static void test_short_loss_does_not_flicker(void)
{
    LedHeartbeat h;
    uint32_t now = 20000;
    h.noteFix(now);
    // A fix every 3rd second never lets the gap reach the limit; cycle starts land 1 s apart.
    for (int s = 0; s < 6; s++) {
        if (s % 3 == 0)
            h.noteFix(now);
        expectDouble(walk(h, now, 4), 0);
    }
}

static void test_double_flash_starts_at_the_first_fix_and_returns_after_loss(void)
{
    LedHeartbeat h;
    uint32_t now = 1000;
    expectSingle(walk(h, now, 2), 0);
    h.noteFix(now);
    expectDouble(walk(h, now, 4), 0);
    now += 4000; // no fix for longer than the limit
    expectSingle(walk(h, now, 2), 0);
    h.noteFix(now);
    expectDouble(walk(h, now, 4), 0);
}

static void test_debounce_across_the_clock_wrap(void)
{
    LedHeartbeat h;
    uint32_t now = 0xFFFFFF00u;
    h.noteFix(now);
    now = 0xFFFFFF00u + 1000; // wrapped, 1 s after the fix
    expectDouble(walk(h, now, 4), 0);
    now = 0xFFFFFF00u + LED_FIX_LOST_MS + 10; // wrapped, past the limit
    expectSingle(walk(h, now, 2), 0);
}

// A fix noted just before the wrap, read while the clock is still short of it: lastFixMs_ + LED_FIX_LOST_MS has wrapped,
// so a plain `now < lastFixMs_ + LED_FIX_LOST_MS` reads "no fix".
static void test_fix_inside_the_window_before_the_wrap_is_a_fix(void)
{
    const uint32_t samples[] = {0xFFFFFF00u, 0xFFFFFF80u, 0xFFFFFFFFu};
    for (uint32_t at : samples) {
        LedHeartbeat h;
        h.noteFix(0xFFFFFF00u);
        uint32_t now = at;
        expectDouble(walk(h, now, 4), 0);
    }
}

static void test_fix_just_before_the_wrap_read_just_after_it(void)
{
    LedHeartbeat h;
    h.noteFix(0xFFFFFFF0u);
    uint32_t now = 0x10u; // 32 ms later
    expectDouble(walk(h, now, 4), 0);
}

static void test_3_s_boundary_holds_across_the_wrap(void)
{
    LedHeartbeat h;
    h.noteFix(0xFFFFFF00u);
    uint32_t now = 0xFFFFFF00u + LED_FIX_LOST_MS - 1; // wrapped, 2999 ms
    expectDouble(walk(h, now, 4), 0);
    LedHeartbeat g;
    g.noteFix(0xFFFFFF00u);
    now = 0xFFFFFF00u + LED_FIX_LOST_MS; // wrapped, 3000 ms
    expectSingle(walk(g, now, 2), 0);
}

// A fix lost for good must not come back when the 32-bit clock returns to the fix's window, 2^32 ms (49.7 days) later.
static void test_old_fix_never_returns_after_the_clock_wrap(void)
{
    const uint32_t fixAt = 5000;
    LedHeartbeat h;
    h.noteFix(fixAt);
    uint32_t now = fixAt + LED_FIX_LOST_MS; // the loss, seen at a cycle start
    expectSingle(walk(h, now, 2), 0);
    now = fixAt + 10; // 2^32 + 10 ms after the fix: no fix since
    expectSingle(walk(h, now, 2), 0);
}

// The same while StatusLEDModule does not step the pattern (charging, charged, disabled, or critical's stock
// heartbeat): drive() still forgets the lost fix, so the first cycle back on battery after the wrap is single.
static void test_old_fix_forgotten_while_the_pattern_is_not_stepped(void)
{
    const uint32_t fixAt = 5000;
    for (bool running : {false, true}) { // off, or running on critical (not discharging)
        LedHeartbeat h;
        h.noteFix(fixAt);
        LedStep out = {false, 0};
        TEST_ASSERT_FALSE(h.drive(running, false, fixAt + LED_FIX_LOST_MS, out));
        TEST_ASSERT_TRUE(h.drive(true, true, fixAt + 10, out)); // 2^32 + 10 ms after the fix
        TEST_ASSERT_TRUE(out.on);
        TEST_ASSERT_TRUE(h.drive(true, true, fixAt + 11, out));
        TEST_ASSERT_FALSE(out.on);
        TEST_ASSERT_EQUAL_UINT32(LED_CYCLE_MS - LED_FLASH_MS, out.nextInMs);
    }
}

// StatusLEDModule's three cases: on battery the pattern runs; on critical the stock heartbeat applies (`out` and the
// pattern untouched); when the heartbeat does not run, the pattern restarts from a cycle start.
static void test_drive_selects_the_pattern_the_stock_heartbeat_or_a_restart(void)
{
    LedHeartbeat h;
    h.noteFix(5000);
    LedStep out = {false, 0};
    TEST_ASSERT_TRUE(h.drive(true, true, 5000, out));
    TEST_ASSERT_TRUE(out.on);
    TEST_ASSERT_EQUAL_UINT32(LED_FLASH_MS, out.nextInMs);

    LedStep untouched = {true, 12345};
    TEST_ASSERT_FALSE(h.drive(true, false, 5001, untouched)); // critical
    TEST_ASSERT_TRUE(untouched.on);
    TEST_ASSERT_EQUAL_UINT32(12345, untouched.nextInMs);
    TEST_ASSERT_TRUE(h.drive(true, true, 5001, out)); // the cycle continues where it was: the gap
    TEST_ASSERT_FALSE(out.on);
    TEST_ASSERT_EQUAL_UINT32(LED_DOUBLE_GAP_MS - LED_FLASH_MS, out.nextInMs);

    TEST_ASSERT_TRUE(h.drive(true, true, 5200, out)); // the second flash lit: the next step would be the long gap
    TEST_ASSERT_TRUE(out.on);
    TEST_ASSERT_FALSE(h.drive(false, true, 5201, out)); // charging, charged or disabled
    TEST_ASSERT_TRUE(h.drive(true, true, 5300, out));
    TEST_ASSERT_TRUE_MESSAGE(out.on, "after the heartbeat was off the cycle starts lit");
    TEST_ASSERT_EQUAL_UINT32(LED_FLASH_MS, out.nextInMs);
}

static void test_restart_begins_a_new_cycle_with_the_led_off_first(void)
{
    LedHeartbeat h;
    uint32_t now = 5000;
    h.noteFix(now);
    walk(h, now, 1); // first flash lit, then the heartbeat stops (charging, charged, disabled, critical fast blink)
    h.restart();
    expectDouble(walk(h, now, 4), 0); // a whole cycle from its start: lit first, never a stale "off" step
}

static void test_flash_is_never_lit_two_steps_in_a_row(void)
{
    LedHeartbeat h;
    uint32_t now = 5000;
    h.noteFix(now);
    const auto v = walk(h, now, 16);
    for (size_t i = 1; i < v.size(); i++)
        TEST_ASSERT_FALSE(v[i].on && v[i - 1].on);
    uint32_t lit = 0;
    for (const Beat &b : v)
        if (b.on)
            lit += b.nextInMs;
    TEST_ASSERT_EQUAL_UINT32(8, lit); // 4 cycles x 2 flashes x 1 ms: no more LED energy than 2 stock flashes
}

void setup()
{
    initializeTestEnvironment();
    UNITY_BEGIN();
    RUN_TEST(test_no_fix_is_the_stock_single_flash);
    RUN_TEST(test_unset_fix_time_is_not_a_fix);
    RUN_TEST(test_fix_gives_the_double_flash_in_the_same_cycle_length);
    RUN_TEST(test_single_cycle_is_1000_ms);
    RUN_TEST(test_fix_arriving_mid_cycle_waits_for_the_next_cycle);
    RUN_TEST(test_fix_lapsing_mid_double_flash_finishes_the_cycle);
    RUN_TEST(test_double_flash_ends_exactly_after_3_s_without_a_fix);
    RUN_TEST(test_short_loss_does_not_flicker);
    RUN_TEST(test_double_flash_starts_at_the_first_fix_and_returns_after_loss);
    RUN_TEST(test_debounce_across_the_clock_wrap);
    RUN_TEST(test_fix_inside_the_window_before_the_wrap_is_a_fix);
    RUN_TEST(test_fix_just_before_the_wrap_read_just_after_it);
    RUN_TEST(test_3_s_boundary_holds_across_the_wrap);
    RUN_TEST(test_old_fix_never_returns_after_the_clock_wrap);
    RUN_TEST(test_old_fix_forgotten_while_the_pattern_is_not_stepped);
    RUN_TEST(test_drive_selects_the_pattern_the_stock_heartbeat_or_a_restart);
    RUN_TEST(test_restart_begins_a_new_cycle_with_the_led_off_first);
    RUN_TEST(test_flash_is_never_lit_two_steps_in_a_row);
    RUN_TEST(test_module_on_battery_walks_the_pattern_on_the_charge_led);
    RUN_TEST(test_module_on_critical_keeps_the_stock_heartbeat_despite_a_fix);
    RUN_TEST(test_module_states_without_a_heartbeat_override_and_restart_the_pattern);
    exit(UNITY_END());
}

void loop() {}

#else // !KYNOPLAN_GNSS_STREAM

#include <unity.h>

void setUp(void) {}
void tearDown(void) {}

static void test_led_heartbeat_not_linked_without_flag(void)
{
    TEST_ASSERT_TRUE_MESSAGE(&kpProbeLedHeartbeat == nullptr, "LedHeartbeat linked into an unflagged build");
}

void setup()
{
    initializeTestEnvironment();
    UNITY_BEGIN();
    RUN_TEST(test_led_heartbeat_not_linked_without_flag);
    exit(UNITY_END());
}

void loop() {}

#endif // KYNOPLAN_GNSS_STREAM
