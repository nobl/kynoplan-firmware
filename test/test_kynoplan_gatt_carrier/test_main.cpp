// KynoPlan GNSS v1.2 GATT carrier (kynoplan-protocol contract v1.2 draft, #50: SPEC 3.1a, 3.4, 3.11, 6.4.2 step 5, 9.6,
// acceptance item 13), end to end through the module glue with the real engine and crypto.
//
// Under test:
//   - kynoplan::ProtocolEngine (src/modules/optional/KynoPlanGnss/ProtocolEngine.cpp): the per-connection path latch
//     in onFrame() (the first frame that decodes latches its carrier; a malformed one latches nothing), ERROR_TRANSPORT
//     for a frame on the other path, right after decode and before every other check, sent on the latched path with
//     no state change (request id echoed, 0 for a secure envelope); onLinkEvent() ignoring CONFIG_RESTART and CLOSED
//     on a GATT-latched connection and acting on KPTX_UNSUBSCRIBED only there; StopStream's hand-off on GATT only with
//     nothing in flight.
//   - KynoPlanGnssModule (KynoPlanGnssModule.cpp): onGattWrite() (the kpRx ingress: MTU >= 236, kpTx enabled, at most
//     244 bytes, no want_config needed, stamped with the GATT generation that a want_config does not bump), the
//     KPTX_UNSUBSCRIBED link event, the Adapters on the GATT carrier (linkUp: kpTx on, fewer than 2 in flight and a free slot;
//     queueEmpty: none in flight; sendFrame: one GattLink::notify, never the side queue), useCarrier()'s side-queue
//     flush at a GATT latch, onGattTxComplete() (a wake only for kpTx's flow or a pending drop), and drain-then-drop
//     waiting until no kpTx notification can still be queued: HVN_TX_COMPLETE counts every characteristic's
//     notifications, which the fake raises as plain completions.
//   - kynoplan::GattInFlight, gattWriteAdmitted(), gattNotifyFits() and the 3.1a UUID bytes (GattCarrier.h), and
//     IngressMailbox's oversize marker for a kpRx write over 233 bytes.
//   - kynoplan::ServiceChangedLedger / ServiceChangedTracker and scHashStep() (ServiceChanged.h): Service Changed once
//     per bonded peer and attribute table (3.1a).
//
// Why: the GATT service exists so that a KynoPlan client no longer shares the FromRadio queue with the Meshtastic app
// on the same phone (Android shares one BLE connection between apps). That only holds if, once a connection is on
// the GATT path, nothing KynoPlan ever leaves on FromRadio again (late answers included), if the Meshtastic app's
// want_config / ToRadio.disconnect, which on port 300 end the session by contract, cannot touch a GATT session, and if
// the client's only session-ending act on GATT (unsubscribing kpTx) ends it as a want_config does on port 300 (Hello
// spacing kept, so the CPU bound of DEF-101 holds). ERROR_TRANSPORT must cost nothing (no counter, no envelope
// failure), or a client that probes the wrong path would lock itself out. The device keeps at most 2 notifications in
// flight and never queues KynoPlan frames elsewhere (9.6); a sample waits for an idle carrier, and StopStream drops a
// pending sample instead of taking STOPPED's slot. An MTU below 236 would make the stack split a frame, so such a link
// must stay on port 300.
//
// Service Changed: a phone bonded under an older firmware keeps its cached attribute table and never sees the KynoPlan
// service unless the device indicates Service Changed; doing it on every connection would make every app on the
// phone (the Meshtastic app too) rediscover each time. So: once per bonded identity and table hash, recorded only
// when the peer confirmed, retried on the link while the stack refuses for a reason that can clear (MTU exchange,
// CCCDs not restored yet), and a damaged or foreign record means "tell everyone again", never "tell nobody".
// Regressions guarded: an indication on every link or none after a table change; a peer recorded at queue time (a
// link lost before the confirm would leave its cache stale for good); a new bond indicated or written twice; an
// unbounded retry loop, a retry on another link's events or at notification rate (HVN_TX_COMPLETE), none on the
// peer's next request; a link spent before the peer enabled indications never sending; a Service Changed CCCD write not
// recognised (Bluefruit would never store it with the bond); a corrupt, short, overfull or other-table record taken as valid; a
// full ledger growing or dropping the newest peer; the hash insensitive to attribute order. Bluefruit's bond_save_cccd_dfr()
// writes a CCCD blob of a new length one byte too far (the length read moves the position), so every later load fails and the
// Service Changed CCCD is never restored. bondCccdRewrite() (BondCccdFile.h, linked in its place by -Wl,--wrap) must repair such
// a file and write blobs of any length so that Bluefruit's loader reads them, never touch the key and name fields, skip an
// unchanged blob and refuse a file whose fields do not parse. Regressions guarded: the misplaced field kept, a tail left behind a
// shorter blob, the keys or name rewritten, a write for an unchanged blob, a write into an unparseable file.
// scWalkTable() hashes the table and finds the Service Changed CCCD, seeded with the firmware version, so a phone that saw
// another firmware in between is told again. Regressions guarded: a layout change the hash misses, the wrong CCCD, a CCCD
// write that turns indications off spending a try. Hardware-only: the SoftDevice's side of the table reader (permissions
// included), the CCCD restore order, saveCccd(), the event filter, the confirm event and the file write (ServiceChanged.h is
// the logic, KynoPlanGatt.cpp the glue).
//
// Regressions guarded: a frame on the other path answered, processed, or answered on its own path; the latch set by a
// malformed frame or not set by the first decodable one; a secure envelope's ERROR_TRANSPORT counted as an envelope
// failure or consuming its counter; an unread port-300 answer read from FromRadio after the GATT latch; a want_config
// or ToRadio.disconnect ending a GATT session or staling a queued kpRx frame; an unsubscribe that leaves the session
// up, resets the Hello spacing, does not arm the idle release, or ends the latch; a third notification in flight; a
// sample notified while one is in flight; STOPPED lost to a hand-off; a kpRx write at MTU 235 or with kpTx off
// reaching the engine, or one at MTU 236 refused; an oversized kpRx write silently dropped or decoded from its first
// 233 bytes; a drop on GATT before its notifications left; a UUID byte off.
//
// Hardware-only (not reachable natively): the Bluefruit attribute table (begin() results, security mode, the refused
// kpTx read, no advertising), the real MTU exchange, Bluefruit's shared queue slots behind gattSlotFree() and
// gattNotifyNow() (a fake stack here; the scheduler pause and the semaphore are KynoPlanGatt.cpp's), and the flow count, which a
// fromNum completion can still free early (GattInFlight states it; drained() cannot).
//
// Without KYNOPLAN_GNSS_STREAM the module is not compiled: the suite checks that the GATT ingress is not linked.
#include "MeshTypes.h" // BEFORE TestUtil.h
#include "TestUtil.h"
#include <unity.h>

// Mangled name of kynoplanGnssOnGattWrite(const uint8_t *, size_t, uint16_t, bool).
extern "C" void kpProbeGattWrite() __asm__("_Z23kynoplanGnssOnGattWritePKhmtb") __attribute__((weak));

#if defined(KYNOPLAN_GNSS_STREAM) && !(MESHTASTIC_EXCLUDE_PKI) && !(MESHTASTIC_EXCLUDE_XEDDSA) && defined(ARCH_PORTDUINO)
#define KYNOPLAN_GATT_TESTS 1
#include "GpioLogic.h"
#include "PhoneAPI.h"
#include "gps/GPS.h"
#include "modules/optional/KynoPlanGnss/BondCccdFile.h"
#include "modules/optional/KynoPlanGnss/GattCarrier.h"
#include "modules/optional/KynoPlanGnss/KynoPlanGnssModule.h"
#include "modules/optional/KynoPlanGnss/ServiceChanged.h"
#include "platform/portduino/PortduinoGlue.h"
#include "support/AuthPipelineHarness.h"
#include "support/FakeGpsSerial.h"
#include "support/KynoPlanGpsShim.h"
#include "support/KynoPlanMemStorage.h"
#include "support/KynoPlanPhone.h"
#include "support/KynoPlanTestClient.h"
#include "support/NmeaSentence.h"
#include <deque>
#include <memory>
#include <string>

using namespace kynoplan;
typedef kptest::Client KpClient;
using kptest::decode;
using kptest::encode;
using kptest::frameOf;
typedef std::vector<uint8_t> Bytes;
typedef kynoplan_gnss_v1_SecureMessage SecureMessage;

static constexpr int PHONE_QUEUE_SLOTS = 8;
static constexpr uint32_t T0 = 1000000;
static constexpr uint16_t MTU = 247;

using kptest::MemStorage;

/// kpTx as the BLE stack offers it: every notification recorded; the CCCD, the free queue slot and the stack's
/// acceptance scripted.
struct FakeKpTx : GattLink {
    bool enabled = true;
    bool slot = true;
    bool accepts = true;
    std::deque<Bytes> sent;
    size_t notifies = 0;
    bool notifyEnabled(uint16_t) override { return enabled; }
    bool slotFree(uint16_t) override { return slot; }
    bool notify(uint16_t, const uint8_t *frame, size_t len) override
    {
        notifies++;
        if (!slot || !accepts)
            return false;
        sent.emplace_back(frame, frame + len);
        return true;
    }
};

static TestPhone *ble = nullptr;
static MemStorage *storage = nullptr;
static KynoPlanGnssModule *kpModule = nullptr;
static GpsTestShim *gpsShim = nullptr;
static FakeGpsSerial gpsSerial;
static GpioVirtPin gpsEnablePin;
static FakeKpTx kpTx;
static std::unique_ptr<KpClient> client;
static std::deque<Bytes> kynoFrames; // port-300 payloads read from FromRadio
static bool autoComplete = true;     // gattRecv() reports each notification transmitted
static uint32_t utcSecond = 0;

static void wantConfig()
{
    meshtastic_ToRadio tr = meshtastic_ToRadio_init_zero;
    tr.which_payload_variant = meshtastic_ToRadio_want_config_id_tag;
    tr.want_config_id = SPECIAL_NONCE_ONLY_CONFIG;
    writeToRadio(*ble, tr);
}

static void toRadioDisconnect()
{
    meshtastic_ToRadio tr = meshtastic_ToRadio_init_zero;
    tr.which_payload_variant = meshtastic_ToRadio_disconnect_tag;
    tr.disconnect = true;
    writeToRadio(*ble, tr);
}

/// Everything FromRadio holds now; port-300 payloads into kynoFrames.
static void pump()
{
    for (int i = 0; i < 2000; i++) {
        uint8_t buf[meshtastic_FromRadio_size];
        const size_t n = ble->getFromRadio(buf);
        if (n == 0)
            return;
        meshtastic_FromRadio fr = meshtastic_FromRadio_init_zero;
        TEST_ASSERT_TRUE(pb_decode_from_bytes(buf, n, &meshtastic_FromRadio_msg, &fr));
        const meshtastic_MeshPacket &p = fr.packet;
        if (fr.which_payload_variant == meshtastic_FromRadio_packet_tag &&
            p.which_payload_variant == meshtastic_MeshPacket_decoded_tag && (uint32_t)p.decoded.portnum == 300)
            kynoFrames.emplace_back(p.decoded.payload.bytes, p.decoded.payload.bytes + p.decoded.payload.size);
    }
    TEST_FAIL_MESSAGE("FromRadio never ran dry");
}

/// The Meshtastic app on the same phone: want_config and its whole download.
static void meshtasticAppConfig()
{
    wantConfig();
    pump();
    kynoFrames.clear();
}

static void runModule()
{
    for (int i = 0; i < 8; i++) {
        kpModule->runOnceForTest();
        if (kpModule->mailboxDepthForTest() == 0)
            return;
    }
    TEST_FAIL_MESSAGE("mailbox never drained");
}

static void port300Write(const Bytes &frame)
{
    meshtastic_MeshPacket p = meshtastic_MeshPacket_init_zero;
    p.to = LOCAL_NODE;
    p.which_payload_variant = meshtastic_MeshPacket_decoded_tag;
    p.decoded.portnum = (meshtastic_PortNum)300;
    p.decoded.payload.size = frame.size();
    memcpy(p.decoded.payload.bytes, frame.data(), frame.size());
    meshtastic_ToRadio tr = meshtastic_ToRadio_init_zero;
    tr.which_payload_variant = meshtastic_ToRadio_packet_tag;
    tr.packet = p;
    writeToRadio(*ble, tr);
}

static void port300Send(const Bytes &frame)
{
    port300Write(frame);
    runModule();
}

/// A kpRx write as KynoPlanGatt.cpp reports it from the BLE task, then the main loop.
static void gattSend(const Bytes &frame, uint16_t mtu = MTU)
{
    kynoplanGnssOnGattWrite(frame.data(), frame.size(), mtu, kpTx.enabled);
    runModule();
}

static Bytes gattRecv()
{
    TEST_ASSERT_FALSE_MESSAGE(kpTx.sent.empty(), "the device sent no kpTx notification");
    Bytes b = kpTx.sent.front();
    kpTx.sent.pop_front();
    if (autoComplete)
        kynoplanGnssOnGattTxComplete(1);
    return b;
}

static Bytes caps(uint32_t rid)
{
    return encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, rid));
}

static void expectError(const Bytes &b, kynoplan_gnss_v1_ErrorCode code, uint32_t rid, const char *why)
{
    const kptest::Frame f = decode(b);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_Frame_error_tag, f.which_body, why);
    TEST_ASSERT_EQUAL_MESSAGE(code, f.body.error.code, why);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(rid, f.request_id, why);
}

static void expectNothingOnFromRadio(const char *why)
{
    pump();
    TEST_ASSERT_EQUAL_MESSAGE(0, kynoFrames.size(), why);
}

static void expectLatch(bool latched, Carrier carrier, const char *why)
{
    Carrier c = Carrier::PORT300;
    TEST_ASSERT_EQUAL_MESSAGE(latched, kpModule->engineForTest().latchedForTest(c), why);
    if (latched)
        TEST_ASSERT_TRUE_MESSAGE(c == carrier, why);
}

/// An enrolled client with a live session over GATT (no want_config on the link).
static void gattSession()
{
    client.reset(new KpClient([](const Bytes &b) { gattSend(b); }, gattRecv));
    EnrollmentSlot s = {};
    memcpy(s.clientPublicKey, client->key.pub, 65);
    memcpy(s.keyId, client->key.keyId, 8);
    TEST_ASSERT_EQUAL(EnrollResult::OK, kpModule->storeForTest().addSlot(s, false));
    client->connect(kpModule->storeForTest().identityPublic());
    TEST_ASSERT_TRUE(kpModule->engineForTest().sessionLive());
}

/// One receiver epoch through the GPS tap (1 s of clock), then the module's run.
static void feedEpoch()
{
    const uint32_t s = utcSecond++;
    char hms[16];
    snprintf(hms, sizeof(hms), "12%02u%02u.00", s / 60 % 60, s % 60);
    const std::string t = hms;
    const std::string burst = nmea("GPGGA," + t + ",4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,") +
                              nmea("GPRMC," + t + ",A,4807.038,N,01131.000,E,000.0,000.0,010130,,,A");
    const uint32_t mono = (uint32_t)Time::getMillisMonotonic();
    for (char c : burst)
        kynoplanGnssOnNmeaByte(c, mono);
    kynoplanGnssOnDrainEnd(mono);
    Time::advanceTestMillis(800);
    kynoplanGnssOnDrainEnd((uint32_t)Time::getMillisMonotonic());
    Time::advanceTestMillis(200);
    kpModule->runOnceForTest();
}

void setUp(void)
{
    pipelineHarnessSetUp();
    mockNodeDB->addNode(LOCAL_NODE);
    mockNodeDB->markHasUser(LOCAL_NODE);
    Time::setTestMillis(T0);
    config.position.gps_mode = meshtastic_Config_PositionConfig_GpsMode_ENABLED;
    config.position.gps_update_interval = 30;
    gpsShim = new GpsTestShim();
    GpsTestShim::setSerial(&gpsSerial);
    gpsShim->enablePin = &gpsEnablePin;
    gpsShim->prime();
    gpsShim->enable();
    gps.reset(gpsShim);
    utcSecond = 0;
    kpTx = FakeKpTx();
    autoComplete = true;
    kynoFrames.clear();
    KynoPlanGnssModule::gattLinkForTest_ = &kpTx;
    storage = new MemStorage();
    kpModule = new KynoPlanGnssModule(*storage);
    TEST_ASSERT_TRUE(kpModule->start());
    delete pipelineRouting;
    routingModule = pipelineRouting = new AuthPipelineRoutingModule();
    kynoplanGnssResetBleClosesForTest();
    ble = new TestPhone();
    kynoplanGnssOnBleLinkEvent(KynoplanBleLinkEvent::CONNECTED); // the physical link only: no want_config yet
    KynoPlanGnssModule::physicalDropsForTest_ = 0;
}

void tearDown(void)
{
    client.reset();
    KynoPlanGnssModule::gattLinkForTest_ = nullptr;
    delete ble;
    ble = nullptr;
    delete kpModule;
    kpModule = nullptr;
    delete storage;
    storage = nullptr;
    gps.release();
    gpsShim->disable();
    delete gpsShim;
    gpsShim = nullptr;
    pipelineHarnessTearDown();
}

// The flagged half of the unflagged stub: the mangled name it checks is the real symbol.
void test_gatt_ingress_probe_symbol_resolves_here(void)
{
    TEST_ASSERT_TRUE(&kpProbeGattWrite != nullptr);
}

// ---- pure rules

// 3.1a: the three UUIDs are the contract's strings, little-endian, and differ only in bytes 12-13 (one vendor base).
// Kills a byte typo or a big-endian table.
void test_gatt_uuids_are_the_contract_strings_little_endian(void)
{
    const char *strings[] = {"ad2f0001-1699-4ce6-b633-6de3076fec4c", "ad2f0002-1699-4ce6-b633-6de3076fec4c",
                             "ad2f0003-1699-4ce6-b633-6de3076fec4c"};
    const uint8_t *tables[] = {GATT_SERVICE_UUID, GATT_KPRX_UUID, GATT_KPTX_UUID};
    for (int u = 0; u < 3; u++) {
        uint8_t be[16];
        size_t n = 0;
        for (const char *p = strings[u]; *p && n < 16; p++) {
            if (*p == '-')
                continue;
            unsigned v = 0;
            sscanf(p, "%2x", &v);
            be[n++] = (uint8_t)v;
            p++;
        }
        TEST_ASSERT_EQUAL(16, n);
        for (int i = 0; i < 16; i++)
            TEST_ASSERT_EQUAL_HEX8_MESSAGE(be[15 - i], tables[u][i], strings[u]);
    }
    for (int i = 0; i < 16; i++)
        if (i != 12)
            TEST_ASSERT_EQUAL_HEX8(GATT_SERVICE_UUID[i], GATT_KPTX_UUID[i]);
}

// 3.1a / 9.6 boundaries: MTU 236 is the first admitted and the first that fits a 233-byte notification; at most 2 in
// flight; a completion count above the count in flight clamps at 0. Kills >= <-> > at either bound.
void test_gatt_rules_at_their_boundaries(void)
{
    TEST_ASSERT_FALSE(gattWriteAdmitted(235, true, 10));
    TEST_ASSERT_TRUE(gattWriteAdmitted(236, true, 10));
    TEST_ASSERT_FALSE(gattWriteAdmitted(247, false, 10));
    TEST_ASSERT_TRUE(gattWriteAdmitted(247, true, 244));
    TEST_ASSERT_FALSE(gattWriteAdmitted(247, true, 245));
    TEST_ASSERT_TRUE(gattNotifyFits(236, 233));
    TEST_ASSERT_FALSE(gattNotifyFits(235, 232));
    TEST_ASSERT_FALSE(gattNotifyFits(247, 234));
    GattInFlight f;
    TEST_ASSERT_TRUE(f.tryAcquire());
    TEST_ASSERT_TRUE(f.tryAcquire());
    TEST_ASSERT_FALSE_MESSAGE(f.tryAcquire(), "at most 2 in flight");
    f.completed(5);
    TEST_ASSERT_EQUAL_UINT8(0, f.count());
    TEST_ASSERT_TRUE(f.tryAcquire());
    f.release();
    TEST_ASSERT_TRUE(f.idle());
    TEST_ASSERT_FALSE_MESSAGE(gattWriteAdmitted(247, true, 0), "an empty write");
    TEST_ASSERT_TRUE(gattWriteAdmitted(247, true, 1));
    // drained(): GATT_HVN_QUEUE completions after the last submitted notification, whoever's they are
    GattInFlight d;
    TEST_ASSERT_TRUE(d.tryAcquire());
    d.submitted();
    d.completed(GATT_HVN_QUEUE - 1);
    TEST_ASSERT_TRUE_MESSAGE(d.idle(), "the flow count may run ahead");
    TEST_ASSERT_FALSE_MESSAGE(d.drained(), "kpTx may be the last of the queue");
    d.completed(1);
    TEST_ASSERT_TRUE(d.drained());
}

// ---- the notification queue's slots

/// The nRF52 side of gattSlotFree() / gattNotifyNow() scripted: every call between pause and resume is recorded, one
/// outside fails the case, and so does any use of a connection that is gone.
struct FakeHvnStack {
    uint16_t linkMtu = MTU; // 0: the connection is gone
    unsigned slots = GATT_HVN_QUEUE;
    bool accepts = true;
    int paused = 0;
    std::string calls;
    Bytes sent;

    void pause()
    {
        TEST_ASSERT_EQUAL_MESSAGE(0, paused++, "nested pause");
        calls += "[";
    }
    void resume()
    {
        TEST_ASSERT_EQUAL_MESSAGE(1, paused--, "resume without pause");
        calls += "]";
    }
    uint16_t mtu(uint16_t)
    {
        TEST_ASSERT_EQUAL_MESSAGE(1, paused, "the connection read while the BLE task may delete it");
        return linkMtu;
    }
    unsigned freeSlots(uint16_t)
    {
        use('f');
        return slots;
    }
    bool takeSlot(uint16_t)
    {
        use('t');
        if (!slots)
            return false;
        slots--;
        return true;
    }
    void giveSlot(uint16_t)
    {
        use('g');
        slots++;
    }
    bool send(uint16_t, const uint8_t *frame, size_t len)
    {
        use('s');
        if (accepts)
            sent.assign(frame, frame + len);
        return accepts;
    }

  private:
    void use(char c)
    {
        TEST_ASSERT_EQUAL_MESSAGE(1, paused, "the connection used while the BLE task may delete it");
        TEST_ASSERT_NOT_EQUAL_MESSAGE(0, linkMtu, "a connection that is gone was used");
        calls += c;
    }
};

// One notification takes one shared slot and keeps it until its HVN_TX_COMPLETE; a refused one gives it back, or the
// queue would shrink for every characteristic until the link ends. The connection is only touched between pause and
// resume. Kills a leaked slot, a second release on success, a send outside the pause and a missing resume.
void test_gatt_notify_now_keeps_the_slot_only_of_an_accepted_notification(void)
{
    const Bytes frame = {1, 2, 3};
    FakeHvnStack ok;
    TEST_ASSERT_TRUE(gattNotifyNow(ok, 0, frame.data(), frame.size()));
    TEST_ASSERT_EQUAL_STRING("[ts]", ok.calls.c_str());
    TEST_ASSERT_EQUAL(GATT_HVN_QUEUE - 1, ok.slots);
    TEST_ASSERT_TRUE(ok.sent == frame);

    FakeHvnStack refused;
    refused.accepts = false;
    TEST_ASSERT_FALSE(gattNotifyNow(refused, 0, frame.data(), frame.size()));
    TEST_ASSERT_EQUAL_STRING("[tsg]", refused.calls.c_str());
    TEST_ASSERT_EQUAL(GATT_HVN_QUEUE, refused.slots);
}

// No free slot, no connection or an MTU that would split the frame: false at once, with nothing sent and no slot moved.
// Kills a wait or a send without a slot, and a use of the connection after it was freed.
void test_gatt_notify_now_and_slot_free_without_slot_link_or_mtu(void)
{
    const Bytes frame = {1, 2, 3};
    FakeHvnStack full;
    full.slots = 0;
    TEST_ASSERT_FALSE(gattSlotFree(full, 0));
    TEST_ASSERT_FALSE(gattNotifyNow(full, 0, frame.data(), frame.size()));
    TEST_ASSERT_EQUAL_STRING("[f][t]", full.calls.c_str());
    TEST_ASSERT_EQUAL(0, full.slots);

    FakeHvnStack gone;
    gone.linkMtu = 0;
    TEST_ASSERT_FALSE(gattSlotFree(gone, 0));
    TEST_ASSERT_FALSE(gattNotifyNow(gone, 0, frame.data(), frame.size()));
    TEST_ASSERT_EQUAL_STRING("[][]", gone.calls.c_str());

    FakeHvnStack narrow;
    narrow.linkMtu = GATT_MIN_MTU - 1;
    TEST_ASSERT_FALSE(gattNotifyNow(narrow, 0, frame.data(), frame.size()));
    TEST_ASSERT_EQUAL_STRING("[]", narrow.calls.c_str());

    FakeHvnStack last;
    last.slots = 1;
    TEST_ASSERT_TRUE_MESSAGE(gattSlotFree(last, 0), "control: the last slot is a free one");
    TEST_ASSERT_EQUAL_STRING("[f]", last.calls.c_str());
    TEST_ASSERT_EQUAL_MESSAGE(1, last.slots, "a look takes nothing");
}

// ---- path latch

// 3.11: a connection whose first decodable frame came on kpRx is GATT-latched without any want_config; the Meshtastic
// app's config on the same link changes nothing, and its port-300 frame gets ERROR_TRANSPORT (its request id) on kpTx
// while FromRadio carries nothing KynoPlan. Kills: no latch check (answered on FromRadio), the error on the frame's
// own path, or GATT ingress gated on want_config.
void test_first_kprx_frame_latches_gatt_and_port300_gets_error_transport_on_kptx(void)
{
    gattSend(caps(7));
    const kptest::Frame c = decode(gattRecv());
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_capabilities_tag, c.which_body);
    TEST_ASSERT_EQUAL_UINT32(7, c.request_id);
    expectLatch(true, Carrier::GATT, "the first kpRx frame latches GATT");
    meshtasticAppConfig();
    port300Send(caps(8));
    expectNothingOnFromRadio("nothing KynoPlan on FromRadio after a GATT latch");
    expectError(gattRecv(), kynoplan_gnss_v1_ErrorCode_ERROR_TRANSPORT, 8, "the other path's frame, answered on kpTx");
    TEST_ASSERT_TRUE(kpTx.sent.empty());
}

// 3.11 mirrored: a port-300 latch answers a kpRx frame with ERROR_TRANSPORT on FromRadio, and nothing goes to kpTx.
// Kills a GATT frame processed (it would be answered with AuthorizationStatus) or answered on kpTx.
void test_port300_latch_answers_a_kprx_frame_with_error_transport_on_fromradio(void)
{
    meshtasticAppConfig();
    port300Send(caps(3));
    pump();
    TEST_ASSERT_EQUAL(1, kynoFrames.size());
    kynoFrames.clear();
    gattSend(encode(frameOf(kynoplan_gnss_v1_Frame_get_authorization_status_tag, 9)));
    TEST_ASSERT_EQUAL_MESSAGE(0, kpTx.notifies, "nothing KynoPlan on kpTx after a port-300 latch");
    pump();
    TEST_ASSERT_EQUAL(1, kynoFrames.size());
    expectError(kynoFrames.front(), kynoplan_gnss_v1_ErrorCode_ERROR_TRANSPORT, 9, "answered on the latched path");
    expectLatch(true, Carrier::PORT300, "the latch stays");
}

// 6.4.2 step 5 / 8.4: a sealed envelope sent on port 300 to a GATT session gets a plaintext ERROR_TRANSPORT with
// request id 0 (even with a bogus one in the frame), counts no envelope failure and consumes nothing: the very same
// envelope is then accepted on kpRx. Kills the frame's request id echoed, or the envelope processed after the error.
void test_error_transport_for_a_secure_envelope_changes_no_session_state(void)
{
    gattSession();
    meshtasticAppConfig();
    SecureMessage m = client->msgOf(kynoplan_gnss_v1_SecureMessage_get_stream_status_tag);
    const Bytes env = client->seal(m);
    kptest::Frame withRid = decode(env);
    withRid.request_id = 5; // never valid on an envelope; the device cannot know which request id it carries
    port300Send(encode(withRid));
    expectNothingOnFromRadio("the error goes out on the latched path");
    expectError(gattRecv(), kynoplan_gnss_v1_ErrorCode_ERROR_TRANSPORT, 0, "request id 0, not the frame's");
    port300Send(env);
    expectNothingOnFromRadio("the error goes out on the latched path");
    expectError(gattRecv(), kynoplan_gnss_v1_ErrorCode_ERROR_TRANSPORT, 0, "plaintext, request id 0");
    TEST_ASSERT_EQUAL_UINT32(0, kpModule->engineForTest().channelForTest().consecutiveFailures());
    gattSend(env);
    const SecureMessage r = client->open(gattRecv());
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_SecureMessage_stream_status_tag, r.which_body, "counter not consumed");
    TEST_ASSERT_EQUAL_UINT32(m.request_id, r.request_id);
}

// 3.11 "no state change": a cut-off secure envelope on port 300 is no failure of the GATT session, so 3 of them (the
// 8.4 limit) leave it up, and each is dropped silently (undecodable on the other path). Kills countUndecodable() for
// the other path, and an ERROR_MALFORMED for it on kpTx.
void test_undecodable_envelopes_on_port300_are_dropped_and_do_not_end_a_gatt_session(void)
{
    gattSession();
    meshtasticAppConfig();
    const Bytes cut = {0xf2, 0x01, 0x0a, 0x08, 0x01}; // field 30 (secure), length 10, 2 bytes present
    for (int i = 0; i < 3; i++)
        port300Send(cut);
    TEST_ASSERT_TRUE_MESSAGE(kpTx.sent.empty(), "no answer on kpTx");
    expectNothingOnFromRadio("nothing on FromRadio");
    TEST_ASSERT_TRUE_MESSAGE(kpModule->engineForTest().sessionLive(), "the GATT session survives");
    TEST_ASSERT_EQUAL_UINT32(0, kpModule->engineForTest().channelForTest().consecutiveFailures());
}

// 3.11: on a port-300 latch an undecodable kpRx frame is dropped silently: no ERROR_MALFORMED on FromRadio (the
// latched path) and nothing on kpTx. Kills the malformed answer for the other path.
void test_undecodable_kprx_frame_on_a_port300_latch_is_dropped(void)
{
    meshtasticAppConfig();
    port300Send(caps(3));
    pump();
    TEST_ASSERT_EQUAL(1, kynoFrames.size());
    kynoFrames.clear();
    gattSend(Bytes{0xff, 0xff, 0xff});
    TEST_ASSERT_EQUAL_MESSAGE(0, kpTx.notifies, "nothing on kpTx");
    expectNothingOnFromRadio("no ERROR_MALFORMED on the latched path");
    expectLatch(true, Carrier::PORT300, "the latch stays");
}

// 3.11 / 3.1a: an empty kpRx write carries no Frame: no answer and no latch, so the next frame decides. Kills an empty
// write reaching the engine (it decodes as a Frame without a version and would latch GATT).
void test_empty_kprx_write_latches_nothing(void)
{
    gattSend(Bytes{});
    TEST_ASSERT_EQUAL(0, kpTx.notifies);
    expectLatch(false, Carrier::PORT300, "an empty write latches nothing");
    meshtasticAppConfig();
    port300Send(caps(4));
    pump();
    TEST_ASSERT_EQUAL(1, kynoFrames.size());
    expectLatch(true, Carrier::PORT300, "the first real frame latches");
}

// 3.11: an empty port-300 payload is dropped like an empty write: no answer, no latch. Kills the empty payload
// reaching the engine (it would latch port 300).
void test_empty_port300_payload_latches_nothing(void)
{
    meshtasticAppConfig();
    port300Send(Bytes{});
    pump();
    TEST_ASSERT_EQUAL(0, kynoFrames.size());
    expectLatch(false, Carrier::PORT300, "an empty payload latches nothing");
    gattSend(caps(4));
    expectLatch(true, Carrier::GATT, "the first real frame latches");
}

// 3.11: a malformed first frame is answered on its own path and latches nothing; the next decodable frame decides.
// Kills a latch taken before the decode.
void test_malformed_first_kprx_frame_is_answered_on_kptx_and_latches_nothing(void)
{
    gattSend(Bytes{0xff, 0xff, 0xff});
    expectError(gattRecv(), kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED, 0, "malformed, answered on kpRx's path");
    expectLatch(false, Carrier::PORT300, "a malformed frame latches nothing");
    meshtasticAppConfig();
    port300Send(caps(4));
    pump();
    TEST_ASSERT_EQUAL(1, kynoFrames.size());
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_capabilities_tag, decode(kynoFrames.front()).which_body);
    expectLatch(true, Carrier::PORT300, "the first decodable frame latches");
}

// 3.11 "late responses included": an unread port-300 answer (to a malformed, non-latching frame) never reaches
// FromRadio once the connection latched to GATT. Kills useCarrier() without the side-queue flush.
void test_gatt_latch_flushes_an_unread_port300_answer(void)
{
    meshtasticAppConfig();
    port300Send(Bytes{0xff, 0xff});
    TEST_ASSERT_EQUAL_MESSAGE(1, kpModule->sideQueueDepthForTest(), "control: the answer waits unread");
    gattSend(caps(5));
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_capabilities_tag, decode(gattRecv()).which_body);
    expectNothingOnFromRadio("the late port-300 answer is gone");
}

// 3.11: a port-300 frame on a GATT-latched connection gets ERROR_TRANSPORT whatever the Meshtastic app did: with no
// want_config at all on the link, after a ToRadio.disconnect, and when a want_config overtook the queued frame. Kills
// the frame dropped as "link down" or as stale: its sender would wait for an answer that never comes.
void test_port300_frame_on_a_gatt_latch_gets_error_transport_without_a_current_want_config(void)
{
    gattSend(caps(1));
    gattRecv();
    expectLatch(true, Carrier::GATT, "control: GATT latched");
    port300Send(caps(2));
    expectError(gattRecv(), kynoplan_gnss_v1_ErrorCode_ERROR_TRANSPORT, 2, "no want_config on the link yet");

    meshtasticAppConfig();
    toRadioDisconnect();
    port300Send(caps(3));
    expectError(gattRecv(), kynoplan_gnss_v1_ErrorCode_ERROR_TRANSPORT, 3, "after a ToRadio.disconnect");

    wantConfig();
    runModule();
    port300Write(caps(4)); // queued, then made stale before the main loop took it
    wantConfig();
    runModule();
    expectError(gattRecv(), kynoplan_gnss_v1_ErrorCode_ERROR_TRANSPORT, 4, "a want_config overtook the frame");

    TEST_ASSERT_TRUE(kpTx.sent.empty());
    TEST_ASSERT_EQUAL_UINT32(0, kpModule->linkDownDropsForTest());
    TEST_ASSERT_EQUAL_UINT32(0, kpModule->staleDropsForTest());
}

// Control of the above: with no latch a port-300 frame before the want_config, or overtaken by one, is dropped, answered
// nowhere and latches nothing. A frame of an earlier connection gets nothing on the next one's kpTx either. Kills the
// exception for the GATT latch applied to every connection.
void test_port300_frame_without_a_latch_or_of_an_earlier_connection_is_dropped(void)
{
    port300Send(caps(1));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, kpModule->linkDownDropsForTest(), "no want_config yet");
    expectLatch(false, Carrier::PORT300, "a dropped frame latches nothing");
    wantConfig();
    runModule();
    port300Write(caps(2));
    wantConfig();
    runModule();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, kpModule->staleDropsForTest(), "overtaken by a want_config");
    expectLatch(false, Carrier::PORT300, "a stale frame latches nothing");
    expectNothingOnFromRadio("no answer to a dropped frame");

    gattSend(caps(5));
    gattRecv();
    expectLatch(true, Carrier::GATT, "control: this connection latched GATT");
    port300Write(caps(3)); // of this connection, taken only on the next one
    kynoplanGnssOnBleDisconnected(ble);
    kynoplanGnssOnBleLinkEvent(KynoplanBleLinkEvent::CONNECTED);
    kynoplanGnssOnGattWrite(caps(4).data(), caps(4).size(), MTU, true);
    runModule();
    TEST_ASSERT_EQUAL_MESSAGE(1, kpTx.sent.size(), "only the new connection's frame is answered");
    TEST_ASSERT_EQUAL_UINT32(4, decode(gattRecv()).request_id);
}

// ---- Meshtastic restarts and the unsubscribe

// 3.11: on a GATT-latched connection a want_config and a ToRadio.disconnect change no KynoPlan state: the session,
// its counters and a kpRx frame queued before them survive. Kills the engine filter (session ended) or GATT frames
// stamped with the port-300 link generation (the queued frame dropped as stale).
void test_want_config_and_toradio_disconnect_leave_a_gatt_session_alone(void)
{
    gattSession();
    SecureMessage m = client->msgOf(kynoplan_gnss_v1_SecureMessage_get_stream_status_tag);
    const Bytes env = client->seal(m);
    kynoplanGnssOnGattWrite(env.data(), env.size(), MTU, true); // queued, not yet taken by the main loop
    wantConfig();
    pump();
    toRadioDisconnect();
    runModule();
    TEST_ASSERT_TRUE_MESSAGE(kpModule->engineForTest().sessionLive(), "the session survives both");
    const SecureMessage r = client->open(gattRecv());
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(m.request_id, r.request_id, "the queued frame was answered");
    wantConfig();
    runModule();
    const SecureMessage r2 = client->secureRequest(client->msgOf(kynoplan_gnss_v1_SecureMessage_get_stream_status_tag));
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_stream_status_tag, r2.which_body);
}

// 3.11 / 3.4 (a): unsubscribing kpTx ends the session and the handshake failure count like a port-300 want_config,
// keeps the 2 s Hello spacing and arms the idle release; re-enabling opens nothing and the latch stays. Kills an
// ignored unsubscribe, a spacing reset, no idle release, or a latch ended by it.
void test_kptx_unsubscribe_ends_the_session_and_resubscribing_opens_nothing(void)
{
    gattSession();
    kpTx.enabled = false;
    kynoplanGnssOnBleLinkEvent(KynoplanBleLinkEvent::KPTX_UNSUBSCRIBED);
    kpModule->runOnceForTest();
    TEST_ASSERT_FALSE_MESSAGE(kpModule->engineForTest().sessionLive(), "the unsubscribe ends the session");
    TEST_ASSERT_TRUE_MESSAGE(kpModule->engineForTest().linkPolicyForTest().idleReleaseArmed(), "idle release armed");
    TEST_ASSERT_TRUE_MESSAGE(kpTx.sent.empty(), "no SessionEnded can be sent");
    kpTx.enabled = true;
    kpModule->runOnceForTest();
    TEST_ASSERT_FALSE_MESSAGE(kpModule->engineForTest().sessionLive(), "re-enabling opens nothing");
    client->sendSecure(client->msgOf(kynoplan_gnss_v1_SecureMessage_get_stream_status_tag));
    TEST_ASSERT_TRUE_MESSAGE(kpTx.sent.empty(), "a frame of the ended session is dropped silently");
    const kptest::Frame h = client->hello();
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_error_tag, h.which_body);
    TEST_ASSERT_EQUAL_MESSAGE(kynoplan_gnss_v1_ErrorCode_ERROR_RATE_LIMITED, h.body.error.code, "the spacing is kept");
    expectLatch(true, Carrier::GATT, "the latch ends only with the link");
}

// 3.11: before any latch and on a port-300 latch an unsubscribe changes nothing (it is not a want_config there).
// Kills the unsubscribe acting regardless of the latch.
void test_kptx_unsubscribe_on_a_port300_session_does_nothing(void)
{
    meshtasticAppConfig();
    client.reset(new KpClient(port300Send, []() {
        pump();
        TEST_ASSERT_FALSE_MESSAGE(kynoFrames.empty(), "no port-300 answer");
        Bytes b = kynoFrames.front();
        kynoFrames.pop_front();
        return b;
    }));
    EnrollmentSlot s = {};
    memcpy(s.clientPublicKey, client->key.pub, 65);
    memcpy(s.keyId, client->key.keyId, 8);
    TEST_ASSERT_EQUAL(EnrollResult::OK, kpModule->storeForTest().addSlot(s, false));
    client->connect(kpModule->storeForTest().identityPublic());
    kynoplanGnssOnBleLinkEvent(KynoplanBleLinkEvent::KPTX_UNSUBSCRIBED);
    kpModule->runOnceForTest();
    TEST_ASSERT_TRUE(kpModule->engineForTest().sessionLive());
}

// ---- notifications in flight (9.6)

// Three pipelined requests with nothing reported transmitted: exactly 2 notifications reach the stack and the third
// answer is lost, not queued elsewhere (no FromRadio either). linkUp() and tryAcquire() both bound it: kills both
// bounds removed, and linkUp()'s bound removed with a sendFrame() that falls back to the side queue without a slot.
void test_at_most_two_notifications_in_flight(void)
{
    meshtasticAppConfig(); // a Meshtastic app on the link: FromRadio is up
    autoComplete = false;
    for (uint32_t rid = 1; rid <= 3; rid++)
        kynoplanGnssOnGattWrite(caps(rid).data(), caps(rid).size(), MTU, true);
    runModule();
    TEST_ASSERT_EQUAL_MESSAGE(2, kpTx.sent.size(), "two in flight");
    TEST_ASSERT_EQUAL_UINT8(2, kpModule->gattInFlightForTest());
    kynoplanGnssOnGattTxComplete(2);
    kpModule->runOnceForTest();
    TEST_ASSERT_EQUAL_MESSAGE(2, kpTx.sent.size(), "the third answer was lost, not queued");
    expectNothingOnFromRadio("the third answer is not on FromRadio either");
}

// 9.6 on GATT: a sample waits while any notification is in flight and goes out after the completion. Kills
// queueEmpty() ignoring the in-flight count.
void test_sample_waits_for_an_idle_kptx(void)
{
    gattSession();
    autoComplete = false;
    client->startStream(1000); // its StreamStatus stays in flight
    feedEpoch();
    TEST_ASSERT_EQUAL_MESSAGE(0, kpTx.sent.size(), "no sample while the StreamStatus is in flight");
    kynoplanGnssOnGattTxComplete(1);
    kpModule->runOnceForTest();
    TEST_ASSERT_EQUAL(1, kpTx.sent.size());
    const SecureMessage s = client->open(gattRecv());
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_sample_tag, s.which_body);
}

// The queue slots are shared, so Meshtastic's notifications can hold all of them with nothing of ours in flight: a
// sample is then neither handed over nor sealed, stays pending, and goes out by itself once a slot is free, with the
// next envelope counter (client->open() requires it). Kills linkUp() without slotFree(): the sample would be sealed,
// refused by the stack and lost with its counter.
void test_sample_waits_unsealed_for_a_free_notification_slot(void)
{
    gattSession();
    client->startStream(1000);
    TEST_ASSERT_EQUAL_UINT8(0, kpModule->gattInFlightForTest());
    const size_t before = kpTx.notifies;
    kpTx.slot = false;
    feedEpoch();
    TEST_ASSERT_EQUAL_MESSAGE(before, kpTx.notifies, "nothing handed to a full queue");
    TEST_ASSERT_TRUE_MESSAGE(kpModule->engineForTest().stream().hasPending(), "the sample is kept");
    kpTx.slot = true; // no completion of ours announces it
    const long due = kpModule->dueInForTest();
    TEST_ASSERT_LESS_OR_EQUAL_MESSAGE(100, due, "looked at again soon, not at the next epoch");
    Time::advanceTestMillis(due > 0 ? due : 0);
    kpModule->runOnceForTest();
    TEST_ASSERT_EQUAL_MESSAGE(before + 1, kpTx.notifies, "sent once a slot is free");
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_sample_tag, client->open(gattRecv()).which_body);
    TEST_ASSERT_FALSE(kpModule->engineForTest().stream().hasPending());
}

// 9.6 on GATT: StopStream with a notification in flight drops and counts the pending sample instead of handing it
// off, so STOPPED keeps its slot and its totals are final. Kills the port-300 hand-off on GATT (STOPPED lost).
void test_stopstream_with_a_notification_in_flight_drops_the_pending_sample(void)
{
    gattSession();
    client->startStream(1000);
    autoComplete = false;
    feedEpoch(); // sample 1 in flight
    TEST_ASSERT_EQUAL(1, kpTx.sent.size());
    client->open(gattRecv());
    feedEpoch(); // sample 2 pending behind it
    TEST_ASSERT_TRUE(kpModule->engineForTest().stream().hasPending());
    client->sendSecure(client->msgOf(kynoplan_gnss_v1_SecureMessage_stop_stream_tag));
    TEST_ASSERT_EQUAL_MESSAGE(1, kpTx.sent.size(), "STOPPED, and no sample before it");
    const SecureMessage st = client->open(gattRecv());
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_stream_status_tag, st.which_body);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_StreamState_STREAM_STATE_STOPPED, st.body.stream_status.state);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, st.body.stream_status.dropped_total, "the pending sample counted");
}

// Drain-then-drop on GATT: HVN_TX_COMPLETE also counts Meshtastic's notifications, queued before kpTx's in the same
// FIFO of GATT_HVN_QUEUE slots, so the drop waits until that many completions followed the last kpTx notification.
// Two completions (another characteristic's and kpTx's) leave the drop pending; the third proves it.
// Kills delivered() on the side queue, and on the in-flight count (dropped at the first, foreign, completion).
void test_drop_on_gatt_waits_until_no_kptx_notification_can_be_queued(void)
{
    autoComplete = false;
    gattSend(caps(1));
    TEST_ASSERT_EQUAL_UINT8(1, kpModule->gattInFlightForTest());
    kpModule->linkControl().requestDrop();
    kpModule->runOnceForTest();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, KynoPlanGnssModule::physicalDropsForTest_, "not while one is in flight");
    kynoplanGnssOnGattTxComplete(1); // a fromNum notification queued before ours
    kpModule->runOnceForTest();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, KynoPlanGnssModule::physicalDropsForTest_, "another characteristic's completion");
    kynoplanGnssOnGattTxComplete(1);
    kpModule->runOnceForTest();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, KynoPlanGnssModule::physicalDropsForTest_, "kpTx may still be third");
    kynoplanGnssOnGattTxComplete(1);
    kpModule->runOnceForTest();
    TEST_ASSERT_EQUAL_UINT32(1, KynoPlanGnssModule::physicalDropsForTest_);
}

// Without further notifications of the link the drop happens at the grace, never before. Kills a drop that waits
// forever, or one taken at kpTx's own completion.
void test_drop_on_gatt_without_more_completions_happens_at_the_grace(void)
{
    autoComplete = false;
    gattSend(caps(1));
    kpModule->linkControl().requestDrop();
    kynoplanGnssOnGattTxComplete(1);
    kpModule->runOnceForTest();
    TEST_ASSERT_EQUAL_UINT32(0, KynoPlanGnssModule::physicalDropsForTest_);
    Time::advanceTestMillis(KynoPlanGnssModule::DROP_GRACE_MS - 1);
    kpModule->runOnceForTest();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, KynoPlanGnssModule::physicalDropsForTest_, "before the grace");
    Time::advanceTestMillis(1);
    kpModule->runOnceForTest();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, KynoPlanGnssModule::physicalDropsForTest_, "at the grace");
}

// A completion wakes the main loop only for kpTx's own flow or a pending drop: Meshtastic's notifications (every
// fromNum, logRadio and battery one) complete on the same event. Kills an unconditional wake().
void test_foreign_tx_complete_does_not_wake_the_module(void)
{
    kpModule->runOnceForTest();
    TEST_ASSERT_GREATER_THAN_MESSAGE(0, kpModule->dueInForTest(), "control: the module sleeps");
    kynoplanGnssOnGattTxComplete(1);
    TEST_ASSERT_GREATER_THAN_MESSAGE(0, kpModule->dueInForTest(), "nothing of ours in flight: no wake");
    autoComplete = false;
    gattSend(caps(1));
    kpModule->runOnceForTest();
    TEST_ASSERT_GREATER_THAN(0, kpModule->dueInForTest());
    kynoplanGnssOnGattTxComplete(1);
    TEST_ASSERT_LESS_OR_EQUAL_MESSAGE(0, kpModule->dueInForTest(), "control: kpTx in flight wakes");
}

// ---- AuthorizationStatus.node_num (6.6, item 13)

// A GATT client reads no MyNodeInfo, so AuthorizationStatus carries the node number (field 10) on either path.
// Kills fillAuthorizationStatus() without node_num.
void test_authorization_status_carries_the_node_number(void)
{
    gattSend(encode(frameOf(kynoplan_gnss_v1_Frame_get_authorization_status_tag, 2)));
    const kptest::Frame f = decode(gattRecv());
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_authorization_status_tag, f.which_body);
    TEST_ASSERT_EQUAL_HEX32(LOCAL_NODE, f.body.authorization_status.node_num);
    TEST_ASSERT_EQUAL_HEX32(nodeDB->getNodeNum(), LOCAL_NODE);
}

// ---- kpRx admission (3.1a)

// Below MTU 236 or with kpTx notifications off a kpRx write is dropped with no answer and no latch; MTU 236 is
// admitted. Kills the MTU bound off by one in either direction, or the CCCD check missing.
void test_kprx_below_mtu_236_or_without_kptx_is_dropped_and_latches_nothing(void)
{
    gattSend(caps(1), GATT_MIN_MTU - 1);
    kpTx.enabled = false;
    gattSend(caps(2));
    kpTx.enabled = true;
    TEST_ASSERT_EQUAL(0, kpTx.notifies);
    TEST_ASSERT_EQUAL_UINT32(2, kpModule->gattRefusedForTest());
    expectLatch(false, Carrier::PORT300, "a refused write latches nothing");
    gattSend(caps(3), GATT_MIN_MTU);
    TEST_ASSERT_EQUAL_UINT32(3, decode(gattRecv()).request_id);
}

// A kpRx write over 233 bytes is ERROR_MALFORMED on kpTx even when its first 233 bytes are a valid frame, and one over
// the 244-byte ATT bound never reaches the engine. Kills the mailbox truncating to 233 (the prefix would be answered as
// GetCapabilities) or refusing GATT writes over 233 (no answer).
void test_kprx_over_233_bytes_is_malformed_on_kptx(void)
{
    Bytes f = caps(6);
    const size_t pad = MAX_FRAME_BYTES - f.size() - 4; // an unknown field 1000: 2-byte tag, 2-byte length, pad bytes
    TEST_ASSERT_GREATER_OR_EQUAL(128, pad);
    f.push_back(0xc2);
    f.push_back(0x3e);
    f.push_back((uint8_t)(0x80 | (pad & 0x7f)));
    f.push_back((uint8_t)(pad >> 7));
    f.insert(f.end(), pad, 0x00);
    TEST_ASSERT_EQUAL(MAX_FRAME_BYTES, f.size());
    gattSend(f);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_Frame_capabilities_tag, decode(gattRecv()).which_body,
                                     "control: the 233-byte prefix is a valid frame");
    f.push_back(0x78); // field 15 varint 1: 235 bytes
    f.push_back(0x01);
    gattSend(f);
    expectError(gattRecv(), kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED, 0, "over 233 bytes");
    f.resize(GATT_WRITE_MAX_BYTES + 1, 0);
    gattSend(f);
    TEST_ASSERT_TRUE(kpTx.sent.empty());
    TEST_ASSERT_EQUAL_UINT32(1, kpModule->gattRefusedForTest());
}
// Service Changed (3.1a): a SoftDevice stand-in with scripted results.
struct FakeScPort : ServiceChangedPort {
    std::deque<uint32_t> results; // empty: NRF_SUCCESS
    std::vector<uint16_t> calls;
    uint32_t indicate(uint16_t conn) override
    {
        calls.push_back(conn);
        if (results.empty())
            return 0;
        const uint32_t r = results.front();
        results.pop_front();
        return r;
    }
};
static const uint8_t SC_PEER_A[SC_PEER_BYTES] = {0, 1, 2, 3, 4, 5, 6};
static const uint8_t SC_PEER_B[SC_PEER_BYTES] = {1, 9, 8, 7, 6, 5, 4};
static constexpr uint32_t SC_HASH = 0x12345678;

void test_sc_hash_step_is_fnv1a_and_order_sensitive(void)
{
    const uint8_t a = 'a';
    TEST_ASSERT_EQUAL_HEX32(0xe40c292c, scHashStep(SC_HASH_SEED, &a, 1));
    const uint8_t ab[] = {1, 2}, ba[] = {2, 1};
    TEST_ASSERT_NOT_EQUAL(scHashStep(SC_HASH_SEED, ab, 2), scHashStep(SC_HASH_SEED, ba, 2));
}

void test_sc_record_round_trips_and_anything_else_reads_as_empty(void)
{
    ServiceChangedLedger l;
    l.load(nullptr, 0, SC_HASH);
    l.add(SC_PEER_A);
    l.add(SC_PEER_B);
    uint8_t rec[SC_FILE_BYTES];
    l.serialize(rec);
    ServiceChangedLedger r;
    r.load(rec, sizeof(rec), SC_HASH);
    TEST_ASSERT_EQUAL_UINT8(2, r.count());
    TEST_ASSERT_TRUE(r.contains(SC_PEER_A));
    TEST_ASSERT_TRUE(r.contains(SC_PEER_B));
    r.load(rec, sizeof(rec), SC_HASH + 1); // another attribute table: everyone is told again
    TEST_ASSERT_EQUAL_UINT8(0, r.count());
    TEST_ASSERT_FALSE(r.contains(SC_PEER_A));
    r.load(rec, sizeof(rec) - 1, SC_HASH);
    TEST_ASSERT_EQUAL_UINT8(0, r.count());
    uint8_t bad[SC_FILE_BYTES];
    memcpy(bad, rec, sizeof(bad));
    bad[0] ^= 1;
    r.load(bad, sizeof(bad), SC_HASH);
    TEST_ASSERT_EQUAL_UINT8(0, r.count());
    memcpy(bad, rec, sizeof(bad));
    bad[8] = SC_LEDGER_PEERS + 1;
    r.load(bad, sizeof(bad), SC_HASH);
    TEST_ASSERT_EQUAL_UINT8(0, r.count());
    bad[8] = SC_LEDGER_PEERS; // the full count is still a record
    r.load(bad, sizeof(bad), SC_HASH);
    TEST_ASSERT_EQUAL_UINT8(SC_LEDGER_PEERS, r.count());
}

void test_sc_full_ledger_evicts_the_oldest_and_never_duplicates(void)
{
    ServiceChangedLedger l;
    l.load(nullptr, 0, SC_HASH);
    uint8_t p[SC_PEER_BYTES] = {};
    for (uint8_t i = 0; i < SC_LEDGER_PEERS; i++) {
        p[6] = i;
        l.add(p);
        l.add(p);
    }
    TEST_ASSERT_EQUAL_UINT8(SC_LEDGER_PEERS, l.count());
    p[6] = SC_LEDGER_PEERS;
    l.add(p);
    TEST_ASSERT_EQUAL_UINT8(SC_LEDGER_PEERS, l.count());
    TEST_ASSERT_TRUE(l.contains(p));
    p[6] = 0;
    TEST_ASSERT_FALSE(l.contains(p)); // the oldest left
    p[6] = 1;
    TEST_ASSERT_TRUE(l.contains(p));
}

void test_sc_indicated_once_per_bonded_peer_and_recorded_only_on_its_confirm(void)
{
    ServiceChangedTracker t;
    t.begin(SC_HASH, nullptr, 0);
    FakeScPort port;
    uint8_t rec[SC_FILE_BYTES];
    TEST_ASSERT_FALSE(t.onConfirmed(1, rec)); // nothing sent
    TEST_ASSERT_TRUE(ScOutcome::SENT == t.onSecured(1, SC_PEER_A, port));
    TEST_ASSERT_EQUAL(1, port.calls.size());
    TEST_ASSERT_EQUAL_UINT16(1, port.calls[0]);
    TEST_ASSERT_TRUE(ScOutcome::NONE == t.onLinkEvent(1, port)); // sent: never twice on a link
    TEST_ASSERT_FALSE(t.onConfirmed(2, rec));
    TEST_ASSERT_FALSE(t.ledger().contains(SC_PEER_A));
    TEST_ASSERT_TRUE(t.onConfirmed(1, rec));
    TEST_ASSERT_FALSE(t.onConfirmed(1, rec));
    ServiceChangedLedger stored;
    stored.load(rec, sizeof(rec), SC_HASH);
    TEST_ASSERT_TRUE(stored.contains(SC_PEER_A));
    t.onDisconnected(1);
    TEST_ASSERT_TRUE(ScOutcome::NONE == t.onSecured(3, SC_PEER_A, port)); // told already
    TEST_ASSERT_EQUAL(1, port.calls.size());
    // A reboot with the stored record tells nobody again; another table tells everyone.
    ServiceChangedTracker booted;
    booted.begin(SC_HASH, rec, sizeof(rec));
    TEST_ASSERT_TRUE(ScOutcome::NONE == booted.onSecured(4, SC_PEER_A, port));
    ServiceChangedTracker upgraded;
    upgraded.begin(SC_HASH + 1, rec, sizeof(rec));
    TEST_ASSERT_TRUE(ScOutcome::SENT == upgraded.onSecured(5, SC_PEER_A, port));
    TEST_ASSERT_EQUAL(2, port.calls.size());
}

void test_sc_link_lost_before_the_confirm_is_told_again_on_the_next_link(void)
{
    ServiceChangedTracker t;
    t.begin(SC_HASH, nullptr, 0);
    FakeScPort port;
    uint8_t rec[SC_FILE_BYTES];
    TEST_ASSERT_TRUE(ScOutcome::SENT == t.onSecured(1, SC_PEER_A, port));
    t.onDisconnected(1);
    TEST_ASSERT_FALSE(t.onConfirmed(1, rec));
    TEST_ASSERT_TRUE(ScOutcome::SENT == t.onSecured(1, SC_PEER_A, port));
    TEST_ASSERT_EQUAL(2, port.calls.size());
}

void test_sc_unbonded_link_sends_nothing_and_a_new_bond_is_recorded_without_one(void)
{
    ServiceChangedTracker t;
    t.begin(SC_HASH, nullptr, 0);
    FakeScPort port;
    uint8_t rec[SC_FILE_BYTES];
    TEST_ASSERT_TRUE(ScOutcome::NONE == t.onSecured(1, nullptr, port));
    TEST_ASSERT_TRUE(ScOutcome::NONE == t.onLinkEvent(1, port));
    TEST_ASSERT_TRUE(t.onNewBond(SC_PEER_B, rec));
    TEST_ASSERT_TRUE(t.ledger().contains(SC_PEER_B));
    TEST_ASSERT_FALSE(t.onNewBond(SC_PEER_B, rec)); // no second write for a known peer
    TEST_ASSERT_TRUE(ScOutcome::NONE == t.onSecured(2, SC_PEER_B, port));
    TEST_ASSERT_TRUE(port.calls.empty());
}

// A retry point is the peer's next request or confirmation or the end of the MTU exchange, never a notification-rate
// event; only a write to the Service Changed CCCD itself is one the glue also stores with the bond.
void test_sc_retry_points_are_requests_confirmations_and_mtu_never_notifications(void)
{
    TEST_ASSERT_TRUE(scRetryPoint(SC_EVT_GATTS_WRITE));
    TEST_ASSERT_TRUE(scRetryPoint(SC_EVT_RW_AUTHORIZE_REQUEST));
    TEST_ASSERT_TRUE(scRetryPoint(SC_EVT_HVC));
    TEST_ASSERT_TRUE(scRetryPoint(SC_EVT_EXCHANGE_MTU_REQUEST));
    TEST_ASSERT_FALSE(scRetryPoint(0x57)); // BLE_GATTS_EVT_HVN_TX_COMPLETE
    TEST_ASSERT_FALSE(scRetryPoint(0x54)); // SC_CONFIRM, handled on its own
    TEST_ASSERT_FALSE(scRetryPoint(0x56)); // GATTS timeout
    const uint16_t cccd = 0x000E;
    TEST_ASSERT_TRUE(scCccdWrite(SC_EVT_GATTS_WRITE, cccd, cccd));
    TEST_ASSERT_FALSE(scCccdWrite(SC_EVT_GATTS_WRITE, cccd + 1, cccd));
    TEST_ASSERT_FALSE(scCccdWrite(SC_EVT_RW_AUTHORIZE_REQUEST, cccd, cccd));
    TEST_ASSERT_FALSE(scCccdWrite(SC_EVT_GATTS_WRITE, 0, 0)); // no CCCD found: no write matches
}

void test_sc_refused_indication_is_retried_on_later_events_up_to_the_cap(void)
{
    ServiceChangedTracker t;
    t.begin(SC_HASH, nullptr, 0);
    FakeScPort port;
    uint8_t rec[SC_FILE_BYTES];
    port.results = {SC_ERR_INVALID_STATE, SC_ERR_BUSY};
    TEST_ASSERT_TRUE(ScOutcome::REFUSED == t.onSecured(1, SC_PEER_A, port)); // logged once per link
    TEST_ASSERT_TRUE(ScOutcome::NONE == t.onLinkEvent(2, port));             // another link's event
    TEST_ASSERT_TRUE(ScOutcome::RETRY == t.onLinkEvent(1, port));
    TEST_ASSERT_TRUE(ScOutcome::SENT == t.onLinkEvent(1, port));
    TEST_ASSERT_TRUE(t.onConfirmed(1, rec));

    // Indications off at the peer: SC_MAX_ATTEMPTS calls, then nothing, and nothing recorded.
    ServiceChangedTracker off;
    off.begin(SC_HASH, nullptr, 0);
    FakeScPort refused;
    for (int i = 0; i < 20; i++)
        refused.results.push_back(SC_ERR_SYS_ATTR_MISSING);
    ScOutcome last = off.onSecured(1, SC_PEER_A, refused);
    for (int i = 0; i < 20; i++) {
        const ScOutcome o = off.onLinkEvent(1, refused);
        if (o != ScOutcome::NONE)
            last = o;
    }
    TEST_ASSERT_TRUE(ScOutcome::GAVE_UP == last);
    TEST_ASSERT_EQUAL(SC_MAX_ATTEMPTS, refused.calls.size());
    TEST_ASSERT_EQUAL_HEX32(SC_ERR_SYS_ATTR_MISSING, off.lastError());
    TEST_ASSERT_FALSE(off.onConfirmed(1, rec));
    TEST_ASSERT_FALSE(off.ledger().contains(SC_PEER_A));

    // Any other error ends the link's tries at once.
    ServiceChangedTracker fatal;
    fatal.begin(SC_HASH, nullptr, 0);
    FakeScPort other;
    other.results = {0x3002};
    TEST_ASSERT_TRUE(ScOutcome::GAVE_UP == fatal.onSecured(1, SC_PEER_A, other));
    TEST_ASSERT_TRUE(ScOutcome::NONE == fatal.onLinkEvent(1, other));
    TEST_ASSERT_TRUE(ScOutcome::NONE == fatal.onLinkEvent(1, other, true)); // not a refusal that indications clear
    TEST_ASSERT_EQUAL(1, other.calls.size());
}

// Indications off at the peer until it writes the Service Changed CCCD: a spent link gets exactly one more try then,
// so a late CCCD write still sends; any other retry point does not re-arm it.
void test_sc_cccd_write_rearms_a_spent_link_once(void)
{
    ServiceChangedTracker t;
    t.begin(SC_HASH, nullptr, 0);
    FakeScPort port;
    for (int i = 0; i < SC_MAX_ATTEMPTS; i++)
        port.results.push_back(SC_ERR_INVALID_STATE);
    TEST_ASSERT_TRUE(ScOutcome::REFUSED == t.onSecured(1, SC_PEER_A, port));
    for (int i = 1; i < SC_MAX_ATTEMPTS - 1; i++)
        TEST_ASSERT_TRUE(ScOutcome::RETRY == t.onLinkEvent(1, port));
    TEST_ASSERT_TRUE(ScOutcome::GAVE_UP == t.onLinkEvent(1, port));
    TEST_ASSERT_TRUE(ScOutcome::NONE == t.onLinkEvent(1, port));
    TEST_ASSERT_EQUAL(SC_MAX_ATTEMPTS, port.calls.size());
    TEST_ASSERT_TRUE(ScOutcome::SENT == t.onLinkEvent(1, port, true));
    TEST_ASSERT_EQUAL(SC_MAX_ATTEMPTS + 1, port.calls.size());
    TEST_ASSERT_TRUE(ScOutcome::NONE == t.onLinkEvent(1, port, true)); // sent: never twice
}

/// An attribute table for scWalkTable(), handles from 1.
struct FakeTable : AttributeTableReader {
    struct Row {
        uint16_t sig;
        Bytes uuid;
        Bytes metadata;
        Bytes value;
        bool readable;
    };
    std::vector<Row> rows;
    int valuesRead = 0;

    void sig(uint16_t uuid, Bytes value = {}, uint8_t perm = 0x11)
    {
        rows.push_back({uuid, {(uint8_t)uuid, (uint8_t)(uuid >> 8)}, {perm, 0x02}, value, true});
    }
    void vendor(uint8_t tag, uint8_t perm = 0x11) { rows.push_back({0, Bytes(16, tag), {perm, 0x02}, {}, true}); }
    bool attribute(uint16_t handle, ScAttribute &out) override
    {
        if (handle > rows.size())
            return false;
        const Row &r = rows[handle - 1];
        out.sigUuid = r.sig;
        out.uuidLen = r.uuid.size();
        memcpy(out.uuid, r.uuid.data(), r.uuid.size());
        out.metadataLen = r.metadata.size();
        memcpy(out.metadata, r.metadata.data(), r.metadata.size());
        return true;
    }
    bool value(uint16_t handle, uint8_t *buf, size_t cap, size_t &len) override
    {
        valuesRead++;
        const Row &r = rows[handle - 1];
        len = r.value.size(); // the whole length, as the SoftDevice reports it for a short buffer
        memcpy(buf, r.value.data(), len < cap ? len : cap);
        return r.readable;
    }
};

/// Handles: 1 a service, 2-4 a notifying characteristic with a CCCD, 5-7 Service Changed with its own, 8-10 a vendor
/// service with a characteristic and one more CCCD (11).
static FakeTable scTable()
{
    FakeTable t;
    t.sig(SC_UUID_SERVICE_PRIMARY, {0x01, 0x18});
    t.sig(SC_UUID_CHARACTERISTIC, {0x10, 3, 0, 0x19, 0x2a});
    t.sig(0x2A19);
    t.sig(SC_UUID_CCCD);
    t.sig(SC_UUID_CHARACTERISTIC, {0x20, 6, 0, 0x05, 0x2a});
    t.sig(SC_UUID_SERVICE_CHANGED);
    t.sig(SC_UUID_CCCD);
    t.sig(SC_UUID_SERVICE_PRIMARY, Bytes(16, 0xAD));
    t.sig(SC_UUID_CHARACTERISTIC, Bytes(19, 0xAE));
    t.vendor(0xAE);
    t.sig(SC_UUID_CCCD);
    return t;
}

// The walk's three finds: the last handle, the CCCD of Service Changed (neither an earlier nor a later characteristic's),
// and the declarations, the only values it reads. Kills the first or the last CCCD taken, a last handle off by one, and
// characteristic values (which change at run time) read into the hash.
void test_sc_table_walk_finds_the_service_changed_cccd_and_the_last_handle(void)
{
    FakeTable t = scTable();
    const ScTable w = scWalkTable(t, SC_HASH);
    TEST_ASSERT_EQUAL_UINT16(11, w.last);
    TEST_ASSERT_EQUAL_UINT16(7, w.cccd);
    TEST_ASSERT_EQUAL_UINT16(5, w.declarations);
    TEST_ASSERT_EQUAL_INT(5, t.valuesRead);
    FakeTable without = scTable();
    without.rows[5].sig = 0x2A00; // no Service Changed value: no CCCD of it either
    TEST_ASSERT_EQUAL_UINT16(0, scWalkTable(without, SC_HASH).cccd);
    FakeTable empty;
    const ScTable e = scWalkTable(empty, SC_HASH);
    TEST_ASSERT_EQUAL_UINT16(0, e.last);
    TEST_ASSERT_EQUAL_UINT16(0, e.cccd);
    TEST_ASSERT_EQUAL_HEX32(SC_HASH, e.hash);
    FakeTable unread = scTable();
    unread.rows[0].readable = false;
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(4, scWalkTable(unread, SC_HASH).declarations, "an unreadable declaration is not counted");
}

// The hash covers what a phone caches: UUIDs, permissions, declaration values, their order and count, and the seed. The
// same table gives the same hash; a characteristic's own value does not count. Kills each part left out.
void test_sc_table_hash_changes_with_everything_a_phone_caches(void)
{
    FakeTable t = scTable();
    const uint32_t h = scWalkTable(t, SC_HASH).hash;
    TEST_ASSERT_EQUAL_HEX32(h, scWalkTable(t, SC_HASH).hash);
    FakeTable value = scTable();
    value.rows[2].value = {99};
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(h, scWalkTable(value, SC_HASH).hash, "a battery level is no layout change");
    FakeTable uuid = scTable();
    uuid.rows[9].uuid[12] ^= 1;
    TEST_ASSERT_NOT_EQUAL_MESSAGE(h, scWalkTable(uuid, SC_HASH).hash, "a UUID");
    FakeTable perm = scTable();
    perm.rows[9].metadata[0] ^= 1;
    TEST_ASSERT_NOT_EQUAL_MESSAGE(h, scWalkTable(perm, SC_HASH).hash, "a permission");
    FakeTable decl = scTable();
    decl.rows[4].value[0] ^= 1;
    TEST_ASSERT_NOT_EQUAL_MESSAGE(h, scWalkTable(decl, SC_HASH).hash, "a characteristic's properties");
    FakeTable order = scTable();
    std::swap(order.rows[2], order.rows[5]);
    TEST_ASSERT_NOT_EQUAL_MESSAGE(h, scWalkTable(order, SC_HASH).hash, "the order");
    FakeTable shorter = scTable();
    shorter.rows.pop_back();
    TEST_ASSERT_NOT_EQUAL_MESSAGE(h, scWalkTable(shorter, SC_HASH).hash, "a missing attribute");
    TEST_ASSERT_NOT_EQUAL_MESSAGE(h, scWalkTable(t, SC_HASH + 1).hash, "the seed");
}

// Downgrade to a firmware that never indicates and back: the phone cached the older table in between while the record
// still says "told". The firmware version seeds the hash, so another version reads the record as empty and tells the
// peer again; a reboot of the same version does not. Kills a seed without the version.
void test_sc_another_firmware_version_tells_every_bond_again(void)
{
    FakeTable t = scTable();
    const uint32_t v1 = scWalkTable(t, scHashSeed("2.8.1.abc")).hash;
    const uint32_t v2 = scWalkTable(t, scHashSeed("2.8.1.abd")).hash;
    TEST_ASSERT_EQUAL_HEX32(v1, scWalkTable(t, scHashSeed("2.8.1.abc")).hash);
    TEST_ASSERT_NOT_EQUAL(v1, v2);
    ServiceChangedLedger l;
    l.load(nullptr, 0, v1);
    l.add(SC_PEER_A);
    uint8_t rec[SC_FILE_BYTES];
    l.serialize(rec);
    FakeScPort port;
    ServiceChangedTracker same;
    same.begin(v1, rec, sizeof(rec));
    TEST_ASSERT_TRUE(ScOutcome::NONE == same.onSecured(1, SC_PEER_A, port));
    ServiceChangedTracker updated;
    updated.begin(v2, rec, sizeof(rec));
    TEST_ASSERT_TRUE(ScOutcome::SENT == updated.onSecured(1, SC_PEER_A, port));
}

// Only a CCCD value that enables indications re-arms a spent link: not one that turns them off, enables notifications
// only, or has another length. Kills any CCCD write taken as "indications on".
void test_sc_indications_on_reads_the_written_cccd_value(void)
{
    const uint8_t indicate[] = {0x02, 0x00}, both[] = {0x03, 0x00}, off[] = {0x00, 0x00}, notify[] = {0x01, 0x00};
    const uint8_t high[] = {0x00, 0x02}, longer[] = {0x02, 0x00, 0x00};
    TEST_ASSERT_TRUE(scIndicationsOn(indicate, 2));
    TEST_ASSERT_TRUE(scIndicationsOn(both, 2));
    TEST_ASSERT_FALSE(scIndicationsOn(off, 2));
    TEST_ASSERT_FALSE(scIndicationsOn(notify, 2));
    TEST_ASSERT_FALSE(scIndicationsOn(high, 2));
    TEST_ASSERT_FALSE(scIndicationsOn(indicate, 1));
    TEST_ASSERT_FALSE(scIndicationsOn(indicate, 0));
    TEST_ASSERT_FALSE(scIndicationsOn(longer, 3));
}

// Bond CCCD field (BondCccdFile.h) over an in-memory file with the Adafruit LittleFS File calls it uses.
struct MemFile {
    Bytes d;
    uint32_t pos = 0;
    int writes = 0;
    bool seek(uint32_t p) // past the end is allowed, as in LittleFS
    {
        pos = p;
        return true;
    }
    uint32_t position() { return pos; }
    uint32_t size() { return (uint32_t)d.size(); }
    int read() { return pos < d.size() ? d[pos++] : -1; }
    size_t write(uint8_t b)
    {
        writes++;
        if (pos > d.size())
            d.resize(pos);
        if (pos < d.size())
            d[pos] = b;
        else
            d.push_back(b);
        pos++;
        return 1;
    }
    size_t write(const uint8_t *b, size_t n)
    {
        for (size_t i = 0; i < n; i++)
            write(b[i]);
        return n;
    }
    // No truncate() on purpose: on the device it destroys a file cut to a 128-byte block boundary.
};
static constexpr size_t BOND_KEYS = 80; // sizeof(bond_keys_t)

// [80][keys][len][name]: Bluefruit's bond_save_keys_dfr() layout, before any CCCD field.
static Bytes bondHead()
{
    Bytes f(1, BOND_KEYS);
    for (size_t i = 0; i < BOND_KEYS; i++)
        f.push_back((uint8_t)(0xA0 + i));
    const char name[] = "Pixel";
    f.push_back(sizeof(name));
    f.insert(f.end(), name, name + sizeof(name));
    return f;
}
static Bytes blobOf(size_t n, uint8_t seed)
{
    Bytes b;
    for (size_t i = 0; i < n; i++)
        b.push_back((uint8_t)(seed + i));
    return b;
}
// What Bluefruit's bond_load_cccd() hands the SoftDevice: skip two fields, then one length-prefixed blob.
static Bytes bluefruitLoad(Bytes d)
{
    MemFile f;
    f.d = d;
    for (int i = 0; i < 2; i++) {
        const int n = f.read();
        f.seek(f.position() + n);
    }
    const int n = f.read();
    Bytes out;
    for (int i = 0; i < n; i++)
        out.push_back((uint8_t)f.read());
    return out;
}

void test_bond_cccd_rewrite_repairs_bluefruits_misaligned_field_and_keeps_keys_and_name(void)
{
    // Bluefruit's bug: a 14-byte blob saved over a 20-byte one lands behind the old length byte.
    const Bytes head = bondHead(), oldBlob = blobOf(20, 1), newBlob = blobOf(14, 50);
    Bytes broken = head;
    broken.push_back(20);
    broken.push_back(14);
    broken.insert(broken.end(), newBlob.begin(), newBlob.end());
    broken.insert(broken.end(), oldBlob.begin() + 15, oldBlob.end()); // the old tail behind it
    TEST_ASSERT_FALSE(bluefruitLoad(broken) == newBlob);              // control: unreadable as it is

    MemFile f;
    f.d = broken;
    TEST_ASSERT_TRUE(BondCccdSave::WRITTEN == bondCccdRewrite(f, BOND_KEYS, newBlob.data(), newBlob.size()));
    TEST_ASSERT_TRUE(bluefruitLoad(f.d) == newBlob);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(head.data(), f.d.data(), head.size()); // keys and name untouched

    // Shorter to longer and back: the loader gets exactly the new blob, whatever tail is left behind it.
    const Bytes longer = blobOf(26, 90);
    TEST_ASSERT_TRUE(BondCccdSave::WRITTEN == bondCccdRewrite(f, BOND_KEYS, longer.data(), longer.size()));
    TEST_ASSERT_TRUE(bluefruitLoad(f.d) == longer);
    TEST_ASSERT_TRUE(BondCccdSave::WRITTEN == bondCccdRewrite(f, BOND_KEYS, newBlob.data(), newBlob.size()));
    TEST_ASSERT_TRUE(bluefruitLoad(f.d) == newBlob);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(head.data(), f.d.data(), head.size());
}

void test_bond_cccd_rewrite_appends_the_first_field_and_skips_an_unchanged_one(void)
{
    const Bytes head = bondHead(), blob = blobOf(14, 7);
    MemFile f;
    f.d = head;
    TEST_ASSERT_TRUE(BondCccdSave::WRITTEN == bondCccdRewrite(f, BOND_KEYS, blob.data(), blob.size()));
    TEST_ASSERT_TRUE(bluefruitLoad(f.d) == blob);
    f.writes = 0;
    TEST_ASSERT_TRUE(BondCccdSave::UNCHANGED == bondCccdRewrite(f, BOND_KEYS, blob.data(), blob.size()));
    TEST_ASSERT_EQUAL_INT(0, f.writes); // no flash write for the same blob
    Bytes other = blob;
    other.back() ^= 1; // same length, other value
    TEST_ASSERT_TRUE(BondCccdSave::WRITTEN == bondCccdRewrite(f, BOND_KEYS, other.data(), other.size()));
    TEST_ASSERT_TRUE(bluefruitLoad(f.d) == other);
    f.d.push_back(0x55); // a stale tail behind an equal field: no flash write either
    f.writes = 0;
    TEST_ASSERT_TRUE(BondCccdSave::UNCHANGED == bondCccdRewrite(f, BOND_KEYS, other.data(), other.size()));
    TEST_ASSERT_EQUAL_INT(0, f.writes);
}

void test_bond_cccd_rewrite_refuses_a_file_whose_keys_or_name_do_not_parse(void)
{
    const Bytes blob = blobOf(14, 7);
    const Bytes good = bondHead();
    Bytes keyLen = {6, 1, 2, 3, 4, 5, 6}; // a well-formed field, but not a bond_keys_t
    keyLen.insert(keyLen.end(), good.begin() + 1 + BOND_KEYS, good.end());
    Bytes noName = good;
    noName[1 + BOND_KEYS] = 0; // an empty name field
    Bytes shortName = good;
    shortName.resize(good.size() - 2); // the name runs past the end
    const Bytes empty;
    const Bytes *cases[] = {&keyLen, &noName, &shortName, &empty};
    for (const Bytes *d : cases) {
        MemFile f;
        f.d = *d;
        TEST_ASSERT_TRUE(BondCccdSave::REFUSED == bondCccdRewrite(f, BOND_KEYS, blob.data(), blob.size()));
        TEST_ASSERT_TRUE(f.d == *d);
        TEST_ASSERT_EQUAL_INT(0, f.writes);
    }
    MemFile f;
    f.d = good;
    const Bytes tooLong = blobOf(256, 0);
    TEST_ASSERT_TRUE(BondCccdSave::REFUSED == bondCccdRewrite(f, BOND_KEYS, tooLong.data(), tooLong.size()));
    TEST_ASSERT_TRUE(BondCccdSave::REFUSED == bondCccdRewrite(f, BOND_KEYS, blob.data(), 0));
    TEST_ASSERT_TRUE(f.d == good);
}

#endif // KYNOPLAN_GATT_TESTS

#if !defined(KYNOPLAN_GNSS_STREAM)
void test_gatt_ingress_not_linked_without_flag(void)
{
    TEST_ASSERT_NULL(kpProbeGattWrite);
}
#endif

void setup()
{
#if defined(KYNOPLAN_GATT_TESTS)
    portduino_config.maxtophone = PHONE_QUEUE_SLOTS;
    pipelineHarnessCreate();
#else
    initializeTestEnvironment();
#endif
    UNITY_BEGIN();
#if !defined(KYNOPLAN_GNSS_STREAM)
    RUN_TEST(test_gatt_ingress_not_linked_without_flag);
#endif
#if defined(KYNOPLAN_GATT_TESTS)
    RUN_TEST(test_gatt_ingress_probe_symbol_resolves_here);
    RUN_TEST(test_gatt_uuids_are_the_contract_strings_little_endian);
    RUN_TEST(test_gatt_rules_at_their_boundaries);
    RUN_TEST(test_gatt_notify_now_keeps_the_slot_only_of_an_accepted_notification);
    RUN_TEST(test_gatt_notify_now_and_slot_free_without_slot_link_or_mtu);
    RUN_TEST(test_first_kprx_frame_latches_gatt_and_port300_gets_error_transport_on_kptx);
    RUN_TEST(test_port300_frame_on_a_gatt_latch_gets_error_transport_without_a_current_want_config);
    RUN_TEST(test_port300_frame_without_a_latch_or_of_an_earlier_connection_is_dropped);
    RUN_TEST(test_port300_latch_answers_a_kprx_frame_with_error_transport_on_fromradio);
    RUN_TEST(test_error_transport_for_a_secure_envelope_changes_no_session_state);
    RUN_TEST(test_undecodable_envelopes_on_port300_are_dropped_and_do_not_end_a_gatt_session);
    RUN_TEST(test_undecodable_kprx_frame_on_a_port300_latch_is_dropped);
    RUN_TEST(test_empty_kprx_write_latches_nothing);
    RUN_TEST(test_empty_port300_payload_latches_nothing);
    RUN_TEST(test_malformed_first_kprx_frame_is_answered_on_kptx_and_latches_nothing);
    RUN_TEST(test_gatt_latch_flushes_an_unread_port300_answer);
    RUN_TEST(test_want_config_and_toradio_disconnect_leave_a_gatt_session_alone);
    RUN_TEST(test_kptx_unsubscribe_ends_the_session_and_resubscribing_opens_nothing);
    RUN_TEST(test_kptx_unsubscribe_on_a_port300_session_does_nothing);
    RUN_TEST(test_at_most_two_notifications_in_flight);
    RUN_TEST(test_sample_waits_for_an_idle_kptx);
    RUN_TEST(test_sample_waits_unsealed_for_a_free_notification_slot);
    RUN_TEST(test_stopstream_with_a_notification_in_flight_drops_the_pending_sample);
    RUN_TEST(test_drop_on_gatt_waits_until_no_kptx_notification_can_be_queued);
    RUN_TEST(test_drop_on_gatt_without_more_completions_happens_at_the_grace);
    RUN_TEST(test_foreign_tx_complete_does_not_wake_the_module);
    RUN_TEST(test_authorization_status_carries_the_node_number);
    RUN_TEST(test_kprx_below_mtu_236_or_without_kptx_is_dropped_and_latches_nothing);
    RUN_TEST(test_kprx_over_233_bytes_is_malformed_on_kptx);
    RUN_TEST(test_sc_hash_step_is_fnv1a_and_order_sensitive);
    RUN_TEST(test_sc_table_walk_finds_the_service_changed_cccd_and_the_last_handle);
    RUN_TEST(test_sc_table_hash_changes_with_everything_a_phone_caches);
    RUN_TEST(test_sc_another_firmware_version_tells_every_bond_again);
    RUN_TEST(test_sc_indications_on_reads_the_written_cccd_value);
    RUN_TEST(test_sc_record_round_trips_and_anything_else_reads_as_empty);
    RUN_TEST(test_sc_full_ledger_evicts_the_oldest_and_never_duplicates);
    RUN_TEST(test_sc_indicated_once_per_bonded_peer_and_recorded_only_on_its_confirm);
    RUN_TEST(test_sc_link_lost_before_the_confirm_is_told_again_on_the_next_link);
    RUN_TEST(test_sc_unbonded_link_sends_nothing_and_a_new_bond_is_recorded_without_one);
    RUN_TEST(test_sc_refused_indication_is_retried_on_later_events_up_to_the_cap);
    RUN_TEST(test_sc_retry_points_are_requests_confirmations_and_mtu_never_notifications);
    RUN_TEST(test_sc_cccd_write_rearms_a_spent_link_once);
    RUN_TEST(test_bond_cccd_rewrite_repairs_bluefruits_misaligned_field_and_keeps_keys_and_name);
    RUN_TEST(test_bond_cccd_rewrite_appends_the_first_field_and_skips_an_unchanged_one);
    RUN_TEST(test_bond_cccd_rewrite_refuses_a_file_whose_keys_or_name_do_not_parse);
#endif
#if defined(KYNOPLAN_GATT_TESTS)
    const int result = UNITY_END();
    pipelineHarnessDestroy();
    exit(result);
#else
    exit(UNITY_END());
#endif
}

void loop() {}
