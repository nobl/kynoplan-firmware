// KynoPlan GNSS module glue, end to end through the real BLE PhoneAPI -> MeshService -> Router -> module path.
//
// Under test:
//   - KynoPlanGnssModule (src/modules/optional/KynoPlanGnss/KynoPlanGnssModule.cpp): handleReceived() as the BLE task
//     runs it (copy into IngressMailbox only), runOnce() (link generations, one frame per run, ProtocolEngine::poll()),
//     the platform adapters (linkUp/queueEmpty/sendFrame over MeshService::sendToPhone, availability, clock), the
//     wantsReceiverAwake mirror with its kynoplanGnssKick() edge, the GPS and button taps, the link-marker check.
//   - The shared-file hooks it relies on, all behind KYNOPLAN_GNSS_STREAM: PhoneAPI::handleStartConfig() and
//     PhoneAPI::close() (src/mesh/PhoneAPI.cpp, TYPE_BLE only) -> kynoplanGnssOnBleLinkEvent(); the ButtonThread::runOnce()
//     ownership return (src/input/ButtonThread.cpp); the Q1 port-300 exemption from CORE_PORTNUMS_ONLY for RX_SRC_USER in
//     Router::dispatchReceived() (src/mesh/Router.cpp; the port-scope cases live in test_rebroadcast_mode).
//
// Why (kynoplan-protocol tag contract-v0.1, v0.1.2 editorial wording; firmware module design 1.2, 2.4, 3 row S6, 4):
//   - RISK-001 / design 1.2: the BLE task only copies; decode, crypto and the store run on the main loop.
//   - SPEC 3.4: only the BLE PhoneAPI's client packets reach the engine (serial and every other source are refused).
//   - SPEC 3.10 / 5: a want_config restart ends the session but keeps the per-connection Hello throttle (7.4); a close
//     ends it and resets the throttle; a frame stamped before a link event is discarded, and nothing the engine sends
//     after a link event it has not yet seen reaches the phone.
//   - SPEC 3.8: a stock client that never sends port 300 never receives a port-300 frame.
//   - SPEC 9.6 / 14.6: a sample waits while mesh packets occupy the phone queue, never displaces one, at most one is
//     pending, and dropped_total counts exactly the superseded ones.
//   - SPEC 11 / 14.5: a stream changes nothing on the mesh side: relays, MQTT uplinks, ACKs, retransmission state and the
//     mesh packets the phone receives are identical with and without it. (Position publications and smart-broadcast
//     evaluations only start in GPS::publishUpdate(), which test_kynoplan_gps_tap pins identical with the tap active;
//     the module has no call path into PositionModule.)
//   - SPEC 14.7: every session end leaves kynoplanGnssWantsReceiverAwake() false, so GPS.cpp lets the receiver sleep.
//   - SPEC 9.2 / design 2.4: StartStream wakes a sleeping GPS thread at once (the kick), not at its next 5 s check.
//   - SPEC 6.2 / design 4: while an enrollment owns the user button, ButtonThread produces no input event.
//   - Q1: under CORE_PORTNUMS_ONLY Capabilities still answers, with REBROADCAST_MODE, and Hello is UNAVAILABLE.
//   - SPEC 14.2: the module reads the three guard markers, so a build without a guard fails to link.
//   - SPEC 9.6: sendFrame() never pretends: into an exactly full phone queue (which MeshService::sendToPhone() would drop
//     silently) nothing is sealed or sent, no counter is spent and the lost StopStream sample is counted in dropped_total.
//   - The BLE link state is the BLE PhoneAPI's own: a serial client finishing its config (api_state = STATE_SERIAL) does
//     not stop the BLE stream.
//   - SPEC 6.1/6.5: the module's store is NodeDB::factoryReset()'s target, so a reset leaves the module fail-closed.
//   - SPEC 6.2 step 4 / review DEF-001: through the button tap, a HOLD pressed before the code was shown in full is
//     ignored (no push, not counted) even when released after it; a HOLD pressed afterwards confirms.
//
// Regressions guarded: a decode or reply on the BLE task; a serial, mesh or loopback packet reaching the engine; the
// want_config or close hook removed, swapped or applied to non-BLE transports; a config restart that resets the Hello
// throttle, or a close that does not; stale frames processed; the link-generation check dropped from linkUp(); a module
// that sends unsolicited port-300 frames; a sample sent into an occupied phone queue or displacing a mesh packet;
// dropped_total off by one; a frame "sent" into a full queue (lost uncounted, counter spent); the link tied to the global
// api_state; the store not registered as the factory-reset target; any mesh-side effect of a stream; the
// wantsAwake mirror not cleared on teardown; the kick lost; the ButtonThread hook not returning while owned; the Q1
// exemption missing; an early press confirming (or counted) on the module path.
//
// Known limitation, pinned so a change is noticed: the phone queue is shared and close() does not flush it, so a
// response still unread at a close reaches whichever client reads the queue next.
//
// Without KYNOPLAN_GNSS_STREAM (the default coverage env) the module is not compiled: the suite checks that it is not
// linked and runs the flag-independent stock-client control, so its persisted-state footprint (state-manifest.tsv) is the
// same in both envs. The full suite runs in [env:coverage-kynoplan].
#include "MeshTypes.h" // BEFORE TestUtil.h
#include "TestUtil.h"
#include <unity.h>

// Mangled name of KynoPlanGnssModule::runOnce().
extern "C" void kpProbeModuleRunOnce() __asm__("_ZN18KynoPlanGnssModule7runOnceEv") __attribute__((weak));

#if !(MESHTASTIC_EXCLUDE_PKI) && !(MESHTASTIC_EXCLUDE_XEDDSA) && defined(ARCH_PORTDUINO)
#define KYNOPLAN_HARNESS 1
#include "PhoneAPI.h"
#include "platform/portduino/PortduinoGlue.h"
#include "support/AuthPipelineHarness.h"
#include <deque>

static constexpr int PHONE_QUEUE_SLOTS = 8; // MeshService's toPhoneQueue capacity in this suite
static constexpr uint32_t T0 = 1000000;

/// A BLE (or serial) PhoneAPI whose link never drops by itself.
class TestPhone : public PhoneAPI
{
  public:
    explicit TestPhone(bool ble = true) { api_type = ble ? TYPE_BLE : TYPE_SERIAL; }

  protected:
    bool checkIsConnected() override { return true; }
};

typedef std::vector<uint8_t> Bytes;
static TestPhone *ble = nullptr;
static TestPhone *extraPhone = nullptr; // a second client; on the heap so tearDown unhooks it after a failed assertion

static TestPhone &newExtraPhone(bool isBle)
{
    delete extraPhone;
    extraPhone = new TestPhone(isBle);
    return *extraPhone;
}

static void deleteExtraPhone()
{
    delete extraPhone;
    extraPhone = nullptr;
}
static std::deque<Bytes> kynoFrames;                  // port-300 payloads the phone read
static std::vector<meshtastic_MeshPacket> meshFrames; // every other packet the phone read

static void writeToRadio(PhoneAPI &api, const meshtastic_ToRadio &tr)
{
    uint8_t buf[meshtastic_ToRadio_size];
    const size_t len = pb_encode_to_bytes(buf, sizeof(buf), &meshtastic_ToRadio_msg, &tr);
    TEST_ASSERT_GREATER_THAN(0, len);
    api.handleToRadio(buf, len);
}

static void writePacket(PhoneAPI &api, const meshtastic_MeshPacket &p)
{
    meshtastic_ToRadio tr = meshtastic_ToRadio_init_zero;
    tr.which_payload_variant = meshtastic_ToRadio_packet_tag;
    tr.packet = p;
    writeToRadio(api, tr);
}

/// A port-300 frame as the KynoPlan app writes it: to this node, no id (a fresh one per write, see design R1).
static meshtastic_MeshPacket port300Packet(const Bytes &frame, uint32_t port = 300)
{
    meshtastic_MeshPacket p = meshtastic_MeshPacket_init_zero;
    p.to = LOCAL_NODE;
    p.which_payload_variant = meshtastic_MeshPacket_decoded_tag;
    p.decoded.portnum = (meshtastic_PortNum)port;
    p.decoded.payload.size = frame.size();
    memcpy(p.decoded.payload.bytes, frame.data(), frame.size());
    return p;
}

static void wantConfig(PhoneAPI &api)
{
    meshtastic_ToRadio tr = meshtastic_ToRadio_init_zero;
    tr.which_payload_variant = meshtastic_ToRadio_want_config_id_tag;
    tr.want_config_id = SPECIAL_NONCE_ONLY_CONFIG;
    writeToRadio(api, tr);
}

static void disconnectPhone(PhoneAPI &api)
{
    meshtastic_ToRadio tr = meshtastic_ToRadio_init_zero;
    tr.which_payload_variant = meshtastic_ToRadio_disconnect_tag;
    tr.disconnect = true;
    writeToRadio(api, tr);
}

/// Everything the phone can read right now, sorted into port-300 frames and other packets; true if config completed.
static bool pump(PhoneAPI &api)
{
    bool complete = false;
    for (int i = 0; i < 2000; i++) {
        uint8_t buf[meshtastic_FromRadio_size];
        const size_t n = api.getFromRadio(buf);
        if (n == 0)
            return complete;
        meshtastic_FromRadio fr = meshtastic_FromRadio_init_zero;
        TEST_ASSERT_TRUE(pb_decode_from_bytes(buf, n, &meshtastic_FromRadio_msg, &fr));
        if (fr.which_payload_variant == meshtastic_FromRadio_config_complete_id_tag)
            complete = true;
        if (fr.which_payload_variant != meshtastic_FromRadio_packet_tag)
            continue;
        const meshtastic_MeshPacket &p = fr.packet;
        if (p.which_payload_variant == meshtastic_MeshPacket_decoded_tag && (uint32_t)p.decoded.portnum == 300)
            kynoFrames.emplace_back(p.decoded.payload.bytes, p.decoded.payload.bytes + p.decoded.payload.size);
        else
            meshFrames.push_back(p);
    }
    TEST_FAIL_MESSAGE("the phone API never ran dry");
    return complete;
}

/// want_config, then read until config_complete_id: afterwards the BLE link is STATE_BLE.
static void connectPhone(PhoneAPI &api)
{
    wantConfig(api);
    TEST_ASSERT_TRUE_MESSAGE(pump(api), "config never completed");
}

/// A broadcast another node sent, as the router hands it to the phone queue.
static meshtastic_MeshPacket *meshPacketForPhone(PacketId id)
{
    meshtastic_MeshPacket p = makeDecoded(REMOTE_NODE, NODENUM_BROADCAST, meshtastic_PortNum_TEXT_MESSAGE_APP, SMALL_PAYLOAD);
    p.id = id;
    return packetPool.allocCopy(p);
}

static void baseSetUp()
{
    pipelineHarnessSetUp();
    mockNodeDB->addNode(LOCAL_NODE); // want_config reads our own NodeInfo
    mockNodeDB->markHasUser(LOCAL_NODE);
    Time::setTestMillis(T0);
    kynoFrames.clear();
    meshFrames.clear();
}

// Flag-independent control (both envs): a stock BLE client gets its config and the mesh packets for the phone, and in
// a flagged build no port-300 frame, while GPS epochs flow, the module runs and time passes.
static void stockClientControl(void (*whileConnected)())
{
    TestPhone &stock = newExtraPhone(true);
    connectPhone(stock);
    for (PacketId id = 0x5100; id < 0x5103; id++)
        pipelineService->sendToPhone(meshPacketForPhone(id));
    if (whileConnected)
        whileConnected();
    pump(stock);
    TEST_ASSERT_EQUAL_MESSAGE(3, meshFrames.size(), "the stock client gets every mesh packet");
    for (size_t i = 0; i < meshFrames.size(); i++)
        TEST_ASSERT_EQUAL_HEX32(0x5100 + i, meshFrames[i].id);
    TEST_ASSERT_EQUAL_MESSAGE(0, kynoFrames.size(), "a client that never sent port 300 never receives a port-300 frame");
}
#endif // KYNOPLAN_HARNESS

#if defined(KYNOPLAN_GNSS_STREAM) && defined(KYNOPLAN_HARNESS)
#define KYNOPLAN_MODULE_TESTS 1
#include "GpioLogic.h"
#include "gps/GPS.h"
#include "input/ButtonThread.h"
#include "modules/optional/KynoPlanGnss/KynoPlanGnssModule.h"
#include "support/FakeGpsSerial.h"
#include "support/KynoPlanTestClient.h"
#include <memory>
#include <string>

using namespace kynoplan;
typedef kptest::Client KpClient; // Arduino has a Client of its own
using kptest::decode;
using kptest::encode;
using kptest::frameOf;
typedef kynoplan_gnss_v0_SecureMessage SecureMessage;
typedef kynoplan_gnss_v0_StreamSample Sample;

extern ButtonThread *UserButtonThread;

/// GPS.h befriends this name: the suite drives the real GPS thread to sleep for the kick case.
class GpsTestShim : public GPS
{
  public:
    static void setSerial(HardwareSerial *serial) { _serial_gps = serial; }
    void prime()
    {
        gnssModel = GNSS_MODEL_MTK; // no standby pin on native: hard sleep, as the X1
        GPSInitFinished = true;
    }
    int32_t tick() { return runOnce(); }
    unsigned long scheduledInterval() const { return interval; }
    void scheduleIn(unsigned long ms) { setInterval(ms); }
    GPSPowerState state() const { return powerState; }
};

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

static MemStorage *storage = nullptr;
static KynoPlanGnssModule *kpModule = nullptr;
static GpsTestShim *gpsShim = nullptr;
static FakeGpsSerial gpsSerial;
static GpioVirtPin gpsEnablePin;
static std::unique_ptr<KpClient> client;
static uint32_t utcSecond = 0;

/// What the scheduler does once the BLE task woke the module: run until the mailbox is empty.
static void runModule()
{
    for (int i = 0; i < 8; i++) {
        kpModule->runOnceForTest();
        if (kpModule->mailboxDepthForTest() == 0)
            return;
    }
    TEST_FAIL_MESSAGE("mailbox never drained");
}

static void deviceSend(const Bytes &frame)
{
    writePacket(*ble, port300Packet(frame));
    runModule();
}

static Bytes deviceRecv()
{
    pump(*ble);
    TEST_ASSERT_FALSE_MESSAGE(kynoFrames.empty(), "the device sent no port-300 frame");
    Bytes b = kynoFrames.front();
    kynoFrames.pop_front();
    return b;
}

static void expectNoKynoFrame(const char *why)
{
    pump(*ble);
    TEST_ASSERT_EQUAL_MESSAGE(0, kynoFrames.size(), why);
}

/// A client enrolled in the module's store and (connect) with a live session.
static void enrolledClient(bool connect = true)
{
    client.reset(new KpClient(deviceSend, deviceRecv));
    EnrollmentSlot s = {};
    memcpy(s.clientPublicKey, client->key.pub, 65);
    memcpy(s.keyId, client->key.keyId, 8);
    TEST_ASSERT_EQUAL(EnrollResult::OK, kpModule->storeForTest().addSlot(s, false));
    if (connect)
        client->connect(kpModule->storeForTest().identityPublic());
}

static std::string nmea(const std::string &body)
{
    uint8_t cs = 0;
    for (char c : body)
        cs ^= (uint8_t)c;
    char tail[8];
    snprintf(tail, sizeof(tail), "*%02X\r\n", cs);
    return "$" + body + tail;
}

/// One receiver epoch (a 3D fix, 1 Jan 2030) through the GPS tap as GPS::runOnce() delivers it, 1 s of clock per epoch.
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
    kynoplanGnssOnDrainEnd((uint32_t)Time::getMillisMonotonic()); // past the assembler timeout: the epoch is out
    Time::advanceTestMillis(200);
}

static Sample expectSample(const SecureMessage &m)
{
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v0_SecureMessage_sample_tag, m.which_body, "expected a StreamSample");
    return m.body.sample;
}

void setUp(void)
{
    baseSetUp();
    config.position.gps_mode = meshtastic_Config_PositionConfig_GpsMode_ENABLED;
    config.position.gps_update_interval = 30;
    gpsShim = new GpsTestShim();
    GpsTestShim::setSerial(&gpsSerial);
    gpsShim->enablePin = &gpsEnablePin;
    gpsShim->prime();
    gpsShim->enable();
    gps.reset(gpsShim);
    utcSecond = 0;
    storage = new MemStorage();
    kpModule = new KynoPlanGnssModule(*storage);
    TEST_ASSERT_TRUE_MESSAGE(kpModule->start(), "the module must start healthy");
    ble = new TestPhone(true);
    connectPhone(*ble);
    kynoFrames.clear();
    meshFrames.clear();
}

void tearDown(void)
{
    client.reset();
    deleteExtraPhone();
    kynoplan::EnrollmentStore::clearFactoryResetLatchForTest();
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

// SPEC 14.2 and design 3 step 1: the guard markers read 1, the module starts healthy and answers AVAILABLE.
void test_module_reads_the_guard_markers_and_starts_available(void)
{
    TEST_ASSERT_NOT_NULL(kpProbeModuleRunOnce);
    TEST_ASSERT_TRUE(kpModule->markersOkForTest());
    client.reset(new KpClient(deviceSend, deviceRecv));
    kptest::Frame caps = client->request(frameOf(kynoplan_gnss_v0_Frame_get_capabilities_tag, 7));
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v0_Frame_capabilities_tag, caps.which_body);
    TEST_ASSERT_EQUAL_UINT32(7, caps.request_id);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v0_Availability_AVAILABILITY_AVAILABLE, caps.body.capabilities.availability);
}

// Design 1.2: on the BLE path the module only copies the frame. Nothing is decoded or answered until runOnce(), even for
// a frame the codec would refuse; then exactly one answer arrives.
void test_ble_task_path_only_fills_the_mailbox(void)
{
    writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v0_Frame_get_capabilities_tag, 11))));
    writePacket(*ble, port300Packet(Bytes{0xFF, 0xFF, 0xFF}));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(2, kpModule->mailboxDepthForTest(), "both frames wait in the mailbox");
    TEST_ASSERT_EQUAL(RejectStage::NONE, kpModule->engineForTest().lastRejectStage());
    expectNoKynoFrame("nothing is answered from the BLE task");

    kpModule->runOnceForTest();
    TEST_ASSERT_EQUAL_UINT32(1, kpModule->mailboxDepthForTest());
    kptest::Frame caps = decode(deviceRecv());
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v0_Frame_capabilities_tag, caps.which_body);
    TEST_ASSERT_EQUAL_UINT32(11, caps.request_id);
    kpModule->runOnceForTest();
    kptest::Frame err = decode(deviceRecv());
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v0_Frame_error_tag, err.which_body);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v0_ErrorCode_ERROR_MALFORMED, err.body.error.code);
    TEST_ASSERT_EQUAL(RejectStage::DECODE, kpModule->engineForTest().lastRejectStage());
    TEST_ASSERT_EQUAL_UINT32(0, pipelineRadio->sendCalls);
}

// SPEC 3.4: a serial PhoneAPI's frame is refused before the module, and the module itself takes only client packets
// (RX_SRC_USER, from 0, to us): a mesh or loopback packet on port 300 handed to module dispatch never reaches the mailbox.
void test_non_ble_transports_and_non_client_sources_are_refused(void)
{
    const Bytes caps = encode(frameOf(kynoplan_gnss_v0_Frame_get_capabilities_tag, 12));
    TestPhone &serial = newExtraPhone(false);
    connectPhone(serial);
    writePacket(serial, port300Packet(caps));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, kpModule->mailboxDepthForTest(), "a serial client must not reach the module");

    meshtastic_MeshPacket fromNode = port300Packet(caps); // client source, but a mesh sender
    fromNode.from = REMOTE_NODE;
    MeshModule::callModules(fromNode, RX_SRC_USER);
    meshtastic_MeshPacket fromRadio = port300Packet(caps); // from 0, but not dispatched as client traffic
    MeshModule::callModules(fromRadio, RX_SRC_RADIO);
    meshtastic_MeshPacket broadcast = port300Packet(caps);
    broadcast.to = NODENUM_BROADCAST;
    MeshModule::callModules(broadcast, RX_SRC_USER);
    TEST_ASSERT_EQUAL_UINT32(0, kpModule->mailboxDepthForTest());
    runModule();
    pump(serial);
    pump(*ble);
    kynoFrames.clear(); // the harness's RoutingModule runs before the module and hands the mesh sender's copy to the phone

    deleteExtraPhone();
    connectPhone(*ble);                                        // the serial client completed config last: BLE again
    MeshModule::callModules(port300Packet(caps), RX_SRC_USER); // control: the client shape is taken
    TEST_ASSERT_EQUAL_UINT32(1, kpModule->mailboxDepthForTest());
    runModule();
    pump(*ble);
    TEST_ASSERT_EQUAL_UINT32(1, kynoFrames.size());
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v0_Frame_capabilities_tag, decode(kynoFrames.front()).which_body);
}

/// Three ClientAuth failures on this connection: the per-connection throttle (7.4) refuses the next Hello.
static void exhaustHelloThrottle()
{
    Time::advanceTestMillis(HELLO_MIN_INTERVAL_MS + 1); // past the 2 s spacing of the session's own Hello
    for (int i = 0; i < 3; i++) {
        kptest::Frame dc = client->hello();
        TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v0_Frame_device_challenge_tag, dc.which_body);
        kptest::Frame a = frameOf(kynoplan_gnss_v0_Frame_client_auth_tag, ++client->rid);
        a.body.client_auth.session_id = dc.body.device_challenge.session_id ^ 1;
        a.body.client_auth.client_signature.size = 64;
        kptest::Frame r = client->request(a);
        TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v0_Frame_error_tag, r.which_body);
        TEST_ASSERT_EQUAL(kynoplan_gnss_v0_ErrorCode_ERROR_AUTH_FAILED, r.body.error.code);
        Time::advanceTestMillis(HELLO_MIN_INTERVAL_MS + 1);
    }
}

static void expectHelloRateLimited(const char *why)
{
    kptest::Frame r = client->hello();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v0_Frame_error_tag, r.which_body, why);
    TEST_ASSERT_EQUAL_MESSAGE(kynoplan_gnss_v0_ErrorCode_ERROR_RATE_LIMITED, r.body.error.code, why);
    Time::advanceTestMillis(HELLO_MIN_INTERVAL_MS + 1);
}

// SPEC 3.10 / 5 / 7.4: want_config ends the session (a secure frame of it is dropped silently) but is not a new
// connection, so the failure throttle survives it.
void test_want_config_ends_the_session_and_keeps_the_throttle(void)
{
    enrolledClient();
    TEST_ASSERT_TRUE(kpModule->engineForTest().sessionLive());
    connectPhone(*ble);
    runModule();
    TEST_ASSERT_FALSE_MESSAGE(kpModule->engineForTest().sessionLive(), "want_config must end the session");
    client->sendSecure(client->msgOf(kynoplan_gnss_v0_SecureMessage_keep_alive_tag));
    expectNoKynoFrame("a frame of the ended session is dropped silently");

    exhaustHelloThrottle();
    expectHelloRateLimited("3 failures on this connection");
    connectPhone(*ble);
    expectHelloRateLimited("a config restart is not a new connection");
}

// SPEC 5 / 7.4: a close ends the session and, being the end of the connection, resets the failure throttle.
void test_close_ends_the_session_and_resets_the_throttle(void)
{
    enrolledClient();
    exhaustHelloThrottle();
    expectHelloRateLimited("3 failures on this connection");
    disconnectPhone(*ble);
    runModule();
    TEST_ASSERT_FALSE_MESSAGE(kpModule->engineForTest().sessionLive(), "a close must end the session");
    connectPhone(*ble);
    client->connect(kpModule->storeForTest().identityPublic()); // a fresh connection: the Hello is answered again
    TEST_ASSERT_TRUE(kpModule->engineForTest().sessionLive());
}

// SPEC 3.10: a frame that arrived before a link event is discarded, not answered on the new link.
void test_frame_from_an_old_link_generation_is_dropped(void)
{
    writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v0_Frame_get_capabilities_tag, 21))));
    connectPhone(*ble); // want_config lands before the module ran
    writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v0_Frame_get_capabilities_tag, 22))));
    runModule();
    TEST_ASSERT_EQUAL_UINT32(1, kpModule->staleDropsForTest());
    kptest::Frame caps = decode(deviceRecv());
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(22, caps.request_id, "only the frame of the current link is answered");
    expectNoKynoFrame("the stale frame got no answer");
}

static void hold()
{
    const uint32_t t = Time::getMillis();
    kynoplanGnssOnButton(true, t);
    kynoplanGnssOnButton(false, t + 1500);
}

/// Runs the module in 50 ms steps until `done()` holds (at most `maxMs`), so the signal player and timers advance.
template <typename Pred> static void runModuleUntil(Pred done, uint32_t maxMs)
{
    for (uint32_t t = 0; !done() && t < maxMs; t += 50) {
        Time::advanceTestMillis(50);
        runModule();
    }
    TEST_ASSERT_TRUE_MESSAGE(done(), "condition not reached while running the module");
}

/// DEF-001: a confirming HOLD counts only when pressed after the code has been shown in full once.
static void runUntilCodeShown()
{
    runModuleUntil([] { return kpModule->engineForTest().enrollment().codeShown(); }, 30000);
}

/// 6.2 steps 0-3 through the button tap and BLE: armed, Begin, Reveal; the code is showing. A normal arming takes
/// Begin only HOLD_TWICE_WINDOW_MS after its HOLD (DEF-001), so the client waits that long first, as the app retries.
/// Returns the ms from the Reveal (now) until the code has been shown in full once when nothing stalls.
static uint32_t enrollUntilWaitingForConfirmation(KpClient &cl)
{
    hold();
    TEST_ASSERT_EQUAL(Enrollment::State::ARMED, kpModule->engineForTest().enrollment().state());
    const uint32_t armedAt = Time::getMillis(); // hold() hands the release to the tap without advancing the clock
    runModuleUntil([armedAt] { return Time::getMillis() - armedAt >= HOLD_TWICE_WINDOW_MS; }, HOLD_TWICE_WINDOW_MS + 100);
    uint8_t sasNonce[16];
    for (int i = 0; i < 16; i++)
        sasNonce[i] = (uint8_t)(0x30 + i);
    const char *label = "pixel";
    kptest::Frame b = frameOf(kynoplan_gnss_v0_Frame_begin_enrollment_tag, ++cl.rid);
    b.body.begin_enrollment.client_commitment.size = 32;
    TEST_ASSERT_TRUE(enrollCommitment(cl.key.pub, sasNonce, (const uint8_t *)label, strlen(label), false,
                                      b.body.begin_enrollment.client_commitment.bytes));
    strcpy(b.body.begin_enrollment.label, label);
    kptest::Frame pending = cl.request(b);
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v0_Frame_enrollment_pending_tag, pending.which_body);
    kptest::Frame r = frameOf(kynoplan_gnss_v0_Frame_reveal_enrollment_tag, ++cl.rid);
    r.body.reveal_enrollment.enrollment_id = pending.body.enrollment_pending.enrollment_id;
    r.body.reveal_enrollment.client_public_key.size = 65;
    memcpy(r.body.reveal_enrollment.client_public_key.bytes, cl.key.pub, 65);
    r.body.reveal_enrollment.client_sas_nonce.size = 16;
    memcpy(r.body.reveal_enrollment.client_sas_nonce.bytes, sasNonce, 16);
    kptest::Frame waiting = cl.request(r);
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v0_Frame_authorization_status_tag, waiting.which_body);
    TEST_ASSERT_EQUAL(Enrollment::State::WAIT_CONFIRM, kpModule->engineForTest().enrollment().state());
    const ComparisonCode code = comparisonCode(cl.key.pub, kpModule->storeForTest().identityPublic(), sasNonce,
                                               pending.body.enrollment_pending.device_nonce.bytes, false);
    return SignalPlayer::codeCycleMs(code.first, code.second) - CODE_CYCLE_PAUSE_MS;
}

// SPEC 5 / design 1.2: every send checks that no link event has happened since the engine was last told. The CONFIRMED
// push comes from the button hook, so it can follow a want_config the main loop has not yet processed: it must not
// reach the phone. Control: the same confirmation on an unchanged link is pushed.
void test_confirmed_push_after_an_unseen_config_restart_is_dropped(void)
{
    client.reset(new KpClient(deviceSend, deviceRecv));
    enrollUntilWaitingForConfirmation(*client);
    runUntilCodeShown();
    wantConfig(*ble); // the BLE task bumped the generation; runOnce() has not run
    hold();
    TEST_ASSERT_EQUAL(Enrollment::State::CONFIRMED, kpModule->engineForTest().enrollment().state());
    TEST_ASSERT_TRUE(pump(*ble));
    TEST_ASSERT_EQUAL_MESSAGE(0, kynoFrames.size(), "a push after an unseen link event must be dropped");
    runModule();
    TEST_ASSERT_EQUAL(Enrollment::State::IDLE, kpModule->engineForTest().enrollment().state());

    Time::advanceTestMillis(ENDED_STATUS_SHOWN_MS + 1);
    enrollUntilWaitingForConfirmation(*client);
    runUntilCodeShown();
    hold();
    kptest::Frame push = decode(deviceRecv());
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v0_Frame_authorization_status_tag, push.which_body, "control: pushed");
    TEST_ASSERT_EQUAL_UINT32(0, push.request_id);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_CONFIRMED,
                      push.body.authorization_status.enrollment_state);
}

// Review DEF-001 at module level, through the button tap ButtonThread calls (kynoplanGnssOnButton) and the module's own
// clock: a HOLD pressed 500 ms before the code has been shown in full and released 1000 ms after it is a valid HOLD
// gesture, but its press came too early, so it confirms nothing, pushes nothing and is not counted as a failure (the
// owner rule: an early press is ignored, never penalised); the attempt goes on. A HOLD pressed after codeShown() then
// confirms and pushes CONFIRMED. Guards the module path feeding the engine a press time other than its press edge.
void test_early_press_through_the_button_tap_confirms_nothing_a_later_one_confirms(void)
{
    client.reset(new KpClient(deviceSend, deviceRecv));
    const uint32_t shownIn = enrollUntilWaitingForConfirmation(*client);
    const uint32_t revealAt = Time::getMillis();
    runModuleUntil([revealAt, shownIn] { return Time::getMillis() - revealAt >= shownIn - 500; }, shownIn);
    TEST_ASSERT_FALSE(kpModule->engineForTest().enrollment().codeShown());
    const uint32_t pressedAt = Time::getMillis();
    TEST_ASSERT_TRUE_MESSAGE(kynoplanGnssOnButton(true, pressedAt), "the attempt owns the button");
    runModuleUntil([pressedAt] { return Time::getMillis() - pressedAt >= 1500; }, 1500);
    TEST_ASSERT_TRUE_MESSAGE(kpModule->engineForTest().enrollment().codeShown(), "test premise: released after the code");
    kynoplanGnssOnButton(false, Time::getMillis());
    runModule();
    TEST_ASSERT_EQUAL(Enrollment::State::WAIT_CONFIRM, kpModule->engineForTest().enrollment().state());
    expectNoKynoFrame("an early press pushes nothing");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, kpModule->storeForTest().failureCount(), "an early press is not a failure");

    Time::advanceTestMillis(1000);
    runModule();
    hold();
    TEST_ASSERT_EQUAL(Enrollment::State::CONFIRMED, kpModule->engineForTest().enrollment().state());
    const kptest::Frame push = decode(deviceRecv());
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v0_Frame_authorization_status_tag, push.which_body);
    TEST_ASSERT_EQUAL_UINT32(0, push.request_id);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v0_EnrollmentState_ENROLLMENT_STATE_CONFIRMED,
                      push.body.authorization_status.enrollment_state);
}

static void stockClientActivity()
{
    for (int i = 0; i < 5; i++) {
        feedEpoch();
        runModule();
    }
    hold(); // the owner arms enrollment; an arming is never announced
    TEST_ASSERT_EQUAL(Enrollment::State::ARMED, kpModule->engineForTest().enrollment().state());
    Time::advanceTestMillis(SESSION_TIMEOUT_MS + 1);
    runModule();
}

// SPEC 3.8: no port-300 frame is ever unsolicited outside a session. Runs the flag-independent control with the module
// live: epochs, an arming and time passing produce nothing for a stock client.
void test_stock_ble_client_never_receives_a_port300_frame(void)
{
    delete ble; // the stock client is the only one
    ble = nullptr;
    stockClientControl(stockClientActivity);
    ble = new TestPhone(true);
}

// Known limitation (see the header): close() does not flush the shared phone queue, so an answer the KynoPlan client
// did not read before it went away reaches the next client. Pinned so a fix (or a regression into more) is noticed.
void test_unread_answer_outlives_a_close_known_limitation(void)
{
    writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v0_Frame_get_capabilities_tag, 31))));
    runModule();
    disconnectPhone(*ble);
    TestPhone &next = newExtraPhone(true);
    connectPhone(next);
    TEST_ASSERT_EQUAL_MESSAGE(1, kynoFrames.size(), "the unread Capabilities reach the next client");
}

/// Start a 1 Hz stream on a live session; returns its stream_id.
static uint32_t startStream()
{
    SecureMessage st = client->startStream(1000);
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v0_SecureMessage_stream_status_tag, st.which_body);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v0_StreamState_STREAM_STATE_STARTING, st.body.stream_status.state);
    return st.body.stream_status.stream_id;
}

// SPEC 9.6 / 14.6 with the real toPhoneQueue: while mesh packets occupy it no sample is handed off; each newer sample
// replaces the pending one (dropped_total + 1); the mesh packets reach the phone complete and in order; then the one
// pending sample follows, carrying dropped_total exactly.
void test_backpressure_with_mesh_packets_in_the_phone_queue(void)
{
    enrolledClient();
    startStream();
    for (PacketId id = 0x6100; id < 0x6103; id++)
        pipelineService->sendToPhone(meshPacketForPhone(id));
    for (int i = 0; i < 3; i++) {
        feedEpoch();
        runModule();
        TEST_ASSERT_TRUE_MESSAGE(kpModule->engineForTest().stream().hasPending(), "the sample waits for the queue");
    }
    pump(*ble);
    TEST_ASSERT_EQUAL_MESSAGE(0, kynoFrames.size(), "no sample while mesh packets were queued");
    TEST_ASSERT_EQUAL(3, meshFrames.size());
    for (size_t i = 0; i < meshFrames.size(); i++)
        TEST_ASSERT_EQUAL_HEX32_MESSAGE(0x6100 + i, meshFrames[i].id, "a sample never displaces a mesh packet");

    runModule();
    const Sample s = expectSample(client->open(deviceRecv()));
    TEST_ASSERT_EQUAL_UINT32(3, s.seq);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(2, s.dropped_total, "the two superseded samples, exactly");
    TEST_ASSERT_FALSE(kpModule->engineForTest().stream().hasPending());
    expectNoKynoFrame("at most one sample was pending");

    feedEpoch(); // queue empty again: handed off at once
    runModule();
    const Sample next = expectSample(client->open(deviceRecv()));
    TEST_ASSERT_EQUAL_UINT32(4, next.seq);
    TEST_ASSERT_EQUAL_UINT32(2, next.dropped_total);
}

// SPEC 9.6: StopStream hands a pending sample off whatever the queue holds - but MeshService::sendToPhone() drops a
// port-300 packet into an exactly full queue without telling anyone. The module sees the full queue first (linkUp() is
// false), so nothing is sealed or sent: every mesh packet arrives, in order, no d2c counter is spent (the client's next
// frame is counter + 1), and the sample that could not go out is counted, so the frozen STOPPED status a retry returns
// has last_seq 1 with dropped_total 1 - the seq gap and dropped_total agree.
void test_full_phone_queue_is_never_displaced_and_the_lost_sample_is_counted(void)
{
    enrolledClient();
    startStream();
    for (PacketId id = 0x6200; id < 0x6200 + PHONE_QUEUE_SLOTS; id++)
        pipelineService->sendToPhone(meshPacketForPhone(id));
    feedEpoch();
    runModule();
    TEST_ASSERT_TRUE(kpModule->engineForTest().stream().hasPending());
    client->sendSecure(client->msgOf(kynoplan_gnss_v0_SecureMessage_stop_stream_tag));
    TEST_ASSERT_FALSE(kpModule->engineForTest().wantsReceiverAwake());
    pump(*ble);
    TEST_ASSERT_EQUAL(PHONE_QUEUE_SLOTS, meshFrames.size());
    for (size_t i = 0; i < meshFrames.size(); i++)
        TEST_ASSERT_EQUAL_HEX32_MESSAGE(0x6200 + i, meshFrames[i].id, "a full queue keeps every mesh packet");
    TEST_ASSERT_EQUAL_MESSAGE(0, kynoFrames.size(), "neither the hand-off nor the status fitted");

    // The client's retry: the frozen status, on the very next d2c counter (open() checks counter + 1).
    const SecureMessage st = client->secureRequest(client->msgOf(kynoplan_gnss_v0_SecureMessage_stop_stream_tag));
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v0_SecureMessage_stream_status_tag, st.which_body);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v0_StreamState_STREAM_STATE_STOPPED, st.body.stream_status.state);
    TEST_ASSERT_EQUAL_UINT32(1, st.body.stream_status.last_seq);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, st.body.stream_status.dropped_total, "the sample that did not fit is counted");
}

// The BLE link is the BLE PhoneAPI's own: a USB serial client (CLI, web client) completing its config moves
// MeshService::api_state to STATE_SERIAL, and the BLE session and stream must carry on regardless.
void test_serial_client_config_does_not_stop_the_ble_stream(void)
{
    enrolledClient();
    startStream();
    TestPhone &serial = newExtraPhone(false);
    connectPhone(serial);
    TEST_ASSERT_EQUAL_MESSAGE(MeshService::STATE_SERIAL, pipelineService->api_state, "test premise");
    feedEpoch();
    runModule();
    const Sample s = expectSample(client->open(deviceRecv()));
    TEST_ASSERT_EQUAL_UINT32(1, s.seq);
    const SecureMessage st = client->secureRequest(client->msgOf(kynoplan_gnss_v0_SecureMessage_get_stream_status_tag));
    TEST_ASSERT_EQUAL(kynoplan_gnss_v0_StreamState_STREAM_STATE_STREAMING, st.body.stream_status.state);
}

// SPEC 6.1/6.5 wiring: start() registers the module's store as NodeDB::factoryReset()'s target, so a factory reset
// wipes the identity and the module fails closed (UNSPECIFIED) until the reboot. Only the wiring is pinned here; when
// the wipe runs (caller's task or main loop) belongs to EnrollmentStore.
void test_factory_reset_reaches_the_module_store(void)
{
    enrolledClient(false);
    kynoplan::EnrollmentStore::onFactoryReset(); // what NodeDB::factoryReset() calls
    runModule();
    TEST_ASSERT_FALSE_MESSAGE(kpModule->storeForTest().hasIdentity(), "the module's store is the factory-reset target");
    TEST_ASSERT_FALSE(kpModule->storeForTest().available());
    kptest::Frame caps = client->request(frameOf(kynoplan_gnss_v0_Frame_get_capabilities_tag, 51));
    TEST_ASSERT_EQUAL(kynoplan_gnss_v0_Availability_AVAILABILITY_UNSPECIFIED, caps.body.capabilities.availability);
}

struct MeshEffects {
    uint32_t radioSends;
    int mqttQueued;
    uint32_t acks;
    size_t pending;
    std::vector<PacketId> phoneIds;
    size_t samples;
};

/// The same mesh traffic and receiver epochs, with or without a stream; what happened on the mesh side.
static MeshEffects runMeshScript(bool stream, PacketId firstId)
{
    disconnectPhone(*ble); // a fresh connection per run: same handshake, same throttle state
    connectPhone(*ble);
    client->connect(kpModule->storeForTest().identityPublic());
    if (stream)
        startStream();
    pipelineRadio->reset();
    pipelineRouting->reset();
    pipelineMqtt->clearQueue();
    meshFrames.clear();
    MeshEffects fx = {};
    for (int i = 0; i < 6; i++) {
        meshtastic_MeshPacket heard =
            makeDecoded(REMOTE_NODE, NODENUM_BROADCAST, meshtastic_PortNum_TEXT_MESSAGE_APP, SMALL_PAYLOAD);
        heard.id = firstId + i;
        heard.hop_limit = heard.hop_start = 3;
        heard.decoded.has_bitfield = true;
        heard.decoded.bitfield = BITFIELD_OK_TO_MQTT_MASK;
        heard.transport_mechanism = meshtastic_MeshPacket_TransportMechanism_TRANSPORT_LORA;
        runPipelineIngress(channelEncode(heard));
        pump(*ble);
        feedEpoch();
        runModule();
        pump(*ble);
        while (!kynoFrames.empty()) {
            expectSample(client->open(kynoFrames.front()));
            kynoFrames.pop_front();
            fx.samples++;
        }
    }
    fx.radioSends = pipelineRadio->sendCalls;
    fx.mqttQueued = pipelineMqtt->queueSize();
    fx.acks = pipelineRouting->ackCalls;
    fx.pending = pipelineRouter->pendingCount();
    for (const auto &p : meshFrames)
        fx.phoneIds.push_back(p.id - firstId);
    return fx;
}

// SPEC 11 / 14.5: a running stream adds and removes nothing on the mesh side. The script is the same with and without a
// stream; relays, uplinks, ACKs, retransmission state and the phone's mesh packets must be identical.
void test_mesh_side_effects_identical_with_and_without_a_stream(void)
{
    moduleConfig.mqtt.enabled = true; // uplink live on the primary channel, so a difference would show in its queue
    moduleConfig.mqtt.encryption_enabled = true;
    strcpy(moduleConfig.mqtt.root, "msh");
    channels.getByIndex(0).settings.uplink_enabled = true;
    enrolledClient(false);
    const MeshEffects without = runMeshScript(false, 0x7100);
    const MeshEffects with = runMeshScript(true, 0x7200);
    TEST_ASSERT_EQUAL_MESSAGE(0, without.samples, "test premise: no stream, no samples");
    TEST_ASSERT_TRUE_MESSAGE(with.samples >= 5, "test premise: the stream delivered samples");
    TEST_ASSERT_TRUE_MESSAGE(without.radioSends > 0 && without.mqttQueued > 0, "test premise: the script relays and uplinks");
    TEST_ASSERT_EQUAL_UINT32(without.radioSends, with.radioSends);
    TEST_ASSERT_EQUAL(without.mqttQueued, with.mqttQueued);
    TEST_ASSERT_EQUAL_UINT32(without.acks, with.acks);
    TEST_ASSERT_EQUAL(without.pending, with.pending);
    TEST_ASSERT_EQUAL(without.phoneIds.size(), with.phoneIds.size());
    for (size_t i = 0; i < without.phoneIds.size(); i++)
        TEST_ASSERT_EQUAL_HEX32(without.phoneIds[i], with.phoneIds[i]);
}

enum class Teardown { END_SESSION, WANT_CONFIG, CLOSE, SESSION_TIMEOUT };

// SPEC 14.7: whatever ends the session, the receiver is released: kynoplanGnssWantsReceiverAwake(), which GPS.cpp
// samples, reads false afterwards.
void test_every_teardown_leaves_the_receiver_free(void)
{
    enrolledClient(false);
    for (Teardown how : {Teardown::END_SESSION, Teardown::WANT_CONFIG, Teardown::CLOSE, Teardown::SESSION_TIMEOUT}) {
        connectPhone(*ble);
        client->connect(kpModule->storeForTest().identityPublic());
        startStream();
        TEST_ASSERT_TRUE_MESSAGE(kynoplanGnssWantsReceiverAwake(), "a stream keeps the receiver awake");
        switch (how) {
        case Teardown::END_SESSION:
            client->secureRequest(client->msgOf(kynoplan_gnss_v0_SecureMessage_end_session_tag));
            break;
        case Teardown::WANT_CONFIG:
            wantConfig(*ble);
            break;
        case Teardown::CLOSE:
            disconnectPhone(*ble);
            break;
        case Teardown::SESSION_TIMEOUT:
            Time::advanceTestMillis(SESSION_TIMEOUT_MS + 1);
            break;
        }
        runModule();
        TEST_ASSERT_FALSE_MESSAGE(kynoplanGnssWantsReceiverAwake(), "a session end must release the receiver");
        TEST_ASSERT_FALSE(kpModule->engineForTest().sessionLive());
        Time::advanceTestMillis(HELLO_MIN_INTERVAL_MS + 1);
    }
}

// SPEC 9.2 / design 2.4: the GPS thread sleeps between fixes and wakes for its 5 s check; StartStream must reschedule it
// at once (kynoplanGnssKick() on the wantsAwake edge), and that run powers the receiver for the stream.
void test_stream_start_kicks_the_sleeping_gps_thread(void)
{
    config.position.gps_mode = meshtastic_Config_PositionConfig_GpsMode_DISABLED; // no publish into a null positionModule
    for (int i = 0; i < 5000 && gpsShim->state() != GPS_HARDSLEEP; i++) {
        const int32_t iv = gpsShim->tick();
        Time::advanceTestMillis(iv > 0 ? (uint32_t)iv : 1);
    }
    TEST_ASSERT_EQUAL_MESSAGE(GPS_HARDSLEEP, gpsShim->state(), "test premise: the receiver sleeps between fixes");
    gpsShim->tick(); // a wake check in sleep: the thread is now on its 5 s cadence
    TEST_ASSERT_EQUAL(GPS_HARDSLEEP, gpsShim->state());
    config.position.gps_mode = meshtastic_Config_PositionConfig_GpsMode_ENABLED;

    enrolledClient();
    gpsShim->scheduleIn(5000); // where the scheduler left the sleeping thread
    TEST_ASSERT_EQUAL_UINT32(5000, gpsShim->scheduledInterval());
    startStream();
    TEST_ASSERT_TRUE(kynoplanGnssWantsReceiverAwake());
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, gpsShim->scheduledInterval(), "StartStream must kick the GPS thread");
    gpsShim->tick();
    TEST_ASSERT_EQUAL_MESSAGE(GPS_IDLE, gpsShim->state(), "the kicked run powers the receiver for the stream");
}

struct EventCounter {
    int events = 0;
    int onEvent(const InputEvent *)
    {
        events++;
        return 0;
    }
};

/// A real click on the simulated user-button pin, with the real OneButton timing (milliseconds of wall clock).
static int clickUserButton(ButtonThread &bt, uint8_t pin)
{
    EventCounter counter;
    CallbackObserver<EventCounter, const InputEvent *> obs(&counter, &EventCounter::onEvent);
    obs.observe(&bt);
    digitalWrite(pin, HIGH);
    for (int i = 0; i < 20; i++) {
        bt.runOnce();
        delay(2);
    }
    digitalWrite(pin, LOW);
    for (int i = 0; i < 200; i++) {
        bt.runOnce();
        delay(2);
    }
    obs.unobserve(&bt);
    return counter.events;
}

// SPEC 6.2 / design 4: while the enrollment owns the user button, ButtonThread::runOnce() returns before OneButton's
// events reach anything (SEND_PING, GPS toggle, shutdown, ...). Control: the same click with nothing armed is an event.
void test_enrollment_owns_the_user_button(void)
{
    constexpr uint8_t PIN = 40;
    ButtonThread *bt = new ButtonThread("UserButton");
    ButtonThread *savedUser = UserButtonThread;
    UserButtonThread = bt;
    ButtonConfig cfg(PIN);
    cfg.activeLow = false;
    cfg.activePullup = false;
    cfg.singlePress = INPUT_BROKER_USER_PRESS;
    bt->initButton(cfg);
    digitalWrite(PIN, LOW);

    TEST_ASSERT_EQUAL_MESSAGE(1, clickUserButton(*bt, PIN), "control: an unowned click is an input event");
    hold();
    TEST_ASSERT_EQUAL(Enrollment::State::ARMED, kpModule->engineForTest().enrollment().state());
    TEST_ASSERT_EQUAL_MESSAGE(0, clickUserButton(*bt, PIN), "an owned button produces no input event");

    UserButtonThread = savedUser;
    delete bt;
}

// Q1: under CORE_PORTNUMS_ONLY the BLE client's request still reaches the module, which reports REBROADCAST_MODE and
// refuses the handshake with ERROR_UNAVAILABLE.
void test_core_portnums_only_answers_rebroadcast_mode(void)
{
    config.device.rebroadcast_mode = meshtastic_Config_DeviceConfig_RebroadcastMode_CORE_PORTNUMS_ONLY;
    enrolledClient(false);
    kptest::Frame caps = client->request(frameOf(kynoplan_gnss_v0_Frame_get_capabilities_tag, 41));
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v0_Frame_capabilities_tag, caps.which_body);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v0_Availability_AVAILABILITY_REBROADCAST_MODE, caps.body.capabilities.availability);
    kptest::Frame r = client->hello();
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v0_Frame_error_tag, r.which_body);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v0_ErrorCode_ERROR_UNAVAILABLE, r.body.error.code);
}

#elif defined(KYNOPLAN_HARNESS)

void setUp(void)
{
    baseSetUp();
}

void tearDown(void)
{
    deleteExtraPhone();
    pipelineHarnessTearDown();
}

#else

void setUp(void) {}
void tearDown(void) {}

#endif

#if defined(KYNOPLAN_HARNESS) && !defined(KYNOPLAN_MODULE_TESTS)
// Flag-independent control: a stock BLE client gets the mesh packets and nothing on port 300.
void test_stock_ble_client_control(void)
{
    stockClientControl(nullptr);
}
#endif

#if !defined(KYNOPLAN_GNSS_STREAM)
// The module must not be linked into a build without the flag.
void test_module_not_linked_without_flag(void)
{
    TEST_ASSERT_NULL(kpProbeModuleRunOnce);
}
#endif

void setup()
{
#if defined(KYNOPLAN_HARNESS)
    portduino_config.maxtophone = PHONE_QUEUE_SLOTS; // before the harness builds its MeshService
    pipelineHarnessCreate();
#else
    initializeTestEnvironment();
#endif
    UNITY_BEGIN();
#if !defined(KYNOPLAN_GNSS_STREAM)
    RUN_TEST(test_module_not_linked_without_flag);
#endif
#if defined(KYNOPLAN_HARNESS) && !defined(KYNOPLAN_MODULE_TESTS)
    RUN_TEST(test_stock_ble_client_control);
#endif
#if defined(KYNOPLAN_MODULE_TESTS)
    RUN_TEST(test_module_reads_the_guard_markers_and_starts_available);
    RUN_TEST(test_ble_task_path_only_fills_the_mailbox);
    RUN_TEST(test_non_ble_transports_and_non_client_sources_are_refused);
    RUN_TEST(test_want_config_ends_the_session_and_keeps_the_throttle);
    RUN_TEST(test_close_ends_the_session_and_resets_the_throttle);
    RUN_TEST(test_frame_from_an_old_link_generation_is_dropped);
    RUN_TEST(test_confirmed_push_after_an_unseen_config_restart_is_dropped);
    RUN_TEST(test_early_press_through_the_button_tap_confirms_nothing_a_later_one_confirms);
    RUN_TEST(test_stock_ble_client_never_receives_a_port300_frame);
    RUN_TEST(test_unread_answer_outlives_a_close_known_limitation);
    RUN_TEST(test_backpressure_with_mesh_packets_in_the_phone_queue);
    RUN_TEST(test_full_phone_queue_is_never_displaced_and_the_lost_sample_is_counted);
    RUN_TEST(test_serial_client_config_does_not_stop_the_ble_stream);
    RUN_TEST(test_factory_reset_reaches_the_module_store);
    RUN_TEST(test_mesh_side_effects_identical_with_and_without_a_stream);
    RUN_TEST(test_every_teardown_leaves_the_receiver_free);
    RUN_TEST(test_stream_start_kicks_the_sleeping_gps_thread);
    RUN_TEST(test_enrollment_owns_the_user_button);
    RUN_TEST(test_core_portnums_only_answers_rebroadcast_mode);
#endif
#if defined(KYNOPLAN_HARNESS)
    const int result = UNITY_END();
    pipelineHarnessDestroy();
    exit(result);
#else
    exit(UNITY_END());
#endif
}

void loop() {}
