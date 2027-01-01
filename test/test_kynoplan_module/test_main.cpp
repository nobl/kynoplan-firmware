// KynoPlan GNSS module glue, end to end through the real BLE PhoneAPI -> MeshService client-frame tap -> module path.
//
// Under test:
//   - KynoPlanGnssModule (src/modules/optional/KynoPlanGnss/KynoPlanGnssModule.cpp): onClientFrame() as the BLE task
//     runs it from MeshService::handleToRadio() (copy into IngressMailbox only, stamped at ingress; the packet goes no
//     further), runOnce() (link generations, one frame per run, ProtocolEngine::poll(), the cross-task
//     wake kept through OSThread::run()), the platform adapters (linkUp/queueEmpty/sendFrame over the module's
//     PhoneSideQueue, availability, clock), takeForPhone() (the side queue as packetPool packets), the LinkControl
//     adapter's drain-then-drop (requestDrop(), serviceDrop(), the physical drop counted natively), the
//     wantsReceiverAwake mirror with its kynoplanGnssKick() edge, the GPS and button taps, the link-marker check,
//     setupKynoPlanGnss() (the registration Modules.cpp calls).
//   - The shared-file hooks it relies on, all behind KYNOPLAN_GNSS_STREAM: PhoneAPI::handleStartConfig() and
//     PhoneAPI::close() (src/mesh/PhoneAPI.cpp, TYPE_BLE only) -> kynoplanGnssOnBleLinkEvent(); the TYPE_BLE side-queue
//     pull in PhoneAPI::available() after getForPhone(); the client-frame hook in src/mesh/MeshService.cpp; the
//     ButtonThread::runOnce() button hook (src/input/ButtonThread.cpp);
//     the Router's port-300 ingress gate (src/mesh/Router.cpp). CONNECTED (with the peer address) and DISCONNECTED come
//     from NRF52Bluetooth.cpp's BLE-task event callback, which native builds do not compile: the suite reports them
//     through kynoplanGnssOnBleLinkEvent() as that callback does. A physical disconnect goes through the same hooks the
//     device calls: kynoplanGnssOnBleDisconnected() (BLE task: DISCONNECTED, then the PhoneAPI close() in order) and
//     kynoplanGnssCloseForDisconnectCallback() (Bluefruit's onDisconnect, callback task: closes only if that did not).
//   - The suite's module order is production's (Modules.cpp: the optional modules, RoutingModule last).
//
// Why (kynoplan-protocol tag contract-v1.0; firmware module design 1.2, 2.4, 3 row S6, 4):
//   - RISK-001 / design 1.2: the BLE task only copies; decode, crypto and the store run on the main loop.
//   - SPEC 3.4: only the BLE PhoneAPI's client packets reach the engine (serial and every other source are refused).
//   - ENR-1 / SPEC 3.4: the contract's non-BLE pre-session rows (KpProtocolVectorsV1.h V1_PRE_SESSION: enrollment,
//     handshake, capabilities and secure frames on USB serial, an EnrollBegin over LoRa) are dropped at ingress with no
//     response and no state change, while the same bytes on the BLE PhoneAPI are answered.
//   - SPEC 3.4 / 3.10 / 5 / 7.4 (contract-v1.0.2 fixture config_restart_resets_failures_keeps_hello_spacing; review
//     DEF-101): a want_config restart ends the session and resets the 3-failure lock but keeps the 2 s Hello spacing;
//     a new physical connection resets both; a ToRadio disconnect ends the session and keeps both, and nothing
//     reaches the engine after it until the next want_config; a ClientHello no answer could reach costs no crypto;
//   - SPEC 10.4 (plan TM-1): a frame's instant is its BLE ingress, stamped in IngressMailbox::push(): a ClientAuth
//     queued 9 999 ms after the DeviceChallenge and popped at 10 050 is accepted, one queued at 10 000 finds the
//     handshake expired (counted once), and a poll() between two queued frames fires no deadline past the oldest
//     queued stamp; the 30 s idle timeout reaches the phone as SessionEnded{IDLE} (8.8); a frame stamped before
//     a link event is discarded, also when the Router delivers it late (DEF-105), and nothing the engine sends after a
//     link event it has not yet seen reaches the phone; frames after a close and before want_config are dropped.
//   - Review DEF-102: a wake() from another task while runOnce() runs is never overwritten by its return.
//   - Review DEF-104: a frame that does not fit the side queue is reported unsent; nothing queued is displaced; a link
//     event between linkUp() and the push refuses the push (the main loop is the side queue's only producer, so the
//     old "queue filled by another producer" race no longer exists).
//   - Review DEF-106: under KNOWN_ONLY the client's GetCapabilities is answered (the copy is taken at BLE ingress).
//   - SPEC 3.4 Routing / TR-2 (closes review DEF-103): port-300 frames reach only the BLE PhoneAPI, through the side
//     queue it pulls after toPhoneQueue (mesh traffic first); a serial PhoneAPI in STATE_SEND_PACKETS never sees one,
//     toPhoneQueue never holds one, every link event (want_config, close, new connection) flushes what is unread, and a
//     queued frame bumps fromNum so the BLE client is notified. Side queue depth 3: a fourth pipelined answer is not sent.
//   - Plan 1.2 item 11 / REL-7: requestDrop() drops the link once the phone has received the side queue (a FromRadio
//     read after the last take found it empty: ATT allows one outstanding read) or after DROP_GRACE_MS (1 000 ms, not
//     999), whichever is first, also when that read lands while runOnce() runs; from the request nothing more is sent
//     or taken in; a new physical connection or a disconnect in the grace cancels the drop, and one the main loop has
//     not yet seen at the request is never its target.
//   - SPEC 3.4 / 13 (review #3 link events): a ToRadio disconnect ends the session but not the link, so a HOLD still
//     releases it; link events the main loop sees together reach the engine in order, the last one included; the
//     released peer is matched by the address the CONNECTED event carried.
//   - SPEC 3.8: a stock client that never sends port 300 never receives a port-300 frame.
//   - SPEC 9.6 / 14.6: a sample waits while mesh packets occupy the phone queue, never displaces one, at most one is
//     pending, and dropped_total counts exactly the superseded ones.
//   - SPEC 11 / 14.5: a stream changes nothing on the mesh side: relays, MQTT uplinks, ACKs, retransmission state and the
//     mesh packets the phone receives are identical with and without it. (Position publications and smart-broadcast
//     evaluations only start in GPS::publishUpdate(), which test_kynoplan_gps_tap pins identical with the tap active;
//     the module has no call path into PositionModule.)
//   - SPEC 14.7: every session end leaves kynoplanGnssWantsReceiverAwake() false, so GPS.cpp lets the receiver sleep.
//   - SPEC 9.2 / design 2.4: StartStream wakes a sleeping GPS thread at once (the kick), not at its next 5 s check.
//   - v1.1 4.3 / 9.3 (review DEF-003, TEST-002): GetCapabilities reads the GPS thread's receiver flag as it is at the
//     request (2047 or 511), also when no drain end followed the change; a drain end hands the flag to the assembler
//     (a valid epoch waits for its GST only while it is set) and notes each valid epoch that leaves for the status LED.
//   - SPEC 6.2 / 3.4 Q2: outside an enrollment transaction the module never owns the user button, so clicks and long
//     presses keep their normal ButtonThread handling; while one is established at WAITING_FOR_HOLD it owns the button
//     (a long press reaches no stock handling) and the tick commits through the tap.
//   - SPEC 6.4.3 / Q6: the module's hardware id is MyNodeInfo.device_id[0..8]; a device_id under 8 bytes makes
//     EnrollBegin ERROR_UNAVAILABLE. A HOLD release asks the drop hook (counted; the Bluefruit drop is S6).
//   - Q1: under CORE_PORTNUMS_ONLY Capabilities still answers, with REBROADCAST_MODE, and Hello is UNAVAILABLE.
//   - SPEC 14.2: the module reads the three guard markers, so a build without a guard fails to link.
//   - SPEC 9.6: sendFrame() never pretends: into a full side queue nothing is queued and the sample stays pending;
//     queueEmpty() covers the side queue, so an unread port-300 response holds a sample back like a mesh packet; a
//     full toPhoneQueue neither blocks the StopStream hand-off nor loses a mesh packet.
//   - The BLE link state is the BLE PhoneAPI's own: a serial client finishing its config (api_state = STATE_SERIAL) does
//     not stop the BLE stream.
//   - SPEC 6.1/6.5: the module's store is NodeDB::factoryReset()'s target, so a reset leaves the module fail-closed.
//   - Stage S7 integration: the v1 lifecycle end to end (INITIAL and ADD_PHONE over BLE, the handshake against the
//     pinned device key, a stream, HOLD rules 2 and 3, drain-then-drop, the handover window's admission, peer and key
//     refusals), a factory_reset_device through AdminModule over the BLE link during a transaction and during a
//     session (CANCELLED{FACTORY_RESET}; no idle release armed, contract #46), and PRIV-1: the debug log of that run
//     carries no hardware id, U, IRK, peer address, key or label.
//
// Regressions guarded: a decode or reply on the BLE task; a serial, mesh or loopback packet reaching the engine (an
// enrollment or handshake over USB or LoRa, an answer on USB, a V1_PRE_SESSION row added without a test); the
// want_config or close hook removed, swapped or applied to non-BLE transports; a config restart that keeps the Hello
// failure lock or clears the spacing, a ToRadio disconnect that resets them, or a new connection that does not; a
// frame judged at its pop instead of its ingress, or a poll that expires a deadline before a queued frame of an
// earlier instant is handled; Hello crypto for an unreachable answer; a lost
// cross-task wake; a frame stamped at delivery instead of ingress; a send reported done that was not queued; the
// mailbox overflow not counted; stale frames processed; the link-generation check dropped from linkUp(); a module
// that sends unsolicited port-300 frames; a sample sent into an occupied phone queue or displacing a mesh packet;
// dropped_total off by one; a frame "sent" into a full queue; the link tied to the global api_state; the store not
// registered as the factory-reset target; any mesh-side effect of a stream; the wantsAwake mirror not cleared on
// teardown; the kick lost; 2047 advertised after the receiver slept; the GST wait or the LED fix not wired to the drain
// end; the module claiming the user button; a rebroadcast mode silencing the module; the side-queue
// pull without its TYPE_BLE check or ahead of getForPhone(); port 300 still sent through toPhoneQueue; no flush at a
// close or want_config; queueEmpty() ignoring the side queue; no fromNum bump; a drop before the side queue drained or
// the grace ended, a frame accepted after the request, or a new connection dropped for the old one; a packetPool
// allocation on the BLE task (takeForPhone()) or a frame queued without its packet; an idle button sample that runs the
// queued frames on ButtonThread, or a press that handles fewer than every frame stamped before it.
//
// Known limitation: toPhoneQueue is shared and close() does not flush it (a purge would race the BLE task's unlocked
// dequeue, review RISK-102), but port 300 never enters it; one port-300 packet already pulled into a PhoneAPI's
// packetForPhone is released at its close(), not at a want_config restart (stock PhoneAPI behaviour).
//
// Without KYNOPLAN_GNSS_STREAM (the default coverage env) the module is not compiled: the suite checks that it is not
// linked and runs the flag-independent stock-client control. The full suite runs in [env:coverage-kynoplan] (and, with
// the diagnostics compiled out, coverage-kynoplan-nodiag); its persisted-state footprint differs from the unflagged one
// (the warm store and the admin factory reset), so state-manifest.tsv declares it per env (writes@<env>).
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
#include "support/KynoPlanPhone.h"
#include <algorithm>
#include <deque>

static constexpr int PHONE_QUEUE_SLOTS = 8; // MeshService's toPhoneQueue capacity in this suite
static constexpr uint32_t T0 = 1000000;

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
static std::deque<Bytes> kynoFrames;                      // port-300 payloads the phone read
static std::vector<meshtastic_MeshPacket> meshFrames;     // every other packet the phone read
static std::vector<uint32_t> readPorts;                   // the port of every packet the phone read, in reading order
static std::vector<meshtastic_QueueStatus> queueStatuses; // every QueueStatus pump() read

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
        if (fr.which_payload_variant == meshtastic_FromRadio_queueStatus_tag)
            queueStatuses.push_back(fr.queueStatus);
        if (fr.which_payload_variant != meshtastic_FromRadio_packet_tag)
            continue;
        const meshtastic_MeshPacket &p = fr.packet;
        readPorts.push_back((uint32_t)p.decoded.portnum);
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
    readPorts.clear();
    queueStatuses.clear();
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
#include "SerialConsole.h"
#include "gps/GPS.h"
#include "input/ButtonThread.h"
#include "main.h"
#include "memory/MemAudit.h"
#include "modules/AdminModule.h"
#include "modules/optional/KynoPlanGnss/KynoPlanGnss.h"
#include "modules/optional/KynoPlanGnss/KynoPlanGnssModule.h"
#include "modules/optional/KynoPlanGnss/LedHeartbeat.h"
#include "support/FakeGpsSerial.h"
#include "support/KpProtocolVectorsV1.h"
#include "support/KynoPlanGpsShim.h"
#include "support/KynoPlanMemStorage.h"
#include "support/KynoPlanTestClient.h"
#include "support/NmeaSentence.h"
#include <memory>
#include <string>

using namespace kynoplan;
typedef kptest::Client KpClient; // Arduino has a Client of its own
using kptest::decode;
using kptest::encode;
using kptest::frameOf;
typedef kynoplan_gnss_v1_SecureMessage SecureMessage;
typedef kynoplan_gnss_v1_StreamSample Sample;

extern ButtonThread *UserButtonThread;

using kptest::MemStorage;

static MemStorage *storage = nullptr;
static KynoPlanGnssModule *kpModule = nullptr;
static GpsTestShim *gpsShim = nullptr;
static FakeGpsSerial gpsSerial;
static GpioVirtPin gpsEnablePin;
static std::unique_ptr<KpClient> client;
static uint32_t utcSecond = 0;
static ButtonThread *savedUserButton = nullptr; // set while a case replaced UserButtonThread; tearDown restores it
static ButtonThread *testButton = nullptr;
static bool removeDefaultStore = false; // a case wrote the default enrollment file; tearDown deletes it

/// Modules.cpp order: the optional modules (setupKynoPlanGnss()) before RoutingModule, which is created last.
static void routingModuleLast()
{
    delete pipelineRouting;
    routingModule = pipelineRouting = new AuthPipelineRoutingModule();
}

/// What NRF52Bluetooth's BLE-task event callback reports for a new physical BLE connection (not compiled on native).
static void physicalConnect()
{
    kynoplanGnssOnBleLinkEvent(KynoplanBleLinkEvent::CONNECTED);
}

/// The same, with the peer's over-the-air address (public: an identity address, its own identity when unbonded).
static void physicalConnectFrom(uint8_t addrTag)
{
    KynoplanBlePeer peer = {0, kynoplan::BLE_ADDRESS_PUBLIC, {addrTag, 0x11, 0x22, 0x33, 0x44, 0x55}};
    kynoplanGnssOnBleLinkEvent(KynoplanBleLinkEvent::CONNECTED, &peer);
}

/// A physical disconnect in device order, through the production entry points: the BLE task's DISCONNECTED (with its
/// in-order PhoneAPI close()), then Bluefruit's onDisconnect on the callback task.
static void physicalDisconnect()
{
    kynoplanGnssOnBleDisconnected(ble);
    kynoplanGnssCloseForDisconnectCallback(ble);
}

/// One FromRadio read up to and including the next port-300 frame (true), or up to an empty read (false).
static bool readNextKyno(PhoneAPI &api)
{
    for (int i = 0; i < 64; i++) {
        uint8_t buf[meshtastic_FromRadio_size];
        const size_t n = api.getFromRadio(buf);
        if (n == 0)
            return false;
        meshtastic_FromRadio fr = meshtastic_FromRadio_init_zero;
        TEST_ASSERT_TRUE(pb_decode_from_bytes(buf, n, &meshtastic_FromRadio_msg, &fr));
        if (fr.which_payload_variant == meshtastic_FromRadio_packet_tag && (uint32_t)fr.packet.decoded.portnum == 300) {
            kynoFrames.emplace_back(fr.packet.decoded.payload.bytes,
                                    fr.packet.decoded.payload.bytes + fr.packet.decoded.payload.size);
            return true;
        }
    }
    TEST_FAIL_MESSAGE("no port-300 frame and no empty read");
    return false;
}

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

/// One receiver epoch (a 3D fix, 1 Jan 2030) through the GPS tap as GPS::runOnce() delivers it, 1 s of clock per epoch
/// (800 ms plus tailMs).
static void feedEpoch(uint32_t tailMs = 200)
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
    Time::advanceTestMillis(tailMs);
}

static Sample expectSample(const SecureMessage &m)
{
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_SecureMessage_sample_tag, m.which_body, "expected a StreamSample");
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
    routingModuleLast();
    kynoplanGnssResetBleClosesForTest(); // process-wide: a case may leave a DISCONNECTED without its onDisconnect
    ble = new TestPhone(true);
    physicalConnect();
    connectPhone(*ble);
    kynoFrames.clear();
    meshFrames.clear();
    readPorts.clear();
    KynoPlanGnssModule::physicalDropsForTest_ = 0;
}

static void s7TearDown();

void tearDown(void)
{
    s7TearDown();
    KynoPlanGnssModule::runPointForTest_ = nullptr;
    KynoPlanGnssModule::beforeEnqueueForTest_ = nullptr;
    KynoPlanGnssModule::physicalDropForTest_ = nullptr;
    KynoPlanGnssModule::disconnectResultForTest_ = nullptr;
    KynoPlanGnssModule::bondAccessForTest_ = nullptr;
    KynoPlanGnssModule::phonePoolDryForTest_ = false;
    kynoplanGnssSetReceiverAccuracyForTest(false); // process-wide, like the GPS thread's flag
    kynoplan::ledHeartbeat = kynoplan::LedHeartbeat();
    if (savedUserButton) {
        UserButtonThread = savedUserButton;
        savedUserButton = nullptr;
    }
    delete testButton;
    testButton = nullptr;
    client.reset();
    deleteExtraPhone();
    kynoplan::EnrollmentStore::clearFactoryResetLatchForTest();
    delete ble;
    ble = nullptr;
    delete kpModule;
    kpModule = nullptr;
    if (removeDefaultStore) {
        kynoplan::defaultEnrollmentStorage().remove();
        removeDefaultStore = false;
    }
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
    kptest::Frame caps = client->request(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 7));
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_capabilities_tag, caps.which_body);
    TEST_ASSERT_EQUAL_UINT32(7, caps.request_id);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_Availability_AVAILABILITY_AVAILABLE, caps.body.capabilities.availability);
}

// Design 1.2: on the BLE path the module only copies the frame. Nothing is decoded or answered until runOnce(), even for
// a frame the codec would refuse; then exactly one answer arrives.
void test_ble_task_path_only_fills_the_mailbox(void)
{
    writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 11))));
    writePacket(*ble, port300Packet(Bytes{0xFF, 0xFF, 0xFF}));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(2, kpModule->mailboxDepthForTest(), "both frames wait in the mailbox");
    TEST_ASSERT_EQUAL(RejectStage::NONE, kpModule->engineForTest().lastRejectStage());
    expectNoKynoFrame("nothing is answered from the BLE task");

    kpModule->runOnceForTest();
    TEST_ASSERT_EQUAL_UINT32(1, kpModule->mailboxDepthForTest());
    kptest::Frame caps = decode(deviceRecv());
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_capabilities_tag, caps.which_body);
    TEST_ASSERT_EQUAL_UINT32(11, caps.request_id);
    kpModule->runOnceForTest();
    kptest::Frame err = decode(deviceRecv());
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_error_tag, err.which_body);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED, err.body.error.code);
    TEST_ASSERT_EQUAL(RejectStage::DECODE, kpModule->engineForTest().lastRejectStage());
    TEST_ASSERT_EQUAL_UINT32(0, pipelineRadio->sendCalls);
}

// SPEC 3.4: a serial PhoneAPI's frame is refused before the module, and the mailbox takes only what the BLE ingress
// hook hands it: a client, mesh or loopback packet on port 300 handed to module dispatch never reaches it. In
// production order (review TEST-101) the module consumes every port-300 packet before RoutingModule, so not even the
// mesh sender's copy reaches the phone.
void test_non_ble_transports_and_non_client_sources_are_refused(void)
{
    const Bytes caps = encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 12));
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
    MeshModule::callModules(port300Packet(caps), RX_SRC_USER); // even the client shape: only ingress fills the mailbox
    TEST_ASSERT_EQUAL_UINT32(0, kpModule->mailboxDepthForTest());
    runModule();
    pump(serial);
    pump(*ble);
    TEST_ASSERT_EQUAL_MESSAGE(0, kynoFrames.size(), "the module, ahead of RoutingModule, consumed every port-300 packet");

    deleteExtraPhone();
    connectPhone(*ble);                     // the serial client completed config last: BLE again
    writePacket(*ble, port300Packet(caps)); // control: the BLE client's frame is taken
    TEST_ASSERT_EQUAL_UINT32(1, kpModule->mailboxDepthForTest());
    runModule();
    pump(*ble);
    TEST_ASSERT_EQUAL_UINT32(1, kynoFrames.size());
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_capabilities_tag, decode(kynoFrames.front()).which_body);
}

/// What a dropped frame must leave as it was: the persisted store image, the slots and the cooldown's failure counter.
struct StoreSnapshot {
    Bytes image;
    bool exists;
    size_t slots;
    uint32_t failures;
};

static StoreSnapshot snapshotStore()
{
    return {storage->data, storage->exists, kpModule->storeForTest().slotsUsed(),
            kpModule->engineForTest().cooldownForTest().failures()};
}

/// The vectors' client_static key (V1_HANDSHAKE key_id) in a slot, so the fixture ClientHello names an enrolled key.
static void seedFixtureClient()
{
    EnrollmentSlot s = {};
    memcpy(s.clientPublicKey, V1KEY0_PUBLIC_KEY, ENROLL_PUBKEY_LEN);
    memcpy(s.keyId, V1_HANDSHAKE.keyId.data, ENROLL_KEY_ID_LEN);
    TEST_ASSERT_EQUAL(EnrollResult::OK, kpModule->storeForTest().addSlot(s, false));
}

static Bytes rowFrame(const KpV1PreSession &row)
{
    return Bytes(row.inputFrame.data, row.inputFrame.data + row.inputFrame.size);
}

static size_t usbRowsDropped = 0;
static size_t loraRowsDropped = 0;

/// ENR-1: the row's bytes never reached the mailbox (the BLE ingress tap was not called), so the engine decoded,
/// answered and stored nothing: no response on any PhoneAPI, nothing in toPhoneQueue, the store byte-identical.
static void expectNeverReachedTheEngine(const KpV1PreSession &row, const StoreSnapshot &before, TestPhone *other)
{
    const char *what = row.name;
    TEST_ASSERT_EQUAL_MESSAGE(KP_V1_RESPONSE_DROP, row.response, what);
    TEST_ASSERT_EQUAL_STRING_MESSAGE("ingress", row.stage, what);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, kpModule->mailboxDepthForTest(), what);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, kpModule->fullDropsForTest(), what);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, kpModule->linkDownDropsForTest(), what);
    runModule();
    TEST_ASSERT_TRUE_MESSAGE(kpModule->engineForTest().lastRejectStage() == RejectStage::NONE, what);
    TEST_ASSERT_FALSE_MESSAGE(kpModule->engineForTest().handshakePending(), what);
    TEST_ASSERT_FALSE_MESSAGE(kpModule->engineForTest().sessionLive(), what);
    TEST_ASSERT_EQUAL_MESSAGE(0, drainPhoneQueue(), what);
    if (other)
        pump(*other);
    pump(*ble);
    TEST_ASSERT_EQUAL_MESSAGE(0, kynoFrames.size(), what);
    TEST_ASSERT_EQUAL_MESSAGE(0, meshFrames.size(), what);
    TEST_ASSERT_TRUE_MESSAGE(before.image == storage->data && before.exists == storage->exists, what);
    TEST_ASSERT_EQUAL_MESSAGE(before.slots, kpModule->storeForTest().slotsUsed(), what);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(before.failures, kpModule->engineForTest().cooldownForTest().failures(), what);
    if (row.transport == KP_V1_TRANSPORT_USB)
        usbRowsDropped++;
    else
        loraRowsDropped++;
}

/// A LoRa frame from another node to us, as heard off the air, carrying `frame` on `port`.
static meshtastic_MeshPacket loraFrame(const Bytes &frame, uint32_t port, PacketId id)
{
    meshtastic_MeshPacket p = makeDecoded(REMOTE_NODE, LOCAL_NODE, (meshtastic_PortNum)port, frame.size());
    memcpy(p.decoded.payload.bytes, frame.data(), frame.size());
    p.id = id;
    p.hop_limit = p.hop_start = 3;
    p.want_ack = true;
    p.decoded.has_bitfield = true;
    p.decoded.bitfield = BITFIELD_OK_TO_MQTT_MASK;
    p.transport_mechanism = meshtastic_MeshPacket_TransportMechanism_TRANSPORT_LORA;
    return channelEncode(p);
}

// ENR-1 (SPEC 3.4): port 300 is considered only from the BLE PhoneAPI. The contract's exact non-BLE pre-session rows
// (KpProtocolVectorsV1.h V1_PRE_SESSION, stage "ingress": EnrollBegin, EnrollProof, ClientHello, GetCapabilities and
// a secure envelope on USB serial; EnrollBegin over LoRa) are dropped before any routing or state change, with no
// response: a serial PhoneAPI's frame never reaches the BLE ingress tap, and the LoRa frame is refused by the Router
// gate before PacketHistory, ACK or relay (a port-301 control with the same bytes does enter PacketHistory). For a
// secure envelope "no response" proves nothing by itself; the empty mailbox and the untouched engine do. Then the same
// USB bytes on the BLE PhoneAPI reach the engine and are answered, so each drop is attributable to the transport. Every
// non-BLE row of the table is exercised (5 USB + 1 LoRa). Guards a serial or mesh path into the engine (an enrollment
// or handshake over USB or LoRa), an answer on USB, and a table row added without a test.
void test_enr1_non_ble_pre_session_rows_are_dropped_at_ingress(void)
{
    seedFixtureClient();
    usbRowsDropped = loraRowsDropped = 0;
    size_t nonBleRows = 0;
    PacketId id = 0x7E000001;
    TestPhone &serial = newExtraPhone(false);
    connectPhone(serial);
    kynoFrames.clear();
    meshFrames.clear();
    for (const KpV1PreSession &row : V1_PRE_SESSION) {
        if (row.transport == KP_V1_TRANSPORT_BLE)
            continue;
        nonBleRows++;
        const StoreSnapshot before = snapshotStore();
        if (row.transport == KP_V1_TRANSPORT_USB) {
            writePacket(serial, port300Packet(rowFrame(row)));
            expectNeverReachedTheEngine(row, before, &serial);
        } else if (row.transport == KP_V1_TRANSPORT_LORA) {
            pipelineRadio->reset();
            pipelineRouting->reset();
            const meshtastic_MeshPacket p = loraFrame(rowFrame(row), KYNOPLAN_GNSS_PORTNUM, id++);
            runPipelineIngress(p);
            TEST_ASSERT_FALSE_MESSAGE(pipelineRouter->historyContains(&p), "dropped before PacketHistory");
            TEST_ASSERT_EQUAL_UINT32(0, pipelineRadio->sendCalls);
            TEST_ASSERT_EQUAL_UINT32(0, pipelineRouting->ackCalls);
            TEST_ASSERT_EQUAL(0, pipelineRouter->pendingCount());
            expectNeverReachedTheEngine(row, before, &serial);

            const meshtastic_MeshPacket control = loraFrame(rowFrame(row), KYNOPLAN_GNSS_PORTNUM + 1, id++);
            runPipelineIngress(control);
            TEST_ASSERT_TRUE_MESSAGE(pipelineRouter->historyContains(&control), "control: port 301 is routed");
            drainPhoneQueue();
        } else {
            TEST_FAIL_MESSAGE(row.name); // a transport this test does not know
        }
    }
    TEST_ASSERT_EQUAL_MESSAGE(5, usbRowsDropped, "every USB row of V1_PRE_SESSION");
    TEST_ASSERT_EQUAL_MESSAGE(1, loraRowsDropped, "every LoRa row of V1_PRE_SESSION");
    TEST_ASSERT_EQUAL_MESSAGE(6, nonBleRows, "the table's non-BLE rows");

    // Counterpart: the same USB bytes on the BLE PhoneAPI reach the engine.
    deleteExtraPhone();
    connectPhone(*ble);
    kynoFrames.clear();
    size_t onBle = 0;
    for (const KpV1PreSession &row : V1_PRE_SESSION) {
        if (row.transport != KP_V1_TRANSPORT_USB)
            continue;
        writePacket(*ble, port300Packet(rowFrame(row)));
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, kpModule->mailboxDepthForTest(), row.name);
        runModule();
        onBle++;
        if (strcmp(row.name, "secure_on_usb") == 0) {
            expectNoKynoFrame("no session: a secure frame is dropped silently");
            continue;
        }
        const kptest::Frame r = decode(deviceRecv());
        if (strcmp(row.name, "get_capabilities_on_usb") == 0) {
            TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_capabilities_tag, r.which_body);
            TEST_ASSERT_EQUAL_UINT32(0x3d, r.request_id);
        } else if (strcmp(row.name, "client_hello_on_usb") == 0) {
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_Frame_device_challenge_tag, r.which_body, row.name);
        } else {
            // EnrollBegin / EnrollProof passed 6.4.2 steps 1-6: the transaction's own answer (step 7).
            const bool challenge = r.which_body == kynoplan_gnss_v1_Frame_enroll_challenge_tag;
            const bool stepSeven = r.which_body == kynoplan_gnss_v1_Frame_error_tag &&
                                   r.body.error.code != kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED &&
                                   r.body.error.code != kynoplan_gnss_v1_ErrorCode_ERROR_UNSUPPORTED_MESSAGE &&
                                   r.body.error.code != kynoplan_gnss_v1_ErrorCode_ERROR_VERSION_UNSUPPORTED;
            TEST_ASSERT_TRUE_MESSAGE(challenge || stepSeven, row.name);
        }
    }
    TEST_ASSERT_EQUAL(5, onBle);
}

/// Three ClientAuth failures on this connection: the per-connection throttle (7.4) refuses the next Hello.
static void exhaustHelloThrottle()
{
    Time::advanceTestMillis(HELLO_MIN_INTERVAL_MS + 1); // past the 2 s spacing of the session's own Hello
    for (int i = 0; i < 3; i++) {
        kptest::Frame dc = client->hello();
        TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_device_challenge_tag, dc.which_body);
        kptest::Frame a = frameOf(kynoplan_gnss_v1_Frame_client_auth_tag, ++client->rid);
        a.body.client_auth.session_id = dc.body.device_challenge.session_id;
        a.body.client_auth.client_signature.size = 64; // zeros: a bad signature on the pending handshake counts (7.4)
        kptest::Frame r = client->request(a);
        TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_error_tag, r.which_body);
        TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ErrorCode_ERROR_AUTH_FAILED, r.body.error.code);
        Time::advanceTestMillis(HELLO_MIN_INTERVAL_MS + 1);
    }
}

static void expectHelloRateLimited(const char *why)
{
    kptest::Frame r = client->hello();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_Frame_error_tag, r.which_body, why);
    TEST_ASSERT_EQUAL_MESSAGE(kynoplan_gnss_v1_ErrorCode_ERROR_RATE_LIMITED, r.body.error.code, why);
    Time::advanceTestMillis(HELLO_MIN_INTERVAL_MS + 1);
}

// SPEC 3.4 / 3.10 / 7.1 / 7.4 (contract-v1.0.2, fixture config_restart_resets_failures_keeps_hello_spacing):
// want_config ends the session (a secure frame of it is dropped silently) and resets the 3-failure lock, but keeps the
// 2 s spacing of a Hello challenged just before it, measured from that Hello: refused with the remaining wait before
// and after the restart, challenged once the 2 s have passed.
void test_want_config_ends_the_session_resets_the_lock_keeps_the_hello_spacing(void)
{
    enrolledClient();
    TEST_ASSERT_TRUE(kpModule->engineForTest().sessionLive());
    connectPhone(*ble);
    runModule();
    TEST_ASSERT_FALSE_MESSAGE(kpModule->engineForTest().sessionLive(), "want_config must end the session");
    client->sendSecure(client->msgOf(kynoplan_gnss_v1_SecureMessage_keep_alive_tag));
    expectNoKynoFrame("a frame of the ended session is dropped silently");

    exhaustHelloThrottle();
    expectHelloRateLimited("3 failures on this connection");
    connectPhone(*ble);
    kptest::Frame dc = client->hello();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_Frame_device_challenge_tag, dc.which_body, "the restart cleared the lock");
    Time::advanceTestMillis(500);
    kptest::Frame r = client->hello();
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_error_tag, r.which_body);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(HELLO_MIN_INTERVAL_MS - 500, r.body.error.retry_after_ms, "control: the spacing runs");
    connectPhone(*ble);
    r = client->hello();
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_error_tag, r.which_body);
    TEST_ASSERT_EQUAL_MESSAGE(kynoplan_gnss_v1_ErrorCode_ERROR_RATE_LIMITED, r.body.error.code, "the restart kept the spacing");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(HELLO_MIN_INTERVAL_MS - 500, r.body.error.retry_after_ms, "from the accepted Hello");
    Time::advanceTestMillis(HELLO_MIN_INTERVAL_MS - 500);
    dc = client->hello();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_Frame_device_challenge_tag, dc.which_body, "2 s after the accepted Hello");
}

/// A well-formed ClientHello of `cl`, sent without waiting for an answer.
static void sendHelloOnly(KpClient &cl)
{
    kptest::KeyPair eph;
    eph.generate();
    kptest::Frame f = frameOf(kynoplan_gnss_v1_Frame_client_hello_tag, ++cl.rid);
    auto &h = f.body.client_hello;
    h.key_id.size = 8;
    memcpy(h.key_id.bytes, cl.key.keyId, 8);
    h.client_ephemeral_key.size = 65;
    memcpy(h.client_ephemeral_key.bytes, eph.pub, 65);
    h.client_nonce.size = 16;
    memset(h.client_nonce.bytes, 0x5A, 16);
    h.client_version_max = PROTOCOL_VERSION;
    writePacket(*ble, port300Packet(encode(f)));
}

// Review DEF-101 as amended by contract v1.0 (plan Q7): a ToRadio disconnect ends the session and is reported as
// CLOSED, which keeps the throttles in the engine (test_kynoplan_session); through the BLE PhoneAPI nothing reaches the
// engine after it until the next want_config (the module drops the frames), and that config restart resets the
// failure count (SPEC 3.4), so the lock is gone for the next Hello. No v1 fixture has a Hello after a close without a restart.
void test_todisconnect_ends_the_session_and_the_next_want_config_resets_the_throttles(void)
{
    enrolledClient();
    exhaustHelloThrottle();
    expectHelloRateLimited("3 failures on this connection");
    disconnectPhone(*ble);
    runModule();
    TEST_ASSERT_FALSE_MESSAGE(kpModule->engineForTest().sessionLive(), "a ToRadio disconnect must end the session");
    sendHelloOnly(*client);
    runModule();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, kpModule->linkDownDropsForTest(), "nothing reaches the engine before want_config");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(3, kpModule->engineForTest().helloFailuresForTest(), "the close kept the count");
    connectPhone(*ble);
    kptest::Frame dc = client->hello();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_Frame_device_challenge_tag, dc.which_body, "the restart cleared the lock");
}

// SPEC 5 / 7.4: a physical drop (DISCONNECTED, then the CONNECTED of the next link) ends the session and starts the
// next connection with fresh throttles: its Hello is answered at once.
void test_physical_reconnect_resets_the_throttles(void)
{
    enrolledClient();
    exhaustHelloThrottle();
    expectHelloRateLimited("3 failures on this connection");
    physicalDisconnect();
    runModule();
    TEST_ASSERT_FALSE_MESSAGE(kpModule->engineForTest().sessionLive(), "a close must end the session");
    physicalConnect();
    connectPhone(*ble);
    client->connect(kpModule->storeForTest().identityPublic()); // a fresh connection: the Hello is answered again
    TEST_ASSERT_TRUE(kpModule->engineForTest().sessionLive());
}

// Review DEF-101 defence in depth: a ClientHello whose challenge could not be queued (the side queue holds three unread
// answers, so linkUp() is false) gets no key generation or sign, and no pending handshake or
// spacing. Frames that arrive after a ToRadio disconnect, before the next want_config (the PhoneAPI then delivers
// nothing), are dropped by the module and change nothing. Control: with room again the same client's Hello is answered.
void test_no_hello_crypto_while_the_link_is_down(void)
{
    client.reset(new KpClient(deviceSend, deviceRecv));
    for (uint32_t rid = 60; rid < 60 + PHONE_SIDE_QUEUE_SLOTS; rid++)
        writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, rid))));
    runModule();
    TEST_ASSERT_EQUAL_UINT32(PHONE_SIDE_QUEUE_SLOTS, kpModule->sideQueueDepthForTest());
    sendHelloOnly(*client);
    runModule();
    TEST_ASSERT_EQUAL(RejectStage::LINK_DOWN, kpModule->engineForTest().lastRejectStage());
    TEST_ASSERT_FALSE_MESSAGE(kpModule->engineForTest().handshakePending(), "no challenge was built");
    pump(*ble);
    TEST_ASSERT_EQUAL(PHONE_SIDE_QUEUE_SLOTS, kynoFrames.size());
    for (const Bytes &f : kynoFrames)
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_Frame_capabilities_tag, decode(f).which_body, "no challenge");
    kynoFrames.clear();

    disconnectPhone(*ble);
    sendHelloOnly(*client);
    runModule();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, kpModule->linkDownDropsForTest(), "dropped after the close");
    TEST_ASSERT_FALSE_MESSAGE(kpModule->engineForTest().handshakePending(), "the dropped Hello started nothing");

    connectPhone(*ble);
    kptest::Frame dc = client->hello();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_Frame_device_challenge_tag, dc.which_body,
                                     "control: no spacing was started by the unanswerable Hello");
}

// SPEC 3.10: a frame that arrived before a link event is discarded, not answered on the new link.
void test_frame_from_an_old_link_generation_is_dropped(void)
{
    writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 21))));
    connectPhone(*ble); // want_config lands before the module ran
    writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 22))));
    runModule();
    TEST_ASSERT_EQUAL_UINT32(1, kpModule->staleDropsForTest());
    kptest::Frame caps = decode(deviceRecv());
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(22, caps.request_id, "only the frame of the current link is answered");
    expectNoKynoFrame("the stale frame got no answer");
}

// ---- SPEC 10.4 (plan TM-1): a frame's instant is its BLE ingress, not the main loop's pop

static uint32_t helloIngressMs = 0;
static uint32_t authQueuedAfterMs = 0;         // ClientAuth pushed this long after the Hello's ingress
static bool capsQueuedFirst = false;           // a GetCapabilities waits ahead of the ClientAuth
static constexpr uint32_t LATE_POP_MS = 10050; // the main loop takes it only here (after the 10 s window)

/// KpClient transport: the Hello is answered at once; the ClientAuth reaches the mailbox at hello + authQueuedAfterMs
/// on the BLE task, and the main loop runs only at hello + LATE_POP_MS.
static void lateAuthSend(const Bytes &frame)
{
    if (decode(frame).which_body != kynoplan_gnss_v1_Frame_client_auth_tag) {
        helloIngressMs = Time::getMillis();
        deviceSend(frame);
        return;
    }
    if (capsQueuedFirst) { // another request waits ahead of it, stamped at hello + 9 990
        Time::setTestMillis(helloIngressMs + HANDSHAKE_EXPIRES_MS - 10);
        writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 77))));
    }
    Time::setTestMillis(helloIngressMs + authQueuedAfterMs);
    writePacket(*ble, port300Packet(frame));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(capsQueuedFirst ? 2 : 1, kpModule->mailboxDepthForTest(), "queued, not yet handled");
    Time::setTestMillis(helloIngressMs + LATE_POP_MS);
    if (capsQueuedFirst) {
        kpModule->runOnceForTest(); // GetCapabilities, then poll() at 10 050 with the ClientAuth still queued
        TEST_ASSERT_EQUAL_UINT32(1, kpModule->mailboxDepthForTest());
        TEST_ASSERT_TRUE_MESSAGE(kpModule->engineForTest().handshakePending(), "the poll must not expire the handshake");
        TEST_ASSERT_EQUAL_UINT32(77, decode(deviceRecv()).request_id);
    }
    runModule();
}

/// A client on the lateAuthSend transport, enrolled in the module's store.
static void lateAuthClient(uint32_t queuedAfterMs, bool capsFirst)
{
    authQueuedAfterMs = queuedAfterMs;
    capsQueuedFirst = capsFirst;
    client.reset(new KpClient(lateAuthSend, deviceRecv));
    EnrollmentSlot s = {};
    memcpy(s.clientPublicKey, client->key.pub, 65);
    memcpy(s.keyId, client->key.keyId, 8);
    TEST_ASSERT_EQUAL(EnrollResult::OK, kpModule->storeForTest().addSlot(s, false));
}

// A ClientAuth that reached the mailbox 9 999 ms after the DeviceChallenge (fixture handshake_accept_at_9999) is inside
// the window even though the main loop pops it at 10 050: the engine judges it at its ingress stamp, so the session is
// established. Kills: onFrame() judging the frame at the pop (Clock::nowMs()) instead of IngressMailbox::Frame.ingressMs.
void test_auth_queued_at_9999_and_popped_late_is_accepted(void)
{
    lateAuthClient(HANDSHAKE_EXPIRES_MS - 1, false);
    client->connect(kpModule->storeForTest().identityPublic()); // asserts SessionEstablished
    TEST_ASSERT_TRUE(kpModule->engineForTest().sessionLive());
    TEST_ASSERT_EQUAL_UINT32(0, kpModule->engineForTest().helloFailuresForTest());
}

// The other side of the edge (fixture handshake_expired_at_10000): a ClientAuth that reached the mailbox 10 000 ms
// after the DeviceChallenge finds the handshake expired, whenever it is popped: AUTH_FAILED at stage handshake_state
// (nothing pending, not verify_signature), the expiry counted once. Its signature is not even checked.
void test_auth_queued_at_10000_finds_the_handshake_expired(void)
{
    lateAuthClient(HANDSHAKE_EXPIRES_MS, false);
    kptest::Frame dc = client->hello();
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_device_challenge_tag, dc.which_body);
    kptest::Frame a = frameOf(kynoplan_gnss_v1_Frame_client_auth_tag, ++client->rid);
    a.body.client_auth.session_id = dc.body.device_challenge.session_id;
    a.body.client_auth.client_signature.size = 64; // zeros: verified, it would fail at verify_signature instead
    lateAuthSend(encode(a));
    kptest::Frame r = decode(deviceRecv());
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_error_tag, r.which_body);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ErrorCode_ERROR_AUTH_FAILED, r.body.error.code);
    TEST_ASSERT_EQUAL_STRING_MESSAGE("handshake_state", rejectStageName(kpModule->engineForTest().lastRejectStage()),
                                     "nothing pending at the ingress instant");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, kpModule->engineForTest().helloFailuresForTest(), "the expiry counted once");
    TEST_ASSERT_FALSE(kpModule->engineForTest().sessionLive());
}

// The poll horizon: a GetCapabilities stamped at 9 990 and the ClientAuth stamped at 9 999 wait together; the main loop
// runs only at 10 050, one frame per run, and polls after the first. That poll must not fire the handshake deadline
// past the queued ClientAuth's instant, or the Auth would find nothing pending. Kills: poll() expiring timers at the
// clock's now while a frame is queued (the glue or engine ignoring IngressMailbox::oldestIngressMs()).
void test_poll_never_fires_a_deadline_past_a_queued_frame(void)
{
    lateAuthClient(HANDSHAKE_EXPIRES_MS - 1, true);
    client->connect(kpModule->storeForTest().identityPublic()); // asserts SessionEstablished
    TEST_ASSERT_TRUE(kpModule->engineForTest().sessionLive());
}

/// A HOLD through the button tap ButtonThread calls, on the module's clock: press, the 1000 ms TICK, release and the
/// sample that confirms it. In v1 no transaction exists, so the module claims none of the samples.
static void holdThroughTap()
{
    const uint32_t t = Time::getMillis();
    TEST_ASSERT_FALSE_MESSAGE(kynoplanGnssOnButton(true, t), "the press is not claimed");
    runModule();
    TEST_ASSERT_FALSE_MESSAGE(kynoplanGnssOnButton(true, t + HOLD_TICK_MS), "the HOLD tick is not claimed");
    runModule();
    TEST_ASSERT_FALSE_MESSAGE(kynoplanGnssOnButton(false, t + 1500), "the release is not claimed");
    TEST_ASSERT_FALSE_MESSAGE(kynoplanGnssOnButton(false, t + 1500 + RELEASE_DEBOUNCE_MS), "nor the sample that confirms it");
    runModule();
}

static uint32_t startStream();

/// beforeEnqueueForTest_ hook: the BLE task restarts the config between linkUp() and the side-queue push of the first
/// frame.
static void configRestartsDuringTheFirstSend()
{
    KynoPlanGnssModule::beforeEnqueueForTest_ = nullptr; // once
    wantConfig(*ble);
}

/// Stream running with one sample held back by a mesh packet in the phone queue; then StopStream, which hands the
/// sample off and sends STOPPED in the same runOnce(). Returns the port-300 frames the phone read.
static size_t stopStreamWithAPendingSample(PacketId meshId, void (*hook)())
{
    startStream();
    pipelineService->sendToPhone(meshPacketForPhone(meshId));
    feedEpoch();
    runModule();
    TEST_ASSERT_TRUE_MESSAGE(kpModule->engineForTest().stream().hasPending(), "test premise: held back by the queue");
    KynoPlanGnssModule::beforeEnqueueForTest_ = hook;
    client->sendSecure(client->msgOf(kynoplan_gnss_v1_SecureMessage_stop_stream_tag));
    KynoPlanGnssModule::beforeEnqueueForTest_ = nullptr;
    pump(*ble);
    const size_t n = kynoFrames.size();
    while (!kynoFrames.empty()) {
        client->open(kynoFrames.front());
        kynoFrames.pop_front();
    }
    return n;
}

// SPEC 5 / 3.4 / design 1.2: every send checks in linkUp() that no link event has happened since the engine was last
// told, and the side-queue push re-checks it under the queue lock. StopStream sends twice in one runOnce() (the pending
// sample, then STOPPED); a want_config the BLE task delivers between the first send's linkUp() and its push flushes the
// side queue and bumps the link generation, so the first frame is refused at the push (it would otherwise land after
// the flush, on the restarted link) and the second is never sealed or queued. Control: on an unchanged link both
// frames reach the phone.
void test_send_after_an_unseen_config_restart_is_dropped(void)
{
    enrolledClient();
    TEST_ASSERT_EQUAL_MESSAGE(2, stopStreamWithAPendingSample(0x6700, nullptr), "control: the sample and STOPPED");
    TEST_ASSERT_EQUAL_MESSAGE(0, stopStreamWithAPendingSample(0x6701, configRestartsDuringTheFirstSend),
                              "nothing from the old link reaches the restarted one");
    runModule();
    TEST_ASSERT_FALSE_MESSAGE(kpModule->engineForTest().sessionLive(), "the restart then ends the session");
    expectNoKynoFrame("nothing follows on the new link");
}

static void stockClientActivity()
{
    for (int i = 0; i < 5; i++) {
        feedEpoch();
        runModule();
    }
    holdThroughTap(); // a long press of the user button is never announced on port 300
    Time::advanceTestMillis(SESSION_TIMEOUT_MS + 1);
    runModule();
}

// SPEC 3.8: no port-300 frame is ever unsolicited outside a session. Runs the flag-independent control with the module
// live: epochs, a long press and time passing produce nothing for a stock client.
void test_stock_ble_client_never_receives_a_port300_frame(void)
{
    delete ble; // the stock client is the only one
    ble = nullptr;
    stockClientControl(stockClientActivity);
    ble = new TestPhone(true);
}

// SPEC 3.4 Routing (closes review DEF-103): the BLE PhoneAPI's close() flushes the side queue, so an answer the
// KynoPlan client did not read before it went away reaches no other client. The other BLE instance is already in
// STATE_SEND_PACKETS before the close, so nothing but the CLOSED flush (no want_config) stands between it and the frame.
void test_unread_answer_is_flushed_at_a_close(void)
{
    TestPhone &other = newExtraPhone(true);
    connectPhone(other);
    writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 31))));
    runModule();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, kpModule->sideQueueDepthForTest(), "test premise: the answer waits unread");
    disconnectPhone(*ble);
    TEST_ASSERT_EQUAL_UINT32(0, kpModule->sideQueueDepthForTest());
    pump(other);
    TEST_ASSERT_EQUAL_MESSAGE(0, kynoFrames.size(), "the unread Capabilities reach no other client");
}

// SPEC 3.4 / 3.10: a want_config restart flushes the side queue too; the restarted client never reads what the
// session before the restart left unread.
void test_unread_answer_is_flushed_at_a_config_restart(void)
{
    writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 32))));
    runModule();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, kpModule->sideQueueDepthForTest(), "test premise: the answer waits unread");
    connectPhone(*ble);
    TEST_ASSERT_EQUAL_UINT32(0, kpModule->sideQueueDepthForTest());
    TEST_ASSERT_EQUAL_MESSAGE(0, kynoFrames.size(), "nothing from before the restart");
}

/// Start a 1 Hz stream on a live session; returns its stream_id.
static uint32_t startStream()
{
    SecureMessage st = client->startStream(1000);
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_stream_status_tag, st.which_body);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_StreamState_STREAM_STATE_STARTING, st.body.stream_status.state);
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

// SPEC 9.6 / 3.4: StopStream hands a pending sample off whatever the queues hold. The frames go to the side queue, so
// an exactly full toPhoneQueue neither refuses them nor loses a mesh packet: every mesh packet is read first, in
// order, then the sample and STOPPED, on consecutive d2c counters.
void test_full_phone_queue_neither_blocks_nor_loses_the_hand_off(void)
{
    enrolledClient();
    startStream();
    for (PacketId id = 0x6200; id < 0x6200 + PHONE_QUEUE_SLOTS; id++)
        pipelineService->sendToPhone(meshPacketForPhone(id));
    feedEpoch();
    runModule();
    TEST_ASSERT_TRUE(kpModule->engineForTest().stream().hasPending());
    client->sendSecure(client->msgOf(kynoplan_gnss_v1_SecureMessage_stop_stream_tag));
    TEST_ASSERT_FALSE(kpModule->engineForTest().wantsReceiverAwake());
    TEST_ASSERT_EQUAL_UINT32(2, kpModule->sideQueueDepthForTest());
    readPorts.clear();
    pump(*ble);
    TEST_ASSERT_EQUAL(PHONE_QUEUE_SLOTS, meshFrames.size());
    for (size_t i = 0; i < meshFrames.size(); i++)
        TEST_ASSERT_EQUAL_HEX32_MESSAGE(0x6200 + i, meshFrames[i].id, "a full queue keeps every mesh packet");
    TEST_ASSERT_EQUAL(PHONE_QUEUE_SLOTS + 2, readPorts.size());
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(300, readPorts[PHONE_QUEUE_SLOTS], "port 300 only after the mesh traffic");
    TEST_ASSERT_EQUAL(2, kynoFrames.size());
    const Sample s = expectSample(client->open(kynoFrames[0]));
    TEST_ASSERT_EQUAL_UINT32(1, s.seq);
    const SecureMessage st = client->open(kynoFrames[1]);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_StreamState_STREAM_STATE_STOPPED, st.body.stream_status.state);
    TEST_ASSERT_EQUAL_UINT32(0, st.body.stream_status.dropped_total);
}

// SPEC 9.6 with the side queue full (three unread responses): sendFrame() refuses (false) and queues nothing, a sample
// is not handed off but stays pending (dropped_total unchanged), and once the client read the three it follows.
void test_side_queue_full_refuses_the_frame_and_the_sample_stays_pending(void)
{
    enrolledClient();
    startStream();
    for (size_t i = 0; i < PHONE_SIDE_QUEUE_SLOTS; i++)
        client->sendSecure(client->msgOf(kynoplan_gnss_v1_SecureMessage_get_stream_status_tag));
    TEST_ASSERT_EQUAL_UINT32(PHONE_SIDE_QUEUE_SLOTS, kpModule->sideQueueDepthForTest());
    const uint8_t probe[8] = {};
    TEST_ASSERT_FALSE_MESSAGE(kpModule->transportForTest().sendFrame(probe, sizeof(probe)), "full: refused");
    TEST_ASSERT_EQUAL_UINT32(PHONE_SIDE_QUEUE_SLOTS, kpModule->sideQueueDepthForTest());
    TEST_ASSERT_TRUE_MESSAGE(pipelineService->isToPhoneQueueEmpty(), "never spilled into toPhoneQueue");
    feedEpoch();
    runModule();
    TEST_ASSERT_TRUE_MESSAGE(kpModule->engineForTest().stream().hasPending(), "the sample stays pending");

    pump(*ble);
    TEST_ASSERT_EQUAL(PHONE_SIDE_QUEUE_SLOTS, kynoFrames.size());
    while (!kynoFrames.empty()) {
        TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_stream_status_tag, client->open(kynoFrames.front()).which_body);
        kynoFrames.pop_front();
    }
    runModule();
    const Sample s = expectSample(client->open(deviceRecv()));
    TEST_ASSERT_EQUAL_UINT32(1, s.seq);
    TEST_ASSERT_EQUAL_UINT32(0, s.dropped_total);
}

// SPEC 9.6: queueEmpty() covers the side queue. An unread port-300 response with toPhoneQueue empty holds the next
// sample back just as a mesh packet does; once it is read, the sample follows.
void test_unread_response_in_the_side_queue_holds_the_sample_back(void)
{
    enrolledClient();
    startStream();
    client->sendSecure(client->msgOf(kynoplan_gnss_v1_SecureMessage_get_stream_status_tag));
    TEST_ASSERT_TRUE_MESSAGE(pipelineService->isToPhoneQueueEmpty(), "test premise: no mesh traffic");
    TEST_ASSERT_EQUAL_UINT32(1, kpModule->sideQueueDepthForTest());
    feedEpoch();
    runModule();
    TEST_ASSERT_TRUE_MESSAGE(kpModule->engineForTest().stream().hasPending(), "the sample waits for the side queue");
    TEST_ASSERT_EQUAL_UINT32(1, kpModule->sideQueueDepthForTest());
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_stream_status_tag, client->open(deviceRecv()).which_body);
    expectNoKynoFrame("no sample while the response was unread");
    runModule();
    TEST_ASSERT_EQUAL_UINT32(1, expectSample(client->open(deviceRecv())).seq);
}

// SPEC 3.4 Routing (TR-2), two PhoneAPI instances in STATE_SEND_PACKETS, BLE and USB serial: the DeviceChallenge,
// the session's responses and the samples reach the BLE instance only, never the serial one (pumped first each time),
// and never pass through the shared toPhoneQueue.
void test_port300_reaches_only_the_ble_instance(void)
{
    TestPhone &serial = newExtraPhone(false);
    connectPhone(serial);
    size_t bleReads = 0;
    auto serialFirst = [&]() {
        TEST_ASSERT_TRUE_MESSAGE(pipelineService->isToPhoneQueueEmpty(), "port 300 never in toPhoneQueue");
        TEST_ASSERT_GREATER_THAN_UINT32_MESSAGE(0, kpModule->sideQueueDepthForTest(), "it waits in the side queue");
        pump(serial);
        TEST_ASSERT_EQUAL_MESSAGE(0, kynoFrames.size(), "the serial instance never receives port 300");
        bleReads++;
        return deviceRecv();
    };
    client.reset(new KpClient(deviceSend, serialFirst));
    EnrollmentSlot slot = {};
    memcpy(slot.clientPublicKey, client->key.pub, 65);
    memcpy(slot.keyId, client->key.keyId, 8);
    TEST_ASSERT_EQUAL(EnrollResult::OK, kpModule->storeForTest().addSlot(slot, false));
    client->connect(kpModule->storeForTest().identityPublic()); // DeviceChallenge, SessionEstablished
    startStream();
    for (int i = 0; i < 2; i++) {
        feedEpoch();
        runModule();
        TEST_ASSERT_EQUAL_UINT32(i + 1, expectSample(client->open(serialFirst())).seq);
    }
    TEST_ASSERT_EQUAL_MESSAGE(5, bleReads, "challenge, established, STARTING, two samples");
    pump(serial);
    TEST_ASSERT_EQUAL(0, kynoFrames.size());
}

// SPEC 3.4 / 9.6: the BLE PhoneAPI pulls the side queue only once toPhoneQueue is empty, so mesh traffic queued
// before a port-300 response is read before it.
void test_mesh_traffic_is_read_before_port300(void)
{
    for (PacketId id = 0x6800; id < 0x6802; id++)
        pipelineService->sendToPhone(meshPacketForPhone(id));
    writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 33))));
    runModule();
    pump(*ble);
    TEST_ASSERT_EQUAL(3, readPorts.size());
    TEST_ASSERT_EQUAL_UINT32(meshtastic_PortNum_TEXT_MESSAGE_APP, readPorts[0]);
    TEST_ASSERT_EQUAL_UINT32(meshtastic_PortNum_TEXT_MESSAGE_APP, readPorts[1]);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(300, readPorts[2], "port 300 after the mesh traffic");
}

class FromNumWatch : public Observer<uint32_t>
{
  public:
    int notified = 0;
    int onNotify(uint32_t) override
    {
        notified++;
        return 0;
    }
};

// A queued port-300 frame bumps fromNum, so MeshService::loop() notifies the BLE client to read FromRadio (on the X1
// the FROMNUM characteristic); without it a phone that does not poll never reads the response.
void test_a_queued_frame_notifies_the_ble_client(void)
{
    FromNumWatch watch;
    watch.observe(&pipelineService->fromNumChanged);
    writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 34))));
    pipelineService->loop(); // whatever the ingress itself announced (the request's QueueStatus)
    watch.notified = 0;
    pipelineService->loop();
    TEST_ASSERT_EQUAL_MESSAGE(0, watch.notified, "test premise: nothing pending before the answer");
    runModule();
    pipelineService->loop();
    TEST_ASSERT_EQUAL_MESSAGE(1, watch.notified, "the answer moved fromNum");
    TEST_ASSERT_EQUAL(1, kpModule->sideQueueDepthForTest());
}

static void expectPhysicalDrops(uint32_t n, const char *why)
{
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(n, KynoPlanGnssModule::physicalDropsForTest_, why);
}

/// Two Capabilities answers waiting unread in the side queue.
static void twoUnreadAnswers()
{
    writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 35))));
    writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 36))));
    runModule();
    TEST_ASSERT_EQUAL_UINT32(2, kpModule->sideQueueDepthForTest());
}

// Plan 1.2 item 11 (REL-7: SessionEnded / CANCELLED reach the phone before the drop, SPEC 14 item 10): requestDrop()
// drops the link only once the phone has received what the side queue held, here well inside the grace (the clock
// does not move). Taking the last frame is not enough: its ATT read response may still be in flight when the main loop
// would disconnect. Only a later FromRadio read that finds the queue empty proves it arrived (ATT allows one
// outstanding read), and that read wakes the module. From the request on the link is logically gone: a frame the
// engine sends is refused, a client frame is dropped at ingress. Kills a drop at the take of the last frame (the
// SessionEnded read response could be cut by LL_TERMINATE_IND) and an empty read that does not wake the module.
void test_drop_waits_for_the_side_queue_to_drain(void)
{
    twoUnreadAnswers();
    kpModule->linkControl().requestDrop();
    kpModule->runOnceForTest();
    expectPhysicalDrops(0, "two frames still unread");
    TEST_ASSERT_TRUE(kpModule->dropPendingForTest());

    const uint8_t probe[8] = {};
    TEST_ASSERT_FALSE_MESSAGE(kpModule->transportForTest().sendFrame(probe, sizeof(probe)), "discarded in the grace");
    writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 37))));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, kpModule->mailboxDepthForTest(), "ingress dropped in the grace");
    TEST_ASSERT_EQUAL_UINT32(2, kpModule->sideQueueDepthForTest());

    TEST_ASSERT_TRUE(readNextKyno(*ble));
    kpModule->runOnceForTest();
    expectPhysicalDrops(0, "one frame still unread");
    TEST_ASSERT_TRUE(readNextKyno(*ble));
    TEST_ASSERT_EQUAL_UINT32(0, kpModule->sideQueueDepthForTest());
    kpModule->runOnceForTest();
    expectPhysicalDrops(0, "the last frame is taken, but its read response may still be in flight");
    TEST_ASSERT_FALSE(readNextKyno(*ble)); // the client reads until empty
    TEST_ASSERT_EQUAL_MESSAGE(2, kynoFrames.size(), "both queued answers drained, nothing after the request");
    TEST_ASSERT_EQUAL_UINT32(35, decode(kynoFrames[0]).request_id);
    TEST_ASSERT_EQUAL_UINT32(36, decode(kynoFrames[1]).request_id);
    expectPhysicalDrops(0, "the drop runs on the main loop");
    TEST_ASSERT_TRUE_MESSAGE(kpModule->dueInForTest() <= 0, "the empty read woke the module");
    kpModule->runOnceForTest();
    expectPhysicalDrops(1, "delivered: dropped without waiting for the grace");
    TEST_ASSERT_FALSE(kpModule->dropPendingForTest());
    kpModule->runOnceForTest();
    expectPhysicalDrops(1, "once");
}

// Plan 1.2 item 11: a client that never reads does not keep the link: the drop happens DROP_GRACE_MS after the
// request (not at 999 ms), with the frame still unread.
void test_drop_after_the_grace_when_the_side_queue_does_not_drain(void)
{
    twoUnreadAnswers();
    kpModule->linkControl().requestDrop();
    kpModule->runOnceForTest();
    Time::advanceTestMillis(KynoPlanGnssModule::DROP_GRACE_MS - 1);
    kpModule->runOnceForTest();
    expectPhysicalDrops(0, "999 ms: still in the grace");
    Time::advanceTestMillis(1);
    kpModule->runOnceForTest();
    expectPhysicalDrops(1, "1000 ms: the grace is over");
    TEST_ASSERT_EQUAL_UINT32(2, kpModule->sideQueueDepthForTest());
}

// An empty side queue: the drop happens at the next runOnce(). A second request on the same link adds nothing.
void test_drop_with_nothing_queued_is_immediate_and_once(void)
{
    kpModule->runOnceForTest(); // the main loop has seen the connection, as when the engine asks for the drop
    kpModule->linkControl().requestDrop();
    kpModule->linkControl().requestDrop();
    kpModule->runOnceForTest();
    expectPhysicalDrops(1, "nothing to drain");
    kpModule->linkControl().requestDrop();
    kpModule->runOnceForTest();
    expectPhysicalDrops(1, "the link is already gone");
}

// The release is decided on the connection the main loop has processed. A CONNECTED the BLE task delivers before the
// request but after that look (the old link went away and a new phone connected) must not make the request target the
// new link: it is neither muted (its frames reach the engine, its answers are sent) nor physically dropped.
void test_drop_never_targets_a_connection_newer_than_the_decision(void)
{
    kpModule->runOnceForTest();
    physicalConnect(); // BLE task, not yet seen by the main loop
    kpModule->linkControl().requestDrop();
    TEST_ASSERT_FALSE_MESSAGE(kpModule->linkDroppedForTest(), "the new link is not logically dropped");
    kpModule->runOnceForTest();
    Time::advanceTestMillis(KynoPlanGnssModule::DROP_GRACE_MS);
    kpModule->runOnceForTest();
    expectPhysicalDrops(0, "the new link is not dropped");
    TEST_ASSERT_FALSE(kpModule->dropPendingForTest());
    connectPhone(*ble);
    client.reset(new KpClient(deviceSend, deviceRecv));
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_capabilities_tag,
                             client->request(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 39)).which_body);
}

// A new physical connection during the grace: the link the drop was for is gone, so the new one is not dropped, and
// it is live again (the CONNECTED flush also took the old link's unread frames).
void test_new_connection_in_the_grace_cancels_the_drop(void)
{
    twoUnreadAnswers();
    kpModule->linkControl().requestDrop();
    kpModule->runOnceForTest();
    physicalConnect();
    connectPhone(*ble);
    kpModule->runOnceForTest();
    Time::advanceTestMillis(KynoPlanGnssModule::DROP_GRACE_MS);
    kpModule->runOnceForTest();
    expectPhysicalDrops(0, "the new link is not dropped");
    TEST_ASSERT_FALSE(kpModule->linkDroppedForTest());
    TEST_ASSERT_EQUAL_MESSAGE(0, kynoFrames.size(), "the old link's answers were flushed");
    client.reset(new KpClient(deviceSend, deviceRecv));
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_capabilities_tag,
                             client->request(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 38)).which_body);
}

// The link the drop was for disconnects by itself during the drain (DISCONNECTED from the BLE task): nothing is
// dropped, so a later link that reuses the connection handle is never cut. Kills a drop that checks only the
// connection generation (no new CONNECTED came) and not that the connection is still up.
void test_drop_skips_a_link_that_already_disconnected(void)
{
    runModule();
    twoUnreadAnswers();
    kpModule->linkControl().requestDrop();
    kpModule->runOnceForTest();
    kynoplanGnssOnBleLinkEvent(KynoplanBleLinkEvent::DISCONNECTED); // the phone went away by itself
    kpModule->runOnceForTest();
    expectPhysicalDrops(0, "the link is already gone");
    TEST_ASSERT_FALSE(kpModule->dropPendingForTest());
}

/// A HOLD on the user button 10 ms from the test clock (press, tick, release, confirmed), then the clock past it.
static void holdAtClock()
{
    const uint32_t t = Time::getMillis() + 10;
    kynoplanGnssOnButton(true, t);
    kynoplanGnssOnButton(true, t + HOLD_TICK_MS);
    kynoplanGnssOnButton(false, t + HOLD_TICK_MS + 10);
    kynoplanGnssOnButton(false, t + HOLD_TICK_MS + 10 + RELEASE_DEBOUNCE_MS);
    Time::setTestMillis(t + HOLD_TICK_MS + 20 + RELEASE_DEBOUNCE_MS);
}

// SPEC 3.4 / 13 ("only a HOLD frees it") through the real BLE PhoneAPI: a ToRadio disconnect (`disconnect`, the GATT
// connection stays up) ends the session, but the HOLD still releases the link and opens the window, and the link is
// dropped physically. Kills a close() that LinkPolicy treats as the link's end (the HOLD would find no link, rule 4).
void test_toradio_disconnect_then_hold_releases_the_link(void)
{
    enrolledClient();
    disconnectPhone(*ble);
    runModule();
    TEST_ASSERT_FALSE_MESSAGE(kpModule->engineForTest().sessionLive(), "a ToRadio disconnect ends the session");
    TEST_ASSERT_TRUE_MESSAGE(kpModule->engineForTest().linkPolicyForTest().linkUp(), "but not the link");
    holdAtClock();
    TEST_ASSERT_TRUE_MESSAGE(kpModule->linkDroppedForTest(), "rule 3 releases the link");
    TEST_ASSERT_TRUE(kpModule->engineForTest().linkPolicyForTest().windowOpen());
    runModule();
    expectPhysicalDrops(1, "and drops it");
}

// The BLE task raises link events in order and the main loop may see several at once. syncLink() hands every one to
// the engine in that order, the last one included:
//  - a link that connected (with or without want_config) and disconnected before the main loop looked leaves no link:
//    a HOLD then does nothing (rule 4) and opens no window;
//  - a fast reconnect (DISCONNECTED, CONNECTED, want_config) leaves the new link up and answered;
//  - a want_config before CONNECTED belongs to the previous link (on the X1 both come from the BLE task in order): the
//    new link's frames are dropped until its own want_config.
// Kills a syncLink() that reports one event per look (a trailing DISCONNECTED lost, a link left up that is gone) and
// a CONNECTED that keeps the previous link's want_config (the new link answered before its own config).
void test_coalesced_link_events_reach_the_engine_in_order(void)
{
    runModule();
    for (int withConfig = 0; withConfig < 2; withConfig++) {
        physicalDisconnect();
        runModule();
        physicalConnect(); // all three before the main loop runs
        if (withConfig)
            connectPhone(*ble);
        physicalDisconnect();
        holdAtClock();
        TEST_ASSERT_FALSE_MESSAGE(kpModule->engineForTest().linkPolicyForTest().windowOpen(), "rule 4: no link, no window");
        TEST_ASSERT_FALSE_MESSAGE(kpModule->dropPendingForTest(), "nothing to release");
        runModule();
        expectPhysicalDrops(0, "nothing dropped");
    }

    physicalConnect();
    connectPhone(*ble);
    runModule();
    physicalDisconnect(); // a fast reconnect, all before the main loop runs
    physicalConnect();
    connectPhone(*ble);
    client.reset(new KpClient(deviceSend, deviceRecv));
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_capabilities_tag,
                             client->request(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 41)).which_body);
    TEST_ASSERT_TRUE(kpModule->engineForTest().linkPolicyForTest().linkUp());

    wantConfig(*ble); // the old link's config restart, then a CONNECTED (even without its DISCONNECTED)
    physicalConnect();
    const uint32_t downBefore = kpModule->linkDownDropsForTest();
    writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 42))));
    runModule();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(downBefore + 1, kpModule->linkDownDropsForTest(), "no want_config on this link yet");
    expectNoKynoFrame("the frame before the new link's want_config is not answered");
    connectPhone(*ble);
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_capabilities_tag,
                             client->request(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 43)).which_body);
}

// V-11 / V-12 (review #4 RISK-403, TEST-401): Bluefruit raises DISCONNECTED on the BLE task but runs onDisconnect()'s
// PhoneAPI close() later on the lower-priority callback task, so on a fast reconnect that CLOSED can arrive after the
// new link's CONNECTED and want_config. The module took it for the end of the new link: its frames were dropped as
// "link down" (and an in-flight one made stale) until another want_config. Under test: onBleLinkEvent() counts the
// closes still owed to DISCONNECTEDs and ignores an owed CLOSED once a newer connection is up, also two late ones
// after two fast reconnects. The PhoneAPI's own close() still runs (outside the module), so the answers are checked in
// the side queue, not read. Control: a close of the current link with nothing owed (a ToRadio disconnect or a
// connection timeout) still ends it. Kills a module that ends the link on every CLOSED, one that flushes or bumps the
// link generation for an ignored one, and one that ignores genuine closes.
void test_late_close_of_an_earlier_link_never_ends_the_newer_one(void)
{
    runModule();
    TEST_ASSERT_EQUAL_UINT32(0, kpModule->linkDownDropsForTest());
    kynoplanGnssOnBleLinkEvent(KynoplanBleLinkEvent::DISCONNECTED); // BLE task: link A is gone
    physicalConnect();                                              // B, before A's close() ran on the callback task
    connectPhone(*ble);
    writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 81)))); // in flight
    ble->close(); // A's onDisconnect(), late
    writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 82))));
    runModule();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, kpModule->linkDownDropsForTest(), "B's frame dropped as link down");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, kpModule->staleDropsForTest(), "B's in-flight frame made stale");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(2, kpModule->sideQueueDepthForTest(), "both of B's requests answered");
    TEST_ASSERT_TRUE(kpModule->engineForTest().linkPolicyForTest().linkUp());

    // Two fast reconnects, both closes late: neither ends C.
    kynoplanGnssOnBleLinkEvent(KynoplanBleLinkEvent::DISCONNECTED); // B
    physicalConnect();
    kynoplanGnssOnBleLinkEvent(KynoplanBleLinkEvent::DISCONNECTED); // C1
    physicalConnect();                                              // C
    connectPhone(*ble);
    runModule();
    ble->close(); // B's
    ble->close(); // C1's
    writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 83))));
    runModule();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, kpModule->linkDownDropsForTest(), "C's frame dropped as link down");
    TEST_ASSERT_EQUAL_UINT32(1, kpModule->sideQueueDepthForTest());

    // Control: C's own close, nothing owed, ends it (and a DISCONNECTED whose close comes in order changes nothing).
    ble->close();
    writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 84))));
    runModule();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, kpModule->linkDownDropsForTest(), "control: a genuine close ends the link");
    TEST_ASSERT_EQUAL_UINT32(0, kpModule->sideQueueDepthForTest());
    connectPhone(*ble);
    physicalDisconnect();
    writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 85))));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(2, kpModule->linkDownDropsForTest(), "control: a disconnect in order ends it");
}

/// What the phone of a live link gets: a mesh packet, the QueueStatus of a port-300 request and the module's answer.
static void expectTheLinkDelivers(PacketId meshId, uint32_t requestId, const char *why)
{
    queueStatuses.clear();
    kynoFrames.clear();
    meshFrames.clear();
    pipelineService->sendToPhone(meshPacketForPhone(meshId));
    writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, requestId))));
    runModule();
    pump(*ble);
    TEST_ASSERT_TRUE_MESSAGE(ble->isConnected(), why);
    TEST_ASSERT_EQUAL_MESSAGE(1, meshFrames.size(), why);
    TEST_ASSERT_EQUAL_HEX32(meshId, meshFrames[0].id);
    TEST_ASSERT_EQUAL_MESSAGE(1, queueStatuses.size(), why);
    TEST_ASSERT_EQUAL_MESSAGE(1, kynoFrames.size(), why);
    const kynoplan_gnss_v1_Frame answer = decode(kynoFrames.front());
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_capabilities_tag, answer.which_body);
    TEST_ASSERT_EQUAL_UINT32(requestId, answer.request_id);
}

// RISK-403 part 2 / TEST-401: the late onDisconnect close() also reset the BLE PhoneAPI itself (state, FromRadio and
// side-queue pull), so the newer link's phone heard nothing. Under test: kynoplanGnssOnBleDisconnected() closes the
// PhoneAPI in order on the BLE task, and kynoplanGnssCloseForDisconnectCallback() (Bluefruit's onDisconnect) closes
// only when that did not happen. Order: DISCONNECTED, CONNECTED, the new link's want_config, then the old link's
// callback. Kills a callback that closes again (the stock path) and an in-order path that leaves the close to it.
// Controls: the in-order close ends the current link at once, a callback without one still closes (stock
// fallback), and a ToRadio disconnect of the newer link still ends it (no close count left owed in the module).
void test_late_disconnect_callback_leaves_the_newer_link_delivering(void)
{
    runModule();
    kynoplanGnssOnBleDisconnected(ble); // A
    TEST_ASSERT_FALSE_MESSAGE(ble->isConnected(), "control: the in-order close ends the current link");
    queueStatuses.clear();
    pump(*ble);
    TEST_ASSERT_EQUAL_MESSAGE(0, meshFrames.size() + kynoFrames.size() + queueStatuses.size(), "a closed link reads nothing");
    physicalConnect(); // B
    connectPhone(*ble);
    TEST_ASSERT_FALSE_MESSAGE(kynoplanGnssCloseForDisconnectCallback(ble), "A's late callback closed again");
    expectTheLinkDelivers(0x5200, 91, "B silenced by A's late close");
    TEST_ASSERT_EQUAL_UINT32(0, kpModule->linkDownDropsForTest());

    disconnectPhone(*ble);
    writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 92))));
    runModule();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, kpModule->linkDownDropsForTest(), "control: B's ToRadio disconnect ends it");

    // Control: a DISCONNECTED that made no in-order close (no PhoneAPI then) leaves the close to the callback.
    connectPhone(*ble);
    kynoplanGnssOnBleDisconnected(nullptr);
    TEST_ASSERT_TRUE(ble->isConnected());
    TEST_ASSERT_TRUE_MESSAGE(kynoplanGnssCloseForDisconnectCallback(ble), "control: the stock close as the fallback");
    TEST_ASSERT_FALSE(ble->isConnected());
}

// RISK-403 part 2 (R2 residual): PhoneAPI::checkConnectionTimeout() (main loop, on a FromNum notify) closes once the
// link is gone, before Bluefruit's onDisconnect. With the close only in onDisconnect, that timeout close used up the
// module's owed close, so the later one ended a newer link. Under test: both orders of the timeout close around the
// in-order close, then the newer link's want_config and the old link's late callback; the newer link keeps delivering
// and its KynoPlan frames are answered. Kills a close left to onDisconnect.
void test_connection_timeout_then_late_callback_leaves_the_newer_link_delivering(void)
{
    runModule();
    kynoplanGnssOnBleDisconnected(ble); // A, closed in order
    ble->linkUp = false;
    pipelineService->sendToPhone(meshPacketForPhone(0x5300));
    pipelineService->loop(); // the main loop's FromNum notify: a closed PhoneAPI no longer observes it
    physicalConnect();       // B
    ble->linkUp = true;
    connectPhone(*ble);
    kynoplanGnssCloseForDisconnectCallback(ble); // A's, late
    expectTheLinkDelivers(0x5301, 93, "B silenced after A's timeout and late close");
    TEST_ASSERT_EQUAL_UINT32(0, kpModule->linkDownDropsForTest());

    // The timeout close first (the link freed before the BLE task's DISCONNECTED reached the hook), then the rest.
    ble->linkUp = false;
    pipelineService->sendToPhone(meshPacketForPhone(0x5302));
    pipelineService->loop(); // onNotify() -> checkConnectionTimeout() -> close()
    TEST_ASSERT_FALSE_MESSAGE(ble->isConnected(), "the timeout close ends the dead link");
    kynoplanGnssOnBleDisconnected(ble); // B
    physicalConnect();                  // C
    ble->linkUp = true;
    connectPhone(*ble);
    kynoplanGnssCloseForDisconnectCallback(ble); // B's, late
    expectTheLinkDelivers(0x5303, 94, "C silenced after B's timeout and late close");
    TEST_ASSERT_EQUAL_UINT32(0, kpModule->linkDownDropsForTest());
}

static void startLogCapture();
static std::string stopLogCapture();
static std::vector<uint32_t> disconnectResults; // the SoftDevice's answers, in call order
static size_t disconnectCalls = 0;
static uint32_t scriptedDisconnect()
{
    const size_t i = disconnectCalls++;
    return i < disconnectResults.size() ? disconnectResults[i] : kynoplan::DISCONNECT_SUCCESS;
}

/// One drop of a fresh live link with the SoftDevice answering `results`; the log of the drop.
static std::string dropAnswered(std::vector<uint32_t> results)
{
    physicalDisconnect();
    physicalConnect();
    connectPhone(*ble);
    kpModule->runOnceForTest();
    disconnectResults = results;
    disconnectCalls = 0;
    KynoPlanGnssModule::disconnectResultForTest_ = scriptedDisconnect;
    startLogCapture();
    kpModule->linkControl().requestDrop();
    kpModule->runOnceForTest();
    return stopLogCapture();
}

// V-08 (review #4 IMP-403): dropBleLink() ignored sd_ble_gap_disconnect()'s result, so a failed disconnect left the
// link up and the DIAG log still said "BLE link dropped". Under test: the result is read; a transient error is retried
// up to DISCONNECT_ATTEMPTS calls in all, INVALID_STATE / INVALID_CONN_HANDLE (the link is already gone) and
// INVALID_PARAM are not, and the DIAG line claims the drop only on success. Kills an unread result, unbounded or
// missing retries, a retry of a gone link, and a success line after a failure.
void test_drop_reads_the_disconnect_result(void)
{
    using namespace kynoplan;
    const bool diag = KYNOPLAN_GNSS_DIAG != 0;
    const char *dropped = "KynoPlan GNSS: BLE link dropped";
    struct Case {
        std::vector<uint32_t> results;
        size_t calls;
        const char *line;
    } cases[] = {
        {{DISCONNECT_SUCCESS}, 1, dropped},
        {{17, 17, DISCONNECT_SUCCESS}, 3, dropped}, // NRF_ERROR_BUSY twice
        {{17, 17, 17, DISCONNECT_SUCCESS}, 3, "KynoPlan GNSS: BLE link drop failed (error 0x11, 3 attempts)"},
        {{DISCONNECT_INVALID_STATE}, 1, "KynoPlan GNSS: link drop found the link gone (error 0x8)"},
        {{DISCONNECT_INVALID_CONN_HANDLE}, 1, "KynoPlan GNSS: link drop found the link gone (error 0x3002)"},
        {{DISCONNECT_INVALID_PARAM}, 1, "KynoPlan GNSS: BLE link drop failed (error 0x7, 1 attempts)"},
    };
    uint32_t drops = KynoPlanGnssModule::physicalDropsForTest_;
    for (const Case &c : cases) {
        const std::string log = dropAnswered(c.results);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(++drops, KynoPlanGnssModule::physicalDropsForTest_, c.line);
        TEST_ASSERT_EQUAL_size_t_MESSAGE(c.calls, disconnectCalls, c.line);
        TEST_ASSERT_TRUE_MESSAGE((log.find(c.line) != std::string::npos) == diag, c.line);
        if (c.line != dropped)
            TEST_ASSERT_TRUE_MESSAGE(log.find(dropped) == std::string::npos, "a failed drop logged as dropped");
    }
}

// SPEC 3.4 released peer, the address read at CONNECTED: the peer address is the one the BLE task captured with that
// connection's CONNECTED (the main loop never reads Bluefruit's BLEConnection, which the BLE task frees at a
// disconnect). A, released by a HOLD (no bond here: its identity address), is refused when it comes back from the
// same address; B from another address is not, also when A's short visit and B's CONNECTED reach the main loop
// together. Kills a peer address that is not the CONNECTED event's (the old main-loop read; natively no address).
void test_peer_address_comes_from_the_connected_event(void)
{
    physicalDisconnect();
    physicalConnectFrom(0xa0);
    connectPhone(*ble);
    runModule();
    holdAtClock();
    runModule();
    expectPhysicalDrops(1, "A released");
    TEST_ASSERT_TRUE(kpModule->engineForTest().linkPolicyForTest().windowOpen());

    physicalDisconnect();
    physicalConnectFrom(0xa0); // A comes and goes, then B, before the main loop looks
    physicalDisconnect();
    physicalConnectFrom(0xb0);
    connectPhone(*ble);
    runModule();
    TEST_ASSERT_FALSE_MESSAGE(kpModule->linkDroppedForTest(), "B is not refused");
    expectPhysicalDrops(1, "A's refusal targeted a link that is gone");
    client.reset(new KpClient(deviceSend, deviceRecv));
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_capabilities_tag,
                             client->request(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 44)).which_body);

    physicalDisconnect();
    physicalConnectFrom(0xa0);
    connectPhone(*ble);
    runModule();
    TEST_ASSERT_TRUE_MESSAGE(kpModule->linkDroppedForTest(), "A from its address is refused at CONNECTED");
    runModule();
    expectPhysicalDrops(2, "and dropped");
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
    const SecureMessage st = client->secureRequest(client->msgOf(kynoplan_gnss_v1_SecureMessage_get_stream_status_tag));
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_StreamState_STREAM_STATE_STREAMING, st.body.stream_status.state);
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
    kptest::Frame caps = client->request(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 51));
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_Availability_AVAILABILITY_UNSPECIFIED, caps.body.capabilities.availability);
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
    physicalDisconnect(); // a fresh connection per run: same handshake, same throttle state
    physicalConnect();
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
            client->secureRequest(client->msgOf(kynoplan_gnss_v1_SecureMessage_end_session_tag));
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
        if (how == Teardown::SESSION_TIMEOUT) { // SPEC 8.8: the timeout's notice reaches the phone, sealed in the session
            const SecureMessage m = client->open(deviceRecv());
            TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_session_ended_tag, m.which_body);
            TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SessionEndReason_SESSION_END_REASON_IDLE, m.body.session_ended.reason);
        }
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

static uint32_t capabilitiesFields(uint32_t requestId)
{
    client.reset(new KpClient(deviceSend, deviceRecv));
    const kptest::Frame caps = client->request(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, requestId));
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_capabilities_tag, caps.which_body);
    return caps.body.capabilities.available_fields;
}

// v1.1 4.3 (review DEF-003): available_fields follows the GPS thread's receiver flag at the GetCapabilities, also when
// the receiver went to sleep after the last drain end (GPS::setPowerState() clears the flag, no drain end follows).
void test_capabilities_follow_the_receiver_flag_without_a_drain_end(void)
{
    kynoplanGnssSetReceiverAccuracyForTest(true);
    kynoplanGnssOnDrainEnd((uint32_t)Time::getMillisMonotonic());
    TEST_ASSERT_EQUAL_UINT32(AVAILABLE_FIELDS_WITH_ACCURACY, capabilitiesFields(61));
    kynoplanGnssSetReceiverAccuracyForTest(false); // the receiver sleeps in the same GPS run, after its drain end
    TEST_ASSERT_EQUAL_UINT32(AVAILABLE_FIELDS, capabilitiesFields(62));
    kynoplanGnssSetReceiverAccuracyForTest(true);
    TEST_ASSERT_EQUAL_UINT32(AVAILABLE_FIELDS_WITH_ACCURACY, capabilitiesFields(63));
}

/// True if the status LED's next heartbeat cycle is the double flash (a valid fix noted in the last 3 s).
static bool ledShowsFix()
{
    kynoplan::ledHeartbeat.restart();
    kynoplan::ledHeartbeat.step(Time::getMillis());
    return kynoplan::ledHeartbeat.step(Time::getMillis()).nextInMs == LED_DOUBLE_GAP_MS - LED_FLASH_MS;
}

static void feedFixWithoutGst(const std::string &hms, uint32_t mono)
{
    const std::string burst = nmea("GPGGA," + hms + ",4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,") +
                              nmea("GPRMC," + hms + ",A,4807.038,N,01131.000,E,000.0,000.0,010130,,,A");
    for (char c : burst)
        kynoplanGnssOnNmeaByte(c, mono);
}

// The drain end hands the GPS thread's flag to the assembler: while the receiver accepted GST a valid epoch waits for
// its GST (GST_WAIT_MS) before it leaves; without it, the epoch leaves at its drain end. Each valid epoch that leaves
// notes a fix for the status LED (noteFix), so the LED shows the fix only once the epoch is out.
void test_drain_end_hands_the_flag_to_the_assembler_and_notes_the_fix(void)
{
    for (bool accuracy : {true, false}) {
        kynoplan::ledHeartbeat = kynoplan::LedHeartbeat();
        kynoplanGnssSetReceiverAccuracyForTest(accuracy);
        const uint32_t mono = (uint32_t)Time::getMillisMonotonic();
        kynoplanGnssOnDrainEnd(mono); // the previous drain end handed the flag over
        feedFixWithoutGst(accuracy ? "120000.00" : "120002.00", mono);
        kynoplanGnssOnDrainEnd(mono);
        TEST_ASSERT_EQUAL_MESSAGE(!accuracy, ledShowsFix(), accuracy ? "no wait for GST" : "a wait without GST");
        Time::advanceTestMillis(NmeaEpochAssembler::GST_WAIT_MS);
        kynoplanGnssOnDrainEnd((uint32_t)Time::getMillisMonotonic());
        TEST_ASSERT_TRUE_MESSAGE(ledShowsFix(), "a valid epoch that left noted no fix");
        Time::advanceTestMillis(1000);
    }
}

// Review DEF-003, SPEC 9.3: a valid epoch completed 50 ms before the 3 s silence and held for its GST is an epoch
// for the RECEIVER_SILENT clock. A module pass that runs while it waits must not produce a heartbeat; once released,
// the epoch is the stream's next sample with its completion stamp. Regressions: a heartbeat from the waiting window
// (a false SILENT that breaks the cadence), followed by a NEW_FIX whose device_ms lies before the heartbeat's.
void test_held_epoch_keeps_the_silence_heartbeat_away(void)
{
    enrolledClient();
    startStream();
    const kynoplan::Stream &st = kpModule->engineForTest().stream();
    kynoplanGnssSetReceiverAccuracyForTest(true);
    kynoplanGnssOnDrainEnd((uint32_t)Time::getMillisMonotonic()); // the flag reaches the assembler
    Time::advanceTestMillis(st.msUntilSilence((uint32_t)Time::getMillisMonotonic()) - 50);
    const uint32_t completedMs = (uint32_t)Time::getMillisMonotonic();
    feedFixWithoutGst("120000.00", completedMs);
    kynoplanGnssOnDrainEnd(completedMs);
    TEST_ASSERT_FALSE_MESSAGE(st.hasPending(), "test premise: the epoch waits for its GST");

    Time::advanceTestMillis(60); // past the silence due time, inside GST_WAIT_MS
    kpModule->runOnceForTest();
    expectNoKynoFrame("a RECEIVER_SILENT heartbeat while an epoch waited for its GST");

    Time::advanceTestMillis(NmeaEpochAssembler::GST_WAIT_MS);
    kynoplanGnssOnDrainEnd((uint32_t)Time::getMillisMonotonic());
    kpModule->runOnceForTest();
    const Sample s = expectSample(client->open(deviceRecv()));
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NEW_FIX, s.kind);
    TEST_ASSERT_EQUAL_UINT32(completedMs, s.device_ms);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, s.seq, "a heartbeat came first");
}

// Review RISK-002, SPEC 4.3 / 14 item 12: once missed GSTs end the wait mid-session, valid epochs leave at their
// drain end, while available_fields keeps the bits accepted at the start of the power session. Regressions: the wait
// never ends, or ending it also drops 2047 within the session.
void test_missed_gsts_end_the_wait_but_keep_the_session_fields(void)
{
    kynoplanGnssSetReceiverAccuracyForTest(true);
    kynoplanGnssOnDrainEnd((uint32_t)Time::getMillisMonotonic());
    const char *times[] = {"120000.00", "120001.00", "120002.00"};
    for (const char *t : times) {
        const uint32_t mono = (uint32_t)Time::getMillisMonotonic();
        feedFixWithoutGst(t, mono);
        kynoplanGnssOnDrainEnd(mono);
        Time::advanceTestMillis(NmeaEpochAssembler::GST_WAIT_MS);
        kynoplanGnssOnDrainEnd((uint32_t)Time::getMillisMonotonic());
        Time::advanceTestMillis(1000 - NmeaEpochAssembler::GST_WAIT_MS);
    }
    kynoplan::ledHeartbeat = kynoplan::LedHeartbeat();
    const uint32_t mono = (uint32_t)Time::getMillisMonotonic();
    feedFixWithoutGst("120003.00", mono);
    kynoplanGnssOnDrainEnd(mono);
    TEST_ASSERT_TRUE_MESSAGE(ledShowsFix(), "the 4th epoch without GST still waited for it");
    TEST_ASSERT_EQUAL_UINT32(AVAILABLE_FIELDS_WITH_ACCURACY, kpModule->engineForTest().availableFields());
}

struct EventCounter {
    int events = 0;
    input_broker_event last = INPUT_BROKER_NONE;
    int onEvent(const InputEvent *e)
    {
        events++;
        last = e->inputEvent;
        return 0;
    }
};

/// Polls `bt` until Arduino millis() (OneButton's only clock, which the test clock does not drive) has advanced by
/// `ms`, or until `stop()` holds. No fixed sleeps: each phase lasts just the time OneButton needs.
template <typename Stop> static void pollButtonFor(ButtonThread &bt, uint32_t ms, Stop stop)
{
    const unsigned long t0 = millis();
    while (millis() - t0 < ms && !stop())
        bt.runOnce();
}

/// A click on the simulated user-button pin with the real OneButton logic: held past its 1 ms debounce, released, then
/// polled until an event arrives or the click window (20 ms without a screen, BUTTON_CLICK_MS with one) has clearly
/// passed. The caller checks `last`: a press stalled past the long-press time configured below would be ALT_LONG.
static EventCounter clickUserButton(ButtonThread &bt, uint8_t pin)
{
    EventCounter counter;
    CallbackObserver<EventCounter, const InputEvent *> obs(&counter, &EventCounter::onEvent);
    obs.observe(&bt);
    digitalWrite(pin, HIGH);
    pollButtonFor(bt, 5, [] { return false; });
    digitalWrite(pin, LOW);
    pollButtonFor(bt, BUTTON_CLICK_MS + 200, [&counter] { return counter.events > 0; });
    obs.unobserve(&bt);
    return counter;
}

/// A long press with the real OneButton logic: held until the long-press event arrives or well past its press time.
static EventCounter longPressUserButton(ButtonThread &bt, uint8_t pin, uint32_t pressMs)
{
    EventCounter counter;
    CallbackObserver<EventCounter, const InputEvent *> obs(&counter, &EventCounter::onEvent);
    obs.observe(&bt);
    digitalWrite(pin, HIGH);
    pollButtonFor(bt, pressMs + 1000, [&counter] { return counter.events > 0; });
    digitalWrite(pin, LOW);
    pollButtonFor(bt, 50, [] { return false; });
    obs.unobserve(&bt);
    return counter;
}

// Without an enrollment transaction (SPEC 3.4 Q2: a plain HOLD is observed, not owned) the module never owns the user
// button. The button tap ButtonThread::runOnce() consults (kynoplanGnssOnButton) returns false on the press, at the HOLD
// tick and on the release, so ButtonThread's hook never swallows an event: after a HOLD a click is still an input event, and a
// long press reaches the normal long-press handling. Guards a module that claims the button and silences SEND_PING, the GPS
// toggle or shutdown. UserButtonThread and the test's ButtonThread are put back in tearDown (review TEST-104).
void test_user_button_is_never_owned(void)
{
    constexpr uint8_t PIN = 40;
    // Far below longLongPressTime (3900 ms): one long-press event only; far above a click, so a host stall cannot turn
    // the clicks into long presses.
    constexpr uint16_t LONG_PRESS_MS = 2000;
    testButton = new ButtonThread("UserButton");
    savedUserButton = UserButtonThread;
    UserButtonThread = testButton;
    ButtonConfig cfg(PIN);
    cfg.activeLow = false;
    cfg.activePullup = false;
    cfg.singlePress = INPUT_BROKER_USER_PRESS;
    cfg.longPress = INPUT_BROKER_ALT_LONG;
    cfg.longPressTime = LONG_PRESS_MS;
    testButton->initButton(cfg);
    digitalWrite(PIN, LOW);

    const EventCounter before = clickUserButton(*testButton, PIN);
    TEST_ASSERT_EQUAL_MESSAGE(1, before.events, "control: a click is an input event");
    TEST_ASSERT_EQUAL_MESSAGE(INPUT_BROKER_USER_PRESS, before.last, "control: as the single-press event");
    holdThroughTap();
    expectNoKynoFrame("a HOLD is never announced");
    const EventCounter after = clickUserButton(*testButton, PIN);
    TEST_ASSERT_EQUAL_MESSAGE(1, after.events, "after a HOLD a click is still an input event");
    TEST_ASSERT_EQUAL_MESSAGE(INPUT_BROKER_USER_PRESS, after.last, "as the single-press event");
    const EventCounter lp = longPressUserButton(*testButton, PIN, LONG_PRESS_MS);
    TEST_ASSERT_EQUAL_MESSAGE(1, lp.events, "a long press reaches ButtonThread's long-press handling");
    TEST_ASSERT_EQUAL_MESSAGE(INPUT_BROKER_ALT_LONG, lp.last, "as the configured long-press event");
    expectNoKynoFrame("nothing is announced on port 300");
}

static void establishThroughModule();
static kptest::Frame beginThroughModule();

/// An INITIAL EnrollBegin of `cl`'s key on the module's BLE link; returns the device's answer.
static kptest::Frame enrollBegin(KpClient &cl, const uint8_t clientNonce[16])
{
    kptest::Frame b = frameOf(kynoplan_gnss_v1_Frame_enroll_begin_tag, 31);
    b.body.enroll_begin.client_public_key.size = 65;
    memcpy(b.body.enroll_begin.client_public_key.bytes, cl.key.pub, 65);
    b.body.enroll_begin.client_nonce.size = 16;
    memcpy(b.body.enroll_begin.client_nonce.bytes, clientNonce, 16);
    strcpy(b.body.enroll_begin.label, "collar");
    b.body.enroll_begin.mode = kynoplan_gnss_v1_EnrollmentMode_ENROLLMENT_MODE_INITIAL;
    return cl.request(b);
}

// The glue of the enrollment transaction (SPEC 6.4.3, 6.2 steps 1-6, Q6). The module binds MyNodeInfo.device_id[0..8]
// and the node number into U: the client rebuilds U from its own MyNodeInfo values and the Challenge signature verifies.
// A device_id under 8 bytes refuses the Begin with ERROR_UNAVAILABLE. While the transaction waits for the HOLD, the real
// ButtonThread's long press reaches no stock handling (the hook owns the button); the HOLD through the tap commits with
// the success Result. Kills an adapter that reports a hardware id it does not have, one that reads other bytes, and a
// module that stops owning the button at WAITING_FOR_HOLD.
void test_enrollment_glue_hardware_id_and_owned_button(void)
{
    constexpr uint8_t PIN = 41;
    const meshtastic_MyNodeInfo_device_id_t savedId = myNodeInfo.device_id;
    const uint8_t nonce[16] = {7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7};
    client.reset(new KpClient(deviceSend, deviceRecv));

    myNodeInfo.device_id.size = 6;
    memset(myNodeInfo.device_id.bytes, 0x5a, sizeof(myNodeInfo.device_id.bytes));
    kptest::Frame r = enrollBegin(*client, nonce);
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_error_tag, r.which_body);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ErrorCode_ERROR_UNAVAILABLE, r.body.error.code);

    establishThroughModule();
    testButton = new ButtonThread("UserButton");
    savedUserButton = UserButtonThread;
    UserButtonThread = testButton;
    ButtonConfig cfg(PIN);
    cfg.activeLow = false;
    cfg.activePullup = false;
    cfg.singlePress = INPUT_BROKER_USER_PRESS;
    cfg.longPress = INPUT_BROKER_ALT_LONG;
    cfg.longPressTime = 300;
    testButton->initButton(cfg);
    digitalWrite(PIN, LOW);
    const EventCounter lp = longPressUserButton(*testButton, PIN, 300);
    TEST_ASSERT_EQUAL_MESSAGE(0, lp.events, "the established transaction owns the button: no stock long press");
    expectNoKynoFrame("ButtonThread's own clock never reached the tick");

    const uint32_t t = Time::getMillis();
    TEST_ASSERT_TRUE(kynoplanGnssOnButton(true, t + 10));
    TEST_ASSERT_TRUE(kynoplanGnssOnButton(true, t + 10 + HOLD_TICK_MS));
    TEST_ASSERT_TRUE(kynoplanGnssOnButton(false, t + 20 + HOLD_TICK_MS));
    runModule();
    r = decode(deviceRecv());
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_enroll_result_tag, r.which_body);
    TEST_ASSERT_TRUE(r.body.enroll_result.ok);
    TEST_ASSERT_EQUAL_MEMORY(client->key.keyId, r.body.enroll_result.key_id.bytes, 8);
    TEST_ASSERT_EQUAL_UINT32(1, kpModule->storeForTest().slotsUsed());
    TEST_ASSERT_FALSE_MESSAGE(kpModule->linkDroppedForTest(), "a commit never releases the link");
    myNodeInfo.device_id = savedId;
}

// SPEC 6.2 Cancellation, ENR-4: a link event the BLE task raised (close or want_config) ends the transaction before a
// HOLD sampled by ButtonThread can commit it, even when the module's runOnce() has not run since. Kills a button path
// that acts on the engine's stale link state (no syncLink() before engine.onButton()).
void test_link_event_before_runOnce_ends_transaction_before_the_hold(void)
{
    const meshtastic_MyNodeInfo_device_id_t savedId = myNodeInfo.device_id;
    for (int restart = 0; restart < 2; restart++) {
        if (restart) { // the close kept the link, so that HOLD released it (rule 3): a new link from another phone
            physicalDisconnect();
            physicalConnectFrom(0xc1);
            connectPhone(*ble);
            kynoFrames.clear();
        }
        client.reset(new KpClient(deviceSend, deviceRecv));
        establishThroughModule();
        kynoplanGnssOnBleLinkEvent(restart ? KynoplanBleLinkEvent::CONFIG_START : KynoplanBleLinkEvent::CLOSED);
        const uint32_t t = Time::getMillis();
        TEST_ASSERT_FALSE_MESSAGE(kynoplanGnssOnButton(true, t + 10), "no transaction left: not owned");
        kynoplanGnssOnButton(true, t + 10 + HOLD_TICK_MS);
        kynoplanGnssOnButton(false, t + 20 + HOLD_TICK_MS);
        kynoplanGnssOnButton(false, t + 20 + HOLD_TICK_MS + RELEASE_DEBOUNCE_MS);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, kpModule->storeForTest().slotsUsed(), "a HOLD after the link event committed");
        TEST_ASSERT_FALSE(kpModule->engineForTest().transactionForTest().active());
        runModule();
        pump(*ble);
        for (const Bytes &b : kynoFrames)
            TEST_ASSERT_NOT_EQUAL(kynoplan_gnss_v1_Frame_enroll_result_tag, decode(b).which_body);
        kynoFrames.clear();
    }
    myNodeInfo.device_id = savedId;
}

/// INITIAL Begin of `client`'s key through the module, with MyNodeInfo.device_id set to 16 bytes; asserts the Challenge
/// binds device_id[0..8] and the node number into U, and returns the matching EnrollProof (not sent).
static kptest::Frame beginThroughModule()
{
    const uint8_t nonce[16] = {7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7};
    myNodeInfo.device_id.size = 16;
    for (uint8_t i = 0; i < 16; i++)
        myNodeInfo.device_id.bytes[i] = (uint8_t)(0xa0 + i);
    kptest::Frame r = enrollBegin(*client, nonce);
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_enroll_challenge_tag, r.which_body);
    const kynoplan_gnss_v1_EnrollChallenge &c = r.body.enroll_challenge;
    TEST_ASSERT_EQUAL_UINT32(nodeDB->getNodeNum(), c.node_num);
    uint8_t u[ENROLL_TRANSCRIPT_MAX_BYTES];
    const size_t uLen = enrollTranscript(PROTOCOL_VERSION, c.transaction_id, 1, nodeDB->getNodeNum(), myNodeInfo.device_id.bytes,
                                         c.device_identity_key.bytes, c.device_nonce.bytes, client->key.pub, nonce,
                                         (const uint8_t *)"collar", 6, u);
    uint8_t m[ENROLL_CLIENT_MESSAGE_MAX_BYTES];
    size_t n = enrollDeviceMessage(u, uLen, m);
    TEST_ASSERT_TRUE_MESSAGE(crypto::ecdsaVerify(c.device_identity_key.bytes, m, n, c.device_signature.bytes),
                             "U is bound to MyNodeInfo.device_id[0..8] and the node number");

    kptest::Frame p = frameOf(kynoplan_gnss_v1_Frame_enroll_proof_tag, 32);
    p.body.enroll_proof.transaction_id = c.transaction_id;
    p.body.enroll_proof.client_signature.size = 64;
    n = enrollClientMessage(u, uLen, c.device_signature.bytes, m);
    TEST_ASSERT_TRUE(crypto::ecdsaSign(client->key.priv, client->key.pub, m, n, p.body.enroll_proof.client_signature.bytes));
    return p;
}

/// beginThroughModule(), then its Proof: the transaction is at WAITING_FOR_HOLD.
static void establishThroughModule()
{
    const kptest::Frame r = client->request(beginThroughModule());
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_enroll_status_tag, r.which_body);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_EnrollState_ENROLL_STATE_WAITING_FOR_HOLD, r.body.enroll_status.state);
}

// SPEC 10.4 through the glue: a Proof stamped at Begin + 119 999 still waits in the mailbox when ButtonThread samples a
// press at Begin + 120 001. The tap handles the frames that arrived at or before the sample first, so the Proof is
// judged at its own instant and gets WAITING_FOR_HOLD, not ERROR_ENROLLMENT_EXPIRED; only then does the press's instant
// expire the transaction (CANCELLED{TIMEOUT}). Kills a module whose button path fires the deadline past the queued
// Proof (no drain and no mailbox horizon).
void test_button_tap_keeps_the_deadline_behind_a_queued_proof(void)
{
    const meshtastic_MyNodeInfo_device_id_t savedId = myNodeInfo.device_id;
    client.reset(new KpClient(deviceSend, deviceRecv));
    const kptest::Frame proof = beginThroughModule();
    Time::advanceTestMillis(ENROLL_TRANSACTION_MS - 1);
    writePacket(*ble, port300Packet(encode(proof))); // stamped at Begin + 119 999, not yet run
    TEST_ASSERT_EQUAL_UINT32(1, kpModule->mailboxDepthForTest());
    Time::advanceTestMillis(2);
    TEST_ASSERT_FALSE(kynoplanGnssOnButton(true, Time::getMillis()));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, kpModule->mailboxDepthForTest(), "the Proof was handled before the press");
    TEST_ASSERT_FALSE_MESSAGE(kpModule->engineForTest().transactionForTest().active(), "the press's instant expired it");
    runModule();
    kptest::Frame r = decode(deviceRecv());
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_enroll_status_tag, r.which_body);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_EnrollState_ENROLL_STATE_WAITING_FOR_HOLD, r.body.enroll_status.state);
    r = decode(deviceRecv());
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_enroll_status_tag, r.which_body);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_EnrollState_ENROLL_STATE_CANCELLED, r.body.enroll_status.state);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_CancelReason_CANCEL_REASON_TIMEOUT, r.body.enroll_status.reason);
    kynoplanGnssOnButton(false, Time::getMillis());
    myNodeInfo.device_id = savedId;
}

// S4 open point, fixed in S5b: the press-edge snapshot is taken after the frames that arrived at or before the press. A
// Proof stamped before the press still waits in the mailbox when ButtonThread samples the press; the tap handles it
// first, so the press edge sees WAITING_FOR_HOLD and the HOLD commits (rule 1, SPEC 3.4 / 6.2 step 5). Kills a tap that
// takes the edge snapshot before draining the mailbox: the press would then be rule 3 (CANCELLED{RELEASED_BY_BUTTON}
// and the link released) although the Proof came first.
void test_proof_queued_before_the_press_counts_for_the_press_edge(void)
{
    const meshtastic_MyNodeInfo_device_id_t savedId = myNodeInfo.device_id;
    client.reset(new KpClient(deviceSend, deviceRecv));
    const kptest::Frame proof = beginThroughModule();
    Time::advanceTestMillis(100);
    writePacket(*ble, port300Packet(encode(proof))); // stamped before the press, not yet run
    TEST_ASSERT_EQUAL_UINT32(1, kpModule->mailboxDepthForTest());
    Time::advanceTestMillis(1);
    const uint32_t t = Time::getMillis();
    TEST_ASSERT_TRUE_MESSAGE(kynoplanGnssOnButton(true, t), "the press edge saw WAITING_FOR_HOLD");
    TEST_ASSERT_EQUAL_UINT32(0, kpModule->mailboxDepthForTest());
    TEST_ASSERT_TRUE(kynoplanGnssOnButton(true, t + HOLD_TICK_MS));
    TEST_ASSERT_TRUE(kynoplanGnssOnButton(false, t + HOLD_TICK_MS + 10));
    runModule();
    kptest::Frame r = decode(deviceRecv());
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_enroll_status_tag, r.which_body);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_EnrollState_ENROLL_STATE_WAITING_FOR_HOLD, r.body.enroll_status.state);
    r = decode(deviceRecv());
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_enroll_result_tag, r.which_body);
    TEST_ASSERT_TRUE(r.body.enroll_result.ok);
    TEST_ASSERT_EQUAL_UINT32(1, kpModule->storeForTest().slotsUsed());
    TEST_ASSERT_FALSE_MESSAGE(kpModule->linkDroppedForTest(), "a commit never releases the link");
    myNodeInfo.device_id = savedId;
}

// SPEC 10.4 at the button tap, bounded: only a sample that can act (pressed, a release edge, a release not confirmed yet,
// or one the engine owns) handles the frames that arrived at or before it; an idle sample leaves them to runOnce(), one
// per run. A press then handles every earlier frame, not just one: with a GetAuthorizationStatus queued ahead of the
// Proof, the press edge still sees WAITING_FOR_HOLD and the HOLD commits. Kills an idle sample that runs the queued (possibly
// P-256) frames back to back on ButtonThread, and a press that drains a single frame (the edge would see CHALLENGED: rule 3).
void test_idle_button_sample_drains_nothing_a_press_drains_every_earlier_frame(void)
{
    const meshtastic_MyNodeInfo_device_id_t savedId = myNodeInfo.device_id;
    client.reset(new KpClient(deviceSend, deviceRecv));
    const kptest::Frame proof = beginThroughModule();
    Time::advanceTestMillis(100);
    writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v1_Frame_get_authorization_status_tag, 40))));
    writePacket(*ble, port300Packet(encode(proof)));
    TEST_ASSERT_EQUAL_UINT32(2, kpModule->mailboxDepthForTest());
    Time::advanceTestMillis(1);
    TEST_ASSERT_FALSE(kynoplanGnssOnButton(false, Time::getMillis()));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(2, kpModule->mailboxDepthForTest(), "an idle sample handles no frame");
    Time::advanceTestMillis(1);
    const uint32_t t = Time::getMillis();
    TEST_ASSERT_TRUE_MESSAGE(kynoplanGnssOnButton(true, t), "the press edge saw WAITING_FOR_HOLD");
    TEST_ASSERT_EQUAL_UINT32(0, kpModule->mailboxDepthForTest());
    TEST_ASSERT_TRUE(kynoplanGnssOnButton(true, t + HOLD_TICK_MS));
    TEST_ASSERT_TRUE(kynoplanGnssOnButton(false, t + HOLD_TICK_MS + 10));
    runModule();
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_authorization_status_tag, decode(deviceRecv()).which_body);
    kptest::Frame r = decode(deviceRecv());
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_EnrollState_ENROLL_STATE_WAITING_FOR_HOLD, r.body.enroll_status.state);
    r = decode(deviceRecv());
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_enroll_result_tag, r.which_body);
    TEST_ASSERT_TRUE(r.body.enroll_result.ok);
    myNodeInfo.device_id = savedId;
}

static int32_t pktpoolLiveBytes()
{
    memaudit::Tag tags[memaudit::kMaxTags];
    const size_t n = memaudit::snapshot(tags, memaudit::kMaxTags);
    for (size_t i = 0; i < n; i++)
        if (strcmp(tags[i].tag, "pktpool(live)") == 0)
            return tags[i].bytes;
    return 0;
}

// packetPool's alloc() takes no lock and the X1's pool is the static MemoryPool, so the BLE task must never allocate
// from it: takeForPhone() (BLE PhoneAPI::available(), BLE task) only hands over a packet sendFrame() allocated on the
// main loop, one per queued frame, so the live pool bytes do not move at the take and every queued frame finds one.
// Once the side queue is empty the main loop gives the spares back. Kills an allocation in takeForPhone() (the pool
// audit grows at the take) and a spare count below the queue depth (the third read would find no packet).
void test_take_for_phone_allocates_nothing_on_the_ble_task(void)
{
    const kptest::Frame caps = frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 1);
    for (uint32_t i = 0; i < kynoplan::PHONE_SIDE_QUEUE_SLOTS; i++) {
        kptest::Frame f = caps;
        f.request_id = 50 + i;
        writePacket(*ble, port300Packet(encode(f)));
        kpModule->runOnceForTest();
    }
    TEST_ASSERT_EQUAL_UINT32(kynoplan::PHONE_SIDE_QUEUE_SLOTS, kpModule->sideQueueDepthForTest());
    TEST_ASSERT_EQUAL_UINT32(kynoplan::PHONE_SIDE_QUEUE_SLOTS, kpModule->phonePacketsHeldForTest());
    for (uint32_t i = 0; i < kynoplan::PHONE_SIDE_QUEUE_SLOTS; i++) {
        const int32_t before = pktpoolLiveBytes();
        meshtastic_MeshPacket *p = kpModule->takeForPhone();
        TEST_ASSERT_NOT_NULL_MESSAGE(p, "every queued frame has its packet");
        TEST_ASSERT_EQUAL_INT32_MESSAGE(before, pktpoolLiveBytes(), "takeForPhone() allocated from packetPool");
        TEST_ASSERT_EQUAL(KYNOPLAN_GNSS_PORTNUM, p->decoded.portnum);
        packetPool.release(p);
    }
    TEST_ASSERT_NULL(kpModule->takeForPhone());

    // A frame flushed by a link event leaves its packet behind; the next run returns it to the pool.
    writePacket(*ble, port300Packet(encode(caps)));
    kpModule->runOnceForTest();
    TEST_ASSERT_EQUAL_UINT32(1, kpModule->phonePacketsHeldForTest());
    wantConfig(*ble);
    TEST_ASSERT_EQUAL_UINT32(0, kpModule->sideQueueDepthForTest());
    const int32_t held = pktpoolLiveBytes();
    kpModule->runOnceForTest();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, kpModule->phonePacketsHeldForTest(), "an empty side queue holds no spare");
    TEST_ASSERT_EQUAL_INT32(held - (int32_t)sizeof(meshtastic_MeshPacket), pktpoolLiveBytes());
}

// Fails closed on an exhausted packetPool: sendFrame() allocates the frame's packet before it queues the frame, so a
// dry pool refuses the send (nothing queued, nothing the BLE task could find without a packet), and the next request
// after the pool recovers is answered. Kills a send that queues a frame without its packet.
void test_send_with_packet_pool_dry_queues_nothing(void)
{
    KynoPlanGnssModule::phonePoolDryForTest_ = true;
    writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 61))));
    runModule();
    KynoPlanGnssModule::phonePoolDryForTest_ = false;
    TEST_ASSERT_EQUAL_UINT32(0, kpModule->sideQueueDepthForTest());
    expectNoKynoFrame("no packet, no frame");
    writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 62))));
    runModule();
    const kptest::Frame r = decode(deviceRecv());
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_capabilities_tag, r.which_body);
    TEST_ASSERT_EQUAL_UINT32(62, r.request_id);
}

// SPEC 3.4 rule 3 end to end through the glue (S5b wiring onto S6a): a HOLD while the transaction is CHALLENGED pushes
// CANCELLED{RELEASED_BY_BUTTON} (request_id 0); the engine's LinkControl is the module's LinkAdapter, so the link is
// muted at once and dropped physically only after the phone has read the CANCELLED (drain-then-drop). Kills an engine
// wired to no LinkControl (no drop) and a release that drops before the push reaches the phone.
void test_hold_release_drains_cancelled_then_drops_the_link(void)
{
    const meshtastic_MyNodeInfo_device_id_t savedId = myNodeInfo.device_id;
    client.reset(new KpClient(deviceSend, deviceRecv));
    beginThroughModule(); // CHALLENGED, the Proof not sent
    const uint32_t t = Time::getMillis() + 10;
    TEST_ASSERT_FALSE_MESSAGE(kynoplanGnssOnButton(true, t), "a press at CHALLENGED is not owned");
    TEST_ASSERT_FALSE_MESSAGE(kynoplanGnssOnButton(true, t + HOLD_TICK_MS), "the tick claims nothing");
    TEST_ASSERT_FALSE(kynoplanGnssOnButton(false, t + HOLD_TICK_MS + 10));
    TEST_ASSERT_FALSE_MESSAGE(kpModule->linkDroppedForTest(), "not before the release is confirmed");
    TEST_ASSERT_TRUE_MESSAGE(kynoplanGnssOnButton(false, t + HOLD_TICK_MS + 10 + RELEASE_DEBOUNCE_MS),
                             "the cancelling release is owned");
    TEST_ASSERT_TRUE_MESSAGE(kpModule->linkDroppedForTest(), "the link is logically gone at the HOLD");
    runModule();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, KynoPlanGnssModule::physicalDropsForTest_, "not before the CANCELLED drained");
    const kptest::Frame r = decode(deviceRecv());
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_enroll_status_tag, r.which_body);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_EnrollState_ENROLL_STATE_CANCELLED, r.body.enroll_status.state);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_CancelReason_CANCEL_REASON_RELEASED_BY_BUTTON, r.body.enroll_status.reason);
    TEST_ASSERT_EQUAL_UINT32(0, r.request_id);
    runModule();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, KynoPlanGnssModule::physicalDropsForTest_, "dropped once the side queue drained");
    myNodeInfo.device_id = savedId;
}

// Owner finding, through the glue: holding the button to switch the tracker off while an enrollment is CHALLENGED. The
// tap returns false on every sample of a 4.5 s press, so ButtonThread (which drops its press state on an owned sample)
// can reach its own shutdown, and the press cancels nothing and keeps the link. Kills a tick that claims or releases.
void test_press_held_for_the_shutdown_is_never_owned_and_keeps_the_link(void)
{
    const meshtastic_MyNodeInfo_device_id_t savedId = myNodeInfo.device_id;
    client.reset(new KpClient(deviceSend, deviceRecv));
    beginThroughModule(); // CHALLENGED, the Proof not sent
    const uint32_t t = Time::getMillis() + 10;
    for (uint32_t held = 0; held < 4500; held += 10)
        TEST_ASSERT_FALSE_MESSAGE(kynoplanGnssOnButton(true, t + held), "the stock long press lost its press");
    TEST_ASSERT_FALSE(kynoplanGnssOnButton(false, t + 4500));
    TEST_ASSERT_FALSE(kynoplanGnssOnButton(false, t + 4500 + RELEASE_DEBOUNCE_MS));
    runModule();
    TEST_ASSERT_FALSE(kpModule->linkDroppedForTest());
    TEST_ASSERT_FALSE(kpModule->engineForTest().linkPolicyForTest().windowOpen());
    TEST_ASSERT_TRUE(kpModule->engineForTest().transactionForTest().active());
    expectNoKynoFrame("nothing is cancelled");
    myNodeInfo.device_id = savedId;
}

// The same with the Proof accepted while the button is down, through the real ButtonThread and OneButton: the press began
// before establishment, so its stock long press (2 100 ms here) still arrives. ButtonThread's shutdown needs the same
// press state but also 30 s of uptime, so the long-press event stands in for it. Then a short press of the same kind
// yields no click. The module's clock follows millis() during the presses. Kills an engine that takes over the running
// press at establishment (an owned sample resets OneButton) and one that lets the short press's click through.
void test_press_before_establishment_keeps_the_stock_long_press_not_the_click(void)
{
    constexpr uint8_t PIN = 42;
    const meshtastic_MyNodeInfo_device_id_t savedId = myNodeInfo.device_id;
    testButton = new ButtonThread("UserButton");
    savedUserButton = UserButtonThread;
    UserButtonThread = testButton;
    ButtonConfig cfg(PIN);
    cfg.activeLow = false;
    cfg.activePullup = false;
    cfg.singlePress = INPUT_BROKER_USER_PRESS;
    cfg.longPress = INPUT_BROKER_ALT_LONG;
    cfg.longPressTime = 2100;
    testButton->initButton(cfg);
    for (int longPress = 0; longPress < 2; longPress++) {
        digitalWrite(PIN, LOW);
        client.reset(new KpClient(deviceSend, deviceRecv));
        const kptest::Frame proof = beginThroughModule();
        EventCounter counter;
        CallbackObserver<EventCounter, const InputEvent *> obs(&counter, &EventCounter::onEvent);
        obs.observe(testButton);
        const uint32_t clock0 = Time::getMillis();
        const unsigned long real0 = millis();
        auto pollUntil = [&](uint32_t ms) {
            while (millis() - real0 < ms) {
                Time::setTestMillis(clock0 + (uint32_t)(millis() - real0));
                testButton->runOnce();
            }
        };
        digitalWrite(PIN, HIGH);
        pollUntil(20);
        TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_enroll_status_tag, client->request(proof).which_body);
        TEST_ASSERT_TRUE(kpModule->engineForTest().transactionForTest().established());
        const uint32_t heldMs = longPress ? 2400 : 200;
        pollUntil(heldMs);
        digitalWrite(PIN, LOW);
        pollUntil(heldMs + BUTTON_CLICK_MS + 200);
        obs.unobserve(testButton);
        TEST_ASSERT_EQUAL_MESSAGE(longPress, counter.events, longPress ? "the stock long press was lost" : "a click got through");
        if (longPress)
            TEST_ASSERT_EQUAL(INPUT_BROKER_ALT_LONG, counter.last);
        TEST_ASSERT_TRUE_MESSAGE(kpModule->engineForTest().transactionForTest().established(), "nothing was cancelled");
        TEST_ASSERT_FALSE(kpModule->linkDroppedForTest());
        Time::advanceTestMillis(ENROLL_TRANSACTION_MS); // the next pass begins without a transaction to replace
        runModule();
        pump(*ble);
        kynoFrames.clear();
    }
    myNodeInfo.device_id = savedId;
}

// SPEC 10.4 at the release: the sample that confirms the release is a released one like an idle sample, but the HOLD
// acts on it, so the frames that arrived before it count first. A StartStream queued after the button was let go, not
// yet run, holds the HOLD back (rule 2); without it the same HOLD releases the link. Kills a tap that treats the
// confirming sample as idle and releases a link whose phone had already started a stream.
void test_frame_queued_before_the_confirmed_release_is_handled_first(void)
{
    enrolledClient();
    for (int queued = 1; queued >= 0; queued--) {
        Time::advanceTestMillis(10);
        kynoplanGnssOnButton(true, Time::getMillis());
        Time::advanceTestMillis(HOLD_TICK_MS);
        kynoplanGnssOnButton(true, Time::getMillis());
        Time::advanceTestMillis(10);
        kynoplanGnssOnButton(false, Time::getMillis());
        Time::advanceTestMillis(10);
        if (queued) {
            SecureMessage m = client->msgOf(kynoplan_gnss_v1_SecureMessage_start_stream_tag);
            m.body.start_stream.requested_period_ms = 1000;
            writePacket(*ble, port300Packet(client->seal(m)));
            TEST_ASSERT_EQUAL_UINT32(1, kpModule->mailboxDepthForTest());
        }
        Time::advanceTestMillis(RELEASE_DEBOUNCE_MS);
        TEST_ASSERT_FALSE(kynoplanGnssOnButton(false, Time::getMillis()));
        TEST_ASSERT_EQUAL_UINT32(0, kpModule->mailboxDepthForTest());
        TEST_ASSERT_EQUAL_MESSAGE(!queued, kpModule->linkDroppedForTest(), queued ? "the stream came first" : "control");
        if (queued) {
            runModule();
            TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_stream_status_tag, client->open(deviceRecv()).which_body);
            client->secureRequest(client->msgOf(kynoplan_gnss_v1_SecureMessage_stop_stream_tag));
        }
    }
}

// A BLE stack with one bonded phone A (IRK A); the link shows an RPA that is A's or a stranger's.
struct ReleasedPeerStack : kynoplan::BleBondAccess {
    bool showsA = true;
    uint8_t rpaSeed = 1;
    int loads = 0;
    int resolveCalls = 0;
    static void irkA(uint8_t irk[kynoplan::BLE_IRK_BYTES]) { memset(irk, 0x3a, kynoplan::BLE_IRK_BYTES); }
    bool peerAddress(kynoplan::BleAddress &out) override
    {
        out.type = kynoplan::BLE_ADDRESS_RANDOM_PRIVATE_RESOLVABLE;
        memset(out.addr, showsA ? rpaSeed : 0xee, sizeof(out.addr)); // a fresh RPA each connection
        return true;
    }
    bool resolves(const kynoplan::BleAddress &, const uint8_t irk[kynoplan::BLE_IRK_BYTES]) override
    {
        resolveCalls++;
        uint8_t a[kynoplan::BLE_IRK_BYTES];
        irkA(a);
        return showsA && memcmp(irk, a, sizeof(a)) == 0;
    }
    bool loadPeerId(const kynoplan::BleAddress &, kynoplan::BleAddress &identity, uint8_t irk[kynoplan::BLE_IRK_BYTES]) override
    {
        loads++;
        if (!showsA)
            return false;
        identity.type = kynoplan::BLE_ADDRESS_PUBLIC;
        memset(identity.addr, 0xa1, sizeof(identity.addr));
        irkA(irk);
        return true;
    }
};

/// Phone A in a session on the link; a HOLD releases it; the drop drains; A's link closes. The bond is read when the
/// HOLD is let go, from the button tap (main loop), never on the BLE task's ingress path.
static void releaseBondedPhoneA(ReleasedPeerStack &stack)
{
    KynoPlanGnssModule::bondAccessForTest_ = &stack;
    enrolledClient();
    TEST_ASSERT_EQUAL_INT_MESSAGE(0, stack.loads, "no bond read before the HOLD");
    const uint32_t t = Time::getMillis() + 10;
    kynoplanGnssOnButton(true, t);
    TEST_ASSERT_EQUAL_INT(0, stack.loads);
    kynoplanGnssOnButton(true, t + HOLD_TICK_MS);
    TEST_ASSERT_EQUAL_INT_MESSAGE(0, stack.loads, "no bond read at the tick");
    kynoplanGnssOnButton(false, t + HOLD_TICK_MS + 10);
    kynoplanGnssOnButton(false, t + HOLD_TICK_MS + 10 + RELEASE_DEBOUNCE_MS);
    TEST_ASSERT_EQUAL_INT_MESSAGE(1, stack.loads, "the bond is read at the release, in the button tap");
    TEST_ASSERT_TRUE(kpModule->linkDroppedForTest());
    runModule();
    pump(*ble); // SessionEnded{RELEASED_BY_BUTTON}
    kynoFrames.clear();
    runModule();
    TEST_ASSERT_EQUAL_UINT32(1, KynoPlanGnssModule::physicalDropsForTest_);
    physicalDisconnect();
    runModule();
}

/// A new physical link whose first frame (GetCapabilities) is already queued before the main loop sees the CONNECTED.
static void reconnectWithAQueuedFrame()
{
    physicalConnect();
    connectPhone(*ble);
    writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 51))));
    TEST_ASSERT_EQUAL_UINT32(1, kpModule->mailboxDepthForTest());
    runModule();
}

// SPEC 3.4 released peer through the glue: bonded A, released by a HOLD, reconnects on a fresh RPA with its first frame
// already queued. The main loop resolves the RPA with the released IRK at the CONNECTED and drops the link before the
// frame: no answer, a second physical drop. The bond itself is read only at the HOLD. Kills a peer check after the
// frame, an adapter that ignores the injected stack or the released identity, and a bond read at CONNECTED.
void test_released_peer_reconnect_with_a_queued_frame_is_dropped_before_the_frame(void)
{
    ReleasedPeerStack stack;
    releaseBondedPhoneA(stack);
    stack.rpaSeed = 2;
    reconnectWithAQueuedFrame();
    TEST_ASSERT_TRUE_MESSAGE(stack.resolveCalls >= 1, "the RPA was resolved against the released IRK");
    TEST_ASSERT_EQUAL_INT_MESSAGE(1, stack.loads, "CONNECTED reads no bond (resolution is ECB only)");
    TEST_ASSERT_TRUE_MESSAGE(kpModule->linkDroppedForTest(), "the released peer is refused at CONNECTED");
    expectNoKynoFrame("the queued frame of the released peer is never answered");
    runModule();
    TEST_ASSERT_EQUAL_UINT32(2, KynoPlanGnssModule::physicalDropsForTest_);
}

// The control: another phone on its own RPA in A's window is not refused; its queued frame is answered.
void test_other_peer_reconnect_in_the_window_is_answered(void)
{
    ReleasedPeerStack stack;
    releaseBondedPhoneA(stack);
    stack.showsA = false;
    reconnectWithAQueuedFrame();
    TEST_ASSERT_FALSE(kpModule->linkDroppedForTest());
    pump(*ble);
    TEST_ASSERT_EQUAL_MESSAGE(1, kynoFrames.size(), "the stranger's Capabilities answer");
    TEST_ASSERT_EQUAL_UINT32(51, decode(kynoFrames[0]).request_id);
    TEST_ASSERT_EQUAL_UINT32(1, KynoPlanGnssModule::physicalDropsForTest_);
}

// Q1: under CORE_PORTNUMS_ONLY the BLE client's request still reaches the module, which reports REBROADCAST_MODE and
// refuses the handshake with ERROR_UNAVAILABLE.
void test_core_portnums_only_answers_rebroadcast_mode(void)
{
    config.device.rebroadcast_mode = meshtastic_Config_DeviceConfig_RebroadcastMode_CORE_PORTNUMS_ONLY;
    enrolledClient(false);
    kptest::Frame caps = client->request(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 41));
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_capabilities_tag, caps.which_body);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_Availability_AVAILABILITY_REBROADCAST_MODE, caps.body.capabilities.availability);
    kptest::Frame r = client->hello();
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_error_tag, r.which_body);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_ErrorCode_ERROR_UNAVAILABLE, r.body.error.code);
}

// Review DEF-106: under KNOWN_ONLY the Router drops the client's packet (from 0 is no known node) in perhapsDecode(),
// but the module took its copy at BLE ingress, so GetCapabilities is answered (AVAILABLE) and a session can start.
void test_known_only_answers_capabilities_and_handshake(void)
{
    config.device.rebroadcast_mode = meshtastic_Config_DeviceConfig_RebroadcastMode_KNOWN_ONLY;
    enrolledClient(false);
    kptest::Frame caps = client->request(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 42));
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_capabilities_tag, caps.which_body);
    TEST_ASSERT_EQUAL_UINT32(42, caps.request_id);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_Availability_AVAILABILITY_AVAILABLE, caps.body.capabilities.availability);
    client->connect(kpModule->storeForTest().identityPublic());
    TEST_ASSERT_TRUE(kpModule->engineForTest().sessionLive());
}

/// Sends the client's frame from inside the Router's dispatch of a heard mesh packet (handleDepth 1), as the BLE task
/// does while the main loop routes: the loopback delivery is deferred until that dispatch unwinds. The phone then
/// restarts its config before the deferred copy is delivered.
class DeferralProbe : public MeshModule
{
  public:
    DeferralProbe() : MeshModule("kynoplanDeferralProbe") {}
    bool wantPacket(const meshtastic_MeshPacket *p) override
    {
        return p->decoded.portnum == meshtastic_PortNum_TEXT_MESSAGE_APP && p->from == REMOTE_NODE;
    }
    ProcessMessage handleReceived(const meshtastic_MeshPacket &) override
    {
        if (fired)
            return ProcessMessage::CONTINUE;
        fired = true;
        writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 61))));
        deferred = pipelineRouter->deferredLocalPending();
        wantConfig(*ble);
        return ProcessMessage::CONTINUE;
    }
    bool fired = false;
    uint8_t deferred = 0;
};

// Review DEF-105: a frame written while the Router dispatches (handleDepth > 0, shared by the BLE and loop tasks), with
// a want_config before the main loop takes it, keeps the link generation of its BLE ingress, so it is dropped as stale
// and never answered on the new link. Before that fix the copy was taken at the deferred Router delivery, stamped with
// the new generation, and answered; since review #4 IMP-406 an accepted port-300 frame is not handed to the Router at
// all, so nothing is deferred.
void test_deferred_delivery_keeps_the_ingress_link_generation(void)
{
    std::unique_ptr<DeferralProbe> probe(new DeferralProbe());
    meshtastic_MeshPacket heard = makeDecoded(REMOTE_NODE, NODENUM_BROADCAST, meshtastic_PortNum_TEXT_MESSAGE_APP, SMALL_PAYLOAD);
    heard.id = 0x7701;
    heard.hop_limit = heard.hop_start = 3;
    heard.decoded.has_bitfield = true;
    heard.decoded.bitfield = BITFIELD_OK_TO_MQTT_MASK;
    heard.transport_mechanism = meshtastic_MeshPacket_TransportMechanism_TRANSPORT_LORA;
    runPipelineIngress(channelEncode(heard));
    TEST_ASSERT_TRUE_MESSAGE(probe->fired, "test premise: the probe ran inside the dispatch");
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0, probe->deferred, "the accepted client frame was handed to the Router");
    TEST_ASSERT_EQUAL_UINT8(0, pipelineRouter->deferredLocalPending());
    TEST_ASSERT_TRUE(pump(*ble));
    kynoFrames.clear();
    runModule();
    TEST_ASSERT_EQUAL_UINT32(1, kpModule->staleDropsForTest());
    expectNoKynoFrame("a frame of the old link is not answered on the new one");
    writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 62))));
    runModule();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(62, decode(deviceRecv()).request_id, "control: the new link's frame is answered");
}

/// Counts what module dispatch hands it, every port; created before kpModule is recreated, so dispatched before it.
class DispatchSpy : public MeshModule
{
  public:
    DispatchSpy() : MeshModule("kynoplanDispatchSpy") {}
    bool wantPacket(const meshtastic_MeshPacket *) override { return true; }
    ProcessMessage handleReceived(const meshtastic_MeshPacket &mp) override
    {
        ports.push_back((uint32_t)mp.decoded.portnum);
        return ProcessMessage::CONTINUE;
    }
    size_t count(uint32_t port) const { return (size_t)std::count(ports.begin(), ports.end(), port); }
    std::vector<uint32_t> ports;
};

/// kpModule again, after every module created so far (MeshModule dispatch runs in creation order), with the link up.
static void recreateModuleLast()
{
    delete kpModule;
    kpModule = new KynoPlanGnssModule(*storage);
    TEST_ASSERT_TRUE(kpModule->start());
    routingModuleLast();
    physicalConnect();
    connectPhone(*ble);
    kynoFrames.clear();
    meshFrames.clear();
    queueStatuses.clear();
}

// E-02 / V-21 (review #4 IMP-406): an accepted port-300 BLE frame went on from the MeshService tap through sendToMesh(),
// the Router and module dispatch, where every module with a broad wantPacket() saw the client's KynoPlan frame (only
// the KynoPlan module's own STOP and the Router guards kept it from the rest). Under test: MeshService::handleToRadio()
// returns after the tap with the one QueueStatus SPEC 3.10 promises (OK, a fresh packet id for an id-0 write). A spy
// dispatched before the KynoPlan module never sees it, the frame is still answered. Control: an ordinary port still
// reaches the spy with its own QueueStatus. Kills an accepted frame handed on to the Router, a missing or doubled
// QueueStatus, and a QueueStatus with packet id 0.
void test_accepted_port300_frame_goes_no_further_than_the_tap(void)
{
    std::unique_ptr<DispatchSpy> spy(new DispatchSpy());
    recreateModuleLast();
    writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 71))));
    runModule();
    pump(*ble);
    TEST_ASSERT_EQUAL_size_t_MESSAGE(0, spy->count(300), "module dispatch saw the client's port-300 frame");
    TEST_ASSERT_EQUAL_size_t_MESSAGE(1, kynoFrames.size(), "the frame is answered");
    TEST_ASSERT_EQUAL_UINT32(71, decode(kynoFrames[0]).request_id);
    TEST_ASSERT_EQUAL_size_t_MESSAGE(1, queueStatuses.size(), "one QueueStatus per client packet");
    TEST_ASSERT_EQUAL_INT(ERRNO_OK, queueStatuses[0].res);
    TEST_ASSERT_NOT_EQUAL_UINT32(0, queueStatuses[0].mesh_packet_id);

    queueStatuses.clear();
    meshtastic_MeshPacket text = port300Packet(Bytes{'h', 'i'}, meshtastic_PortNum_TEXT_MESSAGE_APP);
    text.id = 0x7a0001;
    writePacket(*ble, text);
    pump(*ble);
    TEST_ASSERT_EQUAL_size_t_MESSAGE(1, spy->count(meshtastic_PortNum_TEXT_MESSAGE_APP), "control: an ordinary port");
    TEST_ASSERT_EQUAL_size_t(1, queueStatuses.size());
    TEST_ASSERT_EQUAL_UINT32(0x7a0001, queueStatuses[0].mesh_packet_id);
}

// V-22 (review #4 IMP-407): availability() reports REBROADCAST_MODE for the rebroadcast modes whose Router port filter
// drops private ports (shouldIgnoreNonstandardPorts in Router.cpp), a second copy of that rule. Under test, for every
// RebroadcastMode from _MIN to _MAX (a new mode also trips the static_assert beside availability()): Capabilities
// report REBROADCAST_MODE exactly when the Router, in the same mode, drops a known node's port-301 broadcast while it
// delivers the same packet on a core port. Kills the two predicates drifting apart.
void test_availability_matches_the_router_port_filter_in_every_mode(void)
{
    std::unique_ptr<DispatchSpy> spy(new DispatchSpy());
    recreateModuleLast();
    mockNodeDB->addNode(REMOTE_NODE);
    mockNodeDB->markHasUser(REMOTE_NODE);
    enrolledClient(false);
    PacketId id = 0x7b0001;
    uint32_t rid = 90;
    size_t privateDropped = 0;
    for (int m = _meshtastic_Config_DeviceConfig_RebroadcastMode_MIN; m <= _meshtastic_Config_DeviceConfig_RebroadcastMode_MAX;
         m++) {
        const auto mode = (meshtastic_Config_DeviceConfig_RebroadcastMode)m;
        config.device.rebroadcast_mode = mode;
        spy->ports.clear();
        for (uint32_t port : {(uint32_t)KYNOPLAN_GNSS_PORTNUM + 1, (uint32_t)meshtastic_PortNum_TEXT_MESSAGE_APP}) {
            meshtastic_MeshPacket heard = makeDecoded(REMOTE_NODE, NODENUM_BROADCAST, (meshtastic_PortNum)port, SMALL_PAYLOAD);
            heard.id = id++;
            heard.hop_limit = heard.hop_start = 3;
            heard.transport_mechanism = meshtastic_MeshPacket_TransportMechanism_TRANSPORT_LORA;
            runPipelineIngress(channelEncode(heard));
        }
        drainPhoneQueue();
        TEST_ASSERT_EQUAL_size_t_MESSAGE(1, spy->count(meshtastic_PortNum_TEXT_MESSAGE_APP), modeName(mode));
        const bool routerDrops = spy->count(KYNOPLAN_GNSS_PORTNUM + 1) == 0;
        privateDropped += routerDrops;
        const kptest::Frame caps = client->request(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, rid++));
        TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_capabilities_tag, caps.which_body);
        const bool reportsMode =
            caps.body.capabilities.availability == kynoplan_gnss_v1_Availability_AVAILABILITY_REBROADCAST_MODE;
        TEST_ASSERT_EQUAL_MESSAGE(routerDrops, reportsMode, modeName(mode));
    }
    TEST_ASSERT_EQUAL_size_t_MESSAGE(1, privateDropped, "test premise: one mode drops private ports");
}

static KynoPlanGnssModule::RunPoint injectAt;
static void (*injectWork)() = nullptr;

static void injectAtRunPoint(KynoPlanGnssModule::RunPoint point)
{
    if (point != injectAt || !injectWork)
        return;
    injectWork();
    injectWork = nullptr; // once
}

/// One scheduler run of the idle module with `work` done by "another task" at `point`; true if it is due again at once.
static bool dueAfterRunWith(KynoPlanGnssModule::RunPoint point, void (*work)())
{
    kpModule->runThreadForTest();
    TEST_ASSERT_TRUE_MESSAGE(kpModule->dueInForTest() > 1000, "test premise: an idle module sleeps (10 s poll)");
    injectAt = point;
    injectWork = work;
    KynoPlanGnssModule::runPointForTest_ = injectAtRunPoint;
    kpModule->runThreadForTest();
    KynoPlanGnssModule::runPointForTest_ = nullptr;
    TEST_ASSERT_NULL_MESSAGE(injectWork, "test premise: the injection ran");
    const bool due = kpModule->dueInForTest() <= 0;
    runModule();
    pump(*ble);
    kynoFrames.clear();
    return due;
}

static void bleFrameArrives()
{
    writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 71))));
}

static void bleConfigRestarts()
{
    wantConfig(*ble);
}

// Review DEF-102 (TEST-103): a BLE-task frame or link event lands while runOnce() runs, either before it sets its next
// due time (the wake's interval 0 is then overwritten, so runOnce() must see the work itself) or after its last look
// (run() must keep the wake's interval 0: runOnce() returns RUN_SAME). In every case the module is due at once, never
// left on its 10 s idle poll (beyond the 2 s request timeout). Driven through OSThread::run(), as the scheduler does.
void test_cross_task_wake_during_run_is_never_lost(void)
{
    using RP = KynoPlanGnssModule::RunPoint;
    TEST_ASSERT_TRUE_MESSAGE(dueAfterRunWith(RP::BEFORE_SCHEDULE, bleFrameArrives), "frame before the schedule");
    TEST_ASSERT_TRUE_MESSAGE(dueAfterRunWith(RP::BEFORE_SCHEDULE, bleConfigRestarts), "link event before the schedule");
    TEST_ASSERT_TRUE_MESSAGE(dueAfterRunWith(RP::AFTER_RECHECK, bleFrameArrives), "frame after the last look");
    TEST_ASSERT_TRUE_MESSAGE(dueAfterRunWith(RP::AFTER_RECHECK, bleConfigRestarts), "link event after the last look");
}

/// A second enrolled phone, so a revoke_all_others of the session's client really removes a slot (a durable write).
static void enrollAnotherPhone()
{
    KpClient other(deviceSend, deviceRecv);
    EnrollmentSlot s = {};
    memcpy(s.clientPublicKey, other.key.pub, 65);
    memcpy(s.keyId, other.key.keyId, 8);
    TEST_ASSERT_EQUAL(EnrollResult::OK, kpModule->storeForTest().addSlot(s, false));
}

static SecureMessage revokeAllOthers()
{
    SecureMessage m = client->msgOf(kynoplan_gnss_v1_SecureMessage_revoke_enrollment_tag);
    m.body.revoke_enrollment.revoke_all_others = true;
    return m;
}

// Review DEF-403 / TEST-403, SPEC 9.3: a frame whose durable write holds the main loop (here 2 200 ms of flash on a
// stream whose last epoch is 900 ms old) must not make the poll() that follows it report RECEIVER_SILENT: the GPS
// thread could not drain the epoch that arrived meanwhile. That poll defers the judgement (no heartbeat produced, the
// stream's seq unchanged); the next pass judges again, and with still no epoch (3 100 ms) the real silence yields the
// heartbeat at the next seq. Regressions: the heartbeat produced right after the held loop (a false SILENT, its seq
// burnt), or a deferral that swallows the real silence.
void test_slow_frame_defers_the_silence_judgement_one_pass(void)
{
    enrolledClient();
    enrollAnotherPhone();
    startStream();
    feedEpoch(0);
    runModule();
    const Sample first = expectSample(client->open(deviceRecv()));
    const kynoplan::Stream &st = kpModule->engineForTest().stream();
    const uint32_t dueAt900 = RECEIVER_SILENT_MS + 1 - 900;
    const uint32_t due = st.msUntilSilence((uint32_t)Time::getMillisMonotonic());
    TEST_ASSERT_TRUE_MESSAGE(due > dueAt900, "test premise: the last epoch is less than 900 ms old");
    Time::advanceTestMillis(due - dueAt900);
    TEST_ASSERT_EQUAL_UINT32(dueAt900, st.msUntilSilence((uint32_t)Time::getMillisMonotonic()));

    storage->writeHoldsMs = 2200;
    client->sendSecure(revokeAllOthers()); // one runOnce(): the frame, then the poll
    storage->writeHoldsMs = 0;
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, kpModule->storeForTest().slotsUsed(), "test premise: the write happened");
    TEST_ASSERT_FALSE_MESSAGE(st.hasPending(), "no heartbeat produced right after the held loop");
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_ack_tag, client->open(deviceRecv()).which_body);
    expectNoKynoFrame("no RECEIVER_SILENT sample after the held loop");

    kpModule->runOnceForTest(); // the next pass, still no epoch
    const Sample hb = expectSample(client->open(deviceRecv()));
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_RECEIVER_SILENT, hb.kind);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(first.seq + 1, hb.seq, "the deferred poll burnt no seq");
}

// Review RISK-405: a frame that held the main loop (>= 50 ms; here a 2 200 ms write) spaces the next queued frame by
// as long as it held, instead of the module running again at once: driven through OSThread::run() as the scheduler
// does, the module is due again 2 200 ms later with the second frame still queued, handles it then and not 1 ms
// earlier, and answers both in order (no refusal, nothing contract-visible). Regression: one expensive frame after
// another monopolising the loop (GPS drain, mesh, other threads starved).
void test_slow_frame_spaces_the_next_frame_by_its_cost(void)
{
    enrolledClient();
    enrollAnotherPhone();
    storage->writeHoldsMs = 2200;
    writePacket(*ble, port300Packet(client->seal(revokeAllOthers())));
    writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 72))));
    TEST_ASSERT_EQUAL_UINT32(2, kpModule->mailboxDepthForTest());
    kpModule->runThreadForTest();
    storage->writeHoldsMs = 0;
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, kpModule->storeForTest().slotsUsed(), "test premise: the slow write happened");
    TEST_ASSERT_EQUAL_UINT32(1, kpModule->mailboxDepthForTest());
    TEST_ASSERT_EQUAL_INT_MESSAGE(2200, kpModule->dueInForTest(), "due again as long after as the frame held the loop");

    Time::advanceTestMillis(2199);
    kpModule->runThreadForTest();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1, kpModule->mailboxDepthForTest(), "not 1 ms early");
    Time::advanceTestMillis(1);
    kpModule->runThreadForTest();
    TEST_ASSERT_EQUAL_UINT32(0, kpModule->mailboxDepthForTest());
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_ack_tag, client->open(deviceRecv()).which_body);
    TEST_ASSERT_EQUAL_UINT32(72, decode(deviceRecv()).request_id);
}

static void phoneReadsEmpty()
{
    TEST_ASSERT_FALSE(readNextKyno(*ble));
}

// The delivery a drain-then-drop waits for (the client's empty FromRadio read, BLE task) can land while runOnce() runs,
// after serviceDrop() looked and before it sets its next due time: takeForPhone()'s wake() is then overwritten by the
// grace's due time. runOnce() must see the delivered drop itself and run again at once, not up to 1 s later. Driven
// through OSThread::run(). Kills a workPending() that does not count a delivered drop.
void test_drop_delivered_during_run_is_not_rescheduled_away(void)
{
    twoUnreadAnswers();
    kpModule->linkControl().requestDrop();
    kpModule->runThreadForTest();
    TEST_ASSERT_TRUE(readNextKyno(*ble));
    TEST_ASSERT_TRUE(readNextKyno(*ble));
    kpModule->runThreadForTest();
    expectPhysicalDrops(0, "not delivered yet");
    TEST_ASSERT_TRUE_MESSAGE(kpModule->dueInForTest() > 0, "test premise: the module waits on the grace");
    injectAt = KynoPlanGnssModule::RunPoint::BEFORE_SCHEDULE;
    injectWork = phoneReadsEmpty;
    KynoPlanGnssModule::runPointForTest_ = injectAtRunPoint;
    kpModule->runThreadForTest();
    KynoPlanGnssModule::runPointForTest_ = nullptr;
    TEST_ASSERT_NULL_MESSAGE(injectWork, "test premise: the empty read ran inside runOnce()");
    expectPhysicalDrops(0, "the drop runs on the next pass");
    TEST_ASSERT_TRUE_MESSAGE(kpModule->dueInForTest() <= 0, "due at once, not at the grace end");
    kpModule->runThreadForTest();
    expectPhysicalDrops(1, "delivered: dropped");
}

// Pinned bound (plan 1.2 item 10, side queue depth 3 < mailbox 4): requests the main loop answers faster than the
// client reads fill the side queue and no further; a response that does not fit is not sent (the client's request
// times out and it retries, SPEC 3.7) and never displaces a queued one. Four pipelined GetCapabilities: the first three
// are answered in order, the fourth is not. A sample and STOPPED left unread at a close reach no later client.
void test_pipelined_requests_beyond_the_side_queue_are_not_answered(void)
{
    for (uint32_t rid = 81; rid < 81 + INGRESS_MAILBOX_SLOTS; rid++)
        writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, rid))));
    runModule();
    TEST_ASSERT_EQUAL_UINT32(PHONE_SIDE_QUEUE_SLOTS, kpModule->sideQueueDepthForTest());
    pump(*ble);
    TEST_ASSERT_EQUAL(PHONE_SIDE_QUEUE_SLOTS, kynoFrames.size());
    for (size_t i = 0; i < kynoFrames.size(); i++)
        TEST_ASSERT_EQUAL_UINT32(81 + i, decode(kynoFrames[i]).request_id);
    kynoFrames.clear();

    enrolledClient();
    startStream();
    feedEpoch();
    runModule(); // the sample is queued, unread
    client->sendSecure(client->msgOf(kynoplan_gnss_v1_SecureMessage_stop_stream_tag));
    TEST_ASSERT_EQUAL_UINT32(2, kpModule->sideQueueDepthForTest());
    disconnectPhone(*ble);
    TestPhone &next = newExtraPhone(true);
    connectPhone(next);
    TEST_ASSERT_EQUAL_MESSAGE(0, kynoFrames.size(), "nothing the old client left unread");
}

// Review TEST-102: the mailbox refuses an oversized frame and a fifth frame while four wait; through the module the
// fifth is counted in fullDrops and never answered, the four are.
void test_mailbox_full_and_oversize(void)
{
    IngressMailbox box;
    uint8_t big[MAX_FRAME_BYTES + 1] = {};
    TEST_ASSERT_FALSE_MESSAGE(box.push(big, sizeof(big), 1, 1), "oversized");
    for (size_t i = 0; i < INGRESS_MAILBOX_SLOTS; i++)
        TEST_ASSERT_TRUE(box.push(big, MAX_FRAME_BYTES, 1, 1));
    TEST_ASSERT_FALSE_MESSAGE(box.push(big, 1, 1, 1), "full");
    TEST_ASSERT_EQUAL_UINT32(INGRESS_MAILBOX_SLOTS, box.size());
    IngressMailbox::Frame f;
    TEST_ASSERT_TRUE(box.pop(f));
    TEST_ASSERT_EQUAL_UINT8(MAX_FRAME_BYTES, f.len);
    TEST_ASSERT_TRUE(box.push(big, 1, 1, 1)); // room again

    for (uint32_t i = 0; i <= INGRESS_MAILBOX_SLOTS; i++)
        writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 90 + i))));
    TEST_ASSERT_EQUAL_UINT32(1, kpModule->fullDropsForTest());
    for (size_t i = 0; i < INGRESS_MAILBOX_SLOTS; i++) { // the client reads between runs (the side queue holds 3)
        kpModule->runOnceForTest();
        pump(*ble);
    }
    TEST_ASSERT_EQUAL_UINT32(0, kpModule->mailboxDepthForTest());
    TEST_ASSERT_EQUAL(INGRESS_MAILBOX_SLOTS, kynoFrames.size());
    for (size_t i = 0; i < kynoFrames.size(); i++)
        TEST_ASSERT_EQUAL_UINT32(90 + i, decode(kynoFrames[i]).request_id);
}

// Review TEST-101: setupKynoPlanGnss(), as Modules.cpp calls it, creates one healthy module on the default storage
// (an identity generated into the sandbox's /prefs) and is a no-op when called again; with RoutingModule created after
// it, as Modules.cpp does, the BLE client's GetCapabilities is answered AVAILABLE.
void test_setup_registers_one_healthy_module(void)
{
    delete kpModule; // the suite's own instance
    kpModule = nullptr;
    removeDefaultStore = true;
    setupKynoPlanGnss();
    TEST_ASSERT_NOT_NULL(kynoplanGnssModule);
    kpModule = kynoplanGnssModule;
    setupKynoPlanGnss();
    TEST_ASSERT_EQUAL_PTR_MESSAGE(kpModule, kynoplanGnssModule, "a second call creates nothing");
    TEST_ASSERT_TRUE(kpModule->markersOkForTest());
    TEST_ASSERT_TRUE(kpModule->storeForTest().hasIdentity());
    routingModuleLast();
    physicalConnect();
    connectPhone(*ble);
    client.reset(new KpClient(deviceSend, deviceRecv));
    kptest::Frame caps = client->request(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 43));
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_Availability_AVAILABILITY_AVAILABLE, caps.body.capabilities.availability);
}

// S6b: linkControl() reads the peer through the BLE stack the module was given (BondIdentity.h over Bluefruit on the
// X1): the released identity reaches the RPA resolution, the bond is read at the HOLD, and without a stack every peer
// is unresolved. Kills an adapter that ignores `released` or the stack (test_kynoplan_v1_glue covers the matching).
void test_link_control_reads_the_peer_through_the_injected_stack(void)
{
    struct OneBond : kynoplan::BleBondAccess {
        kynoplan::BleAddress shown;
        int resolves_ = 0;
        int loads = 0;
        bool peerAddress(kynoplan::BleAddress &out) override
        {
            out = shown;
            return true;
        }
        bool resolves(const kynoplan::BleAddress &, const uint8_t irk[kynoplan::BLE_IRK_BYTES]) override
        {
            resolves_++;
            return irk[0] == 0x77;
        }
        bool loadPeerId(const kynoplan::BleAddress &, kynoplan::BleAddress &identity,
                        uint8_t irk[kynoplan::BLE_IRK_BYTES]) override
        {
            loads++;
            identity.type = kynoplan::BLE_ADDRESS_PUBLIC;
            memset(identity.addr, 0xa5, sizeof(identity.addr));
            memset(irk, 0x77, kynoplan::BLE_IRK_BYTES);
            return true;
        }
    } stack;
    stack.shown.type = kynoplan::BLE_ADDRESS_RANDOM_PRIVATE_RESOLVABLE;
    kynoplan::LinkControl &lc = kpModule->linkControl();
    kynoplan::PeerIdentity id;
    TEST_ASSERT_FALSE_MESSAGE(lc.bondedIdentityNow(id), "no stack: unresolved");
    KynoPlanGnssModule::bondAccessForTest_ = &stack;
    TEST_ASSERT_TRUE(lc.bondedIdentityNow(id));
    TEST_ASSERT_EQUAL_INT(1, stack.loads);
    TEST_ASSERT_EQUAL_UINT(kynoplan::PEER_IDENTITY_WITH_IRK_BYTES, id.len);
    kynoplan::PeerIdentity again;
    TEST_ASSERT_FALSE_MESSAGE(lc.peerIdentityAtConnect(nullptr, again), "an RPA with nothing released");
    TEST_ASSERT_TRUE(lc.peerIdentityAtConnect(&id, again));
    TEST_ASSERT_EQUAL_INT(1, stack.resolves_);
    TEST_ASSERT_TRUE(again.sameAs(id));
}

// ---- S7 integration: end to end over the real PhoneAPI pair, factory reset over BLE admin, PRIV-1 log capture

/// While set, every captured log byte checks whether linkLock is held at that moment (tearDown clears it).
static bool probeLinkLockInLog = false;
static uint32_t logBytesUnderLinkLock = 0;

/// The debug log as the console prints it, while a case captures it (tearDown stops a capture a failure left behind).
class LogSink : public Print
{
  public:
    size_t write(uint8_t c) override
    {
        if (probeLinkLockInLog && kpModule && kpModule->linkLockHeldForTest())
            logBytesUnderLinkLock++;
        text.push_back((char)c);
        return 1;
    }
    std::string text;
};
static LogSink *logSink = nullptr;
static portduino_log_level savedLogLevel = level_debug;

// A kpRx write refused for the MTU or the CCCD is dropped without an answer, so the periodic drop line of the DIAG log is
// the only trace of it. Kills gattRefused left out of the line or of the count that triggers it.
void test_refused_kprx_writes_are_in_the_drop_log(void)
{
    runModule();
    Time::advanceTestMillis(61000); // past the line's interval
    const uint8_t frame[] = {1};
    kynoplanGnssOnGattWrite(frame, sizeof(frame), 23, true);
    startLogCapture();
    kpModule->runOnceForTest();
    const std::string log = stopLogCapture();
    TEST_ASSERT_EQUAL_UINT32(1, kpModule->gattRefusedForTest());
    TEST_ASSERT_EQUAL((KYNOPLAN_GNSS_DIAG != 0), log.find("kpRx refused 1)") != std::string::npos);
}

static void startLogCapture()
{
    logSink = new LogSink();
    savedLogLevel = portduino_config.logoutputlevel;
    portduino_config.logoutputlevel = level_debug; // the KYNOPLAN_GNSS_DIAG lines are LOG_DEBUG
    console->setDestination(logSink);
}

static std::string stopLogCapture()
{
    if (!logSink)
        return "";
    console->setDestination(&Serial);
    portduino_config.logoutputlevel = savedLogLevel;
    std::string text = logSink->text;
    delete logSink;
    logSink = nullptr;
    return text;
}

/// A phone as the BLE stack knows it once bonded: its identity address and IRK.
struct E2ePhone {
    kynoplan::BleAddress identity;
    uint8_t irk[kynoplan::BLE_IRK_BYTES];
};

static E2ePhone e2ePhone(uint8_t seed)
{
    E2ePhone p;
    p.identity.type = kynoplan::BLE_ADDRESS_PUBLIC;
    for (size_t i = 0; i < kynoplan::BLE_ADDRESS_BYTES; i++)
        p.identity.addr[i] = (uint8_t)(seed * 7 + i * 29 + 3);
    for (size_t i = 0; i < kynoplan::BLE_IRK_BYTES; i++)
        p.irk[i] = (uint8_t)(seed ^ (i * 53 + 17));
    return p;
}

/// The Bluefruit stack as Android meets it: each connection shows a fresh RPA; a bonded phone's RPA resolves only with
/// its own IRK and its bond holds its identity; `phone` null is a stranger on an unbonded RPA.
struct E2eStack : kynoplan::BleBondAccess {
    const E2ePhone *phone = nullptr;
    kynoplan::BleAddress rpa;
    std::vector<kynoplan::BleAddress> shown; // every RPA of the run (PRIV-1 needles)
    void nextConnection(const E2ePhone *p, uint8_t seed)
    {
        phone = p;
        rpa.type = kynoplan::BLE_ADDRESS_RANDOM_PRIVATE_RESOLVABLE;
        for (size_t i = 0; i < kynoplan::BLE_ADDRESS_BYTES; i++)
            rpa.addr[i] = (uint8_t)(0x40 | ((seed * 11 + i * 23) & 0x3f));
        shown.push_back(rpa);
    }
    bool peerAddress(kynoplan::BleAddress &out) override
    {
        out = rpa;
        return true;
    }
    bool resolves(const kynoplan::BleAddress &, const uint8_t irk[kynoplan::BLE_IRK_BYTES]) override
    {
        return phone && memcmp(irk, phone->irk, kynoplan::BLE_IRK_BYTES) == 0;
    }
    bool loadPeerId(const kynoplan::BleAddress &, kynoplan::BleAddress &identity, uint8_t irk[kynoplan::BLE_IRK_BYTES]) override
    {
        if (!phone)
            return false;
        identity = phone->identity;
        memcpy(irk, phone->irk, kynoplan::BLE_IRK_BYTES);
        return true;
    }
};

static E2eStack *e2eStack = nullptr;
static uint8_t e2eConnSeed = 0;

/// The current BLE link ends physically (the phone went away, or the device dropped it), then `p` connects
/// (CONNECTED, want_config) and the main loop sees the CONNECTED.
static void reconnectAs(const E2ePhone *p)
{
    physicalDisconnect();
    runModule();
    e2eStack->nextConnection(p, ++e2eConnSeed);
    physicalConnect();
    connectPhone(*ble);
    runModule();
    kynoFrames.clear();
}

/// A HOLD on the user button at the test clock: press, the tick 1 s later, release (10 ms after the tick, confirmed by
/// the released sample RELEASE_DEBOUNCE_MS later). True if any sample was owned.
static bool holdButton()
{
    Time::advanceTestMillis(10);
    bool owned = kynoplanGnssOnButton(true, Time::getMillis());
    Time::advanceTestMillis(HOLD_TICK_MS);
    owned = kynoplanGnssOnButton(true, Time::getMillis()) || owned;
    Time::advanceTestMillis(10);
    owned = kynoplanGnssOnButton(false, Time::getMillis()) || owned;
    Time::advanceTestMillis(RELEASE_DEBOUNCE_MS);
    owned = kynoplanGnssOnButton(false, Time::getMillis()) || owned;
    return owned;
}

/// The byte strings no log line may carry (PRIV-1), by name.
struct Needles {
    std::vector<std::pair<std::string, Bytes>> items;
    void add(const std::string &name, const uint8_t *p, size_t n) { items.emplace_back(name, Bytes(p, p + n)); }
};

/// One enrollment over the BLE link (SPEC 6.2 / 6.3): Begin, the Challenge's U signature verified against the device
/// key it carries (which the phone then pins), Proof, WAITING_FOR_HOLD, the HOLD, EnrollResult ok.
static void enrollOverBle(KpClient &cl, kynoplan_gnss_v1_EnrollmentMode mode, const char *label, uint8_t pinned[65],
                          Needles *needles)
{
    uint8_t nonce[16];
    for (uint8_t i = 0; i < 16; i++)
        nonce[i] = (uint8_t)(0x61 + i * 3 + (uint8_t)mode);
    kptest::Frame b = frameOf(kynoplan_gnss_v1_Frame_enroll_begin_tag, 31);
    b.body.enroll_begin.client_public_key.size = 65;
    memcpy(b.body.enroll_begin.client_public_key.bytes, cl.key.pub, 65);
    b.body.enroll_begin.client_nonce.size = 16;
    memcpy(b.body.enroll_begin.client_nonce.bytes, nonce, 16);
    strcpy(b.body.enroll_begin.label, label);
    b.body.enroll_begin.mode = mode;
    kptest::Frame r = cl.request(b);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_Frame_enroll_challenge_tag, r.which_body, "EnrollChallenge");
    const kynoplan_gnss_v1_EnrollChallenge c = r.body.enroll_challenge;
    uint8_t u[ENROLL_TRANSCRIPT_MAX_BYTES];
    const size_t uLen = enrollTranscript(PROTOCOL_VERSION, c.transaction_id, (uint8_t)mode, nodeDB->getNodeNum(),
                                         myNodeInfo.device_id.bytes, c.device_identity_key.bytes, c.device_nonce.bytes,
                                         cl.key.pub, nonce, (const uint8_t *)label, strlen(label), u);
    uint8_t m[ENROLL_CLIENT_MESSAGE_MAX_BYTES];
    size_t n = enrollDeviceMessage(u, uLen, m);
    TEST_ASSERT_TRUE_MESSAGE(crypto::ecdsaVerify(c.device_identity_key.bytes, m, n, c.device_signature.bytes),
                             "the Challenge is signed over U by the key it carries");
    memcpy(pinned, c.device_identity_key.bytes, 65);
    kptest::Frame p = frameOf(kynoplan_gnss_v1_Frame_enroll_proof_tag, 32);
    p.body.enroll_proof.transaction_id = c.transaction_id;
    p.body.enroll_proof.client_signature.size = 64;
    n = enrollClientMessage(u, uLen, c.device_signature.bytes, m);
    TEST_ASSERT_TRUE(crypto::ecdsaSign(cl.key.priv, cl.key.pub, m, n, p.body.enroll_proof.client_signature.bytes));
    r = cl.request(p);
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_enroll_status_tag, r.which_body);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_EnrollState_ENROLL_STATE_WAITING_FOR_HOLD, r.body.enroll_status.state);
    TEST_ASSERT_TRUE_MESSAGE(holdButton(), "the established transaction owns the HOLD");
    runModule();
    r = decode(deviceRecv());
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_enroll_result_tag, r.which_body);
    TEST_ASSERT_TRUE_MESSAGE(r.body.enroll_result.ok, "the HOLD committed the enrollment");
    TEST_ASSERT_EQUAL_MEMORY(cl.key.keyId, r.body.enroll_result.key_id.bytes, 8);
    TEST_ASSERT_FALSE_MESSAGE(kpModule->linkDroppedForTest(), "a commit never releases the link");
    if (needles) {
        needles->add(std::string("U ") + label, u, uLen);
        needles->add(std::string("label ") + label, (const uint8_t *)label, strlen(label));
    }
}

/// A ClientHello naming `cl`'s key, sent without waiting for an answer.
static void sendHelloNoAnswer(KpClient &cl)
{
    kptest::Frame f = frameOf(kynoplan_gnss_v1_Frame_client_hello_tag, 77);
    auto &h = f.body.client_hello;
    h.key_id.size = 8;
    memcpy(h.key_id.bytes, cl.key.keyId, 8);
    h.client_ephemeral_key.size = 65;
    memcpy(h.client_ephemeral_key.bytes, cl.key.pub, 65); // any valid point
    h.client_nonce.size = 16;
    memset(h.client_nonce.bytes, 0x2d, 16);
    h.client_version_max = PROTOCOL_VERSION;
    deviceSend(encode(f));
}

static TestPhone *e2eSerial = nullptr;

/// Port 300 never reaches the serial PhoneAPI: whatever it reads now holds no port-300 frame.
static void serialSeesNoPort300(const char *when)
{
    const size_t before = kynoFrames.size();
    pump(*e2eSerial);
    TEST_ASSERT_EQUAL_MESSAGE(before, kynoFrames.size(), when);
}

/// The v1 lifecycle end to end on one X1 through the real BLE PhoneAPI (a serial PhoneAPI connected alongside):
/// INITIAL of A, ADD_PHONE of B, A's handshake against the pinned device key, a stream with samples, a HOLD ignored
/// while it runs, StopStream, the releasing HOLD (SessionEnded{RELEASED_BY_BUTTON}, drain-then-drop), B admitted inside
/// the window, a stranger dropped at +30 000, A refused by peer and by key inside the window, A back after it. Fills
/// `needles` with the run's identifiers when given.
static void runEndToEnd(Needles *needles)
{
    static const uint8_t HWID[16] = {0x9c, 0x31, 0xe7, 0x05, 0xb8, 0x6a, 0xd2, 0x4f,
                                     0x13, 0x8e, 0x77, 0xc0, 0x2b, 0xf4, 0x59, 0xa6};
    const meshtastic_MyNodeInfo_device_id_t savedId = myNodeInfo.device_id;
    myNodeInfo.device_id.size = 16;
    memcpy(myNodeInfo.device_id.bytes, HWID, 16);
    static E2eStack stack;
    stack = E2eStack();
    e2eStack = &stack;
    KynoPlanGnssModule::bondAccessForTest_ = &stack;
    const E2ePhone phoneA = e2ePhone(0xa3), phoneB = e2ePhone(0xb7);
    e2eSerial = &newExtraPhone(false);
    connectPhone(*e2eSerial);
    pipelineService->sendToPhone(meshPacketForPhone(0x5200));
    pump(*e2eSerial);
    TEST_ASSERT_EQUAL_MESSAGE(1, meshFrames.size(), "control: the serial PhoneAPI reads mesh packets");
    meshFrames.clear();
    pipelineRadio->reset();
    std::unique_ptr<KpClient> b(new KpClient(deviceSend, deviceRecv));
    client.reset(new KpClient(deviceSend, deviceRecv)); // phone A
    uint8_t pinA[65], pinB[65];

    // INITIAL over BLE (A), then ADD_PHONE (B) on B's own link.
    reconnectAs(&phoneA);
    enrollOverBle(*client, kynoplan_gnss_v1_EnrollmentMode_ENROLLMENT_MODE_INITIAL, "kp7Q-lbl", pinA, needles);
    serialSeesNoPort300("enrollment of A");
    reconnectAs(&phoneB);
    enrollOverBle(*b, kynoplan_gnss_v1_EnrollmentMode_ENROLLMENT_MODE_ADD_PHONE, "kp9R-lbl", pinB, needles);
    TEST_ASSERT_EQUAL_MEMORY_MESSAGE(pinA, pinB, 65, "both phones pinned the same device key");
    TEST_ASSERT_EQUAL_UINT32(2, kpModule->storeForTest().slotsUsed());

    // A: handshake against the pinned key, stream, a HOLD ignored while it runs, StopStream.
    reconnectAs(&phoneA);
    client->connect(pinA);
    startStream();
    feedEpoch();
    runModule();
    TEST_ASSERT_EQUAL_UINT32(1, expectSample(client->open(deviceRecv())).seq);
    TEST_ASSERT_FALSE_MESSAGE(holdButton(), "a HOLD during a stream is not owned");
    runModule();
    TEST_ASSERT_FALSE_MESSAGE(kpModule->linkDroppedForTest(), "rule 2: the HOLD is ignored while streaming");
    TEST_ASSERT_FALSE(kpModule->engineForTest().linkPolicyForTest().windowOpen());
    feedEpoch();
    runModule();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(2, expectSample(client->open(deviceRecv())).seq, "the stream runs on");
    SecureMessage st = client->secureRequest(client->msgOf(kynoplan_gnss_v1_SecureMessage_stop_stream_tag));
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_stream_status_tag, st.which_body);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_StreamState_STREAM_STATE_STOPPED, st.body.stream_status.state);
    serialSeesNoPort300("A's session");

    // The releasing HOLD: SessionEnded{RELEASED_BY_BUTTON} drains, then the link drops.
    const uint32_t dropsBefore = KynoPlanGnssModule::physicalDropsForTest_;
    TEST_ASSERT_FALSE(holdButton());
    const uint32_t tHold = Time::getMillis(); // holdButton()'s confirmed release, where the HOLD acts
    TEST_ASSERT_TRUE_MESSAGE(kpModule->linkDroppedForTest(), "rule 3: the HOLD releases A's link");
    runModule();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(dropsBefore, KynoPlanGnssModule::physicalDropsForTest_, "drain first");
    SecureMessage ended = client->open(deviceRecv());
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_session_ended_tag, ended.which_body);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_SessionEndReason_SESSION_END_REASON_RELEASED_BY_BUTTON, ended.body.session_ended.reason);
    runModule();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(dropsBefore + 1, KynoPlanGnssModule::physicalDropsForTest_, "then dropped");
    TEST_ASSERT_EQUAL_UINT32(tHold + RELEASE_WINDOW_MS, kpModule->engineForTest().linkPolicyForTest().windowUntilMs());

    // B inside the window: admitted by its ClientAuth, still up past its +30 000.
    Time::advanceTestMillis(2000);
    reconnectAs(&phoneB);
    b->connect(pinB);
    TEST_ASSERT_TRUE(kpModule->engineForTest().linkPolicyForTest().admitted());
    Time::advanceTestMillis(ADMISSION_MS / 2);
    b->secureRequest(b->msgOf(kynoplan_gnss_v1_SecureMessage_keep_alive_tag));
    Time::advanceTestMillis(ADMISSION_MS / 2 + 1);
    runModule();
    TEST_ASSERT_FALSE_MESSAGE(kpModule->linkDroppedForTest(), "B was admitted: no admission drop");
    TEST_ASSERT_EQUAL_UINT32(dropsBefore + 1, KynoPlanGnssModule::physicalDropsForTest_);
    SecureMessage ack = b->secureRequest(b->msgOf(kynoplan_gnss_v1_SecureMessage_keep_alive_tag));
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_SecureMessage_ack_tag, ack.which_body);

    // The window is enforced: a stranger that never authenticates is dropped at exactly +30 000.
    reconnectAs(nullptr);
    Time::advanceTestMillis(ADMISSION_MS - 1);
    runModule();
    TEST_ASSERT_FALSE_MESSAGE(kpModule->linkDroppedForTest(), "not before +30 000");
    Time::advanceTestMillis(1);
    runModule();
    TEST_ASSERT_TRUE_MESSAGE(kpModule->linkDroppedForTest(), "an unauthenticated link in the window drops at +30 000");
    TEST_ASSERT_EQUAL_UINT32(dropsBefore + 2, KynoPlanGnssModule::physicalDropsForTest_);

    // A inside the window: refused by peer (its fresh RPA resolves with the released IRK) ...
    reconnectAs(&phoneA);
    TEST_ASSERT_TRUE_MESSAGE(kpModule->linkDroppedForTest(), "A's peer is refused at CONNECTED");
    writePacket(*ble, port300Packet(encode(frameOf(kynoplan_gnss_v1_Frame_get_capabilities_tag, 52))));
    runModule();
    expectNoKynoFrame("nothing of A's refused link is answered");
    TEST_ASSERT_EQUAL_UINT32(dropsBefore + 3, KynoPlanGnssModule::physicalDropsForTest_);
    // ... and by key (on a link the stack cannot resolve): its ClientHello gets no answer, the link drops.
    reconnectAs(nullptr);
    TEST_ASSERT_FALSE(kpModule->linkDroppedForTest());
    sendHelloNoAnswer(*client);
    expectNoKynoFrame("a ClientHello naming the released key gets no DeviceChallenge and no Error");
    TEST_ASSERT_TRUE_MESSAGE(kpModule->linkDroppedForTest(), "the released key_id terminates the link");
    TEST_ASSERT_LESS_THAN_UINT32(tHold + RELEASE_WINDOW_MS, Time::getMillis());
    serialSeesNoPort300("the handover window");

    // After the window A is a phone like any other.
    Time::advanceTestMillis(tHold + RELEASE_WINDOW_MS - Time::getMillis());
    runModule();
    TEST_ASSERT_FALSE(kpModule->engineForTest().linkPolicyForTest().windowOpen());
    reconnectAs(&phoneA);
    TEST_ASSERT_FALSE(kpModule->linkDroppedForTest());
    client->connect(pinA);
    serialSeesNoPort300("the end");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, pipelineRadio->sendCalls, "port 300 never reaches LoRa (nothing was sent at all)");

    if (needles) {
        needles->add("hardware id", HWID, 8);
        needles->add("IRK A", phoneA.irk, sizeof(phoneA.irk));
        needles->add("IRK B", phoneB.irk, sizeof(phoneB.irk));
        needles->add("address A", phoneA.identity.addr, 6);
        needles->add("address B", phoneB.identity.addr, 6);
        for (size_t i = 0; i < stack.shown.size(); i++)
            needles->add("RPA " + std::to_string(i), stack.shown[i].addr, 6);
        needles->add("client key A", client->key.pub, 65);
        needles->add("client key B", b->key.pub, 65);
        needles->add("private key A", client->key.priv, 32);
        needles->add("private key B", b->key.priv, 32);
        needles->add("key_id A", client->key.keyId, 8);
        needles->add("key_id B", b->key.keyId, 8);
        needles->add("device identity key", pinA, 65);
        uint8_t devPriv[32];
        TEST_ASSERT_TRUE(kpModule->storeForTest().copyIdentityPrivate(devPriv));
        needles->add("device private key", devPriv, 32);
    }
    myNodeInfo.device_id = savedId;
}

// S7 end to end (plan section 2 row S7; SPEC 3.4, 6.2, 6.3, 7, 8.8, 9; ENR-1..4, REL-1..7, TR-2, LOCAL-1), through
// the real BLE PhoneAPI -> MeshService tap -> module path with a serial PhoneAPI connected alongside, the real
// crypto on both ends and the Bluefruit-like stack of E2eStack (fresh RPAs, IRK resolution, bonds): runEndToEnd(). Why:
// every stage suite pins one rule in isolation; this is the one place where they must compose - the device key a phone
// pins at INITIAL signs its later handshakes, rule 2 holds the HOLD back only while the stream runs, the release opens
// the window when the HOLD is let go, the window admits B and drops an unauthenticated link at +30 000 exactly, refuses
// A by its resolved RPA and by its key, and ends at +120 000; port 300 never reaches the serial PhoneAPI or the radio. Kills a
// window that is not enforced (no admission, no peer or key refusal), a HOLD that releases a streaming link, a release
// without SessionEnded or without the drain, a handshake that the pinned key does not verify, and any port-300 leak.
void test_e2e_enroll_handshake_stream_release_and_handover(void)
{
    runEndToEnd(nullptr);
}

static std::string hexOf(const uint8_t *p, size_t n, bool upper, const char *sep)
{
    std::string s;
    char b[4];
    for (size_t i = 0; i < n; i++) {
        snprintf(b, sizeof(b), upper ? "%02X" : "%02x", p[i]);
        if (i && sep)
            s += sep;
        s += b;
    }
    return s;
}

/// Fails if `log` carries the needle raw (whole), or any `window` consecutive bytes of it as hex (either case), or the
/// whole of it as colon- or space-separated hex.
static void expectNotInLog(const std::string &log, const std::string &name, const Bytes &v, size_t window)
{
    const std::string raw(v.begin(), v.end());
    TEST_ASSERT_TRUE_MESSAGE(log.find(raw) == std::string::npos, (name + " raw in the log").c_str());
    for (const char *sep : {":", " "})
        for (bool upper : {false, true})
            TEST_ASSERT_TRUE_MESSAGE(log.find(hexOf(v.data(), v.size(), upper, sep)) == std::string::npos,
                                     (name + " as separated hex in the log").c_str());
    for (size_t i = 0; i + window <= v.size(); i++)
        for (bool upper : {false, true})
            TEST_ASSERT_TRUE_MESSAGE(log.find(hexOf(v.data() + i, window, upper, nullptr)) == std::string::npos,
                                     (name + " (a window of it) as hex in the log").c_str());
}

// PRIV-1 (plan section 3; SPEC 13): with KYNOPLAN_GNSS_DIAG on (the X1 image and this env), the whole debug log of an
// enrollment (INITIAL and ADD_PHONE), a release and a handover (runEndToEnd()) carries none of: the hardware id, U, an
// IRK, a peer address (identity or RPA), a public, private or key_id value of either phone, the device identity key or
// its private key, a label - raw, as hex in either case (any 4 consecutive bytes), or as colon/space-separated hex. The
// positive control: the diagnostics did run (state transitions, release reasons, window open/close, drop reasons, the
// boot's InternalFS use, the HOLD's bond-read time), so the check is not vacuous. Kills a diagnostics line that prints
// any of these (hex dump of a key, the hwid or a peer address, a label) and diagnostics silently compiled out.
void test_priv1_diagnostics_never_log_identifiers(void)
{
    Needles needles;
    startLogCapture();
    TEST_ASSERT_TRUE_MESSAGE(kpModule->start(), "a boot's start (its InternalFS line) inside the capture");
    runEndToEnd(&needles);
    const std::string log = stopLogCapture();
    // The positive control: with KYNOPLAN_GNSS_DIAG the lines are there, without it (the release configuration,
    // coverage-kynoplan-nodiag) none is; the negative needles below hold either way.
    for (const char *line :
         {"KynoPlan GNSS: enrollment transaction challenged -> waiting_for_hold", "KynoPlan GNSS: enrollment committed",
          "KynoPlan GNSS: link hold ignored (stream running)", "KynoPlan GNSS: link session ended (released by button)",
          "KynoPlan GNSS: link drop link (released by button)", "KynoPlan GNSS: handover window open",
          "KynoPlan GNSS: BLE link drop due (frames delivered)", "KynoPlan GNSS: BLE link dropped",
          "KynoPlan GNSS: link drop link (admission timeout)", "KynoPlan GNSS: link drop link (released peer)",
          "KynoPlan GNSS: link drop link (released key_id)", "KynoPlan GNSS: handover window closed",
          "KynoPlan GNSS: link event connected", "KynoPlan GNSS: InternalFS ", "KynoPlan GNSS: bond read at the HOLD took "})
        TEST_ASSERT_TRUE_MESSAGE((log.find(line) != std::string::npos) == (KYNOPLAN_GNSS_DIAG != 0), line);
    TEST_ASSERT_GREATER_THAN_UINT(10, needles.items.size());
    // U embeds public fields (the node number 0x0a0a0a0a, logged by every stock node line, and the protocol version):
    // 8-byte windows for U; its identifying parts (hardware id, keys, label) are needles of their own at 4 bytes.
    for (const auto &n : needles.items)
        expectNotInLog(log, n.first, n.second, n.first.compare(0, 2, "U ") == 0 ? 8 : 4);
}

static bool linkLockHeldInDropHook = false;

// No log line while linkLock is held: with the log radio on, a log line waits for an HVC event that only the BLE
// task handles, and the BLE task may itself be waiting for linkLock in onBleLinkEvent(), so both would hang until the
// watchdog. Both outcomes of dropBleLink() run inside one capture: a drop cancelled because the link disconnected by
// itself (the test_drop_skips_a_link_that_already_disconnected sequence), then a drop of a new live link. The control:
// the drop hook, which runs under linkLock, sees the probe report it held, so the probe is not vacuous (a no-op lock
// would fail here). Both lines are there with KYNOPLAN_GNSS_DIAG and absent without it. Kills either DIAG line of
// dropBleLink() written inside the locked section.
void test_drop_logs_nothing_while_link_lock_is_held(void)
{
    linkLockHeldInDropHook = false;
    KynoPlanGnssModule::physicalDropForTest_ = [] { linkLockHeldInDropHook = kpModule->linkLockHeldForTest(); };
    logBytesUnderLinkLock = 0;
    probeLinkLockInLog = true;
    startLogCapture();

    runModule();
    twoUnreadAnswers();
    kpModule->linkControl().requestDrop();
    kpModule->runOnceForTest();
    kynoplanGnssOnBleLinkEvent(KynoplanBleLinkEvent::DISCONNECTED);
    kpModule->runOnceForTest();
    expectPhysicalDrops(0, "the link is already gone");

    physicalConnect();
    connectPhone(*ble);
    kpModule->runOnceForTest();
    kpModule->linkControl().requestDrop();
    kpModule->runOnceForTest();
    expectPhysicalDrops(1, "the new live link is dropped");

    probeLinkLockInLog = false;
    const std::string log = stopLogCapture();
    TEST_ASSERT_TRUE_MESSAGE(linkLockHeldInDropHook, "control: the probe sees linkLock held inside the drop");
    TEST_ASSERT_FALSE_MESSAGE(kpModule->linkLockHeldForTest(), "control: linkLock is free again");
    for (const char *line : {"KynoPlan GNSS: link drop cancelled, the link is already gone", "KynoPlan GNSS: BLE link dropped"})
        TEST_ASSERT_TRUE_MESSAGE((log.find(line) != std::string::npos) == (KYNOPLAN_GNSS_DIAG != 0), line);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, logBytesUnderLinkLock, "log bytes written while linkLock was held");
}

/// factory_reset_device as the KynoPlan or Meshtastic app sends it: an admin packet to this node over the BLE PhoneAPI
/// (AdminModule -> NodeDB::factoryReset(true) -> EnrollmentStore::onFactoryReset()), then the main loop runs.
static void adminFactoryResetOverBle()
{
    if (!adminModule)
        adminModule = new AdminModule();
    meshtastic_AdminMessage am = meshtastic_AdminMessage_init_zero;
    am.which_payload_variant = meshtastic_AdminMessage_factory_reset_device_tag;
    am.factory_reset_device = 1;
    meshtastic_MeshPacket p = meshtastic_MeshPacket_init_zero;
    p.to = LOCAL_NODE;
    p.id = 0x7a5e01;
    p.which_payload_variant = meshtastic_MeshPacket_decoded_tag;
    p.decoded.portnum = meshtastic_PortNum_ADMIN_APP;
    p.decoded.payload.size =
        pb_encode_to_bytes(p.decoded.payload.bytes, sizeof(p.decoded.payload.bytes), &meshtastic_AdminMessage_msg, &am);
    TEST_ASSERT_GREATER_THAN(0, p.decoded.payload.size);
    writePacket(*ble, p);
    TEST_ASSERT_TRUE_MESSAGE(kynoplan::EnrollmentStore::factoryResetLatched(), "the admin reset reached the store");
    runModule();
}

// SPEC 6.5 / RST through the real admin path: a factory_reset_device over the BLE link while an enrollment transaction
// is CHALLENGED pushes EnrollStatus{CANCELLED, FACTORY_RESET} (request_id 0) to the BLE link, wipes the store (the
// module fails closed) and does not release the link: no drop, now or after +60 000 (no session was live; a stock link
// is never idle-released). Kills a reset that cancels silently, one that drops the link, and a store that is not the
// reset's target.
void test_factory_reset_over_ble_during_a_transaction(void)
{
    const meshtastic_MyNodeInfo_device_id_t savedId = myNodeInfo.device_id;
    client.reset(new KpClient(deviceSend, deviceRecv));
    beginThroughModule(); // CHALLENGED
    adminFactoryResetOverBle();
    const kptest::Frame r = decode(deviceRecv());
    TEST_ASSERT_EQUAL_UINT32(kynoplan_gnss_v1_Frame_enroll_status_tag, r.which_body);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_EnrollState_ENROLL_STATE_CANCELLED, r.body.enroll_status.state);
    TEST_ASSERT_EQUAL(kynoplan_gnss_v1_CancelReason_CANCEL_REASON_FACTORY_RESET, r.body.enroll_status.reason);
    TEST_ASSERT_EQUAL_UINT32(0, r.request_id);
    TEST_ASSERT_FALSE(kpModule->engineForTest().transactionForTest().active());
    TEST_ASSERT_FALSE(kpModule->storeForTest().hasIdentity());
    Time::advanceTestMillis(IDLE_RELEASE_MS + 1);
    runModule();
    TEST_ASSERT_FALSE(kpModule->linkDroppedForTest());
    TEST_ASSERT_EQUAL_UINT32(0, KynoPlanGnssModule::physicalDropsForTest_);
    myNodeInfo.device_id = savedId;
}

// SPEC 6.5 / 3.4 (a), contract #46, through the real admin path: a factory_reset_device over the BLE link during a
// session with a running stream ends both at once (no further sample, the receiver is released), sends nothing on port
// 300, and does NOT arm the idle release: the link is still up after +60 000 and more. Kills the S5b behaviour (the
// reset's teardown reported to LinkPolicy as a session end, so the link was idle-released at +60 000).
void test_factory_reset_over_ble_during_a_session(void)
{
    enrolledClient();
    startStream();
    feedEpoch();
    runModule();
    expectSample(client->open(deviceRecv()));
    adminFactoryResetOverBle();
    TEST_ASSERT_FALSE(kpModule->engineForTest().sessionLive());
    TEST_ASSERT_FALSE_MESSAGE(kynoplanGnssWantsReceiverAwake(), "the stream ended with the session");
    feedEpoch();
    runModule();
    expectNoKynoFrame("nothing on port 300 after the reset");
    TEST_ASSERT_FALSE(kpModule->engineForTest().linkPolicyForTest().idleReleaseArmed());
    Time::advanceTestMillis(IDLE_RELEASE_MS);
    runModule();
    Time::advanceTestMillis(IDLE_RELEASE_MS);
    runModule();
    TEST_ASSERT_FALSE_MESSAGE(kpModule->linkDroppedForTest(), "a factory reset never arms the idle release");
    TEST_ASSERT_EQUAL_UINT32(0, KynoPlanGnssModule::physicalDropsForTest_);
}

/// What an S7 case may leave behind after a failed assertion.
static void s7TearDown()
{
    probeLinkLockInLog = false;
    stopLogCapture();
    delete adminModule;
    adminModule = nullptr;
    rebootAtMsec = 0; // the admin factory reset schedules a reboot
    e2eSerial = nullptr;
    e2eStack = nullptr;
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
    RUN_TEST(test_enr1_non_ble_pre_session_rows_are_dropped_at_ingress);
    RUN_TEST(test_want_config_ends_the_session_resets_the_lock_keeps_the_hello_spacing);
    RUN_TEST(test_todisconnect_ends_the_session_and_the_next_want_config_resets_the_throttles);
    RUN_TEST(test_physical_reconnect_resets_the_throttles);
    RUN_TEST(test_no_hello_crypto_while_the_link_is_down);
    RUN_TEST(test_frame_from_an_old_link_generation_is_dropped);
    RUN_TEST(test_auth_queued_at_9999_and_popped_late_is_accepted);
    RUN_TEST(test_auth_queued_at_10000_finds_the_handshake_expired);
    RUN_TEST(test_poll_never_fires_a_deadline_past_a_queued_frame);
    RUN_TEST(test_send_after_an_unseen_config_restart_is_dropped);
    RUN_TEST(test_stock_ble_client_never_receives_a_port300_frame);
    RUN_TEST(test_unread_answer_is_flushed_at_a_close);
    RUN_TEST(test_unread_answer_is_flushed_at_a_config_restart);
    RUN_TEST(test_backpressure_with_mesh_packets_in_the_phone_queue);
    RUN_TEST(test_full_phone_queue_neither_blocks_nor_loses_the_hand_off);
    RUN_TEST(test_side_queue_full_refuses_the_frame_and_the_sample_stays_pending);
    RUN_TEST(test_unread_response_in_the_side_queue_holds_the_sample_back);
    RUN_TEST(test_port300_reaches_only_the_ble_instance);
    RUN_TEST(test_mesh_traffic_is_read_before_port300);
    RUN_TEST(test_a_queued_frame_notifies_the_ble_client);
    RUN_TEST(test_drop_waits_for_the_side_queue_to_drain);
    RUN_TEST(test_drop_after_the_grace_when_the_side_queue_does_not_drain);
    RUN_TEST(test_drop_with_nothing_queued_is_immediate_and_once);
    RUN_TEST(test_new_connection_in_the_grace_cancels_the_drop);
    RUN_TEST(test_drop_skips_a_link_that_already_disconnected);
    RUN_TEST(test_toradio_disconnect_then_hold_releases_the_link);
    RUN_TEST(test_coalesced_link_events_reach_the_engine_in_order);
    RUN_TEST(test_late_close_of_an_earlier_link_never_ends_the_newer_one);
    RUN_TEST(test_late_disconnect_callback_leaves_the_newer_link_delivering);
    RUN_TEST(test_connection_timeout_then_late_callback_leaves_the_newer_link_delivering);
    RUN_TEST(test_drop_reads_the_disconnect_result);
    RUN_TEST(test_peer_address_comes_from_the_connected_event);
    RUN_TEST(test_drop_never_targets_a_connection_newer_than_the_decision);
    RUN_TEST(test_serial_client_config_does_not_stop_the_ble_stream);
    RUN_TEST(test_factory_reset_reaches_the_module_store);
    RUN_TEST(test_mesh_side_effects_identical_with_and_without_a_stream);
    RUN_TEST(test_every_teardown_leaves_the_receiver_free);
    RUN_TEST(test_stream_start_kicks_the_sleeping_gps_thread);
    RUN_TEST(test_capabilities_follow_the_receiver_flag_without_a_drain_end);
    RUN_TEST(test_drain_end_hands_the_flag_to_the_assembler_and_notes_the_fix);
    RUN_TEST(test_held_epoch_keeps_the_silence_heartbeat_away);
    RUN_TEST(test_missed_gsts_end_the_wait_but_keep_the_session_fields);
    RUN_TEST(test_user_button_is_never_owned);
    RUN_TEST(test_enrollment_glue_hardware_id_and_owned_button);
    RUN_TEST(test_link_event_before_runOnce_ends_transaction_before_the_hold);
    RUN_TEST(test_button_tap_keeps_the_deadline_behind_a_queued_proof);
    RUN_TEST(test_proof_queued_before_the_press_counts_for_the_press_edge);
    RUN_TEST(test_idle_button_sample_drains_nothing_a_press_drains_every_earlier_frame);
    RUN_TEST(test_take_for_phone_allocates_nothing_on_the_ble_task);
    RUN_TEST(test_send_with_packet_pool_dry_queues_nothing);
    RUN_TEST(test_hold_release_drains_cancelled_then_drops_the_link);
    RUN_TEST(test_press_held_for_the_shutdown_is_never_owned_and_keeps_the_link);
    RUN_TEST(test_press_before_establishment_keeps_the_stock_long_press_not_the_click);
    RUN_TEST(test_frame_queued_before_the_confirmed_release_is_handled_first);
    RUN_TEST(test_core_portnums_only_answers_rebroadcast_mode);
    RUN_TEST(test_known_only_answers_capabilities_and_handshake);
    RUN_TEST(test_deferred_delivery_keeps_the_ingress_link_generation);
    RUN_TEST(test_refused_kprx_writes_are_in_the_drop_log);
    RUN_TEST(test_accepted_port300_frame_goes_no_further_than_the_tap);
    RUN_TEST(test_availability_matches_the_router_port_filter_in_every_mode);
    RUN_TEST(test_cross_task_wake_during_run_is_never_lost);
    RUN_TEST(test_slow_frame_defers_the_silence_judgement_one_pass);
    RUN_TEST(test_slow_frame_spaces_the_next_frame_by_its_cost);
    RUN_TEST(test_drop_delivered_during_run_is_not_rescheduled_away);
    RUN_TEST(test_pipelined_requests_beyond_the_side_queue_are_not_answered);
    RUN_TEST(test_mailbox_full_and_oversize);
    RUN_TEST(test_setup_registers_one_healthy_module);
    RUN_TEST(test_link_control_reads_the_peer_through_the_injected_stack);
    RUN_TEST(test_released_peer_reconnect_with_a_queued_frame_is_dropped_before_the_frame);
    RUN_TEST(test_other_peer_reconnect_in_the_window_is_answered);
    RUN_TEST(test_e2e_enroll_handshake_stream_release_and_handover);
    RUN_TEST(test_priv1_diagnostics_never_log_identifiers);
    RUN_TEST(test_drop_logs_nothing_while_link_lock_is_held);
    RUN_TEST(test_factory_reset_over_ble_during_a_transaction);
    RUN_TEST(test_factory_reset_over_ble_during_a_session);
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
