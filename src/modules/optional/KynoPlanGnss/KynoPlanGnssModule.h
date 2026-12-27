#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include "BondIdentity.h"
#include "EnrollmentStore.h"
#include "GattCarrier.h"
#include "Gesture.h"
#include "IngressMailbox.h"
#include "KynoPlanGnssHooks.h"
#include "LinkControl.h"
#include "NmeaEpochAssembler.h"
#include "PacketStash.h"
#include "PhoneSideQueue.h"
#include "Platform.h"
#include "ProtocolEngine.h"
#include "concurrency/OSThread.h"
#include "mesh/SinglePortModule.h"
#include <atomic>

// LOG_DEBUG diagnostics (transitions, gestures, stack high-water marks, slow frames), on with -DKYNOPLAN_GNSS_DIAG=1 as
// the X1 and coverage-kynoplan envs set it. Errors and the start line are logged either way.
#ifndef KYNOPLAN_GNSS_DIAG
#define KYNOPLAN_GNSS_DIAG 0
#endif

// Device glue for ProtocolEngine: the BLE task only copies port-300 and kpRx frames in, the main loop does the rest.
// Answers take the connection's path (3.11): kpTx, or the BLE PhoneAPI's side queue after the shared toPhoneQueue.
class KynoPlanGnssModule : public SinglePortModule, private concurrency::OSThread
{
  public:
    // requestDrop(): how long the side queue or kpTx may drain (SessionEnded, CANCELLED) before the link drops anyway.
    static constexpr uint32_t DROP_GRACE_MS = 1000;

    explicit KynoPlanGnssModule(kynoplan::EnrollmentStorage &storage = kynoplan::defaultEnrollmentStorage());
    ~KynoPlanGnssModule() override;
    KynoPlanGnssModule(const KynoPlanGnssModule &) = delete;
    KynoPlanGnssModule &operator=(const KynoPlanGnssModule &) = delete;

    // Link markers, self-test, store and identity (ProtocolEngine::begin()), then the GPS, button, link and client-frame
    // taps. False = unhealthy: the module fails closed (AVAILABILITY_UNSPECIFIED).
    bool start();

    // Any task (the BLE task on the X1): queues the event in order under a short lock, then a main-loop wake.
    void onBleLinkEvent(KynoplanBleLinkEvent ev, const KynoplanBlePeer *peer = nullptr);
    // Main loop: the peer address the processed connection had at its CONNECTED. False: no connection.
    static bool linkPeerAddress(kynoplan::BleAddress &out);
    // BLE ingress (MeshService::handleToRadio()): a copy stamped with the current link, or dropped without a connection.
    void onClientFrame(const uint8_t *data, size_t len);
    // BLE task, kpRx (v1.2 3.1a): a copy stamped with the connection's GATT generation, needing no want_config.
    void onGattWrite(const uint8_t *data, size_t len, uint16_t mtu, bool kpTxEnabled);
    // BLE task: notifications of the link left the stack; a sample or a drop may wait for that.
    void onGattTxComplete(uint8_t count);
    // ButtonThread, main loop: true = the engine owns the button.
    bool onButton(bool pressed, uint32_t nowMs);
    // GPS thread (main loop): every drained byte, then the end of the drain.
    void onNmeaByte(char c, uint32_t monotonicMs) { assembler.feed(c, monotonicMs); }
    void onDrainEnd(uint32_t monotonicMs);
    bool wantsReceiverAwake() const { return awake.load(); }
    // BLE PhoneAPI::available() (BLE task): the next side-queue frame as a packetPool packet the caller owns, or nullptr.
    meshtastic_MeshPacket *takeForPhone();
    // The BLE link control the release rules use: peer identity from Bluefruit (BondIdentity.h), drain-then-drop.
    kynoplan::LinkControl &linkControl() { return linkAdapter; }

#if defined(PIO_UNIT_TESTING)
    int32_t runOnceForTest() { return runOnce(); }
    // The scheduler's view: OSThread::run() around runOnce(), then the ms until it is due again (<= 0: due now).
    void runThreadForTest() { concurrency::OSThread::run(); }
    long dueInForTest() { return tillRun(millis()); }
    // Called inside runOnce(): before it sets its next due time, and after its last look for pending work.
    enum class RunPoint : uint8_t { BEFORE_SCHEDULE, AFTER_RECHECK };
    static void (*runPointForTest_)(RunPoint point);
    // Called in sendFrame() between its linkUp() check and the enqueue.
    static void (*beforeEnqueueForTest_)();
    size_t mailboxDepthForTest() { return mailbox.size(); }
    size_t sideQueueDepthForTest() { return sideQueue.size(); }
    kynoplan::PhoneTransport &transportForTest() { return adapters; }
    // The physical drop requestDrop() ends in (sd_ble_gap_disconnect on the X1): counted here, then the hook, if set.
    static uint32_t physicalDropsForTest_;
    static void (*physicalDropForTest_)();
    // Each disconnect attempt's result in place of the SoftDevice's (null: success).
    static uint32_t (*disconnectResultForTest_)();
    // True while any task holds linkLock (a probe: try-lock, released at once).
    bool linkLockHeldForTest()
    {
        if (!linkLock.lock(0))
            return true;
        linkLock.unlock();
        return false;
    }
    // The BLE stack linkControl() reads peer addresses and bonds from (null: none, every link unresolved).
    static kynoplan::BleBondAccess *bondAccessForTest_;
    // packetPool exhausted for the side-queue packets sendFrame() allocates.
    static bool phonePoolDryForTest_;
    // kpTx on the BLE stack (null: kynoplanGattLink(), none natively).
    static kynoplan::GattLink *gattLinkForTest_;
    uint8_t gattInFlightForTest() const { return gattInFlight.count(); }
    uint32_t gattRefusedForTest() const { return gattRefused.load(); }
    size_t phonePacketsHeldForTest() const { return phonePackets.held(); }
    bool dropPendingForTest() const { return dropPending.load(); }
    bool linkDroppedForTest() const { return linkDropped(); }
    uint32_t staleDropsForTest() const { return staleDrops; }
    uint32_t fullDropsForTest() const { return fullDrops.load(); }
    uint32_t linkDownDropsForTest() const { return linkDownDrops.load(); }
    bool markersOkForTest() const { return markersOk; }
    kynoplan::EnrollmentStore &storeForTest() { return store; }
    kynoplan::ProtocolEngine &engineForTest() { return engine; }
#endif

  protected:
    // Port 300 that reaches module dispatch (the client's packet on its normal route): consumed, never answered here.
    ProcessMessage handleReceived(const meshtastic_MeshPacket &mp) override;
    int32_t runOnce() override;

  private:
    // The platform interfaces of ProtocolEngine on the real device abstractions.
    struct Adapters : kynoplan::Clock,
                      kynoplan::Entropy,
                      kynoplan::PhoneTransport,
                      kynoplan::DeviceStatus,
                      kynoplan::SignalOutput {
        explicit Adapters(KynoPlanGnssModule &m) : module(m) {}
        void useCarrier(kynoplan::Carrier c, bool latched) override;
        bool gattUp();
        uint32_t nowMs() override;
        uint32_t monotonicMs() override;
        uint32_t unixTimeS() override;
        bool random(uint8_t *out, size_t n) override;
        bool ephemeralKeyPair(uint8_t priv[32], uint8_t pub[65]) override;
        bool linkUp() override;
        bool queueEmpty() override;
        bool sendFrame(const uint8_t *frame, size_t len) override;
        uint32_t nodeNum() override;
        bool hardwareId(uint8_t out[8]) override;
        kynoplan::Availability availability() override;
        void haptic(kynoplan::HapticCue cue) override;
        bool pattern(kynoplan::HapticPattern p) override;
        void stopPattern() override;
        KynoPlanGnssModule &module;
    };

    // The engine's BLE LinkControl (SPEC 3.4 release): peer identities from the BLE stack, drain-then-drop.
    struct LinkAdapter : kynoplan::LinkControl {
        explicit LinkAdapter(KynoPlanGnssModule &m) : module(m) {}
        bool peerIdentityAtConnect(const kynoplan::PeerIdentity *released, kynoplan::PeerIdentity &out) override;
        bool bondedIdentityNow(kynoplan::PeerIdentity &out) override;
        void requestDrop() override;
        KynoPlanGnssModule &module;
    };

    void wake();
    void noteBleTask();
    // Drain-then-drop (main loop): the physical drop once everything queued is delivered or the grace is over. Returns
    // the ms until it must be looked at again (UINT32_MAX: nothing pending).
    uint32_t serviceDrop(uint32_t nowMs);
    // Disconnects the requested connection, only if it is still the live one (checked under linkLock).
    void dropBleLink();
    // Main loop: at least n packets for takeForPhone() (false: packetPool dry), and their release.
    bool fillPhonePackets(size_t n);
    void releasePhonePackets();
    // One queued frame, judged against the link it arrived on, at its ingress instant. False: the mailbox was empty.
    bool handleOneFrame();
    bool otherPathOfGattLatch() const;
    void syncLink();
    void syncAwake();
    // The GPS thread's GST flag, read once and given to the assembler's wait and GetCapabilities alike.
    void syncReceiverAccuracy();
    // A frame or a link event the main loop has not taken yet (a wake() from another task may have announced it); a
    // frame still spaced after a slow one is not, until nowMs reaches its turn.
    bool workPending(uint32_t nowMs);
    void logDrops();
    void logTransitions();
    void logStacks();
    void logFilesystem();

    static KynoPlanGnssModule *instance;
    static void tapByte(char c, uint32_t monotonicMs);
    static void tapLineLost();
    static bool tapWantsAwake();
    static void tapDrainEnd(uint32_t monotonicMs);
    static bool tapButton(bool pressed, uint32_t nowMs);
    static void tapLink(KynoplanBleLinkEvent ev, const KynoplanBlePeer *peer);
    static void tapClientFrame(const uint8_t *data, size_t len);
    static void tapGattWrite(const uint8_t *data, size_t len, uint16_t mtu, bool kpTxEnabled);
    static void tapGattTxComplete(uint8_t count);
    static meshtastic_MeshPacket *tapPhonePull();
    static kynoplan::GattLink *gattLink();

    kynoplan::EnrollmentStore store;
    Adapters adapters;
    LinkAdapter linkAdapter;
    kynoplan::ProtocolEngine engine;
    kynoplan::NmeaEpochAssembler assembler;
    kynoplan::IngressMailbox mailbox;
    kynoplan::PhoneSideQueue sideQueue;
    kynoplan::PacketStash<meshtastic_MeshPacket, kynoplan::PHONE_SIDE_QUEUE_SLOTS> phonePackets;
    kynoplan::IngressMailbox::Frame rxFrame = {}; // main-loop scratch for the frame being processed

    bool markersOk = false;
    bool lastPressed = false;
    // A frame or button sample that held the loop >= SLOW_HOLD_MS: the next poll defers the silence judgement (never two
    // polls in a row) and the next frame waits as long as it held.
    uint32_t heldSincePoll = 0;
    bool silenceDeferred = false;
    bool frameSpaced = false;
    uint32_t nextFrameAtMs = 0;
    void noteHeld(uint32_t startMs, bool spaceFrames);
    // The link events not yet given to the engine, oldest first, under linkLock. Consecutive CONFIG_START / CLOSED /
    // KPTX_UNSUBSCRIBED merge; when full, the oldest connection that came and went unseen is removed.
    struct LinkEventRecord {
        KynoplanBleLinkEvent kind;
        bool unsubscribed; // a merged run with a KPTX_UNSUBSCRIBED (kind: its strongest port-300 event, if any)
        uint32_t atMs;
        uint32_t conn;             // the connection generation it belongs to
        kynoplan::BleAddress peer; // CONNECTED: its over-the-air address
    };
    static constexpr size_t LINK_EVENT_SLOTS = 8;
    void queueLinkEvent(const LinkEventRecord &e);
    concurrency::Lock linkLock;
    LinkEventRecord linkEvents[LINK_EVENT_SLOTS] = {};
    size_t linkEventCount = 0;
    std::atomic<uint16_t> liveHandle{0}; // written under linkLock: the live connection's handle (valid while physUp)
    uint32_t closesOwed = 0;             // under linkLock: DISCONNECTEDs whose close() has not arrived
    std::atomic<bool> physUp{false};     // between CONNECTED and DISCONNECTED
    std::atomic<uint32_t> linkGen{0};    // bumped on every port-300 link event: ends sessions (SPEC 5)
    // GATT frames' generation (v1.2 3.11): CONNECTED, DISCONNECTED and KPTX_UNSUBSCRIBED only, never want_config
    std::atomic<uint32_t> gattGen{0};
    uint32_t processedGattGen = 0;
    std::atomic<uint16_t> gattMtu{0}; // the connection's MTU at its last admitted kpRx write; 0 after CONNECTED
    kynoplan::GattInFlight gattInFlight;
    std::atomic<uint32_t> gattRefused{0};
    kynoplan::Carrier carrier = kynoplan::Carrier::PORT300; // main loop: the engine's useCarrier()
    std::atomic<uint32_t> connGen{0}; // bumped on CONNECTED only: keys the per-connection Hello throttles (7.4)
    uint32_t processedLinkGen = 0;    // main loop: what the engine has been told about
    bool lastOwned = false;           // the engine's answer to the previous button sample
    uint32_t processedConnGen = 0;
    bool processedPhysUp = false; // main loop: the engine's connection is physically up, with processedPeer
    kynoplan::BleAddress processedPeer;
    // The BLE PhoneAPI's own link, not MeshService::api_state (a serial client flips that): up from its want_config
    // (FromRadio flows only after one), down at its close and at a new connection.
    std::atomic<bool> bleUp{false};
    std::atomic<bool> awake{false}; // mirror of engine.wantsReceiverAwake() for the GPS thread

    // requestDrop()'s connection generation (NO_DROP: none), logically gone; a later CONNECTED moves connGen past it.
    static constexpr uint32_t NO_DROP = UINT32_MAX;
    std::atomic<uint32_t> droppedConnGen{NO_DROP};
    bool linkDropped() const { return droppedConnGen.load() == connGen.load(); }
    std::atomic<bool> dropPending{false}; // the physical drop has not happened yet (read by takeForPhone())
    // Delivered: the side queue read, or on GATT every notification transmitted.
    bool delivered() { return carrier == kynoplan::Carrier::GATT ? gattInFlight.drained() : sideQueue.delivered(); }
    bool dropDelivered() { return dropPending.load() && delivered(); }
    uint32_t dropDeadlineMs = 0; // main loop: the request's instant + DROP_GRACE_MS
    std::atomic<uint32_t> fullDrops{0};
    std::atomic<uint32_t> linkDownDrops{0};
    uint32_t staleDrops = 0;

#if KYNOPLAN_GNSS_DIAG
    uint32_t loggedDrops = 0;
    uint32_t lastDropLogMs = 0;
    kynoplan::Gesture logGesture; // a second recogniser over the same samples, for logging only
    bool loggedSession = false;
    bool loggedHandshake = false;
    uint8_t loggedStream = 0;
    uint32_t lastStackLogMs = 0;
    bool lastReceiverAccuracy = false;
    void *loopTask = nullptr;
    std::atomic<void *> bleTask{nullptr};
#endif
};

extern KynoPlanGnssModule *kynoplanGnssModule;

#endif // KYNOPLAN_GNSS_STREAM
