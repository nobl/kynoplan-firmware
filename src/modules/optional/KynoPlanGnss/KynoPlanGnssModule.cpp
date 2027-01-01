#if defined(KYNOPLAN_GNSS_STREAM)

#include "KynoPlanGnssModule.h"
#include "BondIdentity.h"
#include "FSCommon.h"
#include "HapticProgram.h"
#include "KpCrypto.h"
#include "KpCryptoBackend.h"
#include "KynoPlanGnssPort.h"
#include "LedHeartbeat.h"
#include "MeshService.h"
#include "NodeDB.h"
#include "Router.h"
#include "UptimeClock.h"
#include "configuration.h"
#include "gps/RTC.h"
#include "main.h"
#include "mesh/Throttle.h"
#if !MESHTASTIC_EXCLUDE_GPS
#include "gps/GPS.h"
#endif
#ifdef ARCH_NRF52
#include "SPILock.h"
#include <bluefruit.h>
#include <utility/bonding.h>
// Bonds are read with bond_load_keys() only: loadBondKey() would rewrite the connection's bond state the BLE task uses.
#pragma GCC poison loadBondKey
#endif

// Only NRF52Bluetooth.cpp reports CONNECTED and DISCONNECTED, the physical link (SPEC 3.4, 7.4); natively only the
// test harness, which injects the link events, may build the module.
#if !defined(ARCH_NRF52) && !(defined(ARCH_PORTDUINO) && defined(KYNOPLAN_NATIVE_HARNESS))
#error "KynoPlan GNSS: KynoplanBleLinkEvent::CONNECTED is reported by NRF52Bluetooth only"
#endif

KynoPlanGnssModule *kynoplanGnssModule = nullptr;
KynoPlanGnssModule *KynoPlanGnssModule::instance = nullptr;
#if defined(PIO_UNIT_TESTING)
void (*KynoPlanGnssModule::runPointForTest_)(RunPoint point) = nullptr;
void (*KynoPlanGnssModule::beforeEnqueueForTest_)() = nullptr;
uint32_t KynoPlanGnssModule::physicalDropsForTest_ = 0;
void (*KynoPlanGnssModule::physicalDropForTest_)() = nullptr;
uint32_t (*KynoPlanGnssModule::disconnectResultForTest_)() = nullptr;
kynoplan::BleBondAccess *KynoPlanGnssModule::bondAccessForTest_ = nullptr;
bool KynoPlanGnssModule::phonePoolDryForTest_ = false;
kynoplan::GattLink *KynoPlanGnssModule::gattLinkForTest_ = nullptr;
#endif

#ifndef ARCH_NRF52
kynoplan::GattLink *kynoplanGattLink()
{
    return nullptr; // KynoPlanGatt.cpp is the nRF52 service
}
#endif

kynoplan::GattLink *KynoPlanGnssModule::gattLink()
{
#if defined(PIO_UNIT_TESTING)
    if (gattLinkForTest_)
        return gattLinkForTest_;
#endif
    return kynoplanGattLink();
}

namespace
{
constexpr uint32_t SLOW_HOLD_MS = 50; // a frame or button sample that held the main loop this long (crypto, flash write)
#if KYNOPLAN_GNSS_DIAG
constexpr uint32_t DROP_LOG_INTERVAL_MS = 60 * 1000;
constexpr uint32_t STACK_LOG_INTERVAL_MS = 60 * 1000;
constexpr uint32_t SLOW_FRAME_LOG_MS = 20; // a frame that held the main loop this long is logged (handshake crypto)

void *currentTask()
{
#ifdef ARCH_NRF52
    return xTaskGetCurrentTaskHandle();
#else
    return nullptr;
#endif
}
#endif

#ifdef HAS_DRV2605
// The shared Adafruit_DRV2605 (main.cpp: internal trigger, library 1).
struct Drv2605Driver : kynoplan::HapticDriver {
    void stop() override { drv.stop(); }
    void setWaveform(uint8_t slot, uint8_t w) override { drv.setWaveform(slot, w); }
    uint8_t waveform(uint8_t slot) override { return drv.readRegister8(DRV2605_REG_WAVESEQ1 + slot); }
    void go() override { drv.go(); }
};
Drv2605Driver hapticDriver;
// Every KynoPlan program goes through it, so the slots it found are back once it ends (ExternalNotificationModule's
// bare drv.go() would replay it otherwise).
kynoplan::HapticSequencer haptics(hapticDriver);
#endif

#ifdef ARCH_NRF52
static_assert(kynoplan::BLE_ADDRESS_PUBLIC == BLE_GAP_ADDR_TYPE_PUBLIC &&
                  kynoplan::BLE_ADDRESS_RANDOM_STATIC == BLE_GAP_ADDR_TYPE_RANDOM_STATIC &&
                  kynoplan::BLE_ADDRESS_RANDOM_PRIVATE_RESOLVABLE == BLE_GAP_ADDR_TYPE_RANDOM_PRIVATE_RESOLVABLE &&
                  kynoplan::BLE_ADDRESS_RANDOM_PRIVATE_NON_RESOLVABLE == BLE_GAP_ADDR_TYPE_RANDOM_PRIVATE_NON_RESOLVABLE,
              "BleAddress types are the SoftDevice's");
static_assert(sizeof(ble_gap_irk_t::irk) == kynoplan::BLE_IRK_BYTES && BLE_GAP_ADDR_LEN == kynoplan::BLE_ADDRESS_BYTES,
              "IRK and address sizes");
static_assert(kynoplan::bondStoreDirOf(BOND_DIR_PRPH) && kynoplan::bondStoreDirOf(BOND_DIR_CNTR),
              "EnrollmentStore::isBondStorePath() guards Bluefruit's bond directories");
static_assert(kynoplan::DISCONNECT_SUCCESS == NRF_SUCCESS && kynoplan::DISCONNECT_INVALID_PARAM == NRF_ERROR_INVALID_PARAM &&
                  kynoplan::DISCONNECT_INVALID_STATE == NRF_ERROR_INVALID_STATE &&
                  kynoplan::DISCONNECT_INVALID_CONN_HANDLE == BLE_ERROR_INVALID_CONN_HANDLE,
              "sd_ble_gap_disconnect() results are the SoftDevice's");

ble_gap_addr_t toGap(const kynoplan::BleAddress &a)
{
    ble_gap_addr_t g = {};
    g.addr_type = a.type;
    memcpy(g.addr, a.addr, BLE_GAP_ADDR_LEN);
    return g;
}

// Bluefruit, main loop. The peer address is the one the BLE task reported at CONNECTED.
struct BluefruitBondAccess : kynoplan::BleBondAccess {
    bool peerAddress(kynoplan::BleAddress &out) override { return KynoPlanGnssModule::linkPeerAddress(out); }
    bool resolves(const kynoplan::BleAddress &rpa, const uint8_t irk[kynoplan::BLE_IRK_BYTES]) override
    {
        const ble_gap_addr_t g = toGap(rpa);
        ble_gap_irk_t k;
        memcpy(k.irk, irk, sizeof(k.irk));
        const bool hit = Bluefruit.Security.resolveAddress(&g, &k); // sd_ecb_block_encrypt, no filesystem
        kynoplan::crypto::secureWipe(&k, sizeof(k));
        return hit;
    }
    // InternalFS under spiLock, the lock NodeDB's factory reset holds around the filesystem. An RPA scans every bond
    // file with one ECB each; an identity address opens its file directly.
    bool loadPeerId(const kynoplan::BleAddress &peer, kynoplan::BleAddress &identity,
                    uint8_t irk[kynoplan::BLE_IRK_BYTES]) override
    {
        ble_gap_addr_t g = toGap(peer);
        bond_keys_t keys; // LTKs too: wiped on every path, nothing but peer_id leaves
        memset(&keys, 0, sizeof(keys));
        bool ok;
        {
            concurrency::LockGuard guard(spiLock);
            ok = bond_load_keys(BLE_GAP_ROLE_PERIPH, &g, &keys);
        }
        if (ok) {
            identity.type = keys.peer_id.id_addr_info.addr_type;
            memcpy(identity.addr, keys.peer_id.id_addr_info.addr, BLE_GAP_ADDR_LEN);
            memcpy(irk, keys.peer_id.id_info.irk, kynoplan::BLE_IRK_BYTES);
        }
        kynoplan::crypto::secureWipe(&keys, sizeof(keys));
        return ok;
    }
};
using PlatformBondAccess = BluefruitBondAccess;
#else
// No BLE stack: the injected link events' addresses, no bond.
struct NoBleBondAccess : kynoplan::BleBondAccess {
    bool peerAddress(kynoplan::BleAddress &out) override { return KynoPlanGnssModule::linkPeerAddress(out); }
    bool resolves(const kynoplan::BleAddress &, const uint8_t *) override { return false; }
    bool loadPeerId(const kynoplan::BleAddress &, kynoplan::BleAddress &, uint8_t *) override { return false; }
};
using PlatformBondAccess = NoBleBondAccess;
#endif
PlatformBondAccess bondAccess;

kynoplan::BleBondAccess &linkBondAccess()
{
#if defined(PIO_UNIT_TESTING)
    if (KynoPlanGnssModule::bondAccessForTest_)
        return *KynoPlanGnssModule::bondAccessForTest_;
#endif
    return bondAccess;
}

static_assert(sizeof(meshtastic_Data_payload_t::bytes) <= kynoplan::MAX_FRAME_BYTES, "a payload always fits a mailbox slot");
static_assert(kynoplan::PORTNUM == KYNOPLAN_GNSS_PORTNUM, "SPEC 3.1 port and the shared guards' port disagree");
static_assert(kynoplan::MAX_FRAME_BYTES <= sizeof(meshtastic_Data_payload_t::bytes), "a frame always fits a payload");

// SPEC 14.2: each guard defines its marker beside it; reading them here makes a build without a guard fail to link.
bool linkMarkersInstalled()
{
    const volatile uint32_t *markers[] = {&kynoplanLocalOnlyGuardInstalled, &kynoplanIngressGuardInstalled,
                                          &kynoplanDuplicateGuardInstalled};
    for (const volatile uint32_t *m : markers)
        if (*m != 1)
            return false;
    return true;
}
} // namespace

KynoPlanGnssModule::KynoPlanGnssModule(kynoplan::EnrollmentStorage &storage)
    : SinglePortModule("KynoPlanGnss", (meshtastic_PortNum)KYNOPLAN_GNSS_PORTNUM), concurrency::OSThread("KynoPlanGnss"),
      store(storage), adapters(*this), linkAdapter(*this), engine(store, adapters, adapters, adapters, adapters, adapters)
{
    engine.setLinkControl(&linkAdapter); // a release is a drain-then-drop of the BLE link (SPEC 3.4)
}

KynoPlanGnssModule::~KynoPlanGnssModule()
{
    if (instance == this) {
        kynoplanGnssSetPhonePullTap(nullptr);
        kynoplanGnssSetGattTap(nullptr, nullptr);
        kynoplanGnssSetClientFrameTap(nullptr);
        kynoplanGnssSetLinkTap(nullptr);
        kynoplanGnssSetButtonTap(nullptr);
        kynoplanGnssSetTap(nullptr, nullptr, nullptr);
        kynoplanGnssSetLineLostTap(nullptr);
        kynoplan::EnrollmentStore::setFactoryResetTarget(nullptr);
        instance = nullptr;
    }
    if (kynoplanGnssModule == this)
        kynoplanGnssModule = nullptr;
    releasePhonePackets(); // the pull tap is unhooked above
    kynoplan::crypto::secureWipe(&rxFrame, sizeof(rxFrame));
}

bool KynoPlanGnssModule::start()
{
    markersOk = linkMarkersInstalled();
    if (!markersOk)
        LOG_ERROR("KynoPlan GNSS: local-only guard marker missing, module disabled");
    kynoplan::EnrollmentStore::setFactoryResetTarget(&store);
    const bool healthy = markersOk && engine.begin();
    if (markersOk && !healthy)
        LOG_ERROR("KynoPlan GNSS: self-test, enrollment store or identity failed, module disabled");
#if KYNOPLAN_GNSS_DIAG
    else if (healthy)
        LOG_DEBUG("KynoPlan GNSS: device identity %s, %u enrolled",
                  store.lastLoadStatus() == kynoplan::LoadStatus::MISSING ? "generated" : "loaded", (unsigned)store.slotsUsed());
#endif
    logFilesystem(); // after the store's load, healthy or not
    instance = this;
    kynoplanGnssSetTap(tapByte, tapWantsAwake, tapDrainEnd);
    kynoplanGnssSetLineLostTap(tapLineLost);
    kynoplanGnssSetButtonTap(tapButton);
    kynoplanGnssSetLinkTap(tapLink);
    kynoplanGnssSetClientFrameTap(tapClientFrame);
    kynoplanGnssSetGattTap(tapGattWrite, tapGattTxComplete);
    kynoplanGnssSetPhonePullTap(tapPhonePull);
    LOG_INFO("KynoPlan GNSS module started, availability %d", (int)engine.availability());
    return healthy;
}

// No port-300 packet is routed here (MeshService ends a client's at the tap, the Router drops the mesh's); a stray one
// reaches no other module and no NAK.
ProcessMessage KynoPlanGnssModule::handleReceived(const meshtastic_MeshPacket &)
{
    ignoreRequest = true;
    return ProcessMessage::STOP;
}

// For logStacks(): the task a client frame arrives on, the BLE task on nRF52.
void KynoPlanGnssModule::noteBleTask()
{
#if KYNOPLAN_GNSS_DIAG
    void *task = currentTask();
    if (task != loopTask)
        bleTask = task;
#endif
}

// BLE task (or the main loop on portduino): a copy only, no decode or crypto, no logging. Stamped at ingress, so the main
// loop, which knows the path latch, recognises a stale frame and one from before the want_config.
void KynoPlanGnssModule::onClientFrame(const uint8_t *data, size_t len)
{
    noteBleTask();
    if (!len)
        return;                           // 3.11: an empty payload is no frame: no answer, no latch
    const uint32_t link = linkGen.load(); // link before bleUp, physUp and conn: see onBleLinkEvent()
    const bool phoneUp = bleUp.load();
    if (!physUp.load() || linkDropped()) {
        linkDownDrops++; // no connection, or a drop requested: nothing may change
        return;
    }
    const uint32_t conn = connGen.load();
    if (mailbox.push(data, len, link, conn, kynoplan::Carrier::PORT300, phoneUp))
        wake();
    else
        fullDrops++;
}

// BLE task: as onClientFrame(), on the GATT generation, which a want_config leaves alone (3.11).
void KynoPlanGnssModule::onGattWrite(const uint8_t *data, size_t len, uint16_t mtu, bool kpTxEnabled)
{
    noteBleTask();
    if (!kynoplan::gattWriteAdmitted(mtu, kpTxEnabled, len)) {
        gattRefused++; // 3.1a, 3.11: no response, no latch
        return;
    }
    const uint32_t gen = gattGen.load(); // before physUp and conn: see onBleLinkEvent()
    if (!physUp.load() || linkDropped()) {
        linkDownDrops++;
        return;
    }
    gattMtu = mtu;
    if (mailbox.push(data, len, gen, connGen.load(), kynoplan::Carrier::GATT))
        wake();
    else
        fullDrops++;
}

void KynoPlanGnssModule::onGattTxComplete(uint8_t count)
{
    const bool ours = !gattInFlight.idle(); // every notification of the link completes here, Meshtastic's too
    gattInFlight.completed(count);
    if (ours || dropPending.load())
        wake();
}

void KynoPlanGnssModule::onBleLinkEvent(KynoplanBleLinkEvent ev, const KynoplanBlePeer *peer)
{
    LinkEventRecord e = {};
    e.kind = ev;
    e.unsubscribed = ev == KynoplanBleLinkEvent::KPTX_UNSUBSCRIBED;
    e.atMs = Time::getMillis();
    {
        concurrency::LockGuard g(&linkLock);
        if (ev == KynoplanBleLinkEvent::CLOSED && closesOwed) {
            closesOwed--;
            if (physUp.load())
                return; // the late close of an earlier connection: a newer one is up and keeps its session
        }
        if (e.unsubscribed && !physUp.load())
            return; // a CCCD write of no live connection
        // bleUp, physUp and conn before link, so a reader that sees the new link generation also sees them
        if (!e.unsubscribed)
            bleUp = ev == KynoplanBleLinkEvent::CONFIG_START;
        if (ev == KynoplanBleLinkEvent::CONNECTED) {
            liveHandle = peer ? peer->handle : 0;
            physUp = true;
            connGen++; // a new physical link: no longer the dropped one, never muted or dropped for it
            gattMtu = 0;
            gattInFlight.reset();
            if (peer) {
                e.peer.type = peer->addrType;
                memcpy(e.peer.addr, peer->addr, sizeof(e.peer.addr));
            }
        } else if (ev == KynoplanBleLinkEvent::DISCONNECTED) {
            physUp = false;
            closesOwed++; // the link's close() is still to come: in order on the BLE task, or late from onDisconnect
        }
        e.conn = connGen.load();
        queueLinkEvent(e);
        if (ev == KynoplanBleLinkEvent::CONNECTED || ev == KynoplanBleLinkEvent::DISCONNECTED || e.unsubscribed)
            gattGen++;
        if (!e.unsubscribed)
            linkGen++;
    }
    if (e.unsubscribed) {
        wake(); // the side queue is port 300's: nothing to flush
        return;
    }
    // Every link event ends the session: what it left unread never reaches the restarted or next client (SPEC 3.4).
    // After linkGen, so a push for the old generation either landed before this flush or is refused.
    sideQueue.flush();
    wake();
}

// Under linkLock. Merging keeps the engine's result: either event ends the session and keeps the link. The path latch
// cannot change inside a run, so at most one of its port-300 part and its unsubscribe acts.
void KynoPlanGnssModule::queueLinkEvent(const LinkEventRecord &e)
{
    auto isRun = [](KynoplanBleLinkEvent k) {
        return k == KynoplanBleLinkEvent::CONFIG_START || k == KynoplanBleLinkEvent::CLOSED ||
               k == KynoplanBleLinkEvent::KPTX_UNSUBSCRIBED;
    };
    if (isRun(e.kind) && linkEventCount && isRun(linkEvents[linkEventCount - 1].kind)) {
        LinkEventRecord &last = linkEvents[linkEventCount - 1];
        if (e.unsubscribed)
            last.unsubscribed = true;
        else if (e.kind == KynoplanBleLinkEvent::CONFIG_START || last.kind == KynoplanBleLinkEvent::KPTX_UNSUBSCRIBED)
            last.kind = e.kind; // a config restart also resets the Hello failure count
        last.atMs = e.atMs;
        return;
    }
    if (linkEventCount == LINK_EVENT_SLOTS) {
        // A connection from CONNECTED to DISCONNECTED the engine never saw changes nothing it keeps: drop the oldest.
        size_t from = LINK_EVENT_SLOTS, to = LINK_EVENT_SLOTS;
        for (size_t i = 0; i < linkEventCount && to == LINK_EVENT_SLOTS; i++) {
            if (from == LINK_EVENT_SLOTS && linkEvents[i].kind == KynoplanBleLinkEvent::CONNECTED)
                from = i;
            else if (from != LINK_EVENT_SLOTS && linkEvents[i].kind == KynoplanBleLinkEvent::DISCONNECTED)
                to = i;
        }
        if (to == LINK_EVENT_SLOTS)
            from = to = 0; // unreachable: CONNECTED and DISCONNECTED alternate and runs merge, so 8 hold such a span
        memmove(&linkEvents[from], &linkEvents[to + 1], (linkEventCount - to - 1) * sizeof(LinkEventRecord));
        linkEventCount -= to + 1 - from;
    }
    linkEvents[linkEventCount++] = e;
}

bool KynoPlanGnssModule::linkPeerAddress(kynoplan::BleAddress &out)
{
    KynoPlanGnssModule *m = instance;
    if (!m || !m->processedPhysUp)
        return false;
    out = m->processedPeer;
    return true;
}

// Cross-task wake, as NotifiedWorkerThread::notifyCommon() does it; runOnce() never overwrites it.
void KynoPlanGnssModule::wake()
{
    setInterval(0);
    runASAP = true;
    concurrency::mainDelay.interrupt();
}

// A delivered drop is work too: a wake() from takeForPhone() can be overwritten by runOnce()'s setIntervalFromNow().
bool KynoPlanGnssModule::workPending(uint32_t nowMs)
{
    const bool frameDue = mailbox.size() && (!frameSpaced || Throttle::deadlinePassedAt(nowMs, nextFrameAtMs));
    return frameDue || linkGen.load() != processedLinkGen || gattGen.load() != processedGattGen || dropDelivered();
}

void KynoPlanGnssModule::noteHeld(uint32_t startMs, bool spaceFrames)
{
    const uint32_t endMs = Time::getMillis();
    const uint32_t heldMs = endMs - startMs;
    if (heldMs < SLOW_HOLD_MS)
        return;
    heldSincePoll = heldMs > heldSincePoll ? heldMs : heldSincePoll;
    if (spaceFrames) {
        frameSpaced = true;
        nextFrameAtMs = endMs + heldMs;
    }
}

// Every queued link event, in order, each at its own instant: before any frame of its link (3.4 released peer).
void KynoPlanGnssModule::syncLink()
{
    using LinkEvent = kynoplan::ProtocolEngine::LinkEvent;
    LinkEventRecord evs[LINK_EVENT_SLOTS];
    size_t n;
    uint32_t link, gatt;
    {
        concurrency::LockGuard g(&linkLock);
        n = linkEventCount;
        memcpy(evs, linkEvents, n * sizeof(LinkEventRecord));
        linkEventCount = 0;
        link = linkGen.load();
        gatt = gattGen.load();
    }
    for (size_t i = 0; i < n; i++) {
        const LinkEventRecord &e = evs[i];
        switch (e.kind) {
        case KynoplanBleLinkEvent::CONNECTED:
            processedConnGen = e.conn;
            processedPeer = e.peer;
            processedPhysUp = true;
            engine.onLinkEvent(LinkEvent::NEW_CONNECTION, e.atMs);
            break;
        case KynoplanBleLinkEvent::DISCONNECTED:
            processedPhysUp = false;
            engine.onLinkEvent(LinkEvent::DISCONNECTED, e.atMs);
            break;
        case KynoplanBleLinkEvent::CONFIG_START:
            engine.onLinkEvent(LinkEvent::CONFIG_RESTART, e.atMs);
            break;
        case KynoplanBleLinkEvent::CLOSED:
            engine.onLinkEvent(LinkEvent::CLOSED, e.atMs);
            break;
        case KynoplanBleLinkEvent::KPTX_UNSUBSCRIBED:
            break;
        }
        if (e.unsubscribed)
            engine.onLinkEvent(LinkEvent::KPTX_UNSUBSCRIBED, e.atMs);
    }
    processedLinkGen = link;
    processedGattGen = gatt;
    syncAwake();
}

// rxFrame is on the other path of a GATT-latched connection: it gets ERROR_TRANSPORT (3.11) whatever a want_config or a
// ToRadio.disconnect did, as neither has a KynoPlan effect there.
bool KynoPlanGnssModule::otherPathOfGattLatch() const
{
    return rxFrame.carrier == kynoplan::Carrier::PORT300 && engine.gattLatched() && processedPhysUp &&
           rxFrame.connGen == processedConnGen;
}

bool KynoPlanGnssModule::handleOneFrame()
{
    if (!mailbox.pop(rxFrame))
        return false;
    syncLink(); // a link event after the pop's frame was stamped makes it stale
    const bool gatt = rxFrame.carrier == kynoplan::Carrier::GATT;
    const bool configured = gatt || rxFrame.phoneUp;
    const bool current = rxFrame.linkGen == (gatt ? processedGattGen : processedLinkGen);
    if ((configured && current) || otherPathOfGattLatch()) {
        const uint32_t startMs = Time::getMillis();
        engine.onFrame(rxFrame.data, rxFrame.len, rxFrame.connGen, rxFrame.ingressMs, rxFrame.carrier);
        noteHeld(startMs, true);
#if KYNOPLAN_GNSS_DIAG
        const uint32_t heldMs = Time::getMillis() - startMs;
        if (heldMs >= SLOW_FRAME_LOG_MS)
            LOG_DEBUG("KynoPlan GNSS: frame held the main loop %u ms (handshake %d, session %d)", (unsigned)heldMs,
                      (int)engine.handshakePending(), (int)engine.sessionLive());
#endif
    } else if (!configured) {
        linkDownDrops++; // no want_config since the close: nothing may change
    } else {
        staleDrops++;
    }
    kynoplan::crypto::secureWipe(&rxFrame, sizeof(rxFrame));
    syncAwake();
    return true;
}

// The GPS thread reads the mirror; its false -> true edge kicks the receiver awake now, not at the next 5 s check.
void KynoPlanGnssModule::syncAwake()
{
    const bool want = engine.wantsReceiverAwake();
    if (!awake.exchange(want) && want)
        kynoplanGnssKick();
    logTransitions();
}

int32_t KynoPlanGnssModule::runOnce()
{
#if KYNOPLAN_GNSS_DIAG
    loopTask = currentTask();
#endif
    syncLink(); // a CONNECTED is the engine's before any frame of its link
    // GetCapabilities reads the GPS thread's flag as it is now: the receiver may have slept after the last drain end.
    syncReceiverAccuracy();
    if (frameSpaced && Throttle::deadlinePassedAt(Time::getMillis(), nextFrameAtMs))
        frameSpaced = false; // cleared even with nothing queued: a stale deadline would read as future after the wrap
    if (!frameSpaced)
        handleOneFrame();
    // now before the look: a frame pushed after it is stamped no earlier than now (SPEC 10.4).
    const uint32_t now = adapters.nowMs();
    uint32_t oldestMs = 0;
    const bool queued = mailbox.oldestIngressMs(oldestMs);
    const bool judgeSilence = heldSincePoll == 0 || silenceDeferred;
    silenceDeferred = !judgeSilence;
    heldSincePoll = 0;
    uint32_t next = engine.poll(now, queued, oldestMs, judgeSilence);
    if (frameSpaced) {
        const uint32_t spacedFor = Throttle::deadlinePassedAt(now, nextFrameAtMs) ? 0 : nextFrameAtMs - now;
        next = spacedFor < next ? spacedFor : next;
    }
    const uint32_t dropDue = serviceDrop(now);
    if (dropDue < next)
        next = dropDue;
    if (sideQueue.empty())
        releasePhonePackets();
#ifdef HAS_DRV2605
    const uint32_t hapticDue = haptics.poll(now);
    if (hapticDue < next)
        next = hapticDue;
#endif
    syncAwake();
    logDrops();
    logStacks();
#if defined(PIO_UNIT_TESTING)
    if (runPointForTest_)
        runPointForTest_(RunPoint::BEFORE_SCHEDULE);
#endif
    // Due time first, then the look for work: a wake() before the look is seen by it (and overwritten by nothing after
    // it, as RUN_SAME keeps the interval); one after it has set interval 0 itself, which run() keeps.
    setIntervalFromNow(next);
    if (workPending(Time::getMillis()))
        return 0; // one frame per run: a handshake frame can hold the loop for a while
#if defined(PIO_UNIT_TESTING)
    if (runPointForTest_)
        runPointForTest_(RunPoint::AFTER_RECHECK);
#endif
    return RUN_SAME;
}

// The drop waits until the phone has received what the side queue or kpTx held (SessionEnded / CANCELLED) or the grace
// ends, whichever is first; dropBleLink() skips a connection that is gone or replaced.
uint32_t KynoPlanGnssModule::serviceDrop(uint32_t nowMs)
{
    if (!dropPending.load())
        return UINT32_MAX;
    const bool done = delivered();
    if (!done && !Throttle::deadlinePassedAt(nowMs, dropDeadlineMs))
        return dropDeadlineMs - nowMs; // takeForPhone() or a tx complete wakes the module once it is delivered
#if KYNOPLAN_GNSS_DIAG
    LOG_DEBUG("KynoPlan GNSS: BLE link drop due (%s)", done ? "frames delivered" : "grace ended");
#endif
    dropPending = false;
    dropBleLink();
    return UINT32_MAX;
}

static uint32_t disconnectLink(uint16_t handle)
{
#if defined(PIO_UNIT_TESTING)
    if (KynoPlanGnssModule::disconnectResultForTest_)
        return KynoPlanGnssModule::disconnectResultForTest_();
#endif
#ifdef ARCH_NRF52
    return sd_ble_gap_disconnect(handle, BLE_HCI_REMOTE_USER_TERMINATED_CONNECTION);
#else
    (void)handle;
    return kynoplan::DISCONNECT_SUCCESS;
#endif
}

// Main loop, non-blocking. The check and the disconnect hold linkLock, so the BLE task's CONNECTED of a newer link
// cannot slip between them; the handle is the one CONNECTED reported (no BLEConnection is read).
void KynoPlanGnssModule::dropBleLink()
{
    bool live;
    uint32_t err = kynoplan::DISCONNECT_SUCCESS;
    unsigned attempts = 0;
    {
        concurrency::LockGuard g(&linkLock);
        live = physUp.load() && connGen.load() == droppedConnGen.load();
        if (live) {
#if defined(PIO_UNIT_TESTING)
            physicalDropsForTest_++;
            if (physicalDropForTest_)
                physicalDropForTest_();
#endif
            do {
                attempts++;
                err = disconnectLink(liveHandle);
            } while (kynoplan::disconnectRetryable(err) && attempts < kynoplan::DISCONNECT_ATTEMPTS);
        }
    }
#if KYNOPLAN_GNSS_DIAG
    // After the lock: with the log radio on, a log line waits for the BLE task, which may be waiting for linkLock.
    if (!live)
        LOG_DEBUG("KynoPlan GNSS: link drop cancelled, the link is already gone");
    else if (err == kynoplan::DISCONNECT_SUCCESS)
        LOG_DEBUG("KynoPlan GNSS: BLE link dropped");
    else if (kynoplan::disconnectLinkGone(err))
        LOG_DEBUG("KynoPlan GNSS: link drop found the link gone (error 0x%x)", (unsigned)err);
    else
        LOG_DEBUG("KynoPlan GNSS: BLE link drop failed (error 0x%x, %u attempts)", (unsigned)err, attempts);
#else
    (void)err;
    (void)attempts;
#endif
}

bool KynoPlanGnssModule::fillPhonePackets(size_t n)
{
    return phonePackets.fill(
        n,
        []() -> meshtastic_MeshPacket * {
#if defined(PIO_UNIT_TESTING)
            if (phonePoolDryForTest_)
                return nullptr;
#endif
            return packetPool.allocZeroed();
        },
        [](meshtastic_MeshPacket *p) { packetPool.release(p); });
}

// Main loop, with the side queue empty: no other task can take a packet now.
void KynoPlanGnssModule::releasePhonePackets()
{
    phonePackets.drain([](meshtastic_MeshPacket *p) { packetPool.release(p); });
}

meshtastic_MeshPacket *KynoPlanGnssModule::takeForPhone()
{
    if (sideQueue.empty()) {
        sideQueue.noteEmptyRead(); // a later read: everything taken before it has been received
        if (dropPending.load())
            wake();
        return nullptr;
    }
    meshtastic_MeshPacket *p = phonePackets.take(); // allocated on the main loop by sendFrame(), one per queued frame
    if (!p)
        return nullptr;
    size_t len = 0, remaining = 0;
    uint32_t id = 0;
    if (!sideQueue.pop(p->decoded.payload.bytes, sizeof(p->decoded.payload.bytes), len, id, remaining)) {
        if (!phonePackets.put(p)) // a link event flushed it meanwhile
            packetPool.release(p);
        return nullptr;
    }
    // The shape the phone has always received: from and to this node, decoded, hop limit 0, a fresh id
    p->which_payload_variant = meshtastic_MeshPacket_decoded_tag;
    p->from = p->to = nodeDB ? nodeDB->getNodeNum() : 0;
    p->hop_limit = 0;
    p->id = id;
    p->decoded.portnum = (meshtastic_PortNum)KYNOPLAN_GNSS_PORTNUM;
    p->decoded.payload.size = len;
    (void)remaining; // the drop waits for the next read, which proves this one arrived
    return p;
}

// One line per change of the handshake, session and stream state; never keys or coordinates.
void KynoPlanGnssModule::logTransitions()
{
#if KYNOPLAN_GNSS_DIAG
    if (engine.handshakePending() != loggedHandshake) {
        loggedHandshake = engine.handshakePending();
        LOG_DEBUG("KynoPlan GNSS: handshake %s", loggedHandshake ? "pending" : "over");
    }
    if (engine.sessionLive() != loggedSession) {
        loggedSession = engine.sessionLive();
        LOG_DEBUG("KynoPlan GNSS: session %s", loggedSession ? "established" : "ended");
    }
    const uint8_t stream = (uint8_t)engine.stream().state();
    if (stream != loggedStream) {
        LOG_DEBUG("KynoPlan GNSS: stream state %u -> %u", (unsigned)loggedStream, (unsigned)stream);
        loggedStream = stream;
    }
#endif
}

// Once at boot, after the store loaded: InternalFS use in bytes (room for a bond save?), numbers only. On nRF52
// fsUsedBytes() is one read-only lfs_traverse() of littlefs v1 (metadata blocks only).
void KynoPlanGnssModule::logFilesystem()
{
#if KYNOPLAN_GNSS_DIAG
    size_t total, used;
    {
#ifdef ARCH_NRF52
        concurrency::LockGuard guard(spiLock); // the lock NodeDB's factory reset holds around the filesystem
#endif
        total = fsTotalBytes();
        used = fsUsedBytes();
    }
    LOG_DEBUG("KynoPlan GNSS: InternalFS %u of %u bytes used, %u free", (unsigned)used, (unsigned)total,
              (unsigned)(total > used ? total - used : 0));
#endif
}

// Stack high-water marks of the loop and BLE tasks, every 60 s, for sizing them on the first hardware image.
void KynoPlanGnssModule::logStacks()
{
#if KYNOPLAN_GNSS_DIAG && defined(ARCH_NRF52)
    if (!Throttle::hasElapsed(lastStackLogMs, STACK_LOG_INTERVAL_MS))
        return;
    lastStackLogMs = Time::getMillis();
    void *ble = bleTask.load();
    LOG_DEBUG("KynoPlan GNSS: stack free words loop %u, BLE %u", (unsigned)uxTaskGetStackHighWaterMark((TaskHandle_t)loopTask),
              ble ? (unsigned)uxTaskGetStackHighWaterMark((TaskHandle_t)ble) : 0u);
    const kynoplan::crypto::SchedulerGuardStats g = kynoplan::crypto::backend::cc310GuardStats();
    LOG_DEBUG("KynoPlan GNSS: CC310 scheduler guard: %u calls, longest %u us, nested %u", (unsigned)g.guards, (unsigned)g.maxUs,
              (unsigned)g.nested);
#endif
}

void KynoPlanGnssModule::logDrops()
{
#if KYNOPLAN_GNSS_DIAG
    const uint32_t drops = fullDrops.load() + linkDownDrops.load() + staleDrops + gattRefused.load();
    if (drops != loggedDrops && Throttle::hasElapsed(lastDropLogMs, DROP_LOG_INTERVAL_MS)) {
        LOG_DEBUG("KynoPlan GNSS: %u frames dropped (mailbox full %u, link down %u, stale link %u, kpRx refused %u)",
                  (unsigned)drops, (unsigned)fullDrops.load(), (unsigned)linkDownDrops.load(), (unsigned)staleDrops,
                  (unsigned)gattRefused.load());
        loggedDrops = drops;
        lastDropLogMs = Time::getMillis();
    }
#endif
}

bool KynoPlanGnssModule::onButton(bool pressed, uint32_t nowMs)
{
#if KYNOPLAN_GNSS_DIAG
    if (logGesture.sample(pressed, nowMs) == kynoplan::Gesture::Event::TICK)
        LOG_DEBUG("KynoPlan GNSS: gesture HOLD");
#endif
    syncLink(); // a link event the BLE task raised since runOnce() ends the transaction before this sample can commit it
    uint32_t oldestMs = 0;
    // SPEC 10.4: a sample that can act sees the frames that arrived at or before it first (nowMs taken before the look,
    // as in runOnce()); an idle one leaves them to runOnce().
    const bool canAct = pressed || pressed != lastPressed || lastOwned || engine.buttonPressed();
    for (size_t i = 0; canAct && i < kynoplan::INGRESS_MAILBOX_SLOTS && mailbox.oldestIngressMs(oldestMs) &&
                       Throttle::deadlinePassedAt(nowMs, oldestMs);
         i++)
        handleOneFrame();
    const bool queued = mailbox.oldestIngressMs(oldestMs);
    const uint32_t startMs = Time::getMillis();
    const bool owned = engine.onButton(pressed, nowMs, queued, oldestMs);
    noteHeld(startMs, false); // a commit HOLD's durable write
    if (owned || pressed != lastPressed)
        wake(); // poll() schedules any haptic signal from here
    lastPressed = pressed;
    lastOwned = owned;
    syncAwake();
    return owned;
}

void KynoPlanGnssModule::syncReceiverAccuracy()
{
    const bool accuracy = kynoplanGnssReceiverAccuracy();
#if KYNOPLAN_GNSS_DIAG
    if (accuracy != lastReceiverAccuracy)
        LOG_DEBUG("KynoPlan GNSS: receiver estimates %s (GST matched %u, missed %u)", accuracy ? "on" : "off",
                  (unsigned)assembler.stats().gstMatched, (unsigned)assembler.stats().gstMissed);
    lastReceiverAccuracy = accuracy;
#endif
    assembler.setGstExpected(accuracy);
    engine.setReceiverAccuracy(accuracy);
}

void KynoPlanGnssModule::onDrainEnd(uint32_t monotonicMs)
{
    syncReceiverAccuracy(); // before poll(): a GST wait ends once the receiver went down
    assembler.poll(monotonicMs);
    kynoplan::GnssEpoch e;
    while (assembler.pop(e)) {
        if (e.valid)
            kynoplan::ledHeartbeat.noteFix(Time::getMillis()); // the status LED's double flash
        engine.onEpoch(e);
    }
    uint32_t heldMs = 0;
    if (assembler.heldEpochComplete(heldMs))
        engine.onEpochHeld(heldMs);
    if (engine.stream().hasPending())
        wake();
}

void KynoPlanGnssModule::tapByte(char c, uint32_t monotonicMs)
{
    if (instance)
        instance->onNmeaByte(c, monotonicMs);
}

void KynoPlanGnssModule::tapLineLost()
{
    if (instance)
        instance->assembler.dropPartialLine();
}

bool KynoPlanGnssModule::tapWantsAwake()
{
    return instance && instance->wantsReceiverAwake();
}

void KynoPlanGnssModule::tapDrainEnd(uint32_t monotonicMs)
{
    if (instance)
        instance->onDrainEnd(monotonicMs);
}

bool KynoPlanGnssModule::tapButton(bool pressed, uint32_t nowMs)
{
    return instance && instance->onButton(pressed, nowMs);
}

void KynoPlanGnssModule::tapLink(KynoplanBleLinkEvent ev, const KynoplanBlePeer *peer)
{
    if (KynoPlanGnssModule *m = instance)
        m->onBleLinkEvent(ev, peer);
}

void KynoPlanGnssModule::tapClientFrame(const uint8_t *data, size_t len)
{
    if (KynoPlanGnssModule *m = instance)
        m->onClientFrame(data, len);
}

void KynoPlanGnssModule::tapGattWrite(const uint8_t *data, size_t len, uint16_t mtu, bool kpTxEnabled)
{
    if (KynoPlanGnssModule *m = instance)
        m->onGattWrite(data, len, mtu, kpTxEnabled);
}

void KynoPlanGnssModule::tapGattTxComplete(uint8_t count)
{
    if (KynoPlanGnssModule *m = instance)
        m->onGattTxComplete(count);
}

meshtastic_MeshPacket *KynoPlanGnssModule::tapPhonePull()
{
    KynoPlanGnssModule *m = instance;
    return m ? m->takeForPhone() : nullptr;
}

uint32_t KynoPlanGnssModule::Adapters::nowMs()
{
    return Time::getMillis();
}

uint32_t KynoPlanGnssModule::Adapters::monotonicMs()
{
    return (uint32_t)Time::getMillisMonotonic();
}

uint32_t KynoPlanGnssModule::Adapters::unixTimeS()
{
    return getValidTime(RTCQualityDevice);
}

bool KynoPlanGnssModule::Adapters::random(uint8_t *out, size_t n)
{
    return kynoplan::crypto::randomBytes(out, n);
}

bool KynoPlanGnssModule::Adapters::ephemeralKeyPair(uint8_t priv[32], uint8_t pub[65])
{
    return kynoplan::crypto::p256GenerateKeyPair(priv, pub);
}

// BLE link up and not dropped, no link event the engine has not seen (SPEC 3.10, 5), and room in the side queue or a kpTx
// slot, so nothing is sealed for a frame that cannot be queued: a pending sample stays (counted at StopStream).
bool KynoPlanGnssModule::Adapters::linkUp()
{
    if (module.carrier == kynoplan::Carrier::GATT)
        return gattUp() && module.gattInFlight.count() < kynoplan::GATT_MAX_IN_FLIGHT &&
               gattLink()->slotFree(module.liveHandle.load());
    return service && module.bleUp.load() && !module.linkDropped() && module.linkGen.load() == module.processedLinkGen &&
           module.sideQueue.hasSpace();
}

// v1.2 3.11: a GATT-latched connection takes nothing more from the side queue, late answers included.
void KynoPlanGnssModule::Adapters::useCarrier(kynoplan::Carrier c, bool latched)
{
    module.carrier = c;
    if (latched && c == kynoplan::Carrier::GATT)
        module.sideQueue.flush();
}

// kpTx: the connection the engine knows, not dropped, notifications on and a whole frame per notification (3.1a).
bool KynoPlanGnssModule::Adapters::gattUp()
{
    kynoplan::GattLink *link = gattLink();
    return link && module.physUp.load() && !module.linkDropped() && module.gattGen.load() == module.processedGattGen &&
           kynoplan::gattNotifyFits(module.gattMtu.load(), kynoplan::MAX_FRAME_BYTES) &&
           link->notifyEnabled(module.liveHandle.load());
}

// SPEC 9.6: a sample waits while anything for the phone is unread, mesh traffic or an earlier port-300 frame; on GATT
// while a notification is in flight.
bool KynoPlanGnssModule::Adapters::queueEmpty()
{
    if (module.carrier == kynoplan::Carrier::GATT)
        return module.gattInFlight.idle();
    return service && service->isToPhoneQueueEmpty() && module.sideQueue.empty();
}

// The BLE side queue only, never toPhoneQueue, sendToMesh() or Router::send() (SPEC 3.4, 11). True only if queued
// with its packet: no link, a drop, a full queue, an unseen link event or a dry packetPool fail closed.
bool KynoPlanGnssModule::Adapters::sendFrame(const uint8_t *frame, size_t len)
{
    if (module.carrier == kynoplan::Carrier::GATT) { // one notification, nothing queued elsewhere (9.6)
        if (len > kynoplan::MAX_FRAME_BYTES || !linkUp() || !module.gattInFlight.tryAcquire())
            return false;
        if (gattLink()->notify(module.liveHandle.load(), frame, len)) {
            module.gattInFlight.submitted();
            return true;
        }
        module.gattInFlight.release();
        return false;
    }
    if (len > kynoplan::MAX_FRAME_BYTES || !linkUp() || !module.fillPhonePackets(module.sideQueue.size() + 1))
        return false;
    const uint32_t id = generatePacketId(); // main loop, as allocForSending() drew it
#if defined(PIO_UNIT_TESTING)
    if (beforeEnqueueForTest_)
        beforeEnqueueForTest_(); // another task's link event after linkUp()
#endif
    if (!module.sideQueue.push(frame, len, id, module.processedLinkGen, module.linkGen))
        return false;
    service->nudgeFromNum(); // the BLE client is notified (fromNum) and reads FromRadio
    return true;
}

uint32_t KynoPlanGnssModule::Adapters::nodeNum()
{
    return nodeDB ? nodeDB->getNodeNum() : 0;
}

// SPEC 6.4.3: the first 8 bytes of MyNodeInfo.device_id, which the client reads in this connection's config handshake.
// Never logged.
bool KynoPlanGnssModule::Adapters::hardwareId(uint8_t out[8])
{
    if (myNodeInfo.device_id.size < kynoplan::HARDWARE_ID_BYTES)
        return false;
    memcpy(out, myNodeInfo.device_id.bytes, kynoplan::HARDWARE_ID_BYTES);
    return true;
}

// SPEC 4.2: unhealthy (the engine adds self-test, store, identity), then rebroadcast mode, then the receiver.
// CORE_PORTNUMS_ONLY and event mode drop private ports on the mesh side, so they report REBROADCAST_MODE.
static_assert(_meshtastic_Config_DeviceConfig_RebroadcastMode_MIN == 0 &&
                  _meshtastic_Config_DeviceConfig_RebroadcastMode_MAX ==
                      meshtastic_Config_DeviceConfig_RebroadcastMode_CORE_PORTNUMS_ONLY,
              "a new rebroadcast mode: match availability() to Router::dispatchReceived()'s shouldIgnoreNonstandardPorts");
kynoplan::Availability KynoPlanGnssModule::Adapters::availability()
{
    if (!module.markersOk)
        return kynoplan_gnss_v1_Availability_AVAILABILITY_UNSPECIFIED;
#if USERPREFS_EVENT_MODE
    return kynoplan_gnss_v1_Availability_AVAILABILITY_REBROADCAST_MODE;
#else
    if (config.device.rebroadcast_mode == meshtastic_Config_DeviceConfig_RebroadcastMode_CORE_PORTNUMS_ONLY)
        return kynoplan_gnss_v1_Availability_AVAILABILITY_REBROADCAST_MODE;
#if MESHTASTIC_EXCLUDE_GPS
    return kynoplan_gnss_v1_Availability_AVAILABILITY_NO_GNSS;
#else
    if (!gps || config.position.gps_mode != meshtastic_Config_PositionConfig_GpsMode_ENABLED)
        return kynoplan_gnss_v1_Availability_AVAILABILITY_NO_GNSS;
    if (config.position.fixed_position)
        return kynoplan_gnss_v1_Availability_AVAILABILITY_FIXED_POSITION;
    return kynoplan_gnss_v1_Availability_AVAILABILITY_AVAILABLE;
#endif
#endif
}

void KynoPlanGnssModule::Adapters::haptic(kynoplan::HapticCue cue)
{
#ifdef HAS_DRV2605
    haptics.play(kynoplan::hapticProgram(cue), nowMs());
    module.wake(); // runOnce() schedules the slot restore
#else
    (void)cue;
#endif
}

// SUCCESS / FAILURE on the DRV2605 sequencer: the chip times both pulses, the main loop does not.
bool KynoPlanGnssModule::Adapters::pattern(kynoplan::HapticPattern p)
{
#ifdef HAS_DRV2605
    haptics.play(kynoplan::hapticProgram(p), nowMs());
    module.wake(); // runOnce() schedules the slot restore
    return true;
#else
    (void)p;
    return false;
#endif
}

void KynoPlanGnssModule::Adapters::stopPattern()
{
#ifdef HAS_DRV2605
    haptics.stop(); // and the upstream slots back
#endif
}

// SPEC 3.4 released peer, main loop (syncLink(), before any frame of the link): BondIdentity.h on Bluefruit.
bool KynoPlanGnssModule::LinkAdapter::peerIdentityAtConnect(const kynoplan::PeerIdentity *released, kynoplan::PeerIdentity &out)
{
    return kynoplan::peerIdentityAtConnect(linkBondAccess(), released, out);
}

// At the HOLD, main loop: the bond read under spiLock; the identity (IRK included) stays in RAM in LinkPolicy until
// the window ends.
bool KynoPlanGnssModule::LinkAdapter::bondedIdentityNow(kynoplan::PeerIdentity &out)
{
#if KYNOPLAN_GNSS_DIAG
    const uint32_t startUs = micros(); // bond_load_keys under spiLock (an RPA scans every bond file)
#endif
    const bool ok = kynoplan::bondedIdentityNow(linkBondAccess(), out);
#if KYNOPLAN_GNSS_DIAG
    LOG_DEBUG("KynoPlan GNSS: bond read at the HOLD took %u us (identity %d)", (unsigned)(micros() - startUs), (int)ok);
#endif
    return ok;
}

// Drain-then-drop of the connection the engine decided on (a newer one is neither muted nor dropped): logically gone
// at once, the side queue still drains, and runOnce() drops it once delivered or after the grace.
void KynoPlanGnssModule::LinkAdapter::requestDrop()
{
    const uint32_t target = module.processedConnGen;
    if (module.droppedConnGen.load() == target)
        return; // one drop per link
    module.dropDeadlineMs = module.adapters.nowMs() + DROP_GRACE_MS;
    module.dropPending = true;
    module.droppedConnGen = target;
    module.wake();
}

#endif // KYNOPLAN_GNSS_STREAM
