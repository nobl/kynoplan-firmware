#if defined(KYNOPLAN_GNSS_STREAM)

#include "KynoPlanGnssModule.h"
#include "BondIdentity.h"
#include "FSCommon.h"
#include "HapticProgram.h"
#include "KpCrypto.h"
#include "KynoPlanGnssPort.h"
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
// BLEConnection::loadBondKey() rewrites the connection's _bonded and _bond_id_addr (BLEConnection.cpp:265-270) that the
// BLE task reads: the module reads bonds through bond_load_keys() only. Any use below fails to compile.
#pragma GCC poison loadBondKey
#endif

// Only NRF52Bluetooth.cpp reports CONNECTED, which keys the per-connection Hello throttles (SPEC 7.4): another BLE
// stack would keep them until the next config restart. Native builds have no BLE stack (the suites inject the events).
#if !defined(ARCH_NRF52) && !defined(ARCH_PORTDUINO)
#error "KynoPlan GNSS: KynoplanBleLinkEvent::CONNECTED is reported by NRF52Bluetooth only"
#endif

KynoPlanGnssModule *kynoplanGnssModule = nullptr;
KynoPlanGnssModule *KynoPlanGnssModule::instance = nullptr;
#if defined(PIO_UNIT_TESTING)
void (*KynoPlanGnssModule::runPointForTest_)(RunPoint point) = nullptr;
void (*KynoPlanGnssModule::beforeEnqueueForTest_)() = nullptr;
uint32_t KynoPlanGnssModule::physicalDropsForTest_ = 0;
void (*KynoPlanGnssModule::physicalDropForTest_)() = nullptr;
kynoplan::BleBondAccess *KynoPlanGnssModule::bondAccessForTest_ = nullptr;
#endif

namespace
{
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
    void go() override { drv.go(); }
};
Drv2605Driver hapticDriver;
// Every KynoPlan program goes through it, so the upstream slots are back once it ends (ExternalNotificationModule's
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

ble_gap_addr_t toGap(const kynoplan::BleAddress &a)
{
    ble_gap_addr_t g = {};
    g.addr_type = a.type;
    memcpy(g.addr, a.addr, BLE_GAP_ADDR_LEN);
    return g;
}

// Bluefruit, main loop. The X1 accepts one link (SPEC 3.4): the first connected handle is it.
struct BluefruitBondAccess : kynoplan::BleBondAccess {
    bool peerAddress(kynoplan::BleAddress &out) override
    {
        uint16_t handle;
        if (Bluefruit.getConnectedHandles(&handle, 1) == 0)
            return false;
        BLEConnection *conn = Bluefruit.Connection(handle);
        if (!conn)
            return false;
        const ble_gap_addr_t a = conn->getPeerAddr(); // the identity address once the stack loaded the bond
        out.type = a.addr_type;
        memcpy(out.addr, a.addr, BLE_GAP_ADDR_LEN);
        return true;
    }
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
    // file with one ECB each (H9); an identity address opens its file directly.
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
#else
// No BLE stack: no link, no bond.
struct BluefruitBondAccess : kynoplan::BleBondAccess {
    bool peerAddress(kynoplan::BleAddress &) override { return false; }
    bool resolves(const kynoplan::BleAddress &, const uint8_t *) override { return false; }
    bool loadPeerId(const kynoplan::BleAddress &, kynoplan::BleAddress &, uint8_t *) override { return false; }
};
#endif
BluefruitBondAccess bondAccess;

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
        kynoplanGnssSetClientFrameTap(nullptr);
        kynoplanGnssSetLinkTap(nullptr);
        kynoplanGnssSetButtonTap(nullptr);
        kynoplanGnssSetTap(nullptr, nullptr, nullptr);
        kynoplan::EnrollmentStore::setFactoryResetTarget(nullptr);
        instance = nullptr;
    }
    if (kynoplanGnssModule == this)
        kynoplanGnssModule = nullptr;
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
    kynoplanGnssSetButtonTap(tapButton);
    kynoplanGnssSetLinkTap(tapLink);
    kynoplanGnssSetClientFrameTap(tapClientFrame);
    kynoplanGnssSetPhonePullTap(tapPhonePull);
    LOG_INFO("KynoPlan GNSS module started, availability %d", (int)engine.availability());
    return healthy;
}

// The client-frame tap already took the frame at ingress; this copy only must not reach another module or a NAK.
ProcessMessage KynoPlanGnssModule::handleReceived(const meshtastic_MeshPacket &)
{
    ignoreRequest = true;
    return ProcessMessage::STOP;
}

// BLE task (or the main loop on portduino): a copy only, no decode or crypto, no logging. Stamped at ingress, so a frame
// the Router delivers late (deferred local delivery) is still recognised as stale after a link event.
void KynoPlanGnssModule::onClientFrame(const uint8_t *data, size_t len)
{
    const uint32_t link = linkGen.load(); // link before bleUp and conn: see onBleLinkEvent()
    if (!bleUp.load() || linkDropped()) {
        linkDownDrops++; // no want_config since the close, or a drop requested: nothing may change
        return;
    }
    const uint32_t conn = connGen.load();
    if (mailbox.push(data, len, link, conn))
        wake();
    else
        fullDrops++;
#if KYNOPLAN_GNSS_DIAG
    void *task = currentTask();
    if (task != loopTask)
        bleTask = task; // for logStacks(); the BLE task on nRF52
#endif
}

void KynoPlanGnssModule::onBleLinkEvent(KynoplanBleLinkEvent ev)
{
    // the instant, bleUp and conn before link, so a reader that sees the new link generation also sees them
    const uint32_t at = Time::getMillis();
    linkEventMs = at;
    if (ev == KynoplanBleLinkEvent::CONNECTED)
        connectedMs = at; // its own stamp: a want_config right after it must not move the admission start
    bleUp = ev == KynoplanBleLinkEvent::CONFIG_START;
    if (ev == KynoplanBleLinkEvent::CONNECTED)
        connGen++; // a new physical link: no longer the dropped one; serviceDrop() cancels a pending drop
    if (ev == KynoplanBleLinkEvent::CONFIG_START)
        configGen++;
    linkGen++;
    // Every link event ends the session: what it left unread never reaches the restarted or next client (SPEC 3.4).
    // After linkGen, so a push for the old generation either landed before this flush or is refused.
    sideQueue.flush();
    wake();
}

// Cross-task wake, as NotifiedWorkerThread::notifyCommon() does it; runOnce() never overwrites it.
void KynoPlanGnssModule::wake()
{
    setInterval(0);
    runASAP = true;
    concurrency::mainDelay.interrupt();
}

bool KynoPlanGnssModule::workPending()
{
    return mailbox.size() || linkGen.load() != processedLinkGen || connGen.load() != processedConnGen;
}

void KynoPlanGnssModule::syncLink()
{
    using LinkEvent = kynoplan::ProtocolEngine::LinkEvent;
    const uint32_t link = linkGen.load();
    const uint32_t conn = connGen.load();
    const uint32_t restart = configGen.load();
    const uint32_t at = linkEventMs.load(); // no earlier than the events these generations count
    if (conn != processedConnGen) {
        processedConnGen = conn;
        processedConfigGen = restart;
        processedLinkGen = link;
        // before any frame of the new link (3.4 released peer), at its own CONNECTED instant (the admission start)
        engine.onLinkEvent(LinkEvent::NEW_CONNECTION, connectedMs.load());
    } else if (restart != processedConfigGen) {
        processedConfigGen = restart;
        processedLinkGen = link;
        engine.onLinkEvent(LinkEvent::CONFIG_RESTART, at);
    } else if (link != processedLinkGen) {
        processedLinkGen = link;
        engine.onLinkEvent(LinkEvent::CLOSED, at);
    }
    syncAwake();
}

bool KynoPlanGnssModule::handleOneFrame()
{
    if (!mailbox.pop(rxFrame))
        return false;
    syncLink(); // a link event after the pop's frame was stamped makes it stale
    if (rxFrame.linkGen == processedLinkGen) {
#if KYNOPLAN_GNSS_DIAG
        const uint32_t startMs = Time::getMillis();
#endif
        engine.onFrame(rxFrame.data, rxFrame.len, rxFrame.connGen, rxFrame.ingressMs);
#if KYNOPLAN_GNSS_DIAG
        const uint32_t heldMs = Time::getMillis() - startMs;
        if (heldMs >= SLOW_FRAME_LOG_MS)
            LOG_DEBUG("KynoPlan GNSS: frame held the main loop %u ms (handshake %d, session %d)", (unsigned)heldMs,
                      (int)engine.handshakePending(), (int)engine.sessionLive());
#endif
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
    handleOneFrame();
    // now before the look: a frame pushed after it is stamped no earlier than now (SPEC 10.4).
    const uint32_t now = adapters.nowMs();
    uint32_t oldestMs = 0;
    const bool queued = mailbox.oldestIngressMs(oldestMs);
    uint32_t next = engine.poll(now, queued, oldestMs);
    const uint32_t dropDue = serviceDrop(now);
    if (dropDue < next)
        next = dropDue;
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
    if (workPending())
        return 0; // one frame per run: a handshake frame can hold the loop for a while
#if defined(PIO_UNIT_TESTING)
    if (runPointForTest_)
        runPointForTest_(RunPoint::AFTER_RECHECK);
#endif
    return RUN_SAME;
}

// The drop waits for the side queue to drain (the phone reads SessionEnded / CANCELLED) or for the grace to end,
// whichever is first. A new connection since the request means the targeted link is gone: nothing to drop.
uint32_t KynoPlanGnssModule::serviceDrop(uint32_t nowMs)
{
    if (!dropPending.load())
        return UINT32_MAX;
    if (connGen.load() != droppedConnGen.load()) {
        dropPending = false;
#if KYNOPLAN_GNSS_DIAG
        LOG_DEBUG("KynoPlan GNSS: link drop cancelled, a new connection came first");
#endif
        return UINT32_MAX;
    }
    if (!sideQueue.empty() && !Throttle::deadlinePassedAt(nowMs, dropDeadlineMs))
        return dropDeadlineMs - nowMs; // takeForPhone() wakes the module when it takes the last frame
#if KYNOPLAN_GNSS_DIAG
    LOG_DEBUG("KynoPlan GNSS: BLE link dropped (%s)", sideQueue.empty() ? "side queue drained" : "grace ended");
#endif
    dropPending = false;
    dropBleLink();
    return UINT32_MAX;
}

// Main loop. The X1 accepts one link (SPEC 3.4): every connected handle is that link. Non-blocking; onDisconnect then
// reports CLOSED through the PhoneAPI as for any disconnect.
void KynoPlanGnssModule::dropBleLink()
{
#if defined(PIO_UNIT_TESTING)
    physicalDropsForTest_++;
    if (physicalDropForTest_)
        physicalDropForTest_();
#endif
#ifdef ARCH_NRF52
    uint16_t handles[BLE_MAX_CONNECTION];
    const uint8_t n = Bluefruit.getConnectedHandles(handles, BLE_MAX_CONNECTION);
    for (uint8_t i = 0; i < n; i++)
        Bluefruit.disconnect(handles[i]);
#endif
}

meshtastic_MeshPacket *KynoPlanGnssModule::takeForPhone()
{
    if (sideQueue.empty())
        return nullptr;
    meshtastic_MeshPacket *p = packetPool.allocZeroed();
    if (!p)
        return nullptr; // the frame stays queued; the next available() asks again
    size_t len = 0, remaining = 0;
    uint32_t id = 0;
    if (!sideQueue.pop(p->decoded.payload.bytes, sizeof(p->decoded.payload.bytes), len, id, remaining)) {
        packetPool.release(p); // a link event flushed it meanwhile
        return nullptr;
    }
    // The shape the phone has always received: from and to this node, decoded, hop limit 0, a fresh id
    p->which_payload_variant = meshtastic_MeshPacket_decoded_tag;
    p->from = p->to = nodeDB ? nodeDB->getNodeNum() : 0;
    p->hop_limit = 0;
    p->id = id;
    p->decoded.portnum = (meshtastic_PortNum)KYNOPLAN_GNSS_PORTNUM;
    p->decoded.payload.size = len;
    if (remaining == 0 && dropPending.load())
        wake(); // drained: the drop need not wait for the grace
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

// Once at boot, after the store loaded (H4: does a bond save have room?): the internal filesystem's use in bytes. On
// nRF52 fsUsedBytes() is one read-only lfs_traverse() of littlefs v1 (metadata blocks only); numbers only (PRIV-1).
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
#endif
}

void KynoPlanGnssModule::logDrops()
{
#if KYNOPLAN_GNSS_DIAG
    const uint32_t drops = fullDrops.load() + linkDownDrops.load() + staleDrops;
    if (drops != loggedDrops && Throttle::hasElapsed(lastDropLogMs, DROP_LOG_INTERVAL_MS)) {
        LOG_DEBUG("KynoPlan GNSS: %u frames dropped (mailbox full %u, link down %u, stale link %u)", (unsigned)drops,
                  (unsigned)fullDrops.load(), (unsigned)linkDownDrops.load(), (unsigned)staleDrops);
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
    // SPEC 10.4: the frames that arrived at or before the sample come first, so the press edge sees a Proof queued
    // before it. nowMs (the sample) before the look, as in runOnce(): a frame pushed after it is stamped no earlier.
    uint32_t oldestMs = 0;
    for (size_t i = 0;
         i < kynoplan::INGRESS_MAILBOX_SLOTS && mailbox.oldestIngressMs(oldestMs) && Throttle::deadlinePassedAt(nowMs, oldestMs);
         i++)
        handleOneFrame();
    const bool queued = mailbox.oldestIngressMs(oldestMs);
    const bool owned = engine.onButton(pressed, nowMs, queued, oldestMs);
    if (owned || pressed != lastPressed)
        wake(); // poll() schedules any haptic signal from here
    lastPressed = pressed;
    syncAwake();
    return owned;
}

void KynoPlanGnssModule::onDrainEnd(uint32_t monotonicMs)
{
    assembler.poll(monotonicMs);
    kynoplan::GnssEpoch e;
    while (assembler.pop(e))
        engine.onEpoch(e);
    if (engine.stream().hasPending())
        wake();
}

void KynoPlanGnssModule::tapByte(char c, uint32_t monotonicMs)
{
    if (instance)
        instance->onNmeaByte(c, monotonicMs);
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

void KynoPlanGnssModule::tapLink(KynoplanBleLinkEvent ev)
{
    if (KynoPlanGnssModule *m = instance)
        m->onBleLinkEvent(ev);
}

void KynoPlanGnssModule::tapClientFrame(const uint8_t *data, size_t len)
{
    if (KynoPlanGnssModule *m = instance)
        m->onClientFrame(data, len);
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

uint32_t KynoPlanGnssModule::Adapters::uptimeS()
{
    return Time::getUptimeSecs();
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

// BLE link up and not dropped, no link event the engine has not seen (SPEC 3.10, 5), and side-queue room, so nothing
// is sealed for a frame that cannot be queued. Down: nothing sealed, a pending sample stays (counted at StopStream).
bool KynoPlanGnssModule::Adapters::linkUp()
{
    return service && module.bleUp.load() && !module.linkDropped() && module.linkGen.load() == module.processedLinkGen &&
           module.sideQueue.hasSpace();
}

// SPEC 9.6: a sample waits while anything for the phone is unread, mesh traffic or an earlier port-300 frame.
bool KynoPlanGnssModule::Adapters::queueEmpty()
{
    return service && service->isToPhoneQueueEmpty() && module.sideQueue.empty();
}

// The BLE link only: the side queue the BLE PhoneAPI pulls, never toPhoneQueue, sendToMesh() or Router::send() (SPEC
// 3.4, 11). True only if the frame is queued: no link, a drop requested, a full side queue or a link event since the
// engine's last look is false (fails closed; the sample stays pending).
bool KynoPlanGnssModule::Adapters::sendFrame(const uint8_t *frame, size_t len)
{
    if (len > kynoplan::MAX_FRAME_BYTES || !linkUp())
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
    const uint32_t startUs = micros(); // H9: bond_load_keys under spiLock (an RPA scans every bond file)
#endif
    const bool ok = kynoplan::bondedIdentityNow(linkBondAccess(), out);
#if KYNOPLAN_GNSS_DIAG
    LOG_DEBUG("KynoPlan GNSS: bond read at the HOLD took %u us (identity %d)", (unsigned)(micros() - startUs), (int)ok);
#endif
    return ok;
}

// Drain-then-drop, main loop. The link is logically gone at once: nothing more is sealed or queued, ingress frames are
// dropped; what is already in the side queue still drains, and runOnce() drops the link once it has or after the grace.
// The target is the connection the main loop has processed (the one the release was decided on), never a newer one a
// CONNECTED from the BLE task has announced since: that link is neither muted nor dropped.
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
