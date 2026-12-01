#if defined(KYNOPLAN_GNSS_STREAM)

#include "KynoPlanGnssModule.h"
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

// DRV2605 library 1 effects; starting values, to be tuned on hardware.
#ifdef HAS_DRV2605
constexpr uint8_t HAPTIC_TICK_EFFECT = 1;   // strong click 100%
constexpr uint8_t HAPTIC_SHORT_EFFECT = 47; // buzz 1 100%
constexpr uint8_t HAPTIC_LONG_EFFECT = 15;  // 750 ms alert 100%
#endif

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
      store(storage), adapters(*this), engine(store, adapters, adapters, adapters, adapters, adapters)
{
    engine.setLinkDrop(&adapters);
}

KynoPlanGnssModule::~KynoPlanGnssModule()
{
    if (instance == this) {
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
    instance = this;
    kynoplanGnssSetTap(tapByte, tapWantsAwake, tapDrainEnd);
    kynoplanGnssSetButtonTap(tapButton);
    kynoplanGnssSetLinkTap(tapLink);
    kynoplanGnssSetClientFrameTap(tapClientFrame);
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
    if (!bleUp.load()) {
        linkDownDrops++; // no want_config since the close: nothing could reach the client, so nothing may change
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
    // bleUp and conn before link, so a reader that sees the new link generation also sees both
    bleUp = ev == KynoplanBleLinkEvent::CONFIG_START;
    if (ev == KynoplanBleLinkEvent::CONNECTED)
        connGen++;
    if (ev == KynoplanBleLinkEvent::CONFIG_START)
        configGen++;
    linkGen++;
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
    if (conn != processedConnGen) {
        processedConnGen = conn;
        processedConfigGen = restart;
        processedLinkGen = link;
        engine.onLinkEvent(LinkEvent::NEW_CONNECTION);
    } else if (restart != processedConfigGen) {
        processedConfigGen = restart;
        processedLinkGen = link;
        engine.onLinkEvent(LinkEvent::CONFIG_RESTART);
    } else if (link != processedLinkGen) {
        processedLinkGen = link;
        engine.onLinkEvent(LinkEvent::CLOSED);
    }
    syncAwake();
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
    syncLink();
    if (mailbox.pop(rxFrame)) {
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
    }
    // now before the look: a frame pushed after it is stamped no earlier than now (SPEC 10.4).
    const uint32_t now = adapters.nowMs();
    uint32_t oldestMs = 0;
    const bool queued = mailbox.oldestIngressMs(oldestMs);
    const uint32_t next = engine.poll(now, queued, oldestMs);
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
    // nowMs (the sample) before the look, as in runOnce(): a frame pushed after it is stamped no earlier (SPEC 10.4).
    uint32_t oldestMs = 0;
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

// BLE link up, no link event the engine has not seen (SPEC 3.10, 5), and phone queue room, so nothing is sealed for a
// frame that cannot be queued. Down: nothing sealed, a pending sample stays (counted as dropped at StopStream).
bool KynoPlanGnssModule::Adapters::linkUp()
{
    return service && module.bleUp.load() && module.linkGen.load() == module.processedLinkGen && service->hasToPhoneQueueSpace();
}

bool KynoPlanGnssModule::Adapters::queueEmpty()
{
    return service && service->isToPhoneQueueEmpty();
}

// Phone only: never sendToMesh() or Router::send() (SPEC 3.4, 11). True only if the frame is really queued: no link, a
// full phone queue (also one another task filled after linkUp()) or no packet available is false (fails closed).
bool KynoPlanGnssModule::Adapters::sendFrame(const uint8_t *frame, size_t len)
{
    if (len > kynoplan::MAX_FRAME_BYTES || !linkUp() || !router || !nodeDB)
        return false;
    meshtastic_MeshPacket *p = router->allocForSending();
    if (!p)
        return false;
    p->from = p->to = nodeDB->getNodeNum();
    p->hop_limit = 0;
    p->decoded.portnum = (meshtastic_PortNum)KYNOPLAN_GNSS_PORTNUM;
    p->decoded.payload.size = len;
    memcpy(p->decoded.payload.bytes, frame, len);
#if defined(PIO_UNIT_TESTING)
    if (beforeEnqueueForTest_)
        beforeEnqueueForTest_(); // another task's producer taking the last slot after linkUp()
#endif
    return service->trySendToPhone(p);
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

// SPEC 3.4 HOLD release. Placeholder until the Bluefruit LinkControl (S6): counted only, the link stays up.
void KynoPlanGnssModule::Adapters::requestDrop()
{
    module.dropRequests++;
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
    const uint8_t effect = cue == kynoplan::HapticCue::TICK    ? HAPTIC_TICK_EFFECT
                           : cue == kynoplan::HapticCue::SHORT ? HAPTIC_SHORT_EFFECT
                                                               : HAPTIC_LONG_EFFECT;
    drv.setWaveform(0, effect); // both slots before every go(): ExternalNotificationModule shares the driver
    drv.setWaveform(1, 0);
    drv.go();
#else
    (void)cue;
#endif
}

#endif // KYNOPLAN_GNSS_STREAM
