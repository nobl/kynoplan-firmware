#include "KynoPlanGnssHooks.h"

#if defined(KYNOPLAN_GNSS_STREAM)

#include "ReceiverGst.h"
#include "configuration.h"
#include "mesh/PhoneAPI.h"
#include <atomic>

namespace
{
KynoplanGnssByteFn tapOnByte = nullptr;
KynoplanGnssAwakeFn tapWantsAwake = nullptr;
KynoplanGnssDrainEndFn tapOnDrainEnd = nullptr;
std::atomic<KynoplanLinkFn> tapOnLink{nullptr};               // read from the BLE task
std::atomic<KynoplanClientFrameFn> tapOnClientFrame{nullptr}; // read from the BLE task
std::atomic<KynoplanPhonePullFn> tapPhonePull{nullptr};       // read from the BLE task
std::atomic<KynoplanGattWriteFn> tapGattWrite{nullptr};       // read from the BLE task
std::atomic<KynoplanGattTxCompleteFn> tapGattTxComplete{nullptr};
KynoplanButtonFn tapOnButton = nullptr;
std::atomic<int32_t> closesAhead{0}; // in-order closes whose onDisconnect has not run yet
kynoplan::ReceiverGstSession gstSession;
KynoplanGnssLineLostFn tapOnLineLost = nullptr;
#if defined(KYNOPLAN_GNSS_DIAG) && KYNOPLAN_GNSS_DIAG
bool diagAwaiting = false; // a GST command was out at the last service: its outcome is logged once
#endif

void lineLost()
{
    if (tapOnLineLost)
        tapOnLineLost();
}
} // namespace

bool kynoplanGnssReceiverAccuracy()
{
    return gstSession.accepted;
}

#if defined(PIO_UNIT_TESTING)
void kynoplanGnssSetReceiverAccuracyForTest(bool accepted)
{
    gstSession.accepted = accepted;
}
#endif

void kynoplanGnssSetLineLostTap(KynoplanGnssLineLostFn fn)
{
    tapOnLineLost = fn;
}

void kynoplanGnssReceiverSaved(const KynoplanReceiverIo &io)
{
    const char *const saveAck[] = {kynoplan::RECEIVER_SAVE_ACK};
    const char *matched = nullptr;
    io.awaitAny(saveAck, 1, kynoplan::RECEIVER_SAVE_ACK_WAIT_MS, &matched);
    lineLost(); // after the save's answer wait
}

void kynoplanGnssReceiverPoweredUp(uint32_t nowMs)
{
    gstSession.arm(nowMs);
#if defined(KYNOPLAN_GNSS_DIAG) && KYNOPLAN_GNSS_DIAG
    diagAwaiting = false;
#endif
}

void kynoplanGnssReceiverPoweredDown()
{
    gstSession.clear();
#if defined(KYNOPLAN_GNSS_DIAG) && KYNOPLAN_GNSS_DIAG
    diagAwaiting = false;
#endif
}

void kynoplanGnssReceiverService(const KynoplanReceiverIo &io, uint32_t nowMs)
{
    gstSession.service(io.write, nowMs);
#if defined(KYNOPLAN_GNSS_DIAG) && KYNOPLAN_GNSS_DIAG
    const kynoplan::GstAnswer answer = gstSession.last;
    if (diagAwaiting && !gstSession.awaiting)
        LOG_DEBUG("KynoPlan GNSS: receiver GST %s", answer == kynoplan::GstAnswer::ACCEPTED  ? "on (not saved)"
                                                    : answer == kynoplan::GstAnswer::REFUSED ? "refused"
                                                                                             : "unanswered");
    diagAwaiting = gstSession.awaiting;
#endif
}

bool kynoplanGnssReceiverAwaitsAnswer()
{
    return gstSession.awaiting;
}

void kynoplanGnssOnReceiverAnswerByte(char c)
{
    gstSession.onByte(c);
}

void kynoplanGnssSetPhonePullTap(KynoplanPhonePullFn fn)
{
    tapPhonePull = fn;
}

meshtastic_MeshPacket *kynoplanGnssTakeForPhone()
{
    KynoplanPhonePullFn fn = tapPhonePull.load();
    return fn ? fn() : nullptr;
}

void kynoplanGnssSetLinkTap(KynoplanLinkFn fn)
{
    tapOnLink = fn;
}

void kynoplanGnssOnBleLinkEvent(KynoplanBleLinkEvent ev, const KynoplanBlePeer *peer)
{
    if (KynoplanLinkFn fn = tapOnLink.load())
        fn(ev, peer);
}

void kynoplanGnssOnBleDisconnected(PhoneAPI *api)
{
    kynoplanGnssOnBleLinkEvent(KynoplanBleLinkEvent::DISCONNECTED);
    if (!api)
        return;
    closesAhead++; // before close(): if it blocks, onDisconnect may already run, and must not close concurrently
    api->close();
}

bool kynoplanGnssCloseForDisconnectCallback(PhoneAPI *api)
{
    int32_t ahead = closesAhead.load();
    while (ahead > 0) {
        if (closesAhead.compare_exchange_weak(ahead, ahead - 1)) {
#if defined(KYNOPLAN_GNSS_DIAG) && KYNOPLAN_GNSS_DIAG
            if (api && api->isConnected())
                LOG_DEBUG("KynoPlan GNSS: late close of an earlier link skipped");
#endif
            return false;
        }
    }
    if (api)
        api->close(); // no in-order close was made for it: the stock behaviour
    return true;
}

void kynoplanGnssResetBleClosesForTest()
{
    closesAhead = 0;
}

void kynoplanGnssSetClientFrameTap(KynoplanClientFrameFn fn)
{
    tapOnClientFrame = fn;
}

void kynoplanGnssOnClientFrame(const uint8_t *data, size_t len)
{
    if (KynoplanClientFrameFn fn = tapOnClientFrame.load())
        fn(data, len);
}

void kynoplanGnssSetGattTap(KynoplanGattWriteFn onWrite, KynoplanGattTxCompleteFn onTxComplete)
{
    tapGattWrite = onWrite;
    tapGattTxComplete = onTxComplete;
}

void kynoplanGnssOnGattWrite(const uint8_t *data, size_t len, uint16_t mtu, bool kpTxEnabled)
{
    if (KynoplanGattWriteFn fn = tapGattWrite.load())
        fn(data, len, mtu, kpTxEnabled);
}

void kynoplanGnssOnGattTxComplete(uint8_t count)
{
    if (KynoplanGattTxCompleteFn fn = tapGattTxComplete.load())
        fn(count);
}

void kynoplanGnssSetButtonTap(KynoplanButtonFn fn)
{
    tapOnButton = fn;
}

bool kynoplanGnssOnButton(bool pressed, uint32_t nowMs)
{
    return tapOnButton && tapOnButton(pressed, nowMs);
}

void kynoplanGnssSetTap(KynoplanGnssByteFn onByte, KynoplanGnssAwakeFn wantsAwake, KynoplanGnssDrainEndFn onDrainEnd)
{
    tapOnByte = onByte;
    tapWantsAwake = wantsAwake;
    tapOnDrainEnd = onDrainEnd;
}

void kynoplanGnssOnNmeaByte(char c, uint32_t monotonicMs)
{
    gstSession.onByte(c); // the GST answer, seen among the drained bytes
    if (tapOnByte)
        tapOnByte(c, monotonicMs);
}

void kynoplanGnssOnDrainEnd(uint32_t monotonicMs)
{
    if (tapOnDrainEnd)
        tapOnDrainEnd(monotonicMs);
}

bool kynoplanGnssWantsReceiverAwake()
{
    return tapWantsAwake && tapWantsAwake();
}

#if MESHTASTIC_EXCLUDE_GPS
void kynoplanGnssKick() {} // no GPS thread to wake
#endif

#endif
