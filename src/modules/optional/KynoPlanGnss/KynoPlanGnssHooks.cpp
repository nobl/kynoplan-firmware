#include "KynoPlanGnssHooks.h"

#if defined(KYNOPLAN_GNSS_STREAM)

#include "configuration.h"
#include <atomic>

namespace
{
KynoplanGnssByteFn tapOnByte = nullptr;
KynoplanGnssAwakeFn tapWantsAwake = nullptr;
KynoplanGnssDrainEndFn tapOnDrainEnd = nullptr;
std::atomic<KynoplanLinkFn> tapOnLink{nullptr};               // read from the BLE task
std::atomic<KynoplanClientFrameFn> tapOnClientFrame{nullptr}; // read from the BLE task
std::atomic<KynoplanPhonePullFn> tapPhonePull{nullptr};       // read from the BLE task
KynoplanButtonFn tapOnButton = nullptr;
} // namespace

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

void kynoplanGnssSetClientFrameTap(KynoplanClientFrameFn fn)
{
    tapOnClientFrame = fn;
}

void kynoplanGnssOnClientFrame(const uint8_t *data, size_t len)
{
    if (KynoplanClientFrameFn fn = tapOnClientFrame.load())
        fn(data, len);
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
