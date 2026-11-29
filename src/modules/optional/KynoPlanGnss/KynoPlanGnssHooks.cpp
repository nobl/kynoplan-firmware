#include "KynoPlanGnssHooks.h"

#if defined(KYNOPLAN_GNSS_STREAM)

#include "configuration.h"
#include <atomic>

namespace
{
KynoplanGnssByteFn tapOnByte = nullptr;
KynoplanGnssAwakeFn tapWantsAwake = nullptr;
KynoplanGnssDrainEndFn tapOnDrainEnd = nullptr;
std::atomic<KynoplanLinkFn> tapOnLink{nullptr}; // read from the BLE task
KynoplanButtonFn tapOnButton = nullptr;
} // namespace

void kynoplanGnssSetLinkTap(KynoplanLinkFn fn)
{
    tapOnLink = fn;
}

void kynoplanGnssOnBleLinkEvent(KynoplanBleLinkEvent ev)
{
    if (KynoplanLinkFn fn = tapOnLink.load())
        fn(ev);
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
