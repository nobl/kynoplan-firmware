#pragma once

#include "configuration.h"

#if defined(KYNOPLAN_GNSS_STREAM) && defined(ARCH_NRF52)

#include <bluefruit.h>

// The KynoPlan GATT service (v1.2 3.1a): kpRx write with response, kpTx notify only, not advertised. NRF52Bluetooth
// setup(), after the Meshtastic service, whose security it copies. False: not (fully) added, the GATT path stays off.
bool kynoplanGattBegin(BLEService &meshService);

#endif
