#pragma once

#include "configuration.h"

#if defined(KYNOPLAN_GNSS_STREAM) && defined(ARCH_NRF52)

#include <bluefruit.h>

// The KynoPlan GATT service (v1.2 3.1a): kpRx write with response, kpTx notify only, not advertised. NRF52Bluetooth
// setup(), after the Meshtastic service, whose security it copies. False: not (fully) added, the GATT path stays off.
bool kynoplanGattBegin(BLEService &meshService);
// After the last service, before advertising: hashes the attribute table and loads who was told of it (3.1a).
void kynoplanServiceChangedBegin();
// BLE task, every event: Service Changed once per bonded peer and table, sent after the CCCD restore.
void kynoplanGattOnBleEvent(ble_evt_t *evt);

#endif
