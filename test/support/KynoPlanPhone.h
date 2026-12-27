#pragma once
// The phone's end of the Meshtastic service, for suites that run KynoPlanGnssModule behind the PhoneAPI.
#include "PhoneAPI.h"
#include "mesh/mesh-pb-constants.h"
#include <unity.h>

/// A BLE (or serial) PhoneAPI whose link drops only when a case clears linkUp (what checkIsConnected() reports).
class TestPhone : public PhoneAPI
{
  public:
    explicit TestPhone(bool ble = true) { api_type = ble ? TYPE_BLE : TYPE_SERIAL; }
    bool linkUp = true;

  protected:
    bool checkIsConnected() override { return linkUp; }
};

inline void writeToRadio(PhoneAPI &api, const meshtastic_ToRadio &tr)
{
    uint8_t buf[meshtastic_ToRadio_size];
    const size_t len = pb_encode_to_bytes(buf, sizeof(buf), &meshtastic_ToRadio_msg, &tr);
    TEST_ASSERT_GREATER_THAN(0, len);
    api.handleToRadio(buf, len);
}
