#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include "ProtocolConstants.h"
#include <atomic>
#include <stddef.h>
#include <stdint.h>

// The KynoPlan GATT service's rules (v1.2: 3.1a, 3.11, 9.6) without the BLE stack: KynoPlanGatt.cpp is the nRF52 side.
namespace kynoplan
{

// 3.1a UUIDs, little-endian as the SoftDevice takes them: base ad2fXXXX-1699-4ce6-b633-6de3076fec4c, XXXX at 12-13.
constexpr uint8_t GATT_UUID_BYTES = 16;
#define KYNOPLAN_GATT_UUID(lo) {0x4c, 0xec, 0x6f, 0x07, 0xe3, 0x6d, 0x33, 0xb6, 0xe6, 0x4c, 0x99, 0x16, (lo), 0x00, 0x2f, 0xad}
constexpr uint8_t GATT_SERVICE_UUID[GATT_UUID_BYTES] = KYNOPLAN_GATT_UUID(0x01);
constexpr uint8_t GATT_KPRX_UUID[GATT_UUID_BYTES] = KYNOPLAN_GATT_UUID(0x02);
constexpr uint8_t GATT_KPTX_UUID[GATT_UUID_BYTES] = KYNOPLAN_GATT_UUID(0x03);
#undef KYNOPLAN_GATT_UUID

// A kpRx write reaches the engine only on a link with MTU >= 236 and kpTx notifications on; ATT bounds it at 244.
constexpr bool gattWriteAdmitted(uint16_t mtu, bool kpTxEnabled, size_t len)
{
    return mtu >= GATT_MIN_MTU && kpTxEnabled && len <= GATT_WRITE_MAX_BYTES;
}

// One notification carries the whole frame: never one the stack would split or truncate.
constexpr bool gattNotifyFits(uint16_t mtu, size_t len)
{
    return mtu >= GATT_MIN_MTU && len <= MAX_FRAME_BYTES && len + 3 <= mtu;
}

// kpTx notifications handed to the stack and not yet reported transmitted; the main loop takes, the BLE task completes.
class GattInFlight
{
  public:
    bool tryAcquire()
    {
        uint8_t n = n_.load();
        while (n < GATT_MAX_IN_FLIGHT)
            if (n_.compare_exchange_weak(n, (uint8_t)(n + 1)))
                return true;
        return false;
    }
    void release() { completed(1); } // a notification the stack refused
    // HVN_TX_COMPLETE counts every notification of the connection, so another characteristic's can free a slot early.
    void completed(uint8_t count)
    {
        uint8_t n = n_.load();
        while (n && !n_.compare_exchange_weak(n, (uint8_t)(count >= n ? 0 : n - count))) {
        }
    }
    void reset() { n_ = 0; }
    uint8_t count() const { return n_.load(); }
    bool idle() const { return count() == 0; }

  private:
    std::atomic<uint8_t> n_{0};
};

// kpTx on the BLE stack (main loop); faked natively.
struct GattLink {
    virtual ~GattLink() {}
    virtual bool notifyEnabled(uint16_t connHandle) = 0;
    // One notification of exactly len bytes, never waiting; false: the stack did not take it.
    virtual bool notify(uint16_t connHandle, const uint8_t *frame, size_t len) = 0;
};

} // namespace kynoplan

// The nRF52 kpTx (KynoPlanGatt.cpp) once its service began, else nullptr (natively always nullptr).
kynoplan::GattLink *kynoplanGattLink();

#endif // KYNOPLAN_GNSS_STREAM
