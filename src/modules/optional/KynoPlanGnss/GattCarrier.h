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
// An empty write carries no Frame: dropped, so it latches nothing.
constexpr bool gattWriteAdmitted(uint16_t mtu, bool kpTxEnabled, size_t len)
{
    return mtu >= GATT_MIN_MTU && kpTxEnabled && len >= 1 && len <= GATT_WRITE_MAX_BYTES;
}

// One notification carries the whole frame: never one the stack would split or truncate.
constexpr bool gattNotifyFits(uint16_t mtu, size_t len)
{
    return mtu >= GATT_MIN_MTU && len <= MAX_FRAME_BYTES && len + 3 <= mtu;
}

// The connection's notification queue, shared by every characteristic: NRF52Bluetooth::setup() configures this depth.
constexpr uint8_t GATT_HVN_QUEUE = 3;

// kpTx notifications handed to the stack; the main loop takes, the BLE task completes. HVN_TX_COMPLETE counts every
// notification of the connection, so count() may run ahead of the truth; drained() never does.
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
    void release() { decrement(n_, 1); } // a notification the stack refused
    // The stack queued one: it is transmitted by the GATT_HVN_QUEUE-th completion after this at the latest (FIFO).
    void submitted() { left_ = GATT_HVN_QUEUE; }
    void completed(uint8_t count)
    {
        decrement(n_, count);
        decrement(left_, count);
    }
    void reset()
    {
        n_ = 0;
        left_ = 0;
    }
    uint8_t count() const { return n_.load(); }
    // idle(): flow control, may be early by others' completions; drained(): no kpTx notification can still be queued.
    bool idle() const { return count() == 0; }
    bool drained() const { return idle() && left_.load() == 0; }

  private:
    static void decrement(std::atomic<uint8_t> &v, uint8_t by)
    {
        uint8_t n = v.load();
        while (n && !v.compare_exchange_weak(n, (uint8_t)(by >= n ? 0 : n - by))) {
        }
    }
    std::atomic<uint8_t> n_{0};
    std::atomic<uint8_t> left_{0}; // completions still needed before drained()
};

// kpTx on the BLE stack (main loop); faked natively.
struct GattLink {
    virtual ~GattLink() {}
    virtual bool notifyEnabled(uint16_t connHandle) = 0;
    // The shared queue has room now. Another characteristic can still take it before notify().
    virtual bool slotFree(uint16_t connHandle) = 0;
    // One notification of exactly len bytes in a slot of the shared queue, never waiting for one; false: not queued.
    virtual bool notify(uint16_t connHandle, const uint8_t *frame, size_t len) = 0;
};

// The shared queue's slots, as GattLink uses them. Stack: pause()/resume() keep the task that frees connections out, and
// between them nothing waits: mtu() (0: not connected), freeSlots(), takeSlot(), giveSlot(), send().
template <class Stack> bool gattSlotFree(Stack &stack, uint16_t connHandle)
{
    stack.pause();
    const bool room = stack.mtu(connHandle) != 0 && stack.freeSlots(connHandle) != 0;
    stack.resume();
    return room;
}

// The slot goes back if the stack refuses the notification; an accepted one frees it at its HVN_TX_COMPLETE.
template <class Stack> bool gattNotifyNow(Stack &stack, uint16_t connHandle, const uint8_t *frame, size_t len)
{
    stack.pause();
    bool queued = false;
    if (gattNotifyFits(stack.mtu(connHandle), len) && stack.takeSlot(connHandle)) {
        queued = stack.send(connHandle, frame, len);
        if (!queued)
            stack.giveSlot(connHandle);
    }
    stack.resume();
    return queued;
}

} // namespace kynoplan

// The nRF52 kpTx (KynoPlanGatt.cpp) once its service began, else nullptr (natively always nullptr).
kynoplan::GattLink *kynoplanGattLink();

#endif // KYNOPLAN_GNSS_STREAM
