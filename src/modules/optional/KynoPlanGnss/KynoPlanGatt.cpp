#include "configuration.h" // ARCH_NRF52

#if defined(KYNOPLAN_GNSS_STREAM) && defined(ARCH_NRF52)

#include "GattCarrier.h"
#include "KynoPlanGatt.h"
#include "KynoPlanGnssHooks.h"
#include <atomic>

namespace
{
BLEService kpService(BLEUuid(kynoplan::GATT_SERVICE_UUID));
BLECharacteristic kpRx(BLEUuid(kynoplan::GATT_KPRX_UUID));
BLECharacteristic kpTx(BLEUuid(kynoplan::GATT_KPTX_UUID));
std::atomic<bool> ready{false}; // the service and both characteristics are in the attribute table
bool begun = false;

static_assert(kynoplan::GATT_UUID_BYTES == sizeof(ble_uuid128_t::uuid128), "128-bit UUIDs");

// BLE task: a copy into the module's mailbox, with what the admission rule needs (3.1a, 3.11).
void onKpRxWrite(uint16_t connHandle, BLECharacteristic *, uint8_t *data, uint16_t len)
{
    if (!ready.load())
        return;
    BLEConnection *conn = Bluefruit.Connection(connHandle);
    kynoplanGnssOnGattWrite(data, len, conn ? conn->getMtu() : 0, kpTx.notifyEnabled(connHandle));
}

// BLE task, in order with the writes: notifications off end the GATT session (3.11); turning them on opens nothing.
void onKpTxCccd(uint16_t, BLECharacteristic *, uint16_t value)
{
    if (ready.load() && !(value & BLE_GATT_HVX_NOTIFICATION))
        kynoplanGnssOnBleLinkEvent(KynoplanBleLinkEvent::KPTX_UNSUBSCRIBED);
}

// kpTx has no READ (3.1a): the stack checks permissions, not properties, so a read is refused here.
void refuseKpTxRead(uint16_t connHandle, BLECharacteristic *, ble_gatts_evt_read_t *)
{
    ble_gatts_rw_authorize_reply_params_t reply = {};
    reply.type = BLE_GATTS_AUTHORIZE_TYPE_READ;
    reply.params.read.gatt_status = BLE_GATT_STATUS_ATTERR_READ_NOT_PERMITTED;
    sd_ble_gatts_rw_authorize_reply(connHandle, &reply);
}

struct BluefruitGattLink : kynoplan::GattLink {
    bool notifyEnabled(uint16_t connHandle) override { return kpTx.notifyEnabled(connHandle); }
    // sd_ble_gatts_hvx() directly: one packet of exactly len bytes, no wait for Bluefruit's HVN semaphore.
    bool notify(uint16_t connHandle, const uint8_t *frame, size_t len) override
    {
        uint16_t n = (uint16_t)len;
        ble_gatts_hvx_params_t p = {};
        p.handle = kpTx.handles().value_handle;
        p.type = BLE_GATT_HVX_NOTIFICATION;
        p.p_len = &n;
        p.p_data = frame;
        return sd_ble_gatts_hvx(connHandle, &p) == NRF_SUCCESS;
    }
};
BluefruitGattLink gattLink;

bool fail(const char *what, err_t err)
{
    LOG_ERROR("KynoPlan GNSS: GATT %s begin failed (0x%x), GATT path off", what, (unsigned)err);
    return false;
}
} // namespace

kynoplan::GattLink *kynoplanGattLink()
{
    return ready.load() ? &gattLink : nullptr;
}

bool kynoplanGattBegin(BLEService &meshService)
{
    if (begun)
        return ready.load();
    begun = true;
    SecureMode_t rd, wr;
    meshService.getPermission(&rd, &wr);
    kpService.setPermission(rd, wr);
    err_t err = kpService.begin();
    if (err != ERROR_NONE)
        return fail("service", err); // no characteristic may follow: it would join the Meshtastic service

    kpRx.setProperties(CHR_PROPS_WRITE); // with response only
    kpRx.setPermission(SECMODE_NO_ACCESS, wr);
    kpRx.setFixedLen(0);
    kpRx.setMaxLen(kynoplan::GATT_WRITE_MAX_BYTES);
    kpRx.setWriteCallback(onKpRxWrite, false);
    if ((err = kpRx.begin()) != ERROR_NONE)
        return fail("kpRx", err);

    kpTx.setProperties(CHR_PROPS_NOTIFY);
    kpTx.setPermission(rd, SECMODE_NO_ACCESS); // the CCCD's write permission is derived from it
    kpTx.setFixedLen(0);
    kpTx.setMaxLen(kynoplan::MAX_FRAME_BYTES);
    kpTx.setCccdWriteCallback(onKpTxCccd, false);
    kpTx.setReadAuthorizeCallback(refuseKpTxRead, false);
    if ((err = kpTx.begin()) != ERROR_NONE)
        return fail("kpTx", err);

    ready = true;
#if defined(KYNOPLAN_GNSS_DIAG) && KYNOPLAN_GNSS_DIAG
    LOG_DEBUG("KynoPlan GNSS: GATT service up (kpRx 0x%x, kpTx 0x%x)", (unsigned)kpRx.handles().value_handle,
              (unsigned)kpTx.handles().value_handle);
#endif
    return true;
}

#endif
