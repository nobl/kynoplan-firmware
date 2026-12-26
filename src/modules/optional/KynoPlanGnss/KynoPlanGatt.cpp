#include "configuration.h" // ARCH_NRF52

#if defined(KYNOPLAN_GNSS_STREAM) && defined(ARCH_NRF52)

#include "BondCccdFile.h"
#include "FSCommon.h"
#include "GattCarrier.h"
#include "KynoPlanGatt.h"
#include "KynoPlanGnssHooks.h"
#include "SPILock.h"
#include "ServiceChanged.h"
#include <atomic>
#include <utility/bonding.h>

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
    // Through Bluefruit's queue slots, which every characteristic shares: at MTU >= 236 one packet (no split), and it
    // waits up to BLE_GENERIC_TIMEOUT (100 ms) only while all slots are taken, as Meshtastic's own notify() does.
    bool notify(uint16_t connHandle, const uint8_t *frame, size_t len) override
    {
        return kpTx.notify(connHandle, frame, (uint16_t)len);
    }
};
BluefruitGattLink gattLink;

// Service Changed (3.1a): the BLE task decides from RAM, the callback task stores, as Bluefruit stores its bonds.
static_assert(kynoplan::SC_ERR_INVALID_STATE == NRF_ERROR_INVALID_STATE && kynoplan::SC_ERR_BUSY == NRF_ERROR_BUSY &&
                  kynoplan::SC_ERR_SYS_ATTR_MISSING == BLE_ERROR_GATTS_SYS_ATTR_MISSING,
              "SoftDevice codes");
static_assert(kynoplan::SC_EVT_GATTS_WRITE == BLE_GATTS_EVT_WRITE &&
                  kynoplan::SC_EVT_RW_AUTHORIZE_REQUEST == BLE_GATTS_EVT_RW_AUTHORIZE_REQUEST &&
                  kynoplan::SC_EVT_HVC == BLE_GATTS_EVT_HVC &&
                  kynoplan::SC_EVT_EXCHANGE_MTU_REQUEST == BLE_GATTS_EVT_EXCHANGE_MTU_REQUEST,
              "SoftDevice events");
kynoplan::ServiceChangedTracker scTracker;
std::atomic<bool> scReady{false};
uint16_t scFirst = 0, scLast = 0; // the user attributes, the range the indication names
uint16_t scCccd = 0;              // the Service Changed CCCD, 0 = not found

struct SdServiceChanged : kynoplan::ServiceChangedPort {
    uint32_t indicate(uint16_t connHandle) override { return sd_ble_gatts_service_changed(connHandle, scFirst, scLast); }
} scPort;

// A plain rewrite: a lost or torn record only costs one more indication per bond. Never appended to an old file.
void storeScRecord(uint8_t *rec)
{
    bool ok;
    {
        concurrency::LockGuard guard(spiLock);
        FSCom.remove(kynoplan::SC_FILE_PATH);
        File f = FSCom.open(kynoplan::SC_FILE_PATH, FILE_O_WRITE);
        ok = f && f.size() == 0 && f.write(rec, kynoplan::SC_FILE_BYTES) == kynoplan::SC_FILE_BYTES;
        if (f)
            f.close();
    }
    if (!ok)
        LOG_WARN("KynoPlan GNSS: Service Changed record not stored");
}

void logSc(uint32_t outcome, uint32_t err)
{
    const char *what = outcome == (uint32_t)kynoplan::ScOutcome::SENT      ? "sent"
                       : outcome == (uint32_t)kynoplan::ScOutcome::GAVE_UP ? "not sent"
                       : outcome == (uint32_t)kynoplan::ScOutcome::REFUSED ? "refused, retrying"
                                                                           : "confirmed";
    LOG_INFO("KynoPlan GNSS: Service Changed %s (0x%x)", what, (unsigned)err);
}

// A peripheral link's bond key, the identity address Bluefruit files it under. False: no stored bond.
bool bondedPeer(BLEConnection *c, uint8_t peer[kynoplan::SC_PEER_BYTES])
{
    if (!c || c->getRole() != BLE_GAP_ROLE_PERIPH || !c->bonded())
        return false;
    const ble_gap_addr_t a = c->getPeerAddr();
    peer[0] = a.addr_type;
    memcpy(peer + 1, a.addr, BLE_GAP_ADDR_LEN);
    return true;
}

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

void kynoplanServiceChangedBegin()
{
    if (scReady.load() || sd_ble_gatts_initial_user_handle_get(&scFirst) != NRF_SUCCESS)
        return;
    uint32_t h = kynoplan::scHashStep(kynoplan::SC_HASH_SEED, &kynoplan::GATT_LAYOUT_REV, 1);
    unsigned decls = 0;
    bool afterScValue = false;
    for (uint16_t hdl = 1; hdl != 0; hdl++) {
        ble_uuid_t uuid;
        ble_gatts_attr_md_t md;
        memset(&md, 0, sizeof(md));
        uint8_t bytes[20]; // a declaration: properties, value handle, a 128-bit UUID
        uint8_t len = 0;
        if (sd_ble_gatts_attr_get(hdl, &uuid, &md) != NRF_SUCCESS)
            break;
        if (sd_ble_uuid_encode(&uuid, &len, bytes) != NRF_SUCCESS)
            len = 0;
        h = kynoplan::scHashStep(kynoplan::scHashStep(kynoplan::scHashStep(h, &len, 1), bytes, len), (uint8_t *)&md, sizeof(md));
        const bool sig = uuid.type == BLE_UUID_TYPE_BLE;
        if (sig && (uuid.uuid == BLE_UUID_SERVICE_PRIMARY || uuid.uuid == BLE_UUID_SERVICE_SECONDARY ||
                    uuid.uuid == BLE_UUID_CHARACTERISTIC)) {
            ble_gatts_value_t v = {sizeof(bytes), 0, bytes};
            if (sd_ble_gatts_value_get(BLE_CONN_HANDLE_INVALID, hdl, &v) == NRF_SUCCESS) {
                h = kynoplan::scHashStep(h, bytes, v.len < sizeof(bytes) ? v.len : sizeof(bytes));
                decls++;
            }
        }
        if (afterScValue && sig && uuid.uuid == BLE_UUID_DESCRIPTOR_CLIENT_CHAR_CONFIG) {
            scCccd = hdl;
            afterScValue = false;
        }
        if (sig && uuid.uuid == BLE_UUID_GATT_CHARACTERISTIC_SERVICE_CHANGED)
            afterScValue = true;
        scLast = hdl;
    }
    if (scLast < scFirst)
        return;
    uint8_t buf[kynoplan::SC_FILE_BYTES];
    int n = 0;
    {
        concurrency::LockGuard guard(spiLock);
        File f = FSCom.open(kynoplan::SC_FILE_PATH, FILE_O_READ);
        if (f) {
            n = f.read(buf, sizeof(buf));
            f.close();
        }
    }
    scTracker.begin(h, buf, n > 0 ? (size_t)n : 0);
    scReady = true;
    LOG_DEBUG("KynoPlan GNSS: GATT table 0x%08x (%u decl), handles %u-%u, SC CCCD %u, %u peers told", (unsigned)h, decls,
              (unsigned)scFirst, (unsigned)scLast, (unsigned)scCccd, (unsigned)scTracker.ledger().count());
}

void kynoplanGattOnBleEvent(ble_evt_t *evt)
{
    if (!scReady.load())
        return;
    const uint16_t conn = evt->evt.common_evt.conn_handle;
    uint8_t peer[kynoplan::SC_PEER_BYTES];
    uint8_t rec[kynoplan::SC_FILE_BYTES];
    kynoplan::ScOutcome out;
    switch (evt->header.evt_id) {
    case BLE_GAP_EVT_DISCONNECTED:
        scTracker.onDisconnected(conn);
        return;
    case BLE_GAP_EVT_CONN_SEC_UPDATE: { // Bluefruit restored the CCCDs before this callback
        BLEConnection *c = Bluefruit.Connection(conn);
        if (!c || c->getRole() != BLE_GAP_ROLE_PERIPH)
            return;
        out = scTracker.onSecured(conn, bondedPeer(c, peer) ? peer : nullptr, scPort);
        break;
    }
    case BLE_GAP_EVT_AUTH_STATUS: {
        const ble_gap_evt_auth_status_t &st = evt->evt.gap_evt.params.auth_status;
        if (st.auth_status == BLE_GAP_SEC_STATUS_SUCCESS && st.bonded && bondedPeer(Bluefruit.Connection(conn), peer) &&
            scTracker.onNewBond(peer, rec))
            ada_callback(rec, sizeof(rec), storeScRecord, rec);
        return;
    }
    case BLE_GATTS_EVT_SC_CONFIRM:
        if (scTracker.onConfirmed(conn, rec)) {
            ada_callback(rec, sizeof(rec), storeScRecord, rec);
            ada_callback(NULL, 0, logSc, (uint32_t)kynoplan::ScOutcome::NONE, 0);
        }
        return;
    default: {
        const uint16_t id = evt->header.evt_id;
        if (!kynoplan::scRetryPoint(id))
            return;
        const uint16_t wr = id == BLE_GATTS_EVT_WRITE ? evt->evt.gatts_evt.params.write.handle : 0;
        const bool scWrite = kynoplan::scCccdWrite(id, wr, scCccd);
        BLEConnection *c = Bluefruit.Connection(conn);
        if (scWrite && c && c->secured() && c->bonded())
            c->saveCccd(); // as BLEGatt does for its own CCCDs; the file work runs on the callback task
        out = scTracker.onLinkEvent(conn, scPort, scWrite);
        break;
    }
    }
    if (out == kynoplan::ScOutcome::SENT || out == kynoplan::ScOutcome::REFUSED || out == kynoplan::ScOutcome::GAVE_UP)
        ada_callback(NULL, 0, logSc, (uint32_t)out, scTracker.lastError());
}

// Bluefruit's CCCD save, corrected (BondCccdFile.h); callback task, as the original. Never creates a bond file.
static void kpSaveCccdDfr(uint8_t role, uint16_t connHandle, const ble_gap_addr_t *id)
{
    uint8_t blob[0xFF];
    uint16_t len = sizeof(blob);
    if (sd_ble_gatts_sys_attr_get(connHandle, blob, &len,
                                  BLE_GATTS_SYS_ATTR_FLAG_SYS_SRVCS | BLE_GATTS_SYS_ATTR_FLAG_USR_SRVCS) != NRF_SUCCESS)
        return;
    char name[40];
    const uint8_t *m = id->addr;
    snprintf(name, sizeof(name), role == BLE_GAP_ROLE_PERIPH ? BOND_FNAME_PRPH : BOND_FNAME_CNTR, m[0], m[1], m[2], m[3], m[4],
             m[5]);
    kynoplan::BondCccdSave r = kynoplan::BondCccdSave::REFUSED;
    {
        concurrency::LockGuard guard(spiLock);
        if (InternalFS.exists(name)) {
            Adafruit_LittleFS_Namespace::File f(name, Adafruit_LittleFS_Namespace::FILE_O_WRITE, InternalFS);
            if (f) {
                r = kynoplan::bondCccdRewrite(f, sizeof(bond_keys_t), blob, len);
                f.close();
            }
        }
    }
    if (r == kynoplan::BondCccdSave::REFUSED)
        LOG_WARN("KynoPlan GNSS: bond CCCDs not stored");
}

// Every bond_save_cccd() call, BLEGatt's included: the X1 env links with -Wl,--wrap on its mangled name.
bool kpWrapBondSaveCccd(uint8_t role, uint16_t connHandle,
                        const ble_gap_addr_t *id) __asm__("__wrap__Z14bond_save_cccdhtPK14ble_gap_addr_t") __attribute__((used));
bool kpWrapBondSaveCccd(uint8_t role, uint16_t connHandle, const ble_gap_addr_t *id)
{
    return ada_callback(id, sizeof(*id), kpSaveCccdDfr, role, connHandle, id);
}

#endif
