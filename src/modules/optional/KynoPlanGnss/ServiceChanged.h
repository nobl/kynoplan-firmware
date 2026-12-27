#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include <stddef.h>
#include <stdint.h>
#include <string.h>

// Service Changed once per bonded peer, attribute table and firmware version (v1.2 3.1a), without the BLE stack:
// KynoPlanGatt.cpp is the nRF52 side. A lost or unreadable record costs one more indication per bond, never a missed one.
namespace kynoplan
{

constexpr size_t SC_PEER_BYTES = 7; // [address type][identity address], the bond's key
constexpr uint8_t SC_LEDGER_PEERS = 8;
constexpr uint32_t SC_FILE_MAGIC = 0x3143534b; // "KSC1"
constexpr size_t SC_FILE_BYTES = 4 + 4 + 1 + SC_LEDGER_PEERS * SC_PEER_BYTES;
constexpr const char *SC_FILE_PATH = "/prefs/kynoplan_sc.bin"; // a factory reset removes it with /prefs
constexpr uint8_t SC_MAX_ATTEMPTS = 8;                         // per link: the stack refuses while an MTU exchange runs
// Bump for a change the table walk cannot see (UUIDs, permissions and declaration values are hashed).
constexpr uint8_t GATT_LAYOUT_REV = 1;
constexpr uint32_t SC_HASH_SEED = 2166136261u;

// SoftDevice codes that may clear later on the same link; the nRF52 glue static_asserts them.
constexpr uint32_t SC_ERR_INVALID_STATE = 0x8; // also: the peer has not enabled the indication
constexpr uint32_t SC_ERR_BUSY = 0x11;
constexpr uint32_t SC_ERR_SYS_ATTR_MISSING = 0x3401;
constexpr uint16_t SC_EVT_GATTS_WRITE = 0x50; // BLE_GATTS_EVT_WRITE
constexpr uint16_t SC_EVT_RW_AUTHORIZE_REQUEST = 0x51;
constexpr uint16_t SC_EVT_HVC = 0x53;
constexpr uint16_t SC_EVT_EXCHANGE_MTU_REQUEST = 0x55;

// A write to the Service Changed CCCD: Bluefruit does not store it with the bond, the glue does.
constexpr bool scCccdWrite(uint16_t evtId, uint16_t writeHandle, uint16_t scCccdHandle)
{
    return evtId == SC_EVT_GATTS_WRITE && scCccdHandle != 0 && writeHandle == scCccdHandle;
}

// The CCCD value a peer wrote turns indications on; anything else is no reason to try again.
constexpr bool scIndicationsOn(const uint8_t *value, size_t len)
{
    return len == 2 && (value[0] & 0x02) != 0;
}

// The peer's next request or confirmation, or the end of the MTU exchange: never a notification-rate event.
constexpr bool scRetryPoint(uint16_t evtId)
{
    return evtId == SC_EVT_GATTS_WRITE || evtId == SC_EVT_RW_AUTHORIZE_REQUEST || evtId == SC_EVT_HVC ||
           evtId == SC_EVT_EXCHANGE_MTU_REQUEST;
}

inline uint32_t scHashStep(uint32_t h, const uint8_t *p, size_t n) // FNV-1a
{
    for (size_t i = 0; i < n; i++)
        h = (h ^ p[i]) * 16777619u;
    return h;
}

// The table hash starts from the firmware version, so an update tells every bond again: the record outlives an older
// firmware, which never indicates its own table. Not covered: reinstalling the identical image after such a one.
inline uint32_t scHashSeed(const char *version)
{
    return scHashStep(scHashStep(SC_HASH_SEED, &GATT_LAYOUT_REV, 1), (const uint8_t *)version, strlen(version) + 1);
}

constexpr uint16_t SC_UUID_SERVICE_PRIMARY = 0x2800;
constexpr uint16_t SC_UUID_SERVICE_SECONDARY = 0x2801;
constexpr uint16_t SC_UUID_CHARACTERISTIC = 0x2803;
constexpr uint16_t SC_UUID_CCCD = 0x2902;
constexpr uint16_t SC_UUID_SERVICE_CHANGED = 0x2A05;

struct ScAttribute {
    uint16_t sigUuid;    // the 16-bit SIG UUID, 0 for a vendor one
    uint8_t uuid[16];    // the encoded UUID, of any kind
    uint8_t uuidLen;     // 0: the stack could not encode it
    uint8_t metadata[8]; // the stack's permissions and storage flags
    uint8_t metadataLen;
};

// The attribute table, handles from 1 without gaps; the SoftDevice's on the nRF52.
struct AttributeTableReader {
    virtual ~AttributeTableReader() {}
    virtual bool attribute(uint16_t handle, ScAttribute &out) = 0; // false: past the last attribute
    // A declaration's value, at most cap bytes. False: not readable.
    virtual bool value(uint16_t handle, uint8_t *buf, size_t cap, size_t &len) = 0;
};

struct ScTable {
    uint32_t hash;         // over every UUID, the metadata and the declarations' values
    uint16_t last;         // the last handle, 0 = an empty table
    uint16_t cccd;         // the Service Changed CCCD, 0 = not found
    uint16_t declarations; // services and characteristics read
};

inline ScTable scWalkTable(AttributeTableReader &reader, uint32_t seed)
{
    ScTable t = {seed, 0, 0, 0};
    bool afterScValue = false;
    ScAttribute a = {};
    for (uint16_t handle = 1; handle != 0 && reader.attribute(handle, a); handle++) {
        t.hash = scHashStep(t.hash, &a.uuidLen, 1);
        t.hash = scHashStep(t.hash, a.uuid, a.uuidLen);
        t.hash = scHashStep(t.hash, a.metadata, a.metadataLen);
        if (a.sigUuid == SC_UUID_SERVICE_PRIMARY || a.sigUuid == SC_UUID_SERVICE_SECONDARY ||
            a.sigUuid == SC_UUID_CHARACTERISTIC) {
            uint8_t bytes[20]; // a declaration: properties, value handle, a 128-bit UUID
            size_t len = 0;
            if (reader.value(handle, bytes, sizeof(bytes), len)) {
                t.hash = scHashStep(t.hash, bytes, len < sizeof(bytes) ? len : sizeof(bytes));
                t.declarations++;
            }
        }
        if (afterScValue && a.sigUuid == SC_UUID_CCCD) {
            t.cccd = handle;
            afterScValue = false;
        }
        if (a.sigUuid == SC_UUID_SERVICE_CHANGED)
            afterScValue = true;
        t.last = handle;
        a = {};
    }
    return t;
}

inline uint32_t scGet32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

inline void scPut32(uint8_t *p, uint32_t v)
{
    for (int i = 0; i < 4; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}

// The peers that confirmed Service Changed for the table with this hash; the oldest leaves when full.
class ServiceChangedLedger
{
  public:
    // Anything but a whole record of this table is an empty ledger.
    void load(const uint8_t *buf, size_t n, uint32_t tableHash)
    {
        hash_ = tableHash;
        count_ = 0;
        if (!buf || n != SC_FILE_BYTES || scGet32(buf) != SC_FILE_MAGIC || scGet32(buf + 4) != tableHash ||
            buf[8] > SC_LEDGER_PEERS)
            return;
        count_ = buf[8];
        memcpy(peers_, buf + 9, count_ * SC_PEER_BYTES);
    }
    bool contains(const uint8_t *peer) const
    {
        for (uint8_t i = 0; i < count_; i++)
            if (memcmp(peers_[i], peer, SC_PEER_BYTES) == 0)
                return true;
        return false;
    }
    void add(const uint8_t *peer)
    {
        if (contains(peer))
            return;
        if (count_ == SC_LEDGER_PEERS) {
            memmove(peers_[0], peers_[1], (SC_LEDGER_PEERS - 1) * SC_PEER_BYTES);
            count_--;
        }
        memcpy(peers_[count_++], peer, SC_PEER_BYTES);
    }
    void serialize(uint8_t out[SC_FILE_BYTES]) const
    {
        memset(out, 0, SC_FILE_BYTES);
        scPut32(out, SC_FILE_MAGIC);
        scPut32(out + 4, hash_);
        out[8] = count_;
        memcpy(out + 9, peers_, count_ * SC_PEER_BYTES);
    }
    uint8_t count() const { return count_; }

  private:
    uint32_t hash_ = 0;
    uint8_t count_ = 0;
    uint8_t peers_[SC_LEDGER_PEERS][SC_PEER_BYTES] = {};
};

struct ServiceChangedPort {
    virtual ~ServiceChangedPort() {}
    virtual uint32_t indicate(uint16_t connHandle) = 0; // sd_ble_gatts_service_changed over the whole user table
};

enum class ScOutcome : uint8_t { NONE, SENT, REFUSED, RETRY, GAVE_UP }; // REFUSED: a link's first refusal

// One peripheral link at a time, BLE task only. Only a confirmation is recorded.
class ServiceChangedTracker
{
  public:
    static constexpr uint16_t NO_CONN = 0xFFFF;

    void begin(uint32_t tableHash, const uint8_t *file, size_t n) { ledger_.load(file, n, tableHash); }

    // Encryption is up and the stack has restored the CCCDs. bondedPeer null: no stored bond (a new pairing).
    ScOutcome onSecured(uint16_t conn, const uint8_t *bondedPeer, ServiceChangedPort &port)
    {
        conn_ = NO_CONN;
        if (!bondedPeer || ledger_.contains(bondedPeer))
            return ScOutcome::NONE;
        conn_ = conn;
        memcpy(peer_, bondedPeer, SC_PEER_BYTES);
        attemptsLeft_ = SC_MAX_ATTEMPTS;
        sent_ = false;
        refused_ = false;
        return attempt(port);
    }
    // A retry point of the link; indicationsOn (a Service Changed CCCD write that enables them) earns a spent link one try.
    ScOutcome onLinkEvent(uint16_t conn, ServiceChangedPort &port, bool indicationsOn = false)
    {
        if (conn != conn_)
            return ScOutcome::NONE;
        if (indicationsOn && attemptsLeft_ == 0 && refused_)
            attemptsLeft_ = 1;
        return attempt(port);
    }
    // True: out holds the record to store.
    bool onConfirmed(uint16_t conn, uint8_t out[SC_FILE_BYTES])
    {
        if (conn != conn_ || !sent_)
            return false;
        conn_ = NO_CONN;
        return record(peer_, out);
    }
    // A new bond discovered this table itself.
    bool onNewBond(const uint8_t *peer, uint8_t out[SC_FILE_BYTES]) { return !ledger_.contains(peer) && record(peer, out); }
    void onDisconnected(uint16_t conn)
    {
        if (conn == conn_)
            conn_ = NO_CONN;
    }
    uint32_t lastError() const { return lastError_; }
    const ServiceChangedLedger &ledger() const { return ledger_; }

  private:
    ScOutcome attempt(ServiceChangedPort &port)
    {
        if (conn_ == NO_CONN || sent_ || attemptsLeft_ == 0)
            return ScOutcome::NONE;
        attemptsLeft_--;
        lastError_ = port.indicate(conn_);
        if (lastError_ == 0) {
            sent_ = true;
            return ScOutcome::SENT;
        }
        if (!transient())
            attemptsLeft_ = 0;
        if (!attemptsLeft_)
            return ScOutcome::GAVE_UP;
        const bool first = !refused_;
        refused_ = true;
        return first ? ScOutcome::REFUSED : ScOutcome::RETRY;
    }
    bool transient() const
    {
        return lastError_ == SC_ERR_INVALID_STATE || lastError_ == SC_ERR_BUSY || lastError_ == SC_ERR_SYS_ATTR_MISSING;
    }
    bool record(const uint8_t *peer, uint8_t out[SC_FILE_BYTES])
    {
        ledger_.add(peer);
        ledger_.serialize(out);
        return true;
    }

    ServiceChangedLedger ledger_;
    uint16_t conn_ = NO_CONN;
    uint8_t peer_[SC_PEER_BYTES] = {};
    uint8_t attemptsLeft_ = 0;
    bool sent_ = false;
    bool refused_ = false; // this link had a refusal
    uint32_t lastError_ = 0;
};

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
