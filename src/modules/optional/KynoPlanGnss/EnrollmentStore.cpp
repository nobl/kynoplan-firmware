#if defined(KYNOPLAN_GNSS_STREAM)

#include "EnrollmentStore.h"
#include "ServiceChanged.h"
#include "configuration.h"
#include <ErriezCRC32.h>
#include <ctype.h>
#include <initializer_list>
#include <string.h>

#include "FSCommon.h"
#include "SPILock.h"
#include "mesh/generated/meshtastic/admin.pb.h"
#include "mesh/generated/meshtastic/xmodem.pb.h"
#include "security/SecureZero.h"
#ifdef ARCH_NRF52
#include <nrf_sdm.h>
#include <nrf_soc.h>
#endif

namespace kynoplan
{

namespace
{

// On-disk image (VERSION 2), little-endian, fixed size. Changing any field means a new VERSION.
struct DiskImage {
    uint32_t magic;
    uint8_t version;
    uint8_t hasIdentity;
    uint8_t reserved[2];
    uint8_t identityPriv[ENROLL_PRIVKEY_LEN];
    uint8_t identityPub[ENROLL_PUBKEY_LEN];
    EnrollmentSlot slots[ENROLL_SLOT_COUNT];
    uint32_t crc; // crc32 over every preceding byte
} __attribute__((packed));

// VERSION_V1 image, written by v0 firmware: read once for its identity by migrateV1(), never written.
struct DiskImageV1 {
    uint32_t magic;
    uint8_t version;
    uint8_t hasIdentity;
    uint8_t failureCount;
    uint8_t reserved;
    uint32_t lockoutRemainingS;
    uint8_t identityPriv[ENROLL_PRIVKEY_LEN];
    uint8_t identityPub[ENROLL_PUBKEY_LEN];
    EnrollmentSlot slots[ENROLL_SLOT_COUNT];
    uint32_t crc;
} __attribute__((packed));

static_assert(sizeof(EnrollmentSlot) == 95, "slot layout is part of the file format");
static_assert(sizeof(DiskImage) == 489, "file layout is part of the file format");
static_assert(sizeof(DiskImageV1) == 493, "the v1 layout is fixed");
static_assert(offsetof(DiskImage, version) == offsetof(DiskImageV1, version), "the header is shared by every version");
static_assert(sizeof(DiskImageV1) <= ENROLLMENT_FILE_MAX_BYTES, "both images fit the storage limit");

using meshtastic_security::secure_zero;

// magic + version: enough to tell a newer format from damage, whatever the file length.
constexpr size_t HEADER_LEN = offsetof(DiskImage, version) + 1;
// The read buffer holds the larger image plus one byte, so an over-long file of either version is seen as such.
constexpr size_t IMAGE_MAX = sizeof(DiskImageV1) > sizeof(DiskImage) ? sizeof(DiskImageV1) : sizeof(DiskImage);

// Normalised-path buffer for isProtectedPath(), sized for every client path (normalising never lengthens one); a
// longer path is refused as protected.
constexpr size_t PROTECTED_PATH_NORM_MAX = sizeof(meshtastic_AdminMessage::delete_file_request);
static_assert(PROTECTED_PATH_NORM_MAX >= sizeof(meshtastic_XModem_buffer_t::bytes) + 1, "an XModem file name fits too");
// Failed rewrites after a filesystem format before tick() gives up (a failing write can block about 2 s).
constexpr uint8_t FORMAT_REWRITE_ATTEMPTS = 3;
static_assert(bondStoreDirOf("/adafruit/bond_prph") && !bondStoreDirOf("/adafruitx/bond") && !bondStoreDirOf("adafruit/x"),
              "bondStoreDirOf() matches the first segment only");

// Separators of either kind collapse, "." segments drop, case folds, so "/prefs//./KYNOPLAN_gnss.bin" cannot slip past.
// False (refuse) on any ".." segment, which could resolve onto a protected file, and on a path longer than norm.
bool normalisePath(const char *path, char (&norm)[PROTECTED_PATH_NORM_MAX])
{
    size_t n = 0;
    for (const char *seg = path; *seg;) {
        while (*seg == '/' || *seg == '\\')
            seg++;
        const char *end = seg;
        while (*end && *end != '/' && *end != '\\')
            end++;
        const size_t len = (size_t)(end - seg);
        if (len == 2 && seg[0] == '.' && seg[1] == '.')
            return false;
        if (len && !(len == 1 && seg[0] == '.')) {
            if (n + (n ? 1 : 0) + len >= sizeof(norm)) // separator, segment and the terminator
                return false;
            if (n)
                norm[n++] = '/';
            for (size_t i = 0; i < len; i++)
                norm[n++] = (char)tolower((unsigned char)seg[i]);
        }
        seg = end;
    }
    norm[n] = '\0';
    return true;
}

uint32_t fileMagic(const uint8_t *raw)
{
    uint32_t m;
    memcpy(&m, raw, sizeof(m));
    return m;
}

bool sameKeyId(const uint8_t *a, const uint8_t *b)
{
    return memcmp(a, b, ENROLL_KEY_ID_LEN) == 0;
}

#ifdef FSCom
// FSCom under spiLock: the lock NodeDB::factoryReset() holds around rmDir("/prefs"). Not recursive.
class FsOps : public FileOps
{
  public:
    void lock() override { spiLock->lock(); }
    void unlock() override { spiLock->unlock(); }
    FileStat stat(const char *path) override
    {
#if defined(ARCH_NRF52) || defined(ARCH_STM32)
        // exists() reports false for every lfs_stat error; only LFS_ERR_NOENT is evidence the file is absent.
        struct lfs_info info;
        FSCom._lockFS();
        const int rc = lfs_stat(FSCom._getFS(), path, &info);
        FSCom._unlockFS();
        return rc == LFS_ERR_OK ? FileStat::FOUND : rc == LFS_ERR_NOENT ? FileStat::NOT_FOUND : FileStat::ERROR;
#else
        return FSCom.exists(path) ? FileStat::FOUND : FileStat::NOT_FOUND;
#endif
    }
    bool mkdir(const char *path) override { return FSCom.mkdir(path); }
    bool remove(const char *path) override { return FSCom.remove(path); }
    bool create(const char *path, const uint8_t *buf, size_t len) override
    {
        File f = FSCom.open(path, FILE_O_WRITE); // appends on LittleFS nRF52: the caller removed any old file
        if (!f)
            return false;
        const size_t written = f.write(buf, len);
        f.close();
        return written == len;
    }
    EnrollmentStorage::ReadStatus read(const char *path, uint8_t *buf, size_t cap, size_t &n) override
    {
        return readEnrollmentFile(FSCom, stat(path), FILE_O_READ, buf, cap, n, path);
    }
    bool rename(const char *from, const char *to) override { return FSCom.rename(from, to); }
};

FsOps fsOps;
AtomicFileStorage fsStorage(fsOps);
#else
class NoStorage : public EnrollmentStorage
{
  public:
    ReadStatus read(uint8_t *, size_t, size_t &n) override
    {
        n = 0;
        return ReadStatus::MISSING;
    }
    bool write(const uint8_t *, size_t) override { return false; }
    bool remove() override { return true; }
};
NoStorage fsStorage;
#endif

#ifdef ARCH_NRF52
// GPREGRET2, cleared only by a power-on reset or brownout. Meshtastic and the bootloader use GPREGRET; in this tree only
// the ThinkNode M6 variant writes GPREGRET2, and the KynoPlan module is built for the X1 alone.
constexpr uint8_t RESET_PENDING_MAGIC = 0x4B;
class Gpregret2Flag : public RetainedFlag
{
  public:
    bool isSet() override
    {
        uint32_t v = 0;
        if (softDeviceOn())
            sd_power_gpregret_get(1, &v);
        else
            v = NRF_POWER->GPREGRET2;
        return (v & 0xFF) == RESET_PENDING_MAGIC;
    }
    void set() override { write(RESET_PENDING_MAGIC); }
    void clear() override { write(0); }

  private:
    // POWER is restricted while the SoftDevice runs (onFactoryReset() comes from the BLE task): only its calls then.
    static bool softDeviceOn()
    {
        uint8_t on = 0;
        return sd_softdevice_is_enabled(&on) == NRF_SUCCESS && on;
    }
    static void write(uint8_t v)
    {
        if (!softDeviceOn()) {
            NRF_POWER->GPREGRET2 = v;
            return;
        }
        sd_power_gpregret_clr(1, 0xFF);
        if (v)
            sd_power_gpregret_set(1, v);
    }
};
Gpregret2Flag resetPending;
#else
class RamFlag : public RetainedFlag
{
  public:
    bool isSet() override { return set_.load(); }
    void set() override { set_ = true; }
    void clear() override { set_ = false; }

  private:
    std::atomic<bool> set_{false};
};
RamFlag resetPending;
#endif

// RAII for FileOps::lock().
class OpsLock
{
  public:
    explicit OpsLock(FileOps &ops) : ops_(ops) { ops_.lock(); }
    ~OpsLock() { ops_.unlock(); }
    OpsLock(const OpsLock &) = delete;
    OpsLock &operator=(const OpsLock &) = delete;

  private:
    FileOps &ops_;
};

const char *const ENROLLMENT_DIR = "/prefs";

} // namespace

EnrollmentStorage &defaultEnrollmentStorage()
{
    return fsStorage; // namespace scope: built before any task runs, so onFactoryReset() may use it from any task
}

RetainedFlag &EnrollmentStore::resetPendingFlag()
{
    return resetPending;
}

bool AtomicFileStorage::removeIfPresent(const char *path)
{
    // Gone only on evidence: a stat error must not count as deleted while the key may still be on flash.
    const FileStat st = ops_.stat(path);
    if (st == FileStat::NOT_FOUND)
        return true;
    return ops_.remove(path) || ops_.stat(path) == FileStat::NOT_FOUND;
}

EnrollmentStorage::ReadStatus AtomicFileStorage::read(uint8_t *buf, size_t cap, size_t &n)
{
    OpsLock g(ops_);
    return ops_.read(ENROLLMENT_FILE_PATH, buf, cap, n);
}

bool AtomicFileStorage::write(const uint8_t *buf, size_t len)
{
    if (len > ENROLLMENT_FILE_MAX_BYTES)
        return false;
    OpsLock g(ops_);
    // A reset's remove() takes this lock too: it runs wholly before this section (latch seen here) or after it.
    if (EnrollmentStore::factoryResetLatched())
        return false;
    ops_.mkdir(ENROLLMENT_DIR); // fails harmlessly when it exists
    if (!removeIfPresent(ENROLLMENT_FILE_TMP_PATH))
        return false;
    bool ok = ops_.create(ENROLLMENT_FILE_TMP_PATH, buf, len);
    if (ok) {
        uint8_t back[ENROLLMENT_FILE_MAX_BYTES + 1];
        size_t n = 0;
        ok = ops_.read(ENROLLMENT_FILE_TMP_PATH, back, sizeof(back), n) == ReadStatus::OK && n == len &&
             memcmp(back, buf, len) == 0;
        secure_zero(back, sizeof(back));
    }
    ok = ok && ops_.rename(ENROLLMENT_FILE_TMP_PATH, ENROLLMENT_FILE_PATH); // atomic on LittleFS
    if (!ok)
        removeIfPresent(ENROLLMENT_FILE_TMP_PATH);
    return ok;
}

bool AtomicFileStorage::remove()
{
    OpsLock g(ops_);
    const bool file = removeIfPresent(ENROLLMENT_FILE_PATH); // first: the step that ends the old identity on flash
    const bool tmp = removeIfPresent(ENROLLMENT_FILE_TMP_PATH);
    return file && tmp;
}

void AtomicFileStorage::recover()
{
    OpsLock g(ops_);
    if (!removeIfPresent(ENROLLMENT_FILE_TMP_PATH))
        LOG_ERROR("KynoPlan enrollment store: stale temporary file not removed");
}

std::atomic<bool> EnrollmentStore::factoryResetLatched_{false};
std::atomic<EnrollmentStore *> EnrollmentStore::factoryResetTarget_{nullptr};
std::atomic<uint32_t> EnrollmentStore::formats_{0};
#if defined(PIO_UNIT_TESTING)
void (*EnrollmentStore::beforeWriteForTest_)() = nullptr;
#endif

void EnrollmentStore::clearState()
{
    secure_zero(&st_, sizeof(st_));
}

LoadStatus EnrollmentStore::migrateV1(const uint8_t *raw, size_t n)
{
    if (n != sizeof(DiskImageV1))
        return LoadStatus::CORRUPT;
    DiskImageV1 old;
    memcpy(&old, raw, sizeof(old));
    const bool intact = crc32Buffer(&old, offsetof(DiskImageV1, crc)) == old.crc;
    if (intact) {
        // Only the identity carries over; the v0 slots and the persistent counter are dropped.
        st_.hasIdentity = old.hasIdentity ? 1 : 0;
        memcpy(st_.identityPriv, old.identityPriv, sizeof(st_.identityPriv));
        memcpy(st_.identityPub, old.identityPub, sizeof(st_.identityPub));
    }
    secure_zero(&old, sizeof(old));
    if (!intact)
        return LoadStatus::CORRUPT;
    failedClosed_ = false; // a failed earlier load() must not block the write
    if (!persist()) {
        clearState();
        LOG_ERROR("KynoPlan enrollment store: v1 migration write failed, retried");
        return LoadStatus::READ_ERROR;
    }
    LOG_INFO("KynoPlan enrollment store migrated from v1: identity kept, v0 enrollments removed");
    return LoadStatus::OK;
}

LoadStatus EnrollmentStore::load()
{
    clearState();
    if (resetPendingFlag().isSet()) {
        // A reset rebooted before its delete held: finish it first, and load nothing until it holds (fail closed).
        failedClosed_ = !storage_.remove();
        if (failedClosed_) {
            loadStatus_ = LoadStatus::READ_ERROR;
            LOG_ERROR("KynoPlan enrollment store: factory reset delete still failing, feature unavailable");
            return loadStatus_;
        }
        resetPendingFlag().clear();
    }
    storage_.recover(); // a tmp an interrupted write or reset left holds an old key: gone before anything else

    DiskImage img;
    size_t n = 0;
    // One byte of headroom: a file longer than its image is corrupt, not silently truncated.
    uint8_t raw[IMAGE_MAX + 1];
    const auto rs = storage_.read(raw, sizeof(raw), n);
    const bool ours = n >= HEADER_LEN && fileMagic(raw) == MAGIC;
    const uint8_t version = n >= HEADER_LEN ? raw[offsetof(DiskImage, version)] : 0;
    LoadStatus status = LoadStatus::OK;
    if (rs == EnrollmentStorage::ReadStatus::MISSING) {
        status = LoadStatus::MISSING;
    } else if (rs == EnrollmentStorage::ReadStatus::ERROR) {
        status = LoadStatus::READ_ERROR;
    } else if (ours && version > VERSION) {
        // Checked before the length: a newer format may have a different size.
        status = LoadStatus::UNSUPPORTED_VERSION;
    } else if (ours && version == VERSION_V1) {
        status = migrateV1(raw, n);
    } else if (n != sizeof(DiskImage)) {
        status = LoadStatus::CORRUPT;
    } else {
        memcpy(&img, raw, sizeof(img));
        if (img.magic != MAGIC || img.version != VERSION || crc32Buffer(&img, offsetof(DiskImage, crc)) != img.crc) {
            status = LoadStatus::CORRUPT;
        } else {
            st_.hasIdentity = img.hasIdentity ? 1 : 0;
            memcpy(st_.identityPriv, img.identityPriv, sizeof(st_.identityPriv));
            memcpy(st_.identityPub, img.identityPub, sizeof(st_.identityPub));
            memcpy(st_.slots, img.slots, sizeof(st_.slots));
        }
        secure_zero(&img, sizeof(img));
    }
    secure_zero(raw, sizeof(raw));
    // Fail closed on anything but OK/MISSING: an empty but writable store would mint a new identity.
    failedClosed_ = status != LoadStatus::OK && status != LoadStatus::MISSING;
    if (failedClosed_) {
        clearState();
        LOG_WARN("KynoPlan enrollment store unreadable (status %u), feature unavailable", (unsigned)status);
    }
    loadStatus_ = status;
    return status;
}

bool EnrollmentStore::persist()
{
    if (!available())
        return false;
    DiskImage img;
    memset(&img, 0, sizeof(img));
    img.magic = MAGIC;
    img.version = VERSION;
    img.hasIdentity = st_.hasIdentity;
    memcpy(img.identityPriv, st_.identityPriv, sizeof(img.identityPriv));
    memcpy(img.identityPub, st_.identityPub, sizeof(img.identityPub));
    memcpy(img.slots, st_.slots, sizeof(img.slots));
    img.crc = crc32Buffer(&img, offsetof(DiskImage, crc));
#if defined(PIO_UNIT_TESTING)
    if (beforeWriteForTest_)
        beforeWriteForTest_();
#endif
    // Again right before the write: a reset from another task may have latched since the check above.
    const bool ok = available() && storage_.write(reinterpret_cast<const uint8_t *>(&img), sizeof(img));
    secure_zero(&img, sizeof(img));
    if (ok)
        loadStatus_ = LoadStatus::OK;
    else
        LOG_ERROR("KynoPlan enrollment store write failed");
    return ok;
}

EnrollResult EnrollmentStore::commit(State &previous)
{
    const bool ok = persist();
    if (!ok)
        st_ = previous;
    secure_zero(&previous, sizeof(previous));
    return ok ? EnrollResult::OK : EnrollResult::ERROR_STORAGE;
}

int EnrollmentStore::slotIndex(const uint8_t keyId[ENROLL_KEY_ID_LEN]) const
{
    for (size_t i = 0; i < ENROLL_SLOT_COUNT; i++)
        if ((st_.slots[i].flags & SLOT_FLAG_USED) && sameKeyId(st_.slots[i].keyId, keyId))
            return static_cast<int>(i);
    return -1;
}

const EnrollmentSlot *EnrollmentStore::find(const uint8_t keyId[ENROLL_KEY_ID_LEN]) const
{
    const int i = slotIndex(keyId);
    return i < 0 ? nullptr : &st_.slots[i];
}

size_t EnrollmentStore::slotsUsed() const
{
    size_t n = 0;
    for (const auto &s : st_.slots)
        n += (s.flags & SLOT_FLAG_USED) ? 1 : 0;
    return n;
}

size_t EnrollmentStore::list(EnrollmentSlot *out, size_t max) const
{
    size_t n = 0;
    for (const auto &s : st_.slots)
        if ((s.flags & SLOT_FLAG_USED) && n < max)
            out[n++] = s;
    return n;
}

bool EnrollmentStore::copyIdentityPrivate(uint8_t out[ENROLL_PRIVKEY_LEN]) const
{
    if (!st_.hasIdentity)
        return false;
    memcpy(out, st_.identityPriv, ENROLL_PRIVKEY_LEN);
    return true;
}

EnrollResult EnrollmentStore::setIdentity(const uint8_t priv[ENROLL_PRIVKEY_LEN], const uint8_t pub[ENROLL_PUBKEY_LEN])
{
    if (!available())
        return EnrollResult::ERROR_STORAGE;
    if (st_.hasIdentity || pub[0] != ENROLL_PUBKEY_PREFIX)
        return EnrollResult::ERROR_INVALID;
    State previous = st_;
    memcpy(st_.identityPriv, priv, ENROLL_PRIVKEY_LEN);
    memcpy(st_.identityPub, pub, ENROLL_PUBKEY_LEN);
    st_.hasIdentity = 1;
    return commit(previous);
}

EnrollResult EnrollmentStore::addSlot(const EnrollmentSlot &slot, bool replaceAll)
{
    if (!available())
        return EnrollResult::ERROR_STORAGE;
    if (slot.clientPublicKey[0] != ENROLL_PUBKEY_PREFIX || slot.labelLen > ENROLL_LABEL_MAX)
        return EnrollResult::ERROR_INVALID;
    if (slotIndex(slot.keyId) >= 0)
        return EnrollResult::ERROR_KEY_ID_COLLISION;
    State previous = st_;
    int target = -1;
    if (replaceAll) {
        memset(st_.slots, 0, sizeof(st_.slots));
        target = 0;
    } else {
        for (size_t i = 0; i < ENROLL_SLOT_COUNT && target < 0; i++)
            if (!(st_.slots[i].flags & SLOT_FLAG_USED))
                target = static_cast<int>(i);
        if (target < 0) {
            secure_zero(&previous, sizeof(previous));
            return EnrollResult::ERROR_SLOTS_FULL;
        }
    }
    st_.slots[target] = slot;
    // Bytes of the label past labelLen are not meaningful; keep them zero so the file is deterministic.
    memset(st_.slots[target].label + slot.labelLen, 0, ENROLL_LABEL_MAX - slot.labelLen);
    st_.slots[target].flags = SLOT_FLAG_USED;
    return commit(previous);
}

EnrollResult EnrollmentStore::revoke(const uint8_t keyId[ENROLL_KEY_ID_LEN])
{
    if (!available())
        return EnrollResult::ERROR_STORAGE;
    const int i = slotIndex(keyId);
    if (i < 0)
        return EnrollResult::ERROR_NOT_FOUND;
    State previous = st_;
    memset(&st_.slots[i], 0, sizeof(EnrollmentSlot));
    return commit(previous);
}

EnrollResult EnrollmentStore::revokeAllOthers(const uint8_t callerKeyId[ENROLL_KEY_ID_LEN])
{
    if (!available())
        return EnrollResult::ERROR_STORAGE;
    const int keep = slotIndex(callerKeyId);
    if (keep < 0)
        return EnrollResult::ERROR_NOT_FOUND;
    State previous = st_;
    for (size_t i = 0; i < ENROLL_SLOT_COUNT; i++)
        if (static_cast<int>(i) != keep)
            memset(&st_.slots[i], 0, sizeof(EnrollmentSlot));
    return commit(previous);
}

EnrollResult EnrollmentStore::rotate(const uint8_t callerKeyId[ENROLL_KEY_ID_LEN], const uint8_t newPub[ENROLL_PUBKEY_LEN],
                                     const uint8_t newKeyId[ENROLL_KEY_ID_LEN])
{
    if (!available())
        return EnrollResult::ERROR_STORAGE;
    const int i = slotIndex(callerKeyId);
    if (i < 0)
        return EnrollResult::ERROR_NOT_FOUND;
    if (newPub[0] != ENROLL_PUBKEY_PREFIX)
        return EnrollResult::ERROR_INVALID;
    if (slotIndex(newKeyId) >= 0)
        return EnrollResult::ERROR_KEY_ID_COLLISION;
    State previous = st_;
    memcpy(st_.slots[i].clientPublicKey, newPub, ENROLL_PUBKEY_LEN);
    memcpy(st_.slots[i].keyId, newKeyId, ENROLL_KEY_ID_LEN);
    return commit(previous);
}

void EnrollmentStore::tick()
{
    applyFactoryReset();
    const uint32_t formats = formats_.load();
    if (formats == seenFormats_)
        return;
    // Nothing to write back when latched (the reset wants the file gone), failed closed or empty.
    if (!available() || !st_.hasIdentity || persist()) {
        seenFormats_ = formats;
        rewriteFailures_ = 0;
    } else if (++rewriteFailures_ >= FORMAT_REWRITE_ATTEMPTS) {
        LOG_ERROR("KynoPlan enrollment store not rewritten after a filesystem format");
        seenFormats_ = formats;
        rewriteFailures_ = 0;
    }
}

EnrollResult EnrollmentStore::wipe()
{
    if (!storage_.remove())
        return EnrollResult::ERROR_STORAGE;
    clearState();
    failedClosed_ = false; // the factory-reset latch, if set, still holds
    loadStatus_ = LoadStatus::MISSING;
    return EnrollResult::OK;
}

void EnrollmentStore::setFactoryResetTarget(EnrollmentStore *store)
{
    factoryResetTarget_ = store;
}

bool EnrollmentStore::onFactoryReset()
{
    // May run on the BLE task: the latch first (seq_cst), then one locked delete; RAM is left to the main loop.
    factoryResetLatched_.store(true);
    resetPendingFlag().set(); // before the delete: a reboot before it holds makes the next load() finish it
    EnrollmentStore *t = factoryResetTarget_.load();
    const bool gone = (t ? t->storage_ : defaultEnrollmentStorage()).remove();
    if (!gone)
        LOG_ERROR("KynoPlan enrollment store delete failed on factory reset, retried from the main loop");
    return gone;
}

void EnrollmentStore::applyFactoryReset()
{
    if (!factoryResetLatched_.load())
        return;
    if (!resetDurable_)
        resetDurable_ = storage_.remove(); // normally already done by onFactoryReset(); retried until it holds
    if (resetApplied_)
        return;
    resetApplied_ = true;
    clearState();
    loadStatus_ = LoadStatus::MISSING;
}

bool EnrollmentStore::isProtectedPath(const char *path)
{
    if (!path)
        return false;
    char norm[PROTECTED_PATH_NORM_MAX];
    if (!normalisePath(path, norm))
        return true;
    // Prefix match so the ".tmp" write copy is covered too; the Service Changed record lists bonded identities.
    for (const char *p : {ENROLLMENT_FILE_PATH, SC_FILE_PATH})
        if (strncmp(norm, p + 1, strlen(p + 1)) == 0)
            return true;
    return false;
}

bool EnrollmentStore::isBondStorePath(const char *path)
{
    if (!path)
        return false;
    char norm[PROTECTED_PATH_NORM_MAX];
    if (!normalisePath(path, norm))
        return true;
    constexpr size_t len = sizeof(BOND_STORE_DIR) - 1;
    return strncmp(norm, BOND_STORE_DIR, len) == 0 && (norm[len] == '\0' || norm[len] == '/');
}

} // namespace kynoplan

#endif
