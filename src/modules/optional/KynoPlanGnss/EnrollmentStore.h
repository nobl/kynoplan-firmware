#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include <atomic>
#include <stddef.h>
#include <stdint.h>

// Identity key pair, client slots and failure counter in one versioned, CRC-protected /prefs file, the private key's only
// home. NodeDB::factoryReset() latches it and deletes the file (onFactoryReset()), then /prefs; the main loop wipes RAM.
namespace kynoplan
{

constexpr size_t ENROLL_SLOT_COUNT = 4;
constexpr size_t ENROLL_PUBKEY_LEN = 65;
constexpr uint8_t ENROLL_PUBKEY_PREFIX = 0x04; // uncompressed P-256 point
constexpr size_t ENROLL_PRIVKEY_LEN = 32;
constexpr size_t ENROLL_KEY_ID_LEN = 8;
constexpr size_t ENROLL_LABEL_MAX = 16;

constexpr const char *ENROLLMENT_FILE_PATH = "/prefs/kynoplan_gnss.bin";
constexpr const char *ENROLLMENT_FILE_TMP_PATH = "/prefs/kynoplan_gnss.bin.tmp"; // AtomicFileStorage's write copy

// Failure counter policy (SPEC 7.4): from the 3rd failure the lockout is 10 min, doubling per further failure, 24 h cap.
constexpr uint32_t ENROLL_FAILURES_BEFORE_LOCKOUT = 3;
constexpr uint32_t ENROLL_LOCKOUT_BASE_S = 600;
constexpr uint32_t ENROLL_LOCKOUT_MAX_S = 86400;
// Countdown writes are flash wear; a reboot loses at most this much countdown (the lockout only gets longer).
constexpr uint32_t ENROLL_LOCKOUT_PERSIST_INTERVAL_S = 600;
// The first countdown write after load() comes this early, so frequent reboots still count down; a reboot loop shorter
// than this makes no progress, but the persisted lockout is never shorter than the true one.
constexpr uint32_t ENROLL_LOCKOUT_FIRST_PERSIST_S = 60;
// A failed write is retried from tick(), the delay doubling from this up to ENROLL_LOCKOUT_PERSIST_INTERVAL_S.
constexpr uint32_t ENROLL_PERSIST_RETRY_MIN_S = 10;

enum class EnrollResult : uint8_t {
    OK = 0,
    ERROR_STORAGE,          // the file could not be written; nothing changed
    ERROR_SLOTS_FULL,       // all slots used and replace_all not requested
    ERROR_KEY_ID_COLLISION, // the key_id is already enrolled
    ERROR_NOT_FOUND,        // no slot with that key_id
    ERROR_INVALID,          // malformed argument (key prefix, label length) or identity already present
};

// Any status but OK/MISSING fails closed (empty, writes ERROR_STORAGE, lockout ENROLL_LOCKOUT_MAX_S, !available()) until an
// OK/MISSING load() or wipe(): a bad read, CORRUPT included, never mints a new identity or clears a lockout.
enum class LoadStatus : uint8_t {
    OK = 0,
    MISSING,             // no file: first start or after a factory reset
    CORRUPT,             // wrong length, bad magic, version 0 or CRC mismatch; final, never retried
    READ_ERROR,          // the filesystem failed to open or read an existing file; the engine retries load() with backoff
    UNSUPPORTED_VERSION, // valid magic, newer format (written by newer firmware before a downgrade)
};

struct EnrollmentSlot {
    uint8_t clientPublicKey[ENROLL_PUBKEY_LEN];
    uint8_t keyId[ENROLL_KEY_ID_LEN];
    uint8_t label[ENROLL_LABEL_MAX];
    uint8_t labelLen;
    uint8_t flags; // bit 0: slot in use
    uint32_t enrolledUnixS;
} __attribute__((packed));

constexpr uint8_t SLOT_FLAG_USED = 0x01;

constexpr size_t ENROLLMENT_FILE_MAX_BYTES = 512; // the image is 493 bytes

// Byte storage behind the store. The default implementation is AtomicFileStorage on the Meshtastic filesystem; tests
// inject failures through it.
class EnrollmentStorage
{
  public:
    enum class ReadStatus : uint8_t { OK, MISSING, ERROR };
    virtual ~EnrollmentStorage() {}
    // Reads up to cap bytes; n is the number read.
    virtual ReadStatus read(uint8_t *buf, size_t cap, size_t &n) = 0;
    // Atomically replaces the whole file; false means the previous content is untouched. Refused once a factory reset
    // latched (checked inside the same critical section as the replace).
    virtual bool write(const uint8_t *buf, size_t len) = 0;
    // Deletes the file and any temporary copy; true only once both are gone. Safe from any task.
    virtual bool remove() = 0;
    // Boot, before the first read: deletes a temporary copy an interrupted write or reset left behind.
    virtual void recover() {}
};

// Result of a stat of the file. FSCom.exists() folds stat errors into false on LittleFS, so it cannot give ERROR.
enum class FileStat : uint8_t { FOUND, NOT_FOUND, ERROR };

// The filesystem operations AtomicFileStorage needs. Every call but lock()/unlock() is made with the lock held.
class FileOps
{
  public:
    virtual ~FileOps() {}
    virtual void lock() = 0; // spiLock in the device build: the lock NodeDB's rmDir("/prefs") holds
    virtual void unlock() = 0;
    virtual FileStat stat(const char *path) = 0;
    virtual bool mkdir(const char *path) = 0;
    virtual bool remove(const char *path) = 0;
    // A new file holding exactly buf (any old file at path already removed), closed.
    virtual bool create(const char *path, const uint8_t *buf, size_t len) = 0;
    virtual EnrollmentStorage::ReadStatus read(const char *path, uint8_t *buf, size_t cap, size_t &n) = 0;
    virtual bool rename(const char *from, const char *to) = 0;
};

// ENROLLMENT_FILE_PATH through ops: each operation is one critical section of ops' lock, and write() checks the
// factory-reset latch inside its section, so a reset's remove() is ordered wholly before or after it.
class AtomicFileStorage : public EnrollmentStorage
{
  public:
    explicit AtomicFileStorage(FileOps &ops) : ops_(ops) {}
    ReadStatus read(uint8_t *buf, size_t cap, size_t &n) override;
    bool write(const uint8_t *buf, size_t len) override;
    bool remove() override;
    void recover() override;

  private:
    bool removeIfPresent(const char *path);
    FileOps &ops_;
};

// Reads the file through fs (FSCom in the device build). MISSING needs both a NOT_FOUND stat and a failed open: a file
// that opens is read whatever the stat said, and a failed stat is ERROR, so a flaky stat never reads as a fresh store.
template <class Fs, class Mode>
EnrollmentStorage::ReadStatus readEnrollmentFile(Fs &fs, FileStat stat, Mode readMode, uint8_t *buf, size_t cap, size_t &n,
                                                 const char *path = ENROLLMENT_FILE_PATH)
{
    n = 0;
    auto f = fs.open(path, readMode);
    if (!f)
        return stat == FileStat::NOT_FOUND ? EnrollmentStorage::ReadStatus::MISSING : EnrollmentStorage::ReadStatus::ERROR;
    const int got = static_cast<int>(f.read(buf, cap));
    f.close();
    if (got < 0)
        return EnrollmentStorage::ReadStatus::ERROR;
    n = static_cast<size_t>(got);
    return EnrollmentStorage::ReadStatus::OK;
}

// AtomicFileStorage on FSCom under spiLock (write tmp, full readback, rename); read-only failure everywhere without FSCom.
EnrollmentStorage &defaultEnrollmentStorage();

// One flag that survives a soft reboot (crash, watchdog, the reset's own reboot) but not a power cycle.
class RetainedFlag
{
  public:
    virtual ~RetainedFlag() {}
    virtual bool isSet() = 0;
    virtual void set() = 0;
    virtual void clear() = 0;
};

// Not thread-safe: every call but onFactoryReset() and factoryResetLatched() must run on the main loop thread.
class EnrollmentStore
{
  public:
    static constexpr uint32_t MAGIC = 0x4E45504Bu; // "KPEN"
    static constexpr uint8_t VERSION = 1;

    explicit EnrollmentStore(EnrollmentStorage &storage = defaultEnrollmentStorage()) : storage_(storage) {}

    // nowS is monotonic uptime seconds. Safe to call again to retry after READ_ERROR; see LoadStatus for failure handling.
    // With resetPendingFlag() set it first deletes the file; READ_ERROR (nothing loaded) until that delete holds.
    LoadStatus load(uint32_t nowS);
    LoadStatus lastLoadStatus() const { return loadStatus_; }
    // False while failed closed after a bad load, or after a factory reset until reboot: the feature is unavailable.
    bool available() const { return !failedClosed_ && !factoryResetLatched_.load(); }

    // Identity key pair, generated by the caller. Refused once an identity exists; only wipe() (factory reset) clears it.
    bool hasIdentity() const { return st_.hasIdentity != 0; }
    EnrollResult setIdentity(const uint8_t priv[ENROLL_PRIVKEY_LEN], const uint8_t pub[ENROLL_PUBKEY_LEN]);
    const uint8_t *identityPublic() const { return st_.identityPub; }
    bool copyIdentityPrivate(uint8_t out[ENROLL_PRIVKEY_LEN]) const;

    // A successful add also resets the failure counter in the same write. replaceAll revokes every other slot atomically.
    EnrollResult addSlot(const EnrollmentSlot &slot, bool replaceAll);
    EnrollResult revoke(const uint8_t keyId[ENROLL_KEY_ID_LEN]);
    EnrollResult revokeAllOthers(const uint8_t callerKeyId[ENROLL_KEY_ID_LEN]);
    // Replaces the caller's key, keeping slot position, label and enrollment time.
    EnrollResult rotate(const uint8_t callerKeyId[ENROLL_KEY_ID_LEN], const uint8_t newPub[ENROLL_PUBKEY_LEN],
                        const uint8_t newKeyId[ENROLL_KEY_ID_LEN]);

    const EnrollmentSlot *find(const uint8_t keyId[ENROLL_KEY_ID_LEN]) const;
    size_t list(EnrollmentSlot *out, size_t max) const;
    size_t slotsUsed() const;

    // A failed write still counts the failure in memory (fail closed): rolling it back would reward an attacker who can
    // make the flash write fail. The result is ERROR_STORAGE in that case.
    EnrollResult recordFailure(uint32_t nowS);
    EnrollResult recordSuccess();
    uint32_t failureCount() const { return st_.failureCount; }
    // ENROLL_LOCKOUT_MAX_S while !available() (fail closed).
    uint32_t lockoutRemainingS(uint32_t nowS) const;
    // applyFactoryReset(); persists the decremented lockout at most every ENROLL_LOCKOUT_PERSIST_INTERVAL_S (first after
    // load() sooner, and at expiry), and retries any state a failed write left unsaved with backoff.
    void tick(uint32_t nowS);
    static uint32_t lockoutForFailures(uint32_t failures);

    // Deletes the file and empties the store, lifting a failed-closed load. State is kept if the delete fails.
    EnrollResult wipe();

    // The module's instance, whose storage onFactoryReset() deletes from (default storage if none); nullptr detaches.
    static void setFactoryResetTarget(EnrollmentStore *store);
    // NodeDB::factoryReset(), any task, before its rmDir("/prefs"): latches every store read-only until reboot, sets
    // resetPendingFlag(), then deletes the file and its temporary copy (no RAM touched). True once both are durably gone.
    static bool onFactoryReset();
    static bool factoryResetLatched() { return factoryResetLatched_.load(); }
    // Main loop: once latched, empties RAM (first call) and retries the delete until it holds.
    void applyFactoryReset();
#if defined(PIO_UNIT_TESTING)
    static bool resetPendingForTest() { return resetPendingFlag().isSet(); }
    // A power cycle: the latch and the reset-pending flag are both gone.
    static void clearFactoryResetLatchForTest()
    {
        factoryResetLatched_ = false;
        resetPendingFlag().clear();
    }
    // A soft reboot: the latch (RAM) is gone, the reset-pending flag survives.
    static void softRebootForTest() { factoryResetLatched_ = false; }
    // The first half of onFactoryReset() alone: another task's latch store, before it gets the lock.
    static void latchFactoryResetForTest() { factoryResetLatched_ = true; }
    // Runs inside persist() between its availability check and the write: another task's reset landing there.
    static void (*beforeWriteForTest_)();
#endif

    // True for paths XModem and admin delete_file_request must refuse. The PhoneAPI file manifest still lists the file
    // (name and size only, never content).
    static bool isProtectedPath(const char *path);

  private:
    // "A factory reset has not yet deleted the file", owned here alone: onFactoryReset() sets it, load() clears it once
    // the delete held. GPREGRET2 on nRF52, RAM elsewhere (a restart there is a power cycle).
    static RetainedFlag &resetPendingFlag();

    struct State {
        uint8_t hasIdentity;
        uint8_t failureCount;
        uint32_t lockoutRemainingS; // as of lockoutBaseS
        uint32_t lockoutBaseS;
        uint8_t identityPriv[ENROLL_PRIVKEY_LEN];
        uint8_t identityPub[ENROLL_PUBKEY_LEN];
        EnrollmentSlot slots[ENROLL_SLOT_COUNT];
    };

    bool persist();
    // persist() for state already changed in RAM: a failure marks it unsaved for tick() to retry.
    bool persistOrRetryLater();
    int slotIndex(const uint8_t keyId[ENROLL_KEY_ID_LEN]) const;
    // Persists, restoring previous on failure; previous holds the private key and is wiped either way.
    EnrollResult commit(State &previous);
    void clearState();

    static std::atomic<bool> factoryResetLatched_;
    static std::atomic<EnrollmentStore *> factoryResetTarget_;

    EnrollmentStorage &storage_;
    State st_ = {};
    LoadStatus loadStatus_ = LoadStatus::MISSING;
    bool failedClosed_ = false;
    bool resetApplied_ = false; // RAM emptied after the latch
    bool resetDurable_ = false; // file and tmp deleted after the latch
    uint32_t lastNowS_ = 0;
    uint32_t lastPersistS_ = 0;
    uint32_t persistedRemainingS_ = 0;
    bool persistedSinceLoad_ = false;
    bool unsaved_ = false; // RAM holds state a failed write did not save
    uint32_t retryDelayS_ = ENROLL_PERSIST_RETRY_MIN_S;
};

} // namespace kynoplan

#endif
