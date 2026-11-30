// Unit tests for kynoplan::EnrollmentStore in src/modules/optional/KynoPlanGnss/EnrollmentStore.cpp - the persistent
// KynoPlan enrollment state: device identity key pair, four client slots and the enrollment failure counter, kept in
// one CRC-protected file (/prefs/kynoplan_gnss.bin) written through AtomicFileStorage.
//
// Contract pinned here (SPEC sections 6.1, 6.2, 6.5, 7.4):
//  - every mutation is persisted before success is returned, and on a failed write the in-memory state is exactly what
//    it was before the call (no half state: no slot added, none revoked, key unchanged), with ERROR_STORAGE returned;
//  - replace_all and revoke_all_others are one write, so a lost phone is never left half-revoked;
//  - a missing file loads as an empty, usable store (MISSING). A truncated, over-long, bit-flipped or wrong-magic file is
//    CORRUPT, a failed read is READ_ERROR and a newer format is UNSUPPORTED_VERSION; all three leave the store failed
//    closed: empty, every write refused with ERROR_STORAGE, the lockout reported as the 24 h cap, available() false, until
//    a later good load() (the retry for READ_ERROR) or wipe(). A bad read must never let the next write mint a new
//    identity over the real one or drop a persisted lockout;
//  - the failure counter and lockout survive a reboot, double from 10 min at the 3rd failure to the 24 h cap, count down
//    with uptime only, are written at most every 10 min (the first write after boot after 1 min, so frequent reboots
//    still count down) and at expiry, and a success (or completed enrollment) resets them; state a failed write left
//    unsaved (even a sub-threshold failure count) is retried from tick() with backoff, never on every tick;
//  - the device storage reads the file as MISSING only on positive evidence (readEnrollmentFile): a stat error that LittleFS
//    exists() reports as "absent", or a file that opens although exists() said no, is never a fresh store;
//  - the identity is set once and only a wipe (or factory reset) removes it;
//  - review DEF-002: EnrollmentStore::onFactoryReset() (NodeDB::factoryReset(), possibly on the BLE task, before its
//    rmDir("/prefs")) latches every store read-only until reboot and deletes the file and its temporary copy in one
//    lock section, file first, touching no RAM; the main loop's next tick() empties RAM and retries a failed delete.
//    AtomicFileStorage does each write (tmp, full readback, rename) as one lock section that checks the latch inside it,
//    so a reset is ordered wholly before (nothing written) or after (everything deleted) any write: at every operation
//    boundary of the fault-injecting filesystem, and on the real one with NodeDB's rmDir inside the write, nothing is
//    left. Power lost at any operation of a write leaves the old or the new state (a success always the new one); a
//    failed operation or a bad readback keeps the old file; power lost during a reset brings the old identity back only
//    if its file had not yet been removed; the boot deletes any temporary copy before reading; persist() checks the
//    latch again right before the write;
//  - review DEF-002 residual (REV-03 c, d): onFactoryReset() sets a reset-pending flag that survives a soft reboot
//    (GPREGRET2 on the device) before its first filesystem operation; a load() that finds it deletes the file first and,
//    while that delete fails, loads nothing and fails closed (READ_ERROR), keeping the flag; the first delete that holds
//    clears it. A power cycle clears it too (the residual: with a persistent fault the old identity loads again);
//  - the file is not reachable by name through XModem or admin delete_file_request (isProtectedPath), including any
//    spelling with a ".." segment.
//
// Regressions guarded: a slot that appears in RAM but not on flash after a failed save; replace_all that revokes others
// before the new key is safe; a rotated key that moves slot or loses its label; a collision check skipped on rotate; a
// lockout that restarts from full after every reboot or never expires (including on a device that reboots more often
// than every 10 min); a failure counter that a failed write or a reboot clears; a failed write never retried, or
// retried on every tick; a filesystem stat error read as a missing file; a CRC that is not checked (or covers too
// little); a truncated file accepted; a transient read error or a downgrade that regenerates the identity and clears
// the lockout; a factory reset whose in-RAM copy writes the file back, a reset wiping RAM on the calling task (a data
// race with persist()), a persist in flight that recreates /prefs and renames the identity back after the reset, a latch
// checked outside the write's lock section or a write split over several sections, a reset that leaves the temporary
// copy or removes it before the file, a failed reset delete never retried, a boot that keeps an old temporary copy, a
// readback skipped, a latch checked only once at the top of persist(); a NodeDB::factoryReset() that no longer calls
// the hook (pinned through the real NodeDB); the old identity loading again after a soft reboot that cut a reset or
// followed a failed one, or a new identity minted while the old file is still there; the identity silently regenerated
// while one
// exists; the file surviving rmDir("/prefs"); the identity file deletable over the admin API.
//
// Without KYNOPLAN_GNSS_STREAM (the default coverage env) the module is not compiled at all, so this suite runs one
// case instead: EnrollmentStore must not be linked into an unflagged build (probed through a mangled symbol, which the
// flagged suite proves resolves). That pins the module's flag-only guards; the regression guarded is the module
// creeping back into every unflagged env, as it did when its guards also accepted PIO_UNIT_TESTING. The full suite runs
// in [env:coverage-kynoplan].
#include "Arduino.h" // declares setup()/loop() with the linkage the framework's main() calls
#include "FSCommon.h"
#include "TestUtil.h"

// Mangled name of kynoplan::defaultEnrollmentStorage() (EnrollmentStore.cpp).
extern "C" void kpProbeDefaultEnrollmentStorage() __asm__("_ZN8kynoplan24defaultEnrollmentStorageEv") __attribute__((weak));

#if defined(KYNOPLAN_GNSS_STREAM)
#include "mesh/Channels.h"
#include "mesh/NodeDB.h"
#include "modules/AdminModule.h"
#include "modules/optional/KynoPlanGnss/EnrollmentStore.h"
#include "support/AdminModuleTestShim.h"
#include "xmodem.h"
#include <ErriezCRC32.h>
#include <cstring>
#include <map>
#include <stdint.h>
#include <string>
#include <unity.h>
#include <vector>

using namespace kynoplan;

namespace
{

constexpr size_t FILE_SIZE = 493;

class MemStorage : public EnrollmentStorage
{
  public:
    std::vector<uint8_t> data;
    bool exists = false;
    bool failWrite = false;
    bool failRemove = false;
    bool failRead = false;
    int writes = 0;
    int attempts = 0; // every write call, failed or not

    ReadStatus read(uint8_t *buf, size_t cap, size_t &n) override
    {
        n = 0;
        if (!exists)
            return ReadStatus::MISSING;
        if (failRead)
            return ReadStatus::ERROR;
        n = data.size() < cap ? data.size() : cap;
        memcpy(buf, data.data(), n);
        return ReadStatus::OK;
    }
    bool write(const uint8_t *buf, size_t len) override
    {
        attempts++;
        if (failWrite)
            return false; // like AtomicFileStorage: the previous file is untouched
        data.assign(buf, buf + len);
        exists = true;
        writes++;
        return true;
    }
    bool remove() override
    {
        if (failRemove)
            return false;
        data.clear();
        exists = false;
        return true;
    }
};

MemStorage mem;

// An in-memory filesystem behind AtomicFileStorage. Operations are numbered from 0; one can fail without effect
// (failAt), or be where the power goes (powerLossAt: it and every later one has no effect, the files are what was
// durable). onOp runs at the boundary before each operation: another task acting there. Every operation must happen
// with the lock held; unlockedOps and sections record it.
class FaultFs : public FileOps
{
  public:
    std::map<std::string, std::vector<uint8_t>> files;
    int ops = 0;
    int failAt = -1;
    int powerLossAt = -1;
    bool dead = false;
    bool corruptCreate = false; // the flash stores one bit flipped
    bool failRemove = false;    // a persistent fault: every remove fails, reads still work (survives reboot())
    int lockDepth = 0;
    int unlockedOps = 0;
    int sections = 0;
    void (*onOp)(int) = nullptr;
    void (*onLock)() = nullptr; // runs just before the lock is taken while it is free (once)

    // Power back on: the files stay, nothing is pending.
    void reboot()
    {
        dead = false;
        failAt = powerLossAt = -1;
        onOp = nullptr;
        onLock = nullptr;
        corruptCreate = false;
        ops = 0;
    }
    bool has(const char *p) const { return files.count(p) != 0; }

    void lock() override
    {
        if (onLock && lockDepth == 0) {
            void (*hook)() = onLock;
            onLock = nullptr;
            hook();
        }
        lockDepth++;
        sections++;
    }
    void unlock() override { lockDepth--; }
    FileStat stat(const char *p) override
    {
        if (!step())
            return FileStat::ERROR;
        return has(p) ? FileStat::FOUND : FileStat::NOT_FOUND;
    }
    bool mkdir(const char *) override { return step(); }
    bool remove(const char *p) override { return step() && !failRemove && files.erase(p) > 0; }
    bool create(const char *p, const uint8_t *buf, size_t len) override
    {
        if (!step())
            return false;
        std::vector<uint8_t> &f = files[p];
        f.assign(buf, buf + len);
        if (corruptCreate && len)
            f[len / 2] ^= 0x01;
        return true;
    }
    EnrollmentStorage::ReadStatus read(const char *p, uint8_t *buf, size_t cap, size_t &n) override
    {
        n = 0;
        if (!step())
            return EnrollmentStorage::ReadStatus::ERROR;
        auto it = files.find(p);
        if (it == files.end())
            return EnrollmentStorage::ReadStatus::MISSING;
        n = it->second.size() < cap ? it->second.size() : cap;
        memcpy(buf, it->second.data(), n);
        return EnrollmentStorage::ReadStatus::OK;
    }
    bool rename(const char *from, const char *to) override
    {
        if (!step())
            return false;
        auto it = files.find(from);
        if (it == files.end())
            return false;
        files[to] = it->second;
        files.erase(from);
        return true;
    }

  private:
    bool step()
    {
        const int k = ops++;
        if (onOp)
            onOp(k);
        if (lockDepth == 0)
            unlockedOps++;
        if (k == powerLossAt)
            dead = true;
        return !dead && k != failAt;
    }
};

FaultFs flash;

void fillKey(uint8_t *k, size_t len, uint8_t seed)
{
    k[0] = 0x04;
    for (size_t i = 1; i < len; i++)
        k[i] = static_cast<uint8_t>(seed + i);
}

EnrollmentSlot makeSlot(uint8_t seed, const char *label = "phone")
{
    EnrollmentSlot s;
    memset(&s, 0, sizeof(s));
    fillKey(s.clientPublicKey, ENROLL_PUBKEY_LEN, seed);
    for (size_t i = 0; i < ENROLL_KEY_ID_LEN; i++)
        s.keyId[i] = static_cast<uint8_t>(seed * 3 + i);
    s.labelLen = static_cast<uint8_t>(strlen(label));
    memcpy(s.label, label, s.labelLen);
    s.enrolledUnixS = 1700000000u + seed;
    return s;
}

EnrollmentSlot idSlot(uint8_t seed) // for find()/revoke() arguments
{
    return makeSlot(seed);
}

void setIdentityOn(EnrollmentStore &st, uint8_t seed = 0x40)
{
    uint8_t priv[ENROLL_PRIVKEY_LEN], pub[ENROLL_PUBKEY_LEN];
    for (size_t i = 0; i < sizeof(priv); i++)
        priv[i] = static_cast<uint8_t>(seed ^ i);
    fillKey(pub, sizeof(pub), seed);
    TEST_ASSERT_EQUAL(EnrollResult::OK, st.setIdentity(priv, pub));
}

// A store loaded from mem, as the module does at boot.
void reload(EnrollmentStore &st, uint32_t nowS = 0)
{
    st.load(nowS);
}

void fixCrc(std::vector<uint8_t> &img)
{
    uint32_t crc = crc32Buffer(img.data(), img.size() - 4);
    memcpy(img.data() + img.size() - 4, &crc, 4);
}

} // namespace

void setUp(void)
{
    mem = MemStorage();
    flash = FaultFs();
}

#ifdef FSCom
static void factoryResetFixtureDown();
#endif

void tearDown(void)
{
#ifdef FSCom
    factoryResetFixtureDown(); // also after a failed assertion
#endif
    // The factory-reset latch is process-wide (it lasts until reboot on a device); later cases need a fresh one.
    EnrollmentStore::setFactoryResetTarget(nullptr);
    EnrollmentStore::clearFactoryResetLatchForTest();
    EnrollmentStore::beforeWriteForTest_ = nullptr;
}

void test_missing_file_loads_empty_and_reports_missing(void)
{
    EnrollmentStore st(mem);
    TEST_ASSERT_EQUAL(LoadStatus::MISSING, st.load(0));
    TEST_ASSERT_FALSE(st.hasIdentity());
    TEST_ASSERT_EQUAL(0, st.slotsUsed());
    TEST_ASSERT_EQUAL(0, st.failureCount());
    TEST_ASSERT_EQUAL(0, mem.writes); // loading never writes
}

void test_roundtrip_identity_slots_and_counter(void)
{
    EnrollmentStore a(mem);
    a.load(0);
    setIdentityOn(a);
    TEST_ASSERT_EQUAL(EnrollResult::OK, a.addSlot(makeSlot(1, "alice"), false));
    TEST_ASSERT_EQUAL(EnrollResult::OK, a.addSlot(makeSlot(2, "0123456789abcdef"), false));
    TEST_ASSERT_EQUAL(EnrollResult::OK, a.recordFailure(100));
    TEST_ASSERT_EQUAL(FILE_SIZE, mem.data.size());

    EnrollmentStore b(mem);
    TEST_ASSERT_EQUAL(LoadStatus::OK, b.load(500));
    TEST_ASSERT_TRUE(b.hasIdentity());
    uint8_t priv[ENROLL_PRIVKEY_LEN];
    TEST_ASSERT_TRUE(b.copyIdentityPrivate(priv));
    for (size_t i = 0; i < sizeof(priv); i++)
        TEST_ASSERT_EQUAL_UINT8(static_cast<uint8_t>(0x40 ^ i), priv[i]);
    uint8_t pub[ENROLL_PUBKEY_LEN];
    fillKey(pub, sizeof(pub), 0x40);
    TEST_ASSERT_EQUAL_MEMORY(pub, b.identityPublic(), sizeof(pub));
    TEST_ASSERT_EQUAL(2, b.slotsUsed());
    EnrollmentSlot want = makeSlot(2, "0123456789abcdef");
    const EnrollmentSlot *got = b.find(want.keyId);
    TEST_ASSERT_NOT_NULL(got);
    TEST_ASSERT_EQUAL_MEMORY(want.clientPublicKey, got->clientPublicKey, ENROLL_PUBKEY_LEN);
    TEST_ASSERT_EQUAL(16, got->labelLen);
    TEST_ASSERT_EQUAL_MEMORY("0123456789abcdef", got->label, 16);
    TEST_ASSERT_EQUAL(want.enrolledUnixS, got->enrolledUnixS);
    TEST_ASSERT_EQUAL(1, b.failureCount());
}

void test_identity_set_once_and_private_key_hidden_without_identity(void)
{
    EnrollmentStore st(mem);
    st.load(0);
    uint8_t priv[ENROLL_PRIVKEY_LEN] = {1};
    TEST_ASSERT_FALSE(st.copyIdentityPrivate(priv));
    setIdentityOn(st, 0x40);
    uint8_t other[ENROLL_PRIVKEY_LEN] = {9};
    uint8_t otherPub[ENROLL_PUBKEY_LEN];
    fillKey(otherPub, sizeof(otherPub), 0x50);
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_INVALID, st.setIdentity(other, otherPub));
    uint8_t pub[ENROLL_PUBKEY_LEN];
    fillKey(pub, sizeof(pub), 0x40);
    TEST_ASSERT_EQUAL_MEMORY(pub, st.identityPublic(), sizeof(pub));
}

void test_every_flipped_byte_is_corrupt_and_loads_empty(void)
{
    EnrollmentStore st(mem);
    st.load(0);
    setIdentityOn(st);
    st.addSlot(makeSlot(1), false);
    const std::vector<uint8_t> good = mem.data;
    TEST_ASSERT_EQUAL(FILE_SIZE, good.size());
    for (size_t i = 0; i < good.size(); i++) {
        mem.data = good;
        mem.data[i] ^= 0x01;
        EnrollmentStore b(mem);
        TEST_ASSERT_EQUAL_MESSAGE(LoadStatus::CORRUPT, b.load(0), "flipped byte accepted");
        TEST_ASSERT_FALSE(b.hasIdentity());
        TEST_ASSERT_EQUAL(0, b.slotsUsed());
        TEST_ASSERT_EQUAL(LoadStatus::CORRUPT, b.lastLoadStatus());
        TEST_ASSERT_FALSE(b.available());
    }
}

void test_truncated_and_overlong_files_are_corrupt(void)
{
    EnrollmentStore st(mem);
    st.load(0);
    setIdentityOn(st);
    st.addSlot(makeSlot(1), false);
    const std::vector<uint8_t> good = mem.data;
    for (size_t len = 0; len < good.size(); len++) {
        mem.data.assign(good.begin(), good.begin() + len);
        EnrollmentStore b(mem);
        TEST_ASSERT_EQUAL_MESSAGE(LoadStatus::CORRUPT, b.load(0), "truncated file accepted");
        TEST_ASSERT_EQUAL(0, b.slotsUsed());
    }
    mem.data = good;
    mem.data.push_back(0); // trailing byte, even with a matching prefix
    EnrollmentStore b(mem);
    TEST_ASSERT_EQUAL(LoadStatus::CORRUPT, b.load(0));
}

void test_wrong_magic_is_corrupt_and_newer_version_is_unsupported_even_with_valid_crc(void)
{
    EnrollmentStore st(mem);
    st.load(0);
    setIdentityOn(st);
    const std::vector<uint8_t> good = mem.data;

    mem.data = good;
    mem.data[0] ^= 0xFF; // magic
    fixCrc(mem.data);
    EnrollmentStore a(mem);
    TEST_ASSERT_EQUAL(LoadStatus::CORRUPT, a.load(0));

    mem.data = good;
    mem.data[4] = EnrollmentStore::VERSION + 1; // version byte follows the magic
    fixCrc(mem.data);
    EnrollmentStore b(mem);
    TEST_ASSERT_EQUAL(LoadStatus::UNSUPPORTED_VERSION, b.load(0));
    TEST_ASSERT_FALSE(b.hasIdentity());

    // A newer format may be longer; the version is judged before the length.
    mem.data = good;
    mem.data[4] = EnrollmentStore::VERSION + 1;
    mem.data.resize(600, 0x5A);
    EnrollmentStore c(mem);
    TEST_ASSERT_EQUAL(LoadStatus::UNSUPPORTED_VERSION, c.load(0));

    mem.data = good;
    mem.data[4] = 0; // no version 0 was ever written: damage, not a newer format
    fixCrc(mem.data);
    EnrollmentStore d(mem);
    TEST_ASSERT_EQUAL(LoadStatus::CORRUPT, d.load(0));
}

// Every mutator and tick() on a failed-closed store: nothing may reach storage and the lockout must read as capped.
static void assertFailedClosed(EnrollmentStore &st, const std::vector<uint8_t> &fileBefore)
{
    const int writes = mem.writes;
    TEST_ASSERT_FALSE(st.available());
    TEST_ASSERT_FALSE(st.hasIdentity());
    TEST_ASSERT_EQUAL(ENROLL_LOCKOUT_MAX_S, st.lockoutRemainingS(0));
    TEST_ASSERT_EQUAL(ENROLL_LOCKOUT_MAX_S, st.lockoutRemainingS(1000000));
    uint8_t priv[ENROLL_PRIVKEY_LEN] = {7}, pub[ENROLL_PUBKEY_LEN];
    fillKey(pub, sizeof(pub), 0x60);
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_STORAGE, st.setIdentity(priv, pub));
    TEST_ASSERT_FALSE(st.hasIdentity());
    EnrollmentSlot one = makeSlot(1);
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_STORAGE, st.addSlot(one, false));
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_STORAGE, st.addSlot(one, true));
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_STORAGE, st.revoke(one.keyId));
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_STORAGE, st.revokeAllOthers(one.keyId));
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_STORAGE, st.rotate(one.keyId, pub, one.keyId));
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_STORAGE, st.recordFailure(10));
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_STORAGE, st.recordSuccess());
    for (uint32_t t = 0; t <= 2 * ENROLL_LOCKOUT_MAX_S; t += 300)
        st.tick(t);
    TEST_ASSERT_EQUAL(0, st.slotsUsed());
    TEST_ASSERT_EQUAL(ENROLL_LOCKOUT_MAX_S, st.lockoutRemainingS(2 * ENROLL_LOCKOUT_MAX_S));
    TEST_ASSERT_EQUAL(writes, mem.writes);
    TEST_ASSERT_TRUE(fileBefore == mem.data); // the bad file is kept for diagnosis, never overwritten
}

void test_corrupt_read_error_and_newer_version_fail_closed(void)
{
    // A real file with an identity and a running lockout - what a bad load must not let a write destroy.
    {
        EnrollmentStore st(mem);
        st.load(0);
        setIdentityOn(st);
        for (int i = 0; i < 3; i++)
            st.recordFailure(0);
    }
    const std::vector<uint8_t> good = mem.data;

    mem.data = good;
    mem.data[100] ^= 0x01;
    const std::vector<uint8_t> flipped = mem.data;
    EnrollmentStore corrupt(mem);
    TEST_ASSERT_EQUAL(LoadStatus::CORRUPT, corrupt.load(0));
    assertFailedClosed(corrupt, flipped);
    // CORRUPT is final: reloading the same bytes does not turn it into a usable store.
    TEST_ASSERT_EQUAL(LoadStatus::CORRUPT, corrupt.load(0));
    TEST_ASSERT_FALSE(corrupt.available());

    mem.data = good;
    mem.failRead = true;
    EnrollmentStore readErr(mem);
    TEST_ASSERT_EQUAL(LoadStatus::READ_ERROR, readErr.load(0));
    assertFailedClosed(readErr, good);
    mem.failRead = false;

    mem.data = good;
    mem.data[4] = EnrollmentStore::VERSION + 1;
    fixCrc(mem.data);
    const std::vector<uint8_t> newer = mem.data;
    EnrollmentStore unsupported(mem);
    TEST_ASSERT_EQUAL(LoadStatus::UNSUPPORTED_VERSION, unsupported.load(0));
    assertFailedClosed(unsupported, newer);
}

void test_read_error_then_successful_reload_restores_identity_and_lockout(void)
{
    {
        EnrollmentStore st(mem);
        st.load(0);
        setIdentityOn(st);
        st.addSlot(makeSlot(1), false);
        for (int i = 0; i < 3; i++)
            st.recordFailure(0);
    }
    mem.failRead = true;
    EnrollmentStore st(mem);
    TEST_ASSERT_EQUAL(LoadStatus::READ_ERROR, st.load(0));
    TEST_ASSERT_FALSE(st.available());
    mem.failRead = false;
    TEST_ASSERT_EQUAL(LoadStatus::OK, st.load(10)); // the retry
    TEST_ASSERT_TRUE(st.available());
    TEST_ASSERT_TRUE(st.hasIdentity());
    TEST_ASSERT_EQUAL(1, st.slotsUsed());
    TEST_ASSERT_EQUAL(3, st.failureCount());
    TEST_ASSERT_EQUAL(600, st.lockoutRemainingS(10));
    TEST_ASSERT_EQUAL(EnrollResult::OK, st.recordFailure(10)); // writable again
    TEST_ASSERT_EQUAL(1200, st.lockoutRemainingS(10));
}

void test_wipe_lifts_failed_closed_store(void)
{
    mem.exists = true;
    mem.data.assign(10, 0xAA);
    EnrollmentStore st(mem);
    TEST_ASSERT_EQUAL(LoadStatus::CORRUPT, st.load(0));
    TEST_ASSERT_EQUAL(EnrollResult::OK, st.wipe());
    TEST_ASSERT_FALSE(mem.exists);
    TEST_ASSERT_EQUAL(LoadStatus::MISSING, st.lastLoadStatus());
    TEST_ASSERT_TRUE(st.available());
    TEST_ASSERT_EQUAL(0, st.lockoutRemainingS(0));
    setIdentityOn(st);
    EnrollmentStore b(mem);
    TEST_ASSERT_EQUAL(LoadStatus::OK, b.load(0));
    TEST_ASSERT_TRUE(b.hasIdentity());
}

void test_factory_reset_latches_then_tick_wipes_and_every_store_stays_latched(void)
{
    EnrollmentStore st(mem);
    st.load(0);
    setIdentityOn(st);
    st.addSlot(makeSlot(1), false);
    for (int i = 0; i < 3; i++)
        st.recordFailure(0);
    EnrollmentStore::setFactoryResetTarget(&st);
    TEST_ASSERT_TRUE(st.available());

    // Any task may call it: it latches and deletes the target's file at once, but touches no RAM.
    TEST_ASSERT_TRUE(EnrollmentStore::onFactoryReset());
    TEST_ASSERT_FALSE(st.available());
    TEST_ASSERT_FALSE(mem.exists);
    TEST_ASSERT_TRUE_MESSAGE(st.hasIdentity(), "RAM wiped on the calling task");
    TEST_ASSERT_EQUAL(1, st.slotsUsed());
    // The main loop's next tick wipes RAM.
    st.tick(1);
    TEST_ASSERT_FALSE(st.hasIdentity());
    uint8_t priv[ENROLL_PRIVKEY_LEN];
    TEST_ASSERT_FALSE(st.copyIdentityPrivate(priv));
    TEST_ASSERT_EQUAL(0, st.slotsUsed());
    TEST_ASSERT_EQUAL(0, st.failureCount());

    // The 7 s before the reboot: a failure, a tick or a fresh identity must not recreate the file.
    const int writes = mem.writes;
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_STORAGE, st.recordFailure(5));
    st.tick(5);
    st.tick(5 + ENROLL_LOCKOUT_PERSIST_INTERVAL_S);
    uint8_t pub[ENROLL_PUBKEY_LEN];
    fillKey(pub, sizeof(pub), 0x70);
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_STORAGE, st.setIdentity(priv, pub));
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_STORAGE, st.addSlot(makeSlot(2), false));
    TEST_ASSERT_EQUAL(writes, mem.writes);
    TEST_ASSERT_FALSE(mem.exists);

    // Neither a reload (which finds no file) nor wipe() lifts the latch; another instance is latched too.
    TEST_ASSERT_EQUAL(LoadStatus::MISSING, st.load(6));
    TEST_ASSERT_FALSE(st.available());
    TEST_ASSERT_EQUAL(EnrollResult::OK, st.wipe());
    TEST_ASSERT_FALSE(st.available());
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_STORAGE, st.setIdentity(priv, pub));
    EnrollmentStore other(mem);
    TEST_ASSERT_EQUAL(LoadStatus::MISSING, other.load(6));
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_STORAGE, other.setIdentity(priv, pub));
    TEST_ASSERT_EQUAL(writes, mem.writes);
    TEST_ASSERT_FALSE(mem.exists);
}

void test_factory_reset_without_target_still_latches(void)
{
    EnrollmentStore st(mem);
    st.load(0);
    EnrollmentStore::onFactoryReset();
    TEST_ASSERT_FALSE(st.available());
    uint8_t priv[ENROLL_PRIVKEY_LEN] = {1}, pub[ENROLL_PUBKEY_LEN];
    fillKey(pub, sizeof(pub), 0x71);
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_STORAGE, st.setIdentity(priv, pub));
    TEST_ASSERT_EQUAL(0, mem.writes);
}

// Review DEF-002: persist() checks available(), builds the image, then writes. A reset from another task that latches
// in between must stop the write itself: persist() checks again right before it. The test seam runs in that gap.
void test_factory_reset_latched_between_available_and_write_reaches_no_storage(void)
{
    EnrollmentStore st(mem);
    st.load(0);
    setIdentityOn(st);
    const int attempts = mem.attempts;
    EnrollmentStore::beforeWriteForTest_ = [] { EnrollmentStore::onFactoryReset(); };
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_STORAGE, st.addSlot(makeSlot(1), false));
    TEST_ASSERT_EQUAL_MESSAGE(attempts, mem.attempts, "a write started after the latch");
    TEST_ASSERT_EQUAL(0, st.slotsUsed());
    st.tick(1);
    TEST_ASSERT_FALSE(st.hasIdentity());
    TEST_ASSERT_FALSE(mem.exists);
}

// ---- AtomicFileStorage on the fault-injecting filesystem (review DEF-002)

static const char *const MAIN_FILE = ENROLLMENT_FILE_PATH;
static const char *const TMP_FILE = ENROLLMENT_FILE_TMP_PATH;

// flash holds a store with the identity and slot 1, written through storage.
static void seedFs(AtomicFileStorage &storage)
{
    EnrollmentStore st(storage);
    TEST_ASSERT_EQUAL(LoadStatus::MISSING, st.load(0));
    setIdentityOn(st);
    TEST_ASSERT_EQUAL(EnrollResult::OK, st.addSlot(makeSlot(1), false));
    TEST_ASSERT_TRUE(flash.has(MAIN_FILE));
    TEST_ASSERT_FALSE(flash.has(TMP_FILE));
}

// Operations of one write adding slot 2 to the seeded store (the load before it not counted).
static int writeOps(AtomicFileStorage &storage, const std::map<std::string, std::vector<uint8_t>> &seeded)
{
    flash.files = seeded;
    flash.reboot();
    EnrollmentStore st(storage);
    st.load(0);
    flash.ops = 0;
    TEST_ASSERT_EQUAL(EnrollResult::OK, st.addSlot(makeSlot(2), false));
    TEST_ASSERT_TRUE(flash.ops >= 5);
    return flash.ops;
}

// Power lost at every operation of a write, then a reboot and load: the store is the old state or the new one, never
// corrupt or missing, the boot leaves no temporary copy, and a reported success always means the new state.
void test_atomic_storage_power_loss_at_every_write_operation_old_or_new(void)
{
    AtomicFileStorage storage(flash);
    seedFs(storage);
    const auto seeded = flash.files;
    const int n = writeOps(storage, seeded);
    for (int k = 0; k <= n; k++) {
        flash.files = seeded;
        flash.reboot();
        EnrollmentStore st(storage);
        st.load(0);
        flash.ops = 0;
        flash.powerLossAt = k;
        const EnrollResult r = st.addSlot(makeSlot(2), false);
        flash.reboot();
        EnrollmentStore b(storage);
        TEST_ASSERT_EQUAL_MESSAGE(LoadStatus::OK, b.load(0), "a power loss left no loadable store");
        TEST_ASSERT_FALSE_MESSAGE(flash.has(TMP_FILE), "temporary copy left after the boot");
        TEST_ASSERT_TRUE(b.hasIdentity());
        const size_t used = b.slotsUsed();
        TEST_ASSERT_TRUE(used == 1 || used == 2);
        if (r == EnrollResult::OK)
            TEST_ASSERT_EQUAL(2, used);
    }
}

// One failing operation at every step of a write: success is the new state, failure keeps the old file and RAM, and
// no temporary copy is left either way; a write whose stored bytes read back wrong is refused.
void test_atomic_storage_failure_at_every_write_operation_keeps_old_file(void)
{
    AtomicFileStorage storage(flash);
    seedFs(storage);
    const auto seeded = flash.files;
    const int n = writeOps(storage, seeded);
    for (int k = 0; k <= n; k++) {
        flash.files = seeded;
        flash.reboot();
        EnrollmentStore st(storage);
        st.load(0);
        flash.ops = 0;
        flash.failAt = k;
        const EnrollResult r = st.addSlot(makeSlot(2), false);
        TEST_ASSERT_FALSE_MESSAGE(flash.has(TMP_FILE), "temporary copy left by a failed write");
        flash.reboot();
        EnrollmentStore b(storage);
        TEST_ASSERT_EQUAL(LoadStatus::OK, b.load(0));
        TEST_ASSERT_EQUAL(r == EnrollResult::OK ? 2 : 1, b.slotsUsed());
        TEST_ASSERT_EQUAL(r == EnrollResult::OK ? 2 : 1, st.slotsUsed());
    }
    flash.files = seeded;
    flash.reboot();
    EnrollmentStore st(storage);
    st.load(0);
    flash.corruptCreate = true;
    TEST_ASSERT_EQUAL_MESSAGE(EnrollResult::ERROR_STORAGE, st.addSlot(makeSlot(2), false), "bad readback accepted");
    TEST_ASSERT_TRUE(flash.files == seeded);
}

// Power lost at every operation of a factory reset's delete, with a stale temporary copy of the old identity on flash
// too. After the reboot (the latch is RAM and gone) the old identity is back only if the power went before the file's
// own removal took effect, when the reset had changed nothing durable; the file goes first, once it is gone it never
// returns, and no copy survives the boot.
void test_factory_reset_power_loss_at_every_operation_never_restores_old_identity(void)
{
    AtomicFileStorage storage(flash);
    seedFs(storage);
    flash.files[TMP_FILE] = flash.files[MAIN_FILE];
    const auto seeded = flash.files;
    int n;
    {
        EnrollmentStore st(storage);
        EnrollmentStore::setFactoryResetTarget(&st);
        flash.ops = 0;
        TEST_ASSERT_TRUE(EnrollmentStore::onFactoryReset());
        n = flash.ops;
        EnrollmentStore::setFactoryResetTarget(nullptr);
        EnrollmentStore::clearFactoryResetLatchForTest();
    }
    for (int k = 0; k <= n; k++) {
        flash.files = seeded;
        flash.reboot();
        {
            EnrollmentStore st(storage);
            EnrollmentStore::setFactoryResetTarget(&st);
            flash.powerLossAt = k;
            EnrollmentStore::onFactoryReset();
            EnrollmentStore::setFactoryResetTarget(nullptr);
        }
        const bool fileGone = !flash.has(MAIN_FILE);
        TEST_ASSERT_TRUE_MESSAGE(fileGone || flash.has(TMP_FILE), "the copy went before the file");
        if (k == n)
            TEST_ASSERT_TRUE(fileGone);
        flash.reboot();
        EnrollmentStore::clearFactoryResetLatchForTest();
        EnrollmentStore b(storage);
        TEST_ASSERT_EQUAL(fileGone ? LoadStatus::MISSING : LoadStatus::OK, b.load(0));
        TEST_ASSERT_EQUAL(!fileGone, b.hasIdentity());
        TEST_ASSERT_FALSE_MESSAGE(flash.has(TMP_FILE), "old key copy survived the boot");
    }
}

// The reset from another task deletes the file and a stale temporary copy at once, inside the lock, and touches no
// RAM; the main loop's next tick empties RAM. A delete that fails there is retried by the main loop until it holds.
void test_factory_reset_deletes_file_and_tmp_at_once_main_loop_retries_failed_delete(void)
{
    AtomicFileStorage storage(flash);
    seedFs(storage);
    const auto seeded = flash.files;
    EnrollmentStore st(storage);
    TEST_ASSERT_EQUAL(LoadStatus::OK, st.load(0));
    flash.files[TMP_FILE] = flash.files[MAIN_FILE]; // a write's copy cut by power loss before this boot's recovery
    EnrollmentStore::setFactoryResetTarget(&st);
    flash.unlockedOps = 0;
    TEST_ASSERT_TRUE(EnrollmentStore::onFactoryReset());
    TEST_ASSERT_TRUE(flash.files.empty());
    TEST_ASSERT_EQUAL(0, flash.unlockedOps);
    TEST_ASSERT_TRUE_MESSAGE(st.hasIdentity(), "RAM wiped on the calling task");
    st.tick(1);
    TEST_ASSERT_FALSE(st.hasIdentity());

    EnrollmentStore::clearFactoryResetLatchForTest();
    flash.files = seeded;
    flash.reboot();
    EnrollmentStore st2(storage);
    TEST_ASSERT_EQUAL(LoadStatus::OK, st2.load(0));
    EnrollmentStore::setFactoryResetTarget(&st2);
    flash.ops = 0;
    flash.failAt = 1; // stat(file), remove(file) <- fails
    TEST_ASSERT_FALSE(EnrollmentStore::onFactoryReset());
    TEST_ASSERT_TRUE(flash.has(MAIN_FILE));
    TEST_ASSERT_FALSE(st2.available()); // refused in RAM although the file is still there
    st2.tick(1);
    TEST_ASSERT_FALSE_MESSAGE(flash.has(MAIN_FILE), "the main loop did not retry the delete");
    TEST_ASSERT_FALSE(st2.hasIdentity());
}

static bool flagAtFirstOp = false;

// The persistent fault of a failed reset: every remove fails, reads still work. A store on flash with the old identity,
// reset by onFactoryReset() (which fails), its main-loop retry failing too.
static void failedReset(AtomicFileStorage &storage, const std::map<std::string, std::vector<uint8_t>> &seeded)
{
    flash.files = seeded;
    flash.reboot();
    EnrollmentStore st(storage);
    TEST_ASSERT_EQUAL(LoadStatus::OK, st.load(0));
    EnrollmentStore::setFactoryResetTarget(&st);
    flash.failRemove = true;
    flash.ops = 0;
    flagAtFirstOp = false;
    flash.onOp = [](int k) {
        if (k == 0)
            flagAtFirstOp = EnrollmentStore::resetPendingForTest();
    };
    TEST_ASSERT_FALSE(EnrollmentStore::onFactoryReset());
    flash.onOp = nullptr;
    TEST_ASSERT_TRUE_MESSAGE(flagAtFirstOp, "reset-pending flag not set before the delete");
    st.tick(1);
    TEST_ASSERT_TRUE(flash.files == seeded);
    EnrollmentStore::setFactoryResetTarget(nullptr);
}

// Review DEF-002 residual (REV-03 c, d): the reset-pending flag (GPREGRET2 on the device) is set before the reset's
// first filesystem operation and survives the soft reboot that follows a reset. With the delete still failing at boot,
// load() loads nothing and fails closed (READ_ERROR: no identity, writes refused, lockout capped), boot after boot,
// keeping the flag; the first load whose delete holds - a retry or a later boot - clears the flag and finds a fresh
// store, and the identity minted then is not deleted again. A soft reboot at any operation of a working reset (a crash,
// not a power loss) never brings the old identity back either. Known limit, pinned: a power cycle clears the register,
// so with the fault persisting the old identity loads again (documented residual, needs a power loss mid-recovery).
void test_reset_pending_flag_finishes_an_interrupted_reset_at_boot_or_fails_closed(void)
{
    AtomicFileStorage storage(flash);
    seedFs(storage);
    const auto seeded = flash.files;

    failedReset(storage, seeded);
    for (int boot = 0; boot < 2; boot++) {
        EnrollmentStore::softRebootForTest();
        flash.reboot();
        EnrollmentStore b(storage);
        TEST_ASSERT_EQUAL(LoadStatus::READ_ERROR, b.load(0));
        TEST_ASSERT_FALSE(b.available());
        TEST_ASSERT_FALSE(b.hasIdentity());
        TEST_ASSERT_EQUAL(0, b.slotsUsed());
        TEST_ASSERT_EQUAL(ENROLL_LOCKOUT_MAX_S, b.lockoutRemainingS(0));
        uint8_t priv[ENROLL_PRIVKEY_LEN] = {1}, pub[ENROLL_PUBKEY_LEN];
        fillKey(pub, sizeof(pub), 0x73);
        TEST_ASSERT_EQUAL(EnrollResult::ERROR_STORAGE, b.setIdentity(priv, pub));
        TEST_ASSERT_TRUE_MESSAGE(EnrollmentStore::resetPendingForTest(), "flag cleared although the delete failed");
        TEST_ASSERT_TRUE(flash.files == seeded);
    }
    flash.failRemove = false; // the retried load finishes the reset
    EnrollmentStore c(storage);
    TEST_ASSERT_EQUAL(LoadStatus::MISSING, c.load(1));
    TEST_ASSERT_TRUE(c.available());
    TEST_ASSERT_FALSE(c.hasIdentity());
    TEST_ASSERT_TRUE(flash.files.empty());
    TEST_ASSERT_FALSE(EnrollmentStore::resetPendingForTest());
    setIdentityOn(c, 0x55);
    EnrollmentStore::softRebootForTest();
    EnrollmentStore d(storage);
    TEST_ASSERT_EQUAL_MESSAGE(LoadStatus::OK, d.load(0), "the new identity was deleted at the next boot");

    failedReset(storage, seeded); // the fault clears across the reboot: the first boot finishes the reset
    EnrollmentStore::softRebootForTest();
    flash.reboot();
    flash.failRemove = false;
    EnrollmentStore e(storage);
    TEST_ASSERT_EQUAL(LoadStatus::MISSING, e.load(0));
    TEST_ASSERT_TRUE(flash.files.empty());
    TEST_ASSERT_FALSE(EnrollmentStore::resetPendingForTest());

    int n;
    {
        flash.files = seeded;
        flash.reboot();
        EnrollmentStore st(storage);
        EnrollmentStore::setFactoryResetTarget(&st);
        flash.ops = 0;
        TEST_ASSERT_TRUE(EnrollmentStore::onFactoryReset());
        n = flash.ops;
        EnrollmentStore::setFactoryResetTarget(nullptr);
    }
    for (int k = 0; k <= n; k++) {
        EnrollmentStore::clearFactoryResetLatchForTest();
        flash.files = seeded;
        flash.reboot();
        {
            EnrollmentStore st(storage);
            EnrollmentStore::setFactoryResetTarget(&st);
            flash.powerLossAt = k; // the crash: nothing after operation k reaches flash
            EnrollmentStore::onFactoryReset();
            EnrollmentStore::setFactoryResetTarget(nullptr);
        }
        EnrollmentStore::softRebootForTest();
        flash.reboot();
        EnrollmentStore b(storage);
        TEST_ASSERT_EQUAL_MESSAGE(LoadStatus::MISSING, b.load(0), "a soft reboot mid-reset restored the old identity");
        TEST_ASSERT_TRUE(flash.files.empty());
    }

    failedReset(storage, seeded);
    EnrollmentStore::clearFactoryResetLatchForTest(); // power cycle: latch and flag gone, the fault persists
    flash.reboot();
    EnrollmentStore f(storage);
    TEST_ASSERT_EQUAL(LoadStatus::OK, f.load(0));
    TEST_ASSERT_TRUE(f.hasIdentity());
}

static int latchAtOp = -1;
static void latchAt(int k)
{
    if (k == latchAtOp)
        EnrollmentStore::latchFactoryResetForTest();
}
static void resetNow()
{
    EnrollmentStore::onFactoryReset();
}

// A reset racing a write. Its latch store can land at any operation boundary inside the write's lock section (the
// delete then waits for the lock, as the real spiLock makes it), or the whole reset can complete just before the write
// takes the lock (after persist() passed its own checks). Either way neither file nor temporary copy is left, every
// operation runs under the lock, and the write is a single lock section.
void test_factory_reset_racing_a_write_at_every_boundary_leaves_nothing(void)
{
    AtomicFileStorage storage(flash);
    seedFs(storage);
    const auto seeded = flash.files;
    const int n = writeOps(storage, seeded);
    for (int k = -1; k < n; k++) {
        flash.files = seeded;
        flash.reboot();
        EnrollmentStore st(storage);
        st.load(0);
        EnrollmentStore::setFactoryResetTarget(&st);
        flash.ops = 0;
        flash.unlockedOps = 0;
        if (k < 0) {
            flash.onLock = resetNow;
        } else {
            latchAtOp = k;
            flash.onOp = latchAt;
        }
        const int sectionsBefore = flash.sections;
        st.addSlot(makeSlot(2), false); // either result: what matters is what is on flash afterwards
        flash.onOp = nullptr;
        if (k >= 0) {
            TEST_ASSERT_EQUAL_MESSAGE(1, flash.sections - sectionsBefore, "the write is not one lock section");
            TEST_ASSERT_TRUE(EnrollmentStore::onFactoryReset()); // the reset task gets the lock after the write
        }
        TEST_ASSERT_TRUE_MESSAGE(flash.files.empty(), "a write restored the file or its copy after the reset");
        TEST_ASSERT_EQUAL(0, flash.unlockedOps);
        EnrollmentStore::setFactoryResetTarget(nullptr);
        EnrollmentStore::clearFactoryResetLatchForTest();
    }
}

// Boot recovery: a temporary copy left on flash is deleted before the store is read.
void test_load_deletes_stale_tmp_first(void)
{
    AtomicFileStorage storage(flash);
    seedFs(storage);
    flash.files[TMP_FILE] = flash.files[MAIN_FILE];
    EnrollmentStore st(storage);
    TEST_ASSERT_EQUAL(LoadStatus::OK, st.load(0));
    TEST_ASSERT_FALSE(flash.has(TMP_FILE));
    TEST_ASSERT_TRUE(flash.has(MAIN_FILE));
}

void test_four_slots_then_full(void)
{
    EnrollmentStore st(mem);
    st.load(0);
    for (uint8_t i = 1; i <= 4; i++)
        TEST_ASSERT_EQUAL(EnrollResult::OK, st.addSlot(makeSlot(i), false));
    const int writes = mem.writes;
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_SLOTS_FULL, st.addSlot(makeSlot(5), false));
    TEST_ASSERT_EQUAL(4, st.slotsUsed());
    TEST_ASSERT_EQUAL(writes, mem.writes); // a refusal writes nothing
    EnrollmentSlot five = idSlot(5);
    TEST_ASSERT_NULL(st.find(five.keyId));
}

void test_key_id_collision_rejected_without_change(void)
{
    EnrollmentStore st(mem);
    st.load(0);
    st.addSlot(makeSlot(1, "first"), false);
    EnrollmentSlot dup = makeSlot(2, "second");
    memcpy(dup.keyId, makeSlot(1).keyId, ENROLL_KEY_ID_LEN);
    const int writes = mem.writes;
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_KEY_ID_COLLISION, st.addSlot(dup, false));
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_KEY_ID_COLLISION, st.addSlot(dup, true)); // replace_all does not bypass it
    TEST_ASSERT_EQUAL(1, st.slotsUsed());
    TEST_ASSERT_EQUAL(writes, mem.writes);
    EnrollmentSlot first = makeSlot(1);
    TEST_ASSERT_EQUAL_MEMORY("first", st.find(first.keyId)->label, 5);
}

void test_invalid_slot_arguments_rejected(void)
{
    EnrollmentStore st(mem);
    st.load(0);
    EnrollmentSlot s = makeSlot(1);
    s.clientPublicKey[0] = 0x03;
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_INVALID, st.addSlot(s, false));
    s = makeSlot(1);
    s.labelLen = 17;
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_INVALID, st.addSlot(s, false));
    TEST_ASSERT_EQUAL(0, st.slotsUsed());
}

void test_replace_all_revokes_others_in_one_write(void)
{
    EnrollmentStore st(mem);
    st.load(0);
    for (uint8_t i = 1; i <= 4; i++)
        st.addSlot(makeSlot(i), false);
    const int writes = mem.writes;
    TEST_ASSERT_EQUAL(EnrollResult::OK, st.addSlot(makeSlot(9, "new phone"), true));
    TEST_ASSERT_EQUAL(writes + 1, mem.writes);
    EnrollmentStore b(mem);
    b.load(0);
    TEST_ASSERT_EQUAL(1, b.slotsUsed());
    EnrollmentSlot nine = idSlot(9), one = idSlot(1);
    TEST_ASSERT_NOT_NULL(b.find(nine.keyId));
    TEST_ASSERT_NULL(b.find(one.keyId));
}

void test_replace_all_write_failure_keeps_every_old_slot(void)
{
    EnrollmentStore st(mem);
    st.load(0);
    for (uint8_t i = 1; i <= 4; i++)
        st.addSlot(makeSlot(i), false);
    const std::vector<uint8_t> before = mem.data;
    mem.failWrite = true;
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_STORAGE, st.addSlot(makeSlot(9), true));
    TEST_ASSERT_EQUAL(4, st.slotsUsed());
    EnrollmentSlot nine = idSlot(9);
    TEST_ASSERT_NULL(st.find(nine.keyId));
    for (uint8_t i = 1; i <= 4; i++) {
        EnrollmentSlot s = idSlot(i);
        TEST_ASSERT_NOT_NULL(st.find(s.keyId));
    }
    TEST_ASSERT_TRUE(before == mem.data);
}

void test_add_resets_failure_counter_in_same_write(void)
{
    EnrollmentStore st(mem);
    st.load(0);
    st.recordFailure(0);
    st.recordFailure(0);
    st.recordFailure(0);
    TEST_ASSERT_EQUAL(600, st.lockoutRemainingS(0));
    TEST_ASSERT_EQUAL(EnrollResult::OK, st.addSlot(makeSlot(1), false));
    EnrollmentStore b(mem);
    b.load(0);
    TEST_ASSERT_EQUAL(0, b.failureCount());
    TEST_ASSERT_EQUAL(0, b.lockoutRemainingS(0));
}

void test_revoke_one_and_unknown(void)
{
    EnrollmentStore st(mem);
    st.load(0);
    st.addSlot(makeSlot(1), false);
    st.addSlot(makeSlot(2), false);
    EnrollmentSlot one = idSlot(1), two = idSlot(2), three = idSlot(3);
    const int writes = mem.writes;
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_NOT_FOUND, st.revoke(three.keyId));
    TEST_ASSERT_EQUAL(writes, mem.writes);
    TEST_ASSERT_EQUAL(EnrollResult::OK, st.revoke(one.keyId));
    EnrollmentStore b(mem);
    b.load(0);
    TEST_ASSERT_NULL(b.find(one.keyId));
    TEST_ASSERT_NOT_NULL(b.find(two.keyId));
    // The freed slot is reusable, and the survivor keeps its place.
    TEST_ASSERT_EQUAL(EnrollResult::OK, b.addSlot(makeSlot(3), false));
    TEST_ASSERT_EQUAL(2, b.slotsUsed());
}

void test_revoke_all_others_keeps_only_caller(void)
{
    EnrollmentStore st(mem);
    st.load(0);
    for (uint8_t i = 1; i <= 3; i++)
        st.addSlot(makeSlot(i), false);
    EnrollmentSlot two = idSlot(2), nine = idSlot(9);
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_NOT_FOUND, st.revokeAllOthers(nine.keyId));
    TEST_ASSERT_EQUAL(3, st.slotsUsed()); // an unknown caller revokes nothing
    TEST_ASSERT_EQUAL(EnrollResult::OK, st.revokeAllOthers(two.keyId));
    EnrollmentStore b(mem);
    b.load(0);
    TEST_ASSERT_EQUAL(1, b.slotsUsed());
    TEST_ASSERT_NOT_NULL(b.find(two.keyId));
}

void test_rotate_keeps_slot_and_label_and_removes_old_key(void)
{
    EnrollmentStore st(mem);
    st.load(0);
    st.addSlot(makeSlot(1, "a"), false);
    st.addSlot(makeSlot(2, "bob"), false);
    EnrollmentSlot two = idSlot(2);
    EnrollmentSlot repl = makeSlot(7);
    TEST_ASSERT_EQUAL(EnrollResult::OK, st.rotate(two.keyId, repl.clientPublicKey, repl.keyId));
    EnrollmentStore b(mem);
    b.load(0);
    TEST_ASSERT_NULL(b.find(two.keyId));
    const EnrollmentSlot *g = b.find(repl.keyId);
    TEST_ASSERT_NOT_NULL(g);
    TEST_ASSERT_EQUAL_MEMORY(repl.clientPublicKey, g->clientPublicKey, ENROLL_PUBKEY_LEN);
    TEST_ASSERT_EQUAL(3, g->labelLen);
    TEST_ASSERT_EQUAL_MEMORY("bob", g->label, 3);
    TEST_ASSERT_EQUAL(two.enrolledUnixS, g->enrolledUnixS);
    EnrollmentSlot list[ENROLL_SLOT_COUNT];
    TEST_ASSERT_EQUAL(2, b.list(list, ENROLL_SLOT_COUNT));
    TEST_ASSERT_EQUAL_MEMORY(makeSlot(1).keyId, list[0].keyId, ENROLL_KEY_ID_LEN); // slot order unchanged
    TEST_ASSERT_EQUAL_MEMORY(repl.keyId, list[1].keyId, ENROLL_KEY_ID_LEN);
}

void test_rotate_collision_unknown_caller_and_bad_key(void)
{
    EnrollmentStore st(mem);
    st.load(0);
    st.addSlot(makeSlot(1), false);
    st.addSlot(makeSlot(2), false);
    EnrollmentSlot one = idSlot(1), two = idSlot(2), nine = makeSlot(9);
    const int writes = mem.writes;
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_KEY_ID_COLLISION, st.rotate(one.keyId, two.clientPublicKey, two.keyId));
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_KEY_ID_COLLISION, st.rotate(one.keyId, one.clientPublicKey, one.keyId));
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_NOT_FOUND, st.rotate(nine.keyId, nine.clientPublicKey, nine.keyId));
    nine.clientPublicKey[0] = 0x02;
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_INVALID, st.rotate(one.keyId, nine.clientPublicKey, nine.keyId));
    TEST_ASSERT_EQUAL(writes, mem.writes);
    TEST_ASSERT_NOT_NULL(st.find(one.keyId));
}

void test_write_failure_rolls_back_every_mutation(void)
{
    EnrollmentStore st(mem);
    st.load(0);
    setIdentityOn(st);
    st.addSlot(makeSlot(1, "keep"), false);
    st.addSlot(makeSlot(2, "other"), false);
    EnrollmentSlot one = idSlot(1), two = idSlot(2), nine = makeSlot(9);
    const std::vector<uint8_t> before = mem.data;
    mem.failWrite = true;

    TEST_ASSERT_EQUAL(EnrollResult::ERROR_STORAGE, st.addSlot(nine, false));
    TEST_ASSERT_NULL(st.find(nine.keyId));
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_STORAGE, st.revoke(two.keyId));
    TEST_ASSERT_NOT_NULL(st.find(two.keyId));
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_STORAGE, st.revokeAllOthers(one.keyId));
    TEST_ASSERT_NOT_NULL(st.find(two.keyId));
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_STORAGE, st.rotate(one.keyId, nine.clientPublicKey, nine.keyId));
    TEST_ASSERT_NOT_NULL(st.find(one.keyId));
    TEST_ASSERT_NULL(st.find(nine.keyId));
    TEST_ASSERT_EQUAL(2, st.slotsUsed());
    TEST_ASSERT_TRUE(before == mem.data);

    mem.failWrite = false; // and the store still works afterwards
    TEST_ASSERT_EQUAL(EnrollResult::OK, st.revoke(two.keyId));
}

void test_identity_write_failure_leaves_no_identity(void)
{
    EnrollmentStore st(mem);
    st.load(0);
    mem.failWrite = true;
    uint8_t priv[ENROLL_PRIVKEY_LEN] = {5}, pub[ENROLL_PUBKEY_LEN];
    fillKey(pub, sizeof(pub), 1);
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_STORAGE, st.setIdentity(priv, pub));
    TEST_ASSERT_FALSE(st.hasIdentity());
    mem.failWrite = false;
    TEST_ASSERT_EQUAL(EnrollResult::OK, st.setIdentity(priv, pub));
    TEST_ASSERT_TRUE(st.hasIdentity());
}

void test_lockout_schedule_doubles_to_24h_cap(void)
{
    TEST_ASSERT_EQUAL(0, EnrollmentStore::lockoutForFailures(0));
    TEST_ASSERT_EQUAL(0, EnrollmentStore::lockoutForFailures(2));
    TEST_ASSERT_EQUAL(600, EnrollmentStore::lockoutForFailures(3));
    TEST_ASSERT_EQUAL(1200, EnrollmentStore::lockoutForFailures(4));
    TEST_ASSERT_EQUAL(2400, EnrollmentStore::lockoutForFailures(5));
    TEST_ASSERT_EQUAL(76800, EnrollmentStore::lockoutForFailures(10)); // 600 * 2^7, last value below the cap
    TEST_ASSERT_EQUAL(86400, EnrollmentStore::lockoutForFailures(11));
    TEST_ASSERT_EQUAL(86400, EnrollmentStore::lockoutForFailures(255));
}

void test_failures_below_threshold_do_not_lock_but_persist(void)
{
    EnrollmentStore st(mem);
    st.load(0);
    st.recordFailure(10);
    st.recordFailure(20);
    TEST_ASSERT_EQUAL(0, st.lockoutRemainingS(20));
    EnrollmentStore b(mem);
    b.load(0);
    TEST_ASSERT_EQUAL(2, b.failureCount());
    TEST_ASSERT_EQUAL(0, b.lockoutRemainingS(0));
    b.recordFailure(0);
    TEST_ASSERT_EQUAL(600, b.lockoutRemainingS(0)); // the persisted count carries over: this is the 3rd
}

void test_lockout_counts_down_with_uptime_and_survives_reboot(void)
{
    EnrollmentStore st(mem);
    st.load(1000);
    st.recordFailure(1000);
    st.recordFailure(1000);
    st.recordFailure(1000);
    TEST_ASSERT_EQUAL(600, st.lockoutRemainingS(1000));
    TEST_ASSERT_EQUAL(100, st.lockoutRemainingS(1500));
    TEST_ASSERT_EQUAL(0, st.lockoutRemainingS(1600));
    TEST_ASSERT_EQUAL(0, st.lockoutRemainingS(5000));

    // Reboot immediately: uptime restarts near zero but the remaining lockout and count are kept, not reset to 0.
    EnrollmentStore b(mem);
    b.load(5);
    TEST_ASSERT_EQUAL(3, b.failureCount());
    TEST_ASSERT_EQUAL(600, b.lockoutRemainingS(5));
    TEST_ASSERT_EQUAL(1, b.lockoutRemainingS(604));
    TEST_ASSERT_EQUAL(0, b.lockoutRemainingS(605));
}

void test_fourth_failure_doubles_and_cap_holds_across_reload(void)
{
    EnrollmentStore st(mem);
    st.load(0);
    for (int i = 0; i < 4; i++)
        st.recordFailure(0);
    TEST_ASSERT_EQUAL(1200, st.lockoutRemainingS(0));
    for (int i = 0; i < 20; i++)
        st.recordFailure(0);
    TEST_ASSERT_EQUAL(86400, st.lockoutRemainingS(0));
    EnrollmentStore b(mem);
    b.load(0);
    TEST_ASSERT_EQUAL(24, b.failureCount());
    TEST_ASSERT_EQUAL(86400, b.lockoutRemainingS(0));
}

void test_success_resets_counter_and_lockout_persistently(void)
{
    EnrollmentStore st(mem);
    st.load(0);
    for (int i = 0; i < 5; i++)
        st.recordFailure(0);
    TEST_ASSERT_EQUAL(EnrollResult::OK, st.recordSuccess());
    TEST_ASSERT_EQUAL(0, st.failureCount());
    TEST_ASSERT_EQUAL(0, st.lockoutRemainingS(0));
    EnrollmentStore b(mem);
    b.load(0);
    TEST_ASSERT_EQUAL(0, b.failureCount());
    TEST_ASSERT_EQUAL(0, b.lockoutRemainingS(0));
}

// The countdown is flash wear on a 1 Hz tick: one write per 10 min, plus one at expiry.
void test_tick_persists_decrement_at_most_every_10_min_and_at_expiry(void)
{
    EnrollmentStore st(mem);
    st.load(0);
    for (int i = 0; i < 5; i++)
        st.recordFailure(0); // 2400 s
    const int base = mem.writes;
    for (uint32_t t = 1; t < 600; t++)
        st.tick(t);
    TEST_ASSERT_EQUAL(base, mem.writes);
    st.tick(600);
    TEST_ASSERT_EQUAL(base + 1, mem.writes);
    for (uint32_t t = 601; t < 1200; t++)
        st.tick(t);
    TEST_ASSERT_EQUAL(base + 1, mem.writes);
    st.tick(1200);
    TEST_ASSERT_EQUAL(base + 2, mem.writes);

    // A reboot at t=1300 loses less than 10 min of countdown: the file says 1200 s (as of t=1200).
    EnrollmentStore b(mem);
    b.load(0);
    TEST_ASSERT_EQUAL(1200, b.lockoutRemainingS(0));

    // Expiry is written at once (not at the next 10 min mark), so a later reboot does not re-lock.
    st.tick(2401);
    TEST_ASSERT_EQUAL(base + 3, mem.writes);
    EnrollmentStore c(mem);
    c.load(0);
    TEST_ASSERT_EQUAL(0, c.lockoutRemainingS(0));
    st.tick(3000); // idle: nothing left to persist
    TEST_ASSERT_EQUAL(base + 3, mem.writes);
}

void test_failure_counts_even_when_the_write_fails(void)
{
    EnrollmentStore st(mem);
    st.load(0);
    mem.failWrite = true;
    for (int i = 0; i < 4; i++)
        TEST_ASSERT_EQUAL(EnrollResult::ERROR_STORAGE, st.recordFailure(0));
    TEST_ASSERT_EQUAL(4, st.failureCount());
    TEST_ASSERT_EQUAL(1200, st.lockoutRemainingS(0));
    mem.failWrite = false;
    st.tick(600); // the unsaved state is retried by the next tick once the retry backoff has passed
    TEST_ASSERT_EQUAL(1, mem.writes);
    EnrollmentStore b(mem);
    b.load(0);
    TEST_ASSERT_EQUAL(4, b.failureCount());
    TEST_ASSERT_EQUAL(600, b.lockoutRemainingS(0));
}

void test_success_write_failure_keeps_counter(void)
{
    EnrollmentStore st(mem);
    st.load(0);
    for (int i = 0; i < 3; i++)
        st.recordFailure(0);
    mem.failWrite = true;
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_STORAGE, st.recordSuccess());
    TEST_ASSERT_EQUAL(3, st.failureCount());
    TEST_ASSERT_EQUAL(600, st.lockoutRemainingS(0));
}

// A failure below the lockout threshold changes no countdown, so only the unsaved mark brings it to flash; without
// it a reboot forgets the failure and an attacker gets the first two guesses back after every power cycle.
void test_sub_threshold_failure_unsaved_by_failed_write_is_retried_by_tick(void)
{
    EnrollmentStore st(mem);
    st.load(0);
    mem.failWrite = true;
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_STORAGE, st.recordFailure(0));
    TEST_ASSERT_EQUAL(1, st.failureCount());
    TEST_ASSERT_EQUAL(0, st.lockoutRemainingS(0));
    mem.failWrite = false;
    for (uint32_t t = 1; t <= ENROLL_PERSIST_RETRY_MIN_S; t++)
        st.tick(t);
    TEST_ASSERT_EQUAL(1, mem.writes);
    EnrollmentStore b(mem);
    TEST_ASSERT_EQUAL(LoadStatus::OK, b.load(0));
    TEST_ASSERT_EQUAL(1, b.failureCount());
    for (uint32_t t = ENROLL_PERSIST_RETRY_MIN_S + 1; t < 3000; t++)
        st.tick(t); // saved: nothing more to write
    TEST_ASSERT_EQUAL(1, mem.writes);
}

// A flash that keeps failing is retried with backoff, not hammered on every 1 Hz tick; that includes the expiry write,
// which is otherwise due at once. Retrying must not stop either, and a later success writes the real state.
void test_failing_writes_are_retried_with_bounded_backoff_including_at_expiry(void)
{
    EnrollmentStore st(mem);
    st.load(0);
    for (int i = 0; i < 3; i++)
        st.recordFailure(0); // 600 s, persisted
    mem.failWrite = true;
    for (uint32_t t = 1; t < 600; t++)
        st.tick(t);
    const int before = mem.attempts;
    for (uint32_t t = 600; t < 3600; t++)
        st.tick(t);
    const int retries = mem.attempts - before;
    // Expiry at 600, then retries 10, 20, 40 ... s apart, capped at 600: 10 attempts in these 3000 s (not 3000).
    TEST_ASSERT_GREATER_OR_EQUAL(5, retries);
    TEST_ASSERT_LESS_OR_EQUAL(12, retries);
    mem.failWrite = false;
    for (uint32_t t = 3600; t <= 3600 + ENROLL_LOCKOUT_PERSIST_INTERVAL_S; t++)
        st.tick(t);
    TEST_ASSERT_EQUAL(4, mem.writes); // 3 failures, then one successful retry
    EnrollmentStore b(mem);
    b.load(0);
    TEST_ASSERT_EQUAL(0, b.lockoutRemainingS(0));
}

// A device that reboots more often than the 10 min write interval (brown-outs, a crash loop) must still count the
// lockout down: the first write after boot comes after ENROLL_LOCKOUT_FIRST_PERSIST_S. Without it every boot restarts
// from the same persisted value and the lockout never ends. Each boot writes once, and the file never claims less time
// than truly remains (here each 100 s boot burns 98 s but only 60 s are credited).
void test_lockout_counts_down_across_boots_shorter_than_persist_interval(void)
{
    {
        EnrollmentStore st(mem);
        st.load(0);
        for (int i = 0; i < 3; i++)
            st.recordFailure(0); // 600 s
    }
    uint32_t expected = 600;
    for (int boot = 1; boot <= 10; boot++) {
        EnrollmentStore st(mem);
        TEST_ASSERT_EQUAL(LoadStatus::OK, st.load(2));
        TEST_ASSERT_EQUAL(expected, st.lockoutRemainingS(2));
        const int writes = mem.writes;
        for (uint32_t t = 3; t < 100; t++)
            st.tick(t);
        TEST_ASSERT_EQUAL_MESSAGE(writes + 1, mem.writes, "one countdown write per short boot");
        expected -= ENROLL_LOCKOUT_FIRST_PERSIST_S;
    }
    EnrollmentStore after(mem);
    after.load(2);
    TEST_ASSERT_EQUAL(0, after.lockoutRemainingS(2));
}

// Stands in for FSCom in readEnrollmentFile(): the stat result is passed in, open() succeeds only when readable.
struct FakeFile {
    const std::vector<uint8_t> *data;
    bool failRead;
    explicit operator bool() const { return data != nullptr; }
    int read(uint8_t *buf, size_t cap)
    {
        if (failRead)
            return -1;
        const size_t n = data->size() < cap ? data->size() : cap;
        memcpy(buf, data->data(), n);
        return static_cast<int>(n);
    }
    void close() {}
};
struct FakeFs {
    std::vector<uint8_t> data;
    bool readable = false;
    bool failRead = false;
    FakeFile open(const char *, int) { return FakeFile{readable ? &data : nullptr, failRead}; }
};

// LittleFS exists() (nRF52) is false for any lfs_stat error, not only for a missing file. Reading that as MISSING
// leaves the store writable and empty, so the next start mints a new identity over the real one and drops the
// lockout. MISSING needs a NOT_FOUND stat and a failed open; a file that opens is read whatever the stat said.
void test_read_enrollment_file_needs_positive_evidence_for_missing(void)
{
    FakeFs flash;
    flash.data = {1, 2, 3, 4, 5};
    uint8_t buf[16];
    size_t n = 99;

    flash.readable = true; // exists() said no, but the file opens: it is there
    TEST_ASSERT_EQUAL(EnrollmentStorage::ReadStatus::OK, readEnrollmentFile(flash, FileStat::NOT_FOUND, 0, buf, sizeof(buf), n));
    TEST_ASSERT_EQUAL(5, n);
    TEST_ASSERT_EQUAL_UINT8(5, buf[4]);
    TEST_ASSERT_EQUAL(EnrollmentStorage::ReadStatus::OK, readEnrollmentFile(flash, FileStat::ERROR, 0, buf, sizeof(buf), n));
    flash.failRead = true;
    TEST_ASSERT_EQUAL(EnrollmentStorage::ReadStatus::ERROR,
                      readEnrollmentFile(flash, FileStat::NOT_FOUND, 0, buf, sizeof(buf), n));
    TEST_ASSERT_EQUAL(0, n);

    flash.readable = false;
    TEST_ASSERT_EQUAL(EnrollmentStorage::ReadStatus::ERROR, readEnrollmentFile(flash, FileStat::ERROR, 0, buf, sizeof(buf), n));
    TEST_ASSERT_EQUAL(EnrollmentStorage::ReadStatus::ERROR, readEnrollmentFile(flash, FileStat::FOUND, 0, buf, sizeof(buf), n));
    TEST_ASSERT_EQUAL(EnrollmentStorage::ReadStatus::MISSING,
                      readEnrollmentFile(flash, FileStat::NOT_FOUND, 0, buf, sizeof(buf), n));
}

void test_wipe_removes_everything_and_failed_wipe_keeps_state(void)
{
    EnrollmentStore st(mem);
    st.load(0);
    setIdentityOn(st);
    st.addSlot(makeSlot(1), false);
    st.recordFailure(0);
    mem.failRemove = true;
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_STORAGE, st.wipe());
    TEST_ASSERT_TRUE(st.hasIdentity());
    TEST_ASSERT_EQUAL(1, st.slotsUsed());
    mem.failRemove = false;
    TEST_ASSERT_EQUAL(EnrollResult::OK, st.wipe());
    TEST_ASSERT_FALSE(st.hasIdentity());
    TEST_ASSERT_EQUAL(0, st.slotsUsed());
    TEST_ASSERT_EQUAL(0, st.failureCount());
    TEST_ASSERT_FALSE(mem.exists);
    uint8_t priv[ENROLL_PRIVKEY_LEN];
    TEST_ASSERT_FALSE(st.copyIdentityPrivate(priv));
    EnrollmentStore b(mem);
    TEST_ASSERT_EQUAL(LoadStatus::MISSING, b.load(0));
    setIdentityOn(st, 0x77); // a new identity may now be set
}

void test_protected_path_covers_file_and_tmp(void)
{
    TEST_ASSERT_TRUE(EnrollmentStore::isProtectedPath("/prefs/kynoplan_gnss.bin"));
    TEST_ASSERT_TRUE(EnrollmentStore::isProtectedPath("prefs/kynoplan_gnss.bin"));
    TEST_ASSERT_TRUE(EnrollmentStore::isProtectedPath("//prefs/kynoplan_gnss.bin.tmp"));
    // Path spellings a file-transfer client could use to reach the same file must all be refused.
    TEST_ASSERT_TRUE(EnrollmentStore::isProtectedPath("/prefs//kynoplan_gnss.bin"));
    TEST_ASSERT_TRUE(EnrollmentStore::isProtectedPath("/prefs/./kynoplan_gnss.bin"));
    TEST_ASSERT_TRUE(EnrollmentStore::isProtectedPath("\\prefs\\kynoplan_gnss.bin"));
    TEST_ASSERT_TRUE(EnrollmentStore::isProtectedPath("/PREFS/KynoPlan_GNSS.bin"));
    TEST_ASSERT_TRUE(EnrollmentStore::isProtectedPath("/./prefs/kynoplan_gnss.bin"));
    // ".." is not resolved: any path with such a segment is refused, since it may land on the file.
    TEST_ASSERT_TRUE(EnrollmentStore::isProtectedPath("/x/../prefs/kynoplan_gnss.bin"));
    TEST_ASSERT_TRUE(EnrollmentStore::isProtectedPath("/prefs/sub/../kynoplan_gnss.bin"));
    TEST_ASSERT_TRUE(EnrollmentStore::isProtectedPath("..\\prefs\\kynoplan_gnss.bin"));
    TEST_ASSERT_FALSE(EnrollmentStore::isProtectedPath("/prefs/..x/kynoplan_gnss.bin")); // "..x" is a name
    TEST_ASSERT_FALSE(EnrollmentStore::isProtectedPath("/prefs/config.proto"));
    TEST_ASSERT_FALSE(EnrollmentStore::isProtectedPath(nullptr));
}

#ifdef FSCom

// XModem file transfer is open to every connected client; with KYNOPLAN_GNSS_STREAM it must refuse the identity
// key file under every spelling (SPEC 6.1), while ordinary files stay transferable.
void test_xmodem_refuses_identity_file(void)
{
    TEST_ASSERT_FALSE(XModemAdapter::isValidFilename("/prefs/kynoplan_gnss.bin"));
    TEST_ASSERT_FALSE(XModemAdapter::isValidFilename("/prefs/kynoplan_gnss.bin.tmp"));
    TEST_ASSERT_FALSE(XModemAdapter::isValidFilename("/prefs//./KYNOPLAN_GNSS.BIN"));
    TEST_ASSERT_TRUE(XModemAdapter::isValidFilename("/prefs/config.proto"));
}

static void writeFile(const char *path)
{
    File f = FSCom.open(path, FILE_O_WRITE);
    const uint8_t b[4] = {1, 2, 3, 4};
    f.write(b, sizeof(b));
    f.close();
}

static void adminDelete(AdminModuleTestShim &admin, const char *path)
{
    meshtastic_AdminMessage m = meshtastic_AdminMessage_init_zero;
    m.which_payload_variant = meshtastic_AdminMessage_delete_file_request_tag;
    strncpy(m.delete_file_request, path, sizeof(m.delete_file_request) - 1);
    meshtastic_MeshPacket mp = meshtastic_MeshPacket_init_zero;
    mp.from = 0; // a local phone client: the most trusted admin caller
    mp.which_payload_variant = meshtastic_MeshPacket_decoded_tag;
    mp.decoded.portnum = meshtastic_PortNum_ADMIN_APP;
    admin.handleReceivedProtobuf(mp, &m, RX_SRC_USER);
    admin.drainReply();
}

// Admin delete_file_request is open to any local client; only factory reset may remove the identity (SPEC 6.1, 6.5).
// The control file proves the request reaches the delete, so the refusal is not a fixture artefact.
void test_admin_delete_file_refuses_identity_file(void)
{
    rmDir("/prefs");
    FSCom.mkdir("/prefs");
    channels.initDefaults();
    AdminModuleTestShim admin;
    writeFile(ENROLLMENT_FILE_PATH);
    writeFile("/prefs/kynoplan_gnss.bin.tmp");
    writeFile("/prefs/unrelated.bin");

    adminDelete(admin, "/prefs/kynoplan_gnss.bin");
    adminDelete(admin, "/prefs//./KYNOPLAN_GNSS.BIN");
    adminDelete(admin, "/prefs/kynoplan_gnss.bin.tmp");
    adminDelete(admin, "/prefs/unrelated.bin");
    TEST_ASSERT_TRUE(FSCom.exists(ENROLLMENT_FILE_PATH));
    TEST_ASSERT_TRUE(FSCom.exists("/prefs/kynoplan_gnss.bin.tmp"));
    TEST_ASSERT_FALSE(FSCom.exists("/prefs/unrelated.bin"));
    rmDir("/prefs");
}

// The real NodeDB::factoryReset() (src/mesh/NodeDB.cpp) must reach EnrollmentStore::onFactoryReset(). Its own
// rmDir("/prefs") deletes the file either way, so the writes tried after the reset are what prove the hook: without the
// latch the store still holds the identity and writes the file straight back in the seconds before the reboot.
// The NodeDB and the factory-default protos it persists are removed again (tearDown), so the sandbox ends as it began.
static NodeDB *savedNodeDB = nullptr;
static bool factoryResetFixtureUp = false;
static bool messagesFileExisted = false;
static constexpr const char *MESSAGES_FILE = "/Messages_default.msgs"; // factoryReset() clears the message store

static void factoryResetFixtureDown()
{
    if (!factoryResetFixtureUp)
        return;
    delete nodeDB;
    nodeDB = savedNodeDB;
    rmDir("/prefs");
    if (!messagesFileExisted)
        FSCom.remove(MESSAGES_FILE);
    factoryResetFixtureUp = false;
}

void test_nodedb_factory_reset_wipes_and_latches_enrollment_store(void)
{
    rmDir("/prefs");
    messagesFileExisted = FSCom.exists(MESSAGES_FILE);
    savedNodeDB = nodeDB;
    nodeDB = new NodeDB();
    factoryResetFixtureUp = true;
    EnrollmentStore st; // default storage: the real file on the portduino FS
    TEST_ASSERT_EQUAL(LoadStatus::MISSING, st.load(0));
    setIdentityOn(st);
    TEST_ASSERT_EQUAL(EnrollResult::OK, st.recordFailure(0));
    TEST_ASSERT_TRUE(FSCom.exists(ENROLLMENT_FILE_PATH));
    EnrollmentStore::setFactoryResetTarget(&st);

    TEST_ASSERT_TRUE(nodeDB->factoryReset());

    TEST_ASSERT_FALSE_MESSAGE(st.available(), "factory reset must latch the store read-only");
    st.tick(1); // the main loop's next pass wipes RAM
    TEST_ASSERT_FALSE(st.hasIdentity());
    uint8_t priv[ENROLL_PRIVKEY_LEN];
    TEST_ASSERT_FALSE(st.copyIdentityPrivate(priv));
    TEST_ASSERT_EQUAL(0, st.failureCount());
    TEST_ASSERT_FALSE(FSCom.exists(ENROLLMENT_FILE_PATH));
    // What the module may still do before the reboot: none of it may write the file back.
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_STORAGE, st.recordFailure(5));
    st.tick(5 + ENROLL_LOCKOUT_PERSIST_INTERVAL_S);
    uint8_t pub[ENROLL_PUBKEY_LEN];
    fillKey(pub, sizeof(pub), 0x72);
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_STORAGE, st.setIdentity(priv, pub));
    TEST_ASSERT_FALSE(FSCom.exists(ENROLLMENT_FILE_PATH));
}

// Real filesystem path: AtomicFileStorage over FSCom and spiLock on the portduino FS, the same code the device runs.
void test_real_fs_roundtrip_size_and_factory_reset_removal(void)
{
    rmDir("/prefs");
    EnrollmentStore st; // default storage
    TEST_ASSERT_EQUAL(LoadStatus::MISSING, st.load(0));
    setIdentityOn(st);
    TEST_ASSERT_EQUAL(EnrollResult::OK, st.addSlot(makeSlot(1, "real"), false));
    TEST_ASSERT_TRUE(FSCom.exists(ENROLLMENT_FILE_PATH));
    File f = FSCom.open(ENROLLMENT_FILE_PATH, FILE_O_READ);
    TEST_ASSERT_TRUE(f);
    TEST_ASSERT_EQUAL(FILE_SIZE, f.size());
    f.close();
    TEST_ASSERT_FALSE(FSCom.exists("/prefs/kynoplan_gnss.bin.tmp")); // the atomic rename left no tmp

    EnrollmentStore b;
    TEST_ASSERT_EQUAL(LoadStatus::OK, b.load(0));
    TEST_ASSERT_TRUE(b.hasIdentity());
    EnrollmentSlot one = idSlot(1);
    TEST_ASSERT_NOT_NULL(b.find(one.keyId));

    // NodeDB::factoryReset()'s rmDir("/prefs") after the hook removes the file too, so the identity and every
    // enrollment go with it even where the hook's own delete did not run.
    rmDir("/prefs");
    TEST_ASSERT_FALSE(FSCom.exists(ENROLLMENT_FILE_PATH));
    EnrollmentStore c;
    TEST_ASSERT_EQUAL(LoadStatus::MISSING, c.load(0));
    TEST_ASSERT_FALSE(c.hasIdentity());
    TEST_ASSERT_EQUAL(0, c.slotsUsed());
}

// The default storage with NodeDB's whole factory reset (onFactoryReset(), then rmDir("/prefs")) landing inside write(),
// after persist() passed its last check: the reviewed race, where the old SafeFile path recreated /prefs and renamed the
// identity back into place.
class ResetInsideWrite : public EnrollmentStorage
{
  public:
    bool armed = false;
    ReadStatus read(uint8_t *buf, size_t cap, size_t &n) override { return defaultEnrollmentStorage().read(buf, cap, n); }
    bool write(const uint8_t *buf, size_t len) override
    {
        if (armed) {
            armed = false;
            EnrollmentStore::onFactoryReset();
            rmDir("/prefs");
        }
        return defaultEnrollmentStorage().write(buf, len);
    }
    bool remove() override { return defaultEnrollmentStorage().remove(); }
};

// Review DEF-002: the write checks the latch inside its spiLock section, so a write in flight cannot restore the deleted
// identity and enrollments on the real filesystem either; the RAM copy goes on the next tick.
void test_real_fs_factory_reset_during_write_leaves_no_file(void)
{
    rmDir("/prefs");
    ResetInsideWrite storage;
    EnrollmentStore st(storage);
    TEST_ASSERT_EQUAL(LoadStatus::MISSING, st.load(0));
    setIdentityOn(st);
    TEST_ASSERT_TRUE(FSCom.exists(ENROLLMENT_FILE_PATH));
    storage.armed = true;
    TEST_ASSERT_EQUAL(EnrollResult::ERROR_STORAGE, st.addSlot(makeSlot(1), false));
    TEST_ASSERT_FALSE_MESSAGE(FSCom.exists(ENROLLMENT_FILE_PATH), "the write restored the file after the reset");
    TEST_ASSERT_FALSE(FSCom.exists(ENROLLMENT_FILE_TMP_PATH));
    st.tick(1);
    TEST_ASSERT_FALSE(st.hasIdentity());
    TEST_ASSERT_EQUAL(0, st.slotsUsed());
    EnrollmentStore fresh;
    TEST_ASSERT_EQUAL(LoadStatus::MISSING, fresh.load(0));
    rmDir("/prefs");
}

void test_real_fs_stale_tmp_and_truncated_file(void)
{
    rmDir("/prefs");
    FSCom.mkdir("/prefs");
    {
        File t = FSCom.open("/prefs/kynoplan_gnss.bin.tmp", FILE_O_WRITE);
        const uint8_t junk[40] = {1};
        t.write(junk, sizeof(junk));
        t.close();
    }
    EnrollmentStore st;
    st.load(0);
    TEST_ASSERT_EQUAL(EnrollResult::OK, st.addSlot(makeSlot(1), false));
    EnrollmentStore b;
    TEST_ASSERT_EQUAL(LoadStatus::OK, b.load(0)); // junk in the old tmp did not leak into the saved file

    // A file cut short on flash (power loss in a non-atomic filesystem) loads empty, flagged corrupt.
    {
        File t = FSCom.open(ENROLLMENT_FILE_PATH, FILE_O_WRITE);
        const uint8_t part[100] = {0x4B, 0x50, 0x45, 0x4E};
        t.write(part, sizeof(part));
        t.close();
    }
    EnrollmentStore c;
    TEST_ASSERT_EQUAL(LoadStatus::CORRUPT, c.load(0));
    TEST_ASSERT_EQUAL(0, c.slotsUsed());
    rmDir("/prefs");
}

#endif // FSCom

// The flagged half of the unflagged probe: the mangled name it checks is the real symbol, so a signature change cannot
// turn the unflagged case into a probe of a name that never exists.
static void test_unflagged_probe_symbol_resolves_here(void)
{
    TEST_ASSERT_TRUE(&kpProbeDefaultEnrollmentStorage != nullptr);
}

void setup()
{
    initializeTestEnvironment();
    UNITY_BEGIN();
    RUN_TEST(test_unflagged_probe_symbol_resolves_here);
    RUN_TEST(test_missing_file_loads_empty_and_reports_missing);
    RUN_TEST(test_roundtrip_identity_slots_and_counter);
    RUN_TEST(test_identity_set_once_and_private_key_hidden_without_identity);
    RUN_TEST(test_every_flipped_byte_is_corrupt_and_loads_empty);
    RUN_TEST(test_truncated_and_overlong_files_are_corrupt);
    RUN_TEST(test_wrong_magic_is_corrupt_and_newer_version_is_unsupported_even_with_valid_crc);
    RUN_TEST(test_corrupt_read_error_and_newer_version_fail_closed);
    RUN_TEST(test_read_error_then_successful_reload_restores_identity_and_lockout);
    RUN_TEST(test_wipe_lifts_failed_closed_store);
    RUN_TEST(test_factory_reset_latches_then_tick_wipes_and_every_store_stays_latched);
    RUN_TEST(test_factory_reset_without_target_still_latches);
    RUN_TEST(test_factory_reset_latched_between_available_and_write_reaches_no_storage);
    RUN_TEST(test_atomic_storage_power_loss_at_every_write_operation_old_or_new);
    RUN_TEST(test_atomic_storage_failure_at_every_write_operation_keeps_old_file);
    RUN_TEST(test_factory_reset_power_loss_at_every_operation_never_restores_old_identity);
    RUN_TEST(test_factory_reset_deletes_file_and_tmp_at_once_main_loop_retries_failed_delete);
    RUN_TEST(test_reset_pending_flag_finishes_an_interrupted_reset_at_boot_or_fails_closed);
    RUN_TEST(test_factory_reset_racing_a_write_at_every_boundary_leaves_nothing);
    RUN_TEST(test_load_deletes_stale_tmp_first);
    RUN_TEST(test_four_slots_then_full);
    RUN_TEST(test_key_id_collision_rejected_without_change);
    RUN_TEST(test_invalid_slot_arguments_rejected);
    RUN_TEST(test_replace_all_revokes_others_in_one_write);
    RUN_TEST(test_replace_all_write_failure_keeps_every_old_slot);
    RUN_TEST(test_add_resets_failure_counter_in_same_write);
    RUN_TEST(test_revoke_one_and_unknown);
    RUN_TEST(test_revoke_all_others_keeps_only_caller);
    RUN_TEST(test_rotate_keeps_slot_and_label_and_removes_old_key);
    RUN_TEST(test_rotate_collision_unknown_caller_and_bad_key);
    RUN_TEST(test_write_failure_rolls_back_every_mutation);
    RUN_TEST(test_identity_write_failure_leaves_no_identity);
    RUN_TEST(test_lockout_schedule_doubles_to_24h_cap);
    RUN_TEST(test_failures_below_threshold_do_not_lock_but_persist);
    RUN_TEST(test_lockout_counts_down_with_uptime_and_survives_reboot);
    RUN_TEST(test_fourth_failure_doubles_and_cap_holds_across_reload);
    RUN_TEST(test_success_resets_counter_and_lockout_persistently);
    RUN_TEST(test_tick_persists_decrement_at_most_every_10_min_and_at_expiry);
    RUN_TEST(test_failure_counts_even_when_the_write_fails);
    RUN_TEST(test_success_write_failure_keeps_counter);
    RUN_TEST(test_sub_threshold_failure_unsaved_by_failed_write_is_retried_by_tick);
    RUN_TEST(test_failing_writes_are_retried_with_bounded_backoff_including_at_expiry);
    RUN_TEST(test_lockout_counts_down_across_boots_shorter_than_persist_interval);
    RUN_TEST(test_read_enrollment_file_needs_positive_evidence_for_missing);
    RUN_TEST(test_wipe_removes_everything_and_failed_wipe_keeps_state);
    RUN_TEST(test_protected_path_covers_file_and_tmp);
#ifdef FSCom
    RUN_TEST(test_xmodem_refuses_identity_file);
    RUN_TEST(test_admin_delete_file_refuses_identity_file);
    RUN_TEST(test_nodedb_factory_reset_wipes_and_latches_enrollment_store);
    RUN_TEST(test_real_fs_roundtrip_size_and_factory_reset_removal);
    RUN_TEST(test_real_fs_factory_reset_during_write_leaves_no_file);
    RUN_TEST(test_real_fs_stale_tmp_and_truncated_file);
#endif
    exit(UNITY_END());
}

void loop() {}

#else // !KYNOPLAN_GNSS_STREAM

#include <unity.h>

void setUp(void) {}
void tearDown(void) {}

// The store holds the identity private key; an unflagged build must carry none of its code.
static void test_enrollment_store_not_linked_without_flag(void)
{
    TEST_ASSERT_TRUE_MESSAGE(&kpProbeDefaultEnrollmentStorage == nullptr, "EnrollmentStore linked into an unflagged build");
}

void setup()
{
    initializeTestEnvironment();
    UNITY_BEGIN();
    RUN_TEST(test_enrollment_store_not_linked_without_flag);
    exit(UNITY_END());
}

void loop() {}

#endif // KYNOPLAN_GNSS_STREAM
