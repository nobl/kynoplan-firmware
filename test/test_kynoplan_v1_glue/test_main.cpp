// KynoPlan GNSS v1 device glue that runs natively: the BLE peer identity behind LinkControl (SPEC 3.4 released peer)
// and the DRV2605 sequencer programs behind the owner signals (SPEC 6.2).
//
// Under test:
//  - kynoplan::peerIdentityAtConnect / bondedIdentityNow / packPeerIdentity (src/modules/optional/KynoPlanGnss/
//    BondIdentity.cpp), the logic of KynoPlanGnssModule::LinkAdapter, over a fake BleBondAccess that behaves like
//    Bluefruit: getPeerAddr() shows the over-the-air RPA (or the identity address once the stack loaded the bond),
//    Security.resolveAddress() matches an RPA against one IRK, bond_load_keys() finds a bond by identity address or by
//    resolving an RPA against every stored IRK. The results feed kynoplan::LinkPolicy as the engine does (an identity
//    is used only when the call returns true);
//  - kynoplan::hapticProgram / playHapticProgram (HapticProgram.cpp) and SignalPlayer's hand-off to
//    SignalOutput::pattern() (Signals.cpp), over a fake driver that records every register call;
//  - kynoplan::HapticSequencer (HapticProgram.cpp, stage S7): after each KynoPlan program, or at once after a stop, the
//    DRV2605 slots are back to what ExternalNotificationModule::triggerVibraOutput() loaded, so its bare drv.go() in the
//    nag cycle never replays a KynoPlan signal (without touching the upstream file).
//
// Why: the released peer MUST be refused at CONNECTED when it was bonded, and Android reconnects with a fresh RPA,
// so the only way to recognise it is its IRK (read from the bond at the HOLD, kept in RAM, gone at the window end).
// An unbonded peer is refused by its identity address at best. The owner signals must keep their shape and timing
// (SUCCESS = 2 SHORT 300 ms apart, FAILURE = 2 LONG at 0 / 1000 ms) when the chip times them instead of the main loop.
//
// Every release_traces entry of fixtures/v1/device_timing_traces.json (kynoplan-protocol contract-v1.0.2, exported in
// test/support/KpProtocolVectorsV1.h) is replayed with its peer_identity_hex mapped through the fake stack: the 6 bytes
// are a bonded phone's public identity address (with an IRK derived from them) that connects with a fresh RPA; an
// empty value is an unbonded phone on an RPA. The trace's device events must come out unchanged and its
// released_peer must be the identity address inside the released identity.
//
// Regressions guarded: an RPA compared byte-wise with the released identity instead of resolved through its IRK; an
// identity-address reconnect not matched to the bonded identity (the IRK-carrying form); an unbonded peer's
// address-only identity dropped or reported as unresolved; resolution tried with no IRK (an all-zero IRK from a bond
// without key distribution); the released identity (IRK included) left in LinkPolicy after the window; a SUCCESS or
// FAILURE program with its slots reordered, a wait that does not put the second pulse at 300 / 1000 ms, a missing 0
// terminator or a wrong slot count; the driver not stopped before a new program; a pattern also played as cues, or a
// factory-reset stop() that never reaches the chip.
//
// Hardware-only halves (not reachable natively): the Bluefruit calls themselves, spiLock around bond_load_keys, the
// effect ids and nominal durations (H5), RPA resolution with real Android IRKs (H4), the bond scan's main-loop cost
// (H9). BLEConnection::loadBondKey() is kept out of the module by `#pragma GCC poison` (fails the X1 build).
//
// Without KYNOPLAN_GNSS_STREAM the module is not compiled, so this suite runs one case: the glue must not be linked
// into an unflagged build (probed through its mangled symbol).
#include "Arduino.h" // declares setup()/loop() with the linkage the framework's main() calls
#include "TestUtil.h"

// Mangled name of kynoplan::bondedIdentityNow(kynoplan::BleBondAccess &, kynoplan::PeerIdentity &).
extern "C" void kpProbeBondedIdentityNow() __asm__("_ZN8kynoplan17bondedIdentityNowERNS_13BleBondAccessERNS_12PeerIdentityE")
    __attribute__((weak));

#if defined(KYNOPLAN_GNSS_STREAM)
#include "modules/optional/KynoPlanGnss/BondIdentity.h"
#include "modules/optional/KynoPlanGnss/HapticProgram.h"
#include "modules/optional/KynoPlanGnss/LinkPolicy.h"
#include "modules/optional/KynoPlanGnss/Signals.h"
#include "modules/optional/KynoPlanGnss/generated/kynoplan_gnss.pb.h" // the vector header's message types
#include "support/KpProtocolVectorsV1.h"
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

using namespace kynoplan;
using Kind = LinkAction::Kind;
using Why = LinkAction::Why;

void setUp(void) {}
void tearDown(void) {}

static const uint8_t KEY_A[KEY_ID_BYTES] = {0xa1, 1, 1, 1, 1, 1, 1, 1};

// ---- the fake BLE stack

struct Phone {
    BleAddress identity;
    uint8_t irk[BLE_IRK_BYTES];
};

static Phone phone(uint8_t tag, uint8_t type = BLE_ADDRESS_PUBLIC)
{
    Phone p;
    p.identity.type = type;
    for (size_t i = 0; i < BLE_ADDRESS_BYTES; i++)
        p.identity.addr[i] = (uint8_t)(tag + i);
    for (size_t i = 0; i < BLE_IRK_BYTES; i++)
        p.irk[i] = (uint8_t)(tag ^ (0x5a + 7 * i));
    return p;
}

// The fake's ah(): 3 hash bytes from the IRK and the 3 random bytes (a stand-in for AES; only equality matters).
static void fakeHash(const uint8_t irk[BLE_IRK_BYTES], const uint8_t rand[3], uint8_t out[3])
{
    for (int i = 0; i < 3; i++)
        out[i] = (uint8_t)(irk[i] ^ irk[i + 3] ^ rand[i] ^ irk[15 - i]);
}

// A fresh RPA of p (hash LSB first, random part with the 0b01 RPA marker on top).
static BleAddress rpaOf(const Phone &p, uint8_t seed)
{
    BleAddress a;
    a.type = BLE_ADDRESS_RANDOM_PRIVATE_RESOLVABLE;
    a.addr[3] = seed;
    a.addr[4] = (uint8_t)(seed * 3 + 1);
    a.addr[5] = (uint8_t)(0x40 | (seed & 0x3f));
    fakeHash(p.irk, a.addr + 3, a.addr);
    return a;
}

struct FakeBle : BleBondAccess {
    bool linkUp = false;
    BleAddress shown; // what getPeerAddr() returns for the link
    std::vector<Phone> bonds;
    int resolveCalls = 0;
    int loadCalls = 0;

    void connect(const BleAddress &a)
    {
        linkUp = true;
        shown = a;
    }
    bool peerAddress(BleAddress &out) override
    {
        if (!linkUp)
            return false;
        out = shown;
        return true;
    }
    bool resolves(const BleAddress &rpa, const uint8_t irk[BLE_IRK_BYTES]) override
    {
        resolveCalls++;
        return hashMatches(rpa, irk);
    }
    bool loadPeerId(const BleAddress &peer, BleAddress &identity, uint8_t irk[BLE_IRK_BYTES]) override
    {
        loadCalls++;
        for (const Phone &b : bonds) {
            const bool byAddress = peer.type != BLE_ADDRESS_RANDOM_PRIVATE_RESOLVABLE && peer.type == b.identity.type &&
                                   memcmp(peer.addr, b.identity.addr, BLE_ADDRESS_BYTES) == 0;
            if (byAddress || hashMatches(peer, b.irk)) {
                identity = b.identity;
                memcpy(irk, b.irk, BLE_IRK_BYTES);
                return true;
            }
        }
        return false;
    }
    static bool hashMatches(const BleAddress &rpa, const uint8_t irk[BLE_IRK_BYTES])
    {
        if (rpa.type != BLE_ADDRESS_RANDOM_PRIVATE_RESOLVABLE) // as BLESecurity::resolveAddress
            return false;
        uint8_t h[3];
        fakeHash(irk, rpa.addr + 3, h);
        return memcmp(h, rpa.addr, 3) == 0;
    }
};

// The engine's use of LinkControl (S5b): an identity only when the call says so.
static PeerIdentity atConnect(FakeBle &ble, const LinkPolicy &p)
{
    PeerIdentity id;
    if (!peerIdentityAtConnect(ble, p.windowOpen() ? &p.releasedPeer() : nullptr, id))
        id = PeerIdentity();
    return id;
}

static PeerIdentity atHold(FakeBle &ble)
{
    PeerIdentity id;
    if (!bondedIdentityNow(ble, id))
        id = PeerIdentity();
    return id;
}

static void assertNoActions(const LinkActions &a, const char *what)
{
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0, a.count, what);
}

static void assertDropPeer(const LinkActions &a, const char *what)
{
    TEST_ASSERT_EQUAL_UINT_MESSAGE(1, a.count, what);
    TEST_ASSERT_TRUE_MESSAGE(a.items[0].kind == Kind::DROP_LINK && a.items[0].why == Why::RELEASED_PEER, what);
}

// A connects (shown as `air`), runs a session and is released by a HOLD at 10 000; the fake link then goes down.
static void releaseFrom(LinkPolicy &p, FakeBle &ble, const BleAddress &air)
{
    ble.connect(air);
    p.connected(9000, atConnect(ble, p));
    p.sessionEstablished(9500, KEY_A);
    p.hold(10000, atHold(ble));
    TEST_ASSERT_TRUE(p.windowOpen());
    p.disconnected(10500);
    ble.linkUp = false;
}

// ---- peer identity

// Bonded A, released on an RPA, comes back on a fresh RPA: resolved through the released IRK and refused.
static void test_rpa_of_released_peer_resolves_and_is_refused(void)
{
    const Phone a = phone(0xa0);
    FakeBle ble;
    ble.bonds.push_back(a);
    LinkPolicy p;
    releaseFrom(p, ble, rpaOf(a, 1));
    TEST_ASSERT_EQUAL_UINT(PEER_IDENTITY_WITH_IRK_BYTES, p.releasedPeer().len);
    TEST_ASSERT_EQUAL_UINT8(BLE_ADDRESS_PUBLIC, p.releasedPeer().bytes[0]);
    TEST_ASSERT_EQUAL_MEMORY(a.identity.addr, p.releasedPeer().bytes + 1, BLE_ADDRESS_BYTES);
    TEST_ASSERT_EQUAL_MEMORY(a.irk, p.releasedPeer().bytes + PEER_IDENTITY_ADDRESS_ONLY_BYTES, BLE_IRK_BYTES);

    ble.connect(rpaOf(a, 2));
    PeerIdentity id;
    TEST_ASSERT_TRUE(peerIdentityAtConnect(ble, &p.releasedPeer(), id));
    TEST_ASSERT_TRUE(id.sameAs(p.releasedPeer()));
    assertDropPeer(p.connected(20000, id), "A on a fresh RPA");
}

// A reconnect the main loop sees after the stack loaded the bond: getPeerAddr() is the identity address.
static void test_identity_address_of_released_peer_is_refused(void)
{
    const Phone a = phone(0xa0);
    FakeBle ble;
    ble.bonds.push_back(a);
    LinkPolicy p;
    releaseFrom(p, ble, rpaOf(a, 1));
    ble.connect(a.identity);
    assertDropPeer(p.connected(20000, atConnect(ble, p)), "A by its identity address");
    TEST_ASSERT_EQUAL_INT(0, ble.resolveCalls);
}

// Bonded B on its own RPA (and on its identity address) during A's window: not A, admitted to its 30 s.
static void test_other_peer_is_admitted(void)
{
    const Phone a = phone(0xa0);
    const Phone b = phone(0xb0);
    FakeBle ble;
    ble.bonds.push_back(a);
    ble.bonds.push_back(b);
    LinkPolicy p;
    releaseFrom(p, ble, rpaOf(a, 1));

    ble.connect(rpaOf(b, 3));
    PeerIdentity id;
    TEST_ASSERT_FALSE_MESSAGE(peerIdentityAtConnect(ble, &p.releasedPeer(), id), "B's RPA does not resolve with A's IRK");
    TEST_ASSERT_FALSE(id.resolved());
    TEST_ASSERT_EQUAL_INT(1, ble.resolveCalls);
    assertNoActions(p.connected(20000, id), "B on an RPA");
    TEST_ASSERT_TRUE(p.admissionArmed());
    p.disconnected(20100);

    ble.connect(b.identity);
    TEST_ASSERT_TRUE(peerIdentityAtConnect(ble, &p.releasedPeer(), id));
    TEST_ASSERT_EQUAL_UINT(PEER_IDENTITY_ADDRESS_ONLY_BYTES, id.len);
    assertNoActions(p.connected(20200, id), "B by its identity address");
}

// An RPA whose bytes happen to equal A's identity address is not A unless A's IRK resolves it.
static void test_rpa_is_never_matched_by_its_bytes(void)
{
    const Phone a = phone(0xa0);
    FakeBle ble;
    ble.bonds.push_back(a);
    LinkPolicy p;
    releaseFrom(p, ble, rpaOf(a, 1));
    BleAddress lookalike;
    lookalike.type = BLE_ADDRESS_RANDOM_PRIVATE_RESOLVABLE;
    memcpy(lookalike.addr, a.identity.addr, BLE_ADDRESS_BYTES);
    TEST_ASSERT_FALSE(FakeBle::hashMatches(lookalike, a.irk));
    ble.connect(lookalike);
    assertNoActions(p.connected(20000, atConnect(ble, p)), "lookalike RPA");
}

// Unbonded A on its public address (NO_PIN): the address alone is released, best effort, and matched on return.
static void test_unbonded_identity_address_is_best_effort(void)
{
    const Phone a = phone(0xa0);
    const Phone b = phone(0xb0);
    FakeBle ble; // no bonds
    LinkPolicy p;
    ble.connect(a.identity);
    p.connected(9000, atConnect(ble, p));
    PeerIdentity held;
    TEST_ASSERT_TRUE_MESSAGE(bondedIdentityNow(ble, held), "an address-only identity is still an identity");
    TEST_ASSERT_EQUAL_UINT(PEER_IDENTITY_ADDRESS_ONLY_BYTES, held.len);
    TEST_ASSERT_EQUAL_INT(1, ble.loadCalls);
    p.hold(10000, held);
    p.disconnected(10500);

    ble.connect(a.identity);
    assertDropPeer(p.connected(20000, atConnect(ble, p)), "A by address");
    p.disconnected(20100);
    ble.connect(b.identity);
    assertNoActions(p.connected(20200, atConnect(ble, p)), "B by address");
    p.disconnected(20300);
    ble.connect(rpaOf(a, 4));
    assertNoActions(p.connected(20400, atConnect(ble, p)), "A on an RPA: no IRK, not recognised");
    TEST_ASSERT_EQUAL_INT_MESSAGE(0, ble.resolveCalls, "no IRK, no resolution");
}

// Unbonded A on an RPA: nothing to recognise it by; the release still happens, nothing is refused.
static void test_unbonded_rpa_is_unresolved(void)
{
    const Phone a = phone(0xa0);
    FakeBle ble;
    LinkPolicy p;
    ble.connect(rpaOf(a, 1));
    PeerIdentity id;
    TEST_ASSERT_FALSE(peerIdentityAtConnect(ble, nullptr, id));
    TEST_ASSERT_FALSE(id.resolved());
    p.connected(9000, id);
    TEST_ASSERT_FALSE(bondedIdentityNow(ble, id));
    TEST_ASSERT_FALSE(id.resolved());
    const LinkActions r = p.hold(10000, id);
    TEST_ASSERT_EQUAL_UINT(1, r.count);
    TEST_ASSERT_TRUE(r.items[0].kind == Kind::DROP_LINK);
    p.disconnected(10500);
    ble.connect(rpaOf(a, 2));
    assertNoActions(p.connected(20000, atConnect(ble, p)), "A back, unrecognised");
}

// A bond without IRK distribution stores a zero IRK (BLESecurity.cpp:388-392): address only, never resolved with it.
static void test_bond_with_zero_irk_is_address_only(void)
{
    Phone a = phone(0xa0);
    memset(a.irk, 0, sizeof(a.irk));
    FakeBle ble;
    ble.bonds.push_back(a);
    LinkPolicy p;
    releaseFrom(p, ble, a.identity);
    TEST_ASSERT_EQUAL_UINT(PEER_IDENTITY_ADDRESS_ONLY_BYTES, p.releasedPeer().len);
    Phone forged = phone(0xc0);
    memset(forged.irk, 0, sizeof(forged.irk));
    ble.connect(rpaOf(forged, 5)); // an RPA made with the zero IRK
    assertNoActions(p.connected(20000, atConnect(ble, p)), "zero-IRK RPA");
    TEST_ASSERT_EQUAL_INT(0, ble.resolveCalls);
}

static void test_no_link_and_non_resolvable_are_unresolved(void)
{
    const Phone a = phone(0xa0);
    FakeBle ble;
    ble.bonds.push_back(a);
    PeerIdentity id;
    TEST_ASSERT_FALSE(peerIdentityAtConnect(ble, nullptr, id));
    TEST_ASSERT_FALSE(bondedIdentityNow(ble, id));
    TEST_ASSERT_EQUAL_INT(0, ble.loadCalls);
    BleAddress nrpa = rpaOf(a, 1);
    nrpa.type = BLE_ADDRESS_RANDOM_PRIVATE_NON_RESOLVABLE;
    ble.connect(nrpa);
    TEST_ASSERT_FALSE(peerIdentityAtConnect(ble, nullptr, id));
    TEST_ASSERT_FALSE(id.resolved());
}

// The released identity (IRK included) is gone from RAM at the window end: length and every byte.
static void test_released_identity_wiped_at_window_end(void)
{
    const Phone a = phone(0xa0);
    FakeBle ble;
    ble.bonds.push_back(a);
    LinkPolicy p;
    releaseFrom(p, ble, rpaOf(a, 1));
    p.advance(10000 + RELEASE_WINDOW_MS - 1);
    TEST_ASSERT_EQUAL_UINT(PEER_IDENTITY_WITH_IRK_BYTES, p.releasedPeer().len);
    p.advance(10000 + RELEASE_WINDOW_MS);
    TEST_ASSERT_FALSE(p.windowOpen());
    TEST_ASSERT_EQUAL_UINT(0, p.releasedPeer().len);
    const uint8_t zero[PEER_IDENTITY_MAX_BYTES] = {};
    TEST_ASSERT_EQUAL_MEMORY_MESSAGE(zero, p.releasedPeer().bytes, PEER_IDENTITY_MAX_BYTES, "IRK left in RAM");
    ble.connect(rpaOf(a, 2));
    assertNoActions(p.connected(10000 + RELEASE_WINDOW_MS + 1, atConnect(ble, p)), "A after the window");
}

// ---- the fixture's release traces, peers through the fake stack

static const char *kindName(Kind k)
{
    switch (k) {
    case Kind::CANCEL_TRANSACTION:
        return "transaction_cancelled";
    case Kind::SESSION_ENDED:
        return "session_ended";
    case Kind::DROP_LINK:
        return "drop_link";
    case Kind::HOLD_IGNORED:
    case Kind::HOLD_COMMITS: // the fixture's hold_ignored{enrollment_transaction}
        return "hold_ignored";
    }
    return "?";
}

static const char *whyName(const LinkAction &a)
{
    switch (a.why) {
    case Why::HOLD_BEFORE_WAITING_FOR_HOLD:
        return "hold_before_waiting_for_hold";
    case Why::RELEASED_BY_BUTTON:
        return a.kind == Kind::SESSION_ENDED ? "SESSION_END_REASON_RELEASED_BY_BUTTON" : "released_by_button";
    case Why::IDLE:
        return "SESSION_END_REASON_IDLE";
    case Why::IDLE_RELEASE:
        return "idle_release";
    case Why::ADMISSION_TIMEOUT:
        return "admission_timeout";
    case Why::RELEASED_KEY_ID:
        return "released_key_id";
    case Why::RELEASED_PEER:
        return "released_peer";
    case Why::NO_LINK:
        return "no_link";
    case Why::ENROLLMENT_TRANSACTION:
        return "enrollment_transaction";
    case Why::STREAM_RUNNING:
        return "stream_running";
    }
    return "?";
}

// A fixture peer: its 6 bytes as a bonded phone's public identity address, its IRK derived from them.
static Phone fixturePhone(const KpV1Bytes &hex)
{
    Phone p;
    p.identity.type = BLE_ADDRESS_PUBLIC;
    memcpy(p.identity.addr, hex.data, BLE_ADDRESS_BYTES);
    for (size_t i = 0; i < BLE_IRK_BYTES; i++)
        p.irk[i] = (uint8_t)(hex.data[i % BLE_ADDRESS_BYTES] ^ (0x3c + 11 * i));
    return p;
}

static void replayTraceThroughStack(size_t traceIndex)
{
    const KpV1ReleaseTrace &t = V1_RELEASE_TRACES[traceIndex];
    LinkPolicy p;
    FakeBle ble;
    TxnState txnState = TxnState::NONE;
    uint32_t txnGeneration = 0;
    const Phone stranger = phone(0xee); // the unbonded phone behind an empty peer_identity_hex
    char what[200];
    for (uint32_t k = 0; k < t.stepCount; k++) {
        const uint32_t si = t.firstStep + k;
        const KpV1ReleaseStep &s = V1_RELEASE_STEPS[si];
        snprintf(what, sizeof(what), "%s step %u @%u (%s)", t.name, (unsigned)si, (unsigned)s.tMs, s.note);
        LinkActions got;
        switch (s.event) {
        case KP_V1_RELEASE_EVENT_CONNECTED: {
            TEST_ASSERT_TRUE_MESSAGE(s.peerIdentity.size == 0 || s.peerIdentity.size == BLE_ADDRESS_BYTES, what);
            if (s.peerIdentity.size) {
                const Phone ph = fixturePhone(s.peerIdentity);
                bool known = false;
                for (const Phone &b : ble.bonds)
                    known = known || memcmp(b.identity.addr, ph.identity.addr, BLE_ADDRESS_BYTES) == 0;
                if (!known)
                    ble.bonds.push_back(ph);
                ble.connect(rpaOf(ph, (uint8_t)si)); // a fresh RPA every connection
            } else {
                ble.connect(rpaOf(stranger, (uint8_t)si));
            }
            got = p.connected(s.tMs, atConnect(ble, p));
            txnState = TxnState::NONE;
            break;
        }
        case KP_V1_RELEASE_EVENT_DISCONNECTED:
            got = p.disconnected(s.tMs);
            ble.linkUp = false;
            break;
        case KP_V1_RELEASE_EVENT_CLIENT_HELLO:
            got = p.clientHello(s.tMs, s.keyId.data);
            break;
        case KP_V1_RELEASE_EVENT_SESSION_ESTABLISHED:
            got = p.sessionEstablished(s.tMs, s.keyId.data);
            break;
        case KP_V1_RELEASE_EVENT_SESSION_ENDED:
            got = p.sessionEnded(s.tMs, false);
            break;
        case KP_V1_RELEASE_EVENT_SESSION_IDLE_TIMEOUT:
            got = p.sessionEnded(s.tMs, true);
            break;
        case KP_V1_RELEASE_EVENT_STREAM_RUNNING:
            got = p.stream(s.tMs, true);
            break;
        case KP_V1_RELEASE_EVENT_STREAM_STOPPED:
            got = p.stream(s.tMs, false);
            break;
        case KP_V1_RELEASE_EVENT_TRANSACTION_CHALLENGED:
            txnState = TxnState::CHALLENGED;
            txnGeneration++;
            got = p.transaction(s.tMs, txnState, s.keyId.data, txnGeneration);
            break;
        case KP_V1_RELEASE_EVENT_TRANSACTION_ESTABLISHED:
            if (txnState == TxnState::NONE)
                txnGeneration++;
            txnState = TxnState::WAITING_FOR_HOLD;
            got = p.transaction(s.tMs, txnState, s.keyId.data, txnGeneration);
            break;
        case KP_V1_RELEASE_EVENT_TRANSACTION_ENDED:
            txnState = TxnState::NONE;
            got = p.transaction(s.tMs, txnState, nullptr, txnGeneration);
            break;
        case KP_V1_RELEASE_EVENT_HOLD:
            got = p.hold(s.tMs, p.linkUp() ? atHold(ble) : PeerIdentity());
            break;
        case KP_V1_RELEASE_EVENT_TIMER:
            got = p.advance(s.tMs);
            break;
        case KP_V1_RELEASE_EVENT_PRESS:
            got = p.press(s.tMs);
            break;
        case KP_V1_RELEASE_EVENT_CONFIG_RESTART:
            got = p.configRestart(s.tMs);
            txnState = TxnState::NONE;
            break;
        default:
            TEST_FAIL_MESSAGE(what);
        }

        char msg[300];
        snprintf(msg, sizeof(msg), "%s: device event count", what);
        TEST_ASSERT_EQUAL_UINT_MESSAGE(s.deviceEventCount, got.count, msg);
        const char *kinds[2] = {s.deviceEvent0Kind, s.deviceEvent1Kind};
        const char *whys[2] = {s.deviceEvent0Reason, s.deviceEvent1Reason};
        for (uint32_t e = 0; e < s.deviceEventCount && e < 2; e++) {
            snprintf(msg, sizeof(msg), "%s: event %u want %s/%s got %s/%s", what, (unsigned)e, kinds[e], whys[e],
                     kindName(got.items[e].kind), whyName(got.items[e]));
            TEST_ASSERT_EQUAL_STRING_MESSAGE(kinds[e], kindName(got.items[e].kind), msg);
            TEST_ASSERT_EQUAL_STRING_MESSAGE(whys[e], whyName(got.items[e]), msg);
        }
        snprintf(msg, sizeof(msg), "%s: after.released_peer", what);
        const PeerIdentity &rp = p.releasedPeer();
        if (s.afterReleasedPeer.size == 0) {
            TEST_ASSERT_FALSE_MESSAGE(p.windowOpen() && rp.resolved(), msg);
        } else {
            TEST_ASSERT_TRUE_MESSAGE(p.windowOpen(), msg);
            TEST_ASSERT_EQUAL_UINT_MESSAGE(PEER_IDENTITY_WITH_IRK_BYTES, rp.len, msg);
            TEST_ASSERT_EQUAL_UINT8_MESSAGE(BLE_ADDRESS_PUBLIC, rp.bytes[0], msg);
            TEST_ASSERT_EQUAL_UINT_MESSAGE(BLE_ADDRESS_BYTES, s.afterReleasedPeer.size, msg);
            TEST_ASSERT_EQUAL_MEMORY_MESSAGE(s.afterReleasedPeer.data, rp.bytes + 1, BLE_ADDRESS_BYTES, msg);
        }
    }
}

// Every trace; the ones whose released peer reconnects make the RPA resolution decide a released_peer drop.
static void test_release_traces_with_peers_through_the_stack(void)
{
    const size_t traces = sizeof(V1_RELEASE_TRACES) / sizeof(V1_RELEASE_TRACES[0]);
    TEST_ASSERT_EQUAL_UINT(14, traces);
    uint32_t peerDrops = 0;
    for (size_t i = 0; i < traces; i++)
        replayTraceThroughStack(i);
    for (size_t i = 0; i < sizeof(V1_RELEASE_STEPS) / sizeof(V1_RELEASE_STEPS[0]); i++)
        for (uint32_t e = 0; e < V1_RELEASE_STEPS[i].deviceEventCount && e < 2; e++)
            if (strcmp(e == 0 ? V1_RELEASE_STEPS[i].deviceEvent0Reason : V1_RELEASE_STEPS[i].deviceEvent1Reason,
                       "released_peer") == 0)
                peerDrops++;
    TEST_ASSERT_TRUE_MESSAGE(peerDrops > 0, "no trace refuses a released peer: the mapping is not exercised");
}

// ---- haptics

struct RecordingDriver : HapticDriver {
    std::vector<std::string> log;
    void stop() override { log.push_back("stop"); }
    void setWaveform(uint8_t slot, uint8_t w) override
    {
        char b[16];
        snprintf(b, sizeof(b), "%u=%u", (unsigned)slot, (unsigned)w);
        log.push_back(b);
    }
    uint8_t waveform(uint8_t) override { return 0; }
    void go() override { log.push_back("go"); }
};

// The X1 adapter's shape: cues and patterns as programs on the driver.
struct SequencerOutput : SignalOutput {
    RecordingDriver driver;
    int cues = 0;
    int stops = 0;
    void haptic(HapticCue c) override
    {
        cues++;
        playHapticProgram(driver, hapticProgram(c));
    }
    bool pattern(HapticPattern p) override
    {
        playHapticProgram(driver, hapticProgram(p));
        return true;
    }
    void stopPattern() override
    {
        stops++;
        driver.stop();
    }
};

static void assertProgram(const HapticProgram &p, std::vector<uint8_t> want, const char *what)
{
    TEST_ASSERT_EQUAL_UINT_MESSAGE(want.size(), p.count, what);
    TEST_ASSERT_EQUAL_MEMORY_MESSAGE(want.data(), p.slots, want.size(), what);
}

// TICK one strong click; SUCCESS short, wait, short (300 ms start to start); FAILURE long, wait, long (1000 ms).
static void test_haptic_programs(void)
{
    assertProgram(hapticProgram(HapticCue::TICK), {HAPTIC_TICK_EFFECT}, "TICK");
    TEST_ASSERT_EQUAL_UINT8(1, HAPTIC_TICK_EFFECT); // library 1 strong click 100%
    assertProgram(hapticProgram(HapticCue::SHORT), {HAPTIC_SHORT_EFFECT}, "SHORT");
    assertProgram(hapticProgram(HapticCue::LONG), {HAPTIC_LONG_EFFECT}, "LONG");
    assertProgram(hapticProgram(HapticPattern::SUCCESS), {HAPTIC_SHORT_EFFECT, 0x80 | 20, HAPTIC_SHORT_EFFECT}, "SUCCESS");
    assertProgram(hapticProgram(HapticPattern::FAILURE), {HAPTIC_LONG_EFFECT, 0x80 | 25, HAPTIC_LONG_EFFECT}, "FAILURE");
    TEST_ASSERT_EQUAL_UINT32(SUCCESS_SECOND_PULSE_MS, HAPTIC_SHORT_NOMINAL_MS + 20 * HAPTIC_WAIT_STEP_MS);
    TEST_ASSERT_EQUAL_UINT32(FAILURE_SECOND_PULSE_MS, HAPTIC_LONG_NOMINAL_MS + 25 * HAPTIC_WAIT_STEP_MS);
}

// stop, every used slot, the 0 terminator, go; a full 8-slot program has no terminator slot to write.
static void test_haptic_driver_writes_slots_and_terminator(void)
{
    RecordingDriver d;
    playHapticProgram(d, hapticProgram(HapticPattern::SUCCESS));
    const std::vector<std::string> want = {"stop", "0=47", "1=148", "2=47", "3=0", "go"};
    TEST_ASSERT_TRUE_MESSAGE(d.log == want, "SUCCESS register writes");
    RecordingDriver full;
    HapticProgram p;
    p.count = HAPTIC_SLOTS;
    for (uint8_t i = 0; i < HAPTIC_SLOTS; i++)
        p.slots[i] = (uint8_t)(i + 1);
    playHapticProgram(full, p);
    TEST_ASSERT_EQUAL_UINT(1 + HAPTIC_SLOTS + 1, full.log.size());
    TEST_ASSERT_EQUAL_STRING("7=8", full.log[HAPTIC_SLOTS].c_str());
    TEST_ASSERT_EQUAL_STRING("go", full.log.back().c_str());
}

// A pattern-capable output gets SUCCESS / FAILURE in one call, no timed cues; a replacement restarts the chip and
// stop() (factory reset) reaches it.
static void test_signal_player_hands_patterns_to_the_sequencer(void)
{
    SequencerOutput out;
    SignalPlayer player(out);
    player.play(Signal::SUCCESS, 1000);
    TEST_ASSERT_EQUAL_UINT32(SignalPlayer::IDLE, player.update(1000));
    TEST_ASSERT_EQUAL_UINT32(SignalPlayer::IDLE, player.update(1300));
    TEST_ASSERT_EQUAL_INT_MESSAGE(0, out.cues, "a pattern also played as cues");
    const std::vector<std::string> success = {"stop", "0=47", "1=148", "2=47", "3=0", "go"};
    TEST_ASSERT_TRUE(out.driver.log == success);

    out.driver.log.clear();
    player.play(Signal::FAILURE, 1100);
    const std::vector<std::string> failure = {"stop", "0=15", "1=153", "2=15", "3=0", "go"};
    TEST_ASSERT_TRUE_MESSAGE(out.driver.log == failure, "FAILURE replaces SUCCESS");

    out.driver.log.clear();
    player.cue(HapticCue::TICK);
    const std::vector<std::string> tick = {"stop", "0=1", "1=0", "go"};
    TEST_ASSERT_TRUE(out.driver.log == tick);

    player.play(Signal::FAILURE, 2000);
    player.stop();
    TEST_ASSERT_EQUAL_INT_MESSAGE(1, out.stops, "stop() never reached the chip");
    player.stop();
    TEST_ASSERT_EQUAL_INT(1, out.stops);
}

// An output without pattern() (the engine suites' fakes, the native module) keeps the timed cues.
static void test_signal_player_cue_fallback_unchanged(void)
{
    struct CueOnly : SignalOutput {
        std::vector<HapticCue> cues;
        void haptic(HapticCue c) override { cues.push_back(c); }
    } out;
    SignalPlayer player(out);
    player.play(Signal::SUCCESS, 0);
    TEST_ASSERT_EQUAL_UINT32(SUCCESS_SECOND_PULSE_MS, player.update(0));
    player.update(SUCCESS_SECOND_PULSE_MS);
    TEST_ASSERT_EQUAL_UINT(2, out.cues.size());
    TEST_ASSERT_TRUE(out.cues[0] == HapticCue::SHORT && out.cues[1] == HapticCue::SHORT);
}

// The DRV2605 as registers: the 8 waveform slots (readable, as the chip's registers are), and the stop() / go() calls.
struct ChipDriver : HapticDriver {
    uint8_t slots[HAPTIC_SLOTS] = {16, 0, 16, 0, 16, 0, 16, 0}; // ExternalNotificationModule::triggerVibraOutput()
    int stops = 0;
    int gos = 0;
    int writes = 0;
    void stop() override { stops++; }
    void setWaveform(uint8_t slot, uint8_t w) override
    {
        TEST_ASSERT_LESS_THAN_UINT8(HAPTIC_SLOTS, slot);
        slots[slot] = w;
        writes++;
    }
    uint8_t waveform(uint8_t slot) override
    {
        TEST_ASSERT_LESS_THAN_UINT8(HAPTIC_SLOTS, slot);
        return slots[slot];
    }
    void go() override { gos++; }
};

static void assertUpstreamSlots(const ChipDriver &d, const char *what)
{
    const uint8_t want[HAPTIC_SLOTS] = {16, 0, 16, 0, 16, 0, 16, 0}; // ExternalNotificationModule::triggerVibraOutput()
    TEST_ASSERT_EQUAL_MEMORY_MESSAGE(want, d.slots, HAPTIC_SLOTS, what);
}

// S6b open item (b): ExternalNotificationModule shares the DRV2605 and, inside its nag cycle, calls a bare drv.go()
// (ExternalNotificationModule.cpp runOnce and setExternalState(1, true)) that replays whatever the waveform slots hold;
// its slot writer is triggerVibraOutput() ({16, 0, 16, 0, 16, 0, 16, 0}). Under test: kynoplan::HapticSequencer
// (HapticProgram.cpp), which every KynoPlan cue and pattern goes through on the X1. After each program it writes back
// the eight slots it read before the program - without stop() or go(), so an upstream buzz is neither cut nor
// started - once the program's nominal time plus HAPTIC_RESTORE_MARGIN_MS has passed ([s, s + T), so not one ms early,
// while the chip may still play), and at once after a stop (factory reset). poll() reports the due time, so the module
// wakes for it. Kills: no restore (an upstream nag would replay SUCCESS / FAILURE / TICK), a restore before the program
// ends (it would rewrite the sequence while it plays), a restore that calls stop() or go(), a stop that leaves
// KynoPlan's slots loaded, and a due time poll() does not report. The restore target itself:
// test_haptic_sequencer_restores_whatever_slots_it_found.
static void test_haptic_sequencer_restores_the_upstream_slots(void)
{
    ChipDriver d;
    HapticSequencer seq(d);
    TEST_ASSERT_EQUAL_UINT32(UINT32_MAX, seq.poll(0));
    TEST_ASSERT_EQUAL_UINT32(400, hapticProgramMs(hapticProgram(HapticPattern::SUCCESS)));

    seq.play(hapticProgram(HapticPattern::SUCCESS), 1000); // 100 + 200 + 100 ms nominal: due at 1 650
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(HAPTIC_SHORT_EFFECT, d.slots[0], "SUCCESS loaded");
    TEST_ASSERT_EQUAL_INT(1, d.gos);
    TEST_ASSERT_EQUAL_UINT32(650, seq.poll(1000));
    TEST_ASSERT_EQUAL_UINT32(1, seq.poll(1649));
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(HAPTIC_SHORT_EFFECT, d.slots[0], "not restored while it may still play");
    TEST_ASSERT_EQUAL_UINT32(UINT32_MAX, seq.poll(1650));
    assertUpstreamSlots(d, "SUCCESS ended: the upstream slots are back");
    TEST_ASSERT_FALSE(seq.restorePending());
    TEST_ASSERT_EQUAL_INT_MESSAGE(1, d.stops, "the restore stops nothing");
    TEST_ASSERT_EQUAL_INT_MESSAGE(1, d.gos, "the restore starts nothing");

    seq.play(hapticProgram(HapticPattern::FAILURE), 5000); // 750 + 250 + 750: due at 7 000
    TEST_ASSERT_EQUAL_UINT32(1, seq.poll(6999));
    TEST_ASSERT_EQUAL_UINT8(HAPTIC_LONG_EFFECT, d.slots[2]);
    seq.poll(7000);
    assertUpstreamSlots(d, "FAILURE ended");

    seq.play(hapticProgram(HapticCue::TICK), 8000); // 100 nominal: due at 8 350
    TEST_ASSERT_EQUAL_UINT32(350, seq.poll(8000));
    seq.poll(8350);
    assertUpstreamSlots(d, "TICK ended");

    seq.play(hapticProgram(HapticPattern::FAILURE), 9000);
    const int stopsBefore = d.stops;
    seq.stop();
    TEST_ASSERT_EQUAL_INT(stopsBefore + 1, d.stops);
    assertUpstreamSlots(d, "a stopped program leaves the upstream slots at once");
    TEST_ASSERT_EQUAL_UINT32(UINT32_MAX, seq.poll(9000));
}

// V-23 (review #4 IMP-408): the restore wrote a hard-coded copy of triggerVibraOutput()'s slots, so any other slot
// contents (an upstream change, another writer, the init() default) were replaced by them after each KynoPlan program.
// Under test: HapticSequencer::play() reads the chip's eight slots before its first program and restore() writes those
// values back; a second program while a restore is pending keeps the first snapshot (it would otherwise save KynoPlan's
// own slots), and stop() with nothing pending touches nothing. Kills: a fixed restore target, a snapshot retaken over a
// pending program, and a stop() that writes or stops when idle.
static void test_haptic_sequencer_restores_whatever_slots_it_found(void)
{
    const uint8_t found[HAPTIC_SLOTS] = {58, 0x85, 3, 121, 0, 77, 0x90, 9};
    ChipDriver d;
    memcpy(d.slots, found, sizeof(found));
    HapticSequencer seq(d);

    seq.stop();
    TEST_ASSERT_EQUAL_INT_MESSAGE(0, d.writes, "an idle stop() writes a slot");
    TEST_ASSERT_EQUAL_INT_MESSAGE(0, d.stops, "an idle stop() stops the chip");

    seq.play(hapticProgram(HapticPattern::SUCCESS), 1000);
    TEST_ASSERT_EQUAL_UINT8(HAPTIC_SHORT_EFFECT, d.slots[0]);
    seq.poll(1650);
    TEST_ASSERT_EQUAL_MEMORY_MESSAGE(found, d.slots, HAPTIC_SLOTS, "after play and its restore");

    seq.play(hapticProgram(HapticPattern::FAILURE), 2000);
    seq.play(hapticProgram(HapticCue::TICK), 2100); // replaces FAILURE before its restore
    seq.poll(2100 + 100 + HAPTIC_RESTORE_MARGIN_MS);
    TEST_ASSERT_EQUAL_MEMORY_MESSAGE(found, d.slots, HAPTIC_SLOTS, "after a replaced program and its restore");

    seq.play(hapticProgram(HapticCue::TICK), 3000);
    seq.stop();
    TEST_ASSERT_EQUAL_MEMORY_MESSAGE(found, d.slots, HAPTIC_SLOTS, "after a stopped program");
}

// The flagged half of the unflagged probe: the mangled name it checks is the real symbol.
static void test_unflagged_probe_symbol_resolves_here(void)
{
    TEST_ASSERT_TRUE(&kpProbeBondedIdentityNow != nullptr);
}

void setup()
{
    initializeTestEnvironment();
    UNITY_BEGIN();
    RUN_TEST(test_rpa_of_released_peer_resolves_and_is_refused);
    RUN_TEST(test_identity_address_of_released_peer_is_refused);
    RUN_TEST(test_other_peer_is_admitted);
    RUN_TEST(test_rpa_is_never_matched_by_its_bytes);
    RUN_TEST(test_unbonded_identity_address_is_best_effort);
    RUN_TEST(test_unbonded_rpa_is_unresolved);
    RUN_TEST(test_bond_with_zero_irk_is_address_only);
    RUN_TEST(test_no_link_and_non_resolvable_are_unresolved);
    RUN_TEST(test_released_identity_wiped_at_window_end);
    RUN_TEST(test_release_traces_with_peers_through_the_stack);
    RUN_TEST(test_haptic_programs);
    RUN_TEST(test_haptic_driver_writes_slots_and_terminator);
    RUN_TEST(test_signal_player_hands_patterns_to_the_sequencer);
    RUN_TEST(test_signal_player_cue_fallback_unchanged);
    RUN_TEST(test_haptic_sequencer_restores_the_upstream_slots);
    RUN_TEST(test_haptic_sequencer_restores_whatever_slots_it_found);
    RUN_TEST(test_unflagged_probe_symbol_resolves_here);
    exit(UNITY_END());
}

void loop() {}

#else // !KYNOPLAN_GNSS_STREAM

#include <unity.h>

void setUp(void) {}
void tearDown(void) {}

// bondedIdentityNow() lives in BondIdentity.cpp.
static void test_glue_not_linked_without_flag(void)
{
    TEST_ASSERT_TRUE_MESSAGE(&kpProbeBondedIdentityNow == nullptr, "BondIdentity linked into an unflagged build");
}

void setup()
{
    initializeTestEnvironment();
    UNITY_BEGIN();
    RUN_TEST(test_glue_not_linked_without_flag);
    exit(UNITY_END());
}

void loop() {}

#endif // KYNOPLAN_GNSS_STREAM
