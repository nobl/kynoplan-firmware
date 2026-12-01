#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include "LinkControl.h"
#include <stddef.h>
#include <stdint.h>

// SPEC 3.4 released peer: the BLE peer identity LinkControl hands LinkPolicy, without Bluefruit types so the matching
// runs natively. The nRF52 glue supplies BleBondAccess (getPeerAddr, Security.resolveAddress, bond_load_keys).
//
// PeerIdentity bytes: [address type][identity address, 6 bytes LSB first][IRK, 16 bytes]. The IRK is present only
// when the bond holds a non-zero one (7 bytes otherwise: best effort, a peer without an IRK is matched by address).
// The IRK lives only in RAM, in this identity, until LinkPolicy clears the released peer at the window end.
namespace kynoplan
{

// BLE_GAP_ADDR_TYPE_* (SoftDevice ble_gap.h); the nRF52 glue static_asserts the equality.
enum : uint8_t {
    BLE_ADDRESS_PUBLIC = 0,
    BLE_ADDRESS_RANDOM_STATIC = 1,
    BLE_ADDRESS_RANDOM_PRIVATE_RESOLVABLE = 2,
    BLE_ADDRESS_RANDOM_PRIVATE_NON_RESOLVABLE = 3,
};
constexpr size_t BLE_ADDRESS_BYTES = 6;
constexpr size_t BLE_IRK_BYTES = 16;
constexpr size_t PEER_IDENTITY_ADDRESS_ONLY_BYTES = 1 + BLE_ADDRESS_BYTES;
constexpr size_t PEER_IDENTITY_WITH_IRK_BYTES = PEER_IDENTITY_ADDRESS_ONLY_BYTES + BLE_IRK_BYTES;
static_assert(PEER_IDENTITY_WITH_IRK_BYTES <= PEER_IDENTITY_MAX_BYTES, "an identity with its IRK fits PeerIdentity");

// A peer address without the SoftDevice's addr_id_peer bit.
struct BleAddress {
    uint8_t type = 0;
    uint8_t addr[BLE_ADDRESS_BYTES] = {};
};

// What the stack offers about the connected peripheral link. Main loop only.
struct BleBondAccess {
    virtual ~BleBondAccess() {}
    // The link's peer address: the over-the-air address, or the bonded identity address once the stack has loaded the
    // bond for this link. False = no link.
    virtual bool peerAddress(BleAddress &out) = 0;
    // An RPA generated from irk (AES-ECB, no filesystem).
    virtual bool resolves(const BleAddress &rpa, const uint8_t irk[BLE_IRK_BYTES]) = 0;
    // The bond of `peer` (identity address and IRK only; never the LTKs). False = no bond.
    virtual bool loadPeerId(const BleAddress &peer, BleAddress &identity, uint8_t irk[BLE_IRK_BYTES]) = 0;
};

// The identity of an identity address, with its IRK if irk is non-null and not all zero.
void packPeerIdentity(const BleAddress &identity, const uint8_t *irk, PeerIdentity &out);

// LinkControl::peerIdentityAtConnect(): an identity address is the identity itself (the released one, IRK included,
// when it is that address); an RPA is the released identity if it resolves against the released IRK, else
// unresolved. True = out holds an identity.
bool peerIdentityAtConnect(BleBondAccess &ble, const PeerIdentity *released, PeerIdentity &out);

// LinkControl::bondedIdentityNow(): the identity from the link's bond; without a bond the identity address alone (best
// effort); an unbonded RPA is unresolved. True = out holds an identity.
bool bondedIdentityNow(BleBondAccess &ble, PeerIdentity &out);

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
