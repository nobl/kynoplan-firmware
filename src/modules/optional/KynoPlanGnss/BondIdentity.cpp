#if defined(KYNOPLAN_GNSS_STREAM)

#include "BondIdentity.h"
#include "KpCrypto.h"
#include <string.h>

namespace kynoplan
{

namespace
{
bool isIdentityAddress(const BleAddress &a)
{
    return a.type == BLE_ADDRESS_PUBLIC || a.type == BLE_ADDRESS_RANDOM_STATIC;
}

bool hasIrk(const uint8_t *irk)
{
    if (!irk)
        return false;
    uint8_t any = 0;
    for (size_t i = 0; i < BLE_IRK_BYTES; i++)
        any |= irk[i];
    return any != 0;
}

bool sameAddress(const PeerIdentity &id, const BleAddress &a)
{
    return id.len >= PEER_IDENTITY_ADDRESS_ONLY_BYTES && id.bytes[0] == a.type &&
           memcmp(id.bytes + 1, a.addr, BLE_ADDRESS_BYTES) == 0;
}
} // namespace

void packPeerIdentity(const BleAddress &identity, const uint8_t *irk, PeerIdentity &out)
{
    uint8_t b[PEER_IDENTITY_WITH_IRK_BYTES];
    b[0] = identity.type;
    memcpy(b + 1, identity.addr, BLE_ADDRESS_BYTES);
    const bool withIrk = hasIrk(irk);
    if (withIrk)
        memcpy(b + PEER_IDENTITY_ADDRESS_ONLY_BYTES, irk, BLE_IRK_BYTES);
    out = PeerIdentity();
    out.set(b, withIrk ? PEER_IDENTITY_WITH_IRK_BYTES : PEER_IDENTITY_ADDRESS_ONLY_BYTES);
    crypto::secureWipe(b, sizeof(b));
}

bool peerIdentityAtConnect(BleBondAccess &ble, const PeerIdentity *released, PeerIdentity &out)
{
    out = PeerIdentity();
    BleAddress peer;
    if (!ble.peerAddress(peer))
        return false;
    if (isIdentityAddress(peer)) {
        if (released && sameAddress(*released, peer))
            out = *released;
        else
            packPeerIdentity(peer, nullptr, out);
        return true;
    }
    // An RPA names nobody by its bytes: only the released IRK can say whose it is.
    if (peer.type == BLE_ADDRESS_RANDOM_PRIVATE_RESOLVABLE && released && released->len == PEER_IDENTITY_WITH_IRK_BYTES &&
        ble.resolves(peer, released->bytes + PEER_IDENTITY_ADDRESS_ONLY_BYTES)) {
        out = *released;
        return true;
    }
    return false;
}

bool bondedIdentityNow(BleBondAccess &ble, PeerIdentity &out)
{
    out = PeerIdentity();
    BleAddress peer;
    if (!ble.peerAddress(peer))
        return false;
    BleAddress identity;
    uint8_t irk[BLE_IRK_BYTES] = {};
    const bool bonded = ble.loadPeerId(peer, identity, irk);
    if (bonded)
        packPeerIdentity(identity, irk, out);
    crypto::secureWipe(irk, sizeof(irk));
    if (bonded)
        return true;
    if (!isIdentityAddress(peer))
        return false; // unbonded RPA (NO_PIN): nothing to recognise it by
    packPeerIdentity(peer, nullptr, out);
    return true;
}

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
