#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include <stddef.h>
#include <stdint.h>
#include <string.h>

// The BLE link as LinkPolicy's caller sees it (SPEC 3.4 handover window). Faked natively; Bluefruit on the X1.
namespace kynoplan
{

constexpr size_t PEER_IDENTITY_MAX_BYTES = 24; // address type + identity address + IRK, packed by the glue

// A resolved peer identity, opaque to LinkPolicy: only compared for equality. len 0 = unresolved, never equal to anything.
struct PeerIdentity {
    uint8_t len = 0;
    uint8_t bytes[PEER_IDENTITY_MAX_BYTES] = {};

    bool resolved() const { return len != 0; }
    bool set(const uint8_t *src, size_t n)
    {
        if (n > PEER_IDENTITY_MAX_BYTES)
            return false;
        len = (uint8_t)n;
        if (n)
            memcpy(bytes, src, n);
        return true;
    }
    bool sameAs(const PeerIdentity &other) const { return len != 0 && len == other.len && memcmp(bytes, other.bytes, len) == 0; }
};

// sd_ble_gap_disconnect() results (nrf_error.h, ble_err.h; checked against them in the nRF52 build).
constexpr uint32_t DISCONNECT_SUCCESS = 0;                  // NRF_SUCCESS
constexpr uint32_t DISCONNECT_INVALID_PARAM = 7;            // NRF_ERROR_INVALID_PARAM: never transient
constexpr uint32_t DISCONNECT_INVALID_STATE = 8;            // NRF_ERROR_INVALID_STATE: disconnecting or not connected
constexpr uint32_t DISCONNECT_INVALID_CONN_HANDLE = 0x3002; // BLE_ERROR_INVALID_CONN_HANDLE: the link is gone
constexpr unsigned DISCONNECT_ATTEMPTS = 3;                 // the first call and two retries on a transient error

constexpr bool disconnectLinkGone(uint32_t err)
{
    return err == DISCONNECT_INVALID_STATE || err == DISCONNECT_INVALID_CONN_HANDLE;
}
constexpr bool disconnectRetryable(uint32_t err)
{
    return err != DISCONNECT_SUCCESS && err != DISCONNECT_INVALID_PARAM && !disconnectLinkGone(err);
}

struct LinkControl {
    virtual ~LinkControl() {}
    // At CONNECTED, before the link's first frame: its identity in the form bondedIdentityNow() returns, resolving an RPA
    // against `released` (its IRK) when given. False = unresolvable (an RPA the released IRK does not resolve, NO_PIN).
    virtual bool peerIdentityAtConnect(const PeerIdentity *released, PeerIdentity &out) = 0;
    // At the HOLD: the current link's identity read from its bond; unbonded, its identity address alone (best effort).
    // False = no identity (an unbonded RPA): the peer refusal is then off.
    virtual bool bondedIdentityNow(PeerIdentity &out) = 0;
    // Terminates the current BLE link (main loop).
    virtual void requestDrop() = 0;
};

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
