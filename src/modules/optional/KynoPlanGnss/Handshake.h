#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include "KpCrypto.h"
#include "ProtocolConstants.h"
#include <stddef.h>
#include <stdint.h>

// SPEC 7: key schedule and the fixed values of the session handshake.
namespace kynoplan
{

// 7.1 dummy key for an unknown key_id: the P-256 generator G (private key 1, public by design). The verify result
// against it is discarded; it exists so ClientAuth costs one verification whether or not the key is enrolled.
extern const uint8_t HANDSHAKE_DUMMY_KEY[PUBLIC_KEY_BYTES];

// 2: key_id = H256(client_public_key)[0..8] (also device_id from the identity key).
void shortKeyId(const uint8_t pub[PUBLIC_KEY_BYTES], uint8_t out[KEY_ID_BYTES]);

// 7.3: PRK = HKDF-Extract(client_nonce || device_nonce, Z); k_c2d / k_d2c = HKDF-Expand(PRK, label 0x00 || TH, 16).
// PRK and info are wiped; false (keys wiped) if expansion fails.
bool deriveSessionKeys(const uint8_t z[crypto::ECDH_SECRET_LEN], const uint8_t clientNonce[NONCE_BYTES],
                       const uint8_t deviceNonce[NONCE_BYTES], const uint8_t th[crypto::SHA256_LEN],
                       uint8_t kC2d[crypto::AES128_KEY_LEN], uint8_t kD2c[crypto::AES128_KEY_LEN]);

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
