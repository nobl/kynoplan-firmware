#if defined(KYNOPLAN_GNSS_STREAM)

#include "Handshake.h"
#include <string.h>

namespace kynoplan
{

const uint8_t HANDSHAKE_DUMMY_KEY[PUBLIC_KEY_BYTES] = {
    0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
    0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96, 0x4f,
    0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce,
    0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
};

void shortKeyId(const uint8_t pub[PUBLIC_KEY_BYTES], uint8_t out[KEY_ID_BYTES])
{
    uint8_t digest[crypto::SHA256_LEN];
    crypto::sha256(pub, PUBLIC_KEY_BYTES, digest);
    memcpy(out, digest, KEY_ID_BYTES);
}

bool deriveSessionKeys(const uint8_t z[crypto::ECDH_SECRET_LEN], const uint8_t clientNonce[NONCE_BYTES],
                       const uint8_t deviceNonce[NONCE_BYTES], const uint8_t th[crypto::SHA256_LEN],
                       uint8_t kC2d[crypto::AES128_KEY_LEN], uint8_t kD2c[crypto::AES128_KEY_LEN])
{
    static constexpr char C2D[] = KYNOPLAN_LABEL("key c2d"); // sizeof includes the 0x00 separator
    static constexpr char D2C[] = KYNOPLAN_LABEL("key d2c");
    static_assert(sizeof(C2D) == sizeof(D2C), "info labels");
    uint8_t salt[2 * NONCE_BYTES];
    uint8_t prk[crypto::SHA256_LEN];
    uint8_t info[sizeof(C2D) + crypto::SHA256_LEN];
    memcpy(salt, clientNonce, NONCE_BYTES);
    memcpy(salt + NONCE_BYTES, deviceNonce, NONCE_BYTES);
    crypto::hkdfExtract(salt, sizeof(salt), z, crypto::ECDH_SECRET_LEN, prk);
    memcpy(info, C2D, sizeof(C2D));
    memcpy(info + sizeof(C2D), th, crypto::SHA256_LEN);
    bool ok = crypto::hkdfExpand(prk, info, sizeof(info), kC2d, crypto::AES128_KEY_LEN);
    memcpy(info, D2C, sizeof(D2C));
    ok = ok && crypto::hkdfExpand(prk, info, sizeof(info), kD2c, crypto::AES128_KEY_LEN);
    crypto::secureWipe(prk, sizeof(prk));
    crypto::secureWipe(info, sizeof(info));
    if (!ok) {
        crypto::secureWipe(kC2d, crypto::AES128_KEY_LEN);
        crypto::secureWipe(kD2c, crypto::AES128_KEY_LEN);
    }
    return ok;
}

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
