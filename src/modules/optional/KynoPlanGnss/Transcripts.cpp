#if defined(KYNOPLAN_GNSS_STREAM)

#include "Transcripts.h"
#include <string.h>

namespace kynoplan
{
namespace
{
using crypto::SHA256_LEN;

// SPEC 2 labels: ASCII, major version only, one 0x00 byte (sizeof includes the terminator).
const char L_ENROLL_COMMIT[] = "KPGNSS-v0/enroll-commit";
const char L_ENROLL_SAS[] = "KPGNSS-v0/enroll-sas";
const char L_ENROLL_CLIENT[] = "KPGNSS-v0/enroll-client";
const char L_ENROLL_DEVICE[] = "KPGNSS-v0/enroll-device";
const char L_ROTATE[] = "KPGNSS-v0/rotate";
const char L_AUTH_DEVICE[] = "KPGNSS-v0/auth-device";
const char L_AUTH_CLIENT[] = "KPGNSS-v0/auth-client";
const char L_FRAME[] = "KPGNSS-v0/frame";

// Appends to a caller buffer whose size the public constants guarantee.
class Writer
{
  public:
    explicit Writer(uint8_t *out) : out_(out) {}
    Writer &bytes(const void *data, size_t len)
    {
        if (len)
            memcpy(out_ + len_, data, len);
        len_ += len;
        return *this;
    }
    template <size_t N> Writer &label(const char (&s)[N]) { return bytes(s, N); }
    Writer &hashOf(const uint8_t *data, size_t len)
    {
        crypto::sha256(data, len, out_ + len_);
        len_ += SHA256_LEN;
        return *this;
    }
    Writer &u8(uint8_t v) { return bytes(&v, 1); }
    Writer &u32be(uint32_t v)
    {
        const uint8_t b[4] = {(uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v};
        return bytes(b, sizeof(b));
    }
    Writer &u64be(uint64_t v) { return u32be((uint32_t)(v >> 32)).u32be((uint32_t)v); }
    size_t size() const { return len_; }

  private:
    uint8_t *out_;
    size_t len_ = 0;
};

// Same appends into a running SHA-256, for outputs that are only hashed.
class Hasher
{
  public:
    Hasher &bytes(const void *data, size_t len)
    {
        if (len)
            sha_.update(data, len);
        return *this;
    }
    template <size_t N> Hasher &label(const char (&s)[N]) { return bytes(s, N); }
    Hasher &hashOf(const uint8_t *data, size_t len)
    {
        uint8_t h[SHA256_LEN];
        crypto::sha256(data, len, h);
        return bytes(h, sizeof(h));
    }
    Hasher &u8(uint8_t v) { return bytes(&v, 1); }
    void finish(uint8_t out[SHA256_LEN]) { sha_.finish(out); }

  private:
    crypto::Sha256 sha_;
};
} // namespace

bool enrollCommitment(const uint8_t clientPub[PUBLIC_KEY_BYTES], const uint8_t clientSasNonce[NONCE_BYTES], const uint8_t *label,
                      size_t labelLen, bool replaceAll, uint8_t out[COMMITMENT_BYTES])
{
    if (labelLen > LABEL_MAX_BYTES) {
        crypto::secureWipe(out, COMMITMENT_BYTES);
        return false;
    }
    Hasher()
        .label(L_ENROLL_COMMIT)
        .bytes(clientPub, PUBLIC_KEY_BYTES)
        .bytes(clientSasNonce, NONCE_BYTES)
        .u8((uint8_t)labelLen)
        .bytes(label, labelLen)
        .u8(replaceAll ? 1 : 0)
        .finish(out);
    return true;
}

ComparisonCode comparisonCode(const uint8_t clientPub[PUBLIC_KEY_BYTES], const uint8_t deviceKey[PUBLIC_KEY_BYTES],
                              const uint8_t clientSasNonce[NONCE_BYTES], const uint8_t deviceNonce[NONCE_BYTES], bool replaceAll)
{
    uint8_t h[SHA256_LEN];
    Hasher()
        .label(L_ENROLL_SAS)
        .bytes(clientPub, PUBLIC_KEY_BYTES)
        .bytes(deviceKey, PUBLIC_KEY_BYTES)
        .bytes(clientSasNonce, NONCE_BYTES)
        .bytes(deviceNonce, NONCE_BYTES)
        .u8(replaceAll ? 1 : 0)
        .finish(h);
    // u32be(h[0..4]) mod 16 is the low nibble of h[3].
    uint8_t sas = h[3] & 0x0f;
    return ComparisonCode{sas, (uint8_t)(sas / 4 + 1), (uint8_t)(sas % 4 + 1)};
}

size_t enrollmentTranscript(uint32_t protocolVersion, uint32_t enrollmentId, const uint8_t deviceKey[PUBLIC_KEY_BYTES],
                            const uint8_t deviceNonce[NONCE_BYTES], const uint8_t clientPub[PUBLIC_KEY_BYTES],
                            const uint8_t clientSasNonce[NONCE_BYTES], const uint8_t commitment[COMMITMENT_BYTES],
                            const uint8_t *label, size_t labelLen, bool replaceAll, uint8_t out[ENROLL_TRANSCRIPT_MAX])
{
    if (labelLen > LABEL_MAX_BYTES)
        return 0;
    return Writer(out)
        .u32be(protocolVersion)
        .u32be(enrollmentId)
        .hashOf(deviceKey, PUBLIC_KEY_BYTES)
        .bytes(deviceNonce, NONCE_BYTES)
        .hashOf(clientPub, PUBLIC_KEY_BYTES)
        .bytes(clientSasNonce, NONCE_BYTES)
        .bytes(commitment, COMMITMENT_BYTES)
        .u8((uint8_t)labelLen)
        .bytes(label, labelLen)
        .u8(replaceAll ? 1 : 0)
        .size();
}

size_t enrollClientMessage(const uint8_t *e, size_t eLen, uint8_t out[ENROLL_CLIENT_MESSAGE_MAX])
{
    if (eLen > ENROLL_TRANSCRIPT_MAX)
        return 0;
    return Writer(out).label(L_ENROLL_CLIENT).bytes(e, eLen).size();
}

size_t enrollDeviceMessage(const uint8_t *e, size_t eLen, const uint8_t clientSig[SIGNATURE_BYTES],
                           uint8_t out[ENROLL_DEVICE_MESSAGE_MAX])
{
    if (eLen > ENROLL_TRANSCRIPT_MAX)
        return 0;
    return Writer(out).label(L_ENROLL_DEVICE).bytes(e, eLen).bytes(clientSig, SIGNATURE_BYTES).size();
}

void rotateMessage(const uint8_t deviceKey[PUBLIC_KEY_BYTES], const uint8_t oldClientPub[PUBLIC_KEY_BYTES],
                   const uint8_t newClientPub[PUBLIC_KEY_BYTES], const uint8_t th[SHA256_LEN], uint8_t out[ROTATE_MESSAGE_BYTES])
{
    Writer(out)
        .label(L_ROTATE)
        .hashOf(deviceKey, PUBLIC_KEY_BYTES)
        .hashOf(oldClientPub, PUBLIC_KEY_BYTES)
        .hashOf(newClientPub, PUBLIC_KEY_BYTES)
        .bytes(th, SHA256_LEN);
}

void helloTranscript(const uint8_t keyId[KEY_ID_BYTES], const uint8_t clientEphemeral[PUBLIC_KEY_BYTES],
                     const uint8_t clientNonce[NONCE_BYTES], uint32_t clientVersionMax, uint8_t out[HELLO_TRANSCRIPT_BYTES])
{
    Writer(out)
        .bytes(keyId, KEY_ID_BYTES)
        .bytes(clientEphemeral, PUBLIC_KEY_BYTES)
        .bytes(clientNonce, NONCE_BYTES)
        .u32be(clientVersionMax);
}

void challengeTranscript(uint32_t sessionId, const uint8_t deviceEphemeral[PUBLIC_KEY_BYTES],
                         const uint8_t deviceNonce[NONCE_BYTES], uint32_t selectedVersion, uint32_t deviceVersionMax,
                         uint8_t cryptoSuite, uint8_t out[CHALLENGE_TRANSCRIPT_BYTES])
{
    Writer(out)
        .u32be(sessionId)
        .bytes(deviceEphemeral, PUBLIC_KEY_BYTES)
        .bytes(deviceNonce, NONCE_BYTES)
        .u32be(selectedVersion)
        .u32be(deviceVersionMax)
        .u8(cryptoSuite);
}

void authDeviceMessage(const uint8_t deviceKey[PUBLIC_KEY_BYTES], const uint8_t h[HELLO_TRANSCRIPT_BYTES],
                       const uint8_t c[CHALLENGE_TRANSCRIPT_BYTES], uint8_t out[AUTH_DEVICE_MESSAGE_BYTES])
{
    Writer(out)
        .label(L_AUTH_DEVICE)
        .hashOf(deviceKey, PUBLIC_KEY_BYTES)
        .bytes(h, HELLO_TRANSCRIPT_BYTES)
        .bytes(c, CHALLENGE_TRANSCRIPT_BYTES);
}

void authClientMessage(const uint8_t deviceKey[PUBLIC_KEY_BYTES], const uint8_t clientPub[PUBLIC_KEY_BYTES],
                       const uint8_t h[HELLO_TRANSCRIPT_BYTES], const uint8_t c[CHALLENGE_TRANSCRIPT_BYTES],
                       const uint8_t deviceSig[SIGNATURE_BYTES], uint8_t out[AUTH_CLIENT_MESSAGE_BYTES])
{
    Writer(out)
        .label(L_AUTH_CLIENT)
        .hashOf(deviceKey, PUBLIC_KEY_BYTES)
        .hashOf(clientPub, PUBLIC_KEY_BYTES)
        .bytes(h, HELLO_TRANSCRIPT_BYTES)
        .bytes(c, CHALLENGE_TRANSCRIPT_BYTES)
        .bytes(deviceSig, SIGNATURE_BYTES);
}

void transcriptHash(const uint8_t deviceKey[PUBLIC_KEY_BYTES], const uint8_t clientPub[PUBLIC_KEY_BYTES],
                    const uint8_t h[HELLO_TRANSCRIPT_BYTES], const uint8_t c[CHALLENGE_TRANSCRIPT_BYTES],
                    const uint8_t deviceSig[SIGNATURE_BYTES], const uint8_t clientSig[SIGNATURE_BYTES], uint8_t out[SHA256_LEN])
{
    Hasher()
        .hashOf(deviceKey, PUBLIC_KEY_BYTES)
        .hashOf(clientPub, PUBLIC_KEY_BYTES)
        .bytes(h, HELLO_TRANSCRIPT_BYTES)
        .bytes(c, CHALLENGE_TRANSCRIPT_BYTES)
        .bytes(deviceSig, SIGNATURE_BYTES)
        .bytes(clientSig, SIGNATURE_BYTES)
        .finish(out);
}

void envelopeNonce(Direction dir, uint32_t sessionId, uint64_t counter, uint8_t out[CCM_NONCE_BYTES])
{
    Writer(out).u8((uint8_t)dir).u32be(sessionId).u64be(counter);
}

void envelopeAad(uint32_t negotiatedVersion, Direction dir, uint32_t sessionId, uint64_t counter, uint8_t out[ENVELOPE_AAD_BYTES])
{
    Writer(out).label(L_FRAME).u32be(negotiatedVersion).u8((uint8_t)dir).u32be(sessionId).u64be(counter);
}

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
