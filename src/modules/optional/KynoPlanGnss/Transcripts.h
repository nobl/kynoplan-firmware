#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include "KpCrypto.h"
#include "ProtocolConstants.h"
#include <stddef.h>
#include <stdint.h>

// Byte builders for the KynoPlan GNSS transcripts and signed messages (SPEC 6.3-6.5, 7.2, 7.3, 8.1). No heap.
namespace kynoplan
{

// 8.1 direction byte.
enum class Direction : uint8_t {
    C2D = 0x01,
    D2C = 0x02,
};

constexpr size_t HELLO_TRANSCRIPT_BYTES = KEY_ID_BYTES + PUBLIC_KEY_BYTES + NONCE_BYTES + 4;  // 7.2 H
constexpr size_t CHALLENGE_TRANSCRIPT_BYTES = 4 + PUBLIC_KEY_BYTES + NONCE_BYTES + 4 + 4 + 1; // 7.2 C
constexpr size_t ENROLL_TRANSCRIPT_MAX = 4 + 4 + crypto::SHA256_LEN + NONCE_BYTES + crypto::SHA256_LEN + NONCE_BYTES +
                                         COMMITMENT_BYTES + 1 + LABEL_MAX_BYTES + 1; // 6.4 E
constexpr size_t ENROLL_CLIENT_MESSAGE_MAX = sizeof("KPGNSS-v0/enroll-client") + ENROLL_TRANSCRIPT_MAX;
constexpr size_t ENROLL_DEVICE_MESSAGE_MAX = sizeof("KPGNSS-v0/enroll-device") + ENROLL_TRANSCRIPT_MAX + SIGNATURE_BYTES;
constexpr size_t AUTH_DEVICE_MESSAGE_BYTES =
    sizeof("KPGNSS-v0/auth-device") + crypto::SHA256_LEN + HELLO_TRANSCRIPT_BYTES + CHALLENGE_TRANSCRIPT_BYTES;
constexpr size_t AUTH_CLIENT_MESSAGE_BYTES = sizeof("KPGNSS-v0/auth-client") + 2 * crypto::SHA256_LEN + HELLO_TRANSCRIPT_BYTES +
                                             CHALLENGE_TRANSCRIPT_BYTES + SIGNATURE_BYTES;
constexpr size_t ROTATE_MESSAGE_BYTES = sizeof("KPGNSS-v0/rotate") + 4 * crypto::SHA256_LEN;
constexpr size_t ENVELOPE_AAD_BYTES = sizeof("KPGNSS-v0/frame") + 4 + 1 + 4 + 8;
static_assert(ENVELOPE_AAD_BYTES == crypto::CCM_STREAM_MAX_AAD, "8.1 AAD must fit CcmStream");

// 6.3 comparison code: sas in [0, 15], first = sas / 4 + 1, second = sas % 4 + 1.
struct ComparisonCode {
    uint8_t sas;
    uint8_t first;
    uint8_t second;
};

// 6.3 client_commitment; false (out wiped) if the label exceeds 16 bytes.
bool enrollCommitment(const uint8_t clientPub[PUBLIC_KEY_BYTES], const uint8_t clientSasNonce[NONCE_BYTES], const uint8_t *label,
                      size_t labelLen, bool replaceAll, uint8_t out[COMMITMENT_BYTES]);
ComparisonCode comparisonCode(const uint8_t clientPub[PUBLIC_KEY_BYTES], const uint8_t deviceKey[PUBLIC_KEY_BYTES],
                              const uint8_t clientSasNonce[NONCE_BYTES], const uint8_t deviceNonce[NONCE_BYTES], bool replaceAll);

// 6.4 E; returns its length, 0 if the label exceeds 16 bytes.
size_t enrollmentTranscript(uint32_t protocolVersion, uint32_t enrollmentId, const uint8_t deviceKey[PUBLIC_KEY_BYTES],
                            const uint8_t deviceNonce[NONCE_BYTES], const uint8_t clientPub[PUBLIC_KEY_BYTES],
                            const uint8_t clientSasNonce[NONCE_BYTES], const uint8_t commitment[COMMITMENT_BYTES],
                            const uint8_t *label, size_t labelLen, bool replaceAll, uint8_t out[ENROLL_TRANSCRIPT_MAX]);
// 6.4 signed messages over E (eLen <= ENROLL_TRANSCRIPT_MAX); return their length, 0 if E is too long.
size_t enrollClientMessage(const uint8_t *e, size_t eLen, uint8_t out[ENROLL_CLIENT_MESSAGE_MAX]);
size_t enrollDeviceMessage(const uint8_t *e, size_t eLen, const uint8_t clientSig[SIGNATURE_BYTES],
                           uint8_t out[ENROLL_DEVICE_MESSAGE_MAX]);

// 6.5 message signed with the new client key.
void rotateMessage(const uint8_t deviceKey[PUBLIC_KEY_BYTES], const uint8_t oldClientPub[PUBLIC_KEY_BYTES],
                   const uint8_t newClientPub[PUBLIC_KEY_BYTES], const uint8_t th[crypto::SHA256_LEN],
                   uint8_t out[ROTATE_MESSAGE_BYTES]);

// 7.2 H, C and the two signed messages.
void helloTranscript(const uint8_t keyId[KEY_ID_BYTES], const uint8_t clientEphemeral[PUBLIC_KEY_BYTES],
                     const uint8_t clientNonce[NONCE_BYTES], uint32_t clientVersionMax, uint8_t out[HELLO_TRANSCRIPT_BYTES]);
void challengeTranscript(uint32_t sessionId, const uint8_t deviceEphemeral[PUBLIC_KEY_BYTES],
                         const uint8_t deviceNonce[NONCE_BYTES], uint32_t selectedVersion, uint32_t deviceVersionMax,
                         uint8_t cryptoSuite, uint8_t out[CHALLENGE_TRANSCRIPT_BYTES]);
void authDeviceMessage(const uint8_t deviceKey[PUBLIC_KEY_BYTES], const uint8_t h[HELLO_TRANSCRIPT_BYTES],
                       const uint8_t c[CHALLENGE_TRANSCRIPT_BYTES], uint8_t out[AUTH_DEVICE_MESSAGE_BYTES]);
void authClientMessage(const uint8_t deviceKey[PUBLIC_KEY_BYTES], const uint8_t clientPub[PUBLIC_KEY_BYTES],
                       const uint8_t h[HELLO_TRANSCRIPT_BYTES], const uint8_t c[CHALLENGE_TRANSCRIPT_BYTES],
                       const uint8_t deviceSig[SIGNATURE_BYTES], uint8_t out[AUTH_CLIENT_MESSAGE_BYTES]);

// 7.3 TH.
void transcriptHash(const uint8_t deviceKey[PUBLIC_KEY_BYTES], const uint8_t clientPub[PUBLIC_KEY_BYTES],
                    const uint8_t h[HELLO_TRANSCRIPT_BYTES], const uint8_t c[CHALLENGE_TRANSCRIPT_BYTES],
                    const uint8_t deviceSig[SIGNATURE_BYTES], const uint8_t clientSig[SIGNATURE_BYTES],
                    uint8_t out[crypto::SHA256_LEN]);

// 8.1 CCM nonce and AAD.
void envelopeNonce(Direction dir, uint32_t sessionId, uint64_t counter, uint8_t out[CCM_NONCE_BYTES]);
void envelopeAad(uint32_t negotiatedVersion, Direction dir, uint32_t sessionId, uint64_t counter,
                 uint8_t out[ENVELOPE_AAD_BYTES]);

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
