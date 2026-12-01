#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include "KpCrypto.h"
#include "ProtocolConstants.h"
#include <stddef.h>
#include <stdint.h>

// Byte builders for the KynoPlan GNSS transcripts and signed messages (SPEC 6.5, 7.2, 7.3, 8.1). No heap.
namespace kynoplan
{

// 8.1 direction byte.
enum class Direction : uint8_t {
    C2D = 0x01,
    D2C = 0x02,
};

constexpr size_t HELLO_TRANSCRIPT_BYTES = KEY_ID_BYTES + PUBLIC_KEY_BYTES + NONCE_BYTES + 4;  // 7.2 H
constexpr size_t CHALLENGE_TRANSCRIPT_BYTES = 4 + PUBLIC_KEY_BYTES + NONCE_BYTES + 4 + 4 + 1; // 7.2 C
constexpr size_t AUTH_DEVICE_MESSAGE_BYTES =
    sizeof(KYNOPLAN_LABEL("auth-device")) + crypto::SHA256_LEN + HELLO_TRANSCRIPT_BYTES + CHALLENGE_TRANSCRIPT_BYTES;
constexpr size_t AUTH_CLIENT_MESSAGE_BYTES = sizeof(KYNOPLAN_LABEL("auth-client")) + 2 * crypto::SHA256_LEN +
                                             HELLO_TRANSCRIPT_BYTES + CHALLENGE_TRANSCRIPT_BYTES + SIGNATURE_BYTES;
constexpr size_t ROTATE_MESSAGE_BYTES = sizeof(KYNOPLAN_LABEL("rotate")) + 4 * crypto::SHA256_LEN;
constexpr size_t ENROLL_TRANSCRIPT_MIN_BYTES = 4 + 4 + 1 + 4 + HARDWARE_ID_BYTES + crypto::SHA256_LEN + NONCE_BYTES +
                                               crypto::SHA256_LEN + NONCE_BYTES + 1; // 6.4.3 U without the label
constexpr size_t ENROLL_TRANSCRIPT_MAX_BYTES = ENROLL_TRANSCRIPT_MIN_BYTES + LABEL_MAX_BYTES;
static_assert(ENROLL_TRANSCRIPT_MIN_BYTES == 118 && ENROLL_TRANSCRIPT_MAX_BYTES == 134, "6.4.3: |U| = 118 + len(label)");
constexpr size_t ENROLL_DEVICE_MESSAGE_MAX_BYTES = sizeof(KYNOPLAN_LABEL("ble-enroll-device")) + ENROLL_TRANSCRIPT_MAX_BYTES;
constexpr size_t ENROLL_CLIENT_MESSAGE_MAX_BYTES =
    sizeof(KYNOPLAN_LABEL("ble-enroll-client")) + ENROLL_TRANSCRIPT_MAX_BYTES + SIGNATURE_BYTES;
constexpr size_t ENVELOPE_AAD_BYTES = sizeof(KYNOPLAN_LABEL("frame")) + 4 + 1 + 4 + 8;
static_assert(ENVELOPE_AAD_BYTES == crypto::CCM_STREAM_MAX_AAD, "8.1 AAD must fit CcmStream");

// 6.5 message signed with the new client key.
void rotateMessage(const uint8_t deviceKey[PUBLIC_KEY_BYTES], const uint8_t oldClientPub[PUBLIC_KEY_BYTES],
                   const uint8_t newClientPub[PUBLIC_KEY_BYTES], const uint8_t th[crypto::SHA256_LEN],
                   uint8_t out[ROTATE_MESSAGE_BYTES]);

// 6.4.3 U into out (ENROLL_TRANSCRIPT_MAX_BYTES); returns |U|. labelLen <= LABEL_MAX_BYTES.
size_t enrollTranscript(uint32_t protocolVersion, uint32_t transactionId, uint8_t mode, uint32_t nodeNum,
                        const uint8_t hardwareId[HARDWARE_ID_BYTES], const uint8_t deviceKey[PUBLIC_KEY_BYTES],
                        const uint8_t deviceNonce[NONCE_BYTES], const uint8_t clientPub[PUBLIC_KEY_BYTES],
                        const uint8_t clientNonce[NONCE_BYTES], const uint8_t *label, size_t labelLen, uint8_t *out);
// "KPGNSS-v1/ble-enroll-device" 0x00 || U, and "KPGNSS-v1/ble-enroll-client" 0x00 || U || device_signature; return the length.
size_t enrollDeviceMessage(const uint8_t *u, size_t uLen, uint8_t *out);
size_t enrollClientMessage(const uint8_t *u, size_t uLen, const uint8_t deviceSig[SIGNATURE_BYTES], uint8_t *out);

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
