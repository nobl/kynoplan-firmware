#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include <stddef.h>
#include <stdint.h>

// Every number of KynoPlan GNSS contract v1 (kynoplan-protocol SPEC.md at the tag proto/VENDORED.txt pins) with its section.
// Values marked "default" are firmware choices for points the SPEC leaves open, not contract numbers.
namespace kynoplan
{

// 6.4.6: every label is "KPGNSS-v<major>/<name>"; sizeof() of the literal includes its 0x00 separator.
#define KYNOPLAN_LABEL(name) "KPGNSS-v1/" name

// Version and carrier (header, 3.1, 4.3, 12): one wire major per build
constexpr uint32_t PROTOCOL_VERSION = 0x00010000; // (major << 16) | minor = 1.0
constexpr uint32_t PROTOCOL_VERSION_MIN = PROTOCOL_VERSION;
constexpr uint32_t PROTOCOL_VERSION_MAX = PROTOCOL_VERSION;
constexpr uint32_t PORTNUM = 300;
constexpr uint32_t CRYPTO_SUITE = 1;          // CRYPTO_SUITE_P256_HKDF_SHA256_AES128CCM (7.2: u8(crypto_suite))
constexpr uint32_t ENROLLMENT_TRANSPORTS = 2; // 4.2: TRANSPORT_FLAG_BLE only, never USB_SERIAL

// Sizes (3.5, 8.1, 8.6)
constexpr size_t MAX_FRAME_BYTES = 233;
constexpr size_t varintBytes(uint32_t v)
{
    return v < (1u << 7) ? 1 : v < (1u << 14) ? 2 : v < (1u << 21) ? 3 : v < (1u << 28) ? 4 : 5;
}
// 3.5: an encrypted frame is 198 + |varint(protocol_version)| bytes, so its length follows the negotiated version.
constexpr size_t secureFrameBytes(uint32_t version)
{
    return 198 + varintBytes(version);
}
constexpr size_t SECURE_FRAME_BYTES = secureFrameBytes(PROTOCOL_VERSION);
static_assert(secureFrameBytes(1) == 199 && SECURE_FRAME_BYTES == 201, "3.5: 199 bytes in v0, 201 in v1");
constexpr size_t CIPHERTEXT_BYTES = 176;
constexpr size_t PLAINTEXT_BYTES = 160;
constexpr size_t MAX_SECURE_MESSAGE_BYTES = PLAINTEXT_BYTES - 1;
constexpr uint8_t PADDING_MARKER = 0x80;
constexpr size_t CCM_NONCE_BYTES = 13;
constexpr size_t CCM_TAG_BYTES = 16;
static_assert(CIPHERTEXT_BYTES == PLAINTEXT_BYTES + CCM_TAG_BYTES, "8.6: ciphertext = padded plaintext + tag");

// Exact field lengths and maxima (3.6)
constexpr size_t PUBLIC_KEY_BYTES = 65;
constexpr uint8_t PUBLIC_KEY_PREFIX = 0x04;
constexpr size_t SIGNATURE_BYTES = 64;
constexpr size_t NONCE_BYTES = 16;
constexpr size_t KEY_ID_BYTES = 8;
constexpr size_t DEVICE_ID_BYTES = 8;
constexpr size_t HARDWARE_ID_BYTES = 8; // 6.4.3: bound into U, carried by no message
constexpr size_t LABEL_MAX_BYTES = 16;
constexpr size_t DEVICE_MODEL_MAX_BYTES = 32;
constexpr size_t FIRMWARE_VERSION_MAX_BYTES = 40;
constexpr size_t SUPPORTED_PERIODS_MAX = 8;
constexpr size_t ENROLLMENTS_MAX = 4;

// Capabilities on the X1 (4.3) and enrollment slots (6.2)
constexpr uint32_t SUPPORTED_PERIODS_MS[] = {1000, 2000, 5000};
constexpr uint32_t RECEIVER_NATIVE_PERIOD_MS = 1000;
constexpr uint32_t AVAILABLE_FIELDS = 511;
constexpr uint32_t ACCURACY_FIELDS = 512 | 1024; // v1.1: only while the receiver accepted GST this power session
constexpr uint32_t AVAILABLE_FIELDS_WITH_ACCURACY = AVAILABLE_FIELDS | ACCURACY_FIELDS;
constexpr uint32_t ENROLLMENT_SLOTS = 4;

// Request handling (4.1, 10.1)
constexpr uint32_t REQUEST_TIMEOUT_MS = 2000;
constexpr uint32_t REQUEST_RETRIES = 3;

// Enrollment hold and haptic signals (6.2): no LED
constexpr uint32_t HOLD_TICK_MS = 1000;            // the haptic tick, while still pressed: a commit acts here
constexpr uint32_t HOLD_MAX_MS = 2000;             // let go before this: a releasing HOLD; from here on it is a shutdown press
constexpr uint32_t ENROLL_TRANSACTION_MS = 120000; // 6.2, 10.4: deadline timer from the Begin
constexpr uint32_t SUCCESS_SECOND_PULSE_MS = 300;  // default: offset of the second short haptic pulse
constexpr uint32_t FAILURE_SECOND_PULSE_MS = 1000; // default: offset of the second long haptic pulse

// Handshake (7.1, 7.4)
constexpr uint32_t HELLO_MIN_INTERVAL_MS = 2000;
constexpr uint32_t HANDSHAKE_EXPIRES_MS = 10000;
constexpr uint32_t HANDSHAKE_FAILURES_MAX = 3;

// Session (8.3, 8.4, 8.7, 9.7)
constexpr uint64_t MAX_COUNTER = 0x7FFFFFFF; // 2^31 - 1
constexpr uint32_t ENVELOPE_FAILURES_MAX = 3;
constexpr size_t RETRANSMIT_CACHE_ENTRIES = 4;
constexpr uint32_t SESSION_TIMEOUT_MS = 30000;
constexpr uint32_t KEEPALIVE_INTERVAL_MS = 10000;

// Stream (9.2, 9.3)
constexpr uint32_t SAMPLE_EXPIRY_MS = 1500;    // older at encryption: dropped and counted
constexpr uint32_t CLIENT_STALE_AGE_MS = 2000; // 9.3 client rule; the device never sends an age above the expiry
static_assert(SAMPLE_EXPIRY_MS < CLIENT_STALE_AGE_MS, "9.3: a handed-off sample is never stale");
constexpr uint32_t RECEIVER_SILENT_MS = 3000; // more than this without an epoch: SILENT
constexpr size_t MEDIAN_INTERVAL_EPOCHS = 15; // 9.5: median over the last 15 epochs of the stream
constexpr uint32_t MS_PER_DAY = 86400000;     // utcTodMs deltas are taken modulo one day (midnight)

// GATT carrier (v1.2: 3.1a, 9.6)
constexpr uint16_t GATT_MIN_MTU = MAX_FRAME_BYTES + 3; // 236: a whole Frame in one notification
constexpr size_t GATT_WRITE_MAX_BYTES = 244;           // kpRx at ATT level; above 233 the Frame is ERROR_MALFORMED
constexpr uint8_t GATT_MAX_IN_FLIGHT = 2;              // kpTx notifications handed to the stack, not yet transmitted
static_assert(GATT_MIN_MTU == 236 && GATT_WRITE_MAX_BYTES > MAX_FRAME_BYTES, "3.1a");

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
