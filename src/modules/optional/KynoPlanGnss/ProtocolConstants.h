#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include <stddef.h>
#include <stdint.h>

// Every number of KynoPlan GNSS contract v0.1 (kynoplan-protocol SPEC.md, tag contract-v0.1) with its section.
// Values marked "default" are firmware choices for points the SPEC leaves open, not contract numbers.
namespace kynoplan
{

// Version and carrier (header, 3.1, 4.3)
constexpr uint32_t PROTOCOL_VERSION = 0x00000001; // (major << 16) | minor = 0.1
constexpr uint32_t PROTOCOL_VERSION_MIN = PROTOCOL_VERSION;
constexpr uint32_t PROTOCOL_VERSION_MAX = PROTOCOL_VERSION;
constexpr uint32_t PORTNUM = 300;
constexpr uint32_t CRYPTO_SUITE = 1; // CRYPTO_SUITE_P256_HKDF_SHA256_AES128CCM (7.2: u8(crypto_suite))

// Sizes (3.5, 8.1, 8.6)
constexpr size_t MAX_FRAME_BYTES = 233;
constexpr size_t SECURE_FRAME_BYTES = 199;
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
constexpr size_t COMMITMENT_BYTES = 32;
constexpr size_t NONCE_BYTES = 16;
constexpr size_t KEY_ID_BYTES = 8;
constexpr size_t DEVICE_ID_BYTES = 8;
constexpr size_t LABEL_MAX_BYTES = 16;
constexpr size_t DEVICE_MODEL_MAX_BYTES = 32;
constexpr size_t FIRMWARE_VERSION_MAX_BYTES = 40;
constexpr size_t SUPPORTED_PERIODS_MAX = 8;
constexpr size_t ENROLLMENTS_MAX = 4;

// Capabilities on the X1 (4.3) and enrollment slots (6.2)
constexpr uint32_t SUPPORTED_PERIODS_MS[] = {1000, 2000, 5000};
constexpr uint32_t RECEIVER_NATIVE_PERIOD_MS = 1000;
constexpr uint32_t AVAILABLE_FIELDS = 511;
constexpr uint32_t ENROLLMENT_SLOTS = 4;

// Request handling (4.1, 10.1)
constexpr uint32_t REQUEST_TIMEOUT_MS = 2000;
constexpr uint32_t REQUEST_RETRIES = 3;

// Enrollment (6.2, 6.3, 13)
constexpr uint32_t ARMING_TIMEOUT_MS = 60000;
constexpr uint32_t CONFIRM_TIMEOUT_MS = 45000;
constexpr uint32_t HOLD_TICK_MS = 1000;         // haptic tick, release allowed from here
constexpr uint32_t HOLD_RELEASE_MAX_MS = 2000;  // release before this
constexpr uint32_t HOLD_TWICE_WINDOW_MS = 5000; // between the two HOLD recognitions
constexpr uint32_t HOLD_ESCAPE_MS = 3900;       // default: a hold this long while owned aborts the attempt
constexpr uint32_t ARMED_PULSE_ON_MS = 1000;
constexpr uint32_t ARMED_PULSE_OFF_MS = 1000;
constexpr uint32_t FAILURE_BLINKS = 10;
constexpr uint32_t FAILURE_BLINK_MS = 100;
constexpr uint32_t FAILURE_SECOND_PULSE_MS = 1000; // default: offset of the second long haptic pulse
constexpr uint32_t SUCCESS_STEADY_MS = 3000;
constexpr uint32_t REFUSED_SIGNAL_MIN_INTERVAL_MS = 10000; // 13: one owner-visible lockout signal per 10 s
constexpr uint32_t CODE_MARKER_MS = 1500;
constexpr uint32_t CODE_MARKER_GAP_MS = 1000;
constexpr uint32_t CODE_BLINK_ON_MS = 300;
constexpr uint32_t CODE_BLINK_OFF_MS = 300;
constexpr uint32_t CODE_GROUP_PAUSE_MS = 1000;
constexpr uint32_t CODE_CYCLE_PAUSE_MS = 2500;
constexpr uint32_t CODE_BLINK_LATE_MAX_MS = 50;   // a blink entered later restarts the code: each stays >= 250 ms, unmistakable
constexpr uint32_t COMPLETE_TIMEOUT_MS = 15000;   // default: CONFIRMED -> CompleteEnrollment
constexpr uint32_t ENDED_STATUS_SHOWN_MS = 60000; // default: EXPIRED/ABORTED reported this long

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
constexpr size_t MEDIAN_INTERVAL_EPOCHS = 15; // 9.5 (v0.1.3): median over the last 15 epochs of the stream
constexpr uint32_t MS_PER_DAY = 86400000;     // utcTodMs deltas are taken modulo one day (midnight)

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
