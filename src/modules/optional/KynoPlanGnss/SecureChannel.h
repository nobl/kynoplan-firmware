#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include "FrameCodec.h"
#include "KpCrypto.h"
#include "ProtocolConstants.h"
#include "Transcripts.h"
#include <optional>
#include <stddef.h>
#include <stdint.h>

namespace kynoplan
{

// 8.6 ISO/IEC 7816-4: msg || 0x80 || 0x00.. to 160 bytes (out may equal msg); false (out wiped) if len > 159.
bool padMessage(const uint8_t *msg, size_t len, uint8_t out[PLAINTEXT_BYTES]);
// 8.6: strips trailing 0x00, then requires and strips one 0x80; len is what remains.
bool unpadMessage(const uint8_t in[PLAINTEXT_BYTES], size_t &len);
// 8.4 direction rule for a known body; 0 (absent or unknown) passes, so the engine can answer UNSUPPORTED_MESSAGE (12).
bool bodyAllowed(pb_size_t whichBody, Direction dir);

// One session's encrypted channel (8): directional CCM keys, counters, the 8.4 receive order and failure limit.
class SecureChannel
{
  public:
    // DEVICE seals d2c and opens c2d; CLIENT the reverse (tests and fixtures).
    enum class Role : uint8_t { DEVICE, CLIENT };

    SecureChannel() = default;
    ~SecureChannel();
    SecureChannel(const SecureChannel &) = delete;
    SecureChannel &operator=(const SecureChannel &) = delete;

    // Ends any current session, then starts one with both counters fresh. False (no session) for id or version 0.
    bool begin(uint32_t sessionId, uint32_t negotiatedVersion, const uint8_t kC2d[crypto::AES128_KEY_LEN],
               const uint8_t kD2c[crypto::AES128_KEY_LEN], Role role = Role::DEVICE);
    // Wipes keys and scratch, resets counters.
    void end();

    bool active() const { return tx_.has_value(); }
    uint32_t sessionId() const { return sessionId_; }
    uint32_t negotiatedVersion() const { return version_; }
    uint64_t nextSendCounter() const { return nextSend_; }
    uint64_t lastAcceptedCounter() const { return lastAccepted_; } // 0: nothing accepted yet
    uint32_t consecutiveFailures() const { return failures_; }

    // Encode, pad, seal into exactly secureFrameBytes(negotiated version) bytes (3.5). False: nothing to send; past
    // max_counter the session has also ended (8.3).
    bool seal(const kynoplan_gnss_v1_SecureMessage &msg, uint8_t frame[SECURE_FRAME_BYTES]);
    // 8.4 order from request_id on (frame already decoded). False: out zeroed, why says where; every stage except
    // session_check counts towards ENVELOPE_FAILURES_MAX, which ends the session.
    bool open(const kynoplan_gnss_v1_Frame &frame, kynoplan_gnss_v1_SecureMessage &out, RejectStage &why);
    // A secure frame decodeFrame() refused (8.4 decode stage) counts like a failed open(); no-op without a session.
    void countUndecodable();

#if defined(PIO_UNIT_TESTING)
    void setCountersForTest(uint64_t nextSend, uint64_t lastAccepted)
    {
        nextSend_ = nextSend;
        lastAccepted_ = lastAccepted;
    }
#endif

  private:
    bool reject(RejectStage stage, kynoplan_gnss_v1_SecureMessage &out, RejectStage &why);
    void wipeScratch();

    std::optional<crypto::CcmStream> tx_;
    std::optional<crypto::CcmStream> rx_;
    uint32_t sessionId_ = 0;
    uint32_t version_ = 0;
    Direction txDir_ = Direction::D2C;
    Direction rxDir_ = Direction::C2D;
    uint64_t nextSend_ = 0;
    uint64_t lastAccepted_ = 0;
    uint32_t failures_ = 0;
    // Member scratch (no stack or heap per frame), wiped after every seal and open.
    uint8_t plain_[PLAINTEXT_BYTES] = {};
    uint8_t nonce_[CCM_NONCE_BYTES] = {};
    uint8_t aad_[ENVELOPE_AAD_BYTES] = {};
    kynoplan_gnss_v1_Frame frame_ = kynoplan_gnss_v1_Frame_init_zero;
};

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
