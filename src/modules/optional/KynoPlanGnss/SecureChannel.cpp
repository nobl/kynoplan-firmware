#if defined(KYNOPLAN_GNSS_STREAM)

#include "SecureChannel.h"
#include <string.h>

namespace kynoplan
{

static_assert(CCM_NONCE_BYTES == crypto::CCM_NONCE_LEN && CCM_TAG_BYTES == crypto::CCM_TAG_LEN, "8.1 CCM parameters");
static_assert(PLAINTEXT_BYTES == crypto::CCM_STREAM_MAX_TEXT, "8.6 plaintext must fit CcmStream");

bool padMessage(const uint8_t *msg, size_t len, uint8_t out[PLAINTEXT_BYTES])
{
    if (len > MAX_SECURE_MESSAGE_BYTES || (len && !msg)) {
        crypto::secureWipe(out, PLAINTEXT_BYTES);
        return false;
    }
    if (len && msg != out)
        memmove(out, msg, len);
    out[len] = PADDING_MARKER;
    memset(out + len + 1, 0, PLAINTEXT_BYTES - len - 1);
    return true;
}

bool unpadMessage(const uint8_t in[PLAINTEXT_BYTES], size_t &len)
{
    size_t n = PLAINTEXT_BYTES;
    while (n > 0 && in[n - 1] == 0x00)
        n--;
    if (n == 0 || in[n - 1] != PADDING_MARKER)
        return false;
    len = n - 1;
    return true;
}

bool bodyAllowed(pb_size_t whichBody, Direction dir)
{
    switch (whichBody) {
    case kynoplan_gnss_v1_SecureMessage_start_stream_tag:
    case kynoplan_gnss_v1_SecureMessage_set_stream_rate_tag:
    case kynoplan_gnss_v1_SecureMessage_get_stream_status_tag:
    case kynoplan_gnss_v1_SecureMessage_stop_stream_tag:
    case kynoplan_gnss_v1_SecureMessage_keep_alive_tag:
    case kynoplan_gnss_v1_SecureMessage_list_enrollments_tag:
    case kynoplan_gnss_v1_SecureMessage_revoke_enrollment_tag:
    case kynoplan_gnss_v1_SecureMessage_rotate_client_key_tag:
    case kynoplan_gnss_v1_SecureMessage_end_session_tag:
        return dir == Direction::C2D;
    case kynoplan_gnss_v1_SecureMessage_session_established_tag:
    case kynoplan_gnss_v1_SecureMessage_stream_status_tag:
    case kynoplan_gnss_v1_SecureMessage_sample_tag:
    case kynoplan_gnss_v1_SecureMessage_enrollments_tag:
    case kynoplan_gnss_v1_SecureMessage_ack_tag:
    case kynoplan_gnss_v1_SecureMessage_error_tag:
    case kynoplan_gnss_v1_SecureMessage_session_ended_tag:
        return dir == Direction::D2C;
    default:
        return true;
    }
}

SecureChannel::~SecureChannel()
{
    end();
}

bool SecureChannel::begin(uint32_t sessionId, uint32_t negotiatedVersion, const uint8_t kC2d[crypto::AES128_KEY_LEN],
                          const uint8_t kD2c[crypto::AES128_KEY_LEN], Role role)
{
    end();
    if (sessionId == 0 || negotiatedVersion == 0 || !kC2d || !kD2c)
        return false;
    bool device = role == Role::DEVICE;
    txDir_ = device ? Direction::D2C : Direction::C2D;
    rxDir_ = device ? Direction::C2D : Direction::D2C;
    tx_.emplace(device ? kD2c : kC2d);
    rx_.emplace(device ? kC2d : kD2c);
    sessionId_ = sessionId;
    version_ = negotiatedVersion;
    nextSend_ = 1;
    return true;
}

void SecureChannel::end()
{
    tx_.reset(); // ~CcmStream wipes key and buffer
    rx_.reset();
    sessionId_ = 0;
    version_ = 0;
    nextSend_ = 0;
    lastAccepted_ = 0;
    failures_ = 0;
    wipeScratch();
}

void SecureChannel::wipeScratch()
{
    crypto::secureWipe(plain_, sizeof(plain_));
    crypto::secureWipe(nonce_, sizeof(nonce_));
    crypto::secureWipe(aad_, sizeof(aad_));
    crypto::secureWipe(&frame_, sizeof(frame_));
}

bool SecureChannel::seal(const kynoplan_gnss_v1_SecureMessage &msg, uint8_t frame[SECURE_FRAME_BYTES])
{
    if (active() && nextSend_ > MAX_COUNTER)
        end(); // 8.3: end the session rather than exceed max_counter
    size_t msgLen = 0;
    bool ok = active() && msg.which_body != 0 && bodyAllowed(msg.which_body, txDir_) &&
              encodeSecureMessage(msg, plain_, MAX_SECURE_MESSAGE_BYTES, msgLen) && padMessage(plain_, msgLen, plain_);
    if (ok) {
        // Taken before encrypting: a failed attempt burns its counter, so no (key, nonce) is ever retried.
        uint64_t counter = nextSend_++;
        envelopeNonce(txDir_, sessionId_, counter, nonce_);
        envelopeAad(version_, txDir_, sessionId_, counter, aad_);
        frame_ = kynoplan_gnss_v1_Frame_init_zero;
        frame_.protocol_version = version_;
        frame_.which_body = kynoplan_gnss_v1_Frame_secure_tag;
        frame_.body.secure.session_id = sessionId_;
        frame_.body.secure.counter = counter;
        frame_.body.secure.ciphertext.size = CIPHERTEXT_BYTES;
        size_t len = 0;
        ok = tx_->encrypt(nonce_, aad_, sizeof(aad_), plain_, PLAINTEXT_BYTES, frame_.body.secure.ciphertext.bytes) &&
             encodeFrame(frame_, frame, SECURE_FRAME_BYTES, len) && len == secureFrameBytes(version_);
    }
    wipeScratch();
    if (!ok)
        crypto::secureWipe(frame, SECURE_FRAME_BYTES);
    return ok;
}

bool SecureChannel::reject(RejectStage stage, kynoplan_gnss_v1_SecureMessage &out, RejectStage &why)
{
    why = stage;
    crypto::secureWipe(&out, sizeof(out));
    out = kynoplan_gnss_v1_SecureMessage_init_zero;
    wipeScratch();
    if (stage != RejectStage::SESSION_CHECK && active() && ++failures_ >= ENVELOPE_FAILURES_MAX)
        end();
    return false;
}

void SecureChannel::countUndecodable()
{
    if (active() && ++failures_ >= ENVELOPE_FAILURES_MAX)
        end();
}

bool SecureChannel::open(const kynoplan_gnss_v1_Frame &frame, kynoplan_gnss_v1_SecureMessage &out, RejectStage &why)
{
    if (!active())
        return reject(RejectStage::SESSION_CHECK, out, why);
    if (frame.which_body != kynoplan_gnss_v1_Frame_secure_tag)
        return reject(RejectStage::DECODE, out, why);
    if (frame.request_id != 0)
        return reject(RejectStage::REQUEST_ID, out, why);
    if (frame.protocol_version != version_)
        return reject(RejectStage::VERSION, out, why);
    const kynoplan_gnss_v1_SecureEnvelope &env = frame.body.secure;
    if (env.session_id != sessionId_)
        return reject(RejectStage::SESSION_CHECK, out, why);
    if (env.counter < 1 || env.counter > MAX_COUNTER || env.counter <= lastAccepted_)
        return reject(RejectStage::COUNTER_CHECK, out, why);
    if (env.ciphertext.size != CIPHERTEXT_BYTES)
        return reject(RejectStage::CIPHERTEXT_LENGTH, out, why);
    envelopeNonce(rxDir_, sessionId_, env.counter, nonce_);
    envelopeAad(version_, rxDir_, sessionId_, env.counter, aad_);
    if (!rx_->decrypt(nonce_, aad_, sizeof(aad_), env.ciphertext.bytes, CIPHERTEXT_BYTES, plain_))
        return reject(RejectStage::DECRYPT, out, why);
    size_t msgLen = 0;
    if (!unpadMessage(plain_, msgLen))
        return reject(RejectStage::PADDING, out, why);
    RejectStage stage = RejectStage::DECODE;
    if (!decodeSecureMessage(plain_, msgLen, out, stage))
        return reject(stage, out, why);
    if (!bodyAllowed(out.which_body, rxDir_))
        return reject(RejectStage::DIRECTION, out, why);
    lastAccepted_ = env.counter;
    failures_ = 0;
    wipeScratch();
    why = RejectStage::NONE;
    return true;
}

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
