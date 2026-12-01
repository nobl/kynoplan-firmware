#if defined(KYNOPLAN_GNSS_STREAM)

#include "EnrollTransaction.h"
#include "KpCrypto.h"
#include "mesh/Throttle.h"
#include <string.h>

namespace kynoplan
{

bool EnrollTransaction::start(const Begin &b, const uint8_t devicePriv[crypto::P256_SCALAR_LEN],
                              const uint8_t devicePub[PUBLIC_KEY_BYTES], uint8_t *scratch)
{
    end();
    if (b.transactionId == 0 || b.labelLen > LABEL_MAX_BYTES)
        return false;
    uLen_ = enrollTranscript(PROTOCOL_VERSION, b.transactionId, b.mode, b.nodeNum, b.hardwareId, devicePub, b.deviceNonce,
                             b.clientPub, b.clientNonce, b.label, b.labelLen, u_);
    const size_t n = enrollDeviceMessage(u_, uLen_, scratch);
    const bool ok = crypto::ecdsaSign(devicePriv, devicePub, scratch, n, deviceSig_);
    crypto::secureWipe(scratch, n);
    if (!ok) {
        end();
        return false;
    }
    id_ = b.transactionId;
    mode_ = b.mode;
    memcpy(clientPub_, b.clientPub, PUBLIC_KEY_BYTES);
    memcpy(label_, b.label, b.labelLen);
    labelLen_ = b.labelLen;
    deadlineMs_ = b.nowMs + ENROLL_TRANSACTION_MS;
    state_ = State::CHALLENGED;
    return true;
}

bool EnrollTransaction::proofVerifies(const uint8_t sig[SIGNATURE_BYTES], uint8_t *scratch) const
{
    if (!active())
        return false;
    const size_t n = enrollClientMessage(u_, uLen_, deviceSig_, scratch);
    const bool ok = crypto::ecdsaVerify(clientPub_, scratch, n, sig);
    crypto::secureWipe(scratch, n);
    return ok;
}

void EnrollTransaction::end()
{
    const uint32_t next = generation_ + 1;
    crypto::secureWipe(this, sizeof(*this));
    generation_ = next;
    state_ = State::NONE;
}

bool EnrollTransaction::expiredAt(uint32_t nowMs) const
{
    return active() && Throttle::deadlinePassedAt(nowMs, deadlineMs_);
}

uint32_t EnrollTransaction::msUntilDeadline(uint32_t nowMs) const
{
    return Throttle::deadlinePassedAt(nowMs, deadlineMs_) ? 0 : deadlineMs_ - nowMs;
}

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
