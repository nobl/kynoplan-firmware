#if defined(KYNOPLAN_GNSS_STREAM)

#include "ProtocolEngine.h"
#include "configuration.h"
#include "mesh/Throttle.h"
#include <string.h>

namespace kynoplan
{

static_assert(AUTH_CLIENT_MESSAGE_BYTES >= AUTH_DEVICE_MESSAGE_BYTES && AUTH_CLIENT_MESSAGE_BYTES >= ROTATE_MESSAGE_BYTES,
              "signed-message scratch");
static_assert(RECEIVER_NATIVE_PERIOD_MS == SUPPORTED_PERIODS_MS[0], "X1 native period");
static_assert(PUBLIC_KEY_BYTES == crypto::P256_PUBKEY_LEN && PUBLIC_KEY_PREFIX == crypto::P256_UNCOMPRESSED_PREFIX &&
                  SIGNATURE_BYTES == crypto::P256_SIG_LEN && CCM_NONCE_BYTES == crypto::CCM_NONCE_LEN &&
                  CCM_TAG_BYTES == crypto::CCM_TAG_LEN,
              "SPEC 3.6/8.1 sizes and the crypto layer disagree");

namespace
{
// Nothing due: EnrollmentStore::tick() only retries a factory reset's delete, which needs no denser polls.
constexpr uint32_t POLL_IDLE_MS = 10000;
constexpr uint32_t POLL_PENDING_MS = 20;    // a pending sample waits for the phone queue to empty
constexpr uint32_t POLL_STREAMING_MS = 250; // firmware default heartbeat check while a stream runs
constexpr int SESSION_ID_DRAWS = 8;

// Copies at most maxBytes of src, cut back to a UTF-8 character boundary.
template <size_t N> void copyUtf8(char (&dst)[N], const char *src, size_t maxBytes)
{
    size_t n = strnlen(src, maxBytes + 1);
    if (n > maxBytes) {
        n = maxBytes;
        while (n > 0 && (static_cast<uint8_t>(src[n]) & 0xC0) == 0x80)
            n--;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

bool sameKeyId(const uint8_t *a, const uint8_t *b)
{
    return memcmp(a, b, KEY_ID_BYTES) == 0;
}

uint32_t remainingUntil(uint32_t now, uint32_t deadline)
{
    return Throttle::deadlinePassedAt(now, deadline) ? 0 : deadline - now;
}

// 6.4.2 step 4: the plaintext bodies a client sends to the device.
bool isClientBody(pb_size_t body)
{
    switch (body) {
    case kynoplan_gnss_v1_Frame_get_capabilities_tag:
    case kynoplan_gnss_v1_Frame_get_authorization_status_tag:
    case kynoplan_gnss_v1_Frame_client_hello_tag:
    case kynoplan_gnss_v1_Frame_client_auth_tag:
    case kynoplan_gnss_v1_Frame_enroll_begin_tag:
    case kynoplan_gnss_v1_Frame_enroll_proof_tag:
        return true;
    default:
        return false;
    }
}
} // namespace

void fillCapabilities(Availability availability, kynoplan_gnss_v1_Capabilities &c)
{
    c = kynoplan_gnss_v1_Capabilities_init_zero;
    c.protocol_version_min = PROTOCOL_VERSION_MIN;
    c.protocol_version_max = PROTOCOL_VERSION_MAX;
    copyUtf8(c.device_model, optstr(APP_ENV), DEVICE_MODEL_MAX_BYTES);
    copyUtf8(c.firmware_version, optstr(APP_VERSION), FIRMWARE_VERSION_MAX_BYTES);
    for (uint32_t p : SUPPORTED_PERIODS_MS)
        c.supported_period_ms[c.supported_period_ms_count++] = p;
    c.rate_effect = kynoplan_gnss_v1_RateEffect_RATE_EFFECT_DELIVERY_ONLY;
    c.available_fields = AVAILABLE_FIELDS;
    c.crypto_suite = kynoplan_gnss_v1_CryptoSuite_CRYPTO_SUITE_P256_HKDF_SHA256_AES128CCM;
    c.max_frame_bytes = MAX_FRAME_BYTES;
    c.enrollment_slots_total = ENROLLMENT_SLOTS;
    c.availability = availability;
    c.receiver_native_period_ms = RECEIVER_NATIVE_PERIOD_MS;
    c.enrollment_transports = ENROLLMENT_TRANSPORTS;
}

ProtocolEngine::ProtocolEngine(EnrollmentStore &store, Clock &clock, Entropy &entropy, PhoneTransport &transport,
                               DeviceStatus &status, SignalOutput &signals)
    : store_(store), clock_(clock), entropy_(entropy), transport_(transport), status_(status), signals_(signals), stream_(entropy)
{
}

ProtocolEngine::~ProtocolEngine()
{
    teardownSession();
    discardPending();
    crypto::secureWipe(&in_, sizeof(in_));
    crypto::secureWipe(signed_, sizeof(signed_));
}

bool ProtocolEngine::begin()
{
    healthy_ = false;
    loadRetryAtMs_ = clock_.nowMs() + loadRetryDelayMs_; // when poll() retries a READ_ERROR below
    if (!crypto::selfTest())
        return false;
    LoadStatus st = store_.load(clock_.uptimeS());
    if ((st != LoadStatus::OK && st != LoadStatus::MISSING) || !store_.available())
        return false;
    uint8_t priv[crypto::P256_SCALAR_LEN];
    uint8_t pub[PUBLIC_KEY_BYTES];
    bool ok = true;
    if (!store_.hasIdentity())
        ok = entropy_.ephemeralKeyPair(priv, pub) && store_.setIdentity(priv, pub) == EnrollResult::OK;
    ok = ok && store_.copyIdentityPrivate(priv) && crypto::p256KeyPairMatches(priv, store_.identityPublic());
    crypto::secureWipe(priv, sizeof(priv));
    healthy_ = ok && store_.available();
    return healthy_;
}

uint32_t ProtocolEngine::retryLoad(uint32_t now)
{
    // A failed read may be transient; CORRUPT and a newer format stay failed closed (no retry) until a factory reset.
    if (healthy_ || store_.lastLoadStatus() != LoadStatus::READ_ERROR || EnrollmentStore::factoryResetLatched())
        return SignalPlayer::IDLE;
    if (Throttle::deadlinePassedAt(now, loadRetryAtMs_)) {
        loadRetryDelayMs_ = loadRetryDelayMs_ >= LOAD_RETRY_MAX_MS / 2 ? LOAD_RETRY_MAX_MS : loadRetryDelayMs_ * 2;
        if (begin())
            LOG_INFO("KynoPlan GNSS: enrollment store readable again, module enabled");
    }
    return healthy_ ? SignalPlayer::IDLE : remainingUntil(now, loadRetryAtMs_);
}

Availability ProtocolEngine::availability()
{
    if (!healthy_ || !store_.available() || !store_.hasIdentity())
        return kynoplan_gnss_v1_Availability_AVAILABILITY_UNSPECIFIED;
    return status_.availability();
}

bool ProtocolEngine::acceptsAuthRequests()
{
    Availability a = availability();
    return a != kynoplan_gnss_v1_Availability_AVAILABILITY_UNSPECIFIED &&
           a != kynoplan_gnss_v1_Availability_AVAILABILITY_REBROADCAST_MODE;
}

void ProtocolEngine::resetHelloThrottles()
{
    helloFailures_ = 0;
    helloSpaced_ = false;
}

void ProtocolEngine::newConnection(uint32_t connGen)
{
    teardownSession();
    discardPending();
    resetHelloThrottles();
    connGen_ = connGen;
    haveConnGen_ = true;
}

void ProtocolEngine::onLinkEvent(LinkEvent ev)
{
    teardownSession();
    discardPending();
    if (ev == LinkEvent::CONFIG_RESTART)
        helloFailures_ = 0; // v1.0.2: the 2 s Hello spacing is kept, measured from the last accepted Hello (3.4, 7.1)
    if (ev == LinkEvent::NEW_CONNECTION) {
        resetHelloThrottles();
        haveConnGen_ = false;
    }
}

void ProtocolEngine::discardPending()
{
    crypto::secureWipe(&pending_, sizeof(pending_));
    pending_.active = false;
}

void ProtocolEngine::teardownSession()
{
    channel_.end();
    live_ = false;
    sessionExpiresAtMs_ = 0;
    crypto::secureWipe(callerKeyId_, sizeof(callerKeyId_));
    crypto::secureWipe(callerPub_, sizeof(callerPub_));
    crypto::secureWipe(th_, sizeof(th_));
    memset(cache_, 0, sizeof(cache_));
    cacheNext_ = 0;
    stream_.endSession(); // 5: interrupted, no STOPPED is sent
    crypto::secureWipe(&out_, sizeof(out_));
}

void ProtocolEngine::expireTimers(uint32_t now)
{
    if (pending_.active && Throttle::deadlinePassedAt(now, pending_.expiresAtMs)) {
        helloFailures_++; // SPEC 5: an expired handshake counts as a failure
        discardPending();
    }
    if (live_ && Throttle::deadlinePassedAt(now, sessionExpiresAtMs_)) {
        out_ = kynoplan_gnss_v1_SecureMessage_init_zero; // request_id 0: a push, the session's last envelope
        out_.which_body = kynoplan_gnss_v1_SecureMessage_session_ended_tag;
        out_.body.session_ended.reason = kynoplan_gnss_v1_SessionEndReason_SESSION_END_REASON_IDLE;
        sendSecure();
        teardownSession();
    }
    if (helloSpaced_ && now - helloAtMs_ >= HELLO_MIN_INTERVAL_MS)
        helloSpaced_ = false; // elapsed form: no idle time reads as a spacing still running (7.4)
}

void ProtocolEngine::applyFactoryReset()
{
    if (factoryResetSeen_ || !EnrollmentStore::factoryResetLatched())
        return;
    factoryResetSeen_ = true; // the latch holds until reboot
    store_.applyFactoryReset();
    cooldown_.clear(); // 6.5
    teardownSession();
    discardPending();
    signals_.stop();
}

bool ProtocolEngine::onButton(bool, uint32_t)
{
    applyFactoryReset();
    return false;
}

uint32_t ProtocolEngine::poll(uint32_t now, bool frameQueued, uint32_t oldestIngressMs)
{
    applyFactoryReset();
    const uint32_t retryIn = retryLoad(now);
    // A queued frame is judged at its arrival: no timer may fire past it first (wrap-safe min).
    expireTimers(frameQueued && !Throttle::deadlinePassedAt(oldestIngressMs, now) ? oldestIngressMs : now);
    store_.tick(clock_.uptimeS());
    uint32_t next = signals_.update(now);
    next = next < POLL_IDLE_MS ? next : POLL_IDLE_MS;
    next = retryIn < next ? retryIn : next;
    if (pending_.active) {
        uint32_t r = remainingUntil(now, pending_.expiresAtMs);
        next = r < next ? r : next;
    }
    if (live_) {
        uint32_t r = remainingUntil(now, sessionExpiresAtMs_);
        next = r < next ? r : next;
    }
    if (live_ && stream_.running()) {
        const uint32_t mono = clock_.monotonicMs();
        stream_.checkSilence(mono, availability());
        handOffSample(false);
        stream_.dropExpired(mono); // still held back by the queue or the link: counted when it expires, not later
        uint32_t r = POLL_STREAMING_MS;
        if (stream_.hasPending()) {
            const uint32_t e = stream_.msUntilExpiry(mono);
            r = e < POLL_PENDING_MS ? e : POLL_PENDING_MS;
        }
        uint32_t s = stream_.msUntilSilence(mono);
        r = s < r ? s : r;
        next = r < next ? r : next;
    }
    return next;
}

void ProtocolEngine::onFrame(const uint8_t *data, size_t len, uint32_t connGen, uint32_t now)
{
    applyFactoryReset();
    if (!haveConnGen_ || connGen != connGen_)
        newConnection(connGen);
    expireTimers(now);
    stage_ = RejectStage::NONE;
    RejectStage why = RejectStage::NONE;
    if (!decodeFrame(data, len, rx_, why)) {
        stage_ = why;
        const pb_size_t body = why == RejectStage::DECODE ? peekFrameBodyTag(data, len) : 0;
        if (body == kynoplan_gnss_v1_Frame_secure_tag && live_) {
            channel_.countUndecodable(); // 8.4: dropped silently, a failure of the live session
            if (!channel_.active())
                teardownSession();
        } else {
            // An undecodable frame has no trustworthy request_id (3.6b).
            sendError(0, kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED);
        }
        crypto::secureWipe(&rx_, sizeof(rx_));
        return;
    }
    if (rx_.which_body == kynoplan_gnss_v1_Frame_secure_tag)
        handleSecure(now);
    else
        handlePlain(now);
    crypto::secureWipe(&rx_, sizeof(rx_));
}

// 6.4.2: version (only GetCapabilities answers any version), then the body, then the 3.6 lengths, then the body's rules.
void ProtocolEngine::handlePlain(uint32_t now)
{
    const uint32_t rid = rx_.request_id;
    const pb_size_t body = rx_.which_body;
    if (body == kynoplan_gnss_v1_Frame_error_tag)
        return; // never answered, so two peers cannot ping-pong errors
    if (body != kynoplan_gnss_v1_Frame_get_capabilities_tag &&
        (rx_.protocol_version < PROTOCOL_VERSION_MIN || rx_.protocol_version > PROTOCOL_VERSION_MAX)) {
        stage_ = RejectStage::VERSION;
        startPlain(rid, kynoplan_gnss_v1_Frame_error_tag);
        tx_.body.error.code = kynoplan_gnss_v1_ErrorCode_ERROR_VERSION_UNSUPPORTED;
        tx_.body.error.supported_version_min = PROTOCOL_VERSION_MIN;
        tx_.body.error.supported_version_max = PROTOCOL_VERSION_MAX;
        sendPlain();
        return;
    }
    if (!isClientBody(body)) { // unknown, reserved (v0 enrollment) or device -> client body
        stage_ = RejectStage::BODY;
        sendError(rid, kynoplan_gnss_v1_ErrorCode_ERROR_UNSUPPORTED_MESSAGE);
        return;
    }
    if (!frameFieldLengthsValid(rx_)) {
        stage_ = RejectStage::FIELD_LENGTH;
        sendError(rid, kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED);
        return;
    }
    switch (body) {
    case kynoplan_gnss_v1_Frame_get_capabilities_tag:
        startPlain(rid, kynoplan_gnss_v1_Frame_capabilities_tag);
        fillCapabilities(availability(), tx_.body.capabilities);
        sendPlain();
        return;
    case kynoplan_gnss_v1_Frame_get_authorization_status_tag:
        startPlain(rid, kynoplan_gnss_v1_Frame_authorization_status_tag);
        fillAuthorizationStatus(tx_.body.authorization_status, now);
        sendPlain();
        return;
    case kynoplan_gnss_v1_Frame_client_hello_tag:
        handleHello(now);
        return;
    case kynoplan_gnss_v1_Frame_client_auth_tag:
        handleAuth(now);
        return;
    default: // EnrollBegin, EnrollProof
        handleEnrollment();
        return;
    }
}

RejectStage ProtocolEngine::enrollmentFieldsStage()
{
    if (rx_.which_body == kynoplan_gnss_v1_Frame_enroll_proof_tag) {
        const kynoplan_gnss_v1_EnrollProof &p = rx_.body.enroll_proof;
        return p.transaction_id == 0 || p.client_signature.size == 0 ? RejectStage::PRESENCE : RejectStage::NONE;
    }
    const kynoplan_gnss_v1_EnrollBegin &b = rx_.body.enroll_begin;
    if (b.client_public_key.size == 0 || b.client_nonce.size == 0)
        return RejectStage::PRESENCE;
    if (b.mode != kynoplan_gnss_v1_EnrollmentMode_ENROLLMENT_MODE_INITIAL &&
        b.mode != kynoplan_gnss_v1_EnrollmentMode_ENROLLMENT_MODE_ADD_PHONE)
        return RejectStage::MODE;
    if (!crypto::p256PublicKeyValid(b.client_public_key.bytes, PUBLIC_KEY_BYTES))
        return RejectStage::VALIDATE_POINT;
    return RejectStage::NONE;
}

// 6.4.2 steps 6 and 7 for EnrollBegin and EnrollProof. No transaction exists yet: a well-formed body is refused with
// ERROR_UNAVAILABLE, no state change.
void ProtocolEngine::handleEnrollment()
{
    const uint32_t rid = rx_.request_id;
    const RejectStage fields = enrollmentFieldsStage();
    if (fields != RejectStage::NONE) {
        stage_ = fields;
        sendError(rid, kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED);
        return;
    }
    stage_ = RejectStage::AVAILABILITY;
    sendError(rid, kynoplan_gnss_v1_ErrorCode_ERROR_UNAVAILABLE);
}

void ProtocolEngine::fillAuthorizationStatus(kynoplan_gnss_v1_AuthorizationStatus &s, uint32_t now)
{
    s = kynoplan_gnss_v1_AuthorizationStatus_init_zero;
    s.slots_used = (uint32_t)store_.slotsUsed();
    s.slots_total = ENROLLMENT_SLOTS;
    if (store_.hasIdentity()) {
        s.device_id.size = DEVICE_ID_BYTES;
        shortKeyId(store_.identityPublic(), s.device_id.bytes);
    }
    s.lockout_remaining_ms = cooldown_.remainingMs(now); // 7.4, 10.4: the frame's instant, >= 1 while it runs
    if (live_) // also while streaming: plaintext status never tells an observer that positions flow
        s.session_state = kynoplan_gnss_v1_SessionState_SESSION_STATE_ESTABLISHED;
    else if (pending_.active)
        s.session_state = kynoplan_gnss_v1_SessionState_SESSION_STATE_HANDSHAKE;
}

void ProtocolEngine::handleHello(uint32_t now)
{
    const uint32_t rid = rx_.request_id;
    const kynoplan_gnss_v1_ClientHello &hello = rx_.body.client_hello;
    if (!acceptsAuthRequests()) {
        stage_ = RejectStage::AVAILABILITY;
        sendError(rid, kynoplan_gnss_v1_ErrorCode_ERROR_UNAVAILABLE);
        return;
    }
    if (hello.key_id.size != KEY_ID_BYTES || hello.client_ephemeral_key.size != PUBLIC_KEY_BYTES ||
        hello.client_nonce.size != NONCE_BYTES) {
        stage_ = RejectStage::FIELD_LENGTH;
        sendError(rid, kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED);
        return;
    }
    // The throttles come before the point validation; a refused point is no accepted Hello, so no spacing (7.1, 10.4).
    if (helloFailures_ >= HANDSHAKE_FAILURES_MAX) {
        stage_ = RejectStage::RATE_LIMIT;
        sendError(rid, kynoplan_gnss_v1_ErrorCode_ERROR_RATE_LIMITED); // no retry_after_ms: reconnect required (7.4)
        return;
    }
    if (helloSpaced_) { // expireTimers() just cleared it if the spacing has passed
        stage_ = RejectStage::RATE_LIMIT;
        sendError(rid, kynoplan_gnss_v1_ErrorCode_ERROR_RATE_LIMITED, HELLO_MIN_INTERVAL_MS - (now - helloAtMs_));
        return;
    }
    if (!transport_.linkUp()) { // the challenge could not be sent: no point validation, key generation or sign for it
        stage_ = RejectStage::LINK_DOWN;
        return;
    }
    if (!crypto::p256PublicKeyValid(hello.client_ephemeral_key.bytes, PUBLIC_KEY_BYTES)) {
        stage_ = RejectStage::VALIDATE_POINT;
        sendError(rid, kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED);
        return;
    }

    discardPending(); // 7.1: not counted as a failure
    Pending &p = pending_;
    bool ok = false;
    for (int i = 0; i < SESSION_ID_DRAWS && !ok; i++) {
        uint8_t b[4];
        if (!entropy_.random(b, sizeof(b)))
            break;
        p.sessionId = (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3];
        ok = p.sessionId != 0 && !(live_ && p.sessionId == channel_.sessionId());
    }
    ok = ok && entropy_.random(p.deviceNonce, NONCE_BYTES);
    uint8_t ephPub[PUBLIC_KEY_BYTES];
    ok = ok && entropy_.ephemeralKeyPair(p.ephemeralPriv, ephPub);

    if (ok) {
        p.selectedVersion = rx_.protocol_version;
        memcpy(p.keyId, hello.key_id.bytes, KEY_ID_BYTES);
        memcpy(p.clientNonce, hello.client_nonce.bytes, NONCE_BYTES);
        memcpy(p.clientEphemeral, hello.client_ephemeral_key.bytes, PUBLIC_KEY_BYTES);
        helloTranscript(p.keyId, p.clientEphemeral, p.clientNonce, hello.client_version_max, p.h);
        challengeTranscript(p.sessionId, ephPub, p.deviceNonce, p.selectedVersion, deviceVersionMax_, (uint8_t)CRYPTO_SUITE, p.c);
        authDeviceMessage(store_.identityPublic(), p.h, p.c, signed_);
        uint8_t priv[crypto::P256_SCALAR_LEN];
        ok = store_.copyIdentityPrivate(priv) &&
             crypto::ecdsaSign(priv, store_.identityPublic(), signed_, AUTH_DEVICE_MESSAGE_BYTES, p.deviceSig);
        crypto::secureWipe(priv, sizeof(priv));
    }
    if (!ok) {
        discardPending();
        stage_ = RejectStage::NONE;
        sendError(rid, kynoplan_gnss_v1_ErrorCode_ERROR_INTERNAL);
        return;
    }
    p.active = true;
    p.expiresAtMs = now + HANDSHAKE_EXPIRES_MS;
    helloSpaced_ = true;
    helloAtMs_ = now;

    startPlain(rid, kynoplan_gnss_v1_Frame_device_challenge_tag);
    kynoplan_gnss_v1_DeviceChallenge &dc = tx_.body.device_challenge;
    dc.session_id = p.sessionId;
    dc.device_ephemeral_key.size = PUBLIC_KEY_BYTES;
    memcpy(dc.device_ephemeral_key.bytes, ephPub, PUBLIC_KEY_BYTES);
    dc.device_nonce.size = NONCE_BYTES;
    memcpy(dc.device_nonce.bytes, p.deviceNonce, NONCE_BYTES);
    dc.device_signature.size = SIGNATURE_BYTES;
    memcpy(dc.device_signature.bytes, p.deviceSig, SIGNATURE_BYTES);
    dc.expires_ms = HANDSHAKE_EXPIRES_MS;
    sendPlain();
}

bool ProtocolEngine::verifyClient(const uint8_t pub[PUBLIC_KEY_BYTES], const void *msg, size_t len,
                                  const uint8_t sig[SIGNATURE_BYTES])
{
#if defined(PIO_UNIT_TESTING)
    clientVerifies_++;
    memcpy(lastVerifyKey_, pub, PUBLIC_KEY_BYTES);
#endif
    return crypto::ecdsaVerify(pub, msg, len, sig);
}

void ProtocolEngine::countHandshakeFailure(uint32_t requestId, RejectStage stage)
{
    helloFailures_++;
    discardPending();
    stage_ = stage;
    sendError(requestId, kynoplan_gnss_v1_ErrorCode_ERROR_AUTH_FAILED);
}

void ProtocolEngine::handleAuth(uint32_t now)
{
    const uint32_t rid = rx_.request_id;
    const kynoplan_gnss_v1_ClientAuth &auth = rx_.body.client_auth;
    if (!acceptsAuthRequests()) {
        stage_ = RejectStage::AVAILABILITY;
        sendError(rid, kynoplan_gnss_v1_ErrorCode_ERROR_UNAVAILABLE);
        return;
    }
    if (auth.client_signature.size != SIGNATURE_BYTES) {
        stage_ = RejectStage::FIELD_LENGTH;
        sendError(rid, kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED);
        return;
    }
    // Nothing pending (never, or already expired and counted by expireTimers()) or another session_id (a replaced
    // handshake): neither discards nor counts against the pending one (7.1).
    if (!pending_.active || auth.session_id != pending_.sessionId) {
        stage_ = RejectStage::HANDSHAKE_STATE;
        sendError(rid, kynoplan_gnss_v1_ErrorCode_ERROR_AUTH_FAILED);
        return;
    }
    const EnrollmentSlot *slot = store_.find(pending_.keyId);
    // 7.1: an unknown key_id still costs one verification, against the dummy key, and its result is discarded.
    const uint8_t *clientPub = slot ? slot->clientPublicKey : HANDSHAKE_DUMMY_KEY;
    authClientMessage(store_.identityPublic(), clientPub, pending_.h, pending_.c, pending_.deviceSig, signed_);
    bool verified = verifyClient(clientPub, signed_, AUTH_CLIENT_MESSAGE_BYTES, auth.client_signature.bytes);
    if (!slot) {
        countHandshakeFailure(rid, RejectStage::UNKNOWN_KEY);
        return;
    }
    if (!verified) {
        countHandshakeFailure(rid, RejectStage::VERIFY_SIGNATURE);
        return;
    }

    uint8_t z[crypto::ECDH_SECRET_LEN];
    uint8_t kC2d[crypto::AES128_KEY_LEN], kD2c[crypto::AES128_KEY_LEN];
    uint8_t th[crypto::SHA256_LEN];
    bool ok = crypto::ecdh(pending_.ephemeralPriv, pending_.clientEphemeral, z);
    if (ok) {
        transcriptHash(store_.identityPublic(), clientPub, pending_.h, pending_.c, pending_.deviceSig,
                       auth.client_signature.bytes, th);
        ok = deriveSessionKeys(z, pending_.clientNonce, pending_.deviceNonce, th, kC2d, kD2c);
    }
    crypto::secureWipe(z, sizeof(z));
    if (!ok) {
        crypto::secureWipe(th, sizeof(th));
        countHandshakeFailure(rid, RejectStage::NONE);
        return;
    }
    // The old session (if any) ends here; its stream is interrupted without a STOPPED status.
    teardownSession();
    ok = channel_.begin(pending_.sessionId, pending_.selectedVersion, kC2d, kD2c);
    crypto::secureWipe(kC2d, sizeof(kC2d));
    crypto::secureWipe(kD2c, sizeof(kD2c));
    if (ok) {
        memcpy(callerKeyId_, slot->keyId, KEY_ID_BYTES);
        memcpy(callerPub_, slot->clientPublicKey, PUBLIC_KEY_BYTES);
        memcpy(th_, th, sizeof(th_));
        live_ = true;
        sessionExpiresAtMs_ = now + SESSION_TIMEOUT_MS;
    }
    crypto::secureWipe(th, sizeof(th));
    discardPending();
    if (!ok) {
        sendError(rid, kynoplan_gnss_v1_ErrorCode_ERROR_INTERNAL);
        return;
    }
    // 8.5: key confirmation, d2c counter 1, echoing the ClientAuth frame's request_id.
    out_ = kynoplan_gnss_v1_SecureMessage_init_zero;
    out_.request_id = rid;
    out_.which_body = kynoplan_gnss_v1_SecureMessage_session_established_tag;
    out_.body.session_established.session_timeout_ms = SESSION_TIMEOUT_MS;
    out_.body.session_established.keepalive_interval_ms = KEEPALIVE_INTERVAL_MS;
    out_.body.session_established.max_counter = MAX_COUNTER;
    sendSecure();
}

void ProtocolEngine::handleSecure(uint32_t now)
{
    if (!live_) {
        stage_ = RejectStage::SESSION_CHECK; // 8.4: dropped silently
        return;
    }
    RejectStage why = RejectStage::NONE;
    bool opened = channel_.open(rx_, in_, why);
    stage_ = why;
    if (!opened) {
        if (!channel_.active())
            teardownSession(); // third consecutive failure (8.4)
        return;
    }
    sessionExpiresAtMs_ = now + SESSION_TIMEOUT_MS;
    handleSessionRequest();
    crypto::secureWipe(&in_, sizeof(in_));
}

void ProtocolEngine::startSecure(pb_size_t tag)
{
    out_ = kynoplan_gnss_v1_SecureMessage_init_zero;
    out_.request_id = in_.request_id;
    out_.which_body = tag;
}

bool ProtocolEngine::sendSecure()
{
    bool sent = false;
    if (live_ && transport_.linkUp()) {
        uint8_t frame[SECURE_FRAME_BYTES];
        if (channel_.seal(out_, frame))
            sent = transport_.sendFrame(frame, secureFrameBytes(channel_.negotiatedVersion()));
        crypto::secureWipe(frame, sizeof(frame));
        if (!channel_.active())
            teardownSession(); // 8.3: counter exhausted, nothing was sent
    }
    crypto::secureWipe(&out_, sizeof(out_));
    return sent;
}

void ProtocolEngine::sendSecureResult(kynoplan_gnss_v1_ErrorCode code)
{
    if (code == kynoplan_gnss_v1_ErrorCode_ERROR_NONE) {
        startSecure(kynoplan_gnss_v1_SecureMessage_ack_tag);
    } else {
        startSecure(kynoplan_gnss_v1_SecureMessage_error_tag);
        out_.body.error.code = code;
    }
    sendSecure();
}

const ProtocolEngine::CacheEntry *ProtocolEngine::findCached(uint32_t requestId, pb_size_t tag) const
{
    for (const CacheEntry &e : cache_)
        if (e.used && e.requestId == requestId && e.requestTag == tag)
            return &e;
    return nullptr;
}

void ProtocolEngine::remember(uint32_t requestId, pb_size_t tag, kynoplan_gnss_v1_ErrorCode code)
{
    if (requestId == 0)
        return; // 0 is "unsolicited", never a retry key
    cache_[cacheNext_] = CacheEntry{true, requestId, tag, code};
    cacheNext_ = (cacheNext_ + 1) % RETRANSMIT_CACHE_ENTRIES;
}

void ProtocolEngine::handleSessionRequest()
{
    const pb_size_t tag = in_.which_body;
    const bool cached = tag == kynoplan_gnss_v1_SecureMessage_revoke_enrollment_tag ||
                        tag == kynoplan_gnss_v1_SecureMessage_rotate_client_key_tag ||
                        tag == kynoplan_gnss_v1_SecureMessage_end_session_tag;
    if (cached && in_.request_id != 0) {
        if (const CacheEntry *e = findCached(in_.request_id, tag)) {
            sendSecureResult(e->code); // 8.7: repeated, not re-executed
            return;
        }
    }
    switch (tag) {
    case kynoplan_gnss_v1_SecureMessage_keep_alive_tag:
        if (!stream_.running()) // 3.6b: no Ack while STARTING or STREAMING, it would supersede a sample
            sendSecureResult(kynoplan_gnss_v1_ErrorCode_ERROR_NONE);
        return;
    case kynoplan_gnss_v1_SecureMessage_list_enrollments_tag: {
        startSecure(kynoplan_gnss_v1_SecureMessage_enrollments_tag);
        EnrollmentSlot slots[ENROLL_SLOT_COUNT];
        size_t n = store_.list(slots, ENROLL_SLOT_COUNT);
        kynoplan_gnss_v1_Enrollments &list = out_.body.enrollments;
        for (size_t i = 0; i < n && i < ENROLLMENTS_MAX; i++) {
            kynoplan_gnss_v1_EnrollmentInfo &info = list.enrollments[list.enrollments_count++];
            info.key_id.size = KEY_ID_BYTES;
            memcpy(info.key_id.bytes, slots[i].keyId, KEY_ID_BYTES);
            size_t labelLen = slots[i].labelLen <= LABEL_MAX_BYTES ? slots[i].labelLen : LABEL_MAX_BYTES;
            memcpy(info.label, slots[i].label, labelLen);
            info.label[labelLen] = '\0';
            info.enrolled_unix_s = slots[i].enrolledUnixS;
            info.is_caller = sameKeyId(slots[i].keyId, callerKeyId_);
        }
        crypto::secureWipe(slots, sizeof(slots));
        sendSecure();
        return;
    }
    case kynoplan_gnss_v1_SecureMessage_revoke_enrollment_tag: {
        bool ends = false;
        kynoplan_gnss_v1_ErrorCode code = revoke(ends);
        remember(in_.request_id, tag, code);
        sendSecureResult(code);
        if (ends)
            teardownSession(); // 6.5: own key, Ack first
        return;
    }
    case kynoplan_gnss_v1_SecureMessage_rotate_client_key_tag: {
        kynoplan_gnss_v1_ErrorCode code = rotate();
        remember(in_.request_id, tag, code);
        sendSecureResult(code);
        return;
    }
    case kynoplan_gnss_v1_SecureMessage_end_session_tag:
        remember(in_.request_id, tag, kynoplan_gnss_v1_ErrorCode_ERROR_NONE);
        sendSecureResult(kynoplan_gnss_v1_ErrorCode_ERROR_NONE);
        teardownSession();
        return;
    case kynoplan_gnss_v1_SecureMessage_start_stream_tag:
    case kynoplan_gnss_v1_SecureMessage_set_stream_rate_tag:
    case kynoplan_gnss_v1_SecureMessage_get_stream_status_tag:
    case kynoplan_gnss_v1_SecureMessage_stop_stream_tag:
        handleStream();
        return;
    default: // 12: a body this version does not know
        stage_ = RejectStage::BODY;
        sendSecureResult(kynoplan_gnss_v1_ErrorCode_ERROR_UNSUPPORTED_MESSAGE);
        return;
    }
}

kynoplan_gnss_v1_ErrorCode ProtocolEngine::revoke(bool &endsSession)
{
    const kynoplan_gnss_v1_RevokeEnrollment &r = in_.body.revoke_enrollment;
    EnrollResult res;
    if (r.revoke_all_others) {
        res = store_.revokeAllOthers(callerKeyId_);
    } else {
        if (r.key_id.size != KEY_ID_BYTES) {
            stage_ = RejectStage::FIELD_LENGTH;
            return kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED;
        }
        res = store_.revoke(r.key_id.bytes);
        endsSession = res == EnrollResult::OK && sameKeyId(r.key_id.bytes, callerKeyId_);
    }
    switch (res) {
    case EnrollResult::OK:
        return kynoplan_gnss_v1_ErrorCode_ERROR_NONE;
    case EnrollResult::ERROR_NOT_FOUND:
        stage_ = RejectStage::UNKNOWN_KEY;
        return kynoplan_gnss_v1_ErrorCode_ERROR_UNKNOWN_KEY;
    case EnrollResult::ERROR_STORAGE:
        return kynoplan_gnss_v1_ErrorCode_ERROR_STORAGE;
    default:
        return kynoplan_gnss_v1_ErrorCode_ERROR_INTERNAL;
    }
}

kynoplan_gnss_v1_ErrorCode ProtocolEngine::rotate()
{
    const kynoplan_gnss_v1_RotateClientKey &r = in_.body.rotate_client_key;
    if (r.new_client_public_key.size != PUBLIC_KEY_BYTES || r.new_key_signature.size != SIGNATURE_BYTES) {
        stage_ = RejectStage::FIELD_LENGTH;
        return kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED;
    }
    if (!crypto::p256PublicKeyValid(r.new_client_public_key.bytes, PUBLIC_KEY_BYTES)) {
        stage_ = RejectStage::VALIDATE_POINT;
        return kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED;
    }
    rotateMessage(store_.identityPublic(), callerPub_, r.new_client_public_key.bytes, th_, signed_);
    if (!crypto::ecdsaVerify(r.new_client_public_key.bytes, signed_, ROTATE_MESSAGE_BYTES, r.new_key_signature.bytes)) {
        stage_ = RejectStage::VERIFY_SIGNATURE;
        return kynoplan_gnss_v1_ErrorCode_ERROR_AUTH_FAILED;
    }
    uint8_t newId[KEY_ID_BYTES];
    shortKeyId(r.new_client_public_key.bytes, newId);
    switch (store_.rotate(callerKeyId_, r.new_client_public_key.bytes, newId)) {
    case EnrollResult::OK:
        memcpy(callerKeyId_, newId, KEY_ID_BYTES);
        memcpy(callerPub_, r.new_client_public_key.bytes, PUBLIC_KEY_BYTES);
        return kynoplan_gnss_v1_ErrorCode_ERROR_NONE;
    case EnrollResult::ERROR_KEY_ID_COLLISION:
        return kynoplan_gnss_v1_ErrorCode_ERROR_KEY_ID_COLLISION;
    case EnrollResult::ERROR_NOT_FOUND:
        return kynoplan_gnss_v1_ErrorCode_ERROR_UNKNOWN_KEY;
    case EnrollResult::ERROR_STORAGE:
        return kynoplan_gnss_v1_ErrorCode_ERROR_STORAGE;
    default:
        return kynoplan_gnss_v1_ErrorCode_ERROR_INTERNAL;
    }
}

// 9.1, 9.6: one StreamStatus or Error per request. StopStream and GetStreamStatus while STOPPED read the frozen status,
// so a retried StopStream needs no retransmit cache.
void ProtocolEngine::handleStream()
{
    const uint32_t mono = clock_.monotonicMs();
    const Availability avail = availability();
    kynoplan_gnss_v1_ErrorCode code = kynoplan_gnss_v1_ErrorCode_ERROR_NONE;
    switch (in_.which_body) {
    case kynoplan_gnss_v1_SecureMessage_start_stream_tag:
        code = stream_.start(in_.body.start_stream.requested_period_ms, avail, mono, stage_);
        break;
    case kynoplan_gnss_v1_SecureMessage_set_stream_rate_tag:
        code = stream_.setRate(in_.body.set_stream_rate.requested_period_ms, stage_);
        break;
    case kynoplan_gnss_v1_SecureMessage_stop_stream_tag:
        if (stream_.running()) {
            handOffSample(true); // 9.6: before STOPPED, whatever the queue holds
            if (!live_)
                return; // the hand-off exhausted the counter and ended the session
            stream_.stop(mono, avail);
        }
        break;
    default: // GetStreamStatus
        break;
    }
    if (code != kynoplan_gnss_v1_ErrorCode_ERROR_NONE) {
        sendSecureResult(code);
        return;
    }
    startSecure(kynoplan_gnss_v1_SecureMessage_stream_status_tag);
    stream_.fillStatus(mono, avail, out_.body.stream_status);
    sendSecure();
}

// 9.5/9.6: the pending sample is sealed here, so age_ms is taken at encryption and a device-side drop uses no counter.
void ProtocolEngine::handOffSample(bool ignoreQueue)
{
    if (!live_ || !stream_.hasPending() || !transport_.linkUp() || (!ignoreQueue && !transport_.queueEmpty()))
        return;
    out_ = kynoplan_gnss_v1_SecureMessage_init_zero; // request_id 0: a push
    out_.which_body = kynoplan_gnss_v1_SecureMessage_sample_tag;
    if (stream_.takePending(clock_.monotonicMs(), out_.body.sample) != Stream::Take::READY) {
        crypto::secureWipe(&out_, sizeof(out_));
        return;
    }
    if (sendSecure())
        stream_.sampleSent(); // otherwise it stays pending (no packet available) and is retried
}

void ProtocolEngine::startPlain(uint32_t requestId, pb_size_t tag)
{
    tx_ = kynoplan_gnss_v1_Frame_init_zero;
    tx_.protocol_version = PROTOCOL_VERSION;
    tx_.request_id = requestId;
    tx_.which_body = tag;
}

void ProtocolEngine::sendPlain()
{
    size_t len = 0;
    if (transport_.linkUp() && encodeFrame(tx_, buf_, sizeof(buf_), len))
        transport_.sendFrame(buf_, len);
    crypto::secureWipe(buf_, sizeof(buf_));
}

void ProtocolEngine::sendError(uint32_t requestId, kynoplan_gnss_v1_ErrorCode code, uint32_t retryAfterMs)
{
    startPlain(requestId, kynoplan_gnss_v1_Frame_error_tag);
    tx_.body.error.code = code;
    tx_.body.error.retry_after_ms = retryAfterMs;
    sendPlain();
}

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
