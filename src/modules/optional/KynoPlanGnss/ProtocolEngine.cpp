#if defined(KYNOPLAN_GNSS_STREAM)

#include "ProtocolEngine.h"
#include "configuration.h"
#include "mesh/Throttle.h"
#include <string.h>

namespace kynoplan
{

static_assert(AUTH_CLIENT_MESSAGE_BYTES >= AUTH_DEVICE_MESSAGE_BYTES && AUTH_CLIENT_MESSAGE_BYTES >= ROTATE_MESSAGE_BYTES,
              "signed-message scratch");
static_assert(AUTH_CLIENT_MESSAGE_BYTES >= ENROLL_CLIENT_MESSAGE_MAX_BYTES &&
                  AUTH_CLIENT_MESSAGE_BYTES >= ENROLL_DEVICE_MESSAGE_MAX_BYTES,
              "6.4.3: U and its signed messages fit the signed-message scratch");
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

#if KYNOPLAN_GNSS_DIAG
// The diagnostics name states, reasons and stages only; never a hardware id, U, IRK, key, label or address.
const char *actionName(LinkAction::Kind k)
{
    switch (k) {
    case LinkAction::Kind::CANCEL_TRANSACTION:
        return "cancel transaction";
    case LinkAction::Kind::SESSION_ENDED:
        return "session ended";
    case LinkAction::Kind::DROP_LINK:
        return "drop link";
    case LinkAction::Kind::HOLD_COMMITS:
        return "hold commits";
    default:
        return "hold ignored";
    }
}

const char *whyName(LinkAction::Why w)
{
    static const char *const names[] = {"hold before waiting_for_hold",
                                        "released by button",
                                        "idle",
                                        "idle release",
                                        "admission timeout",
                                        "released key_id",
                                        "released peer",
                                        "no link",
                                        "enrollment transaction",
                                        "stream running"};
    return (size_t)w < sizeof(names) / sizeof(names[0]) ? names[(size_t)w] : "?";
}

const char *txnStateName(TxnState s)
{
    return s == TxnState::WAITING_FOR_HOLD ? "waiting_for_hold" : s == TxnState::CHALLENGED ? "challenged" : "none";
}
#endif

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

void fillCapabilities(Availability availability, uint32_t availableFields, kynoplan_gnss_v1_Capabilities &c)
{
    c = kynoplan_gnss_v1_Capabilities_init_zero;
    c.protocol_version_min = PROTOCOL_VERSION_MIN;
    c.protocol_version_max = PROTOCOL_VERSION_MAX;
    copyUtf8(c.device_model, optstr(APP_ENV), DEVICE_MODEL_MAX_BYTES);
    copyUtf8(c.firmware_version, optstr(APP_VERSION), FIRMWARE_VERSION_MAX_BYTES);
    for (uint32_t p : SUPPORTED_PERIODS_MS)
        c.supported_period_ms[c.supported_period_ms_count++] = p;
    c.rate_effect = kynoplan_gnss_v1_RateEffect_RATE_EFFECT_DELIVERY_ONLY;
    c.available_fields = availableFields;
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
    loadRetryAtMs_ = clock_.nowMs() + loadRetryDelayMs_; // when poll() retries a READ_ERROR or identity write below
    selfTestOk_ = crypto::selfTest();
    if (!selfTestOk_)
        return false;
    LoadStatus st = store_.load();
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
    // A failed read or first identity write may be transient; CORRUPT and a newer format stay failed closed (no retry)
    // until a factory reset.
    const LoadStatus st = store_.lastLoadStatus();
    const bool identityWriteFailed = st == LoadStatus::MISSING && selfTestOk_ && !store_.hasIdentity() && store_.available();
    if (healthy_ || (st != LoadStatus::READ_ERROR && !identityWriteFailed) || EnrollmentStore::factoryResetLatched())
        return SignalPlayer::IDLE;
    if (Throttle::deadlinePassedAt(now, loadRetryAtMs_)) {
        loadRetryDelayMs_ = loadRetryDelayMs_ >= LOAD_RETRY_MAX_MS / 2 ? LOAD_RETRY_MAX_MS : loadRetryDelayMs_ * 2;
        if (begin())
            LOG_INFO("KynoPlan GNSS: enrollment store %s, module enabled", identityWriteFailed ? "written" : "readable again");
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

void ProtocolEngine::resetLatch()
{
    latched_ = false;
    latch_ = Carrier::PORT300;
    transport_.useCarrier(Carrier::PORT300, false);
}

// 3.11 unsubscribe: what a want_config ends on port 300; the spacing stays, and syncSession() arms the idle release.
void ProtocolEngine::unsubscribed(uint32_t at)
{
    teardownSession();
    discardPending();
    txn_.end();
    helloFailures_ = 0;
    syncSession(at);
    syncTransaction(at);
}

void ProtocolEngine::newConnection(uint32_t connGen, uint32_t now)
{
    teardownSession();
    discardPending();
    txn_.end(); // 3.4: the transaction ends with its link, nothing can be sent
    resetHelloThrottles();
    resetLatch();
    connGen_ = connGen;
    haveConnGen_ = true;
    if (!linkAnnounced_) { // a caller that reports no link events: the first frame is the link's CONNECTED
        linkDropped_ = false;
        connectLink(now);
    }
    linkAnnounced_ = false;
}

void ProtocolEngine::onLinkEvent(LinkEvent ev, uint32_t at)
{
#if KYNOPLAN_GNSS_DIAG
    LOG_DEBUG("KynoPlan GNSS: link event %s", ev == LinkEvent::NEW_CONNECTION   ? "connected"
                                              : ev == LinkEvent::DISCONNECTED   ? "disconnected"
                                              : ev == LinkEvent::CONFIG_RESTART ? "config restart"
                                              : ev == LinkEvent::CLOSED         ? "closed"
                                                                                : "kpTx unsubscribed");
#endif
    const bool restart = ev == LinkEvent::CONFIG_RESTART || ev == LinkEvent::CLOSED;
    if ((restart && gattLatched()) || (ev == LinkEvent::KPTX_UNSUBSCRIBED && !gattLatched()))
        return; // 3.11: Meshtastic's config restart does not reach a GATT session; an unsubscribe touches only that
    if (ev == LinkEvent::KPTX_UNSUBSCRIBED) {
        unsubscribed(at);
        return;
    }
    teardownSession();
    discardPending();
    txn_.end(); // 6.2 Cancellation: not counted; CANCELLED{CONFIG_RESTART} is a MAY and not sent
    if (ev == LinkEvent::CONFIG_RESTART)
        helloFailures_ = 0; // the 2 s Hello spacing is kept, measured from the last accepted Hello (3.4, 7.1)
    if (ev == LinkEvent::NEW_CONNECTION || ev == LinkEvent::DISCONNECTED)
        resetLatch();
    if (ev == LinkEvent::NEW_CONNECTION) {
        resetHelloThrottles();
        haveConnGen_ = false;
        linkAnnounced_ = true;
        linkDropped_ = false;
        connectLink(at); // before any frame of the link (3.4: the released peer is refused at CONNECTED)
    } else if (ev == LinkEvent::DISCONNECTED) {
        linkDropped_ = true; // nothing more of this connection is handled
        applyLink(policy_.disconnected(at));
    } else if (policy_.linkUp()) {
        applyLink(policy_.configRestart(at)); // the link stays up and the idle release is not armed (3.4 (a))
    }
}

void ProtocolEngine::connectLink(uint32_t at)
{
    PeerIdentity peer;
    if (!linkControl_ || !linkControl_->peerIdentityAtConnect(policy_.windowOpen() ? &policy_.releasedPeer() : nullptr, peer))
        peer = PeerIdentity(); // unresolvable (unbonded RPA, NO_PIN): the refusal is best effort
    const LinkActions a = policy_.connected(at, peer);
    crypto::secureWipe(&peer, sizeof(peer)); // may hold the released IRK; LinkPolicy keeps the only copy
    applyLink(a);
}

void ProtocolEngine::applyLink(const LinkActions &actions)
{
    for (uint8_t i = 0; i < actions.count; i++) {
        const LinkAction &a = actions.items[i];
#if KYNOPLAN_GNSS_DIAG
        LOG_DEBUG("KynoPlan GNSS: link %s (%s)", actionName(a.kind), whyName(a.why));
#endif
        switch (a.kind) {
        case LinkAction::Kind::CANCEL_TRANSACTION:
            if (txn_.active())
                cancelTransaction(kynoplan_gnss_v1_CancelReason_CANCEL_REASON_RELEASED_BY_BUTTON); // push, not counted
            break;
        case LinkAction::Kind::SESSION_ENDED:
            if (live_)
                endSessionWith(a.why == LinkAction::Why::IDLE
                                   ? kynoplan_gnss_v1_SessionEndReason_SESSION_END_REASON_IDLE
                                   : kynoplan_gnss_v1_SessionEndReason_SESSION_END_REASON_RELEASED_BY_BUTTON);
            break;
        case LinkAction::Kind::DROP_LINK:
            dropLink();
            break;
        case LinkAction::Kind::HOLD_IGNORED:
        case LinkAction::Kind::HOLD_COMMITS: // onButton() commits
            break;
        }
    }
    if (actions.overflowed) {
        LOG_ERROR("KynoPlan GNSS: link actions overflowed, dropping the link");
        dropLink(); // an action was lost: fail closed
    }
#if KYNOPLAN_GNSS_DIAG
    if (policy_.windowOpen() != diagWindowOpen_) {
        diagWindowOpen_ = policy_.windowOpen();
        if (diagWindowOpen_)
            LOG_DEBUG("KynoPlan GNSS: handover window open for %u ms, released key %s, released peer %s",
                      (unsigned)RELEASE_WINDOW_MS, policy_.releasedKeyId() ? "set" : "none",
                      policy_.releasedPeer().resolved() ? "set" : "none");
        else
            LOG_DEBUG("KynoPlan GNSS: handover window closed");
    }
#endif
}

// The link is logically gone at once (3.4): nothing more is sealed for it and its frames are discarded; the glue drops
// it physically (drain-then-drop).
void ProtocolEngine::dropLink()
{
    teardownSession();
    discardPending();
    txn_.end();
    linkDropped_ = true;
    if (linkControl_)
        linkControl_->requestDrop();
}

void ProtocolEngine::syncTransaction(uint32_t now)
{
    const TxnState state = txn_.established() ? TxnState::WAITING_FOR_HOLD
                           : txn_.active()    ? TxnState::CHALLENGED
                                              : TxnState::NONE;
    if (state == fedTxnState_ && (state == TxnState::NONE || txn_.generation() == fedTxnGeneration_))
        return; // no transaction then and now: an end's new generation changes nothing
#if KYNOPLAN_GNSS_DIAG
    if (state != fedTxnState_)
        LOG_DEBUG("KynoPlan GNSS: enrollment transaction %s -> %s", txnStateName(fedTxnState_), txnStateName(state));
#endif
    fedTxnState_ = state;
    fedTxnGeneration_ = txn_.generation();
    uint8_t candidate[KEY_ID_BYTES];
    if (state != TxnState::NONE)
        shortKeyId(txn_.clientPublicKey(), candidate);
    applyLink(policy_.transaction(now, state, state != TxnState::NONE ? candidate : nullptr, fedTxnGeneration_));
}

void ProtocolEngine::syncSession(uint32_t now)
{
    if (!live_ && policy_.sessionKeyId())
        applyLink(policy_.sessionEnded(now, false));
}

void ProtocolEngine::streamChanged(uint32_t now)
{
    applyLink(policy_.stream(now, live_ && stream_.running()));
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

void ProtocolEngine::endSessionWith(kynoplan_gnss_v1_SessionEndReason reason)
{
    out_ = kynoplan_gnss_v1_SecureMessage_init_zero; // request_id 0: a push, the session's last envelope
    out_.which_body = kynoplan_gnss_v1_SecureMessage_session_ended_tag;
    out_.body.session_ended.reason = reason;
    sendSecure();
    teardownSession();
}

void ProtocolEngine::expireTimers(uint32_t now)
{
    expireTransaction(now);
    (void)cooldown_.remainingMs(now); // ends an expired cooldown before its elapsed time can wrap (49.7 days)
    if (pending_.active && Throttle::deadlinePassedAt(now, pending_.expiresAtMs)) {
        helloFailures_++; // SPEC 5: an expired handshake counts as a failure
        discardPending();
    }
    if (live_ && Throttle::deadlinePassedAt(now, sessionExpiresAtMs_)) {
        // SESSION_ENDED{IDLE}: the one notice, then the teardown (8.8); the idle release counts from the deadline
        applyLink(policy_.sessionEnded(sessionExpiresAtMs_, true));
        if (live_)
            teardownSession(); // fails closed should LinkPolicy not track the session
    }
    if (helloSpaced_ && now - helloAtMs_ >= HELLO_MIN_INTERVAL_MS)
        helloSpaced_ = false;        // elapsed form: no idle time reads as a spacing still running (7.4)
    applyLink(policy_.advance(now)); // admission and idle release (3.4); the window's end
}

void ProtocolEngine::applyFactoryReset()
{
    if (factoryResetSeen_ || !EnrollmentStore::factoryResetLatched())
        return;
    factoryResetSeen_ = true; // the latch holds until reboot
#if KYNOPLAN_GNSS_DIAG
    LOG_DEBUG("KynoPlan GNSS: factory reset applied (transaction %d, session %d)", (int)txn_.active(), (int)live_);
#endif
    if (txn_.active())
        cancelTransaction(kynoplan_gnss_v1_CancelReason_CANCEL_REASON_FACTORY_RESET); // 6.5, while the link is up
    store_.applyFactoryReset();
    cooldown_.clear(); // 6.5
    teardownSession();
    policy_.factoryReset(); // before syncSession() sees the ended session: a reset never arms the idle release (3.4 (a))
    discardPending();
    signals_.stop();
}

// A deadline may fire only up to the instant of a frame still queued (wrap-safe min): that frame came first (10.4).
static uint32_t timerHorizon(uint32_t now, bool frameQueued, uint32_t oldestIngressMs)
{
    return frameQueued && !Throttle::deadlinePassedAt(oldestIngressMs, now) ? oldestIngressMs : now;
}

static bool holdCancels(const LinkActions &a)
{
    for (uint8_t i = 0; i < a.count; i++)
        if (a.items[i].kind == LinkAction::Kind::CANCEL_TRANSACTION)
            return true;
    return false;
}

void ProtocolEngine::holdTick(uint32_t now)
{
    applyLink(policy_.advance(now)); // a deadline due by now comes before the HOLD, also past a queued frame
    policy_.tick();
    const LinkPolicy::HoldRule rule = policy_.holdRule();
    if (rule == LinkPolicy::HoldRule::COMMITS && txn_.established()) {
        arbiter_.claimCommit();
        signals_.cue(HapticCue::TICK); // 6.2 step 5, before the durable write holds the loop
        commitHold(now);
    } else if (rule == LinkPolicy::HoldRule::RELEASES) {
        signals_.cue(HapticCue::TICK); // let go now: holdLetGo() releases, a longer press is the shutdown's
    }
}

bool ProtocolEngine::holdLetGo(uint32_t now)
{
    applyLink(policy_.advance(now));
    if (!policy_.onTickLink())
        return false;  // no link, or a phone that connected after the tick: not the one this HOLD was for
    PeerIdentity peer; // the released peer, read from the link's bond at the HOLD
    if (linkControl_ && !linkControl_->bondedIdentityNow(peer))
        peer = PeerIdentity();
    const LinkActions a = policy_.hold(now, peer);
    crypto::secureWipe(&peer, sizeof(peer)); // the bond's IRK: LinkPolicy keeps the released copy only
    const bool cancels = holdCancels(a) && txn_.active();
    applyLink(a); // rules 2 and 4 do nothing
    return cancels;
}

bool ProtocolEngine::onButton(bool pressed, uint32_t now, bool frameQueued, uint32_t oldestIngressMs)
{
    applyFactoryReset();
    // A press is judged after every deadline due at its instant (10.4), but never past a queued frame: a Proof that
    // arrived before the transaction deadline is still handled first.
    if (pressed || arbiter_.pressed())
        expireTimers(timerHorizon(now, frameQueued, oldestIngressMs));
    syncTransaction(now);
    const Gesture::Event ev = arbiter_.sample(pressed, now, txn_.established());
    if (arbiter_.letGo()) {
        const bool cancelled = holdLetGo(now);
        if (ev == Gesture::Event::PRESS)
            arbiter_.pressEdge(txn_.established()); // the next press sees the link as this HOLD left it
        else if (cancelled)
            arbiter_.claimRelease();
    }
    if (ev == Gesture::Event::PRESS)
        applyLink(policy_.press(now)); // the transaction rules use this edge (3.4: the HOLD follows establishment)
    else if (ev == Gesture::Event::TICK)
        holdTick(now);
    syncTransaction(now);
    syncSession(now);
    return arbiter_.owned();
}

void ProtocolEngine::expireTransaction(uint32_t now)
{
    if (txn_.expiredAt(now))
        cancelTransaction(kynoplan_gnss_v1_CancelReason_CANCEL_REASON_TIMEOUT);
}

void ProtocolEngine::cancelTransaction(kynoplan_gnss_v1_CancelReason reason)
{
#if KYNOPLAN_GNSS_DIAG
    LOG_DEBUG("KynoPlan GNSS: enrollment cancelled, reason %d", (int)reason);
#endif
    startPlain(0, kynoplan_gnss_v1_Frame_enroll_status_tag);
    tx_.body.enroll_status.transaction_id = txn_.id();
    tx_.body.enroll_status.state = kynoplan_gnss_v1_EnrollState_ENROLL_STATE_CANCELLED;
    tx_.body.enroll_status.reason = reason;
    sendPlain();
    txn_.end();
}

void ProtocolEngine::failHold(kynoplan_gnss_v1_ErrorCode code, uint32_t now)
{
#if KYNOPLAN_GNSS_DIAG
    LOG_DEBUG("KynoPlan GNSS: enrollment HOLD failed, error %d", (int)code);
#endif
    startPlain(0, kynoplan_gnss_v1_Frame_enroll_result_tag);
    tx_.body.enroll_result.transaction_id = txn_.id();
    tx_.body.enroll_result.error = code;
    txn_.end();
    signals_.play(Signal::FAILURE, now);
    sendPlain();
}

void ProtocolEngine::commitHold(uint32_t now)
{
    // 6.3 re-check at the HOLD (not counted): the candidate key enrolled meanwhile, or every slot used.
    uint8_t keyId[KEY_ID_BYTES];
    shortKeyId(txn_.clientPublicKey(), keyId);
    if (store_.find(keyId)) {
        failHold(kynoplan_gnss_v1_ErrorCode_ERROR_KEY_ID_COLLISION, now);
        return;
    }
    if (store_.slotsUsed() >= ENROLLMENT_SLOTS) {
        failHold(kynoplan_gnss_v1_ErrorCode_ERROR_SLOTS_FULL, now);
        return;
    }
    if (txn_.mode() == kynoplan_gnss_v1_EnrollmentMode_ENROLLMENT_MODE_INITIAL && store_.slotsUsed() != 0) {
        failHold(kynoplan_gnss_v1_ErrorCode_ERROR_ALREADY_ENROLLED, now);
        return;
    }
    EnrollmentSlot slot = {};
    memcpy(slot.clientPublicKey, txn_.clientPublicKey(), PUBLIC_KEY_BYTES);
    memcpy(slot.keyId, keyId, KEY_ID_BYTES);
    memcpy(slot.label, txn_.label(), txn_.labelLen());
    slot.labelLen = (uint8_t)txn_.labelLen();
    slot.flags = SLOT_FLAG_USED;
    slot.enrolledUnixS = clock_.unixTimeS();
    const EnrollResult res = store_.addSlot(slot, false); // atomic, flushed and read back before any signal or Result
    crypto::secureWipe(&slot, sizeof(slot));
    if (res != EnrollResult::OK) {
        failHold(res == EnrollResult::ERROR_KEY_ID_COLLISION ? kynoplan_gnss_v1_ErrorCode_ERROR_KEY_ID_COLLISION
                 : res == EnrollResult::ERROR_SLOTS_FULL     ? kynoplan_gnss_v1_ErrorCode_ERROR_SLOTS_FULL
                                                             : kynoplan_gnss_v1_ErrorCode_ERROR_STORAGE,
                 now);
        return;
    }
    cooldown_.clear(); // 7.4: a successful enrollment resets the counter and the cooldown
#if KYNOPLAN_GNSS_DIAG
    LOG_DEBUG("KynoPlan GNSS: enrollment committed, %u of %u slots", (unsigned)store_.slotsUsed(), (unsigned)ENROLLMENT_SLOTS);
#endif
    signals_.play(Signal::SUCCESS, now);
    startPlain(0, kynoplan_gnss_v1_Frame_enroll_result_tag);
    kynoplan_gnss_v1_EnrollResult &r = tx_.body.enroll_result;
    r.transaction_id = txn_.id();
    r.ok = true;
    r.key_id.size = KEY_ID_BYTES;
    memcpy(r.key_id.bytes, keyId, KEY_ID_BYTES);
    r.slots_used = (uint32_t)store_.slotsUsed();
    r.slots_total = ENROLLMENT_SLOTS;
    txn_.end();
    sendPlain();
}

uint32_t ProtocolEngine::poll(uint32_t now, bool frameQueued, uint32_t oldestIngressMs, bool judgeSilence)
{
    applyFactoryReset();
    const uint32_t retryIn = retryLoad(now);
    // A queued frame is judged at its arrival: no timer may fire past it first, LinkPolicy's included.
    const uint32_t horizon = timerHorizon(now, frameQueued, oldestIngressMs);
    expireTimers(horizon);
    store_.tick();
    uint32_t next = signals_.update(now);
    next = next < POLL_IDLE_MS ? next : POLL_IDLE_MS;
    next = retryIn < next ? retryIn : next;
    if (pending_.active) {
        uint32_t r = remainingUntil(now, pending_.expiresAtMs);
        next = r < next ? r : next;
    }
    if (txn_.active()) {
        uint32_t r = txn_.msUntilDeadline(now);
        next = r < next ? r : next;
    }
    if (live_) {
        uint32_t r = remainingUntil(now, sessionExpiresAtMs_);
        next = r < next ? r : next;
    }
    if (policy_.admissionArmed()) {
        uint32_t r = remainingUntil(now, policy_.admissionDeadlineMs());
        next = r < next ? r : next;
    }
    if (policy_.idleReleaseArmed()) {
        uint32_t r = remainingUntil(now, policy_.idleReleaseAtMs());
        next = r < next ? r : next;
    }
    if (policy_.windowOpen()) { // the released IRK is wiped at the window's end, not at the next idle poll
        uint32_t r = remainingUntil(now, policy_.windowUntilMs());
        next = r < next ? r : next;
    }
    if (live_ && stream_.running()) {
        const uint32_t mono = clock_.monotonicMs();
        if (judgeSilence)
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
    syncTransaction(horizon);
    syncSession(horizon); // a hand-off that exhausted the counter ended the session
    return next;
}

void ProtocolEngine::onFrame(const uint8_t *data, size_t len, uint32_t connGen, uint32_t now, Carrier carrier)
{
    applyFactoryReset();
    if (!haveConnGen_ || connGen != connGen_)
        newConnection(connGen, now);
    expireTimers(now);
    stage_ = RejectStage::NONE;
    if (linkDropped_) {
        stage_ = RejectStage::LINK_DOWN; // dropped or disconnected: nothing of this link is handled or answered (3.4)
        return;
    }
    transport_.useCarrier(latched_ ? latch_ : carrier, latched_);
    RejectStage why = RejectStage::NONE;
    if (!decodeFrame(data, len, rx_, why)) {
        stage_ = why;
        const pb_size_t body = why == RejectStage::DECODE ? peekFrameBodyTag(data, len) : 0;
        if (latched_ && carrier != latch_) {
            // the other path after the latch: dropped silently, no failure of the session (3.11)
        } else if (body == kynoplan_gnss_v1_Frame_secure_tag && live_) {
            channel_.countUndecodable(); // 8.4: dropped silently, a failure of the live session
            if (!channel_.active())
                teardownSession();
        } else {
            // An undecodable frame has no trustworthy request_id (3.6b).
            sendError(0, kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED);
        }
    } else if (latched_ && carrier != latch_) {
        // 6.4.2 step 5: no state change, not counted; a secure envelope's request id is unreadable here
        stage_ = RejectStage::TRANSPORT;
        sendError(rx_.which_body == kynoplan_gnss_v1_Frame_secure_tag ? 0 : rx_.request_id,
                  kynoplan_gnss_v1_ErrorCode_ERROR_TRANSPORT);
    } else {
        if (!latched_) { // the first frame that decodes, whatever its body and outcome
            latched_ = true;
            latch_ = carrier;
            transport_.useCarrier(carrier, true);
        }
        if (rx_.which_body == kynoplan_gnss_v1_Frame_secure_tag)
            handleSecure(now);
        else
            handlePlain(now, data, len);
    }
    crypto::secureWipe(&rx_, sizeof(rx_));
#if KYNOPLAN_GNSS_DIAG
    if (stage_ != RejectStage::NONE)
        LOG_DEBUG("KynoPlan GNSS: frame refused at %s", rejectStageName(stage_));
#endif
    syncTransaction(now);
    syncSession(now);
}

// 6.4.2: version (only GetCapabilities answers any version), then the body, then the 3.6 lengths, then the body's rules.
void ProtocolEngine::handlePlain(uint32_t now, const uint8_t *data, size_t len)
{
    const uint32_t rid = rx_.request_id;
    const pb_size_t body = rx_.which_body;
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
    if (!frameFieldLengthsValid(rx_) || !frameLabelsExact(rx_, data, len)) {
        stage_ = RejectStage::FIELD_LENGTH;
        sendError(rid, kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED);
        return;
    }
    switch (body) {
    case kynoplan_gnss_v1_Frame_get_capabilities_tag:
        startPlain(rid, kynoplan_gnss_v1_Frame_capabilities_tag);
        fillCapabilities(availability(), availableFields(), tx_.body.capabilities);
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
        handleEnrollment(now);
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

// 6.4.2 steps 6 and 7 for EnrollBegin and EnrollProof. An unhealthy engine or REBROADCAST_MODE refuses both with
// ERROR_UNAVAILABLE before the body's rules.
void ProtocolEngine::handleEnrollment(uint32_t now)
{
    const uint32_t rid = rx_.request_id;
    const RejectStage fields = enrollmentFieldsStage();
    if (fields != RejectStage::NONE) {
        stage_ = fields;
        sendError(rid, kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED);
        return;
    }
    if (!acceptsAuthRequests()) {
        stage_ = RejectStage::AVAILABILITY;
        sendError(rid, kynoplan_gnss_v1_ErrorCode_ERROR_UNAVAILABLE);
        return;
    }
    if (rx_.which_body == kynoplan_gnss_v1_Frame_enroll_begin_tag)
        handleBegin(now);
    else
        handleProof(now);
}

void ProtocolEngine::handleBegin(uint32_t now)
{
    const uint32_t rid = rx_.request_id;
    const kynoplan_gnss_v1_EnrollBegin &b = rx_.body.enroll_begin;
    uint8_t hwid[HARDWARE_ID_BYTES];
    if (!transport_.hardwareId(hwid)) { // a device_id shorter than 8 bytes cannot be bound into U (6.4.3)
        stage_ = RejectStage::AVAILABILITY;
        sendError(rid, kynoplan_gnss_v1_ErrorCode_ERROR_UNAVAILABLE);
        return;
    }
    // 6.2 step 1 order: the cooldown, then the mode precondition, then the replacement (a refused Begin keeps a live one).
    const uint32_t wait = cooldown_.remainingMs(now);
    if (wait) {
        stage_ = RejectStage::LOCKOUT;
        sendError(rid, kynoplan_gnss_v1_ErrorCode_ERROR_RATE_LIMITED, wait);
        return;
    }
    uint8_t keyId[KEY_ID_BYTES];
    shortKeyId(b.client_public_key.bytes, keyId);
    const size_t used = store_.slotsUsed();
    kynoplan_gnss_v1_ErrorCode refuse = kynoplan_gnss_v1_ErrorCode_ERROR_NONE;
    if (b.mode == kynoplan_gnss_v1_EnrollmentMode_ENROLLMENT_MODE_INITIAL) {
        if (used != 0)
            refuse = kynoplan_gnss_v1_ErrorCode_ERROR_ALREADY_ENROLLED;
    } else if (used == 0) {
        refuse = kynoplan_gnss_v1_ErrorCode_ERROR_NOT_ENROLLED;
    } else if (store_.find(keyId)) { // before SLOTS_FULL: a lost commit that filled the last slot reads as enrolled
        refuse = kynoplan_gnss_v1_ErrorCode_ERROR_KEY_ID_COLLISION;
    } else if (used >= ENROLLMENT_SLOTS) {
        refuse = kynoplan_gnss_v1_ErrorCode_ERROR_SLOTS_FULL;
    }
    if (refuse != kynoplan_gnss_v1_ErrorCode_ERROR_NONE) {
        stage_ = RejectStage::MODE_PRECONDITION;
        sendError(rid, refuse);
        return;
    }
    if (!transport_.linkUp()) { // the Challenge could not be sent: no draw or sign, a live transaction stays
        crypto::secureWipe(hwid, sizeof(hwid));
        stage_ = RejectStage::LINK_DOWN;
        return;
    }
    if (txn_.active()) // replacement, not counted: CANCELLED{REPLACED} for the old one before the new Challenge
        cancelTransaction(kynoplan_gnss_v1_CancelReason_CANCEL_REASON_REPLACED);

    uint32_t id = 0;
    for (int i = 0; i < SESSION_ID_DRAWS && id == 0; i++) {
        uint8_t d[4];
        if (!entropy_.random(d, sizeof(d)))
            break;
        id = (uint32_t)d[0] << 24 | (uint32_t)d[1] << 16 | (uint32_t)d[2] << 8 | d[3];
    }
    uint8_t deviceNonce[NONCE_BYTES];
    bool ok = id != 0 && entropy_.random(deviceNonce, sizeof(deviceNonce));
    if (ok) {
        const EnrollTransaction::Begin params{id,
                                              (uint8_t)b.mode,
                                              transport_.nodeNum(),
                                              hwid,
                                              b.client_public_key.bytes,
                                              b.client_nonce.bytes,
                                              deviceNonce,
                                              reinterpret_cast<const uint8_t *>(b.label),
                                              strnlen(b.label, LABEL_MAX_BYTES + 1),
                                              now};
        uint8_t priv[crypto::P256_SCALAR_LEN];
        ok = store_.copyIdentityPrivate(priv) && txn_.start(params, priv, store_.identityPublic(), signed_);
        crypto::secureWipe(priv, sizeof(priv));
    }
    crypto::secureWipe(hwid, sizeof(hwid));
    if (!ok) {
        stage_ = RejectStage::NONE;
        sendError(rid, kynoplan_gnss_v1_ErrorCode_ERROR_INTERNAL);
        return;
    }
    startPlain(rid, kynoplan_gnss_v1_Frame_enroll_challenge_tag);
    kynoplan_gnss_v1_EnrollChallenge &c = tx_.body.enroll_challenge;
    c.transaction_id = id;
    c.device_identity_key.size = PUBLIC_KEY_BYTES;
    memcpy(c.device_identity_key.bytes, store_.identityPublic(), PUBLIC_KEY_BYTES);
    c.device_nonce.size = NONCE_BYTES;
    memcpy(c.device_nonce.bytes, deviceNonce, NONCE_BYTES);
    c.node_num = transport_.nodeNum();
    c.slots_used = (uint32_t)used;
    c.slots_total = ENROLLMENT_SLOTS;
    c.device_signature.size = SIGNATURE_BYTES;
    memcpy(c.device_signature.bytes, txn_.deviceSignature(), SIGNATURE_BYTES);
    sendPlain();
}

// 6.4.1: a Proof naming no live transaction is EXPIRED, one for an established transaction BUSY (neither counted, no
// state change); a client signature that does not verify ends the transaction and is the only counted failure (7.4).
void ProtocolEngine::handleProof(uint32_t now)
{
    const uint32_t rid = rx_.request_id;
    const kynoplan_gnss_v1_EnrollProof &p = rx_.body.enroll_proof;
    if (!txn_.active() || p.transaction_id != txn_.id()) {
        stage_ = RejectStage::TRANSACTION;
        sendError(rid, kynoplan_gnss_v1_ErrorCode_ERROR_ENROLLMENT_EXPIRED);
        return;
    }
    if (txn_.established()) {
        stage_ = RejectStage::TRANSACTION;
        sendError(rid, kynoplan_gnss_v1_ErrorCode_ERROR_ENROLLMENT_BUSY);
        return;
    }
#if defined(PIO_UNIT_TESTING)
    clientVerifies_++;
    memcpy(lastVerifyKey_, txn_.clientPublicKey(), PUBLIC_KEY_BYTES);
#endif
    if (!txn_.proofVerifies(p.client_signature.bytes, signed_)) {
        stage_ = RejectStage::VERIFY_SIGNATURE;
        startPlain(rid, kynoplan_gnss_v1_Frame_enroll_result_tag);
        tx_.body.enroll_result.transaction_id = txn_.id();
        tx_.body.enroll_result.error = kynoplan_gnss_v1_ErrorCode_ERROR_AUTH_FAILED;
        txn_.end();
        cooldown_.recordFailure(now); // at the frame's instant (10.4)
        sendPlain();
        return;
    }
    txn_.establish();
    startPlain(rid, kynoplan_gnss_v1_Frame_enroll_status_tag);
    tx_.body.enroll_status.transaction_id = txn_.id();
    tx_.body.enroll_status.state = kynoplan_gnss_v1_EnrollState_ENROLL_STATE_WAITING_FOR_HOLD;
    sendPlain();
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
    s.node_num = transport_.nodeNum(); // v1.2 6.6: a GATT client needs no config download for a session
}

void ProtocolEngine::handleHello(uint32_t now)
{
    const uint32_t rid = rx_.request_id;
    const kynoplan_gnss_v1_ClientHello &hello = rx_.body.client_hello;
    if (hello.key_id.size != KEY_ID_BYTES || hello.client_ephemeral_key.size != PUBLIC_KEY_BYTES ||
        hello.client_nonce.size != NONCE_BYTES) {
        stage_ = RejectStage::FIELD_LENGTH;
        sendError(rid, kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED);
        return;
    }
    // 6.4.2 step 6, before the released-key exception (well-formed Hellos only) and the throttles.
    if (!crypto::p256PublicKeyValid(hello.client_ephemeral_key.bytes, PUBLIC_KEY_BYTES)) {
        stage_ = RejectStage::VALIDATE_POINT;
        sendError(rid, kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED);
        return;
    }
    // 7.1 exception for a well-formed Hello: the released key_id terminates the link, nothing answered, counted or spaced.
    applyLink(policy_.clientHello(now, hello.key_id.bytes));
    if (linkDropped_) {
        stage_ = RejectStage::LINK_DOWN;
        return;
    }
    if (!acceptsAuthRequests()) {
        stage_ = RejectStage::AVAILABILITY;
        sendError(rid, kynoplan_gnss_v1_ErrorCode_ERROR_UNAVAILABLE);
        return;
    }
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
    if (!transport_.linkUp()) { // the challenge could not be sent: no key generation or sign for it
        stage_ = RejectStage::LINK_DOWN;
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
    if (auth.client_signature.size != SIGNATURE_BYTES) { // 6.4.2 step 6 (presence) before step 7 (availability)
        stage_ = RejectStage::FIELD_LENGTH;
        sendError(rid, kynoplan_gnss_v1_ErrorCode_ERROR_MALFORMED);
        return;
    }
    if (!acceptsAuthRequests()) {
        stage_ = RejectStage::AVAILABILITY;
        sendError(rid, kynoplan_gnss_v1_ErrorCode_ERROR_UNAVAILABLE);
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
    const uint32_t sessionId = pending_.sessionId;
    const uint32_t version = pending_.selectedVersion;
    discardPending();
    startSession(sessionId, version, kC2d, kD2c, *slot, th, rid, now);
    crypto::secureWipe(kC2d, sizeof(kC2d));
    crypto::secureWipe(kD2c, sizeof(kD2c));
    crypto::secureWipe(th, sizeof(th));
}

void ProtocolEngine::startSession(uint32_t sessionId, uint32_t version, const uint8_t kC2d[crypto::AES128_KEY_LEN],
                                  const uint8_t kD2c[crypto::AES128_KEY_LEN], const EnrollmentSlot &slot,
                                  const uint8_t th[crypto::SHA256_LEN], uint32_t rid, uint32_t now)
{
    // The old session (if any) ends here; its stream is interrupted without a STOPPED status.
    teardownSession();
    if (!channel_.begin(sessionId, version, kC2d, kD2c)) {
        sendError(rid, kynoplan_gnss_v1_ErrorCode_ERROR_INTERNAL);
        return;
    }
    memcpy(callerKeyId_, slot.keyId, KEY_ID_BYTES);
    memcpy(callerPub_, slot.clientPublicKey, PUBLIC_KEY_BYTES);
    memcpy(th_, th, sizeof(th_));
    live_ = true;
    sessionExpiresAtMs_ = now + SESSION_TIMEOUT_MS;
    applyLink(policy_.sessionEstablished(now, slot.keyId)); // admits the link unless it is the released key (3.4)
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
    handleSessionRequest(now);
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

void ProtocolEngine::handleSessionRequest(uint32_t now)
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
        handleStream(now);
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
        policy_.sessionKeyRotated(newId); // a HOLD now releases both keys of this session (3.4 released key)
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
void ProtocolEngine::handleStream(uint32_t now)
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
            handOffSample(!gattLatched()); // 9.6: before STOPPED, whatever the queue holds; on GATT only if none in flight
            if (!live_)
                return; // the hand-off exhausted the counter and ended the session
            stream_.stop(mono, avail);
        }
        break;
    default: // GetStreamStatus
        break;
    }
    streamChanged(now); // 3.4 rule 2 is evaluated when the HOLD would act against this state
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

#if defined(PIO_UNIT_TESTING)
bool ProtocolEngine::establishSessionForTest(uint32_t sessionId, uint32_t version, const uint8_t kC2d[16], const uint8_t kD2c[16],
                                             const uint8_t keyId[KEY_ID_BYTES], uint32_t requestId, uint32_t connGen,
                                             uint32_t atMs)
{
    applyFactoryReset();
    if (!haveConnGen_ || connGen != connGen_) // as the ClientAuth frame it stands for
        newConnection(connGen, atMs);
    expireTimers(atMs);
    const EnrollmentSlot *slot = store_.find(keyId);
    if (linkDropped_ || !slot)
        return false;
    const uint8_t th[crypto::SHA256_LEN] = {};
    discardPending();
    startSession(sessionId, version, kC2d, kD2c, *slot, th, requestId, atMs);
    syncTransaction(atMs);
    syncSession(atMs);
    return live_;
}

void ProtocolEngine::setStreamForTest(bool running, uint32_t atMs)
{
    applyFactoryReset();
    expireTimers(atMs);
    const uint32_t mono = clock_.monotonicMs();
    if (running && live_ && !stream_.running())
        stream_.start(RECEIVER_NATIVE_PERIOD_MS, availability(), mono, stage_);
    else if (!running && stream_.running())
        stream_.stop(mono, availability());
    streamChanged(atMs);
}
#endif

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
