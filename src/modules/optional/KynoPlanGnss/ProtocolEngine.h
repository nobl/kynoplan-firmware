#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include "ButtonArbiter.h"
#include "EnrollCooldown.h"
#include "EnrollTransaction.h"
#include "EnrollmentStore.h"
#include "FrameCodec.h"
#include "Handshake.h"
#include "Platform.h"
#include "ProtocolConstants.h"
#include "SecureChannel.h"
#include "Signals.h"
#include "Stream.h"
#include "Transcripts.h"
#include <stddef.h>
#include <stdint.h>

namespace kynoplan
{

// 4.3 X1 Capabilities for the given availability.
void fillCapabilities(Availability availability, kynoplan_gnss_v1_Capabilities &out);

// SPEC 3.6-3.8, 4-9, 12: pre-session requests, the BLE enrollment transaction with its HOLD (6.2-6.4), the throttled
// handshake, one session and its stream; main loop.
// Draws per ClientHello: random(4) session_id (big-endian, redrawn while 0 or live), random(16) nonce, ephemeralKeyPair().
// Draws per accepted EnrollBegin: random(4) transaction_id (big-endian, redrawn while 0), random(16) device_nonce; a
// refused Begin draws nothing.
class ProtocolEngine
{
  public:
    ProtocolEngine(EnrollmentStore &store, Clock &clock, Entropy &entropy, PhoneTransport &transport, DeviceStatus &status,
                   SignalOutput &signals);
    ~ProtocolEngine();
    ProtocolEngine(const ProtocolEngine &) = delete;
    ProtocolEngine &operator=(const ProtocolEngine &) = delete;

    // selfTest, store load, identity (generated through Entropy when MISSING, then checked). False = unhealthy: the
    // engine fails closed (availability UNSPECIFIED, handshake refused); poll() retries a READ_ERROR.
    bool begin();
    // One received frame of the BLE connection connGen, judged at its ingress instant atMs (10.4); a new connGen is a
    // new connection (throttles reset).
    void onFrame(const uint8_t *data, size_t len, uint32_t connGen, uint32_t atMs);
    // Every link event ends the session, the pending handshake and the enrollment transaction (nothing sent, not
    // counted). A new physical connection resets both per-connection Hello throttles; a config restart resets only the
    // failure count and keeps the 2 s spacing (3.4, 7.1, 7.4, v1.0.2); a close without either (a ToRadio disconnect) keeps
    // both.
    enum class LinkEvent : uint8_t { CLOSED, CONFIG_RESTART, NEW_CONNECTION };
    void onLinkEvent(LinkEvent ev);
    // One user button sample (ButtonThread, main loop) at its instant: the 3.4 HOLD precedence (ButtonArbiter). True =
    // the engine owns the button and nothing else may act on it: while a transaction is established, and a committing or
    // cancelling press until its release. A plain HOLD outside a transaction is never owned (stock shutdown stays).
    // The transaction deadline fires only up to a queued frame's ingress instant, as in poll() (10.4).
    bool onButton(bool pressed, uint32_t nowMs, bool frameQueued = false, uint32_t oldestIngressMs = 0);
    // 3.4 HOLD release: the link is dropped after CANCELLED (and SessionEnded) were queued. nullptr: no drop.
    void setLinkDrop(LinkDropHook *hook) { linkDrop_ = hook; }
    // One assembled epoch (GPS drain, main loop): produces or replaces the pending sample only; poll() hands it off.
    void onEpoch(const GnssEpoch &e)
    {
        applyFactoryReset();
        stream_.onEpoch(e, availability());
    }
    // Timers, store tick, haptic signals, heartbeat, sample hand-off (9.6: phone queue empty) and expiry; ms until the next
    // due time: at most 10000 idle, 250 while streaming, 20 (or the expiry, if nearer) while a sample is pending.
    // Deadline timers fire only up to a queued frame's ingress instant (10.4); nowMs is read before the mailbox is.
    uint32_t poll(uint32_t nowMs, bool frameQueued, uint32_t oldestIngressMs);
    // True from StartStream until StopStream or the session end (9.2: the receiver stays awake while streaming). The
    // glue kicks the GPS thread on its false -> true edge.
    bool wantsReceiverAwake() const { return stream_.running(); }

    Availability availability();
    bool sessionLive() const { return live_; }
    bool handshakePending() const { return pending_.active; }
    const Stream &stream() const { return stream_; }

#if defined(PIO_UNIT_TESTING)
    // A frame at the clock's instant and a poll with nothing queued (the suites without a mailbox).
    void onFrame(const uint8_t *data, size_t len, uint32_t connGen) { onFrame(data, len, connGen, clock_.nowMs()); }
    uint32_t poll() { return poll(clock_.nowMs(), false, 0); }
    uint32_t pendingSessionIdForTest() const { return pending_.active ? pending_.sessionId : 0; }
    uint32_t sessionIdForTest() const { return live_ ? channel_.sessionId() : 0; }
    uint32_t helloFailuresForTest() const { return helloFailures_; }
    RejectStage lastRejectStage() const { return stage_; }
    uint32_t clientVerifiesForTest() const { return clientVerifies_; }
    const uint8_t *lastVerifyKeyForTest() const { return lastVerifyKey_; }
    SecureChannel &channelForTest() { return channel_; }
    // Only the u32be(device_version_max) of transcript C (handshake.json handshake_version_range); the accepted
    // version range stays [PROTOCOL_VERSION_MIN, PROTOCOL_VERSION_MAX].
    void setDeviceVersionMaxForTest(uint32_t v) { deviceVersionMax_ = v; }
    // The 7.4 cooldown (failed Proofs record into it).
    EnrollCooldown &cooldownForTest() { return cooldown_; }
    const EnrollTransaction &transactionForTest() const { return txn_; }
#endif

  private:
    struct Pending {
        bool active;
        uint32_t sessionId;
        uint32_t expiresAtMs;
        uint32_t selectedVersion;
        uint8_t keyId[KEY_ID_BYTES];
        uint8_t clientNonce[NONCE_BYTES];
        uint8_t deviceNonce[NONCE_BYTES];
        uint8_t clientEphemeral[PUBLIC_KEY_BYTES];
        uint8_t ephemeralPriv[crypto::P256_SCALAR_LEN];
        uint8_t h[HELLO_TRANSCRIPT_BYTES];
        uint8_t c[CHALLENGE_TRANSCRIPT_BYTES];
        uint8_t deviceSig[SIGNATURE_BYTES];
    };
    struct CacheEntry {
        bool used;
        uint32_t requestId;
        pb_size_t requestTag;
        kynoplan_gnss_v1_ErrorCode code; // ERROR_NONE = the response was Ack
    };

    bool acceptsAuthRequests();
    // First main-loop entry after a factory reset latched: store RAM, session, stream and handshake end.
    void applyFactoryReset();
    // begin() again once due while unhealthy after a READ_ERROR load; ms until the next retry, SignalPlayer::IDLE if none.
    uint32_t retryLoad(uint32_t now);
    void newConnection(uint32_t connGen);
    void resetHelloThrottles();
    // Deadline timers due at now; the idle timeout seals SessionEnded{IDLE} before the teardown (8.8).
    void expireTimers(uint32_t now);
    void discardPending();
    void teardownSession();
    void countHandshakeFailure(uint32_t requestId, RejectStage stage);

    void handlePlain(uint32_t now);
    void handleHello(uint32_t now);
    void handleAuth(uint32_t now);
    void handleEnrollment(uint32_t now);
    // 6.4.2 step 6 beyond the lengths: presence, mode and point validation of EnrollBegin / EnrollProof.
    RejectStage enrollmentFieldsStage();
    // 6.2 step 1-2 (7.4 cooldown, mode precondition, replacement, draws, Challenge) and 6.2 step 3 / 6.4.1 (Proof).
    void handleBegin(uint32_t now);
    void handleProof(uint32_t now);
    // The 120 s deadline (10.4): CANCELLED{TIMEOUT} while the link is up.
    void expireTransaction(uint32_t now);
    // Plaintext push (request_id 0) EnrollStatus{CANCELLED, reason} of the live transaction, which then ends.
    void cancelTransaction(kynoplan_gnss_v1_CancelReason reason);
    // 3.4 rule 1: 6.3 re-check, durable write, success haptic, then EnrollResult (ENR-3).
    void commitHold(uint32_t now);
    // 3.4 rule 3: CANCELLED{RELEASED_BY_BUTTON}, SessionEnded{RELEASED_BY_BUTTON} if a session is live, then the drop.
    void releaseHold();
    // Push (request_id 0) EnrollResult{ok = false, error} of the live transaction, which then ends; plays FAILURE.
    void failHold(kynoplan_gnss_v1_ErrorCode code, uint32_t now);
    // Seals SessionEnded{reason} as the session's last envelope, then tears it down (8.8).
    void endSessionWith(kynoplan_gnss_v1_SessionEndReason reason);
    void handleSecure(uint32_t now);
    void handleSessionRequest();
    kynoplan_gnss_v1_ErrorCode revoke(bool &endsSession);
    kynoplan_gnss_v1_ErrorCode rotate();
    void handleStream();
    void handOffSample(bool ignoreQueue);
    void fillAuthorizationStatus(kynoplan_gnss_v1_AuthorizationStatus &out, uint32_t now);

    void startPlain(uint32_t requestId, pb_size_t tag);
    void sendPlain();
    void sendError(uint32_t requestId, kynoplan_gnss_v1_ErrorCode code, uint32_t retryAfterMs = 0);
    void startSecure(pb_size_t tag);
    bool sendSecure();
    void sendSecureResult(kynoplan_gnss_v1_ErrorCode code);
    const CacheEntry *findCached(uint32_t requestId, pb_size_t tag) const;
    void remember(uint32_t requestId, pb_size_t tag, kynoplan_gnss_v1_ErrorCode code);
    bool verifyClient(const uint8_t pub[PUBLIC_KEY_BYTES], const void *msg, size_t len, const uint8_t sig[SIGNATURE_BYTES]);

    EnrollmentStore &store_;
    Clock &clock_;
    Entropy &entropy_;
    PhoneTransport &transport_;
    DeviceStatus &status_;
    SignalPlayer signals_;
    Stream stream_;

    bool healthy_ = false;
    bool factoryResetSeen_ = false;
    EnrollCooldown cooldown_; // 7.4, RAM only
    EnrollTransaction txn_;   // 6.2: at most one, RAM only
    ButtonArbiter arbiter_;
    LinkDropHook *linkDrop_ = nullptr;
    // A READ_ERROR load is retried from poll(): first 1 s after it, each wait doubling up to 10 min.
    static constexpr uint32_t LOAD_RETRY_MIN_MS = 1000;
    static constexpr uint32_t LOAD_RETRY_MAX_MS = 600000;
    uint32_t loadRetryAtMs_ = 0;
    uint32_t loadRetryDelayMs_ = LOAD_RETRY_MIN_MS;
    uint32_t deviceVersionMax_ = PROTOCOL_VERSION_MAX;

    // Per-connection Hello throttles (7.4)
    bool haveConnGen_ = false;
    uint32_t connGen_ = 0;
    uint32_t helloFailures_ = 0;
    bool helloSpaced_ = false; // a Hello was challenged at helloAtMs_; cleared once the spacing has passed
    uint32_t helloAtMs_ = 0;

    Pending pending_ = {};

    // Live session
    SecureChannel channel_;
    bool live_ = false;
    uint32_t sessionExpiresAtMs_ = 0;
    uint8_t callerKeyId_[KEY_ID_BYTES] = {};
    uint8_t callerPub_[PUBLIC_KEY_BYTES] = {};
    uint8_t th_[crypto::SHA256_LEN] = {};
    CacheEntry cache_[RETRANSMIT_CACHE_ENTRIES] = {};
    size_t cacheNext_ = 0;

    // Member scratch: no per-frame stack or heap for nanopb structs.
    kynoplan_gnss_v1_Frame rx_ = kynoplan_gnss_v1_Frame_init_zero;
    kynoplan_gnss_v1_Frame tx_ = kynoplan_gnss_v1_Frame_init_zero;
    kynoplan_gnss_v1_SecureMessage in_ = kynoplan_gnss_v1_SecureMessage_init_zero;
    kynoplan_gnss_v1_SecureMessage out_ = kynoplan_gnss_v1_SecureMessage_init_zero;
    uint8_t buf_[MAX_FRAME_BYTES] = {};
    uint8_t signed_[AUTH_CLIENT_MESSAGE_BYTES] = {};

    RejectStage stage_ = RejectStage::NONE;
#if defined(PIO_UNIT_TESTING)
    uint32_t clientVerifies_ = 0;
    uint8_t lastVerifyKey_[PUBLIC_KEY_BYTES] = {};
#endif
};

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
