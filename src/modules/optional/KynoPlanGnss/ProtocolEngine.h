#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include "ButtonArbiter.h"
#include "EnrollCooldown.h"
#include "EnrollTransaction.h"
#include "EnrollmentStore.h"
#include "FrameCodec.h"
#include "Handshake.h"
#include "LinkControl.h"
#include "LinkPolicy.h"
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
    // both. atMs: the event's instant. LinkPolicy (3.4 release and handover window) sees NEW_CONNECTION as CONNECTED (the
    // released peer is refused here, before any frame of the link), CLOSED as the link's end, CONFIG_RESTART as a config
    // restart; a config restart or a frame after a CLOSED on the same connection brings the link back with its original
    // CONNECTED instant (a ToRadio disconnect keeps the physical link and its admission deadline).
    enum class LinkEvent : uint8_t { CLOSED, CONFIG_RESTART, NEW_CONNECTION };
    void onLinkEvent(LinkEvent ev, uint32_t atMs);
    // One user button sample (ButtonThread, main loop) at its instant. The press edge and the HOLD tick are LinkPolicy
    // events (3.4 precedence): rule 1 commits, rule 2 ignores, rule 3 releases (CANCELLED, SessionEnded, drop), rule 4
    // does nothing. True = the engine owns the button and nothing else may act on it: while a transaction is
    // established, and a committing or cancelling press until its release. A plain HOLD is never owned (stock shutdown
    // stays). The transaction deadline fires only up to a queued frame's ingress instant, as in poll() (10.4); the glue
    // handles the frames stamped at or before the sample first.
    bool onButton(bool pressed, uint32_t nowMs, bool frameQueued = false, uint32_t oldestIngressMs = 0);
    // The BLE link: peer identities for the handover window and the drop. nullptr: every peer unresolved, no drop.
    void setLinkControl(LinkControl *link) { linkControl_ = link; }
    // One assembled epoch (GPS drain, main loop): produces or replaces the pending sample only; poll() hands it off.
    void onEpoch(const GnssEpoch &e)
    {
        applyFactoryReset();
        stream_.onEpoch(e, availability());
    }
    // Timers (with the 3.4 admission and idle release), store tick, haptic signals, heartbeat, sample hand-off (9.6: phone
    // queue empty) and expiry; ms until the next due time: at most 10000 idle, 250 while streaming, 20 (or the expiry, if
    // nearer) while a sample is pending.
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
    // A frame and a link event at the clock's instant, and a poll with nothing queued (the suites without a mailbox).
    void onFrame(const uint8_t *data, size_t len, uint32_t connGen) { onFrame(data, len, connGen, clock_.nowMs()); }
    void onLinkEvent(LinkEvent ev) { onLinkEvent(ev, clock_.nowMs()); }
    uint32_t poll() { return poll(clock_.nowMs(), false, 0); }
    // A session with the given keys as a successful ClientAuth of the enrolled keyId at atMs would start it (the same
    // path: SessionEstablished at d2c counter 1, echoing requestId, and LinkPolicy's sessionEstablished). For synthetic
    // fixture keys no handshake can derive, on connection connGen as that frame's. False: no such slot, or the link was
    // dropped.
    bool establishSessionForTest(uint32_t sessionId, uint32_t version, const uint8_t kC2d[16], const uint8_t kD2c[16],
                                 const uint8_t keyId[KEY_ID_BYTES], uint32_t requestId, uint32_t connGen, uint32_t atMs);
    // StartStream (running) or StopStream accepted at atMs without their StreamStatus (the fixture's abstract stream
    // events); the same LinkPolicy feed as the frames'.
    void setStreamForTest(bool running, uint32_t atMs);
    // Forgets the release window (with the link down): for fixtures that model the enrollment state only.
    void forgetReleaseWindowForTest() { policy_ = LinkPolicy(); }
    const LinkPolicy &linkPolicyForTest() const { return policy_; }
    bool linkDroppedForTest() const { return linkDropped_; }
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
    // A frame of connection connGen the engine has not seen: its CONNECTED, unless onLinkEvent() announced it.
    void newConnection(uint32_t connGen, uint32_t now);
    void resetHelloThrottles();
    // Deadline timers due at now (with LinkPolicy's); the idle timeout seals SessionEnded{IDLE} before the teardown
    // (8.8), once: it is LinkPolicy's SESSION_ENDED action.
    void expireTimers(uint32_t now);

    // ---- 3.4 release and handover (LinkPolicy): every link event at its instant; the actions run in order.
    // CONNECTED of the current connection at `at` (the released peer is refused here).
    void connectLink(uint32_t at);
    // CANCEL_TRANSACTION (TICK, CANCELLED{RELEASED_BY_BUTTON} push), SESSION_ENDED (sealed, then the teardown),
    // DROP_LINK (silent teardown, then LinkControl::requestDrop()), in the order given.
    void applyLink(const LinkActions &actions);
    void dropLink();
    // The transaction's state and generation, when they changed since LinkPolicy last heard them.
    void syncTransaction(uint32_t now);
    // A session that ended without a release (EndSession, own-key revoke, counter limit, 3 failures): arms the idle
    // release. A factory reset clears LinkPolicy's session first, so it arms nothing (3.4 (a), contract #46).
    void syncSession(uint32_t now);
    // StartStream / StopStream accepted: the stream's running state for rule 2.
    void streamChanged(uint32_t now);
    // A successful ClientAuth: the session starts (SessionEstablished at d2c counter 1, echoing requestId).
    void startSession(uint32_t sessionId, uint32_t version, const uint8_t kC2d[crypto::AES128_KEY_LEN],
                      const uint8_t kD2c[crypto::AES128_KEY_LEN], const EnrollmentSlot &slot,
                      const uint8_t th[crypto::SHA256_LEN], uint32_t requestId, uint32_t now);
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
    // Push (request_id 0) EnrollResult{ok = false, error} of the live transaction, which then ends; plays FAILURE.
    void failHold(kynoplan_gnss_v1_ErrorCode code, uint32_t now);
    // Seals SessionEnded{reason} as the session's last envelope, then tears it down (8.8).
    void endSessionWith(kynoplan_gnss_v1_SessionEndReason reason);
    void handleSecure(uint32_t now);
    void handleSessionRequest(uint32_t now);
    kynoplan_gnss_v1_ErrorCode revoke(bool &endsSession);
    kynoplan_gnss_v1_ErrorCode rotate();
    void handleStream(uint32_t now);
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
    LinkPolicy policy_; // 3.4 release, handover window, idle release
    LinkControl *linkControl_ = nullptr;
    bool linkKnown_ = false;                // a connection was reported (announced or by its first frame)
    bool linkAnnounced_ = false;            // onLinkEvent(NEW_CONNECTION) reported the next connGen's CONNECTED
    bool linkDropped_ = false;              // LinkPolicy dropped the current connection: its frames are discarded
    uint32_t connectedAtMs_ = 0;            // the current connection's CONNECTED instant
    TxnState fedTxnState_ = TxnState::NONE; // what LinkPolicy last heard of the transaction
    uint32_t fedTxnGeneration_ = 0;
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
#if KYNOPLAN_GNSS_DIAG
    bool diagWindowOpen_ = false; // the handover window as last logged
#endif
#if defined(PIO_UNIT_TESTING)
    uint32_t clientVerifies_ = 0;
    uint8_t lastVerifyKey_[PUBLIC_KEY_BYTES] = {};
#endif
};

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
