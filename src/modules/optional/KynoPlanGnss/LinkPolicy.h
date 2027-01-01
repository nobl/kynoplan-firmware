#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include "LinkControl.h"
#include "ProtocolConstants.h"
#include <stdint.h>

// SPEC 3.4 release and handover, 7.1, 8.8 (reference kpgnss.BleLinkRelease): pure decisions on link events at their
// instants; the caller runs the returned actions in order. Deadline timers are [s, s + T).
namespace kynoplan
{

constexpr uint32_t IDLE_RELEASE_MS = 60000;    // Release (a): from the end of a session on this link
constexpr uint32_t RELEASE_WINDOW_MS = 120000; // Release (b): handover window from the HOLD's release
constexpr uint32_t ADMISSION_MS = 30000;       // in a window: ClientAuth deadline from CONNECTED

struct LinkAction {
    enum class Kind : uint8_t {
        CANCEL_TRANSACTION, // EnrollStatus{CANCELLED, RELEASED_BY_BUTTON}, plaintext push, request_id 0
        SESSION_ENDED,      // sealed SessionEnded{why} in the live session, then the session is torn down
        DROP_LINK,          // terminate the link without a frame (no Challenge, no Error)
        HOLD_IGNORED,       // the HOLD does nothing here
        HOLD_COMMITS,       // rule 1: the HOLD belongs to the established transaction, which commits it
    };
    enum class Why : uint8_t {
        HOLD_BEFORE_WAITING_FOR_HOLD,
        RELEASED_BY_BUTTON,
        IDLE,
        IDLE_RELEASE,
        ADMISSION_TIMEOUT,
        RELEASED_KEY_ID,
        RELEASED_PEER,
        NO_LINK,
        ENROLLMENT_TRANSACTION,
        STREAM_RUNNING,
    };
    Kind kind;
    Why why;
};

struct LinkActions {
    static constexpr uint8_t CAPACITY = 4;
    uint8_t count = 0;
    bool overflowed = false; // an action did not fit: the caller fails closed (drops the link)
    LinkAction items[CAPACITY] = {};

    void add(LinkAction::Kind kind, LinkAction::Why why)
    {
        if (count < CAPACITY)
            items[count++] = LinkAction{kind, why};
        else
            overflowed = true;
    }
};

enum class TxnState : uint8_t { NONE, CHALLENGED, WAITING_FOR_HOLD };

class LinkPolicy
{
  public:
    // Fires the due timers (window end, admission, idle release). Every other call applies it first.
    LinkActions advance(uint32_t nowMs);

    // CONNECTED (the link-up event, before any frame). `peer`: its resolved identity, unresolved if len 0.
    LinkActions connected(uint32_t nowMs, const PeerIdentity &peer);
    LinkActions disconnected(uint32_t nowMs);
    // A well-formed ClientHello; no actions = it proceeds under the 7.1 rules.
    LinkActions clientHello(uint32_t nowMs, const uint8_t keyId[KEY_ID_BYTES]);
    // A successful ClientAuth with the enrolled key keyId.
    LinkActions sessionEstablished(uint32_t nowMs, const uint8_t keyId[KEY_ID_BYTES]);
    // RotateClientKey succeeded in the live session: a HOLD releases the new key and the one the session began with.
    void sessionKeyRotated(const uint8_t newKeyId[KEY_ID_BYTES]);
    // The live session ended without a release: EndSession, own-key revoke, counter limit, 3 envelope failures, or the
    // idle timeout (idleTimeout: announced with SessionEnded{IDLE}). Arms the idle release.
    LinkActions sessionEnded(uint32_t nowMs, bool idleTimeout);
    // want_config_id or a ToRadio disconnect: session, stream and transaction end; the link, its admission deadline and
    // an armed idle release stay; the idle release is not armed.
    LinkActions configRestart(uint32_t nowMs);
    // A factory reset: session, stream and handover window end; nothing is armed (3.4 (a) lists its triggers
    // exhaustively). Time-free, so no timer fires before a queued frame.
    void factoryReset();
    // StartStream from STOPPED (running: STARTING/STREAMING) or StopStream in the live session.
    LinkActions stream(uint32_t nowMs, bool running);
    // The link's enrollment transaction. `generation` identifies it (a replacement changes it); candidateKeyId may be
    // null; NONE = no transaction or it ended.
    LinkActions transaction(uint32_t nowMs, TxnState state, const uint8_t *candidateKeyId, uint32_t generation);
    // A HOLD's press edge: snapshots the transaction for the precedence; call it at every press edge.
    LinkActions press(uint32_t nowMs);
    // What a HOLD acting now would do (3.4 precedence), after the due timers; decides nothing. At the tick: commit, cue
    // or stay silent.
    enum class HoldRule : uint8_t { COMMITS, STREAM_RUNNING, RELEASES, NO_LINK };
    HoldRule holdRule() const;
    // The HOLD's tick: remembers the connection. Letting go acts only while that link is still up (onTickLink()).
    void tick() { tickLink_ = link_.serial; }
    bool onTickLink() const { return link_.up && link_.serial == tickLink_; }
    // The HOLD acts: at the release of the press (a commit acts at the tick instead). peerAtHold: the link's identity
    // read from its bond now (unresolved if none).
    LinkActions hold(uint32_t nowMs, const PeerIdentity &peerAtHold);

    bool linkUp() const { return link_.up; }
    const uint8_t *sessionKeyId() const { return link_.up && link_.sessionLive ? link_.sessionKey : nullptr; }
    bool admitted() const { return link_.up && link_.admitted; }
    bool admissionArmed() const { return link_.up && link_.admissionArmed && !link_.admitted; }
    uint32_t admissionDeadlineMs() const { return link_.admissionDeadlineMs; }
    bool idleReleaseArmed() const { return link_.up && link_.idleArmed; }
    uint32_t idleReleaseAtMs() const { return link_.idleReleaseAtMs; }
    bool windowOpen() const { return windowOpen_; }
    uint32_t windowUntilMs() const { return windowUntilMs_; }
    const uint8_t *releasedKeyId() const { return windowOpen_ && releasedKeySet_ ? releasedKey_ : nullptr; }
    const PeerIdentity &releasedPeer() const { return releasedPeer_; }

  private:
    struct Link {
        bool up = false;
        uint32_t serial = 0; // tells connections apart; 0: no link
        bool sessionLive = false;
        uint8_t sessionKey[KEY_ID_BYTES] = {};
        bool rotated = false; // the session's key was rotated: startKey is the one it was established with
        uint8_t startKey[KEY_ID_BYTES] = {};
        bool stream = false;
        bool admitted = false;
        bool admissionArmed = false;
        uint32_t admissionDeadlineMs = 0;
        bool idleArmed = false;
        uint32_t idleReleaseAtMs = 0;
        TxnState txn = TxnState::NONE;
        uint32_t txnGeneration = 0;
        bool txnKeySet = false;
        uint8_t txnKey[KEY_ID_BYTES] = {};
    };
    struct PressEdge {
        bool seen = false;
        TxnState txn = TxnState::NONE;
        uint32_t txnGeneration = 0;
    };

    void expire(uint32_t nowMs, LinkActions &out);
    bool isReleasedKey(const uint8_t keyId[KEY_ID_BYTES]) const;

    Link link_;
    uint32_t lastSerial_ = 0;
    uint32_t tickLink_ = 0; // link_.serial at the last tick
    PressEdge edge_;
    bool windowOpen_ = false;
    uint32_t windowUntilMs_ = 0;
    bool releasedKeySet_ = false;
    uint8_t releasedKey_[KEY_ID_BYTES] = {};
    bool releasedStartKeySet_ = false; // a rotated session's original key, released with releasedKey_
    uint8_t releasedStartKey_[KEY_ID_BYTES] = {};
    PeerIdentity releasedPeer_;
};

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
