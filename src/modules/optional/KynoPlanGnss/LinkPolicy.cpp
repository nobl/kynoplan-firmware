#if defined(KYNOPLAN_GNSS_STREAM)

#include "LinkPolicy.h"
#include "KpCrypto.h"
#include "mesh/Throttle.h"
#include <string.h>

namespace kynoplan
{

using Kind = LinkAction::Kind;
using Why = LinkAction::Why;

void LinkPolicy::expire(uint32_t nowMs, LinkActions &out)
{
    if (windowOpen_ && Throttle::deadlinePassedAt(nowMs, windowUntilMs_)) {
        windowOpen_ = false;
        releasedKeySet_ = false;
        releasedStartKeySet_ = false;
        crypto::secureWipe(&releasedPeer_, sizeof(releasedPeer_)); // the released IRK leaves RAM (BondIdentity.h)
    }
    if (!link_.up)
        return;
    // A link that connected inside a window keeps its admission deadline after the window ends.
    if (link_.admissionArmed && !link_.admitted && Throttle::deadlinePassedAt(nowMs, link_.admissionDeadlineMs)) {
        link_ = Link();
        out.add(Kind::DROP_LINK, Why::ADMISSION_TIMEOUT);
        return;
    }
    if (link_.idleArmed && Throttle::deadlinePassedAt(nowMs, link_.idleReleaseAtMs)) {
        link_ = Link();
        out.add(Kind::DROP_LINK, Why::IDLE_RELEASE);
    }
}

bool LinkPolicy::isReleasedKey(const uint8_t keyId[KEY_ID_BYTES]) const
{
    return windowOpen_ && ((releasedKeySet_ && memcmp(keyId, releasedKey_, KEY_ID_BYTES) == 0) ||
                           (releasedStartKeySet_ && memcmp(keyId, releasedStartKey_, KEY_ID_BYTES) == 0));
}

LinkActions LinkPolicy::advance(uint32_t nowMs)
{
    LinkActions out;
    expire(nowMs, out);
    return out;
}

LinkActions LinkPolicy::connected(uint32_t nowMs, const PeerIdentity &peer)
{
    LinkActions out;
    expire(nowMs, out);
    link_ = Link();
    if (windowOpen_ && peer.sameAs(releasedPeer_)) {
        out.add(Kind::DROP_LINK, Why::RELEASED_PEER);
        return out;
    }
    link_.up = true;
    link_.serial = ++lastSerial_;
    if (windowOpen_) {
        link_.admissionArmed = true;
        link_.admissionDeadlineMs = nowMs + ADMISSION_MS;
    }
    return out;
}

LinkActions LinkPolicy::disconnected(uint32_t nowMs)
{
    LinkActions out;
    expire(nowMs, out);
    link_ = Link();
    return out;
}

LinkActions LinkPolicy::clientHello(uint32_t nowMs, const uint8_t keyId[KEY_ID_BYTES])
{
    LinkActions out;
    expire(nowMs, out);
    if (link_.up && isReleasedKey(keyId)) {
        link_ = Link();
        out.add(Kind::DROP_LINK, Why::RELEASED_KEY_ID);
    }
    return out;
}

LinkActions LinkPolicy::sessionEstablished(uint32_t nowMs, const uint8_t keyId[KEY_ID_BYTES])
{
    LinkActions out;
    expire(nowMs, out);
    if (!link_.up)
        return out;
    link_.sessionLive = true;
    memcpy(link_.sessionKey, keyId, KEY_ID_BYTES);
    link_.rotated = false;
    link_.stream = false;
    link_.idleArmed = false;
    if (!isReleasedKey(keyId))
        link_.admitted = true;
    return out;
}

void LinkPolicy::sessionKeyRotated(const uint8_t newKeyId[KEY_ID_BYTES])
{
    if (!link_.up || !link_.sessionLive)
        return;
    if (!link_.rotated)
        memcpy(link_.startKey, link_.sessionKey, KEY_ID_BYTES);
    link_.rotated = true;
    memcpy(link_.sessionKey, newKeyId, KEY_ID_BYTES);
}

LinkActions LinkPolicy::sessionEnded(uint32_t nowMs, bool idleTimeout)
{
    LinkActions out;
    expire(nowMs, out);
    if (!link_.up || !link_.sessionLive)
        return out;
    if (idleTimeout)
        out.add(Kind::SESSION_ENDED, Why::IDLE);
    link_.sessionLive = false;
    link_.stream = false;
    link_.idleArmed = true;
    link_.idleReleaseAtMs = nowMs + IDLE_RELEASE_MS;
    return out;
}

LinkActions LinkPolicy::configRestart(uint32_t nowMs)
{
    LinkActions out;
    expire(nowMs, out);
    if (!link_.up)
        return out;
    link_.sessionLive = false;
    link_.stream = false;
    link_.txn = TxnState::NONE;
    link_.txnKeySet = false;
    return out;
}

void LinkPolicy::factoryReset()
{
    link_.sessionLive = false;
    memset(link_.sessionKey, 0, sizeof(link_.sessionKey));
    link_.stream = false;
    windowOpen_ = false; // the released identity (IRK included) leaves RAM now, not at the next expire()
    releasedKeySet_ = false;
    releasedStartKeySet_ = false;
    crypto::secureWipe(&releasedPeer_, sizeof(releasedPeer_));
}

LinkActions LinkPolicy::stream(uint32_t nowMs, bool running)
{
    LinkActions out;
    expire(nowMs, out);
    if (link_.up && link_.sessionLive)
        link_.stream = running;
    return out;
}

LinkActions LinkPolicy::transaction(uint32_t nowMs, TxnState state, const uint8_t *candidateKeyId, uint32_t generation)
{
    LinkActions out;
    expire(nowMs, out);
    if (!link_.up)
        return out;
    link_.txn = state;
    link_.txnGeneration = generation;
    link_.txnKeySet = state != TxnState::NONE && candidateKeyId != nullptr;
    if (link_.txnKeySet)
        memcpy(link_.txnKey, candidateKeyId, KEY_ID_BYTES);
    return out;
}

LinkActions LinkPolicy::press(uint32_t nowMs)
{
    LinkActions out;
    expire(nowMs, out);
    edge_.seen = true;
    edge_.txn = link_.up ? link_.txn : TxnState::NONE;
    edge_.txnGeneration = link_.txnGeneration;
    return out;
}

LinkPolicy::HoldRule LinkPolicy::holdRule() const
{
    // Rule 4: no link, nothing released, no window.
    if (!link_.up)
        return HoldRule::NO_LINK;
    // Rule 1, at the press edge: the same transaction was WAITING_FOR_HOLD then and still is.
    const PressEdge edge = edge_.seen ? edge_ : PressEdge{true, link_.txn, link_.txnGeneration};
    if (edge.txn == TxnState::WAITING_FOR_HOLD && link_.txn == TxnState::WAITING_FOR_HOLD &&
        edge.txnGeneration == link_.txnGeneration)
        return HoldRule::COMMITS;
    // Rule 2, when the HOLD would act; else rule 3.
    return link_.stream ? HoldRule::STREAM_RUNNING : HoldRule::RELEASES;
}

LinkActions LinkPolicy::hold(uint32_t nowMs, const PeerIdentity &peerAtHold)
{
    LinkActions out;
    expire(nowMs, out);
    const HoldRule rule = holdRule();
    edge_ = PressEdge();
    switch (rule) {
    case HoldRule::NO_LINK:
        out.add(Kind::HOLD_IGNORED, Why::NO_LINK);
        return out;
    case HoldRule::COMMITS:
        out.add(Kind::HOLD_COMMITS, Why::ENROLLMENT_TRANSACTION);
        return out;
    case HoldRule::STREAM_RUNNING:
        out.add(Kind::HOLD_IGNORED, Why::STREAM_RUNNING);
        return out;
    case HoldRule::RELEASES:
        break;
    }
    // Rule 3: CANCELLED, then SessionEnded, then the drop.
    if (link_.txn != TxnState::NONE)
        out.add(Kind::CANCEL_TRANSACTION, Why::HOLD_BEFORE_WAITING_FOR_HOLD);
    if (link_.sessionLive) {
        out.add(Kind::SESSION_ENDED, Why::RELEASED_BY_BUTTON);
        memcpy(releasedKey_, link_.sessionKey, KEY_ID_BYTES);
        releasedKeySet_ = true;
        releasedStartKeySet_ = link_.rotated;
        memcpy(releasedStartKey_, link_.startKey, KEY_ID_BYTES);
    } else if (link_.txn != TxnState::NONE && link_.txnKeySet) {
        memcpy(releasedKey_, link_.txnKey, KEY_ID_BYTES);
        releasedKeySet_ = true;
        releasedStartKeySet_ = false;
    } else {
        releasedKeySet_ = false;
        releasedStartKeySet_ = false;
    }
    releasedPeer_ = peerAtHold;
    windowOpen_ = true;
    windowUntilMs_ = nowMs + RELEASE_WINDOW_MS;
    link_ = Link();
    out.add(Kind::DROP_LINK, Why::RELEASED_BY_BUTTON);
    return out;
}

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
