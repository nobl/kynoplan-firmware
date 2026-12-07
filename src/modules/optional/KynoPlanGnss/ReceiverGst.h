#pragma once

#include "mesh/Throttle.h"
#include <stddef.h>
#include <stdint.h>

// Airoha (AG3335/AG3352) GST output for the v1.1 receiver estimates (SPEC 4.3, 9.3): on only for the running power
// session, never saved, because a saved GST keeps printing without a fix.
namespace kynoplan
{

constexpr const char RECEIVER_GST_ON[] = "$PAIR062,8,1*37\r\n";
constexpr const char RECEIVER_GST_OFF[] = "$PAIR062,8,0*36\r\n";
constexpr const char RECEIVER_SAVE[] = "$PAIR513*3D\r\n";
constexpr const char RECEIVER_SAVE_ACK[] = "$PAIR001,513,0";
// PAIR001 results for PAIR062: 0 success, then the final refusals; 1 (still processing) keeps waiting.
constexpr const char *const RECEIVER_GST_ACKS[] = {"$PAIR001,062,0", "$PAIR001,062,2", "$PAIR001,062,3", "$PAIR001,062,4",
                                                   "$PAIR001,062,5"};
constexpr size_t RECEIVER_GST_ACK_COUNT = sizeof(RECEIVER_GST_ACKS) / sizeof(RECEIVER_GST_ACKS[0]);
constexpr uint32_t RECEIVER_GST_ACK_WAIT_MS = 500;
constexpr unsigned RECEIVER_GST_ATTEMPTS = 2; // a second try only when no answer came
constexpr uint32_t RECEIVER_SAVE_ACK_WAIT_MS = 1000;
constexpr uint32_t RECEIVER_GST_SETTLE_MS = 500; // from the receiver's power-up (or setup) to the GST command
constexpr uint32_t RECEIVER_GST_RETRY_MS = 5000; // one more pair after an unanswered one, this long after it

enum class GstAnswer : uint8_t { ACCEPTED, REFUSED, UNANSWERED };

// write(const char *line); awaitAny(const char *const *acks, size_t n, uint32_t waitMs, const char **matched) -> true
// when one of acks arrived. The first answer decides; a second command only when the first got none.
template <typename Write, typename AwaitAny> GstAnswer enableReceiverGst(Write &&write, AwaitAny &&awaitAny)
{
    for (unsigned attempt = 0; attempt < RECEIVER_GST_ATTEMPTS; attempt++) {
        write(RECEIVER_GST_ON);
        const char *matched = nullptr;
        if (awaitAny(RECEIVER_GST_ACKS, RECEIVER_GST_ACK_COUNT, RECEIVER_GST_ACK_WAIT_MS, &matched))
            return matched == RECEIVER_GST_ACKS[0] ? GstAnswer::ACCEPTED : GstAnswer::REFUSED;
    }
    return GstAnswer::UNANSWERED;
}

// GST of one receiver power session: due RECEIVER_GST_SETTLE_MS after arm(); an unanswered pair is due once more
// RECEIVER_GST_RETRY_MS later. Owned by the GPS thread (main loop).
struct ReceiverGstSession {
    bool pending = false;  // an enable is due at dueMs
    bool retried = false;  // this session's one retry is spent
    bool accepted = false; // the receiver acknowledged GST this session
    uint32_t dueMs = 0;

    // A new power session (wake or setup): GST is off until enabled again.
    void arm(uint32_t nowMs)
    {
        pending = true;
        retried = accepted = false;
        dueMs = nowMs + RECEIVER_GST_SETTLE_MS;
    }
    void clear() { pending = retried = accepted = false; }
    bool due(uint32_t nowMs) const { return pending && Throttle::deadlinePassedAt(nowMs, dueMs); }
    // The answer of the enable started at nowMs.
    void answered(GstAnswer a, uint32_t nowMs)
    {
        accepted = a == GstAnswer::ACCEPTED;
        pending = a == GstAnswer::UNANSWERED && !retried;
        if (pending) {
            retried = true;
            dueMs = nowMs + RECEIVER_GST_RETRY_MS;
        }
    }
};

// Saves the receiver's configuration with GST off, so a GST enabled earlier in this power session never persists.
// The save's own answer is awaited, so later PAIR062 answers are not confused with the setup's.
template <typename Write, typename AwaitAny> void saveReceiverConfigWithoutGst(Write &&write, AwaitAny &&awaitAny)
{
    write(RECEIVER_GST_OFF);
    write(RECEIVER_SAVE);
    const char *const saveAck[] = {RECEIVER_SAVE_ACK};
    const char *matched = nullptr;
    awaitAny(saveAck, 1, RECEIVER_SAVE_ACK_WAIT_MS, &matched);
}

} // namespace kynoplan
