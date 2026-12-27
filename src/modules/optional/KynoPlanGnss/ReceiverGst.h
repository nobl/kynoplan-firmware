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
constexpr const char RECEIVER_SAVE_ACK[] = "$PAIR001,513,0";
// The answer to PAIR062, then its result: 0 success, 1 still processing (keeps waiting), 2..5 final refusals.
constexpr const char RECEIVER_GST_ACK_PREFIX[] = "$PAIR001,062,";
constexpr uint8_t RECEIVER_GST_ACK_PREFIX_LEN = sizeof(RECEIVER_GST_ACK_PREFIX) - 1;
constexpr uint32_t RECEIVER_GST_ACK_WAIT_MS = 500;
constexpr unsigned RECEIVER_GST_ATTEMPTS = 2; // a second command only when the first got no answer
constexpr uint32_t RECEIVER_SAVE_ACK_WAIT_MS = 1000;
constexpr uint32_t RECEIVER_GST_SETTLE_MS = 500;       // from the receiver's power-up (or setup's save) to the GST command
constexpr uint32_t RECEIVER_GST_RETRY_MS = 5000;       // from the first unanswered pair's start to the second pair
constexpr uint32_t RECEIVER_GST_SLOW_RETRY_MS = 30000; // between the starts of all later pairs, until one is answered

enum class GstAnswer : uint8_t { ACCEPTED, REFUSED, UNANSWERED };

// One power session's GST, non-blocking: service() sends, onByte() reads the answer from the GPS drain. Due
// RECEIVER_GST_SETTLE_MS after arm(); unanswered pairs repeat until an answer or clear(). GPS thread only.
struct ReceiverGstSession {
    bool pending = false;         // a pair is due at dueMs
    bool awaiting = false;        // a command is out; its answer window ends at dueMs
    bool earlyRetrySpent = false; // later retries are slow
    bool accepted = false;        // the receiver acknowledged GST this session
    GstAnswer last = GstAnswer::UNANSWERED;
    uint8_t sent = 0;  // commands of the current pair
    uint8_t ackAt = 0; // characters of the answer line matched; 0 outside one begun after the command
    char ackResult = 0;
    uint32_t dueMs = 0;
    uint32_t pairMs = 0; // when the current pair started

    // A new power session (wake or setup): GST is off until enabled again.
    void arm(uint32_t nowMs)
    {
        *this = ReceiverGstSession();
        pending = true;
        dueMs = nowMs + RECEIVER_GST_SETTLE_MS;
    }
    void clear() { *this = ReceiverGstSession(); }
    bool due(uint32_t nowMs) const { return pending && Throttle::deadlinePassedAt(nowMs, dueMs); }

    // Right after a drain that read every byte so far: sends a due command, or ends an answer window that ran out.
    template <typename Write> void service(Write &&write, uint32_t nowMs)
    {
        if (awaiting) {
            if (!Throttle::deadlinePassedAt(nowMs, dueMs))
                return;
            if (sent < RECEIVER_GST_ATTEMPTS)
                send(write, nowMs);
            else
                answered(GstAnswer::UNANSWERED);
            return;
        }
        if (!due(nowMs))
            return;
        pairMs = nowMs;
        sent = 0;
        send(write, nowMs);
    }

    // Every byte read from the receiver: only a line begun after the command can be its answer.
    void onByte(char c)
    {
        if (!awaiting || (ackAt == 0 && c != '$'))
            return;
        if (c == '$') {
            ackAt = 1;
        } else if (ackAt < RECEIVER_GST_ACK_PREFIX_LEN) {
            ackAt = c == RECEIVER_GST_ACK_PREFIX[ackAt] ? ackAt + 1 : 0;
        } else if (ackAt == RECEIVER_GST_ACK_PREFIX_LEN) {
            ackResult = c;
            ackAt++;
        } else {
            ackAt = 0;
            const bool ends = c == '*' || c == ',';
            if (ends && ackResult == '0')
                answered(GstAnswer::ACCEPTED);
            else if (ends && ackResult >= '2' && ackResult <= '5')
                answered(GstAnswer::REFUSED);
        }
    }

    // The pair started at pairMs ended with a.
    void answered(GstAnswer a)
    {
        awaiting = false;
        last = a;
        accepted = a == GstAnswer::ACCEPTED;
        pending = a == GstAnswer::UNANSWERED;
        if (pending) {
            dueMs = pairMs + (earlyRetrySpent ? RECEIVER_GST_SLOW_RETRY_MS : RECEIVER_GST_RETRY_MS);
            earlyRetrySpent = true;
        }
    }

  private:
    template <typename Write> void send(Write &&write, uint32_t nowMs)
    {
        write(RECEIVER_GST_ON);
        sent++;
        awaiting = true;
        ackAt = 0;
        dueMs = nowMs + RECEIVER_GST_ACK_WAIT_MS;
    }
};

} // namespace kynoplan
