#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include "FrameCodec.h"
#include "NmeaEpochAssembler.h"
#include "Platform.h"
#include "ProtocolConstants.h"
#include <stddef.h>
#include <stdint.h>

namespace kynoplan
{

// SPEC 9: one session's stream - samples from epochs, the one pending sample, StreamStatus; main loop, monotonic ms.
// Draws per new stream: random(4) stream_id (big-endian, redrawn while 0 or equal to the previous stream's id).
class Stream
{
  public:
    enum class Take : uint8_t {
        NONE,    // nothing pending
        EXPIRED, // the pending sample was older than 1500 ms: dropped and counted (9.3)
        READY,   // `out` holds the sample; it stays pending until sampleSent()
    };

    explicit Stream(Entropy &entropy) : entropy_(entropy) {}
    ~Stream();
    Stream(const Stream &) = delete;
    Stream &operator=(const Stream &) = delete;

    // Every epoch, with or without a session: receiver_state is known before a stream starts. While a stream runs,
    // every epoch completed after StartStream counts, and a selected one becomes the pending sample.
    void onEpoch(const GnssEpoch &e, Availability availability, uint32_t availableFields);
    // StartStream. ERROR_NONE = answer with fillStatus(). While running it is SetStreamRate (same stream_id, 9.1).
    kynoplan_gnss_v1_ErrorCode start(uint32_t periodMs, Availability availability, uint32_t nowMs, RejectStage &why);
    kynoplan_gnss_v1_ErrorCode setRate(uint32_t periodMs, RejectStage &why);
    // RECEIVER_SILENT heartbeat (9.3): produced when more than 3 s pass without an epoch or a heartbeat.
    void checkSilence(uint32_t nowMs, Availability availability);
    // An epoch completed at completeMs and still waiting for its GST: an epoch for the silence clock already.
    void onEpochHeld(uint32_t completeMs);
    // Hand-off: fills `out` (age_ms and dropped_total at this moment) or drops an expired sample.
    Take takePending(uint32_t nowMs, kynoplan_gnss_v1_StreamSample &out);
    void sampleSent();
    // A pending sample past its 9.3 expiry is dropped and counted now; ms until it expires (0 = due), while pending.
    void dropExpired(uint32_t nowMs);
    uint32_t msUntilExpiry(uint32_t nowMs) const;
    // StopStream while running, after the engine handed off the pending sample (9.6): a sample still pending counts as
    // dropped, then the status is frozen with state STOPPED.
    void stop(uint32_t nowMs, Availability availability);
    // Live while running, otherwise the frozen status, or {STOPPED, stream_id 0} if the session had no stream.
    void fillStatus(uint32_t nowMs, Availability availability, kynoplan_gnss_v1_StreamStatus &out) const;
    // Session end (5): the stream is interrupted without STOPPED, and the frozen status goes with the session.
    void endSession();

    kynoplan_gnss_v1_StreamState state() const { return state_; }
    bool running() const { return state_ != kynoplan_gnss_v1_StreamState_STREAM_STATE_STOPPED; }
    bool hasPending() const { return hasPending_; }
    // ms until the heartbeat is due (0 = due), meaningful while running.
    uint32_t msUntilSilence(uint32_t nowMs) const;

  private:
    kynoplan_gnss_v1_ReceiverState receiverState(uint32_t nowMs, Availability availability) const;
    void produce(kynoplan_gnss_v1_StreamSample &s);
    void fillLive(uint32_t nowMs, Availability availability, kynoplan_gnss_v1_StreamStatus &out) const;
    uint32_t medianIntervalMs() const;

    Entropy &entropy_;

    // The receiver, from every epoch (never reset by a session end)
    bool haveEpoch_ = false;
    bool lastEpochValid_ = false;
    uint32_t lastEpochMs_ = 0;      // deviceMsComplete of the last epoch
    uint32_t lastEpochCounter_ = 0; // NmeaEpochAssembler epochCounter of the last epoch

    // The stream of the current session
    kynoplan_gnss_v1_StreamState state_ = kynoplan_gnss_v1_StreamState_STREAM_STATE_STOPPED;
    uint32_t streamId_ = 0;
    uint32_t previousStreamId_ = 0; // a new stream never reuses the last id
    uint32_t periodMs_ = 0;
    uint32_t epochBase_ = 0; // epoch_counter = epochCounter - epochBase_
    bool baseKnown_ = false; // false: no epoch before StartStream, the first one sets the base
    uint32_t streamEpochCounter_ = 0;
    bool haveSelectedSecond_ = false; // a sample came from selectedSecond_ (above 1 Hz the rest of it is decimated)
    int64_t selectedSecond_ = 0;
    uint32_t silenceRefMs_ = 0; // StartStream, the last epoch of the stream or the last heartbeat
    uint32_t startMs_ = 0;      // StartStream; an epoch completed before it is never a stream epoch
    uint32_t seq_ = 0;          // last seq produced = produced_total
    uint32_t dropped_ = 0;
    uint32_t epochs_ = 0;
    uint32_t invalidEpochs_ = 0;
    uint32_t todRing_[MEDIAN_INTERVAL_EPOCHS] = {};
    size_t todCount_ = 0;
    size_t todNext_ = 0;

    bool hasPending_ = false;
    kynoplan_gnss_v1_StreamSample pending_ = kynoplan_gnss_v1_StreamSample_init_zero;

    bool frozen_ = false;
    kynoplan_gnss_v1_StreamStatus frozenStatus_ = kynoplan_gnss_v1_StreamStatus_init_zero;
};

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
