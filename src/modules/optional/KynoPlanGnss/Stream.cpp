#if defined(KYNOPLAN_GNSS_STREAM)

#include "Stream.h"
#include "KpCrypto.h"
#include "mesh/Throttle.h"
#include <string.h>

namespace kynoplan
{

namespace
{
constexpr int STREAM_ID_DRAWS = 8;

bool supportedPeriod(uint32_t periodMs)
{
    for (uint32_t p : SUPPORTED_PERIODS_MS)
        if (p == periodMs)
            return true;
    return false; // 9.1: no rounding
}
} // namespace

Stream::~Stream()
{
    endSession();
}

kynoplan_gnss_v1_ReceiverState Stream::receiverState(uint32_t nowMs, Availability availability) const
{
    if (availability == kynoplan_gnss_v1_Availability_AVAILABILITY_NO_GNSS)
        return kynoplan_gnss_v1_ReceiverState_RECEIVER_STATE_OFF;
    if (!haveEpoch_)
        return kynoplan_gnss_v1_ReceiverState_RECEIVER_STATE_UNKNOWN;
    if (nowMs - lastEpochMs_ > RECEIVER_SILENT_MS)
        return kynoplan_gnss_v1_ReceiverState_RECEIVER_STATE_SILENT;
    return lastEpochValid_ ? kynoplan_gnss_v1_ReceiverState_RECEIVER_STATE_FIX
                           : kynoplan_gnss_v1_ReceiverState_RECEIVER_STATE_ACQUIRING;
}

void Stream::onEpoch(const GnssEpoch &e, Availability availability, uint32_t availableFields)
{
    const bool counterBack = haveEpoch_ && e.epochCounter - lastEpochCounter_ - 1 >= 0x80000000u; // not after the last
    // Completed before StartStream but released after it (held for its GST): the next epoch is the stream's next.
    const bool beforeStart = running() && streamEpochCounter_ == 0 && !Throttle::deadlinePassedAt(e.deviceMsComplete, startMs_);
    if (beforeStart) {
        epochBase_ = e.epochCounter;
        baseKnown_ = true;
    } else if (running() && !baseKnown_) { // no epoch seen before StartStream: this one is the stream's first
        epochBase_ = e.epochCounter - 1;
        baseKnown_ = true;
    } else if (running() && counterBack) { // the assembler restarted its count: the stream's epoch_counter continues
        epochBase_ = e.epochCounter - streamEpochCounter_ - 1;
    }
    haveEpoch_ = true;
    lastEpochValid_ = e.valid;
    lastEpochMs_ = e.deviceMsComplete;
    lastEpochCounter_ = e.epochCounter;
    const uint32_t counter = e.epochCounter - epochBase_;
    if (!running() || beforeStart || counter == 0 || counter >= 0x80000000u)
        return; // completed before StartStream: receiver state only

    epochs_++;
    if (!e.valid)
        invalidEpochs_++;
    streamEpochCounter_ = counter;
    if (Throttle::deadlinePassedAt(e.deviceMsComplete, silenceRefMs_))
        silenceRefMs_ = e.deviceMsComplete; // never back to before a heartbeat

    todRing_[todNext_] = e.utcTodMs;
    todNext_ = (todNext_ + 1) % MEDIAN_INTERVAL_EPOCHS;
    if (todCount_ < MEDIAN_INTERVAL_EPOCHS)
        todCount_++;
    if (!selectForPeriod(e, periodMs_))
        return; // 9.2: decimated, neither loss nor drop
    // 9.2 selects by UTC second: above 1 Hz the second's first epoch is its sample, the rest are decimated.
    const int64_t second = epochUtcSecond(e);
    if (haveSelectedSecond_ && second == selectedSecond_)
        return;
    haveSelectedSecond_ = true;
    selectedSecond_ = second;

    kynoplan_gnss_v1_StreamSample s = kynoplan_gnss_v1_StreamSample_init_zero;
    s.epoch_counter = counter;
    s.device_ms = e.deviceMsComplete;
    s.receiver_state = receiverState(e.deviceMsComplete, availability);
    s.has_fix_utc_ms = e.hasDate;
    s.fix_utc_ms = e.hasDate ? e.fixUtcMs : 0;
    // 9.3: NO_FIX may carry fix_utc_ms, sats_used, hdop_x100 and gga_quality, never position, altitude, speed or course.
    s.has_sats_used = e.hasSats;
    s.sats_used = e.satsUsed;
    s.has_hdop_x100 = e.hasHdop;
    s.hdop_x100 = e.hdopX100;
    s.has_gga_quality = e.hasGgaQuality;
    s.gga_quality = e.ggaQuality;
    if (e.valid) { // a measured fix always has its position (NmeaEpochAssembler)
        s.kind = kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NEW_FIX;
        s.has_lat_e7 = s.has_lon_e7 = true;
        s.lat_e7 = e.latE7;
        s.lon_e7 = e.lonE7;
        s.has_alt_msl_cm = e.hasAltitude;
        s.alt_msl_cm = e.altMslCm;
        s.has_geoid_sep_cm = e.hasGeoidSep;
        s.geoid_sep_cm = e.geoidSepCm;
        s.has_speed_mm_s = e.hasSpeed;
        s.speed_mm_s = e.speedMmS;
        s.has_course_cdeg = e.hasCourse;
        s.course_cdeg = e.courseCdeg;
        // 9.3 (v1.1): from a GST of this epoch's UTC (the assembler's match), never on NO_FIX
        s.has_h_accuracy_dm = e.hasHAccuracy && (availableFields & kynoplan_gnss_v1_SampleField_SAMPLE_FIELD_H_ACCURACY);
        s.h_accuracy_dm = s.has_h_accuracy_dm ? e.hAccuracyDm : 0;
        s.has_v_accuracy_dm = e.hasVAccuracy && (availableFields & kynoplan_gnss_v1_SampleField_SAMPLE_FIELD_V_ACCURACY);
        s.v_accuracy_dm = s.has_v_accuracy_dm ? e.vAccuracyDm : 0;
    } else {
        s.kind = kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_NO_FIX;
    }
    produce(s);
}

void Stream::produce(kynoplan_gnss_v1_StreamSample &s)
{
    s.stream_id = streamId_;
    s.seq = ++seq_; // 9.4: every produced sample, any kind
    if (hasPending_)
        dropped_++; // 9.6: superseded under backpressure
    pending_ = s;
    hasPending_ = true;
    state_ = kynoplan_gnss_v1_StreamState_STREAM_STATE_STREAMING;
}

void Stream::checkSilence(uint32_t nowMs, Availability availability)
{
    if (!running() || nowMs - silenceRefMs_ <= RECEIVER_SILENT_MS)
        return;
    kynoplan_gnss_v1_StreamSample s = kynoplan_gnss_v1_StreamSample_init_zero;
    s.kind = kynoplan_gnss_v1_SampleKind_SAMPLE_KIND_RECEIVER_SILENT;
    s.epoch_counter = streamEpochCounter_;
    s.device_ms = nowMs;
    s.receiver_state = availability == kynoplan_gnss_v1_Availability_AVAILABILITY_NO_GNSS
                           ? kynoplan_gnss_v1_ReceiverState_RECEIVER_STATE_OFF
                           : kynoplan_gnss_v1_ReceiverState_RECEIVER_STATE_SILENT;
    silenceRefMs_ = nowMs;
    produce(s);
}

void Stream::onEpochHeld(uint32_t completeMs)
{
    if (running() && Throttle::deadlinePassedAt(completeMs, silenceRefMs_))
        silenceRefMs_ = completeMs; // as onEpoch(): never back to before StartStream or a heartbeat
}

uint32_t Stream::msUntilSilence(uint32_t nowMs) const
{
    const uint32_t elapsed = nowMs - silenceRefMs_;
    return elapsed > RECEIVER_SILENT_MS ? 0 : RECEIVER_SILENT_MS + 1 - elapsed;
}

kynoplan_gnss_v1_ErrorCode Stream::start(uint32_t periodMs, Availability availability, uint32_t nowMs, RejectStage &why)
{
    if (running())
        return setRate(periodMs, why);
    if (!supportedPeriod(periodMs))
        return kynoplan_gnss_v1_ErrorCode_ERROR_RATE_UNSUPPORTED;
    if (availability != kynoplan_gnss_v1_Availability_AVAILABILITY_AVAILABLE) {
        why = RejectStage::AVAILABILITY;
        return kynoplan_gnss_v1_ErrorCode_ERROR_UNAVAILABLE;
    }
    uint32_t id = 0;
    bool ok = false;
    for (int i = 0; i < STREAM_ID_DRAWS && !ok; i++) {
        uint8_t b[4];
        if (!entropy_.random(b, sizeof(b)))
            break;
        id = (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3];
        ok = id != 0 && id != previousStreamId_;
    }
    if (!ok)
        return kynoplan_gnss_v1_ErrorCode_ERROR_INTERNAL;

    endSession(); // a fresh stream: counters, ring and pending sample cleared
    streamId_ = previousStreamId_ = id;
    periodMs_ = periodMs;
    epochBase_ = lastEpochCounter_;
    baseKnown_ = haveEpoch_;
    haveSelectedSecond_ = false;
    silenceRefMs_ = startMs_ = nowMs;
    state_ = kynoplan_gnss_v1_StreamState_STREAM_STATE_STARTING;
    return kynoplan_gnss_v1_ErrorCode_ERROR_NONE;
}

kynoplan_gnss_v1_ErrorCode Stream::setRate(uint32_t periodMs, RejectStage &why)
{
    if (!running()) {
        why = RejectStage::STREAM_STATE;
        return kynoplan_gnss_v1_ErrorCode_ERROR_UNSUPPORTED_MESSAGE;
    }
    if (!supportedPeriod(periodMs))
        return kynoplan_gnss_v1_ErrorCode_ERROR_RATE_UNSUPPORTED;
    periodMs_ = periodMs; // from the next epoch on
    return kynoplan_gnss_v1_ErrorCode_ERROR_NONE;
}

Stream::Take Stream::takePending(uint32_t nowMs, kynoplan_gnss_v1_StreamSample &out)
{
    if (!hasPending_)
        return Take::NONE;
    const uint32_t age = nowMs - pending_.device_ms;
    if (age > SAMPLE_EXPIRY_MS) {
        hasPending_ = false;
        dropped_++;
        return Take::EXPIRED;
    }
    out = pending_;
    out.age_ms = age;
    out.dropped_total = dropped_;
    return Take::READY;
}

void Stream::sampleSent()
{
    hasPending_ = false;
}

void Stream::dropExpired(uint32_t nowMs)
{
    if (hasPending_ && nowMs - pending_.device_ms > SAMPLE_EXPIRY_MS) {
        hasPending_ = false;
        dropped_++;
    }
}

uint32_t Stream::msUntilExpiry(uint32_t nowMs) const
{
    const uint32_t age = nowMs - pending_.device_ms;
    return age > SAMPLE_EXPIRY_MS ? 0 : SAMPLE_EXPIRY_MS + 1 - age;
}

void Stream::stop(uint32_t nowMs, Availability availability)
{
    if (!running())
        return;
    if (hasPending_) { // the hand-off failed: lost on the device, so counted (STOPPED stays consistent)
        hasPending_ = false;
        dropped_++;
    }
    fillLive(nowMs, availability, frozenStatus_);
    frozenStatus_.state = kynoplan_gnss_v1_StreamState_STREAM_STATE_STOPPED;
    frozen_ = true;
    state_ = kynoplan_gnss_v1_StreamState_STREAM_STATE_STOPPED;
}

void Stream::fillLive(uint32_t nowMs, Availability availability, kynoplan_gnss_v1_StreamStatus &out) const
{
    out = kynoplan_gnss_v1_StreamStatus_init_zero;
    out.state = state_;
    out.stream_id = streamId_;
    out.requested_period_ms = periodMs_;
    out.accepted_period_ms = periodMs_;
    out.rate_effect = kynoplan_gnss_v1_RateEffect_RATE_EFFECT_DELIVERY_ONLY;
    out.last_seq = seq_;
    out.produced_total = seq_;
    out.dropped_total = dropped_;
    out.epochs_total = epochs_;
    out.invalid_epochs_total = invalidEpochs_;
    out.measured_epoch_interval_ms = medianIntervalMs();
    out.receiver_state = receiverState(nowMs, availability);
    out.availability = availability;
}

void Stream::fillStatus(uint32_t nowMs, Availability availability, kynoplan_gnss_v1_StreamStatus &out) const
{
    if (running()) {
        fillLive(nowMs, availability, out);
    } else if (frozen_) {
        out = frozenStatus_; // 9.1: identical in every field, nothing re-measured
    } else {
        out = kynoplan_gnss_v1_StreamStatus_init_zero; // 9.1: the session has had no stream
        out.availability = availability;
    }
}

uint32_t Stream::medianIntervalMs() const
{
    if (todCount_ < 2)
        return 0;
    uint32_t d[MEDIAN_INTERVAL_EPOCHS - 1];
    const size_t n = todCount_ - 1;
    size_t at = (todNext_ + MEDIAN_INTERVAL_EPOCHS - todCount_) % MEDIAN_INTERVAL_EPOCHS;
    for (size_t i = 0; i < n; i++) {
        const size_t next = (at + 1) % MEDIAN_INTERVAL_EPOCHS;
        d[i] = (todRing_[next] + MS_PER_DAY - todRing_[at]) % MS_PER_DAY; // midnight: 23:59:59.000 -> 00:00:00.000 = 1000
        at = next;
    }
    for (size_t i = 1; i < n; i++) { // insertion sort, at most 14 entries
        const uint32_t v = d[i];
        size_t j = i;
        for (; j > 0 && d[j - 1] > v; j--)
            d[j] = d[j - 1];
        d[j] = v;
    }
    return n % 2 ? d[n / 2] : (uint32_t)(((uint64_t)d[n / 2 - 1] + d[n / 2]) / 2);
}

void Stream::endSession()
{
    state_ = kynoplan_gnss_v1_StreamState_STREAM_STATE_STOPPED;
    streamId_ = 0;
    periodMs_ = 0;
    epochBase_ = 0;
    baseKnown_ = false;
    streamEpochCounter_ = 0;
    silenceRefMs_ = 0;
    startMs_ = 0;
    seq_ = 0;
    dropped_ = 0;
    epochs_ = 0;
    invalidEpochs_ = 0;
    memset(todRing_, 0, sizeof(todRing_));
    todCount_ = 0;
    todNext_ = 0;
    hasPending_ = false;
    crypto::secureWipe(&pending_, sizeof(pending_)); // a position
    frozen_ = false;
    crypto::secureWipe(&frozenStatus_, sizeof(frozenStatus_));
}

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
