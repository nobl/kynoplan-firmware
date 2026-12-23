#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include <stddef.h>
#include <stdint.h>

namespace kynoplan
{

// Why an epoch was closed and emitted.
enum class GnssEpochClose : uint8_t { COMPLETE = 0, SUPERSEDED = 1, TIMEOUT = 2 };

// One receiver fix time, assembled from the GGA and RMC sentences that carry it. Fields mirror NMEA content only.
struct GnssEpoch {
    uint32_t epochCounter;      // 1 for the first emitted epoch, +1 per emitted epoch
    uint32_t utcTodMs;          // UTC time of day from the sentences (ms since 00:00:00)
    int64_t fixUtcMs;           // ms since the Unix epoch, meaningful only when hasDate; 23:59:60 is not distinguished
    uint32_t deviceMsFirstByte; // monotonic ms of the '$' of the epoch's first accepted sentence
    uint32_t deviceMsComplete;  // monotonic ms at which the epoch closed (SPEC 9.5), before any wait for its GST
    int32_t latE7;              // degrees * 1e7, valid when hasPosition
    int32_t lonE7;
    int32_t altMslCm;    // GGA altitude above mean sea level
    int32_t geoidSepCm;  // GGA geoid separation
    uint32_t speedMmS;   // RMC speed over ground
    uint16_t courseCdeg; // RMC course over ground, 0..35999
    uint16_t hdopX100;   // GGA HDOP * 100, saturated at 65535
    uint8_t ggaQuality;  // GGA fix quality 0..8, valid when hasGgaQuality (an empty field or a value above 8 is absent, 0)
    uint8_t satsUsed;    // GGA satellites used
    char rmcStatus;      // 'A' / 'V', 0 without RMC
    char rmcMode;        // NMEA 2.3+ mode indicator (A/D/E/N/...), 0 when absent
    // A measured fix (KynoPlan SPEC 9.3): GGA and RMC present, status 'A', quality 1..5, mode (if sent) not E/M/S/N.
    bool valid;
    bool hasGga;
    bool hasGgaQuality;
    bool hasRmc;
    bool hasDate;     // fixUtcMs is set: from this epoch's RMC if its status is A, else carried from one < 12 h earlier
    bool dateCarried; // hasDate, but the date came from an earlier epoch, not this epoch's RMC
    bool hasPosition;
    bool hasAltitude;
    bool hasGeoidSep;
    bool hasHdop;
    bool hasSats;
    bool hasSpeed;
    bool hasCourse;
    GnssEpochClose closeReason;
    // SPEC 9.3 (v1.1) receiver estimates in decimetres (1..100000), from a GST with this epoch's UTC time of day
    bool hasHAccuracy;
    bool hasVAccuracy;
    uint32_t hAccuracyDm;
    uint32_t vAccuracyDm;
};

// SPEC 9.3 (v1.1) GST metre fields to decimetres: an empty or unparsable field gives no value.
struct GstEstimate {
    bool hasH;
    bool hasV;
    uint32_t hDm;
    uint32_t vDm;
};
constexpr uint32_t ACCURACY_MIN_DM = 1;
constexpr uint32_t ACCURACY_MAX_DM = 100000;
// LatD, LonD, AltD as NMEA text (metres, any number of decimals); exact round half up, then limited to 1..100000.
GstEstimate gstEstimate(const char *latD, size_t latN, const char *lonD, size_t lonN, const char *altD, size_t altN);

struct NmeaEpochStats {
    uint32_t badSentences;     // checksum, malformed, overlong or truncated lines (all dropped)
    uint32_t checksumErrors;   // subset of badSentences
    uint32_t staleSentences;   // GGA/RMC for an epoch already emitted, or a duplicate within one epoch
    uint32_t untimedSentences; // well-formed GGA/RMC with an empty time field
    uint32_t queueOverflows;   // epochs dropped (oldest first) because the output queue was full
    uint32_t gstMatched;       // valid epochs that got the estimates of a same-UTC GST
    uint32_t gstMissed;        // valid epochs released without them while a GST was expected
};

// The epoch's whole UTC second: Unix seconds with a date, else seconds of the day.
int64_t epochUtcSecond(const GnssEpoch &epoch);
// Epochs on a UTC-second grid (1000 = every, 2000 = even seconds); periodMs rounds to whole seconds, minimum 1. The
// fraction is ignored: above 1 Hz every epoch of a selected second passes (Stream keeps the first).
bool selectForPeriod(const GnssEpoch &epoch, uint32_t periodMs);

// Byte-fed NMEA parser for GGA/RMC/GST (any talker) that emits one GnssEpoch per receiver fix time.
class NmeaEpochAssembler
{
  public:
    static constexpr size_t MAX_LINE = 96; // NMEA's 82 incl. "$" and CRLF, plus margin
    static constexpr size_t QUEUE_CAPACITY = 8;
    // Leaves room for GSA/GSV between GGA and RMC at 9600 baud and a late drain; well inside SPEC 9.3's 1500 ms expiry
    static constexpr uint32_t DEFAULT_TIMEOUT_MS = 700;
    // A valid epoch waits this long for its GST, judged at poll(): longer than the rest of the receiver's burst on the
    // wire, shorter than the GPS drain interval, so the wait never outlasts the next drain.
    static constexpr uint32_t GST_WAIT_MS = 100;
    // A stored GST matches an epoch only if stamped this close to the epoch's first byte (one UTC day apart never).
    static constexpr uint32_t GST_MATCH_WINDOW_MS = 2000;
    // After this many valid epochs in a row left without their GST, epochs stop waiting until a timed GST line returns.
    static constexpr uint8_t GST_MISSES_BEFORE_NO_WAIT = 3;
    static constexpr uint8_t MAX_GGA_QUALITY = 8;
    static constexpr int32_t MIN_DATE_YEAR = 2024; // RMC dates outside this window are receiver defaults, not dates
    static constexpr int32_t MAX_DATE_YEAR = 2079;

    explicit NmeaEpochAssembler(uint32_t epochTimeoutMs = DEFAULT_TIMEOUT_MS);

    // Never closes an epoch by timeout: bytes are stamped once per drain, so a late stamp is not a late sentence.
    void feed(char c, uint32_t monotonicMs);
    void feed(const char *data, size_t len, uint32_t monotonicMs);
    // Bytes were read past the line in progress (a receiver answer awaited): it is dropped, not continued.
    void dropPartialLine() { inLine = lineOverflow = false; }
    // Emits the pending epoch if its timeout has passed, and a valid epoch whose GST wait is over. Call it after each
    // drain, once the UART has been emptied.
    void poll(uint32_t nowMs);
    // True while the receiver prints GST (accepted this power session): valid epochs then wait up to GST_WAIT_MS for it.
    // False releases a waiting epoch at the next poll(). Kept across reset(); true after false waits again.
    void setGstExpected(bool expected)
    {
        if (expected && !gstExpected)
            gstMissStreak = 0;
        gstExpected = expected;
    }
    // A valid epoch is waiting for its GST: its deviceMsComplete in completeMs.
    bool heldEpochComplete(uint32_t &completeMs) const
    {
        completeMs = held.deviceMsComplete;
        return hasHeld;
    }

    size_t available() const { return queueCount; }
    bool pop(GnssEpoch &out);
    const NmeaEpochStats &stats() const { return counters; }
    void reset();

  private:
    struct Field {
        const char *p;
        size_t n;
    };

    void endLine(uint32_t nowMs);
    void processSentence(uint32_t nowMs);
    bool parseGga(const Field *f, size_t nf, GnssEpoch &s, uint32_t &tod, bool &hasTime);
    bool parseRmc(const Field *f, size_t nf, GnssEpoch &s, uint32_t &tod, bool &hasTime, int32_t &days, bool &hasDays);
    void mergeSentence(bool isGga, const GnssEpoch &s, uint32_t tod, bool hasDays, int32_t days, uint32_t nowMs);
    void emitPending(GnssEpochClose reason, uint32_t nowMs);
    void checkTimeout(uint32_t nowMs);
    void onGst(uint32_t tod, const GstEstimate &est);
    bool attachGst(GnssEpoch &e);
    void releaseHeld();
    void enqueue(const GnssEpoch &e);
    void badLine();

    uint32_t timeoutMs;
    bool gstExpected = false;
    uint8_t gstMissStreak = 0; // valid epochs in a row released without their GST

    bool hasGst = false; // the last GST sentence with a time
    uint32_t gstTod = 0;
    uint32_t gstMs = 0; // its '$' stamp
    GstEstimate gst = {};

    bool hasHeld = false; // a valid epoch waiting for its GST
    GnssEpoch held = {};

    char line[MAX_LINE];
    size_t lineLen = 0;
    bool inLine = false;
    bool lineOverflow = false;
    uint32_t lineStartMs = 0;

    bool hasPending = false;
    GnssEpoch pending = {};
    bool pendingHasRmcDate = false;
    int32_t pendingDays = 0;

    bool hasLastEmitted = false;
    uint32_t lastEmittedTod = 0;
    uint32_t emittedCount = 0;

    bool hasDateAnchor = false;
    int32_t anchorDays = 0;
    uint32_t anchorTod = 0;
    uint32_t anchorMs = 0; // deviceMsFirstByte of the status-A RMC epoch that set the date

    GnssEpoch queue[QUEUE_CAPACITY];
    size_t queueHead = 0;
    size_t queueCount = 0;

    NmeaEpochStats counters = {};
};

} // namespace kynoplan

#endif
