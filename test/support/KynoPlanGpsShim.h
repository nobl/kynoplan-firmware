#pragma once
// The real GPS thread for the KynoPlan suites, driven step by step on a scripted serial port. GPS.h befriends the class
// by this name, so a suite with a GpsTestShim of its own must not include this header.
#include "gps/GPS.h"
#include <HardwareSerial.h>

class GpsTestShim : public GPS
{
  public:
    static void setSerial(HardwareSerial *serial) { _serial_gps = serial; }
    void prime()
    {
        gnssModel = GNSS_MODEL_MTK; // neither u-blox nor Airoha, and native has no standby pin: hard sleep, as the X1
        GPSInitFinished = true;
    }
    void primeAiroha()
    {
        gnssModel = GNSS_MODEL_AG3335; // the X1's receiver; preset, so setup() skips the probe
        detectedBaud = 0;              // not a probe result: setup() writes no probe cache file
        GPSInitFinished = true;
    }
    bool runSetup() { return setup(); }
    GnssModel_t probeAirohaStep()
    {
        currentStep = 3; // the probe's Airoha family step
        return probe(9600);
    }
    void power(GPSPowerState s) { setPowerState(s); }
    int32_t tick() { return runOnce(); }
    unsigned long scheduledInterval() const { return interval; }
    void scheduleIn(unsigned long ms) { setInterval(ms); }
    GPSPowerState state() const { return powerState; }
    uint32_t readerChars() const
    {
#ifndef TINYGPS_OPTION_NO_STATISTICS
        return reader.charsProcessed();
#else
        return 0;
#endif
    }
};
