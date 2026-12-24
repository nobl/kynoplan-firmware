#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include "generated/kynoplan_gnss.pb.h"
#include <stddef.h>
#include <stdint.h>

// What ProtocolEngine needs from the device; the module glue implements these, tests fake them.
namespace kynoplan
{

typedef kynoplan_gnss_v1_Availability Availability;

struct Clock {
    virtual ~Clock() {}
    virtual uint32_t nowMs() = 0;       // Time::getMillis(); deadlines are compared with Throttle::deadlinePassedAt()
    virtual uint32_t monotonicMs() = 0; // (uint32_t)Time::getMillisMonotonic()
    virtual uint32_t unixTimeS() = 0;   // 0 if unknown
};

struct Entropy {
    virtual ~Entropy() {}
    virtual bool random(uint8_t *out, size_t n) = 0;                      // crypto::randomBytes
    virtual bool ephemeralKeyPair(uint8_t priv[32], uint8_t pub[65]) = 0; // crypto::p256GenerateKeyPair
};

// The two KynoPlan paths of one BLE connection (v1.2 3.1, 3.1a): port 300 over the PhoneAPI, or the own GATT service.
enum class Carrier : uint8_t { PORT300, GATT };

struct PhoneTransport {
    virtual ~PhoneTransport() {}
    // Where linkUp(), queueEmpty() and sendFrame() act from now on (3.11): the connection's latched path, or before the
    // latch the path of the frame being answered. latched: the connection just latched to c (or stays latched).
    virtual void useCarrier(Carrier c, bool latched)
    {
        (void)c;
        (void)latched;
    }
    virtual bool linkUp() = 0;     // BLE PhoneAPI connected and link generation unchanged
    virtual bool queueEmpty() = 0; // toPhoneQueue and the module's BLE side queue both empty
    // BLE-link-only path. True only if the frame is queued for the BLE link; false otherwise (the sample stays pending).
    virtual bool sendFrame(const uint8_t *frame, size_t len) = 0;
    virtual uint32_t nodeNum() = 0;
    // 6.4.3 hardware_id: MyNodeInfo.device_id[0..8]. False if device_id is shorter than 8 bytes (enrollment unavailable).
    virtual bool hardwareId(uint8_t out[8]) = 0;
};

struct DeviceStatus {
    virtual ~DeviceStatus() {}
    virtual Availability availability() = 0; // glue checks; engine health (begin()) overrides with UNSPECIFIED
};

enum class HapticCue : uint8_t { TICK, SHORT, LONG };

// A whole owner signal (6.2) as one driver-timed pattern: SUCCESS = SHORT at 0 and 300 ms, FAILURE = LONG at 0 and
// 1000 ms.
enum class HapticPattern : uint8_t { SUCCESS, FAILURE };

// Owner signals are haptic only (6.2): the X1 shows nothing on an LED.
struct SignalOutput {
    virtual ~SignalOutput() {}
    virtual void haptic(HapticCue cue) = 0;
    // Plays the whole pattern on the driver's own timing (the X1's DRV2605 sequencer). False = unsupported: the
    // player then times the pattern's cues itself through haptic().
    virtual bool pattern(HapticPattern) { return false; }
    // Ends a pattern that pattern() started (factory reset).
    virtual void stopPattern() {}
};

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
