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
    virtual uint32_t uptimeS() = 0;     // EnrollmentStore::load()/tick() argument, unused since store VERSION 2
    virtual uint32_t unixTimeS() = 0;   // 0 if unknown
};

struct Entropy {
    virtual ~Entropy() {}
    virtual bool random(uint8_t *out, size_t n) = 0;                      // crypto::randomBytes
    virtual bool ephemeralKeyPair(uint8_t priv[32], uint8_t pub[65]) = 0; // crypto::p256GenerateKeyPair
};

struct PhoneTransport {
    virtual ~PhoneTransport() {}
    virtual bool linkUp() = 0;     // BLE PhoneAPI connected and link generation unchanged
    virtual bool queueEmpty() = 0; // toPhoneQueue and the module's BLE side queue both empty
    // BLE-link-only path. True only if the frame is queued for the BLE link; false otherwise (the sample stays pending).
    virtual bool sendFrame(const uint8_t *frame, size_t len) = 0;
    virtual uint32_t nodeNum() = 0;
    // 6.4.3 hardware_id: MyNodeInfo.device_id[0..8]. False if device_id is shorter than 8 bytes (enrollment unavailable).
    virtual bool hardwareId(uint8_t out[8]) = 0;
};

// Terminates the current BLE link (3.4 HOLD release). Placeholder for LinkControl::requestDrop() (S5b, S6).
struct LinkDropHook {
    virtual ~LinkDropHook() {}
    virtual void requestDrop() = 0;
};

struct DeviceStatus {
    virtual ~DeviceStatus() {}
    virtual Availability availability() = 0; // glue checks; engine health (begin()) overrides with UNSPECIFIED
};

enum class HapticCue : uint8_t { TICK, SHORT, LONG };

// Owner signals are haptic only (6.2): the X1 shows nothing on an LED.
struct SignalOutput {
    virtual ~SignalOutput() {}
    virtual void haptic(HapticCue cue) = 0;
};

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
