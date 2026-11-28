#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include <stdint.h>

// GPS.cpp calls the sink a module registers; every callback runs on the GPS OSThread (main loop, never ISR/BLE task).
// onByte (per byte) and onDrainEnd (per runOnce()) stay short; wantsAwake, sampled once per runOnce(), is a cheap lock-free read.
using KynoplanGnssByteFn = void (*)(char c, uint32_t monotonicMs);
using KynoplanGnssAwakeFn = bool (*)();
using KynoplanGnssDrainEndFn = void (*)(uint32_t monotonicMs);

// Register the sink once, before the GPS thread runs; nullptr restores the default (no-op / false).
void kynoplanGnssSetTap(KynoplanGnssByteFn onByte, KynoplanGnssAwakeFn wantsAwake, KynoplanGnssDrainEndFn onDrainEnd = nullptr);

// Every byte the GPS drain reads from the receiver UART, stamped with Time::getMillisMonotonic() at drain start.
void kynoplanGnssOnNmeaByte(char c, uint32_t monotonicMs);

// After every GPS runOnce() drain, with the UART emptied: where NmeaEpochAssembler::poll() belongs.
void kynoplanGnssOnDrainEnd(uint32_t monotonicMs);

// True while a stream client needs NMEA, so the receiver must stay powered between position fixes.
bool kynoplanGnssWantsReceiverAwake();

// Module -> GPS: run the GPS thread now (once wantsAwake turns true) instead of at its next <= 5 s wake check.
// Main-loop context only. Implemented in GPS.cpp; does nothing while the receiver is already searching.
void kynoplanGnssKick();

#endif
