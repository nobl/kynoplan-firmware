#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include "mesh/generated/meshtastic/mesh.pb.h"
#include <stddef.h>
#include <stdint.h>

// GPS.cpp calls the sink a module registers; every callback runs on the GPS OSThread (main loop, never ISR/BLE task).
// onByte (per byte) and onDrainEnd (per runOnce()) stay short; wantsAwake, sampled once per runOnce(), is a cheap lock-free read.
using KynoplanGnssByteFn = void (*)(char c, uint32_t monotonicMs);
using KynoplanGnssAwakeFn = bool (*)();
using KynoplanGnssDrainEndFn = void (*)(uint32_t monotonicMs);

// Register the sink once, before the GPS thread runs; nullptr restores the default (no-op / false).
void kynoplanGnssSetTap(KynoplanGnssByteFn onByte, KynoplanGnssAwakeFn wantsAwake, KynoplanGnssDrainEndFn onDrainEnd = nullptr);

// Every byte the GPS drain reads from the receiver UART, stamped with Time::getMillisMonotonic() at drain start; the
// receiver GST answer is recognised here, so no byte is read for it elsewhere.
void kynoplanGnssOnNmeaByte(char c, uint32_t monotonicMs);

// After every GPS runOnce() drain, with the UART emptied: where NmeaEpochAssembler::poll() belongs.
void kynoplanGnssOnDrainEnd(uint32_t monotonicMs);

// True while a stream client needs NMEA, so the receiver must stay powered between position fixes.
bool kynoplanGnssWantsReceiverAwake();

// The receiver acknowledged GST output for its current power session (never saved); false while it sleeps or is off,
// and until it acknowledges again after a wake. Main loop only; only the GST session below sets it.
bool kynoplanGnssReceiverAccuracy();
#if defined(PIO_UNIT_TESTING)
void kynoplanGnssSetReceiverAccuracyForTest(bool accepted); // stands in for the GPS thread's acknowledgement
#endif

// GPS.cpp's Airoha receiver GST (ReceiverGst.h), all on the GPS thread. write sends one line; awaitAny (setup only)
// blocks up to waitMs for one of acks and reads the bytes it waits through, so the tap never sees them.
struct KynoplanReceiverIo {
    void (*write)(const char *line);
    bool (*awaitAny)(const char *const *acks, size_t n, uint32_t waitMs, const char **matched);
};
// setup(), after its $PAIR513: waits up to 1 s for the save's answer, so no setup answer is taken for the GST one.
void kynoplanGnssReceiverSaved(const KynoplanReceiverIo &io);
// At an Airoha receiver's power-up and after setup's save: GST is due RECEIVER_GST_SETTLE_MS after nowMs.
void kynoplanGnssReceiverPoweredUp(uint32_t nowMs);
// When any receiver leaves ACTIVE/IDLE: its power session's GST ends, and a waiting command with it.
void kynoplanGnssReceiverPoweredDown();
// runOnce(), right after a drain that fed every byte to kynoplanGnssOnNmeaByte(): sends a due GST command or ends an
// unanswered one, never waiting; unanswered pairs repeat until the receiver answers.
void kynoplanGnssReceiverService(const KynoplanReceiverIo &io, uint32_t nowMs);
// An IDLE drain without a stream, while a GST command waits for its answer: each byte goes only to the answer matcher.
bool kynoplanGnssReceiverAwaitsAnswer();
void kynoplanGnssOnReceiverAnswerByte(char c);
// The sink's NMEA line in progress is lost: bytes were read past it (the save's answer awaited above).
using KynoplanGnssLineLostFn = void (*)();
void kynoplanGnssSetLineLostTap(KynoplanGnssLineLostFn fn);

// Module -> GPS: run the GPS thread now (once wantsAwake turns true) instead of at its next <= 5 s wake check.
// Main-loop context only. Implemented in GPS.cpp; does nothing while the receiver is already searching.
void kynoplanGnssKick();

// PhoneAPI: CONFIG_START (want_config) and CLOSED (its close(), the link stays up) end the session (SPEC 3.10, 5).
// BLE task, in order with the writes: CONNECTED, DISCONNECTED (physical link), KPTX_UNSUBSCRIBED (kpTx off, 3.11).
enum class KynoplanBleLinkEvent : uint8_t { CONFIG_START, CLOSED, CONNECTED, DISCONNECTED, KPTX_UNSUBSCRIBED };
// CONNECTED's peripheral link: its handle and over-the-air peer address (BLE_GAP_ADDR_TYPE_*, LSB first).
struct KynoplanBlePeer {
    uint16_t handle;
    uint8_t addrType;
    uint8_t addr[6];
};
using KynoplanLinkFn = void (*)(KynoplanBleLinkEvent ev, const KynoplanBlePeer *peer);
// Register the link sink once, before BLE runs; nullptr detaches.
void kynoplanGnssSetLinkTap(KynoplanLinkFn fn);
// Any task (BLE task, main loop): the sink queues the event under a short lock and wakes the module.
void kynoplanGnssOnBleLinkEvent(KynoplanBleLinkEvent ev, const KynoplanBlePeer *peer = nullptr);

class PhoneAPI;
// NRF52Bluetooth, BLE task, at the peripheral link's DISCONNECTED: DISCONNECTED, then api's close(), in order with the
// next link's events, so onDisconnect's close() (callback task, possibly after the next want_config) is not needed.
void kynoplanGnssOnBleDisconnected(PhoneAPI *api);
// NRF52Bluetooth onDisconnect, callback task: closes api only if kynoplanGnssOnBleDisconnected() has not; true if it did.
bool kynoplanGnssCloseForDisconnectCallback(PhoneAPI *api);
void kynoplanGnssResetBleClosesForTest();

// MeshService::handleToRadio(), BLE PhoneAPI task: the payload of a port-300 packet it accepted (SPEC 3.4), at ingress,
// before any routing, so the module stamps it with the link generation it arrived on. The sink copies only.
using KynoplanClientFrameFn = void (*)(const uint8_t *data, size_t len);
void kynoplanGnssSetClientFrameTap(KynoplanClientFrameFn fn);
void kynoplanGnssOnClientFrame(const uint8_t *data, size_t len);

// KynoPlanGatt, BLE task: a kpRx write with the link's MTU and kpTx's CCCD at that moment (v1.2 3.1a); copy only.
// NRF52Bluetooth, BLE task: HVN_TX_COMPLETE of the peripheral link, `count` notifications of any characteristic.
using KynoplanGattWriteFn = void (*)(const uint8_t *data, size_t len, uint16_t mtu, bool kpTxEnabled);
using KynoplanGattTxCompleteFn = void (*)(uint8_t count);
void kynoplanGnssSetGattTap(KynoplanGattWriteFn onWrite, KynoplanGattTxCompleteFn onTxComplete);
void kynoplanGnssOnGattWrite(const uint8_t *data, size_t len, uint16_t mtu, bool kpTxEnabled);
void kynoplanGnssOnGattTxComplete(uint8_t count);

// PhoneAPI::available(), BLE PhoneAPI only, after MeshService::getForPhone() came back empty: the next port-300 frame
// for the BLE link (SPEC 3.4 Routing), from packetPool, owned by the caller (releasePhonePacket()); nullptr if none.
using KynoplanPhonePullFn = meshtastic_MeshPacket *(*)();
void kynoplanGnssSetPhonePullTap(KynoplanPhonePullFn fn);
meshtastic_MeshPacket *kynoplanGnssTakeForPhone();

// ButtonThread.cpp, user button, main loop: every sample; true = the module owns the button (no other action).
using KynoplanButtonFn = bool (*)(bool pressed, uint32_t nowMs);
void kynoplanGnssSetButtonTap(KynoplanButtonFn fn);
bool kynoplanGnssOnButton(bool pressed, uint32_t nowMs);

#endif
