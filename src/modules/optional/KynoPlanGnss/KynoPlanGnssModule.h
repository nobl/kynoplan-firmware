#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include "EnrollmentStore.h"
#include "IngressMailbox.h"
#include "KynoPlanGnssHooks.h"
#include "NmeaEpochAssembler.h"
#include "Platform.h"
#include "ProtocolEngine.h"
#include "concurrency/OSThread.h"
#include "mesh/SinglePortModule.h"
#include <atomic>

// Glue between the device and ProtocolEngine (SPEC 3.4, 3.10, 5, 9.6, 11): port-300 frames from the BLE PhoneAPI reach
// handleReceived() on the BLE task, which only copies them into the mailbox; runOnce(), the GPS drain hooks and the
// button hook (all main loop) do everything else. Responses go to the phone only (MeshService::sendToPhone).
class KynoPlanGnssModule : public SinglePortModule, private concurrency::OSThread
{
  public:
    explicit KynoPlanGnssModule(kynoplan::EnrollmentStorage &storage = kynoplan::defaultEnrollmentStorage());
    ~KynoPlanGnssModule() override;
    KynoPlanGnssModule(const KynoPlanGnssModule &) = delete;
    KynoPlanGnssModule &operator=(const KynoPlanGnssModule &) = delete;

    // Link markers, self-test, store and identity (ProtocolEngine::begin()), then the GPS, button and link taps.
    // False = unhealthy: the module fails closed (AVAILABILITY_UNSPECIFIED).
    bool start();

    // Any task: atomic generation bump and a main-loop wake only.
    void onBleLinkEvent(KynoplanBleLinkEvent ev);
    // ButtonThread, main loop: true = the enrollment owns the button.
    bool onButton(bool pressed, uint32_t nowMs);
    // GPS thread (main loop): every drained byte, then the end of the drain.
    void onNmeaByte(char c, uint32_t monotonicMs) { assembler.feed(c, monotonicMs); }
    void onDrainEnd(uint32_t monotonicMs);
    bool wantsReceiverAwake() const { return awake.load(); }

#if defined(PIO_UNIT_TESTING)
    int32_t runOnceForTest() { return runOnce(); }
    size_t mailboxDepthForTest() { return mailbox.size(); }
    uint32_t staleDropsForTest() const { return staleDrops; }
    bool markersOkForTest() const { return markersOk; }
    kynoplan::EnrollmentStore &storeForTest() { return store; }
    kynoplan::ProtocolEngine &engineForTest() { return engine; }
#endif

  protected:
    ProcessMessage handleReceived(const meshtastic_MeshPacket &mp) override;
    int32_t runOnce() override;

  private:
    // The platform interfaces of ProtocolEngine on the real device abstractions.
    struct Adapters : kynoplan::Clock,
                      kynoplan::Entropy,
                      kynoplan::PhoneTransport,
                      kynoplan::DeviceStatus,
                      kynoplan::SignalOutput {
        explicit Adapters(KynoPlanGnssModule &m) : module(m) {}
        uint32_t nowMs() override;
        uint32_t monotonicMs() override;
        uint32_t uptimeS() override;
        uint32_t unixTimeS() override;
        bool random(uint8_t *out, size_t n) override;
        bool ephemeralKeyPair(uint8_t priv[32], uint8_t pub[65]) override;
        bool linkUp() override;
        bool queueEmpty() override;
        bool sendFrame(const uint8_t *frame, size_t len) override;
        uint32_t nodeNum() override;
        kynoplan::Availability availability() override;
        void setLed(bool on) override;
        void haptic(kynoplan::HapticCue cue) override;
        KynoPlanGnssModule &module;
    };

    void wake();
    void syncLink();
    void syncAwake();
    void logDrops();
    void logTransitions();
    void logStacks();

    static KynoPlanGnssModule *instance;
    static void tapByte(char c, uint32_t monotonicMs);
    static bool tapWantsAwake();
    static void tapDrainEnd(uint32_t monotonicMs);
    static bool tapButton(bool pressed, uint32_t nowMs);
    static void tapLink(KynoplanBleLinkEvent ev);

    kynoplan::EnrollmentStore store;
    Adapters adapters;
    kynoplan::ProtocolEngine engine;
    kynoplan::NmeaEpochAssembler assembler;
    kynoplan::IngressMailbox mailbox;
    kynoplan::IngressMailbox::Frame rxFrame = {}; // main-loop scratch for the frame being processed

    bool markersOk = false;
    bool lastPressed = false;
    std::atomic<uint32_t> linkGen{0}; // bumped on CONFIG_START and CLOSED: ends sessions (SPEC 5)
    std::atomic<uint32_t> connGen{0}; // bumped on CLOSED only: keys the per-connection Hello throttles (7.4)
    uint32_t processedLinkGen = 0;    // main loop: what the engine has been told about
    uint32_t processedConnGen = 0;
    // The BLE PhoneAPI's own link, not MeshService::api_state (a serial client's config would flip that): up from its
    // want_config or first frame, down at its close.
    std::atomic<bool> bleUp{false};
    std::atomic<bool> awake{false}; // mirror of engine.wantsReceiverAwake() for the GPS thread
    std::atomic<uint32_t> fullDrops{0};
    uint32_t staleDrops = 0;
    uint32_t loggedDrops = 0;
    uint32_t lastDropLogMs = 0;

    // Diagnostics for the first hardware images (LOG_DEBUG): state transitions, gestures, stacks, blocking time.
    kynoplan::Gesture logGesture; // a second recogniser over the same samples, for logging only
    uint8_t loggedEnrollment = 0;
    bool loggedSession = false;
    bool loggedHandshake = false;
    uint8_t loggedStream = 0;
    uint32_t lastStackLogMs = 0;
    void *loopTask = nullptr;
    std::atomic<void *> bleTask{nullptr};
};

extern KynoPlanGnssModule *kynoplanGnssModule;

#endif // KYNOPLAN_GNSS_STREAM
