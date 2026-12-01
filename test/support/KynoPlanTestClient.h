#pragma once
// The client side of the KynoPlan GNSS protocol (kynoplan-protocol tag contract-v1.0) with the real crypto, for suites
// that drive the device through a transport of their own: frames, the 7.x handshake and the 8.x envelopes. The suite
// supplies how a frame reaches the device and how the device's next frame is read back. Only with KYNOPLAN_GNSS_STREAM.
#if defined(KYNOPLAN_GNSS_STREAM)

#include "modules/optional/KynoPlanGnss/ProtocolEngine.h"
#include <cstring>
#include <functional>
#include <unity.h>
#include <vector>

namespace kptest
{
using namespace kynoplan;
typedef kynoplan_gnss_v1_Frame Frame;
typedef kynoplan_gnss_v1_SecureMessage SecureMessage;
typedef std::vector<uint8_t> Bytes;

struct KeyPair {
    uint8_t priv[32];
    uint8_t pub[65];
    uint8_t keyId[8];
    void generate()
    {
        TEST_ASSERT_TRUE(crypto::p256GenerateKeyPair(priv, pub));
        shortKeyId(pub, keyId);
    }
};

inline Bytes encode(const Frame &f)
{
    uint8_t buf[MAX_FRAME_BYTES];
    size_t len = 0;
    TEST_ASSERT_TRUE(encodeFrame(f, buf, sizeof(buf), len));
    return Bytes(buf, buf + len);
}

inline Frame decode(const Bytes &b)
{
    Frame f;
    RejectStage why;
    TEST_ASSERT_TRUE_MESSAGE(decodeFrame(b.data(), b.size(), f, why), "the device sent an undecodable frame");
    return f;
}

inline Frame frameOf(pb_size_t tag, uint32_t requestId)
{
    Frame f = kynoplan_gnss_v1_Frame_init_zero;
    f.protocol_version = PROTOCOL_VERSION;
    f.request_id = requestId;
    f.which_body = tag;
    return f;
}

class Client
{
  public:
    using SendFn = std::function<void(const Bytes &)>;
    using RecvFn = std::function<Bytes()>; // the device's next frame; asserts one was sent

    KeyPair key;
    KeyPair eph;
    uint32_t sessionId = 0;
    uint64_t lastCounter = 0;
    uint32_t rid = 1000;
    SecureChannel ch;

    Client(SendFn send, RecvFn recv) : send_(send), recv_(recv) { key.generate(); }

    Frame request(const Frame &f)
    {
        send_(encode(f));
        return decode(recv_());
    }

    Frame hello()
    {
        eph.generate();
        for (int i = 0; i < 16; i++)
            nonce_[i] = (uint8_t)(0xB0 + i);
        Frame f = frameOf(kynoplan_gnss_v1_Frame_client_hello_tag, ++rid);
        auto &h = f.body.client_hello;
        h.key_id.size = 8;
        memcpy(h.key_id.bytes, key.keyId, 8);
        h.client_ephemeral_key.size = 65;
        memcpy(h.client_ephemeral_key.bytes, eph.pub, 65);
        h.client_nonce.size = 16;
        memcpy(h.client_nonce.bytes, nonce_, 16);
        h.client_version_max = PROTOCOL_VERSION;
        return request(f);
    }

    // The 7.x handshake against a device whose identity key is devicePub; afterwards a live session.
    void connect(const uint8_t devicePub[65])
    {
        ch.end();
        lastCounter = 0;
        Frame dc = hello();
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_Frame_device_challenge_tag, dc.which_body, "ClientHello not answered");
        const auto &c = dc.body.device_challenge;
        sessionId = c.session_id;
        uint8_t h[HELLO_TRANSCRIPT_BYTES], cc[CHALLENGE_TRANSCRIPT_BYTES];
        helloTranscript(key.keyId, eph.pub, nonce_, PROTOCOL_VERSION, h);
        challengeTranscript(sessionId, c.device_ephemeral_key.bytes, c.device_nonce.bytes, PROTOCOL_VERSION, PROTOCOL_VERSION_MAX,
                            1, cc);
        // 7.2: the client checks the device signature against the device key it pinned (devicePub) before it signs.
        uint8_t dm[AUTH_DEVICE_MESSAGE_BYTES];
        authDeviceMessage(devicePub, h, cc, dm);
        TEST_ASSERT_TRUE_MESSAGE(crypto::ecdsaVerify(devicePub, dm, sizeof(dm), c.device_signature.bytes),
                                 "the DeviceChallenge is not signed by the pinned device key");
        uint8_t msg[AUTH_CLIENT_MESSAGE_BYTES];
        authClientMessage(devicePub, key.pub, h, cc, c.device_signature.bytes, msg);
        Frame a = frameOf(kynoplan_gnss_v1_Frame_client_auth_tag, ++rid);
        a.body.client_auth.session_id = sessionId;
        a.body.client_auth.client_signature.size = 64;
        TEST_ASSERT_TRUE(crypto::ecdsaSign(key.priv, key.pub, msg, sizeof(msg), a.body.client_auth.client_signature.bytes));
        send_(encode(a));
        uint8_t z[32], th[32], kC2d[16], kD2c[16];
        TEST_ASSERT_TRUE(crypto::ecdh(eph.priv, c.device_ephemeral_key.bytes, z));
        transcriptHash(devicePub, key.pub, h, cc, c.device_signature.bytes, a.body.client_auth.client_signature.bytes, th);
        TEST_ASSERT_TRUE(deriveSessionKeys(z, nonce_, c.device_nonce.bytes, th, kC2d, kD2c));
        TEST_ASSERT_TRUE(ch.begin(sessionId, PROTOCOL_VERSION, kC2d, kD2c, SecureChannel::Role::CLIENT));
        SecureMessage m = open(recv_());
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_SecureMessage_session_established_tag, m.which_body,
                                         "no SessionEstablished");
    }

    SecureMessage msgOf(pb_size_t tag)
    {
        SecureMessage m = kynoplan_gnss_v1_SecureMessage_init_zero;
        m.request_id = ++rid;
        m.which_body = tag;
        return m;
    }

    Bytes seal(const SecureMessage &m)
    {
        uint8_t frame[SECURE_FRAME_BYTES];
        TEST_ASSERT_TRUE(ch.seal(m, frame));
        return Bytes(frame, frame + sizeof(frame));
    }

    void sendSecure(const SecureMessage &m) { send_(seal(m)); }

    // A device frame as the client opens it; the d2c counter must advance by exactly one.
    SecureMessage open(const Bytes &b)
    {
        Frame f = decode(b);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(kynoplan_gnss_v1_Frame_secure_tag, f.which_body, "expected a secure frame");
        TEST_ASSERT_EQUAL_UINT64(lastCounter + 1, f.body.secure.counter);
        lastCounter = f.body.secure.counter;
        SecureMessage m;
        RejectStage why;
        TEST_ASSERT_TRUE_MESSAGE(ch.open(f, m, why), rejectStageName(why));
        return m;
    }

    SecureMessage secureRequest(const SecureMessage &m)
    {
        sendSecure(m);
        SecureMessage r = open(recv_());
        TEST_ASSERT_EQUAL_UINT32(m.request_id, r.request_id);
        return r;
    }

    SecureMessage startStream(uint32_t periodMs)
    {
        SecureMessage m = msgOf(kynoplan_gnss_v1_SecureMessage_start_stream_tag);
        m.body.start_stream.requested_period_ms = periodMs;
        return secureRequest(m);
    }

  private:
    SendFn send_;
    RecvFn recv_;
    uint8_t nonce_[16] = {};
};

} // namespace kptest

#endif // KYNOPLAN_GNSS_STREAM
