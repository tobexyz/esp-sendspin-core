#include "check.h"
#include "curve25519.h"
#include "fake_server.h"
#include "noise.h"

namespace {

struct Keys {
    uint8_t serverPriv[32], serverPub[32], clientPriv[32], clientPub[32];
    Keys() {
        for (int i = 0; i < 32; i++) {
            serverPriv[i] = (uint8_t)(i * 7 + 3);
            clientPriv[i] = (uint8_t)(i * 11 + 5);
        }
        sp::x25519Base(serverPub, serverPriv);
        sp::x25519Base(clientPub, clientPriv);
    }
};

const uint8_t kPrologue[] = "client/init and server/init as they were on the wire";

void fill(uint8_t* out, uint8_t seed) {
    for (int i = 0; i < 32; i++) out[i] = (uint8_t)(seed + i * 13);
}

}  // namespace

TEST(initiator_and_responder_agree) {
    Keys k;
    uint8_t psk[32], e1[32], e2[32];
    sp::sentinelPsk(psk);
    fill(e1, 1);
    fill(e2, 2);
    sp::NoiseInitiator init(kPrologue, sizeof(kPrologue), k.serverPriv, k.serverPub, k.clientPub);
    sp::NoiseResponder resp(kPrologue, sizeof(kPrologue), k.clientPriv, k.clientPub, k.serverPub);

    std::vector<uint8_t> m1, m2;
    const std::string p1 = "{\"psk_id\":\"x\"}", p2 = "{}";
    CHECK(init.writeMessage1((const uint8_t*)p1.data(), p1.size(), e1, m1));
    std::string got1;
    CHECK(resp.readMessage1(m1.data(), m1.size(), got1));
    CHECK_EQ(got1, p1);
    CHECK(resp.writeMessage2((const uint8_t*)p2.data(), p2.size(), psk, e2, m2));
    std::string got2;
    CHECK(init.readMessage2(m2.data(), m2.size(), psk, got2));
    CHECK_EQ(got2, p2);

    sp::NoiseTransport a, b;
    init.split(a);
    resp.split(b);
    CHECK(memcmp(a.handshakeHash(), b.handshakeHash(), 32) == 0);
    const uint8_t text[] = "from the server to the client";
    std::vector<uint8_t> ct = a.encrypt(text, sizeof(text)), plain;
    CHECK(b.decrypt(ct.data(), ct.size(), plain));
    CHECK_EQ(plain.size(), sizeof(text));
    CHECK(memcmp(plain.data(), text, sizeof(text)) == 0);
    ct = b.encrypt(text, 5);
    CHECK(a.decrypt(ct.data(), ct.size(), plain));
    CHECK_EQ(plain.size(), (size_t)5);
}

TEST(initiator_writes_the_message_the_test_server_wrote) {
    // the reference: the initiator of the test server, written separately; the same keys and ephemeral key give the same bytes
    Keys k;
    uint8_t e1[32];
    fill(e1, 9);
    std::string prologue((const char*)kPrologue, sizeof(kPrologue));
    tst::TestInitiator reference(prologue, k.serverPriv, k.serverPub, k.clientPub);
    std::vector<uint8_t> expected = reference.writeMessage1("{\"a\":1}", e1);
    sp::NoiseInitiator init(kPrologue, sizeof(kPrologue), k.serverPriv, k.serverPub, k.clientPub);
    std::vector<uint8_t> m1;
    const std::string p = "{\"a\":1}";
    CHECK(init.writeMessage1((const uint8_t*)p.data(), p.size(), e1, m1));
    CHECK(m1 == expected);
}

TEST(initiator_does_not_accept_another_psk) {
    Keys k;
    uint8_t psk[32], other[32], e1[32], e2[32];
    sp::sentinelPsk(psk);
    fill(other, 77);
    fill(e1, 1);
    fill(e2, 2);
    sp::NoiseInitiator init(kPrologue, sizeof(kPrologue), k.serverPriv, k.serverPub, k.clientPub);
    sp::NoiseResponder resp(kPrologue, sizeof(kPrologue), k.clientPriv, k.clientPub, k.serverPub);
    std::vector<uint8_t> m1, m2;
    std::string got;
    CHECK(init.writeMessage1((const uint8_t*)"{}", 2, e1, m1));
    CHECK(resp.readMessage1(m1.data(), m1.size(), got));
    CHECK(resp.writeMessage2((const uint8_t*)"{}", 2, other, e2, m2));  // the client uses another PSK than the server expects
    CHECK(!init.readMessage2(m2.data(), m2.size(), psk, got));
}

TEST(initiator_does_not_accept_a_changed_message_2) {
    Keys k;
    uint8_t psk[32], e1[32], e2[32];
    sp::sentinelPsk(psk);
    fill(e1, 1);
    fill(e2, 2);
    for (size_t at : {(size_t)0, (size_t)31, (size_t)32, (size_t)49}) {
        sp::NoiseInitiator init(kPrologue, sizeof(kPrologue), k.serverPriv, k.serverPub, k.clientPub);
        sp::NoiseResponder resp(kPrologue, sizeof(kPrologue), k.clientPriv, k.clientPub, k.serverPub);
        std::vector<uint8_t> m1, m2;
        std::string got;
        CHECK(init.writeMessage1((const uint8_t*)"{}", 2, e1, m1));
        CHECK(resp.readMessage1(m1.data(), m1.size(), got));
        CHECK(resp.writeMessage2((const uint8_t*)"{}", 2, psk, e2, m2));
        CHECK(at < m2.size());
        m2[at] ^= 1;
        CHECK(!init.readMessage2(m2.data(), m2.size(), psk, got));
    }
}

TEST(responder_does_not_accept_another_prologue_or_server_key) {
    Keys k;
    uint8_t e1[32];
    fill(e1, 1);
    uint8_t otherPriv[32], otherPub[32];
    fill(otherPriv, 200);
    sp::x25519Base(otherPub, otherPriv);
    std::vector<uint8_t> m1;
    std::string got;
    {
        sp::NoiseInitiator init(kPrologue, sizeof(kPrologue), k.serverPriv, k.serverPub, k.clientPub);
        CHECK(init.writeMessage1((const uint8_t*)"{}", 2, e1, m1));
        sp::NoiseResponder resp(kPrologue, sizeof(kPrologue) - 1, k.clientPriv, k.clientPub, k.serverPub);  // another prologue
        CHECK(!resp.readMessage1(m1.data(), m1.size(), got));
    }
    {
        sp::NoiseInitiator init(kPrologue, sizeof(kPrologue), k.serverPriv, k.serverPub, k.clientPub);
        CHECK(init.writeMessage1((const uint8_t*)"{}", 2, e1, m1));
        sp::NoiseResponder resp(kPrologue, sizeof(kPrologue), k.clientPriv, k.clientPub, otherPub);  // not the server it was paired with
        CHECK(!resp.readMessage1(m1.data(), m1.size(), got));
    }
}

TEST(initiator_keeps_the_order_of_the_messages) {
    Keys k;
    uint8_t psk[32], e1[32];
    sp::sentinelPsk(psk);
    fill(e1, 1);
    sp::NoiseInitiator init(kPrologue, sizeof(kPrologue), k.serverPriv, k.serverPub, k.clientPub);
    std::vector<uint8_t> m2(80, 1), m1;
    std::string got;
    CHECK(!init.readMessage2(m2.data(), m2.size(), psk, got));  // before message 1
    CHECK(init.writeMessage1((const uint8_t*)"{}", 2, e1, m1));
    CHECK(!init.writeMessage1((const uint8_t*)"{}", 2, e1, m1));  // not twice
    CHECK(!init.readMessage2(m2.data(), 20, psk, got));          // too short
}
