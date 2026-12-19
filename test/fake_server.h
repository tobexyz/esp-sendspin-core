// A Sendspin server for the tests: the initiator of the Noise handshake and the sender of the encrypted messages.
#pragma once
#include <cstring>
#include <deque>
#include <string>
#include <vector>

#include "sp_base64.h"
#include "chachapoly.h"
#include "curve25519.h"
#include "hash.h"
#include "json.h"
#include "noise.h"
#include "role_visualizer.h"
#include "session.h"

namespace tst {

class TestInitiator {
public:
    TestInitiator(const std::string& prologue, const uint8_t priv[32], const uint8_t pub[32], const uint8_t remote[32]) : n_(0), hasKey_(false) {
        memcpy(s_, priv, 32);
        memcpy(sPub_, pub, 32);
        memcpy(rs_, remote, 32);
        static const char name[] = "Noise_KKpsk2_25519_ChaChaPoly_SHA256";
        sp::sha256((const uint8_t*)name, sizeof(name) - 1, h_);
        memcpy(ck_, h_, 32);
        mixHash((const uint8_t*)prologue.data(), prologue.size());
        mixHash(sPub_, 32);
        mixHash(rs_, 32);
    }

    std::vector<uint8_t> writeMessage1(const std::string& payload, const uint8_t ephPriv[32]) {
        memcpy(e_, ephPriv, 32);
        uint8_t ePub[32], dh[32];
        sp::x25519Base(ePub, e_);
        mixHash(ePub, 32);
        mixKey(ePub, 32);
        sp::x25519(dh, e_, rs_);
        mixKey(dh, 32);
        sp::x25519(dh, s_, rs_);
        mixKey(dh, 32);
        std::vector<uint8_t> out(ePub, ePub + 32);
        std::vector<uint8_t> ct(payload.size() + 16);
        sp::chachaPolyEncrypt(k_, n_++, h_, 32, (const uint8_t*)payload.data(), payload.size(), ct.data());
        mixHash(ct.data(), ct.size());
        out.insert(out.end(), ct.begin(), ct.end());
        return out;
    }

    bool readMessage2(const std::vector<uint8_t>& m, const uint8_t psk[32], std::string& payload) {
        if (m.size() < 48) return false;
        uint8_t re[32], dh[32];
        memcpy(re, m.data(), 32);
        mixHash(re, 32);
        mixKey(re, 32);
        sp::x25519(dh, e_, re);
        mixKey(dh, 32);
        sp::x25519(dh, s_, re);
        mixKey(dh, 32);
        uint8_t o1[32], o2[32], o3[32];
        sp::noiseHkdf(ck_, psk, 32, o1, o2, o3);
        memcpy(ck_, o1, 32);
        mixHash(o2, 32);
        memcpy(k_, o3, 32);
        n_ = 0;
        std::vector<uint8_t> pt(m.size() - 32 - 16);
        if (!sp::chachaPolyDecrypt(k_, n_++, h_, 32, m.data() + 32, pt.size(), pt.data())) return false;
        mixHash(m.data() + 32, m.size() - 32);
        payload.assign((const char*)pt.data(), pt.size());
        return true;
    }

    void split(sp::NoiseTransport& t) {
        uint8_t k1[32], k2[32];
        sp::noiseHkdf(ck_, nullptr, 0, k1, k2, nullptr);
        t.set(k1, k2, h_);
    }

private:
    void mixHash(const uint8_t* d, size_t n) {
        sp::Sha256 s;
        s.update(h_, 32);
        s.update(d, n);
        s.final(h_);
    }
    void mixKey(const uint8_t* in, size_t n) {
        uint8_t o1[32], o2[32];
        sp::noiseHkdf(ck_, in, n, o1, o2, nullptr);
        memcpy(ck_, o1, 32);
        memcpy(k_, o2, 32);
        n_ = 0;
        hasKey_ = true;
    }
    uint8_t s_[32], sPub_[32], rs_[32], e_[32], ck_[32], h_[32], k_[32];
    uint64_t n_;
    bool hasKey_;
};

struct Wire : sp::SessionHooks {
    std::deque<std::string> texts;
    std::deque<std::vector<uint8_t>> binaries;
    int64_t now = 1000000;
    uint8_t counter = 1;
    int recordsChangedCount = 0;

    void recordsChanged() override { recordsChangedCount++; }
    void sendText(const std::string& t) override { texts.push_back(t); }
    void sendBinary(const uint8_t* d, size_t n) override { binaries.emplace_back(d, d + n); }
    int64_t nowMicros() override { return now; }
    void randomBytes(uint8_t* out, size_t len) override {
        for (size_t i = 0; i < len; i++) out[i] = (uint8_t)(counter * 31 + i * 7 + 5);
        counter++;
    }
};

inline void seqKey(uint8_t* k, uint8_t seed) {
    for (int i = 0; i < 32; i++) k[i] = (uint8_t)(seed * 17 + i * 5 + 3);
}

/// Server and the session under test, connected without a network.
struct Rig {
    Wire wire;
    sp::SessionConfig cfg;
    std::unique_ptr<sp::Session> session;
    std::unique_ptr<sp::VisualizerRole> viz;  // the visualizer role, unless the test asks for none
    uint8_t serverPriv[32], serverPub[32];
    sp::NoiseTransport transport;
    std::unique_ptr<TestInitiator> initiator;
    std::string clientInit, serverInit;

    explicit Rig(bool allowUnpaired = true, bool withVisualizer = true) {
        seqKey(cfg.staticPrivate, 1);
        sp::x25519Base(cfg.staticPublic, cfg.staticPrivate);
        cfg.allowUnpaired = allowUnpaired;
        cfg.name = "Strip";
        cfg.softwareVersion = "0.1";
        cfg.productName = "esp-musicvisualizer";
        seqKey(serverPriv, 2);
        sp::x25519Base(serverPub, serverPriv);
        session.reset(new sp::Session(cfg, wire));
        if (withVisualizer) {
            viz.reset(new sp::VisualizerRole(sp::VizRequest(), 24 * 1024));
            session->addRole(viz.get());
        }
    }

    sp::Json parse(const std::string& text) {
        sp::Json j;
        sp::Json::parse(text, j);
        return j;
    }

    /// A new session with the current configuration (cfg), for tests that change it (records, pairing PSK).
    void reconfigure(bool withVisualizer = true) {
        session.reset(new sp::Session(cfg, wire));
        if (withVisualizer) {
            viz.reset(new sp::VisualizerRole(sp::VizRequest(), 24 * 1024));
            session->addRole(viz.get());
        }
    }

    /// Runs the opening exchange up to the encrypted channel. @param psk the PSK message 2 is expected under (null: the Sentinel)
    /// @param named the PSK message 1 names with its id (null: the Sentinel), @param category its category
    bool handshake(const uint8_t* psk = nullptr, const uint8_t* named = nullptr, const char* category = "sn") {
        session->start();
        if (wire.texts.empty()) return false;
        clientInit = wire.texts.front();
        wire.texts.pop_front();
        serverInit = "{\"type\":\"server/init\",\"payload\":{\"server_id\":\"" + sp::base64UrlEncode(serverPub, 32) + "\",\"version\":1}}";
        session->onMessage(true, (const uint8_t*)serverInit.data(), serverInit.size());
        initiator.reset(new TestInitiator(clientInit + serverInit, serverPriv, serverPub, cfg.staticPublic));
        uint8_t eph[32];
        seqKey(eph, 9);
        sp::Json id = parse(clientInit);
        std::string payload1 = "{\"psk_id\":\"" + sp::pskId(named ? named : sentinel()) + "\",\"psk_category\":\"" + category + "\"}";
        std::vector<uint8_t> m1 = initiator->writeMessage1(payload1, eph);
        std::string text = "{\"type\":\"noise/handshake\",\"payload\":{\"data\":\"" + sp::base64UrlEncode(m1.data(), m1.size()) + "\"}}";
        session->onMessage(true, (const uint8_t*)text.data(), text.size());
        if (wire.texts.empty()) return false;
        sp::Json reply = parse(wire.texts.front());
        wire.texts.pop_front();
        std::vector<uint8_t> m2;
        if (!sp::base64UrlDecode(reply.get("payload")->get("data")->asString(), m2)) return false;
        std::string payload2;
        uint8_t sn[32];
        sp::sentinelPsk(sn);
        if (!initiator->readMessage2(m2, psk ? psk : sn, payload2) || payload2 != "{}") return false;
        initiator->split(transport);
        return true;
    }

    static const uint8_t* sentinel() {
        static uint8_t s[32];
        sp::sentinelPsk(s);
        return s;
    }

    void send(int id, const std::vector<uint8_t>& body) {
        std::vector<uint8_t> plain{(uint8_t)id};
        plain.insert(plain.end(), body.begin(), body.end());
        std::vector<uint8_t> ct = transport.encrypt(plain.data(), plain.size());
        session->onMessage(false, ct.data(), ct.size());
    }

    void sendJson(const std::string& type, const std::string& payload) {
        std::string t = "{\"type\":\"" + type + "\",\"payload\":" + payload + "}";
        send(0, std::vector<uint8_t>(t.begin(), t.end()));
    }

    /// The next message the session sent, decrypted: (id, body). @return false if there is none
    bool receive(int& id, std::vector<uint8_t>& body) {
        if (wire.binaries.empty()) return false;
        std::vector<uint8_t> ct = wire.binaries.front();
        wire.binaries.pop_front();
        std::vector<uint8_t> plain;
        if (!transport.decrypt(ct.data(), ct.size(), plain) || plain.empty()) return false;
        id = plain[0];
        body.assign(plain.begin() + 1, plain.end());
        return true;
    }

    /// The next JSON message the session sent.
    bool receiveJson(sp::Json& out) {
        int id;
        std::vector<uint8_t> body;
        if (!receive(id, body) || id != 0) return false;
        return sp::Json::parse((const char*)body.data(), body.size(), out);
    }
};

}  // namespace tst
