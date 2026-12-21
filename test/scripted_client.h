// A scripted client for the tests of the server side: it runs the opening exchange as the responder, then sends exactly the messages a test asks for
// (also wrong ones) and reads what the server answers. The real client session cannot be made to send a wrong tag or a damaged wrapping.
#pragma once
#include <deque>

#include "cpace.h"
#include "fake_server.h"
#include "pair_rig.h"
#include "pairing_codes.h"
#include "server_session.h"

namespace tst {

/// Safe readers: a missing message or field reads as "<none>" (a failing check, not a crash).
inline std::string typeOf(const sp::Json& j) {
    const sp::Json* t = j.get("type");
    return t != nullptr && t->isString() ? t->asString() : std::string("<none>");
}
inline std::string fieldOf(const sp::Json& j, const char* key) {
    const sp::Json* p = j.get("payload");
    const sp::Json* v = p != nullptr && p->isObject() ? p->get(key) : nullptr;
    return v != nullptr && v->isString() ? v->asString() : std::string("<none>");
}

struct ScriptedClient {
    Wire serverWire;  // what the server writes
    sp::ServerSessionConfig serverCfg;
    Creds creds;
    Listener listener;
    std::unique_ptr<sp::ServerSession> server;
    uint8_t priv[32], pub[32], serverPub[32];
    sp::NoiseTransport transport;
    sp::Suite suite = sp::Suite::ChaChaPoly;
    std::string clientInit, serverInit;
    std::vector<uint8_t> sid;
    sp::cpace::Party party;
    bool offerStatic = true;
    bool withPlayer = true;      // client/hello lists the player role (with its support object)
    bool withMetadata = false;   // ... and the metadata role
    bool withController = false; // ... and the controller role
    bool withGroup = false;      // ... and the group manager role (_yaacc_group@v1)
    bool withVisualizer = false;     // ... and the visualizer role
    bool visualizerSupport = true;   // ... with its support object (the buffer capacity)
    bool keepActivation = false; // connect() keeps the server/activate it read in lastActivate
    sp::Json lastActivate;
    bool allowUnpaired = false;

    ScriptedClient() {
        seqKey(serverCfg.staticPrivate, 2);
        sp::x25519Base(serverCfg.staticPublic, serverCfg.staticPrivate);
        memcpy(serverPub, serverCfg.staticPublic, 32);
        seqKey(priv, 1);
        sp::x25519Base(pub, priv);
        serverCfg.credentials = &creds;
        listener.creds = &creds;
        serverWire.now = 1000000;
        server.reset(new sp::ServerSession(serverCfg, serverWire));
        server->setListener(&listener);
    }

    std::string clientId() const { return sp::base64UrlEncode(pub, 32); }
    sp::Json parse(const std::string& t) {
        sp::Json j;
        sp::Json::parse(t, j);
        return j;
    }

    /// The opening exchange and client/hello; leaves the server held for pairing (the client takes no unpaired access).
    bool connect() {
        clientInit = "{\"type\":\"client/init\",\"payload\":{\"client_id\":\"" + clientId() + "\",\"version\":1,\"suite\":\"" + sp::suiteName(suite) + "\"}}";
        server->start();
        server->onMessage(true, (const uint8_t*)clientInit.data(), clientInit.size());
        if (serverWire.texts.size() < 2) return false;
        serverInit = serverWire.texts[0];
        sp::Json m1json = parse(serverWire.texts[1]);
        serverWire.texts.clear();
        std::vector<uint8_t> m1;
        if (!sp::base64UrlDecode(m1json.get("payload")->get("data")->asString(), m1)) return false;
        std::string prologue = clientInit + serverInit;
        sp::NoiseResponder responder((const uint8_t*)prologue.data(), prologue.size(), priv, pub, serverPub, suite);
        std::string p1;
        if (!responder.readMessage1(m1.data(), m1.size(), p1)) return false;
        uint8_t sn[32], eph[32];
        sp::sentinelPsk(sn);
        seqKey(eph, 9);
        std::vector<uint8_t> m2;
        if (!responder.writeMessage2((const uint8_t*)"{}", 2, sn, eph, m2)) return false;
        responder.split(transport);
        std::string text = "{\"type\":\"noise/handshake\",\"payload\":{\"data\":\"" + sp::base64UrlEncode(m2.data(), m2.size()) + "\"}}";
        server->onMessage(true, (const uint8_t*)text.data(), text.size());
        sp::Json hello;
        if (!receive(hello) || typeOf(hello) != "server/hello") return false;
        std::string methods = offerStatic ? "{\"pairing_psk\":{},\"static_pairing_code\":{\"locations\":[\"device\"]}}" : "{\"pairing_psk\":{}}";
        std::string roles, support;
        auto add = [&](const char* r) { roles += (roles.empty() ? "" : ",") + std::string("\"") + r + "\""; };
        if (withPlayer) {
            add("player@v1");
            support = ",\"player@v1_support\":{\"supported_formats\":[{\"codec\":\"pcm\",\"sample_rate\":48000,\"channels\":2,\"bit_depth\":16}],\"buffer_capacity\":1048576}";
        }
        if (withMetadata) add("metadata@v1");
        if (withController) add("controller@v1");
        if (withGroup) add("_yaacc_group@v1");
        if (withVisualizer) {
            add("visualizer@v1");
            if (visualizerSupport) support += ",\"visualizer@v1_support\":{\"buffer_capacity\":4096}";
        }
        send("client/hello", "{\"name\":\"Scripted\",\"supported_roles\":[" + roles + "]" + support + ",\"supported_pair_methods\":" + methods +
                                 ",\"unpaired_access\":{\"enabled\":" + (allowUnpaired ? "true" : "false") + "}}");
        sp::Json activate;
        bool got = receive(activate) && typeOf(activate) == "server/activate";
        if (keepActivation) lastActivate = activate;
        return got;
    }

    void send(const std::string& type, const std::string& payload) {
        std::string t = "{\"type\":\"" + type + "\",\"payload\":" + payload + "}";
        std::vector<uint8_t> plain{0};
        plain.insert(plain.end(), t.begin(), t.end());
        std::vector<uint8_t> ct = transport.encrypt(plain.data(), plain.size());
        server->onMessage(false, ct.data(), ct.size());
    }

    /// The next JSON message the server sent. @return false if there is none
    bool receive(sp::Json& out) {
        if (serverWire.binaries.empty()) return false;
        std::vector<uint8_t> ct = serverWire.binaries.front();
        serverWire.binaries.pop_front();
        std::vector<uint8_t> plain;
        if (!transport.decrypt(ct.data(), ct.size(), plain) || plain.empty() || plain[0] != 0) return false;
        return sp::Json::parse((const char*)plain.data() + 1, plain.size() - 1, out);
    }
    bool silent() const { return serverWire.binaries.empty(); }

    static std::string b64(const uint8_t* d, size_t n) { return sp::base64UrlEncode(d, n); }

    /// The operator picked the static code and the device started the attempt (pair-init with the current index).
    bool startStatic(uint32_t index = 1) {
        if (!server->pairWithStaticCode()) return false;
        sp::Json act;
        if (!receive(act) || typeOf(act) != "server/activate") return false;
        send("client/pair-init", "{\"pairing_index\":" + std::to_string(index) + "}");
        return true;
    }

    /// Reads server/pair-auth and answers it as the responder for {@code code}; leaves server/pair-confirm for the test to read.
    bool answerAuth(const char* code, uint32_t index = 1) {
        sp::Json auth;
        if (!receive(auth) || typeOf(auth) != "server/pair-auth") return false;
        std::vector<uint8_t> ya;
        if (!sp::base64UrlDecode(auth.get("payload")->get("pake_msg_1")->asString(), ya) || ya.size() != 32) return false;
        sid = sp::pakeSid(transport.handshakeHash(), index, 1);
        uint8_t scalar[32];
        seqKey(scalar, 88);
        std::string c(code);
        party.start(false, std::vector<uint8_t>(c.begin(), c.end()), sid, scalar);
        if (!party.finish(ya.data())) return false;
        send("client/pair-auth", "{\"pake_msg_2\":\"" + b64(party.share(), 32) + "\"}");
        return true;
    }

    /// Reads server/pair-confirm, checks the server's tag, and sends client/pair-confirm ({@code flip}: with a damaged tag).
    bool confirm(bool flip = false) {
        sp::Json c;
        if (!receive(c) || typeOf(c) != "server/pair-confirm") return false;
        std::vector<uint8_t> ta;
        if (!sp::base64UrlDecode(c.get("payload")->get("server_kc")->asString(), ta) || ta.size() != 64 || !party.verifyPeerTag(ta.data())) return false;
        uint8_t tb[64];
        party.tag(tb);
        if (flip) tb[3] ^= 1;
        send("client/pair-confirm", "{\"client_kc\":\"" + b64(tb, 64) + "\"}");
        return true;
    }

    /// client/pair-finalize with the PSK wrapped under the key of the run.
    void finalize(const uint8_t psk[32], bool damage = false) {
        uint8_t w[48];
        sp::wrapValue(suite, sp::WrapKind::Psk, sid, party.sessionKey(), psk, w);
        if (damage) w[7] ^= 1;
        send("client/pair-finalize", "{\"wrapped_psk\":\"" + b64(w, 48) + "\"}");
    }
};

}  // namespace tst
