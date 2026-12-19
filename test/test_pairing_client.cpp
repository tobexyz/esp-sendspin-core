// The client session's pairing rules (PSK choice, the activation rules, the Pairing PSK flow, the re-handshake) against a hand-driven server.
#include "check.h"
#include "fake_server.h"

using sp::Json;
using tst::Rig;

namespace {
void psk(uint8_t* out, uint8_t seed) { tst::seqKey(out, seed); }

/// The hello exchange: the server says hello and reads client/hello.
void hello(Rig& r) {
    r.sendJson("server/hello", "{\"name\":\"Server\"}");
    Json h;
    CHECK(r.receiveJson(h));
}

/// A rig whose client has the pairing PSK and the records.
struct PairRig {
    Rig r;
    sp::PairingRecords records{5};
    uint8_t pairingPsk[32];
    PairRig(bool allowUnpaired = true) : r(allowUnpaired) {
        psk(pairingPsk, 50);
        memcpy(r.cfg.pairingPsk, pairingPsk, 32);
        r.cfg.hasPairingPsk = true;
        r.cfg.records = &records;
        r.reconfigure();
    }
    std::string serverId() { return sp::base64UrlEncode(r.serverPub, 32); }
};
}  // namespace

TEST(client_psk_the_pairing_psk_is_taken_when_the_server_names_it) {
    PairRig p;
    CHECK(p.r.handshake(p.pairingPsk, p.pairingPsk, "pr"));
    CHECK(p.r.session->psk() == sp::PskKind::Pairing);
    CHECK(!p.r.session->paired());
}

TEST(client_psk_a_long_term_record_is_taken_when_the_server_names_it) {
    PairRig p;
    uint8_t lt[32];
    psk(lt, 60);
    p.records.put(p.serverId(), lt, {});
    CHECK(p.r.handshake(lt, lt, "lt"));
    CHECK(p.r.session->psk() == sp::PskKind::LongTerm);
    CHECK(p.r.session->paired());
}

TEST(client_psk_an_unknown_psk_falls_back_to_the_sentinel) {
    PairRig p;
    uint8_t unknown[32];
    psk(unknown, 61);
    CHECK(p.r.handshake(nullptr, unknown, "lt"));  // message 2 is under the Sentinel
    CHECK(p.r.session->psk() == sp::PskKind::Sentinel);
    PairRig q;
    CHECK(q.r.handshake(nullptr, unknown, "pr"));
    CHECK(q.r.session->psk() == sp::PskKind::Sentinel);
}

TEST(client_psk_a_psk_held_under_another_category_is_a_miss) {
    PairRig p;
    uint8_t lt[32];
    psk(lt, 62);
    p.records.put(p.serverId(), lt, {});
    CHECK(p.r.handshake(nullptr, lt, "pr"));  // the id is that of a long-term PSK but the server calls it a pairing PSK
    CHECK(p.r.session->psk() == sp::PskKind::Sentinel);
}

TEST(client_psk_a_record_of_another_server_fails_the_handshake) {
    PairRig p;
    uint8_t lt[32], other[32];
    psk(lt, 63);
    psk(other, 64);
    p.records.put(sp::base64UrlEncode(other, 32), lt, {});  // this PSK belongs to another server
    CHECK(!p.r.handshake(lt, lt, "lt"));
    CHECK(p.r.session->closed());
}

TEST(client_hello_offers_the_pairing_psk_method_with_its_location) {
    PairRig p;
    CHECK(p.r.handshake());
    p.r.sendJson("server/hello", "{\"name\":\"S\"}");
    Json h;
    CHECK(p.r.receiveJson(h));
    const Json* m = h.get("payload")->get("supported_pair_methods")->get("pairing_psk");
    CHECK(m != nullptr && m->isObject());
    CHECK_STR(m->get("locations")->at(0).asString(), "device");
}

TEST(client_activation_a_long_term_session_may_not_declare_pairing) {
    PairRig p;
    uint8_t lt[32];
    psk(lt, 65);
    p.records.put(p.serverId(), lt, {});
    CHECK(p.r.handshake(lt, lt, "lt"));
    hello(p.r);
    p.r.sendJson("server/activate", "{\"activities\":[\"pairing\"],\"active_roles\":[],\"pairing\":{\"method\":\"pairing_psk\"}}");
    CHECK(p.r.session->closed());
    Json g;
    CHECK(p.r.receiveJson(g));
    CHECK_STR(g.get("payload")->get("reason")->asString(), "unauthorized");
}

TEST(client_activation_pairing_methods_the_psk_does_not_allow_are_aborted_and_the_connection_stays) {
    {
        PairRig p;  // a Sentinel session may not use the Pairing PSK method
        CHECK(p.r.handshake());
        hello(p.r);
        p.r.sendJson("server/activate", "{\"activities\":[\"pairing\"],\"active_roles\":[],\"pairing\":{\"method\":\"pairing_psk\"}}");
        Json a;
        CHECK(p.r.receiveJson(a));
        CHECK_STR(a.get("type")->asString(), "pair/abort");
        CHECK_STR(a.get("payload")->get("reason")->asString(), "method_not_supported");
        CHECK(!p.r.session->closed());
    }
    {
        PairRig p;  // a pairing-PSK session may not use a code method (not offered by this device)
        CHECK(p.r.handshake(p.pairingPsk, p.pairingPsk, "pr"));
        hello(p.r);
        p.r.sendJson("server/activate", "{\"activities\":[\"pairing\"],\"active_roles\":[],\"pairing\":{\"method\":\"static_pairing_code\"}}");
        Json a;
        CHECK(p.r.receiveJson(a));
        CHECK_STR(a.get("payload")->get("reason")->asString(), "method_not_supported");
        CHECK(!p.r.session->closed());
    }
    {
        PairRig p;  // the pairing object is missing
        CHECK(p.r.handshake(p.pairingPsk, p.pairingPsk, "pr"));
        hello(p.r);
        p.r.sendJson("server/activate", "{\"activities\":[\"pairing\"],\"active_roles\":[]}");
        Json a;
        CHECK(p.r.receiveJson(a));
        CHECK_STR(a.get("type")->asString(), "pair/abort");
    }
}

TEST(client_pairing_psk_flow_sends_init_and_finalize_together_and_persists_on_the_servers_answer) {
    PairRig p;
    CHECK(p.r.handshake(p.pairingPsk, p.pairingPsk, "pr"));
    hello(p.r);
    p.r.sendJson("server/activate", "{\"activities\":[\"pairing\"],\"active_roles\":[],\"pairing\":{\"method\":\"pairing_psk\"}}");
    Json init, fin;
    CHECK(p.r.receiveJson(init));
    CHECK(p.r.receiveJson(fin));
    CHECK_STR(init.get("type")->asString(), "client/pair-init");
    CHECK_EQ(init.get("payload")->get("pairing_index")->asInt(), (int64_t)1);
    CHECK_STR(fin.get("type")->asString(), "client/pair-finalize");
    std::vector<uint8_t> newPsk;
    CHECK(sp::base64UrlDecode(fin.get("payload")->get("long_term_psk")->asString(), newPsk));
    CHECK_EQ(newPsk.size(), (size_t)32);
    uint8_t sn[32];
    sp::sentinelPsk(sn);
    CHECK(memcmp(newPsk.data(), sn, 32) != 0);
    CHECK(memcmp(newPsk.data(), p.pairingPsk, 32) != 0);
    CHECK(p.r.session->pairing());
    CHECK_EQ(p.records.size(), (size_t)0);  // not before the server confirms

    p.r.sendJson("server/pair-finalize", "{}");
    CHECK(!p.r.session->pairing());
    CHECK_EQ(p.records.size(), (size_t)1);
    const sp::PairingRecord* rec = p.records.find(p.serverId());
    CHECK(rec != nullptr && memcmp(rec->psk, newPsk.data(), 32) == 0);
    CHECK_EQ(p.r.wire.recordsChangedCount, 1);
}

TEST(client_pairing_index_counts_the_pairing_activations_since_the_handshake) {
    PairRig p;
    CHECK(p.r.handshake(p.pairingPsk, p.pairingPsk, "pr"));
    hello(p.r);
    const char* a = "{\"activities\":[\"pairing\"],\"active_roles\":[],\"pairing\":{\"method\":\"pairing_psk\"}}";
    p.r.sendJson("server/activate", a);
    Json j;
    CHECK(p.r.receiveJson(j));
    CHECK_EQ(j.get("payload")->get("pairing_index")->asInt(), (int64_t)1);
    CHECK(p.r.receiveJson(j));
    p.r.sendJson("server/activate", a);  // a second attempt on the same connection; the first was not finalised: nothing was persisted
    CHECK(p.r.receiveJson(j));
    CHECK_EQ(j.get("payload")->get("pairing_index")->asInt(), (int64_t)2);
    CHECK_EQ(p.records.size(), (size_t)0);
}

TEST(client_a_cancelling_activation_discards_the_attempt) {
    PairRig p;
    CHECK(p.r.handshake(p.pairingPsk, p.pairingPsk, "pr"));
    hello(p.r);
    p.r.sendJson("server/activate", "{\"activities\":[\"pairing\"],\"active_roles\":[],\"pairing\":{\"method\":\"pairing_psk\"}}");
    Json j;
    CHECK(p.r.receiveJson(j));
    CHECK(p.r.receiveJson(j));
    CHECK(p.r.session->pairing());
    p.r.sendJson("server/activate", "{\"activities\":[],\"active_roles\":[]}");
    CHECK(!p.r.session->pairing());
    p.r.sendJson("server/pair-finalize", "{}");  // late: there is nothing to confirm
    CHECK(p.r.session->closed());
    CHECK_EQ(p.records.size(), (size_t)0);
}

TEST(client_pair_abort_of_the_server_ends_the_attempt) {
    PairRig p;
    CHECK(p.r.handshake(p.pairingPsk, p.pairingPsk, "pr"));
    hello(p.r);
    p.r.sendJson("server/activate", "{\"activities\":[\"pairing\"],\"active_roles\":[],\"pairing\":{\"method\":\"pairing_psk\"}}");
    Json j;
    CHECK(p.r.receiveJson(j));
    CHECK(p.r.receiveJson(j));
    p.r.sendJson("pair/abort", "{\"reason\":\"user_cancelled\"}");
    CHECK(!p.r.session->pairing());
    CHECK(!p.r.session->closed());
}

TEST(client_unpair_removes_the_record_says_goodbye_and_closes_an_unpaired_session_ignores_it) {
    {
        PairRig p;
        uint8_t lt[32];
        psk(lt, 66);
        p.records.put(p.serverId(), lt, {});
        CHECK(p.r.handshake(lt, lt, "lt"));
        hello(p.r);
        p.r.sendJson("server/activate", "{\"activities\":[],\"active_roles\":[]}");
        p.r.sendJson("server/unpair", "{}");
        CHECK(p.r.session->closed());
        CHECK_EQ(p.records.size(), (size_t)0);
        Json g;
        CHECK(p.r.receiveJson(g));
        CHECK_STR(g.get("payload")->get("reason")->asString(), "unpaired");
        CHECK_EQ(p.r.wire.recordsChangedCount, 1);
    }
    {
        PairRig p;
        uint8_t lt[32];
        psk(lt, 67);
        p.records.put(p.serverId(), lt, {});
        CHECK(p.r.handshake());  // the Sentinel
        hello(p.r);
        p.r.sendJson("server/activate", "{\"activities\":[],\"active_roles\":[]}");
        p.r.sendJson("server/unpair", "{}");
        CHECK(!p.r.session->closed());
        CHECK_EQ(p.records.size(), (size_t)1);  // an unpaired session does not remove a record
    }
}

TEST(client_rehandshake_switches_the_psk_and_the_keys) {
    PairRig p;
    CHECK(p.r.handshake());
    hello(p.r);
    p.r.sendJson("server/activate", "{\"activities\":[],\"active_roles\":[]}");
    CHECK(p.r.session->psk() == sp::PskKind::Sentinel);
    // message 1 to the pairing PSK; the prologue is the hash of the handshake before
    std::string prologue((const char*)p.r.transport.handshakeHash(), 32);
    tst::TestInitiator init(prologue, p.r.serverPriv, p.r.serverPub, p.r.cfg.staticPublic);
    uint8_t eph[32];
    tst::seqKey(eph, 90);
    std::string payload1 = "{\"psk_id\":\"" + sp::pskId(p.pairingPsk) + "\",\"psk_category\":\"pr\"}";
    std::vector<uint8_t> m1 = init.writeMessage1(payload1, eph);
    p.r.sendJson("noise/handshake", "{\"data\":\"" + sp::base64UrlEncode(m1.data(), m1.size()) + "\"}");
    CHECK(!p.r.session->closed());
    Json reply;
    CHECK(p.r.receiveJson(reply));  // message 2, still under the old keys
    CHECK_STR(reply.get("type")->asString(), "noise/handshake");
    std::vector<uint8_t> m2;
    CHECK(sp::base64UrlDecode(reply.get("payload")->get("data")->asString(), m2));
    std::string payload2;
    CHECK(init.readMessage2(m2, p.pairingPsk, payload2));
    CHECK_EQ(payload2, std::string("{}"));
    init.split(p.r.transport);  // the new keys
    CHECK(p.r.session->psk() == sp::PskKind::Pairing);
    // the first activation under the new keys works and starts the pairing
    p.r.sendJson("server/activate", "{\"activities\":[\"pairing\"],\"active_roles\":[],\"pairing\":{\"method\":\"pairing_psk\"}}");
    Json j;
    CHECK(p.r.receiveJson(j));
    CHECK_STR(j.get("type")->asString(), "client/pair-init");
    CHECK_EQ(j.get("payload")->get("pairing_index")->asInt(), (int64_t)1);  // counted since this handshake
}

TEST(client_rehandshake_to_an_unknown_psk_fails_without_a_fallback) {
    PairRig p;
    CHECK(p.r.handshake());
    hello(p.r);
    p.r.sendJson("server/activate", "{\"activities\":[],\"active_roles\":[]}");
    std::string prologue((const char*)p.r.transport.handshakeHash(), 32);
    tst::TestInitiator init(prologue, p.r.serverPriv, p.r.serverPub, p.r.cfg.staticPublic);
    uint8_t eph[32], unknown[32];
    tst::seqKey(eph, 91);
    psk(unknown, 92);
    std::string payload1 = "{\"psk_id\":\"" + sp::pskId(unknown) + "\",\"psk_category\":\"lt\"}";
    std::vector<uint8_t> m1 = init.writeMessage1(payload1, eph);
    p.r.sendJson("noise/handshake", "{\"data\":\"" + sp::base64UrlEncode(m1.data(), m1.size()) + "\"}");
    CHECK(p.r.session->closed());
}

TEST(client_nothing_but_the_handshake_goes_out_between_message_1_and_the_next_activation) {
    PairRig p;
    CHECK(p.r.handshake());
    hello(p.r);
    p.r.sendJson("server/activate", "{\"activities\":[],\"active_roles\":[]}");
    std::string prologue((const char*)p.r.transport.handshakeHash(), 32);
    tst::TestInitiator init(prologue, p.r.serverPriv, p.r.serverPub, p.r.cfg.staticPublic);
    uint8_t eph[32];
    tst::seqKey(eph, 93);
    std::string payload1 = "{\"psk_id\":\"" + sp::pskId(p.pairingPsk) + "\",\"psk_category\":\"pr\"}";
    std::vector<uint8_t> m1 = init.writeMessage1(payload1, eph);
    p.r.sendJson("noise/handshake", "{\"data\":\"" + sp::base64UrlEncode(m1.data(), m1.size()) + "\"}");
    CHECK_EQ(p.r.wire.binaries.size(), (size_t)1);  // message 2 only
    p.r.session->sendState();                       // a role asks for client/state: held back
    CHECK_EQ(p.r.wire.binaries.size(), (size_t)1);
}

TEST(client_a_state_change_during_a_rehandshake_is_sent_after_the_next_activation) {
    PairRig p;
    CHECK(p.r.handshake());
    hello(p.r);
    p.r.sendJson("server/activate", "{\"activities\":[\"playback\"],\"active_roles\":[\"visualizer@v1\"]}");
    Json j;
    CHECK(p.r.receiveJson(j));  // the first client/state
    CHECK_STR(j.get("type")->asString(), "client/state");
    std::string prologue((const char*)p.r.transport.handshakeHash(), 32);
    tst::TestInitiator init(prologue, p.r.serverPriv, p.r.serverPub, p.r.cfg.staticPublic);
    uint8_t eph[32];
    tst::seqKey(eph, 94);
    std::string payload1 = "{\"psk_id\":\"" + sp::pskId(p.pairingPsk) + "\",\"psk_category\":\"pr\"}";
    std::vector<uint8_t> m1 = init.writeMessage1(payload1, eph);
    p.r.sendJson("noise/handshake", "{\"data\":\"" + sp::base64UrlEncode(m1.data(), m1.size()) + "\"}");
    CHECK(p.r.receiveJson(j));  // message 2
    std::vector<uint8_t> m2;
    CHECK(sp::base64UrlDecode(j.get("payload")->get("data")->asString(), m2));
    std::string payload2;
    CHECK(init.readMessage2(m2, p.pairingPsk, payload2));
    init.split(p.r.transport);
    p.r.session->sendState();  // held back
    CHECK_EQ(p.r.wire.binaries.size(), (size_t)0);
    p.r.sendJson("server/activate", "{\"activities\":[\"playback\"],\"active_roles\":[\"visualizer@v1\"]}");
    CHECK(p.r.receiveJson(j));
    CHECK_STR(j.get("type")->asString(), "client/state");  // sent now, under the new keys
}
