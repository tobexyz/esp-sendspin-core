// The static pairing code flow (CPace): the client session against a hand-driven server (CodeRig), and the core client against the core server end to end.
#include "check.h"
#include "cpace.h"
#include "fake_server.h"
#include "pair_rig.h"
#include "pairing_codes.h"
#include "pairing_window.h"

using sp::Json;
using tst::Pair;
using tst::Rig;

namespace {

const char* kCode = "12345678";

std::string b64(const uint8_t* d, size_t n) { return sp::base64UrlEncode(d, n); }

// ------------------------------------------------------------------ the client against a hand-driven server

/// A client with a static code, its records and the pairing window, on a Sentinel-keyed connection; the test plays the server (role A of the PAKE).
struct CodeRig {
    Rig r;
    sp::PairingRecords records{5};
    sp::PairingWindow window;
    sp::cpace::Party server;
    std::vector<uint8_t> sid;
    uint32_t index = 0;

    explicit CodeRig(const char* code = kCode, bool allowUnpaired = false) : r(allowUnpaired) {
        r.cfg.staticCode = code;
        r.cfg.window = &window;
        r.cfg.records = &records;
        r.reconfigure();
    }
    int64_t now() { return r.wire.now; }

    /// The handshake with the Sentinel PSK and the hello exchange; returns the client/hello the client sent.
    Json connect() {
        CHECK(r.handshake());
        r.sendJson("server/hello", "{\"name\":\"Server\"}");
        Json hello;
        CHECK(r.receiveJson(hello));
        return hello;
    }

    void activateStatic() {
        r.sendJson("server/activate", "{\"activities\":[\"pairing\"],\"active_roles\":[],\"pairing\":{\"method\":\"static_pairing_code\"}}");
        index++;
    }

    Json next() {
        Json j;
        CHECK(r.receiveJson(j));
        return j;
    }
    bool hasMessage() { return !r.wire.binaries.empty(); }
    // safe readers: a missing message or field reads as "" or -1 (a failing check, not a crash)
    static std::string type(const Json& j) {
        const Json* t = j.get("type");
        return t != nullptr && t->isString() ? t->asString() : std::string("<none>");
    }
    static const Json& payload(const Json& j) {
        static const Json empty = Json::object();
        const Json* p = j.get("payload");
        return p != nullptr && p->isObject() ? *p : empty;
    }
    static std::string str(const Json& j, const char* key) {
        const Json* v = payload(j).get(key);
        return v != nullptr && v->isString() ? v->asString() : std::string();
    }
    static int64_t num(const Json& j, const char* key) {
        const Json* v = payload(j).get(key);
        return v != nullptr && v->isInt() ? v->asInt() : -1;
    }

    /// Plays the server's side of the PAKE: sends server/pair-auth with the share for {@code code}. The client's answer is left in the queue.
    void sendPairAuth(const char* code) {
        sid = sp::pakeSid(r.transport.handshakeHash(), index, 1);
        uint8_t scalar[32];
        tst::seqKey(scalar, 77);
        std::string c(code);
        server.start(true, std::vector<uint8_t>(c.begin(), c.end()), sid, scalar);
        r.sendJson("server/pair-auth", "{\"pake_msg_1\":\"" + b64(server.share(), 32) + "\"}");
    }

    /// Takes client/pair-auth, finishes the run and sends server/pair-confirm.
    void sendPairConfirm() {
        Json auth = next();
        CHECK_STR(type(auth), "client/pair-auth");
        std::vector<uint8_t> yb;
        CHECK(sp::base64UrlDecode(str(auth, "pake_msg_2"), yb));
        CHECK_EQ(yb.size(), (size_t)32);
        CHECK(server.finish(yb.data()));
        uint8_t ta[64];
        server.tag(ta);
        r.sendJson("server/pair-confirm", "{\"server_kc\":\"" + b64(ta, 64) + "\"}");
    }
};

}  // namespace

TEST(code_client_offers_the_static_code_only_with_a_code_and_a_window) {
    CodeRig a;
    Json hello = a.connect();
    const Json* m = CodeRig::payload(hello).get("supported_pair_methods");
    CHECK(m->get("pairing_psk") != nullptr);
    const Json* s = m->get("static_pairing_code");
    CHECK(s != nullptr && s->isObject());
    CHECK_STR(s->get("locations")->at(0).asString(), "device");

    CodeRig noWindow;
    noWindow.r.cfg.window = nullptr;
    noWindow.r.reconfigure();
    CHECK(noWindow.connect().get("payload")->get("supported_pair_methods")->get("static_pairing_code") == nullptr);

    CodeRig noCode("");
    CHECK(noCode.connect().get("payload")->get("supported_pair_methods")->get("static_pairing_code") == nullptr);
}

TEST(code_client_without_a_window_says_pending_and_names_the_gesture) {
    CodeRig c;
    c.connect();
    c.activateStatic();
    Json pending = c.next();
    CHECK_STR(CodeRig::type(pending), "client/pair-pending");
    CHECK_EQ(CodeRig::num(pending, "pairing_index"), (int64_t)1);
    CHECK(CodeRig::payload(pending).get("message") != nullptr);
    CHECK(CodeRig::str(pending, "message").size() <= 200);
    CHECK(!c.hasMessage());  // no pair-init without a window
    CHECK(!c.r.session->closed());
    c.r.wire.now += 10000000;
    c.r.session->tick();
    CHECK(!c.hasMessage());
}

TEST(code_client_starts_the_attempt_when_the_gesture_opens_the_window) {
    CodeRig c;
    c.connect();
    c.activateStatic();
    CHECK_STR(CodeRig::type(c.next()), "client/pair-pending");
    c.r.wire.now += 3000000;
    c.window.open(c.now());
    c.r.session->tick();
    Json init = c.next();
    CHECK_STR(CodeRig::type(init), "client/pair-init");
    CHECK_EQ(CodeRig::num(init, "pairing_index"), (int64_t)1);
    CHECK(CodeRig::payload(init).get("commit_B") == nullptr);  // the static flow has no commitment
    c.r.session->tick();
    CHECK(!c.hasMessage());  // once
}

TEST(code_client_with_an_open_window_starts_at_once_without_pending) {
    CodeRig c;
    c.connect();
    c.window.open(c.now());
    c.activateStatic();
    CHECK_STR(CodeRig::type(c.next()), "client/pair-init");
    CHECK(!c.hasMessage());
}

TEST(code_client_full_run_ends_in_a_record_and_closes_the_window) {
    CodeRig c;
    c.connect();
    c.window.open(c.now());
    c.activateStatic();
    CHECK_STR(CodeRig::type(c.next()), "client/pair-init");
    c.sendPairAuth(kCode);
    c.sendPairConfirm();
    Json confirm = c.next();
    CHECK_STR(CodeRig::type(confirm), "client/pair-confirm");
    CHECK(confirm.get("payload")->get("wrapped_nonce_B") == nullptr);
    std::vector<uint8_t> tb;
    CHECK(sp::base64UrlDecode(CodeRig::str(confirm, "client_kc"), tb));
    CHECK_EQ(tb.size(), (size_t)64);
    CHECK(c.server.verifyPeerTag(tb.data()));
    Json fin = c.next();  // sent back to back, without waiting for the server
    CHECK_STR(CodeRig::type(fin), "client/pair-finalize");
    std::vector<uint8_t> wrapped;
    CHECK(sp::base64UrlDecode(CodeRig::str(fin, "wrapped_psk"), wrapped));
    CHECK_EQ(wrapped.size(), (size_t)48);
    uint8_t psk[32];
    CHECK(sp::unwrapValue(sp::Suite::ChaChaPoly, sp::WrapKind::Psk, c.sid, c.server.sessionKey(), wrapped.data(), psk));
    CHECK(c.records.find(sp::base64UrlEncode(c.r.serverPub, 32)) == nullptr);  // nothing is persisted before the server confirms
    CHECK(c.window.isOpen(c.now()));

    c.r.sendJson("server/pair-finalize", "{}");
    const sp::PairingRecord* rec = c.records.find(sp::base64UrlEncode(c.r.serverPub, 32));
    CHECK(rec != nullptr);
    if (rec != nullptr) CHECK_STR(tst::hex(rec->psk, 32), tst::hex(psk, 32));
    CHECK_EQ(c.r.wire.recordsChangedCount, 1);
    CHECK(c.r.session->pairingResult() == "paired");
    CHECK(!c.window.isOpen(c.now()));  // a completed pairing closes the window
}

TEST(code_client_a_wrong_code_aborts_with_a_mismatch_and_counts_against_the_window) {
    CodeRig c;
    c.connect();
    c.window.open(c.now());
    c.activateStatic();
    c.next();  // pair-init
    c.sendPairAuth("87654321");
    c.sendPairConfirm();
    Json abort = c.next();
    CHECK_STR(CodeRig::type(abort), "pair/abort");
    CHECK_STR(CodeRig::str(abort, "reason"), "pairing_code_mismatch");
    CHECK(!c.hasMessage());  // no client/pair-confirm, no wrapped PSK
    CHECK(c.records.size() == 0);
    CHECK(!c.r.session->closed());
    CHECK(c.window.isOpen(c.now()) && !c.window.exhausted());
    CHECK(!c.r.session->pairing());
}

TEST(code_client_pairing_messages_in_flight_after_its_own_abort_are_discarded_silently) {
    CodeRig c;
    c.connect();
    c.window.open(c.now());
    c.activateStatic();
    c.next();
    c.sendPairAuth("87654321");
    c.sendPairConfirm();
    CHECK_STR(CodeRig::type(c.next()), "pair/abort");
    c.sendPairAuth(kCode);  // sent by the server before it saw the abort
    CHECK(!c.r.session->closed());
    CHECK(!c.hasMessage());
    c.r.sendJson("server/pair-confirm", "{\"server_kc\":\"" + b64(std::vector<uint8_t>(64, 1).data(), 64) + "\"}");
    CHECK(!c.r.session->closed());
    // the next activation starts afresh, with the next index
    c.activateStatic();
    Json init = c.next();
    CHECK_STR(CodeRig::type(init), "client/pair-init");
    CHECK_EQ(CodeRig::num(init, "pairing_index"), (int64_t)2);
}

TEST(code_client_the_fifth_failed_attempt_exhausts_the_window) {
    CodeRig c;
    c.connect();
    c.window.open(c.now());
    for (int i = 1; i <= 5; i++) {
        c.activateStatic();
        Json init = c.next();
        CHECK_STR(CodeRig::type(init), "client/pair-init");
        CHECK_EQ(CodeRig::num(init, "pairing_index"), (int64_t)i);
        c.sendPairAuth("00000000");
        c.sendPairConfirm();
        CHECK_STR(CodeRig::type(c.next()), "pair/abort");
    }
    CHECK(c.window.exhausted());
    CHECK(c.window.isOpen(c.now()));
    c.activateStatic();
    CHECK_STR(CodeRig::type(c.next()), "client/pair-pending");  // an exhausted window holds the attempt back
    CHECK(!c.hasMessage());
    c.window.open(c.now());  // a new gesture opens a new window
    c.r.session->tick();
    CHECK_STR(CodeRig::type(c.next()), "client/pair-init");
}

TEST(code_client_a_share_of_small_order_is_a_protocol_error_and_closes) {
    CodeRig c;
    c.connect();
    c.window.open(c.now());
    c.activateStatic();
    c.next();
    uint8_t zero[32] = {0};
    c.r.sendJson("server/pair-auth", "{\"pake_msg_1\":\"" + b64(zero, 32) + "\"}");
    CHECK(c.r.session->closed());
    CHECK(!c.hasMessage());  // closed without a message
    CHECK(c.records.size() == 0);
}

TEST(code_client_malformed_pairing_fields_are_protocol_errors) {
    const char* bad[] = {"{}", "{\"pake_msg_1\":5}", "{\"pake_msg_1\":\"AAAA\"}", "{\"pake_msg_1\":\"!!!\"}"};
    for (const char* b : bad) {
        CodeRig c;
        c.connect();
        c.window.open(c.now());
        c.activateStatic();
        c.next();
        c.r.sendJson("server/pair-auth", b);
        CHECK(c.r.session->closed());
    }
}

TEST(code_client_messages_out_of_sequence_are_protocol_errors) {
    {  // pair-auth before the attempt started (the window is closed)
        CodeRig c;
        c.connect();
        c.activateStatic();
        c.next();
        uint8_t share[32] = {9};
        c.r.sendJson("server/pair-auth", "{\"pake_msg_1\":\"" + b64(share, 32) + "\"}");
        CHECK(c.r.session->closed());
    }
    {  // pair-confirm without a pair-auth
        CodeRig c;
        c.connect();
        c.window.open(c.now());
        c.activateStatic();
        c.next();
        c.r.sendJson("server/pair-confirm", "{\"server_kc\":\"" + b64(std::vector<uint8_t>(64, 1).data(), 64) + "\"}");
        CHECK(c.r.session->closed());
    }
    {  // a second pair-auth
        CodeRig c;
        c.connect();
        c.window.open(c.now());
        c.activateStatic();
        c.next();
        c.sendPairAuth(kCode);
        c.next();  // client/pair-auth
        c.r.sendJson("server/pair-auth", "{\"pake_msg_1\":\"" + b64(c.server.share(), 32) + "\"}");
        CHECK(c.r.session->closed());
    }
    {  // server/pair-finalize before the client sent its PSK
        CodeRig c;
        c.connect();
        c.window.open(c.now());
        c.activateStatic();
        c.next();
        c.r.sendJson("server/pair-finalize", "{}");
        CHECK(c.r.session->closed());
        CHECK(c.records.size() == 0);
    }
}

TEST(code_client_the_attempt_times_out_two_minutes_after_pair_init) {
    CodeRig c;
    c.connect();
    c.window.open(c.now());
    c.activateStatic();
    c.next();
    c.r.wire.now += 119000000;
    c.r.session->tick();
    CHECK(!c.hasMessage());
    c.r.wire.now += 2000000;
    c.r.session->tick();
    Json abort = c.next();
    CHECK_STR(CodeRig::type(abort), "pair/abort");
    CHECK_STR(CodeRig::str(abort, "reason"), "attempt_timeout");
    CHECK(c.r.session->pairingResult() == "timeout");
    CHECK(!c.window.exhausted());  // a timeout neither closes nor exhausts the window
    CHECK(c.window.isOpen(c.now()));
}

TEST(code_client_a_cancelling_activation_abandons_the_attempt) {
    CodeRig c;
    c.connect();
    c.window.open(c.now());
    c.activateStatic();
    c.next();
    c.sendPairAuth(kCode);
    c.next();  // client/pair-auth
    c.r.sendJson("server/activate", "{\"activities\":[],\"active_roles\":[]}");
    CHECK(!c.r.session->closed());
    CHECK(!c.hasMessage());
    CHECK(!c.window.exhausted());
    // the attempt is gone: a confirm now is out of sequence
    c.r.sendJson("server/pair-confirm", "{\"server_kc\":\"" + b64(std::vector<uint8_t>(64, 1).data(), 64) + "\"}");
    CHECK(c.r.session->closed());
}

TEST(code_client_refuses_a_method_it_does_not_offer_and_still_counts_the_activation) {
    CodeRig noCode("");
    noCode.connect();
    noCode.activateStatic();
    Json abort = noCode.next();
    CHECK_STR(CodeRig::type(abort), "pair/abort");
    CHECK_STR(CodeRig::str(abort, "reason"), "method_not_supported");
    CHECK(!noCode.r.session->closed());
    // the Pairing PSK method needs the pairing PSK as the matched PSK: on a Sentinel connection it is refused too, and the index went up twice
    noCode.r.sendJson("server/activate", "{\"activities\":[\"pairing\"],\"active_roles\":[],\"pairing\":{\"method\":\"pairing_psk\"}}");
    CHECK_STR(CodeRig::type(noCode.next()), "pair/abort");
    CHECK(!noCode.hasMessage());
}

TEST(code_client_counts_a_refused_activation_in_the_pairing_index) {
    CodeRig c;
    c.connect();
    c.r.sendJson("server/activate", "{\"activities\":[\"pairing\"],\"active_roles\":[],\"pairing\":{\"method\":\"dynamic_pairing_code\",\"format\":\"digits\"}}");
    CHECK_STR(CodeRig::type(c.next()), "pair/abort");  // not offered
    c.index++;                                         // the server counted that activation
    c.window.open(c.now());
    c.activateStatic();
    Json init = c.next();
    CHECK_STR(CodeRig::type(init), "client/pair-init");
    CHECK_EQ(CodeRig::num(init, "pairing_index"), (int64_t)2);
}

TEST(code_client_the_window_admits_one_connection_and_a_drop_frees_it) {
    CodeRig a, b;
    b.r.cfg.window = &a.window;  // one device, one window, two connections
    b.r.reconfigure();
    a.connect();
    b.connect();
    a.window.open(a.now());
    a.activateStatic();
    CHECK_STR(CodeRig::type(a.next()), "client/pair-init");
    b.activateStatic();
    CHECK_STR(CodeRig::type(b.next()), "client/pair-pending");  // the window carries the first attempt of the other connection
    b.r.session->tick();
    CHECK(!b.hasMessage());
    a.r.session->onDisconnected();
    b.r.session->tick();
    CHECK_STR(CodeRig::type(b.next()), "client/pair-init");
}

TEST(code_client_a_paired_connection_may_not_pair) {
    // pairing on a connection keyed by a long-term PSK is unauthorized
    CodeRig c;
    uint8_t lt[32];
    tst::seqKey(lt, 66);
    c.records.put(sp::base64UrlEncode(c.r.serverPub, 32), lt, {});
    CHECK(c.r.handshake(lt, lt, "lt"));
    c.r.sendJson("server/hello", "{\"name\":\"Server\"}");
    Json hello;
    CHECK(c.r.receiveJson(hello));
    c.activateStatic();
    CHECK(c.r.session->closed());
}

// ------------------------------------------------------------------ the core client against the core server

namespace {
struct CodePair : Pair {
    sp::PairingWindow window;
    explicit CodePair(sp::Suite suite = sp::Suite::ChaChaPoly, bool allowUnpaired = false) : Pair(allowUnpaired, true) {
        clientCfg.staticCode = kCode;
        clientCfg.window = &window;
        clientCfg.suite = suite;
        rebuild();
    }
};
}  // namespace

TEST(code_e2e_the_operator_pairs_with_the_static_code_after_the_gesture) {
    CodePair p;
    p.server->start();
    p.client->start();
    p.pump();
    CHECK(p.server->phase() == sp::ServerSession::Held);
    CHECK(p.server->hold() == sp::Hold::PairingRequired);
    CHECK(p.server->client().offersStaticCode);

    CHECK(p.server->pairWithStaticCode());
    p.pump();
    CHECK(p.server->pairState() == sp::ServerSession::PairState::CodeWaitInit);
    CHECK(!p.server->deviceMessage().empty());  // the client says what to do on the device

    CHECK(p.server->provideCode("1234-5678"));  // typed early, grouped
    p.advance(4000000);
    p.window.open(p.clientWire.now);
    p.client->tick();
    p.pump();

    CHECK_EQ(p.listener.paired, 1);
    CHECK(p.server->paired() && p.client->paired());
    CHECK(p.client->roleActive());
    CHECK(p.server->active());
    const sp::PairingRecord* r = p.clientRecords.find(p.serverId());
    CHECK(r != nullptr);
    if (r != nullptr) CHECK_STR(tst::hex(r->psk, 32), tst::hex(p.listener.pairedPsk, 32));
    CHECK(!p.window.isOpen(p.clientWire.now));
    CHECK(p.listener.closed.empty() && !p.client->closed());
}

TEST(code_e2e_works_with_the_aes_suite_too) {
    CodePair p(sp::Suite::AesGcm);
    p.window.open(p.clientWire.now);
    p.server->start();
    p.client->start();
    p.pump();
    CHECK(p.server->pairWithStaticCode());
    p.pump();
    CHECK(p.server->provideCode(kCode));
    p.pump();
    CHECK_EQ(p.listener.paired, 1);
    CHECK(p.server->paired() && p.client->paired());
}

TEST(code_e2e_the_code_may_be_typed_after_the_client_started) {
    CodePair p;
    p.window.open(p.clientWire.now);
    p.server->start();
    p.client->start();
    p.pump();
    CHECK(p.server->pairWithStaticCode());
    p.pump();
    CHECK(p.server->pairState() == sp::ServerSession::PairState::CodeWaitCode);  // the client's pair-init is in; the server waits for the operator
    CHECK_EQ(p.listener.paired, 0);
    CHECK(p.server->provideCode(kCode));
    p.pump();
    CHECK_EQ(p.listener.paired, 1);
}

TEST(code_e2e_a_wrong_code_pairs_nothing_and_the_operator_may_retry) {
    CodePair p;
    p.window.open(p.clientWire.now);
    p.server->start();
    p.client->start();
    p.pump();
    CHECK(p.server->pairWithStaticCode());
    p.pump();
    CHECK(p.server->provideCode("00000000"));
    p.pump();
    CHECK_EQ(p.listener.paired, 0);
    CHECK_EQ(p.listener.pairFailed, 1);
    CHECK_STR(p.listener.failReason, "pairing_code_mismatch");
    CHECK(p.clientRecords.size() == 0);
    CHECK(p.server->phase() == sp::ServerSession::Held);
    CHECK(p.server->hold() == sp::Hold::PairingFailed);
    CHECK(!p.client->closed() && !p.server->closed());
    CHECK(p.window.isOpen(p.clientWire.now) && !p.window.exhausted());

    CHECK(p.server->pairWithStaticCode());
    p.pump();
    CHECK(p.server->provideCode(kCode));
    p.pump();
    CHECK_EQ(p.listener.paired, 1);
    CHECK(p.server->paired() && p.client->paired());
}

TEST(code_e2e_a_malformed_entry_is_refused_and_the_attempt_waits) {
    CodePair p;
    p.window.open(p.clientWire.now);
    p.server->start();
    p.client->start();
    p.pump();
    CHECK(p.server->pairWithStaticCode());
    p.pump();
    CHECK(!p.server->provideCode("1234567"));
    CHECK(!p.server->provideCode("1234567a"));
    CHECK(!p.server->provideCode("123456789"));
    CHECK(p.server->pairState() == sp::ServerSession::PairState::CodeWaitCode);
    CHECK(p.server->provideCode(kCode));
    p.pump();
    CHECK_EQ(p.listener.paired, 1);
}

TEST(code_e2e_the_method_needs_a_client_that_offers_it) {
    Pair p(false, true);  // no static code on the client
    p.server->start();
    p.client->start();
    p.pump();
    CHECK(!p.server->client().offersStaticCode);
    CHECK(!p.server->pairWithStaticCode());
    CHECK(!p.server->provideCode(kCode));
}

TEST(code_e2e_a_paired_client_reconnects_with_the_record) {
    CodePair p;
    p.window.open(p.clientWire.now);
    p.server->start();
    p.client->start();
    p.pump();
    CHECK(p.server->pairWithStaticCode());
    p.pump();
    CHECK(p.server->provideCode(kCode));
    p.pump();
    CHECK_EQ(p.listener.paired, 1);
    p.rebuild();
    CHECK(p.connect());
    CHECK_EQ(p.listener.paired, 1);
    CHECK(p.client->paired() && p.server->paired());
    CHECK(p.client->roleActive());
}
