// The server side of the static pairing code flow against a scripted client: the paths the real client never takes (a damaged tag or wrapping,
// out-of-sequence and malformed messages, a share of small order, the waiting limits).
#include "check.h"
#include "scripted_client.h"

using sp::ServerSession;
using tst::ScriptedClient;

namespace {
const char* kCode = "12345678";
using PS = ServerSession::PairState;
}  // namespace

TEST(codesrv_a_full_run_persists_the_unwrapped_psk_and_re_handshakes) {
    ScriptedClient c;
    CHECK(c.connect());
    CHECK(c.server->hold() == sp::Hold::PairingRequired);
    CHECK(c.server->client().offersStaticCode);
    CHECK(c.startStatic());
    CHECK(c.server->provideCode(kCode));
    CHECK(c.answerAuth(kCode));
    CHECK(c.confirm());
    uint8_t psk[32];
    tst::seqKey(psk, 123);
    c.finalize(psk);
    CHECK_EQ(c.listener.paired, 1);
    CHECK_STR(tst::hex(c.listener.pairedPsk, 32), tst::hex(psk, 32));
    sp::Json fin;
    CHECK(c.receive(fin));
    CHECK_STR(tst::typeOf(fin), "server/pair-finalize");
    sp::Json noise;
    CHECK(c.receive(noise));
    CHECK_STR(tst::typeOf(noise), "noise/handshake");  // the re-handshake to the new long-term PSK follows
    CHECK(c.server->pairState() == PS::Rehandshake);
}

TEST(codesrv_the_activation_names_the_method_and_nothing_else) {
    ScriptedClient c;
    CHECK(c.connect());
    CHECK(c.server->pairWithStaticCode());
    sp::Json act;
    CHECK(c.receive(act));
    const sp::Json& p = *act.get("payload");
    CHECK_EQ(p.get("activities")->size(), (size_t)1);
    CHECK_STR(p.get("activities")->at(0).asString(), "pairing");
    CHECK_EQ(p.get("active_roles")->size(), (size_t)0);
    CHECK_STR(p.get("pairing")->get("method")->asString(), "static_pairing_code");
    CHECK(p.get("pairing")->get("format") == nullptr);
    CHECK(c.server->pairState() == PS::CodeWaitInit);
}

TEST(codesrv_a_damaged_client_tag_aborts_with_a_mismatch_and_discards_the_wrapped_psk) {
    ScriptedClient c;
    CHECK(c.connect());
    CHECK(c.startStatic());
    CHECK(c.server->provideCode(kCode));
    CHECK(c.answerAuth(kCode));
    CHECK(c.confirm(true));
    sp::Json abort;
    CHECK(c.receive(abort));
    CHECK_STR(tst::typeOf(abort), "pair/abort");
    CHECK_STR(tst::fieldOf(abort, "reason"), "pairing_code_mismatch");
    CHECK_EQ(c.listener.pairFailed, 1);
    CHECK_STR(c.listener.failReason, "pairing_code_mismatch");
    uint8_t psk[32];
    tst::seqKey(psk, 123);
    c.finalize(psk);  // sent back to back by the client: discarded
    CHECK_EQ(c.listener.paired, 0);
    CHECK(!c.server->closed());
    CHECK(c.server->pairState() == PS::None);
}

TEST(codesrv_a_wrong_code_gives_a_tag_that_does_not_verify_at_the_client) {
    ScriptedClient c;
    CHECK(c.connect());
    CHECK(c.startStatic());
    CHECK(c.server->provideCode("00000000"));
    CHECK(c.answerAuth(kCode));
    CHECK(!c.confirm());  // server_kc does not verify under the client's code
    CHECK_EQ(c.listener.paired, 0);
}

TEST(codesrv_a_wrapping_that_does_not_open_is_a_protocol_error) {
    ScriptedClient c;
    CHECK(c.connect());
    CHECK(c.startStatic());
    CHECK(c.server->provideCode(kCode));
    CHECK(c.answerAuth(kCode));
    CHECK(c.confirm());
    uint8_t psk[32];
    tst::seqKey(psk, 123);
    c.finalize(psk, true);
    CHECK(c.server->closed());
    CHECK_EQ(c.listener.paired, 0);
}

TEST(codesrv_the_sentinel_as_the_new_long_term_psk_is_a_protocol_error) {
    ScriptedClient c;
    CHECK(c.connect());
    CHECK(c.startStatic());
    CHECK(c.server->provideCode(kCode));
    CHECK(c.answerAuth(kCode));
    CHECK(c.confirm());
    uint8_t sn[32];
    sp::sentinelPsk(sn);
    c.finalize(sn);
    CHECK(c.server->closed());
    CHECK_EQ(c.listener.paired, 0);
}

TEST(codesrv_a_wrapping_under_another_run_does_not_open) {
    ScriptedClient c;
    CHECK(c.connect());
    CHECK(c.startStatic());
    CHECK(c.server->provideCode(kCode));
    CHECK(c.answerAuth(kCode));
    CHECK(c.confirm());
    uint8_t psk[32], isk[64] = {1};
    tst::seqKey(psk, 123);
    uint8_t w[48];
    sp::wrapValue(c.suite, sp::WrapKind::Psk, c.sid, isk, psk, w);
    c.send("client/pair-finalize", "{\"wrapped_psk\":\"" + sp::base64UrlEncode(w, 48) + "\"}");
    CHECK(c.server->closed());
}

TEST(codesrv_a_share_of_small_order_is_a_protocol_error) {
    ScriptedClient c;
    CHECK(c.connect());
    CHECK(c.startStatic());
    CHECK(c.server->provideCode(kCode));
    sp::Json auth;
    CHECK(c.receive(auth));
    uint8_t zero[32] = {0};
    c.send("client/pair-auth", "{\"pake_msg_2\":\"" + sp::base64UrlEncode(zero, 32) + "\"}");
    CHECK(c.server->closed());
}

TEST(codesrv_malformed_and_out_of_sequence_messages_are_protocol_errors) {
    {  // pair-auth before the server sent its share
        ScriptedClient c;
        CHECK(c.connect());
        CHECK(c.startStatic());
        uint8_t share[32] = {5};
        c.send("client/pair-auth", "{\"pake_msg_2\":\"" + sp::base64UrlEncode(share, 32) + "\"}");
        CHECK(c.server->closed());
    }
    {  // pair-confirm before pair-auth
        ScriptedClient c;
        CHECK(c.connect());
        CHECK(c.startStatic());
        CHECK(c.server->provideCode(kCode));
        c.send("client/pair-confirm", "{\"client_kc\":\"" + sp::base64UrlEncode(std::vector<uint8_t>(64, 1).data(), 64) + "\"}");
        CHECK(c.server->closed());
    }
    {  // pair-finalize before the key confirmation
        ScriptedClient c;
        CHECK(c.connect());
        CHECK(c.startStatic());
        CHECK(c.server->provideCode(kCode));
        CHECK(c.answerAuth(kCode));
        uint8_t psk[32];
        tst::seqKey(psk, 123);
        c.finalize(psk);
        CHECK(c.server->closed());
        CHECK_EQ(c.listener.paired, 0);
    }
    {  // a wrongly sized or missing field
        const char* bad[] = {"{}", "{\"pake_msg_2\":\"AAAA\"}", "{\"pake_msg_2\":7}"};
        for (const char* b : bad) {
            ScriptedClient c;
            CHECK(c.connect());
            CHECK(c.startStatic());
            CHECK(c.server->provideCode(kCode));
            sp::Json auth;
            CHECK(c.receive(auth));
            c.send("client/pair-auth", b);
            CHECK(c.server->closed());
        }
    }
    {  // a tag of the wrong length
        ScriptedClient c;
        CHECK(c.connect());
        CHECK(c.startStatic());
        CHECK(c.server->provideCode(kCode));
        CHECK(c.answerAuth(kCode));
        sp::Json conf;
        CHECK(c.receive(conf));
        c.send("client/pair-confirm", "{\"client_kc\":\"" + sp::base64UrlEncode(std::vector<uint8_t>(32, 1).data(), 32) + "\"}");
        CHECK(c.server->closed());
    }
}

TEST(codesrv_the_pairing_index_rules) {
    {  // a lower index is a leftover and ignored, a higher one is an error
        ScriptedClient c;
        CHECK(c.connect());
        CHECK(c.server->pairWithStaticCode());
        sp::Json act;
        CHECK(c.receive(act));
        c.send("client/pair-init", "{\"pairing_index\":0}");
        CHECK(!c.server->closed());
        CHECK(c.server->pairState() == PS::CodeWaitInit);
        c.send("client/pair-pending", "{\"pairing_index\":0,\"message\":\"old\"}");
        CHECK(c.server->deviceMessage().empty());
        c.send("client/pair-init", "{\"pairing_index\":2}");
        CHECK(c.server->closed());
    }
    {
        ScriptedClient c;
        CHECK(c.connect());
        CHECK(c.server->pairWithStaticCode());
        sp::Json act;
        CHECK(c.receive(act));
        c.send("client/pair-pending", "{\"pairing_index\":5}");
        CHECK(c.server->closed());
    }
}

TEST(codesrv_pending_shows_the_sentence_of_the_device_and_does_not_start_the_attempt) {
    ScriptedClient c;
    CHECK(c.connect());
    CHECK(c.server->pairWithStaticCode());
    sp::Json act;
    CHECK(c.receive(act));
    c.send("client/pair-pending", "{\"pairing_index\":1,\"message\":\"Press the button\"}");
    CHECK_STR(c.server->deviceMessage(), "Press the button");
    CHECK(c.server->pairState() == PS::CodeWaitInit);
    CHECK(c.server->provideCode(kCode));  // may be typed before the device starts
    CHECK(c.silent());                    // no server/pair-auth before client/pair-init
    c.send("client/pair-init", "{\"pairing_index\":1}");
    CHECK(c.answerAuth(kCode));
    CHECK(c.confirm());
    // an overlong sentence is cut
    ScriptedClient d;
    CHECK(d.connect());
    CHECK(d.server->pairWithStaticCode());
    CHECK(d.receive(act));
    d.send("client/pair-pending", "{\"pairing_index\":1,\"message\":\"" + std::string(500, 'x') + "\"}");
    CHECK(d.server->deviceMessage().size() <= 200);
}

TEST(codesrv_the_method_needs_an_offer_a_sentinel_connection_and_a_free_slot) {
    ScriptedClient a;
    a.offerStatic = false;
    CHECK(a.connect());
    CHECK(!a.server->pairWithStaticCode());
    ScriptedClient b;
    CHECK(b.connect());
    CHECK(b.server->pairWithStaticCode());
    CHECK(!b.server->pairWithStaticCode());  // an attempt is under way
    CHECK(!b.server->provideCode("123"));
    CHECK(b.server->provideCode(kCode));
    CHECK(b.server->pairState() == PS::CodeWaitInit);
}

TEST(codesrv_the_wait_for_the_gesture_is_long_the_wait_for_the_operator_is_two_minutes) {
    ScriptedClient c;
    CHECK(c.connect());
    CHECK(c.server->pairWithStaticCode());
    sp::Json act;
    CHECK(c.receive(act));
    c.serverWire.now += 300000000;
    c.server->tick();
    CHECK(c.server->pairState() == PS::CodeWaitInit);  // the operator may still be reaching for the button
    c.serverWire.now += 40000000;
    c.server->tick();
    CHECK(c.server->pairState() == PS::None);
    CHECK_EQ(c.listener.pairFailed, 1);
    CHECK_STR(c.listener.failReason, "timeout");
    CHECK(c.server->hold() == sp::Hold::PairingFailed);

    ScriptedClient d;
    CHECK(d.connect());
    CHECK(d.startStatic());
    d.serverWire.now += 110000000;
    d.server->tick();
    CHECK(d.server->pairState() == PS::CodeWaitCode);
    d.serverWire.now += 20000000;
    d.server->tick();
    CHECK(d.server->pairState() == PS::None);
    CHECK_EQ(d.listener.pairFailed, 1);
}

TEST(codesrv_the_client_aborting_ends_the_attempt) {
    ScriptedClient c;
    CHECK(c.connect());
    CHECK(c.startStatic());
    CHECK(c.server->provideCode(kCode));
    CHECK(c.answerAuth(kCode));
    c.send("pair/abort", "{\"reason\":\"pairing_code_mismatch\"}");
    CHECK_EQ(c.listener.pairFailed, 1);
    CHECK_STR(c.listener.failReason, "pairing_code_mismatch");
    CHECK(c.server->pairState() == PS::None);
    CHECK(!c.server->closed());
    CHECK(c.server->pairWithStaticCode());  // the operator may start again
}
