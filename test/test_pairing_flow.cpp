// The Pairing PSK flow end to end: the core server session (the operator's side) and the core client session (the device).
#include "check.h"
#include "pair_rig.h"

using tst::Pair;

namespace {
bool recordMatches(Pair& p, const uint8_t psk[32]) {
    const sp::PairingRecord* r = p.clientRecords.find(p.serverId());
    return r != nullptr && memcmp(r->psk, psk, 32) == 0;
}
}  // namespace

TEST(pairing_a_client_without_unpaired_access_is_held_until_the_operator_pairs) {
    Pair p(false, true);
    p.server->start();
    p.client->start();
    p.pump();
    CHECK(p.server->phase() == sp::ServerSession::Held);
    CHECK(p.server->hold() == sp::Hold::PairingRequired);
    CHECK(p.client->psk() == sp::PskKind::Sentinel);
    CHECK(!p.client->closed());

    CHECK(p.enterToken());
    p.pump();
    CHECK_EQ(p.listener.paired, 1);
    CHECK(p.clientRecords.size() == 1);
    CHECK(recordMatches(p, p.listener.pairedPsk));
    CHECK_EQ(p.clientWire.recordsChangedCount, 1);
    CHECK(p.server->paired());
    CHECK(p.client->paired());
    CHECK(p.client->pairingResult() == "paired");
    // the channel was promoted to a paired session and the roles are active
    CHECK(p.server->active());
    CHECK(p.client->roleActive());
    CHECK(p.client->playback());
    CHECK_EQ(p.listener.ready, 1);
    CHECK(p.listener.closed.empty() && !p.client->closed());
}

TEST(pairing_a_token_known_before_the_connection_pairs_at_once) {
    Pair p(false, true);
    p.storeToken();
    CHECK(p.connect());
    CHECK_EQ(p.listener.held, 0);
    CHECK_EQ(p.listener.paired, 1);
    CHECK(p.server->paired() && p.client->paired());
    CHECK(p.client->roleActive());
    CHECK(p.creds.map[p.clientId()].hasLongTerm);
    CHECK_EQ(p.clientRecords.find(p.serverId())->name, std::string("Test server"));  // the operator's list can name the server
    CHECK(!p.creds.map[p.clientId()].hasPairingPsk);  // the token is used up on the server: the pairing PSK is not its credential any more
}

TEST(pairing_a_paired_client_reconnects_with_the_long_term_psk_even_without_unpaired_access) {
    Pair p(false, true);
    p.storeToken();
    CHECK(p.connect());
    p.rebuild();
    CHECK(p.connect());
    CHECK_EQ(p.listener.paired, 1);  // no second pairing
    CHECK_EQ(p.listener.held, 0);
    CHECK(p.client->paired() && p.server->paired());
    CHECK(p.client->roleActive());
    CHECK_EQ(p.listener.ready, 2);
    CHECK_EQ(p.clientWire.recordsChangedCount, 1);  // using the record does not rewrite it
}

TEST(pairing_the_stream_runs_on_a_paired_session) {
    Pair p(false, true);
    p.storeToken();
    CHECK(p.connect());
    sp::OfferedFormat f{"pcm", sp::PcmFormat{48000, 2, 16}};
    CHECK(p.server->startStream(f));
    std::vector<uint8_t> audio(960 * 4, 0x22);
    CHECK(p.server->sendChunk(p.serverWire.now + 500000, audio.data(), audio.size()));
    p.pump();
    CHECK(p.sink.started);
    CHECK_EQ(p.sink.chunks.size(), (size_t)1);
}

TEST(pairing_a_token_of_another_client_is_refused) {
    Pair p(false, true);
    p.server->start();
    p.client->start();
    p.pump();
    uint8_t other[32];
    tst::seqKey(other, 77);
    CHECK(!p.server->pairWithToken(other, p.pairingPsk));
    CHECK(p.server->phase() == sp::ServerSession::Held);
    CHECK_EQ(p.listener.paired, 0);
}

TEST(pairing_a_wrong_pairing_psk_never_plays_and_is_reported_as_a_credential_mismatch) {
    Pair p(true, true);  // the client even admits unpaired servers, and the operator approved this one
    p.approveClient();
    p.storeToken();
    memset(p.creds.map[p.clientId()].pairingPsk, 0x5A, 32);  // not the PSK of the device
    CHECK(!p.connect());
    CHECK(p.server->phase() == sp::ServerSession::Held);
    CHECK(p.server->hold() == sp::Hold::CredentialMismatch);
    CHECK(!p.client->roleActive());
    CHECK_EQ(p.listener.ready, 0);
    CHECK_EQ(p.listener.paired, 0);
    CHECK(p.clientRecords.size() == 0);
}

TEST(pairing_a_client_that_lost_its_record_is_held_and_can_be_paired_again) {
    Pair p(false, true);
    p.storeToken();
    CHECK(p.connect());
    uint8_t first[32];
    memcpy(first, p.listener.pairedPsk, 32);
    p.clientRecords.clear();  // a factory reset of the client
    p.rebuild();
    p.server->start();
    p.client->start();
    p.pump();
    CHECK(p.server->phase() == sp::ServerSession::Held);
    CHECK(p.server->hold() == sp::Hold::CredentialMismatch);
    CHECK(p.client->psk() == sp::PskKind::Sentinel);
    CHECK(!p.client->roleActive());
    CHECK_EQ(p.listener.ready, 1);

    CHECK(p.enterToken());  // the operator re-pairs: the new record replaces the old one
    p.pump();
    CHECK_EQ(p.listener.paired, 2);
    CHECK(memcmp(first, p.listener.pairedPsk, 32) != 0);
    CHECK(recordMatches(p, p.listener.pairedPsk));
    CHECK(p.client->paired() && p.server->paired());
    CHECK(p.client->roleActive());
}

TEST(pairing_a_server_that_lost_its_record_is_unpaired_again) {
    Pair p(false, true);
    p.storeToken();
    CHECK(p.connect());
    p.creds.map.clear();  // the server forgot the client; the client keeps its record
    p.rebuild();
    p.server->start();
    p.client->start();
    p.pump();
    CHECK(p.server->phase() == sp::ServerSession::Held);
    CHECK(p.server->hold() == sp::Hold::PairingRequired);  // the client admits no unpaired server
    CHECK(p.client->psk() == sp::PskKind::Sentinel);
    CHECK(p.clientRecords.size() == 1);  // a miss never removes a record
}

TEST(pairing_the_server_unpairs_a_client) {
    Pair p(false, true);
    p.storeToken();
    CHECK(p.connect());
    CHECK(p.server->unpair());
    p.pump();
    CHECK_EQ(p.listener.unpaired, 1);
    CHECK(p.clientRecords.size() == 0);
    CHECK(p.client->closed());
    CHECK(p.client->pairingResult() == "unpaired");
    CHECK_EQ(p.clientWire.recordsChangedCount, 2);  // pairing and unpairing
    CHECK(p.server->closed());
    CHECK(p.server->closeReason().find("unpaired") != std::string::npos);
    CHECK(!p.creds.map.count(p.clientId()));
}

TEST(pairing_an_unpaired_session_ignores_server_unpair) {
    Pair p(true, true);
    p.approveClient();
    CHECK(p.connect());
    CHECK(!p.server->unpair());  // nothing to unpair
}

TEST(pairing_an_interrupted_attempt_leaves_the_client_without_a_record_and_the_server_with_one) {
    Pair p(false, true);
    p.server->start();
    p.client->start();
    p.pump();
    CHECK(p.enterToken());
    p.toClient();   // message 1 of the re-handshake: the client answers
    p.toServer();   // message 2: the server sends the pairing activation
    p.toClient();   // the client sends pair-init and pair-finalize
    CHECK(p.client->pairing());
    p.advance(121000000);  // the attempt timeout
    p.client->tick();
    CHECK(!p.client->pairing());
    CHECK(p.client->pairingResult() == "timeout");
    p.pump();  // the server gets init and finalize, then the abort
    CHECK_EQ(p.listener.paired, 1);
    CHECK(p.clientRecords.size() == 0);
    // the next connection: the server references a PSK the client lacks and holds, offering re-pairing
    p.rebuild();
    p.server->start();
    p.client->start();
    p.pump();
    CHECK(p.server->hold() == sp::Hold::CredentialMismatch);
}

TEST(pairing_a_connection_that_ends_during_an_attempt_persists_nothing) {
    Pair p(false, true);
    p.server->start();
    p.client->start();
    p.pump();
    CHECK(p.enterToken());
    p.toClient();
    p.toServer();
    p.toClient();  // pair-init and pair-finalize are on the way
    CHECK(p.client->pairing());
    p.client->onDisconnected();  // the connection ends before the server answered
    CHECK(p.clientRecords.size() == 0);
}

TEST(pairing_the_pairing_psk_survives_while_other_servers_pair) {
    Pair p(false, true);
    for (int i = 0; i < 7; i++) {  // more servers than records: the least recently used goes
        uint8_t k[32], psk[32];
        tst::seqKey(k, (uint8_t)(100 + i));
        tst::seqKey(psk, (uint8_t)(150 + i));
        p.clientRecords.put(sp::base64UrlEncode(k, 32), psk, {});
    }
    CHECK_EQ(p.clientRecords.size(), (size_t)5);
    p.storeToken();
    CHECK(p.connect());
    CHECK_EQ(p.clientRecords.size(), (size_t)5);
    CHECK(p.clientRecords.find(p.serverId()) != nullptr);
}

TEST(pairing_works_on_the_aesgcm_suite_too_including_the_rehandshake_and_the_stream) {
    Pair p(false, true);
    p.clientCfg.suite = sp::Suite::AesGcm;
    p.rebuild();
    p.storeToken();
    CHECK(p.connect());
    CHECK(p.server->paired() && p.client->paired());
    sp::OfferedFormat f{"pcm", sp::PcmFormat{48000, 2, 16}};
    CHECK(p.server->startStream(f));
    std::vector<uint8_t> audio(960 * 4, 0x33);
    CHECK(p.server->sendChunk(p.serverWire.now + 500000, audio.data(), audio.size()));
    p.pump();
    CHECK_EQ(p.sink.chunks.size(), (size_t)1);
}

TEST(pairing_a_client_with_an_unknown_suite_is_refused_by_the_server) {
    Pair p(true, true);
    p.server->start();
    std::string init = "{\"type\":\"client/init\",\"payload\":{\"client_id\":\"" + p.clientId() + "\",\"version\":1,\"suite\":\"25519_Other_SHA256\"}}";
    p.server->onMessage(true, (const uint8_t*)init.data(), init.size());
    CHECK(p.server->closed());
    CHECK_EQ(p.server->closeReason(), std::string("unsupported suite"));
}
