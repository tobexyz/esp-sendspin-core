#include <deque>

#include "check.h"
#include "curve25519.h"
#include "fake_server.h"
#include "role_player.h"
#include "server_session.h"
#include "session.h"

namespace {

using tst::seqKey;

/// What the player's sink saw.
struct RecordingSink : sp::PlayerSink {
    struct Chunk {
        int64_t timestamp;
        size_t len;
    };
    bool started = false, ended = false, cleared = false, clearHasFrom = false;
    sp::PcmFormat format;
    int64_t clearFrom = 0;
    std::vector<Chunk> chunks;
    int volume = -1;
    int muted = -1;
    int delay = -1;
    bool start(const sp::PcmFormat& f) override {
        started = true;
        ended = false;
        format = f;
        return true;
    }
    bool chunk(int64_t ts, const uint8_t*, size_t len) override {
        chunks.push_back({ts, len});
        return true;
    }
    void clear(bool has, int64_t from) override {
        cleared = true;
        clearHasFrom = has;
        clearFrom = from;
    }
    void end() override { ended = true; }
    void setVolume(int p) override { volume = p; }
    void setMuted(bool m) override { muted = m ? 1 : 0; }
    void setOutputDelayMs(int ms) override { delay = ms; }
};

struct Listener : sp::ServerSessionListener {
    int ready = 0, states = 0;
    std::string closed;
    sp::PlayerState last;
    void onReady() override { ready++; }
    void onPlayerState(const sp::PlayerState& s) override {
        states++;
        last = s;
    }
    void onClosed(const std::string& r) override { closed = r; }
};

/// A server session and a client session (the speaker's) connected without a network. The two devices have clocks that differ by a known amount.
struct Pair {
    tst::Wire serverWire, clientWire;
    sp::ServerSessionConfig serverCfg;
    sp::SessionConfig clientCfg;
    RecordingSink sink;
    sp::PlayerConfig playerCfg;
    std::unique_ptr<sp::PlayerRole> player;
    std::unique_ptr<sp::ServerSession> server;
    std::unique_ptr<sp::Session> client;
    Listener listener;
    static constexpr int64_t kServerAhead = 5000000;  // the server's clock reads 5 s more than the client's

    explicit Pair(bool clientAllowsUnpaired = true) {
        seqKey(serverCfg.staticPrivate, 2);
        sp::x25519Base(serverCfg.staticPublic, serverCfg.staticPrivate);
        serverCfg.name = "Test server";
        seqKey(clientCfg.staticPrivate, 1);
        sp::x25519Base(clientCfg.staticPublic, clientCfg.staticPrivate);
        clientCfg.name = "Test speaker";
        clientCfg.productName = "test-speaker";
        clientCfg.softwareVersion = "1.2";
        clientCfg.allowUnpaired = clientAllowsUnpaired;
        playerCfg.supportsFlac = false;
        player.reset(new sp::PlayerRole(playerCfg, sink));
        serverWire.now = 1000000 + kServerAhead;
        clientWire.now = 1000000;
        server.reset(new sp::ServerSession(serverCfg, serverWire));
        server->setListener(&listener);
        client.reset(new sp::Session(clientCfg, clientWire));
        client->addRole(player.get());
    }

    /// Moves what each side wrote to the other until nothing is left. @return the number of messages moved
    int pump() {
        int moved = 0;
        for (int round = 0; round < 200; round++) {
            bool any = false;
            while (!serverWire.texts.empty()) {
                std::string t = serverWire.texts.front();
                serverWire.texts.pop_front();
                client->onMessage(true, (const uint8_t*)t.data(), t.size());
                any = true;
                moved++;
            }
            while (!serverWire.binaries.empty()) {
                std::vector<uint8_t> b = serverWire.binaries.front();
                serverWire.binaries.pop_front();
                client->onMessage(false, b.data(), b.size());
                any = true;
                moved++;
            }
            while (!clientWire.texts.empty()) {
                std::string t = clientWire.texts.front();
                clientWire.texts.pop_front();
                server->onMessage(true, (const uint8_t*)t.data(), t.size());
                any = true;
                moved++;
            }
            while (!clientWire.binaries.empty()) {
                std::vector<uint8_t> b = clientWire.binaries.front();
                clientWire.binaries.pop_front();
                server->onMessage(false, b.data(), b.size());
                any = true;
                moved++;
            }
            if (!any) break;
        }
        return moved;
    }

    /// Both devices' time moves by the same amount.
    void advance(int64_t micros) {
        serverWire.now += micros;
        clientWire.now += micros;
    }

    bool connect() {
        server->start();
        client->start();  // the client sends client/init
        pump();
        return server->active() && client->phase() == sp::Session::Active;
    }
};

}  // namespace

TEST(server_session_connects_to_a_client_and_activates_its_player) {
    Pair p;
    CHECK(p.connect());
    CHECK_EQ(p.listener.ready, 1);
    CHECK(p.client->roleActive());
    CHECK(p.client->playback());
    CHECK_EQ(p.server->client().name, std::string("Test speaker"));
    CHECK_EQ(p.server->client().productName, std::string("test-speaker"));
    CHECK_EQ(p.server->client().softwareVersion, std::string("1.2"));
    CHECK(p.server->client().hasRole("player@v1"));
    CHECK(p.server->client().hasPlayer);
    CHECK(p.server->client().unpairedAccess);
    CHECK_EQ(p.server->client().bufferCapacity, (uint32_t)1024 * 1024);
    CHECK(p.server->client().formats.size() >= 2);
    CHECK_EQ(p.server->client().formats[0].codec, std::string("pcm"));
    CHECK_EQ(p.server->client().formats[0].format.sampleRate, 48000);
    CHECK_EQ(p.server->client().clientId, sp::base64UrlEncode(p.clientCfg.staticPublic, 32));
}

TEST(server_session_reads_the_state_of_the_player) {
    Pair p;
    CHECK(p.connect());
    CHECK(p.listener.states >= 1);
    CHECK(p.server->playerState().known);
    CHECK_EQ(p.server->playerState().volume, 50);
    CHECK(!p.server->playerState().muted);
    CHECK_EQ(p.server->playerState().requiredLeadTimeMs, 100);
    CHECK_EQ(p.server->playerState().minBufferMs, 250);
    bool volume = false;
    for (const std::string& c : p.server->playerState().commands) volume = volume || c == "volume";
    CHECK(volume);
    // the device changes its volume itself: the server hears of it
    int before = p.listener.states;
    p.player->setVolume(70);
    p.pump();
    CHECK(p.listener.states > before);
    CHECK_EQ(p.server->playerState().volume, 70);
}

TEST(server_session_streams_pcm_with_server_timestamps) {
    Pair p;
    CHECK(p.connect());
    sp::OfferedFormat f{"pcm", sp::PcmFormat{48000, 2, 16}};
    CHECK(p.server->startStream(f));
    p.pump();
    CHECK(p.sink.started);
    CHECK_EQ(p.sink.format.sampleRate, 48000);
    CHECK(p.player->streaming());

    std::vector<uint8_t> audio(960 * 4, 0x11);  // 20 ms
    int64_t now = p.serverWire.now;
    CHECK(p.server->sendChunk(now + 500000, audio.data(), audio.size()));
    CHECK(p.server->sendChunk(now + 520000, audio.data(), audio.size()));
    p.pump();
    CHECK_EQ(p.sink.chunks.size(), (size_t)2);
    CHECK_EQ(p.sink.chunks[0].timestamp, now + 500000);
    CHECK_EQ(p.sink.chunks[1].timestamp, now + 520000);
    CHECK_EQ(p.sink.chunks[0].len, audio.size());
    CHECK_EQ(p.server->stats().chunks, (uint32_t)2);
}

TEST(server_session_refuses_a_format_the_client_did_not_offer) {
    Pair p;
    CHECK(p.connect());
    CHECK(!p.server->startStream(sp::OfferedFormat{"pcm", sp::PcmFormat{96000, 2, 16}}));
    CHECK(!p.server->startStream(sp::OfferedFormat{"flac", sp::PcmFormat{48000, 2, 16}}));  // this client offered no FLAC
    CHECK(!p.server->streaming());
    p.pump();
    CHECK(!p.sink.started);
    std::vector<uint8_t> audio(3840, 0);
    CHECK(!p.server->sendChunk(p.serverWire.now, audio.data(), audio.size()));  // no stream
}

TEST(server_session_clear_and_end_reach_the_sink) {
    Pair p;
    CHECK(p.connect());
    CHECK(p.server->startStream(sp::OfferedFormat{"pcm", sp::PcmFormat{44100, 2, 16}}));
    p.pump();
    p.server->clearStream(true, 123456789);
    p.pump();
    CHECK(p.sink.cleared);
    CHECK(p.sink.clearHasFrom);
    CHECK_EQ(p.sink.clearFrom, (int64_t)123456789);
    p.sink.cleared = false;
    p.server->clearStream(false, 0);
    p.pump();
    CHECK(p.sink.cleared);
    CHECK(!p.sink.clearHasFrom);
    p.server->endStream();
    p.pump();
    CHECK(p.sink.ended);
    CHECK(!p.server->streaming());
}

TEST(server_session_counts_the_bytes_the_client_holds) {
    Pair p;
    CHECK(p.connect());
    CHECK(p.server->startStream(sp::OfferedFormat{"pcm", sp::PcmFormat{48000, 2, 16}}));
    std::vector<uint8_t> audio(3840, 1);
    int64_t now = p.serverWire.now;
    CHECK(p.server->sendChunk(now + 100000, audio.data(), audio.size()));
    CHECK(p.server->sendChunk(now + 120000, audio.data(), audio.size()));
    CHECK_EQ(p.server->outstandingBytes(), (uint32_t)2 * (3840 + 13));
    p.advance(110000);  // the first chunk has played, the second is still ahead
    CHECK_EQ(p.server->outstandingBytes(), (uint32_t)(3840 + 13));
    p.advance(100000);
    CHECK_EQ(p.server->outstandingBytes(), (uint32_t)0);
}

TEST(server_session_does_not_send_more_than_the_buffer_of_the_client_holds) {
    Pair p;
    p.playerCfg.bufferCapacity = 20000;
    p.player.reset(new sp::PlayerRole(p.playerCfg, p.sink));
    p.client.reset(new sp::Session(p.clientCfg, p.clientWire));
    p.client->addRole(p.player.get());
    CHECK(p.connect());
    CHECK_EQ(p.server->client().bufferCapacity, (uint32_t)20000);
    CHECK(p.server->startStream(sp::OfferedFormat{"pcm", sp::PcmFormat{48000, 2, 16}}));
    std::vector<uint8_t> audio(3840, 1);
    int sent = 0;
    int64_t t = p.serverWire.now + 1000000;
    while (p.server->sendChunk(t, audio.data(), audio.size())) {
        t += 20000;
        sent++;
        if (sent > 100) break;
    }
    CHECK_EQ(sent, 5);  // 5 * 3853 = 19265, the sixth would be 23118 > 20000
    CHECK(p.server->stats().refused >= 1);
    p.advance(2000000);  // all of it has played: room again
    CHECK(p.server->sendChunk(p.serverWire.now + 100000, audio.data(), audio.size()));
}

TEST(server_session_answers_the_clock_so_that_the_client_finds_the_server_time) {
    Pair p;
    CHECK(p.connect());
    // the client's bursts: a few ticks with time passing, the messages moved in between
    for (int i = 0; i < 40; i++) {
        p.advance(100000);
        p.client->tick();
        p.server->tick();
        p.pump();
    }
    CHECK(p.client->hasClock());
    CHECK(p.server->stats().clockAnswers >= 8);
    int64_t estimated = p.client->serverNowMicros();
    int64_t truth = p.serverWire.now;
    CHECK(estimated > truth - 2000 && estimated < truth + 2000);  // the two clocks of the test are exact: the estimate is within 2 ms
}

TEST(server_session_commands_reach_the_player) {
    Pair p;
    CHECK(p.connect());
    p.server->sendVolume(33);
    p.server->sendMute(true);
    p.server->sendOutputDelay(120);
    p.pump();
    CHECK_EQ(p.sink.volume, 33);
    CHECK_EQ(p.sink.muted, 1);
    CHECK_EQ(p.sink.delay, 120);
    // and the player says what it did
    CHECK_EQ(p.server->playerState().volume, 33);
    CHECK(p.server->playerState().muted);
    CHECK_EQ(p.server->playerState().outputDelayMs, 120);
}

TEST(server_session_group_update_is_accepted_by_the_client) {
    Pair p;
    CHECK(p.connect());
    p.server->sendGroupUpdate(true, "g1", "Living room");
    p.pump();
    CHECK(p.client->phase() == sp::Session::Active);
}

TEST(server_session_closes_on_a_client_that_wants_pairing_first) {
    Pair p(false);  // the client takes no server that it is not paired with
    p.server->start();
    p.client->start();
    p.pump();
    CHECK(p.server->closed());
    CHECK_EQ(p.server->closeReason(), std::string("pairing required"));
    CHECK_EQ(p.listener.closed, std::string("pairing required"));
}

TEST(server_session_closes_on_a_wrong_first_message) {
    Pair p;
    p.server->start();
    const std::string bad = "{\"type\":\"client/hello\",\"payload\":{}}";
    p.server->onMessage(true, (const uint8_t*)bad.data(), bad.size());
    CHECK(p.server->closed());
}

TEST(server_session_closes_on_cleartext_after_the_handshake_and_on_a_changed_message) {
    {
        Pair p;
        CHECK(p.connect());
        const std::string text = "{\"type\":\"client/time\",\"payload\":{\"client_transmitted\":1}}";
        p.server->onMessage(true, (const uint8_t*)text.data(), text.size());
        CHECK(p.server->closed());
    }
    {
        Pair p;
        CHECK(p.connect());
        std::vector<uint8_t> junk(40, 7);
        p.server->onMessage(false, junk.data(), junk.size());
        CHECK(p.server->closed());
    }
}

TEST(server_session_closes_when_nothing_is_heard_for_too_long) {
    Pair p;
    CHECK(p.connect());
    p.advance(25000000);
    p.server->tick();
    CHECK(p.server->closed());
    CHECK_EQ(p.server->closeReason(), std::string("no traffic"));
}

TEST(server_session_closes_when_the_handshake_takes_too_long) {
    Pair p;
    p.server->start();
    p.advance(31000000);
    p.server->tick();
    CHECK(p.server->closed());
}

TEST(server_session_ends_the_stream_when_the_connection_is_gone) {
    Pair p;
    CHECK(p.connect());
    CHECK(p.server->startStream(sp::OfferedFormat{"pcm", sp::PcmFormat{48000, 2, 16}}));
    p.server->onDisconnected();
    CHECK(p.server->closed());
    CHECK(!p.server->streaming());
    CHECK_EQ(p.listener.closed, std::string("disconnected"));
}
