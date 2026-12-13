// The player role (the speaker): the hello and state of the specification, the audio chunks, the stream messages, the commands and the measuring of the
// buffer the network needs. Tested without a session, against a fake sink (the audio side of the device) and a fake context (the clock and the connection).
#include "check.h"
#include "fake_server.h"
#include "role_player.h"

using sp::Json;

namespace {

struct FakeSink : sp::PlayerSink {
    std::vector<std::string> log;
    bool accept = true;
    bool start(const sp::PcmFormat& f) override {
        log.push_back("start " + std::to_string(f.sampleRate) + "/" + std::to_string(f.channels) + "/" + std::to_string(f.bitDepth));
        return true;
    }
    bool chunk(int64_t ts, const uint8_t* pcm, size_t len) override {
        log.push_back("chunk " + std::to_string(ts) + " " + std::to_string(len));
        return accept;
    }
    void clear(bool hasFrom, int64_t from) override { log.push_back("clear " + (hasFrom ? std::to_string(from) : std::string("all"))); }
    void end() override { log.push_back("end"); }
    void setVolume(int v) override { log.push_back("volume " + std::to_string(v)); }
    void setMuted(bool m) override { log.push_back(std::string("mute ") + (m ? "on" : "off")); }
    void setOutputDelayMs(int ms) override { log.push_back("delay " + std::to_string(ms)); }
    int count(const std::string& what) const {
        int n = 0;
        for (const auto& l : log) n += l == what;
        return n;
    }
    bool has(const std::string& what) const { return count(what) > 0; }
    bool hasPrefix(const std::string& p) const {
        for (const auto& l : log) {
            if (l.compare(0, p.size(), p) == 0) return true;
        }
        return false;
    }
};

struct FakeContext : sp::RoleContext {
    int64_t server = 10000000;
    int64_t local = 5000000;
    int64_t offset = 5000000;  // server = local + offset
    bool clock = true;
    int states = 0;
    int64_t serverNowMicros() override { return server; }
    int64_t localNowMicros() override { return local; }
    bool hasClock() override { return clock; }
    int64_t localTimeOfServer(int64_t s) override { return s - offset; }
    void sendJson(const std::string& json) override {}
    void sendState() override { states++; }
};

struct Rig {
    FakeSink sink;
    FakeContext ctx;
    sp::PlayerConfig cfg;
    std::unique_ptr<sp::PlayerRole> role;
    Rig() { make(); }
    void make() {
        role.reset(new sp::PlayerRole(cfg, sink));
        role->bind(&ctx);
    }
    void startStream(int rate = 48000) {
        Json p = parse("{\"player\":{\"codec\":\"pcm\",\"sample_rate\":" + std::to_string(rate) + ",\"channels\":2,\"bit_depth\":16}}");
        CHECK_EQ(role->onStreamStart(p, true), 1);
    }
    static Json parse(const std::string& text) {
        Json j;
        Json::parse(text, j);
        return j;
    }
    /// An audio chunk: the bytes after the message type.
    static std::vector<uint8_t> chunk(int64_t ts, uint32_t ahead, size_t payload) {
        std::vector<uint8_t> out;
        for (int i = 7; i >= 0; i--) out.push_back((uint8_t)((uint64_t)ts >> (8 * i)));
        for (int i = 3; i >= 0; i--) out.push_back((uint8_t)(ahead >> (8 * i)));
        out.insert(out.end(), payload, 0x55);
        return out;
    }
    int send(const std::vector<uint8_t>& body) { return role->onBinary(4, body.data(), body.size()); }
};

}  // namespace

TEST(player_the_hello_lists_the_pcm_formats_in_priority_order_and_the_buffer_capacity) {
    Rig r;
    r.cfg.bufferCapacity = 1000000;
    r.make();
    Json hello = Json::object();
    r.role->addHello(hello);
    const Json* s = hello.get("player@v1_support");
    CHECK(s != nullptr);
    CHECK_EQ(s->get("buffer_capacity")->asInt(), (int64_t)1000000);
    const Json* f = s->get("supported_formats");
    CHECK_EQ(f->size(), (size_t)2);
    CHECK_STR(f->at(0).get("codec")->asString(), "pcm");
    CHECK_EQ(f->at(0).get("sample_rate")->asInt(), (int64_t)48000);
    CHECK_EQ(f->at(0).get("channels")->asInt(), (int64_t)2);
    CHECK_EQ(f->at(0).get("bit_depth")->asInt(), (int64_t)16);
    CHECK_EQ(f->at(1).get("sample_rate")->asInt(), (int64_t)44100);
    CHECK_STR(r.role->id(), "player@v1");
}

TEST(player_the_state_reports_volume_mute_delay_timing_and_the_commands) {
    Rig r;
    r.cfg.volume = 35;
    r.cfg.muted = true;
    r.cfg.outputDelayMs = 40;
    r.cfg.requiredLeadTimeMs = 120;
    r.cfg.minBufferMs = 300;
    r.make();
    Json state = Json::object();
    r.role->addState(state);
    const Json* p = state.get("player");
    CHECK(p != nullptr);
    CHECK_EQ(p->get("volume")->asInt(), (int64_t)35);
    CHECK(p->get("muted")->asBool());
    CHECK_EQ(p->get("output_delay_ms")->asInt(), (int64_t)40);
    CHECK_EQ(p->get("required_lead_time_ms")->asInt(), (int64_t)120);
    CHECK_EQ(p->get("min_buffer_ms")->asInt(), (int64_t)300);
    CHECK(p->get("format") == nullptr);  // no preference of its own
    const Json* c = p->get("supported_commands");
    CHECK_EQ(c->size(), (size_t)3);
    CHECK_STR(c->at(0).asString(), "volume");
    CHECK_STR(c->at(1).asString(), "mute");
    CHECK_STR(c->at(2).asString(), "set_output_delay");
}

TEST(player_a_command_that_is_not_offered_is_not_listed_and_its_value_not_required) {
    Rig r;
    r.cfg.supportsVolume = false;
    r.cfg.supportsMute = false;
    r.cfg.supportsSetOutputDelay = false;
    r.make();
    Json state = Json::object();
    r.role->addState(state);
    const Json* p = state.get("player");
    CHECK_EQ(p->get("supported_commands")->size(), (size_t)0);
    CHECK(p->get("volume") == nullptr && p->get("muted") == nullptr);
    CHECK(p->get("output_delay_ms") != nullptr);  // never optional
    r.role->onCommand(Rig::parse("{\"command\":\"volume\",\"volume\":10}"));
    CHECK(!r.sink.hasPrefix("volume"));  // an absent command is ignored
}

TEST(player_stream_start_takes_a_listed_pcm_format_and_starts_the_sink) {
    Rig r;
    r.startStream(44100);
    CHECK(r.sink.has("start 44100/2/16"));
    CHECK(r.role->streaming());
    CHECK_EQ(r.role->format().sampleRate, 44100);
}

TEST(player_stream_start_with_a_format_that_was_not_offered_is_an_error) {
    Rig r;
    CHECK_EQ(r.role->onStreamStart(Rig::parse("{\"player\":{\"codec\":\"flac\",\"sample_rate\":48000,\"channels\":2,\"bit_depth\":16}}"), true), -1);
    CHECK_EQ(r.role->onStreamStart(Rig::parse("{\"player\":{\"codec\":\"pcm\",\"sample_rate\":96000,\"channels\":2,\"bit_depth\":16}}"), true), -1);
    CHECK_EQ(r.role->onStreamStart(Rig::parse("{\"player\":{\"codec\":\"pcm\",\"sample_rate\":48000,\"channels\":2,\"bit_depth\":24}}"), true), -1);
    CHECK_EQ(r.role->onStreamStart(Rig::parse("{\"player\":{\"codec\":\"pcm\",\"sample_rate\":48000,\"channels\":1,\"bit_depth\":16}}"), true), -1);
    CHECK_EQ(r.role->onStreamStart(Rig::parse("{\"player\":{\"codec\":\"pcm\",\"sample_rate\":\"x\",\"channels\":2,\"bit_depth\":16}}"), true), -1);
    CHECK_EQ(r.role->onStreamStart(Rig::parse("{\"player\":5}"), true), -1);
    CHECK(!r.role->streaming());
    CHECK(!r.sink.hasPrefix("start"));
}

TEST(player_stream_start_without_a_player_object_or_without_the_activity_does_nothing) {
    Rig r;
    CHECK_EQ(r.role->onStreamStart(Rig::parse("{\"visualizer\":{}}"), true), 0);
    CHECK_EQ(r.role->onStreamStart(Rig::parse("{\"player\":{\"codec\":\"pcm\",\"sample_rate\":48000,\"channels\":2,\"bit_depth\":16}}"), false), 1);
    CHECK(!r.role->streaming());
    CHECK(!r.sink.hasPrefix("start"));
}

TEST(player_an_audio_chunk_reaches_the_sink_with_its_server_timestamp) {
    Rig r;
    r.startStream();
    CHECK_EQ(r.send(Rig::chunk(123456789012LL, 500000, 3840)), 1);
    CHECK(r.sink.has("chunk 123456789012 3840"));
    CHECK_EQ(r.role->stats().chunks, (uint32_t)1);
    CHECK_EQ(r.role->stats().bytes, (uint64_t)3840);
}

TEST(player_a_chunk_shorter_than_its_header_is_a_protocol_error) {
    Rig r;
    r.startStream();
    std::vector<uint8_t> shortOne(11, 0);
    CHECK_EQ(r.send(shortOne), -1);
    std::vector<uint8_t> headerOnly = Rig::chunk(1, 0, 0);  // 12 bytes after the type: no audio is not an error
    CHECK_EQ(r.send(headerOnly), 0);
}

TEST(player_audio_outside_a_stream_or_with_a_partial_frame_is_dropped_not_an_error) {
    Rig r;
    CHECK_EQ(r.send(Rig::chunk(1, 0, 3840)), 0);  // no stream yet
    r.startStream();
    CHECK_EQ(r.send(Rig::chunk(1, 0, 3841)), 0);  // not a whole number of frames (4 bytes each)
    CHECK(!r.sink.hasPrefix("chunk"));
    CHECK_EQ(r.role->stats().dropped, (uint32_t)2);
    r.role->onStreamEnd();
    CHECK_EQ(r.send(Rig::chunk(1, 0, 3840)), 0);  // after the end
}

TEST(player_a_sink_that_is_full_makes_the_chunk_a_drop) {
    Rig r;
    r.startStream();
    r.sink.accept = false;
    CHECK_EQ(r.send(Rig::chunk(1, 0, 3840)), 0);
    CHECK_EQ(r.role->stats().overflow, (uint32_t)1);
    CHECK_EQ(r.role->stats().chunks, (uint32_t)0);
}

TEST(player_stream_clear_end_and_the_loss_of_the_activity_reach_the_sink) {
    Rig r;
    r.startStream();
    r.role->onStreamClear(false, 0);
    r.role->onStreamClear(true, 777);
    CHECK(r.sink.has("clear all") && r.sink.has("clear 777"));
    CHECK(r.role->streaming());  // a clear does not end the stream
    r.role->onStreamEnd();
    CHECK(r.sink.has("end") && !r.role->streaming());
    r.startStream();
    r.role->onActive(false);
    CHECK_EQ(r.sink.count("end"), 2);
    CHECK(!r.role->streaming());
}

TEST(player_commands_set_volume_mute_and_the_output_delay_and_the_state_is_sent_again) {
    Rig r;
    r.role->onCommand(Rig::parse("{\"command\":\"volume\",\"volume\":80}"));
    CHECK(r.sink.has("volume 80") && r.role->volume() == 80);
    r.role->onCommand(Rig::parse("{\"command\":\"mute\",\"mute\":true}"));
    CHECK(r.sink.has("mute on") && r.role->muted());
    r.role->onCommand(Rig::parse("{\"command\":\"set_output_delay\",\"output_delay_ms\":120}"));
    CHECK(r.sink.has("delay 120") && r.role->outputDelayMs() == 120);
    CHECK_EQ(r.ctx.states, 3);  // "State updates MUST be sent whenever a field changes, also through a server/command"
    Json state = Json::object();
    r.role->addState(state);
    CHECK_EQ(state.get("player")->get("volume")->asInt(), (int64_t)80);
}

TEST(player_commands_with_values_out_of_range_or_of_the_wrong_type_are_ignored) {
    Rig r;
    int before = r.role->volume();
    r.role->onCommand(Rig::parse("{\"command\":\"volume\",\"volume\":101}"));
    r.role->onCommand(Rig::parse("{\"command\":\"volume\",\"volume\":-1}"));
    r.role->onCommand(Rig::parse("{\"command\":\"volume\",\"volume\":\"loud\"}"));
    r.role->onCommand(Rig::parse("{\"command\":\"volume\"}"));
    r.role->onCommand(Rig::parse("{\"command\":\"mute\",\"mute\":1}"));
    r.role->onCommand(Rig::parse("{\"command\":\"set_output_delay\",\"output_delay_ms\":5001}"));
    r.role->onCommand(Rig::parse("{\"command\":\"set_output_delay\",\"output_delay_ms\":-5}"));
    r.role->onCommand(Rig::parse("{\"command\":\"set_multichannel_group\"}"));
    r.role->onCommand(Rig::parse("{\"command\":5}"));
    r.role->onCommand(Rig::parse("{}"));
    CHECK_EQ(r.role->volume(), before);
    CHECK(r.sink.log.empty());
    CHECK_EQ(r.ctx.states, 0);
}

TEST(player_the_device_can_change_its_values_and_the_state_is_sent_again) {
    Rig r;
    r.role->setVolume(20);
    r.role->setMuted(true);
    r.role->setOutputDelayMs(10);
    r.role->setRequiredLeadTimeMs(90);
    CHECK_EQ(r.ctx.states, 4);
    CHECK(r.sink.has("volume 20") && r.sink.has("mute on") && r.sink.has("delay 10"));
    r.role->setVolume(20);  // nothing changed: nothing is sent
    CHECK_EQ(r.ctx.states, 4);
    r.role->setVolume(150);  // clamped
    CHECK_EQ(r.role->volume(), 100);
    r.role->setOutputDelayMs(9000);
    CHECK_EQ(r.role->outputDelayMs(), 5000);
}

TEST(arrival_stats_the_percentile_of_the_delays_in_the_window) {
    sp::ArrivalStats s(100);
    CHECK_EQ(s.percentile(0.99), (int64_t)0);
    for (int i = 1; i <= 100; i++) s.add(i * 1000);
    CHECK_EQ(s.count(), (size_t)100);
    CHECK_EQ(s.percentile(0.5), (int64_t)50000);
    CHECK_EQ(s.percentile(0.99), (int64_t)99000);
    CHECK_EQ(s.percentile(1.0), (int64_t)100000);
    for (int i = 0; i < 100; i++) s.add(1000);  // the window forgets
    CHECK_EQ(s.percentile(1.0), (int64_t)1000);
}

TEST(player_the_minimum_buffer_follows_a_sustained_shift_of_the_arrival_delay_and_not_a_single_late_chunk) {
    Rig r;
    r.cfg.minBufferMs = 100;
    r.make();
    r.startStream();
    int64_t ts = 20000000;
    // chunks that arrive some time after they were sent: the local time of (ts - send_ahead) plus the delay
    auto feed = [&](int n, int64_t delayMicros) {
        for (int i = 0; i < n; i++) {
            ts += 20000;
            uint32_t ahead = 500000;
            r.ctx.local = (ts - ahead) - r.ctx.offset + delayMicros;
            r.ctx.server = r.ctx.local + r.ctx.offset;
            r.send(Rig::chunk(ts, ahead, 3840));
        }
    };
    feed(600, 100000);
    CHECK_EQ(r.role->minBufferMs(), 100);  // the delay is what it asked for: no change, no state
    int states = r.ctx.states;
    feed(3, 900000);  // three late chunks of 600 (under 1 percent): the upper tail does not move
    feed(600, 100000);
    CHECK_EQ(r.role->minBufferMs(), 100);
    CHECK_EQ(r.ctx.states, states);
    feed(900, 400000);  // a sustained shift to 400 ms
    CHECK(r.role->minBufferMs() >= 390 && r.role->minBufferMs() <= 450);
    CHECK(r.ctx.states > states);
    states = r.ctx.states;
    feed(1500, 100000);  // and back: the buffer asked for shrinks again, slowly
    CHECK(r.role->minBufferMs() >= 100 && r.role->minBufferMs() <= 150);
    CHECK(r.ctx.states > states);
}

TEST(player_without_a_clock_the_delay_is_not_measured) {
    Rig r;
    r.ctx.clock = false;
    r.startStream();
    int before = r.role->minBufferMs();
    for (int i = 0; i < 300; i++) r.send(Rig::chunk(1000000 + i * 20000, 500000, 3840));
    CHECK_EQ(r.role->minBufferMs(), before);
    CHECK_EQ(r.ctx.states, 0);
}

TEST(player_in_a_session_the_roles_hello_state_stream_audio_and_commands_work_together) {
    tst::Rig s(true, false);
    FakeSink sink;
    sp::PlayerRole role(sp::PlayerConfig(), sink);
    s.session->addRole(&role);
    CHECK(s.handshake());
    s.sendJson("server/hello", "{\"name\":\"YAACC\"}");
    Json hello;
    CHECK(s.receiveJson(hello));
    CHECK_STR(hello.get("payload")->get("supported_roles")->at(0).asString(), "player@v1");
    CHECK(hello.get("payload")->get("player@v1_support") != nullptr);
    s.sendJson("server/activate", "{\"activities\":[\"playback\"],\"active_roles\":[\"player@v1\"]}");
    Json state;
    CHECK(s.receiveJson(state));
    CHECK(state.get("payload")->get("player")->get("volume") != nullptr);
    s.sendJson("stream/start", "{\"player\":{\"codec\":\"pcm\",\"sample_rate\":48000,\"channels\":2,\"bit_depth\":16}}");
    CHECK(sink.has("start 48000/2/16"));
    s.send(4, Rig::chunk(5000000, 400000, 3840));
    CHECK(sink.has("chunk 5000000 3840"));
    s.sendJson("server/command", "{\"player\":{\"command\":\"volume\",\"volume\":25}}");
    CHECK(sink.has("volume 25"));
    Json again;
    CHECK(s.receiveJson(again));  // the state with the new volume
    CHECK_EQ(again.get("payload")->get("player")->get("volume")->asInt(), (int64_t)25);
    s.sendJson("stream/end", "{}");
    CHECK(sink.has("end"));
    CHECK(!s.session->closed());
}

// ---- FLAC

#include "flac_vectors.inc"
#include "sp_base64.h"

namespace {

std::string flacStart(const FlacVector& v, int rate, const char* codec = "flac") {
    std::string header = sp::base64Encode(v.header, v.headerLen);
    return std::string("{\"player\":{\"codec\":\"") + codec + "\",\"sample_rate\":" + std::to_string(rate) + ",\"channels\":2,\"bit_depth\":16,\"codec_header\":\"" + header + "\"}}";
}

/// The audio chunk with a payload.
std::vector<uint8_t> chunkWith(int64_t ts, const uint8_t* payload, size_t n) {
    std::vector<uint8_t> out;
    for (int i = 7; i >= 0; i--) out.push_back((uint8_t)((uint64_t)ts >> (8 * i)));
    for (int i = 3; i >= 0; i--) out.push_back(0);
    out.insert(out.end(), payload, payload + n);
    return out;
}

struct SinkWithData : sp::PlayerSink {
    std::vector<int16_t> pcm;
    int chunks = 0;
    int starts = 0;
    bool start(const sp::PcmFormat&) override {
        starts++;
        return true;
    }
    bool chunk(int64_t, const uint8_t* d, size_t n) override {
        chunks++;
        const int16_t* s = (const int16_t*)d;
        pcm.insert(pcm.end(), s, s + n / 2);
        return true;
    }
    void clear(bool, int64_t) override {}
    void end() override {}
    void setVolume(int) override {}
    void setMuted(bool) override {}
    void setOutputDelayMs(int) override {}
};

}  // namespace

TEST(player_flac_is_offered_first_when_it_is_enabled_and_not_otherwise) {
    Rig r;
    Json hello = Json::object();
    r.role->addHello(hello);
    CHECK_EQ(hello.get("player@v1_support")->get("supported_formats")->size(), (size_t)2);  // off by default
    r.cfg.supportsFlac = true;
    r.make();
    Json h2 = Json::object();
    r.role->addHello(h2);
    const Json* f = h2.get("player@v1_support")->get("supported_formats");
    CHECK_EQ(f->size(), (size_t)4);
    CHECK_STR(f->at(0).get("codec")->asString(), "flac");
    CHECK_EQ(f->at(0).get("sample_rate")->asInt(), (int64_t)48000);
    CHECK_STR(f->at(1).get("codec")->asString(), "flac");
    CHECK_EQ(f->at(1).get("sample_rate")->asInt(), (int64_t)44100);
    CHECK_STR(f->at(2).get("codec")->asString(), "pcm");
}

TEST(player_flac_stream_decodes_the_chunks_into_pcm_for_the_sink) {
    const FlacVector& v = kFlacVectors[5];  // 44100, 4608 per block, 9500 sample frames
    SinkWithData sink;
    FakeContext ctx;
    sp::PlayerConfig cfg;
    cfg.supportsFlac = true;
    sp::PlayerRole role(cfg, sink);
    role.bind(&ctx);
    CHECK_EQ(role.onStreamStart(Rig::parse(flacStart(v, 44100)), true), 1);
    CHECK(role.streaming());
    CHECK(role.flac());
    CHECK_EQ(sink.starts, 1);
    // the whole stream as one chunk, and the result is what the decoder gives
    std::vector<uint8_t> body = chunkWith(1000000, v.frames, v.framesLen);
    CHECK_EQ(role.onBinary(4, body.data(), body.size()), 1);
    CHECK_EQ(sink.pcm.size(), (size_t)v.sampleFrames * 2);
    sp::FlacDecoder d;
    CHECK(d.init(v.header, v.headerLen));
    std::vector<int16_t> want;
    CHECK(d.decode(v.frames, v.framesLen, want) > 0);
    CHECK(sink.pcm == want);
    CHECK_EQ(role.stats().chunks, (uint32_t)1);
    CHECK_EQ(role.stats().wireBytes, (uint64_t)v.framesLen);
    CHECK_EQ(role.stats().bytes, (uint64_t)want.size() * 2);
    CHECK_EQ(role.stats().decodeErrors, (uint32_t)0);
}

TEST(player_flac_a_chunk_that_does_not_decode_is_dropped_and_the_stream_goes_on) {
    const FlacVector& v = kFlacVectors[4];
    SinkWithData sink;
    FakeContext ctx;
    sp::PlayerConfig cfg;
    cfg.supportsFlac = true;
    sp::PlayerRole role(cfg, sink);
    role.bind(&ctx);
    CHECK_EQ(role.onStreamStart(Rig::parse(flacStart(v, 48000)), true), 1);
    std::vector<uint8_t> bad(v.frames, v.frames + v.framesLen);
    bad[100] ^= 0xFF;
    std::vector<uint8_t> body = chunkWith(1000000, bad.data(), bad.size());
    CHECK_EQ(role.onBinary(4, body.data(), body.size()), 0);  // dropped, not a protocol error
    CHECK_EQ(role.stats().decodeErrors, (uint32_t)1);
    CHECK_EQ(sink.chunks, 0);
    body = chunkWith(1000000, v.frames, v.framesLen);
    CHECK_EQ(role.onBinary(4, body.data(), body.size()), 1);
    CHECK_EQ(sink.chunks, 1);
}

TEST(player_flac_stream_start_is_refused_when_it_is_not_what_was_offered) {
    const FlacVector& v = kFlacVectors[2];  // 48000
    SinkWithData sink;
    FakeContext ctx;
    sp::PlayerConfig cfg;  // FLAC not offered
    sp::PlayerRole role(cfg, sink);
    role.bind(&ctx);
    CHECK_EQ(role.onStreamStart(Rig::parse(flacStart(v, 48000)), true), -1);
    cfg.supportsFlac = true;
    sp::PlayerRole role2(cfg, sink);
    role2.bind(&ctx);
    CHECK_EQ(role2.onStreamStart(Rig::parse(flacStart(v, 44100)), true), -1);  // the header says 48000
    CHECK_EQ(role2.onStreamStart(Rig::parse("{\"player\":{\"codec\":\"flac\",\"sample_rate\":48000,\"channels\":2,\"bit_depth\":16}}"), true), -1);  // no header
    CHECK_EQ(role2.onStreamStart(Rig::parse("{\"player\":{\"codec\":\"flac\",\"sample_rate\":48000,\"channels\":2,\"bit_depth\":16,\"codec_header\":\"!!\"}}"), true), -1);
    CHECK_EQ(role2.onStreamStart(Rig::parse(flacStart(v, 48000)), true), 1);
    CHECK_EQ(role2.onStreamStart(Rig::parse("{\"player\":{\"codec\":\"opus\",\"sample_rate\":48000,\"channels\":2,\"bit_depth\":16}}"), true), -1);
}

TEST(base64_standard_decode_is_strict) {
    std::vector<uint8_t> out;
    CHECK(sp::base64Decode("TWFu", out));
    CHECK_EQ(out.size(), (size_t)3);
    CHECK(sp::base64Decode("TWE=", out));
    CHECK_EQ(out.size(), (size_t)2);
    CHECK(sp::base64Decode("TQ==", out));
    CHECK_EQ(out.size(), (size_t)1);
    CHECK(sp::base64Decode("", out));
    CHECK(!sp::base64Decode("TWE", out));     // no padding
    CHECK(!sp::base64Decode("TQ=A", out));    // data after padding
    CHECK(!sp::base64Decode("TR==", out));    // non canonical trailing bits
    CHECK(!sp::base64Decode("TW-u", out));    // not the alphabet
    // a round trip
    std::vector<uint8_t> data;
    for (int i = 0; i < 300; i++) data.push_back((uint8_t)(i * 7));
    CHECK(sp::base64Decode(sp::base64Encode(data.data(), data.size()), out));
    CHECK(out == data);
}
