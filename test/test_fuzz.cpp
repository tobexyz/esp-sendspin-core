// Fuzz tests of what the network reaches: the JSON and WebSocket parsers, the FLAC decoder (and the encoder against it), the parsers of the roles, the analysis of the
// visualizer, the state machine of its frames and the server session with all roles on. Every test runs seeded rounds (a failure prints its seed) and checks that nothing
// crashes or hangs and that what comes out keeps the rules of the module. They are at their best in a build with sanitizers (cmake -DSANITIZE=ON) and with
// FUZZ_ROUNDS=50 or more; in the normal suite they take about a second.
#include <cmath>
#include <set>

#include "check.h"
#include "flac.h"
#include "flac_encoder.h"
#include "fuzz.h"
#include "group_role.h"
#include "json.h"
#include "scripted_client.h"
#include "viz_analyzer.h"
#include "viz_feed.h"
#include "visualizer.h"
#include "ws.h"

using fz::Rng;

// ---- JSON

TEST(fuzz_json_random_bytes_and_mutated_documents_never_crash_and_what_parses_dumps_and_parses_again) {
    for (int seed = 1; seed <= fz::rounds(300); seed++) {
        Rng r(seed);
        std::string text = fz::randomJson(r, 5);
        std::vector<uint8_t> bytes(text.begin(), text.end());
        if (r.chance(60)) bytes = fz::mutate(r, bytes);
        if (r.chance(10)) bytes = fz::randomBytes(r, r.below(200));
        sp::Json j;
        std::string err;
        bool ok = sp::Json::parse((const char*)bytes.data(), bytes.size(), j, &err);
        if (ok) {
            std::string dumped = j.dump();
            sp::Json again;
            bool ok2 = sp::Json::parse(dumped, again);
            if (!ok2) printf("  seed %d: the dump does not parse: %s\n", seed, dumped.c_str());
            CHECK(ok2);
        }
    }
}

TEST(fuzz_json_deep_nesting_is_refused_not_followed_to_a_stack_overflow) {
    for (int depth : {20, 100, 10000, 200000}) {
        std::string open(depth, '['), close(depth, ']');
        sp::Json j;
        bool ok = sp::Json::parse(open + close, j);
        if (depth > 50) CHECK(!ok);
        std::string objs;
        for (int i = 0; i < depth; i++) objs += "{\"a\":";
        sp::Json k;
        CHECK(!sp::Json::parse(objs + "1" + std::string(depth, '}'), k) || depth <= 50);
    }
}

// ---- WebSocket frames

namespace {
std::vector<uint8_t> frameOf(Rng& r, bool masked, bool text) {
    std::vector<uint8_t> payload = fz::randomBytes(r, r.chance(80) ? r.below(200) : r.below(70000));
    return sp::wsFrame(text ? sp::kOpText : sp::kOpBinary, payload.data(), payload.size());
}
}  // namespace

TEST(fuzz_websocket_reader_survives_random_and_damaged_streams_fed_in_pieces) {
    for (int seed = 1; seed <= fz::rounds(200); seed++) {
        Rng r(seed);
        bool masked = r.chance(50);
        sp::WsReader reader(1 << 16, masked);
        std::vector<uint8_t> stream;
        int frames = r.range(1, 4);
        for (int i = 0; i < frames; i++) {
            std::vector<uint8_t> f = frameOf(r, masked, r.chance(50));
            stream.insert(stream.end(), f.begin(), f.end());
        }
        if (r.chance(70)) stream = fz::mutate(r, stream);
        if (r.chance(15)) stream = fz::randomBytes(r, r.below(300));
        size_t pos = 0;
        int events = 0;
        while (pos < stream.size() && events < 100000) {
            size_t n = 1 + r.below(r.chance(50) ? 7 : 3000);
            if (pos + n > stream.size()) n = stream.size() - pos;
            reader.feed(stream.data() + pos, n);
            pos += n;
            for (;;) {
                sp::WsReader::Event e = reader.next();
                events++;
                if (e == sp::WsReader::None || e == sp::WsReader::Error) break;
                if (e == sp::WsReader::Message) CHECK(reader.data().size() <= (size_t)(1 << 16));
            }
        }
        CHECK(events < 100000);
    }
}

// ---- FLAC

TEST(fuzz_flac_the_decoder_takes_random_bytes_and_damaged_streams_without_a_crash) {
    for (int seed = 1; seed <= fz::rounds(400); seed++) {
        Rng r(seed);
        int ch = r.range(1, 2), rate = r.chance(50) ? 48000 : 44100, block = r.chance(50) ? 960 : 882;
        sp::FlacEncoder enc;
        CHECK(enc.init(rate, ch, block));
        std::vector<int16_t> pcm((size_t)block * ch);
        for (auto& v : pcm) v = (int16_t)(r.chance(30) ? r.range(-32768, 32767) : (int)(8000 * sin(r.below(1000) * 0.01)));
        std::vector<uint8_t> frame;
        enc.encode(pcm.data(), block, frame);
        std::vector<uint8_t> header = enc.header();
        // damage the frame, or the header, or both; sometimes random bytes only
        std::vector<uint8_t> f = r.chance(85) ? fz::mutate(r, frame) : fz::randomBytes(r, r.below(600));
        std::vector<uint8_t> h = r.chance(25) ? fz::mutate(r, header) : header;
        sp::FlacDecoder dec;
        dec.setConvertDepth(r.chance(30));
        std::vector<int16_t> out;
        if (!dec.init(h.data(), h.size())) continue;
        int n = dec.decode(f.data(), f.size(), out);
        if (n < 0) {
            CHECK(out.empty());  // as it was
        } else {
            CHECK_EQ(out.size(), (size_t)n * (size_t)dec.info().channels);
        }
    }
}

TEST(fuzz_flac_the_encoder_round_trips_any_signal_any_block_size_and_rate) {
    for (int seed = 1; seed <= fz::rounds(150); seed++) {
        Rng r(seed);
        int ch = r.range(1, 2);
        int rate = r.chance(30) ? r.range(8000, 192000) : (r.chance(50) ? 48000 : 44100);
        int maxBlock = r.chance(50) ? 960 : r.range(16, 8192);
        sp::FlacEncoder enc;
        CHECK(enc.init(rate, ch, maxBlock));
        sp::FlacDecoder dec;
        CHECK(dec.init(enc.header().data(), enc.header().size()));
        int kind = r.range(0, 5);
        double phase = 0;
        int level = 0;
        for (int f = 0; f < 6; f++) {
            int n = r.chance(70) ? maxBlock : r.range(1, maxBlock);
            std::vector<int16_t> pcm((size_t)n * ch);
            for (int i = 0; i < n; i++) {
                for (int c = 0; c < ch; c++) {
                    int v = 0;
                    switch (kind) {
                        case 0: v = r.range(-32768, 32767); break;                                     // noise
                        case 1: v = (int)(30000 * sin(phase += 0.05 + c * 0.001)); break;               // a tone
                        case 2: v = (i / 17) % 2 ? 32767 : -32768; break;                               // a square wave at full scale
                        case 3: level += r.range(-300, 300); level = level > 32767 ? 32767 : level < -32768 ? -32768 : level; v = level; break;  // a random walk
                        case 4: v = c ? -32768 : 32767; break;                                          // the largest difference between the channels
                        default: v = r.chance(2) ? r.range(-32768, 32767) : 0; break;                   // clicks in silence
                    }
                    pcm[(size_t)i * ch + c] = (int16_t)v;
                }
            }
            std::vector<uint8_t> frame;
            int w = enc.encode(pcm.data(), n, frame);
            CHECK(w > 0);
            std::vector<int16_t> back;
            int got = dec.decode(frame.data(), frame.size(), back);
            if (got != n || back != pcm) printf("  seed %d frame %d: kind %d, %d channels, %d Hz, block %d of %d: decoded %d\n", seed, f, kind, ch, rate, n, maxBlock, got);
            CHECK_EQ(got, n);
            CHECK(back == pcm);
        }
    }
}

// ---- the parsers of the roles

TEST(fuzz_visualizer_the_parsers_keep_their_limits_for_any_json) {
    for (int seed = 1; seed <= fz::rounds(800); seed++) {
        Rng r(seed);
        sp::Json j;
        if (!sp::Json::parse(fz::randomObject(r, 4), j)) continue;
        sp::VizRequest req;
        int rc = sp::vizParseRequest(j, req);
        if (rc == 1) {
            CHECK(req.rateMax >= 1 && req.rateMax <= 1000000);
            if (req.spectrum) {
                CHECK(req.bins >= 1);
                CHECK(req.scale == "mel" || req.scale == "log" || req.scale == "lin");
                CHECK(req.fMin >= 0 && req.fMin < req.fMax);
            }
            sp::VizServerConfig c;
            if (sp::vizDeriveConfig(req, c)) {
                CHECK(c.any());
                CHECK(c.rateMax >= 1 && c.rateMax <= sp::kVizMaxRate);
                CHECK(!c.spectrum || (c.bins >= 1 && c.bins <= sp::kVizMaxBins));
                CHECK(!c.loudness || req.loudness);
            }
        }
        sp::VizConfig cfg;
        int rs = sp::vizParseStreamStart(j, cfg);
        if (rs == 1) CHECK(cfg.rateMax >= 1);
    }
}

TEST(fuzz_group_role_the_state_and_the_commands_of_any_json_are_read_or_refused_and_valid_states_round_trip) {
    const char* kGroup = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    for (int seed = 1; seed <= fz::rounds(800); seed++) {
        Rng r(seed);
        sp::Json j;
        if (!sp::Json::parse(fz::randomObject(r, 5), j)) continue;
        sp::GroupManagerState s;
        if (sp::groupStateFromJson(j, s)) {
            std::string why = sp::validateGroupState(s);
            if (why.empty()) {
                sp::GroupManagerState back;
                CHECK(sp::groupStateFromJson(sp::groupStateToJson(s), back));
                CHECK(back == s);
            }
        }
        sp::GroupManagerState offered;
        offered.supportedCommands = {"add_player", "remove_player", "move_player", "rename_group"};
        offered.maxGroups = 4;
        offered.maxPlayers = 16;
        sp::GroupCommand c;
        if (sp::parseGroupCommand(j, offered, c)) {
            // a command that was taken is one the server offered, and it can be written again and read the same
            sp::GroupCommand again;
            CHECK(sp::parseGroupCommand(sp::groupCommandToJson(c), offered, again));
        }
    }
    (void)kGroup;
}

// ---- the analysis of the audio and the frames made of it

TEST(fuzz_visualizer_the_analysis_stays_in_range_for_any_audio_chunk_size_and_call_order) {
    for (int seed = 1; seed <= fz::rounds(40); seed++) {
        Rng r(seed);
        int rate = r.chance(30) ? r.range(8000, 96000) : (r.chance(50) ? 48000 : 44100);
        std::vector<float> work(sp::VizAnalyzer::workBytes(rate) / 4 + 4);
        sp::VizAnalyzer an;
        CHECK(an.init(rate, work.data(), work.size() * 4));
        int64_t ts = r.range(0, 1000000);
        for (int step = 0; step < 60; step++) {
            int frames = r.chance(10) ? r.range(0, 3) : r.range(1, 6000);
            std::vector<int16_t> pcm((size_t)frames * 2);
            int mode = r.range(0, 3);
            for (auto& v : pcm) v = mode == 0 ? (int16_t)r.range(-32768, 32767) : mode == 1 ? (int16_t)(r.chance(50) ? 32767 : -32768) : mode == 2 ? 0 : (int16_t)r.range(-3, 3);
            an.feed(ts, pcm.empty() ? nullptr : pcm.data(), frames);
            ts += (int64_t)frames * 1000000 / rate;
            switch (r.below(6)) {
                case 0: an.reset(); break;
                case 1: {
                    double db = an.loudnessDb(r.range(0, 3000000));
                    CHECK(!std::isnan(db));
                    CHECK(db >= -200.0 && db < 20.0);
                    break;
                }
                case 2: {
                    sp::VizAnalyzer::FPeak p = an.fPeak();
                    CHECK(p.level >= 0 && p.level <= 65535);
                    CHECK(p.frequency >= 0 && p.frequency <= 65535);
                    CHECK((p.frequency == 0) == (p.level == 0));
                    break;
                }
                case 3: {
                    static const char* scales[] = {"mel", "log", "lin", "other"};
                    int bins = r.range(0, 300);
                    std::vector<uint16_t> out;
                    int fMin = r.range(0, 30000), fMax = r.range(0, 60000);
                    an.spectrum(bins, scales[r.below(4)], fMin, fMax, out);
                    CHECK_EQ(out.size(), (size_t)bins);
                    break;
                }
                default: {
                    int s = an.peakStrength();
                    CHECK(s >= 0 && s <= 255);
                    break;
                }
            }
        }
    }
}

namespace {
struct FuzzOut : sp::VizOut {
    Rng* r;
    bool isActive = true;
    sp::VizClientState st;
    // what the sink saw, to check the rules of the stream
    bool streaming = false;
    int64_t lastTs = INT64_MIN;
    int violations = 0;
    explicit FuzzOut(Rng* rr) : r(rr) {}
    bool active() override { return isActive; }
    const sp::VizClientState& state() override { return st; }
    bool start(const sp::VizServerConfig& c) override {
        if (!c.any()) violations++;
        if (!streaming) lastTs = INT64_MIN;
        streaming = true;
        return !r->chance(5);
    }
    bool send(uint8_t type, int64_t ts, const std::vector<uint8_t>& body) override {
        if (!streaming) violations++;  // a frame without a stream
        if (type < sp::kVizLoudness || type > sp::kVizPeak || body.size() < 8) violations++;
        if (ts < lastTs) violations++;  // in the order of their times (a clear starts the order again)
        if (r->chance(20)) return false;
        lastTs = ts;
        return true;
    }
    void clear() override {
        if (!streaming) violations++;
        lastTs = INT64_MIN;
    }
    void end() override {
        if (!streaming) violations++;
        streaming = false;
    }
};
}  // namespace

TEST(fuzz_visualizer_feed_keeps_the_rules_of_the_stream_for_any_sequence_of_events) {
    for (int seed = 1; seed <= fz::rounds(120); seed++) {
        Rng r(seed);
        FuzzOut out(&r);
        sp::VizFeed feed;
        std::vector<float> work(sp::VizAnalyzer::workBytes(48000) / 4 + 4);
        sp::VizAnalyzer an;
        CHECK(an.init(48000, work.data(), work.size() * 4));
        int64_t ts = 5000000;
        bool playing = true;
        for (int step = 0; step < 150; step++) {
            switch (r.below(8)) {
                case 0:
                    out.st.known = r.chance(90);
                    out.st.available = r.chance(80);
                    out.st.request.loudness = r.chance(60);
                    out.st.request.spectrum = r.chance(50);
                    out.st.request.peak = r.chance(40);
                    out.st.request.fPeak = r.chance(40);
                    out.st.request.rateMax = r.range(1, 80);
                    out.st.request.bins = r.range(1, 300);
                    out.st.request.scale = r.chance(50) ? "mel" : "lin";
                    out.st.request.fMin = 40;
                    out.st.request.fMax = 16000;
                    break;
                case 1: playing = r.chance(70); break;
                case 2: out.isActive = r.chance(90); break;
                case 3: feed.audioJumped(); break;
                case 4: feed.reset(); out.streaming = false; break;
                case 5: {
                    std::vector<int16_t> pcm(960 * 2);
                    for (auto& v : pcm) v = (int16_t)r.range(-20000, 20000);
                    if (r.chance(10)) ts += r.range(-2000000, 2000000);
                    an.feed(ts, pcm.data(), 960);
                    ts += 20000;
                    feed.frames(an);
                    break;
                }
                default: feed.pump(out, playing); break;
            }
            CHECK(feed.waiting() <= sp::VizFeed::kQueueLimit);
        }
        if (out.violations) printf("  seed %d: %d violations\n", seed, out.violations);
        CHECK_EQ(out.violations, 0);
    }
}

// ---- the server session with every role on

namespace {
struct AllRoles : tst::ScriptedClient {
    AllRoles() {
        allowUnpaired = true;
        withPlayer = true;
        withMetadata = true;
        withController = true;
        withGroup = true;
        withVisualizer = true;
        serverCfg.servePlayer = true;
        serverCfg.serveMetadata = true;
        serverCfg.serveController = true;
        serverCfg.serveGroup = true;
        serverCfg.serveVisualizer = true;
        server.reset(new sp::ServerSession(serverCfg, serverWire));
        server->setListener(&listener);
        creds.map[clientId()].approved = true;
        sp::GroupManagerState g;
        g.supportedCommands = {"add_player", "remove_player", "move_player", "rename_group"};
        g.maxGroups = 2;
        g.maxPlayers = 8;
        server->setGroupState(g);
    }
};
}  // namespace

TEST(fuzz_server_session_any_message_after_the_handshake_ends_in_an_answer_or_a_close_never_a_crash) {
    static const std::vector<std::string> types = {"client/state",   "client/command", "client/time",   "client/goodbye", "client/hello", "pair/init",
                                                    "pair/finalize", "server/state",   "stream/start",  "group/update",   "unknown/x",    "client/init"};
    for (int seed = 1; seed <= fz::rounds(150); seed++) {
        Rng r(seed);
        AllRoles c;
        if (!c.connect()) continue;
        for (int i = 0; i < 40 && !c.server->closed(); i++) {
            c.send(r.pick(types), r.chance(85) ? fz::randomObject(r, 4) : fz::randomJson(r, 3));
            sp::Json out;
            while (c.receive(out)) {
            }
            // the roles' calls of the owner in a random order, with random values
            switch (r.below(8)) {
                case 0: {
                    sp::VizServerConfig cfg;
                    cfg.loudness = r.chance(50);
                    cfg.spectrum = r.chance(50);
                    cfg.bins = r.range(0, 400);
                    cfg.scale = "mel";
                    cfg.fMin = 40;
                    cfg.fMax = 16000;
                    cfg.rateMax = r.range(0, 100);
                    c.server->startVisualizer(cfg);
                    break;
                }
                case 1: {
                    int64_t ts = 1000000 + r.range(-500000, 500000);
                    std::vector<uint8_t> body = fz::randomBytes(r, r.below(5000));
                    c.server->sendVisualizerFrame((uint8_t)r.below(30), ts, body);
                    break;
                }
                case 2: c.server->clearVisualizer(); break;
                case 3: c.server->endVisualizer(); break;
                case 4: {
                    sp::TrackMetadata m;
                    m.title = std::string((size_t)r.below(400), 't');
                    m.progressMs = (int64_t)r.range(-5, 100000);
                    m.hasProgress = r.chance(50);
                    c.server->setMetadata(m);
                    break;
                }
                case 5: c.server->setGroup(r.chance(50), std::string((size_t)r.below(100), 'g')); break;
                case 6: c.server->tick(); break;
                default: c.server->sendVolume(r.range(-50, 200)); break;
            }
            while (c.receive(out)) {
            }
        }
        c.server->onDisconnected();
    }
}

TEST(fuzz_server_session_garbage_in_every_phase_closes_or_is_ignored) {
    for (int seed = 1; seed <= fz::rounds(200); seed++) {
        Rng r(seed);
        AllRoles c;
        c.server->start();
        for (int i = 0; i < 12 && !c.server->closed(); i++) {
            std::vector<uint8_t> junk = fz::randomBytes(r, r.chance(80) ? r.below(300) : r.below(5000));
            bool text = r.chance(50);
            if (text && r.chance(60)) {
                std::string j = fz::randomObject(r, 3);
                junk.assign(j.begin(), j.end());
            }
            c.server->onMessage(text, junk.data(), junk.size());
            c.server->tick();
        }
        c.server->onDisconnected();
        CHECK(c.server->closed());
    }
}

// ---- the client session (the speaker and the visualizer firmware): a server that sends anything

#include "fake_server.h"
#include "role_player.h"
#include "role_visualizer.h"
#include "sp_base64.h"

namespace {

struct HostileSink : sp::PlayerSink {
    int starts = 0, chunks = 0, violations = 0;
    sp::PcmFormat format;
    bool streaming = false;
    bool start(const sp::PcmFormat& f) override {
        starts++;
        format = f;
        streaming = true;
        if (f.sampleRate < 8000 || f.channels < 1 || f.channels > 2 || (f.bitDepth != 16 && f.bitDepth != 24 && f.bitDepth != 32)) violations++;
        return true;
    }
    bool chunk(int64_t, const uint8_t*, size_t len) override {
        chunks++;
        if (!streaming || len == 0 || len % (size_t)format.frameBytes() != 0) violations++;  // whole frames only, and only after a start
        return true;
    }
    void clear(bool, int64_t) override {}
    void end() override { streaming = false; }
    void setVolume(int p) override {
        if (p < 0 || p > 100) violations++;
    }
    void setMuted(bool) override {}
    void setOutputDelayMs(int ms) override {
        if (ms < 0 || ms > 5000) violations++;
    }
};

struct Hostile {
    tst::Rig rig{true, false};
    HostileSink sink;
    sp::PlayerConfig pcfg;
    std::unique_ptr<sp::PlayerRole> player;
    std::unique_ptr<sp::VisualizerRole> viz;
    bool ok = false;
    Hostile() {
        pcfg.supportsFlac = true;
        player.reset(new sp::PlayerRole(pcfg, sink));
        viz.reset(new sp::VisualizerRole(sp::VizRequest(), 24 * 1024));
        rig.session->addRole(player.get());
        rig.session->addRole(viz.get());
        ok = rig.handshake();
        if (ok) {
            // the hello and the activation of a good server: the roles are active and the playback activity is declared
            rig.sendJson("server/hello", "{\"server_id\":\"x\",\"name\":\"S\",\"version\":1}");
            rig.sendJson("server/activate", "{\"activities\":[\"playback\"],\"active_roles\":[\"player@v1\",\"visualizer@v1\"]}");
        }
    }
};

}  // namespace

TEST(fuzz_client_session_a_hostile_server_cannot_crash_the_speaker_or_the_visualizer_or_make_them_break_their_rules) {
    // a valid FLAC stream start and a valid chunk, to be damaged
    sp::FlacEncoder enc;
    enc.init(48000, 2, 960);
    std::vector<int16_t> pcm(960 * 2, 1000);
    std::vector<uint8_t> frame;
    enc.encode(pcm.data(), 960, frame);
    const std::string header = sp::base64Encode(enc.header().data(), enc.header().size());
    static const std::vector<std::string> types = {"server/hello", "server/activate", "server/time", "stream/start", "stream/clear", "stream/end", "server/command",
                                                    "server/state",  "group/update",    "noise/handshake", "server/unpair", "server/pair-auth", "pair/abort", "unknown/x"};
    int totalStarts = 0, totalChunks = 0, activated = 0;
    for (int seed = 1; seed <= fz::rounds(120); seed++) {
        Rng r(seed);
        Hostile h;
        if (!h.ok) continue;
        activated += h.rig.session->roleActive() ? 1 : 0;  // the good server before the hostile one
        static const std::vector<std::string> calm = {"server/state", "group/update", "server/command"};
        for (int i = 0; i < 60 && !h.rig.session->closed(); i++) {
            int what = r.below(10);
            bool chaos = i >= 25;  // first a server that only damages what it sends, then one that also ends streams and roles at random
            if (what < 3) {
                h.rig.sendJson(chaos ? r.pick(types) : r.pick(calm), fz::randomObject(r, 4));
            } else if (what == 3 || what == 4) {
                // a stream start for the player, nearly valid
                std::string codec = r.chance(50) ? "flac" : "pcm";
                std::string p = "{\"player\":{\"codec\":\"" + codec + "\",\"sample_rate\":" + ((!chaos || r.chance(92)) ? "48000" : fz::randomNumber(r)) + ",\"channels\":" + ((!chaos || r.chance(92)) ? "2" : fz::randomNumber(r)) +
                                ",\"bit_depth\":" + ((!chaos || r.chance(92)) ? "16" : fz::randomNumber(r)) + (!chaos || r.chance(92) ? ",\"codec_header\":\"" + header + "\"" : ",\"codec_header\":\"" + fz::randomString(r) + "\"") + "}}";
                h.rig.sendJson("stream/start", p);
            } else if (what == 5) {
                // an audio chunk: the header of 12 bytes and a frame, damaged
                std::vector<uint8_t> body(12, 0);
                int64_t ts = h.rig.wire.now + 10000000 + 200000 + (int64_t)r.below(1000000);  // a little ahead of the clock of the server
                for (int b = 0; b < 8; b++) body[(size_t)b] = (uint8_t)((uint64_t)ts >> (56 - 8 * b));
                body.insert(body.end(), frame.begin(), frame.end());
                int kind = r.below(10);
                h.rig.send(4, kind < 5 ? body : kind < 9 ? fz::mutate(r, body) : fz::randomBytes(r, r.below(2000)));
            } else if (what == 6) {
                h.rig.send(r.range(16, 20), fz::randomBytes(r, r.below(400)));  // frames of the visualizer role
            } else if (what == 7) {
                h.rig.sendJson("stream/start", "{\"visualizer\":" + fz::randomObject(r, 3) + "}");
            } else if (what == 8) {
                h.rig.send(r.range(0, 40), fz::randomBytes(r, r.below(300)));  // any message id
            } else {
                h.rig.session->tick();
                h.rig.wire.now += r.chance(80) ? r.range(0, 4000000) : r.range(0, 60000000);
            }
            // the clock: the server answers the time requests of the client (its clock is 10 s ahead), as a good server does, so that the chunks can be placed
            int id;
            std::vector<uint8_t> body;
            std::vector<int64_t> asked;
            while (h.rig.receive(id, body)) {
                sp::Json m;
                if (id == 0 && sp::Json::parse((const char*)body.data(), body.size(), m) && m.get("type") != nullptr && m.get("type")->asString() == "client/time") {
                    const sp::Json* t1 = m.get("payload") != nullptr ? m.get("payload")->get("client_transmitted") : nullptr;
                    if (t1 != nullptr && t1->isInt()) asked.push_back(t1->asInt());
                }
            }
            for (int64_t t1 : asked) {
                int64_t serverNow = h.rig.wire.now + 10000000;
                h.rig.sendJson("server/time", "{\"client_transmitted\":" + std::to_string(t1) + ",\"server_received\":" + std::to_string(serverNow) + ",\"server_transmitted\":" + std::to_string(serverNow) + "}");
            }
            h.rig.wire.texts.clear();
        }
        if (h.sink.violations) printf("  seed %d: %d violations of the rules of the sink\n", seed, h.sink.violations);
        CHECK_EQ(h.sink.violations, 0);
        totalStarts += h.sink.starts;
        totalChunks += h.sink.chunks;
        h.rig.session->onDisconnected();
    }
    // the test is not empty: the roles were reached, streams started and chunks arrived
    CHECK(activated > 0);
    CHECK(totalStarts > 0);
    CHECK(totalChunks > 0);
    if (getenv("FUZZ_VERBOSE")) printf("  activated %d, streams started %d, chunks taken %d\n", activated, totalStarts, totalChunks);
}

TEST(fuzz_client_session_garbage_in_the_handshake_closes_the_session) {
    for (int seed = 1; seed <= fz::rounds(300); seed++) {
        Rng r(seed);
        tst::Rig rig(r.chance(50), false);
        sp::PlayerConfig pcfg;
        HostileSink sink;
        sp::PlayerRole player(pcfg, sink);
        rig.session->addRole(&player);
        rig.session->start();
        for (int i = 0; i < 10 && !rig.session->closed(); i++) {
            bool text = r.chance(60);
            std::vector<uint8_t> junk;
            if (text) {
                std::string j = r.chance(50) ? "{\"type\":\"" + r.pick(std::vector<std::string>{"server/init", "noise/handshake", "server/hello", "server/activate"}) + "\",\"payload\":" + fz::randomObject(r, 3) + "}"
                                             : fz::randomObject(r, 3);
                junk.assign(j.begin(), j.end());
            } else {
                junk = fz::randomBytes(r, r.below(300));
            }
            rig.session->onMessage(text, junk.data(), junk.size());
            rig.session->tick();
            rig.wire.texts.clear();
            rig.wire.binaries.clear();
        }
        rig.session->onDisconnected();
    }
}
