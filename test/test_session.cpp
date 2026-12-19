#include "check.h"
#include "fake_server.h"

using sp::Json;
using tst::Rig;

static void activate(Rig& r, bool playback = true, const char* roles = "[\"visualizer@v1\"]") {
    r.sendJson("server/hello", "{\"name\":\"YAACC\"}");
    Json hello;
    CHECK(r.receiveJson(hello));
    std::string acts = playback ? "[\"playback\"]" : "[]";
    r.sendJson("server/activate", std::string("{\"activities\":") + acts + ",\"active_roles\":" + roles + "}");
}

static std::vector<uint8_t> frame(uint8_t type, int64_t ts, const std::vector<uint8_t>& data) {
    std::vector<uint8_t> out{type};
    for (int i = 7; i >= 0; i--) out.push_back((uint8_t)((uint64_t)ts >> (8 * i)));
    out.insert(out.end(), data.begin(), data.end());
    return out;
}

static void startStream(Rig& r, const char* types = "[\"loudness\",\"spectrum\",\"peak\"]") {
    r.sendJson("stream/start", std::string("{\"visualizer\":{\"types\":") + types +
                                   ",\"rate_max\":30,\"spectrum\":{\"n_disp_bins\":4,\"scale\":\"mel\",\"f_min\":40,\"f_max\":16000}}}");
}

static void sendFrame(Rig& r, uint8_t type, int64_t ts, const std::vector<uint8_t>& data) {
    auto f = frame(type, ts, data);
    r.send(f[0], std::vector<uint8_t>(f.begin() + 1, f.end()));
}

TEST(session_opens_with_client_init_and_completes_the_handshake) {
    Rig r;
    CHECK(r.handshake());
    Json init = r.parse(r.clientInit);
    CHECK_STR(init.get("type")->asString(), "client/init");
    const Json* p = init.get("payload");
    CHECK_STR(p->get("suite")->asString(), "25519_ChaChaPoly_SHA256");
    CHECK_EQ(p->get("version")->asInt(), (int64_t)1);
    CHECK_STR(p->get("client_id")->asString(), sp::base64UrlEncode(r.cfg.staticPublic, 32));
    CHECK(r.session->phase() == sp::Session::WaitServerHello);
    CHECK(!r.session->closed());
}

TEST(session_hello_lists_only_the_visualizer_role) {
    Rig r;
    CHECK(r.handshake());
    r.sendJson("server/hello", "{\"name\":\"Music Assistant\"}");
    Json hello;
    CHECK(r.receiveJson(hello));
    CHECK_STR(hello.get("type")->asString(), "client/hello");
    const Json* p = hello.get("payload");
    CHECK_STR(p->get("name")->asString(), "Strip");
    CHECK_EQ(p->get("supported_roles")->size(), (size_t)1);
    CHECK_STR(p->get("supported_roles")->at(0).asString(), "visualizer@v1");
    CHECK_EQ(p->get("visualizer@v1_support")->get("buffer_capacity")->asInt(), (int64_t)24576);
    CHECK(p->get("unpaired_access")->get("enabled")->asBool());
    CHECK(p->get("supported_pair_methods")->get("pairing_psk")->isObject());
    CHECK_STR(p->get("device_info")->get("product_name")->asString(), "esp-musicvisualizer");
    CHECK_STR(r.session->serverName(), "Music Assistant");
}

TEST(session_asks_for_the_visualizer_state_when_the_role_is_activated) {
    Rig r;
    CHECK(r.handshake());
    activate(r);
    Json state;
    CHECK(r.receiveJson(state));
    CHECK_STR(state.get("type")->asString(), "client/state");
    const Json* v = state.get("payload")->get("visualizer");
    CHECK(v != nullptr);
    CHECK_EQ(v->get("rate_max")->asInt(), (int64_t)30);
    CHECK_EQ(v->get("spectrum")->get("n_disp_bins")->asInt(), (int64_t)32);
    CHECK_STR(v->get("spectrum")->get("scale")->asString(), "mel");
    CHECK_EQ(v->get("spectrum")->get("f_max")->asInt(), (int64_t)16000);
    bool loud = false, spec = false, peak = false;
    for (size_t i = 0; i < v->get("types")->size(); i++) {
        std::string t = v->get("types")->at(i).asString();
        loud |= t == "loudness";
        spec |= t == "spectrum";
        peak |= t == "peak";
    }
    CHECK(loud && spec && peak);
    CHECK(state.get("payload")->get("available")->asBool());
    CHECK(r.session->roleActive() && r.session->playback());
}

TEST(session_state_is_sent_once_per_activation_of_the_role) {
    Rig r;
    CHECK(r.handshake());
    activate(r);
    Json j;
    CHECK(r.receiveJson(j));
    r.sendJson("server/activate", "{\"activities\":[\"playback\"],\"active_roles\":[\"visualizer@v1\"]}");
    CHECK(!r.receiveJson(j));  // nothing more
    r.sendJson("server/activate", "{\"activities\":[],\"active_roles\":[]}");
    r.sendJson("server/activate", "{\"activities\":[\"playback\"],\"active_roles\":[\"visualizer@v1\"]}");
    CHECK(r.receiveJson(j));  // the role came back: the object again
}

TEST(session_synchronises_the_clock_in_bursts) {
    Rig r;
    CHECK(r.handshake());
    activate(r);
    Json j;
    CHECK(r.receiveJson(j));  // client/state
    // the server clock is 5 seconds ahead of the device's; each way takes 10 ms
    const int64_t offset = 5000000;
    for (int i = 0; i < 8; i++) {
        r.session->tick();
        CHECK(r.receiveJson(j));
        CHECK_STR(j.get("type")->asString(), "client/time");
        int64_t t1 = j.get("payload")->get("client_transmitted")->asInt();
        r.wire.now += 10000;
        int64_t t2 = r.wire.now + offset;
        r.wire.now += 100;
        int64_t t3 = r.wire.now + offset;
        r.wire.now += 10000;
        r.sendJson("server/time", "{\"client_transmitted\":" + std::to_string(t1) + ",\"server_received\":" + std::to_string(t2) +
                                       ",\"server_transmitted\":" + std::to_string(t3) + "}");
    }
    CHECK(r.session->hasClock());
    CHECK(std::llabs(r.session->serverNowMicros() - (r.wire.now + offset)) < 100);
    // the next burst comes after the interval, not at once
    r.session->tick();
    CHECK(!r.receiveJson(j));
    r.wire.now += 3100000;
    r.session->tick();
    CHECK(r.receiveJson(j));
}

TEST(session_shows_frames_when_their_time_has_come) {
    Rig r;
    CHECK(r.handshake());
    activate(r);
    startStream(r);
    CHECK(r.viz->visualizing());
    int64_t now = r.session->serverNowMicros();
    sendFrame(r, sp::kVizLoudness, now + 1000, {0x80, 0x00});
    sendFrame(r, sp::kVizSpectrum, now + 1000, {0, 1, 0, 2, 0, 3, 0xff, 0xff});
    sendFrame(r, sp::kVizPeak, now + 1000, {255});
    sp::VizView before = r.viz->view();
    CHECK_EQ(before.loudness, -1);
    r.wire.now += 1000;
    sp::VizView v = r.viz->view();
    CHECK(v.active);
    CHECK_EQ(v.loudness, 32768);
    CHECK_EQ(v.spectrum.size(), (size_t)4);
    CHECK_EQ((int)v.spectrum[3], 65535);
    CHECK(v.peak > 0.99f);
    r.wire.now += 300000;
    CHECK(r.viz->view().peak == 0.f);
}

TEST(session_ignores_visualizer_data_without_the_playback_activity_or_the_role) {
    {
        Rig r;
        CHECK(r.handshake());
        activate(r, false);
        startStream(r);  // a stream without the activity is not the server's to start
        CHECK(!r.viz->visualizing());
        sendFrame(r, sp::kVizLoudness, 5000000000LL, {1, 1});
        CHECK(!r.session->closed());
        CHECK_EQ(r.viz->stream().buffered(), (size_t)0);
    }
    {
        Rig r;
        CHECK(r.handshake());
        activate(r, true, "[]");
        startStream(r);
        CHECK(!r.viz->visualizing());
        sendFrame(r, sp::kVizLoudness, 5000000000LL, {1, 1});
        CHECK(!r.session->closed());
    }
}

TEST(session_drops_the_stream_when_the_activity_or_the_role_goes) {
    Rig r;
    CHECK(r.handshake());
    activate(r);
    startStream(r);
    int64_t now = r.session->serverNowMicros();
    sendFrame(r, sp::kVizLoudness, now + 100, {0, 9});
    r.wire.now += 100;
    CHECK_EQ(r.viz->view().loudness, 9);
    r.sendJson("server/activate", "{\"activities\":[],\"active_roles\":[\"visualizer@v1\"]}");
    CHECK(!r.viz->view().active);
    startStream(r);  // ignored: no activity
    CHECK(!r.viz->view().active);
}

TEST(session_clear_and_end_follow_the_role) {
    Rig r;
    CHECK(r.handshake());
    activate(r);
    startStream(r);
    int64_t now = r.session->serverNowMicros();
    sendFrame(r, sp::kVizLoudness, now + 100, {0, 1});
    sendFrame(r, sp::kVizLoudness, now + 200, {0, 2});
    sendFrame(r, sp::kVizLoudness, now + 300, {0, 3});
    r.sendJson("stream/clear", "{\"roles\":[\"player@v1\"]}");  // not ours
    CHECK_EQ(r.viz->stream().buffered(), (size_t)3);
    r.sendJson("stream/clear", "{\"roles\":[\"visualizer@v1\"],\"from_timestamp\":" + std::to_string(now + 200) + "}");
    CHECK_EQ(r.viz->stream().buffered(), (size_t)1);
    r.sendJson("stream/clear", "{}");  // no role named: all roles
    CHECK_EQ(r.viz->stream().buffered(), (size_t)0);
    r.sendJson("stream/end", "{\"roles\":[\"player@v1\"]}");
    CHECK(r.viz->stream().active());
    r.sendJson("stream/end", "{\"roles\":[\"visualizer@v1\"]}");
    CHECK(!r.viz->stream().active());
    startStream(r);
    r.sendJson("stream/end", "{}");
    CHECK(!r.viz->stream().active());
}

TEST(session_a_short_visualizer_message_ends_the_connection) {
    Rig r;
    CHECK(r.handshake());
    activate(r);
    startStream(r);
    r.send(sp::kVizLoudness, std::vector<uint8_t>(7, 0));
    CHECK(r.session->closed());
}

TEST(session_a_malformed_visualizer_object_ends_the_connection) {
    Rig r;
    CHECK(r.handshake());
    activate(r);
    r.sendJson("stream/start", "{\"visualizer\":{\"types\":[\"spectrum\"],\"rate_max\":30}}");  // no spectrum object
    CHECK(r.session->closed());
}

TEST(session_admission_follows_the_unpaired_rules) {
    {
        Rig r(false);  // unpaired access is off
        CHECK(r.handshake());
        activate(r);
        CHECK(r.session->closed());
        Json g;
        CHECK(r.receiveJson(g));  // the goodbye
        CHECK_STR(g.get("type")->asString(), "client/goodbye");
        CHECK_STR(g.get("payload")->get("reason")->asString(), "pairing_required");
    }
    {
        Rig r(false);  // an idle activation (no activity, no roles) is allowed even then
        CHECK(r.handshake());
        activate(r, false, "[]");
        CHECK(!r.session->closed());
    }
    {
        Rig r(false);  // roles on a connection that unpaired access would make playback-capable: pairing_required, as without the playback activity
        CHECK(r.handshake());
        activate(r, false);
        CHECK(r.session->closed());
    }
    {
        Rig r;
        CHECK(r.handshake());
        r.sendJson("server/hello", "{\"name\":\"S\"}");
        Json j;
        CHECK(r.receiveJson(j));
        r.sendJson("server/activate", "{\"activities\":[\"pairing\"]}");
        CHECK(r.receiveJson(j));
        CHECK_STR(j.get("type")->asString(), "pair/abort");
        CHECK_STR(j.get("payload")->get("reason")->asString(), "method_not_supported");
        CHECK(!r.session->closed());
    }
    {
        Rig r;
        CHECK(r.handshake());
        r.sendJson("server/hello", "{\"name\":\"S\"}");
        Json j;
        CHECK(r.receiveJson(j));
        r.sendJson("server/activate", "{\"activities\":[\"recording\"]}");
        CHECK(r.session->closed());
    }
}

TEST(session_a_tampered_or_replayed_message_ends_the_connection) {
    {
        Rig r;
        CHECK(r.handshake());
        std::string t = "{\"type\":\"server/hello\",\"payload\":{\"name\":\"S\"}}";
        std::vector<uint8_t> plain{0};
        plain.insert(plain.end(), t.begin(), t.end());
        auto ct = r.transport.encrypt(plain.data(), plain.size());
        ct[5] ^= 1;
        r.session->onMessage(false, ct.data(), ct.size());
        CHECK(r.session->closed());
    }
    {
        Rig r;
        CHECK(r.handshake());
        std::string t = "{\"type\":\"server/hello\",\"payload\":{\"name\":\"S\"}}";
        std::vector<uint8_t> plain{0};
        plain.insert(plain.end(), t.begin(), t.end());
        auto ct = r.transport.encrypt(plain.data(), plain.size());
        r.session->onMessage(false, ct.data(), ct.size());
        CHECK(!r.session->closed());
        r.session->onMessage(false, ct.data(), ct.size());  // the same message again: the counter is implicit
        CHECK(r.session->closed());
    }
    {
        Rig r;
        CHECK(r.handshake());
        r.session->onMessage(true, (const uint8_t*)"{}", 2);  // cleartext after the handshake
        CHECK(r.session->closed());
    }
}

TEST(session_a_wrong_handshake_ends_without_an_answer) {
    {
        Rig r;
        r.session->start();
        r.wire.texts.pop_front();
        std::string bad = "{\"type\":\"server/init\",\"payload\":{\"server_id\":\"short\",\"version\":1}}";
        r.session->onMessage(true, (const uint8_t*)bad.data(), bad.size());
        CHECK(r.session->closed());
    }
    {
        Rig r;
        r.session->start();
        r.wire.texts.pop_front();
        std::string bad = "{\"type\":\"server/init\",\"payload\":{\"server_id\":\"" + sp::base64UrlEncode(r.serverPub, 32) + "\",\"version\":2}}";
        r.session->onMessage(true, (const uint8_t*)bad.data(), bad.size());
        CHECK(r.session->closed());
    }
    {
        Rig r;
        r.session->start();
        r.wire.texts.pop_front();
        std::string init = "{\"type\":\"server/init\",\"payload\":{\"server_id\":\"" + sp::base64UrlEncode(r.serverPub, 32) + "\",\"version\":1}}";
        r.session->onMessage(true, (const uint8_t*)init.data(), init.size());
        std::vector<uint8_t> junk(80, 7);
        std::string msg = "{\"type\":\"noise/handshake\",\"payload\":{\"data\":\"" + sp::base64UrlEncode(junk.data(), junk.size()) + "\"}}";
        r.session->onMessage(true, (const uint8_t*)msg.data(), msg.size());
        CHECK(r.session->closed());
        CHECK(r.wire.texts.empty());
    }
}

TEST(session_a_handshake_message_in_binary_is_refused) {
    Rig r;
    r.session->start();
    uint8_t b[4] = {1, 2, 3, 4};
    r.session->onMessage(false, b, 4);
    CHECK(r.session->closed());
}

TEST(session_reads_a_message_in_fragments) {
    Rig r;
    CHECK(r.handshake());
    activate(r);
    std::string t = "{\"type\":\"stream/start\",\"payload\":{\"visualizer\":{\"types\":[\"loudness\"],\"rate_max\":20}}}";
    std::vector<uint8_t> a{3, 0};  // first fragment: flags 2, the type 0
    a[0] = 2;
    a.insert(a.end(), t.begin(), t.begin() + 20);
    std::vector<uint8_t> b{0};
    b.insert(b.end(), t.begin() + 20, t.begin() + 40);
    std::vector<uint8_t> c{1};  // last
    c.insert(c.end(), t.begin() + 40, t.end());
    r.send(1, a);
    r.send(1, b);
    CHECK(!r.viz->stream().active());
    r.send(1, c);
    CHECK(r.viz->stream().active());
    CHECK_EQ(r.viz->stream().config().rateMax, 20);
}

TEST(session_a_broken_fragment_sequence_ends_the_connection) {
    Rig r;
    CHECK(r.handshake());
    r.send(1, {0, 'x'});  // a fragment without a first one
    CHECK(r.session->closed());
}

TEST(session_times_out_a_handshake_and_a_silent_server) {
    {
        Rig r;
        r.session->start();
        r.wire.now += 31000000;
        r.session->tick();
        CHECK(r.session->closed());
    }
    {
        Rig r;
        CHECK(r.handshake());
        activate(r);
        r.wire.now += 21000000;
        r.session->tick();
        CHECK(r.session->closed());
    }
    {
        Rig r;  // an idle client (no role) is not closed for silence: the server has nothing to say to it
        CHECK(r.handshake());
        activate(r, false, "[]");
        r.wire.now += 60000000;
        r.session->tick();
        CHECK(!r.session->closed());
    }
}

TEST(session_a_rehandshake_message_that_does_not_verify_closes_the_connection) {
    Rig r;
    CHECK(r.handshake());
    activate(r);
    r.sendJson("noise/handshake", "{\"data\":\"AAAA\"}");
    CHECK(r.session->closed());
}

TEST(session_ignores_unknown_messages_and_other_roles) {
    Rig r;
    CHECK(r.handshake());
    activate(r);
    r.sendJson("group/update", "{\"playback_state\":\"playing\"}");
    r.sendJson("server/state", "{\"metadata\":{}}");
    r.sendJson("something/new", "{}");
    r.send(4, std::vector<uint8_t>(100, 0));  // audio of a role this client does not have
    r.send(8, std::vector<uint8_t>(100, 0));  // artwork
    CHECK(!r.session->closed());
}

TEST(session_shows_the_reason_when_the_server_refuses_client_init) {
    Rig r;
    r.session->start();
    r.wire.texts.clear();
    std::string error = "{\"type\":\"server/error\",\"payload\":{\"reason\":\"unsupported_suite\"}}";
    r.session->onMessage(true, (const uint8_t*)error.data(), error.size());
    CHECK(r.session->closed());
    CHECK_EQ(r.session->closeReason(), std::string("the server refused: unsupported_suite"));
}
