// The visualizer role on the server side: what a client asks for is read, the role is activated, the stream is started, updated, cleared and ended, and the frames
// reach a real client with the role (the one the visualizer firmware runs) over a simulated wire.
#include "check.h"
#include "scripted_client.h"
#include "viz_rig.h"

using tst::VizPeer;

namespace {

sp::VizRequest asked(bool loud = true, bool spec = true, bool peak = true, bool fpeak = false, int rate = 30, int bins = 8) {
    sp::VizRequest r;
    r.loudness = loud;
    r.spectrum = spec;
    r.peak = peak;
    r.fPeak = fpeak;
    r.rateMax = rate;
    r.bins = bins;
    r.scale = "mel";
    r.fMin = 40;
    r.fMax = 16000;
    return r;
}

sp::Json parse(const char* text) {
    sp::Json j;
    CHECK(sp::Json::parse(text, strlen(text), j));
    return j;
}

sp::VizServerConfig configOf(const sp::VizRequest& r) {
    sp::VizServerConfig c;
    CHECK(sp::vizDeriveConfig(r, c));
    return c;
}

}  // namespace

// ---- the request

TEST(vizsrv_a_request_is_read_with_its_types_rate_and_spectrum) {
    sp::VizRequest r;
    CHECK_EQ(sp::vizParseRequest(parse("{\"visualizer\":{\"types\":[\"loudness\",\"spectrum\",\"beat\",\"unknown\"],\"rate_max\":25,"
                                       "\"spectrum\":{\"n_disp_bins\":16,\"scale\":\"log\",\"f_min\":20,\"f_max\":9000}}}"),
                                 r),
             1);
    CHECK(r.loudness && r.spectrum && !r.peak && !r.fPeak);
    CHECK_EQ(r.rateMax, 25);
    CHECK_EQ(r.bins, 16);
    CHECK_STR(r.scale, "log");
    CHECK_EQ(r.fMin, 20);
    CHECK_EQ(r.fMax, 9000);
}

TEST(vizsrv_a_state_without_the_object_leaves_the_request_alone) {
    sp::VizRequest r;
    r.rateMax = 77;
    CHECK_EQ(sp::vizParseRequest(parse("{\"available\":true}"), r), 0);
    CHECK_EQ(r.rateMax, 77);
}

TEST(vizsrv_a_request_that_breaks_the_rules_is_refused) {
    const char* bad[] = {
        "{\"visualizer\":5}",
        "{\"visualizer\":{\"rate_max\":30}}",                                                            // no types
        "{\"visualizer\":{\"types\":\"loudness\",\"rate_max\":30}}",                                      // no list
        "{\"visualizer\":{\"types\":[1],\"rate_max\":30}}",                                               // not a string
        "{\"visualizer\":{\"types\":[\"loudness\"]}}",                                                   // no rate
        "{\"visualizer\":{\"types\":[\"loudness\"],\"rate_max\":0}}",
        "{\"visualizer\":{\"types\":[\"loudness\"],\"rate_max\":\"x\"}}",
        "{\"visualizer\":{\"types\":[\"spectrum\"],\"rate_max\":30}}",                                   // the type without its object
        "{\"visualizer\":{\"types\":[\"spectrum\"],\"rate_max\":30,\"spectrum\":{\"n_disp_bins\":0,\"scale\":\"mel\",\"f_min\":1,\"f_max\":2}}}",
        "{\"visualizer\":{\"types\":[\"spectrum\"],\"rate_max\":30,\"spectrum\":{\"n_disp_bins\":4,\"scale\":\"bark\",\"f_min\":1,\"f_max\":2}}}",
        "{\"visualizer\":{\"types\":[\"spectrum\"],\"rate_max\":30,\"spectrum\":{\"n_disp_bins\":4,\"scale\":\"mel\",\"f_min\":-1,\"f_max\":2}}}",
        "{\"visualizer\":{\"types\":[\"spectrum\"],\"rate_max\":30,\"spectrum\":{\"n_disp_bins\":4,\"scale\":\"mel\",\"f_min\":100,\"f_max\":100}}}",
        "{\"visualizer\":{\"types\":[\"spectrum\"],\"rate_max\":30,\"spectrum\":{\"n_disp_bins\":4,\"scale\":\"mel\",\"f_min\":100}}}",
    };
    for (const char* b : bad) {
        sp::VizRequest r;
        if (sp::vizParseRequest(parse(b), r) != -1) printf("  accepted: %s\n", b);
        CHECK_EQ(sp::vizParseRequest(parse(b), r), -1);
    }
}

// ---- what the server makes of it

TEST(vizsrv_the_configuration_keeps_what_can_be_made_and_rounds_the_rate_down_to_a_whole_number_of_chunks) {
    sp::VizServerConfig c = configOf(asked(true, true, true, true, 30, 8));
    CHECK(c.loudness && c.spectrum && c.peak && c.fPeak);
    CHECK_EQ(c.rateMax, 25);  // a frame every second chunk: 50 / ceil(50 / 30)
    CHECK_EQ(configOf(asked(true, false, false, false, 50)).rateMax, 50);
    CHECK_EQ(configOf(asked(true, false, false, false, 1000)).rateMax, 50);
    CHECK_EQ(configOf(asked(true, false, false, false, 1)).rateMax, 1);
    CHECK_EQ(configOf(asked(true, false, false, false, 20)).rateMax, 16);   // every third chunk: 50 / 3
    CHECK_EQ(c.bins, 8);
}

TEST(vizsrv_a_spectrum_that_is_too_fine_is_left_out_and_a_request_with_nothing_to_make_gets_no_stream) {
    sp::VizServerConfig c;
    CHECK(sp::vizDeriveConfig(asked(true, true, false, false, 30, 300), c));
    CHECK(c.loudness && !c.spectrum);
    CHECK(sp::vizDeriveConfig(asked(false, true, false, false, 30, 256), c));  // 256 is the most the server makes
    CHECK(c.spectrum);
    CHECK(!sp::vizDeriveConfig(asked(false, true, false, false, 30, 257), c));  // nothing is left
    CHECK(!sp::vizDeriveConfig(asked(false, false, false, false), c));
    sp::VizRequest beatOnly = asked(false, false, false, false);
    CHECK(!sp::vizDeriveConfig(beatOnly, c));  // a tempo tracker is not built
}

TEST(vizsrv_the_stream_object_lists_the_types_the_rate_and_the_spectrum) {
    sp::Json o = sp::vizServerStreamObject(configOf(asked(true, true, true, true, 30, 8)));
    CHECK_EQ(o.get("types")->size(), (size_t)4);
    CHECK_EQ(o.get("rate_max")->asInt(), (int64_t)25);
    CHECK_EQ(o.get("spectrum")->get("n_disp_bins")->asInt(), (int64_t)8);
    CHECK_STR(o.get("spectrum")->get("scale")->asString(), "mel");
    sp::Json bare = sp::vizServerStreamObject(configOf(asked(true, false, false)));
    CHECK(bare.get("spectrum") == nullptr);
    CHECK_EQ(bare.get("types")->size(), (size_t)1);
}

TEST(vizsrv_the_bodies_of_the_frames_are_the_timestamp_and_the_data_big_endian) {
    std::vector<uint8_t> l = sp::vizLoudnessBody(0x0102030405060708LL, 0xABCD);
    CHECK_EQ(tst::hex(l), std::string("0102030405060708abcd"));
    CHECK_EQ(tst::hex(sp::vizFPeakBody(1, 440, 65535)), std::string("000000000000000101b8ffff"));
    CHECK_EQ(tst::hex(sp::vizSpectrumBody(2, {1, 0xFFFF, 0x0100})), std::string("0000000000000002") + "0001ffff0100");
    CHECK_EQ(tst::hex(sp::vizPeakBody(3, 200)), std::string("0000000000000003c8"));
    CHECK_EQ(tst::hex(sp::vizPeakBody(3, 999)), std::string("0000000000000003ff"));  // clamped
}

// ---- over the wire to a real client

TEST(vizsrv_the_role_is_activated_and_the_request_of_the_client_arrives) {
    int64_t clock = 10000000;
    VizPeer p(&clock, asked());
    CHECK(p.server->active());
    CHECK(p.server->visualizerActive());
    CHECK(p.server->client().hasVisualizer);
    CHECK_EQ(p.server->client().vizBufferCapacity, (uint32_t)(24 * 1024));
    CHECK(p.server->visualizerState().known);
    CHECK(p.server->visualizerState().available);
    CHECK(p.server->visualizerState().request.loudness);
    CHECK_EQ(p.server->visualizerState().request.bins, 8);
    CHECK(p.stateEvents >= 1);
}

TEST(vizsrv_a_server_that_does_not_serve_the_role_has_nothing_to_serve_a_display) {
    int64_t clock = 10000000;
    VizPeer p(&clock, asked(), 24 * 1024, false);
    CHECK(!p.server->visualizerActive());
    CHECK(p.server->closed());
    CHECK_STR(p.server->closeReason(), "no role to serve");
}

TEST(vizsrv_the_stream_starts_and_the_client_has_the_configuration) {
    int64_t clock = 10000000;
    VizPeer p(&clock, asked(true, true, true, false, 30, 8));
    CHECK(!p.role->visualizing());
    CHECK(p.server->startVisualizer(configOf(asked(true, true, true, false, 30, 8))));
    p.pump();
    CHECK(p.server->visualizerStreaming());
    CHECK(p.role->visualizing());
    const sp::VizConfig& c = p.role->stream().config();
    CHECK(c.loudness && c.spectrum && c.peak && !c.fPeak);
    CHECK_EQ(c.rateMax, 25);
    CHECK_EQ(c.bins, 8);
    CHECK_STR(c.scale, "mel");
}

TEST(vizsrv_a_second_start_updates_the_stream_in_place) {
    int64_t clock = 10000000;
    VizPeer p(&clock, asked());
    CHECK(p.server->startVisualizer(configOf(asked(true, true, true, false, 30, 8))));
    p.pump();
    CHECK(p.server->startVisualizer(configOf(asked(true, true, true, false, 10, 4))));
    p.pump();
    CHECK(p.role->visualizing());
    CHECK_EQ(p.role->stream().config().bins, 4);
    CHECK_EQ(p.role->stream().config().rateMax, 10);
}

TEST(vizsrv_nothing_starts_without_a_type_and_nothing_is_sent_without_a_stream) {
    int64_t clock = 10000000;
    VizPeer p(&clock, asked());
    sp::VizServerConfig none;
    CHECK(!p.server->startVisualizer(none));
    CHECK(!p.server->sendVisualizerFrame(sp::kVizLoudness, clock + 100000, sp::vizLoudnessBody(clock + 100000, 5)));
    p.server->endVisualizer();  // no stream: nothing goes out
    p.server->clearVisualizer();
    p.pump();
    CHECK(!p.role->visualizing());
}

TEST(vizsrv_the_frames_reach_the_display_when_their_time_has_come) {
    int64_t clock = 10000000;
    VizPeer p(&clock, asked(true, true, true, true, 30, 4));
    CHECK(p.server->startVisualizer(configOf(asked(true, true, true, true, 30, 4))));
    p.pump();
    p.settle(&clock);  // the clock of the client settles
    int64_t at = clock + 200000;
    CHECK(p.server->sendVisualizerFrame(sp::kVizLoudness, at, sp::vizLoudnessBody(at, 40000)));
    CHECK(p.server->sendVisualizerFrame(sp::kVizSpectrum, at, sp::vizSpectrumBody(at, {10, 20, 30, 40})));
    CHECK(p.server->sendVisualizerFrame(sp::kVizFPeak, at, sp::vizFPeakBody(at, 1000, 50000)));
    CHECK(p.server->sendVisualizerFrame(sp::kVizPeak, at, sp::vizPeakBody(at, 200)));
    p.pump();
    CHECK_EQ(p.role->view().loudness, -1);  // not yet
    clock += 300000;
    p.step();
    sp::VizView v = p.role->view();
    CHECK_EQ(v.loudness, 40000);
    CHECK_EQ(v.spectrum.size(), (size_t)4);
    CHECK_EQ((int)(v.spectrum.size() == 4 ? v.spectrum[2] : 0), 30);
    CHECK_EQ(v.fPeakHz, 1000);
    CHECK(v.peak > 0.f);
}

TEST(vizsrv_a_frame_that_is_already_past_is_not_sent) {
    int64_t clock = 10000000;
    VizPeer p(&clock, asked());
    CHECK(p.server->startVisualizer(configOf(asked())));
    p.pump();
    CHECK(!p.server->sendVisualizerFrame(sp::kVizLoudness, clock, sp::vizLoudnessBody(clock, 1)));
    CHECK(!p.server->sendVisualizerFrame(sp::kVizLoudness, clock - 5, sp::vizLoudnessBody(clock - 5, 1)));
    CHECK(p.serverWire.binaries.empty());
}

TEST(vizsrv_a_type_outside_16_to_20_and_a_short_body_are_not_sent) {
    int64_t clock = 10000000;
    VizPeer p(&clock, asked());
    CHECK(p.server->startVisualizer(configOf(asked())));
    p.pump();
    CHECK(!p.server->sendVisualizerFrame(15, clock + 1000, sp::vizLoudnessBody(clock + 1000, 1)));
    CHECK(!p.server->sendVisualizerFrame(21, clock + 1000, sp::vizLoudnessBody(clock + 1000, 1)));
    CHECK(!p.server->sendVisualizerFrame(sp::kVizLoudness, clock + 1000, std::vector<uint8_t>(3, 0)));
    CHECK(!p.server->sendVisualizerFrame(sp::kVizLoudness, clock + 1000, std::vector<uint8_t>(7, 0)));  // the timestamp is 8 bytes
    CHECK(p.serverWire.binaries.empty());
}

TEST(vizsrv_the_frames_that_wait_never_exceed_the_buffer_of_the_client_and_room_comes_with_time) {
    int64_t clock = 10000000;
    // a loudness frame is 8 + 2 + 1 = 11 bytes: room for three
    VizPeer p(&clock, asked(true, false, false), 3 * 11);
    CHECK(p.server->startVisualizer(configOf(asked(true, false, false))));
    p.pump();
    int sent = 0;
    for (int i = 0; i < 6; i++) {
        int64_t at = clock + 100000 + i * 10000;
        if (p.server->sendVisualizerFrame(sp::kVizLoudness, at, sp::vizLoudnessBody(at, 1))) sent++;
    }
    CHECK_EQ(sent, 3);
    CHECK_EQ(p.server->visualizerOutstandingBytes(), (uint32_t)33);
    clock += 115000;  // two of them are due: their room is free
    CHECK_EQ(p.server->visualizerOutstandingBytes(), (uint32_t)11);
    int64_t at = clock + 100000;
    CHECK(p.server->sendVisualizerFrame(sp::kVizLoudness, at, sp::vizLoudnessBody(at, 1)));
}

TEST(vizsrv_clear_and_end_reach_the_client_and_empty_the_count) {
    int64_t clock = 10000000;
    VizPeer p(&clock, asked());
    CHECK(p.server->startVisualizer(configOf(asked())));
    p.pump();
    p.settle(&clock);
    int64_t at = clock + 400000;
    CHECK(p.server->sendVisualizerFrame(sp::kVizLoudness, at, sp::vizLoudnessBody(at, 123)));
    p.pump();
    CHECK(p.role->stream().buffered() > 0);
    p.server->clearVisualizer();
    p.pump();
    CHECK_EQ(p.role->stream().buffered(), (size_t)0);
    CHECK_EQ(p.server->visualizerOutstandingBytes(), (uint32_t)0);
    CHECK(p.role->visualizing());  // a clear is not an end
    p.server->endVisualizer();
    p.pump();
    CHECK(!p.server->visualizerStreaming());
    CHECK(!p.role->visualizing());
    CHECK(!p.server->sendVisualizerFrame(sp::kVizLoudness, clock + 500000, sp::vizLoudnessBody(clock + 500000, 1)));
}

TEST(vizsrv_a_change_of_what_the_client_asks_is_reported_to_the_owner) {
    int64_t clock = 10000000;
    VizPeer p(&clock, asked());
    int before = p.stateEvents;
    sp::VizRequest more = asked(true, true, true, true, 10, 4);
    p.role->request() = more;  // the client changes its mind
    p.client->sendState();
    p.pump();
    CHECK(p.stateEvents > before);
    CHECK(p.server->visualizerState().request.fPeak);
    CHECK_EQ(p.server->visualizerState().request.rateMax, 10);
    CHECK_EQ(p.server->visualizerState().request.bins, 4);
}

// ---- the hello and the state, with a scripted client (wrong messages that a real client does not send)

namespace {
struct VizScripted : tst::ScriptedClient {
    explicit VizScripted(bool serve = true, bool support = true, bool player = false) {
        allowUnpaired = true;
        withPlayer = player;
        withVisualizer = true;
        visualizerSupport = support;
        serverCfg.servePlayer = player;
        serverCfg.serveVisualizer = serve;
        server.reset(new sp::ServerSession(serverCfg, serverWire));
        server->setListener(&listener);
        creds.map[clientId()].approved = true;
    }
};
}  // namespace

TEST(vizsrv_the_activation_names_the_role) {
    VizScripted r;
    r.keepActivation = true;
    CHECK(r.connect());
    const sp::Json* roles = r.lastActivate.get("payload") != nullptr ? r.lastActivate.get("payload")->get("active_roles") : nullptr;
    CHECK(roles != nullptr);
    bool found = false;
    for (size_t i = 0; roles != nullptr && i < roles->size(); i++) found = found || roles->at(i).asString() == "visualizer@v1";
    CHECK(found);
    CHECK(r.server->visualizerActive());
}

TEST(vizsrv_the_role_listed_without_its_support_object_is_not_served) {
    VizScripted r(true, false);
    CHECK(!r.connect());  // nothing else to serve: the connection ends
    CHECK(r.server->closed());
    CHECK_STR(r.server->closeReason(), "no role to serve");
    // with the player role in the hello the player is served and the visualizer is not
    VizScripted both(true, false, true);
    CHECK(both.connect());
    CHECK(both.server->active());
    CHECK(!both.server->visualizerActive());
    CHECK(!both.server->client().hasVisualizer);
}

TEST(vizsrv_a_malformed_request_in_client_state_ends_the_connection) {
    VizScripted r;
    CHECK(r.connect());
    r.send("client/state", "{\"available\":true,\"visualizer\":{\"types\":[\"spectrum\"],\"rate_max\":30}}");  // the spectrum type without its object
    CHECK(r.server->closed());
    CHECK_STR(r.server->closeReason(), "bad visualizer state");
}

TEST(vizsrv_a_good_request_is_kept_and_a_state_without_the_object_changes_only_the_availability) {
    VizScripted r;
    CHECK(r.connect());
    r.send("client/state", "{\"available\":true,\"visualizer\":{\"types\":[\"loudness\"],\"rate_max\":12}}");
    CHECK(r.server->visualizerState().known);
    CHECK(r.server->visualizerState().available);
    CHECK_EQ(r.server->visualizerState().request.rateMax, 12);
    r.send("client/state", "{\"available\":false}");
    CHECK(!r.server->visualizerState().available);
    CHECK_EQ(r.server->visualizerState().request.rateMax, 12);  // what it asked is kept
    CHECK(!r.server->closed());
}

TEST(vizsrv_a_state_for_a_role_that_is_not_active_is_ignored_even_if_it_is_malformed) {
    VizScripted r(false, true, true);  // the player is served, the visualizer role is not
    CHECK(r.connect());
    r.send("client/state", "{\"available\":true,\"visualizer\":5}");
    CHECK(!r.server->closed());
    CHECK(!r.server->visualizerState().known);
}
