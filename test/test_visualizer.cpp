#include "check.h"
#include "visualizer.h"

using sp::VizConfig;
using sp::VizStream;

static VizConfig config(bool loud = true, bool spec = true, bool peak = true, int bins = 4) {
    VizConfig c;
    c.loudness = loud;
    c.spectrum = spec;
    c.peak = peak;
    c.rateMax = 30;
    c.bins = spec ? bins : 0;
    c.scale = "mel";
    c.fMin = 40;
    c.fMax = 16000;
    return c;
}

static std::vector<uint8_t> body(int64_t ts, const std::vector<uint8_t>& data) {
    std::vector<uint8_t> out;
    for (int i = 7; i >= 0; i--) out.push_back((uint8_t)((uint64_t)ts >> (8 * i)));
    out.insert(out.end(), data.begin(), data.end());
    return out;
}

static VizStream::Result give(VizStream& s, uint8_t type, int64_t ts, const std::vector<uint8_t>& data, int64_t now = 1000) {
    auto b = body(ts, data);
    return s.receive(type, b.data(), b.size(), now);
}

TEST(viz_nothing_is_kept_before_the_stream_starts) {
    VizStream s;
    CHECK(give(s, sp::kVizLoudness, 2000, {0, 1}) == VizStream::Dropped);
    CHECK_EQ(s.buffered(), (size_t)0);
    CHECK(!s.view(5000).active);
}

TEST(viz_a_frame_is_shown_when_its_time_has_come_and_the_latest_wins) {
    VizStream s;
    s.start(config());
    CHECK(give(s, sp::kVizLoudness, 2000, {0, 1}) == VizStream::Ok);
    CHECK(give(s, sp::kVizLoudness, 3000, {0, 2}) == VizStream::Ok);
    CHECK(give(s, sp::kVizLoudness, 4000, {0, 3}) == VizStream::Ok);
    CHECK_EQ(s.view(1999).loudness, -1);
    CHECK_EQ(s.view(2000).loudness, 1);
    CHECK_EQ(s.view(3500).loudness, 2);
    CHECK_EQ(s.buffered(), (size_t)1);
    CHECK_EQ(s.view(9000).loudness, 3);
    CHECK_EQ(s.buffered(), (size_t)0);
}

TEST(viz_frames_that_arrive_out_of_order_are_shown_in_the_order_of_their_times) {
    VizStream s;
    s.start(config());
    give(s, sp::kVizLoudness, 4000, {0, 3});
    give(s, sp::kVizLoudness, 2000, {0, 1});
    give(s, sp::kVizLoudness, 3000, {0, 2});
    CHECK_EQ(s.view(2500).loudness, 1);
    CHECK_EQ(s.view(9000).loudness, 3);
}

TEST(viz_a_frame_whose_time_has_passed_is_dropped) {
    VizStream s;
    s.start(config());
    CHECK(give(s, sp::kVizLoudness, 999, {0, 1}, 1000) == VizStream::Dropped);
    CHECK(give(s, sp::kVizLoudness, 1000, {0, 1}, 1000) == VizStream::Ok);
}

TEST(viz_only_the_granted_types_are_kept) {
    VizStream s;
    s.start(config(true, false, false));
    CHECK(give(s, sp::kVizPeak, 2000, {200}) == VizStream::Dropped);
    CHECK(give(s, sp::kVizSpectrum, 2000, {0, 1, 0, 2, 0, 3, 0, 4}) == VizStream::Dropped);
    CHECK(give(s, sp::kVizBeat, 2000, {1}) == VizStream::Dropped);
    CHECK(give(s, 23, 2000, {1}) == VizStream::Dropped);
    CHECK(give(s, 3, 2000, {1}) == VizStream::Dropped);
    CHECK_EQ(s.buffered(), (size_t)0);
}

TEST(viz_the_spectrum_has_the_bins_of_the_stream) {
    VizStream s;
    s.start(config());
    CHECK(give(s, sp::kVizSpectrum, 2000, {0, 1, 0, 2, 0, 3, 0xff, 0xff}) == VizStream::Ok);
    auto v = s.view(2000);
    CHECK_EQ(v.spectrum.size(), (size_t)4);
    CHECK_EQ((int)v.spectrum[0], 1);
    CHECK_EQ((int)v.spectrum[3], 65535);
    CHECK(give(s, sp::kVizSpectrum, 3000, {0, 1, 0, 2, 0, 3}) == VizStream::Dropped);  // the wrong size
}

TEST(viz_the_peak_flashes_and_fades) {
    VizStream s;
    s.start(config());
    give(s, sp::kVizPeak, 2000, {255});
    CHECK(s.view(1999).peak == 0.f);
    CHECK(s.view(2000).peak > 0.999f);
    float half = s.view(2000 + sp::VizStream::kPeakFadeMicros / 2).peak;
    CHECK(half > 0.45f && half < 0.55f);
    CHECK(s.view(2000 + sp::VizStream::kPeakFadeMicros).peak == 0.f);
}

TEST(viz_a_message_shorter_than_nine_bytes_is_a_protocol_error) {
    VizStream s;
    s.start(config());
    std::vector<uint8_t> shortBody(7, 0);
    CHECK(s.receive(sp::kVizLoudness, shortBody.data(), shortBody.size(), 0) == VizStream::ProtocolError);
    CHECK(s.receive(sp::kVizLoudness, shortBody.data(), 0, 0) == VizStream::ProtocolError);
    std::vector<uint8_t> eight(8, 0);  // a timestamp and no data: nine bytes with the type, but not a frame
    CHECK(s.receive(sp::kVizLoudness, eight.data(), 8, 0) == VizStream::Dropped);
}

TEST(viz_clear_drops_from_a_time_or_everything) {
    VizStream s;
    s.start(config());
    give(s, sp::kVizLoudness, 2000, {0, 1});
    give(s, sp::kVizLoudness, 3000, {0, 2});
    give(s, sp::kVizLoudness, 4000, {0, 3});
    s.clear(true, 4000);
    CHECK_EQ(s.buffered(), (size_t)2);
    s.view(2500);
    s.clear(false, 0);
    CHECK_EQ(s.buffered(), (size_t)0);
    CHECK_EQ(s.view(9000).loudness, -1);
    CHECK(s.active());
}

TEST(viz_end_stops_the_role_and_a_new_start_forgets_the_old_frames) {
    VizStream s;
    s.start(config());
    give(s, sp::kVizLoudness, 2000, {0, 1});
    s.start(config(false, false, true));
    CHECK_EQ(s.buffered(), (size_t)0);
    CHECK(give(s, sp::kVizLoudness, 2000, {0, 1}) == VizStream::Dropped);
    s.end();
    CHECK(!s.active());
    CHECK(give(s, sp::kVizPeak, 2000, {1}) == VizStream::Dropped);
}

TEST(viz_the_buffer_is_bounded_in_frames_and_in_values) {
    VizStream s;
    s.start(config(true, false, false));
    for (int i = 0; i < 1000; i++) give(s, sp::kVizLoudness, 2000 + i, {0, 1});
    CHECK_EQ(s.buffered(), VizStream::kMaxBuffered);
    CHECK_EQ(s.view(2000).loudness, 1);  // the soonest are kept
    VizConfig big = config(false, true, false, 256);
    s.start(big);
    std::vector<uint8_t> bins(512, 0);
    for (int i = 0; i < 100; i++) give(s, sp::kVizSpectrum, 2000 + i, bins);
    CHECK(s.buffered() * 256 <= VizStream::kMaxBufferedValues);
    CHECK(s.buffered() > 0);
}

TEST(viz_parses_the_stream_start_object) {
    sp::Json p;
    CHECK(sp::Json::parse("{\"visualizer\":{\"types\":[\"loudness\",\"spectrum\",\"beat\",\"future\"],\"rate_max\":25,\"tracks_downbeats\":true,"
                          "\"spectrum\":{\"n_disp_bins\":16,\"scale\":\"log\",\"f_min\":30,\"f_max\":12000}}}", p));
    VizConfig c;
    CHECK_EQ(sp::vizParseStreamStart(p, c), 1);
    CHECK(c.loudness && c.spectrum && c.beat && !c.peak && !c.fPeak);
    CHECK_EQ(c.rateMax, 25);
    CHECK_EQ(c.bins, 16);
    CHECK_STR(c.scale, "log");
    CHECK_EQ(c.fMax, 12000);
    CHECK(sp::Json::parse("{\"player\":{}}", p));
    CHECK_EQ(sp::vizParseStreamStart(p, c), 0);
}

TEST(viz_refuses_malformed_stream_start_objects) {
    const char* bad[] = {"{\"visualizer\":5}", "{\"visualizer\":{}}", "{\"visualizer\":{\"types\":[\"loudness\"]}}",
                         "{\"visualizer\":{\"types\":[\"loudness\"],\"rate_max\":0}}", "{\"visualizer\":{\"types\":[1],\"rate_max\":5}}",
                         "{\"visualizer\":{\"types\":[\"spectrum\"],\"rate_max\":5}}",
                         "{\"visualizer\":{\"types\":[\"spectrum\"],\"rate_max\":5,\"spectrum\":{\"n_disp_bins\":257,\"scale\":\"mel\",\"f_min\":1,\"f_max\":2}}}",
                         "{\"visualizer\":{\"types\":[\"spectrum\"],\"rate_max\":5,\"spectrum\":{\"n_disp_bins\":8,\"scale\":\"bark\",\"f_min\":1,\"f_max\":2}}}",
                         "{\"visualizer\":{\"types\":[\"spectrum\"],\"rate_max\":5,\"spectrum\":{\"n_disp_bins\":8,\"scale\":\"mel\",\"f_min\":-1,\"f_max\":2}}}"};
    for (const char* b : bad) {
        sp::Json p;
        CHECK(sp::Json::parse(b, strlen(b), p));
        VizConfig c;
        CHECK_EQ(sp::vizParseStreamStart(p, c), -1);
    }
}

TEST(viz_state_object_names_what_is_asked) {
    sp::VizRequest r;
    r.bins = 24;
    r.rateMax = 20;
    sp::Json o = sp::vizStateObject(r);
    CHECK_EQ(o.get("rate_max")->asInt(), (int64_t)20);
    CHECK_EQ(o.get("spectrum")->get("n_disp_bins")->asInt(), (int64_t)24);
    r.spectrum = false;
    CHECK(sp::vizStateObject(r).get("spectrum") == nullptr);
}
