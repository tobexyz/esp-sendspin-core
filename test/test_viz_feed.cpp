// The frames of the visualizer role of one connection (VizFeed): when the stream starts, is updated and ends, the cadence of the frames, their order, what is
// dropped; against a recording sink, and end to end over a simulated wire to a real client with the role.
#include <cmath>

#include "check.h"
#include "viz_feed.h"
#include "viz_rig.h"

using sp::VizFeed;

namespace {

struct Out : sp::VizOut {
    struct Frame {
        uint8_t type;
        int64_t ts;
        std::vector<uint8_t> body;
    };
    bool isActive = true;
    sp::VizClientState st;
    std::vector<std::string> calls;  // "start", "end", "clear"
    std::vector<sp::VizServerConfig> starts;
    std::vector<Frame> frames;
    bool refuse = false;  // send fails (the buffer of the client is full)
    int64_t now = 0;

    bool active() override { return isActive; }
    const sp::VizClientState& state() override { return st; }
    bool start(const sp::VizServerConfig& c) override {
        calls.push_back("start");
        starts.push_back(c);
        return true;
    }
    bool send(uint8_t type, int64_t ts, const std::vector<uint8_t>& body) override {
        if (refuse) return false;
        frames.push_back({type, ts, body});
        return true;
    }
    void clear() override { calls.push_back("clear"); }
    void end() override { calls.push_back("end"); }
    int count(uint8_t type) const {
        int n = 0;
        for (const Frame& f : frames) n += f.type == type;
        return n;
    }
};

void ask(Out& o, bool loud, bool spec, bool peak, bool fpeak, int rate, int bins = 8) {
    o.st.known = true;
    o.st.available = true;
    o.st.request.loudness = loud;
    o.st.request.spectrum = spec;
    o.st.request.peak = peak;
    o.st.request.fPeak = fpeak;
    o.st.request.rateMax = rate;
    o.st.request.bins = bins;
    o.st.request.scale = "mel";
    o.st.request.fMin = 40;
    o.st.request.fMax = 16000;
}

/// An analyzer that has the audio fed in chunks of 20 ms, timestamps from {@code start}.
struct Audio {
    std::vector<float> work;
    sp::VizAnalyzer an;
    long sample = 0;
    int64_t ts;
    int rate = 48000;
    explicit Audio(int64_t start) : work(sp::VizAnalyzer::workBytes(48000) / 4 + 4), ts(start) { CHECK(an.init(48000, work.data(), work.size() * 4)); }
    /// One chunk of a sine of 1 kHz at {@code amp} (0: silence).
    void chunk(double amp, double hz = 1000) {
        std::vector<int16_t> pcm(960 * 2);
        for (int i = 0; i < 960; i++) {
            int16_t v = (int16_t)lrint(amp * 32767.0 * sin(2 * M_PI * hz * sample++ / rate));
            pcm[(size_t)2 * i] = pcm[(size_t)2 * i + 1] = v;
        }
        an.feed(ts, pcm.data(), 960);
        ts += 20000;
    }
};

}  // namespace

// ---- when the stream runs

TEST(vizfeed_nothing_starts_until_the_client_asked_is_available_and_the_group_plays) {
    Out o;
    VizFeed f;
    f.pump(o, true);  // the client has not said what it wants
    CHECK(o.calls.empty());
    ask(o, true, false, false, false, 30);
    o.st.available = false;
    f.pump(o, true);
    CHECK(o.calls.empty());
    o.st.available = true;
    f.pump(o, false);  // the group does not play
    CHECK(o.calls.empty());
    f.pump(o, true);
    CHECK_EQ(o.calls.size(), (size_t)1);
    CHECK_STR(o.calls[0], "start");
    CHECK(f.streaming());
}

TEST(vizfeed_a_request_with_nothing_to_make_starts_nothing) {
    Out o;
    VizFeed f;
    ask(o, false, false, false, false, 30);
    f.pump(o, true);
    CHECK(o.calls.empty());
    CHECK(!f.streaming());
}

TEST(vizfeed_the_stream_ends_when_the_group_stops_and_starts_again_when_it_plays) {
    Out o;
    VizFeed f;
    ask(o, true, false, false, false, 30);
    f.pump(o, true);
    f.pump(o, false);
    f.pump(o, false);
    f.pump(o, true);
    CHECK_EQ(o.calls.size(), (size_t)3);
    CHECK_STR(o.calls[0], "start");
    CHECK_STR(o.calls[1], "end");
    CHECK_STR(o.calls[2], "start");
    CHECK(f.streaming());
}

TEST(vizfeed_the_stream_ends_when_the_client_is_no_longer_available_or_wants_nothing) {
    Out o;
    VizFeed f;
    ask(o, true, false, false, false, 30);
    f.pump(o, true);
    o.st.available = false;
    f.pump(o, true);
    CHECK_STR(o.calls.back(), "end");
    CHECK(!f.streaming());
    o.st.available = true;
    f.pump(o, true);
    CHECK(f.streaming());
    ask(o, false, false, false, false, 30);
    f.pump(o, true);
    CHECK_STR(o.calls.back(), "end");
}

TEST(vizfeed_a_changed_request_updates_the_stream_in_place_and_the_same_one_does_not) {
    Out o;
    VizFeed f;
    ask(o, true, true, false, false, 30, 8);
    f.pump(o, true);
    f.pump(o, true);
    CHECK_EQ(o.starts.size(), (size_t)1);
    ask(o, true, true, false, false, 30, 16);
    f.pump(o, true);
    CHECK_EQ(o.starts.size(), (size_t)2);
    CHECK_EQ(o.starts[1].bins, 16);
    CHECK_EQ(o.calls.size(), (size_t)2);  // two starts, no end in between
    f.pump(o, true);
    CHECK_EQ(o.starts.size(), (size_t)2);
}

TEST(vizfeed_a_role_that_is_not_active_does_nothing_and_forgets_the_stream) {
    Out o;
    VizFeed f;
    ask(o, true, false, false, false, 30);
    f.pump(o, true);
    CHECK(f.streaming());
    o.isActive = false;
    f.pump(o, true);
    CHECK(!f.streaming());
    CHECK_EQ(o.calls.size(), (size_t)1);  // no end is sent into a connection that has no role
    o.isActive = true;
    f.pump(o, true);
    CHECK_EQ(o.calls.size(), (size_t)2);  // a new stream
}

TEST(vizfeed_frames_are_made_only_while_a_stream_runs) {
    Out o;
    VizFeed f;
    Audio a(1000000);
    CHECK(!f.wantsFrames());
    a.chunk(0.5);
    f.frames(a.an);
    f.pump(o, true);
    CHECK(o.frames.empty());
    ask(o, true, false, false, false, 50);
    f.pump(o, true);
    CHECK(f.wantsFrames());
    a.chunk(0.5);
    f.frames(a.an);
    f.pump(o, true);
    CHECK_EQ(o.count(sp::kVizLoudness), 1);
    f.pump(o, false);  // the stream ended
    CHECK(!f.wantsFrames());
}

// ---- the frames

TEST(vizfeed_a_periodic_type_is_made_every_whole_number_of_chunks_as_the_configuration_says) {
    for (int rate : {50, 25, 16, 10, 5}) {
        Out o;
        VizFeed f;
        Audio a(1000000);
        ask(o, true, false, false, false, rate);
        f.pump(o, true);
        int period = (50 + rate - 1) / rate;
        for (int i = 0; i < 100; i++) {
            a.chunk(0.5);
            f.frames(a.an);
            f.pump(o, true);
        }
        if (o.count(sp::kVizLoudness) != 100 / period) printf("  rate %d: %d frames\n", rate, o.count(sp::kVizLoudness));
        CHECK_EQ(o.count(sp::kVizLoudness), 100 / period);
    }
}

TEST(vizfeed_the_frames_of_a_chunk_carry_the_values_of_the_audio_and_the_times_of_their_windows) {
    Out o;
    VizFeed f;
    Audio a(5000000);
    ask(o, true, true, false, true, 50, 4);
    f.pump(o, true);
    for (int i = 0; i < 20; i++) {
        a.chunk(0.5);
        f.frames(a.an);
    }
    f.pump(o, true);
    CHECK(o.count(sp::kVizLoudness) == 20 && o.count(sp::kVizSpectrum) == 20 && o.count(sp::kVizFPeak) == 20);
    // the last ones: the loudness of 0.5 full scale is -9 dB, the dominant frequency is 1 kHz, the spectrum has four bins
    for (auto it = o.frames.rbegin(); it != o.frames.rend(); ++it) {
        if (it->type == sp::kVizLoudness) {
            int level = (it->body[8] << 8) | it->body[9];
            CHECK(fabs(sp::VizAnalyzer::dbOfLevel(level) - (-9.0)) < 0.5);
            // the window of 40 ms is centred: it ends with the audio that was fed
            CHECK_EQ(it->ts, a.an.centerMicros(40000));
            break;
        }
    }
    for (auto it = o.frames.rbegin(); it != o.frames.rend(); ++it) {
        if (it->type == sp::kVizFPeak) {
            int hz = (it->body[8] << 8) | it->body[9];
            CHECK(abs(hz - 1000) <= 6);
            CHECK_EQ(it->ts, a.an.centerMicros(a.an.spectrumWindowMicros()));
            break;
        }
    }
    for (auto it = o.frames.rbegin(); it != o.frames.rend(); ++it) {
        if (it->type == sp::kVizSpectrum) {
            CHECK_EQ(it->body.size(), (size_t)(8 + 4 * 2));
            break;
        }
    }
}

TEST(vizfeed_the_frames_go_out_in_the_order_of_their_times_and_never_before_one_that_went_out) {
    Out o;
    VizFeed f;
    Audio a(5000000);
    ask(o, true, true, true, true, 50, 4);
    f.pump(o, true);
    for (int i = 0; i < 30; i++) {
        a.chunk(i % 7 == 0 ? 0.9 : 0.0);  // hits, so that the peak type is made now and then
        f.frames(a.an);
        f.pump(o, true);
    }
    CHECK(o.frames.size() > 60);
    for (size_t i = 1; i < o.frames.size(); i++) {
        if (o.frames[i].ts < o.frames[i - 1].ts) printf("  frame %zu (type %d) at %lld after %lld\n", i, o.frames[i].type, (long long)o.frames[i].ts, (long long)o.frames[i - 1].ts);
        CHECK(o.frames[i].ts >= o.frames[i - 1].ts);
    }
}

TEST(vizfeed_a_peak_is_sent_when_an_onset_was_found_and_not_otherwise) {
    Out o;
    VizFeed f;
    Audio a(5000000);
    ask(o, false, false, true, false, 10);  // only the onsets
    f.pump(o, true);
    for (int i = 0; i < 20; i++) {
        a.chunk(0.0);
        f.frames(a.an);
        f.pump(o, true);
    }
    CHECK_EQ(o.count(sp::kVizPeak), 0);
    a.chunk(0.9);
    f.frames(a.an);
    f.pump(o, true);
    CHECK_EQ(o.count(sp::kVizPeak), 1);
    CHECK(o.frames.back().body[8] > 100);
    CHECK_EQ(o.frames.back().ts, a.an.centerMicros(40000));
}

TEST(vizfeed_a_jump_in_the_audio_clears_the_client_and_starts_the_analysis_again) {
    Out o;
    VizFeed f;
    Audio a(5000000);
    ask(o, true, false, false, false, 50);
    f.pump(o, true);
    a.chunk(0.5);
    f.frames(a.an);
    f.pump(o, true);
    size_t before = o.frames.size();
    f.audioJumped();
    f.pump(o, true);
    CHECK_STR(o.calls.back(), "clear");
    CHECK(f.streaming());
    // the frames after the jump are sent again, also with timestamps below those that were sent before
    a.ts = 1000000;
    a.chunk(0.5);
    f.frames(a.an);
    f.pump(o, true);
    CHECK(o.frames.size() > before);
    CHECK(o.frames.back().ts < 5000000);
}

TEST(vizfeed_a_jump_when_no_stream_runs_is_nothing) {
    Out o;
    VizFeed f;
    f.audioJumped();
    f.pump(o, true);
    CHECK(o.calls.empty());
}

TEST(vizfeed_frames_that_the_client_cannot_take_are_dropped_and_counted_not_kept) {
    Out o;
    VizFeed f;
    Audio a(5000000);
    ask(o, true, false, false, false, 50);
    f.pump(o, true);
    o.refuse = true;
    for (int i = 0; i < 10; i++) {
        a.chunk(0.5);
        f.frames(a.an);
        f.pump(o, true);
    }
    CHECK_EQ(f.dropped(), (uint32_t)10);
    CHECK_EQ(f.sent(), (uint32_t)0);
    o.refuse = false;
    a.chunk(0.5);
    f.frames(a.an);
    f.pump(o, true);
    CHECK_EQ(f.sent(), (uint32_t)1);
    CHECK_EQ(o.frames.size(), (size_t)1);  // the dropped ones are not sent late
}

TEST(vizfeed_the_frames_that_wait_for_the_link_are_limited) {
    Out o;
    VizFeed f;
    Audio a(5000000);
    ask(o, true, false, false, false, 50);
    f.pump(o, true);
    for (int i = 0; i < 200; i++) {  // the link does not pump
        a.chunk(0.5);
        f.frames(a.an);
    }
    CHECK(f.waiting() <= VizFeed::kQueueLimit);
    CHECK(f.dropped() >= 200 - VizFeed::kQueueLimit);
}

// ---- end to end

TEST(vizfeed_over_the_wire_a_real_display_shows_the_loudness_spectrum_and_dominant_frequency_of_the_music) {
    int64_t clock = 10000000;
    sp::VizRequest req;
    req.loudness = req.spectrum = req.fPeak = true;
    req.peak = false;
    req.rateMax = 30;
    req.bins = 16;
    req.scale = "mel";
    req.fMin = 40;
    req.fMax = 16000;
    tst::VizPeer p(&clock, req);
    p.settle(&clock);
    VizFeed f;
    sp::SessionVizOut out(*p.server);
    Audio a(clock + 400000);  // the audio is heard 0.4 s from now, as the engine leads it
    for (int i = 0; i < 40; i++) {
        a.chunk(0.5, 1000);
        f.frames(a.an);
        f.pump(out, true);
        p.pump();
    }
    CHECK(p.role->visualizing());
    clock += 600000;  // the first frames are due
    p.step();
    sp::VizView v = p.role->view();
    CHECK(v.loudness > 0);
    CHECK(fabs(sp::VizAnalyzer::dbOfLevel(v.loudness) - (-9.0)) < 1.0);
    CHECK_EQ(v.spectrum.size(), (size_t)16);
    CHECK(abs(v.fPeakHz - 1000) <= 8);
    // the bin of 1 kHz is the strongest
    size_t best = 0;
    for (size_t i = 1; i < v.spectrum.size(); i++)
        if (v.spectrum[i] > v.spectrum[best]) best = i;
    CHECK_EQ((int)best, (int)floor((2595.0 * log10(1.0 + 1000.0 / 700.0) - 2595.0 * log10(1.0 + 40.0 / 700.0)) / (2595.0 * log10(1.0 + 16000.0 / 700.0) - 2595.0 * log10(1.0 + 40.0 / 700.0)) * 16));
    // the group stops: the display goes quiet
    f.pump(out, false);
    p.pump();
    CHECK(!p.role->visualizing());
}

TEST(vizfeed_a_slow_rate_measures_the_loudness_over_the_period_and_its_frames_stay_in_order) {
    Out o;
    VizFeed f;
    Audio a(5000000);
    ask(o, true, false, true, false, 5);  // a loudness frame every 200 ms, onsets at any time
    f.pump(o, true);
    for (int i = 0; i < 40; i++) {
        a.chunk(i % 10 == 8 ? 0.9 : 0.0);  // a hit in the chunk before the last one of every period: its onset is later than the centre of the next window
        f.frames(a.an);
        f.pump(o, true);
    }
    CHECK(o.count(sp::kVizLoudness) == 4 && o.count(sp::kVizPeak) >= 3);
    for (size_t i = 1; i < o.frames.size(); i++) CHECK(o.frames[i].ts >= o.frames[i - 1].ts);  // the window of 200 ms is centred 100 ms back, the onsets are not
    for (const auto& fr : o.frames) {
        if (fr.type != sp::kVizLoudness) continue;
        int level = (fr.body[8] << 8) | fr.body[9];
        // one block of 20 ms in ten is loud: the mean over 200 ms is 10 dB below that of the block (-3.9 dB), over 40 ms it would be only 3 dB below
        CHECK(sp::VizAnalyzer::dbOfLevel(level) < -11.0);
    }
}

// ---- the lock: nothing is written to the connection while it is held (a slow socket must not hold up the task of the audio)

namespace {
struct CountingLock : sp::VizLock {
    int held = 0;
    int locks = 0;
    void lock() override {
        held++;
        locks++;
    }
    void unlock() override { held--; }
};
struct LockedOut : Out {
    CountingLock* lock = nullptr;
    int violations = 0;
    bool start(const sp::VizServerConfig& c) override {
        if (lock->held) violations++;
        return Out::start(c);
    }
    bool send(uint8_t t, int64_t ts, const std::vector<uint8_t>& b) override {
        if (lock->held) violations++;
        return Out::send(t, ts, b);
    }
    void clear() override {
        if (lock->held) violations++;
        Out::clear();
    }
    void end() override {
        if (lock->held) violations++;
        Out::end();
    }
};
}  // namespace

TEST(vizfeed_nothing_is_written_to_the_connection_while_the_lock_is_held_and_every_lock_is_released) {
    CountingLock lock;
    LockedOut o;
    o.lock = &lock;
    VizFeed f;
    f.setLock(&lock);
    Audio a(5000000);
    ask(o, true, true, true, true, 50);
    f.pump(o, true);
    for (int i = 0; i < 10; i++) {
        a.chunk(i % 3 ? 0.0 : 0.9);
        f.frames(a.an);
        f.pump(o, true);
    }
    f.audioJumped();
    f.pump(o, true);
    ask(o, true, true, true, true, 25, 16);  // an update in place
    f.pump(o, true);
    f.pump(o, false);                         // the end
    CHECK(lock.locks > 10);
    CHECK_EQ(lock.held, 0);
    CHECK_EQ(o.violations, 0);
    CHECK(o.count(sp::kVizLoudness) > 0);
    CHECK_STR(o.calls.back(), "end");
}

TEST(vizfeed_reset_forgets_the_stream_without_a_message) {
    Out o;
    VizFeed f;
    ask(o, true, false, false, false, 30);
    f.pump(o, true);
    CHECK(f.streaming());
    f.reset();
    CHECK(!f.streaming());
    CHECK_EQ(o.calls.size(), (size_t)1);
    f.pump(o, true);  // a new connection: the stream starts again
    CHECK_EQ(o.calls.size(), (size_t)2);
}
