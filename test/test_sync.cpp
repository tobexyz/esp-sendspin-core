// The sync controller: the audio of the chunks is put out so that every frame leaves the DAC at the time its server timestamp says (within +-1 ms), with the
// corrections of the specification (a frame inserted or dropped at a time, at most 0.5 % speed, a one-shot resynchronization outside the steady state).
// Tested with a simulated DAC that asks for blocks of frames and a simulated clock that may drift against the server's.
#include <cmath>
#include <cstdlib>

#include "check.h"
#include "sync.h"

namespace {

const int kRate = 48000;
const int kChunkFrames = 960;  // 20 ms

int64_t micros(int64_t frames) { return frames * 1000000LL / kRate; }

/// A stereo stream whose frame number is in the samples (left: the low 15 bits, right: the rest), so that what comes out says which frame it is.
std::vector<uint8_t> chunkOf(int64_t firstFrame, int frames) {
    std::vector<uint8_t> b((size_t)frames * 4);
    for (int i = 0; i < frames; i++) {
        int64_t n = firstFrame + i + 1;  // +1: the frame 0 must not be all zeros, which is what silence is
        int16_t l = (int16_t)(n & 0x7FFF), r = (int16_t)((n >> 15) & 0x7FFF);
        memcpy(&b[(size_t)i * 4], &l, 2);
        memcpy(&b[(size_t)i * 4 + 2], &r, 2);
    }
    return b;
}

struct Sim {
    std::vector<uint8_t> memory;
    sp::SyncController c;
    int64_t ts0;            // the server timestamp of the frame 0 of the stream
    int64_t pushedUntil;    // the frames pushed so far
    double drift = 0;       // the local clock against the server's: +100e-6 is a clock that is 100 ppm fast, so the server time per frame output is 1e-4 larger
    double want = 0;        // the server time of the next frame to leave the DAC, microseconds
    std::vector<int64_t> played;  // the stream frame number of every frame that was output, -1 for silence
    std::vector<uint32_t> corrections;  // the corrections (inserted + dropped frames) so far, after every block

    explicit Sim(size_t ring = 3 * 1024 * 1024, int64_t start = 2000000)
        : memory(ring), c(memory.data(), memory.size()), ts0(start), pushedUntil(0) {
        sp::PcmFormat f;
        c.begin(f);
        c.reserve(2048);
    }
    void push(int64_t untilServerMicros) {
        while (ts0 + micros(pushedUntil) < untilServerMicros) {
            auto b = chunkOf(pushedUntil, kChunkFrames);
            c.push(ts0 + micros(pushedUntil), b.data(), b.size());
            pushedUntil += kChunkFrames;
        }
    }
    /// The DAC asks for `frames` frames; the audio is pushed 2 s ahead. The server time of the first frame is `want`.
    void block(int frames) {
        push((int64_t)want + 2000000);
        std::vector<int16_t> out((size_t)frames * 2);
        c.render(out.data(), (size_t)frames, (int64_t)want);
        for (int i = 0; i < frames; i++) {
            int16_t l = out[(size_t)i * 2], r = out[(size_t)i * 2 + 1];
            bool silent = l == 0 && r == 0;
            played.push_back(silent ? -1 : (((int64_t)r << 15) | l) - 1);
        }
        want += (double)frames * 1e6 / kRate * (1.0 + drift);
        corrections.push_back(c.stats().softInserted + c.stats().softDropped);
    }
    void run(double seconds, int frames = 256) {
        int64_t n = (int64_t)(seconds * kRate / frames);
        for (int64_t i = 0; i < n; i++) block(frames);
    }
};

}  // namespace

TEST(sync_ring_keeps_the_order_wraps_and_refuses_what_does_not_fit) {
    std::vector<uint8_t> mem(10);
    sp::PcmRing r(mem.data(), mem.size());
    CHECK_EQ(r.capacity(), (size_t)10);
    uint8_t a[6] = {1, 2, 3, 4, 5, 6}, out[10];
    CHECK(r.write(a, 6));
    CHECK(!r.write(a, 6));  // all or nothing
    CHECK_EQ(r.size(), (size_t)6);
    CHECK_EQ(r.read(out, 4), (size_t)4);
    CHECK_EQ(out[0], 1);
    CHECK_EQ(out[3], 4);
    CHECK(r.write(a, 6));   // wraps
    CHECK_EQ(r.size(), (size_t)8);
    CHECK_EQ(r.read(out, 8), (size_t)8);
    CHECK(out[0] == 5 && out[1] == 6 && out[2] == 1 && out[7] == 6);
    CHECK(r.write(a, 6));
    r.discardBack(2);
    r.discardFront(1);
    CHECK_EQ(r.size(), (size_t)3);
    CHECK_EQ(r.read(out, 3), (size_t)3);
    CHECK(out[0] == 2 && out[2] == 4);
    r.clear();
    CHECK_EQ(r.size(), (size_t)0);
}

TEST(sync_the_first_audio_comes_out_at_its_time_after_silence) {
    Sim s(3 * 1024 * 1024, 1000000);
    s.want = 0;
    s.run(1.5);  // the audio starts at 1.0 s of the server's time
    size_t firstAudio = 0;
    while (firstAudio < s.played.size() && s.played[firstAudio] < 0) firstAudio++;
    CHECK(firstAudio < s.played.size());
    CHECK_EQ(s.played[firstAudio], (int64_t)0);
    // the frame 0 leaves the DAC at the output frame number 48000 (1.0 s): within one frame
    CHECK(std::llabs((int64_t)firstAudio - 48000) <= 1);
    for (size_t i = firstAudio + 1; i < s.played.size(); i++) CHECK_EQ(s.played[i], s.played[i - 1] + 1);  // then it runs without a gap
    CHECK_EQ(s.c.stats().softInserted + s.c.stats().softDropped, (uint32_t)0);
}

TEST(sync_audio_that_is_late_at_the_start_is_dropped_and_the_rest_is_in_time) {
    Sim s(3 * 1024 * 1024, 1000000);
    s.want = 1200000;  // 200 ms after the audio should have started
    s.run(1.0);
    CHECK(s.played[0] >= 0);  // audio from the first frame
    CHECK(std::llabs(s.played[0] - 9600) <= 2);  // the 200 ms that are over (9600 frames) are skipped
    CHECK(s.c.stats().lateDropped >= (uint32_t)9500);
    for (size_t i = 1; i < s.played.size(); i++) CHECK_EQ(s.played[i], s.played[i - 1] + 1);
}

/// A frame whose number can be read: its neighbours are the numbers next to it (the number is in the low and the high bits, so a frame that is the
/// interpolation of two frames at a wrap of the low bits is not a number).
static bool smooth(const Sim& s, size_t p) {
    return p > 0 && s.played[p - 1] >= 0 && s.played[p + 1] >= 0 && std::llabs(s.played[p] - s.played[p - 1]) <= 2 &&
           std::llabs(s.played[p + 1] - s.played[p]) <= 2;
}

/// The error of the stream against the server clock: the frame at the output position p is the stream frame n; its time is ts0 + n * 20.83 us and it left at want(p).
static double maxErrorMicros(const Sim& s, size_t from, size_t to, double want0, double drift) {
    double worst = 0;
    for (size_t p = from; p < to && p + 1 < s.played.size(); p++) {
        if (s.played[p] < 0 || !smooth(s, p)) continue;
        double leftAt = want0 + (double)p * 1e6 / kRate * (1.0 + drift);
        double shouldBeAt = (double)s.ts0 + (double)s.played[p] * 1e6 / kRate;
        worst = std::max(worst, std::fabs(leftAt - shouldBeAt));
    }
    return worst;
}

TEST(sync_a_clock_that_runs_fast_or_slow_is_followed_within_one_millisecond) {
    for (double drift : {+100e-6, -100e-6, +30e-6, -300e-6}) {
        Sim s;
        s.drift = drift;
        s.want = 0;
        s.run(60.0);
        // from ten seconds after the start (steady state) on
        size_t steady = (size_t)(2.0 * kRate + 10.0 * kRate);
        double worst = maxErrorMicros(s, steady, s.played.size(), 0.0, drift);
        CHECK(worst <= 500.0);  // the specification's floor is 1 ms, its target 0.5 ms
        CHECK(s.c.stats().softInserted + s.c.stats().softDropped > (uint32_t)10);  // it did correct
        CHECK_EQ(s.c.stats().resyncs, (uint32_t)0);
    }
}

TEST(sync_corrections_stay_under_half_a_percent_of_the_speed) {
    Sim s;
    s.drift = 400e-6;  // a bad clock: the speed cap must hold anyway
    s.want = 0;
    s.run(20.0);
    // the corrections in every window of 150 ms (28 blocks of 256 frames = 149 ms): at most 0.5 % of the frames of the window, plus one for the rounding
    const size_t blocks = 28;
    const double frames = (double)blocks * 256.0;
    uint32_t worst = 0;
    for (size_t b = blocks; b < s.corrections.size(); b++) worst = std::max(worst, s.corrections[b] - s.corrections[b - blocks]);
    CHECK((double)worst <= std::ceil(frames * 0.005) + 1.0);
    CHECK(worst > (uint32_t)0);
}

TEST(sync_a_correction_makes_no_click) {
    // a sine of 1 kHz at 48 kHz: the step from one frame to the next is at most 2 pi f / fs of the amplitude; a drop or an insert must not make a bigger one
    std::vector<uint8_t> mem(2 * 1024 * 1024);
    sp::SyncController c(mem.data(), mem.size());
    sp::PcmFormat f;
    c.begin(f);
    c.reserve(2048);
    const double amplitude = 20000.0;
    int64_t pushed = 0;
    double want = 0;
    std::vector<int16_t> all;
    const double drift = 200e-6;
    for (int blocks = 0; blocks < (int)(20.0 * kRate / 256); blocks++) {
        while ((double)micros(pushed) + 1000000.0 < want + 2000000.0) {
            std::vector<uint8_t> b((size_t)kChunkFrames * 4);
            for (int i = 0; i < kChunkFrames; i++) {
                int16_t v = (int16_t)(amplitude * std::sin(2.0 * M_PI * 1000.0 * (double)(pushed + i) / kRate));
                memcpy(&b[(size_t)i * 4], &v, 2);
                memcpy(&b[(size_t)i * 4 + 2], &v, 2);
            }
            c.push(1000000 + micros(pushed), b.data(), b.size());
            pushed += kChunkFrames;
        }
        std::vector<int16_t> out(256 * 2);
        c.render(out.data(), 256, (int64_t)want);
        for (int i = 0; i < 256; i++) all.push_back(out[(size_t)i * 2]);
        want += 256.0 * 1e6 / kRate * (1.0 + drift);
    }
    double nominal = amplitude * 2.0 * M_PI * 1000.0 / kRate;  // the largest step of the sine
    int worst = 0;
    for (size_t i = (size_t)(3 * kRate); i < all.size(); i++) worst = std::max(worst, std::abs((int)all[i] - (int)all[i - 1]));
    CHECK(worst <= (int)(nominal * 1.1));
    CHECK(c.stats().softInserted + c.stats().softDropped > (uint32_t)5);
}

TEST(sync_a_jump_of_the_clock_is_one_resynchronization_and_the_output_is_in_time_again) {
    Sim s;
    s.want = 0;
    s.run(8.0);
    s.want += 80000;  // the server's clock jumped by 80 ms (or a seek): the audio queued is 80 ms late now
    size_t after = s.played.size();
    s.run(4.0);
    CHECK(s.c.stats().resyncs >= (uint32_t)1);
    // two blocks after the jump the error is small again, and stays
    double worst = 0;
    for (size_t p = after + 2 * 256; p < s.played.size(); p++) {
        if (s.played[p] < 0 || !smooth(s, p)) continue;
        double leftAt = (double)(p) * 1e6 / kRate + 80000.0;
        double shouldBeAt = (double)s.ts0 + (double)s.played[p] * 1e6 / kRate;
        worst = std::max(worst, std::fabs(leftAt - shouldBeAt));
    }
    CHECK(worst <= 1000.0);
}

TEST(sync_an_underrun_is_silence_and_the_stream_is_picked_up_again_in_time) {
    std::vector<uint8_t> mem(1024 * 1024);
    sp::SyncController c(mem.data(), mem.size());
    sp::PcmFormat f;
    c.begin(f);
    c.reserve(2048);
    int64_t pushed = 0;
    auto pushUntil = [&](int64_t frames) {
        while (pushed < frames) {
            auto b = chunkOf(pushed, kChunkFrames);
            c.push(1000000 + micros(pushed), b.data(), b.size());
            pushed += kChunkFrames;
        }
    };
    pushUntil(9600);  // 200 ms of audio
    std::vector<int16_t> out(256 * 2);
    double want = 1000000;
    std::vector<int64_t> played;
    for (int i = 0; i < 80; i++) {  // 427 ms: the audio of 200 ms, then nothing
        c.render(out.data(), 256, (int64_t)want);
        for (int j = 0; j < 256; j++) played.push_back(out[(size_t)j * 2] == 0 && out[(size_t)j * 2 + 1] == 0 ? -1 : out[(size_t)j * 2]);
        want += 256.0 * 1e6 / kRate;
    }
    CHECK(c.stats().underruns >= (uint32_t)1);
    CHECK_EQ(played.back(), (int64_t)-1);
    // the audio comes back: its first frame is stream frame 24000 (500 ms), due at 1.5 s
    int64_t resume = 24000;
    pushed = resume;
    pushUntil(resume + 9600);
    size_t firstResumed = played.size();
    for (int i = 0; i < 100; i++) {
        c.render(out.data(), 256, (int64_t)want);
        for (int j = 0; j < 256; j++) played.push_back(out[(size_t)j * 2] == 0 && out[(size_t)j * 2 + 1] == 0 ? -1 : (int64_t)out[(size_t)j * 2]);
        want += 256.0 * 1e6 / kRate;
    }
    size_t k = firstResumed;
    while (k < played.size() && played[k] < 0) k++;
    CHECK(k < played.size());
    // frame 24000 has the low 15 bits 24000: it leaves at the output frame of 1.5 s, that is (1.5 s - 1.0 s) * 48000 = 24000 frames after the start
    CHECK(std::llabs((int64_t)k - 24000) <= 2);
    CHECK_EQ(played[k], (int64_t)((24000 + 1) & 0x7FFF));
}

TEST(sync_clear_drops_the_queued_audio_and_clear_from_only_the_tail) {
    std::vector<uint8_t> mem(1024 * 1024);
    sp::SyncController c(mem.data(), mem.size());
    sp::PcmFormat f;
    c.begin(f);
    c.reserve(2048);
    for (int k = 0; k < 10; k++) {
        auto b = chunkOf((int64_t)k * kChunkFrames, kChunkFrames);
        c.push(1000000 + (int64_t)k * 20000, b.data(), b.size());
    }
    CHECK_EQ(c.queuedFrames(), (size_t)(10 * kChunkFrames));
    c.clear(true, 1000000 + 6 * 20000);  // the chunks from the sixth on never were
    CHECK_EQ(c.queuedFrames(), (size_t)(6 * kChunkFrames));
    c.clear(false, 0);
    CHECK_EQ(c.queuedFrames(), (size_t)0);
    std::vector<int16_t> out(256 * 2, 7);
    c.render(out.data(), 256, 1000000);
    for (int16_t v : out) CHECK_EQ(v, 0);  // silence
}

TEST(sync_a_full_ring_refuses_a_chunk_and_the_end_empties_everything) {
    std::vector<uint8_t> mem(kChunkFrames * 4 * 3);
    sp::SyncController c(mem.data(), mem.size());
    sp::PcmFormat f;
    c.begin(f);
    auto b = chunkOf(0, kChunkFrames);
    CHECK(c.push(1000000, b.data(), b.size()));
    CHECK(c.push(1020000, b.data(), b.size()));
    CHECK(c.push(1040000, b.data(), b.size()));
    CHECK(!c.push(1060000, b.data(), b.size()));
    CHECK_EQ(c.stats().overflow, (uint32_t)1);
    c.end();
    CHECK_EQ(c.queuedFrames(), (size_t)0);
    CHECK(!c.push(1000000, b.data(), b.size()));  // no stream: no room needed, not taken
}

TEST(sync_a_mono_stream_works) {
    std::vector<uint8_t> mem(1024 * 1024);
    sp::SyncController c(mem.data(), mem.size());
    sp::PcmFormat f;
    f.channels = 1;
    c.begin(f);
    c.reserve(2048);
    std::vector<uint8_t> b(kChunkFrames * 2);
    for (int i = 0; i < kChunkFrames; i++) {
        int16_t v = (int16_t)(i + 1);
        memcpy(&b[(size_t)i * 2], &v, 2);
    }
    for (int k = 0; k < 5; k++) c.push(1000000 + (int64_t)k * 20000, b.data(), b.size());
    std::vector<int16_t> out(960);
    c.render(out.data(), 960, 1000000);
    for (int i = 0; i < 960; i++) CHECK_EQ(out[(size_t)i], (int16_t)(i + 1));
}
