// The audio analysis of the visualizer role of a server, on synthetic signals whose values are known (the same cases as the analysis of the YAACC hub, which this
// one follows): loudness (K-weighting of BS.1770), the dominant frequency after A-weighting, the spectrum in display bins, the onsets.
#include <cmath>
#include <functional>

#include "check.h"
#include "viz_analyzer.h"

namespace {

typedef std::function<double(long n, int ch)> Signal;

Signal sine(double hz, double amp, int rate, bool left = true, bool right = true) {
    return [=](long n, int ch) { return ((ch == 0 && left) || (ch == 1 && right)) ? amp * sin(2 * M_PI * hz * n / rate) : 0.0; };
}
Signal sum(Signal a, Signal b) {
    return [=](long n, int ch) { return a(n, ch) + b(n, ch); };
}
const Signal kSilence = [](long, int) { return 0.0; };

struct Rig {
    int rate;
    std::vector<float> work;
    sp::VizAnalyzer an;
    long sample = 0;
    int64_t clock = 5000000;
    explicit Rig(int r = 48000) : rate(r), work(sp::VizAnalyzer::workBytes(r) / 4 + 4) {
        bool ok = an.init(r, work.data(), work.size() * 4);
        CHECK(ok);
    }
    /// Feeds {@code millis} of the signal in chunks of 20 ms.
    void feed(const Signal& s, int millis) {
        int chunk = rate / 50;
        std::vector<int16_t> pcm((size_t)chunk * 2);
        for (int c = 0; c < millis / 20; c++) {
            for (int i = 0; i < chunk; i++) {
                for (int ch = 0; ch < 2; ch++) {
                    double v = s(sample, ch);
                    v = v > 1 ? 1 : v < -1 ? -1 : v;
                    pcm[(size_t)i * 2 + ch] = (int16_t)lrint(v * 32767.0);
                }
                sample++;
            }
            an.feed(clock, pcm.data(), chunk);
            clock += 20000;
        }
    }
};

double powerOf(int level) { return pow(10.0, (level / 65535.0 * 60.0 - 60.0) / 10.0); }

double edgeScale(const std::string& scale, double f) {
    if (scale == "mel") return 2595.0 * log10(1.0 + f / 700.0);
    if (scale == "log") return log10(f < 1 ? 1 : f);
    return f;
}
int expectedBin(int bins, const std::string& scale, int fMin, int fMax, double hz) {
    double lo = edgeScale(scale, fMin), hi = edgeScale(scale, fMax);
    return (int)floor((edgeScale(scale, hz) - lo) / (hi - lo) * bins);
}
int argmax(const std::vector<uint16_t>& v) {
    size_t best = 0;
    for (size_t i = 1; i < v.size(); i++)
        if (v[i] > v[best]) best = i;
    return (int)best;
}
std::vector<uint16_t> spectrumOf(Rig& r, int bins, const char* scale, int fMin, int fMax) {
    std::vector<uint16_t> out;
    r.an.spectrum(bins, scale, fMin, fMax, out);
    return out;
}

}  // namespace

// ---- loudness

TEST(viz_a_full_scale_sine_of_one_kilohertz_is_about_minus_3_decibel) {
    Rig r;
    r.feed(sine(1000, 1.0, 48000), 1000);
    double db = r.an.loudnessDb(40000);
    if (fabs(db + 3.01) > 0.12) printf("  %f\n", db);
    CHECK(fabs(db + 3.01) < 0.12);
}

TEST(viz_half_the_amplitude_is_six_decibel_less) {
    Rig a, b;
    a.feed(sine(1000, 0.8, 48000), 600);
    b.feed(sine(1000, 0.4, 48000), 600);
    CHECK(fabs((a.an.loudnessDb(40000) - b.an.loudnessDb(40000)) - 6.02) < 0.05);
}

TEST(viz_silence_is_far_below_the_range_of_the_scale) {
    Rig r;
    r.feed(kSilence, 400);
    CHECK(r.an.loudnessDb(40000) < -90.0);
    CHECK_EQ(sp::VizAnalyzer::level(r.an.loudnessDb(40000)), 0);
}

TEST(viz_the_power_of_the_channels_is_averaged_not_their_samples) {
    Rig both, left;
    both.feed(sine(1000, 1.0, 48000, true, true), 600);
    left.feed(sine(1000, 1.0, 48000, true, false), 600);
    CHECK(fabs((both.an.loudnessDb(40000) - left.an.loudnessDb(40000)) - 3.01) < 0.08);
}

TEST(viz_the_k_weighting_cuts_the_bass_and_boosts_the_treble) {
    Rig mid, bass, treble;
    mid.feed(sine(1000, 0.25, 48000), 600);
    bass.feed(sine(30, 0.25, 48000), 600);
    treble.feed(sine(8000, 0.25, 48000), 600);
    double m = mid.an.loudnessDb(40000);
    CHECK(m - bass.an.loudnessDb(40000) > 5.0);
    double t = treble.an.loudnessDb(40000) - m;
    CHECK(t > 2.5 && t < 5.0);
}

TEST(viz_a_longer_window_averages_over_more_audio) {
    Rig r;
    r.feed(kSilence, 400);
    r.feed(sine(1000, 1.0, 48000), 40);
    double s40 = r.an.loudnessDb(40000), l200 = r.an.loudnessDb(200000);
    CHECK(fabs(s40 + 3.0) < 0.5);
    CHECK(fabs((s40 - l200) - 7.0) < 0.6);
}

TEST(viz_the_filter_works_at_other_sample_rates_too) {
    for (int rate : {44100, 96000, 22050}) {
        Rig r(rate);
        r.feed(sine(1000, 1.0, rate), 800);
        double db = r.an.loudnessDb(40000);
        if (fabs(db + 3.01) > 0.15) printf("  %d Hz: %f\n", rate, db);
        CHECK(fabs(db + 3.01) < 0.15);
    }
}

// ---- f_peak

TEST(viz_the_dominant_frequency_of_a_sine_is_found_close_to_its_frequency) {
    for (double hz : {440.0, 1000.0, 3000.0, 6000.0}) {
        Rig r;
        r.feed(sine(hz, 0.7, 48000), 400);
        sp::VizAnalyzer::FPeak p = r.an.fPeak();
        if (fabs(p.frequency - hz) > 6.0) printf("  %f Hz found as %d\n", hz, p.frequency);
        CHECK(fabs(p.frequency - hz) <= 6.0);
        CHECK(p.level > 0);
    }
}

TEST(viz_the_amplitude_of_an_a_weighted_sine_at_one_kilohertz_is_its_level) {
    Rig r;
    r.feed(sine(1000, 1.0, 48000), 400);
    CHECK(fabs(sp::VizAnalyzer::dbOfLevel(r.an.fPeak().level) + 3.0) < 1.2);
}

TEST(viz_the_a_weighting_makes_a_midrange_tone_beat_louder_bass) {
    Rig r;
    r.feed(sum(sine(100, 0.5, 48000), sine(3000, 0.1, 48000)), 400);
    CHECK(fabs(r.an.fPeak().frequency - 3000.0) <= 8.0);
}

TEST(viz_of_two_tones_the_louder_one_is_the_dominant_frequency) {
    Rig r;
    r.feed(sum(sine(500, 0.2, 48000), sine(1500, 0.6, 48000)), 400);
    CHECK(fabs(r.an.fPeak().frequency - 1500.0) <= 8.0);
}

TEST(viz_silence_has_no_dominant_frequency_and_no_amplitude) {
    Rig r;
    r.feed(kSilence, 400);
    sp::VizAnalyzer::FPeak p = r.an.fPeak();
    CHECK_EQ(p.frequency, 0);
    CHECK_EQ(p.level, 0);
}

// ---- spectrum

TEST(viz_a_sine_is_in_the_bin_that_its_frequency_falls_into_on_every_scale) {
    Rig r;
    r.feed(sine(1000, 0.9, 48000), 400);
    for (const char* scale : {"lin", "log", "mel"}) {
        std::vector<uint16_t> v = spectrumOf(r, 32, scale, 40, 16000);
        CHECK_EQ(v.size(), (size_t)32);
        CHECK_EQ(argmax(v), expectedBin(32, scale, 40, 16000, 1000.0));
    }
}

TEST(viz_the_bins_of_a_linear_spectrum_show_the_sine_and_nothing_far_from_it) {
    Rig r;
    r.feed(sine(1000, 1.0, 48000), 400);
    std::vector<uint16_t> v = spectrumOf(r, 24, "lin", 0, 24000);
    int top = argmax(v);
    CHECK(fabs(sp::VizAnalyzer::dbOfLevel(v[(size_t)top]) + 3.0) < 3.5);
    for (size_t i = 4; i < v.size(); i++) CHECK(sp::VizAnalyzer::dbOfLevel(v[i]) < -35.0);
}

TEST(viz_the_sum_of_the_power_of_all_bins_is_the_mean_square_of_the_signal) {
    Rig r;
    r.feed(sum(sine(700, 0.5, 48000), sine(5200, 0.3, 48000)), 400);
    double total = 0;
    for (uint16_t l : spectrumOf(r, 60, "lin", 0, 24000)) total += powerOf(l);
    double expected = 0.5 * 0.25 + 0.5 * 0.09;
    if (fabs(total - expected) > 0.04 * expected + 0.003) printf("  %f vs %f\n", total, expected);
    CHECK(fabs(total - expected) <= 0.04 * expected + 0.003);
}

TEST(viz_a_bin_of_a_spectrum_finer_than_the_transform_splits_the_power_by_the_overlap) {
    Rig r;
    r.feed(sine(1000, 1.0, 48000), 400);
    double coarse = powerOf(spectrumOf(r, 1, "lin", 800, 1200)[0]);
    double fine = 0;
    for (uint16_t l : spectrumOf(r, 64, "lin", 800, 1200)) fine += powerOf(l);
    CHECK(fabs(coarse - fine) <= 0.03 * coarse);
}

TEST(viz_a_bin_entirely_above_half_the_sample_rate_reads_zero) {
    Rig r(16000);
    r.feed(sine(3000, 0.8, 16000), 400);
    std::vector<uint16_t> v = spectrumOf(r, 13, "lin", 7000, 20000);  // the half sample rate is 8 kHz
    for (size_t i = 1; i < v.size(); i++) CHECK_EQ((int)v[i], 0);
}

TEST(viz_a_log_scale_starting_below_one_hertz_counts_from_one_hertz) {
    Rig r;
    r.feed(sine(2000, 0.8, 48000), 400);
    std::vector<uint16_t> v = spectrumOf(r, 16, "log", 0, 20000);
    CHECK_EQ(v.size(), (size_t)16);
    CHECK_EQ(argmax(v), expectedBin(16, "log", 0, 20000, 2000.0));
}

TEST(viz_silence_in_the_spectrum_is_zero) {
    Rig r;
    r.feed(kSilence, 400);
    for (uint16_t l : spectrumOf(r, 8, "mel", 40, 16000)) CHECK_EQ((int)l, 0);
}

// ---- onsets

namespace {
int peakOfFeed(Rig& r, const Signal& s, int millis) {
    int best = 0;
    int chunk = r.rate / 50;
    std::vector<int16_t> pcm((size_t)chunk * 2);
    for (int c = 0; c < millis / 20; c++) {
        for (int i = 0; i < chunk; i++) {
            for (int ch = 0; ch < 2; ch++) {
                double v = s(r.sample, ch);
                v = v > 1 ? 1 : v < -1 ? -1 : v;
                pcm[(size_t)i * 2 + ch] = (int16_t)lrint(v * 32767.0);
            }
            r.sample++;
        }
        r.an.feed(r.clock, pcm.data(), chunk);
        r.clock += 20000;
        if (r.an.peakStrength() > best) best = r.an.peakStrength();
    }
    return best;
}
}  // namespace

TEST(viz_the_strength_runs_from_one_at_a_ratio_of_1_point_6_to_255_at_seven_point_six) {
    CHECK_EQ(sp::VizAnalyzer::strengthOf(1.0), 0);
    CHECK_EQ(sp::VizAnalyzer::strengthOf(1.4), 0);
    CHECK_EQ(sp::VizAnalyzer::strengthOf(1.6), 1);
    CHECK_EQ(sp::VizAnalyzer::strengthOf(7.6), 255);
    CHECK_EQ(sp::VizAnalyzer::strengthOf(100.0), 255);
    CHECK_EQ(sp::VizAnalyzer::strengthOf(4.6), 128);
}

TEST(viz_a_hit_after_silence_is_a_strong_onset_and_silence_has_none) {
    Rig r;
    CHECK_EQ(peakOfFeed(r, kSilence, 200), 0);
    CHECK(peakOfFeed(r, sine(200, 0.9, 48000), 20) > 100);
}

TEST(viz_a_steady_tone_has_no_onsets_once_the_history_is_there) {
    Rig r;
    peakOfFeed(r, sine(440, 0.5, 48000), 400);
    CHECK_EQ(peakOfFeed(r, sine(440, 0.5, 48000), 1000), 0);
}

TEST(viz_a_second_hit_within_eighty_milliseconds_is_not_another_peak_but_one_after_the_quiet_time_is) {
    Rig r;
    peakOfFeed(r, kSilence, 400);
    CHECK(peakOfFeed(r, sine(200, 0.9, 48000), 20) > 0);
    peakOfFeed(r, kSilence, 20);
    CHECK_EQ(peakOfFeed(r, sine(200, 0.9, 48000), 20), 0);  // 40 ms after the first
    peakOfFeed(r, kSilence, 400);
    CHECK(peakOfFeed(r, sine(200, 0.9, 48000), 20) > 0);
}

TEST(viz_the_frame_is_at_the_middle_of_its_window_and_a_short_chunk_does_no_harm) {
    Rig r;
    r.feed(sine(1000, 0.5, 48000), 200);
    CHECK_EQ(r.an.endMicros(), r.clock);
    CHECK_EQ(r.an.centerMicros(40000), r.clock - 20000);
    int16_t few[6] = {1, 2, 3, 4, 5, 6};
    r.an.feed(r.clock, few, 3);
    r.an.feed(r.clock, few, 0);
    r.an.feed(r.clock, nullptr, 5);
    CHECK(r.an.loudnessDb(40000) > -200.0);
}

TEST(viz_reset_forgets_the_audio) {
    Rig r;
    r.feed(sine(1000, 1.0, 48000), 400);
    r.an.reset();
    CHECK(r.an.loudnessDb(40000) < -90.0);
    CHECK_EQ(r.an.fPeak().frequency, 0);
}

TEST(viz_the_work_area_is_checked) {
    sp::VizAnalyzer an;
    std::vector<float> small(16);
    CHECK(!an.init(48000, small.data(), small.size() * 4));
    CHECK(!an.init(4000, small.data(), small.size() * 4));  // below 8000 Hz
    CHECK(!an.init(48000, nullptr, 0));
}

TEST(viz_audio_before_the_start_of_the_stream_counts_as_silence_in_a_long_window) {
    Rig r;
    r.feed(sine(1000, 1.0, 48000), 20);  // one block only
    double s = r.an.loudnessDb(40000), l = r.an.loudnessDb(200000);
    CHECK(s > l + 2.5);  // the same block spread over a window ten times as long: 10 dB less than over one block, 3 dB less than over two
    CHECK(fabs(r.an.loudnessDb(20000) - (-3.0)) < 0.6);
}

TEST(viz_the_noise_of_a_digital_silence_is_no_onset) {
    Rig r;
    peakOfFeed(r, kSilence, 400);
    Signal dither = [](long n, int) { return (n % 2 ? 2.0 : -2.0) / 32767.0; };  // two steps of the least bit
    CHECK_EQ(peakOfFeed(r, dither, 400), 0);
}

TEST(viz_a_soft_rise_below_two_decibel_is_no_onset_and_a_stronger_one_is) {
    Rig soft, hard;
    peakOfFeed(soft, sine(440, 0.3, 48000), 600);
    CHECK_EQ(peakOfFeed(soft, sine(440, 0.36, 48000), 200), 0);  // 20 % more amplitude: 1.44 in energy
    peakOfFeed(hard, sine(440, 0.3, 48000), 600);
    CHECK(peakOfFeed(hard, sine(440, 0.405, 48000), 200) > 0);   // 35 % more: 1.82
}

TEST(viz_the_values_do_not_drift_over_a_long_stream_in_single_precision) {
    Rig r;
    r.feed(sine(1000, 1.0, 48000), 60000);  // a minute
    CHECK(fabs(r.an.loudnessDb(40000) + 3.01) < 0.12);
    CHECK(abs(r.an.fPeak().frequency - 1000) <= 6);
    std::vector<uint16_t> v = spectrumOf(r, 24, "lin", 0, 24000);
    CHECK(fabs(sp::VizAnalyzer::dbOfLevel(v[(size_t)argmax(v)]) + 3.0) < 3.5);
}

// ---- the edges of the bins are made once per request (the transcendental functions in double precision are slow on the board) and must not depend on the order of the requests

TEST(viz_spectrum_gives_the_same_bins_whatever_was_asked_before) {
    Rig fresh, mixed;
    fresh.feed(sine(1000, 0.5, 48000), 300);
    mixed.feed(sine(1000, 0.5, 48000), 300);
    struct Ask {
        int bins;
        const char* scale;
        int lo, hi;
    };
    const Ask a = {64, "mel", 20, 20000};
    // every request that differs from a in one thing, asked just before a: the edges that it made must not be taken for those of a
    const Ask others[] = {{32, "mel", 20, 20000}, {64, "log", 20, 20000}, {64, "linear", 20, 20000}, {64, "mel", 100, 20000}, {64, "mel", 20, 12000}};
    std::vector<uint16_t> want = spectrumOf(fresh, a.bins, a.scale, a.lo, a.hi);
    for (const Ask& b : others) {
        std::vector<uint16_t> wantB = spectrumOf(fresh, b.bins, b.scale, b.lo, b.hi);
        std::vector<uint16_t> gotB = spectrumOf(mixed, b.bins, b.scale, b.lo, b.hi);
        std::vector<uint16_t> got = spectrumOf(mixed, a.bins, a.scale, a.lo, a.hi);
        std::vector<uint16_t> again = spectrumOf(mixed, a.bins, a.scale, a.lo, a.hi);  // served from what the first made
        CHECK(gotB == wantB);
        CHECK(got == want);
        CHECK(again == want);
        CHECK(wantB != want);  // the requests do differ
    }
}

namespace {
struct Result {
    double loud;
    sp::VizAnalyzer::FPeak peak;
    std::vector<uint16_t> bins;
    int onset;
};

/// The same audio (a chord with a change in level and some noise, 3 s, so that the ring of the transform wraps more than once) fed in chunks of {@code chunk} frames;
/// the values after the last chunk (the audio is cut to a whole number of chunks of the largest size).
Result analyse(int chunk, int frames) {
    std::vector<float> work(sp::VizAnalyzer::workBytes(48000) / 4 + 4);
    sp::VizAnalyzer an;
    CHECK(an.init(48000, work.data(), work.size() * 4));
    uint32_t x = 99;
    int fed = 0;
    int64_t t = 1000000;
    std::vector<int16_t> pcm((size_t)chunk * 2);
    while (fed + chunk <= frames) {
        for (int i = 0; i < chunk; i++) {
            long n = fed + i;
            x = x * 1664525u + 1013904223u;
            double env = n < 70000 ? 0.3 : 0.8;
            double v = env * (0.5 * sin(2 * M_PI * 440.0 * n / 48000) + 0.3 * sin(2 * M_PI * 3000.0 * n / 48000)) + ((int)(x >> 24) - 128) / 8000.0;
            pcm[(size_t)i * 2] = (int16_t)lrint(v * 32767.0);
            pcm[(size_t)i * 2 + 1] = (int16_t)lrint(-0.7 * v * 32767.0);
        }
        an.feed(t, pcm.data(), chunk);
        t += (int64_t)chunk * 1000000 / 48000;
        fed += chunk;
    }
    Result r;
    r.loud = an.loudnessDb(400000);
    r.peak = an.fPeak();
    an.spectrum(24, "log", 20, 16000, r.bins);
    r.onset = an.peakStrength();
    return r;
}
}  // namespace

TEST(viz_the_values_do_not_depend_on_how_the_audio_is_cut_into_chunks) {
    const int frames = 48000 * 3;  // a multiple of 960, 480, 1 and 120
    Result a = analyse(960, frames);
    for (int chunk : {480, 120, 1, 7 * 20, 4800}) {
        int use = frames - frames % chunk;
        if (use != frames) continue;  // only the sizes that end at the same sample
        Result b = analyse(chunk, frames);
        CHECK(a.loud == b.loud);
        CHECK_EQ(a.peak.frequency, b.peak.frequency);
        CHECK_EQ(a.peak.level, b.peak.level);
        CHECK(a.bins == b.bins);
    }
    // the audio of the first half-second only (the ring of the transform is not full yet), then more than a ring: both agree with a chunk of one frame
    Result s1 = analyse(960, 960 * 20), s2 = analyse(120, 960 * 20);
    CHECK(s1.bins == s2.bins);
    CHECK(s1.loud == s2.loud);
    Result t1 = analyse(960, 960 * 2), t2 = analyse(160, 960 * 2);  // less than the 2048 frames of the transform: the older part counts as silence
    CHECK(t1.bins == t2.bins);
    bool any = false;
    for (uint16_t v : t1.bins) any = any || v > 0;
    CHECK(any);
}

TEST(viz_a_young_stream_is_analysed_as_if_the_older_part_of_the_window_were_silent_frames) {
    // A: 1024 frames of a tone, nothing before them. B: 1024 frames of silence, then the same 1024 frames. The window of the transform is the same (A has no older audio, which counts as silence).
    std::vector<int16_t> tone(1024 * 2), zeros(1024 * 2, 0);
    for (int i = 0; i < 1024; i++) {
        tone[(size_t)i * 2] = (int16_t)lrint(20000 * sin(2 * M_PI * 1500.0 * i / 48000) + (i == 0 ? 9000 : 0));
        tone[(size_t)i * 2 + 1] = (int16_t)lrint(12000 * sin(2 * M_PI * 700.0 * i / 48000));
    }
    std::vector<float> workA(sp::VizAnalyzer::workBytes(48000) / 4 + 4), workB(workA.size());
    sp::VizAnalyzer a, b;
    CHECK(a.init(48000, workA.data(), workA.size() * 4));
    CHECK(b.init(48000, workB.data(), workB.size() * 4));
    a.feed(1000000, tone.data(), 1024);
    b.feed(1000000, zeros.data(), 1024);
    b.feed(1020000, tone.data(), 1024);
    std::vector<uint16_t> binsA, binsB;
    a.spectrum(24, "lin", 0, 24000, binsA);
    b.spectrum(24, "lin", 0, 24000, binsB);
    int sum = 0;
    for (uint16_t v : binsA) sum += v;
    CHECK(sum > 0);
    CHECK(binsA == binsB);
}
