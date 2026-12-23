// The FLAC encoder: what it writes must come back sample for sample through the decoder (which checks both CRCs and has been compared with ffmpeg), for
// silence, tones, noise, the extremes of 16 bit, mono and stereo, both rates, the block sizes of a 20 ms chunk and short blocks; it must also pay off
// (a tone takes far less than PCM) and never cost much more than PCM (noise).
#include <cmath>

#include "check.h"
#include "flac_encoder.h"
#include "flac.h"

namespace {

struct Rng {
    uint32_t s = 2463534242u;
    uint32_t next() {
        s ^= s << 13;
        s ^= s >> 17;
        s ^= s << 5;
        return s;
    }
};

typedef std::vector<int16_t> Pcm;

Pcm silence(int frames, int ch) { return Pcm((size_t)frames * ch, 0); }

Pcm tone(int frames, int ch, int rate, double hz, double amp, double phaseR = 0) {
    Pcm p((size_t)frames * ch);
    for (int i = 0; i < frames; i++) {
        p[(size_t)i * ch] = (int16_t)lrint(amp * sin(2 * M_PI * hz * i / rate));
        if (ch == 2) p[(size_t)i * ch + 1] = (int16_t)lrint(amp * sin(2 * M_PI * hz * i / rate + phaseR));
    }
    return p;
}

Pcm noise(int frames, int ch, int amp = 32767) {
    Rng r;
    Pcm p((size_t)frames * ch);
    for (auto& v : p) v = (int16_t)((int)(r.next() % (2 * amp + 1)) - amp);
    return p;
}

/// Encodes {@code pcm} in blocks of {@code block} sample frames (the last one may be shorter) and checks that every frame decodes to its own block.
/// @return the number of bytes of all the frames
size_t roundTrip(const Pcm& pcm, int ch, int rate, int block, const char* what) {
    sp::FlacEncoder enc;
    CHECK(enc.init(rate, ch, block));
    sp::FlacDecoder dec;
    bool ok = dec.init(enc.header().data(), enc.header().size());
    if (!ok) printf("  %s: header: %s\n", what, dec.error().c_str());
    CHECK(ok);
    int total = (int)(pcm.size() / ch);
    size_t bytes = 0;
    std::vector<uint8_t> all;
    for (int pos = 0; pos < total; pos += block) {
        int n = total - pos < block ? total - pos : block;
        std::vector<uint8_t> frame;
        int w = enc.encode(pcm.data() + (size_t)pos * ch, n, frame);
        CHECK(w > 0);
        CHECK_EQ((size_t)w, frame.size());
        Pcm back;
        int got = dec.decode(frame.data(), frame.size(), back);
        if (got != n) printf("  %s at %d: decoded %d of %d frames: %s\n", what, pos, got, n, dec.error().c_str());
        CHECK_EQ(got, n);
        bool same = got == n && memcmp(back.data(), pcm.data() + (size_t)pos * ch, (size_t)n * ch * 2) == 0;
        if (!same) printf("  %s at %d: the samples differ\n", what, pos);
        CHECK(same);
        bytes += frame.size();
        all.insert(all.end(), frame.begin(), frame.end());
    }
    // all the frames in one call give the same samples as well
    Pcm whole;
    CHECK_EQ(dec.decode(all.data(), all.size(), whole), total);
    CHECK(whole == pcm);
    return bytes;
}

}  // namespace

TEST(flac_encoder_header_is_a_streaminfo_the_decoder_takes) {
    sp::FlacEncoder enc;
    CHECK(enc.init(48000, 2, 960));
    const std::vector<uint8_t>& h = enc.header();
    CHECK_EQ(h.size(), (size_t)42);
    CHECK(memcmp(h.data(), "fLaC", 4) == 0);
    CHECK_EQ((int)h[4], 0x80);  // the last metadata block, type STREAMINFO
    CHECK_EQ(((int)h[5] << 16) | ((int)h[6] << 8) | h[7], 34);
    CHECK_EQ(((int)h[8] << 8) | h[9], 960);   // smallest block
    CHECK_EQ(((int)h[10] << 8) | h[11], 960);  // largest block
    sp::FlacDecoder dec;
    CHECK(dec.init(h.data(), h.size()));
    CHECK_EQ(dec.info().sampleRate, 48000);
    CHECK_EQ(dec.info().channels, 2);
    CHECK_EQ(dec.info().bitsPerSample, 16);
    CHECK_EQ(dec.info().maxBlockSize, 960);
}

TEST(flac_encoder_refuses_what_the_decoder_would_refuse) {
    sp::FlacEncoder enc;
    CHECK(!enc.init(0, 2, 960));
    CHECK(!enc.init(48000, 0, 960));
    CHECK(!enc.init(48000, 3, 960));
    CHECK(!enc.init(48000, 2, 8));
    CHECK(!enc.init(48000, 2, 8193));
    CHECK(!enc.init(1048576, 2, 960));  // 20 bit field in STREAMINFO
    CHECK(enc.init(44100, 1, 8192));
    std::vector<uint8_t> out;
    int16_t s[4] = {0, 0, 0, 0};
    CHECK_EQ(enc.encode(s, 0, out), 0);
    CHECK_EQ(enc.encode(s, 8193, out), 0);
    CHECK(out.empty());
}

TEST(flac_encoder_silence_round_trips_and_takes_almost_nothing) {
    for (int ch = 1; ch <= 2; ch++) {
        size_t bytes = roundTrip(silence(960 * 5, ch), ch, 48000, 960, "silence");
        CHECK(bytes <= 5 * 16);
    }
}

TEST(flac_encoder_a_constant_level_round_trips_as_constant_subframes) {
    Pcm p(960 * 2, 1234);
    CHECK(roundTrip(p, 2, 48000, 960, "dc") <= 16);
    Pcm n(960 * 2, -32768);
    CHECK(roundTrip(n, 2, 48000, 960, "dc low") <= 16);
}

TEST(flac_encoder_a_tone_takes_far_less_than_pcm) {
    for (int rate : {44100, 48000}) {
        int block = rate == 44100 ? 882 : 960;
        Pcm p = tone(block * 10, 2, rate, 440, 12000, 0.3);
        size_t bytes = roundTrip(p, 2, rate, block, "tone");
        CHECK(bytes * 100 < p.size() * 2 * 30);  // below 30 % of the PCM size (two bytes per sample): a predictor of order 3 does it
        Pcm m = tone(block * 10, 1, rate, 1000, 20000);
        size_t mb = roundTrip(m, 1, rate, block, "tone mono");
        CHECK(mb * 10 < m.size() * 2 * 7);  // below 70 % of the PCM size
    }
}

TEST(flac_encoder_the_same_signal_on_both_channels_is_coded_as_mid_and_side) {
    Pcm mono = tone(960 * 6, 1, 48000, 440, 12000);
    Pcm st(mono.size() * 2);
    for (size_t i = 0; i < mono.size(); i++) st[2 * i] = st[2 * i + 1] = mono[i];
    size_t both = roundTrip(st, 2, 48000, 960, "dual mono");
    size_t one = roundTrip(mono, 1, 48000, 960, "mono");
    CHECK(both < one + 6 * 16);  // the side channel is a constant 0: a few bytes for each frame
}

TEST(flac_encoder_opposite_channels_and_one_silent_channel_round_trip) {
    Pcm t = tone(960 * 4, 1, 48000, 300, 15000);
    Pcm inv(t.size() * 2), left(t.size() * 2, 0), right(t.size() * 2, 0);
    for (size_t i = 0; i < t.size(); i++) {
        inv[2 * i] = t[i];
        inv[2 * i + 1] = (int16_t)-t[i];
        left[2 * i] = t[i];
        right[2 * i + 1] = t[i];
    }
    roundTrip(inv, 2, 48000, 960, "opposite");
    roundTrip(left, 2, 48000, 960, "left only");
    roundTrip(right, 2, 48000, 960, "right only");
}

TEST(flac_encoder_the_channels_that_differ_in_level_and_phase_round_trip) {
    Pcm l = tone(960 * 6, 1, 48000, 220, 30000), r = tone(960 * 6, 1, 48000, 331, 800);
    Pcm st(l.size() * 2);
    for (size_t i = 0; i < l.size(); i++) {
        st[2 * i] = l[i];
        st[2 * i + 1] = r[i];
    }
    roundTrip(st, 2, 48000, 960, "different");
    // the same with the loud channel on the right
    for (size_t i = 0; i < l.size(); i++) {
        st[2 * i] = r[i];
        st[2 * i + 1] = l[i];
    }
    roundTrip(st, 2, 48000, 960, "different, swapped");
}

TEST(flac_encoder_noise_round_trips_and_costs_hardly_more_than_pcm) {
    for (int ch = 1; ch <= 2; ch++) {
        Pcm p = noise(960 * 6, ch);
        size_t bytes = roundTrip(p, ch, 48000, 960, "noise");
        CHECK(bytes <= p.size() * 2 + 6 * 24);
    }
    Pcm q = noise(882 * 4, 2, 3000);  // quieter noise: a few bits per sample are saved
    size_t qb = roundTrip(q, 2, 44100, 882, "quiet noise");
    CHECK(qb < q.size() * 2 * 85 / 100);  // 3000 is a bit more than 12 bits of 16
}

TEST(flac_encoder_the_extremes_of_16_bit_round_trip) {
    // full scale square waves, the largest steps, and the opposite extremes on the two channels (the side channel needs 17 bit)
    Pcm sq(960 * 4 * 2);
    for (size_t i = 0; i < sq.size() / 2; i++) {
        int16_t v = (i / 24) % 2 ? 32767 : -32768;
        sq[2 * i] = v;
        sq[2 * i + 1] = (int16_t)(v == 32767 ? -32768 : 32767);
    }
    roundTrip(sq, 2, 48000, 960, "square");
    Pcm alt(960 * 3);
    for (size_t i = 0; i < alt.size(); i++) alt[i] = i % 2 ? 32767 : -32768;
    roundTrip(alt, 1, 48000, 960, "alternating");
    Pcm alt2(960 * 3 * 2);
    for (size_t i = 0; i < alt2.size(); i++) alt2[i] = (i / 2) % 2 ? (i % 2 ? -32768 : 32767) : (i % 2 ? 32767 : -32768);
    roundTrip(alt2, 2, 48000, 960, "alternating, both");
}

TEST(flac_encoder_short_blocks_round_trip) {
    // the last block of a stream is shorter, and tiny ones must work too
    for (int n : {1, 2, 3, 4, 5, 7, 16, 17, 100, 441, 959}) {
        roundTrip(tone(n, 2, 48000, 440, 9000, 0.5), 2, 48000, 960, "short");
        roundTrip(noise(n, 1), 1, 48000, 960, "short noise");
    }
}

TEST(flac_encoder_the_block_sizes_with_many_partitions_and_odd_sizes_round_trip) {
    for (int block : {16, 64, 256, 441, 576, 882, 960, 1152, 4096, 8192}) {
        roundTrip(tone(block * 3, 2, 48000, 523, 14000, 1.1), 2, 48000, block, "block");
    }
}

TEST(flac_encoder_a_tone_with_a_loud_start_and_a_quiet_tail_round_trips_in_one_frame) {
    // the residual is large in the first partitions and tiny after: the partitions get their own parameter
    Pcm p = tone(960, 1, 48000, 440, 30000);
    for (int i = 480; i < 960; i++) p[(size_t)i] = (int16_t)(p[(size_t)i] / 200);
    for (int i = 0; i < 60; i++) p[(size_t)i] = (int16_t)((i * 7919) % 30000 - 15000);
    roundTrip(p, 1, 48000, 960, "uneven");
}

TEST(flac_encoder_frame_numbers_count_up_from_zero_and_restart) {
    sp::FlacEncoder enc;
    CHECK(enc.init(48000, 2, 960));
    Pcm p = silence(960, 2);
    for (int i = 0; i < 200; i++) {
        std::vector<uint8_t> f;
        CHECK(enc.encode(p.data(), 960, f) > 0);
        // sync (2 bytes), block size and rate (1), channels and size (1), then the number (UTF-8 like)
        if (i < 128) {
            CHECK_EQ((int)f[4], i);
        } else {
            CHECK_EQ((int)f[4], 0xC0 | (i >> 6));
            CHECK_EQ((int)f[5], 0x80 | (i & 63));
        }
    }
    enc.restart();
    std::vector<uint8_t> f;
    CHECK(enc.encode(p.data(), 960, f) > 0);
    CHECK_EQ((int)f[4], 0);
    // the frame sync and the fixed block size flag
    CHECK_EQ((int)f[0], 0xFF);
    CHECK_EQ((int)f[1], 0xF8);
}

TEST(flac_encoder_a_long_run_numbers_the_frames_in_the_decodable_form) {
    // 300 000 frames is 100 minutes of 20 ms: the number takes four bytes, the decoder must still find the frame
    sp::FlacEncoder enc;
    CHECK(enc.init(48000, 2, 960));
    sp::FlacDecoder dec;
    CHECK(dec.init(enc.header().data(), enc.header().size()));
    Pcm p = tone(960, 2, 48000, 440, 8000);
    std::vector<uint8_t> f;
    for (int i = 0; i < 300000; i++) {
        f.clear();
        CHECK(enc.encode(p.data(), 960, f) > 0);
        if (i == 70000 || i == 299999 || i == 2100) {
            Pcm back;
            CHECK_EQ(dec.decode(f.data(), f.size(), back), 960);
            CHECK(back == p);
        }
    }
}

TEST(flac_encoder_a_second_stream_after_a_restart_decodes_like_the_first) {
    sp::FlacEncoder enc;
    CHECK(enc.init(44100, 2, 882));
    Pcm p = noise(882, 2, 9000);
    std::vector<uint8_t> a, b;
    CHECK(enc.encode(p.data(), 882, a) > 0);
    enc.restart();
    CHECK(enc.encode(p.data(), 882, b) > 0);
    CHECK(a == b);
}

namespace {

int assignmentOf(const Pcm& p, int rate = 48000, int block = 960) {
    sp::FlacEncoder enc;
    CHECK(enc.init(rate, 2, block));
    std::vector<uint8_t> f;
    CHECK(enc.encode(p.data(), block, f) > 0);
    return f[3] >> 4;
}

}  // namespace

TEST(flac_encoder_picks_the_channel_coding_that_suits_the_signal) {
    Rng r;
    Pcm clean = tone(960, 1, 48000, 440, 20000);
    Pcm a(960 * 2);
    // independent: two unrelated tones, nothing to gain from the difference
    {
        Pcm t2 = tone(960, 1, 48000, 1234, 15000);
        for (int i = 0; i < 960; i++) {
            a[(size_t)2 * i] = clean[(size_t)i];
            a[(size_t)2 * i + 1] = t2[(size_t)i];
        }
        CHECK_EQ(assignmentOf(a), 1);
        roundTrip(a, 2, 48000, 960, "independent");
    }
    // the same tone with independent noise on each channel: mid/side (the noise of the mean is smaller, that of the difference larger, and the tone is gone
    // from the side channel)
    for (int i = 0; i < 960; i++) {
        a[(size_t)2 * i] = (int16_t)(clean[(size_t)i] + (int)(r.next() % 401) - 200);
        a[(size_t)2 * i + 1] = (int16_t)(clean[(size_t)i] + (int)(r.next() % 401) - 200);
    }
    CHECK_EQ(assignmentOf(a), 10);
    roundTrip(a, 2, 48000, 960, "mid/side");
    // a clean left channel with a noisy copy on the right: left/side (the mid channel would carry half of the noise)
    for (int i = 0; i < 960; i++) {
        a[(size_t)2 * i] = clean[(size_t)i];
        a[(size_t)2 * i + 1] = (int16_t)(clean[(size_t)i] + (int)(r.next() % 41) - 20);
    }
    CHECK_EQ(assignmentOf(a), 8);
    roundTrip(a, 2, 48000, 960, "left/side");
    // and the other way round: right/side
    for (int i = 0; i < 960; i++) std::swap(a[(size_t)2 * i], a[(size_t)2 * i + 1]);
    CHECK_EQ(assignmentOf(a), 9);
    roundTrip(a, 2, 48000, 960, "right/side");
}

TEST(flac_encoder_a_loud_part_and_a_silent_part_in_one_block_use_parameters_of_their_own) {
    // the first half is a full scale square wave at half the sample rate (the largest steps there are), the second half is silent: the loud partition needs a
    // Rice parameter above 14 (the 5 bit form), the silent one none at all
    Pcm p(960, 0);
    for (int i = 0; i < 480; i++) p[(size_t)i] = i % 2 ? 32767 : -32768;
    size_t bytes = roundTrip(p, 1, 48000, 960, "loud then silent");
    printf("  loud then silent: %zu bytes\n", bytes);
    CHECK(bytes < 1100);
}

TEST(flac_encoder_the_block_size_is_coded_the_short_way_up_to_256) {
    sp::FlacEncoder enc;
    CHECK(enc.init(48000, 2, 960));
    Pcm p = silence(960, 2);
    std::vector<uint8_t> f;
    CHECK(enc.encode(p.data(), 256, f) > 0);
    CHECK_EQ((int)(f[2] >> 4), 6);
    CHECK_EQ((int)f[5], 255);  // the number of sample frames - 1 in one byte
    f.clear();
    CHECK(enc.encode(p.data(), 257, f) > 0);
    CHECK_EQ((int)(f[2] >> 4), 7);
    CHECK_EQ(((int)f[5] << 8) | f[6], 256);
}

namespace {
/// Music-like stereo: a few partials with a slow change in level, a correlated second channel and a little noise.
Pcm musicLike(int frames, int mode) {
    Rng r;
    Pcm p((size_t)frames * 2);
    for (int i = 0; i < frames; i++) {
        double t = i / 48000.0;
        double env = 0.6 + 0.4 * sin(2 * M_PI * 1.3 * t);
        double v = env * (6000 * sin(2 * M_PI * 220 * t) + 3000 * sin(2 * M_PI * 1320 * t) + 1500 * sin(2 * M_PI * 4400 * t));
        double n1 = (double)((int)(r.next() % 801) - 400), n2 = (double)((int)(r.next() % 601) - 300);
        double l = v + n1, rr = mode == 0 ? 0.8 * v + n2 : mode == 1 ? -v + n2 : mode == 2 ? 0.3 * v + 2 * n2 : n2;  // correlated, opposite, weakly correlated, unrelated
        p[(size_t)i * 2] = (int16_t)lrint(l);
        p[(size_t)i * 2 + 1] = (int16_t)lrint(rr);
    }
    return p;
}
}  // namespace

TEST(flac_encoder_music_like_signals_stay_close_to_the_size_of_the_exhaustive_search) {
    // the sizes in bytes of 20 blocks of 960 frames that the encoder that tried everything (all orders for all four signals, 64 partitions) wrote; a cheaper search may cost 3 % more
    const size_t kReference[4] = {52729, 51641, 54824, 51297};
    for (int mode = 0; mode < 4; mode++) {
        Pcm pcm = musicLike(960 * 20, mode);
        size_t bytes = roundTrip(pcm, 2, 48000, 960, "music like");
        CHECK(bytes <= kReference[mode] + kReference[mode] * 3 / 100);
    }
}

TEST(flac_encoder_the_work_buffers_are_each_more_than_4096_bytes_so_that_they_are_not_in_the_internal_memory_of_the_board) {
    for (int block : {16, 256, 960, 1024, 4096}) {
        for (int ch : {1, 2}) {
            sp::FlacEncoder enc;
            CHECK(enc.init(48000, ch, block));
            CHECK(enc.smallestWorkBufferBytes() > 4096);
            CHECK(enc.smallestWorkBufferBytes() >= (size_t)block * sizeof(int32_t));  // and never less than the block needs
        }
    }
}
