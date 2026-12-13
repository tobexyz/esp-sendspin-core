// The FLAC decoder against streams made by ffmpeg: the samples must be the ones that ffmpeg decodes from the same bytes (compared by CRC-32 and length), for
// the fixed and LPC predictors, the Rice partitions, every channel assignment, several block sizes and both rates.
#include "check.h"
#include "flac.h"
#include "flac_vectors.inc"

namespace {

uint32_t crc32(const uint8_t* d, size_t n) {
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++) {
        c ^= d[i];
        for (int b = 0; b < 8; b++) c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1)));
    }
    return ~c;
}

std::vector<uint8_t> asBytes(const std::vector<int16_t>& s) {
    std::vector<uint8_t> b(s.size() * 2);
    for (size_t i = 0; i < s.size(); i++) {
        b[2 * i] = (uint8_t)(s[i] & 0xFF);
        b[2 * i + 1] = (uint8_t)((uint16_t)s[i] >> 8);
    }
    return b;
}

}  // namespace

TEST(flac_decodes_what_ffmpeg_decodes) {
    for (const FlacVector& v : kFlacVectors) {
        sp::FlacDecoder d;
        bool ok = d.init(v.header, v.headerLen);
        if (!ok) printf("  %s: %s\n", v.name, d.error().c_str());
        CHECK(ok);
        CHECK_EQ(d.info().sampleRate, v.rate);
        CHECK_EQ(d.info().channels, v.channels);
        std::vector<int16_t> pcm;
        // the whole stream in one call
        int n = d.decode(v.frames, v.framesLen, pcm);
        if (n < 0) printf("  %s: %s\n", v.name, d.error().c_str());
        CHECK_EQ(n, v.sampleFrames);
        std::vector<uint8_t> bytes = asBytes(pcm);
        if (crc32(bytes.data(), bytes.size()) != v.crc) printf("  %s: the samples differ\n", v.name);
        CHECK(crc32(bytes.data(), bytes.size()) == v.crc);
    }
}

TEST(flac_chunks_of_one_frame_each_give_the_same_samples) {
    // a stream is sent frame by frame: find the frames with the decoder itself (it decodes up to the end of a frame) by decoding growing prefixes
    const FlacVector& v = kFlacVectors[4];  // 960 samples per block
    sp::FlacDecoder d;
    CHECK(d.init(v.header, v.headerLen));
    std::vector<int16_t> whole, pieces;
    CHECK(d.decode(v.frames, v.framesLen, whole) > 0);
    size_t pos = 0;
    int count = 0;
    while (pos < v.framesLen) {
        // the next frame ends where the frame sync of the next one starts and both CRCs match: try the candidates
        size_t end = pos + 2;
        bool found = false;
        for (; end <= v.framesLen; end++) {
            if (end != v.framesLen && !(v.frames[end] == 0xFF && (v.frames[end + 1] & 0xFC) == 0xF8)) continue;
            std::vector<int16_t> one;
            if (d.decode(v.frames + pos, end - pos, one) > 0) {  // the last block of the stream is shorter
                pieces.insert(pieces.end(), one.begin(), one.end());
                found = true;
                break;
            }
        }
        CHECK(found);
        if (!found) break;
        pos = end;
        count++;
    }
    CHECK(count >= 9);
    CHECK(pieces == whole);
}

TEST(flac_refuses_a_damaged_frame) {
    const FlacVector& v = kFlacVectors[1];
    sp::FlacDecoder d;
    CHECK(d.init(v.header, v.headerLen));
    std::vector<uint8_t> bad(v.frames, v.frames + 3000);
    // the frame ends somewhere before 3000: decode the first frame only, damaged in its audio
    std::vector<int16_t> pcm;
    std::vector<uint8_t> frame(v.frames, v.frames + v.framesLen);
    frame[200] ^= 0x10;
    CHECK_EQ(d.decode(frame.data(), frame.size(), pcm), -1);
    CHECK(pcm.empty());
    CHECK(!d.error().empty());
    // a damaged header (the CRC-8)
    frame.assign(v.frames, v.frames + v.framesLen);
    frame[3] ^= 0x01;
    CHECK_EQ(d.decode(frame.data(), frame.size(), pcm), -1);
    // cut off
    CHECK_EQ(d.decode(v.frames, 100, pcm), -1);
    // nothing
    CHECK_EQ(d.decode(v.frames, 0, pcm), -1);
    // and an intact one still works afterwards
    CHECK(d.decode(v.frames, v.framesLen, pcm) > 0);
}

TEST(flac_header_checks) {
    const FlacVector& v = kFlacVectors[0];
    sp::FlacDecoder d;
    CHECK(d.init(v.header, v.headerLen));
    std::vector<uint8_t> h(v.header, v.header + v.headerLen);
    CHECK(!d.init(h.data(), 10));  // too short
    h[0] = 'X';
    CHECK(!d.init(h.data(), h.size()));
    // STREAMINFO from byte 8: 16+16 bit block sizes, 24+24 bit frame sizes, then 20 bit sample rate, 3 bit channels-1, 5 bit bits-1
    const size_t at = 8 + 10;
    h.assign(v.header, v.header + v.headerLen);
    h[at] = 0;  // sample rate 0
    h[at + 1] = 0;
    h[at + 2] &= 0x0F;
    CHECK(!d.init(h.data(), h.size()));
    h.assign(v.header, v.header + v.headerLen);
    h[at + 2] = (uint8_t)((h[at + 2] & 0xFE) | 1);  // 24 bit: bits-1 = 23 = 0b10111
    h[at + 3] = (uint8_t)((h[at + 3] & 0x0F) | (7 << 4));
    CHECK(!d.init(h.data(), h.size()));
    CHECK(d.error().find("16 bit") != std::string::npos);
    h.assign(v.header, v.header + v.headerLen);
    h[at + 2] = (uint8_t)((h[at + 2] & 0xF1) | (5 << 1));  // 6 channels
    CHECK(!d.init(h.data(), h.size()));
    // a decoder without a header decodes nothing
    std::vector<int16_t> pcm;
    sp::FlacDecoder fresh;
    CHECK_EQ(fresh.decode(v.frames, v.framesLen, pcm), -1);
    // a stream whose rate does not match the header is refused
    sp::FlacDecoder other;
    CHECK(other.init(kFlacVectors[2].header, kFlacVectors[2].headerLen));  // 48000
    CHECK_EQ(other.decode(v.frames, v.framesLen, pcm), -1);  // 44100
}

#include "flac_yaacc_vectors.inc"

// What the real server sends: the FlacEncoder of YAACC, one frame per chunk, decoded frame by frame.
TEST(flac_decodes_the_frames_of_the_yaacc_encoder_one_chunk_at_a_time) {
    struct Stream { int rate; const uint8_t* header; size_t headerLen; const YaaccFrame* frames; size_t count; } streams[] = {
        {48000, kYaaccHeader48000, sizeof(kYaaccHeader48000), kYaaccFrames48000, sizeof(kYaaccFrames48000) / sizeof(YaaccFrame)},
        {44100, kYaaccHeader44100, sizeof(kYaaccHeader44100), kYaaccFrames44100, sizeof(kYaaccFrames44100) / sizeof(YaaccFrame)},
    };
    for (const Stream& s : streams) {
        sp::FlacDecoder d;
        bool ok = d.init(s.header, s.headerLen);
        if (!ok) printf("  %d: %s\n", s.rate, d.error().c_str());
        CHECK(ok);
        CHECK_EQ(d.info().sampleRate, s.rate);
        CHECK_EQ(d.info().channels, 2);
        for (size_t i = 0; i < s.count; i++) {
            std::vector<int16_t> pcm;
            int n = d.decode(s.frames[i].data, s.frames[i].len, pcm);
            if (n < 0) printf("  %d chunk %zu: %s\n", s.rate, i, d.error().c_str());
            CHECK_EQ(n, s.rate / 50);
            std::vector<uint8_t> bytes = asBytes(pcm);
            CHECK(crc32(bytes.data(), bytes.size()) == s.frames[i].crc);
        }
    }
}
