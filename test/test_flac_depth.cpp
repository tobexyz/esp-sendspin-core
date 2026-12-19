#include "check.h"
#include "flac.h"
#include "flac_depth_vectors.inc"

namespace {
std::vector<uint8_t> fromHex(const char* hex) {
    std::vector<uint8_t> out;
    for (size_t i = 0; hex[i] != 0 && hex[i + 1] != 0; i += 2) {
        auto nib = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
        out.push_back((uint8_t)(nib(hex[i]) * 16 + nib(hex[i + 1])));
    }
    return out;
}

/// The offset of the first frame of a FLAC file: "fLaC" and the metadata blocks.
size_t framesAt(const std::vector<uint8_t>& f) {
    size_t pos = 4;
    for (;;) {
        bool last = (f[pos] & 0x80) != 0;
        size_t length = ((size_t)f[pos + 1] << 16) | ((size_t)f[pos + 2] << 8) | f[pos + 3];
        pos += 4 + length;
        if (last) return pos;
    }
}
}  // namespace

TEST(flac_a_24_bit_stream_is_refused_unless_the_caller_asks_for_the_conversion) {
    std::vector<uint8_t> flac = fromHex(kFlac24Hex);
    size_t at = framesAt(flac);
    // the codec header: "fLaC" and the STREAMINFO block as the last one
    std::vector<uint8_t> header(flac.begin(), flac.begin() + 8 + 34);
    header[4] |= 0x80;
    sp::FlacDecoder strict;
    CHECK(!strict.init(header.data(), header.size()));
    CHECK(strict.error().find("16 bit") != std::string::npos);
    CHECK(at > 42);
}

TEST(flac_a_24_bit_stream_is_decoded_to_16_bit_when_asked) {
    std::vector<uint8_t> flac = fromHex(kFlac24Hex);
    std::vector<uint8_t> want = fromHex(kFlac24As16Hex);
    size_t at = framesAt(flac);
    std::vector<uint8_t> header(flac.begin(), flac.begin() + 8 + 34);
    header[4] |= 0x80;
    sp::FlacDecoder d;
    d.setConvertDepth(true);
    CHECK(d.init(header.data(), header.size()));
    CHECK_EQ(d.info().bitsPerSample, 24);
    CHECK_EQ(d.info().channels, 2);
    std::vector<int16_t> pcm;
    int frames = d.decode(flac.data() + at, flac.size() - at, pcm);
    CHECK_EQ(frames, 2205);
    CHECK_EQ(pcm.size() * 2, want.size());
    size_t differ = 0;
    for (size_t i = 0; i < pcm.size() && i * 2 + 1 < want.size(); i++) {
        int16_t expected = (int16_t)(want[i * 2] | (want[i * 2 + 1] << 8));
        if (pcm[i] != expected) differ++;
    }
    CHECK_EQ(differ, (size_t)0);
}
