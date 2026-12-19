// A FLAC decoder for the audio chunks of a Sendspin stream (RFC 9639): the codec header ("fLaC" and the STREAMINFO block) sets the stream, every chunk is one or
// more complete frames. Decodes constant, verbatim, fixed and LPC subframes, Rice partitions (both methods and the escape), wasted bits and the four channel
// assignments (independent, left/side, right/side, mid/side), and checks both CRCs. 16 bit, one or two channels, block size up to 8192: what a player of
// the speaker class takes; anything else is refused when the header is read. Plain C++, no state between the calls but the buffers.
#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace sp {

class FlacDecoder {
public:
    static const int kMaxBlockSize = 8192;

    struct Info {
        int sampleRate = 0;
        int channels = 0;
        int bitsPerSample = 0;
        int minBlockSize = 0;
        int maxBlockSize = 0;
    };

    /// By default only 16 bit streams are taken (what a Sendspin player outputs). With the conversion on, 8 to 24 bit streams are taken as well and come out as
    /// 16 bit (a deeper sample is rounded, a shallower one shifted up). Call before {@link #init}.
    void setConvertDepth(bool on) { convertDepth_ = on; }

    /// Reads the codec header. @return false with {@link #error()} if it is damaged or the stream is not one this decoder takes
    bool init(const uint8_t* header, size_t len);
    bool ready() const { return ready_; }
    const Info& info() const { return info_; }

    /// Decodes all the frames in {@code data} (they must be complete) and appends the samples, interleaved 16 bit, to {@code out}.
    /// @return the number of sample frames (per channel) appended, or -1 on an error (a damaged frame, a CRC that does not match, something this decoder
    /// does not take); {@code out} is as it was then
    int decode(const uint8_t* data, size_t len, std::vector<int16_t>& out);

    const std::string& error() const { return error_; }

private:
    bool decodeFrame(const uint8_t* data, size_t len, size_t& used, std::vector<int16_t>& out, int& frames);
    bool fail(const char* why) {
        error_ = why;
        return false;
    }

    bool convertDepth_ = false;
    bool ready_ = false;
    Info info_;
    std::string error_;
    std::vector<int32_t> channel_[2];
};

}  // namespace sp
