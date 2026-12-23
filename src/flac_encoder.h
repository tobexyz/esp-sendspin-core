// A FLAC encoder for the audio chunks of a Sendspin stream (RFC 9639), the counterpart of {@link sp::FlacDecoder}: 16 bit, one or two channels, one frame for
// every chunk. Made to run on a small device for a few streams at once, so it keeps to what pays off at that size: constant, fixed predictor (orders 0 to 4) and
// verbatim subframes, Rice partitions with a parameter of their own, and the choice among independent, left/side, right/side and mid/side coding for each
// frame. A frame is never much larger than the PCM it holds. Plain C++, no state between the frames but the frame number and the work buffers.
#pragma once
#include <cstddef>
#include <cstdint>
#include <vector>

namespace sp {

class FlacEncoder {
public:
    static const int kMinBlockSize = 16;
    static const int kMaxBlockSize = 8192;

    /// @param maxBlockSize the most sample frames a call of {@link #encode} takes (16 to 8192); it is also what STREAMINFO says
    /// @return false if the rate (1 to 1048575), the channels (1 or 2) or the block size is one the decoders of the players would refuse
    bool init(int sampleRate, int channels, int maxBlockSize);

    /// The codec header of the stream: "fLaC" and the STREAMINFO block. Valid after a successful {@link #init}.
    const std::vector<uint8_t>& header() const { return header_; }

    /// The next frame is number 0 again: call it when a new stream starts.
    void restart() { frameNumber_ = 0; }

    /// Encodes {@code frames} sample frames (interleaved 16 bit; 1 to the block size of {@link #init}, a shorter block is fine) as one FLAC frame and appends
    /// it to {@code out}. @return the number of bytes appended, 0 if the arguments are not valid ({@code out} is as it was then)
    int encode(const int16_t* pcm, int frames, std::vector<uint8_t>& out);

    /// The size in bytes of the smallest of the three work buffers (they are made once, in {@link #init}). On the board a block of more than 4096 bytes is taken from the PSRAM, so each buffer is
    /// at least 4100 bytes: the internal memory is scarce there.
    size_t smallestWorkBufferBytes() const;

private:
    int rate_ = 0;
    int channels_ = 0;
    int maxBlock_ = 0;
    uint32_t frameNumber_ = 0;
    std::vector<uint8_t> header_;
    std::vector<int32_t> sig_[2];  // the signals that are coded (for the choice of the channel coding the first one is the work buffer)
    std::vector<int32_t> res_;
};

}  // namespace sp
