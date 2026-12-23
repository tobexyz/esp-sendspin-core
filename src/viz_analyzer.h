// The audio analysis of the visualizer role of a server (Sendspin specification, "Visualizer messages"): what the clients of the role are told about the audio,
// computed from its 16 bit stereo PCM. It follows the analysis of the YAACC hub value for value (the same cases are tested), in single precision for a small
// device, and it takes its memory from an area that the caller gives (on a device: PSRAM; the area is about 50 KB at 48 kHz).
//   - loudnessDb: the mean over the channels of the power after the K-weighting of ITU-R BS.1770 (no gating) with its -0.691 dB offset, over the last window (whole
//     blocks of 20 ms). A full scale sine of 1 kHz is about -3 dB, as the specification says.
//   - fPeak: the dominant frequency after A-weighting (IEC 61672-1), with the power of the peak, over the last window of the transform (about 40 ms).
//   - spectrum: the power in display bins of one of the three scales, unweighted; the bins sum to the mean square of the audio; the power of a transform bin is split
//     between the display bins in proportion to the overlap in Hz; a display bin above half the sample rate reads 0.
//   - peakStrength: the onsets: the energy of 40 ms against its average over the 300 ms before, checked every 20 ms; a rise of about 2 dB is an onset, not within
//     80 ms of the previous one; the strength 1 at a ratio of 1.6 growing linearly to 255 at 7.6.
// The power of the channels is averaged, never their samples, and values are not smoothed across windows. Not thread safe.
#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace sp {

class VizAnalyzer {
public:
    struct FPeak {
        int frequency = 0;  // Hz, 0: none
        int level = 0;      // 0 to 65535 on the scale of the specification (-60 dB is 0, 0 dB is 65535)
    };

    /// The bytes of memory {@link #init} needs for the rate.
    static size_t workBytes(int sampleRate);

    /// @param work {@code workBytes(sampleRate)} bytes (aligned for floats) that the caller keeps until the analyzer is destroyed or initialised again
    /// @return false if the rate is below 8000 Hz or the area is missing or too small
    bool init(int sampleRate, void* work, size_t workLen);
    bool ready() const { return ready_; }

    /// One chunk of the stream: {@code frames} sample frames of interleaved 16 bit stereo, the first of which is heard at {@code timestampMicros} (server clock).
    void feed(int64_t timestampMicros, const int16_t* pcm, int frames);
    /// Forgets the audio and the history (the stream jumped: a seek, a skip, a restarted timeline).
    void reset();

    /// The time at which the end of the audio fed so far is heard.
    int64_t endMicros() const { return endMicros_; }
    /// The time of the middle of a window that ends with the audio fed so far: the time of a value measured over it.
    int64_t centerMicros(int64_t windowMicros) const { return endMicros_ - windowMicros / 2; }
    /// The duration of the window of the transform, about 40 ms.
    int64_t spectrumWindowMicros() const { return (int64_t)fft_ * 1000000 / rate_; }

    /// The K-weighted loudness over the last {@code windowMicros} (at most one second, in blocks of 20 ms) in dB; very low (-200 dB at most) for silence.
    double loudnessDb(int64_t windowMicros);
    FPeak fPeak();
    /// The levels of {@code bins} display bins from {@code fMin} to {@code fMax} Hz on the scale "lin", "log" or "mel", from low to high frequency.
    void spectrum(int bins, const std::string& scale, int fMin, int fMax, std::vector<uint16_t>& out);
    /// The strength (1 to 255) of the strongest onset found in the chunk fed last, 0 if there was none.
    int peakStrength() const { return peakOfFeed_; }

    /// The level of a value in dB as the specification scales it: -60 dB is 0, 0 dB is 65535, linear in between, clamped.
    static int level(double db);
    static double dbOfLevel(int level) { return level / 65535.0 * 60.0 - 60.0; }
    /// The strength of an onset for the ratio of the energy to its average: 0 below the threshold of 2 dB, else 1 at 1.6 growing linearly to 255 at 7.6.
    static int strengthOf(double ratio);

private:
    static constexpr int kBlockMillis = 20;
    static constexpr int kOnsetBlocks = 17;  // the two of the window and the fifteen of the average before it
    static constexpr int kMaxLoudBlocks = 50;  // one second

    void transform();
    void blockDone(double energy, double kPower);
    float kFilter(int channel, float x);

    bool ready_ = false;
    int rate_ = 0;
    int fft_ = 0;
    // the work area
    float* hann_ = nullptr;
    float* twCos_ = nullptr;
    float* twSin_ = nullptr;
    float* re_ = nullptr;
    float* im_ = nullptr;
    float* power_ = nullptr;   // the one-sided mean power of the transform bins, 0 .. fft / 2
    float* aGain_ = nullptr;   // the power gain of the A-weighting at each bin
    uint16_t* bitRev_ = nullptr;
    int16_t* ring_ = nullptr;  // the last fft samples, left and right interleaved
    double sumWindowSquares_ = 0;

    // the edges of the bins of the last spectrum request, in Hz: they depend on the request only, so the powers and logarithms that make them are not repeated for every frame
    struct EdgeKey {
        int bins = -1;
        std::string scale;
        int fMin = 0, fMax = 0;
        bool operator==(const EdgeKey& o) const { return bins == o.bins && scale == o.scale && fMin == o.fMin && fMax == o.fMax; }
    } edgeKey_;
    std::vector<double> edges_;

    int64_t total_ = 0;  // the samples fed (64 bit: a long has 32 bits on the board, which is 12 hours at 48 kHz)
    int64_t endMicros_ = 0;
    bool spectrumValid_ = false;
    int blockSamples_ = 1;

    // the K-weighting: two biquads per channel (transposed direct form II)
    float shelf_[5] = {0};
    float highPass_[5] = {0};
    float state_[2][4] = {{0}};

    // the blocks of 20 ms: the energy for the onsets, the K-weighted power for the loudness
    double blocks_[kOnsetBlocks] = {0};  // [0] is the newest
    double kBlocks_[kMaxLoudBlocks] = {0};
    int kBlockCount_ = 0;
    int kBlockHead_ = 0;
    float blockSum_ = 0, kBlockSum_ = 0;
    int blockFill_ = 0;
    int64_t lastPeakTotal_ = -((int64_t)1 << 40);  // long ago
    int peakOfFeed_ = 0;
};

}  // namespace sp
