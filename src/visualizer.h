// The visualizer role of a client (Sendspin specification, "Visualizer messages"): the stream configuration, the binary frames of the
// types 16 to 20 and the buffer of frames that arrive ahead of their time.
#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "json.h"

namespace sp {

constexpr uint8_t kVizLoudness = 16;
constexpr uint8_t kVizBeat = 17;
constexpr uint8_t kVizFPeak = 18;
constexpr uint8_t kVizSpectrum = 19;
constexpr uint8_t kVizPeak = 20;

constexpr const char* kVisualizerRole = "visualizer@v1";

/// What this client asks of the server (the {@code visualizer} object of client/state).
struct VizRequest {
    bool loudness = true;
    bool spectrum = true;
    bool peak = true;
    bool fPeak = false;
    int rateMax = 30;
    int bins = 32;
    std::string scale = "mel";
    int fMin = 40;
    int fMax = 16000;
};

/// The configuration of a running stream as the server announced it (the {@code visualizer} object of stream/start).
struct VizConfig {
    bool loudness = false, spectrum = false, peak = false, fPeak = false, beat = false;
    int rateMax = 0;
    int bins = 0;
    std::string scale;
    int fMin = 0, fMax = 0;
};

/// The {@code visualizer} object of client/state.
Json vizStateObject(const VizRequest& request);

/// The {@code visualizer} object of a stream/start payload. @return 1 if read, 0 if the payload has none, -1 if it is malformed (a protocol error)
int vizParseStreamStart(const Json& payload, VizConfig& out);

// ---- the server side of the role

/// What a client with the role is sent: the types the server can make out of what the client asked for (never {@code beat}: there is no tempo tracker), the rate and
/// the spectrum.
struct VizServerConfig {
    bool loudness = false, fPeak = false, spectrum = false, peak = false;
    int rateMax = 0;
    int bins = 0;
    std::string scale;
    int fMin = 0, fMax = 0;
    bool operator==(const VizServerConfig& o) const {
        return loudness == o.loudness && fPeak == o.fPeak && spectrum == o.spectrum && peak == o.peak && rateMax == o.rateMax && bins == o.bins && scale == o.scale &&
               fMin == o.fMin && fMax == o.fMax;
    }
    bool any() const { return loudness || fPeak || spectrum || peak; }
};

/// The most frames a second of a periodic type: one set of frames per chunk of 20 ms at most.
constexpr int kVizMaxRate = 50;
/// The most display bins of the spectrum that a server makes (the specification lets a server bound it, at least 256).
constexpr int kVizMaxBins = 256;

/// What a client with the role told the server (the {@code visualizer} object and {@code available} of client/state).
struct VizClientState {
    bool known = false;  // a visualizer object has arrived
    bool available = false;
    VizRequest request;
};

/// The {@code visualizer} object of a client/state as the server reads it. @return 1 if read, 0 if the state has none, -1 if it is malformed (a protocol error): no integer
/// {@code rate_max} of at least 1, types that are no list of strings, the {@code spectrum} type without its object, a bin count below 1, an unknown scale, an
/// {@code f_min} that is negative or not below {@code f_max}
int vizParseRequest(const Json& state, VizRequest& out);

/// The configuration the server makes of a request: the types it can stream, at most {@link kVizMaxRate} frames a second ({@code 50 / ceil(50 / rate_max)}: a frame every
/// whole number of chunks), the spectrum if it has at most {@link kVizMaxBins} bins. @return false if nothing is left to stream
bool vizDeriveConfig(const VizRequest& asked, VizServerConfig& out);

/// The {@code visualizer} object of the {@code stream/start} of the server.
Json vizServerStreamObject(const VizServerConfig& config);

/// The bodies of the binary frames (the bytes after the type byte): the timestamp, then the data.
std::vector<uint8_t> vizLoudnessBody(int64_t ts, int level);
std::vector<uint8_t> vizFPeakBody(int64_t ts, int frequency, int amplitude);
std::vector<uint8_t> vizSpectrumBody(int64_t ts, const std::vector<uint16_t>& bins);
std::vector<uint8_t> vizPeakBody(int64_t ts, int strength);

/// What the display shows at one moment.
struct VizView {
    bool active = false;
    int loudness = -1;           // 0 (-60 dB or less) to 65535 (0 dB), -1 none yet
    std::vector<uint16_t> spectrum;  // empty none yet
    float peak = 0.f;            // the flash of the last peak, 0 to 1
    int fPeakHz = -1;
};

class VizStream {
public:
    static constexpr size_t kMaxBuffered = 256;
    static constexpr size_t kMaxBufferedValues = 4096;
    static constexpr int64_t kPeakFadeMicros = 250000;
    static constexpr int kMaxBins = 256;

    enum Result { Ok, Dropped, ProtocolError };

    void start(const VizConfig& config);
    void end();
    /// stream/clear for the role: frames from {@code from} on (all if !hasFrom) are dropped.
    void clear(bool hasFrom, int64_t from);
    bool active() const { return active_; }
    const VizConfig& config() const { return config_; }

    /// One binary message of the role: type (16 to 20) and the bytes after it. A message shorter than 9 bytes with its type byte is a protocol error.
    Result receive(uint8_t type, const uint8_t* body, size_t len, int64_t serverNow);

    /// Takes over the frames that are due and returns what is shown.
    VizView view(int64_t serverNow);
    size_t buffered() const { return buffer_.size(); }

private:
    struct Frame {
        uint8_t type;
        int64_t ts;
        uint16_t value;
        uint16_t freq;
        std::vector<uint16_t> bins;
    };
    void resetShown();

    bool active_ = false;
    VizConfig config_;
    std::vector<Frame> buffer_;
    size_t bufferedValues_ = 0;
    int loudness_ = -1;
    std::vector<uint16_t> spectrum_;
    int fPeakHz_ = -1;
    int peakStrength_ = 0;
    int64_t peakTs_ = 0;
};

}  // namespace sp
