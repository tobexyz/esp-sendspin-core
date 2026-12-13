// The player role of a client (Sendspin specification, "Player messages"): a speaker. The role answers the protocol (the hello with the formats and the
// buffer, the state with volume, mute, delay and the timing parameters, the commands, stream start/clear/end, the audio chunks); what happens to the audio
// is the sink's, which is the device (the ring buffer, the sync controller, the I2S driver). Plain C++, no hardware.
#pragma once
#include <cstddef>
#include <cstdint>
#include <deque>
#include <vector>

#include "flac.h"
#include "role.h"

namespace sp {

/// A PCM format (little-endian signed integers, interleaved).
struct PcmFormat {
    int sampleRate = 48000;
    int channels = 2;
    int bitDepth = 16;
    int frameBytes() const { return channels * bitDepth / 8; }
    bool operator==(const PcmFormat& o) const { return sampleRate == o.sampleRate && channels == o.channels && bitDepth == o.bitDepth; }
};

struct PlayerConfig {
    /// The formats this player takes, in priority order (the first is preferred). PCM only.
    std::vector<PcmFormat> formats = {{48000, 2, 16}, {44100, 2, 16}};
    /// {@code buffer_capacity}: the most bytes of audio chunks (header and payload) that may be outstanding.
    uint32_t bufferCapacity = 1024 * 1024;
    int volume = 50;      // 0 to 100
    bool muted = false;
    int outputDelayMs = 0;           // 0 to 5000
    int requiredLeadTimeMs = 100;    // what the device needs from a start trigger to the first sample (a measured value, told to the server)
    int minBufferMs = 250;           // the start value; it follows the arrival delays of the chunks
    /// Offer FLAC (16 bit, the rates and channels of {@code formats}) before PCM: the server then sends about half of the bytes.
    bool supportsFlac = false;
    bool supportsVolume = true;
    bool supportsMute = true;
    bool supportsSetOutputDelay = true;
};

/// The audio side of the device, called by the role.
class PlayerSink {
public:
    virtual ~PlayerSink() {}
    /// A stream starts (or its format changes): the format is one of the configured ones. @return false: the device cannot start it (the stream is dropped)
    virtual bool start(const PcmFormat& format) = 0;
    /// One chunk of whole frames with the server timestamp of its first sample. @return false: it was not taken (the buffer is full): counted as a drop
    virtual bool chunk(int64_t serverTimestampMicros, const uint8_t* pcm, size_t len) = 0;
    /// stream/clear: the buffered audio from this server timestamp on (all if !hasFrom) is discarded.
    virtual void clear(bool hasFrom, int64_t fromServerTimestampMicros) = 0;
    /// The stream ended (a pause or a stop, the loss of the activity, the end of the connection): the output goes quiet.
    virtual void end() = 0;
    virtual void setVolume(int percent) = 0;
    virtual void setMuted(bool muted) = 0;
    virtual void setOutputDelayMs(int ms) = 0;
};

/// The delays of the last chunks, to size {@code min_buffer_ms} from the upper tail of the distribution.
class ArrivalStats {
public:
    explicit ArrivalStats(size_t window = 500) : window_(window == 0 ? 1 : window) {}
    void add(int64_t delayMicros);
    size_t count() const { return delays_.size(); }
    /// The delay below which this fraction (0 to 1) of the window lies; 0 without samples.
    int64_t percentile(double fraction) const;

private:
    size_t window_;
    std::deque<int64_t> delays_;
};

class PlayerRole : public Role {
public:
    struct Stats {
        uint32_t chunks = 0;    // taken by the sink
        uint32_t dropped = 0;   // not wanted: outside a stream, not whole frames, no audio
        uint32_t overflow = 0;  // the sink had no room
        uint32_t decodeErrors = 0;  // FLAC chunks that did not decode (dropped)
        uint64_t bytes = 0;     // of audio, after the decoding
        uint64_t wireBytes = 0; // of audio chunks as they came (the payload)
    };

    PlayerRole(const PlayerConfig& config, PlayerSink& sink);

    const char* id() const override { return "player@v1"; }
    void bind(RoleContext* context) override { ctx_ = context; }
    void addHello(Json& hello) override;
    void addState(Json& state) override;
    bool takesBinary(int id) const override { return id == 4; }
    int onBinary(int id, const uint8_t* body, size_t len) override;
    int onStreamStart(const Json& payload, bool active) override;
    void onStreamClear(bool hasFrom, int64_t from) override;
    void onStreamEnd() override;
    void onCommand(const Json& command) override;
    void onActive(bool active) override;

    // the device changes its own values (the web page, a button): the sink is told and the state is sent again
    void setVolume(int percent);
    void setMuted(bool muted);
    void setOutputDelayMs(int ms);
    void setRequiredLeadTimeMs(int ms);

    int volume() const { return volume_; }
    bool muted() const { return muted_; }
    int outputDelayMs() const { return outputDelayMs_; }
    int requiredLeadTimeMs() const { return requiredLeadTimeMs_; }
    int minBufferMs() const { return minBufferMs_; }
    bool streaming() const { return streaming_; }
    const PcmFormat& format() const { return format_; }
    bool flac() const { return flac_; }
    const Stats& stats() const { return stats_; }

private:
    void stateChanged();
    void measure(int64_t timestamp, uint32_t sendAhead);

    PlayerConfig cfg_;
    PlayerSink& sink_;
    RoleContext* ctx_ = nullptr;
    int volume_;
    bool muted_;
    int outputDelayMs_;
    int requiredLeadTimeMs_;
    int minBufferMs_;
    bool streaming_ = false;
    PcmFormat format_;
    bool flac_ = false;           // the stream that runs is FLAC
    FlacDecoder decoder_;
    std::vector<int16_t> decoded_;
    Stats stats_;
    ArrivalStats arrival_;
    int sinceEvaluation_ = 0;
    int shiftEvaluations_ = 0;
    int shiftDirection_ = 0;
};

}  // namespace sp
