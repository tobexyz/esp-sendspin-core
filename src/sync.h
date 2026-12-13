// The sync controller of a player: the audio of the chunks is put out so that every frame leaves the DAC at the time its server timestamp says (the
// specification's "Playback synchronization": within +-1 ms in the steady state, no more than 0.5 % speed deviation over 150 ms, corrections that are not
// audible, late audio dropped, a one-shot resynchronization outside the steady state). Plain C++ with no hardware: the device gives it the ring buffer memory
// (in PSRAM) and, for every block the DAC will ask for, the server time at which the first frame of the block must leave the DAC.
//
// Not thread safe: the network side (push, clear, end, begin) and the audio side (render) must not run at the same time (the device holds a mutex).
#pragma once
#include <cstddef>
#include <cstdint>
#include <deque>
#include <vector>

#include "role_player.h"

namespace sp {

/// A ring of bytes in memory that the owner provides.
class PcmRing {
public:
    PcmRing(uint8_t* memory, size_t capacity) : mem_(memory), cap_(capacity), head_(0), size_(0) {}
    size_t capacity() const { return cap_; }
    size_t size() const { return size_; }
    size_t free() const { return cap_ - size_; }
    /// All or nothing.
    bool write(const uint8_t* data, size_t n);
    /// Copies and consumes up to n bytes. @return the bytes read
    size_t read(uint8_t* out, size_t n);
    void discardFront(size_t n);
    void discardBack(size_t n);
    void clear() { head_ = size_ = 0; }

private:
    uint8_t* mem_;
    size_t cap_;
    size_t head_;
    size_t size_;
};

struct SyncConfig {
    /// Inside this error nothing is corrected (microseconds). The specification asks for +-1 ms and aims at +-0.5 ms.
    int64_t toleranceMicros = 300;
    /// Beyond this error the output is not corrected softly but synchronized at once.
    int64_t resyncMicros = 20000;
    /// The most speed deviation the soft corrections use (0.005 is 0.5 %).
    double maxDeviation = 0.005;
    /// A soft correction is spread over this many frames (one frame is inserted or dropped by a slight change of speed over the window: no click).
    int windowFrames = 64;
};

class SyncController {
public:
    struct Stats {
        uint32_t softInserted = 0;  // corrections: a frame more
        uint32_t softDropped = 0;   // corrections: a frame less
        uint32_t resyncs = 0;       // the output was synchronized at once while it played
        uint32_t underruns = 0;     // no audio when the DAC asked
        uint32_t overflow = 0;      // a chunk did not fit into the ring
        uint64_t lateDropped = 0;   // frames that were dropped because their time had passed
        int64_t errorMicros = 0;    // the last measured error: positive, the audio is late
    };

    SyncController(uint8_t* ringMemory, size_t ringBytes, const SyncConfig& config = SyncConfig());

    /// A stream starts (or its format changes): the queue is emptied, the output is silent until the first audio is due.
    void begin(const PcmFormat& format);
    /// Reserves the working memory for blocks of up to this many frames (so that no allocation happens on the audio path).
    void reserve(size_t maxBlockFrames);
    /// One chunk of whole frames. @return false: it was not taken (no stream, not whole frames, the ring is full)
    bool push(int64_t serverTimestampMicros, const uint8_t* pcm, size_t len);
    /// stream/clear: all queued audio is dropped (and the output is synchronized again at the next audio), or only the chunks from this timestamp on.
    void clear(bool hasFrom, int64_t fromServerTimestampMicros);
    /// The stream ended: the queue is emptied and the output is silent.
    void end();

    /// Makes the next block for the DAC: {@code frames} frames, interleaved 16 bit. {@code serverTimeOfFirstFrame} is the time of the server's clock at
    /// which the first of them must leave the DAC (the local time it leaves at, mapped by the time filter, plus the output delay).
    void render(int16_t* out, size_t frames, int64_t serverTimeOfFirstFrame);

    size_t queuedFrames() const;
    const Stats& stats() const { return stats_; }
    bool playing() const { return state_ == Playing; }

private:
    enum State { Idle, Waiting, Playing };
    struct Chunk {
        int64_t ts;
        uint32_t frames;
        uint32_t consumed;
    };

    int64_t headTimestamp() const;
    size_t readFrames(int16_t* dst, size_t frames);
    size_t dropFrames(size_t frames);
    bool anchor(int16_t* out, size_t frames, size_t& outPos, int64_t want0);
    void silence(int16_t* out, size_t from, size_t count) const;
    void stretch(int16_t* out, size_t outFrames, size_t inFrames);
    int64_t framesToMicros(int64_t frames) const { return frames * 1000000LL / format_.sampleRate; }
    int64_t microsToFrames(int64_t micros) const { return micros * format_.sampleRate / 1000000LL; }

    PcmRing ring_;
    SyncConfig cfg_;
    PcmFormat format_;
    State state_ = Idle;
    std::deque<Chunk> chunks_;
    std::vector<int16_t> scratch_;
    double credit_ = 0;  // the corrections the speed cap allows, not used yet
    Stats stats_;
};

}  // namespace sp
