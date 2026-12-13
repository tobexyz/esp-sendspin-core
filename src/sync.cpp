#include "sync.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>

namespace sp {

// ---- the ring

bool PcmRing::write(const uint8_t* data, size_t n) {
    if (n > cap_ - size_) return false;
    size_t tail = (head_ + size_) % cap_;
    size_t first = std::min(n, cap_ - tail);
    memcpy(mem_ + tail, data, first);
    if (n > first) memcpy(mem_, data + first, n - first);
    size_ += n;
    return true;
}

size_t PcmRing::read(uint8_t* out, size_t n) {
    n = std::min(n, size_);
    size_t first = std::min(n, cap_ - head_);
    memcpy(out, mem_ + head_, first);
    if (n > first) memcpy(out + first, mem_, n - first);
    head_ = (head_ + n) % cap_;
    size_ -= n;
    return n;
}

void PcmRing::discardFront(size_t n) {
    n = std::min(n, size_);
    head_ = (head_ + n) % cap_;
    size_ -= n;
}

void PcmRing::discardBack(size_t n) { size_ -= std::min(n, size_); }

// ---- the controller

SyncController::SyncController(uint8_t* ringMemory, size_t ringBytes, const SyncConfig& config) : ring_(ringMemory, ringBytes), cfg_(config) {}

void SyncController::begin(const PcmFormat& format) {
    format_ = format;
    ring_.clear();
    chunks_.clear();
    credit_ = 0;
    state_ = Waiting;
    reserve(256);
}

void SyncController::reserve(size_t maxBlockFrames) {
    scratch_.assign(((size_t)cfg_.windowFrames + 2) * (size_t)format_.channels, 0);
    (void)maxBlockFrames;
}

bool SyncController::push(int64_t ts, const uint8_t* pcm, size_t len) {
    size_t frameBytes = (size_t)format_.frameBytes();
    if (state_ == Idle || frameBytes == 0 || len == 0 || len % frameBytes != 0) return false;
    if (!ring_.write(pcm, len)) {
        stats_.overflow++;
        return false;
    }
    chunks_.push_back(Chunk{ts, (uint32_t)(len / frameBytes), 0});
    return true;
}

void SyncController::clear(bool hasFrom, int64_t from) {
    if (state_ == Idle) return;
    if (!hasFrom) {
        ring_.clear();
        chunks_.clear();
        state_ = Waiting;  // the first audio after a clear may have an earlier timestamp: the output is synchronized again
        credit_ = 0;
        return;
    }
    size_t frameBytes = (size_t)format_.frameBytes();
    while (!chunks_.empty() && chunks_.back().ts >= from && chunks_.back().consumed == 0) {
        ring_.discardBack((size_t)chunks_.back().frames * frameBytes);
        chunks_.pop_back();
    }
}

void SyncController::end() {
    ring_.clear();
    chunks_.clear();
    state_ = Idle;
    credit_ = 0;
}

size_t SyncController::queuedFrames() const {
    size_t n = 0;
    for (const Chunk& c : chunks_) n += c.frames - c.consumed;
    return n;
}

int64_t SyncController::headTimestamp() const {
    const Chunk& c = chunks_.front();
    return c.ts + framesToMicros((int64_t)c.consumed);
}

/// Takes up to {@code frames} frames from the queue (into dst unless it is null). @return the frames taken
size_t SyncController::readFrames(int16_t* dst, size_t frames) {
    size_t frameBytes = (size_t)format_.frameBytes();
    size_t done = 0;
    while (done < frames && !chunks_.empty()) {
        Chunk& c = chunks_.front();
        size_t n = std::min(frames - done, (size_t)(c.frames - c.consumed));
        if (dst != nullptr) {
            ring_.read((uint8_t*)(dst + done * (size_t)format_.channels), n * frameBytes);
        } else {
            ring_.discardFront(n * frameBytes);
        }
        c.consumed += (uint32_t)n;
        done += n;
        if (c.consumed >= c.frames) chunks_.pop_front();
    }
    return done;
}

size_t SyncController::dropFrames(size_t frames) { return readFrames(nullptr, frames); }

void SyncController::silence(int16_t* out, size_t from, size_t count) const {
    memset(out + from * (size_t)format_.channels, 0, count * (size_t)format_.channels * sizeof(int16_t));
}

/// A window of {@code outFrames} output frames made from {@code inFrames} input frames (one more: a frame dropped; one less: a frame inserted) by linear
/// interpolation, the ends aligned: the speed changes a little over the window and nothing clicks. The input is in the scratch buffer, the output in out.
void SyncController::stretch(int16_t* out, size_t outFrames, size_t inFrames) {
    const size_t C = (size_t)format_.channels;
    for (size_t i = 0; i < outFrames; i++) {
        double pos = outFrames > 1 ? (double)i * (double)(inFrames - 1) / (double)(outFrames - 1) : 0.0;
        size_t a = (size_t)pos;
        size_t b = std::min(a + 1, inFrames - 1);
        double f = pos - (double)a;
        for (size_t c = 0; c < C; c++) {
            double v = (double)scratch_[a * C + c] * (1.0 - f) + (double)scratch_[b * C + c] * f;
            out[i * C + c] = (int16_t)(v >= 0 ? v + 0.5 : v - 0.5);
        }
    }
}

/// Brings the head of the queue and the output together at once: silence until the audio is due, or the late frames dropped. @return false: nothing to play in
/// this block (the rest of it is silence)
bool SyncController::anchor(int16_t* out, size_t frames, size_t& outPos, int64_t want0) {
    while (true) {
        if (chunks_.empty()) {
            silence(out, outPos, frames - outPos);
            outPos = frames;
            return false;
        }
        int64_t err = (want0 + framesToMicros((int64_t)outPos)) - headTimestamp();
        int64_t ef = microsToFrames(err);
        stats_.errorMicros = err;
        if (ef < 0) {  // the audio is in the future: silence until it is due
            size_t gap = std::min((size_t)(-ef), frames - outPos);
            silence(out, outPos, gap);
            outPos += gap;
            if (outPos >= frames) return false;
            state_ = Playing;
            return true;
        }
        if (ef > 0) {  // the audio is late: the frames whose time has passed are dropped
            size_t dropped = dropFrames((size_t)ef);
            stats_.lateDropped += dropped;
            if (dropped < (size_t)ef) continue;  // the queue is empty
        }
        state_ = Playing;
        return true;
    }
}

void SyncController::render(int16_t* out, size_t frames, int64_t want0) {
    const size_t C = (size_t)format_.channels;
    if (state_ == Idle || frames == 0) {
        silence(out, 0, frames);
        return;
    }
    size_t outPos = 0;
    if (state_ == Playing && chunks_.empty()) {
        stats_.underruns++;
        state_ = Waiting;
    }
    if (state_ == Playing) {
        int64_t err = want0 - headTimestamp();
        stats_.errorMicros = err;
        if (std::llabs(err) > cfg_.resyncMicros) {
            stats_.resyncs++;
            state_ = Waiting;
        }
    }
    if (state_ == Waiting) {
        if (!anchor(out, frames, outPos, want0)) return;
    }
    // the soft correction of this block
    size_t n = frames - outPos;
    credit_ = std::min(credit_ + (double)n * cfg_.maxDeviation, 2.0);
    int64_t err = (want0 + framesToMicros((int64_t)outPos)) - headTimestamp();
    stats_.errorMicros = err;
    int corrections = 0;  // > 0: windows that drop a frame (the audio is late), < 0: windows that insert one
    if (std::llabs(err) > cfg_.toleranceMicros) {
        size_t wanted = (size_t)std::llabs(microsToFrames(err));
        size_t allowed = std::min((size_t)credit_, n / (size_t)cfg_.windowFrames);
        size_t k = std::min(wanted, allowed);
        corrections = err > 0 ? (int)k : -(int)k;
        credit_ -= (double)k;
    }
    size_t windows = (size_t)std::abs(corrections);
    size_t W = (size_t)cfg_.windowFrames;
    while (outPos < frames) {
        size_t remaining = frames - outPos;
        size_t straight = windows > 0 ? (remaining - windows * W) / (windows + 1) : remaining;
        if (straight > 0) {
            size_t got = readFrames(out + outPos * C, straight);
            outPos += got;
            if (got < straight) {  // the queue ran dry
                stats_.underruns++;
                state_ = Waiting;
                silence(out, outPos, frames - outPos);
                return;
            }
        }
        if (windows > 0) {
            size_t in = corrections > 0 ? W + 1 : W - 1;
            size_t got = readFrames(scratch_.data(), in);
            if (got < in) {  // not enough for the window: what there is, then silence
                memcpy(out + outPos * C, scratch_.data(), got * C * sizeof(int16_t));
                outPos += got;
                stats_.underruns++;
                state_ = Waiting;
                silence(out, outPos, frames - outPos);
                return;
            }
            stretch(out + outPos * C, W, in);
            outPos += W;
            if (corrections > 0) stats_.softDropped++;
            else stats_.softInserted++;
            windows--;
        }
    }
}

}  // namespace sp
