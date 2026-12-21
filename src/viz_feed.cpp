#include "viz_feed.h"

#include <algorithm>

namespace sp {

namespace {
const int64_t kLoudnessMinWindowMicros = 40000;
}

void VizFeed::stop() {
    streaming_ = false;
    queue_.clear();
    clearPending_ = false;
}

void VizFeed::audioJumped() {
    if (!streaming_) return;
    queue_.clear();
    clearPending_ = true;
    lastTs_ = INT64_MIN;
}

void VizFeed::pump(VizOut& out, bool playing) {
    if (!out.active()) {
        stop();  // a connection that has no role: nothing is sent into it
        return;
    }
    const VizClientState& st = out.state();
    VizServerConfig wanted;
    bool have = playing && st.known && st.available && vizDeriveConfig(st.request, wanted);
    if (streaming_) {
        if (!have) {
            out.end();
            stop();
            return;
        }
        if (clearPending_) {
            out.clear();
            clearPending_ = false;
        }
        if (!(wanted == config_)) {
            if (out.start(wanted)) {
                config_ = wanted;
                periodChunks_ = std::max(1, kVizMaxRate / std::max(1, wanted.rateMax));
            }
        }
    } else if (have) {
        if (out.start(wanted)) {
            streaming_ = true;
            config_ = wanted;
            periodChunks_ = std::max(1, kVizMaxRate / std::max(1, wanted.rateMax));
            chunkCount_ = 0;
            lastTs_ = INT64_MIN;
            queue_.clear();
            clearPending_ = false;
        }
    }
    while (!queue_.empty()) {
        Frame& f = queue_.front();
        if (out.send(f.type, f.ts, f.body)) sent_++;
        else dropped_++;  // past, or the buffer of the client is full: a frame is expendable
        queue_.pop_front();
    }
}

void VizFeed::push(uint8_t type, int64_t ts, std::vector<uint8_t> body) {
    if (queue_.size() >= kQueueLimit) {
        dropped_++;
        return;
    }
    queue_.push_back({type, ts, std::move(body)});
}

void VizFeed::frames(VizAnalyzer& an) {
    if (!streaming_ || !an.ready()) return;
    const VizServerConfig& c = config_;
    bool due = (++chunkCount_ % periodChunks_) == 0;
    // (time, kind): 0 loudness, 1 f_peak, 2 spectrum, 3 peak
    struct Entry {
        int64_t ts;
        int kind;
    };
    Entry order[4];
    int n = 0;
    int64_t window = std::max(kLoudnessMinWindowMicros, (int64_t)(1000000 / std::max(1, c.rateMax)));
    int64_t spectrumTs = an.centerMicros(an.spectrumWindowMicros());
    if (due && c.loudness) order[n++] = {an.centerMicros(window), 0};
    if (due && c.fPeak) order[n++] = {spectrumTs, 1};
    if (due && c.spectrum) order[n++] = {spectrumTs, 2};
    int strength = c.peak ? an.peakStrength() : 0;
    if (strength > 0) order[n++] = {an.centerMicros(kLoudnessMinWindowMicros), 3};
    // in the order of their times: the specification asks for it (a stable sort: equal times keep their order)
    for (int i = 1; i < n; i++) {
        Entry e = order[i];
        int j = i - 1;
        while (j >= 0 && order[j].ts > e.ts) {
            order[j + 1] = order[j];
            j--;
        }
        order[j + 1] = e;
    }
    std::vector<uint16_t> bins;
    for (int i = 0; i < n; i++) {
        int64_t ts = std::max(order[i].ts, lastTs_);  // never before a frame that went out (a long window of the loudness)
        switch (order[i].kind) {
            case 0:
                push(kVizLoudness, ts, vizLoudnessBody(ts, VizAnalyzer::level(an.loudnessDb(window))));
                break;
            case 1: {
                VizAnalyzer::FPeak p = an.fPeak();
                push(kVizFPeak, ts, vizFPeakBody(ts, p.frequency, p.level));
                break;
            }
            case 2:
                an.spectrum(c.bins, c.scale, c.fMin, c.fMax, bins);
                push(kVizSpectrum, ts, vizSpectrumBody(ts, bins));
                break;
            default:
                push(kVizPeak, ts, vizPeakBody(ts, strength));
                break;
        }
        lastTs_ = ts;
    }
}

}  // namespace sp
