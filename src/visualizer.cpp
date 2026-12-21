#include "visualizer.h"

#include <algorithm>

namespace sp {

Json vizStateObject(const VizRequest& r) {
    Json types = Json::array();
    if (r.loudness) types.push(Json::string("loudness"));
    if (r.fPeak) types.push(Json::string("f_peak"));
    if (r.spectrum) types.push(Json::string("spectrum"));
    if (r.peak) types.push(Json::string("peak"));
    Json o = Json::object();
    o.set("types", types);
    o.set("rate_max", Json::integer(r.rateMax));
    if (r.spectrum) {
        Json s = Json::object();
        s.set("n_disp_bins", Json::integer(r.bins));
        s.set("scale", Json::string(r.scale));
        s.set("f_min", Json::integer(r.fMin));
        s.set("f_max", Json::integer(r.fMax));
        o.set("spectrum", s);
    }
    return o;
}

static bool intIn(const Json* v, int64_t lo, int64_t hi, int64_t& out) {
    if (v == nullptr || !v->isInt() || v->asInt() < lo || v->asInt() > hi) return false;
    out = v->asInt();
    return true;
}

int vizParseStreamStart(const Json& payload, VizConfig& out) {
    const Json* o = payload.get("visualizer");
    if (o == nullptr) return 0;
    if (!o->isObject()) return -1;
    const Json* types = o->get("types");
    if (types == nullptr || !types->isArray() || types->size() > 32) return -1;
    VizConfig c;
    for (size_t i = 0; i < types->size(); i++) {
        if (!types->at(i).isString()) return -1;
        const std::string& t = types->at(i).asString();
        if (t == "loudness") c.loudness = true;
        else if (t == "beat") c.beat = true;
        else if (t == "f_peak") c.fPeak = true;
        else if (t == "spectrum") c.spectrum = true;
        else if (t == "peak") c.peak = true;  // other types are not ours and are ignored
    }
    int64_t v;
    if (!intIn(o->get("rate_max"), 1, 1000000, v)) return -1;
    c.rateMax = (int)v;
    if (c.spectrum) {
        const Json* s = o->get("spectrum");
        if (s == nullptr || !s->isObject()) return -1;
        if (!intIn(s->get("n_disp_bins"), 1, VizStream::kMaxBins, v)) return -1;
        c.bins = (int)v;
        const Json* scale = s->get("scale");
        if (scale == nullptr || !scale->isString()) return -1;
        c.scale = scale->asString();
        if (c.scale != "mel" && c.scale != "log" && c.scale != "lin") return -1;
        if (!intIn(s->get("f_min"), 0, 1000000, v)) return -1;
        c.fMin = (int)v;
        if (!intIn(s->get("f_max"), 0, 1000000, v)) return -1;
        c.fMax = (int)v;
    }
    out = c;
    return 1;
}

int vizParseRequest(const Json& state, VizRequest& out) {
    const Json* o = state.get("visualizer");
    if (o == nullptr) return 0;
    if (!o->isObject()) return -1;
    const Json* types = o->get("types");
    if (types == nullptr || !types->isArray() || types->size() > 32) return -1;
    VizRequest r;
    r.loudness = r.spectrum = r.peak = r.fPeak = false;
    for (size_t i = 0; i < types->size(); i++) {
        if (!types->at(i).isString()) return -1;
        const std::string& t = types->at(i).asString();
        if (t == "loudness") r.loudness = true;
        else if (t == "f_peak") r.fPeak = true;
        else if (t == "spectrum") r.spectrum = true;
        else if (t == "peak") r.peak = true;  // beat and the types that are not known are left out: a server ignores them
    }
    int64_t v;
    if (!intIn(o->get("rate_max"), 1, 1000000, v)) return -1;
    r.rateMax = (int)v;
    const Json* s = o->get("spectrum");
    if (s != nullptr) {
        if (!s->isObject()) return -1;
        if (!intIn(s->get("n_disp_bins"), 1, 0x7FFFFFFF, v)) return -1;
        r.bins = (int)v;
        const Json* scale = s->get("scale");
        if (scale == nullptr || !scale->isString() || scale->asString().size() > 8) return -1;
        r.scale = scale->asString();
        if (r.scale != "mel" && r.scale != "log" && r.scale != "lin") return -1;
        if (!intIn(s->get("f_min"), 0, 1000000, v)) return -1;
        r.fMin = (int)v;
        if (!intIn(s->get("f_max"), 0, 1000000, v)) return -1;
        r.fMax = (int)v;
        if (r.fMin >= r.fMax) return -1;
    } else if (r.spectrum) {
        return -1;  // the type needs its configuration
    }
    out = r;
    return 1;
}

bool vizDeriveConfig(const VizRequest& asked, VizServerConfig& out) {
    VizServerConfig c;
    c.loudness = asked.loudness;
    c.fPeak = asked.fPeak;
    c.peak = asked.peak;
    if (asked.spectrum && asked.bins >= 1 && asked.bins <= kVizMaxBins) {  // a spectrum that is too fine is left out, as the specification says
        c.spectrum = true;
        c.bins = asked.bins;
        c.scale = asked.scale;
        c.fMin = asked.fMin;
        c.fMax = asked.fMax;
    }
    if (!c.any()) return false;
    int rate = asked.rateMax < 1 ? 1 : asked.rateMax;
    int period = (kVizMaxRate + rate - 1) / rate;
    c.rateMax = kVizMaxRate / period;
    out = c;
    return true;
}

Json vizServerStreamObject(const VizServerConfig& c) {
    Json types = Json::array();
    if (c.loudness) types.push(Json::string("loudness"));
    if (c.fPeak) types.push(Json::string("f_peak"));
    if (c.spectrum) types.push(Json::string("spectrum"));
    if (c.peak) types.push(Json::string("peak"));
    Json o = Json::object();
    o.set("types", types);
    o.set("rate_max", Json::integer(c.rateMax));
    if (c.spectrum) {
        Json s = Json::object();
        s.set("n_disp_bins", Json::integer(c.bins));
        s.set("scale", Json::string(c.scale));
        s.set("f_min", Json::integer(c.fMin));
        s.set("f_max", Json::integer(c.fMax));
        o.set("spectrum", s);
    }
    return o;
}

namespace {
void putBe(std::vector<uint8_t>& out, uint64_t v, int bytes) {
    for (int i = bytes - 1; i >= 0; i--) out.push_back((uint8_t)(v >> (8 * i)));
}
}  // namespace

std::vector<uint8_t> vizLoudnessBody(int64_t ts, int level) {
    std::vector<uint8_t> b;
    putBe(b, (uint64_t)ts, 8);
    putBe(b, (uint16_t)level, 2);
    return b;
}

std::vector<uint8_t> vizFPeakBody(int64_t ts, int frequency, int amplitude) {
    std::vector<uint8_t> b;
    putBe(b, (uint64_t)ts, 8);
    putBe(b, (uint16_t)frequency, 2);
    putBe(b, (uint16_t)amplitude, 2);
    return b;
}

std::vector<uint8_t> vizSpectrumBody(int64_t ts, const std::vector<uint16_t>& bins) {
    std::vector<uint8_t> b;
    putBe(b, (uint64_t)ts, 8);
    for (uint16_t v : bins) putBe(b, v, 2);
    return b;
}

std::vector<uint8_t> vizPeakBody(int64_t ts, int strength) {
    std::vector<uint8_t> b;
    putBe(b, (uint64_t)ts, 8);
    b.push_back((uint8_t)(strength < 0 ? 0 : strength > 255 ? 255 : strength));
    return b;
}

void VizStream::resetShown() {
    loudness_ = -1;
    spectrum_.clear();
    fPeakHz_ = -1;
    peakStrength_ = 0;
}

void VizStream::start(const VizConfig& config) {
    config_ = config;
    active_ = true;
    buffer_.clear();
    bufferedValues_ = 0;
    resetShown();
}

void VizStream::end() {
    active_ = false;
    buffer_.clear();
    bufferedValues_ = 0;
    resetShown();
}

void VizStream::clear(bool hasFrom, int64_t from) {
    if (!hasFrom) {
        buffer_.clear();
        bufferedValues_ = 0;
        resetShown();
        return;
    }
    while (!buffer_.empty() && buffer_.back().ts >= from) {
        bufferedValues_ -= buffer_.back().bins.size();
        buffer_.pop_back();
    }
}

static int64_t be64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return (int64_t)v;
}

VizStream::Result VizStream::receive(uint8_t type, const uint8_t* body, size_t len, int64_t serverNow) {
    if (!active_ || type < kVizLoudness || type > kVizPeak) return Dropped;
    if (len < 8) return ProtocolError;  // the specification: a message shorter than 9 bytes ends the connection
    bool wanted = (type == kVizLoudness && config_.loudness) || (type == kVizFPeak && config_.fPeak) || (type == kVizSpectrum && config_.spectrum) ||
                  (type == kVizPeak && config_.peak) || (type == kVizBeat && config_.beat);
    if (!wanted) return Dropped;
    Frame f;
    f.type = type;
    f.ts = be64(body);
    f.value = 0;
    f.freq = 0;
    const uint8_t* d = body + 8;
    size_t n = len - 8;
    switch (type) {
        case kVizLoudness:
            if (n != 2) return Dropped;
            f.value = (uint16_t)(d[0] << 8 | d[1]);
            break;
        case kVizFPeak:
            if (n != 4) return Dropped;
            f.freq = (uint16_t)(d[0] << 8 | d[1]);
            f.value = (uint16_t)(d[2] << 8 | d[3]);
            break;
        case kVizSpectrum:
            if (config_.bins <= 0 || n != (size_t)config_.bins * 2) return Dropped;
            f.bins.resize(config_.bins);
            for (int i = 0; i < config_.bins; i++) f.bins[i] = (uint16_t)(d[2 * i] << 8 | d[2 * i + 1]);
            break;
        case kVizPeak:
            if (n != 1) return Dropped;
            f.value = d[0];
            break;
        default:
            return Dropped;  // beat is not drawn
    }
    if (f.ts < serverNow) return Dropped;  // its time has passed
    size_t at = buffer_.size();
    while (at > 0 && buffer_[at - 1].ts > f.ts) at--;
    bufferedValues_ += f.bins.size();
    buffer_.insert(buffer_.begin() + at, std::move(f));
    while (buffer_.size() > kMaxBuffered || bufferedValues_ > kMaxBufferedValues) {
        bufferedValues_ -= buffer_.back().bins.size();
        buffer_.pop_back();  // the far ones go
    }
    return Ok;
}

VizView VizStream::view(int64_t serverNow) {
    VizView v;
    if (!active_) return v;
    size_t take = 0;
    while (take < buffer_.size() && buffer_[take].ts <= serverNow) {
        Frame& f = buffer_[take];
        bufferedValues_ -= f.bins.size();
        switch (f.type) {
            case kVizLoudness: loudness_ = f.value; break;
            case kVizFPeak: fPeakHz_ = f.freq; break;
            case kVizSpectrum: spectrum_.swap(f.bins); break;
            case kVizPeak:
                peakStrength_ = f.value;
                peakTs_ = f.ts;
                break;
            default: break;
        }
        take++;
    }
    buffer_.erase(buffer_.begin(), buffer_.begin() + take);
    v.active = true;
    v.loudness = loudness_;
    v.spectrum = spectrum_;
    v.fPeakHz = fPeakHz_;
    if (peakStrength_ > 0 && serverNow >= peakTs_ && serverNow - peakTs_ < kPeakFadeMicros) {
        v.peak = peakStrength_ / 255.f * (1.f - (float)(serverNow - peakTs_) / (float)kPeakFadeMicros);
    }
    return v;
}

}  // namespace sp
