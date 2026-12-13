#include "role_player.h"

#include <algorithm>
#include <cmath>

#include "sp_base64.h"

namespace sp {

namespace {
const int kMaxDelayMs = 5000;
const int kEvaluateEvery = 50;     // chunks between two looks at the arrival delays
const int kShiftsNeeded = 3;       // looks in a row that want the same change before it is made

int clampInt(int v, int lo, int hi) { return v < lo ? lo : v > hi ? hi : v; }

int64_t beInt64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return (int64_t)v;
}

uint32_t beUint32(const uint8_t* p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
}  // namespace

void ArrivalStats::add(int64_t delayMicros) {
    delays_.push_back(delayMicros < 0 ? 0 : delayMicros);
    if (delays_.size() > window_) delays_.pop_front();
}

int64_t ArrivalStats::percentile(double fraction) const {
    if (delays_.empty()) return 0;
    std::vector<int64_t> sorted(delays_.begin(), delays_.end());
    std::sort(sorted.begin(), sorted.end());
    double f = fraction < 0 ? 0 : fraction > 1 ? 1 : fraction;
    size_t index = (size_t)std::ceil(f * (double)sorted.size() - 1e-9);
    if (index > 0) index--;
    if (index >= sorted.size()) index = sorted.size() - 1;
    return sorted[index];
}

PlayerRole::PlayerRole(const PlayerConfig& config, PlayerSink& sink)
    : cfg_(config),
      sink_(sink),
      volume_(clampInt(config.volume, 0, 100)),
      muted_(config.muted),
      outputDelayMs_(clampInt(config.outputDelayMs, 0, kMaxDelayMs)),
      requiredLeadTimeMs_(config.requiredLeadTimeMs < 0 ? 0 : config.requiredLeadTimeMs),
      minBufferMs_(clampInt(config.minBufferMs, 0, kMaxDelayMs)),
      arrival_(500) {
    if (cfg_.formats.empty()) cfg_.formats.push_back(PcmFormat());
    format_ = cfg_.formats[0];
}

void PlayerRole::addHello(Json& hello) {
    Json support = Json::object();
    Json formats = Json::array();
    auto add = [&](const char* codec, const PcmFormat& f) {
        Json o = Json::object();
        o.set("codec", Json::string(codec));
        o.set("channels", Json::integer(f.channels));
        o.set("sample_rate", Json::integer(f.sampleRate));
        o.set("bit_depth", Json::integer(f.bitDepth));
        formats.push(o);
    };
    if (cfg_.supportsFlac) {
        for (const PcmFormat& f : cfg_.formats)
            if (f.bitDepth == 16 && f.channels <= 2) add("flac", f);
    }
    for (const PcmFormat& f : cfg_.formats) add("pcm", f);
    support.set("supported_formats", formats);
    support.set("buffer_capacity", Json::integer(cfg_.bufferCapacity));
    hello.set("player@v1_support", support);
}

void PlayerRole::addState(Json& state) {
    Json p = Json::object();
    if (cfg_.supportsVolume) p.set("volume", Json::integer(volume_));
    if (cfg_.supportsMute) p.set("muted", Json::boolean(muted_));
    p.set("output_delay_ms", Json::integer(outputDelayMs_));
    p.set("required_lead_time_ms", Json::integer(requiredLeadTimeMs_));
    p.set("min_buffer_ms", Json::integer(minBufferMs_));
    Json commands = Json::array();
    if (cfg_.supportsVolume) commands.push(Json::string("volume"));
    if (cfg_.supportsMute) commands.push(Json::string("mute"));
    if (cfg_.supportsSetOutputDelay) commands.push(Json::string("set_output_delay"));
    p.set("supported_commands", commands);
    state.set("player", p);
}

void PlayerRole::stateChanged() {
    if (ctx_ != nullptr) ctx_->sendState();
}

int PlayerRole::onStreamStart(const Json& payload, bool active) {
    const Json* p = payload.get("player");
    if (p == nullptr) return 0;
    if (!p->isObject()) return -1;
    const Json* codec = p->get("codec");
    const Json* rate = p->get("sample_rate");
    const Json* channels = p->get("channels");
    const Json* depth = p->get("bit_depth");
    if (codec == nullptr || !codec->isString()) return -1;
    bool wantFlac = codec->asString() == "flac";
    if (!wantFlac && codec->asString() != "pcm") return -1;  // only what was offered may be selected
    if (wantFlac && !cfg_.supportsFlac) return -1;
    if (rate == nullptr || !rate->isInt() || channels == nullptr || !channels->isInt() || depth == nullptr || !depth->isInt()) return -1;
    PcmFormat f;
    f.sampleRate = (int)rate->asInt();
    f.channels = (int)channels->asInt();
    f.bitDepth = (int)depth->asInt();
    bool listed = false;
    for (const PcmFormat& ours : cfg_.formats) listed = listed || ours == f;
    if (!listed) return -1;  // "the format MUST be one the client listed"
    if (wantFlac) {
        // the codec header carries the "fLaC" marker and the STREAMINFO block; it must say the same as the format
        const Json* header = p->get("codec_header");
        std::vector<uint8_t> bytes;
        if (header == nullptr || !header->isString() || !base64Decode(header->asString(), bytes)) return -1;
        if (!decoder_.init(bytes.data(), bytes.size())) return -1;
        if (decoder_.info().sampleRate != f.sampleRate || decoder_.info().channels != f.channels || decoder_.info().bitsPerSample != f.bitDepth) return -1;
    }
    if (!active) return 1;
    flac_ = wantFlac;
    if (!sink_.start(f)) {
        streaming_ = false;
        return 1;
    }
    format_ = f;
    streaming_ = true;
    return 1;
}

int PlayerRole::onBinary(int id, const uint8_t* body, size_t len) {
    if (len < 12) return -1;  // "an audio chunk shorter than 13 bytes is a protocol error" (the type byte is not in body)
    if (!streaming_) {
        stats_.dropped++;
        return 0;
    }
    int64_t timestamp = beInt64(body);
    uint32_t sendAhead = beUint32(body + 8);
    const uint8_t* pcm = body + 12;
    size_t n = len - 12;
    stats_.wireBytes += n;
    if (flac_) {
        if (n == 0) {
            stats_.dropped++;
            return 0;
        }
        decoded_.clear();
        if (decoder_.decode(pcm, n, decoded_) < 0) {
            stats_.decodeErrors++;  // a chunk that does not decode is dropped (the sync controller closes the gap); the connection goes on
            return 0;
        }
        measure(timestamp, sendAhead);
        size_t bytes = decoded_.size() * sizeof(int16_t);
        if (!sink_.chunk(timestamp, (const uint8_t*)decoded_.data(), bytes)) {
            stats_.overflow++;
            return 0;
        }
        stats_.chunks++;
        stats_.bytes += bytes;
        return 1;
    }
    int frame = format_.frameBytes();
    if (n == 0 || frame <= 0 || n % (size_t)frame != 0) {
        stats_.dropped++;
        return 0;
    }
    measure(timestamp, sendAhead);
    if (!sink_.chunk(timestamp, pcm, n)) {
        stats_.overflow++;
        return 0;
    }
    stats_.chunks++;
    stats_.bytes += n;
    return 1;
}

void PlayerRole::measure(int64_t timestamp, uint32_t sendAhead) {
    if (ctx_ == nullptr || !ctx_->hasClock()) return;
    // the delay of a chunk: its arrival minus the local time of its transmission (timestamp minus send_ahead, mapped by the time filter)
    int64_t delay = ctx_->localNowMicros() - ctx_->localTimeOfServer(timestamp - (int64_t)sendAhead);
    arrival_.add(delay);
    if (++sinceEvaluation_ < kEvaluateEvery) return;
    sinceEvaluation_ = 0;
    int target = clampInt((int)((arrival_.percentile(0.99) + 999) / 1000), 0, kMaxDelayMs);
    int threshold = std::max(20, minBufferMs_ / 4);
    int difference = target - minBufferMs_;
    int direction = difference > threshold ? 1 : difference < -threshold ? -1 : 0;
    if (direction == 0 || direction != shiftDirection_) {
        shiftDirection_ = direction;
        shiftEvaluations_ = direction == 0 ? 0 : 1;
    } else {
        shiftEvaluations_++;
    }
    if (shiftEvaluations_ >= kShiftsNeeded) {  // sustained: told to the server
        minBufferMs_ = target;
        shiftEvaluations_ = 0;
        shiftDirection_ = 0;
        stateChanged();
    }
}

void PlayerRole::onStreamClear(bool hasFrom, int64_t from) { sink_.clear(hasFrom, from); }

void PlayerRole::onStreamEnd() {
    if (!streaming_) return;
    streaming_ = false;
    sink_.end();
}

void PlayerRole::onActive(bool active) {
    if (!active) onStreamEnd();
}

void PlayerRole::onCommand(const Json& command) {
    const Json* name = command.get("command");
    if (name == nullptr || !name->isString()) return;
    const std::string& c = name->asString();
    if (c == "volume" && cfg_.supportsVolume) {
        const Json* v = command.get("volume");
        if (v != nullptr && v->isInt() && v->asInt() >= 0 && v->asInt() <= 100) setVolume((int)v->asInt());
    } else if (c == "mute" && cfg_.supportsMute) {
        const Json* m = command.get("mute");
        if (m != nullptr && m->isBool()) setMuted(m->asBool());
    } else if (c == "set_output_delay" && cfg_.supportsSetOutputDelay) {
        const Json* d = command.get("output_delay_ms");
        if (d != nullptr && d->isInt() && d->asInt() >= 0 && d->asInt() <= kMaxDelayMs) setOutputDelayMs((int)d->asInt());
    }
    // 'set_multichannel_group' and unknown commands are not offered: ignored
}

void PlayerRole::setVolume(int percent) {
    int v = clampInt(percent, 0, 100);
    if (v == volume_) return;
    volume_ = v;
    sink_.setVolume(v);
    stateChanged();
}

void PlayerRole::setMuted(bool muted) {
    if (muted == muted_) return;
    muted_ = muted;
    sink_.setMuted(muted);
    stateChanged();
}

void PlayerRole::setOutputDelayMs(int ms) {
    int d = clampInt(ms, 0, kMaxDelayMs);
    if (d == outputDelayMs_) return;
    outputDelayMs_ = d;
    sink_.setOutputDelayMs(d);
    stateChanged();
}

void PlayerRole::setRequiredLeadTimeMs(int ms) {
    int v = ms < 0 ? 0 : ms;
    if (v == requiredLeadTimeMs_) return;
    requiredLeadTimeMs_ = v;
    stateChanged();
}

}  // namespace sp
