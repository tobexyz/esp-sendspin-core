#include "session.h"

#include <cstring>

#include "base64.h"
#include "json.h"

namespace sp {

namespace {
const int kJsonId = 0;
const int kFragmentId = 1;
const size_t kMaxInit = 1024;
const size_t kMaxJson = 16384;
const size_t kMaxFragmented = 16384;
const int64_t kHandshakeLimit = 30000000;     // 30 s for the opening exchange
const int64_t kIdleLimit = 20000000;          // 20 s without a word from the server (the clock answers every 3 s)
const int kBurstSize = 8;
const int64_t kBurstTimeout = 2000000;
const int64_t kBurstInterval = 3000000;
const char kSuite[] = "25519_ChaChaPoly_SHA256";

Json message(const char* type, const Json& payload) {
    Json m = Json::object();
    m.set("type", Json::string(type));
    m.set("payload", payload);
    return m;
}
}  // namespace

Session::Session(const SessionConfig& config, SessionHooks& hooks)
    : cfg_(config),
      hooks_(hooks),
      phase_(Idle),
      roleActive_(false),
      playback_(false),
      stateSent_(false),
      frames_(0),
      lastRx_(0),
      startedAt_(0),
      fragType_(-1),
      fragDiscard_(false),
      burstSent_(0),
      burstT1_(0),
      burstSentAt_(0),
      burstNextAt_(0) {
    memset(serverStatic_, 0, sizeof(serverStatic_));
}

void Session::close(const char* reason) {
    if (phase_ == Closed) return;
    phase_ = Closed;
    closeReason_ = reason;
    roleActive_ = false;
    playback_ = false;
    viz_.end();
    transport_.wipe();
    noise_.reset();
}

void Session::onDisconnected() { close("disconnected"); }

void Session::start() {
    startedAt_ = lastRx_ = hooks_.nowMicros();
    Json p = Json::object();
    p.set("client_id", Json::string(base64UrlEncode(cfg_.staticPublic, 32)));
    p.set("version", Json::integer(1));
    p.set("suite", Json::string(kSuite));
    clientInit_ = message("client/init", p).dump();
    phase_ = WaitServerInit;
    hooks_.sendText(clientInit_);
}

void Session::sendMessage(int id, const uint8_t* body, size_t len) {
    std::vector<uint8_t> plain(len + 1);
    plain[0] = (uint8_t)id;
    if (len) memcpy(plain.data() + 1, body, len);
    std::vector<uint8_t> ct = transport_.encrypt(plain.data(), plain.size());
    if (ct.empty()) {
        close("encryption failed");
        return;
    }
    hooks_.sendBinary(ct.data(), ct.size());
}

void Session::sendJson(const std::string& json) { sendMessage(kJsonId, (const uint8_t*)json.data(), json.size()); }

void Session::onMessage(bool text, const uint8_t* data, size_t len) {
    if (phase_ == Closed || phase_ == Idle) return;
    lastRx_ = hooks_.nowMicros();
    if (phase_ == WaitServerInit || phase_ == WaitNoise) {
        if (!text) return close("binary message during the handshake");
        handleText(data, len);
        return;
    }
    if (text) return close("cleartext message after the handshake");
    handleTransport(data, len);
}

void Session::handleText(const uint8_t* data, size_t len) {
    if (len > kMaxInit * 4) return close("handshake message too big");
    Json j;
    if (!Json::parse((const char*)data, len, j)) return close("handshake message is not JSON");
    const Json* type = j.get("type");
    const Json* payload = j.get("payload");
    if (type == nullptr || !type->isString() || payload == nullptr || !payload->isObject()) return close("not a message");
    if (phase_ == WaitServerInit) {
        if (len > kMaxInit) return close("server/init too big");
        if (type->asString() != "server/init") return close("server/init expected");
        const Json* version = payload->get("version");
        const Json* id = payload->get("server_id");
        if (version == nullptr || !version->isInt() || version->asInt() != 1) return close("unsupported version");
        std::vector<uint8_t> key;
        if (id == nullptr || !id->isString() || !base64UrlDecode(id->asString(), key) || key.size() != 32) return close("bad server_id");
        memcpy(serverStatic_, key.data(), 32);
        serverId_ = id->asString();
        serverInit_.assign((const char*)data, len);
        phase_ = WaitNoise;
        return;
    }
    // WaitNoise
    if (type->asString() != "noise/handshake") return close("noise/handshake expected");
    const Json* d = payload->get("data");
    std::vector<uint8_t> m1;
    if (d == nullptr || !d->isString() || !base64UrlDecode(d->asString(), m1)) return close("bad noise data");
    std::string prologue = clientInit_ + serverInit_;
    NoiseResponder responder((const uint8_t*)prologue.data(), prologue.size(), cfg_.staticPrivate, cfg_.staticPublic, serverStatic_);
    std::string payload1;
    if (!responder.readMessage1(m1.data(), m1.size(), payload1)) return close("handshake failed");
    Json p1;
    if (!Json::parse(payload1, p1)) return close("bad message 1 payload");
    const Json* pskId = p1.get("psk_id");
    const Json* cat = p1.get("psk_category");
    if (pskId == nullptr || !pskId->isString() || pskId->asString().size() != 43 || cat == nullptr || !cat->isString()) {
        return close("bad message 1 payload");
    }
    const std::string& c = cat->asString();
    if (c != "sn" && c != "pr" && c != "lt") return close("bad message 1 payload");
    // This client holds no pairing: whatever PSK the server names, the Sentinel answers (the server then learns of a credential mismatch).
    uint8_t psk[32], eph[32];
    sentinelPsk(psk);
    hooks_.randomBytes(eph, 32);
    std::vector<uint8_t> m2;
    static const uint8_t empty[2] = {'{', '}'};
    if (!responder.writeMessage2(empty, 2, psk, eph, m2)) return close("handshake failed");
    memset(eph, 0, 32);
    Json out = Json::object();
    out.set("data", Json::string(base64UrlEncode(m2.data(), m2.size())));
    hooks_.sendText(message("noise/handshake", out).dump());
    responder.split(transport_);
    phase_ = WaitServerHello;
}

void Session::handleTransport(const uint8_t* data, size_t len) {
    std::vector<uint8_t> plain;
    if (!transport_.decrypt(data, len, plain)) return close("message does not verify");
    if (plain.empty()) return close("empty message");
    int id = plain[0];
    const uint8_t* body = plain.data() + 1;
    size_t n = plain.size() - 1;
    if (id != kFragmentId) {
        if (fragType_ >= 0) return close("a message inside a fragmented one");
        handleMessage(id, body, n);
        return;
    }
    if (n < 1) return close("fragment without flags");
    int flags = body[0];
    if (flags & 0xFC) return close("reserved fragment flags");
    bool first = (flags & 2) != 0, last = (flags & 1) != 0;
    size_t start = 1;
    if (first) {
        if (fragType_ >= 0) return close("a first fragment inside a fragmented message");
        if (n < 2) return close("first fragment without a type");
        fragType_ = body[1];
        if (fragType_ == kFragmentId) return close("fragment of a fragment");
        fragBuf_.clear();
        fragDiscard_ = false;
        start = 2;
    } else if (fragType_ < 0) {
        return close("a fragment without a first one");
    }
    if (!fragDiscard_) {
        if (fragBuf_.size() + (n - start) > kMaxFragmented) {
            fragDiscard_ = true;  // too big for this device: skipped, the sequence stays intact
            fragBuf_.clear();
        } else {
            fragBuf_.insert(fragBuf_.end(), body + start, body + n);
        }
    }
    if (last) {
        int type = fragType_;
        fragType_ = -1;
        if (!fragDiscard_) {
            std::vector<uint8_t> whole;
            whole.swap(fragBuf_);
            handleMessage(type, whole.data(), whole.size());
        }
        fragBuf_.clear();
    }
}

void Session::handleMessage(int id, const uint8_t* body, size_t len) {
    if (id == kJsonId) return handleJson(body, len);
    if (id >= kVizLoudness && id <= kVizPeak) {
        if (!roleActive_ || !playback_) return;  // the data of a role that is not active, or without the playback activity, is ignored
        VizStream::Result r = viz_.receive((uint8_t)id, body, len, serverNowMicros());
        if (r == VizStream::ProtocolError) return close("visualizer message too short");
        if (r == VizStream::Ok) frames_++;
        return;
    }
    // audio, artwork and the rest belong to roles this client does not have
}

void Session::handleJson(const uint8_t* body, size_t len) {
    if (len > kMaxJson) return close("message too big");
    Json j;
    if (!Json::parse((const char*)body, len, j)) return close("not JSON");
    const Json* type = j.get("type");
    const Json* payload = j.get("payload");
    if (type == nullptr || !type->isString() || payload == nullptr || !payload->isObject()) return close("not a message");
    const std::string& t = type->asString();
    if (t == "server/hello") return onServerHello(*payload);
    if (phase_ < WaitActivation) return close("server/hello expected");
    if (t == "server/activate") return onActivate(*payload);
    if (t == "server/time") return onServerTime(*payload);
    if (t == "stream/start") return onStreamStart(*payload);
    if (t == "stream/clear") return onStreamClear(*payload);
    if (t == "stream/end") return onStreamEnd(*payload);
    if (t == "noise/handshake") return close("a re-handshake is not supported");  // pairing is not implemented
    // group/update, server/state, server/command and unknown types are ignored
}

void Session::onServerHello(const Json& payload) {
    if (phase_ != WaitServerHello) return close("a second server/hello");
    const Json* name = payload.get("name");
    if (name != nullptr && name->isString()) serverName_ = name->asString().substr(0, 64);
    Json hello = Json::object();
    hello.set("name", Json::string(cfg_.name));
    Json roles = Json::array();
    roles.push(Json::string(kVisualizerRole));
    hello.set("supported_roles", roles);
    Json methods = Json::object();
    methods.set("pairing_psk", Json::object());
    hello.set("supported_pair_methods", methods);
    Json unpaired = Json::object();
    unpaired.set("enabled", Json::boolean(cfg_.allowUnpaired));
    hello.set("unpaired_access", unpaired);
    Json support = Json::object();
    support.set("buffer_capacity", Json::integer(cfg_.bufferCapacity));
    hello.set("visualizer@v1_support", support);
    Json info = Json::object();
    info.set("product_name", Json::string(cfg_.productName));
    if (!cfg_.softwareVersion.empty()) info.set("software_version", Json::string(cfg_.softwareVersion));
    hello.set("device_info", info);
    sendJson(message("client/hello", hello).dump());
    phase_ = WaitActivation;
}

void Session::onActivate(const Json& payload) {
    const Json* acts = payload.get("activities");
    if (acts == nullptr || !acts->isArray() || acts->size() > 16) return close("bad activities");
    bool playback = false, pairing = false;
    for (size_t i = 0; i < acts->size(); i++) {
        if (!acts->at(i).isString()) return close("bad activities");
        const std::string& a = acts->at(i).asString();
        if (a == "playback") playback = true;
        else if (a == "pairing") pairing = true;
        else {
            Json g = Json::object();
            g.set("reason", Json::string("unauthorized"));
            sendJson(message("client/goodbye", g).dump());
            return close("unauthorized");
        }
    }
    bool roleListed = true;  // an activation without active_roles leaves all the roles this client offered
    if (const Json* roles = payload.get("active_roles")) {
        if (!roles->isArray() || roles->size() > 16) return close("bad active_roles");
        roleListed = false;
        for (size_t i = 0; i < roles->size(); i++) {
            if (!roles->at(i).isString()) return close("bad active_roles");
            if (roles->at(i).asString() == kVisualizerRole) roleListed = true;
        }
    }
    if (pairing) {
        Json a = Json::object();
        a.set("reason", Json::string("method_not_supported"));
        sendJson(message("pair/abort", a).dump());
        return;  // pairing is not implemented
    }
    if (playback && !cfg_.allowUnpaired) {
        Json g = Json::object();
        g.set("reason", Json::string("pairing_required"));
        sendJson(message("client/goodbye", g).dump());
        return close("pairing required");
    }
    bool wasActive = roleActive_ && playback_;
    roleActive_ = roleListed;
    playback_ = playback;
    if (!roleActive_ || !playback_) {
        if (wasActive) viz_.end();
    }
    phase_ = Active;
    if (roleActive_ && !stateSent_) {
        sendState();
        stateSent_ = true;
        burstNextAt_ = 0;  // the first clock burst may start at once
    }
    if (!roleActive_) stateSent_ = false;
}

void Session::sendState() {
    Json p = Json::object();
    p.set("available", Json::boolean(true));
    p.set("visualizer", vizStateObject(cfg_.request));
    sendJson(message("client/state", p).dump());
}

void Session::onStreamStart(const Json& payload) {
    VizConfig config;
    int r = vizParseStreamStart(payload, config);
    if (r < 0) return close("bad visualizer object");
    if (r == 0 || !roleActive_ || !playback_) return;
    viz_.start(config);
}

void Session::onStreamClear(const Json& payload) {
    if (!roleActive_ || !viz_.active()) return;
    if (const Json* roles = payload.get("roles")) {
        if (!roles->isArray()) return close("bad roles");
        bool ours = false;
        for (size_t i = 0; i < roles->size(); i++) {
            if (roles->at(i).isString() && roles->at(i).asString() == kVisualizerRole) ours = true;
        }
        if (!ours) return;
    }
    const Json* from = payload.get("from_timestamp");
    if (from != nullptr && !from->isInt()) return close("bad from_timestamp");
    viz_.clear(from != nullptr, from != nullptr ? from->asInt() : 0);
}

void Session::onStreamEnd(const Json& payload) {
    if (const Json* roles = payload.get("roles")) {
        if (!roles->isArray()) return close("bad roles");
        bool ours = false;
        for (size_t i = 0; i < roles->size(); i++) {
            if (roles->at(i).isString() && roles->at(i).asString() == kVisualizerRole) ours = true;
        }
        if (!ours) return;
    }
    viz_.end();
}

void Session::onServerTime(const Json& payload) {
    const Json* c = payload.get("client_transmitted");
    const Json* r = payload.get("server_received");
    const Json* s = payload.get("server_transmitted");
    if (c == nullptr || r == nullptr || s == nullptr || !c->isInt() || !r->isInt() || !s->isInt()) return close("bad server/time");
    int64_t t4 = hooks_.nowMicros();
    if (burstSent_ == 0 || c->asInt() != burstT1_) return;  // not the answer to the message in flight
    clock_.add(burstT1_, r->asInt(), s->asInt(), t4);
    if (burstSent_ >= kBurstSize) {
        clock_.endBurst();
        burstSent_ = 0;
        burstNextAt_ = t4 + kBurstInterval;
        return;
    }
    burstT1_ = burstSentAt_ = hooks_.nowMicros();
    burstSent_++;
    Json t = Json::object();
    t.set("client_transmitted", Json::integer(burstT1_));
    sendJson(message("client/time", t).dump());
}

void Session::serveClock() {
    if (phase_ != Active || !roleActive_ || !stateSent_) return;
    int64_t now = hooks_.nowMicros();
    if (burstSent_ > 0 && now - burstSentAt_ > kBurstTimeout) {
        clock_.endBurst();  // no answer in time: the burst ends with what it has
        burstSent_ = 0;
        burstNextAt_ = now + kBurstInterval;
        return;
    }
    if (burstSent_ == 0 && now >= burstNextAt_) {
        burstT1_ = burstSentAt_ = now;
        burstSent_ = 1;
        Json t = Json::object();
        t.set("client_transmitted", Json::integer(now));
        sendJson(message("client/time", t).dump());
    }
}

void Session::tick() {
    if (phase_ == Closed || phase_ == Idle) return;
    int64_t now = hooks_.nowMicros();
    if (phase_ < WaitActivation && now - startedAt_ > kHandshakeLimit) return close("handshake timeout");
    if (phase_ == WaitActivation && now - startedAt_ > 2 * kHandshakeLimit) return close("not activated in time");
    if (phase_ == Active && roleActive_ && now - lastRx_ > kIdleLimit) return close("no traffic");  // the clock answers every 3 s
    serveClock();
}

}  // namespace sp
