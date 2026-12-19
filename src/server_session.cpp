#include "server_session.h"

#include <cstring>

#include "json.h"
#include "chachapoly.h"
#include "sp_base64.h"

namespace sp {

namespace {
const int kJsonId = 0;
const int kFragmentId = 1;
const int kAudioChunkId = 4;                  // the player role
const size_t kChunkHeader = 13;               // the message id, the timestamp (8) and send_ahead (4)
const size_t kMaxInit = 1024;
const size_t kMaxJson = 16384;
const int64_t kHandshakeLimit = 30000000;     // 30 s for the opening exchange and the hello
const int64_t kIdleLimit = 20000000;          // 20 s without a word of the client (its clock asks every 3 s)
const char kSuite[] = "25519_ChaChaPoly_SHA256";
const size_t kMaxRoles = 16;
const size_t kMaxFormats = 32;

Json message(const char* type, const Json& payload) {
    Json m = Json::object();
    m.set("type", Json::string(type));
    m.set("payload", payload);
    return m;
}

void putBe64(uint8_t* p, int64_t v) {
    uint64_t u = (uint64_t)v;
    for (int i = 7; i >= 0; i--) {
        p[i] = (uint8_t)(u & 0xFF);
        u >>= 8;
    }
}

void putBe32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

std::string str(const Json* j, size_t max) {
    return j != nullptr && j->isString() ? j->asString().substr(0, max) : std::string();
}
}  // namespace

bool ClientInfo::hasRole(const char* id) const {
    for (const std::string& r : roles) {
        if (r == id) return true;
    }
    return false;
}

ServerSession::ServerSession(const ServerSessionConfig& config, SessionHooks& hooks)
    : cfg_(config),
      hooks_(hooks),
      listener_(nullptr),
      phase_(Idle),
      startedAt_(0),
      lastRx_(0),
      activated_(false),
      controllerActive_(false),
      controllerStateSent_(false),
      groupPlaying_(false),
      groupSent_(false),
      groupSentPlaying_(false),
      streaming_(false) {
    groupName_ = config.groupName;
    memset(clientStatic_, 0, sizeof(clientStatic_));
}

void ServerSession::start() {
    startedAt_ = lastRx_ = hooks_.nowMicros();
    phase_ = WaitClientInit;
}

void ServerSession::close(const char* reason) {
    if (phase_ == Closed) return;
    phase_ = Closed;
    closeReason_ = reason;
    streaming_ = false;
    outstanding_.clear();
    transport_.wipe();
    noise_.reset();
    if (listener_ != nullptr) listener_->onClosed(closeReason_);
}

void ServerSession::onDisconnected() { close("disconnected"); }

void ServerSession::sendMessage(int id, const uint8_t* body, size_t len) {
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

void ServerSession::sendJson(const std::string& json) { sendMessage(kJsonId, (const uint8_t*)json.data(), json.size()); }

void ServerSession::onMessage(bool text, const uint8_t* data, size_t len) {
    if (phase_ == Closed || phase_ == Idle) return;
    lastRx_ = hooks_.nowMicros();
    if (phase_ == WaitClientInit || phase_ == WaitNoise) {
        if (!text) return close("binary message during the handshake");
        handleText(data, len);
        return;
    }
    if (text) return close("cleartext message after the handshake");
    handleTransport(data, len);
}

void ServerSession::handleText(const uint8_t* data, size_t len) {
    if (len > kMaxInit * 4) return close("handshake message too big");
    Json j;
    if (!Json::parse((const char*)data, len, j)) return close("handshake message is not JSON");
    const Json* type = j.get("type");
    const Json* payload = j.get("payload");
    if (type == nullptr || !type->isString() || payload == nullptr || !payload->isObject()) return close("not a message");
    if (phase_ == WaitClientInit) {
        if (len > kMaxInit) return close("client/init too big");
        if (type->asString() != "client/init") return close("client/init expected");
        return handleClientInit(*payload, data, len);
    }
    if (type->asString() != "noise/handshake") return close("noise/handshake expected");
    handleNoise(*payload);
}

void ServerSession::handleClientInit(const Json& payload, const uint8_t* data, size_t len) {
    const Json* version = payload.get("version");
    const Json* id = payload.get("client_id");
    const Json* suite = payload.get("suite");
    if (version == nullptr || !version->isInt() || version->asInt() != 1) return close("unsupported version");
    if (suite != nullptr && (!suite->isString() || suite->asString() != kSuite)) return close("unsupported suite");
    std::vector<uint8_t> key;
    if (id == nullptr || !id->isString() || !base64UrlDecode(id->asString(), key) || key.size() != 32) return close("bad client_id");
    memcpy(clientStatic_, key.data(), 32);
    client_.clientId = id->asString();
    clientInit_.assign((const char*)data, len);

    Json init = Json::object();
    init.set("server_id", Json::string(base64UrlEncode(cfg_.staticPublic, 32)));
    init.set("version", Json::integer(1));
    serverInit_ = message("server/init", init).dump();
    hooks_.sendText(serverInit_);

    // message 1 of the handshake: this server as the initiator; the PSK is the Sentinel (no pairing), the category says so
    std::string prologue = clientInit_ + serverInit_;
    noise_.reset(new NoiseInitiator((const uint8_t*)prologue.data(), prologue.size(), cfg_.staticPrivate, cfg_.staticPublic, clientStatic_));
    uint8_t psk[32], eph[32];
    sentinelPsk(psk);
    hooks_.randomBytes(eph, 32);
    Json p1 = Json::object();
    p1.set("psk_id", Json::string(pskId(psk)));
    p1.set("psk_category", Json::string("sn"));
    std::string payload1 = p1.dump();
    std::vector<uint8_t> m1;
    if (!noise_->writeMessage1((const uint8_t*)payload1.data(), payload1.size(), eph, m1)) return close("handshake failed");
    memset(eph, 0, 32);
    Json out = Json::object();
    out.set("data", Json::string(base64UrlEncode(m1.data(), m1.size())));
    hooks_.sendText(message("noise/handshake", out).dump());
    phase_ = WaitNoise;
}

void ServerSession::handleNoise(const Json& payload) {
    const Json* d = payload.get("data");
    std::vector<uint8_t> m2;
    if (d == nullptr || !d->isString() || !base64UrlDecode(d->asString(), m2) || noise_ == nullptr) return close("bad noise data");
    uint8_t psk[32];
    sentinelPsk(psk);
    std::string payload2;
    if (!noise_->readMessage2(m2.data(), m2.size(), psk, payload2)) return close("handshake failed");
    Json p2;
    if (!Json::parse(payload2, p2) || !p2.isObject()) return close("bad message 2 payload");
    noise_->split(transport_);
    noise_.reset();
    phase_ = WaitClientHello;
    Json hello = Json::object();
    hello.set("name", Json::string(cfg_.name));
    sendJson(message("server/hello", hello).dump());
}

void ServerSession::handleTransport(const uint8_t* data, size_t len) {
    std::vector<uint8_t> plain;
    if (!transport_.decrypt(data, len, plain)) return close("message does not verify");
    if (plain.empty()) return close("empty message");
    int id = plain[0];
    if (id == kFragmentId) return close("fragmented messages are not supported");
    if (id != kJsonId) return;  // binary messages of roles this server does not serve (a source, artwork) are ignored
    handleJson(plain.data() + 1, plain.size() - 1);
}

void ServerSession::handleJson(const uint8_t* body, size_t len) {
    if (len > kMaxJson) return close("message too big");
    Json j;
    if (!Json::parse((const char*)body, len, j)) return close("not JSON");
    const Json* type = j.get("type");
    const Json* payload = j.get("payload");
    if (type == nullptr || !type->isString() || payload == nullptr || !payload->isObject()) return close("not a message");
    const std::string& t = type->asString();
    if (t == "client/hello") return onClientHello(*payload);
    if (phase_ != Active) return close("client/hello expected");
    if (t == "client/state") return onClientState(*payload);
    if (t == "client/time") return onClientTime(*payload);
    if (t == "client/command") return onClientCommand(*payload);
    if (t == "client/goodbye") return close("the client said goodbye");
    // client/command (the controller role), pair/... and unknown types are ignored
}

void ServerSession::onClientHello(const Json& payload) {
    if (phase_ != WaitClientHello || activated_) return close("a second client/hello");
    client_.name = str(payload.get("name"), 64);
    const Json* roles = payload.get("supported_roles");
    if (roles == nullptr || !roles->isArray() || roles->size() > kMaxRoles) return close("bad supported_roles");
    for (size_t i = 0; i < roles->size(); i++) {
        if (!roles->at(i).isString()) return close("bad supported_roles");
        client_.roles.push_back(roles->at(i).asString().substr(0, 64));
    }
    const Json* unpaired = payload.get("unpaired_access");
    const Json* enabled = unpaired != nullptr && unpaired->isObject() ? unpaired->get("enabled") : nullptr;
    client_.unpairedAccess = enabled != nullptr && enabled->isBool() && enabled->asBool();
    const Json* info = payload.get("device_info");
    if (info != nullptr && info->isObject()) {
        client_.productName = str(info->get("product_name"), 64);
        client_.softwareVersion = str(info->get("software_version"), 32);
    }
    client_.hasPlayer = client_.hasRole("player@v1");
    client_.hasController = client_.hasRole("controller@v1");
    const Json* support = payload.get("player@v1_support");
    if (client_.hasPlayer && support != nullptr && support->isObject()) {
        const Json* formats = support->get("supported_formats");
        if (formats != nullptr && formats->isArray() && formats->size() <= kMaxFormats) {
            for (size_t i = 0; i < formats->size(); i++) {
                const Json& f = formats->at(i);
                const Json* codec = f.get("codec");
                const Json* rate = f.get("sample_rate");
                const Json* channels = f.get("channels");
                const Json* depth = f.get("bit_depth");
                if (!f.isObject() || codec == nullptr || !codec->isString() || rate == nullptr || !rate->isInt() || channels == nullptr ||
                    !channels->isInt() || depth == nullptr || !depth->isInt()) {
                    continue;
                }
                OfferedFormat o;
                o.codec = codec->asString().substr(0, 16);
                o.format.sampleRate = (int)rate->asInt();
                o.format.channels = (int)channels->asInt();
                o.format.bitDepth = (int)depth->asInt();
                client_.formats.push_back(o);
            }
        }
        const Json* capacity = support->get("buffer_capacity");
        if (capacity != nullptr && capacity->isInt() && capacity->asInt() > 0) client_.bufferCapacity = (uint32_t)capacity->asInt();
    }
    if (!client_.unpairedAccess) return close("pairing required");  // pairing is not implemented in this server yet
    bool player = cfg_.servePlayer && client_.hasPlayer && !client_.formats.empty() && client_.bufferCapacity > 0;
    bool controller = cfg_.serveController && client_.hasController;
    if (!player && !controller) return close("no role to serve");
    if (!player) client_.hasPlayer = false;  // not served: streams are not started on this connection

    Json activate = Json::object();
    Json activities = Json::array();
    activities.push(Json::string("playback"));
    activate.set("activities", activities);
    Json active = Json::array();
    if (player) active.push(Json::string("player@v1"));
    if (controller) active.push(Json::string("controller@v1"));
    activate.set("active_roles", active);
    activated_ = true;
    controllerActive_ = controller;
    phase_ = Active;
    sendJson(message("server/activate", activate).dump());
    // the group first, then the state of the controller role (the specification wants both promptly after the activation)
    sendGroupUpdate();
    if (controllerActive_) sendControllerState();
    if (listener_ != nullptr) listener_->onReady();
}

void ServerSession::onClientState(const Json& payload) {
    const Json* p = payload.get("player");
    if (p == nullptr) return;
    if (!p->isObject()) return close("bad player state");
    auto number = [&](const char* key, int lo, int hi, int& out) {
        const Json* v = p->get(key);
        if (v != nullptr && v->isInt()) out = (int)(v->asInt() < lo ? lo : v->asInt() > hi ? hi : v->asInt());
    };
    number("volume", 0, 100, player_.volume);
    number("output_delay_ms", 0, 5000, player_.outputDelayMs);
    number("required_lead_time_ms", 0, 60000, player_.requiredLeadTimeMs);
    number("min_buffer_ms", 0, 60000, player_.minBufferMs);
    const Json* muted = p->get("muted");
    if (muted != nullptr && muted->isBool()) player_.muted = muted->asBool();
    const Json* commands = p->get("supported_commands");
    if (commands != nullptr && commands->isArray() && commands->size() <= kMaxRoles) {
        player_.commands.clear();
        for (size_t i = 0; i < commands->size(); i++) {
            if (commands->at(i).isString()) player_.commands.push_back(commands->at(i).asString().substr(0, 32));
        }
    }
    player_.known = true;
    if (listener_ != nullptr) listener_->onPlayerState(player_);
}

void ServerSession::onClientTime(const Json& payload) {
    const Json* t1 = payload.get("client_transmitted");
    if (t1 == nullptr || !t1->isInt()) return close("bad client/time");
    int64_t received = hooks_.nowMicros();
    Json r = Json::object();
    r.set("client_transmitted", Json::integer(t1->asInt()));
    r.set("server_received", Json::integer(received));
    r.set("server_transmitted", Json::integer(hooks_.nowMicros()));
    sendJson(message("server/time", r).dump());
    stats_.clockAnswers++;
}

void ServerSession::onClientCommand(const Json& payload) {
    const Json* c = payload.get("controller");
    if (c == nullptr || !controllerActive_ || !c->isObject()) return;
    const Json* name = c->get("command");
    if (name == nullptr || !name->isString()) return;
    ControllerCommand cmd;
    cmd.command = name->asString();
    bool offered = false;
    for (const std::string& s : controllerState_.commands) offered = offered || s == cmd.command;
    if (!offered) return;  // "the server MUST ignore commands absent from its supported_commands"
    if (cmd.command == "volume") {
        const Json* v = c->get("volume");
        if (v == nullptr || !v->isInt() || v->asInt() < 0 || v->asInt() > 100) return;
        cmd.volume = (int)v->asInt();
    } else if (cmd.command == "mute") {
        const Json* m = c->get("mute");
        if (m == nullptr || !m->isBool()) return;
        cmd.mute = m->asBool() ? 1 : 0;
    } else if (cmd.command == "seek") {
        const Json* p = c->get("position_ms");
        if (p == nullptr || !p->isInt() || p->asInt() < 0 || (controllerState_.seekMaxMs >= 0 && p->asInt() > controllerState_.seekMaxMs)) return;
        cmd.positionMs = p->asInt();
    } else if (cmd.command == "seek_relative") {
        const Json* o = c->get("offset_ms");
        if (o == nullptr || !o->isInt()) return;
        cmd.offsetMs = o->asInt();
    }
    if (listener_ != nullptr) listener_->onControllerCommand(cmd);
}

void ServerSession::setControllerState(const ControllerState& state) {
    if (controllerStateSent_ && state == controllerState_) return;
    controllerState_ = state;
    if (controllerActive_ && phase_ == Active) sendControllerState();
}

void ServerSession::sendControllerState() {
    Json o = Json::object();
    Json commands = Json::array();
    for (const std::string& s : controllerState_.commands) commands.push(Json::string(s));
    o.set("supported_commands", commands);
    o.set("volume", Json::integer(controllerState_.volume < 0 ? 0 : controllerState_.volume > 100 ? 100 : controllerState_.volume));
    o.set("muted", Json::boolean(controllerState_.muted));
    o.set("repeat", Json::string(controllerState_.repeat));
    o.set("shuffle", Json::boolean(controllerState_.shuffle));
    if (controllerState_.seekMaxMs >= 0) o.set("seek_max_ms", Json::integer(controllerState_.seekMaxMs));
    Json p = Json::object();
    p.set("controller", o);
    sendJson(message("server/state", p).dump());
    controllerStateSent_ = true;
}

void ServerSession::setGroup(bool playing, const std::string& groupName) {
    groupPlaying_ = playing;
    groupName_ = groupName.substr(0, 64);
    if (phase_ == Active) sendGroupUpdate();
}

void ServerSession::sendGroupUpdate() {
    if (groupSent_ && groupSentPlaying_ == groupPlaying_ && groupSentName_ == groupName_) return;
    Json p = Json::object();
    p.set("playback_state", Json::string(groupPlaying_ ? "playing" : "stopped"));
    p.set("group_id", Json::string(cfg_.groupId));
    p.set("group_name", Json::string(groupName_));
    sendJson(message("group/update", p).dump());
    groupSent_ = true;
    groupSentPlaying_ = groupPlaying_;
    groupSentName_ = groupName_;
}

void ServerSession::tick() {
    if (phase_ == Closed || phase_ == Idle) return;
    int64_t now = hooks_.nowMicros();
    if (phase_ != Active && now - startedAt_ > kHandshakeLimit) return close("handshake timeout");
    if (phase_ == Active && now - lastRx_ > kIdleLimit) return close("no traffic");
}

bool ServerSession::canStream() const { return phase_ == Active && client_.hasPlayer; }

bool ServerSession::startStream(const OfferedFormat& format, const std::vector<uint8_t>& codecHeader) {
    if (!canStream()) return false;
    bool offered = false;
    for (const OfferedFormat& o : client_.formats) offered = offered || o == format;
    if (!offered) return false;
    Json player = Json::object();
    player.set("codec", Json::string(format.codec));
    player.set("sample_rate", Json::integer(format.format.sampleRate));
    player.set("channels", Json::integer(format.format.channels));
    player.set("bit_depth", Json::integer(format.format.bitDepth));
    if (!codecHeader.empty()) player.set("codec_header", Json::string(base64Encode(codecHeader.data(), codecHeader.size())));
    Json start = Json::object();
    start.set("server_transmitted", Json::integer(hooks_.nowMicros()));
    start.set("player", player);
    outstanding_.clear();
    streaming_ = true;
    sendJson(message("stream/start", start).dump());
    return true;
}

uint32_t ServerSession::outstandingBytes() {
    int64_t now = hooks_.nowMicros();
    while (!outstanding_.empty() && outstanding_.front().first <= now) outstanding_.pop_front();
    uint64_t sum = 0;
    for (const auto& c : outstanding_) sum += c.second;
    return sum > 0xFFFFFFFFu ? 0xFFFFFFFFu : (uint32_t)sum;
}

bool ServerSession::sendChunk(int64_t timestampMicros, const uint8_t* audio, size_t len) {
    if (!streaming_ || !canStream() || len == 0) return false;
    if (len + kChunkHeader > kMaxNoiseMessage - kTagLength) return false;
    uint32_t held = outstandingBytes();
    if ((uint64_t)held + kChunkHeader + len > client_.bufferCapacity) {
        stats_.refused++;
        return false;
    }
    int64_t ahead = timestampMicros - hooks_.nowMicros();
    uint32_t sendAhead = ahead <= 0 ? 0 : ahead > 0xFFFFFFFFLL ? 0xFFFFFFFFu : (uint32_t)ahead;
    std::vector<uint8_t> body(12 + len);
    putBe64(body.data(), timestampMicros);
    putBe32(body.data() + 8, sendAhead);
    memcpy(body.data() + 12, audio, len);
    sendMessage(kAudioChunkId, body.data(), body.size());
    if (phase_ == Closed) return false;
    outstanding_.emplace_back(timestampMicros, (uint32_t)(kChunkHeader + len));
    stats_.chunks++;
    stats_.audioBytes += len;
    return true;
}

void ServerSession::clearStream(bool hasFrom, int64_t fromTimestampMicros) {
    if (!canStream()) return;
    Json p = Json::object();
    p.set("server_transmitted", Json::integer(hooks_.nowMicros()));
    Json roles = Json::array();
    roles.push(Json::string("player"));
    p.set("roles", roles);
    if (hasFrom) p.set("from_timestamp", Json::integer(fromTimestampMicros));
    if (!hasFrom) {
        outstanding_.clear();
    } else {
        while (!outstanding_.empty() && outstanding_.back().first >= fromTimestampMicros) outstanding_.pop_back();
    }
    sendJson(message("stream/clear", p).dump());
}

void ServerSession::endStream() {
    if (!canStream() || !streaming_) return;
    Json p = Json::object();
    Json roles = Json::array();
    roles.push(Json::string("player"));
    p.set("roles", roles);
    streaming_ = false;
    outstanding_.clear();
    sendJson(message("stream/end", p).dump());
}

void ServerSession::sendVolume(int percent) {
    if (!canStream()) return;
    Json c = Json::object();
    c.set("command", Json::string("volume"));
    c.set("volume", Json::integer(percent < 0 ? 0 : percent > 100 ? 100 : percent));
    Json p = Json::object();
    p.set("player", c);
    sendJson(message("server/command", p).dump());
}

void ServerSession::sendMute(bool muted) {
    if (!canStream()) return;
    Json c = Json::object();
    c.set("command", Json::string("mute"));
    c.set("mute", Json::boolean(muted));
    Json p = Json::object();
    p.set("player", c);
    sendJson(message("server/command", p).dump());
}

void ServerSession::sendOutputDelay(int ms) {
    if (!canStream()) return;
    Json c = Json::object();
    c.set("command", Json::string("set_output_delay"));
    c.set("output_delay_ms", Json::integer(ms < 0 ? 0 : ms > 5000 ? 5000 : ms));
    Json p = Json::object();
    p.set("player", c);
    sendJson(message("server/command", p).dump());
}

}  // namespace sp
