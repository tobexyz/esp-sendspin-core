#include "server_session.h"

#include <cstring>

#include "json.h"
#include "chachapoly.h"
#include "pairing_codes.h"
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
const int64_t kPairWaitLimit = 30000000;      // 30 s for the client's pair-init and pair-finalize
const int64_t kCodeInitLimit = 330000000;     // the client may wait for its operator's gesture (the pairing window lives 5 minutes)
const int64_t kCodeEntryLimit = 120000000;    // the operator types the code of the device (the client's attempt times out after 2 minutes)
const int64_t kUnpairGrace = 5000000;         // 5 s for the client to say goodbye after server/unpair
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
    memset(psk_bytes_, 0, sizeof(psk_bytes_));
    memset(rePsk_, 0, sizeof(rePsk_));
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
    vizStreaming_ = false;
    outstanding_.clear();
    vizOutstanding_.clear();
    transport_.wipe();
    noise_.reset();
    reNoise_.reset();
    memset(psk_bytes_, 0, sizeof(psk_bytes_));
    memset(rePsk_, 0, sizeof(rePsk_));
    if (listener_ != nullptr) listener_->onClosed(closeReason_);
}

void ServerSession::onDisconnected() { close("disconnected"); }

void ServerSession::reserveSendBuffers() {
    static const size_t kScratch = 4100;  // just above the threshold from which the board allocates in the PSRAM; enough for a chunk of 20 ms of CD audio (3.9 KB)
    if (plain_.capacity() < kScratch) plain_.reserve(kScratch);
    if (cipher_.capacity() < kScratch) cipher_.reserve(kScratch);
}

void ServerSession::sendMessage(int id, const uint8_t* body, size_t len) {
    reserveSendBuffers();
    plain_.resize(len + 1);
    plain_[0] = (uint8_t)id;
    if (len) memcpy(plain_.data() + 1, body, len);
    sendPlain(len + 1);
}

void ServerSession::sendPlain(size_t len) {
    if (!transport_.encryptInto(plain_.data(), len, cipher_)) {
        close("encryption failed");
        return;
    }
    hooks_.sendBinary(cipher_.data(), cipher_.size());
}

void ServerSession::sendJson(const std::string& json) {
    if (reNoise_) return;  // between message 1 of a re-handshake and the next activation only the handshake goes out
    sendMessage(kJsonId, (const uint8_t*)json.data(), json.size());
}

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

/// An init failure that the cleartext client/init alone shows: server/error with the reason, then the connection closes.
void ServerSession::initFailure(const char* reason) {
    Json p = Json::object();
    p.set("reason", Json::string(reason));
    hooks_.sendText(message("server/error", p).dump());
    close(reason == std::string("unsupported_version") ? "unsupported version" : reason == std::string("unsupported_suite") ? "unsupported suite" : "malformed client/init");
}

void ServerSession::handleText(const uint8_t* data, size_t len) {
    if (len > kMaxInit * 4) return close("handshake message too big");
    Json j;
    bool parsed = Json::parse((const char*)data, len, j) && j.isObject();
    const Json* type = parsed ? j.get("type") : nullptr;
    const Json* payload = parsed ? j.get("payload") : nullptr;
    if (phase_ == WaitClientInit) {
        // not JSON, not a message, or too long for a client/init: a malformed init; another message type first is a silent failure
        if (!parsed || type == nullptr || !type->isString()) return initFailure("malformed");
        if (type->asString() != "client/init") return close("client/init expected");
        if (len > kMaxInit || payload == nullptr || !payload->isObject()) return initFailure("malformed");
        return handleClientInit(*payload, data, len);
    }
    if (!parsed || type == nullptr || !type->isString() || payload == nullptr || !payload->isObject()) return close("not a message");
    if (type->asString() != "noise/handshake") return close("noise/handshake expected");
    handleNoise(*payload);
}

void ServerSession::handleClientInit(const Json& payload, const uint8_t* data, size_t len) {
    const Json* version = payload.get("version");
    const Json* id = payload.get("client_id");
    const Json* suite = payload.get("suite");
    // an integer version other than 1 is unsupported whatever else the message holds; then the suite, then the remaining fields
    if (version != nullptr && version->isInt() && version->asInt() != 1) return initFailure("unsupported_version");
    if (version == nullptr || !version->isInt()) return initFailure("malformed");
    if (suite == nullptr || !suite->isString()) return initFailure("malformed");
    // both suites are served (the specification: servers MUST support both)
    if (!suiteFromName(suite->asString(), suite_)) return initFailure("unsupported_suite");
    std::vector<uint8_t> key;
    if (id == nullptr || !id->isString() || !base64UrlDecode(id->asString(), key) || key.size() != 32) return initFailure("malformed");
    memcpy(clientStatic_, key.data(), 32);
    client_.clientId = id->asString();
    clientInit_.assign((const char*)data, len);

    Json init = Json::object();
    init.set("server_id", Json::string(base64UrlEncode(cfg_.staticPublic, 32)));
    init.set("version", Json::integer(1));
    serverInit_ = message("server/init", init).dump();
    hooks_.sendText(serverInit_);

    // the credentials of this client decide which PSK message 1 names: a token the operator entered (pairing), a pairing record (long-term), else the Sentinel
    if (cfg_.credentials != nullptr) {
        creds_ = cfg_.credentials->lookup(client_.clientId);
    } else {
        creds_.approved = true;
    }
    const char* category = "sn";
    if (creds_.hasPairingPsk) {
        memcpy(psk_bytes_, creds_.pairingPsk, 32);
        psk_ = PskKind::Pairing;
        category = "pr";
    } else if (creds_.hasLongTerm) {
        memcpy(psk_bytes_, creds_.longTerm, 32);
        psk_ = PskKind::LongTerm;
        category = "lt";
    } else {
        sentinelPsk(psk_bytes_);
        psk_ = PskKind::Sentinel;
    }
    std::string prologue = clientInit_ + serverInit_;
    noise_.reset(new NoiseInitiator((const uint8_t*)prologue.data(), prologue.size(), cfg_.staticPrivate, cfg_.staticPublic, clientStatic_, suite_));
    uint8_t eph[32];
    hooks_.randomBytes(eph, 32);
    Json p1 = Json::object();
    p1.set("psk_id", Json::string(pskId(psk_bytes_)));
    p1.set("psk_category", Json::string(category));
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
    std::string payload2;
    NoiseInitiator backup(*noise_);
    bool ok = noise_->readMessage2(m2.data(), m2.size(), psk_bytes_, payload2);
    if (!ok && psk_ != PskKind::Sentinel) {
        // the client could not use the credential the server named and answered under the Sentinel PSK: an authenticated credential-mismatch signal
        uint8_t sn[32];
        sentinelPsk(sn);
        *noise_ = backup;
        ok = noise_->readMessage2(m2.data(), m2.size(), sn, payload2);
        if (ok) {
            mismatch_ = true;
            psk_ = PskKind::Sentinel;
            memcpy(psk_bytes_, sn, 32);
        }
    }
    if (!ok) return close("handshake failed");
    Json p2;
    if (!Json::parse(payload2, p2) || !p2.isObject()) return close("bad message 2 payload");
    noise_->split(transport_);
    noise_.reset();
    pairingIndex_ = 0;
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
    if (phase_ != Active && phase_ != Held) return close("client/hello expected");
    if (t == "noise/handshake") return onNoiseInside(*payload);
    if (reNoise_) return;  // old-key messages that crossed message 1 of a re-handshake are not processed
    if (t == "client/pair-init") return onPairInit(*payload);
    if (t == "client/pair-pending") return onPairPending(*payload);
    if (t == "client/pair-auth") return onClientPairAuth(*payload);
    if (t == "client/pair-confirm") return onClientPairConfirm(*payload);
    if (t == "client/pair-finalize") return onPairFinalize(*payload);
    if (t == "pair/abort") return onPairAbort(*payload);
    if (t == "client/goodbye") return onClientGoodbye(*payload);
    if (t == "client/state") return onClientState(*payload);
    if (t == "client/time") return onClientTime(*payload);
    if (t == "client/command") return onClientCommand(*payload);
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
    const Json* methods = payload.get("supported_pair_methods");
    client_.offersPairingPsk = methods != nullptr && methods->isObject() && methods->get("pairing_psk") != nullptr && methods->get("pairing_psk")->isObject();
    client_.offersStaticCode =
        methods != nullptr && methods->isObject() && methods->get("static_pairing_code") != nullptr && methods->get("static_pairing_code")->isObject();
    const Json* info = payload.get("device_info");
    if (info != nullptr && info->isObject()) {
        client_.productName = str(info->get("product_name"), 64);
        client_.softwareVersion = str(info->get("software_version"), 32);
    }
    client_.hasPlayer = client_.hasRole("player@v1");
    client_.hasController = client_.hasRole("controller@v1");
    client_.hasMetadata = client_.hasRole("metadata@v1");
    client_.hasGroup = client_.hasRole(kGroupRole);
    client_.hasVisualizer = client_.hasRole(kVisualizerRole);
    if (client_.hasVisualizer) {
        const Json* vs = payload.get("visualizer@v1_support");
        const Json* cap = vs != nullptr && vs->isObject() ? vs->get("buffer_capacity") : nullptr;
        if (cap != nullptr && cap->isInt() && cap->asInt() >= 0 && cap->asInt() <= 0x7FFFFFFF) client_.vizBufferCapacity = (uint32_t)cap->asInt();
        else client_.hasVisualizer = false;  // the role without its support object is not served
    }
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
    bool player = cfg_.servePlayer && client_.hasPlayer && !client_.formats.empty() && client_.bufferCapacity > 0;
    bool controller = cfg_.serveController && client_.hasController;
    bool metadata = cfg_.serveMetadata && client_.hasMetadata;
    bool group = cfg_.serveGroup && client_.hasGroup && groupStateSet_;
    bool visualizer = cfg_.serveVisualizer && client_.hasVisualizer;
    if (!player && !controller && !metadata && !group && !visualizer) return close("no role to serve");
    if (!player) client_.hasPlayer = false;  // not served: streams are not started on this connection
    servesPlayer_ = player;
    servesController_ = controller;
    servesMetadata_ = metadata;
    servesGroup_ = group;
    servesVisualizer_ = visualizer;
    activated_ = false;
    if (mismatch_) return holdConnection(Hold::CredentialMismatch);
    if (psk_ == PskKind::Pairing) {
        if (!client_.offersPairingPsk) return holdConnection(Hold::PairingFailed);
        return startPairingActivation();
    }
    if (psk_ == PskKind::Sentinel) {
        // unpaired: the client must admit it and the operator must have approved this client
        if (!client_.unpairedAccess) return holdConnection(Hold::PairingRequired);
        if (!creds_.approved) return holdConnection(Hold::ApprovalRequired);
    }
    activateRoles();
}

/// Activates the roles this connection serves: server/activate with the playback activity, then the group and the state of the controller role.
void ServerSession::activateRoles() {
    Json activate = Json::object();
    Json activities = Json::array();
    activities.push(Json::string("playback"));
    activate.set("activities", activities);
    Json active = Json::array();
    if (servesPlayer_) active.push(Json::string("player@v1"));
    if (servesController_) active.push(Json::string("controller@v1"));
    if (servesMetadata_) active.push(Json::string("metadata@v1"));
    if (servesGroup_) active.push(Json::string(kGroupRole));
    if (servesVisualizer_) active.push(Json::string(kVisualizerRole));
    activate.set("active_roles", active);
    activated_ = true;
    controllerActive_ = servesController_;
    metadataActive_ = servesMetadata_;
    metadataSent_ = false;
    groupActive_ = servesGroup_;
    groupStateSent_ = false;
    vizActive_ = servesVisualizer_;
    vizStreaming_ = false;
    vizOutstanding_.clear();
    hold_ = Hold::None;
    pairState_ = PairState::None;
    phase_ = Active;
    groupSent_ = false;
    controllerStateSent_ = false;
    sendJson(message("server/activate", activate).dump());
    // the group first, then the state of the controller role (the specification wants both promptly after the activation)
    sendGroupUpdate();
    if (controllerActive_) sendControllerState();
    if (metadataActive_) sendMetadata();
    if (groupActive_) sendGroupState();
    if (listener_ != nullptr) listener_->onReady();
}

/// An activation with no activity and no roles: the connection waits for the operator (approval or a pairing).
void ServerSession::holdConnection(Hold reason) {
    Json activate = Json::object();
    activate.set("activities", Json::array());
    activate.set("active_roles", Json::array());
    hold_ = reason;
    pairState_ = PairState::None;
    activated_ = false;
    controllerActive_ = false;
    metadataActive_ = false;
    groupActive_ = false;
    vizActive_ = false;
    vizStreaming_ = false;
    phase_ = Held;
    sendJson(message("server/activate", activate).dump());
    if (listener_ != nullptr) listener_->onHeld(reason);
}

/// The pairing activation: server/activate with the pairing activity and the method; one attempt is admitted per activation.
void ServerSession::startCodeActivation(const char* method) {
    Json activate = Json::object();
    Json activities = Json::array();
    activities.push(Json::string("pairing"));
    activate.set("activities", activities);
    activate.set("active_roles", Json::array());
    Json pairing = Json::object();
    pairing.set("method", Json::string(method));
    activate.set("pairing", pairing);
    hold_ = Hold::None;
    phase_ = Held;
    pairingIndex_++;
    pairWaitSince_ = hooks_.nowMicros();
    sendJson(message("server/activate", activate).dump());
}

/// The pairing activation under the pairing PSK (the Pairing PSK Flow).
void ServerSession::startPairingActivation() {
    pairState_ = PairState::WaitInit;
    startCodeActivation("pairing_psk");
}

bool ServerSession::approve() {
    if (phase_ != Held || hold_ != Hold::ApprovalRequired || !client_.unpairedAccess) return false;
    creds_.approved = true;
    activateRoles();
    return true;
}

bool ServerSession::pairWithToken(const uint8_t clientKey[32], const uint8_t pairingPsk[32]) {
    if (memcmp(clientKey, clientStatic_, 32) != 0) return false;  // the token is for another client
    if (!client_.offersPairingPsk || reNoise_ || pairState_ != PairState::None) return false;
    if (phase_ != Held && !(phase_ == Active && !streaming_)) return false;
    if (phase_ == Active) {
        endVisualizer();  // the stream of the role ends before the activation that takes the role away
        activated_ = false;
        controllerActive_ = false;
        metadataActive_ = false;
        groupActive_ = false;
        vizActive_ = false;
        phase_ = Held;
    }
    hold_ = Hold::None;
    bool same = psk_ == PskKind::Pairing && memcmp(psk_bytes_, pairingPsk, 32) == 0;
    if (same) {
        startPairingActivation();
        return true;
    }
    pairState_ = PairState::Rehandshake;
    reThenPairing_ = true;
    return startRehandshake(pairingPsk, PskKind::Pairing);
}

bool ServerSession::pairWithStaticCode() {
    if (!client_.offersStaticCode || psk_ != PskKind::Sentinel || reNoise_ || pairState_ != PairState::None) return false;
    if (phase_ != Held && !(phase_ == Active && !streaming_)) return false;
    if (phase_ == Active) {
        endVisualizer();  // the stream of the role ends before the activation that takes the role away
        activated_ = false;
        controllerActive_ = false;
        metadataActive_ = false;
        groupActive_ = false;
        vizActive_ = false;
        phase_ = Held;
    }
    enteredCode_.clear();
    deviceMessage_.clear();
    party_.wipe();
    pairState_ = PairState::CodeWaitInit;
    startCodeActivation("static_pairing_code");
    return true;
}

bool ServerSession::provideCode(const std::string& typed) {
    if (pairState_ != PairState::CodeWaitInit && pairState_ != PairState::CodeWaitCode) return false;
    std::string digits;
    if (!normalizeDigits(typed, 8, digits)) return false;
    enteredCode_ = digits;
    if (pairState_ == PairState::CodeWaitCode) sendCodeAuth();
    return true;
}

/// server/pair-auth: the server's CPace share for the code the operator typed (round 1; the static flow has no other).
void ServerSession::sendCodeAuth() {
    pakeSid_ = pakeSid(transport_.handshakeHash(), pairingIndex_, 1);
    uint8_t scalar[32];
    hooks_.randomBytes(scalar, 32);
    party_.start(true, std::vector<uint8_t>(enteredCode_.begin(), enteredCode_.end()), pakeSid_, scalar);
    memset(scalar, 0, sizeof(scalar));
    Json p = Json::object();
    p.set("pake_msg_1", Json::string(base64UrlEncode(party_.share(), 32)));
    pairState_ = PairState::CodeWaitAuth;
    pairWaitSince_ = hooks_.nowMicros();
    sendJson(message("server/pair-auth", p).dump());
}

bool ServerSession::unpair() {
    if (psk_ != PskKind::LongTerm || unpairSent_ || (phase_ != Active && phase_ != Held) || reNoise_) return false;
    if (streaming_) endStream();
    sendJson(message("server/unpair", Json::object()).dump());
    unpairSent_ = true;
    unpairSentAt_ = hooks_.nowMicros();
    if (listener_ != nullptr) listener_->onUnpaired(client_.clientId);
    return true;
}

/// Message 1 of a re-handshake goes out under the current keys; the prologue is the hash of the handshake that made them.
bool ServerSession::startRehandshake(const uint8_t psk[32], PskKind kind) {
    reNoise_.reset(new NoiseInitiator(transport_.handshakeHash(), 32, cfg_.staticPrivate, cfg_.staticPublic, clientStatic_, suite_));
    memcpy(rePsk_, psk, 32);
    reKind_ = kind;
    uint8_t eph[32];
    hooks_.randomBytes(eph, 32);
    Json p1 = Json::object();
    p1.set("psk_id", Json::string(pskId(psk)));
    p1.set("psk_category", Json::string(kind == PskKind::LongTerm ? "lt" : kind == PskKind::Pairing ? "pr" : "sn"));
    std::string payload1 = p1.dump();
    std::vector<uint8_t> m1;
    if (!reNoise_->writeMessage1((const uint8_t*)payload1.data(), payload1.size(), eph, m1)) {
        reNoise_.reset();
        close("handshake failed");
        return false;
    }
    memset(eph, 0, 32);
    Json out = Json::object();
    out.set("data", Json::string(base64UrlEncode(m1.data(), m1.size())));
    std::string text = message("noise/handshake", out).dump();
    sendMessage(kJsonId, (const uint8_t*)text.data(), text.size());  // not sendJson: that holds back while a re-handshake runs
    return phase_ != Closed;
}

void ServerSession::onNoiseInside(const Json& payload) {
    if (!reNoise_) return close("unexpected noise/handshake");
    const Json* d = payload.get("data");
    std::vector<uint8_t> m2;
    if (d == nullptr || !d->isString() || !base64UrlDecode(d->asString(), m2)) return close("bad noise data");
    std::string payload2;
    if (!reNoise_->readMessage2(m2.data(), m2.size(), rePsk_, payload2)) return close("re-handshake failed");  // no Sentinel fallback here
    Json p2;
    if (!Json::parse(payload2, p2) || !p2.isObject()) return close("bad message 2 payload");
    NoiseTransport next;
    reNoise_->split(next);
    reNoise_.reset();
    transport_ = next;
    psk_ = reKind_;
    memcpy(psk_bytes_, rePsk_, 32);
    memset(rePsk_, 0, 32);
    pairingIndex_ = 0;
    mismatch_ = false;
    finishRehandshake();
}

void ServerSession::finishRehandshake() {
    if (reThenPairing_) {
        reThenPairing_ = false;
        startPairingActivation();
        return;
    }
    // after a pairing: the roles, under the long-term PSK
    pairState_ = PairState::None;
    creds_.hasLongTerm = true;
    creds_.hasPairingPsk = false;
    creds_.approved = false;
    activateRoles();
}

void ServerSession::failPairing(const char* reason) {
    pairState_ = PairState::None;
    party_.wipe();
    enteredCode_.clear();
    if (listener_ != nullptr) listener_->onPairingFailed(reason);
    holdConnection(Hold::PairingFailed);
}

void ServerSession::onPairInit(const Json& payload) {
    const Json* index = payload.get("pairing_index");
    if (index == nullptr || !index->isInt()) return close("bad client/pair-init");
    if (index->asInt() < (int64_t)pairingIndex_) return;  // left over from a pairing that was replaced
    if (index->asInt() > (int64_t)pairingIndex_) return close("bad pairing index");
    if (pairState_ == PairState::CodeWaitInit) {
        pairWaitSince_ = hooks_.nowMicros();
        if (!enteredCode_.empty()) return sendCodeAuth();
        pairState_ = PairState::CodeWaitCode;
        return;
    }
    if (pairState_ != PairState::WaitInit) return close("client/pair-init out of sequence");
    pairState_ = PairState::WaitFinalize;
    pairWaitSince_ = hooks_.nowMicros();
}

/// client/pair-pending: the client holds the attempt back (no pairing window). It does not start the attempt; the sentence is shown as the device's.
void ServerSession::onPairPending(const Json& payload) {
    const Json* index = payload.get("pairing_index");
    if (index == nullptr || !index->isInt()) return close("bad client/pair-pending");
    if (index->asInt() < (int64_t)pairingIndex_) return;
    if (index->asInt() > (int64_t)pairingIndex_) return close("bad pairing index");
    if (pairState_ == PairState::None) return;  // after a cancelling activation: still in flight
    if (pairState_ != PairState::CodeWaitInit) return close("client/pair-pending out of sequence");
    const Json* m = payload.get("message");
    deviceMessage_ = m != nullptr && m->isString() ? m->asString().substr(0, 200) : std::string();
}

void ServerSession::onClientPairAuth(const Json& payload) {
    if (pairState_ == PairState::None) return;  // in flight after the server left pairing
    if (pairState_ != PairState::CodeWaitAuth) return close("client/pair-auth out of sequence");
    const Json* v = payload.get("pake_msg_2");
    std::vector<uint8_t> share;
    if (v == nullptr || !v->isString() || !base64UrlDecode(v->asString(), share) || share.size() != 32) return close("bad pake_msg_2");
    if (!party_.finish(share.data())) return close("bad pake_msg_2");  // a share of small order: a protocol error
    uint8_t tag[64];
    party_.tag(tag);
    Json p = Json::object();
    p.set("server_kc", Json::string(base64UrlEncode(tag, 64)));
    pairState_ = PairState::CodeWaitConfirm;
    pairWaitSince_ = hooks_.nowMicros();
    sendJson(message("server/pair-confirm", p).dump());
}

void ServerSession::onClientPairConfirm(const Json& payload) {
    if (pairState_ == PairState::None) return;
    if (pairState_ != PairState::CodeWaitConfirm) return close("client/pair-confirm out of sequence");
    const Json* v = payload.get("client_kc");
    std::vector<uint8_t> tag;
    if (v == nullptr || !v->isString() || !base64UrlDecode(v->asString(), tag) || tag.size() != 64) return close("bad client_kc");
    if (!party_.verifyPeerTag(tag.data())) {
        Json a = Json::object();
        a.set("reason", Json::string("pairing_code_mismatch"));
        sendJson(message("pair/abort", a).dump());
        return failPairing("pairing_code_mismatch");  // the wrapped PSK that follows is discarded
    }
    pairState_ = PairState::CodeWaitFinalize;
    pairWaitSince_ = hooks_.nowMicros();
}

void ServerSession::onPairFinalize(const Json& payload) {
    bool code = pairState_ == PairState::CodeWaitFinalize;
    if (pairState_ != PairState::WaitFinalize && !code) {
        if (pairState_ == PairState::None) return;  // after an abort or a cancelling activation: still in flight
        return close("client/pair-finalize out of sequence");
    }
    std::vector<uint8_t> psk;
    if (code) {
        const Json* w = payload.get("wrapped_psk");
        std::vector<uint8_t> wrapped;
        if (w == nullptr || !w->isString() || !base64UrlDecode(w->asString(), wrapped) || wrapped.size() != 48) return close("bad wrapped_psk");
        psk.resize(32);
        bool ok = unwrapValue(suite_, WrapKind::Psk, pakeSid_, party_.sessionKey(), wrapped.data(), psk.data());
        party_.wipe();
        enteredCode_.clear();
        if (!ok) return close("wrapped_psk does not open");
    } else {
        const Json* v = payload.get("long_term_psk");
        if (v == nullptr || !v->isString() || !base64UrlDecode(v->asString(), psk) || psk.size() != 32) return close("bad long_term_psk");
    }
    uint8_t sn[32];
    sentinelPsk(sn);
    if (memcmp(psk.data(), sn, 32) == 0 || memcmp(psk.data(), psk_bytes_, 32) == 0) return close("protocol error: unusable long-term PSK");
    if (listener_ != nullptr) listener_->onPaired(client_.clientId, psk.data());
    sendJson(message("server/pair-finalize", Json::object()).dump());
    pairState_ = PairState::Rehandshake;
    reThenPairing_ = false;
    startRehandshake(psk.data(), PskKind::LongTerm);
    memset(psk.data(), 0, psk.size());
}

void ServerSession::onPairAbort(const Json& payload) {
    if (pairState_ == PairState::None) return;
    const Json* r = payload.get("reason");
    failPairing(r != nullptr && r->isString() ? r->asString().substr(0, 40).c_str() : "aborted");
}

void ServerSession::onClientGoodbye(const Json& payload) {
    const Json* r = payload.get("reason");
    std::string reason = r != nullptr && r->isString() ? r->asString().substr(0, 40) : std::string();
    close(("client goodbye: " + reason).c_str());
}

void ServerSession::onClientState(const Json& payload) {
    if (vizActive_) {
        VizRequest request;
        int r = vizParseRequest(payload, request);
        if (r < 0) return close("bad visualizer state");
        const Json* available = payload.get("available");
        bool changed = false;
        if (available != nullptr && available->isBool() && available->asBool() != viz_.available) {
            viz_.available = available->asBool();
            changed = true;
        }
        if (r > 0) {
            viz_.request = request;
            viz_.known = true;
            changed = true;
        }
        if (changed && listener_ != nullptr) listener_->onVisualizerState(viz_);
    }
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
    const Json* g = payload.get(kGroupKey);
    if (g != nullptr && groupActive_) onGroupCommandMessage(*g);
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

void ServerSession::onGroupCommandMessage(const Json& object) {
    GroupCommand command;
    if (!parseGroupCommand(object, groupState_, command)) return;  // not offered, or a field is missing or invalid: ignored
    if (listener_ != nullptr) listener_->onGroupCommand(command);
}

bool ServerSession::setGroupState(const GroupManagerState& state) {
    if (!validateGroupState(state).empty()) return false;
    if (groupStateSet_ && state == groupState_) return true;
    groupState_ = state;
    groupStateSet_ = true;
    if (groupActive_ && phase_ == Active) sendGroupState();
    return true;
}

void ServerSession::sendGroupState() {
    Json state = Json::object();
    state.set(kGroupKey, groupStateToJson(groupState_));
    sendJson(message("server/state", state).dump());
    groupStateSent_ = true;
}

void ServerSession::setControllerState(const ControllerState& state) {
    if (controllerStateSent_ && state == controllerState_) return;
    controllerState_ = state;
    if (controllerActive_ && phase_ == Active) sendControllerState();
}

/// A text cut at {@code max} bytes, not inside a UTF-8 sequence.
static std::string cutUtf8(const std::string& s, size_t max) {
    if (s.size() <= max) return s;
    size_t n = max;
    while (n > 0 && ((unsigned char)s[n] & 0xC0) == 0x80) n--;  // s[n] continues a character: step back to its first byte
    return s.substr(0, n);
}

void ServerSession::setMetadata(const TrackMetadata& metadata) {
    if (metadataSent_ && metadata == metadata_) return;
    metadata_ = metadata;
    if (metadataActive_ && phase_ == Active) sendMetadata();
}

void ServerSession::sendMetadata() {
    Json o = Json::object();
    o.set("timestamp", Json::integer(hooks_.nowMicros()));  // takes effect now, on the clock of the server
    if (!metadata_.title.empty()) o.set("title", Json::string(cutUtf8(metadata_.title, 255)));
    if (!metadata_.artist.empty()) o.set("artist", Json::string(cutUtf8(metadata_.artist, 255)));
    if (!metadata_.albumArtist.empty()) o.set("album_artist", Json::string(cutUtf8(metadata_.albumArtist, 255)));
    if (!metadata_.album.empty()) o.set("album", Json::string(cutUtf8(metadata_.album, 255)));
    if (metadata_.year > 0) o.set("year", Json::integer(metadata_.year));
    if (metadata_.track >= 1) o.set("track", Json::integer(metadata_.track));
    if (metadata_.hasProgress) {
        Json p = Json::object();
        p.set("track_progress", Json::integer(metadata_.progressMs < 0 ? 0 : metadata_.progressMs));
        p.set("track_duration", Json::integer(metadata_.durationMs < 0 ? 0 : metadata_.durationMs));
        p.set("playback_speed", Json::integer(metadata_.speedMilli < 0 ? 0 : metadata_.speedMilli));
        o.set("progress", p);
    }
    Json state = Json::object();
    state.set("metadata", o);
    sendJson(message("server/state", state).dump());
    metadataSent_ = true;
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
    if (phase_ != Active && phase_ != Held && now - startedAt_ > kHandshakeLimit) return close("handshake timeout");
    // a held connection carries no traffic of its own: the client's clock only runs for an active role
    if (phase_ == Active && now - lastRx_ > kIdleLimit) return close("no traffic");
    if (pairingPending() && now - pairWaitSince_ > pairWaitLimit()) failPairing("timeout");
    if (unpairSent_ && now - unpairSentAt_ > kUnpairGrace) close("unpaired");
}

int64_t ServerSession::pairWaitLimit() const {
    if (pairState_ == PairState::CodeWaitInit) return kCodeInitLimit;
    if (pairState_ == PairState::CodeWaitCode) return kCodeEntryLimit;
    return kPairWaitLimit;
}

bool ServerSession::canStream() const { return phase_ == Active && client_.hasPlayer && !reNoise_; }

bool ServerSession::canViz() const { return phase_ == Active && vizActive_ && !reNoise_; }

bool ServerSession::startVisualizer(const VizServerConfig& config) {
    if (!canViz() || !config.any()) return false;
    Json start = Json::object();
    start.set("server_transmitted", Json::integer(hooks_.nowMicros()));
    start.set("visualizer", vizServerStreamObject(config));
    if (!vizStreaming_) vizOutstanding_.clear();
    vizStreaming_ = true;
    sendJson(message("stream/start", start).dump());
    return true;
}

uint32_t ServerSession::visualizerOutstandingBytes() {
    int64_t now = hooks_.nowMicros();
    while (!vizOutstanding_.empty() && vizOutstanding_.front().first <= now) vizOutstanding_.pop_front();
    uint64_t sum = 0;
    for (const auto& f : vizOutstanding_) sum += f.second;
    return sum > 0xFFFFFFFFu ? 0xFFFFFFFFu : (uint32_t)sum;
}

bool ServerSession::sendVisualizerFrame(uint8_t type, int64_t timestampMicros, const std::vector<uint8_t>& body) {
    if (!vizStreaming_ || !canViz() || type < kVizLoudness || type > kVizPeak || body.size() < 8) return false;
    if (timestampMicros <= hooks_.nowMicros()) return false;  // already past: the client would drop it
    uint32_t size = (uint32_t)body.size() + 1;
    if ((uint64_t)visualizerOutstandingBytes() + size > client_.vizBufferCapacity) return false;
    sendMessage(type, body.data(), body.size());
    if (phase_ == Closed) return false;
    vizOutstanding_.emplace_back(timestampMicros, size);
    return true;
}

void ServerSession::clearVisualizer() {
    if (!canViz()) return;
    Json p = Json::object();
    p.set("server_transmitted", Json::integer(hooks_.nowMicros()));
    Json roles = Json::array();
    roles.push(Json::string("visualizer"));
    p.set("roles", roles);
    vizOutstanding_.clear();
    sendJson(message("stream/clear", p).dump());
}

void ServerSession::endVisualizer() {
    if (!canViz() || !vizStreaming_) return;
    Json p = Json::object();
    Json roles = Json::array();
    roles.push(Json::string("visualizer"));
    p.set("roles", roles);
    vizStreaming_ = false;
    vizOutstanding_.clear();
    sendJson(message("stream/end", p).dump());
}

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
    reserveSendBuffers();
    plain_.resize(13 + len);  // the id, the 12 bytes of the header, the audio: built in place, no copy of the body
    plain_[0] = (uint8_t)kAudioChunkId;
    putBe64(plain_.data() + 1, timestampMicros);
    putBe32(plain_.data() + 9, sendAhead);
    memcpy(plain_.data() + 13, audio, len);
    sendPlain(plain_.size());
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
