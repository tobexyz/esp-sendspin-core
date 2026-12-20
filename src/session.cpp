#include "session.h"

#include <cstring>

#include "pairing_codes.h"
#include "sp_base64.h"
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
const int64_t kPairAttemptLimit = 120000000;  // the attempt timeout of a pairing (recommended by the specification)
const int64_t kBurstTimeout = 2000000;
const int64_t kBurstInterval = 3000000;

/// The key of a role in the payloads ("player" for "player@v1").
std::string keyOf(const char* id) {
    std::string s(id);
    return s.substr(0, s.find('@'));
}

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
      psk_(PskKind::Sentinel),
      rehandshaking_(false),
      stateDirty_(false),
      pairingIndex_(0),
      pairPending_(false),
      pairStartedAt_(0),
      haveActiveRoles_(false),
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
    memset(pendingPsk_, 0, sizeof(pendingPsk_));
}

void Session::close(const char* reason) {
    if (phase_ == Closed) return;
    phase_ = Closed;
    closeReason_ = reason;
    roleActive_ = false;
    playback_ = false;
    for (Slot& slot : roles_) {
        if (slot.dataActive) slot.role->onActive(false);
        slot.chosen = slot.dataActive = false;
        slot.role->onStreamEnd();
    }
    transport_.wipe();
    noise_.reset();
    pairPending_ = false;
    memset(pendingPsk_, 0, sizeof(pendingPsk_));
    party_.wipe();
    code_ = Code::None;
    if (cfg_.window != nullptr) cfg_.window->release(this);
}

void Session::onDisconnected() { close("disconnected"); }

void Session::addRole(Role* role) {
    if (role == nullptr) return;
    roles_.push_back(Slot{role, false, false});
    role->bind(this);
}

void Session::start() {
    startedAt_ = lastRx_ = hooks_.nowMicros();
    Json p = Json::object();
    p.set("client_id", Json::string(base64UrlEncode(cfg_.staticPublic, 32)));
    p.set("version", Json::integer(1));
    p.set("suite", Json::string(suiteName(cfg_.suite)));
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

void Session::sendJson(const std::string& json) {
    if (rehandshaking_) return;  // between the first message of a re-handshake and the next activation only the handshake goes out
    sendMessage(kJsonId, (const uint8_t*)json.data(), json.size());
}

void Session::goodbye(const char* reason) {
    Json g = Json::object();
    g.set("reason", Json::string(reason));
    sendProtocol(message("client/goodbye", g).dump());
}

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
        if (type->asString() == "server/error") {  // the server cannot accept client/init: the reason is for the log and the status page
            const Json* reason = payload->get("reason");
            return close(("the server refused: " + (reason != nullptr && reason->isString() ? reason->asString().substr(0, 32) : std::string("unknown"))).c_str());
        }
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
    std::vector<uint8_t> m2;
    NoiseTransport next;
    PskKind kind;
    if (!answerHandshake((const uint8_t*)prologue.data(), prologue.size(), m1, true, m2, next, kind)) return close("handshake failed");
    Json out = Json::object();
    out.set("data", Json::string(base64UrlEncode(m2.data(), m2.size())));
    hooks_.sendText(message("noise/handshake", out).dump());
    transport_ = next;
    psk_ = kind;
    pairingIndex_ = 0;
    if (kind == PskKind::LongTerm && cfg_.records != nullptr) cfg_.records->touch(serverId_);
    phase_ = WaitServerHello;
}

/// Picks the PSK the server's message 1 names (see Pre-Shared Key). A miss in the initial handshake falls back to the Sentinel PSK (Sentinel Fallback), in a re-handshake it fails.
bool Session::choosePsk(const std::string& id, const std::string& category, bool initial, uint8_t psk[32], PskKind& kind) {
    if (category == "lt" && cfg_.records != nullptr) {
        const PairingRecord* r = cfg_.records->findByPskId(id);
        if (r != nullptr) {
            if (r->peerId != serverId_) return false;  // the PSK belongs to another server: the handshake fails
            memcpy(psk, r->psk, 32);
            kind = PskKind::LongTerm;
            return true;
        }
    } else if (category == "pr" && cfg_.hasPairingPsk && pskId(cfg_.pairingPsk) == id) {
        memcpy(psk, cfg_.pairingPsk, 32);
        kind = PskKind::Pairing;
        return true;
    }
    sentinelPsk(psk);
    bool namesSentinel = category == "sn" && id == pskId(psk);
    if (!initial && !namesSentinel) return false;  // a miss in a re-handshake fails
    sentinelPsk(psk);
    kind = PskKind::Sentinel;
    return true;
}

/// Reads message 1 and writes message 2; the transport keys come out in {@code next}.
bool Session::answerHandshake(const uint8_t* prologue, size_t prologueLen, const std::vector<uint8_t>& m1, bool initial, std::vector<uint8_t>& m2,
                              NoiseTransport& next, PskKind& kind) {
    NoiseResponder responder(prologue, prologueLen, cfg_.staticPrivate, cfg_.staticPublic, serverStatic_, cfg_.suite);
    std::string payload1;
    if (!responder.readMessage1(m1.data(), m1.size(), payload1)) return false;
    Json p1;
    if (!Json::parse(payload1, p1)) return false;
    const Json* id = p1.get("psk_id");
    const Json* cat = p1.get("psk_category");
    if (id == nullptr || !id->isString() || id->asString().size() != 43 || cat == nullptr || !cat->isString()) return false;
    const std::string& c = cat->asString();
    if (c != "sn" && c != "pr" && c != "lt") return false;
    uint8_t psk[32], eph[32];
    if (!choosePsk(id->asString(), c, initial, psk, kind)) return false;
    hooks_.randomBytes(eph, 32);
    static const uint8_t empty[2] = {'{', '}'};
    bool ok = responder.writeMessage2(empty, 2, psk, eph, m2);
    memset(eph, 0, 32);
    memset(psk, 0, 32);
    if (!ok) return false;
    responder.split(next);
    return true;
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
    for (Slot& slot : roles_) {
        if (!slot.role->takesBinary(id)) continue;
        if (!slot.dataActive) return;  // the data of a role that is not active, or without the playback activity, is ignored
        int r = slot.role->onBinary(id, body, len);
        if (r < 0) return close("invalid message of a role");
        if (r > 0) frames_++;
        return;
    }
    // artwork and the rest belong to roles this client does not have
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
    if (t == "server/command") return onCommand(*payload);
    if (t == "noise/handshake") return onRehandshake(*payload);
    if (t == "server/pair-finalize") return onPairFinalize();
    if (t == "server/pair-auth") return onPairAuth(*payload);
    if (t == "server/pair-confirm") return onPairConfirm(*payload);
    if (t == "server/unpair") return onUnpair();
    if (t == "pair/abort") {
        if (pairPending_ || codeAttempt() || code_ == Code::Held) {
            pairPending_ = false;
            memset(pendingPsk_, 0, 32);
            pairingResult_ = "aborted";
            endCodeAttempt(false);
        }
        return;
    }
    if (t == "server/state" || t == "group/update") {
        for (Slot& slot : roles_) {
            if (!slot.chosen) continue;
            if (t == "server/state") slot.role->onServerState(*payload);
            else slot.role->onGroupUpdate(*payload);
        }
        return;
    }
    // server/command, and unknown types are ignored here (server/command is read by the roles that have commands)
}

void Session::onServerHello(const Json& payload) {
    if (phase_ != WaitServerHello) return close("a second server/hello");
    const Json* name = payload.get("name");
    if (name != nullptr && name->isString()) serverName_ = name->asString().substr(0, 64);
    Json hello = Json::object();
    hello.set("name", Json::string(cfg_.name));
    Json roles = Json::array();
    for (const Slot& slot : roles_) roles.push(Json::string(slot.role->id()));
    hello.set("supported_roles", roles);
    Json methods = Json::object();
    Json psk = Json::object();
    Json where = Json::array();
    where.push(Json::string("device"));
    psk.set("locations", where);
    methods.set("pairing_psk", psk);
    if (staticCodeOffered()) {
        Json code = Json::object();
        Json where2 = Json::array();
        where2.push(Json::string("device"));
        code.set("locations", where2);
        methods.set("static_pairing_code", code);
    }
    hello.set("supported_pair_methods", methods);
    Json unpaired = Json::object();
    unpaired.set("enabled", Json::boolean(cfg_.allowUnpaired));
    hello.set("unpaired_access", unpaired);
    for (const Slot& slot : roles_) slot.role->addHello(hello);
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
    bool playback = false, pairing = false, unknown = false;
    for (size_t i = 0; i < acts->size(); i++) {
        if (!acts->at(i).isString()) return close("bad activities");
        const std::string& a = acts->at(i).asString();
        if (a == "playback") playback = true;
        else if (a == "pairing") pairing = true;
        else unknown = true;
    }
    const Json* activeRoles = payload.get("active_roles");
    bool rolesListed = false;
    if (activeRoles != nullptr) {
        if (!activeRoles->isArray() || activeRoles->size() > 16) return close("bad active_roles");
        for (size_t i = 0; i < activeRoles->size(); i++) {
            if (!activeRoles->at(i).isString()) return close("bad active_roles");
        }
        rolesListed = activeRoles->size() > 0;
    }
    // an activation ends an attempt that was not finalised and a re-handshake
    if (pairPending_) {
        pairPending_ = false;
        memset(pendingPsk_, 0, 32);
    }
    endCodeAttempt(false);  // an abandoned attempt neither closes nor exhausts the pairing window
    discardPairing_ = false;
    bool wasRehandshake = rehandshaking_;
    rehandshaking_ = false;
    bool unpaired = psk_ != PskKind::LongTerm;

    // the activation is admissible or it is rejected by the first rule that applies
    if (!unknown && !(pairing && !unpaired) && unpaired && !cfg_.allowUnpaired && (playback || rolesListed)) {
        goodbye("pairing_required");
        return close("pairing required");
    }
    if (unknown || (pairing && !unpaired)) {
        goodbye("unauthorized");
        return close("unauthorized");
    }
    std::string method;
    if (pairing) {
        const Json* p = payload.get("pairing");
        const Json* m = p != nullptr && p->isObject() ? p->get("method") : nullptr;
        if (m != nullptr && m->isString()) method = m->asString();
        pairingIndex_++;  // every pairing activation counts, also one that is refused: the server counts it
        bool ok = (method == "pairing_psk" && psk_ == PskKind::Pairing && cfg_.hasPairingPsk && cfg_.records != nullptr) ||
                  (method == "static_pairing_code" && psk_ == PskKind::Sentinel && staticCodeOffered() && cfg_.records != nullptr);
        if (!ok) {
            Json a = Json::object();
            a.set("reason", Json::string("method_not_supported"));
            sendJson(message("pair/abort", a).dump());
            return;  // the connection stays open
        }
    }
    // active_roles: required on the first activation (omitted: empty), kept when a later one omits it
    if (activeRoles != nullptr || !haveActiveRoles_) {
        activeRoleIds_.clear();
        if (activeRoles != nullptr) {
            for (size_t i = 0; i < activeRoles->size(); i++) activeRoleIds_.push_back(activeRoles->at(i).asString());
        }
        haveActiveRoles_ = true;
    }
    bool capable = !unpaired || cfg_.allowUnpaired;  // the connection may carry roles
    roleActive_ = false;
    playback_ = playback && capable;
    for (Slot& slot : roles_) {
        bool listed = false;
        if (capable) {
            for (const std::string& id : activeRoleIds_) {
                if (id == slot.role->id()) listed = true;
            }
        }
        slot.chosen = listed;
        roleActive_ = roleActive_ || listed;
        bool data = listed && playback_;
        if (data != slot.dataActive) {
            slot.dataActive = data;
            slot.role->onActive(data);
        }
    }
    phase_ = Active;
    if (roleActive_ && !stateSent_) {
        sendState();
        stateSent_ = true;
        burstNextAt_ = 0;  // the first clock burst may start at once
    } else if (wasRehandshake && stateDirty_) {
        sendState();
    }
    stateDirty_ = false;
    if (!roleActive_) stateSent_ = false;
    if (pairing) {
        if (method == "pairing_psk") startPairingPsk(pairingIndex_);
        else startCodePairing();
    }
}

/// The static pairing code flow, client side. The attempt is gesture-gated: without an open pairing window the client says it holds back (client/pair-pending);
/// tick() starts the attempt when the gesture opens the window.
void Session::startCodePairing() {
    code_ = Code::Held;
    if (cfg_.window->tryStart(this, hooks_.nowMicros())) return beginCodeAttempt();
    std::string hint = cfg_.gestureHint.substr(0, 200);
    Json p = Json::object();
    p.set("pairing_index", Json::integer((int64_t)pairingIndex_));
    if (!hint.empty()) p.set("message", Json::string(hint));
    sendJson(message("client/pair-pending", p).dump());
}

void Session::beginCodeAttempt() {
    code_ = Code::Init;
    pairStartedAt_ = hooks_.nowMicros();
    Json init = Json::object();
    init.set("pairing_index", Json::integer((int64_t)pairingIndex_));
    sendJson(message("client/pair-init", init).dump());
}

/// Ends the attempt locally. @param discardInFlight the pairing messages of the server that crossed our end are dropped silently until the next activation
void Session::endCodeAttempt(bool discardInFlight) {
    party_.wipe();
    code_ = Code::None;
    if (discardInFlight) discardPairing_ = true;
}

/// This client ends the attempt: pair/abort with the reason; the attempt's messages that are still in flight are discarded.
void Session::abortAttempt(const char* reason) {
    Json a = Json::object();
    a.set("reason", Json::string(reason));
    sendJson(message("pair/abort", a).dump());
    pairPending_ = false;
    memset(pendingPsk_, 0, 32);
    endCodeAttempt(true);
}

void Session::onPairAuth(const Json& payload) {
    if (discardPairing_) return;
    if (code_ != Code::Init) return close("server/pair-auth out of sequence");
    const Json* v = payload.get("pake_msg_1");
    std::vector<uint8_t> share;
    if (v == nullptr || !v->isString() || !base64UrlDecode(v->asString(), share) || share.size() != 32) return close("bad pake_msg_1");
    pakeSid_ = pakeSid(transport_.handshakeHash(), pairingIndex_, 1);
    uint8_t scalar[32];
    hooks_.randomBytes(scalar, 32);
    party_.start(false, std::vector<uint8_t>(cfg_.staticCode.begin(), cfg_.staticCode.end()), pakeSid_, scalar);
    memset(scalar, 0, sizeof(scalar));
    if (!party_.finish(share.data())) {
        party_.wipe();
        code_ = Code::None;
        return close("bad pake_msg_1");  // a share that encodes a point of small order: a protocol error
    }
    Json out = Json::object();
    out.set("pake_msg_2", Json::string(base64UrlEncode(party_.share(), 32)));
    sendJson(message("client/pair-auth", out).dump());
    code_ = Code::Authed;
}

void Session::onPairConfirm(const Json& payload) {
    if (discardPairing_) return;
    if (code_ != Code::Authed) return close("server/pair-confirm out of sequence");
    const Json* v = payload.get("server_kc");
    std::vector<uint8_t> tag;
    if (v == nullptr || !v->isString() || !base64UrlDecode(v->asString(), tag) || tag.size() != 64) return close("bad server_kc");
    if (!party_.verifyPeerTag(tag.data())) {
        // the code is not the one of this device (or somebody else is on the line): the attempt counts against the window
        if (cfg_.window != nullptr) cfg_.window->attemptFailed();
        pairingResult_ = "aborted";
        return abortAttempt("pairing_code_mismatch");
    }
    uint8_t mine[64];
    party_.tag(mine);
    Json confirm = Json::object();
    confirm.set("client_kc", Json::string(base64UrlEncode(mine, 64)));
    sendJson(message("client/pair-confirm", confirm).dump());
    // the new long-term PSK, sealed under the key of the run; sent at once, without waiting for the server
    hooks_.randomBytes(pendingPsk_, 32);
    uint8_t sn[32];
    sentinelPsk(sn);
    if (memcmp(pendingPsk_, sn, 32) == 0) return close("bad random");
    uint8_t wrapped[48];
    wrapValue(transport_.suite(), WrapKind::Psk, pakeSid_, party_.sessionKey(), pendingPsk_, wrapped);
    Json fin = Json::object();
    fin.set("wrapped_psk", Json::string(base64UrlEncode(wrapped, 48)));
    sendJson(message("client/pair-finalize", fin).dump());
    party_.wipe();
    code_ = Code::Confirmed;
    pairPending_ = true;
}

/// The Pairing PSK flow, client side: pair-init and pair-finalize go out together (the specification: without waiting for the server).
void Session::startPairingPsk(uint32_t index) {
    hooks_.randomBytes(pendingPsk_, 32);
    uint8_t sn[32];
    sentinelPsk(sn);
    if (memcmp(pendingPsk_, sn, 32) == 0 || memcmp(pendingPsk_, cfg_.pairingPsk, 32) == 0) return close("bad random");
    pairPending_ = true;
    pairStartedAt_ = hooks_.nowMicros();
    Json init = Json::object();
    init.set("pairing_index", Json::integer((int64_t)index));
    sendJson(message("client/pair-init", init).dump());
    Json fin = Json::object();
    fin.set("long_term_psk", Json::string(base64UrlEncode(pendingPsk_, 32)));
    sendJson(message("client/pair-finalize", fin).dump());
}

void Session::onPairFinalize() {
    if (discardPairing_) return;  // in flight after this client ended the attempt
    if (!pairPending_ || cfg_.records == nullptr) return close("unexpected server/pair-finalize");
    // both sides keep the record now; a server that is already known gets its record replaced
    std::vector<std::string> pinned;
    cfg_.records->put(serverId_, pendingPsk_, pinned, serverName_);
    pairPending_ = false;
    memset(pendingPsk_, 0, 32);
    pairingResult_ = "paired";
    if (code_ == Code::Confirmed) {
        code_ = Code::None;
        if (cfg_.window != nullptr) cfg_.window->completed();  // a completed pairing closes the window
    }
    hooks_.recordsChanged();
}

void Session::onUnpair() {
    if (psk_ != PskKind::LongTerm || cfg_.records == nullptr) return;  // an unpaired session ignores it
    cfg_.records->remove(serverId_);
    pairingResult_ = "unpaired";
    hooks_.recordsChanged();
    goodbye("unpaired");
    close("unpaired by the server");
}

/// The server re-runs the handshake inside the connection (to the PSK of a new pairing, or to rotate the keys). Message 2 goes out under the old keys, everything after under the new ones.
void Session::onRehandshake(const Json& payload) {
    if (phase_ < WaitActivation) return close("a re-handshake before the hello");
    const Json* d = payload.get("data");
    std::vector<uint8_t> m1;
    if (d == nullptr || !d->isString() || !base64UrlDecode(d->asString(), m1)) return close("bad noise data");
    std::vector<uint8_t> m2;
    NoiseTransport next;
    PskKind kind;
    if (!answerHandshake(transport_.handshakeHash(), 32, m1, false, m2, next, kind)) return close("re-handshake failed");
    Json out = Json::object();
    out.set("data", Json::string(base64UrlEncode(m2.data(), m2.size())));
    sendProtocol(message("noise/handshake", out).dump());  // still under the old keys
    transport_ = next;
    psk_ = kind;
    pairingIndex_ = 0;
    endCodeAttempt(false);
    discardPairing_ = false;
    pairPending_ = false;
    memset(pendingPsk_, 0, 32);
    rehandshaking_ = true;
    if (kind == PskKind::LongTerm && cfg_.records != nullptr) cfg_.records->touch(serverId_);
}

void Session::sendState() {
    if (phase_ == Closed || phase_ < WaitActivation) return;
    if (rehandshaking_) {
        stateDirty_ = true;
        return;
    }
    Json p = Json::object();
    p.set("available", Json::boolean(true));
    for (const Slot& slot : roles_) {
        if (slot.chosen) slot.role->addState(p);
    }
    sendJson(message("client/state", p).dump());
}

/// Whether a role is addressed by the {@code roles} filter of a stream message (no filter: every role).
bool Session::chosen(const Json& rolesFilter, const Role* role) const {
    if (!rolesFilter.isArray()) return true;
    // the specification names the roles without their version ("player", "visualizer"); the full identifier is accepted as well
    std::string key = keyOf(role->id());
    for (size_t i = 0; i < rolesFilter.size(); i++) {
        if (rolesFilter.at(i).isString() && (rolesFilter.at(i).asString() == key || rolesFilter.at(i).asString() == role->id())) return true;
    }
    return false;
}

void Session::onStreamStart(const Json& payload) {
    for (Slot& slot : roles_) {
        int r = slot.role->onStreamStart(payload, slot.dataActive);
        if (r < 0) return close("bad stream/start object of a role");
    }
}

void Session::onStreamClear(const Json& payload) {
    const Json* roles = payload.get("roles");
    if (roles != nullptr && !roles->isArray()) return close("bad roles");
    Json none;
    std::vector<Slot*> addressed;
    for (Slot& slot : roles_) {
        if (slot.dataActive && chosen(roles != nullptr ? *roles : none, slot.role)) addressed.push_back(&slot);
    }
    if (addressed.empty()) return;
    const Json* from = payload.get("from_timestamp");
    if (from != nullptr && !from->isInt()) return close("bad from_timestamp");
    for (Slot* slot : addressed) slot->role->onStreamClear(from != nullptr, from != nullptr ? from->asInt() : 0);
}

void Session::onStreamEnd(const Json& payload) {
    const Json* roles = payload.get("roles");
    if (roles != nullptr && !roles->isArray()) return close("bad roles");
    Json none;
    for (Slot& slot : roles_) {
        if (chosen(roles != nullptr ? *roles : none, slot.role)) slot.role->onStreamEnd();
    }
}

void Session::onCommand(const Json& payload) {
    for (Slot& slot : roles_) {
        if (!slot.chosen) continue;
        std::string key = keyOf(slot.role->id());
        const Json* command = payload.get(key.c_str());
        if (command != nullptr && command->isObject()) slot.role->onCommand(*command);
    }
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
    if (phase_ != Active || !roleActive_ || !stateSent_ || rehandshaking_) return;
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
    if (code_ == Code::Held && cfg_.window != nullptr && cfg_.window->tryStart(this, now)) beginCodeAttempt();
    if ((pairPending_ || codeAttempt()) && now - pairStartedAt_ > kPairAttemptLimit) {
        pairingResult_ = "timeout";
        abortAttempt("attempt_timeout");  // neither closes nor exhausts the window
        discardPairing_ = true;
    }
    serveClock();
    for (Slot& slot : roles_) slot.role->tick(now);
}

}  // namespace sp
