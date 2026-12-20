// The Sendspin client session: the opening exchange (client/init, server/init, the Noise handshake with the Sentinel PSK), the encrypted messages (hello,
// activation, state, clock, stream) and the dispatch to the roles (see role.h: the visualizer, the player). It knows no sockets: the owner gives it the
// messages of the WebSocket and sends what it asks to send.
#pragma once
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "clock.h"
#include "cpace.h"
#include "noise.h"
#include "pairing_records.h"
#include "pairing_window.h"
#include "role.h"

namespace sp {

struct SessionConfig {
    std::string name = "Sendspin device";
    std::string productName = "esp-sendspin-core";
    std::string softwareVersion;
    uint8_t staticPrivate[32] = {0};
    uint8_t staticPublic[32] = {0};
    /// Whether a server that this client is not paired with may use it (the client's "unpaired access").
    bool allowUnpaired = true;
    /// The pairing PSK of this device (32 bytes from a CSPRNG, kept across reboots) and whether it has one. Without it the Pairing PSK method is not available.
    uint8_t pairingPsk[32] = {0};
    bool hasPairingPsk = false;
    /// The long-term PSKs of the servers this client is paired with (not owned; null: no pairing records, every session is keyed by the Sentinel PSK).
    PairingRecords* records = nullptr;
    /// The static pairing code of this device: 8 digits drawn from a CSPRNG per device, shown on the device (its web page, a label). Empty: the static_pairing_code
    /// method is not offered. It is offered only together with {@link #window}: every code attempt is gated by a pairing window.
    std::string staticCode;
    /// The pairing window of the device (not owned): an operator gesture on the device opens it. Null: no code-based pairing.
    PairingWindow* window = nullptr;
    /// What client/pair-pending tells the operator to do while the attempt waits for the window (at most 200 bytes).
    std::string gestureHint = "Press the pairing button on the device";
    /// The cipher suite this client announces in client/init. A client needs only one; ChaChaPoly suits devices without AES hardware.
    Suite suite = Suite::ChaChaPoly;
};

/// The PSK that keys a session (see the Pre-Shared Key section of the specification).
enum class PskKind { Sentinel, Pairing, LongTerm };

/// What the session needs of its owner.
class SessionHooks {
public:
    virtual ~SessionHooks() {}
    virtual void sendText(const std::string& text) = 0;
    virtual void sendBinary(const uint8_t* data, size_t len) = 0;
    /// Monotonic microseconds of this device.
    virtual int64_t nowMicros() = 0;
    virtual void randomBytes(uint8_t* out, size_t len) = 0;
    /// The pairing records changed (a pairing finished, a server unpaired this client): the owner persists them.
    virtual void recordsChanged() {}
};

class Session : public RoleContext {
public:
    enum Phase { Idle, WaitServerInit, WaitNoise, WaitServerHello, WaitActivation, Active, Closed };

    Session(const SessionConfig& config, SessionHooks& hooks);

    /// Adds a role (not owned; it must live as long as the session). Before {@link #start()}. The role gets the context of the session.
    void addRole(Role* role);

    /// The WebSocket is open: sends client/init.
    void start();
    /// A message of the WebSocket.
    void onMessage(bool text, const uint8_t* data, size_t len);
    /// Call a few times a second: the clock bursts and the idle limit.
    void tick();
    /// The connection ended (the owner closes the socket).
    void onDisconnected();

    Phase phase() const { return phase_; }
    bool closed() const { return phase_ == Closed; }
    const std::string& closeReason() const { return closeReason_; }
    const std::string& serverName() const { return serverName_; }
    const std::string& serverId() const { return serverId_; }
    /// The server chose at least one role of this client.
    bool roleActive() const { return roleActive_; }
    /// The server declared the playback activity (the data of the active roles may come).
    bool playback() const { return playback_; }
    /// The PSK that keys the session now and whether it is a paired one (a long-term PSK).
    PskKind psk() const { return psk_; }
    bool paired() const { return psk_ == PskKind::LongTerm; }
    /// A pairing attempt is in progress (the new PSK was sent, the server has not confirmed yet).
    bool pairing() const { return pairPending_; }
    /// What the server did last about pairing, for the status page: "", "paired", "unpaired", "aborted", "timeout".
    const std::string& pairingResult() const { return pairingResult_; }
    /// A code-based attempt waits for the pairing window (client/pair-pending was sent).
    bool awaitingGesture() const { return code_ == Code::Held; }
    /// A code-based attempt is running (from client/pair-init to its end).
    bool codeAttempt() const { return code_ == Code::Init || code_ == Code::Authed || code_ == Code::Confirmed; }
    bool hasClock() override { return clock_.hasEstimate(); }
    int64_t localTimeOfServer(int64_t serverMicros) override { return serverMicros - clock_.offsetMicros(); }
    int64_t serverNowMicros() override { return clock_.serverTimeAt(hooks_.nowMicros()); }
    int64_t localNowMicros() override { return hooks_.nowMicros(); }
    void sendJson(const std::string& json) override;
    void sendState() override;
    /// Binary messages that a role took, for the status page.
    uint32_t frames() const { return frames_; }

private:
    void close(const char* reason);
    void handleText(const uint8_t* data, size_t len);
    void handleTransport(const uint8_t* data, size_t len);
    void handleMessage(int id, const uint8_t* body, size_t len);
    void handleJson(const uint8_t* body, size_t len);
    void sendMessage(int id, const uint8_t* body, size_t len);
    void onServerHello(const Json& payload);
    void onActivate(const Json& payload);
    void onRehandshake(const Json& payload);
    void onPairFinalize();
    void onUnpair();
    void startPairingPsk(uint32_t index);
    void startCodePairing();
    void beginCodeAttempt();
    void endCodeAttempt(bool discardInFlight);
    void onPairAuth(const Json& payload);
    void onPairConfirm(const Json& payload);
    void abortAttempt(const char* reason);
    bool staticCodeOffered() const { return !cfg_.staticCode.empty() && cfg_.window != nullptr; }
    bool answerHandshake(const uint8_t* prologue, size_t prologueLen, const std::vector<uint8_t>& m1, bool initial, std::vector<uint8_t>& m2,
                         NoiseTransport& next, PskKind& kind);
    bool choosePsk(const std::string& pskId, const std::string& category, bool initial, uint8_t psk[32], PskKind& kind);
    void sendProtocol(const std::string& json) { sendMessage(0, (const uint8_t*)json.data(), json.size()); }
    void goodbye(const char* reason);
    void onStreamStart(const Json& payload);
    void onStreamClear(const Json& payload);
    void onStreamEnd(const Json& payload);
    void onCommand(const Json& payload);
    void onServerTime(const Json& payload);
    void serveClock();
    bool chosen(const Json& rolesFilter, const Role* role) const;

    SessionConfig cfg_;
    SessionHooks& hooks_;
    Phase phase_;
    std::string closeReason_;
    std::string clientInit_;
    std::string serverInit_;
    std::string serverId_;
    std::string serverName_;
    uint8_t serverStatic_[32];
    std::unique_ptr<NoiseResponder> noise_;
    NoiseTransport transport_;
    PskKind psk_;
    bool rehandshaking_;   // a re-handshake answered: until the next server/activate no application message goes out
    bool stateDirty_;      // client/state was asked for during the re-handshake
    uint32_t pairingIndex_;  // pairing activations received since the last Noise handshake
    bool pairPending_;
    uint8_t pendingPsk_[32];
    int64_t pairStartedAt_;
    std::string pairingResult_;
    // the code-based flow: the attempt, its CPace run, and whether pairing messages are discarded until the next activation (this client ended the attempt)
    enum class Code { None, Held, Init, Authed, Confirmed };
    Code code_ = Code::None;
    bool discardPairing_ = false;
    cpace::Party party_;
    std::vector<uint8_t> pakeSid_;
    bool haveActiveRoles_;
    std::vector<std::string> activeRoleIds_;

    /// A role of this session: chosen by the server (listed in active_roles), and whether its data may come (chosen and the playback activity).
    struct Slot {
        Role* role;
        bool chosen;
        bool dataActive;
    };
    std::vector<Slot> roles_;
    bool roleActive_;
    bool playback_;
    bool stateSent_;
    ServerClock clock_;
    uint32_t frames_;
    int64_t lastRx_;
    int64_t startedAt_;

    // fragments of a larger message
    int fragType_;
    std::vector<uint8_t> fragBuf_;
    bool fragDiscard_;

    // the clock bursts
    int burstSent_;
    int64_t burstT1_;
    int64_t burstSentAt_;
    int64_t burstNextAt_;
};

}  // namespace sp
