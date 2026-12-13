// The Sendspin client session: the opening exchange (client/init, server/init, the Noise handshake with the Sentinel PSK), the encrypted messages (hello,
// activation, state, clock, stream) and the dispatch to the roles (see role.h: the visualizer, the player). It knows no sockets: the owner gives it the
// messages of the WebSocket and sends what it asks to send.
#pragma once
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "clock.h"
#include "noise.h"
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
};

/// What the session needs of its owner.
class SessionHooks {
public:
    virtual ~SessionHooks() {}
    virtual void sendText(const std::string& text) = 0;
    virtual void sendBinary(const uint8_t* data, size_t len) = 0;
    /// Monotonic microseconds of this device.
    virtual int64_t nowMicros() = 0;
    virtual void randomBytes(uint8_t* out, size_t len) = 0;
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
