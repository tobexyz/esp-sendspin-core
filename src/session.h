// The Sendspin client that is only a visualizer: the opening exchange (client/init, server/init, the Noise handshake with the Sentinel PSK),
// the encrypted messages (hello, activation, state, clock, stream, visualizer data). It knows no sockets: the owner gives it the messages
// of the WebSocket and sends what it asks to send.
#pragma once
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "clock.h"
#include "noise.h"
#include "visualizer.h"

namespace sp {

struct SessionConfig {
    std::string name = "Music visualizer";
    std::string productName = "esp-musicvisualizer";
    std::string softwareVersion;
    uint8_t staticPrivate[32] = {0};
    uint8_t staticPublic[32] = {0};
    /// Whether a server that this client is not paired with may use it (the client's "unpaired access").
    bool allowUnpaired = true;
    VizRequest request;
    uint32_t bufferCapacity = 24 * 1024;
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

class Session {
public:
    enum Phase { Idle, WaitServerInit, WaitNoise, WaitServerHello, WaitActivation, Active, Closed };

    Session(const SessionConfig& config, SessionHooks& hooks);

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
    /// The server decided that this client visualizes (the role is active and the playback activity is declared).
    bool visualizing() const { return roleActive_ && playback_ && viz_.active(); }
    bool roleActive() const { return roleActive_; }
    bool playback() const { return playback_; }
    bool hasClock() const { return clock_.hasEstimate(); }
    int64_t serverNowMicros() { return clock_.serverTimeAt(hooks_.nowMicros()); }
    /// What the display shows now.
    VizView view() { return viz_.view(serverNowMicros()); }
    VizStream& stream() { return viz_; }
    /// Messages received, for the status page.
    uint32_t frames() const { return frames_; }

private:
    void close(const char* reason);
    void handleText(const uint8_t* data, size_t len);
    void handleTransport(const uint8_t* data, size_t len);
    void handleMessage(int id, const uint8_t* body, size_t len);
    void handleJson(const uint8_t* body, size_t len);
    void sendJson(const std::string& json);
    void sendMessage(int id, const uint8_t* body, size_t len);
    void onServerHello(const Json& payload);
    void onActivate(const Json& payload);
    void onStreamStart(const Json& payload);
    void onStreamClear(const Json& payload);
    void onStreamEnd(const Json& payload);
    void onServerTime(const Json& payload);
    void sendState();
    void serveClock();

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

    bool roleActive_;
    bool playback_;
    bool stateSent_;
    ServerClock clock_;
    VizStream viz_;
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
