// The Sendspin server session: the server's end of one connection to one client, in the mode where the server dials the client (the client announces
// itself with mDNS and listens). It runs the opening exchange (server/init, the Noise handshake as the initiator), reads the hello of the client, activates the
// roles it serves, answers the clock of the client, and sends the stream of the player role (stream/start, the audio chunks with their server timestamps,
// stream/clear, stream/end) and the commands. It knows no sockets and no audio source: the owner gives it the messages of the WebSocket and sends what it asks to
// send, and decides what audio goes out and when (see esp-multiroom-server). The clock of the server is the monotonic clock of the owner (SessionHooks::nowMicros).
#pragma once
#include <cstdint>
#include <deque>
#include <memory>
#include <string>
#include <vector>

#include "json.h"
#include "noise.h"
#include "role_player.h"
#include "session.h"

namespace sp {

struct ServerSessionConfig {
    std::string name = "Sendspin server";
    uint8_t staticPrivate[32] = {0};
    uint8_t staticPublic[32] = {0};
    /// The roles this connection serves: the stream to a player, the commands of a controller. A client is activated for those of its roles that are served here.
    bool servePlayer = true;
    bool serveController = false;
    /// The group this client is part of, as group/update tells it: 32 random bytes in base64url (43 characters) and a name of at most 64 bytes.
    std::string groupId = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    std::string groupName = "Sendspin";
};

/// A format of the player as the client listed it in client/hello.
struct OfferedFormat {
    std::string codec;  // "pcm", "flac", "opus"
    PcmFormat format;
    bool operator==(const OfferedFormat& o) const { return codec == o.codec && format == o.format; }
};

/// What the client said about itself in client/hello.
struct ClientInfo {
    std::string clientId;  // the base64url of its static key, from client/init
    std::string name;
    std::string productName;
    std::string softwareVersion;
    std::vector<std::string> roles;  // supported_roles, for example "player@v1"
    bool unpairedAccess = false;     // the client takes a server that it is not paired with
    bool hasPlayer = false;
    bool hasController = false;
    std::vector<OfferedFormat> formats;  // player@v1_support.supported_formats, in the order of the client (its preference first)
    uint32_t bufferCapacity = 0;         // player@v1_support.buffer_capacity: the most bytes of chunks that may be outstanding
    bool hasRole(const char* id) const;
};

/// The object "player" of client/state.
struct PlayerState {
    bool known = false;  // a client/state with a player object has arrived
    int volume = 0;
    bool muted = false;
    int outputDelayMs = 0;
    int requiredLeadTimeMs = 0;
    int minBufferMs = 0;
    std::vector<std::string> commands;  // supported_commands
};

/// The controller object of server/state: what a controller client is told about the group.
struct ControllerState {
    std::vector<std::string> commands;  // supported_commands, subset of play pause stop next previous volume mute repeat_off repeat_one repeat_all shuffle unshuffle switch seek seek_relative
    int volume = 100;                   // of the whole group, 0 to 100
    bool muted = false;
    std::string repeat = "off";         // off, one, all
    bool shuffle = false;
    int seekMaxMs = -1;                 // -1: not seekable (no field)
    bool operator==(const ControllerState& o) const {
        return commands == o.commands && volume == o.volume && muted == o.muted && repeat == o.repeat && shuffle == o.shuffle && seekMaxMs == o.seekMaxMs;
    }
};

/// A command of a controller client (client/command, controller object) that the server offered and that is well formed.
struct ControllerCommand {
    std::string command;
    int volume = -1;       // for "volume", 0 to 100
    int mute = -1;         // for "mute": 1 or 0
    int64_t positionMs = -1;  // for "seek"
    int64_t offsetMs = 0;     // for "seek_relative"
};

class ServerSessionListener {
public:
    virtual ~ServerSessionListener() {}
    /// The client is active: its hello is read, the roles are chosen, the playback activity is declared. Streams may start.
    virtual void onReady() {}
    /// A client/state with the object of the player (also the first one).
    virtual void onPlayerState(const PlayerState& state) {}
    virtual void onClosed(const std::string& reason) {}
    /// A controller client sent a command that is in the supported commands and well formed (others are ignored, as the specification demands).
    virtual void onControllerCommand(const ControllerCommand& command) {}
};

class ServerSession {
public:
    enum Phase { Idle, WaitClientInit, WaitNoise, WaitClientHello, Active, Closed };

    ServerSession(const ServerSessionConfig& config, SessionHooks& hooks);

    void setListener(ServerSessionListener* listener) { listener_ = listener; }

    /// The WebSocket is open (the server dialled the client): waits for client/init.
    void start();
    /// A message of the WebSocket.
    void onMessage(bool text, const uint8_t* data, size_t len);
    /// Call a few times a second: the time limits.
    void tick();
    /// The connection ended (the owner closes the socket).
    void onDisconnected();

    Phase phase() const { return phase_; }
    bool active() const { return phase_ == Active; }
    bool closed() const { return phase_ == Closed; }
    const std::string& closeReason() const { return closeReason_; }
    const ClientInfo& client() const { return client_; }
    const PlayerState& playerState() const { return player_; }

    // ---- the stream of the player role (only while active and the client has the role)

    bool streaming() const { return streaming_; }
    /// Starts a stream: stream/start with the format. @param format one of the formats the client offered. @param codecHeader for FLAC: the "fLaC" marker and the
    /// STREAMINFO block. @return false (nothing sent) if the session is not active, the client has no player role or does not offer the format
    bool startStream(const OfferedFormat& format, const std::vector<uint8_t>& codecHeader = std::vector<uint8_t>());
    /// One chunk of audio (whole frames for PCM) whose first sample plays at {@code timestampMicros} on the clock of the server. send_ahead is the timestamp minus
    /// the time now. @return false (nothing sent) if there is no stream, the chunk is too big for one message, or it would put more bytes outstanding than the client's buffer holds
    bool sendChunk(int64_t timestampMicros, const uint8_t* audio, size_t len);
    /// The bytes of chunks (with their 13 byte headers) that the client holds: those whose timestamp is still ahead.
    uint32_t outstandingBytes();
    /// stream/clear: the client drops what it buffered from the timestamp on (all if !hasFrom).
    void clearStream(bool hasFrom, int64_t fromTimestampMicros);
    /// stream/end: the client goes quiet.
    void endStream();

    // ---- the controller role

    bool controllerActive() const { return controllerActive_; }
    /// The state that controller clients are told; sent when the role is activated and again whenever it changes (not when it is the same).
    void setControllerState(const ControllerState& state);

    // ---- the group

    /// The state of the group of this client: group/update is sent after the activation and whenever it changes.
    void setGroup(bool playing, const std::string& groupName);

    // ---- the rest of what a server tells the player

    void sendVolume(int percent);
    void sendMute(bool muted);
    void sendOutputDelay(int ms);

    struct Stats {
        uint32_t chunks = 0;
        uint64_t audioBytes = 0;
        uint32_t refused = 0;  // chunks not sent: the buffer of the client was full
        uint32_t clockAnswers = 0;
    };
    const Stats& stats() const { return stats_; }

private:
    void close(const char* reason);
    void handleText(const uint8_t* data, size_t len);
    void handleClientInit(const Json& payload, const uint8_t* data, size_t len);
    void handleNoise(const Json& payload);
    void handleTransport(const uint8_t* data, size_t len);
    void handleJson(const uint8_t* body, size_t len);
    void onClientHello(const Json& payload);
    void onClientState(const Json& payload);
    void onClientTime(const Json& payload);
    void onClientCommand(const Json& payload);
    void sendControllerState();
    void sendGroupUpdate();
    void sendMessage(int id, const uint8_t* body, size_t len);
    void sendJson(const std::string& json);
    bool canStream() const;

    ServerSessionConfig cfg_;
    SessionHooks& hooks_;
    ServerSessionListener* listener_;
    Phase phase_;
    std::string closeReason_;
    int64_t startedAt_;
    int64_t lastRx_;

    std::string clientInit_;
    std::string serverInit_;
    uint8_t clientStatic_[32];
    std::unique_ptr<NoiseInitiator> noise_;
    NoiseTransport transport_;

    ClientInfo client_;
    PlayerState player_;
    bool activated_;
    bool controllerActive_;
    ControllerState controllerState_;
    bool controllerStateSent_;
    bool groupPlaying_;
    std::string groupName_;
    bool groupSent_;
    bool groupSentPlaying_;
    std::string groupSentName_;

    bool streaming_;
    std::deque<std::pair<int64_t, uint32_t>> outstanding_;  // (timestamp, bytes) of the chunks that are still ahead
    Stats stats_;
};

}  // namespace sp
