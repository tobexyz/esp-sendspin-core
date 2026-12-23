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

#include "cpace.h"
#include "group_role.h"
#include "json.h"
#include "noise.h"
#include "role_player.h"
#include "visualizer.h"
#include "session.h"

namespace sp {

/// What the server knows about a client when it connects (looked up by its client_id, read from client/init).
struct ClientCredentials {
    bool hasLongTerm = false;  // the pairing record of this client
    uint8_t longTerm[32] = {0};
    bool hasPairingPsk = false;  // the operator entered the pairing token of this client: the next connection pairs with it
    uint8_t pairingPsk[32] = {0};
    bool approved = false;  // the operator allows this client to be used without a pairing (unpaired access)
};

class CredentialProvider {
public:
    virtual ~CredentialProvider() {}
    /// Called once per connection when client/init is read. @return the credentials (all false if the client is unknown)
    virtual ClientCredentials lookup(const std::string& clientId) = 0;
};

/// Why the server holds a connection at empty activities.
enum class Hold { None, PairingRequired, ApprovalRequired, CredentialMismatch, PairingFailed };

struct ServerSessionConfig {
    std::string name = "Sendspin server";
    uint8_t staticPrivate[32] = {0};
    uint8_t staticPublic[32] = {0};
    /// The roles this connection serves: the stream to a player, the commands of a controller. A client is activated for those of its roles that are served here.
    bool servePlayer = true;
    bool serveController = false;
    /// A client that lists the metadata role gets it: server/state with the title, artist ... of the track that plays (see ServerSession::setMetadata).
    bool serveMetadata = false;
    /// A client that lists _yaacc_group@v1 gets the group manager role once a state is set (see ServerSession::setGroupState).
    bool serveGroup = false;
    /// A client that lists visualizer@v1 gets the role: what it asks for is in ServerSession::visualizerState, the stream is driven with startVisualizer and the frames.
    bool serveVisualizer = false;
    /// The group this client is part of, as group/update tells it: 32 random bytes in base64url (43 characters) and a name of at most 64 bytes.
    std::string groupId = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    std::string groupName = "Sendspin";
    /// The pairing records and approvals (not owned). Null: every client is approved and the Sentinel PSK is used (no pairing).
    CredentialProvider* credentials = nullptr;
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
    bool offersPairingPsk = false;   // supported_pair_methods has pairing_psk
    bool offersStaticCode = false;   // supported_pair_methods has static_pairing_code
    bool hasPlayer = false;
    bool hasController = false;
    bool hasMetadata = false;
    bool hasGroup = false;  // _yaacc_group@v1
    bool hasVisualizer = false;
    uint32_t vizBufferCapacity = 0;  // visualizer@v1_support.buffer_capacity: the most bytes of frames that may be outstanding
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

/// What the metadata role shows: the text of the track that plays and, if the server knows it, how far it is. Texts are cut at 255 bytes (artwork is not offered).
struct TrackMetadata {
    std::string title, artist, albumArtist, album;
    int year = 0;   // 0: unknown
    int track = 0;  // 0: unknown, else at least 1
    bool hasProgress = false;
    int64_t progressMs = 0;  // the position when the state is sent
    int64_t durationMs = 0;  // 0: unlimited or unknown (a live stream)
    int speedMilli = 1000;   // 1000 plays at normal speed, 0 is paused
    /// The same state: the position is left out, because it only moves with the time (the client extrapolates it from the speed); a new state is sent when the texts, the
    /// duration or the speed change.
    bool operator==(const TrackMetadata& o) const {
        return title == o.title && artist == o.artist && albumArtist == o.albumArtist && album == o.album && year == o.year && track == o.track &&
               hasProgress == o.hasProgress && durationMs == o.durationMs && speedMilli == o.speedMilli;
    }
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
    /// A client with the visualizer role sent a client/state with the object of the role, or changed its availability.
    virtual void onVisualizerState(const VizClientState& state) {}
    /// A client with the group manager role sent a command that is in the supported commands of the latest state and well formed (others are ignored).
    virtual void onGroupCommand(const GroupCommand& command) {}
    /// A pairing finished: the owner persists the long-term PSK with the client id and drops the approval of the client (the session confirms to the client after this call).
    virtual void onPaired(const std::string& clientId, const uint8_t longTermPsk[32]) {}
    /// The server unpaired the client (unpair()): the owner removes the record.
    virtual void onUnpaired(const std::string& clientId) {}
    /// The connection is held at empty activities (see Hold): the operator has to approve the client or pair with it.
    virtual void onHeld(Hold reason) {}
    /// A pairing attempt ended without a pairing (the client aborted, timed out or a message was wrong).
    virtual void onPairingFailed(const std::string& reason) {}
};

class ServerSession {
public:
    enum Phase { Idle, WaitClientInit, WaitNoise, WaitClientHello, Held, Active, Closed };
    /// How far a pairing the server drives is.
    /// (WaitInit, WaitFinalize: the Pairing PSK flow. The Code states: the static pairing code flow, in the order of its messages.)
    enum class PairState { None, Rehandshake, WaitInit, WaitFinalize, CodeWaitInit, CodeWaitCode, CodeWaitAuth, CodeWaitConfirm, CodeWaitFinalize };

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

    // ---- credentials and pairing (the operator's side)

    /// The PSK that keys the session now.
    PskKind psk() const { return psk_; }
    bool paired() const { return psk_ == PskKind::LongTerm; }
    /// The reason this connection is held at empty activities (None: it is not).
    Hold hold() const { return hold_; }
    /// The operator approved this client for unpaired access: activates the roles if the connection is held for approval. @return false if nothing to do
    bool approve();
    /// The operator entered the pairing token of this client: re-handshakes to the pairing PSK and runs the Pairing PSK flow. @param clientKey the key from the token, which must be the
    /// client_id of this connection. @return false if it does not match, the client does not offer the method, or the session is not ready (see {@link #hold()})
    bool pairWithToken(const uint8_t clientKey[32], const uint8_t pairingPsk[32]);
    /// The operator picks the static pairing code for this client: server/activate with the method. The client holds the attempt back until its operator opened the pairing window
    /// on the device (deviceMessage() says what to do). @return false if the client does not offer the method or the session is not ready
    bool pairWithStaticCode();
    /// The operator typed the pairing code of the device (separators are ignored). Accepted while the attempt waits for it or has not started yet. @return false if it is not 8 digits or not wanted now
    bool provideCode(const std::string& typed);
    /// The sentence the client sent while it holds the attempt back (from an unauthenticated peer: show it as the device's words), or empty.
    const std::string& deviceMessage() const { return deviceMessage_; }
    /// Unpairs a paired client (server/unpair); the owner removes the record in onUnpaired.
    bool unpair();
    /// Closes the connection from the owner's side.
    void abort(const char* reason) { close(reason); }
    PairState pairState() const { return pairState_; }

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

    // ---- the metadata role

    bool metadataActive() const { return metadataActive_; }
    /// The track that plays; sent (as a state that takes effect now) when the role is active and the value is not the one that was sent, and with the activation. Before the
    /// connection is active the value is kept.
    void setMetadata(const TrackMetadata& metadata);

    // ---- the group manager role (_yaacc_group@v1)

    bool groupActive() const { return groupActive_; }
    /// The state of the groups of the server for clients with the role. The role is activated only for a connection that is opened after a valid state was set (a role is
    /// not activated before its state can be given); while active, a changed state is sent and the same one is not. @return false (state kept as it was) if it breaks a rule
    /// of the role (see validateGroupState)
    bool setGroupState(const GroupManagerState& state);

    // ---- the visualizer role

    bool visualizerActive() const { return vizActive_; }
    /// What the client asked for and whether it is available (the last client/state with the object of the role).
    const VizClientState& visualizerState() const { return viz_; }
    bool visualizerStreaming() const { return vizStreaming_; }
    /// stream/start for the role: starts the stream, or, while one runs, updates it in place (what the client asked changed). @return false (nothing sent) if the session is
    /// not active, the role is not active or the configuration has no type
    bool startVisualizer(const VizServerConfig& config);
    /// One frame: the type (16 to 20) and its body (the timestamp, then the data, see the viz...Body functions), heard at {@code timestampMicros}. @return false (nothing
    /// sent) if there is no stream, the frame is already past, or it would put more bytes outstanding than the buffer of the client holds
    bool sendVisualizerFrame(uint8_t type, int64_t timestampMicros, const std::vector<uint8_t>& body);
    /// The bytes of frames (with their type byte) that the client holds: those whose timestamp is still ahead.
    uint32_t visualizerOutstandingBytes();
    /// stream/clear for the role: the client drops what it holds.
    void clearVisualizer();
    /// stream/end for the role.
    void endVisualizer();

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
    void initFailure(const char* reason);
    void handleClientInit(const Json& payload, const uint8_t* data, size_t len);
    void handleNoise(const Json& payload);
    void handleTransport(const uint8_t* data, size_t len);
    void handleJson(const uint8_t* body, size_t len);
    void onClientHello(const Json& payload);
    void onClientState(const Json& payload);
    void onClientTime(const Json& payload);
    void onClientCommand(const Json& payload);
    void sendControllerState();
    void sendMetadata();
    void sendGroupState();
    void onGroupCommandMessage(const Json& object);
    void onClientHelloDone();
    void activateRoles();
    void holdConnection(Hold reason);
    void sendActivate(bool playback, bool pairing, bool roles, bool player, bool controller);
    bool startRehandshake(const uint8_t psk[32], PskKind kind);
    void onNoiseInside(const Json& payload);
    void onPairInit(const Json& payload);
    void onPairPending(const Json& payload);
    void onClientPairAuth(const Json& payload);
    void onClientPairConfirm(const Json& payload);
    void sendCodeAuth();
    void startCodeActivation(const char* method);
    int64_t pairWaitLimit() const;
    bool pairingPending() const { return pairState_ != PairState::None && pairState_ != PairState::Rehandshake; }
    void onPairFinalize(const Json& payload);
    void onClientGoodbye(const Json& payload);
    void onPairAbort(const Json& payload);
    void finishRehandshake();
    void startPairingActivation();
    void failPairing(const char* reason);
    void sendGroupUpdate();
    void sendMessage(int id, const uint8_t* body, size_t len);
    /// Encrypts and sends what is in plain_ (the id of the message, then its body: len bytes in all).
    void sendPlain(size_t len);
    void reserveSendBuffers();
    void sendJson(const std::string& json);
    bool canStream() const;
    bool canViz() const;

    bool servesVisualizer_ = false;
    bool vizActive_ = false;
    bool vizStreaming_ = false;
    VizClientState viz_;
    std::deque<std::pair<int64_t, uint32_t>> vizOutstanding_;  // timestamp and size of the frames that the client holds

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
    // the buffers of the send path, kept between the messages: a chunk of audio went through four new buffers of 4 KB each (held while the socket is busy), and on the board a block of more than 4096
    // bytes is taken from the PSRAM, a smaller one from the scarce internal memory
    std::vector<uint8_t> plain_, cipher_;
    ClientCredentials creds_;
    Suite suite_ = Suite::ChaChaPoly;  // the suite the client chose in client/init
    PskKind psk_ = PskKind::Sentinel;
    uint8_t psk_bytes_[32];
    Hold hold_ = Hold::None;
    bool mismatch_ = false;                 // the client answered with the Sentinel PSK where a credential was referenced
    PairState pairState_ = PairState::None;
    uint32_t pairingIndex_ = 0;         // pairing activations sent since the last Noise handshake
    int64_t pairWaitSince_ = 0;
    // the static pairing code flow
    std::string enteredCode_;   // typed by the operator: the 8 digits
    std::string deviceMessage_;
    cpace::Party party_;
    std::vector<uint8_t> pakeSid_;
    // a re-handshake in progress (message 1 sent under the old keys)
    std::unique_ptr<NoiseInitiator> reNoise_;
    uint8_t rePsk_[32];
    PskKind reKind_ = PskKind::Sentinel;
    bool reThenPairing_ = false;
    bool unpairSent_ = false;
    int64_t unpairSentAt_ = 0;

    ClientInfo client_;
    PlayerState player_;
    bool activated_;
    bool servesPlayer_ = false;
    bool servesController_ = false;
    bool controllerActive_;
    ControllerState controllerState_;
    bool controllerStateSent_;
    bool servesGroup_ = false;
    bool groupActive_ = false;
    bool groupStateSet_ = false;
    bool groupStateSent_ = false;
    GroupManagerState groupState_;
    bool servesMetadata_ = false;
    bool metadataActive_ = false;
    bool metadataSent_ = false;
    TrackMetadata metadata_;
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
