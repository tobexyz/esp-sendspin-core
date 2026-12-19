// A role of a Sendspin client (the visualizer, the player, ...) as a plug-in of the session. The session owns the connection, the encryption, the clock and the
// activation; a role owns its entries in client/hello and client/state, its binary messages, its part of stream/start, stream/clear and stream/end, its commands and
// what it does with the data. Roles are added to the session before it starts and are not owned by it.
#pragma once
#include <cstddef>
#include <cstdint>
#include <string>

#include "json.h"

namespace sp {

/// What a role may ask of the session.
class RoleContext {
public:
    virtual ~RoleContext() {}
    /// The clock of the server as estimated now (0 before the first estimate).
    virtual int64_t serverNowMicros() = 0;
    /// The monotonic clock of this device in microseconds.
    virtual int64_t localNowMicros() = 0;
    /// Whether the clock of the server has been estimated (before that, serverNowMicros and localTimeOfServer are not meaningful).
    virtual bool hasClock() = 0;
    /// The time of this device at which the clock of the server shows this time (the time filter's server-to-local mapping).
    virtual int64_t localTimeOfServer(int64_t serverMicros) = 0;
    /// Sends an encrypted JSON message ({"type":...,"payload":...}).
    virtual void sendJson(const std::string& json) = 0;
    /// Sends client/state again (the objects of all active roles): a role calls this when its state changed (a volume that was set on the device).
    virtual void sendState() = 0;
};

class Role {
public:
    virtual ~Role() {}

    /// The role-version identifier, for example "player@v1".
    virtual const char* id() const = 0;
    /// The session gives the context when the role is added.
    virtual void bind(RoleContext* context) {}

    /// Adds the {@code <id>_support} object (if the role has one) to the payload of client/hello.
    virtual void addHello(Json& hello) {}
    /// Adds the object of the role (key: the identifier without its version, for example "player") to the payload of client/state.
    virtual void addState(Json& state) {}

    /// Whether this role takes the binary message with this id (the byte after the encryption header).
    virtual bool takesBinary(int id) const { return false; }
    /// A binary message of the role; called only while the role is active. @return 1 taken, 0 dropped (late, not wanted), -1 a protocol error: the session closes
    virtual int onBinary(int id, const uint8_t* body, size_t len) { return 1; }

    /// stream/start: the role finds its object in the payload (the key is the identifier without its version). Called for every role, also one that is not active
    /// (the specification makes a malformed object an error either way). @return 1 read, 0 the payload has none for this role, -1 malformed: the session closes
    virtual int onStreamStart(const Json& payload, bool active) { return 0; }
    /// stream/clear for this role (while it is active): the data from this server timestamp on (all if !hasFrom) is dropped.
    virtual void onStreamClear(bool hasFrom, int64_t from) {}
    /// stream/end for this role, or the end of the connection.
    virtual void onStreamEnd() {}
    /// server/command: the object of the payload that is addressed to this role (while it is chosen).
    virtual void onCommand(const Json& command) {}

    /// server/state: the object of the payload is for the roles that define one (the controller, the metadata); the role finds its object by its key. Called while chosen.
    virtual void onServerState(const Json& payload) {}
    /// group/update: the state of the group this client is part of. Called while chosen.
    virtual void onGroupUpdate(const Json& payload) {}

    /// The role is active: the server chose it and declared the {@code playback} activity (data may come), or not any more.
    virtual void onActive(bool active) {}
    /// A few times a second.
    virtual void tick(int64_t localNowMicros) {}
};

}  // namespace sp
