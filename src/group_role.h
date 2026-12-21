// The group manager role _yaacc_group@v1 (specification: https://github.com/tobexyz/yaacc-roles-for-sendspin, roles/group/v1.md): a controller manages the groups of a
// server and the players that belong to them. This file is the data of the role, its rules, and the conversion to and from the JSON of the messages. No I/O.
#pragma once
#include <cstdint>
#include <string>
#include <vector>

#include "json.h"

namespace sp {

/// The role as it is named in supported_roles and active_roles, and the key of its objects.
constexpr const char* kGroupRole = "_yaacc_group@v1";
constexpr const char* kGroupKey = "_yaacc_group";

struct GroupPlayer {
    std::string playerId;  // at most 64 bytes, unique in the state
    std::string name;
    bool removable = false;  // remove_player ends its connection
};

struct GroupEntry {
    std::string groupId;  // 43 characters of base64url, as in group/update
    std::string groupName;
    bool playing = false;
    std::vector<GroupPlayer> players;  // at least one
};

/// A player the server is connecting to or has failed to connect to.
struct PendingPlayer {
    std::string playerId;
    std::string name;  // empty: none known (the field is left out)
    bool error = false;  // state "error", else "connecting"
    std::string errorText;  // required with error, else empty
};

struct GroupManagerState {
    std::vector<std::string> supportedCommands;  // add_player remove_player move_player rename_group
    int maxGroups = 1;
    int maxPlayers = 1;
    std::vector<GroupEntry> groups;
    std::vector<PendingPlayer> pending;
    bool offers(const std::string& command) const;
    bool operator==(const GroupManagerState& o) const;
    bool operator!=(const GroupManagerState& o) const { return !(*this == o); }
};

/// A command of a controller (client/command, _yaacc_group object) that the server offered and that is well formed.
struct GroupCommand {
    enum class Kind { AddPlayer, RemovePlayer, MovePlayer, RenameGroup };
    Kind kind = Kind::AddPlayer;
    std::string host;  // add_player
    int port = 0;
    std::string path;  // empty: not sent
    std::string name;  // empty: not sent
    std::string playerId;  // remove_player, move_player
    bool hasGroupId = false;  // add_player, move_player: the group to join (else a new group); rename_group: always
    std::string groupId;
    std::string groupName;  // rename_group
    /// The WebSocket path to connect to: the one sent, or the default of the Sendspin specification.
    std::string effectivePath() const { return path.empty() ? "/sendspin" : path; }
};

/// The rules of a state (what the specification says a server MUST hold to). @return an empty string if the state is valid, else the first rule that is broken
std::string validateGroupState(const GroupManagerState& state);

Json groupStateToJson(const GroupManagerState& state);

/// Reads the object of a server/state message (what a controller does). Fails if a field is missing or of the wrong type, or an error and its text do not belong together;
/// the rules that {@link #validateGroupState} checks are not checked here.
bool groupStateFromJson(const Json& object, GroupManagerState& out);

/// Reads the object of a client/command message. A server ignores a command that is not in {@code state.supportedCommands} or lacks a required field or has an invalid
/// value; fields that the command does not use are ignored. @return false for such a command (out is then unspecified)
bool parseGroupCommand(const Json& object, const GroupManagerState& state, GroupCommand& out);

Json groupCommandToJson(const GroupCommand& command);

/// True if {@code id} is a group id: 43 characters of base64url.
bool isGroupId(const std::string& id);

}  // namespace sp
