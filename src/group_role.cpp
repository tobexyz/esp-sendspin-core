#include "group_role.h"

#include <algorithm>

namespace sp {

namespace {

const char* const kCommands[] = {"add_player", "remove_player", "move_player", "rename_group"};

bool knownCommand(const std::string& c) {
    for (const char* k : kCommands) {
        if (c == k) return true;
    }
    return false;
}

const Json* field(const Json& o, const char* key) { return o.isObject() ? o.get(key) : nullptr; }

bool stringField(const Json& o, const char* key, std::string& out) {
    const Json* v = field(o, key);
    if (v == nullptr || !v->isString()) return false;
    out = v->asString();
    return true;
}

bool intField(const Json& o, const char* key, int64_t& out) {
    const Json* v = field(o, key);
    if (v == nullptr || !v->isInt()) return false;
    out = v->asInt();
    return true;
}

/// A text of at least {@code min} and at most {@code max} bytes (UTF-8): what the limits of the specification count.
bool textFits(const std::string& s, size_t min, size_t max) { return s.size() >= min && s.size() <= max; }

}  // namespace

bool isGroupId(const std::string& id) {
    if (id.size() != 43) return false;
    for (char c : id) {
        bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
        if (!ok) return false;
    }
    return true;
}

bool GroupManagerState::offers(const std::string& command) const {
    return std::find(supportedCommands.begin(), supportedCommands.end(), command) != supportedCommands.end();
}

bool GroupManagerState::operator==(const GroupManagerState& o) const {
    if (supportedCommands != o.supportedCommands || maxGroups != o.maxGroups || maxPlayers != o.maxPlayers || groups.size() != o.groups.size() ||
        pending.size() != o.pending.size()) {
        return false;
    }
    for (size_t i = 0; i < groups.size(); i++) {
        const GroupEntry& a = groups[i];
        const GroupEntry& b = o.groups[i];
        if (a.groupId != b.groupId || a.groupName != b.groupName || a.playing != b.playing || a.players.size() != b.players.size()) return false;
        for (size_t k = 0; k < a.players.size(); k++) {
            if (a.players[k].playerId != b.players[k].playerId || a.players[k].name != b.players[k].name || a.players[k].removable != b.players[k].removable) return false;
        }
    }
    for (size_t i = 0; i < pending.size(); i++) {
        if (pending[i].playerId != o.pending[i].playerId || pending[i].name != o.pending[i].name || pending[i].error != o.pending[i].error ||
            pending[i].errorText != o.pending[i].errorText) {
            return false;
        }
    }
    return true;
}

std::string validateGroupState(const GroupManagerState& s) {
    if (s.maxGroups < 1) return "max_groups is less than 1";
    if (s.maxPlayers < 1) return "max_players is less than 1";
    for (size_t i = 0; i < s.supportedCommands.size(); i++) {
        if (!knownCommand(s.supportedCommands[i])) return "unknown command in supported_commands";
        for (size_t k = 0; k < i; k++) {
            if (s.supportedCommands[k] == s.supportedCommands[i]) return "a command appears twice in supported_commands";
        }
    }
    if (s.maxGroups == 1 && s.offers("move_player")) return "move_player is offered although the server runs one group";
    if ((int)s.groups.size() > s.maxGroups) return "more groups than max_groups";
    std::vector<std::string> groupIds, playerIds;
    for (const GroupEntry& g : s.groups) {
        if (!isGroupId(g.groupId)) return "group_id is not 43 characters of base64url";
        if (std::find(groupIds.begin(), groupIds.end(), g.groupId) != groupIds.end()) return "a group_id appears twice";
        groupIds.push_back(g.groupId);
        if (!textFits(g.groupName, 0, 64)) return "group_name is longer than 64 bytes";
        if (g.players.empty()) return "a group has no player";
        for (const GroupPlayer& p : g.players) {
            if (!textFits(p.playerId, 1, 64)) return "player_id is empty or longer than 64 bytes";
            if (!textFits(p.name, 0, 64)) return "name is longer than 64 bytes";
            playerIds.push_back(p.playerId);
        }
    }
    for (const PendingPlayer& p : s.pending) {
        if (!textFits(p.playerId, 1, 64)) return "player_id is empty or longer than 64 bytes";
        if (!textFits(p.name, 0, 64)) return "name is longer than 64 bytes";
        if (p.error && p.errorText.empty()) return "a player in error has no error text";
        if (!p.error && !p.errorText.empty()) return "a player that is not in error has an error text";
        if (!textFits(p.errorText, 0, 255)) return "error is longer than 255 bytes";
        playerIds.push_back(p.playerId);
    }
    if ((int)playerIds.size() > s.maxPlayers) return "more players than max_players";
    std::sort(playerIds.begin(), playerIds.end());
    if (std::adjacent_find(playerIds.begin(), playerIds.end()) != playerIds.end()) return "a player_id appears twice";
    return "";
}

Json groupStateToJson(const GroupManagerState& s) {
    Json o = Json::object();
    Json commands = Json::array();
    for (const std::string& c : s.supportedCommands) commands.push(Json::string(c));
    o.set("supported_commands", commands);
    o.set("max_groups", Json::integer(s.maxGroups));
    o.set("max_players", Json::integer(s.maxPlayers));
    Json groups = Json::array();
    for (const GroupEntry& g : s.groups) {
        Json e = Json::object();
        e.set("group_id", Json::string(g.groupId));
        e.set("group_name", Json::string(g.groupName));
        e.set("playback_state", Json::string(g.playing ? "playing" : "stopped"));
        Json players = Json::array();
        for (const GroupPlayer& p : g.players) {
            Json j = Json::object();
            j.set("player_id", Json::string(p.playerId));
            j.set("name", Json::string(p.name));
            j.set("removable", Json::boolean(p.removable));
            players.push(j);
        }
        e.set("players", players);
        groups.push(e);
    }
    o.set("groups", groups);
    Json pending = Json::array();
    for (const PendingPlayer& p : s.pending) {
        Json j = Json::object();
        j.set("player_id", Json::string(p.playerId));
        if (!p.name.empty()) j.set("name", Json::string(p.name));
        j.set("state", Json::string(p.error ? "error" : "connecting"));
        if (p.error) j.set("error", Json::string(p.errorText));
        pending.push(j);
    }
    o.set("pending_players", pending);
    return o;
}

bool groupStateFromJson(const Json& o, GroupManagerState& out) {
    if (!o.isObject()) return false;
    GroupManagerState s;
    const Json* commands = o.get("supported_commands");
    if (commands == nullptr || !commands->isArray()) return false;
    for (size_t i = 0; i < commands->size(); i++) {
        if (!commands->at(i).isString()) return false;
        s.supportedCommands.push_back(commands->at(i).asString());
    }
    int64_t maxGroups = 0, maxPlayers = 0;
    if (!intField(o, "max_groups", maxGroups) || !intField(o, "max_players", maxPlayers)) return false;
    if (maxGroups < 0 || maxGroups > 1000000 || maxPlayers < 0 || maxPlayers > 1000000) return false;
    s.maxGroups = (int)maxGroups;
    s.maxPlayers = (int)maxPlayers;
    const Json* groups = o.get("groups");
    const Json* pending = o.get("pending_players");
    if (groups == nullptr || !groups->isArray() || pending == nullptr || !pending->isArray()) return false;
    for (size_t i = 0; i < groups->size(); i++) {
        const Json& e = groups->at(i);
        GroupEntry g;
        std::string playback;
        const Json* players = field(e, "players");
        if (!stringField(e, "group_id", g.groupId) || !stringField(e, "group_name", g.groupName) || !stringField(e, "playback_state", playback) || players == nullptr ||
            !players->isArray() || (playback != "playing" && playback != "stopped")) {
            return false;
        }
        g.playing = playback == "playing";
        for (size_t k = 0; k < players->size(); k++) {
            const Json& j = players->at(k);
            GroupPlayer p;
            const Json* removable = field(j, "removable");
            if (!stringField(j, "player_id", p.playerId) || !stringField(j, "name", p.name) || removable == nullptr || !removable->isBool()) return false;
            p.removable = removable->asBool();
            g.players.push_back(p);
        }
        s.groups.push_back(g);
    }
    for (size_t i = 0; i < pending->size(); i++) {
        const Json& j = pending->at(i);
        PendingPlayer p;
        std::string state;
        if (!stringField(j, "player_id", p.playerId) || !stringField(j, "state", state) || (state != "connecting" && state != "error")) return false;
        const Json* name = j.get("name");
        if (name != nullptr) {
            if (!name->isString()) return false;
            p.name = name->asString();
        }
        p.error = state == "error";
        const Json* text = j.get("error");
        if (text != nullptr) {
            if (!text->isString()) return false;
            p.errorText = text->asString();
        }
        if (p.error != (text != nullptr)) return false;  // required with the error state, absent otherwise
        s.pending.push_back(p);
    }
    out = s;
    return true;
}

bool parseGroupCommand(const Json& o, const GroupManagerState& state, GroupCommand& out) {
    std::string command;
    if (!stringField(o, "command", command) || !state.offers(command)) return false;
    GroupCommand c;
    // an optional field that is there must be valid, even if it is not a required one
    auto optionalText = [&](const char* key, size_t max, std::string& dest) {
        const Json* v = o.get(key);
        if (v == nullptr) return true;
        if (!v->isString() || !textFits(v->asString(), 0, max)) return false;
        dest = v->asString();
        return true;
    };
    auto optionalGroupId = [&]() {
        const Json* v = o.get("group_id");
        if (v == nullptr) return true;
        if (!v->isString() || !isGroupId(v->asString())) return false;
        c.hasGroupId = true;
        c.groupId = v->asString();
        return true;
    };
    if (command == "add_player") {
        c.kind = GroupCommand::Kind::AddPlayer;
        int64_t port = 0;
        if (!stringField(o, "host", c.host) || !textFits(c.host, 1, 255) || !intField(o, "port", port) || port < 1 || port > 65535) return false;
        c.port = (int)port;
        if (!optionalText("path", 255, c.path) || !optionalText("name", 64, c.name) || !optionalGroupId()) return false;
        if (o.get("path") != nullptr && c.path.empty()) return false;
    } else if (command == "remove_player" || command == "move_player") {
        c.kind = command == "remove_player" ? GroupCommand::Kind::RemovePlayer : GroupCommand::Kind::MovePlayer;
        if (!stringField(o, "player_id", c.playerId) || !textFits(c.playerId, 1, 64)) return false;
        if (c.kind == GroupCommand::Kind::MovePlayer && !optionalGroupId()) return false;
    } else if (command == "rename_group") {
        c.kind = GroupCommand::Kind::RenameGroup;
        if (!optionalGroupId() || !c.hasGroupId || !stringField(o, "group_name", c.groupName) || !textFits(c.groupName, 1, 64)) return false;
    } else {
        return false;
    }
    out = c;
    return true;
}

Json groupCommandToJson(const GroupCommand& c) {
    Json o = Json::object();
    switch (c.kind) {
        case GroupCommand::Kind::AddPlayer:
            o.set("command", Json::string("add_player"));
            o.set("host", Json::string(c.host));
            o.set("port", Json::integer(c.port));
            if (!c.path.empty()) o.set("path", Json::string(c.path));
            if (!c.name.empty()) o.set("name", Json::string(c.name));
            if (c.hasGroupId) o.set("group_id", Json::string(c.groupId));
            break;
        case GroupCommand::Kind::RemovePlayer:
            o.set("command", Json::string("remove_player"));
            o.set("player_id", Json::string(c.playerId));
            break;
        case GroupCommand::Kind::MovePlayer:
            o.set("command", Json::string("move_player"));
            o.set("player_id", Json::string(c.playerId));
            if (c.hasGroupId) o.set("group_id", Json::string(c.groupId));
            break;
        case GroupCommand::Kind::RenameGroup:
            o.set("command", Json::string("rename_group"));
            o.set("group_id", Json::string(c.groupId));
            o.set("group_name", Json::string(c.groupName));
            break;
    }
    return o;
}

}  // namespace sp
