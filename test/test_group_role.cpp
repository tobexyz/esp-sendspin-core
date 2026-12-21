// The group manager role (_yaacc_group@v1): the state and the commands as data, validated and converted to and from JSON. The files in test/vectors/group-role are the examples of
// the specification of the role (https://github.com/tobexyz/yaacc-roles-for-sendspin): the valid ones must go through the code unchanged, the invalid ones must be refused.
#include <algorithm>
#include <dirent.h>
#include <fstream>
#include <sstream>

#include "check.h"
#include "group_role.h"

using sp::GroupCommand;
using sp::GroupManagerState;
using sp::Json;

namespace {

std::string readFile(const std::string& path) {
    std::ifstream in(path);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

std::vector<std::string> jsonFiles(const std::string& dir) {
    std::vector<std::string> out;
    DIR* d = opendir(dir.c_str());
    if (d == nullptr) return out;
    while (dirent* e = readdir(d)) {
        std::string name = e->d_name;
        if (name.size() > 5 && name.substr(name.size() - 5) == ".json") out.push_back(dir + "/" + name);
    }
    closedir(d);
    std::sort(out.begin(), out.end());
    return out;
}

/// The same JSON, whatever the order of the members.
bool same(const Json& a, const Json& b) {
    if (a.isObject() != b.isObject() || a.isArray() != b.isArray()) return false;
    if (a.isObject()) {
        if (a.size() != b.size()) return false;
        for (size_t i = 0; i < a.size(); i++) {
            const Json* other = b.get(a.keyAt(i).c_str());
            if (other == nullptr || !same(a.valueAt(i), *other)) return false;
        }
        return true;
    }
    if (a.isArray()) {
        if (a.size() != b.size()) return false;
        for (size_t i = 0; i < a.size(); i++) {
            if (!same(a.at(i), b.at(i))) return false;
        }
        return true;
    }
    return a.dump() == b.dump();
}

Json parse(const std::string& text) {
    Json j;
    Json::parse(text, j);
    return j;
}

GroupManagerState allCommands() {
    GroupManagerState s;
    s.supportedCommands = {"add_player", "remove_player", "move_player", "rename_group"};
    s.maxGroups = 4;
    s.maxPlayers = 16;
    return s;
}

const char* kGroupA = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
}  // namespace

// ------------------------------------------------------------------ the examples of the specification

TEST(group_role_the_valid_examples_go_through_the_code_unchanged) {
    auto files = jsonFiles(GROUP_EXAMPLES_DIR);
    CHECK(files.size() >= 8);
    for (const std::string& path : files) {
        Json doc = parse(readFile(path));
        const Json* messages = doc.get("messages");
        CHECK(messages != nullptr);
        for (size_t i = 0; messages != nullptr && i < messages->size(); i++) {
            const Json& m = messages->at(i);
            const Json* payload = m.get("payload");
            const Json* obj = payload != nullptr ? payload->get("_yaacc_group") : nullptr;
            if (obj == nullptr) continue;
            std::string type = m.get("type")->asString();
            if (type == "server/state") {
                GroupManagerState s;
                CHECK(sp::groupStateFromJson(*obj, s));
                CHECK_STR(sp::validateGroupState(s), "");
                CHECK(same(sp::groupStateToJson(s), *obj));
            } else if (type == "client/command") {
                GroupCommand c;
                CHECK(sp::parseGroupCommand(*obj, allCommands(), c));
                CHECK(same(sp::groupCommandToJson(c), *obj));
            }
        }
    }
}

TEST(group_role_the_invalid_examples_are_refused_except_what_a_receiver_ignores) {
    auto files = jsonFiles(std::string(GROUP_EXAMPLES_DIR) + "/invalid");
    CHECK(files.size() >= 20);
    int states = 0, commands = 0;
    for (const std::string& path : files) {
        Json doc = parse(readFile(path));
        std::string expect = doc.get("expect") != nullptr ? doc.get("expect")->asString() : "";
        const Json* messages = doc.get("messages");
        for (size_t i = 0; messages != nullptr && i < messages->size(); i++) {
            const Json& m = messages->at(i);
            const Json* payload = m.get("payload");
            const Json* obj = payload != nullptr ? payload->get("_yaacc_group") : nullptr;
            if (obj == nullptr) continue;
            std::string type = m.get("type")->asString();
            if (type == "server/state") {
                states++;
                GroupManagerState s;
                bool ok = sp::groupStateFromJson(*obj, s) && sp::validateGroupState(s).empty();
                if (ok) printf("  accepted state: %s\n", path.c_str());
                CHECK(!ok);
            } else if (type == "client/command") {
                commands++;
                GroupCommand c;
                bool ok = sp::parseGroupCommand(*obj, allCommands(), c);
                // a field that the command does not use is ignored by a receiver (the sender must not send it): "[not]" and "[additionalProperties]" in the specification
                bool lenient = expect == "[not]" || expect == "[additionalProperties]";
                if (ok != lenient) printf("  %s: %s\n", ok ? "accepted" : "refused", path.c_str());
                CHECK_EQ(ok, lenient);
            }
        }
    }
    CHECK(states >= 8 && commands >= 10);
}

// ------------------------------------------------------------------ the state

TEST(group_role_a_state_is_valid_when_the_rules_hold) {
    GroupManagerState s = allCommands();
    CHECK_STR(sp::validateGroupState(s), "");  // no groups yet
    sp::GroupEntry g;
    g.groupId = kGroupA;
    g.groupName = "Living room";
    g.players.push_back({"kitchen", "Kitchen", true});
    s.groups.push_back(g);
    CHECK_STR(sp::validateGroupState(s), "");
}

TEST(group_role_the_rules_of_a_state) {
    auto make = [] {
        GroupManagerState s = allCommands();
        sp::GroupEntry g;
        g.groupId = kGroupA;
        g.groupName = "Living room";
        g.players.push_back({"kitchen", "Kitchen", true});
        s.groups.push_back(g);
        return s;
    };
    GroupManagerState s = make();
    s.maxGroups = 0;
    CHECK(!sp::validateGroupState(s).empty());
    s = make();
    s.maxPlayers = 0;
    CHECK(!sp::validateGroupState(s).empty());
    s = make();
    s.supportedCommands.push_back("add_player");  // twice
    CHECK(!sp::validateGroupState(s).empty());
    s = make();
    s.supportedCommands.push_back("dissolve");
    CHECK(!sp::validateGroupState(s).empty());
    s = make();
    s.maxGroups = 1;  // move_player is in the list
    CHECK(!sp::validateGroupState(s).empty());
    s = make();
    s.groups[0].groupId = "short";
    CHECK(!sp::validateGroupState(s).empty());
    s = make();
    s.groups[0].groupName = std::string(65, 'x');
    CHECK(!sp::validateGroupState(s).empty());
    s = make();
    s.groups[0].groupName = std::string(32, 'x') + "\xC3\xA4" + std::string(31, 'y');  // 32 + 2 + 31 = 65 bytes
    CHECK(!sp::validateGroupState(s).empty());
    s = make();
    s.groups[0].players.clear();
    CHECK(!sp::validateGroupState(s).empty());
    s = make();
    s.groups[0].players[0].playerId = "";
    CHECK(!sp::validateGroupState(s).empty());
    s = make();
    s.groups[0].players[0].playerId = std::string(65, 'p');
    CHECK(!sp::validateGroupState(s).empty());
    s = make();
    s.pending.push_back({"kitchen", "", false, ""});  // the same id as a player in a group
    CHECK(!sp::validateGroupState(s).empty());
    s = make();
    s.pending.push_back({"x", "", true, ""});  // an error with no text
    CHECK(!sp::validateGroupState(s).empty());
    s = make();
    s.pending.push_back({"x", "", false, "no"});  // a text with no error
    CHECK(!sp::validateGroupState(s).empty());
    s = make();
    s.pending.push_back({"x", "", true, std::string(256, 'e')});
    CHECK(!sp::validateGroupState(s).empty());
    s = make();
    s.maxPlayers = 1;
    s.pending.push_back({"x", "", false, ""});
    CHECK(!sp::validateGroupState(s).empty());
    s = make();
    s.maxGroups = 1;
    s.supportedCommands = {"add_player"};
    s.groups.push_back(s.groups[0]);
    s.groups[1].groupId = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8";
    s.groups[1].players[0].playerId = "other";
    CHECK(!sp::validateGroupState(s).empty());  // more groups than max_groups
}

TEST(group_role_the_state_as_json_carries_every_field_and_the_optional_ones_only_when_set) {
    GroupManagerState s = allCommands();
    s.pending.push_back({"garage", "Garage", false, ""});
    s.pending.push_back({"attic", "", true, "pairing required"});
    Json j = sp::groupStateToJson(s);
    CHECK_EQ(j.get("max_groups")->asInt(), (int64_t)4);
    CHECK_EQ(j.get("max_players")->asInt(), (int64_t)16);
    CHECK(j.get("groups")->isArray());
    const Json* p = j.get("pending_players");
    CHECK_EQ(p->size(), (size_t)2);
    CHECK(p->at(0).get("error") == nullptr);
    CHECK_STR(p->at(0).get("state")->asString(), "connecting");
    CHECK_STR(p->at(1).get("state")->asString(), "error");
    CHECK_STR(p->at(1).get("error")->asString(), "pairing required");
    CHECK(p->at(1).get("name") == nullptr);  // no name known
}

// ------------------------------------------------------------------ the commands

TEST(group_role_a_command_is_accepted_only_if_it_is_offered) {
    GroupManagerState s = allCommands();
    s.supportedCommands = {"add_player"};
    GroupCommand c;
    CHECK(sp::parseGroupCommand(parse("{\"command\":\"add_player\",\"host\":\"a\",\"port\":8928}"), s, c));
    CHECK(c.kind == GroupCommand::Kind::AddPlayer);
    CHECK_STR(c.path, "");  // none sent
    CHECK_STR(c.effectivePath(), "/sendspin");  // the default
    CHECK_EQ(c.port, 8928);
    CHECK(!sp::parseGroupCommand(parse("{\"command\":\"remove_player\",\"player_id\":\"x\"}"), s, c));
}

TEST(group_role_the_required_fields_and_their_limits) {
    GroupManagerState s = allCommands();
    GroupCommand c;
    auto ok = [&](const char* text) { return sp::parseGroupCommand(parse(text), s, c); };
    CHECK(ok("{\"command\":\"add_player\",\"host\":\"a\",\"port\":1}"));
    CHECK(ok("{\"command\":\"add_player\",\"host\":\"a\",\"port\":65535,\"path\":\"/x\",\"name\":\"N\"}"));
    CHECK(!ok("{\"command\":\"add_player\",\"port\":1}"));
    CHECK(!ok("{\"command\":\"add_player\",\"host\":\"a\"}"));
    CHECK(!ok("{\"command\":\"add_player\",\"host\":\"a\",\"port\":0}"));
    CHECK(!ok("{\"command\":\"add_player\",\"host\":\"a\",\"port\":65536}"));
    CHECK(!ok("{\"command\":\"add_player\",\"host\":\"a\",\"port\":\"1\"}"));
    CHECK(!ok("{\"command\":\"add_player\",\"host\":\"\",\"port\":1}"));
    CHECK(!ok(("{\"command\":\"add_player\",\"host\":\"" + std::string(256, 'h') + "\",\"port\":1}").c_str()));
    CHECK(ok(("{\"command\":\"add_player\",\"host\":\"" + std::string(255, 'h') + "\",\"port\":1}").c_str()));
    CHECK(!ok(("{\"command\":\"add_player\",\"host\":\"a\",\"port\":1,\"name\":\"" + std::string(65, 'n') + "\"}").c_str()));
    CHECK(!ok("{\"command\":\"add_player\",\"host\":\"a\",\"port\":1,\"group_id\":\"short\"}"));
    CHECK(ok(("{\"command\":\"add_player\",\"host\":\"a\",\"port\":1,\"group_id\":\"" + std::string(kGroupA) + "\"}").c_str()));
    CHECK(c.hasGroupId);
    CHECK(ok("{\"command\":\"remove_player\",\"player_id\":\"p\"}"));
    CHECK(!ok("{\"command\":\"remove_player\"}"));
    CHECK(!ok("{\"command\":\"remove_player\",\"player_id\":\"\"}"));
    CHECK(ok("{\"command\":\"move_player\",\"player_id\":\"p\"}"));
    CHECK(!c.hasGroupId);  // a new group
    CHECK(!ok("{\"command\":\"move_player\"}"));
    CHECK(ok(("{\"command\":\"rename_group\",\"group_id\":\"" + std::string(kGroupA) + "\",\"group_name\":\"G\"}").c_str()));
    CHECK(!ok(("{\"command\":\"rename_group\",\"group_id\":\"" + std::string(kGroupA) + "\"}").c_str()));
    CHECK(!ok("{\"command\":\"rename_group\",\"group_name\":\"G\"}"));
    CHECK(!ok(("{\"command\":\"rename_group\",\"group_id\":\"" + std::string(kGroupA) + "\",\"group_name\":\"\"}").c_str()));
    CHECK(!ok("{\"command\":\"dissolve\"}"));
    CHECK(!ok("{}"));
    CHECK(!ok("{\"command\":5}"));
}

TEST(group_role_group_name_limit_counts_bytes) {
    GroupManagerState s = allCommands();
    GroupCommand c;
    std::string id = kGroupA;
    // 32 two-byte characters are 64 bytes: allowed; 33 are 66: not
    std::string ok64, bad66;
    for (int i = 0; i < 32; i++) ok64 += "\xC3\xA4";
    bad66 = ok64 + "\xC3\xA4";
    CHECK(sp::parseGroupCommand(parse("{\"command\":\"rename_group\",\"group_id\":\"" + id + "\",\"group_name\":\"" + ok64 + "\"}"), s, c));
    CHECK(!sp::parseGroupCommand(parse("{\"command\":\"rename_group\",\"group_id\":\"" + id + "\",\"group_name\":\"" + bad66 + "\"}"), s, c));
}

// ------------------------------------------------------------------ the role on a server session

#include "scripted_client.h"

namespace {

/// A client with the group manager role and the controller role that the operator approved; the server serves both unless a test says otherwise.
struct GroupRig : tst::ScriptedClient {
    explicit GroupRig(bool serve = true, bool listed = true) {
        allowUnpaired = true;
        withPlayer = false;
        withController = true;
        withGroup = listed;
        serverCfg.servePlayer = false;
        serverCfg.serveController = true;
        serverCfg.serveGroup = serve;
        server.reset(new sp::ServerSession(serverCfg, serverWire));
        server->setListener(&listener);
        creds.map[clientId()].approved = true;
    }
    GroupManagerState oneGroup() const {
        GroupManagerState s = allCommands();
        s.maxGroups = 1;
        s.supportedCommands = {"add_player", "remove_player", "rename_group"};
        sp::GroupEntry g;
        g.groupId = kGroupA;
        g.groupName = "Living room";
        g.players.push_back({"kitchen", "Kitchen", true});
        s.groups.push_back(g);
        return s;
    }
    /// The _yaacc_group objects of the messages the server wrote.
    std::vector<Json> states() {
        std::vector<Json> out;
        Json j;
        while (receive(j)) {
            const Json* p = j.get("payload");
            const Json* o = p != nullptr ? p->get("_yaacc_group") : nullptr;
            if (o != nullptr) out.push_back(*o);
        }
        return out;
    }
    void command(const std::string& obj) { send("client/command", "{\"_yaacc_group\":" + obj + "}"); }
};

}  // namespace

TEST(group_role_is_activated_when_listed_served_and_a_state_is_set) {
    GroupRig r;
    r.keepActivation = true;
    CHECK(r.server->setGroupState(r.oneGroup()));
    CHECK(r.connect());
    CHECK(r.server->groupActive());
    const Json* roles = r.lastActivate.get("payload")->get("active_roles");
    bool found = false;
    for (size_t i = 0; i < roles->size(); i++) found = found || roles->at(i).asString() == "_yaacc_group@v1";
    CHECK(found);
    std::vector<Json> st = r.states();
    CHECK_EQ(st.size(), (size_t)1);
    if (!st.empty()) CHECK(same(st[0], sp::groupStateToJson(r.oneGroup())));
}

TEST(group_role_is_not_activated_without_a_state) {
    GroupRig r;
    r.keepActivation = true;
    CHECK(r.connect());
    CHECK(r.server->active());
    CHECK(!r.server->groupActive());  // "MUST NOT activate a role until it can provide a complete state"
    const Json* roles = r.lastActivate.get("payload")->get("active_roles");
    for (size_t i = 0; i < roles->size(); i++) CHECK(roles->at(i).asString() != "_yaacc_group@v1");
    CHECK(r.server->setGroupState(r.oneGroup()));  // too late for this connection
    CHECK(!r.server->groupActive());
    CHECK(r.states().empty());
}

TEST(group_role_is_not_activated_when_the_server_does_not_serve_it_or_the_client_did_not_list_it) {
    GroupRig notServed(false, true);
    notServed.server->setGroupState(notServed.oneGroup());
    CHECK(notServed.connect());
    CHECK(!notServed.server->groupActive());
    CHECK(notServed.states().empty());
    GroupRig notListed(true, false);
    notListed.server->setGroupState(notListed.oneGroup());
    CHECK(notListed.connect());
    CHECK(!notListed.server->groupActive());
    CHECK(notListed.states().empty());
}

TEST(group_role_a_client_with_only_this_role_is_served) {
    GroupRig r;
    r.withController = false;
    r.serverCfg.serveController = false;
    r.server.reset(new sp::ServerSession(r.serverCfg, r.serverWire));
    r.server->setListener(&r.listener);
    r.server->setGroupState(r.oneGroup());
    CHECK(r.connect());
    CHECK(r.server->active());
    CHECK(r.server->groupActive());
    CHECK(!r.server->controllerActive());
}

TEST(group_role_a_state_that_breaks_a_rule_is_refused) {
    GroupRig r;
    GroupManagerState bad = r.oneGroup();
    bad.groups[0].groupId = "short";
    CHECK(!r.server->setGroupState(bad));
    CHECK(r.connect());
    CHECK(!r.server->groupActive());  // nothing valid was set
    CHECK(r.server->setGroupState(r.oneGroup()));
    CHECK(!r.server->setGroupState(bad));
}

TEST(group_role_changes_are_sent_and_repeats_are_not) {
    GroupRig r;
    r.server->setGroupState(r.oneGroup());
    CHECK(r.connect());
    CHECK_EQ(r.states().size(), (size_t)1);
    CHECK(r.server->setGroupState(r.oneGroup()));  // the same
    CHECK(r.states().empty());
    GroupManagerState s = r.oneGroup();
    s.groups[0].players.push_back({"garage", "Garage", true});
    CHECK(r.server->setGroupState(s));
    std::vector<Json> st = r.states();
    CHECK_EQ(st.size(), (size_t)1);
    if (!st.empty()) CHECK(same(st[0], sp::groupStateToJson(s)));  // every field, not the change only
    s.pending.push_back({"attic", "", true, "pairing required"});
    CHECK(r.server->setGroupState(s));
    CHECK_EQ(r.states().size(), (size_t)1);
}

TEST(group_role_a_state_that_is_set_before_the_connection_is_kept_for_the_next_one) {
    GroupRig r;
    r.server->setGroupState(r.oneGroup());
    GroupManagerState s = r.oneGroup();
    s.groups[0].groupName = "Lounge";
    r.server->setGroupState(s);
    CHECK(r.connect());
    std::vector<Json> st = r.states();
    CHECK_EQ(st.size(), (size_t)1);
    if (!st.empty()) CHECK(same(st[0], sp::groupStateToJson(s)));
}

TEST(group_role_a_command_that_is_offered_and_well_formed_reaches_the_listener) {
    GroupRig r;
    r.server->setGroupState(r.oneGroup());
    CHECK(r.connect());
    r.command("{\"command\":\"add_player\",\"host\":\"192.168.1.40\",\"port\":8928,\"name\":\"Garage\"}");
    CHECK_EQ(r.listener.groupCommands.size(), (size_t)1);
    if (r.listener.groupCommands.size() == 1) {
        const GroupCommand& c = r.listener.groupCommands[0];
        CHECK(c.kind == GroupCommand::Kind::AddPlayer);
        CHECK_STR(c.host, "192.168.1.40");
        CHECK_EQ(c.port, 8928);
        CHECK_STR(c.name, "Garage");
    }
    r.command("{\"command\":\"remove_player\",\"player_id\":\"kitchen\"}");
    r.command(std::string("{\"command\":\"rename_group\",\"group_id\":\"") + kGroupA + "\",\"group_name\":\"Lounge\"}");
    CHECK_EQ(r.listener.groupCommands.size(), (size_t)3);
}

TEST(group_role_a_command_that_is_not_offered_or_not_valid_is_ignored) {
    GroupRig r;
    r.server->setGroupState(r.oneGroup());  // max_groups 1: no move_player
    CHECK(r.connect());
    r.command("{\"command\":\"move_player\",\"player_id\":\"kitchen\"}");  // not offered
    r.command("{\"command\":\"add_player\",\"host\":\"h\"}");               // no port
    r.command("{\"command\":\"add_player\",\"host\":\"h\",\"port\":70000}");
    r.command("{\"command\":\"dissolve\"}");
    r.command("{\"command\":7}");
    r.command("[]");
    r.command("{}");
    CHECK(r.listener.groupCommands.empty());
    CHECK(r.server->active());  // the connection is not closed for it
}

TEST(group_role_the_commands_offered_follow_the_latest_state) {
    GroupRig r;
    r.server->setGroupState(r.oneGroup());
    CHECK(r.connect());
    GroupManagerState s = r.oneGroup();
    s.supportedCommands = {"remove_player"};
    r.server->setGroupState(s);
    r.command("{\"command\":\"add_player\",\"host\":\"h\",\"port\":1}");
    CHECK(r.listener.groupCommands.empty());
    r.command("{\"command\":\"remove_player\",\"player_id\":\"kitchen\"}");
    CHECK_EQ(r.listener.groupCommands.size(), (size_t)1);
}

TEST(group_role_a_command_of_a_client_that_does_not_have_the_role_is_ignored) {
    GroupRig r(true, false);
    r.server->setGroupState(r.oneGroup());
    CHECK(r.connect());
    r.command("{\"command\":\"add_player\",\"host\":\"h\",\"port\":1}");
    CHECK(r.listener.groupCommands.empty());
}

TEST(group_role_one_message_may_carry_the_commands_of_two_roles) {
    GroupRig r;
    r.server->setGroupState(r.oneGroup());
    CHECK(r.connect());
    r.send("client/command", "{\"controller\":{\"command\":\"pause\"},\"_yaacc_group\":{\"command\":\"remove_player\",\"player_id\":\"kitchen\"}}");
    CHECK_EQ(r.listener.groupCommands.size(), (size_t)1);
}

TEST(group_role_the_reader_of_a_state_refuses_an_error_without_text_and_a_text_without_error_by_itself) {
    GroupManagerState s;
    auto base = [](const std::string& pending) {
        return parse("{\"supported_commands\":[],\"max_groups\":1,\"max_players\":4,\"groups\":[],\"pending_players\":[" + pending + "]}");
    };
    CHECK(sp::groupStateFromJson(base("{\"player_id\":\"a\",\"state\":\"error\",\"error\":\"x\"}"), s));
    CHECK(sp::groupStateFromJson(base("{\"player_id\":\"a\",\"state\":\"connecting\"}"), s));
    CHECK(!sp::groupStateFromJson(base("{\"player_id\":\"a\",\"state\":\"error\"}"), s));
    CHECK(!sp::groupStateFromJson(base("{\"player_id\":\"a\",\"state\":\"connecting\",\"error\":\"x\"}"), s));
    CHECK(!sp::groupStateFromJson(base("{\"player_id\":\"a\",\"state\":\"waiting\"}"), s));
    CHECK(!sp::groupStateFromJson(base("{\"state\":\"connecting\"}"), s));
}
