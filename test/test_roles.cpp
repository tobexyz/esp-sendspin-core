// The roles of a client as plug-ins of the session: the hello, the state, the binary messages, the stream messages, the commands and the activity of a role
// are the role's; the connection, the clock and the activation are the session's.
#include "check.h"
#include "fake_server.h"
#include "role.h"

using sp::Json;
using tst::Rig;

namespace {

/// A role that records what the session tells it.
struct FakeRole : sp::Role {
    std::string name;
    int first, last;           // the binary message ids it takes
    int binaryResult = 1;      // what onBinary answers
    int startResult = 1;       // what onStreamStart answers
    std::vector<std::string> log;
    sp::RoleContext* ctx = nullptr;
    bool active = false;

    FakeRole(const char* roleId, int firstId, int lastId) : name(roleId), first(firstId), last(lastId) {}

    const char* id() const override { return name.c_str(); }
    void bind(sp::RoleContext* c) override { ctx = c; }
    void addHello(Json& hello) override {
        Json support = Json::object();
        support.set("marker", Json::string(name));
        hello.set((name + "_support").c_str(), support);
    }
    void addState(Json& state) override {
        Json o = Json::object();
        o.set("says", Json::string(name));
        state.set(key().c_str(), o);
    }
    std::string key() const { return name.substr(0, name.find('@')); }
    bool takesBinary(int id) const override { return id >= first && id <= last; }
    int onBinary(int id, const uint8_t* body, size_t len) override {
        log.push_back("binary " + std::to_string(id) + " " + std::to_string(len));
        return binaryResult;
    }
    int onStreamStart(const Json& payload, bool isActive) override {
        log.push_back(std::string("start ") + (isActive ? "active" : "inactive") + (payload.get(key().c_str()) != nullptr ? " mine" : " other"));
        return payload.get(key().c_str()) == nullptr ? 0 : startResult;
    }
    void onStreamClear(bool hasFrom, int64_t from) override { log.push_back("clear " + std::string(hasFrom ? std::to_string(from) : "all")); }
    void onStreamEnd() override { log.push_back("end"); }
    void onCommand(const Json& command) override {
        const Json* c = command.get("command");
        log.push_back("command " + (c != nullptr && c->isString() ? c->asString() : std::string("?")));
    }
    void onActive(bool on) override {
        active = on;
        log.push_back(on ? "active" : "inactive");
    }
    void tick(int64_t localNow) override { log.push_back("tick"); }

    int count(const std::string& what) const {
        int n = 0;
        for (const auto& l : log) n += l == what;
        return n;
    }
    bool has(const std::string& what) const { return count(what) > 0; }
};

void hello(Rig& r) {
    r.sendJson("server/hello", "{\"name\":\"YAACC\"}");
}

void activate(Rig& r, const char* roles, bool playback = true) {
    std::string acts = playback ? "[\"playback\"]" : "[]";
    r.sendJson("server/activate", std::string("{\"activities\":") + acts + ",\"active_roles\":" + roles + "}");
}

void sendBinary(Rig& r, int id, size_t n) { r.send(id, std::vector<uint8_t>(n, 1)); }

}  // namespace

TEST(roles_the_hello_lists_every_role_with_its_support_object_in_the_order_they_were_added) {
    Rig r(true, false);
    FakeRole a("player@v1", 4, 4), b("visualizer@v1", 16, 20);
    r.session->addRole(&a);
    r.session->addRole(&b);
    CHECK(r.handshake());
    hello(r);
    Json h;
    CHECK(r.receiveJson(h));
    const Json* p = h.get("payload");
    CHECK_EQ(p->get("supported_roles")->size(), (size_t)2);
    CHECK_STR(p->get("supported_roles")->at(0).asString(), "player@v1");
    CHECK_STR(p->get("supported_roles")->at(1).asString(), "visualizer@v1");
    CHECK_STR(p->get("player@v1_support")->get("marker")->asString(), "player@v1");
    CHECK_STR(p->get("visualizer@v1_support")->get("marker")->asString(), "visualizer@v1");
}

TEST(roles_a_session_without_roles_lists_none) {
    Rig r(true, false);
    CHECK(r.handshake());
    hello(r);
    Json h;
    CHECK(r.receiveJson(h));
    CHECK_EQ(h.get("payload")->get("supported_roles")->size(), (size_t)0);
}

TEST(roles_the_state_has_the_object_of_every_role_that_is_active) {
    Rig r(true, false);
    FakeRole a("player@v1", 4, 4), b("visualizer@v1", 16, 20);
    r.session->addRole(&a);
    r.session->addRole(&b);
    CHECK(r.handshake());
    hello(r);
    Json j;
    CHECK(r.receiveJson(j));
    activate(r, "[\"player@v1\",\"visualizer@v1\"]");
    CHECK(r.receiveJson(j));
    CHECK_STR(j.get("type")->asString(), "client/state");
    CHECK(j.get("payload")->get("available")->asBool());
    CHECK_STR(j.get("payload")->get("player")->get("says")->asString(), "player@v1");
    CHECK_STR(j.get("payload")->get("visualizer")->get("says")->asString(), "visualizer@v1");
}

TEST(roles_the_activation_chooses_the_roles_and_a_role_that_is_not_chosen_hears_nothing) {
    Rig r(true, false);
    FakeRole a("player@v1", 4, 4), b("visualizer@v1", 16, 20);
    r.session->addRole(&a);
    r.session->addRole(&b);
    CHECK(r.handshake());
    hello(r);
    Json j;
    CHECK(r.receiveJson(j));
    activate(r, "[\"visualizer@v1\"]");
    CHECK(r.receiveJson(j));
    CHECK(j.get("payload")->get("player") == nullptr);
    CHECK(j.get("payload")->get("visualizer") != nullptr);
    CHECK(b.active && !a.active);
    sendBinary(r, 4, 10);
    sendBinary(r, 16, 20);
    CHECK(!a.has("binary 4 10"));
    CHECK(b.has("binary 16 20"));
}

TEST(roles_a_first_activation_without_an_active_roles_list_has_none_and_a_later_one_keeps_the_list) {
    Rig r(true, false);
    FakeRole a("player@v1", 4, 4);
    r.session->addRole(&a);
    CHECK(r.handshake());
    hello(r);
    Json j;
    CHECK(r.receiveJson(j));
    r.sendJson("server/activate", "{\"activities\":[\"playback\"]}");
    CHECK(!a.active);  // the first activation that omits active_roles carries an empty list
    r.sendJson("server/activate", "{\"activities\":[\"playback\"],\"active_roles\":[\"player@v1\"]}");
    CHECK(a.active);
    r.sendJson("server/activate", "{\"activities\":[]}");  // a later one that omits it keeps the list
    CHECK(!a.active);                                          // (the data stops with the playback activity)
    r.sendJson("server/activate", "{\"activities\":[\"playback\"]}");
    CHECK(a.active);
}

TEST(roles_binary_messages_go_to_the_role_that_takes_the_id_and_only_with_the_playback_activity) {
    Rig r(true, false);
    FakeRole a("player@v1", 4, 4), b("visualizer@v1", 16, 20);
    r.session->addRole(&a);
    r.session->addRole(&b);
    CHECK(r.handshake());
    hello(r);
    Json j;
    CHECK(r.receiveJson(j));
    activate(r, "[\"player@v1\",\"visualizer@v1\"]", false);
    sendBinary(r, 4, 7);
    sendBinary(r, 18, 9);
    CHECK(!a.has("binary 4 7") && !b.has("binary 18 9"));  // no playback activity: ignored
    CHECK(!r.session->closed());
    activate(r, "[\"player@v1\",\"visualizer@v1\"]", true);
    sendBinary(r, 4, 7);
    sendBinary(r, 18, 9);
    sendBinary(r, 12, 3);  // nobody takes 12
    CHECK(a.has("binary 4 7") && !a.has("binary 18 9"));
    CHECK(b.has("binary 18 9") && !b.has("binary 4 7"));
    CHECK_EQ(r.session->frames(), (uint32_t)2);
    CHECK(!r.session->closed());
}

TEST(roles_a_role_that_calls_a_message_an_error_ends_the_connection) {
    Rig r(true, false);
    FakeRole a("player@v1", 4, 4);
    a.binaryResult = -1;
    r.session->addRole(&a);
    CHECK(r.handshake());
    hello(r);
    Json j;
    CHECK(r.receiveJson(j));
    activate(r, "[\"player@v1\"]");
    sendBinary(r, 4, 1);
    CHECK(r.session->closed());
}

TEST(roles_a_role_that_drops_a_message_does_not_count_it) {
    Rig r(true, false);
    FakeRole a("player@v1", 4, 4);
    a.binaryResult = 0;
    r.session->addRole(&a);
    CHECK(r.handshake());
    hello(r);
    Json j;
    CHECK(r.receiveJson(j));
    activate(r, "[\"player@v1\"]");
    sendBinary(r, 4, 1);
    CHECK_EQ(r.session->frames(), (uint32_t)0);
    CHECK(!r.session->closed());
}

TEST(roles_stream_start_reaches_every_role_and_tells_whether_it_is_active) {
    Rig r(true, false);
    FakeRole a("player@v1", 4, 4), b("visualizer@v1", 16, 20);
    r.session->addRole(&a);
    r.session->addRole(&b);
    CHECK(r.handshake());
    hello(r);
    Json j;
    CHECK(r.receiveJson(j));
    activate(r, "[\"visualizer@v1\"]");
    r.sendJson("stream/start", "{\"player\":{\"codec\":\"pcm\"},\"visualizer\":{\"types\":[\"loudness\"]}}");
    CHECK(a.has("start inactive mine"));  // the role was not chosen: it is told and ignores it
    CHECK(b.has("start active mine"));
    CHECK(!r.session->closed());
    b.startResult = -1;
    r.sendJson("stream/start", "{\"visualizer\":{}}");
    CHECK(r.session->closed());  // a role that finds its object malformed ends the connection
}

TEST(roles_stream_clear_and_end_follow_the_roles_filter) {
    Rig r(true, false);
    FakeRole a("player@v1", 4, 4), b("visualizer@v1", 16, 20);
    r.session->addRole(&a);
    r.session->addRole(&b);
    CHECK(r.handshake());
    hello(r);
    Json j;
    CHECK(r.receiveJson(j));
    activate(r, "[\"player@v1\",\"visualizer@v1\"]");
    r.sendJson("stream/clear", "{\"from_timestamp\":5000}");  // no filter: every role
    CHECK(a.has("clear 5000") && b.has("clear 5000"));
    r.sendJson("stream/clear", "{\"roles\":[\"visualizer@v1\"]}");
    CHECK(!a.has("clear all") && b.has("clear all"));
    r.sendJson("stream/end", "{\"roles\":[\"player@v1\"]}");
    CHECK(a.count("end") == 1 && b.count("end") == 0);
    r.sendJson("stream/end", "{}");
    CHECK(a.count("end") == 2 && b.count("end") == 1);
    CHECK(!r.session->closed());
    r.sendJson("stream/clear", "{\"from_timestamp\":\"x\"}");
    CHECK(r.session->closed());
}

TEST(roles_a_command_goes_to_the_role_it_is_addressed_to) {
    Rig r(true, false);
    FakeRole a("player@v1", 4, 4), b("visualizer@v1", 16, 20);
    r.session->addRole(&a);
    r.session->addRole(&b);
    CHECK(r.handshake());
    hello(r);
    Json j;
    CHECK(r.receiveJson(j));
    activate(r, "[\"player@v1\",\"visualizer@v1\"]");
    r.sendJson("server/command", "{\"player\":{\"command\":\"volume\",\"volume\":40}}");
    CHECK(a.has("command volume") && !b.has("command volume"));
    r.sendJson("server/command", "{\"other\":{\"command\":\"x\"}}");
    CHECK(!r.session->closed());
}

TEST(roles_a_role_is_told_when_it_becomes_active_and_when_it_stops) {
    Rig r(true, false);
    FakeRole a("player@v1", 4, 4);
    r.session->addRole(&a);
    CHECK(r.handshake());
    hello(r);
    Json j;
    CHECK(r.receiveJson(j));
    activate(r, "[\"player@v1\"]", false);
    CHECK(!a.active);  // chosen, but no playback activity: no data yet
    activate(r, "[\"player@v1\"]", true);
    CHECK(a.active);
    activate(r, "[\"player@v1\"]", false);
    CHECK(!a.active);
    CHECK_EQ(a.count("active"), 1);
    CHECK_EQ(a.count("inactive"), 1);
    activate(r, "[\"player@v1\"]", true);
    CHECK(a.active);
    r.session->onDisconnected();
    CHECK(!a.active);  // the connection ended: the role is told, and its stream ends
    CHECK(a.has("end"));
}

TEST(roles_a_role_can_ask_for_its_state_to_be_sent_again) {
    Rig r(true, false);
    FakeRole a("player@v1", 4, 4);
    r.session->addRole(&a);
    CHECK(r.handshake());
    hello(r);
    Json j;
    CHECK(r.receiveJson(j));
    activate(r, "[\"player@v1\"]");
    CHECK(r.receiveJson(j));
    CHECK(!r.receiveJson(j));
    a.ctx->sendState();
    CHECK(r.receiveJson(j));
    CHECK_STR(j.get("type")->asString(), "client/state");
    CHECK_STR(j.get("payload")->get("player")->get("says")->asString(), "player@v1");
}

TEST(roles_the_context_gives_the_time_of_the_server_and_of_the_device) {
    Rig r(true, false);
    FakeRole a("player@v1", 4, 4);
    r.session->addRole(&a);
    CHECK(a.ctx != nullptr);
    CHECK_EQ(a.ctx->localNowMicros(), r.wire.now);
}

TEST(roles_every_tick_reaches_the_roles) {
    Rig r(true, false);
    FakeRole a("player@v1", 4, 4);
    r.session->addRole(&a);
    CHECK(r.handshake());
    r.session->tick();
    CHECK(a.has("tick"));
}
