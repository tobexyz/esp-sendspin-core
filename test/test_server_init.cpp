// Init failures: the server answers with server/error and closes (the Failure Handling section of the specification).
#include "check.h"
#include "pair_rig.h"

using tst::Pair;

namespace {
/// Sends a client/init text to a fresh server and returns the reason of the server/error it answered with ("" if none).
std::string answerTo(const std::string& text, bool* closed) {
    Pair p;
    p.server->start();
    p.server->onMessage(true, (const uint8_t*)text.data(), text.size());
    *closed = p.server->closed();
    if (p.serverWire.texts.empty()) return "";
    sp::Json j;
    sp::Json::parse(p.serverWire.texts.front(), j);
    if (j.get("type") == nullptr || j.get("type")->asString() != "server/error") return "?";
    return j.get("payload")->get("reason")->asString();
}
std::string id() {
    Pair p;
    return p.clientId();
}
}  // namespace

TEST(init_unsupported_version_is_answered_with_server_error) {
    bool closed;
    CHECK_EQ(answerTo("{\"type\":\"client/init\",\"payload\":{\"client_id\":\"" + id() + "\",\"version\":2,\"suite\":\"25519_ChaChaPoly_SHA256\"}}", &closed),
             std::string("unsupported_version"));
    CHECK(closed);
    // a version other than 1 wins over every other problem of the message
    CHECK_EQ(answerTo("{\"type\":\"client/init\",\"payload\":{\"version\":7,\"suite\":5}}", &closed), std::string("unsupported_version"));
    CHECK(closed);
}

TEST(init_unsupported_suite_is_answered_with_server_error) {
    bool closed;
    CHECK_EQ(answerTo("{\"type\":\"client/init\",\"payload\":{\"client_id\":\"" + id() + "\",\"version\":1,\"suite\":\"25519_Other_SHA256\"}}", &closed),
             std::string("unsupported_suite"));
    CHECK(closed);
}

TEST(init_malformed_messages_are_answered_with_server_error) {
    bool closed;
    CHECK_EQ(answerTo("not json at all", &closed), std::string("malformed"));
    CHECK(closed);
    CHECK_EQ(answerTo("{\"type\":\"client/init\",\"payload\":{\"version\":1,\"suite\":\"25519_ChaChaPoly_SHA256\"}}", &closed), std::string("malformed"));  // no client_id
    CHECK(closed);
    CHECK_EQ(answerTo("{\"type\":\"client/init\",\"payload\":{\"client_id\":\"short\",\"version\":1,\"suite\":\"25519_ChaChaPoly_SHA256\"}}", &closed),
             std::string("malformed"));
    CHECK_EQ(answerTo("{\"type\":\"client/init\"}", &closed), std::string("malformed"));
    CHECK_EQ(answerTo("{\"type\":\"client/init\",\"payload\":{\"client_id\":\"" + id() + "\",\"version\":1}}", &closed), std::string("malformed"));  // the suite is required
}

TEST(init_a_wrong_first_message_closes_silently) {
    bool closed;
    CHECK_EQ(answerTo("{\"type\":\"noise/handshake\",\"payload\":{}}", &closed), std::string(""));
    CHECK(closed);
}
