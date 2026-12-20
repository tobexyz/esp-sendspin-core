#include "sp_base64.h"
#include "check.h"
#include "json.h"
#include "ws.h"

using sp::Json;

TEST(json_reads_the_message_shapes) {
    Json j;
    std::string err;
    CHECK(Json::parse("{\"type\":\"server/time\",\"payload\":{\"client_transmitted\":1700000000123456,\"server_received\":-5,\"x\":[1,2.5,true,null,\"a\"]}}", j, &err));
    CHECK(j.get("type")->asString() == "server/time");
    const Json* p = j.get("payload");
    CHECK(p != nullptr && p->get("client_transmitted")->isInt());
    CHECK_EQ(p->get("client_transmitted")->asInt(), (int64_t)1700000000123456LL);
    CHECK_EQ(p->get("server_received")->asInt(), (int64_t)-5);
    const Json* x = p->get("x");
    CHECK_EQ(x->size(), (size_t)5);
    CHECK(x->at(1).type() == Json::Double && x->at(1).asDouble() == 2.5);
    CHECK(x->at(2).asBool() && x->at(3).isNull() && x->at(4).asString() == "a");
}

TEST(json_keeps_64_bit_integers_exact) {
    Json j;
    CHECK(Json::parse("9007199254740993", j));
    CHECK(j.isInt());
    CHECK_EQ(j.asInt(), (int64_t)9007199254740993LL);
    CHECK(Json::parse("9223372036854775807", j) && j.asInt() == INT64_MAX);
    CHECK(Json::parse("9223372036854775808", j) && !j.isInt());  // too big for 64 bit: a double
}

TEST(json_rejects_malformed_text) {
    const char* bad[] = {"", "{", "{\"a\"}", "{\"a\":}", "[1,]", "{\"a\":1,}", "01", "1.", "-", "tru", "\"abc", "\"\\x\"", "{'a':1}", "[1 2]", "nul",
                         "{\"a\":1} x", "\"\\ud800\"", "\"\\udc00\"", "\"a\nb\"", "\"\xff\"", "\"\xc0\xaf\"", "\"\xed\xa0\x80\"", "\"\xe2\x82\""};
    for (const char* b : bad) {
        Json j;
        CHECK(!Json::parse(b, strlen(b), j));
    }
}

TEST(json_limits_the_depth) {
    std::string deep;
    for (int i = 0; i < 10; i++) deep += "[";
    for (int i = 0; i < 10; i++) deep += "]";
    Json j;
    CHECK(Json::parse(deep, j));
    CHECK(!Json::parse("[" + deep + "]", j));
    std::string huge(100000, '[');
    CHECK(!Json::parse(huge, j));
}

TEST(json_writes_and_reads_back_strings_and_escapes) {
    Json o = Json::object();
    o.set("s", Json::string("quote\" back\\ nl\n tab\t ctl\x01 ü €"));
    o.set("n", Json::integer(-12));
    o.set("b", Json::boolean(false));
    Json arr = Json::array();
    arr.push(Json::integer(1)).push(Json::string("x"));
    o.set("a", arr);
    std::string text = o.dump();
    Json back;
    CHECK(Json::parse(text, back));
    CHECK(back.get("s")->asString() == "quote\" back\\ nl\n tab\t ctl\x01 ü €");
    CHECK_EQ(back.get("n")->asInt(), (int64_t)-12);
    CHECK_EQ(back.get("a")->size(), (size_t)2);
    Json u;
    CHECK(Json::parse("\"\\u00fc\\u20ac\\ud83d\\ude00\"", u));
    CHECK(u.asString() == "ü€😀");
}

TEST(json_the_last_of_equal_names_wins) {
    Json j;
    CHECK(Json::parse("{\"a\":1,\"a\":2}", j));
    CHECK_EQ(j.get("a")->asInt(), (int64_t)2);
}

// ------------------------------------------------------------------ WebSocket

static std::string request(const std::string& extra = "", const std::string& path = "/sendspin") {
    return "GET " + path + " HTTP/1.1\r\nHost: 192.168.0.5:8928\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
           "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n" + extra + "\r\n";
}

TEST(ws_accepts_the_rfc_example_key) {
    CHECK_STR(sp::wsAcceptKey("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    auto a = sp::wsAccept(request(), "/sendspin");
    CHECK(a.ok);
    CHECK(a.response.find("HTTP/1.1 101") == 0);
    CHECK(a.response.find("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n") != std::string::npos);
}

TEST(ws_refuses_what_the_endpoint_must_not_serve) {
    CHECK(sp::wsAccept(request("Origin: http://evil.example\r\n"), "/sendspin").response.find("403") != std::string::npos);
    CHECK(sp::wsAccept(request("", "/other"), "/sendspin").response.find("404") != std::string::npos);
    CHECK(!sp::wsAccept("POST /sendspin HTTP/1.1\r\n\r\n", "/sendspin").ok);
    CHECK(!sp::wsAccept("GET /sendspin HTTP/1.1\r\nHost: x\r\n\r\n", "/sendspin").ok);
    std::string noVersion = request();
    noVersion.replace(noVersion.find("Sec-WebSocket-Version: 13"), 25, "Sec-WebSocket-Version: 8 ");
    CHECK(!sp::wsAccept(noVersion, "/sendspin").ok);
    CHECK(!sp::wsAccept("garbage", "/sendspin").ok);
}

static std::vector<uint8_t> masked(uint8_t b0, const std::vector<uint8_t>& payload, bool mask = true) {
    std::vector<uint8_t> out{b0};
    size_t n = payload.size();
    uint8_t m = mask ? 0x80 : 0;
    if (n < 126) {
        out.push_back(m | (uint8_t)n);
    } else if (n <= 0xFFFF) {
        out.push_back(m | 126);
        out.push_back((uint8_t)(n >> 8));
        out.push_back((uint8_t)n);
    } else {
        out.push_back(m | 127);
        for (int i = 7; i >= 0; i--) out.push_back((uint8_t)((uint64_t)n >> (8 * i)));
    }
    const uint8_t key[4] = {0x37, 0xfa, 0x21, 0x3d};
    if (mask) out.insert(out.end(), key, key + 4);
    for (size_t i = 0; i < n; i++) out.push_back(mask ? payload[i] ^ key[i & 3] : payload[i]);
    return out;
}

TEST(ws_reads_masked_messages_in_pieces_and_fragments) {
    sp::WsReader r(1 << 20);
    std::vector<uint8_t> text{'H', 'e', 'l', 'l', 'o'};
    auto f = masked(0x81, text);
    for (size_t i = 0; i + 1 < f.size(); i++) {
        r.feed(&f[i], 1);
        CHECK(r.next() == sp::WsReader::None);
    }
    r.feed(&f.back(), 1);
    CHECK(r.next() == sp::WsReader::Message);
    CHECK(r.isText() && r.data() == text);
    // a message in three fragments with a ping in between
    auto f1 = masked(0x02, {1, 2});
    auto ping = masked(0x89, {9});
    auto f2 = masked(0x00, {3});
    auto f3 = masked(0x80, {4, 5});
    for (auto* part : {&f1, &ping, &f2, &f3}) r.feed(part->data(), part->size());
    CHECK(r.next() == sp::WsReader::Ping);
    CHECK(r.data() == std::vector<uint8_t>{9});
    CHECK(r.next() == sp::WsReader::Message);
    CHECK(!r.isText() && r.data() == (std::vector<uint8_t>{1, 2, 3, 4, 5}));
    CHECK(r.next() == sp::WsReader::None);
}

TEST(ws_reads_long_messages) {
    sp::WsReader r(1 << 20);
    std::vector<uint8_t> big(70000, 0x5a);
    auto f = masked(0x82, big);
    r.feed(f.data(), f.size());
    CHECK(r.next() == sp::WsReader::Message);
    CHECK(r.data() == big);
    std::vector<uint8_t> mid(300, 7);
    f = masked(0x82, mid);
    r.feed(f.data(), f.size());
    CHECK(r.next() == sp::WsReader::Message && r.data() == mid);
}

TEST(ws_ends_on_protocol_violations) {
    {
        sp::WsReader r(100);
        auto f = masked(0x81, {1}, false);
        r.feed(f.data(), f.size());
        CHECK(r.next() == sp::WsReader::Error);  // unmasked
        CHECK(r.next() == sp::WsReader::Error);  // and it stays so
    }
    {
        sp::WsReader r(100);
        auto f = masked(0xC1, {1});
        r.feed(f.data(), f.size());
        CHECK(r.next() == sp::WsReader::Error);  // reserved bit
    }
    {
        sp::WsReader r(100);
        auto f = masked(0x82, std::vector<uint8_t>(101, 0));
        r.feed(f.data(), f.size());
        CHECK(r.next() == sp::WsReader::Error);  // too big
    }
    {
        sp::WsReader r(100);
        auto f = masked(0x00, {1});
        r.feed(f.data(), f.size());
        CHECK(r.next() == sp::WsReader::Error);  // continuation without a start
    }
    {
        sp::WsReader r(100);
        auto f = masked(0x09, {1});  // a fragmented control frame
        r.feed(f.data(), f.size());
        CHECK(r.next() == sp::WsReader::Error);
    }
    {
        sp::WsReader r(1000);
        auto f = masked(0x82, std::vector<uint8_t>(10, 1));
        f[1] = 0x80 | 126;  // a length that is not minimal
        f.insert(f.begin() + 2, {0, 10});
        r.feed(f.data(), f.size());
        CHECK(r.next() == sp::WsReader::Error);
    }
}

TEST(ws_close_frames_carry_their_code) {
    sp::WsReader r(100);
    auto f = masked(0x88, {0x03, 0xe8, 'b', 'y', 'e'});
    r.feed(f.data(), f.size());
    CHECK(r.next() == sp::WsReader::Close);
    CHECK_EQ(r.closeCode(), 1000);
}

TEST(ws_frames_are_unmasked_with_the_right_length_forms) {
    std::vector<uint8_t> small(5, 1);
    auto f = sp::wsFrame(sp::kOpText, small.data(), small.size());
    CHECK_EQ(f.size(), (size_t)7);
    CHECK(f[0] == 0x81 && f[1] == 5);
    std::vector<uint8_t> mid(300, 1);
    f = sp::wsFrame(sp::kOpBinary, mid.data(), mid.size());
    CHECK(f[0] == 0x82 && f[1] == 126 && f[2] == 1 && f[3] == 44);
    std::vector<uint8_t> big(70000, 1);
    f = sp::wsFrame(sp::kOpBinary, big.data(), big.size());
    CHECK(f[1] == 127 && f.size() == 70010);
}

TEST(json_object_members_can_be_walked_in_order) {
    sp::Json j;
    CHECK(sp::Json::parse("{\"b\":1,\"a\":\"x\",\"c\":[2]}", j));
    CHECK_EQ(j.size(), (size_t)3);
    CHECK_EQ(j.keyAt(0), std::string("b"));
    CHECK_EQ(j.valueAt(0).asInt(), (int64_t)1);
    CHECK_EQ(j.keyAt(1), std::string("a"));
    CHECK_EQ(j.valueAt(1).asString(), std::string("x"));
    CHECK_EQ(j.keyAt(2), std::string("c"));
    CHECK(j.valueAt(2).isArray());
}
