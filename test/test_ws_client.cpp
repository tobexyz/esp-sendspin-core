#include "check.h"
#include "ws.h"

namespace {
const uint8_t kRandom[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
}

TEST(ws_client_request_is_accepted_by_the_server_side) {
    std::string key = sp::wsClientKey(kRandom);
    CHECK_EQ(key.size(), (size_t)24);
    std::string request = sp::wsClientRequest("192.168.1.20", 8928, "/sendspin", key);
    sp::WsAccept accepted = sp::wsAccept(request, "/sendspin");
    CHECK(accepted.ok);
    CHECK(sp::wsClientCheck(accepted.response, key));
}

TEST(ws_client_has_no_origin_and_names_the_host_and_port) {
    std::string request = sp::wsClientRequest("speaker.local", 8928, "/sendspin", sp::wsClientKey(kRandom));
    CHECK(request.find("Origin") == std::string::npos);
    CHECK(request.find("Host: speaker.local:8928\r\n") != std::string::npos);
    CHECK(request.compare(0, 24, "GET /sendspin HTTP/1.1\r\n") == 0);
}

TEST(ws_client_does_not_accept_a_wrong_answer) {
    std::string key = sp::wsClientKey(kRandom);
    std::string request = sp::wsClientRequest("h", 1, "/p", key);
    sp::WsAccept accepted = sp::wsAccept(request, "/p");
    CHECK(sp::wsClientCheck(accepted.response, key));
    // another key
    uint8_t other[16] = {9};
    CHECK(!sp::wsClientCheck(accepted.response, sp::wsClientKey(other)));
    // not an upgrade
    CHECK(!sp::wsClientCheck("HTTP/1.1 200 OK\r\n\r\n", key));
    CHECK(!sp::wsClientCheck("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n", key));
    // the accept header changed
    std::string bad = accepted.response;
    size_t at = bad.find("Sec-WebSocket-Accept: ") + 22;
    bad[at] = bad[at] == 'A' ? 'B' : 'A';
    CHECK(!sp::wsClientCheck(bad, key));
}

TEST(ws_masked_frames_are_read_by_the_server_reader_and_unmasked_ones_by_the_client_reader) {
    const uint8_t mask[4] = {0x37, 0xFA, 0x21, 0x3D};
    std::string text(300, 'x');
    {
        std::vector<uint8_t> f = sp::wsFrameMasked(sp::kOpText, (const uint8_t*)text.data(), text.size(), mask);
        CHECK(f[1] & 0x80);
        sp::WsReader server(1 << 16);  // reads what a client sends
        server.feed(f.data(), f.size());
        CHECK(server.next() == sp::WsReader::Message);
        CHECK(server.isText());
        CHECK_EQ(std::string((const char*)server.data().data(), server.data().size()), text);
    }
    {
        std::vector<uint8_t> f = sp::wsFrame(sp::kOpBinary, (const uint8_t*)text.data(), text.size());
        sp::WsReader client(1 << 16, false);  // reads what a server sends
        client.feed(f.data(), f.size());
        CHECK(client.next() == sp::WsReader::Message);
        CHECK(!client.isText());
        CHECK_EQ(client.data().size(), text.size());
    }
}

TEST(ws_readers_refuse_the_wrong_masking) {
    const uint8_t mask[4] = {1, 2, 3, 4};
    std::vector<uint8_t> masked = sp::wsFrameMasked(sp::kOpText, (const uint8_t*)"hi", 2, mask);
    std::vector<uint8_t> plain = sp::wsFrame(sp::kOpText, (const uint8_t*)"hi", 2);
    sp::WsReader client(1000, false);
    client.feed(masked.data(), masked.size());
    CHECK(client.next() == sp::WsReader::Error);  // a server must not mask
    sp::WsReader server(1000, true);
    server.feed(plain.data(), plain.size());
    CHECK(server.next() == sp::WsReader::Error);  // a client must mask
}

TEST(ws_masked_frame_of_every_length_class) {
    const uint8_t mask[4] = {9, 8, 7, 6};
    for (size_t n : {(size_t)0, (size_t)125, (size_t)126, (size_t)65535, (size_t)65536}) {
        std::vector<uint8_t> payload(n);
        for (size_t i = 0; i < n; i++) payload[i] = (uint8_t)(i * 7);
        std::vector<uint8_t> f = sp::wsFrameMasked(sp::kOpBinary, payload.data(), n, mask);
        sp::WsReader r(1 << 20);
        r.feed(f.data(), f.size());
        CHECK(r.next() == sp::WsReader::Message);
        CHECK(r.data() == payload);
    }
}
