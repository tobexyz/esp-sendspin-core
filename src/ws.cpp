#include "ws.h"

#include <cctype>
#include <cstring>
#include <map>

#include "sp_base64.h"
#include "hash.h"

namespace sp {

namespace {

std::string lower(std::string s) {
    for (auto& c : s) c = (char)tolower((unsigned char)c);
    return s;
}

std::string trim(const std::string& s) {
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t')) b--;
    return s.substr(a, b - a);
}

bool hasToken(const std::string& value, const char* token) {
    size_t i = 0;
    while (i <= value.size()) {
        size_t comma = value.find(',', i);
        if (comma == std::string::npos) comma = value.size();
        if (lower(trim(value.substr(i, comma - i))) == token) return true;
        i = comma + 1;
    }
    return false;
}

WsAccept refuse(const char* status) {
    WsAccept a;
    a.response = std::string("HTTP/1.1 ") + status + "\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
    return a;
}

}  // namespace

std::string wsAcceptKey(const std::string& key) {
    static const char guid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    std::string in = key + guid;
    uint8_t digest[20];
    sha1((const uint8_t*)in.data(), in.size(), digest);
    return base64Encode(digest, 20);
}

WsAccept wsAccept(const std::string& request, const std::string& path) {
    if (request.size() < 16 || request.size() > 8192) return refuse("400 Bad Request");
    size_t lineEnd = request.find("\r\n");
    if (lineEnd == std::string::npos) return refuse("400 Bad Request");
    std::string requestLine = request.substr(0, lineEnd);
    size_t sp1 = requestLine.find(' ');
    size_t sp2 = requestLine.rfind(' ');
    if (sp1 == std::string::npos || sp2 == sp1 || requestLine.compare(0, 4, "GET ") != 0 || requestLine.compare(sp2 + 1, 8, "HTTP/1.1") != 0) {
        return refuse("400 Bad Request");
    }
    std::string target = requestLine.substr(sp1 + 1, sp2 - sp1 - 1);
    std::map<std::string, std::string> headers;
    size_t pos = lineEnd + 2;
    int lines = 0;
    while (pos < request.size()) {
        size_t end = request.find("\r\n", pos);
        if (end == std::string::npos) return refuse("400 Bad Request");
        if (end == pos) break;  // the blank line
        if (++lines > 64) return refuse("400 Bad Request");
        std::string line = request.substr(pos, end - pos);
        size_t colon = line.find(':');
        if (colon == std::string::npos || colon == 0) return refuse("400 Bad Request");
        std::string name = lower(line.substr(0, colon));
        std::string value = trim(line.substr(colon + 1));
        auto it = headers.find(name);
        if (it != headers.end()) {
            it->second += "," + value;
        } else {
            headers[name] = value;
        }
        pos = end + 2;
    }
    if (headers.count("origin")) return refuse("403 Forbidden");
    if (target != path) return refuse("404 Not Found");
    if (lower(headers["upgrade"]) != "websocket" || !hasToken(headers["connection"], "upgrade") || headers["sec-websocket-version"] != "13") {
        return refuse("400 Bad Request");
    }
    const std::string& key = headers["sec-websocket-key"];
    std::vector<uint8_t> decoded;
    // a key is 16 random bytes in standard base64: 24 characters ending in ==
    if (key.size() != 24 || key.compare(22, 2, "==") != 0) return refuse("400 Bad Request");
    WsAccept ok;
    ok.ok = true;
    ok.response = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + wsAcceptKey(key) + "\r\n\r\n";
    return ok;
}

namespace {
/// The header of a frame: the opcode, the length (and the flag for a masked frame), the mask. @return the number of bytes
size_t wsHeader(uint8_t* h, uint8_t opcode, size_t len, const uint8_t* mask) {
    uint8_t flag = mask != nullptr ? 0x80 : 0;
    size_t n = 0;
    h[n++] = (uint8_t)(0x80 | opcode);
    if (len < 126) {
        h[n++] = (uint8_t)(flag | len);
    } else if (len <= 0xFFFF) {
        h[n++] = (uint8_t)(flag | 126);
        h[n++] = (uint8_t)(len >> 8);
        h[n++] = (uint8_t)len;
    } else {
        h[n++] = (uint8_t)(flag | 127);
        for (int i = 7; i >= 0; i--) h[n++] = (uint8_t)((uint64_t)len >> (8 * i));
    }
    if (mask != nullptr) {
        memcpy(h + n, mask, 4);
        n += 4;
    }
    return n;
}
}  // namespace

void wsFrameInto(std::vector<uint8_t>& out, uint8_t opcode, const uint8_t* payload, size_t len) {
    uint8_t h[14];
    size_t n = wsHeader(h, opcode, len, nullptr);
    out.resize(n + len);
    memcpy(out.data(), h, n);
    if (len > 0) memcpy(out.data() + n, payload, len);
}

void wsFrameMaskedInto(std::vector<uint8_t>& out, uint8_t opcode, const uint8_t* payload, size_t len, const uint8_t mask[4]) {
    uint8_t h[14];
    size_t n = wsHeader(h, opcode, len, mask);
    out.resize(n + len);
    memcpy(out.data(), h, n);
    uint8_t* d = out.data() + n;
    for (size_t i = 0; i < len; i++) d[i] = payload[i] ^ mask[i & 3];
}

std::vector<uint8_t> wsFrame(uint8_t opcode, const uint8_t* payload, size_t len) {
    std::vector<uint8_t> out;
    wsFrameInto(out, opcode, payload, len);
    return out;
}

std::vector<uint8_t> wsFrameMasked(uint8_t opcode, const uint8_t* payload, size_t len, const uint8_t mask[4]) {
    std::vector<uint8_t> out;
    wsFrameMaskedInto(out, opcode, payload, len, mask);
    return out;
}

std::string wsClientKey(const uint8_t random16[16]) { return base64Encode(random16, 16); }

std::string wsClientRequest(const std::string& host, int port, const std::string& path, const std::string& key) {
    return "GET " + path + " HTTP/1.1\r\nHost: " + host + ":" + std::to_string(port) +
           "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + key + "\r\nSec-WebSocket-Version: 13\r\n\r\n";
}

bool wsClientCheck(const std::string& response, const std::string& key) {
    size_t lineEnd = response.find("\r\n");
    if (lineEnd == std::string::npos || response.compare(0, 9, "HTTP/1.1 ") != 0 || response.compare(9, 3, "101") != 0) return false;
    std::map<std::string, std::string> headers;
    size_t pos = lineEnd + 2;
    int lines = 0;
    while (pos < response.size()) {
        size_t end = response.find("\r\n", pos);
        if (end == std::string::npos) return false;
        if (end == pos) break;
        if (++lines > 64) return false;
        std::string line = response.substr(pos, end - pos);
        size_t colon = line.find(':');
        if (colon == std::string::npos || colon == 0) return false;
        headers[lower(line.substr(0, colon))] = trim(line.substr(colon + 1));
        pos = end + 2;
    }
    return lower(headers["upgrade"]) == "websocket" && hasToken(headers["connection"], "upgrade") && headers["sec-websocket-accept"] == wsAcceptKey(key);
}

void WsReader::feed(const uint8_t* data, size_t len) {
    if (!failed_) in_.insert(in_.end(), data, data + len);
}

WsReader::Event WsReader::fail(const char* why) {
    failed_ = true;
    error_ = why;
    in_.clear();
    return Error;
}

WsReader::Event WsReader::next() {
    if (failed_) return Error;
    while (true) {
        if (in_.size() < 2) return None;
        uint8_t b0 = in_[0], b1 = in_[1];
        bool fin = (b0 & 0x80) != 0;
        uint8_t opcode = b0 & 0x0F;
        if (b0 & 0x70) return fail("reserved bits set");
        bool masked = (b1 & 0x80) != 0;
        if (masked != expectMasked_) return fail(expectMasked_ ? "unmasked frame from a client" : "masked frame from a server");
        uint64_t len = b1 & 0x7F;
        size_t head = 2;
        if (len == 126) {
            if (in_.size() < 4) return None;
            len = ((uint64_t)in_[2] << 8) | in_[3];
            head = 4;
            if (len < 126) return fail("non minimal length");
        } else if (len == 127) {
            if (in_.size() < 10) return None;
            len = 0;
            for (int i = 0; i < 8; i++) len = (len << 8) | in_[2 + i];
            head = 10;
            if (len <= 0xFFFF || (len >> 63)) return fail("non minimal length");
        }
        bool control = opcode >= 0x8;
        if (control && (!fin || len > 125)) return fail("bad control frame");
        if (len > max_) return fail("message too big");
        size_t maskBytes = masked ? 4 : 0;
        if (in_.size() < head + maskBytes + len) return None;
        std::vector<uint8_t> body(len);
        if (masked) {
            const uint8_t* mask = &in_[head];
            for (uint64_t i = 0; i < len; i++) body[i] = in_[head + 4 + i] ^ mask[i & 3];
        } else {
            for (uint64_t i = 0; i < len; i++) body[i] = in_[head + i];
        }
        in_.erase(in_.begin(), in_.begin() + head + maskBytes + len);

        if (control) {
            if (opcode == kOpPing) {
                payload_ = body;
                return Ping;
            }
            if (opcode == kOpPong) return Pong;
            if (opcode == kOpClose) {
                if (body.size() == 1) return fail("bad close payload");
                closeCode_ = body.size() >= 2 ? (body[0] << 8 | body[1]) : 0;
                payload_ = body;
                return Close;
            }
            return fail("unknown opcode");
        }
        if (opcode == 0x0) {  // continuation
            if (!inMessage_) return fail("continuation without a start");
        } else if (opcode == kOpText || opcode == kOpBinary) {
            if (inMessage_) return fail("a new message inside a fragmented one");
            inMessage_ = true;
            msgOpcode_ = opcode;
            message_.clear();
        } else {
            return fail("unknown opcode");
        }
        if (message_.size() + body.size() > max_) return fail("message too big");
        message_.insert(message_.end(), body.begin(), body.end());
        if (fin) {
            inMessage_ = false;
            text_ = msgOpcode_ == kOpText;
            payload_.swap(message_);
            message_.clear();
            return Message;
        }
    }
}

}  // namespace sp
