// The server side of a WebSocket (RFC 6455) as the Sendspin client endpoint needs it: the opening handshake and the framing.
#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace sp {

struct WsAccept {
    bool ok = false;
    /// The whole HTTP response to send (101 when ok, else an error status and no body).
    std::string response;
};

/// Reads the request (the header block up to and including the blank line) and answers it.
/// The protocol demands that a client's endpoint refuses browsers: a request with an Origin header gets 403.
/// @param path the only path served (a request for another gets 404)
WsAccept wsAccept(const std::string& request, const std::string& path);

/// The accept value for a Sec-WebSocket-Key (RFC 6455, section 1.3).
std::string wsAcceptKey(const std::string& key);

constexpr uint8_t kOpText = 0x1;
constexpr uint8_t kOpBinary = 0x2;
constexpr uint8_t kOpClose = 0x8;
constexpr uint8_t kOpPing = 0x9;
constexpr uint8_t kOpPong = 0xA;

/// An unmasked frame, as a server sends it.
std::vector<uint8_t> wsFrame(uint8_t opcode, const uint8_t* payload, size_t len);
/// The same into a buffer that the caller keeps ({@code out} is replaced; no new memory when its capacity is enough).
void wsFrameInto(std::vector<uint8_t>& out, uint8_t opcode, const uint8_t* payload, size_t len);

/// A masked frame, as a client sends it (RFC 6455: every frame of a client is masked). @param mask 4 random bytes
std::vector<uint8_t> wsFrameMasked(uint8_t opcode, const uint8_t* payload, size_t len, const uint8_t mask[4]);
void wsFrameMaskedInto(std::vector<uint8_t>& out, uint8_t opcode, const uint8_t* payload, size_t len, const uint8_t mask[4]);

// ---- the client side of the opening handshake (the Sendspin server dials the player in the mode the protocol recommends)

/// The Sec-WebSocket-Key: 16 random bytes in standard base64 (24 characters).
std::string wsClientKey(const uint8_t random16[16]);
/// The request that opens the WebSocket (no Origin header: that is for browsers, and a player's endpoint refuses it).
std::string wsClientRequest(const std::string& host, int port, const std::string& path, const std::string& key);
/// Whether the response (its head up to the blank line) is "101 Switching Protocols" with the Sec-WebSocket-Accept value that belongs to {@code key}.
bool wsClientCheck(const std::string& response, const std::string& key);

/// Reads the frames of the other side and assembles the messages: those of a client (masked, as the RFC requires), or with {@code expectMasked} false those of a server (unmasked).
class WsReader {
public:
    enum Event { None, Message, Ping, Pong, Close, Error };

    explicit WsReader(size_t maxMessage, bool expectMasked = true) : max_(maxMessage), expectMasked_(expectMasked), msgOpcode_(0), inMessage_(false), failed_(false) {}

    void feed(const uint8_t* data, size_t len);
    /// The next event, None if more bytes are needed. After Error nothing more is read.
    Event next();

    /// For Message: true for a text message. For Close: the status code (0 if none).
    bool isText() const { return text_; }
    int closeCode() const { return closeCode_; }
    /// The payload of the event (a Message, a Ping, a Close).
    const std::vector<uint8_t>& data() const { return payload_; }
    const char* error() const { return error_; }

private:
    Event fail(const char* why);

    std::vector<uint8_t> in_;
    size_t max_;
    bool expectMasked_;
    std::vector<uint8_t> message_;
    std::vector<uint8_t> payload_;
    uint8_t msgOpcode_;
    bool inMessage_;
    bool failed_;
    bool text_ = false;
    int closeCode_ = 0;
    const char* error_ = "";
};

}  // namespace sp
