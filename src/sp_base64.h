#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace sp {

/// Standard base64 with padding (the WebSocket handshake).
std::string base64Encode(const uint8_t* data, size_t len);

/// base64url without padding (client ids, Noise data).
std::string base64UrlEncode(const uint8_t* data, size_t len);

/// Standard base64 with padding, strict: the length is a multiple of 4, only the alphabet and trailing '=' (at most 2), canonical trailing bits.
/// @return false on any violation
bool base64Decode(const std::string& text, std::vector<uint8_t>& out);

/// base64url without padding, strict: no padding, no other characters, canonical trailing bits. @return false on any violation
bool base64UrlDecode(const std::string& text, std::vector<uint8_t>& out);

}  // namespace sp
