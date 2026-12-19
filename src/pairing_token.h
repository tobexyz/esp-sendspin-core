// The pairing token of the Sendspin specification: "SP:" + a version character + the base32 body of a payload (RFC 4648 alphabet, no padding, '2' written as '9').
// Version 0 carries a pairing PSK with the identity of the client (client_key || pairing_psk, 64 bytes), version 1 a dynamic pairing code (24 bytes).
#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace sp {

/// "SP:" + version + body.
std::string encodeToken(char version, const uint8_t* payload, size_t len);

/// Lenient decoding of operator input: surrounding whitespace, any case, the "SP:" prefix optional. @return false on malformed input (alphabet, length, trailing bits, no body)
bool decodeToken(const std::string& text, char& version, std::vector<uint8_t>& payload);

/// The version 0 token of a client: its public key (client_id) and its pairing PSK.
std::string pairingToken(const uint8_t clientKey[32], const uint8_t pairingPsk[32]);

/// Reads a version 0 token (payload of at least 64 bytes; more is reserved and ignored). @return false for another version or a short or malformed one
bool parsePairingToken(const std::string& text, uint8_t clientKey[32], uint8_t pairingPsk[32]);

}  // namespace sp
