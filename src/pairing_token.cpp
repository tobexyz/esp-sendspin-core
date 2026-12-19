#include "pairing_token.h"

#include <cstring>

namespace sp {

namespace {
const char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

std::string base32(const uint8_t* data, size_t len) {
    std::string out;
    uint32_t buffer = 0;
    int bits = 0;
    for (size_t i = 0; i < len; i++) {
        buffer = (buffer << 8) | data[i];
        bits += 8;
        while (bits >= 5) {
            out += kAlphabet[(buffer >> (bits - 5)) & 31];
            bits -= 5;
        }
    }
    if (bits > 0) out += kAlphabet[(buffer << (5 - bits)) & 31];
    return out;
}

int base32Value(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= '2' && c <= '7') return 26 + (c - '2');
    return -1;
}

bool unbase32(const std::string& text, std::vector<uint8_t>& out) {
    out.clear();
    uint32_t buffer = 0;
    int bits = 0;
    for (char c : text) {
        int v = base32Value(c);
        if (v < 0) return false;
        buffer = (buffer << 5) | (uint32_t)v;
        bits += 5;
        if (bits >= 8) {
            out.push_back((uint8_t)((buffer >> (bits - 8)) & 0xFF));
            bits -= 8;
        }
    }
    // what is left must be fewer than 5 bits (a valid length) and zero (canonical)
    if (bits >= 5) return false;
    if (bits > 0 && (buffer & ((1u << bits) - 1)) != 0) return false;
    return true;
}
}  // namespace

std::string encodeToken(char version, const uint8_t* payload, size_t len) {
    std::string body = base32(payload, len);
    for (char& c : body) {
        if (c == '2') c = '9';
    }
    std::string t = "SP:";
    t += version;
    return t + body;
}

bool decodeToken(const std::string& text, char& version, std::vector<uint8_t>& payload) {
    size_t a = 0, b = text.size();
    while (a < b && isspace((unsigned char)text[a])) a++;
    while (b > a && isspace((unsigned char)text[b - 1])) b--;
    std::string s;
    for (size_t i = a; i < b; i++) s += (char)toupper((unsigned char)text[i]);
    if (s.compare(0, 3, "SP:") == 0) s.erase(0, 3);
    if (s.size() < 2) return false;
    version = s[0];
    if (!isalnum((unsigned char)version)) return false;
    std::string body = s.substr(1);
    for (char& c : body) {
        if (c == '9') c = '2';
    }
    return unbase32(body, payload);
}

std::string pairingToken(const uint8_t clientKey[32], const uint8_t pairingPsk[32]) {
    uint8_t payload[64];
    memcpy(payload, clientKey, 32);
    memcpy(payload + 32, pairingPsk, 32);
    std::string t = encodeToken('0', payload, 64);
    memset(payload, 0, sizeof(payload));
    return t;
}

bool parsePairingToken(const std::string& text, uint8_t clientKey[32], uint8_t pairingPsk[32]) {
    char version = 0;
    std::vector<uint8_t> payload;
    if (!decodeToken(text, version, payload) || version != '0' || payload.size() < 64) return false;
    memcpy(clientKey, payload.data(), 32);
    memcpy(pairingPsk, payload.data() + 32, 32);
    if (!payload.empty()) memset(payload.data(), 0, payload.size());
    return true;
}

}  // namespace sp
