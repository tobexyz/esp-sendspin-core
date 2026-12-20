// SHA-1 (WebSocket handshake only), SHA-256, SHA-512 (CPace), HMAC-SHA256, HMAC-SHA512 (CPace) and the HKDF of the Noise specification.
#pragma once
#include <cstddef>
#include <cstdint>

namespace sp {

struct Sha1 {
    uint32_t h[5];
    uint64_t total;
    uint8_t buf[64];
    size_t n;
    Sha1() { init(); }
    void init();
    void update(const uint8_t* data, size_t len);
    void final(uint8_t out[20]);
};

struct Sha256 {
    uint32_t h[8];
    uint64_t total;
    uint8_t buf[64];
    size_t n;
    Sha256() { init(); }
    void init();
    void update(const uint8_t* data, size_t len);
    void final(uint8_t out[32]);
};

struct Sha512 {
    uint64_t h[8];
    uint64_t total;  // bytes; messages of 2^61 bytes and more do not occur
    uint8_t buf[128];
    size_t n;
    Sha512() { init(); }
    void init();
    void update(const uint8_t* data, size_t len);
    void final(uint8_t out[64]);
};

void sha1(const uint8_t* data, size_t len, uint8_t out[20]);
void sha256(const uint8_t* data, size_t len, uint8_t out[32]);

/// HMAC-SHA256; a key of any length (also empty).
void hmacSha256(const uint8_t* key, size_t keyLen, const uint8_t* data, size_t len, uint8_t out[32]);

void sha512(const uint8_t* data, size_t len, uint8_t out[64]);

/// HMAC-SHA512; a key of any length (also empty).
void hmacSha512(const uint8_t* key, size_t keyLen, const uint8_t* data, size_t len, uint8_t out[64]);

/// HKDF of the Noise specification (section 4.3), two outputs (out3 may be null for two).
void noiseHkdf(const uint8_t chainingKey[32], const uint8_t* input, size_t inputLen, uint8_t out1[32], uint8_t out2[32], uint8_t out3[32]);

}  // namespace sp
