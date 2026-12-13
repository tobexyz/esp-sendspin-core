// X25519 (RFC 7748), a compact portable implementation after TweetNaCl.
#pragma once
#include <cstdint>

namespace sp {

/// out = scalar * point (both 32 bytes, little endian); the scalar is clamped as RFC 7748 asks.
void x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]);

/// out = scalar * 9: the public key of a private key.
void x25519Base(uint8_t out[32], const uint8_t scalar[32]);

}  // namespace sp
