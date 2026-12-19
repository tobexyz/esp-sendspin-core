// AES-256-GCM (NIST SP 800-38D) as the Noise cipher "AESGCM": 16 byte tag, 4 zero bytes and a 64 bit big endian counter as nonce.
// Portable software implementation (a 256 byte S-box and a 4-bit GHASH table, no other tables); the keys and the tables are wiped after use.
#pragma once
#include <cstddef>
#include <cstdint>

namespace sp {

/// out = ciphertext (len bytes) followed by the 16 byte tag; out must hold len + 16 bytes. The nonce is 12 bytes.
void aesGcmEncrypt(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* ad, size_t adLen, const uint8_t* plain, size_t len, uint8_t* out);

/// in holds len bytes of ciphertext then the 16 byte tag; out holds len bytes. @return false if the tag does not verify (out is zeroed)
bool aesGcmDecrypt(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* ad, size_t adLen, const uint8_t* in, size_t len, uint8_t* out);

}  // namespace sp
