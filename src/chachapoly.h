// ChaCha20-Poly1305 (RFC 8439) as the Noise cipher "ChaChaPoly": 16 byte tag, 4 zero bytes and a 64 bit little endian counter as nonce.
#pragma once
#include <cstddef>
#include <cstdint>

namespace sp {

constexpr size_t kTagLength = 16;

/// The Poly1305 one-time authenticator (RFC 8439 2.5) of a message: key = r (16 bytes) and s (16 bytes).
void poly1305(const uint8_t key[32], const uint8_t* data, size_t len, uint8_t tag[16]);

/// out = ciphertext (len bytes) followed by the tag; out must hold len + 16 bytes.
void chachaPolyEncrypt(const uint8_t key[32], uint64_t counter, const uint8_t* ad, size_t adLen, const uint8_t* plain, size_t len, uint8_t* out);

/// Decrypts and verifies; in holds len bytes of ciphertext then the 16 byte tag (len is the ciphertext length); out holds len bytes.
/// @return false if the tag does not verify (out is zeroed)
bool chachaPolyDecrypt(const uint8_t key[32], uint64_t counter, const uint8_t* ad, size_t adLen, const uint8_t* in, size_t len, uint8_t* out);

/// The same with an explicit 12 byte nonce (tests against RFC 8439).
void chachaPolyEncryptNonce(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* ad, size_t adLen, const uint8_t* plain, size_t len, uint8_t* out);

}  // namespace sp
