// The values around the code-based pairing of the Sendspin specification: the session id of the PAKE, the wrapping of the new long-term PSK (and of the
// nonce of the dynamic flow) under the key of the CPace run, the derivation of the dynamic pairing code, the entry of typed codes and the static code of a device.
#pragma once
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "noise.h"
#include "pairing_token.h"

namespace sp {

/// The sid of the PAKE: "sendspin-pair-pake-v1" || h (the handshake hash, 32 bytes) || pairing_index (uint32 BE) || round (uint32 BE).
std::vector<uint8_t> pakeSid(const uint8_t h[32], uint32_t pairingIndex, uint32_t round);

/// The two values that cross the wire sealed under the CPace output.
enum class WrapKind { Psk, Nonce };

/// K_wrap = SHA-256(label || sid || ISK); the value (32 bytes) is encrypted with the AEAD of the suite, a nonce of 12 zero bytes and no associated data: 48 bytes.
void wrapValue(Suite suite, WrapKind kind, const std::vector<uint8_t>& sid, const uint8_t isk[64], const uint8_t value[32], uint8_t out[48]);
/// @return false if the wrapping does not open (wrong key, kind or suite, or damaged)
bool unwrapValue(Suite suite, WrapKind kind, const std::vector<uint8_t>& sid, const uint8_t isk[64], const uint8_t in[48], uint8_t value[32]);

/// SHA-256("sendspin-pairing-code-derive-v1" || h || nonce_A || nonce_B).
void codeDigest(const uint8_t h[32], const uint8_t nonceA[32], const uint8_t nonceB[32], uint8_t out[32]);
/// The 6 ASCII digits of a digest: the big-endian integer mod 10^6, zero padded.
std::string digitsCode(const uint8_t digest[32]);
/// The code of the qr_code format: the first 24 bytes of the digest.
void qrCode(const uint8_t digest[32], uint8_t out[24]);
/// commit_B = SHA-256("sendspin-pair-commit-v1" || nonce_B).
void commitNonce(const uint8_t nonceB[32], uint8_t out[32]);

/// A typed code without spaces and hyphens. @return false unless it is exactly {@code digits} digits
bool normalizeDigits(const std::string& typed, size_t digits, std::string& out);
/// The presentation of a code: 123-456 for 6 digits, 1234-5678 for 8 (the value stays the contiguous digits).
std::string groupDigits(const std::string& digits);

/// A static pairing code: 8 digits drawn uniformly (rejection sampling on 32-bit draws) from the random source.
std::string generateStaticCode(const std::function<void(uint8_t*, size_t)>& randomBytes);

}  // namespace sp
