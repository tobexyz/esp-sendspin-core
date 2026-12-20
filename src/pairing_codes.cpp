#include "pairing_codes.h"

#include <cstring>

#include "aes_gcm.h"
#include "chachapoly.h"
#include "hash.h"

namespace sp {

namespace {
const char kLabelDerive[] = "sendspin-pairing-code-derive-v1";
const char kLabelCommit[] = "sendspin-pair-commit-v1";
const char kLabelSid[] = "sendspin-pair-pake-v1";
const char kLabelWrapPsk[] = "sendspin-pair-psk-wrap-v1";
const char kLabelWrapNonce[] = "sendspin-pair-nonce-wrap-v1";

void putBe32(std::vector<uint8_t>& v, uint32_t x) {
    for (int i = 3; i >= 0; i--) v.push_back((uint8_t)(x >> (8 * i)));
}

void wrapKey(WrapKind kind, const std::vector<uint8_t>& sid, const uint8_t isk[64], uint8_t key[32]) {
    const char* label = kind == WrapKind::Psk ? kLabelWrapPsk : kLabelWrapNonce;
    Sha256 s;
    s.update((const uint8_t*)label, strlen(label));
    s.update(sid.data(), sid.size());
    s.update(isk, 64);
    s.final(key);
}
}  // namespace

std::vector<uint8_t> pakeSid(const uint8_t h[32], uint32_t pairingIndex, uint32_t round) {
    std::vector<uint8_t> sid((const uint8_t*)kLabelSid, (const uint8_t*)kLabelSid + strlen(kLabelSid));
    sid.insert(sid.end(), h, h + 32);
    putBe32(sid, pairingIndex);
    putBe32(sid, round);
    return sid;
}

void wrapValue(Suite suite, WrapKind kind, const std::vector<uint8_t>& sid, const uint8_t isk[64], const uint8_t value[32], uint8_t out[48]) {
    uint8_t key[32], nonce[12] = {0};
    wrapKey(kind, sid, isk, key);
    if (suite == Suite::AesGcm) aesGcmEncrypt(key, nonce, nullptr, 0, value, 32, out);
    else chachaPolyEncryptNonce(key, nonce, nullptr, 0, value, 32, out);
    memset(key, 0, sizeof(key));
}

bool unwrapValue(Suite suite, WrapKind kind, const std::vector<uint8_t>& sid, const uint8_t isk[64], const uint8_t in[48], uint8_t value[32]) {
    uint8_t key[32], nonce[12] = {0};
    wrapKey(kind, sid, isk, key);
    bool ok;
    if (suite == Suite::AesGcm) {
        ok = aesGcmDecrypt(key, nonce, nullptr, 0, in, 32, value);
    } else {
        // chachaPolyDecrypt takes a counter; a nonce of 12 zero bytes is the counter 0 (4 zero bytes, then the 64 bit counter)
        ok = chachaPolyDecrypt(key, 0, nullptr, 0, in, 32, value);
    }
    memset(key, 0, sizeof(key));
    return ok;
}

void codeDigest(const uint8_t h[32], const uint8_t nonceA[32], const uint8_t nonceB[32], uint8_t out[32]) {
    Sha256 s;
    s.update((const uint8_t*)kLabelDerive, strlen(kLabelDerive));
    s.update(h, 32);
    s.update(nonceA, 32);
    s.update(nonceB, 32);
    s.final(out);
}

std::string digitsCode(const uint8_t digest[32]) {
    // the digest as a big-endian 256 bit integer mod 10^6: Horner over the bytes
    uint32_t r = 0;
    for (int i = 0; i < 32; i++) r = (r * 256 + digest[i]) % 1000000u;
    char buf[8];
    for (int i = 5; i >= 0; i--) {
        buf[i] = (char)('0' + r % 10);
        r /= 10;
    }
    return std::string(buf, 6);
}

void qrCode(const uint8_t digest[32], uint8_t out[24]) { memcpy(out, digest, 24); }

void commitNonce(const uint8_t nonceB[32], uint8_t out[32]) {
    Sha256 s;
    s.update((const uint8_t*)kLabelCommit, strlen(kLabelCommit));
    s.update(nonceB, 32);
    s.final(out);
}

bool normalizeDigits(const std::string& typed, size_t digits, std::string& out) {
    std::string clean;
    for (size_t i = 0; i < typed.size() && i < 64; i++) {
        char c = typed[i];
        if (c == ' ' || c == '-') continue;
        if (c < '0' || c > '9') return false;
        clean += c;
    }
    if (typed.size() > 64 || clean.size() != digits) return false;
    out = clean;
    return true;
}

std::string groupDigits(const std::string& digits) {
    if (digits.size() % 2 != 0) return digits;
    size_t half = digits.size() / 2;
    return digits.substr(0, half) + "-" + digits.substr(half);
}

std::string generateStaticCode(const std::function<void(uint8_t*, size_t)>& randomBytes) {
    const uint32_t limit = 4200000000u;  // 42 * 10^8: the largest multiple of 10^8 below 2^32
    uint32_t v;
    do {
        uint8_t b[4];
        randomBytes(b, 4);
        v = (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3];
    } while (v >= limit);
    v %= 100000000u;
    char buf[8];
    for (int i = 7; i >= 0; i--) {
        buf[i] = (char)('0' + v % 10);
        v /= 10;
    }
    return std::string(buf, 8);
}

}  // namespace sp
