#include "chachapoly.h"

#include <cstring>

namespace sp {

namespace {

inline uint32_t rol(uint32_t v, int n) { return (v << n) | (v >> (32 - n)); }
inline uint32_t le32(const uint8_t* p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
inline void putLe32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

#define QR(a, b, c, d) \
    a += b;            \
    d ^= a;            \
    d = rol(d, 16);    \
    c += d;            \
    b ^= c;            \
    b = rol(b, 12);    \
    a += b;            \
    d ^= a;            \
    d = rol(d, 8);     \
    c += d;            \
    b ^= c;            \
    b = rol(b, 7)

void chachaBlock(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t out[64]) {
    uint32_t s[16], x[16];
    s[0] = 0x61707865;
    s[1] = 0x3320646e;
    s[2] = 0x79622d32;
    s[3] = 0x6b206574;
    for (int i = 0; i < 8; i++) s[4 + i] = le32(key + 4 * i);
    s[12] = counter;
    s[13] = le32(nonce);
    s[14] = le32(nonce + 4);
    s[15] = le32(nonce + 8);
    memcpy(x, s, sizeof(x));
    for (int i = 0; i < 10; i++) {
        QR(x[0], x[4], x[8], x[12]);
        QR(x[1], x[5], x[9], x[13]);
        QR(x[2], x[6], x[10], x[14]);
        QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]);
        QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[8], x[13]);
        QR(x[3], x[4], x[9], x[14]);
    }
    for (int i = 0; i < 16; i++) putLe32(out + 4 * i, x[i] + s[i]);
}

void chachaXor(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], const uint8_t* in, size_t len, uint8_t* out) {
    uint8_t block[64];
    while (len > 0) {
        chachaBlock(key, counter++, nonce, block);
        size_t n = len < 64 ? len : 64;
        for (size_t i = 0; i < n; i++) out[i] = in[i] ^ block[i];
        in += n;
        out += n;
        len -= n;
    }
}

// Poly1305 with 5 limbs of 26 bits (the method of poly1305-donna, 32 bit version: 25 multiplications for a block of 16 bytes). The first versions of this library used 17 limbs of 8 bits
// (TweetNaCl): 289 multiplications for a block, which took the most time of all on the board (about 100 instructions for each byte of a chunk of audio).
struct Poly1305 {
    uint32_t r[5], h[5], pad[4];
    uint8_t buf[16];
    size_t n;

    void init(const uint8_t key[32]) {
        r[0] = le32(key + 0) & 0x3ffffff;
        r[1] = (le32(key + 3) >> 2) & 0x3ffff03;
        r[2] = (le32(key + 6) >> 4) & 0x3ffc0ff;
        r[3] = (le32(key + 9) >> 6) & 0x3f03fff;
        r[4] = (le32(key + 12) >> 8) & 0x00fffff;
        for (int i = 0; i < 5; i++) h[i] = 0;
        for (int i = 0; i < 4; i++) pad[i] = le32(key + 16 + 4 * i);
        n = 0;
    }

    /// One block of 16 bytes; {@code hibit} is 1 << 24 for a full block (the bit 128 of the number) and 0 for the last, padded one (its 1 byte is in the data).
    void block(const uint8_t* m, uint32_t hibit) {
        const uint32_t r0 = r[0], r1 = r[1], r2 = r[2], r3 = r[3], r4 = r[4];
        const uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
        uint32_t h0 = h[0], h1 = h[1], h2 = h[2], h3 = h[3], h4 = h[4];
        h0 += le32(m + 0) & 0x3ffffff;
        h1 += (le32(m + 3) >> 2) & 0x3ffffff;
        h2 += (le32(m + 6) >> 4) & 0x3ffffff;
        h3 += (le32(m + 9) >> 6) & 0x3ffffff;
        h4 += (le32(m + 12) >> 8) | hibit;
        uint64_t d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
        uint64_t d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
        uint64_t d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
        uint64_t d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
        uint64_t d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;
        uint32_t c = (uint32_t)(d0 >> 26);
        h0 = (uint32_t)d0 & 0x3ffffff;
        d1 += c;
        c = (uint32_t)(d1 >> 26);
        h1 = (uint32_t)d1 & 0x3ffffff;
        d2 += c;
        c = (uint32_t)(d2 >> 26);
        h2 = (uint32_t)d2 & 0x3ffffff;
        d3 += c;
        c = (uint32_t)(d3 >> 26);
        h3 = (uint32_t)d3 & 0x3ffffff;
        d4 += c;
        c = (uint32_t)(d4 >> 26);
        h4 = (uint32_t)d4 & 0x3ffffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x3ffffff;
        h1 += c;
        h[0] = h0;
        h[1] = h1;
        h[2] = h2;
        h[3] = h3;
        h[4] = h4;
    }

    void update(const uint8_t* m, size_t len) {
        while (len > 0) {
            if (n == 0 && len >= 16) {  // whole blocks straight from the data
                block(m, 1u << 24);
                m += 16;
                len -= 16;
                continue;
            }
            size_t take = 16 - n < len ? 16 - n : len;
            memcpy(buf + n, m, take);
            n += take;
            m += take;
            len -= take;
            if (n == 16) {
                block(buf, 1u << 24);
                n = 0;
            }
        }
    }

    void final(uint8_t out[16]) {
        if (n > 0) {
            buf[n] = 1;
            for (size_t i = n + 1; i < 16; i++) buf[i] = 0;
            block(buf, 0);
        }
        uint32_t h0 = h[0], h1 = h[1], h2 = h[2], h3 = h[3], h4 = h[4];
        // a full carry
        uint32_t c = h1 >> 26;
        h1 &= 0x3ffffff;
        h2 += c;
        c = h2 >> 26;
        h2 &= 0x3ffffff;
        h3 += c;
        c = h3 >> 26;
        h3 &= 0x3ffffff;
        h4 += c;
        c = h4 >> 26;
        h4 &= 0x3ffffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x3ffffff;
        h1 += c;
        // h - p (p = 2^130 - 5), taken if it does not go below zero
        uint32_t g0 = h0 + 5;
        c = g0 >> 26;
        g0 &= 0x3ffffff;
        uint32_t g1 = h1 + c;
        c = g1 >> 26;
        g1 &= 0x3ffffff;
        uint32_t g2 = h2 + c;
        c = g2 >> 26;
        g2 &= 0x3ffffff;
        uint32_t g3 = h3 + c;
        c = g3 >> 26;
        g3 &= 0x3ffffff;
        uint32_t g4 = h4 + c - (1u << 26);
        uint32_t mask = (g4 >> 31) - 1;  // all ones if h >= p, else 0
        g0 &= mask;
        g1 &= mask;
        g2 &= mask;
        g3 &= mask;
        g4 &= mask;
        mask = ~mask;
        h0 = (h0 & mask) | g0;
        h1 = (h1 & mask) | g1;
        h2 = (h2 & mask) | g2;
        h3 = (h3 & mask) | g3;
        h4 = (h4 & mask) | g4;
        // the 130 bits into 4 words of 32, plus the pad (mod 2^128)
        h0 = h0 | (h1 << 26);
        h1 = (h1 >> 6) | (h2 << 20);
        h2 = (h2 >> 12) | (h3 << 14);
        h3 = (h3 >> 18) | (h4 << 8);
        uint64_t f = (uint64_t)h0 + pad[0];
        h0 = (uint32_t)f;
        f = (uint64_t)h1 + pad[1] + (f >> 32);
        h1 = (uint32_t)f;
        f = (uint64_t)h2 + pad[2] + (f >> 32);
        h2 = (uint32_t)f;
        f = (uint64_t)h3 + pad[3] + (f >> 32);
        h3 = (uint32_t)f;
        putLe32(out, h0);
        putLe32(out + 4, h1);
        putLe32(out + 8, h2);
        putLe32(out + 12, h3);
    }
};

void aeadTag(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* ad, size_t adLen, const uint8_t* ct, size_t len, uint8_t tag[16]) {
    uint8_t block[64];
    chachaBlock(key, 0, nonce, block);
    Poly1305 p;
    p.init(block);
    static const uint8_t zeros[16] = {0};
    p.update(ad, adLen);
    if (adLen % 16) p.update(zeros, 16 - adLen % 16);
    p.update(ct, len);
    if (len % 16) p.update(zeros, 16 - len % 16);
    uint8_t lens[16];
    for (int i = 0; i < 8; i++) {
        lens[i] = (uint8_t)((uint64_t)adLen >> (8 * i));
        lens[8 + i] = (uint8_t)((uint64_t)len >> (8 * i));
    }
    p.update(lens, 16);
    p.final(tag);
}

void nonceOf(uint64_t counter, uint8_t nonce[12]) {
    memset(nonce, 0, 4);
    for (int i = 0; i < 8; i++) nonce[4 + i] = (uint8_t)(counter >> (8 * i));
}

}  // namespace

void poly1305(const uint8_t key[32], const uint8_t* data, size_t len, uint8_t tag[16]) {
    Poly1305 p;
    p.init(key);
    p.update(data, len);
    p.final(tag);
}

void chachaPolyEncryptNonce(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* ad, size_t adLen, const uint8_t* plain, size_t len, uint8_t* out) {
    chachaXor(key, 1, nonce, plain, len, out);
    aeadTag(key, nonce, ad, adLen, out, len, out + len);
}

void chachaPolyEncrypt(const uint8_t key[32], uint64_t counter, const uint8_t* ad, size_t adLen, const uint8_t* plain, size_t len, uint8_t* out) {
    uint8_t nonce[12];
    nonceOf(counter, nonce);
    chachaPolyEncryptNonce(key, nonce, ad, adLen, plain, len, out);
}

bool chachaPolyDecrypt(const uint8_t key[32], uint64_t counter, const uint8_t* ad, size_t adLen, const uint8_t* in, size_t len, uint8_t* out) {
    uint8_t nonce[12], tag[16];
    nonceOf(counter, nonce);
    aeadTag(key, nonce, ad, adLen, in, len, tag);
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++) diff |= tag[i] ^ in[len + i];
    if (diff != 0) {
        if (len > 0) memset(out, 0, len);  // out is null for an empty message
        return false;
    }
    chachaXor(key, 1, nonce, in, len, out);
    return true;
}

}  // namespace sp
