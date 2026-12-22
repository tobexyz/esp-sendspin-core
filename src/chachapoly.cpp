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

// Poly1305 with 17 limbs of 8 bits (the code of TweetNaCl's crypto_onetimeauth, extended to be fed in pieces).
struct Poly1305 {
    uint32_t r[17], h[17];
    uint8_t pad[16];
    uint8_t buf[16];
    size_t n;

    void init(const uint8_t key[32]) {
        for (int j = 0; j < 17; j++) r[j] = h[j] = 0;
        for (int j = 0; j < 16; j++) r[j] = key[j];
        r[3] &= 15;
        r[4] &= 252;
        r[7] &= 15;
        r[8] &= 252;
        r[11] &= 15;
        r[12] &= 252;
        r[15] &= 15;
        memcpy(pad, key + 16, 16);
        n = 0;
    }

    static void add(uint32_t* h, const uint32_t* c) {
        uint32_t u = 0;
        for (int j = 0; j < 17; j++) {
            u += h[j] + c[j];
            h[j] = u & 255;
            u >>= 8;
        }
    }

    void block(const uint8_t* m, size_t len, bool full) {
        uint32_t c[17], x[17];
        for (int j = 0; j < 17; j++) c[j] = 0;
        for (size_t j = 0; j < len; j++) c[j] = m[j];
        c[len] = 1;
        (void)full;
        add(h, c);
        for (int i = 0; i < 17; i++) {
            x[i] = 0;
            for (int j = 0; j < 17; j++) x[i] += h[j] * ((j <= i) ? r[i - j] : 320 * r[i + 17 - j]);
        }
        for (int i = 0; i < 17; i++) h[i] = x[i];
        uint32_t u = 0;
        for (int j = 0; j < 16; j++) {
            u += h[j];
            h[j] = u & 255;
            u >>= 8;
        }
        u += h[16];
        h[16] = u & 3;
        u = 5 * (u >> 2);
        for (int j = 0; j < 16; j++) {
            u += h[j];
            h[j] = u & 255;
            u >>= 8;
        }
        u += h[16];
        h[16] = u;
    }

    void update(const uint8_t* m, size_t len) {
        while (len > 0) {
            size_t take = 16 - n < len ? 16 - n : len;
            memcpy(buf + n, m, take);
            n += take;
            m += take;
            len -= take;
            if (n == 16) {
                block(buf, 16, true);
                n = 0;
            }
        }
    }

    void final(uint8_t out[16]) {
        if (n > 0) block(buf, n, false);
        static const uint32_t minusp[17] = {5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 252};
        uint32_t g[17];
        for (int j = 0; j < 17; j++) g[j] = h[j];
        add(h, minusp);
        uint32_t s = (uint32_t)(-(int32_t)(h[16] >> 7));
        for (int j = 0; j < 17; j++) h[j] ^= s & (g[j] ^ h[j]);
        uint32_t c[17];
        for (int j = 0; j < 16; j++) c[j] = pad[j];
        c[16] = 0;
        add(h, c);
        for (int j = 0; j < 16; j++) out[j] = (uint8_t)h[j];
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
