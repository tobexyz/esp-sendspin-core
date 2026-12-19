#include "aes_gcm.h"

#include <cstring>

namespace sp {

namespace {

const uint8_t kSbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2,
    0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96,
    0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53,
    0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf, 0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f,
    0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44,
    0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32,
    0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65,
    0x7a, 0xae, 0x08, 0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
    0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf, 0x8c, 0xa1, 0x89,
    0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16};

inline uint8_t xtime(uint8_t x) { return (uint8_t)((x << 1) ^ ((x >> 7) * 0x1b)); }

/// AES-256: the 15 round keys.
struct Aes256 {
    uint8_t rk[240];

    void setKey(const uint8_t key[32]) {
        memcpy(rk, key, 32);
        uint8_t rcon = 1;
        for (int i = 8; i < 60; i++) {
            uint8_t t[4];
            memcpy(t, rk + 4 * (i - 1), 4);
            if (i % 8 == 0) {
                uint8_t u = t[0];
                t[0] = (uint8_t)(kSbox[t[1]] ^ rcon);
                t[1] = kSbox[t[2]];
                t[2] = kSbox[t[3]];
                t[3] = kSbox[u];
                rcon = xtime(rcon);
            } else if (i % 8 == 4) {
                for (int j = 0; j < 4; j++) t[j] = kSbox[t[j]];
            }
            for (int j = 0; j < 4; j++) rk[4 * i + j] = (uint8_t)(rk[4 * (i - 8) + j] ^ t[j]);
        }
    }

    void encryptBlock(const uint8_t in[16], uint8_t out[16]) const {
        uint8_t s[16];
        for (int i = 0; i < 16; i++) s[i] = (uint8_t)(in[i] ^ rk[i]);
        for (int round = 1; round <= 14; round++) {
            uint8_t t[16];
            // SubBytes and ShiftRows
            for (int c = 0; c < 4; c++) {
                for (int r = 0; r < 4; r++) t[4 * c + r] = kSbox[s[4 * ((c + r) & 3) + r]];
            }
            if (round != 14) {
                for (int c = 0; c < 4; c++) {  // MixColumns
                    uint8_t a0 = t[4 * c], a1 = t[4 * c + 1], a2 = t[4 * c + 2], a3 = t[4 * c + 3];
                    uint8_t all = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
                    t[4 * c] = (uint8_t)(a0 ^ all ^ xtime((uint8_t)(a0 ^ a1)));
                    t[4 * c + 1] = (uint8_t)(a1 ^ all ^ xtime((uint8_t)(a1 ^ a2)));
                    t[4 * c + 2] = (uint8_t)(a2 ^ all ^ xtime((uint8_t)(a2 ^ a3)));
                    t[4 * c + 3] = (uint8_t)(a3 ^ all ^ xtime((uint8_t)(a3 ^ a0)));
                }
            }
            for (int i = 0; i < 16; i++) s[i] = (uint8_t)(t[i] ^ rk[16 * round + i]);
        }
        memcpy(out, s, 16);
    }
};

/// GHASH with a 4-bit table (Shoup's method).
struct Ghash {
    uint64_t hh[16], hl[16];
    uint8_t y[16];

    static uint64_t be64(const uint8_t* p) {
        uint64_t v = 0;
        for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
        return v;
    }

    void init(const uint8_t h[16]) {
        memset(y, 0, 16);
        uint64_t vh = be64(h), vl = be64(h + 8);
        hl[8] = vl;
        hh[8] = vh;
        hh[0] = hl[0] = 0;
        for (int i = 4; i > 0; i >>= 1) {
            uint32_t t = (uint32_t)(vl & 1) * 0xe1000000u;
            vl = (vh << 63) | (vl >> 1);
            vh = (vh >> 1) ^ ((uint64_t)t << 32);
            hl[i] = vl;
            hh[i] = vh;
        }
        for (int i = 2; i < 16; i <<= 1) {
            uint64_t bh = hh[i], bl = hl[i];
            for (int j = 1; j < i; j++) {
                hh[i + j] = bh ^ hh[j];
                hl[i + j] = bl ^ hl[j];
            }
        }
    }

    void multiply() {
        static const uint64_t last4[16] = {0x0000, 0x1c20, 0x3840, 0x2460, 0x7080, 0x6ca0, 0x48c0, 0x54e0,
                                           0xe100, 0xfd20, 0xd940, 0xc560, 0x9180, 0x8da0, 0xa9c0, 0xb5e0};
        uint8_t lo = y[15] & 0xf, hi = y[15] >> 4;
        uint64_t zh = hh[lo], zl = hl[lo];
        for (int i = 15; i >= 0; i--) {
            lo = y[i] & 0xf;
            hi = (uint8_t)((y[i] >> 4) & 0xf);
            if (i != 15) {
                uint8_t rem = (uint8_t)(zl & 0xf);
                zl = (zh << 60) | (zl >> 4);
                zh = zh >> 4;
                zh ^= last4[rem] << 48;
                zh ^= hh[lo];
                zl ^= hl[lo];
            }
            uint8_t rem = (uint8_t)(zl & 0xf);
            zl = (zh << 60) | (zl >> 4);
            zh = zh >> 4;
            zh ^= last4[rem] << 48;
            zh ^= hh[hi];
            zl ^= hl[hi];
        }
        for (int i = 0; i < 8; i++) {
            y[i] = (uint8_t)(zh >> (56 - 8 * i));
            y[8 + i] = (uint8_t)(zl >> (56 - 8 * i));
        }
    }

    /// Absorbs data, zero padded to whole blocks.
    void update(const uint8_t* d, size_t n) {
        while (n > 0) {
            size_t k = n < 16 ? n : 16;
            for (size_t i = 0; i < k; i++) y[i] ^= d[i];
            multiply();
            d += k;
            n -= k;
        }
    }
};

void incrementCounter(uint8_t ctr[16]) {
    for (int i = 15; i >= 12; i--) {
        if (++ctr[i] != 0) break;
    }
}

/// The CTR keystream from J0 + 1 and the tag.
void crypt(const Aes256& aes, const uint8_t nonce[12], const uint8_t* in, size_t len, uint8_t* out) {
    uint8_t ctr[16], ks[16];
    memcpy(ctr, nonce, 12);
    ctr[12] = ctr[13] = ctr[14] = 0;
    ctr[15] = 1;
    for (size_t off = 0; off < len; off += 16) {
        incrementCounter(ctr);
        aes.encryptBlock(ctr, ks);
        size_t k = len - off < 16 ? len - off : 16;
        for (size_t i = 0; i < k; i++) out[off + i] = (uint8_t)(in[off + i] ^ ks[i]);
    }
    memset(ks, 0, 16);
}

void tag(const Aes256& aes, Ghash& g, const uint8_t nonce[12], const uint8_t* ad, size_t adLen, const uint8_t* cipher, size_t len, uint8_t out[16]) {
    g.update(ad, adLen);
    g.update(cipher, len);
    uint8_t lengths[16];
    uint64_t abits = (uint64_t)adLen * 8, cbits = (uint64_t)len * 8;
    for (int i = 0; i < 8; i++) {
        lengths[i] = (uint8_t)(abits >> (56 - 8 * i));
        lengths[8 + i] = (uint8_t)(cbits >> (56 - 8 * i));
    }
    g.update(lengths, 16);
    uint8_t j0[16], e[16];
    memcpy(j0, nonce, 12);
    j0[12] = j0[13] = j0[14] = 0;
    j0[15] = 1;
    aes.encryptBlock(j0, e);
    for (int i = 0; i < 16; i++) out[i] = (uint8_t)(g.y[i] ^ e[i]);
    memset(e, 0, 16);
}
}  // namespace

void aesGcmEncrypt(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* ad, size_t adLen, const uint8_t* plain, size_t len, uint8_t* out) {
    Aes256 aes;
    aes.setKey(key);
    uint8_t zero[16] = {0}, h[16];
    aes.encryptBlock(zero, h);
    Ghash g;
    g.init(h);
    crypt(aes, nonce, plain, len, out);
    tag(aes, g, nonce, ad, adLen, out, len, out + len);
    memset(&aes, 0, sizeof(aes));
    memset(h, 0, 16);
    memset(&g, 0, sizeof(g));
}

bool aesGcmDecrypt(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* ad, size_t adLen, const uint8_t* in, size_t len, uint8_t* out) {
    Aes256 aes;
    aes.setKey(key);
    uint8_t zero[16] = {0}, h[16], expected[16];
    aes.encryptBlock(zero, h);
    Ghash g;
    g.init(h);
    tag(aes, g, nonce, ad, adLen, in, len, expected);
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++) diff |= (uint8_t)(expected[i] ^ in[len + i]);
    bool ok = diff == 0;
    if (ok) {
        crypt(aes, nonce, in, len, out);
    } else if (len > 0) {
        memset(out, 0, len);
    }
    memset(&aes, 0, sizeof(aes));
    memset(h, 0, 16);
    memset(&g, 0, sizeof(g));
    return ok;
}

}  // namespace sp
