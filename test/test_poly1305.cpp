// Poly1305 (RFC 8439 2.5): the fast version against the RFC's vector and against the slow reference that the first versions of the library used (8 bit limbs, from TweetNaCl).
#include <cstring>
#include <vector>

#include "chachapoly.h"
#include "check.h"

namespace {

// The reference: the old implementation, kept here as it was.
struct RefPoly {
    uint32_t r[17], h[17];
    static void add(uint32_t* h, const uint32_t* c) {
        uint32_t u = 0;
        for (int j = 0; j < 17; j++) {
            u += h[j] + c[j];
            h[j] = u & 255;
            u >>= 8;
        }
    }
    void block(const uint8_t* m, size_t len) {
        uint32_t c[17], x[17];
        for (int j = 0; j < 17; j++) c[j] = 0;
        for (size_t j = 0; j < len; j++) c[j] = m[j];
        c[len] = 1;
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
    void tag(const uint8_t key[32], const uint8_t* m, size_t len, uint8_t out[16]) {
        for (int j = 0; j < 17; j++) r[j] = h[j] = 0;
        for (int j = 0; j < 16; j++) r[j] = key[j];
        r[3] &= 15;
        r[4] &= 252;
        r[7] &= 15;
        r[8] &= 252;
        r[11] &= 15;
        r[12] &= 252;
        r[15] &= 15;
        while (len >= 16) {
            block(m, 16);
            m += 16;
            len -= 16;
        }
        if (len > 0) block(m, len);
        static const uint32_t minusp[17] = {5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 252};
        uint32_t g[17];
        for (int j = 0; j < 17; j++) g[j] = h[j];
        add(h, minusp);
        uint32_t s = (uint32_t)(-(int32_t)(h[16] >> 7));
        for (int j = 0; j < 17; j++) h[j] ^= s & (g[j] ^ h[j]);
        uint32_t c[17];
        for (int j = 0; j < 16; j++) c[j] = key[16 + j];
        c[16] = 0;
        add(h, c);
        for (int j = 0; j < 16; j++) out[j] = (uint8_t)h[j];
    }
};

std::string hex(const uint8_t* p, size_t n) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; i++) {
        s += d[p[i] >> 4];
        s += d[p[i] & 15];
    }
    return s;
}

uint32_t gSeed = 12345;
uint8_t rnd() {
    gSeed = gSeed * 1664525u + 1013904223u;
    return (uint8_t)(gSeed >> 24);
}
}  // namespace

TEST(poly1305_gives_the_tag_of_the_vector_of_rfc_8439) {
    const uint8_t key[32] = {0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5, 0x06, 0xa8,
                             0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0xaf, 0x41, 0x49, 0xf5, 0x1b};
    const char* msg = "Cryptographic Forum Research Group";
    uint8_t tag[16];
    sp::poly1305(key, (const uint8_t*)msg, strlen(msg), tag);
    CHECK_STR(hex(tag, 16), "a8061dc1305136c6c22b8baf0c0127a9");
}

TEST(poly1305_is_the_same_as_the_reference_for_every_length_and_for_all_bytes_set) {
    for (int pattern = 0; pattern < 4; pattern++) {
        for (size_t len = 0; len <= 130; len++) {
            uint8_t key[32];
            std::vector<uint8_t> msg(len);
            for (int i = 0; i < 32; i++) key[i] = pattern == 1 ? 0xff : pattern == 2 ? 0x00 : rnd();
            for (size_t i = 0; i < len; i++) msg[i] = pattern == 1 ? 0xff : pattern == 2 ? 0x00 : pattern == 3 ? (uint8_t)(i * 7) : rnd();
            uint8_t a[16], b[16];
            sp::poly1305(key, msg.data(), len, a);
            RefPoly().tag(key, msg.data(), len, b);
            CHECK_STR(hex(a, 16), hex(b, 16));
        }
    }
}

TEST(poly1305_is_the_same_as_the_reference_for_long_random_messages) {
    for (int round = 0; round < 60; round++) {
        uint8_t key[32];
        for (int i = 0; i < 32; i++) key[i] = rnd();
        size_t len = 1000 + (size_t)rnd() * 20 + rnd();
        std::vector<uint8_t> msg(len);
        for (size_t i = 0; i < len; i++) msg[i] = rnd();
        uint8_t a[16], b[16];
        sp::poly1305(key, msg.data(), len, a);
        RefPoly().tag(key, msg.data(), len, b);
        CHECK_STR(hex(a, 16), hex(b, 16));
    }
}
