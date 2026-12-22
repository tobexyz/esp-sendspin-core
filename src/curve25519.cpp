#include "curve25519.h"

#include <cstring>

namespace sp {

namespace {

typedef int64_t gf[16];

const uint8_t kNine[32] = {9};
const gf k121665 = {0xDB41, 1};

void car25519(gf o) {
    for (int i = 0; i < 16; i++) {
        o[i] += (int64_t)1 << 16;
        int64_t c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c * 65536;  // not "c << 16": c is negative now and then, and a left shift of a negative value is undefined in C++17
    }
}

void sel25519(gf p, gf q, int b) {
    int64_t c = ~(b - 1);
    for (int i = 0; i < 16; i++) {
        int64_t t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

void pack25519(uint8_t* o, const gf n) {
    gf m, t;
    for (int i = 0; i < 16; i++) t[i] = n[i];
    car25519(t);
    car25519(t);
    car25519(t);
    for (int j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int b = (int)((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        sel25519(t, m, 1 - b);
    }
    for (int i = 0; i < 16; i++) {
        o[2 * i] = (uint8_t)(t[i] & 0xff);
        o[2 * i + 1] = (uint8_t)(t[i] >> 8);
    }
}

void unpack25519(gf o, const uint8_t* n) {
    for (int i = 0; i < 16; i++) o[i] = n[2 * i] + ((int64_t)n[2 * i + 1] << 8);
    o[15] &= 0x7fff;
}

void A(gf o, const gf a, const gf b) {
    for (int i = 0; i < 16; i++) o[i] = a[i] + b[i];
}

void Z(gf o, const gf a, const gf b) {
    for (int i = 0; i < 16; i++) o[i] = a[i] - b[i];
}

void M(gf o, const gf a, const gf b) {
    int64_t t[31];
    for (int i = 0; i < 31; i++) t[i] = 0;
    for (int i = 0; i < 16; i++)
        for (int j = 0; j < 16; j++) t[i + j] += a[i] * b[j];
    for (int i = 0; i < 15; i++) t[i] += 38 * t[i + 16];
    for (int i = 0; i < 16; i++) o[i] = t[i];
    car25519(o);
    car25519(o);
}

void S(gf o, const gf a) { M(o, a, a); }

void inv25519(gf o, const gf i) {
    gf c;
    for (int a = 0; a < 16; a++) c[a] = i[a];
    for (int a = 253; a >= 0; a--) {
        S(c, c);
        if (a != 2 && a != 4) M(c, c, i);
    }
    for (int a = 0; a < 16; a++) o[a] = c[a];
}

}  // namespace

void x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]) {
    uint8_t z[32];
    gf a, b, c, d, e, f, x;
    int64_t r;
    for (int i = 0; i < 31; i++) z[i] = scalar[i];
    z[31] = (scalar[31] & 127) | 64;
    z[0] &= 248;
    unpack25519(x, point);
    for (int i = 0; i < 16; i++) {
        b[i] = x[i];
        d[i] = a[i] = c[i] = 0;
    }
    a[0] = d[0] = 1;
    for (int i = 254; i >= 0; --i) {
        r = (z[i >> 3] >> (i & 7)) & 1;
        sel25519(a, b, (int)r);
        sel25519(c, d, (int)r);
        A(e, a, c);
        Z(a, a, c);
        A(c, b, d);
        Z(b, b, d);
        S(d, e);
        S(f, a);
        M(a, c, a);
        M(c, b, e);
        A(e, a, c);
        Z(a, a, c);
        S(b, a);
        Z(c, d, f);
        M(a, c, k121665);
        A(a, a, d);
        M(c, c, a);
        M(a, d, f);
        M(d, b, x);
        S(b, e);
        sel25519(a, b, (int)r);
        sel25519(c, d, (int)r);
    }
    inv25519(c, c);
    M(a, a, c);
    pack25519(out, a);
    memset(z, 0, sizeof(z));
}

void elligator2(uint8_t out[32], const uint8_t rBytes[32]) {
    static const gf kA = {0x6D06, 7};      // 486662
    static const gf kHalfA = {0xB683, 3};  // 243331 = A / 2
    gf r, one, zero, v, rhs, t, w, c;
    for (int i = 0; i < 16; i++) one[i] = zero[i] = 0;
    one[0] = 1;
    unpack25519(r, rBytes);  // bit 255 dropped; a value above p is the same field element
    // v = -A / (1 + 2 r^2)
    S(t, r);
    A(t, t, t);
    A(t, t, one);
    inv25519(w, t);
    M(v, kA, w);
    Z(v, zero, v);
    // rhs = v^3 + A v^2 + v = v (v^2 + A v + 1)
    S(t, v);
    M(w, kA, v);
    A(t, t, w);
    A(t, t, one);
    M(rhs, t, v);
    // epsilon = rhs^((p-1)/2), exponent 2^254 - 10: bits 253..4 set, then 0110
    for (int i = 0; i < 16; i++) c[i] = rhs[i];
    for (int a = 252; a >= 0; a--) {
        S(c, c);
        if (a >= 4 || a == 2 || a == 1) M(c, c, rhs);
    }
    uint8_t e[32];
    pack25519(e, c);
    bool isZero = true;
    for (int i = 0; i < 32; i++) isZero = isZero && e[i] == 0;
    bool isOne = e[0] == 1;
    for (int i = 1; i < 32; i++) isOne = isOne && e[i] == 0;
    // epsilon 1: u = v; epsilon -1: u = -v - A; epsilon 0: u = -A/2
    gf u;
    if (isOne) {
        for (int i = 0; i < 16; i++) u[i] = v[i];
    } else if (isZero) {
        Z(u, zero, kHalfA);
    } else {
        Z(u, zero, v);
        Z(u, u, kA);
    }
    pack25519(out, u);
}

void x25519Base(uint8_t out[32], const uint8_t scalar[32]) { x25519(out, scalar, kNine); }

}  // namespace sp
