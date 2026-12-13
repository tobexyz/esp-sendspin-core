#include <cstdlib>

#include "sp_base64.h"
#include "chachapoly.h"
#include "check.h"
#include "curve25519.h"
#include "hash.h"

struct Vec {
    const char* kind;
    const char* message;
    const char* key;
    const char* extra;
    const char* counter;
    const char* expected;
};

static const Vec kVectors[] = {
#include "vectors.inc"
};

TEST(primitives_match_the_reference_implementations) {
    int n = 0;
    for (const Vec& v : kVectors) {
        std::string kind = v.kind;
        auto msg = tst::unhex(v.message);
        auto key = tst::unhex(v.key);
        auto extra = tst::unhex(v.extra);
        if (kind == "sha1") {
            uint8_t out[20];
            sp::sha1(msg.data(), msg.size(), out);
            CHECK_STR(tst::hex(out, 20), v.expected);
        } else if (kind == "sha256") {
            uint8_t out[32];
            sp::sha256(msg.data(), msg.size(), out);
            CHECK_STR(tst::hex(out, 32), v.expected);
        } else if (kind == "hmac") {
            uint8_t out[32];
            sp::hmacSha256(key.data(), key.size(), msg.data(), msg.size(), out);
            CHECK_STR(tst::hex(out, 32), v.expected);
        } else if (kind == "x25519") {
            uint8_t out[32];
            sp::x25519(out, key.data(), extra.data());
            CHECK_STR(tst::hex(out, 32), v.expected);
        } else if (kind == "x25519base") {
            uint8_t out[32];
            sp::x25519Base(out, key.data());
            CHECK_STR(tst::hex(out, 32), v.expected);
        } else if (kind == "chachapoly") {
            uint64_t counter = strtoull(v.counter, nullptr, 10);
            std::vector<uint8_t> out(msg.size() + 16);
            sp::chachaPolyEncrypt(key.data(), counter, extra.data(), extra.size(), msg.data(), msg.size(), out.data());
            CHECK_STR(tst::hex(out), v.expected);
            std::vector<uint8_t> back(msg.size());
            CHECK(sp::chachaPolyDecrypt(key.data(), counter, extra.data(), extra.size(), out.data(), msg.size(), back.data()));
            CHECK(back == msg);
            if (!out.empty()) {
                out[0] ^= 1;  // a changed byte of the ciphertext (or of the tag when empty) does not verify
                CHECK(!sp::chachaPolyDecrypt(key.data(), counter, extra.data(), extra.size(), out.data(), msg.size(), back.data()));
            }
        }
        n++;
    }
    CHECK(n >= 60);
}

TEST(rfc8439_aead_vector) {
    // RFC 8439, section 2.8.2
    auto key = tst::unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    auto nonce = tst::unhex("070000004041424344454647");
    auto ad = tst::unhex("50515253c0c1c2c3c4c5c6c7");
    std::string text = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    std::vector<uint8_t> out(text.size() + 16);
    sp::chachaPolyEncryptNonce(key.data(), nonce.data(), ad.data(), ad.size(), (const uint8_t*)text.data(), text.size(), out.data());
    CHECK_STR(tst::hex(out.data() + text.size(), 16), "1ae10b594f09e26a7e902ecbd0600691");
    CHECK_STR(tst::hex(out.data(), 16), "d31a8d34648e60db7b86afbc53ef7ec2");
}

TEST(rfc7748_x25519_vector) {
    auto scalar = tst::unhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
    auto point = tst::unhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
    uint8_t out[32];
    sp::x25519(out, scalar.data(), point.data());
    CHECK_STR(tst::hex(out, 32), "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
}

TEST(base64_encodes_and_decodes_strictly) {
    CHECK_STR(sp::base64Encode((const uint8_t*)"", 0), "");
    CHECK_STR(sp::base64Encode((const uint8_t*)"f", 1), "Zg==");
    CHECK_STR(sp::base64Encode((const uint8_t*)"fo", 2), "Zm8=");
    CHECK_STR(sp::base64Encode((const uint8_t*)"foo", 3), "Zm9v");
    uint8_t all[3] = {0xfb, 0xff, 0xbe};
    CHECK_STR(sp::base64UrlEncode(all, 3), "-_--");
    std::vector<uint8_t> out;
    CHECK(sp::base64UrlDecode("-_--", out));
    CHECK_EQ(out.size(), (size_t)3);
    CHECK(sp::base64UrlDecode("Zg", out) && out.size() == 1 && out[0] == 'f');
    CHECK(!sp::base64UrlDecode("Zh", out));   // trailing bits that are not zero
    CHECK(!sp::base64UrlDecode("Z", out));    // an impossible length
    CHECK(!sp::base64UrlDecode("Zg==", out)); // padding
    CHECK(!sp::base64UrlDecode("Zm+v", out)); // the standard alphabet
    CHECK(sp::base64UrlDecode("", out) && out.empty());
}
