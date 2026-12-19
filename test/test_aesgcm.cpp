#include "aes_gcm.h"
#include "check.h"
#include "curve25519.h"
#include "noise.h"

namespace {
using tst::hex;
using tst::unhex;

struct Case {
    const char* key;
    const char* iv;
    const char* plain;
    const char* aad;
    const char* cipher;  // ciphertext || tag
};

// the AES-256 test cases 13 to 16 of the GCM specification, extended by cases from the `cryptography` package
const Case kCases[] = {
    {"0000000000000000000000000000000000000000000000000000000000000000", "000000000000000000000000", "", "", "530f8afbc74536b9a963b4f1c4cb738b"},
    {"0000000000000000000000000000000000000000000000000000000000000000", "000000000000000000000000", "00000000000000000000000000000000", "",
     "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"},
    {"feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308", "cafebabefacedbaddecaf888",
     "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255", "",
     "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015adb094dac5d93471bdec1a502270e3cc6c"},
    {"feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308", "cafebabefacedbaddecaf888",
     "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
     "feedfacedeadbeeffeedfacedeadbeefabaddad2",
     "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f66276fc6ece0f4e1768cddf8853bb2d551b"},
};
}  // namespace

TEST(aesgcm_known_answers) {
    for (const Case& c : kCases) {
        auto key = unhex(c.key), iv = unhex(c.iv), plain = unhex(c.plain), aad = unhex(c.aad), want = unhex(c.cipher);
        std::vector<uint8_t> out(plain.size() + 16);
        sp::aesGcmEncrypt(key.data(), iv.data(), aad.data(), aad.size(), plain.data(), plain.size(), out.data());
        CHECK_STR(hex(out), hex(want));
        std::vector<uint8_t> back(plain.size());
        CHECK(sp::aesGcmDecrypt(key.data(), iv.data(), aad.data(), aad.size(), want.data(), plain.size(), back.data()));
        CHECK_STR(hex(back), hex(plain));
    }
}

TEST(aesgcm_refuses_a_changed_message_tag_or_aad) {
    auto key = unhex(kCases[3].key), iv = unhex(kCases[3].iv), aad = unhex(kCases[3].aad), want = unhex(kCases[3].cipher);
    size_t n = want.size() - 16;
    std::vector<uint8_t> out(n, 0x55);
    CHECK(sp::aesGcmDecrypt(key.data(), iv.data(), aad.data(), aad.size(), want.data(), n, out.data()));
    std::vector<uint8_t> bad = want;
    bad[3] ^= 1;
    CHECK(!sp::aesGcmDecrypt(key.data(), iv.data(), aad.data(), aad.size(), bad.data(), n, out.data()));
    for (uint8_t b : out) CHECK_EQ(b, 0);  // nothing of a forged message is handed out
    bad = want;
    bad[n + 2] ^= 0x80;  // the tag
    CHECK(!sp::aesGcmDecrypt(key.data(), iv.data(), aad.data(), aad.size(), bad.data(), n, out.data()));
    aad[0] ^= 1;
    CHECK(!sp::aesGcmDecrypt(key.data(), iv.data(), aad.data(), aad.size(), want.data(), n, out.data()));
}

TEST(aesgcm_lengths_around_the_block_size) {
    // every length from 0 to 70 round trips (the partial last block, the counter)
    auto key = unhex(kCases[2].key), iv = unhex(kCases[2].iv);
    for (size_t n = 0; n <= 70; n++) {
        std::vector<uint8_t> plain(n), ct(n + 16), back(n);
        for (size_t i = 0; i < n; i++) plain[i] = (uint8_t)(i * 7 + n);
        uint8_t aad[5] = {1, 2, 3, 4, (uint8_t)n};
        sp::aesGcmEncrypt(key.data(), iv.data(), aad, 5, plain.data(), n, ct.data());
        CHECK(sp::aesGcmDecrypt(key.data(), iv.data(), aad, 5, ct.data(), n, back.data()));
        CHECK(back == plain);
    }
}

namespace {
void fill(uint8_t* out, uint8_t seed) {
    for (int i = 0; i < 32; i++) out[i] = (uint8_t)(seed + i * 13);
}
const uint8_t kPrologue[] = "client/init and server/init";
}  // namespace

TEST(noise_aesgcm_handshake_and_transport) {
    uint8_t sp_[32], sPub[32], cp[32], cPub[32], psk[32], e1[32], e2[32];
    fill(sp_, 3);
    fill(cp, 5);
    fill(psk, 7);
    fill(e1, 1);
    fill(e2, 2);
    sp::x25519Base(sPub, sp_);
    sp::x25519Base(cPub, cp);
    sp::NoiseInitiator init(kPrologue, sizeof(kPrologue), sp_, sPub, cPub, sp::Suite::AesGcm);
    sp::NoiseResponder resp(kPrologue, sizeof(kPrologue), cp, cPub, sPub, sp::Suite::AesGcm);
    std::vector<uint8_t> m1, m2;
    const std::string p1 = "{\"psk_id\":\"x\"}", p2 = "{}";
    CHECK(init.writeMessage1((const uint8_t*)p1.data(), p1.size(), e1, m1));
    std::string got;
    CHECK(resp.readMessage1(m1.data(), m1.size(), got));
    CHECK_EQ(got, p1);
    CHECK(resp.writeMessage2((const uint8_t*)p2.data(), p2.size(), psk, e2, m2));
    CHECK(init.readMessage2(m2.data(), m2.size(), psk, got));
    CHECK_EQ(got, p2);
    sp::NoiseTransport a, b;
    init.split(a);
    resp.split(b);
    const uint8_t msg[] = "hello over AES-GCM";
    for (int i = 0; i < 3; i++) {
        std::vector<uint8_t> ct = a.encrypt(msg, sizeof(msg));
        std::vector<uint8_t> pt;
        CHECK(b.decrypt(ct.data(), ct.size(), pt));
        CHECK_EQ(pt.size(), sizeof(msg));
        CHECK(memcmp(pt.data(), msg, sizeof(msg)) == 0);
    }
}

TEST(noise_suites_do_not_mix) {
    uint8_t sp_[32], sPub[32], cp[32], cPub[32], e1[32];
    fill(sp_, 3);
    fill(cp, 5);
    fill(e1, 1);
    sp::x25519Base(sPub, sp_);
    sp::x25519Base(cPub, cp);
    sp::NoiseInitiator init(kPrologue, sizeof(kPrologue), sp_, sPub, cPub, sp::Suite::AesGcm);
    sp::NoiseResponder resp(kPrologue, sizeof(kPrologue), cp, cPub, sPub, sp::Suite::ChaChaPoly);
    std::vector<uint8_t> m1;
    const std::string p1 = "{}";
    CHECK(init.writeMessage1((const uint8_t*)p1.data(), p1.size(), e1, m1));
    std::string got;
    CHECK(!resp.readMessage1(m1.data(), m1.size(), got));
}
