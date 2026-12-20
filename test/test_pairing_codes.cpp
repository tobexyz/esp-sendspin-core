// The values around the code-based pairing (sid, wrapping, derivation of the dynamic code, typed codes) and the pairing window.
// The wrapped values and the derivations are checked against YAACC's Java implementation (de.yaacc.sendspin.secure.PairingCodes) run with the same inputs.
#include "check.h"
#include "pairing_codes.h"
#include "pairing_window.h"

namespace {
using tst::hex;
using tst::unhex;

std::vector<uint8_t> seq(size_t n, int mul, int add) {
    std::vector<uint8_t> o(n);
    for (size_t i = 0; i < n; i++) o[i] = (uint8_t)(i * mul + add);
    return o;
}
}  // namespace

TEST(codes_pake_sid_layout) {
    auto h = seq(32, 1, 0);
    auto sid = sp::pakeSid(h.data(), 1, 1);
    CHECK_STR(hex(sid), "73656e647370696e2d706169722d70616b652d7631000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f0000000100000001");
    auto sid2 = sp::pakeSid(h.data(), 0x01020304, 7);
    CHECK_STR(hex(sid2).substr(hex(sid2).size() - 16), "0102030400000007");
}

TEST(codes_wrapped_values_match_yaacc) {
    auto h = seq(32, 1, 0), isk = seq(64, 3, 7), psk = seq(32, 5, 11), nonce = seq(32, 7, 13);
    auto sid = sp::pakeSid(h.data(), 1, 1);
    uint8_t out[48];
    sp::wrapValue(sp::Suite::ChaChaPoly, sp::WrapKind::Psk, sid, isk.data(), psk.data(), out);
    CHECK_STR(hex(out, 48), "d952a748cd94481f0cfe00522b120294a3302ed28b13e01bdb93b226915091f35866106850135d44898a1761471666ab");
    sp::wrapValue(sp::Suite::ChaChaPoly, sp::WrapKind::Nonce, sid, isk.data(), nonce.data(), out);
    CHECK_STR(hex(out, 48), "ceb95b7c296c839eb5cda70b84d1ea209960448d2be56c6e1256381fd880e76a0e2173eb1365fe3da60220862c5a7bc2");
    sp::wrapValue(sp::Suite::AesGcm, sp::WrapKind::Psk, sid, isk.data(), psk.data(), out);
    CHECK_STR(hex(out, 48), "3f0ac20dce0f69b3e56df3a7fbf15eb2b1207b5af7385d04b71533267f50cc77bfbf519cf6b48db5d3dd4fb1248df215");
    sp::wrapValue(sp::Suite::AesGcm, sp::WrapKind::Nonce, sid, isk.data(), nonce.data(), out);
    CHECK_STR(hex(out, 48), "629b7e95d996fcf783e4c1b388d6c1c7a2b887476e6206cf1074978b86a317c39698c4ace54066129c427948da149ad2");
}

TEST(codes_unwrap_round_trip_and_rejections) {
    auto h = seq(32, 1, 0), isk = seq(64, 3, 7), psk = seq(32, 5, 11);
    auto sid = sp::pakeSid(h.data(), 1, 1);
    for (sp::Suite suite : {sp::Suite::ChaChaPoly, sp::Suite::AesGcm}) {
        uint8_t wrapped[48], back[32];
        sp::wrapValue(suite, sp::WrapKind::Psk, sid, isk.data(), psk.data(), wrapped);
        CHECK(sp::unwrapValue(suite, sp::WrapKind::Psk, sid, isk.data(), wrapped, back));
        CHECK_STR(hex(back, 32), hex(psk));
        // the label separates the two kinds, the key covers sid and ISK, a flipped bit is caught
        CHECK(!sp::unwrapValue(suite, sp::WrapKind::Nonce, sid, isk.data(), wrapped, back));
        auto otherSid = sp::pakeSid(h.data(), 2, 1);
        CHECK(!sp::unwrapValue(suite, sp::WrapKind::Psk, otherSid, isk.data(), wrapped, back));
        auto otherIsk = seq(64, 3, 8);
        CHECK(!sp::unwrapValue(suite, sp::WrapKind::Psk, sid, otherIsk.data(), wrapped, back));
        wrapped[5] ^= 1;
        CHECK(!sp::unwrapValue(suite, sp::WrapKind::Psk, sid, isk.data(), wrapped, back));
    }
    // the other suite does not open it
    uint8_t wrapped[48], back[32];
    sp::wrapValue(sp::Suite::ChaChaPoly, sp::WrapKind::Psk, sid, isk.data(), psk.data(), wrapped);
    CHECK(!sp::unwrapValue(sp::Suite::AesGcm, sp::WrapKind::Psk, sid, isk.data(), wrapped, back));
}

TEST(codes_dynamic_code_derivation_matches_yaacc) {
    auto h = seq(32, 1, 0), nonceB = seq(32, 7, 13), nonceA = seq(32, 9, 17);
    uint8_t digest[32];
    sp::codeDigest(h.data(), nonceA.data(), nonceB.data(), digest);
    CHECK_STR(hex(digest, 32), "7d82b6fc3f4328d9d1ab13b57ad02c129a3f57147bdc4ea9d20edca50536de46");
    CHECK_STR(sp::digitsCode(digest), "134022");
    uint8_t qr[24];
    sp::qrCode(digest, qr);
    CHECK_STR(hex(qr, 24), "7d82b6fc3f4328d9d1ab13b57ad02c129a3f57147bdc4ea9");
    uint8_t commit[32];
    sp::commitNonce(nonceB.data(), commit);
    CHECK_STR(hex(commit, 32), "481b05de9155db216a2b21237446b1263f66c17d6b1228de45556e78fa36b496");
    CHECK_STR(sp::encodeToken('1', qr, 24), "SP:1PWBLN7B7IMUNTUNLCO9XVUBMCKND6VYUPPOE5KI");
}

TEST(codes_typed_digits) {
    std::string out;
    CHECK(sp::normalizeDigits("1234-5678", 8, out));
    CHECK_STR(out, "12345678");
    CHECK(sp::normalizeDigits(" 123 456 ", 6, out));
    CHECK_STR(out, "123456");
    CHECK(!sp::normalizeDigits("1234567", 8, out));   // too short
    CHECK(!sp::normalizeDigits("123456789", 8, out)); // too long
    CHECK(!sp::normalizeDigits("1234a678", 8, out));  // not a digit
    CHECK(!sp::normalizeDigits("", 8, out));
    CHECK(!sp::normalizeDigits(std::string(200, '1'), 8, out));
    CHECK_STR(sp::groupDigits("12345678"), "1234-5678");
    CHECK_STR(sp::groupDigits("123456"), "123-456");
}

TEST(codes_a_static_code_is_eight_digits_drawn_uniformly) {
    // 32-bit draws at or above 42 * 10^8 are rejected so that the remainder is uniform
    int draws = 0;
    auto rnd = [&](uint8_t* out, size_t n) {
        static const uint32_t values[] = {0xFFFFFFFFu, 4200000000u, 4199999999u};  // the first two are rejected
        uint32_t v = values[draws < 2 ? draws : 2];
        draws++;
        for (size_t i = 0; i < n; i++) out[i] = (uint8_t)(v >> (24 - 8 * i));
    };
    std::string code = sp::generateStaticCode(rnd);
    CHECK_EQ(draws, 3);
    CHECK_STR(code, "99999999");
    for (int i = 0; i < 50; i++) {
        uint32_t counter = (uint32_t)i * 2654435761u;
        auto r = [&](uint8_t* out, size_t n) {
            counter += 0x9E3779B9u;  // a different draw every time, so that a rejected value is followed by another
            for (size_t k = 0; k < n; k++) out[k] = (uint8_t)(counter >> (8 * k));
        };
        std::string c = sp::generateStaticCode(r);
        CHECK_EQ(c.size(), (size_t)8);
        for (char ch : c) CHECK(ch >= '0' && ch <= '9');
    }
}

// ------------------------------------------------------------------ the pairing window

TEST(window_tells_how_long_it_has_left) {
    sp::PairingWindow w;
    CHECK_EQ(w.microsLeft(0), (int64_t)0);
    w.open(1000);
    CHECK_EQ(w.microsLeft(1000), (int64_t)300000000);
    CHECK_EQ(w.microsLeft(61000), (int64_t)240000000);
    CHECK_EQ(w.microsLeft(300001000), (int64_t)0);
}

TEST(window_is_closed_until_a_gesture_opens_it) {
    sp::PairingWindow w;
    int a;
    CHECK(!w.isOpen(0));
    CHECK(!w.tryStart(&a, 0));
    w.open(1000);
    CHECK(w.isOpen(1000));
    CHECK(w.tryStart(&a, 2000));
}

TEST(window_closes_silently_after_five_minutes_but_an_attempt_in_progress_is_not_cut) {
    sp::PairingWindow w;
    int a, b;
    w.open(0);
    CHECK(w.isOpen(299999999));
    CHECK(!w.isOpen(300000000));
    CHECK(!w.tryStart(&a, 300000000));
    w.open(0);
    CHECK(w.tryStart(&a, 100));
    CHECK(w.attemptRunning(&a));
    CHECK(!w.tryStart(&b, 200));  // admits the connection that carries its first attempt only
    CHECK(w.tryStart(&a, 300));   // that connection may start again (a new activation)
}

TEST(window_drop_of_the_connection_frees_an_unexhausted_window) {
    sp::PairingWindow w;
    int a, b;
    w.open(0);
    CHECK(w.tryStart(&a, 10));
    CHECK(!w.tryStart(&b, 20));
    w.release(&a);
    CHECK(w.tryStart(&b, 30));
}

TEST(window_is_exhausted_by_the_fifth_failed_attempt_and_stays_open) {
    sp::PairingWindow w;
    int a, b;
    w.open(0);
    CHECK(w.tryStart(&a, 1));
    for (int i = 0; i < 4; i++) {
        w.attemptFailed();
        CHECK(!w.exhausted());
        CHECK(w.tryStart(&a, 2 + i));
    }
    w.attemptFailed();
    CHECK(w.exhausted());
    CHECK(w.isOpen(100));  // stays open
    CHECK(!w.tryStart(&a, 100));
    w.release(&a);
    CHECK(!w.tryStart(&b, 101));  // an exhausted window is not freed by the drop of its connection
    w.open(200);                  // a new opening gesture starts a new window
    CHECK(!w.exhausted());
    CHECK(w.tryStart(&b, 201));
}

TEST(window_closes_on_a_completed_pairing_and_on_cancellation) {
    sp::PairingWindow w;
    int a;
    w.open(0);
    CHECK(w.tryStart(&a, 1));
    w.completed();
    CHECK(!w.isOpen(2));
    CHECK(!w.tryStart(&a, 2));
    w.open(10);
    w.cancel();
    CHECK(!w.isOpen(11));
}

TEST(window_an_attempt_that_times_out_or_is_cancelled_does_not_count) {
    sp::PairingWindow w;
    int a;
    w.open(0);
    for (int i = 0; i < 8; i++) {
        CHECK(w.tryStart(&a, 1 + i));
        w.attemptEnded(&a);  // timed out, cancelled, abandoned: neither closes nor exhausts
    }
    CHECK(!w.exhausted());
    CHECK(w.isOpen(100));
}
