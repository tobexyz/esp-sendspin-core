// SHA-512, HMAC-SHA-512 and CPACE-X25519-SHA512, the latter against the test vectors of draft-irtf-cfrg-cpace revision 21
// (the revision the Sendspin specification names). This is the gate of the code pairing: if a vector does not pass, it does not ship.
#include "check.h"
#include "cpace.h"
#include "curve25519.h"
#include "hash.h"

namespace {
using tst::hex;
using tst::unhex;

std::vector<uint8_t> bytes(const char* s) { return std::vector<uint8_t>(s, s + strlen(s)); }

std::string sha512Hex(const std::vector<uint8_t>& in) {
    uint8_t out[64];
    sp::sha512(in.data(), in.size(), out);
    return hex(out, 64);
}

const char* kPrs = "Password";
const char* kCi = "0b415f696e69746961746f720b425f726573706f6e646572";
const char* kSid = "7e4b4791d6a8ef019b936c79fb7f2c57";
const char* kYa = "21b4f4bd9e64ed355c3eb676a28ebedaf6d8f17bdc365995b319097153044080";
const char* kYb = "848b0779ff415f0af4ea14df9dd1d3c29ac41d836c7808896c4eba19c51ac40a";
}  // namespace

// ------------------------------------------------------------------ SHA-512 and HMAC

TEST(sha512_known_answers) {
    CHECK_STR(sha512Hex(bytes("abc")),
              "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
    CHECK_STR(sha512Hex({}),
              "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e");
    CHECK_STR(sha512Hex(std::vector<uint8_t>(1000, 'a')),
              "67ba5535a46e3f86dbfbed8cbbaf0125c76ed549ff8b0b9e03e0c88cf90fa634fa7b12b47d77b694de488ace8d9a65967dc96df599727d3292a8d9d447709c97");
}

TEST(sha512_streaming_matches_one_shot_at_every_split) {
    std::vector<uint8_t> in(300);
    for (size_t i = 0; i < in.size(); i++) in[i] = (uint8_t)(i * 7 + 3);
    std::string want = sha512Hex(in);
    for (size_t split = 0; split <= in.size(); split += 13) {
        sp::Sha512 s;
        s.update(in.data(), split);
        s.update(in.data() + split, in.size() - split);
        uint8_t out[64];
        s.final(out);
        CHECK_STR(hex(out, 64), want);
    }
}

TEST(hmac_sha512_rfc4231) {
    uint8_t out[64];
    std::vector<uint8_t> k1(20, 0x0b);
    auto d1 = bytes("Hi There");
    sp::hmacSha512(k1.data(), k1.size(), d1.data(), d1.size(), out);
    CHECK_STR(hex(out, 64),
              "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854");
    auto k2 = bytes("Jefe");
    auto d2 = bytes("what do ya want for nothing?");
    sp::hmacSha512(k2.data(), k2.size(), d2.data(), d2.size(), out);
    CHECK_STR(hex(out, 64),
              "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737");
    // a key longer than the block (128 bytes) is hashed first
    std::vector<uint8_t> k3(131, 0xaa);
    auto d3 = bytes("Test Using Larger Than Block-Size Key - Hash Key First");
    sp::hmacSha512(k3.data(), k3.size(), d3.data(), d3.size(), out);
    CHECK_STR(hex(out, 64),
              "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598");
}

// ------------------------------------------------------------------ the string functions

TEST(cpace_prepend_len_is_leb128) {
    CHECK_STR(hex(sp::cpace::prependLen(nullptr, 0)), "00");
    auto four = bytes("1234");
    CHECK_STR(hex(sp::cpace::prependLen(four.data(), four.size())), "0431323334");
    std::vector<uint8_t> r127(127), r128(128);
    for (int i = 0; i < 128; i++) {
        if (i < 127) r127[i] = (uint8_t)i;
        r128[i] = (uint8_t)i;
    }
    auto a = sp::cpace::prependLen(r127.data(), r127.size());
    CHECK_EQ(a.size(), (size_t)128);
    CHECK_STR(hex(a).substr(0, 8), "7f000102");
    auto b = sp::cpace::prependLen(r128.data(), r128.size());
    CHECK_EQ(b.size(), (size_t)130);
    CHECK_STR(hex(b).substr(0, 10), "8001000102");
}

TEST(cpace_transcript_ir_matches_the_vector) {
    auto t = sp::cpace::transcriptIr(bytes("123"), bytes("PartyA"), bytes("234"), bytes("PartyB"));
    CHECK_STR(hex(t), "03313233065061727479410332333406506172747942");
}

// ------------------------------------------------------------------ the generator

TEST(cpace_generator_string_layout) {
    auto s = sp::cpace::generatorString(bytes(kPrs), unhex(kCi), unhex(kSid));
    CHECK_EQ(s.size(), (size_t)170);
    CHECK_STR(hex(s).substr(0, 40), "0843506163653235350850617373776f72646d00");
    CHECK_STR(hex(s).substr(hex(s).size() - 84),
              "180b415f696e69746961746f720b425f726573706f6e646572107e4b4791d6a8ef019b936c79fb7f2c57");
}

TEST(cpace_generator_matches_the_vector) {
    uint8_t g[32];
    sp::cpace::generator(bytes(kPrs), unhex(kCi), unhex(kSid), g);
    CHECK_STR(hex(g, 32), "d04bf6d41f6a289632a2e929fa29bebd51092512a7829fdde7d314b62f05a73f");
}

TEST(elligator2_of_small_inputs) {
    // The result is the u-coordinate of a point of the curve, not of order 2: X25519 with it gives a non-zero result. (r = 0 is skipped: it maps
    // to u = 0, the point of order 2, as the map of RFC 9380 does; a password never gives it, the hash decides.) Both branches of the map
    // (epsilon 1 and -1) occur among these inputs.
    for (int i = 1; i < 40; i++) {
        uint8_t r[32] = {0};
        r[0] = (uint8_t)i;
        r[1] = (uint8_t)(i * 31);
        uint8_t u[32], one[32] = {1}, out[32];
        sp::elligator2(u, r);
        sp::x25519(out, one, u);
        bool zero = true;
        for (int k = 0; k < 32; k++) zero = zero && out[k] == 0;
        CHECK(!zero);
    }
}

// ------------------------------------------------------------------ the messages and the key

TEST(cpace_public_shares_match_the_vectors) {
    uint8_t g[32], out[32];
    sp::cpace::generator(bytes(kPrs), unhex(kCi), unhex(kSid), g);
    sp::x25519(out, unhex(kYa).data(), g);
    CHECK_STR(hex(out, 32), "1d13c89278cdadd826f6d8d7f887701430f8380ddc17611cdd6dc989ce0c9f32");
    sp::x25519(out, unhex(kYb).data(), g);
    CHECK_STR(hex(out, 32), "248cccf6d5cdc3646f0ad593f9e6cef4e69d4945f8372e623512ecea32185623");
}

TEST(cpace_secret_point_and_isk_match_the_vectors) {
    auto ya = unhex("1d13c89278cdadd826f6d8d7f887701430f8380ddc17611cdd6dc989ce0c9f32");
    auto yb = unhex("248cccf6d5cdc3646f0ad593f9e6cef4e69d4945f8372e623512ecea32185623");
    uint8_t ka[32], kb[32];
    CHECK(sp::cpace::scalarMultVfy(ka, unhex(kYa).data(), yb.data()));
    CHECK(sp::cpace::scalarMultVfy(kb, unhex(kYb).data(), ya.data()));
    CHECK_STR(hex(ka, 32), "5b067effbdc0b2a0e1d907b21ebb25cfedb96a852179a847c37e43ee71322c6b");
    CHECK_STR(hex(kb, 32), hex(ka, 32));
    auto t = sp::cpace::transcriptIr(ya, bytes("ADa"), yb, bytes("ADb"));
    CHECK_STR(hex(t),
              "201d13c89278cdadd826f6d8d7f887701430f8380ddc17611cdd6dc989ce0c9f320341446120248cccf6d5cdc3646f0ad593f9e6cef4e69d4945f8372e623512ecea3218562303414462");
    uint8_t isk[64];
    sp::cpace::isk(isk, unhex(kSid), ka, ya, bytes("ADa"), yb, bytes("ADb"));
    CHECK_STR(hex(isk, 64),
              "6e19b875f7a561d6b3ca3dbb9ef42ac55de3e717881018204b8922b4d5e53bb2aa82c300bea7b65d2b671da71922ddf6472301b79bc270adfa8bf413285f2263");
}

// ------------------------------------------------------------------ the abort cases

TEST(cpace_low_order_shares_abort) {
    const char* kLowOrder[] = {"0000000000000000000000000000000000000000000000000000000000000000",
                               "0100000000000000000000000000000000000000000000000000000000000000",
                               "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
                               "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
                               "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
                               "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
                               "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"};
    auto s = unhex("af46e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449aff");
    for (const char* u : kLowOrder) {
        uint8_t out[32];
        CHECK(!sp::cpace::scalarMultVfy(out, s.data(), unhex(u).data()));
    }
}

TEST(cpace_non_canonical_coordinates_as_the_rfc_demands) {
    auto s = unhex("af46e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449aff");
    struct V {
        const char* u;
        const char* want;
    } vs[] = {
        {"daffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "d8e2c776bbacd510d09fd9278b7edcd25fc5ae9adfba3b6e040e8d3b71b21806"},
        {"dbffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "c85c655ebe8be44ba9c0ffde69f2fe10194458d137f09bbff725ce58803cdb38"},
        {"d9ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "db64dafa9b8fdd136914e61461935fe92aa372cb056314e1231bc4ec12417456"},
        {"cdeb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880", "e062dcd5376d58297be2618c7498f55baa07d7e03184e8aada20bca28888bf7a"},
        {"4c9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7", "993c6ad11c4c29da9a56f7691fd0ff8d732e49de6250b6c2e80003ff4629a175"},
    };
    for (auto& v : vs) {
        uint8_t out[32];
        CHECK(sp::cpace::scalarMultVfy(out, s.data(), unhex(v.u).data()));
        CHECK_STR(hex(out, 32), v.want);
    }
}

// ------------------------------------------------------------------ the two roles end to end

namespace {
void scalar(uint8_t out[32], uint8_t seed) {
    for (int i = 0; i < 32; i++) out[i] = (uint8_t)(seed * 17 + i * 5 + 1);
}
}  // namespace

TEST(cpace_parties_with_the_same_code_agree) {
    auto code = bytes("12345678");
    auto sid = bytes("sendspin-pair-pake-v1");
    uint8_t sa[32], sb[32];
    scalar(sa, 1);
    scalar(sb, 2);
    sp::cpace::Party a, b;
    a.start(true, code, sid, sa);
    b.start(false, code, sid, sb);
    CHECK(a.finish(b.share()));
    CHECK(b.finish(a.share()));
    CHECK_STR(hex(a.sessionKey(), 64), hex(b.sessionKey(), 64));
    uint8_t ta[64], tb[64];
    a.tag(ta);
    b.tag(tb);
    CHECK(b.verifyPeerTag(ta));
    CHECK(a.verifyPeerTag(tb));
    CHECK(hex(ta, 64) != hex(tb, 64));  // each tag covers its own role and message
    // a tag with one flipped bit fails
    ta[10] ^= 1;
    CHECK(!b.verifyPeerTag(ta));
}

TEST(cpace_parties_with_another_code_disagree) {
    auto sid = bytes("sendspin-pair-pake-v1");
    uint8_t sa[32], sb[32];
    scalar(sa, 3);
    scalar(sb, 4);
    sp::cpace::Party a, b;
    a.start(true, bytes("12345678"), sid, sa);
    b.start(false, bytes("12345679"), sid, sb);
    CHECK(a.finish(b.share()));
    CHECK(b.finish(a.share()));
    CHECK(hex(a.sessionKey(), 64) != hex(b.sessionKey(), 64));
    uint8_t ta[64], tb[64];
    a.tag(ta);
    b.tag(tb);
    CHECK(!a.verifyPeerTag(tb));
    CHECK(!b.verifyPeerTag(ta));
}

TEST(cpace_parties_with_another_session_id_disagree) {
    auto code = bytes("12345678");
    uint8_t sa[32], sb[32];
    scalar(sa, 5);
    scalar(sb, 6);
    sp::cpace::Party a, b;
    a.start(true, code, bytes("sid-one"), sa);
    b.start(false, code, bytes("sid-two"), sb);
    CHECK(a.finish(b.share()));
    CHECK(b.finish(a.share()));
    CHECK(hex(a.sessionKey(), 64) != hex(b.sessionKey(), 64));
}

TEST(cpace_finish_refuses_a_low_order_share_and_a_party_wipes) {
    uint8_t sa[32];
    scalar(sa, 7);
    sp::cpace::Party a;
    a.start(true, bytes("12345678"), bytes("sid"), sa);
    uint8_t zero[32] = {0};
    CHECK(!a.finish(zero));
    a.wipe();
    bool allZero = true;
    for (int i = 0; i < 64; i++) allZero = allZero && a.sessionKey()[i] == 0;
    CHECK(allZero);
}

// Cross-implementation check: the values below come from YAACC's Java implementation (de.yaacc.sendspin.secure.Cpace) run with the same
// scalars (scalar(1) for the initiator, scalar(2) for the responder), the code "12345678" and the sid "sendspin-pair-pake-v1". This covers
// the part the draft's vectors do not: the MAC key and the confirmation tags.
TEST(cpace_run_matches_yaacc_java) {
    auto code = bytes("12345678");
    auto sid = bytes("sendspin-pair-pake-v1");
    uint8_t sa[32], sb[32];
    scalar(sa, 1);
    scalar(sb, 2);
    sp::cpace::Party a, b;
    a.start(true, code, sid, sa);
    b.start(false, code, sid, sb);
    CHECK_STR(hex(a.share(), 32), "4d963a779ad98ed8baccf2fc292087f4ae6b3f7ffb06ea2a268d7a8588f05061");
    CHECK_STR(hex(b.share(), 32), "a0198a078e3e738775a1d65179ab6d0e822bb0ffe4a015f328d57b9db542b244");
    CHECK(a.finish(b.share()));
    CHECK(b.finish(a.share()));
    CHECK_STR(hex(a.sessionKey(), 64),
              "fbb12995ad23e3908b08f84cd4bebcb87545958a8fc38a7adc661291887c42f3c02ab8386b4071c8f83387d6b215d4b16f1a077d235cf33fc217b2a442de73fa");
    uint8_t ta[64], tb[64];
    a.tag(ta);
    b.tag(tb);
    CHECK_STR(hex(ta, 64),
              "9f0b7fe917bd5a29a78e87fc53274bafc52d1ec570fb184be018e2d33de785c054f21d14c44c196980ae93e0d3fc26fb23e932c33b14f50414d030b9ba0d8245");
    CHECK_STR(hex(tb, 64),
              "e33ff3d8dc84c6edea919ef10d698dee8abe5a11885bdf6e759609dcaa731ace55ccc8b3472ec1d3fa1b5b53d6d6a1c2105774427a9bab3c65ac06cfb5077365");
}
