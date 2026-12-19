#include "check.h"
#include "hash.h"
#include "noise.h"
#include "pairing_records.h"
#include "pairing_token.h"
#include "sp_base64.h"

namespace {
void fillSeq(uint8_t* out, size_t n, uint8_t from) {
    for (size_t i = 0; i < n; i++) out[i] = (uint8_t)(from + i);
}
std::string id(int n) {
    uint8_t k[32];
    for (int i = 0; i < 32; i++) k[i] = (uint8_t)(n * 31 + i);
    return sp::base64UrlEncode(k, 32);
}
}  // namespace

// ---- the pairing token (spec "Pairing Token": version 0 with the reference vector, version 1 with the reference vector)

TEST(token_v0_reference_vector) {
    uint8_t key[32], psk[32];
    fillSeq(key, 32, 0x00);
    fillSeq(psk, 32, 0xe0);
    CHECK_STR(sp::pairingToken(key, psk),
              "SP:0AAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQTCQKRMFYYDENBWHA5DYP6BYPC4PSOLZXH5DU6V97M5XXO74HR6LZ7J5PW674PT6X37T6757Y");
}

TEST(token_v0_decodes_leniently) {
    uint8_t key[32], psk[32];
    fillSeq(key, 32, 0x00);
    fillSeq(psk, 32, 0xe0);
    std::string t = sp::pairingToken(key, psk);
    uint8_t k2[32], p2[32];
    CHECK(sp::parsePairingToken(t, k2, p2));
    CHECK(memcmp(k2, key, 32) == 0 && memcmp(p2, psk, 32) == 0);
    // surrounding whitespace, lower case, without the prefix
    std::string lower = t;
    for (char& c : lower) c = (char)tolower((unsigned char)c);
    CHECK(sp::parsePairingToken("  " + lower + "\n", k2, p2));
    CHECK(sp::parsePairingToken(t.substr(3), k2, p2));
}

TEST(token_rejects_malformed) {
    uint8_t key[32], psk[32];
    fillSeq(key, 32, 0);
    fillSeq(psk, 32, 0xe0);
    std::string t = sp::pairingToken(key, psk);
    uint8_t k2[32], p2[32];
    CHECK(!sp::parsePairingToken("", k2, p2));
    CHECK(!sp::parsePairingToken("SP:", k2, p2));
    CHECK(!sp::parsePairingToken(t.substr(0, t.size() - 4), k2, p2));  // too short for 64 bytes
    CHECK(!sp::parsePairingToken("SP:1" + t.substr(4), k2, p2));       // another version is not a pairing PSK token
    CHECK(!sp::parsePairingToken("SP:0!!!!", k2, p2));
    std::string bad = t;
    bad[10] = '1';  // not in the alphabet (base32 has no 0, 1, 8)
    CHECK(!sp::parsePairingToken(bad, k2, p2));
}

TEST(token_v1_reference_vector) {
    uint8_t code[24];
    fillSeq(code, 24, 0xe0);
    CHECK_STR(sp::encodeToken('1', code, 24), "SP:14DQ6FY7E4XTOP9HJ5LV6Z3PO57YPD4XT6T97N5Y");
    char version = 0;
    std::vector<uint8_t> payload;
    CHECK(sp::decodeToken("sp:14dq6fy7e4xtop9hj5lv6z3po57ypd4xt6t97n5y", version, payload));
    CHECK_EQ(version, '1');
    CHECK_EQ(payload.size(), (size_t)24);
    CHECK(memcmp(payload.data(), code, 24) == 0);
}

TEST(token_ignores_extra_payload_bytes) {
    uint8_t payload[70];
    fillSeq(payload, 70, 1);
    std::string t = sp::encodeToken('0', payload, 70);
    uint8_t k[32], p[32];
    CHECK(sp::parsePairingToken(t, k, p));  // reserved bytes beyond the 64 are ignored
    CHECK(k[0] == 1 && p[0] == 33);
}

// ---- the pairing records

TEST(records_put_find_remove) {
    sp::PairingRecords r(5);
    uint8_t psk[32];
    fillSeq(psk, 32, 7);
    r.put(id(1), psk, {});
    CHECK_EQ(r.size(), (size_t)1);
    const sp::PairingRecord* f = r.find(id(1));
    CHECK(f != nullptr && memcmp(f->psk, psk, 32) == 0);
    CHECK(r.find(id(2)) == nullptr);
    CHECK(r.findByPskId(sp::pskId(psk)) == f);
    CHECK(r.remove(id(1)));
    CHECK(!r.remove(id(1)));
    CHECK_EQ(r.size(), (size_t)0);
}

TEST(records_replace_the_record_of_the_same_peer) {
    sp::PairingRecords r(5);
    uint8_t a[32], b[32];
    fillSeq(a, 32, 1);
    fillSeq(b, 32, 2);
    r.put(id(1), a, {});
    r.put(id(1), b, {});
    CHECK_EQ(r.size(), (size_t)1);
    CHECK(memcmp(r.find(id(1))->psk, b, 32) == 0);
}

TEST(records_evict_least_recently_used) {
    sp::PairingRecords r(3);
    uint8_t psk[32];
    for (int i = 1; i <= 3; i++) {
        fillSeq(psk, 32, (uint8_t)i);
        r.put(id(i), psk, {});
    }
    r.touch(id(1));  // 2 is now the oldest
    fillSeq(psk, 32, 4);
    r.put(id(4), psk, {});
    CHECK_EQ(r.size(), (size_t)3);
    CHECK(r.find(id(2)) == nullptr);
    CHECK(r.find(id(1)) != nullptr && r.find(id(3)) != nullptr && r.find(id(4)) != nullptr);
}

TEST(records_never_evict_a_pinned_one) {
    sp::PairingRecords r(2);
    uint8_t psk[32];
    fillSeq(psk, 32, 1);
    r.put(id(1), psk, {});
    fillSeq(psk, 32, 2);
    r.put(id(2), psk, {});
    fillSeq(psk, 32, 3);
    r.put(id(3), psk, {id(1)});  // 1 is the oldest but backs an open connection
    CHECK(r.find(id(1)) != nullptr);
    CHECK(r.find(id(2)) == nullptr);
    CHECK(r.find(id(3)) != nullptr);
}

TEST(records_serialise_and_parse) {
    sp::PairingRecords r(5);
    uint8_t psk[32];
    for (int i = 1; i <= 3; i++) {
        fillSeq(psk, 32, (uint8_t)(i * 9));
        r.put(id(i), psk, {});
    }
    r.touch(id(1));
    std::string text = r.serialise();
    sp::PairingRecords back(5);
    CHECK(back.parse(text));
    CHECK_EQ(back.size(), (size_t)3);
    for (int i = 1; i <= 3; i++) {
        fillSeq(psk, 32, (uint8_t)(i * 9));
        const sp::PairingRecord* f = back.find(id(i));
        CHECK(f != nullptr && memcmp(f->psk, psk, 32) == 0);
    }
    // the order of use survives: id(2) is the oldest now
    fillSeq(psk, 32, 99);
    sp::PairingRecords small(3);
    CHECK(small.parse(text));
    small.put(id(7), psk, {});
    CHECK(small.find(id(2)) == nullptr);
}

TEST(records_parse_rejects_garbage_and_keeps_nothing) {
    sp::PairingRecords r(5);
    CHECK(!r.parse("not a record\n"));
    CHECK_EQ(r.size(), (size_t)0);
    CHECK(r.parse(""));
    CHECK(!r.parse(id(1) + " short 1\n"));
    CHECK_EQ(r.size(), (size_t)0);
}

TEST(records_keep_the_name_of_the_peer_across_serialise_and_parse) {
    sp::PairingRecords r(5);
    uint8_t psk[32];
    fillSeq(psk, 32, 3);
    r.put(id(1), psk, {}, "Living room server");
    r.put(id(2), psk, {});
    sp::PairingRecords back(5);
    CHECK(back.parse(r.serialise()));
    CHECK_EQ(back.find(id(1))->name, std::string("Living room server"));
    CHECK_EQ(back.find(id(2))->name, std::string(""));
    // a record of the first format (no name) is still read
    sp::PairingRecords old(5);
    CHECK(old.parse(id(1) + " " + sp::base64UrlEncode(psk, 32) + " 4\n"));
    CHECK_EQ(old.size(), (size_t)1);
    // a name longer than 32 bytes is cut
    r.put(id(3), psk, {}, std::string(50, 'x'));
    CHECK_EQ(r.find(id(3))->name.size(), (size_t)32);
}
