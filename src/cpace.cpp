#include "cpace.h"

#include <cstring>

#include "curve25519.h"
#include "hash.h"

namespace sp {
namespace cpace {

namespace {

const char kDsi[] = "CPace255";
const char kDsiIsk[] = "CPace255_ISK";
const char kMacLabel[] = "CPaceMac";
const size_t kHashBlock = 128;  // the input block of SHA-512

std::vector<uint8_t> text(const char* s) { return std::vector<uint8_t>(s, s + strlen(s)); }

const std::vector<uint8_t>& adServer() {
    static const std::vector<uint8_t> v = text("server");
    return v;
}
const std::vector<uint8_t>& adClient() {
    static const std::vector<uint8_t> v = text("client");
    return v;
}

void append(std::vector<uint8_t>& to, const std::vector<uint8_t>& from) { to.insert(to.end(), from.begin(), from.end()); }

bool equalConstantTime(const uint8_t* a, const uint8_t* b, size_t n) {
    uint8_t diff = 0;
    for (size_t i = 0; i < n; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

}  // namespace

std::vector<uint8_t> prependLen(const uint8_t* data, size_t len) {
    std::vector<uint8_t> out;
    size_t l = len;
    while (true) {
        if (l < 128) {
            out.push_back((uint8_t)l);
        } else {
            out.push_back((uint8_t)((l & 0x7f) + 0x80));
        }
        l >>= 7;
        if (l == 0) break;
    }
    if (len > 0) out.insert(out.end(), data, data + len);
    return out;
}

std::vector<uint8_t> lvCat(std::initializer_list<std::vector<uint8_t>> parts) {
    std::vector<uint8_t> out;
    for (const auto& p : parts) append(out, prependLen(p.data(), p.size()));
    return out;
}

std::vector<uint8_t> transcriptIr(const std::vector<uint8_t>& ya, const std::vector<uint8_t>& ada, const std::vector<uint8_t>& yb,
                                  const std::vector<uint8_t>& adb) {
    std::vector<uint8_t> out = lvCat({ya, ada});
    append(out, lvCat({yb, adb}));
    return out;
}

std::vector<uint8_t> generatorString(const std::vector<uint8_t>& prs, const std::vector<uint8_t>& ci, const std::vector<uint8_t>& sid) {
    std::vector<uint8_t> dsi = text(kDsi);
    size_t used = prependLen(prs.data(), prs.size()).size() + prependLen(dsi.data(), dsi.size()).size();
    size_t zpad = kHashBlock - 1 > used ? kHashBlock - 1 - used : 0;
    return lvCat({dsi, prs, std::vector<uint8_t>(zpad, 0), ci, sid});
}

void generator(const std::vector<uint8_t>& prs, const std::vector<uint8_t>& ci, const std::vector<uint8_t>& sid, uint8_t out[32]) {
    std::vector<uint8_t> in = generatorString(prs, ci, sid);
    uint8_t digest[64];
    sha512(in.data(), in.size(), digest);
    uint8_t r[32];
    memcpy(r, digest, 32);
    r[31] &= 0x7f;  // the unused bit of a u-coordinate is ignored
    elligator2(out, r);
}

bool scalarMultVfy(uint8_t out[32], const uint8_t y[32], const uint8_t u[32]) {
    x25519(out, y, u);
    uint8_t any = 0;
    for (int i = 0; i < 32; i++) any |= out[i];
    return any != 0;
}

void isk(uint8_t out[64], const std::vector<uint8_t>& sid, const uint8_t k[32], const std::vector<uint8_t>& ya, const std::vector<uint8_t>& ada,
         const std::vector<uint8_t>& yb, const std::vector<uint8_t>& adb) {
    std::vector<uint8_t> in = lvCat({text(kDsiIsk), sid, std::vector<uint8_t>(k, k + 32)});
    append(in, transcriptIr(ya, ada, yb, adb));
    sha512(in.data(), in.size(), out);
}

void Party::start(bool initiator, const std::vector<uint8_t>& prs, const std::vector<uint8_t>& sid, const uint8_t scalar[32]) {
    wipe();
    initiator_ = initiator;
    finished_ = false;
    sid_ = sid;
    memcpy(scalar_, scalar, 32);
    uint8_t g[32];
    generator(prs, std::vector<uint8_t>(), sid, g);
    x25519(share_, scalar_, g);
}

bool Party::finish(const uint8_t otherShare[32]) {
    uint8_t k[32];
    if (!scalarMultVfy(k, scalar_, otherShare)) return false;
    memcpy(peer_, otherShare, 32);
    std::vector<uint8_t> mine(share_, share_ + 32), theirs(peer_, peer_ + 32);
    const std::vector<uint8_t>& ya = initiator_ ? mine : theirs;
    const std::vector<uint8_t>& yb = initiator_ ? theirs : mine;
    cpace::isk(isk_, sid_, k, ya, adServer(), yb, adClient());
    Sha512 mac;
    mac.update((const uint8_t*)kMacLabel, strlen(kMacLabel));
    mac.update(sid_.data(), sid_.size());
    mac.update(isk_, 64);
    mac.final(macKey_);
    memset(k, 0, sizeof(k));
    memset(scalar_, 0, sizeof(scalar_));
    finished_ = true;
    return true;
}

void Party::tag(uint8_t out[64]) const {
    std::vector<uint8_t> msg = lvCat({std::vector<uint8_t>(share_, share_ + 32), initiator_ ? adServer() : adClient()});
    hmacSha512(macKey_, 64, msg.data(), msg.size(), out);
}

bool Party::verifyPeerTag(const uint8_t tag[64]) const {
    if (!finished_) return false;
    std::vector<uint8_t> msg = lvCat({std::vector<uint8_t>(peer_, peer_ + 32), initiator_ ? adClient() : adServer()});
    uint8_t expected[64];
    hmacSha512(macKey_, 64, msg.data(), msg.size(), expected);
    return equalConstantTime(expected, tag, 64);
}

void Party::wipe() {
    memset(scalar_, 0, sizeof(scalar_));
    memset(isk_, 0, sizeof(isk_));
    memset(macKey_, 0, sizeof(macKey_));
    finished_ = false;
}

}  // namespace cpace
}  // namespace sp
