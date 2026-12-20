// CPACE-X25519-SHA512 as the Sendspin specification uses it for the code-based pairing (draft-irtf-cfrg-cpace revision 21): the group
// G_X25519 with the Elligator 2 map, SHA-512, the initiator/responder transcript and the explicit mutual key confirmation (a MAC key from
// the intermediate session key, HMAC-SHA-512 over the sender's own message). Sendspin's instantiation: CI empty, ADa "server", ADb "client".
// Checked against the test vectors of the draft in test_cpace.cpp.
#pragma once
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <vector>

namespace sp {
namespace cpace {

/// The length of the data as LEB128, then the data.
std::vector<uint8_t> prependLen(const uint8_t* data, size_t len);
/// lv_cat of the parts.
std::vector<uint8_t> lvCat(std::initializer_list<std::vector<uint8_t>> parts);
/// transcript_ir(Ya, ADa, Yb, ADb) = lv_cat(Ya, ADa) || lv_cat(Yb, ADb).
std::vector<uint8_t> transcriptIr(const std::vector<uint8_t>& ya, const std::vector<uint8_t>& ada, const std::vector<uint8_t>& yb,
                                  const std::vector<uint8_t>& adb);

/// lv_cat(DSI, PRS, zero_bytes(len_zpad), CI, sid): the zero padding fills the first block of the hash.
std::vector<uint8_t> generatorString(const std::vector<uint8_t>& prs, const std::vector<uint8_t>& ci, const std::vector<uint8_t>& sid);
/// G_X25519.calculate_generator: the u-coordinate of the generator for a password, channel identifier and session id.
void generator(const std::vector<uint8_t>& prs, const std::vector<uint8_t>& ci, const std::vector<uint8_t>& sid, uint8_t out[32]);

/// G_X25519.scalar_mult_vfy: X25519(y, u), false (the abort condition) when the result is the neutral element, which a point of small order gives.
bool scalarMultVfy(uint8_t out[32], const uint8_t y[32], const uint8_t u[32]);

/// ISK = SHA-512(lv_cat("CPace255_ISK", sid, K) || transcript_ir(Ya, ADa, Yb, ADb)), 64 bytes.
void isk(uint8_t out[64], const std::vector<uint8_t>& sid, const uint8_t k[32], const std::vector<uint8_t>& ya, const std::vector<uint8_t>& ada,
         const std::vector<uint8_t>& yb, const std::vector<uint8_t>& adb);

/// One party of a run. The server is the initiator (role A, ADa "server"), the client the responder (role B).
class Party {
public:
    /// @param scalar 32 random bytes from a CSPRNG (the ephemeral secret)
    void start(bool initiator, const std::vector<uint8_t>& prs, const std::vector<uint8_t>& sid, const uint8_t scalar[32]);
    /// This party's public share (Ya for the initiator, Yb for the responder), 32 bytes.
    const uint8_t* share() const { return share_; }
    /// Takes the other party's share and derives the session key and the MAC key. @return false when the share makes the run abort (small order point)
    bool finish(const uint8_t otherShare[32]);
    /// The 64 byte intermediate session key once finish() returned true (zero before).
    const uint8_t* sessionKey() const { return isk_; }
    const std::vector<uint8_t>& sessionId() const { return sid_; }
    /// This party's confirmation tag, HMAC-SHA-512 over its own message and role (Ta or Tb), 64 bytes.
    void tag(uint8_t out[64]) const;
    /// Whether the other party's tag is the expected one (constant time).
    bool verifyPeerTag(const uint8_t tag[64]) const;
    /// Zeroes every secret.
    void wipe();

private:
    bool initiator_ = false;
    bool finished_ = false;
    std::vector<uint8_t> sid_;
    uint8_t scalar_[32] = {0};
    uint8_t share_[32] = {0};
    uint8_t peer_[32] = {0};
    uint8_t isk_[64] = {0};
    uint8_t macKey_[64] = {0};
};

}  // namespace cpace
}  // namespace sp
