// Noise_KKpsk2_25519_ChaChaPoly_SHA256, the responder side (the client), and its transport mode.
// The handshake follows the Noise Protocol Framework revision 34 as the Sendspin specification uses it:
//   -> s   <- s   ...   -> e, es, ss   <- e, ee, se, psk
#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace sp {

constexpr size_t kKeyLength = 32;
constexpr size_t kMaxNoiseMessage = 65535;

/// The transport mode: one key per direction and an implicit 64 bit counter each.
class NoiseTransport {
public:
    NoiseTransport() : sendN_(0), recvN_(0), ready_(false) {}
    void set(const uint8_t sendKey[32], const uint8_t recvKey[32], const uint8_t handshakeHash[32]);
    bool ready() const { return ready_; }
    /// @return ciphertext of the plaintext, len + 16 bytes; empty if too long
    std::vector<uint8_t> encrypt(const uint8_t* plain, size_t len);
    /// @return false if the message does not verify (a repeated or reordered one included) or is too long/short
    bool decrypt(const uint8_t* cipher, size_t len, std::vector<uint8_t>& plain);
    const uint8_t* handshakeHash() const { return hash_; }
    void wipe();

private:
    uint8_t sendKey_[32];
    uint8_t recvKey_[32];
    uint8_t hash_[32];
    uint64_t sendN_;
    uint64_t recvN_;
    bool ready_;
};

class NoiseResponder {
public:
    /// @param prologue the exact bytes of client/init followed by those of server/init
    /// @param remoteStatic the static key of the server (its server_id decoded)
    NoiseResponder(const uint8_t* prologue, size_t prologueLen, const uint8_t staticPrivate[32], const uint8_t staticPublic[32],
                   const uint8_t remoteStatic[32]);

    /// Reads message 1 (e, es, ss and the payload). @return false if it does not verify or is malformed
    bool readMessage1(const uint8_t* msg, size_t len, std::string& payload);

    /// Writes message 2 (e, ee, se, psk and the payload). @param ephemeralPrivate 32 random bytes
    bool writeMessage2(const uint8_t* payload, size_t payloadLen, const uint8_t psk[32], const uint8_t ephemeralPrivate[32], std::vector<uint8_t>& out);

    /// Ends the handshake and gives the transport; the handshake state is wiped.
    void split(NoiseTransport& transport);

private:
    void mixHash(const uint8_t* data, size_t len);
    void mixKey(const uint8_t* input, size_t len);
    void mixKeyAndHash(const uint8_t* input, size_t len);
    bool encryptAndHash(const uint8_t* plain, size_t len, std::vector<uint8_t>& out);
    bool decryptAndHash(const uint8_t* cipher, size_t len, std::string& plain);

    uint8_t s_[32], sPub_[32], rs_[32], re_[32];
    uint8_t ck_[32], h_[32], k_[32];
    uint64_t n_;
    bool hasKey_;
    bool read1_;
};

/// The Sentinel PSK of the protocol: SHA-256 of "sendspin-sentinel-psk-v1".
void sentinelPsk(uint8_t out[32]);
/// base64url(SHA-256("sendspin-psk-id-v1" || psk)): 43 characters.
std::string pskId(const uint8_t psk[32]);

}  // namespace sp
