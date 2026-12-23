// Noise_KKpsk2_25519_ChaChaPoly_SHA256: the responder side (the client of Sendspin), the initiator side (the server) and the transport mode.
// The handshake follows the Noise Protocol Framework revision 34 as the Sendspin specification uses it:
//   -> s   <- s   ...   -> e, es, ss   <- e, ee, se, psk
#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace sp {

/// The cipher suites of Sendspin (the <DH>_<cipher>_<hash> part of the Noise protocol name; both use X25519 and SHA-256).
enum class Suite { ChaChaPoly, AesGcm };
/// "25519_ChaChaPoly_SHA256" or "25519_AESGCM_SHA256".
const char* suiteName(Suite suite);
/// @return false for a name that is not one of the two
bool suiteFromName(const std::string& name, Suite& suite);

constexpr size_t kKeyLength = 32;
constexpr size_t kMaxNoiseMessage = 65535;

/// The transport mode: one key per direction and an implicit 64 bit counter each.
class NoiseTransport {
public:
    NoiseTransport() : sendN_(0), recvN_(0), ready_(false), suite_(Suite::ChaChaPoly) {}
    void set(const uint8_t sendKey[32], const uint8_t recvKey[32], const uint8_t handshakeHash[32], Suite suite = Suite::ChaChaPoly);
    bool ready() const { return ready_; }
    /// @return ciphertext of the plaintext, len + 16 bytes; empty if too long
    std::vector<uint8_t> encrypt(const uint8_t* plain, size_t len);
    /// The same into a buffer that the caller keeps (no new memory when its capacity is enough). @return false if the transport is not ready or the message too long ({@code out} is empty then)
    bool encryptInto(const uint8_t* plain, size_t len, std::vector<uint8_t>& out);
    /// @return false if the message does not verify (a repeated or reordered one included) or is too long/short
    bool decrypt(const uint8_t* cipher, size_t len, std::vector<uint8_t>& plain);
    const uint8_t* handshakeHash() const { return hash_; }
    Suite suite() const { return suite_; }
    void wipe();

private:
    uint8_t sendKey_[32];
    uint8_t recvKey_[32];
    uint8_t hash_[32];
    uint64_t sendN_;
    uint64_t recvN_;
    bool ready_;
    Suite suite_;
};

/// The state that both sides of the handshake keep: the chaining key, the hash and the cipher key, and what mixes into them.
class NoiseHandshakeState {
protected:
    explicit NoiseHandshakeState(Suite suite) : suite_(suite), n_(0), hasKey_(false) {
        memset(s_, 0, 32);
        memset(sPub_, 0, 32);
        memset(rs_, 0, 32);
        memset(re_, 0, 32);
        memset(ck_, 0, 32);
        memset(h_, 0, 32);
        memset(k_, 0, 32);
    }
    /// The start: the hash of the protocol name, the prologue and the pre-messages (the static key of the initiator, then that of the responder).
    void start(const uint8_t* prologue, size_t prologueLen, const uint8_t initiatorStatic[32], const uint8_t responderStatic[32]);
    void mixHash(const uint8_t* data, size_t len);
    void mixKey(const uint8_t* input, size_t len);
    void mixKeyAndHash(const uint8_t* input, size_t len);
    bool encryptAndHash(const uint8_t* plain, size_t len, std::vector<uint8_t>& out);
    bool decryptAndHash(const uint8_t* cipher, size_t len, std::string& plain);
    /// The two keys of the transport: the first is the initiator's sending key.
    void splitKeys(uint8_t k1[32], uint8_t k2[32]);
    void wipeState();

    uint8_t s_[32], sPub_[32], rs_[32], re_[32];
    uint8_t ck_[32], h_[32], k_[32];
    Suite suite_;
    uint64_t n_;
    bool hasKey_;
};

/// The responder (the client of Sendspin: the speaker, the visualizer).
class NoiseResponder : private NoiseHandshakeState {
public:
    /// @param prologue the exact bytes of client/init followed by those of server/init
    /// @param remoteStatic the static key of the server (its server_id decoded)
    NoiseResponder(const uint8_t* prologue, size_t prologueLen, const uint8_t staticPrivate[32], const uint8_t staticPublic[32],
                   const uint8_t remoteStatic[32], Suite suite = Suite::ChaChaPoly);

    /// Reads message 1 (e, es, ss and the payload). @return false if it does not verify or is malformed
    bool readMessage1(const uint8_t* msg, size_t len, std::string& payload);

    /// Writes message 2 (e, ee, se, psk and the payload). @param ephemeralPrivate 32 random bytes
    bool writeMessage2(const uint8_t* payload, size_t payloadLen, const uint8_t psk[32], const uint8_t ephemeralPrivate[32], std::vector<uint8_t>& out);

    /// Ends the handshake and gives the transport; the handshake state is wiped.
    void split(NoiseTransport& transport);

private:
    bool read1_;
};

/// The initiator (the server of Sendspin): it opens the handshake with a client that it is paired with (or that takes the Sentinel PSK).
class NoiseInitiator : private NoiseHandshakeState {
public:
    /// @param prologue the exact bytes of client/init followed by those of server/init
    /// @param staticPrivate, staticPublic the static key pair of this server
    /// @param remoteStatic the static key of the client (its client_id decoded)
    NoiseInitiator(const uint8_t* prologue, size_t prologueLen, const uint8_t staticPrivate[32], const uint8_t staticPublic[32],
                   const uint8_t remoteStatic[32], Suite suite = Suite::ChaChaPoly);

    /// Writes message 1 (e, es, ss and the payload). @param ephemeralPrivate 32 random bytes. @return false if called twice
    bool writeMessage1(const uint8_t* payload, size_t payloadLen, const uint8_t ephemeralPrivate[32], std::vector<uint8_t>& out);

    /// Reads message 2 (e, ee, se, psk and the payload). @return false if it does not verify (another PSK, a changed message) or is malformed
    bool readMessage2(const uint8_t* msg, size_t len, const uint8_t psk[32], std::string& payload);

    /// Ends the handshake and gives the transport; the handshake state is wiped.
    void split(NoiseTransport& transport);

private:
    uint8_t e_[32];
    bool wrote1_;
    bool done_;
};

/// The Sentinel PSK of the protocol: SHA-256 of "sendspin-sentinel-psk-v1".
void sentinelPsk(uint8_t out[32]);
/// base64url(SHA-256("sendspin-psk-id-v1" || psk)): 43 characters.
std::string pskId(const uint8_t psk[32]);

}  // namespace sp
