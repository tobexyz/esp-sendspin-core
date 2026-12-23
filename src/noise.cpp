#include "noise.h"

#include <cstring>

#include "sp_base64.h"
#include "aes_gcm.h"
#include "chachapoly.h"
#include "curve25519.h"
#include "hash.h"

namespace sp {

namespace {
const char kProtocolNameChaCha[] = "Noise_KKpsk2_25519_ChaChaPoly_SHA256";
const char kProtocolNameAes[] = "Noise_KKpsk2_25519_AESGCM_SHA256";

/// The AEAD of the suite with the Noise nonce: ChaChaPoly takes 4 zero bytes and the counter little endian, AESGCM 4 zero bytes and the counter big endian.
void aeadEncrypt(Suite suite, const uint8_t key[32], uint64_t counter, const uint8_t* ad, size_t adLen, const uint8_t* plain, size_t len, uint8_t* out) {
    if (suite == Suite::ChaChaPoly) return chachaPolyEncrypt(key, counter, ad, adLen, plain, len, out);
    uint8_t nonce[12] = {0};
    for (int i = 0; i < 8; i++) nonce[4 + i] = (uint8_t)(counter >> (56 - 8 * i));
    aesGcmEncrypt(key, nonce, ad, adLen, plain, len, out);
}

bool aeadDecrypt(Suite suite, const uint8_t key[32], uint64_t counter, const uint8_t* ad, size_t adLen, const uint8_t* in, size_t len, uint8_t* out) {
    if (suite == Suite::ChaChaPoly) return chachaPolyDecrypt(key, counter, ad, adLen, in, len, out);
    uint8_t nonce[12] = {0};
    for (int i = 0; i < 8; i++) nonce[4 + i] = (uint8_t)(counter >> (56 - 8 * i));
    return aesGcmDecrypt(key, nonce, ad, adLen, in, len, out);
}
}  // namespace

const char* suiteName(Suite suite) { return suite == Suite::AesGcm ? "25519_AESGCM_SHA256" : "25519_ChaChaPoly_SHA256"; }

bool suiteFromName(const std::string& name, Suite& suite) {
    if (name == "25519_ChaChaPoly_SHA256") {
        suite = Suite::ChaChaPoly;
        return true;
    }
    if (name == "25519_AESGCM_SHA256") {
        suite = Suite::AesGcm;
        return true;
    }
    return false;
}

void sentinelPsk(uint8_t out[32]) {
    static const char label[] = "sendspin-sentinel-psk-v1";
    sha256((const uint8_t*)label, sizeof(label) - 1, out);
}

std::string pskId(const uint8_t psk[32]) {
    static const char label[] = "sendspin-psk-id-v1";
    Sha256 s;
    s.update((const uint8_t*)label, sizeof(label) - 1);
    s.update(psk, 32);
    uint8_t d[32];
    s.final(d);
    return base64UrlEncode(d, 32);
}

// ------------------------------------------------------------------ transport

void NoiseTransport::set(const uint8_t sendKey[32], const uint8_t recvKey[32], const uint8_t handshakeHash[32], Suite suite) {
    suite_ = suite;
    memcpy(sendKey_, sendKey, 32);
    memcpy(recvKey_, recvKey, 32);
    memcpy(hash_, handshakeHash, 32);
    sendN_ = recvN_ = 0;
    ready_ = true;
}

bool NoiseTransport::encryptInto(const uint8_t* plain, size_t len, std::vector<uint8_t>& out) {
    if (!ready_ || len > kMaxNoiseMessage - kTagLength) {
        out.clear();
        return false;
    }
    out.resize(len + kTagLength);
    aeadEncrypt(suite_, sendKey_, sendN_++, nullptr, 0, plain, len, out.data());
    return true;
}

std::vector<uint8_t> NoiseTransport::encrypt(const uint8_t* plain, size_t len) {
    std::vector<uint8_t> out;
    encryptInto(plain, len, out);
    return out;
}

bool NoiseTransport::decrypt(const uint8_t* cipher, size_t len, std::vector<uint8_t>& plain) {
    plain.clear();
    if (!ready_ || len < kTagLength || len > kMaxNoiseMessage) return false;
    plain.resize(len - kTagLength);
    if (!aeadDecrypt(suite_, recvKey_, recvN_++, nullptr, 0, cipher, len - kTagLength, plain.data())) {
        plain.clear();
        return false;
    }
    return true;
}

void NoiseTransport::wipe() {
    memset(sendKey_, 0, 32);
    memset(recvKey_, 0, 32);
    memset(hash_, 0, 32);
    ready_ = false;
}

// ------------------------------------------------------------------ the state of both sides

void NoiseHandshakeState::start(const uint8_t* prologue, size_t prologueLen, const uint8_t initiatorStatic[32], const uint8_t responderStatic[32]) {
    const char* name = suite_ == Suite::AesGcm ? kProtocolNameAes : kProtocolNameChaCha;
    size_t nameLen = strlen(name);
    if (nameLen <= 32) {
        memset(h_, 0, 32);
        memcpy(h_, name, nameLen);
    } else {
        sha256((const uint8_t*)name, nameLen, h_);
    }
    memcpy(ck_, h_, 32);
    mixHash(prologue, prologueLen);
    mixHash(initiatorStatic, 32);  // the pre-messages: -> s  <- s
    mixHash(responderStatic, 32);
}

void NoiseHandshakeState::mixHash(const uint8_t* data, size_t len) {
    Sha256 s;
    s.update(h_, 32);
    s.update(data, len);
    s.final(h_);
}

void NoiseHandshakeState::mixKey(const uint8_t* input, size_t len) {
    uint8_t out1[32], out2[32];
    noiseHkdf(ck_, input, len, out1, out2, nullptr);
    memcpy(ck_, out1, 32);
    memcpy(k_, out2, 32);
    n_ = 0;
    hasKey_ = true;
}

void NoiseHandshakeState::mixKeyAndHash(const uint8_t* input, size_t len) {
    uint8_t out1[32], out2[32], out3[32];
    noiseHkdf(ck_, input, len, out1, out2, out3);
    memcpy(ck_, out1, 32);
    mixHash(out2, 32);
    memcpy(k_, out3, 32);
    n_ = 0;
    hasKey_ = true;
}

bool NoiseHandshakeState::encryptAndHash(const uint8_t* plain, size_t len, std::vector<uint8_t>& out) {
    if (!hasKey_) {
        out.assign(plain, plain + len);
    } else {
        out.resize(len + kTagLength);
        aeadEncrypt(suite_, k_, n_++, h_, 32, plain, len, out.data());
    }
    mixHash(out.data(), out.size());
    return true;
}

bool NoiseHandshakeState::decryptAndHash(const uint8_t* cipher, size_t len, std::string& plain) {
    if (!hasKey_) {
        plain.assign((const char*)cipher, len);
    } else {
        if (len < kTagLength) return false;
        std::vector<uint8_t> tmp(len - kTagLength);
        if (!aeadDecrypt(suite_, k_, n_++, h_, 32, cipher, len - kTagLength, tmp.data())) return false;
        plain.assign((const char*)tmp.data(), tmp.size());
    }
    mixHash(cipher, len);
    return true;
}

void NoiseHandshakeState::splitKeys(uint8_t k1[32], uint8_t k2[32]) { noiseHkdf(ck_, nullptr, 0, k1, k2, nullptr); }

void NoiseHandshakeState::wipeState() {
    memset(ck_, 0, 32);
    memset(k_, 0, 32);
    memset(h_, 0, 32);
    memset(s_, 0, 32);
}

// ------------------------------------------------------------------ the responder

NoiseResponder::NoiseResponder(const uint8_t* prologue, size_t prologueLen, const uint8_t staticPrivate[32], const uint8_t staticPublic[32],
                               const uint8_t remoteStatic[32], Suite suite)
    : NoiseHandshakeState(suite), read1_(false) {
    memcpy(s_, staticPrivate, 32);
    memcpy(sPub_, staticPublic, 32);
    memcpy(rs_, remoteStatic, 32);
    start(prologue, prologueLen, rs_, sPub_);  // the initiator is the server, the responder this client
}

bool NoiseResponder::readMessage1(const uint8_t* msg, size_t len, std::string& payload) {
    if (read1_ || len < 32 + kTagLength) return false;
    read1_ = true;
    memcpy(re_, msg, 32);
    mixHash(re_, 32);
    mixKey(re_, 32);
    uint8_t dh[32];
    x25519(dh, s_, re_);  // es
    mixKey(dh, 32);
    x25519(dh, s_, rs_);  // ss
    mixKey(dh, 32);
    memset(dh, 0, 32);
    return decryptAndHash(msg + 32, len - 32, payload);
}

bool NoiseResponder::writeMessage2(const uint8_t* payload, size_t payloadLen, const uint8_t psk[32], const uint8_t ephemeralPrivate[32],
                                   std::vector<uint8_t>& out) {
    if (!read1_) return false;
    uint8_t ePub[32], dh[32];
    x25519Base(ePub, ephemeralPrivate);
    mixHash(ePub, 32);
    mixKey(ePub, 32);
    x25519(dh, ephemeralPrivate, re_);  // ee
    mixKey(dh, 32);
    x25519(dh, ephemeralPrivate, rs_);  // se
    mixKey(dh, 32);
    memset(dh, 0, 32);
    mixKeyAndHash(psk, 32);
    std::vector<uint8_t> body;
    encryptAndHash(payload, payloadLen, body);
    out.assign(ePub, ePub + 32);
    out.insert(out.end(), body.begin(), body.end());
    return true;
}

void NoiseResponder::split(NoiseTransport& transport) {
    uint8_t k1[32], k2[32];
    splitKeys(k1, k2);
    // the initiator sends with k1 and receives with k2; this is the responder
    transport.set(k2, k1, h_, suite_);
    memset(k1, 0, 32);
    memset(k2, 0, 32);
    wipeState();
}

// ------------------------------------------------------------------ the initiator

NoiseInitiator::NoiseInitiator(const uint8_t* prologue, size_t prologueLen, const uint8_t staticPrivate[32], const uint8_t staticPublic[32],
                               const uint8_t remoteStatic[32], Suite suite)
    : NoiseHandshakeState(suite), wrote1_(false), done_(false) {
    memcpy(s_, staticPrivate, 32);
    memcpy(sPub_, staticPublic, 32);
    memcpy(rs_, remoteStatic, 32);
    memset(e_, 0, 32);
    start(prologue, prologueLen, sPub_, rs_);  // the initiator is this server, the responder the client
}

bool NoiseInitiator::writeMessage1(const uint8_t* payload, size_t payloadLen, const uint8_t ephemeralPrivate[32], std::vector<uint8_t>& out) {
    if (wrote1_) return false;
    wrote1_ = true;
    memcpy(e_, ephemeralPrivate, 32);
    uint8_t ePub[32], dh[32];
    x25519Base(ePub, e_);
    mixHash(ePub, 32);
    mixKey(ePub, 32);
    x25519(dh, e_, rs_);  // es
    mixKey(dh, 32);
    x25519(dh, s_, rs_);  // ss
    mixKey(dh, 32);
    memset(dh, 0, 32);
    std::vector<uint8_t> body;
    encryptAndHash(payload, payloadLen, body);
    out.assign(ePub, ePub + 32);
    out.insert(out.end(), body.begin(), body.end());
    return true;
}

bool NoiseInitiator::readMessage2(const uint8_t* msg, size_t len, const uint8_t psk[32], std::string& payload) {
    if (!wrote1_ || done_ || len < 32 + kTagLength) return false;
    done_ = true;
    memcpy(re_, msg, 32);
    mixHash(re_, 32);
    mixKey(re_, 32);
    uint8_t dh[32];
    x25519(dh, e_, re_);  // ee
    mixKey(dh, 32);
    x25519(dh, s_, re_);  // se
    mixKey(dh, 32);
    memset(dh, 0, 32);
    mixKeyAndHash(psk, 32);
    return decryptAndHash(msg + 32, len - 32, payload);
}

void NoiseInitiator::split(NoiseTransport& transport) {
    uint8_t k1[32], k2[32];
    splitKeys(k1, k2);
    transport.set(k1, k2, h_, suite_);  // the initiator sends with k1 and receives with k2
    memset(k1, 0, 32);
    memset(k2, 0, 32);
    memset(e_, 0, 32);
    wipeState();
}

}  // namespace sp
