#include "noise.h"

#include <cstring>

#include "sp_base64.h"
#include "chachapoly.h"
#include "curve25519.h"
#include "hash.h"

namespace sp {

namespace {
const char kProtocolName[] = "Noise_KKpsk2_25519_ChaChaPoly_SHA256";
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

void NoiseTransport::set(const uint8_t sendKey[32], const uint8_t recvKey[32], const uint8_t handshakeHash[32]) {
    memcpy(sendKey_, sendKey, 32);
    memcpy(recvKey_, recvKey, 32);
    memcpy(hash_, handshakeHash, 32);
    sendN_ = recvN_ = 0;
    ready_ = true;
}

std::vector<uint8_t> NoiseTransport::encrypt(const uint8_t* plain, size_t len) {
    if (!ready_ || len > kMaxNoiseMessage - kTagLength) return {};
    std::vector<uint8_t> out(len + kTagLength);
    chachaPolyEncrypt(sendKey_, sendN_++, nullptr, 0, plain, len, out.data());
    return out;
}

bool NoiseTransport::decrypt(const uint8_t* cipher, size_t len, std::vector<uint8_t>& plain) {
    plain.clear();
    if (!ready_ || len < kTagLength || len > kMaxNoiseMessage) return false;
    plain.resize(len - kTagLength);
    if (!chachaPolyDecrypt(recvKey_, recvN_++, nullptr, 0, cipher, len - kTagLength, plain.data())) {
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

// ------------------------------------------------------------------ the responder

NoiseResponder::NoiseResponder(const uint8_t* prologue, size_t prologueLen, const uint8_t staticPrivate[32], const uint8_t staticPublic[32],
                               const uint8_t remoteStatic[32])
    : n_(0), hasKey_(false), read1_(false) {
    memcpy(s_, staticPrivate, 32);
    memcpy(sPub_, staticPublic, 32);
    memcpy(rs_, remoteStatic, 32);
    memset(re_, 0, 32);
    memset(k_, 0, 32);
    size_t nameLen = sizeof(kProtocolName) - 1;
    if (nameLen <= 32) {
        memset(h_, 0, 32);
        memcpy(h_, kProtocolName, nameLen);
    } else {
        sha256((const uint8_t*)kProtocolName, nameLen, h_);
    }
    memcpy(ck_, h_, 32);
    mixHash(prologue, prologueLen);
    mixHash(rs_, 32);    // the pre-message of the initiator, the server
    mixHash(sPub_, 32);  // the pre-message of the responder, this client
}

void NoiseResponder::mixHash(const uint8_t* data, size_t len) {
    Sha256 s;
    s.update(h_, 32);
    s.update(data, len);
    s.final(h_);
}

void NoiseResponder::mixKey(const uint8_t* input, size_t len) {
    uint8_t out1[32], out2[32];
    noiseHkdf(ck_, input, len, out1, out2, nullptr);
    memcpy(ck_, out1, 32);
    memcpy(k_, out2, 32);
    n_ = 0;
    hasKey_ = true;
}

void NoiseResponder::mixKeyAndHash(const uint8_t* input, size_t len) {
    uint8_t out1[32], out2[32], out3[32];
    noiseHkdf(ck_, input, len, out1, out2, out3);
    memcpy(ck_, out1, 32);
    mixHash(out2, 32);
    memcpy(k_, out3, 32);
    n_ = 0;
    hasKey_ = true;
}

bool NoiseResponder::encryptAndHash(const uint8_t* plain, size_t len, std::vector<uint8_t>& out) {
    if (!hasKey_) {
        out.assign(plain, plain + len);
    } else {
        out.resize(len + kTagLength);
        chachaPolyEncrypt(k_, n_++, h_, 32, plain, len, out.data());
    }
    mixHash(out.data(), out.size());
    return true;
}

bool NoiseResponder::decryptAndHash(const uint8_t* cipher, size_t len, std::string& plain) {
    if (!hasKey_) {
        plain.assign((const char*)cipher, len);
    } else {
        if (len < kTagLength) return false;
        std::vector<uint8_t> tmp(len - kTagLength);
        if (!chachaPolyDecrypt(k_, n_++, h_, 32, cipher, len - kTagLength, tmp.data())) return false;
        plain.assign((const char*)tmp.data(), tmp.size());
    }
    mixHash(cipher, len);
    return true;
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
    noiseHkdf(ck_, nullptr, 0, k1, k2, nullptr);
    // the initiator sends with k1 and receives with k2; this is the responder
    transport.set(k2, k1, h_);
    memset(k1, 0, 32);
    memset(k2, 0, 32);
    memset(ck_, 0, 32);
    memset(k_, 0, 32);
    memset(h_, 0, 32);
    memset(s_, 0, 32);
}

}  // namespace sp
