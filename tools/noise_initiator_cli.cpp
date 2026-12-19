// A line driven initiator of the Noise handshake, for the interoperability test against the `noiseprotocol` Python package (responder side).
// Reads lines on stdin, answers on stdout (all binary values in hex):
//   INIT <prologue> <server private> <client public>   -> PUB <server public>
//   MSG1 <ephemeral private> <payload>                  -> MSG1 <message 1>
//   MSG2 <psk> <message 2>                              -> PAYLOAD <payload> | ERROR
//   T <ciphertext>                                      -> T <ciphertext of the reversed plaintext>
#include <cstdio>
#include <iostream>
#include <memory>
#include <sstream>

#include "curve25519.h"
#include <cstdlib>
#include <cstring>

#include "noise.h"

static std::vector<uint8_t> unhex(const std::string& s) {
    std::vector<uint8_t> out;
    for (size_t i = 0; i + 1 < s.size(); i += 2) out.push_back((uint8_t)std::stoi(s.substr(i, 2), nullptr, 16));
    return out;
}

static std::string hex(const uint8_t* d, size_t n) {
    static const char* digits = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; i++) {
        s += digits[d[i] >> 4];
        s += digits[d[i] & 15];
    }
    return s;
}

int main() {
    // the cipher suite: ChaChaPoly, or AESGCM with NOISE_SUITE=aes
    const char* suiteEnv = getenv("NOISE_SUITE");
    sp::Suite suite = suiteEnv != nullptr && strcmp(suiteEnv, "aes") == 0 ? sp::Suite::AesGcm : sp::Suite::ChaChaPoly;
    std::unique_ptr<sp::NoiseInitiator> noise;
    sp::NoiseTransport transport;
    std::string line;
    while (std::getline(std::cin, line)) {
        std::istringstream in(line);
        std::string cmd;
        in >> cmd;
        if (cmd == "INIT") {
            std::string p, s, c;
            in >> p >> s >> c;
            auto prologue = unhex(p), priv = unhex(s), client = unhex(c);
            uint8_t pub[32];
            sp::x25519Base(pub, priv.data());
            noise.reset(new sp::NoiseInitiator(prologue.data(), prologue.size(), priv.data(), pub, client.data(), suite));
            printf("PUB %s\n", hex(pub, 32).c_str());
        } else if (cmd == "MSG1") {
            std::string e, pl;
            in >> e >> pl;
            auto eph = unhex(e), payload = unhex(pl);
            std::vector<uint8_t> out;
            if (noise && noise->writeMessage1(payload.data(), payload.size(), eph.data(), out)) {
                printf("MSG1 %s\n", hex(out.data(), out.size()).c_str());
            } else {
                printf("ERROR\n");
            }
        } else if (cmd == "MSG2") {
            std::string psk, m;
            in >> psk >> m;
            auto k = unhex(psk), msg = unhex(m);
            std::string payload;
            if (noise && noise->readMessage2(msg.data(), msg.size(), k.data(), payload)) {
                noise->split(transport);
                printf("PAYLOAD %s\n", hex((const uint8_t*)payload.data(), payload.size()).c_str());
            } else {
                printf("ERROR\n");
            }
        } else if (cmd == "T") {
            std::string c;
            in >> c;
            auto ct = unhex(c);
            std::vector<uint8_t> plain;
            if (!transport.decrypt(ct.data(), ct.size(), plain)) {
                printf("ERROR\n");
            } else {
                std::vector<uint8_t> rev(plain.rbegin(), plain.rend());
                auto enc = transport.encrypt(rev.data(), rev.size());
                printf("T %s\n", hex(enc.data(), enc.size()).c_str());
            }
        }
        fflush(stdout);
    }
    return 0;
}
