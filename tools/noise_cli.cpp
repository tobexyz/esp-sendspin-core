// A line driven responder of the Noise handshake, for the interoperability test against the `noiseprotocol` Python package.
// Reads lines on stdin, answers on stdout (all binary values in hex):
//   INIT <prologue> <client private> <server public>   -> PUB <client public>
//   MSG1 <message 1>                                    -> PAYLOAD <payload> | ERROR
//   MSG2 <psk> <ephemeral private> <payload>            -> MSG2 <message 2>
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
    std::unique_ptr<sp::NoiseResponder> noise;
    sp::NoiseTransport transport;
    std::string line;
    while (std::getline(std::cin, line)) {
        std::istringstream in(line);
        std::string cmd;
        in >> cmd;
        if (cmd == "INIT") {
            std::string p, c, s;
            in >> p >> c >> s;
            auto prologue = unhex(p), priv = unhex(c), server = unhex(s);
            uint8_t pub[32];
            sp::x25519Base(pub, priv.data());
            noise.reset(new sp::NoiseResponder(prologue.data(), prologue.size(), priv.data(), pub, server.data(), suite));
            printf("PUB %s\n", hex(pub, 32).c_str());
        } else if (cmd == "MSG1") {
            std::string m;
            in >> m;
            auto msg = unhex(m);
            std::string payload;
            if (noise && noise->readMessage1(msg.data(), msg.size(), payload)) {
                printf("PAYLOAD %s\n", hex((const uint8_t*)payload.data(), payload.size()).c_str());
            } else {
                printf("ERROR\n");
            }
        } else if (cmd == "MSG2") {
            std::string psk, e, pl;
            in >> psk >> e >> pl;
            auto k = unhex(psk), eph = unhex(e), payload = unhex(pl);
            std::vector<uint8_t> out;
            if (noise && noise->writeMessage2(payload.data(), payload.size(), k.data(), eph.data(), out)) {
                noise->split(transport);
                printf("MSG2 %s\n", hex(out.data(), out.size()).c_str());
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
