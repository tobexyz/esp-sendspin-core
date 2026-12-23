// The send path of a chunk of audio reuses its buffers (on the board a buffer of more than 4096 bytes lives in the PSRAM, the 16 KB that a chunk used to take for each of the copies were
// taken from the internal memory and held while the socket was busy): the results must be the same as with new buffers every time.
#include <vector>

#include "check.h"
#include "chachapoly.h"
#include "noise.h"
#include "ws.h"

namespace {
std::vector<uint8_t> pattern(size_t n, uint8_t seed) {
    std::vector<uint8_t> v(n);
    for (size_t i = 0; i < n; i++) v[i] = (uint8_t)(seed + i * 7 + (i >> 8));
    return v;
}
}  // namespace

TEST(noise_encrypt_into_gives_the_bytes_of_encrypt_and_the_peer_reads_them_in_order) {
    uint8_t k1[32], k2[32], h[32];
    for (int i = 0; i < 32; i++) {
        k1[i] = (uint8_t)(i + 1);
        k2[i] = (uint8_t)(i * 3 + 2);
        h[i] = (uint8_t)(i * 5);
    }
    sp::NoiseTransport a, a2, b;
    a.set(k1, k2, h);
    a2.set(k1, k2, h);
    b.set(k2, k1, h);
    std::vector<uint8_t> out;
    out.reserve(8000);
    const uint8_t* data = out.data();
    size_t lens[] = {0, 1, 15, 16, 3853, 100, 3853};
    uint8_t seed = 3;
    for (size_t len : lens) {
        std::vector<uint8_t> plain = pattern(len, seed++);
        CHECK(a.encryptInto(plain.data(), len, out));
        CHECK(out == a2.encrypt(plain.data(), len));  // the same bytes, the counters go up the same way
        CHECK_EQ(out.size(), len + sp::kTagLength);
        CHECK(out.data() == data);  // no new buffer: the capacity was enough
        std::vector<uint8_t> back;
        CHECK(b.decrypt(out.data(), out.size(), back));
        CHECK(back == plain);
    }
}

TEST(noise_encrypt_into_refuses_a_transport_that_is_not_ready_and_a_message_that_is_too_long) {
    sp::NoiseTransport t;
    std::vector<uint8_t> out(5, 9);
    uint8_t x = 1;
    CHECK(!t.encryptInto(&x, 1, out));
    CHECK(out.empty());
    uint8_t k[32] = {1}, h[32] = {2};
    t.set(k, k, h);
    std::vector<uint8_t> big(sp::kMaxNoiseMessage);
    CHECK(!t.encryptInto(big.data(), big.size(), out));
    CHECK(out.empty());
    CHECK(t.encryptInto(&x, 1, out));
}

TEST(ws_frame_into_gives_the_bytes_of_the_frame_for_every_length_class_and_replaces_what_was_in_the_buffer) {
    const uint8_t mask[4] = {0x12, 0x34, 0x56, 0x78};
    size_t lens[] = {0, 1, 125, 126, 127, 3840, 65535, 65536, 70000};
    std::vector<uint8_t> out(7, 0xAA);  // old content that must not stay
    for (size_t len : lens) {
        std::vector<uint8_t> payload = pattern(len, 11);
        sp::wsFrameInto(out, sp::kOpBinary, payload.data(), len);
        CHECK(out == sp::wsFrame(sp::kOpBinary, payload.data(), len));
        sp::wsFrameMaskedInto(out, sp::kOpText, payload.data(), len, mask);
        CHECK(out == sp::wsFrameMasked(sp::kOpText, payload.data(), len, mask));
    }
}
