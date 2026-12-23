#include "flac_encoder.h"

#include <cstring>

namespace sp {

namespace {

/// Writes bits, most significant first, into a byte vector.
class BitWriter {
public:
    explicit BitWriter(std::vector<uint8_t>& out) : out_(out) {}

    /// The low {@code n} bits of {@code v}, 0 to 32 of them. (A 32 bit accumulator: the chip has no 64 bit registers, a 64 bit shift is a call of a function. Up to 7 bits wait in it, so 24 new bits fit.)
    void put(uint32_t v, unsigned n) {
        if (n == 0) return;
        if (n > 24) {
            put(v >> 16, n - 16);
            put(v & 0xFFFF, 16);
            return;
        }
        acc_ = (acc_ << n) | (v & ((1u << n) - 1));
        bits_ += n;
        while (bits_ >= 8) {
            bits_ -= 8;
            out_.push_back((uint8_t)(acc_ >> bits_));
        }
        acc_ &= (1u << bits_) - 1;
    }

    void putSigned(int32_t v, unsigned n) { put((uint32_t)v, n); }

    /// {@code q} zero bits and a one.
    void unary(uint32_t q) {
        while (q >= 32) {
            put(0, 32);
            q -= 32;
        }
        put(1, q + 1);
    }

    void align() {
        if (bits_ > 0) put(0, 8 - bits_);
    }

private:
    std::vector<uint8_t>& out_;
    uint32_t acc_ = 0;
    unsigned bits_ = 0;
};

struct Tables {
    uint8_t crc8[256];
    uint16_t crc16[256];
    Tables() {
        for (int i = 0; i < 256; i++) {
            uint8_t c8 = (uint8_t)i;
            for (int b = 0; b < 8; b++) c8 = (uint8_t)((c8 & 0x80) ? (c8 << 1) ^ 0x07 : c8 << 1);
            crc8[i] = c8;
            uint16_t c16 = (uint16_t)(i << 8);
            for (int b = 0; b < 8; b++) c16 = (uint16_t)((c16 & 0x8000) ? (c16 << 1) ^ 0x8005 : c16 << 1);
            crc16[i] = c16;
        }
    }
};

const Tables& tables() {
    static const Tables t;
    return t;
}

uint8_t crc8(const uint8_t* d, size_t n) {
    const Tables& t = tables();
    uint8_t c = 0;
    for (size_t i = 0; i < n; i++) c = t.crc8[c ^ d[i]];
    return c;
}

uint16_t crc16(const uint8_t* d, size_t n) {
    const Tables& t = tables();
    uint16_t c = 0;
    for (size_t i = 0; i < n; i++) c = (uint16_t)((c << 8) ^ t.crc16[(c >> 8) ^ d[i]]);
    return c;
}

const int kMaxFixedOrder = 4;
const int kMaxPartitionOrder = 6;  // 64 partitions: 15 samples each at 960 frames; the work arrays are on the stack of the task of a link (768 bytes, not 3 KB)

struct Plan {
    int kind = 1;       // 0 constant, 1 verbatim, 2 fixed predictor
    int order = 0;      // of the fixed predictor
    int partOrder = 0;  // 2^partOrder Rice partitions
    int method = 0;     // 0: 4 bit parameters, 1: 5 bit parameters
    uint64_t bits = 0;  // the size of the subframe, an upper bound
};

/// The residual of the fixed predictor of {@code order} in {@code r[order..n)} (the first {@code order} entries are the warm-up samples).
void residualOf(const int32_t* s, int n, int order, int32_t* r) {
    memcpy(r, s, (size_t)n * sizeof(int32_t));
    for (int k = 1; k <= order; k++) {
        for (int i = n - 1; i >= k; i--) r[i] = r[i] - r[i - 1];
    }
}

inline uint32_t fold(int32_t v) { return ((uint32_t)v << 1) ^ (uint32_t)(v >> 31); }

inline unsigned bitLength(uint32_t v) { return v == 0 ? 0 : 32 - (unsigned)__builtin_clz(v); }
inline unsigned bitLength(uint64_t v) { return (v >> 32) != 0 ? 32 + bitLength((uint32_t)(v >> 32)) : bitLength((uint32_t)v); }

/// The size in bits of {@code cnt} folded residuals with the sum {@code sum} at the Rice parameter {@code k}.
inline uint64_t riceBits(uint64_t sum, uint32_t cnt, unsigned k) { return (uint64_t)cnt * (k + 1) + (sum >> k); }

/// The Rice parameter (up to {@code kmax}) that makes the {@code cnt} folded residuals with the sum {@code sum} the smallest; {@code bits} is their size. The size is a convex function of the
/// parameter: the search starts at the parameter that the mean suggests and goes the way it gets smaller (two or three steps, not a loop from 0).
unsigned riceParam(uint64_t sum, uint32_t cnt, unsigned kmax, uint64_t& bits) {
    if (cnt == 0) {
        bits = 0;
        return 0;
    }
    unsigned sb = bitLength(sum), cb = bitLength(cnt);
    unsigned k = sb > cb + 1 ? sb - cb - 1 : 0;  // about log2 of the mean
    if (k > kmax) k = kmax;
    uint64_t b = riceBits(sum, cnt, k);
    while (k < kmax) {  // up while it gets smaller
        uint64_t up = riceBits(sum, cnt, k + 1);
        if (up >= b) break;
        b = up;
        k++;
    }
    while (k > 0) {  // down while it gets smaller
        uint64_t down = riceBits(sum, cnt, k - 1);
        if (down > b) break;  // equal: the smaller parameter, as before
        b = down;
        k--;
    }
    bits = b;
    return k;
}

/// The fixed predictor that looks the cheapest for the samples {@code s} (one Rice parameter for the whole block is assumed); {@code bits} is the estimate
/// of the size of the subframe, never more than verbatim. {@code r} is a work buffer.
int bestOrder(const int32_t* s, int n, int depth, int32_t* r, uint64_t& bits) {
    bool constant = true;
    for (int i = 1; i < n && constant; i++) constant = s[i] == s[0];
    if (constant) {
        bits = (uint64_t)depth;
        return 0;
    }
    int maxOrder = n - 1 < kMaxFixedOrder ? n - 1 : kMaxFixedOrder;
    memcpy(r, s, (size_t)n * sizeof(int32_t));
    int best = 0;
    uint64_t bestBits = (uint64_t)n * depth;
    uint64_t previous = ~0ull;
    for (int k = 0; k <= maxOrder; k++) {
        uint64_t sum = 0;
        if (k == 0) {
            for (int i = 0; i < n; i++) sum += fold(r[i]);
        } else {
            for (int i = n - 1; i >= k; i--) {  // the next difference and its sum in one pass
                int32_t d = r[i] - r[i - 1];
                r[i] = d;
                sum += fold(d);
            }
        }
        uint64_t b;
        riceParam(sum, (uint32_t)(n - k), 30, b);
        b += (uint64_t)k * depth;
        if (k == 0 || b < bestBits) {
            bestBits = b < (uint64_t)n * depth ? b : (uint64_t)n * depth;
            best = k;
        }
        if (b > previous) break;  // the cost has turned up: the higher orders do not get cheaper again for audio
        previous = b;
    }
    bits = bestBits;
    return best;
}

/// A quick estimate of the size of the subframe for {@code s}: the fixed predictor of order 2 only (for the choice among left, right, mid and side, where the order does not matter much).
uint64_t estimateBits(const int32_t* s, int n, int depth) {
    bool constant = true;
    for (int i = 1; i < n && constant; i++) constant = s[i] == s[0];
    if (constant) return (uint64_t)depth;
    if (n < 3) return (uint64_t)n * depth;
    uint64_t sum = 0;
    for (int i = 2; i < n; i++) sum += fold(s[i] - 2 * s[i - 1] + s[i - 2]);
    uint64_t b;
    riceParam(sum, (uint32_t)(n - 2), 30, b);
    b += (uint64_t)2 * depth;
    uint64_t verbatim = (uint64_t)n * depth;
    return b < verbatim ? b : verbatim;
}

/// How many sample frames per partition the Rice partitioning of order {@code p} has, and whether it is allowed for a block of {@code n} with this predictor.
bool partitionsFit(int n, int order, int p) { return p <= kMaxPartitionOrder && n % (1 << p) == 0 && (n >> p) > order; }

/// The sums of the folded residuals of the partitions at partition order {@code p}, and how many residuals each holds.
void partitionSums(const int32_t* r, int n, int order, int p, uint64_t* sums, uint32_t* counts) {
    int parts = 1 << p;
    int size = n >> p;
    for (int j = 0; j < parts; j++) {
        int from = j == 0 ? order : j * size;
        int to = (j + 1) * size;
        uint64_t sum = 0;
        for (int i = from; i < to; i++) sum += fold(r[i]);
        sums[j] = sum;
        counts[j] = (uint32_t)(to - from);
    }
}

void choosePartitioning(const int32_t* r, int n, int order, int depth, Plan& plan) {
    (void)depth;
    int finest = 0;
    while (partitionsFit(n, order, finest + 1)) finest++;
    uint64_t sums[1 << kMaxPartitionOrder];
    uint32_t counts[1 << kMaxPartitionOrder];
    partitionSums(r, n, order, finest, sums, counts);
    uint64_t bestBits = ~0ull;
    int bestP = 0, bestMethod = 0;
    for (int p = finest; p >= 0; p--) {
        int parts = 1 << p;
        for (int method = 0; method < 2; method++) {
            unsigned kmax = method ? 30 : 14;
            uint64_t total = 2 + 4 + (uint64_t)parts * (method ? 5 : 4);
            for (int j = 0; j < parts; j++) {
                uint64_t b;
                riceParam(sums[j], counts[j], kmax, b);
                total += b;
            }
            if (total < bestBits) {
                bestBits = total;
                bestP = p;
                bestMethod = method;
            }
        }
        // merge pairs for the next, coarser level
        if (p > 0) {
            for (int j = 0; j < parts / 2; j++) {
                sums[j] = sums[2 * j] + sums[2 * j + 1];
                counts[j] = counts[2 * j] + counts[2 * j + 1];
            }
        }
    }
    plan.partOrder = bestP;
    plan.method = bestMethod;
    plan.bits = bestBits;
}

/// The cheapest subframe for the samples {@code s}: constant, verbatim or a fixed predictor. {@code r} is a work buffer of the size of the block.
void planSubframe(const int32_t* s, int n, int depth, int32_t* r, Plan& plan) {
    plan = Plan();
    plan.kind = 1;
    plan.bits = 8 + (uint64_t)n * depth;
    bool constant = true;
    for (int i = 1; i < n; i++) {
        if (s[i] != s[0]) {
            constant = false;
            break;
        }
    }
    if (constant) {
        plan.kind = 0;
        plan.bits = 8 + (uint64_t)depth;
        return;
    }
    uint64_t cost;
    int order = bestOrder(s, n, depth, r, cost);
    residualOf(s, n, order, r);
    // the largest partitioning needs more than 'order' samples in a partition: with a block this short only one partition is left
    Plan fixed;
    fixed.kind = 2;
    fixed.order = order;
    choosePartitioning(r, n, order, depth, fixed);
    fixed.bits += 8 + (uint64_t)order * depth;
    if (fixed.bits < plan.bits) plan = fixed;
}

void writeSubframe(BitWriter& w, const int32_t* s, int n, int depth, int32_t* r, const Plan& plan) {
    w.put(0, 1);
    if (plan.kind == 0) {
        w.put(0, 6);
        w.put(0, 1);
        w.putSigned(s[0], (unsigned)depth);
        return;
    }
    if (plan.kind == 1) {
        w.put(1, 6);
        w.put(0, 1);
        for (int i = 0; i < n; i++) w.putSigned(s[i], (unsigned)depth);
        return;
    }
    w.put((uint32_t)(8 + plan.order), 6);
    w.put(0, 1);
    // r still holds the residual of the predictor of the plan (planSubframe made it for the same samples and nothing touched the buffer since)
    for (int i = 0; i < plan.order; i++) w.putSigned(s[i], (unsigned)depth);
    w.put((uint32_t)plan.method, 2);
    w.put((uint32_t)plan.partOrder, 4);
    uint64_t sums[1 << kMaxPartitionOrder];
    uint32_t counts[1 << kMaxPartitionOrder];
    partitionSums(r, n, plan.order, plan.partOrder, sums, counts);
    int parts = 1 << plan.partOrder;
    int size = n >> plan.partOrder;
    unsigned kmax = plan.method ? 30 : 14;
    for (int j = 0; j < parts; j++) {
        uint64_t unused;
        unsigned k = riceParam(sums[j], counts[j], kmax, unused);
        w.put(k, plan.method ? 5 : 4);
        int from = j == 0 ? plan.order : j * size;
        int to = (j + 1) * size;
        for (int i = from; i < to; i++) {
            uint32_t u = fold(r[i]);
            uint32_t q = u >> k;
            if (q + 1 + k <= 24) {
                w.put((1u << k) | (u & ((1u << k) - 1)), q + 1 + k);  // q zero bits, a one, then k bits: one call
            } else {
                w.unary(q);
                w.put(u, k);
            }
        }
    }
}

/// The number of a frame the way FLAC codes it: like UTF-8, up to seven bytes.
void putCodedNumber(std::vector<uint8_t>& out, uint32_t v) {
    if (v < 0x80) {
        out.push_back((uint8_t)v);
        return;
    }
    int extra = v < 0x800 ? 1 : v < 0x10000 ? 2 : v < 0x200000 ? 3 : v < 0x4000000 ? 4 : v < 0x80000000u ? 5 : 6;
    static const uint8_t prefix[] = {0, 0xC0, 0xE0, 0xF0, 0xF8, 0xFC, 0xFE};
    out.push_back((uint8_t)(prefix[extra] | ((uint64_t)v >> (6 * extra))));
    for (int i = extra - 1; i >= 0; i--) out.push_back((uint8_t)(0x80 | ((v >> (6 * i)) & 0x3F)));
}

/// One of the signals of a stereo block: 0 left, 1 right, 2 mid ((left + right) >> 1), 3 side (left - right).
void makeSignal(const int16_t* pcm, int n, int which, int32_t* out) {
    switch (which) {
        case 0:
            for (int i = 0; i < n; i++) out[i] = pcm[2 * i];
            break;
        case 1:
            for (int i = 0; i < n; i++) out[i] = pcm[2 * i + 1];
            break;
        case 2:
            for (int i = 0; i < n; i++) out[i] = ((int32_t)pcm[2 * i] + pcm[2 * i + 1]) >> 1;
            break;
        default:
            for (int i = 0; i < n; i++) out[i] = (int32_t)pcm[2 * i] - pcm[2 * i + 1];
            break;
    }
}

}  // namespace

bool FlacEncoder::init(int sampleRate, int channels, int maxBlockSize) {
    if (sampleRate < 1 || sampleRate > 1048575) return false;
    if (channels < 1 || channels > 2) return false;
    if (maxBlockSize < kMinBlockSize || maxBlockSize > kMaxBlockSize) return false;
    rate_ = sampleRate;
    channels_ = channels;
    maxBlock_ = maxBlockSize;
    frameNumber_ = 0;
    // At least 1030 values (4120 bytes) for each work buffer: on the board a block of more than 4096 bytes is taken from the PSRAM, a smaller one from the scarce internal memory (a block of
    // 960 frames needs 3840 bytes for each of the three buffers: 11.5 KB of the internal memory for each encoder, that is for each player with FLAC)
    const size_t keep = (size_t)maxBlockSize < 1030 ? 1030 : (size_t)maxBlockSize;
    for (int c = 0; c < channels; c++) {
        sig_[c].reserve(keep);
        sig_[c].assign((size_t)maxBlockSize, 0);
    }
    res_.reserve(keep);
    res_.assign((size_t)maxBlockSize, 0);
    // "fLaC", then one metadata block: the last one, type STREAMINFO, 34 bytes
    header_.assign({'f', 'L', 'a', 'C', 0x80, 0, 0, 34});
    uint8_t info[34] = {0};
    info[0] = (uint8_t)(maxBlockSize >> 8);
    info[1] = (uint8_t)maxBlockSize;
    info[2] = info[0];
    info[3] = info[1];
    // the sizes of the frames: 0 = not known; then rate (20 bit), channels - 1 (3), bits - 1 (5), the number of samples (36, 0 = not known)
    uint64_t tail = ((uint64_t)sampleRate << 44) | ((uint64_t)(channels - 1) << 41) | ((uint64_t)15 << 36);
    for (int i = 0; i < 8; i++) info[10 + i] = (uint8_t)(tail >> (56 - 8 * i));
    header_.insert(header_.end(), info, info + 34);
    return true;
}

size_t FlacEncoder::smallestWorkBufferBytes() const {
    size_t smallest = res_.capacity() * sizeof(int32_t);
    for (int c = 0; c < channels_; c++) {
        size_t bytes = sig_[c].capacity() * sizeof(int32_t);
        if (bytes < smallest) smallest = bytes;
    }
    return smallest;
}

int FlacEncoder::encode(const int16_t* pcm, int frames, std::vector<uint8_t>& out) {
    if (channels_ == 0 || pcm == nullptr || frames < 1 || frames > maxBlock_) return 0;
    const size_t start = out.size();
    int n = frames;
    int32_t* r = res_.data();

    // which subframes: for two channels the cheapest of independent, left/side, right/side and mid/side
    int assignment = 0;  // the value of the channel assignment field
    const int32_t* sub[2];
    int depth[2] = {16, 16};
    if (channels_ == 1) {
        for (int i = 0; i < n; i++) sig_[0][(size_t)i] = pcm[i];
        sub[0] = sig_[0].data();
        assignment = 0;
    } else {
        // the cost of each of the four signals, one after the other in the same buffer; then the two that are coded are made again
        int32_t* x = sig_[0].data();
        uint64_t cL, cR, cM, cS;
        makeSignal(pcm, n, 0, x);
        cL = estimateBits(x, n, 16);
        makeSignal(pcm, n, 1, x);
        cR = estimateBits(x, n, 16);
        makeSignal(pcm, n, 2, x);
        cM = estimateBits(x, n, 16);
        makeSignal(pcm, n, 3, x);
        cS = estimateBits(x, n, 17);
        uint64_t best = cL + cR;
        assignment = 1;
        int which[2] = {0, 1};
        if (cL + cS < best) {
            best = cL + cS;
            assignment = 8;
            which[1] = 3;
            depth[1] = 17;
        }
        if (cS + cR < best) {
            best = cS + cR;
            assignment = 9;
            which[0] = 3;
            which[1] = 1;
            depth[0] = 17;
            depth[1] = 16;
        }
        if (cM + cS < best) {
            best = cM + cS;
            assignment = 10;
            which[0] = 2;
            which[1] = 3;
            depth[0] = 16;
            depth[1] = 17;
        }
        for (int c = 0; c < 2; c++) {
            makeSignal(pcm, n, which[c], sig_[c].data());
            sub[c] = sig_[c].data();
        }
    }

    // the frame header: sync and the fixed block size flag, the sizes, the channels, the sample size (16 bit) and the number of the frame
    out.push_back(0xFF);
    out.push_back(0xF8);
    int sizeCode = n <= 256 ? 6 : 7;
    out.push_back((uint8_t)((sizeCode << 4) | 0));  // the rate is in STREAMINFO
    out.push_back((uint8_t)((assignment << 4) | (4 << 1)));
    putCodedNumber(out, frameNumber_++);
    if (sizeCode == 6) {
        out.push_back((uint8_t)(n - 1));
    } else {
        out.push_back((uint8_t)((n - 1) >> 8));
        out.push_back((uint8_t)(n - 1));
    }
    out.push_back(crc8(out.data() + start, out.size() - start));

    // the subframes, then the padding to a byte and the CRC of the frame
    {
        BitWriter w(out);
        for (int c = 0; c < channels_; c++) {
            Plan plan;
            planSubframe(sub[c], n, depth[c], r, plan);
            writeSubframe(w, sub[c], n, depth[c], r, plan);
        }
        w.align();
    }
    uint16_t c = crc16(out.data() + start, out.size() - start);
    out.push_back((uint8_t)(c >> 8));
    out.push_back((uint8_t)c);
    return (int)(out.size() - start);
}

}  // namespace sp
