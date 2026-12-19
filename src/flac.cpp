#include "flac.h"

#include <cstring>

namespace sp {

namespace {

uint8_t gCrc8[256];
uint16_t gCrc16[256];
bool gTables = false;

void makeTables() {
    if (gTables) return;
    for (int i = 0; i < 256; i++) {
        uint8_t c8 = (uint8_t)i;
        uint16_t c16 = (uint16_t)(i << 8);
        for (int b = 0; b < 8; b++) {
            c8 = (c8 & 0x80) ? (uint8_t)((c8 << 1) ^ 0x07) : (uint8_t)(c8 << 1);
            c16 = (c16 & 0x8000) ? (uint16_t)((c16 << 1) ^ 0x8005) : (uint16_t)(c16 << 1);
        }
        gCrc8[i] = c8;
        gCrc16[i] = c16;
    }
    gTables = true;
}

uint8_t crc8(const uint8_t* d, size_t n) {
    uint8_t c = 0;
    for (size_t i = 0; i < n; i++) c = gCrc8[c ^ d[i]];
    return c;
}

uint16_t crc16(const uint8_t* d, size_t n) {
    uint16_t c = 0;
    for (size_t i = 0; i < n; i++) c = (uint16_t)((c << 8) ^ gCrc16[(c >> 8) ^ d[i]]);
    return c;
}

/// Reads bits, most significant first. A read beyond the end sets the error flag and gives 0.
class Bits {
public:
    Bits(const uint8_t* data, size_t len) : p_(data), len_(len), pos_(0), err_(false) {}

    bool error() const { return err_; }
    size_t bitPos() const { return pos_; }
    size_t bytePos() const { return pos_ >> 3; }
    bool aligned() const { return (pos_ & 7) == 0; }
    void align() { pos_ = (pos_ + 7) & ~(size_t)7; }

    uint32_t read(unsigned n) {
        uint64_t v = 0;
        while (n > 0) {
            size_t byte = pos_ >> 3;
            if (byte >= len_) {
                err_ = true;
                return 0;
            }
            unsigned off = (unsigned)(pos_ & 7);
            unsigned take = 8 - off < n ? 8 - off : n;
            v = (v << take) | ((p_[byte] >> (8 - off - take)) & ((1u << take) - 1));
            pos_ += take;
            n -= take;
        }
        return (uint32_t)v;
    }

    int32_t readSigned(unsigned n) {
        if (n == 0) return 0;
        uint32_t v = read(n);
        if (n < 32 && (v & (1u << (n - 1)))) return (int32_t)(v | (~0u << n));
        return (int32_t)v;
    }

    /// Zero bits before the next one bit (which is consumed).
    uint32_t unary() {
        uint32_t q = 0;
        for (;;) {
            size_t byte = pos_ >> 3;
            if (byte >= len_) {
                err_ = true;
                return 0;
            }
            unsigned off = (unsigned)(pos_ & 7);
            uint8_t b = (uint8_t)(p_[byte] & (0xFFu >> off));
            if (b == 0) {
                q += 8 - off;
                pos_ += 8 - off;
                if (q > (1u << 24)) {
                    err_ = true;
                    return 0;
                }
                continue;
            }
            unsigned zeros = (unsigned)__builtin_clz((unsigned)b) - 24 - off;
            q += zeros;
            pos_ += zeros + 1;
            return q;
        }
    }

private:
    const uint8_t* p_;
    size_t len_;
    size_t pos_;
    bool err_;
};

/// The number of the frame or sample in the header: UTF-8 like, up to 7 bytes. Only its structure is checked.
bool skipCodedNumber(Bits& b) {
    uint32_t first = b.read(8);
    int extra;
    if ((first & 0x80) == 0) extra = 0;
    else if ((first & 0xE0) == 0xC0) extra = 1;
    else if ((first & 0xF0) == 0xE0) extra = 2;
    else if ((first & 0xF8) == 0xF0) extra = 3;
    else if ((first & 0xFC) == 0xF8) extra = 4;
    else if ((first & 0xFE) == 0xFC) extra = 5;
    else if (first == 0xFE) extra = 6;
    else return false;
    for (int i = 0; i < extra; i++) {
        if ((b.read(8) & 0xC0) != 0x80) return false;
    }
    return !b.error();
}

int32_t clamp16(int32_t v) { return v > 32767 ? 32767 : v < -32768 ? -32768 : v; }

/// A sample of {@code bits} bits as 16 bit: a deeper one is rounded (and clamped), a shallower one is shifted up.
int32_t to16(int32_t v, int bits) {
    if (bits == 16) return clamp16(v);
    if (bits < 16) return clamp16(v * (1 << (16 - bits)));
    int shift = bits - 16;
    return clamp16((v + (1 << (shift - 1))) >> shift);
}

}  // namespace

bool FlacDecoder::init(const uint8_t* h, size_t len) {
    makeTables();
    ready_ = false;
    if (len < 42 || memcmp(h, "fLaC", 4) != 0) return fail("the codec header does not start with fLaC");
    if ((h[4] & 0x7F) != 0 || ((h[5] << 16) | (h[6] << 8) | h[7]) != 34) return fail("the first block of the codec header is not STREAMINFO");
    Bits b(h + 8, 34);
    Info i;
    i.minBlockSize = (int)b.read(16);
    i.maxBlockSize = (int)b.read(16);
    b.read(24);
    b.read(24);
    i.sampleRate = (int)b.read(20);
    i.channels = (int)b.read(3) + 1;
    i.bitsPerSample = (int)b.read(5) + 1;
    if (i.sampleRate == 0) return fail("sample rate 0");
    if (convertDepth_ ? (i.bitsPerSample < 8 || i.bitsPerSample > 24) : i.bitsPerSample != 16) {
        return fail(convertDepth_ ? "only 8 to 24 bit FLAC is taken" : "only 16 bit FLAC is taken");
    }
    if (i.channels > 2) return fail("only one or two channels are taken");
    if (i.minBlockSize < 16 || i.maxBlockSize < i.minBlockSize) return fail("block sizes of the stream are not valid");
    if (i.maxBlockSize > kMaxBlockSize) return fail("the blocks of the stream are larger than 8192");
    info_ = i;
    for (int c = 0; c < 2; c++) channel_[c].assign((size_t)i.maxBlockSize, 0);
    ready_ = true;
    error_.clear();
    return true;
}

int FlacDecoder::decode(const uint8_t* data, size_t len, std::vector<int16_t>& out) {
    if (!ready_) {
        fail("no codec header");
        return -1;
    }
    size_t before = out.size();
    size_t pos = 0;
    int total = 0;
    while (pos < len) {
        size_t used = 0;
        int frames = 0;
        if (!decodeFrame(data + pos, len - pos, used, out, frames)) {
            out.resize(before);
            return -1;
        }
        pos += used;
        total += frames;
    }
    if (total == 0) {
        fail("no frame");
        return -1;
    }
    return total;
}

bool FlacDecoder::decodeFrame(const uint8_t* data, size_t len, size_t& used, std::vector<int16_t>& out, int& frames) {
    Bits b(data, len);
    // the header
    uint32_t sync = b.read(16);
    if ((sync >> 2) != 0x3FFE || (sync & 2) != 0) return fail("no frame sync");
    unsigned blockCode = b.read(4), rateCode = b.read(4), assign = b.read(4), sizeCode = b.read(3);
    if (b.read(1) != 0) return fail("reserved bit set in the frame header");
    if (!skipCodedNumber(b)) return fail("bad frame number");
    int blockSize;
    if (blockCode == 0) return fail("reserved block size");
    else if (blockCode == 1) blockSize = 192;
    else if (blockCode <= 5) blockSize = 576 << (blockCode - 2);
    else if (blockCode == 6) blockSize = (int)b.read(8) + 1;
    else if (blockCode == 7) blockSize = (int)b.read(16) + 1;
    else blockSize = 256 << (blockCode - 8);
    int rate;
    static const int rates[] = {0, 88200, 176400, 192000, 8000, 16000, 22050, 24000, 32000, 44100, 48000, 96000};
    if (rateCode == 0) rate = info_.sampleRate;
    else if (rateCode <= 11) rate = rates[rateCode];
    else if (rateCode == 12) rate = (int)b.read(8) * 1000;
    else if (rateCode == 13) rate = (int)b.read(16);
    else if (rateCode == 14) rate = (int)b.read(16) * 10;
    else return fail("invalid sample rate code");
    size_t headerEnd = b.bytePos();
    uint32_t headerCrc = b.read(8);
    if (b.error()) return fail("the frame is cut off");
    if (crc8(data, headerEnd) != headerCrc) return fail("frame header CRC");
    if (rate != info_.sampleRate) return fail("the sample rate changed in the stream");
    int bps;
    switch (sizeCode) {
        case 0: bps = info_.bitsPerSample; break;
        case 1: bps = 8; break;
        case 2: bps = 12; break;
        case 4: bps = 16; break;
        case 5: bps = 20; break;
        case 6: bps = 24; break;
        default: return fail("the sample size is not one this decoder takes");
    }
    if (convertDepth_ ? bps != info_.bitsPerSample : bps != 16) return fail(convertDepth_ ? "the sample size changed in the stream" : "the sample size is not 16 bit");
    int channels;
    if (assign <= 7) channels = (int)assign + 1;
    else if (assign <= 10) channels = 2;
    else return fail("reserved channel assignment");
    if (channels != info_.channels) return fail("the number of channels changed in the stream");
    if (blockSize > info_.maxBlockSize) return fail("a block is larger than the stream says");

    // the subframes
    for (int ch = 0; ch < channels; ch++) {
        int depth = bps;
        if ((assign == 8 && ch == 1) || (assign == 9 && ch == 0) || (assign == 10 && ch == 1)) depth++;
        int32_t* s = channel_[ch].data();
        if (b.read(1) != 0) return fail("subframe padding bit set");
        unsigned type = b.read(6);
        int wasted = 0;
        if (b.read(1)) {
            wasted = (int)b.unary() + 1;
            if (wasted >= depth) return fail("wasted bits");
        }
        depth -= wasted;
        if (type == 0) {
            int32_t v = b.readSigned((unsigned)depth);
            for (int i = 0; i < blockSize; i++) s[i] = v;
        } else if (type == 1) {
            for (int i = 0; i < blockSize; i++) s[i] = b.readSigned((unsigned)depth);
        } else if ((type >= 8 && type <= 12) || type >= 32) {
            bool lpc = type >= 32;
            int order = lpc ? (int)(type & 31) + 1 : (int)type - 8;
            if (order > blockSize) return fail("predictor order larger than the block");
            for (int i = 0; i < order; i++) s[i] = b.readSigned((unsigned)depth);
            int32_t coef[32];
            int shift = 0;
            if (lpc) {
                unsigned precision = b.read(4) + 1;
                if (precision == 16) return fail("invalid coefficient precision");
                int sh = b.readSigned(5);
                if (sh < 0) return fail("negative LPC shift");
                shift = sh;
                for (int i = 0; i < order; i++) coef[i] = b.readSigned(precision);
            }
            // the residual
            unsigned method = b.read(2);
            if (method > 1) return fail("reserved residual coding method");
            unsigned paramBits = method ? 5 : 4;
            uint32_t escape = method ? 31 : 15;
            unsigned partOrder = b.read(4);
            if (blockSize % (1 << partOrder) != 0) return fail("block size not divisible by the partitions");
            int perPart = blockSize >> partOrder;
            if (perPart < order) return fail("partition smaller than the predictor order");
            int idx = order;
            for (int part = 0; part < (1 << partOrder); part++) {
                int n = part == 0 ? perPart - order : perPart;
                uint32_t param = b.read(paramBits);
                if (param == escape) {
                    unsigned bits = b.read(5);
                    for (int i = 0; i < n; i++) s[idx++] = b.readSigned(bits);
                } else {
                    for (int i = 0; i < n; i++) {
                        uint32_t q = b.unary();
                        uint64_t u = ((uint64_t)q << param) | (param ? b.read(param) : 0);
                        if (u > 0xFFFFFFFFull) return fail("residual out of range");
                        uint32_t v = (uint32_t)u;
                        s[idx++] = (int32_t)(v >> 1) ^ -(int32_t)(v & 1);
                    }
                }
                if (b.error()) return fail("the frame is cut off");
            }
            // the prediction, in place (the residual is in s)
            if (lpc) {
                for (int i = order; i < blockSize; i++) {
                    int64_t sum = 0;
                    for (int j = 0; j < order; j++) sum += (int64_t)coef[j] * s[i - 1 - j];
                    s[i] = (int32_t)(s[i] + (sum >> shift));
                }
            } else {
                for (int i = order; i < blockSize; i++) {
                    int64_t p;
                    switch (order) {
                        case 0: p = 0; break;
                        case 1: p = s[i - 1]; break;
                        case 2: p = 2 * (int64_t)s[i - 1] - s[i - 2]; break;
                        case 3: p = 3 * (int64_t)s[i - 1] - 3 * (int64_t)s[i - 2] + s[i - 3]; break;
                        default: p = 4 * (int64_t)s[i - 1] - 6 * (int64_t)s[i - 2] + 4 * (int64_t)s[i - 3] - s[i - 4]; break;
                    }
                    s[i] = (int32_t)(s[i] + p);
                }
            }
        } else {
            return fail("reserved subframe type");
        }
        if (b.error()) return fail("the frame is cut off");
        if (wasted > 0) {
            for (int i = 0; i < blockSize; i++) s[i] = (int32_t)((uint32_t)s[i] << wasted);
        }
    }
    b.align();
    size_t crcPos = b.bytePos();
    uint32_t frameCrc = b.read(16);
    if (b.error()) return fail("the frame is cut off");
    if (crc16(data, crcPos) != frameCrc) return fail("frame CRC");

    // the channels
    int32_t* l = channel_[0].data();
    int32_t* r = channel_[1].data();
    if (channels == 2) {
        if (assign == 8) {  // left, side
            for (int i = 0; i < blockSize; i++) r[i] = l[i] - r[i];
        } else if (assign == 9) {  // side, right
            for (int i = 0; i < blockSize; i++) l[i] = l[i] + r[i];
        } else if (assign == 10) {  // mid, side
            for (int i = 0; i < blockSize; i++) {
                int32_t side = r[i];
                int32_t mid = (int32_t)(((uint32_t)l[i] << 1) | ((uint32_t)side & 1));
                l[i] = (mid + side) >> 1;
                r[i] = (mid - side) >> 1;
            }
        }
    }
    size_t base = out.size();
    out.resize(base + (size_t)blockSize * (size_t)channels);
    int16_t* o = out.data() + base;
    if (channels == 2) {
        for (int i = 0; i < blockSize; i++) {
            o[2 * i] = (int16_t)to16(l[i], bps);
            o[2 * i + 1] = (int16_t)to16(r[i], bps);
        }
    } else {
        for (int i = 0; i < blockSize; i++) o[i] = (int16_t)to16(l[i], bps);
    }
    used = crcPos + 2;
    frames = blockSize;
    return true;
}

}  // namespace sp
