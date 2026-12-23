#include "viz_analyzer.h"

#include <algorithm>
#include <cmath>
#include <cstring>

namespace sp {

namespace {

const double kOnsetRatio = 1.585;
const double kStrengthOneAt = 1.6;
const double kStrengthMaxAt = 7.6;
const double kOnsetFloor = 1.0e-6;
const int64_t kOnsetSpacingMicros = 80000;
const double kKOffsetDb = -0.691;

double aWeightingPower(double f) {
    if (f <= 0.0) return 0.0;
    double f2 = f * f;
    double c1 = 20.6 * 20.6, c2 = 107.7 * 107.7, c3 = 737.9 * 737.9, c4 = 12194.0 * 12194.0;
    double ra = c4 * f2 * f2 / ((f2 + c1) * sqrt((f2 + c2) * (f2 + c3)) * (f2 + c4));
    double gain = ra * pow(10.0, 2.0 / 20.0);  // +2.00 dB makes 0 dB at 1 kHz
    return gain * gain;
}

double scaleOf(const std::string& scale, double f) {
    if (scale == "mel") return 2595.0 * log10(1.0 + f / 700.0);
    if (scale == "log") return log10(std::max(f, 1.0));
    return f;
}

double inverseScaleOf(const std::string& scale, double s) {
    if (scale == "mel") return 700.0 * (pow(10.0, s / 2595.0) - 1.0);
    if (scale == "log") return pow(10.0, s);
    return s;
}

int fftSizeFor(int rate) {
    int bits = (int)lround(log(0.04 * rate) / log(2.0));
    if (bits < 6) bits = 6;
    return 1 << bits;
}

size_t align4(size_t n) { return (n + 3) & ~(size_t)3; }

}  // namespace

size_t VizAnalyzer::workBytes(int rate) {
    int n = fftSizeFor(rate < 8000 ? 8000 : rate);
    size_t floats = (size_t)n /*hann*/ + n / 2 /*cos*/ + n / 2 /*sin*/ + n /*re*/ + n /*im*/ + (n / 2 + 1) /*power*/ + (n / 2 + 1) /*a gain*/;
    return floats * sizeof(float) + align4((size_t)n * sizeof(uint16_t)) + align4((size_t)n * 2 * sizeof(int16_t)) + 16;
}

bool VizAnalyzer::init(int sampleRate, void* work, size_t workLen) {
    ready_ = false;
    if (sampleRate < 8000 || work == nullptr || workLen < workBytes(sampleRate)) return false;
    rate_ = sampleRate;
    fft_ = fftSizeFor(rate_);
    int n = fft_;
    uint8_t* p = (uint8_t*)work;
    // the floats first (the area is aligned for them), then the smaller types
    hann_ = (float*)p;   p += (size_t)n * 4;
    twCos_ = (float*)p;  p += (size_t)n / 2 * 4;
    twSin_ = (float*)p;  p += (size_t)n / 2 * 4;
    re_ = (float*)p;     p += (size_t)n * 4;
    im_ = (float*)p;     p += (size_t)n * 4;
    power_ = (float*)p;  p += ((size_t)n / 2 + 1) * 4;
    aGain_ = (float*)p;  p += ((size_t)n / 2 + 1) * 4;
    bitRev_ = (uint16_t*)p; p += align4((size_t)n * 2);
    ring_ = (int16_t*)p;

    double squares = 0;
    for (int i = 0; i < n; i++) {
        double w = 0.5 - 0.5 * cos(2 * M_PI * i / n);
        hann_[i] = (float)w;
        squares += w * w;
    }
    sumWindowSquares_ = squares;
    for (int i = 0; i < n / 2; i++) {
        twCos_[i] = (float)cos(2 * M_PI * i / n);
        twSin_[i] = (float)-sin(2 * M_PI * i / n);
    }
    int bits = 0;
    while ((1 << bits) < n) bits++;
    for (int i = 0; i < n; i++) {
        int r = 0;
        for (int b = 0; b < bits; b++)
            if (i & (1 << b)) r |= 1 << (bits - 1 - b);
        bitRev_[i] = (uint16_t)r;
    }
    for (int k = 0; k <= n / 2; k++) aGain_[k] = (float)aWeightingPower((double)k * rate_ / n);
    blockSamples_ = std::max(1, rate_ * kBlockMillis / 1000);

    // the K-weighting of BS.1770 for any sample rate: a high shelf and a high pass (the published 48 kHz values are the case at 48000 Hz)
    double f0 = 1681.974450955533, gain = 3.999843853973347, q = 0.7071752369554196;
    double k = tan(M_PI * f0 / rate_);
    double vh = pow(10.0, gain / 20.0);
    double vb = pow(vh, 0.4996667741545416);
    double a0 = 1.0 + k / q + k * k;
    shelf_[0] = (float)((vh + vb * k / q + k * k) / a0);
    shelf_[1] = (float)(2.0 * (k * k - vh) / a0);
    shelf_[2] = (float)((vh - vb * k / q + k * k) / a0);
    shelf_[3] = (float)(2.0 * (k * k - 1.0) / a0);
    shelf_[4] = (float)((1.0 - k / q + k * k) / a0);
    f0 = 38.13547087602444;
    q = 0.5003270373238773;
    k = tan(M_PI * f0 / rate_);
    a0 = 1.0 + k / q + k * k;
    highPass_[0] = 1.0f;
    highPass_[1] = -2.0f;
    highPass_[2] = 1.0f;
    highPass_[3] = (float)(2.0 * (k * k - 1.0) / a0);
    highPass_[4] = (float)((1.0 - k / q + k * k) / a0);
    ready_ = true;
    reset();
    return true;
}

void VizAnalyzer::reset() {
    total_ = 0;
    spectrumValid_ = false;
    blockSum_ = kBlockSum_ = 0;
    blockFill_ = 0;
    for (double& b : blocks_) b = 0;
    for (double& b : kBlocks_) b = 0;
    kBlockCount_ = 0;
    kBlockHead_ = 0;
    memset(state_, 0, sizeof(state_));
    if (ring_ != nullptr) memset(ring_, 0, (size_t)fft_ * 2 * sizeof(int16_t));
    lastPeakTotal_ = -((int64_t)1 << 40);
    peakOfFeed_ = 0;
}

float VizAnalyzer::kFilter(int ch, float x) {
    float* s = state_[ch];
    float y = shelf_[0] * x + s[0];
    s[0] = shelf_[1] * x - shelf_[3] * y + s[1];
    s[1] = shelf_[2] * x - shelf_[4] * y;
    float z = highPass_[0] * y + s[2];
    s[2] = highPass_[1] * y - highPass_[3] * z + s[3];
    s[3] = highPass_[2] * y - highPass_[4] * z;
    return z;
}

void VizAnalyzer::feed(int64_t timestampMicros, const int16_t* pcm, int frames) {
    peakOfFeed_ = 0;
    if (!ready_ || pcm == nullptr || frames <= 0) return;
    // single precision in the loop over the samples: the ESP32-S3 has no double precision unit (a double operation is about 50 times slower); a block of 20 ms is at most
    // 960 terms of at most 1, so the sums keep six digits
    const float scale = 1.0f / 32768.0f;
    // the place in the ring: one 64 bit division for the chunk, then counted up (a 64 bit division is a call of a function on the board, and it was made for every sample)
    size_t at = (size_t)(total_ % fft_);
    for (int i = 0; i < frames; i++) {
        int16_t li = pcm[2 * i], ri = pcm[2 * i + 1];
        float l = li * scale, r = ri * scale;
        ring_[2 * at] = li;
        ring_[2 * at + 1] = ri;
        if (++at == (size_t)fft_) at = 0;
        float kl = kFilter(0, l), kr = kFilter(1, r);
        total_++;
        blockSum_ += 0.5f * (l * l + r * r);
        kBlockSum_ += 0.5f * (kl * kl + kr * kr);
        if (++blockFill_ >= blockSamples_) {
            blockDone((double)blockSum_ / blockFill_, (double)kBlockSum_ / blockFill_);
            blockSum_ = kBlockSum_ = 0;
            blockFill_ = 0;
        }
    }
    endMicros_ = timestampMicros + (int64_t)frames * 1000000 / rate_;
    spectrumValid_ = false;
}

double VizAnalyzer::loudnessDb(int64_t windowMicros) {
    if (!ready_) return -200.0;
    int64_t blocksWanted = (windowMicros + kBlockMillis * 500) / (kBlockMillis * 1000);  // rounded to whole blocks
    int want = (int)std::max<int64_t>(1, std::min<int64_t>(kMaxLoudBlocks, blocksWanted));
    int have = std::min(want, kBlockCount_);
    if (have <= 0) return -200.0;
    double sum = 0;
    for (int i = 0; i < have; i++) sum += kBlocks_[(kBlockHead_ - 1 - i + kMaxLoudBlocks * 2) % kMaxLoudBlocks];
    double meanSquare = sum / want;  // audio before the start of the stream counts as silence
    return std::max(-200.0, 10.0 * log10(meanSquare + 1.0e-20) + kKOffsetDb);
}

void VizAnalyzer::transform() {
    if (spectrumValid_ || !ready_) return;
    const int n = fft_;
    // the last n samples, windowed; the left channel in the real part and the right one in the imaginary part: one transform for both
    const int64_t first = total_ - n;                       // the number of the oldest sample of the window (negative: the stream is younger than the window, the older part is silence)
    const int silent = first < 0 ? (int)(-first) : 0;
    size_t at = first >= 0 ? (size_t)(first % n) : 0;       // one division for the window, then counted up
    for (int i = 0; i < n; i++) {
        float l = 0, r = 0;
        if (i >= silent) {
            l = ring_[2 * at] * (1.0f / 32768.0f);
            r = ring_[2 * at + 1] * (1.0f / 32768.0f);
            if (++at == (size_t)n) at = 0;
        }
        float w = hann_[i];
        int j = bitRev_[i];
        re_[j] = l * w;
        im_[j] = r * w;
    }
    for (int size = 2; size <= n; size <<= 1) {
        int half = size >> 1, step = n / size;
        for (int start = 0; start < n; start += size) {
            for (int k = 0; k < half; k++) {
                float wr = twCos_[k * step], wi = twSin_[k * step];
                int a = start + k, b = a + half;
                float tr = re_[b] * wr - im_[b] * wi;
                float ti = re_[b] * wi + im_[b] * wr;
                re_[b] = re_[a] - tr;
                im_[b] = im_[a] - ti;
                re_[a] += tr;
                im_[a] += ti;
            }
        }
    }
    float norm = (float)(1.0 / ((double)n * sumWindowSquares_));
    int half = n / 2;
    for (int k = 0; k <= half; k++) {
        int m = (n - k) % n;
        // the spectra of the two channels from the transform of left + j * right
        float lr = 0.5f * (re_[k] + re_[m]), li = 0.5f * (im_[k] - im_[m]);
        float rr = 0.5f * (im_[k] + im_[m]), ri = -0.5f * (re_[k] - re_[m]);
        float mean = 0.5f * (lr * lr + li * li + rr * rr + ri * ri);
        power_[k] = mean * norm * (k == 0 || k == half ? 1.0f : 2.0f);
    }
    spectrumValid_ = true;
}

int VizAnalyzer::level(double db) {
    if (std::isnan(db) || db <= -60.0) return 0;
    if (db >= 0.0) return 65535;
    return (int)lround((db + 60.0) / 60.0 * 65535.0);
}

VizAnalyzer::FPeak VizAnalyzer::fPeak() {
    FPeak none;
    if (!ready_) return none;
    transform();
    int half = fft_ / 2;
    int best = -1;
    float bestPower = 0;
    for (int k = 1; k < half; k++) {
        float weighted = power_[k] * aGain_[k];
        if (weighted > bestPower) {
            bestPower = weighted;
            best = k;
        }
    }
    if (best < 0) return none;
    double around = bestPower;
    if (best - 1 >= 1) around += (double)power_[best - 1] * aGain_[best - 1];
    around += (double)power_[best + 1] * aGain_[best + 1];
    int lvl = level(10.0 * log10(around));
    if (lvl == 0) return none;
    double delta = 0;
    if (best - 1 >= 1) {
        double a = log((double)power_[best - 1] * aGain_[best - 1] + 1.0e-30);
        double b = log(bestPower + 1.0e-30);
        double c = log((double)power_[best + 1] * aGain_[best + 1] + 1.0e-30);
        double den = a - 2.0 * b + c;
        if (den < 0) delta = std::max(-0.5, std::min(0.5, 0.5 * (a - c) / den));
    }
    int freq = (int)lround((best + delta) * rate_ / fft_);
    FPeak out;
    out.frequency = std::max(1, std::min(65535, freq));
    out.level = lvl;
    return out;
}

void VizAnalyzer::spectrum(int bins, const std::string& scale, int fMinIn, int fMax, std::vector<uint16_t>& out) {
    out.assign(bins > 0 ? (size_t)bins : 0, 0);
    if (!ready_ || bins <= 0) return;
    transform();
    double nyquist = rate_ / 2.0;
    double fMin = scale == "log" ? std::max(fMinIn, 1) : fMinIn;
    double lo = scaleOf(scale, fMin), hi = scaleOf(scale, fMax);
    if (!(hi > lo)) return;
    double spacing = (double)rate_ / fft_;
    int half = fft_ / 2;
    EdgeKey key;
    key.bins = bins;
    key.scale = scale;
    key.fMin = fMinIn;
    key.fMax = fMax;
    if (!(key == edgeKey_) || edges_.size() != (size_t)bins + 1) {
        edges_.resize((size_t)bins + 1);
        edges_[0] = inverseScaleOf(scale, lo);
        for (int i = 0; i < bins; i++) edges_[(size_t)i + 1] = inverseScaleOf(scale, lo + (i + 1) * (hi - lo) / bins);
        edgeKey_ = key;
    }
    for (int i = 0; i < bins; i++) {
        double from = edges_[(size_t)i], to = edges_[(size_t)i + 1];
        if (from >= nyquist) continue;  // entirely above what the audio holds
        to = std::min(to, nyquist);
        // the loop over the transform bins in single precision (see feed): up to a thousand bins in all, for every frame
        float sum = 0;
        int kFrom = std::max(0, (int)floor(from / spacing - 0.5));
        int kTo = std::min(half, (int)ceil(to / spacing + 0.5));
        const float spacingF = (float)spacing, nyquistF = (float)nyquist, fromF = (float)from, toF = (float)to;
        for (int k = kFrom; k <= kTo; k++) {
            float binLo = std::max(0.0f, ((float)k - 0.5f) * spacingF);
            float binHi = std::min(nyquistF, ((float)k + 0.5f) * spacingF);
            float width = binHi - binLo;
            if (width <= 0) continue;
            float overlap = std::min(binHi, toF) - std::max(binLo, fromF);
            if (overlap > 0) sum += power_[k] * (overlap / width);
        }
        // one logarithm in single precision per bin (the one in double precision costs several microseconds on the board, a thousand of them per frame)
        out[(size_t)i] = sum <= 0 ? 0 : (uint16_t)level((double)(10.0f * log10f(sum)));
    }
}

int VizAnalyzer::strengthOf(double ratio) {
    if (std::isnan(ratio) || ratio < kOnsetRatio) return 0;
    double s = 1.0 + (ratio - kStrengthOneAt) / (kStrengthMaxAt - kStrengthOneAt) * 254.0;
    return (int)std::max(1L, std::min(255L, lround(s)));
}

void VizAnalyzer::blockDone(double energy, double kPower) {
    kBlocks_[kBlockHead_] = kPower;
    kBlockHead_ = (kBlockHead_ + 1) % kMaxLoudBlocks;
    if (kBlockCount_ < kMaxLoudBlocks) kBlockCount_++;
    for (int i = kOnsetBlocks - 1; i > 0; i--) blocks_[i] = blocks_[i - 1];
    blocks_[0] = energy;
    double window = 0.5 * (blocks_[0] + blocks_[1]);  // 40 ms
    if (window < kOnsetFloor) return;
    double before = 0;
    for (int i = 2; i < kOnsetBlocks; i++) before += blocks_[i];
    before /= kOnsetBlocks - 2;  // the average of the 300 ms before
    int strength = strengthOf(window / std::max(before, 1.0e-12));
    if (strength == 0) return;
    if ((int64_t)(total_ - lastPeakTotal_) * 1000000 / rate_ < kOnsetSpacingMicros) return;  // within about 80 ms of the previous one
    lastPeakTotal_ = total_;
    peakOfFeed_ = std::max(peakOfFeed_, strength);
}

}  // namespace sp
