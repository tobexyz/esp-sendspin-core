#!/usr/bin/env python3
"""Makes test/flac_vectors.inc: FLAC streams made by ffmpeg (the reference encoder side) and the CRC-32 and the length of what ffmpeg decodes from them
(the reference decoder side). The test decodes the same bytes with sp::FlacDecoder and must get the same samples. ffmpeg is needed to run this; the output is
committed, so the tests do not need it.   python3 test/gen_flac_vectors.py"""
import math, os, random, struct, subprocess, sys, tempfile, wave, zlib

def signal(rate, channels, seconds_blocks, seed):
    rnd = random.Random(seed)
    n = seconds_blocks
    out = []
    for i in range(n):
        t = i / rate
        seg = (i * 8) // n
        if seg == 0:   # a tone with harmonics
            v = [int(9000 * math.sin(2 * math.pi * 440 * t) + 3000 * math.sin(2 * math.pi * 1320 * t)),
                 int(8000 * math.sin(2 * math.pi * 440 * t + 0.4) + 2500 * math.sin(2 * math.pi * 990 * t))]
        elif seg == 1:  # noise
            v = [rnd.randint(-20000, 20000), rnd.randint(-20000, 20000)]
        elif seg == 2:  # silence
            v = [0, 0]
        elif seg == 3:  # left only
            v = [int(12000 * math.sin(2 * math.pi * 220 * t)), 0]
        elif seg == 4:  # the same on both
            x = int(10000 * math.sin(2 * math.pi * 660 * t) + rnd.randint(-300, 300)); v = [x, x]
        elif seg == 5:  # a square wave near the clipping
            x = 32767 if (i // 50) % 2 == 0 else -32768; v = [x, -x - 1 if x > 0 else 32767]
        elif seg == 6:  # a sweep
            f = 100 + 8000 * (i / n); v = [int(15000 * math.sin(2 * math.pi * f * t)), int(15000 * math.cos(2 * math.pi * f * t))]
        else:          # quiet noise (small residuals)
            v = [rnd.randint(-8, 8), rnd.randint(-8, 8)]
        out.extend(max(-32768, min(32767, s)) for s in v[:channels] if True) if channels == 2 else out.append(max(-32768, min(32767, v[0])))
    return out

def make(name, rate, channels, frames, extra, seed=1):
    samples = signal(rate, channels, frames, seed)
    with tempfile.TemporaryDirectory() as d:
        wav = os.path.join(d, "in.wav"); flac = os.path.join(d, "out.flac"); raw = os.path.join(d, "dec.raw")
        with wave.open(wav, "wb") as w:
            w.setnchannels(channels); w.setsampwidth(2); w.setframerate(rate)
            w.writeframes(struct.pack("<%dh" % len(samples), *samples))
        subprocess.check_call(["ffmpeg", "-v", "error", "-y", "-i", wav, "-c:a", "flac"] + extra + [flac])
        subprocess.check_call(["ffmpeg", "-v", "error", "-y", "-i", flac, "-f", "s16le", "-c:a", "pcm_s16le", raw])
        data = open(flac, "rb").read()
        pcm = open(raw, "rb").read()
        assert pcm == struct.pack("<%dh" % len(samples), *samples), "ffmpeg does not give the input back: " + name
    # the header: "fLaC" and the STREAMINFO block; then the metadata blocks are skipped to the first frame
    pos = 4; last = False
    while not last:
        h = data[pos]; last = bool(h & 0x80); ln = (data[pos + 1] << 16) | (data[pos + 2] << 8) | data[pos + 3]; pos += 4 + ln
    header = data[:8 + 34]
    header = header[:4] + bytes([0x80 | 0]) + header[5:]  # STREAMINFO as the last block
    return name, header, data[pos:], len(samples) // channels, zlib.crc32(pcm) & 0xFFFFFFFF, channels, rate

def c_array(b):
    return ",".join(str(x) for x in b)

cases = [
    make("level0_44100_stereo", 44100, 2, 9500, ["-compression_level", "0"]),
    make("level5_44100_stereo", 44100, 2, 9500, ["-compression_level", "5"]),
    make("level8_48000_stereo", 48000, 2, 9500, ["-compression_level", "8"]),
    make("level12_48000_stereo", 48000, 2, 9500, ["-compression_level", "12", "-lpc_type", "cholesky"]),
    make("block960_48000", 48000, 2, 9500, ["-frame_size", "960", "-compression_level", "5"]),
    make("block4608_44100", 44100, 2, 9500, ["-frame_size", "4608", "-compression_level", "6"]),
    make("mono_48000", 48000, 1, 6000, ["-compression_level", "5"]),
    make("midside_48000", 48000, 2, 6000, ["-ch_mode", "mid_side", "-compression_level", "5"]),
    make("leftside_48000", 48000, 2, 6000, ["-ch_mode", "left_side", "-compression_level", "5"]),
    make("rightside_48000", 48000, 2, 6000, ["-ch_mode", "right_side", "-compression_level", "5"]),
    make("independent_48000", 48000, 2, 6000, ["-ch_mode", "indep", "-compression_level", "5"]),
]
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "flac_vectors.inc"), "w") as f:
    f.write("// Made by gen_flac_vectors.py (ffmpeg): a FLAC stream, and the CRC-32 and the frame count of what ffmpeg decodes from it. Do not edit.\n")
    for name, header, frames, n, crc, ch, rate in cases:
        f.write("static const uint8_t kHeader_%s[] = {%s};\n" % (name, c_array(header)))
        f.write("static const uint8_t kFrames_%s[] = {%s};\n" % (name, c_array(frames)))
    f.write("struct FlacVector { const char* name; const uint8_t* header; size_t headerLen; const uint8_t* frames; size_t framesLen; int sampleFrames; uint32_t crc; int channels; int rate; };\n")
    f.write("static const FlacVector kFlacVectors[] = {\n")
    for name, header, frames, n, crc, ch, rate in cases:
        f.write("    {\"%s\", kHeader_%s, sizeof(kHeader_%s), kFrames_%s, sizeof(kFrames_%s), %d, 0x%08XU, %d, %d},\n" % (name, name, name, name, name, n, crc, ch, rate))
    f.write("};\n")
print("ok", [(c[0], len(c[2])) for c in cases])
