// Encodes raw 16 bit little endian PCM (stdin) to a .flac file (stdout) with sp::FlacEncoder, to check its output with other decoders:
//   flac_encode_cli RATE CHANNELS BLOCK < in.raw > out.flac
//   ffmpeg -i out.flac -f s16le - | cmp - in.raw
#include <cstdio>
#include <cstdlib>
#include <vector>

#include "flac_encoder.h"

int main(int argc, char** argv) {
    if (argc != 4) {
        fprintf(stderr, "usage: %s RATE CHANNELS BLOCK < in.raw > out.flac\n", argv[0]);
        return 2;
    }
    int rate = atoi(argv[1]), ch = atoi(argv[2]), block = atoi(argv[3]);
    sp::FlacEncoder enc;
    if (!enc.init(rate, ch, block)) {
        fprintf(stderr, "these parameters are not taken\n");
        return 2;
    }
    fwrite(enc.header().data(), 1, enc.header().size(), stdout);
    std::vector<int16_t> buf((size_t)block * ch);
    std::vector<uint8_t> out;
    for (;;) {
        size_t got = fread(buf.data(), sizeof(int16_t) * ch, (size_t)block, stdin);
        if (got == 0) break;
        out.clear();
        if (enc.encode(buf.data(), (int)got, out) == 0) return 1;
        fwrite(out.data(), 1, out.size(), stdout);
    }
    return 0;
}
