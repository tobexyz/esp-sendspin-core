# esp-sendspin-core

*An ESP core library for Sendspin.* The client side of the Sendspin protocol for small devices (and, on the branch `feat/server-role`, the server side of a connection to a player), in portable C++17 with no Arduino or ESP-IDF include: the encrypted connection (Noise), WebSocket, JSON, the clock of the server, and
the client session with the roles of a device. It is used by the ESP32 firmware of the sister projects:

- [esp-musicvisualizer](https://github.com/tobexyz/esp-musicvisualizer): the visualizer role on an LED strip.
- [esp-speaker](https://github.com/tobexyz/esp-speaker): the player (speaker) role.

> **Status.** On `feat/pairing` (on top of `feat/server-role`): **pairing** (the Pairing PSK method with the pairing token, long-term PSK records, the re-handshake, `server/unpair`, unpaired access with operator approval on the server side), both cipher suites (ChaChaPoly and AES-GCM, tested against the `noiseprotocol` package in both roles) and `server/error` for init failures. Code pairing (CPace) is not there yet; spec: `.claude/specs/2026-12-19-pairing/`.
>
> Fuzz tests (`test/test_fuzz.cpp`: JSON, WebSocket frames, the FLAC decoder and the encoder against it, the parsers of the roles, the analysis of the visualizer and its frames, the server session with every role on, the client session against a hostile server) run seeded rounds with the normal tests; `cmake -DSANITIZE=ON` builds with AddressSanitizer and UBSan, `FUZZ_ROUNDS=50` makes the rounds longer. A failure prints its seed.
>
> On `feat/flac-encoder`: a **FLAC encoder** (`sp::FlacEncoder`, the counterpart of the decoder: 16 bit, mono or stereo, one frame per chunk, fixed predictors, Rice partitions, the best of four channel codings). Tested by a round trip through the decoder and, with `tools/flac_encode_cli`, by ffmpeg (`ffmpeg -i out.flac -f s16le - | cmp - in.raw`).
>
> On `feat/server-role`: the Noise initiator and `ServerSession` (the server's end of one connection to a player: the handshake, the hello, the activation, the clock, the stream, the commands), tested against the client session. The session with the roles as plug-ins, the visualizer role, the player role with the sync controller, and a FLAC decoder. Both sister projects use it from the `main` branch.

## License

GNU General Public License version 3 (see `LICENSE`).

## Use

PlatformIO: `lib_deps = https://github.com/tobexyz/esp-sendspin-core.git#<tag>`.

## Tests

```
pip install noiseprotocol cryptography    # the references of the interoperability test (optional)
cmake -S . -B build && cmake --build build && ctest --test-dir build --output-on-failure
```

The crypto is tested against the RFC vectors (`test/gen_vectors.py` makes `test/vectors.inc` with Python's `cryptography`), the Noise handshake against the `noiseprotocol` package
(`tools/noise_interop.py`), the rest with a fake server (`test/fake_server.h`).

## Trademarks

Sendspin is a trademark of the Open Home Foundation. This project is independent: it is not affiliated with, endorsed by or certified by the Open Home Foundation. It implements the open
Sendspin protocol and names it to say what it is compatible with (see the [trademark policy](https://github.com/Sendspin/spec/blob/main/TRADEMARKS.md)); the identifiers of the protocol such as the
mDNS type `_sendspin._tcp` are part of the protocol. The library contains no third-party code (the cryptography, the FLAC decoder and the rest are written for it, and checked against independent implementations in the tests; ffmpeg made test data and checks the output of the FLAC encoder). All other names are the property of their owners.
