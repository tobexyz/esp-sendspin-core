# esp-sendspin-core

*An ESP core library for Sendspin.* The Sendspin protocol for small devices, both ends of a connection, in portable C++17 with no Arduino or ESP-IDF include: the encrypted connection (Noise
`KKpsk2`, both cipher suites), WebSocket, JSON, the clock, the client session with the roles of a device, and the server session with the roles it serves. It is used by the ESP32 firmware of the
sister projects (through [esp-sendspin-device](https://github.com/tobexyz/esp-sendspin-device) and [esp-device-kit](https://github.com/tobexyz/esp-device-kit)):

- [esp-speaker](https://github.com/tobexyz/esp-speaker): the player (speaker) role.
- [esp-musicvisualizer](https://github.com/tobexyz/esp-musicvisualizer): the visualizer role on an LED strip.
- [esp-multiroom-server](https://github.com/tobexyz/esp-multiroom-server): a server that takes a stream from the network and plays it on the players.

> **Status.** The last tag is `v1.1.0` (the client side). The server side and everything below are on the branch `feat/visualizer-server`, which contains `main` and is 9 commits ahead of `v1.1.0`;
> the firmware projects pin it by commit until the owner has tried it on the boards and tags it. **Nothing of the list below has been heard on a board yet** except where the sister projects say so.
>
> - **Client session** (`Session`) with the roles as plug-ins: player (`role_player`, the sync controller `sync`, a FLAC decoder `flac`), visualizer (`role_visualizer`), metadata, and the custom group role.
> - **Server session** (`ServerSession`): the Noise initiator and responder, the hello, activation, the clock, the stream, the commands; it serves the player role (PCM and FLAC, the codec follows the
>   player's own list), the visualizer role (`VizAnalyzer`, `VizFeed`), the metadata role and the `_yaacc_group@v1` role (group manager, see
>   [yaacc-roles-for-sendspin](https://github.com/tobexyz/yaacc-roles-for-sendspin)).
> - **FLAC encoder** (`FlacEncoder`: 16 bit, mono or stereo, one frame per chunk, fixed predictors, Rice partitions, the best of four channel codings), tested by a round trip through the decoder and by
>   ffmpeg (`tools/flac_encode_cli`).
> - **Pairing**: the Pairing PSK method (token, long-term PSK records, the re-handshake, `server/unpair`, unpaired access with operator approval) and **code pairing** (CPace-X25519-SHA512, dynamic and
>   static code; tested against the vectors of the draft).
> - **Tests**: 403, among them fuzz tests (`test/test_fuzz.cpp`: JSON, WebSocket frames, the FLAC decoder and the encoder against it, the parsers of the roles, the analysis of the visualizer and its
>   frames, the server session with every role on, the client session against a hostile server). They run seeded rounds with the normal tests; `cmake -DSANITIZE=ON` builds with AddressSanitizer and
>   UBSan, `FUZZ_ROUNDS=50` makes the rounds longer. A failure prints its seed.
> - Not there: Opus, a tempo tracker for the visualizer's `beat`, a player endpoint on the server side.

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
