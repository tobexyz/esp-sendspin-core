# esp-sendspin-core

The Sendspin protocol for small devices, in portable C++17 with no Arduino or ESP-IDF include: the encrypted connection (Noise), WebSocket, JSON, the clock of the server, and
the client session with the roles of a device. It is used by the ESP32 firmware of the sister projects:

- [esp-musicvisualizer](https://github.com/tobexyz/esp-musicvisualizer): the visualizer role on an LED strip.
- [esp-speaker](https://github.com/tobexyz/esp-speaker): the player (speaker) role.

> **Status.** The first state is a copy of `lib/sendspin_core` of esp-musicvisualizer (visualizer role only; the LED picture and the settings of the visualizer stay in that repository). Next: the roles become plug-ins and the player role is added; then esp-musicvisualizer switches to this library.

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
