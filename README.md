# esp-sendspin-core

The Sendspin protocol for small devices, in portable C++17 with no Arduino or ESP-IDF include: the encrypted connection (Noise), WebSocket, JSON, the clock of the server, and
the client session with the roles of a device. It is used by the ESP32 firmware of the sister projects:

- [esp-musicvisualizer](https://github.com/tobexyz/esp-musicvisualizer): the visualizer role on an LED strip.
- [esp-speaker](https://github.com/tobexyz/esp-speaker): the player (speaker) role.

> **Status.** The first state is a copy of `lib/sendspin_core` of esp-musicvisualizer (visualizer role only). Work in progress: the roles become plug-ins, the player role is added.

## License

GNU General Public License version 3 (see `LICENSE`).
