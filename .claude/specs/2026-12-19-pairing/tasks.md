# Tasks

- [ ] P1. Token codec (tests first, the spec vector) and `PairingRecords`/`ClientRecords` (capacity, LRU, pin, serialise).
- [ ] P2. Client: PSK choice and fallback, hello fields, activation rules, pairing PSK flow, persist on `server/pair-finalize`.
- [ ] P3. Client: re-handshake (responder), `server/unpair`, goodbye reasons, attempt timeout.
- [ ] P4. Server: PSK choice, mismatch signal, hold/approval, pairing PSK flow, re-handshake (initiator), unpair, `onPaired`.
- [ ] P5. AES-GCM suite (NIST vectors, interop with the `cryptography` package), suite in client/init handled by the server.
- [ ] P6. End-to-end host tests core client <-> core server (pair, reconnect paired, lost record, unpair, refusals).
- [ ] P7. Firmware: kit pairing store + page parts; speaker; visualizer; server (records, UI, controller hold). CI green for each.
- [ ] P8. README and docs; owner board tests; (phase 2) CPace.
