# Tasks

- [x] P1. Token codec (tests first, the spec vector) and `PairingRecords`/`ClientRecords` (capacity, LRU, pin, serialise).
- [x] P2. Client: PSK choice and fallback, hello fields, activation rules, pairing PSK flow, persist on `server/pair-finalize`.
- [x] P3. Client: re-handshake (responder), `server/unpair`, goodbye reasons, attempt timeout.
- [x] P4. Server: PSK choice, mismatch signal, hold/approval, pairing PSK flow, re-handshake (initiator), unpair, `onPaired`.
- [x] P5. AES-GCM suite (NIST vectors, interop with the `noiseprotocol` package in both roles), suite in client/init handled by the server, server/error for init failures (2026-12-19).
- [x] P6. End-to-end host tests core client <-> core server (pair, reconnect paired, lost record, unpair, refusals).
- [x] P7. Firmware: kit pairing store + page parts; speaker; visualizer; server (records, UI, controller hold). CI green for each (2026-12-19; not yet heard on the boards).
- [ ] P8. README and docs; owner board tests.
- [x] P9. Phase 2: SHA-512, HMAC-SHA-512, CPACE-X25519-SHA512 (Elligator 2) against the draft's vectors; a run agrees with YAACC's Java implementation (2026-12-20).
- [x] P10. Phase 2a, static pairing code: `PairingWindow`, `pairing_codes` (sid, wrapping, typed codes, static code generator), client flow in `Session` (pair-pending/init/auth/confirm/finalize), server flow in `ServerSession` (`pairWithStaticCode`, `provideCode`), host tests incl. a scripted client for the server's refusals (2026-12-20).
- [x] P11. Phase 2a firmware (2026-12-20; CI green for all, not heard on a board): static code and pairing window in the kit (BOOT held 2 s, `HoldGesture` tested on the computer), speaker, visualizer (own copy; the C3 button is GPIO 9), server (Pairing tab: start, type the code).
- [ ] P12. Phase 2b, dynamic pairing code: needs an out-channel per device (decision open), commitment/nonce binding, rounds. The core already has the derivation, the commitment and the wrapping of the nonce (`pairing_codes`).
