# Pairing and encryption for the ESP devices (core library)

Source: the Sendspin specification at the pin `2cfe197` (sections *Encryption* and *Pairing*, `server/unpair`, `client/goodbye`, `server/activate`).
Reference implementation of the other side: YAACC (`de.yaacc.sendspin`, Java), which implements pairing as a client and as a server.

## Why
The speaker, the visualizer and the new multiroom server answer every handshake with the published Sentinel PSK. The connection is encrypted, but nobody
proves who the other side is (any device in the network can impersonate a server, or a player). Servers that require a paired client (and YAACC with
*Allow unpaired servers* off, the default) cannot use these devices. The server has the mirror problem: it closes with "pairing required" on every client
that does not admit unpaired access (YAACC's controller card shows only the pairing dialog).

## Scope
Phase 1 (this work), client side (speaker, visualizer; the core `Session`) and server side (`ServerSession`):
- **Pairing PSK flow** with the pairing token (`SP:0...`), long-term PSK records, the PSK choice by `psk_id` and `psk_category`, the Sentinel fallback.
- **Re-handshake** in transport mode (both sides), `server/activate` rules by the matched PSK, `server/unpair`, `client/goodbye` reasons.
- **Unpaired access** with operator approval on the server side (spec: a server MUST NOT activate roles on an unpaired connection to an unapproved client).
- **AES-GCM cipher suite** on the server side (the spec: "Servers MUST support both suites"); the clients keep ChaChaPoly (they MUST support one).
- Pairing records: at least 5, LRU eviction, never the record of an open connection; serialisation for the NVS.

Phase 2: **code pairing** (CPace-X25519-SHA512): static pairing code, then dynamic pairing code (needs an out-channel decision for each device).

Out of scope: the unencrypted legacy wire, multiple servers at once on one client (the devices serve one at a time), QR rendering.

## Acceptance
- Token codec reproduces the spec's reference vector; PSK ids and the key derivations match the Python `noiseprotocol` interop and YAACC's vectors.
- Core client and core server pair with each other in memory tests; the re-handshake keeps the stream state; every refusal rule has a test.
- A paired session is keyed by the long-term PSK; a lost record on one side ends in the Sentinel fallback and the server offers re-pairing (never silently plays).
- The firmware of speaker, visualizer and server shows the token, the records, the unpaired switch; the server takes a token for a player or a controller.
