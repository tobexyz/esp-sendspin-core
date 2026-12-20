# Design

## Core, new files
- `pairing_token.{h,cpp}`: version 0 (`client_key || pairing_psk`, 64 bytes) and later version 1 (24 byte code); base32 (RFC 4648 alphabet, no padding), `2` -> `9`; lenient decoding.
- `pairing_records.{h,cpp}`: `PairingRecords` (client side: `serverId` (43 chars) -> long-term PSK, capacity 8, LRU, `touch`, `put` evicts the least recently used that is not pinned,
  `remove`, `find`, serialise/parse as lines `serverId psk lastUse`) and `ClientRecords` (server side: `clientId` -> long-term PSK, unbounded in practice, capacity set by the owner).
- `aes_gcm.{h,cpp}`: AES-256 + GHASH (portable, no tables beyond the S-box), checked against the NIST vectors; Noise suite `25519_AESGCM_SHA256`.
- `noise`: the cipher suite as a parameter of the handshake state and the transport (`Suite::ChaChaPoly | AesGcm`); the protocol name changes; AES-GCM nonce = 4 zero bytes + 64 bit big endian counter (ChaChaPoly: 4 zero bytes + 64 bit little endian counter).

## Client (`Session`)
- `SessionConfig.pairingPsk[32]` (CSPRNG, persisted by the owner, shown as token), `SessionConfig.records` (pointer to `PairingRecords`), `SessionHooks::recordsChanged()` (default no-op) so the owner persists.
- Handshake: candidates by category: `lt` (each record, `psk_id` computed), `pr` (the pairing PSK), `sn` (Sentinel). Match -> mix that PSK; for `lt` the stored `serverId` must equal the one in server/init
  (else silent failure). Miss in the **initial** handshake -> Sentinel fallback; a miss in a re-handshake -> silent failure.
- State `psk_` in {Sentinel, Pairing, LongTerm}, `pairingIndex_` (reset at every handshake), pending pairing (the new PSK, until `server/pair-finalize`).
- `client/hello`: `supported_pair_methods` `{pairing_psk: {locations:["device"]}}`, `unpaired_access`.
- `server/activate`: the allowed activity sets by PSK, the three rejection rules in the spec's order (pairing_required, unauthorized, method_not_supported); pairing with the pairing PSK sends `client/pair-init`
  then `client/pair-finalize` at once; `server/pair-finalize` persists; any `server/activate` before it discards. Attempt timeout 2 minutes -> `pair/abort attempt_timeout`.
- Re-handshake as responder (prologue = previous `h`); `server/unpair` removes the record, `client/goodbye unpaired`, close.
- Protocol errors (close without message): a new long-term PSK equal to the Sentinel or to the connection's pairing PSK cannot occur on the client; the server side checks it.

## Server (`ServerSession`)
- `ServerSessionConfig`: `ltPsk` (optional, the record of this client), `pairingPsk` (optional, the token the operator entered for this client), `approved` (operator approval of an unpaired client),
  `acceptSuites` (both). The owner builds the config after `client/init` is known? No: the client id is only known when `client/init` arrives (client-initiated) or from mDNS (server-initiated), so the config
  holds a `CredentialProvider*`: `find(clientId) -> {ltPsk?, pairingPsk?, approved}`, called once when `client/init` is read; and the owner is told `onPaired(clientId, ltPsk)`, `onUnpaired`, `onNeedsAction(reason)`.
- PSK choice: pairing PSK if a token is present (operator wants to pair), else long-term, else Sentinel. Message 2 under a different PSK: try Sentinel (credential-mismatch signal) -> unpaired session held at empty activities.
- After `client/hello`: lt -> activate roles; Sentinel and (client admits unpaired access and operator approved) -> activate; Sentinel otherwise -> hold with `activities: []`, tell the owner (`NeedsPairing`
  or `NeedsApproval`); the owner may call `pairWithToken(pairingPsk)` (re-handshake to the pairing PSK, then the pairing activation) or `approve()` or `unpair()`.
- Pairing PSK flow: `server/activate {activities:[pairing], active_roles:[], pairing:{method:pairing_psk}}`, `client/pair-init`, `client/pair-finalize {long_term_psk}`: checks (PSK 32 bytes, != Sentinel, != pairing PSK,
  pairing_index), `onPaired` (owner persists), `server/pair-finalize`, re-handshake to the long-term PSK, `server/activate` with the roles. Client abort or an error leaves nothing persisted.
- `unpair()` -> `server/unpair`, owner removes the record, client answers `client/goodbye unpaired`.
- Re-handshake as initiator: message 1 inside the transport (old keys), message 2 from the client (old keys), then new keys; old-key messages before message 2 are still read; nothing else is sent between message 1 and the activation.

## Firmware
- Speaker, visualizer: `pairingPsk` created at first boot (hardware RNG), stored next to the identity (kept by the factory reset of the settings; cleared with a full reset), records stored as lines in NVS; web page:
  *Pairing* section (token with copy button, paired servers with remove, the unpaired switch that exists). Kit: `PairingStore` helper (records + pairing PSK in the `Store`), page parts.
- Server: players list shows pairing state, a token field per player and for clients waiting at the controller port, approve and unpair buttons; records for players and controllers in NVS.


## Phase 2a: static pairing code (CPace)
- **Primitives** (`hash`, `curve25519`, `cpace`): SHA-512, HMAC-SHA-512, the Elligator 2 map of RFC 9380 on the existing X25519 field code, CPACE-X25519-SHA512 as initiator/responder
  with explicit key confirmation. The draft's vectors (generator, shares, K, ISK, low-order and non-canonical inputs) pass. The confirmation tags (MAC key `SHA-512("CPaceMac" || sid || ISK)`,
  tag = HMAC over `lv_cat(own share, own AD)`) are not in the draft's vectors: they follow YAACC's implementation and a run is checked against it (same scalars, same tags). The draft text itself was not reachable from the
  sandbox, so that construction is unconfirmed against the draft.
- **`PairingWindow`**: one per device, shared by its sessions. Opened by a gesture (5 min), bound to the connection that carries its first attempt, freed by the drop of that connection (unless exhausted),
  exhausted by the 5th failed attempt (the client's check of `server_kc`), closed by a completed pairing or a cancelling gesture. A timeout or a cancelling activation neither closes nor exhausts it.
- **Client** (`SessionConfig.staticCode`, `.window`): offers `static_pairing_code` in `client/hello` when it has both. On a pairing activation with that method (only on a Sentinel connection) it sends
  `client/pair-pending` (with the hint) while no window admits the attempt, else `client/pair-init` at once; `tick()` starts the attempt when the gesture opens the window. `server/pair-auth` -> CPace as role B
  (PRS = the 8 digits as UTF-8, sid with round 1) -> `client/pair-auth`; `server/pair-confirm`: verify `server_kc` (fail: `pair/abort pairing_code_mismatch`, counts against the window, further messages of the
  attempt are discarded silently until the next activation) else `client/pair-confirm` and `client/pair-finalize {wrapped_psk}` back to back; `server/pair-finalize` persists the record and closes the window.
  Protocol errors close without a message: out-of-sequence messages, wrong lengths, a share of small order. Attempt timeout 2 min from `pair-init`.
- **Pairing index**: every pairing activation increments it, also one the client refuses (the server counts it). (This also fixes the Pairing PSK flow, which did not count a refused activation.)
- **Server** (`pairWithStaticCode`, `provideCode`): activation with the method, `client/pair-pending` (the sentence is exposed as the device's words, at most 200 bytes), the operator's entry (8 digits, separators
  ignored; may come before the client starts), `server/pair-auth` after both `pair-init` and the entry, `server/pair-confirm`, verification of `client_kc` (fail: `pair/abort pairing_code_mismatch`, wrapped PSK discarded,
  connection held with `Hold::PairingFailed`), unwrapping of `wrapped_psk` (protocol error if it does not open or is the Sentinel), `onPaired`, `server/pair-finalize`, re-handshake to the new long-term PSK.
  Waiting limits: 330 s for the gesture, 120 s for the operator's entry, 30 s for the rest.
- **Static code of a device**: `generateStaticCode` draws 8 digits uniformly (rejection sampling). It is created at first boot, shown on the device's web page, and kept by a factory reset of the settings (cleared by a full reset).
