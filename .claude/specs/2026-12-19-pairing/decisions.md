# Decisions

- D1 (owner, 2026-12-19): pairing and the encryption open points first, then the DLNA renderer, then the YXC idea.
- D2: phase 1 = Pairing PSK + records + re-handshake + unpaired approval + AES-GCM suite on the server; phase 2 = CPace code pairing (static first). A device with no display and no way to speak
  offers `pairing_psk` (and later `static_pairing_code`); `dynamic_pairing_code` needs an out-channel (decided per device in phase 2).
- D3: the clients keep one suite (ChaChaPoly): the spec asks clients for at least one. The server implements both because it must serve every client.
- D4: the defaults of the devices do not change (the speaker and the visualizer keep *Allow any server* on); the README tells how to switch to paired-only after pairing. (Owner keeps decisions on defaults.)
- D5: the server holds an unapproved or unpaired client at empty activities instead of closing, so the operator can approve or pair it; the controller role is no longer activated for unapproved unpaired clients.
- D6: the pairing PSK of a device is a credential: the web page shows the token only after the web password check (if one is set); factory reset of the settings keeps it, a full wipe regenerates it.
