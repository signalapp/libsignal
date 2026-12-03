v0.106.1

- Swift: LibSignalClient is now distributed using Swift Package Manager instead
  of CocoaPods. See swift/README.md for more information.
- Rust: New `message_decrypt_prekey_at`, which takes the current time. With it,
  an incoming session wins the simultaneous-initiation tiebreak when our own
  unacknowledged session is too old to send on.

v0.106.2
v0.108.2
v0.108.4
v0.108.5
v0.108.7
v0.109.0

- zkgroup: `BackupAuthCredentialRequestContext.receive()` now takes the expected `BackupCredentialType` and rejects a response issued with a different type.

- Typed APIs:
  - UnauthKeysService.checkIdentityKeys
