v0.106.1

- Swift: LibSignalClient is now distributed using Swift Package Manager instead
  of CocoaPods. See swift/README.md for more information.
- protocol: Session records that hold more archived sessions than the limit
  (such as records written before Tahini) are now trimmed when they are loaded,
  rather than the next time a session is archived.

v0.106.2
v0.108.0
v0.108.4
v0.108.5
v0.108.7
v0.109.0

- zkgroup: `BackupAuthCredentialRequestContext.receive()` now takes the expected `BackupCredentialType` and rejects a response issued with a different type.

- Typed APIs:
  - UnauthKeysService.checkIdentityKeys
