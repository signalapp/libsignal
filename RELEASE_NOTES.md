v0.108.8

- Typed APIs
  - AuthKeysService.getPreKeys()
  - UnauthProfilesService.getCapabilities()

- Node builds now separate testing-enabled builds into a separate set of Node modules in testing/prebuilds/ (as opposed to the builds in prebuilds/, which no longer include testing APIs). Accessing these APIs requires setting `LIBSIGNAL_TESTING=1`. Dependent packages may want to update any custom packaging logic to filter out the testing prebuilds.

- protocol: Reject malformed Kyber/ML-KEM public keys (non-canonical coefficients) when encapsulating, such as when processing a prekey bundle. These now fail with an invalid key error.
