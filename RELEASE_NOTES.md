v0.108.8

- Change profiles v2 encryption
- protocol: Reject malformed Kyber/ML-KEM public keys (non-canonical coefficients) when encapsulating, such as when processing a prekey bundle. These now fail with an invalid key error.
