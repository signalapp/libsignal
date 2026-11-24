v0.108.8

- protocol: Reject malformed Kyber/ML-KEM public keys (non-canonical coefficients) when encapsulating, such as when processing a prekey bundle. These now fail with an invalid key error.
