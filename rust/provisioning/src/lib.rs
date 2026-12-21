//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

//! This crate contains the cryptographic procedures necessary for provisioning a new device. The "primary" is the
//! existing device, the "secondary" is the device being provisioned.

#![warn(clippy::unwrap_used)]

#[cfg(test)]
use std::ops::Not;

mod proto;
pub mod v1;
pub mod v2;

/// Errors that can occur when encrypting or receiving a `ProvisionEnvelope`
#[derive(Debug, displaydoc::Display, thiserror::Error)]
pub enum ProvisioningError {
    /// envelope is not a valid protobuf
    InvalidProtobuf,
    /// public key is malformed
    MalformedPubkey,
    /// envelope body is too short
    MalformedBody,
    /// invalid envelope body version: {0}
    InvalidBodyVer(u8),
    /// ephemeral public key is a low-order point
    NonContributoryKey,
    /// invalid public key version: {0}
    InvalidPubkeyVer(u8),
    /// invalid ciphertext MAC
    InvalidMac,
    /// invalid plaintext padding
    InvalidPadding,
    /// invalid HPKE encapsulated key or ciphertext
    InvalidHpkeSealedMessage,
    /// public key does not match the expected hash
    PublicKeyHashMismatch,
}

/// The type of provisioning operation happening
#[derive(Copy, Clone, Debug, PartialEq, Eq, derive_more::TryFrom)]
#[non_exhaustive]
#[try_from(repr)]
#[repr(u8)]
pub enum ProvisioningType {
    /// Linking a secondary device
    Link = 0,
    /// Registering a new device and transferring over
    Rereg = 1,
}

// For testing: define !ty to mean the other provisioning type
#[cfg(test)]
impl Not for ProvisioningType {
    type Output = ProvisioningType;

    fn not(self) -> Self::Output {
        use ProvisioningType::*;
        match self {
            Link => Rereg,
            Rereg => Link,
        }
    }
}

#[cfg(test)]
mod test {
    use assert_matches::assert_matches;

    use super::*;

    /// The app languages pass `ProvisioningType` across the bridge as its discriminant, so these values must not change
    #[test]
    fn provisioning_type_discriminants() {
        assert_matches!(ProvisioningType::try_from(0u8), Ok(ProvisioningType::Link));
        assert_matches!(ProvisioningType::try_from(1u8), Ok(ProvisioningType::Rereg));
        assert_matches!(ProvisioningType::try_from(2u8), Err(_));
    }
}
