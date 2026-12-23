//
// Copyright 2021-2022 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

pub mod storage;

// Will be unused when building for Node only.
#[allow(unused_imports)]
use futures_util::FutureExt;
use libsignal_bridge_macros::IsCType;
use libsignal_protocol::*;
use static_assertions::const_assert_eq;

use crate::*;

pub type KyberKeyPair = kem::KeyPair;
pub type KyberPublicKey = kem::PublicKey;
pub type KyberSecretKey = kem::SecretKey;

bridge_as_handle!(CiphertextMessage, jni = false);
bridge_as_handle!(DecryptionErrorMessage);
bridge_as_handle!(Fingerprint, jni = NumericFingerprintGenerator);
bridge_as_handle!(PlaintextContent);
bridge_as_handle!(PreKeyBundle);
bridge_as_handle!(PreKeyRecord);
bridge_as_handle!(PreKeySignalMessage);
bridge_as_handle!(
    PrivateKey,
    ffi = privatekey,
    swift_type = "PrivateKey",
    jni = ECPrivateKey,
    jni_class = "org.signal.libsignal.protocol.ecc.ECPrivateKey"
);
bridge_as_handle!(ProtocolAddress, ffi = address);
bridge_as_handle!(
    PublicKey,
    ffi = publickey,
    swift_type = "PublicKey",
    jni = ECPublicKey,
    jni_class = "org.signal.libsignal.protocol.ecc.ECPublicKey"
);
bridge_as_handle!(
    SenderCertificate,
    swift_type = "SenderCertificate",
    jni_class = "org.signal.libsignal.metadata.certificate.SenderCertificate"
);
bridge_as_handle!(SenderKeyDistributionMessage);
bridge_as_handle!(SenderKeyMessage);
bridge_as_handle!(SenderKeyRecord);
bridge_as_handle!(ServerCertificate);
bridge_as_handle!(SessionRecord, mut = true);
bridge_as_handle!(SignalMessage, ffi = message);
bridge_as_handle!(SignedPreKeyRecord);
bridge_as_handle!(KyberPreKeyRecord);
bridge_as_handle!(UnidentifiedSenderMessageContent);
bridge_as_handle!(SealedSenderDecryptionResult, ffi = false, jni = false);
bridge_as_handle!(KyberKeyPair);
bridge_as_handle!(
    KyberPublicKey,
    swift_type = "KEMPublicKey",
    jni_class = "org.signal.libsignal.protocol.kem.KEMPublicKey"
);
bridge_as_handle!(KyberSecretKey);

pub use libsignal_protocol::Timestamp;

#[derive(Debug, IsCType)]
#[repr(C)]
#[capi(must_export, export_name = "ContentHint")]
pub enum FfiContentHint {
    Default = 0,
    Resendable = 1,
    Implicit = 2,
}

const_assert_eq!(
    FfiContentHint::Default as u32,
    ContentHint::Default.to_u32(),
);
const_assert_eq!(
    FfiContentHint::Resendable as u32,
    ContentHint::Resendable.to_u32(),
);
const_assert_eq!(
    FfiContentHint::Implicit as u32,
    ContentHint::Implicit.to_u32()
);

#[derive(Debug, IsCType)]
#[repr(C)]
#[capi(must_export, export_name = "CiphertextMessageType")]
pub enum FfiCiphertextMessageType {
    Whisper = 2,
    PreKey = 3,
    SenderKey = 7,
    Plaintext = 8,
}

const_assert_eq!(
    FfiCiphertextMessageType::Whisper as u8,
    CiphertextMessageType::Whisper as u8
);
const_assert_eq!(
    FfiCiphertextMessageType::PreKey as u8,
    CiphertextMessageType::PreKey as u8
);
const_assert_eq!(
    FfiCiphertextMessageType::SenderKey as u8,
    CiphertextMessageType::SenderKey as u8
);
const_assert_eq!(
    FfiCiphertextMessageType::Plaintext as u8,
    CiphertextMessageType::Plaintext as u8
);

/// Like [`libsignal_protocol::PreKeyId`], but enforces a stricter range of `[0, 1 << 31)`.
///
/// This matches what the modern chat-server enforces for key uploads, and the way the JNI bridge
/// has been implemented, but hasn't been enforced for local operations in the FFI and Node bridges.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct StrictPreKeyId<T>(T);

impl<T> StrictPreKeyId<T> {
    // Unfortunately this conflicts with the blanket `TryInto`.
    pub fn new(value: T) -> Result<Self, PreKeyIdOutOfRange>
    where
        T: From<u32> + Into<u32>,
    {
        value.into().try_into()
    }

    // Unfortunately this (naively) conflicts with `T: From<T>`.
    pub fn into_inner(self) -> T {
        self.0
    }
}

#[derive(Debug, displaydoc::Display)]
/// pre-key ID must be in the range [0, 1 << 31)
pub struct PreKeyIdOutOfRange;

impl<T> TryFrom<u32> for StrictPreKeyId<T>
where
    T: From<u32>,
{
    type Error = PreKeyIdOutOfRange;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        if value >= (1u32 << 31) {
            Err(PreKeyIdOutOfRange)
        } else {
            Ok(Self(T::from(value)))
        }
    }
}
