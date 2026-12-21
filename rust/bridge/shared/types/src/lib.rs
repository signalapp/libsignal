//
// Copyright 2020-2021 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

#![allow(clippy::missing_safety_doc)]
#![deny(clippy::unwrap_used)]

#[cfg(feature = "metadata")]
pub mod metadata;

#[cfg(feature = "ffi")]
#[macro_use]
pub mod ffi;

#[cfg(feature = "jni")]
#[macro_use]
pub mod jni;

#[cfg(feature = "node")]
#[macro_use]
pub mod node;

#[macro_use]
pub mod support;

pub use support::{AsyncRuntime, ResultReporter, describe_panic};

pub mod cds2;
pub mod crypto;
pub mod hsm_enclave;
pub mod net;
pub mod protocol;
pub mod sgx_session;
pub mod zkgroup;

mod pin {
    use ::libsignal_account_keys::PinHash;

    use crate::*;

    bridge_as_handle!(PinHash);
}

pub mod provisioning {
    use ::libsignal_provisioning::v1::RecvProvisionCiphertextState;

    use crate::support::IllegalArgumentError;
    use crate::*;

    /// A provisioning public key. Used for encrypting provisioning messages.
    pub struct ProvisioningPublicKey(pub Box<[u8]>);

    bridge_as_handle!(
        ProvisioningPublicKey,
        swift_type = "ProvisioningPublicKey",
        jni_class = "org.signal.libsignal.provisioning.v1.ProvisioningPublicKey"
    );
    bridge_as_handle!(
        RecvProvisionCiphertextState,
        swift_type = "RecvProvisionCiphertextState",
        jni_class = "org.signal.libsignal.provisioning.v1.RecvProvisionCiphertextState"
    );

    /// A v2 provisioning public key. Apps can only get one whose hash has been checked against the
    /// secondary's QR code, never from bytes alone.
    pub struct ProvisioningPublicKeyV2(pub [u8; ::libsignal_provisioning::v2::PUBKEY_SIZE]);

    bridge_as_handle!(
        ProvisioningPublicKeyV2,
        swift_type = "ProvisioningV2.ProvisioningPublicKey",
        jni_class = "org.signal.libsignal.provisioning.v2.ProvisioningPublicKey"
    );

    /// A v2 secondary's keypair and preshared key, for apps that carry the provisioning messages
    /// themselves instead of with a provisioning session.
    ///
    /// Decrypting a provisioning message takes the secrets out, which erases them whether or not
    /// decryption succeeds. After that, asking for the preshared key or decrypting again fails.
    pub struct RecvProvisionCiphertextStateV2 {
        /// Kept outside the secrets, since it's public and the app may still want to display it
        public_key: [u8; ::libsignal_provisioning::v2::PUBKEY_SIZE],
        state: std::sync::Mutex<Option<::libsignal_provisioning::v2::RecvProvisionCiphertextState>>,
    }

    bridge_as_handle!(
        RecvProvisionCiphertextStateV2,
        swift_type = "ProvisioningV2.RecvProvisionCiphertextState",
        jni_class = "org.signal.libsignal.provisioning.v2.RecvProvisionCiphertextState"
    );

    impl RecvProvisionCiphertextStateV2 {
        pub fn new(state: ::libsignal_provisioning::v2::RecvProvisionCiphertextState) -> Self {
            Self {
                public_key: *state.public_key(),
                state: std::sync::Mutex::new(Some(state)),
            }
        }

        pub fn public_key(&self) -> &[u8; ::libsignal_provisioning::v2::PUBKEY_SIZE] {
            &self.public_key
        }

        pub fn public_key_hash(&self) -> [u8; 32] {
            ::libsignal_provisioning::v2::public_key_hash(&self.public_key)
        }

        /// Fails if a provisioning message has already been decrypted, since that erases the
        /// preshared key.
        pub fn psk(&self) -> Result<[u8; 32], IllegalArgumentError> {
            let state = self.lock();
            let state = state.as_ref().ok_or_else(Self::already_used)?;
            Ok(*state.psk())
        }

        /// Decrypts a serialized `ProvisionEnvelope`, erasing the secrets whether or not it
        /// succeeds. Fails with an argument error if called more than once.
        pub fn decrypt_envelope(
            &self,
            envelope: &[u8],
        ) -> Result<
            ::libsignal_provisioning::v2::DecryptedProvisionEnvelope,
            ProvisioningOrArgumentError,
        > {
            // Take the state out before decrypting, so the lock isn't held while decrypting.
            let state = self.lock().take().ok_or_else(Self::already_used)?;
            Ok(state.decrypt_envelope(envelope)?)
        }

        fn lock(
            &self,
        ) -> std::sync::MutexGuard<
            '_,
            Option<::libsignal_provisioning::v2::RecvProvisionCiphertextState>,
        > {
            // A panic while holding the lock can't leave the Option half-updated.
            self.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        }

        fn already_used() -> IllegalArgumentError {
            IllegalArgumentError::new("provisioning state already used to decrypt")
        }
    }

    /// Either a provisioning failure or an argument-validation failure.
    #[derive(Debug, derive_more::From, displaydoc::Display)]
    pub enum ProvisioningOrArgumentError {
        /// {0}
        Provisioning(::libsignal_provisioning::ProvisioningError),
        /// {0}
        Argument(IllegalArgumentError),
    }

    /// Returns `linking_secrets_blob || provision_time_secret || secondary_uid`, as required by the spec
    fn append_linking_secrets(
        linking_secrets_blob: &[u8],
        provision_time_secret: &[u8; 32],
        secondary_uid: &[u8; 32],
    ) -> Vec<u8> {
        [linking_secrets_blob, provision_time_secret, secondary_uid].concat()
    }

    /// The primary's result of encrypting a v2 provisioning message
    #[derive(libsignal_bridge_macros::BridgedAsValue)]
    #[bridge(arg = false)]
    pub struct BridgeEncryptedProvisionMessage {
        pub envelope: Vec<u8>,
        /// The primary's linking secrets blob, with this secondary's entry appended
        pub linking_secrets_blob: Vec<u8>,
    }

    impl BridgeEncryptedProvisionMessage {
        /// Appends this secondary's entry to `linking_secrets_blob`, treating `None` as empty
        pub fn new(
            encrypted: ::libsignal_provisioning::v2::EncryptedProvisionMessage,
            linking_secrets_blob: Option<&[u8]>,
        ) -> Self {
            let ::libsignal_provisioning::v2::EncryptedProvisionMessage {
                envelope,
                provision_time_secret,
                secondary_uid,
            } = encrypted;
            Self {
                envelope,
                linking_secrets_blob: append_linking_secrets(
                    linking_secrets_blob.unwrap_or_default(),
                    &provision_time_secret,
                    &secondary_uid,
                ),
            }
        }
    }

    /// The secondary's result of decrypting a v2 provisioning message
    #[derive(libsignal_bridge_macros::BridgedAsValue)]
    #[bridge(arg = false)]
    pub struct BridgeDecryptedProvisionEnvelope {
        pub provision_message: Vec<u8>,
        /// The secondary's linking secrets blob, which is just its own entry
        pub linking_secrets_blob: Vec<u8>,
    }

    impl From<::libsignal_provisioning::v2::DecryptedProvisionEnvelope>
        for BridgeDecryptedProvisionEnvelope
    {
        fn from(decrypted: ::libsignal_provisioning::v2::DecryptedProvisionEnvelope) -> Self {
            let ::libsignal_provisioning::v2::DecryptedProvisionEnvelope {
                provision_message,
                provision_time_secret,
                secondary_uid,
            } = decrypted;
            Self {
                provision_message,
                linking_secrets_blob: append_linking_secrets(
                    &[],
                    &provision_time_secret,
                    &secondary_uid,
                ),
            }
        }
    }

    #[cfg(test)]
    mod test {
        use ::libsignal_provisioning::v2::{DecryptedProvisionEnvelope, EncryptedProvisionMessage};
        use test_case::test_case;

        use super::*;

        const PTS: [u8; 32] = [0xAA; 32];
        const UID: [u8; 32] = [0xBB; 32];

        fn expected_entry() -> Vec<u8> {
            [PTS, UID].concat()
        }

        #[test_case(None, &[]; "none")]
        #[test_case(Some(&[]), &[]; "empty")]
        #[test_case(Some(&[0x11; 64]), &[0x11; 64]; "one existing entry")]
        #[test_case(Some(&[0x22; 128]), &[0x22; 128]; "two existing entries")]
        fn primary_appends_entry(linking_secrets_blob: Option<&[u8]>, expected_prefix: &[u8]) {
            let BridgeEncryptedProvisionMessage {
                envelope,
                linking_secrets_blob,
            } = BridgeEncryptedProvisionMessage::new(
                EncryptedProvisionMessage {
                    envelope: b"envelope".to_vec(),
                    provision_time_secret: PTS,
                    secondary_uid: UID,
                },
                linking_secrets_blob,
            );
            assert_eq!(envelope, b"envelope");
            assert_eq!(
                linking_secrets_blob,
                [expected_prefix, &expected_entry()].concat()
            );
        }

        fn encrypt_to(state: &RecvProvisionCiphertextStateV2, message: &[u8]) -> Vec<u8> {
            let psk = state.psk().expect("not used yet");
            ::libsignal_provisioning::v2::encrypt_provision_message(
                &mut rand::rng(),
                &psk,
                state.public_key(),
                message,
                ::libsignal_provisioning::ProvisioningType::Link,
            )
            .expect("valid public key")
            .envelope
        }

        fn new_state() -> RecvProvisionCiphertextStateV2 {
            RecvProvisionCiphertextStateV2::new(
                ::libsignal_provisioning::v2::RecvProvisionCiphertextState::generate(
                    &mut rand::rng(),
                    ::libsignal_provisioning::ProvisioningType::Link,
                ),
            )
        }

        #[test]
        fn state_decrypts_once() {
            let state = new_state();
            let public_key = *state.public_key();
            let envelope = encrypt_to(&state, b"message");

            let decrypted = state.decrypt_envelope(&envelope).expect("valid envelope");
            assert_eq!(decrypted.provision_message, b"message");

            // The public parts are still available, but the secrets are gone.
            assert_eq!(state.public_key(), &public_key);
            assert_eq!(
                state.public_key_hash(),
                ::libsignal_provisioning::v2::public_key_hash(&public_key)
            );
            assert_matches::assert_matches!(state.psk(), Err(IllegalArgumentError { .. }));
            assert_matches::assert_matches!(
                state.decrypt_envelope(&envelope),
                Err(ProvisioningOrArgumentError::Argument(_))
            );
        }

        #[test]
        fn failed_decryption_erases_state() {
            let state = new_state();
            let envelope = encrypt_to(&state, b"message");

            assert_matches::assert_matches!(
                state.decrypt_envelope(b"not an envelope"),
                Err(ProvisioningOrArgumentError::Provisioning(_))
            );
            assert_matches::assert_matches!(
                state.decrypt_envelope(&envelope),
                Err(ProvisioningOrArgumentError::Argument(_))
            );
        }

        #[test]
        fn secondary_gets_single_entry() {
            let BridgeDecryptedProvisionEnvelope {
                provision_message,
                linking_secrets_blob,
            } = DecryptedProvisionEnvelope {
                provision_message: b"message".to_vec(),
                provision_time_secret: PTS,
                secondary_uid: UID,
            }
            .into();
            assert_eq!(provision_message, b"message");
            assert_eq!(linking_secrets_blob, expected_entry());
        }
    }
}

pub mod incremental_mac;
pub mod message_backup;

pub mod io;

#[cfg(feature = "signal-media")]
pub mod media {
    use signal_media::sanitize::mp4::SanitizedMetadata;

    use crate::*;

    bridge_as_handle!(SanitizedMetadata);
}
