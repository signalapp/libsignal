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

    /// A v2 provisioning public key. Apps can only get one from libsignal, never from bytes.
    pub struct ProvisioningPublicKeyV2(pub [u8; ::libsignal_provisioning::v2::PUBKEY_SIZE]);

    bridge_as_handle!(
        ProvisioningPublicKeyV2,
        swift_type = "ProvisioningV2.ProvisioningPublicKey",
        jni_class = "org.signal.libsignal.provisioning.v2.ProvisioningPublicKey"
    );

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
