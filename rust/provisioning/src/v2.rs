//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

//! Version 2 of the provisioning message encryption protocol

use hmac::digest::ExtendableOutput;
use hpke_rs::hpke_types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs::{Context as HpkeContext, Hpke, HpkePrivateKey, HpkePublicKey, Mode};
use prost::Message as _;
use rand_core::CryptoRng;
use subtle::ConstantTimeEq;
use turboshake::CTurboShake256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{ProvisioningError, ProvisioningType, proto};

mod hpke_provider;
use hpke_provider::{CryptoProvider, ENCAPS_RANDOMNESS_SIZE, OneTimePrefilledRng};

// All our domain separator strings
const PSK_ID: &[u8] = b"signal.org/provisioning/v2/eph_psk";
const INFO_STR_LINK: &[u8] = b"signal.org/provisioning/v2/linkdevice/ProvisionEnvelope";
const INFO_STR_REREG: &[u8] = b"signal.org/provisioning/v2/rereg/ProvisionEnvelope";
const PTS_EXPORTER_CONTEXT: &[u8] = b"signal.org/provisioning/v2/pts_export";
const UID_EXPORTER_CONTEXT: &[u8] = b"signal.org/provisioning/v2/uid_export";

/// The length of a serialized MLKEM1024-P384 public key: an ML-KEM-1024 public key followed by an uncompressed P-384
/// point
pub const PUBKEY_SIZE: usize = 1568 + 97;
/// The length of a serialized MLKEM1024-P384 ciphertext: an ML-KEM-1024 ciphertext followed by an uncompressed P-384
/// point
const ENCAPPED_KEY_SIZE: usize = 1568 + 97;
/// The length of the provision-time secret
const PTS_SIZE: usize = 32;
/// The length of the secondary's unique identifier
const SECONDARY_UID_SIZE: usize = 32;

/// The result of [`encrypt_provision_message`]
pub struct EncryptedProvisionMessage {
    /// The serialized `ProvisionEnvelope` to send to the secondary
    pub envelope: Vec<u8>,
    /// The provision-time secret shared with the secondary.
    pub provision_time_secret: [u8; 32],
    /// A unique identifier for the secondary, which both sides derive.
    pub secondary_uid: [u8; 32],
}

impl std::fmt::Debug for EncryptedProvisionMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedProvisionMessage")
            .finish_non_exhaustive()
    }
}

/// The result of [`RecvProvisionCiphertextState::decrypt_envelope`]
pub struct DecryptedProvisionEnvelope {
    /// The serialized `ProvisionMessage` or `RegistrationProvisionMessage` sent by the primary
    pub provision_message: Vec<u8>,
    /// The provision-time secret shared with the primary.
    pub provision_time_secret: [u8; 32],
    /// A unique identifier for this secondary, which both sides derive.
    pub secondary_uid: [u8; 32],
}

impl std::fmt::Debug for DecryptedProvisionEnvelope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecryptedProvisionEnvelope")
            .finish_non_exhaustive()
    }
}

/// Sets up HPKE with the provisioning v2 ciphersuite: PSK mode, MLKEM1024-P384, TurboSHAKE256, and AES-256-GCM. The
/// given randomness is used for encapsulation.
fn hpke_new_deterministic(
    encap_randomness: Option<&[u8; ENCAPS_RANDOMNESS_SIZE]>,
) -> Hpke<CryptoProvider> {
    let rng = OneTimePrefilledRng::new(encap_randomness);
    Hpke::new_with_rng(
        Mode::Psk,
        KemAlgorithm::MlKem1024P384,
        KdfAlgorithm::TurboShake256,
        AeadAlgorithm::Aes256Gcm,
        rng,
    )
}

/// Exports a value of length `N` from an HPKE context
fn export<const N: usize>(ctx: &HpkeContext<CryptoProvider>, exporter_context: &[u8]) -> [u8; N] {
    ctx.export(exporter_context, N)
        .expect("export length is valid")
        .try_into()
        .expect("export has the requested length")
}

/// Exports the provision-time secret from an HPKE context
fn export_provision_time_secret(ctx: &HpkeContext<CryptoProvider>) -> [u8; PTS_SIZE] {
    export(ctx, PTS_EXPORTER_CONTEXT)
}

/// Exports the secondary's unique identifier from an HPKE context
fn export_secondary_uid(ctx: &HpkeContext<CryptoProvider>) -> [u8; SECONDARY_UID_SIZE] {
    export(ctx, UID_EXPORTER_CONTEXT)
}

/// Returns `TurboSHAKE256(m, 0x1F, 32)`
fn turboshake_hash(m: &[u8]) -> [u8; 32] {
    let mut hash = [0u8; 32];
    CTurboShake256::<0x1F>::digest_xof(m, &mut hash);
    hash
}

/// The state that a secondary keeps while it is waiting to receive an encrypted `ProvisionMessage` or
/// `RegistrationProvisionMessage` from the primary.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RecvProvisionCiphertextState {
    psk: [u8; 32],
    sk: HpkePrivateKey,
    #[zeroize(skip)]
    pk: HpkePublicKey,
    #[zeroize(skip)]
    provisioning_ty: ProvisioningType,
}

impl RecvProvisionCiphertextState {
    /// Generates a new state with a fresh keypair
    pub fn generate<R: CryptoRng + ?Sized>(
        csprng: &mut R,
        provisioning_ty: ProvisioningType,
    ) -> Self {
        let mut ikm = Zeroizing::new([0u8; 64]);
        csprng.fill_bytes(ikm.as_mut_slice());

        let mut psk: Zeroizing<[u8; 32]> = Zeroizing::default();
        csprng.fill_bytes(psk.as_mut_slice());

        Self::new(&*ikm, &psk, provisioning_ty)
    }

    /// Deterministically creates a new state using the given initial keying material (`ikm`), `psk`, and provisioning
    /// type.
    fn new(ikm: &[u8], psk: &[u8; 32], provisioning_ty: ProvisioningType) -> Self {
        let (sk, pk) = hpke_new_deterministic(None)
            .derive_key_pair(ikm)
            .expect("MLKEM1024-P384 key derivation fails with negligible probability")
            .into_keys();

        RecvProvisionCiphertextState {
            psk: *psk,
            sk,
            pk,
            provisioning_ty,
        }
    }

    /// The serialized public key that the primary should encrypt the `ProvisionMessage` or
    /// `RegistrationProvisionMessage` to. This is what the secondary uploads to the server.
    pub fn public_key(&self) -> &[u8; PUBKEY_SIZE] {
        self.pk
            .as_slice()
            .try_into()
            .expect("MLKEM1024-P384 public key has the right length")
    }

    /// The hash of the serialized public key. The secondary puts this in its provisioning QR code.
    pub fn public_key_hash(&self) -> [u8; 32] {
        public_key_hash(self.public_key())
    }

    /// The preshared key that the primary should use when encrypting its payload. The secondary puts this in its
    /// provisioning QR code.
    pub fn psk(&self) -> &[u8; 32] {
        &self.psk
    }

    /// Decrypts a serialized `ProvisionEnvelope` and returns the underlying serialized `ProvisionMessage` or
    /// `RegistrationProvisionMessage`, plus the provision-time secret and this secondary's unique identifier.
    ///
    /// This consumes the state, so its secrets are erased after a single attempt, whether or not it succeeds.
    ///
    /// # Errors
    /// Errors if the envelope is malformed, was not encrypted to this state's public key, or has been tampered with.
    pub fn decrypt_envelope(
        self,
        envelope: &[u8],
    ) -> Result<DecryptedProvisionEnvelope, ProvisioningError> {
        let envlp = proto::ProvisionEnvelope::decode(envelope)
            .map_err(|_| ProvisioningError::InvalidProtobuf)?;

        // Get the parts of the ProvisionEnvelope. A missing field decodes as empty, which is rejected either here or
        // when opening the ciphertext.
        let encapped_key: &[u8; ENCAPPED_KEY_SIZE] = envlp
            .encapped_key_v2
            .as_slice()
            .try_into()
            .map_err(|_| ProvisioningError::MalformedPubkey)?;
        let ciphertext = &envlp.body;

        // Set up the keys and domain separators for decryption
        let info = match self.provisioning_ty {
            ProvisioningType::Link => INFO_STR_LINK,
            ProvisioningType::Rereg => INFO_STR_REREG,
        };

        // Decrypt the ciphertext
        let mut ctx = hpke_new_deterministic(None)
            .setup_receiver(
                encapped_key,
                &self.sk,
                info,
                Some(self.psk.as_slice()),
                Some(PSK_ID),
                None,
            )
            .map_err(|_| ProvisioningError::InvalidHpkeSealedMessage)?;
        let provision_message = ctx
            .open(b"", ciphertext)
            .map_err(|_| ProvisioningError::InvalidHpkeSealedMessage)?;

        Ok(DecryptedProvisionEnvelope {
            provision_message,
            provision_time_secret: export_provision_time_secret(&ctx),
            secondary_uid: export_secondary_uid(&ctx),
        })
    }
}

/// Computes the hash of a serialized public key, i.e., the value the secondary puts in its provisioning QR code. The
/// primary uses this to check that the public key it fetched from the server is the one the secondary generated.
// We expose this so we can construct gRPC test cases
pub fn public_key_hash(public_key: &[u8; PUBKEY_SIZE]) -> [u8; 32] {
    turboshake_hash(public_key)
}

/// Hashes the given public key and compares it to the expected hash `pkh`. Returns `true` iff the hashes match.
pub fn public_key_hash_matches(public_key: &[u8; PUBKEY_SIZE], pkh: &[u8; 32]) -> bool {
    public_key_hash(public_key).ct_eq(pkh).into()
}

/// Checks that `public_key` is a serialized public key that hashes to `expected_hash`, the hash from the secondary's
/// provisioning QR code, and returns it.
///
/// The primary must check any public key it didn't read from the QR code itself, such as one relayed by a server.
/// This is what stops whoever relayed it from substituting a key of their own.
///
/// # Errors
/// - [`ProvisioningError::MalformedPubkey`] if `public_key` is not [`PUBKEY_SIZE`] bytes long
/// - [`ProvisioningError::PublicKeyHashMismatch`] if `public_key` does not hash to `expected_hash`
pub fn verify_public_key(
    public_key: &[u8],
    expected_hash: &[u8; 32],
) -> Result<[u8; PUBKEY_SIZE], ProvisioningError> {
    let public_key: &[u8; PUBKEY_SIZE] = public_key
        .try_into()
        .map_err(|_| ProvisioningError::MalformedPubkey)?;
    if !public_key_hash_matches(public_key, expected_hash) {
        return Err(ProvisioningError::PublicKeyHashMismatch);
    }
    Ok(*public_key)
}

/// Encrypts the given message to the secondary's public key, returning the serialized `ProvisionEnvelope`, the
/// provision-time secret, and the secondary's unique identifier
///
/// # Errors
/// Returns `ProvisioningError::MalformedPubkey` if `secondary_pk` is not a valid MLKEM1024-P384 public key.
pub fn encrypt_provision_message<R: CryptoRng + ?Sized>(
    csprng: &mut R,
    psk: &[u8; 32],
    secondary_pk: &[u8; PUBKEY_SIZE],
    provision_message: &[u8],
    provisioning_ty: ProvisioningType,
) -> Result<EncryptedProvisionMessage, ProvisioningError> {
    let mut randomness: Zeroizing<[u8; ENCAPS_RANDOMNESS_SIZE]> =
        Zeroizing::new([0; ENCAPS_RANDOMNESS_SIZE]);
    csprng.fill_bytes(randomness.as_mut_slice());

    encrypt_provision_message_deterministic(
        &randomness,
        psk,
        secondary_pk,
        provision_message,
        provisioning_ty,
    )
}

/// Deterministic inner function of [`encrypt_provision_message`].
fn encrypt_provision_message_deterministic(
    encap_randomness: &[u8; ENCAPS_RANDOMNESS_SIZE],
    psk: &[u8; 32],
    secondary_pk: &[u8; PUBKEY_SIZE],
    provision_message: &[u8],
    provisioning_ty: ProvisioningType,
) -> Result<EncryptedProvisionMessage, ProvisioningError> {
    // Set up the keys and domain separators for decryption
    let info = match provisioning_ty {
        ProvisioningType::Link => INFO_STR_LINK,
        ProvisioningType::Rereg => INFO_STR_REREG,
    };
    // Check the public key before encapsulating
    if !hpke_provider::is_valid_public_key(secondary_pk) {
        return Err(ProvisioningError::MalformedPubkey);
    }

    // Do the encryption. hpke-rs owns its PRNG, so draw the encapsulation randomness from the caller's up front.
    let (encapped_key, mut ctx) = hpke_new_deterministic(Some(encap_randomness))
        .setup_sender(
            &HpkePublicKey::new(secondary_pk.to_vec()),
            info,
            Some(psk),
            Some(PSK_ID),
            None,
        )
        .expect("pubkey is valid, RNG has enough randomness, and MLKEM1024-P384 encap fails with negligible probability");
    let ciphertext = ctx
        .seal(b"", provision_message)
        .expect("a fresh context can seal any message under the AES-GCM length limit");
    let provision_time_secret = export_provision_time_secret(&ctx);
    let secondary_uid = export_secondary_uid(&ctx);

    // Serialize the result
    let envlp = proto::ProvisionEnvelope {
        public_key: vec![],
        body: ciphertext,
        encapped_key_v2: encapped_key,
    };
    Ok(EncryptedProvisionMessage {
        envelope: envlp.encode_to_vec(),
        provision_time_secret,
        secondary_uid,
    })
}

#[cfg(test)]
mod test {
    use assert_matches::assert_matches;
    use test_case::test_case;

    use super::*;

    /// The length of an AES-256-GCM tag
    const TAG_SIZE: usize = 16;

    impl Clone for RecvProvisionCiphertextState {
        fn clone(&self) -> Self {
            Self {
                psk: self.psk,
                sk: self.sk.clone(),
                pk: self.pk.clone(),
                provisioning_ty: self.provisioning_ty,
            }
        }
    }

    /// Encrypts `msg` to `recip` and parses the resulting envelope, so tests can inspect and tamper with its fields
    fn encrypt_to(recip: &RecvProvisionCiphertextState, msg: &[u8]) -> proto::ProvisionEnvelope {
        let envlp = encrypt_provision_message(
            &mut rand::rng(),
            recip.psk(),
            recip.public_key(),
            msg,
            recip.provisioning_ty,
        )
        .expect("valid public key")
        .envelope;
        proto::ProvisionEnvelope::decode(&*envlp).expect("valid protobuf")
    }

    /// Checks correctness of `ProvisionMessage`/`RegistrationProvisionMessage` encryption
    #[test_case(0; "empty")]
    #[test_case(1; "one byte")]
    #[test_case(15; "one less than block")]
    #[test_case(16; "exactly one block")]
    #[test_case(17; "one more than block")]
    #[test_case(1000; "many blocks")]
    fn round_trip(len: usize) {
        let mut rng = rand::rng();

        for provisioning_ty in [ProvisioningType::Link, ProvisioningType::Rereg] {
            let recipient = RecvProvisionCiphertextState::generate(&mut rng, provisioning_ty);
            let msg: Vec<u8> = (0..=u8::MAX).cycle().take(len).collect();
            let psk = recipient.psk();

            // Check that a round-trip with the correct provisioning type succeeds, and that both sides get the same
            // provision-time secret and secondary unique ID
            let EncryptedProvisionMessage {
                envelope: envlp,
                provision_time_secret: primary_pts,
                secondary_uid: primary_uid,
            } = encrypt_provision_message(
                &mut rand::rng(),
                psk,
                recipient.public_key(),
                &msg,
                provisioning_ty,
            )
            .expect("valid public key");
            let DecryptedProvisionEnvelope {
                provision_message: decrypted,
                provision_time_secret: secondary_pts,
                secondary_uid,
            } = recipient
                .clone()
                .decrypt_envelope(&envlp)
                .expect("valid envelope");
            assert_eq!(decrypted, msg);
            assert_eq!(primary_pts, secondary_pts);
            assert_eq!(primary_uid, secondary_uid);
            assert_ne!(primary_pts, primary_uid);

            // Check the shape of the envelope. The v1 public key field must be absent so that v1 clients reject it.
            let envlp = proto::ProvisionEnvelope::decode(&*envlp).expect("valid protobuf");
            assert_eq!(envlp.public_key, b"");
            assert_eq!(envlp.encapped_key_v2.len(), ENCAPPED_KEY_SIZE);
            assert_eq!(envlp.body.len(), len + TAG_SIZE);

            // Check that a round-trip with the incorrect provisioning type fails
            let envlp = encrypt_provision_message(
                &mut rand::rng(),
                psk,
                recipient.public_key(),
                &msg,
                !provisioning_ty,
            )
            .expect("valid public key")
            .envelope;
            assert_matches!(
                recipient.clone().decrypt_envelope(&envlp),
                Err(ProvisioningError::InvalidHpkeSealedMessage)
            );
        }
    }

    /// Checks that every generated state has a distinct keypair and PSK, and that the public key hash is computed
    /// over the public key
    #[test]
    fn fresh_keys() {
        let first =
            RecvProvisionCiphertextState::generate(&mut rand::rng(), ProvisioningType::Link);
        let second =
            RecvProvisionCiphertextState::generate(&mut rand::rng(), ProvisioningType::Link);

        assert_ne!(first.public_key(), second.public_key());
        assert_ne!(first.public_key_hash(), second.public_key_hash());
        assert_ne!(first.psk(), second.psk());

        assert_eq!(first.public_key_hash(), public_key_hash(first.public_key()));
        assert!(public_key_hash_matches(
            first.public_key(),
            &first.public_key_hash()
        ));
        assert!(!public_key_hash_matches(
            first.public_key(),
            &second.public_key_hash()
        ));
    }

    /// Checks that a public key is only accepted with the right length and hash
    #[test]
    fn verify_public_key_checks_length_and_hash() {
        let secondary =
            RecvProvisionCiphertextState::generate(&mut rand::rng(), ProvisioningType::Link);
        let other =
            RecvProvisionCiphertextState::generate(&mut rand::rng(), ProvisioningType::Link);
        let public_key = secondary.public_key();

        assert_eq!(
            &verify_public_key(public_key, &secondary.public_key_hash()).expect("matching hash"),
            public_key
        );
        assert_matches!(
            verify_public_key(public_key, &other.public_key_hash()),
            Err(ProvisioningError::PublicKeyHashMismatch)
        );
        for len in [0, PUBKEY_SIZE - 1, PUBKEY_SIZE + 1] {
            let mut wrong_len = public_key.to_vec();
            wrong_len.resize(len, 0);
            assert_matches!(
                verify_public_key(&wrong_len, &secondary.public_key_hash()),
                Err(ProvisioningError::MalformedPubkey),
                "length {len}"
            );
        }
    }

    /// Checks that encrypting the same message to the same secondary twice yields distinct provision-time secrets and
    /// secondary unique IDs
    #[test]
    fn fresh_exported_values() {
        let recipient =
            RecvProvisionCiphertextState::generate(&mut rand::rng(), ProvisioningType::Link);
        let [first, second] = std::array::from_fn(|_| {
            encrypt_provision_message(
                &mut rand::rng(),
                recipient.psk(),
                recipient.public_key(),
                b"hello",
                ProvisioningType::Link,
            )
            .expect("valid public key")
        });
        assert_ne!(first.provision_time_secret, second.provision_time_secret);
        assert_ne!(first.secondary_uid, second.secondary_uid);
    }

    /// Checks that encrypting to an invalid MLKEM1024-P384 public key fails
    #[test]
    fn encrypt_invalid_public_key() {
        // The 12-bit value 0xfff exceeds the modulus 3329. Non-canonical public key should cause encapsulation to fail.
        let invalid_public_key = [0xff; PUBKEY_SIZE];

        assert_matches!(
            encrypt_provision_message(
                &mut rand::rng(),
                &[0; 32],
                &invalid_public_key,
                b"hello",
                ProvisioningType::Link,
            ),
            Err(ProvisioningError::MalformedPubkey)
        );
    }

    /// Checks that malformed serialized envelopes are rejected
    #[test]
    fn malformed_serialized() {
        let recipient =
            RecvProvisionCiphertextState::generate(&mut rand::rng(), ProvisioningType::Link);
        let envlp = encrypt_to(&recipient, b"hello");

        assert_matches!(
            recipient.clone().decrypt_envelope(&[0xff]),
            Err(ProvisioningError::InvalidProtobuf)
        );

        let missing_encapped_key = proto::ProvisionEnvelope {
            encapped_key_v2: vec![],
            ..envlp.clone()
        };
        assert_matches!(
            recipient
                .clone()
                .decrypt_envelope(&missing_encapped_key.encode_to_vec()),
            Err(ProvisioningError::MalformedPubkey)
        );

        for len in [ENCAPPED_KEY_SIZE - 1, ENCAPPED_KEY_SIZE + 1] {
            let mut encapped_key = envlp.encapped_key_v2.clone();
            encapped_key.resize(len, 0);
            let wrong_len_key = proto::ProvisionEnvelope {
                encapped_key_v2: encapped_key,
                ..envlp.clone()
            };
            assert_matches!(
                recipient
                    .clone()
                    .decrypt_envelope(&wrong_len_key.encode_to_vec()),
                Err(ProvisioningError::MalformedPubkey),
                "length {len}"
            );
        }

        let missing_body = proto::ProvisionEnvelope {
            body: vec![],
            ..envlp
        };
        assert_matches!(
            recipient
                .clone()
                .decrypt_envelope(&missing_body.encode_to_vec()),
            Err(ProvisioningError::InvalidHpkeSealedMessage)
        );
    }

    /// Checks that a v1 envelope is rejected by a v2 recipient
    #[test]
    fn v1_envelope() {
        let recipient =
            RecvProvisionCiphertextState::generate(&mut rand::rng(), ProvisioningType::Link);
        let v1_recipient = crate::v1::RecvProvisionCiphertextState::generate(&mut rand::rng());
        let envlp = crate::v1::encrypt_provision_message(
            &mut rand::rng(),
            &v1_recipient.public_key(),
            b"hello",
        )
        .expect("valid public key");
        assert_matches!(
            recipient.decrypt_envelope(&envlp),
            Err(ProvisioningError::MalformedPubkey)
        );
    }

    /// Checks that tampering with the `ProvisionEnvelope` body yields an error
    #[test]
    fn tampered_body() {
        let recipient =
            RecvProvisionCiphertextState::generate(&mut rand::rng(), ProvisioningType::Link);
        let envlp = encrypt_to(&recipient, b"a message that spans more than one block");

        // The first and last bytes of the first and last AES blocks of ciphertext, and of the tag
        const AES_BLOCK_SIZE: usize = 16;
        let ciphertext_len = envlp.body.len() - TAG_SIZE;
        assert!(
            ciphertext_len > AES_BLOCK_SIZE,
            "message spans more than one block"
        );
        let positions = [
            0,
            AES_BLOCK_SIZE - 1,
            ciphertext_len - AES_BLOCK_SIZE,
            ciphertext_len - 1,
            ciphertext_len,
            envlp.body.len() - 1,
        ];

        for i in positions {
            let mut body = envlp.body.clone();
            body[i] ^= 0x01;
            let tampered = proto::ProvisionEnvelope {
                body,
                ..envlp.clone()
            };
            assert_matches!(
                recipient
                    .clone()
                    .decrypt_envelope(&tampered.encode_to_vec()),
                Err(ProvisioningError::InvalidHpkeSealedMessage),
                "byte {i}"
            );
        }
    }

    /// Checks that tampering with the encapsulated key yields an error
    #[test]
    fn tampered_encapped_key() {
        let recipient =
            RecvProvisionCiphertextState::generate(&mut rand::rng(), ProvisioningType::Link);
        let envlp = encrypt_to(&recipient, b"hello");

        // The encapsulated key is the ML-KEM-1024 ciphertext, which is c1 (1408 B) || c2 (160 B), followed by the
        // uncompressed P-384 point 0x04 || x (48 B) || y (48 B). Tamper with the first and last bytes of each part.
        const MLKEM_C1_SIZE: usize = 1408;
        const MLKEM_CIPHERTEXT_SIZE: usize = 1568;
        const P384_COORDINATE_SIZE: usize = 48;
        const _: () =
            assert!(MLKEM_CIPHERTEXT_SIZE + 1 + 2 * P384_COORDINATE_SIZE == ENCAPPED_KEY_SIZE);
        let positions = [
            0,
            MLKEM_C1_SIZE - 1,
            MLKEM_C1_SIZE,
            MLKEM_CIPHERTEXT_SIZE - 1,
            MLKEM_CIPHERTEXT_SIZE,
            MLKEM_CIPHERTEXT_SIZE + 1,
            MLKEM_CIPHERTEXT_SIZE + P384_COORDINATE_SIZE,
            MLKEM_CIPHERTEXT_SIZE + P384_COORDINATE_SIZE + 1,
            ENCAPPED_KEY_SIZE - 1,
        ];

        for i in positions {
            let mut encapped_key = envlp.encapped_key_v2.clone();
            encapped_key[i] ^= 0x01;
            let tampered = proto::ProvisionEnvelope {
                encapped_key_v2: encapped_key,
                ..envlp.clone()
            };
            assert_matches!(
                recipient
                    .clone()
                    .decrypt_envelope(&tampered.encode_to_vec()),
                Err(ProvisioningError::InvalidHpkeSealedMessage),
                "byte {i}"
            );
        }
    }

    /// Checks that an envelope encrypted to a different public key or with a different PSK is rejected
    #[test]
    fn wrong_keys() {
        let recipient =
            RecvProvisionCiphertextState::generate(&mut rand::rng(), ProvisioningType::Link);
        let other =
            RecvProvisionCiphertextState::generate(&mut rand::rng(), ProvisioningType::Link);

        // Right PSK, wrong public key
        let envlp = encrypt_provision_message(
            &mut rand::rng(),
            recipient.psk(),
            other.public_key(),
            b"hello",
            ProvisioningType::Link,
        )
        .expect("valid public key")
        .envelope;
        assert_matches!(
            recipient.clone().decrypt_envelope(&envlp),
            Err(ProvisioningError::InvalidHpkeSealedMessage)
        );

        // Right public key, wrong PSK
        let envlp = encrypt_provision_message(
            &mut rand::rng(),
            other.psk(),
            recipient.public_key(),
            b"hello",
            ProvisioningType::Link,
        )
        .expect("valid public key")
        .envelope;
        assert_matches!(
            recipient.clone().decrypt_envelope(&envlp),
            Err(ProvisioningError::InvalidHpkeSealedMessage)
        );
    }

    const KNOWN_ANSWER_TESTS: &str = include_str!("v2_test_vectors.jsonl");

    /// Deserializes a [`ProvisioningType`] from the names used in [`KNOWN_ANSWER_TESTS`]
    #[derive(serde::Deserialize)]
    #[serde(remote = "ProvisioningType")]
    enum ProvisioningTypeName {
        #[serde(rename = "linkdevice")]
        Link,
        #[serde(rename = "rereg")]
        Rereg,
    }

    /// One line of [`KNOWN_ANSWER_TESTS`]. All fields but `description` and `prov_type` are hex-encoded.
    #[derive(serde::Deserialize)]
    struct TestVector {
        description: String,
        #[serde(with = "ProvisioningTypeName")]
        prov_type: ProvisioningType,
        #[serde(with = "hex")]
        ikm: [u8; 64],
        #[serde(with = "hex")]
        psk: [u8; 32],
        #[serde(with = "hex")]
        payload: Vec<u8>,
        #[serde(with = "hex")]
        encap_randomness: [u8; ENCAPS_RANDOMNESS_SIZE],
        #[serde(with = "hex")]
        dk: [u8; 32],
        #[serde(with = "hex")]
        ek: Vec<u8>,
        #[serde(with = "hex")]
        pkh: [u8; 32],
        #[serde(with = "hex")]
        provision_envelope: Vec<u8>,
        #[serde(with = "hex")]
        pts: [u8; 32],
        #[serde(with = "hex")]
        secondary_uid: [u8; 32],
    }

    /// Checks key derivation, encryption, and decryption against [`KNOWN_ANSWER_TESTS`]
    #[test]
    fn known_answers() {
        let tests = KNOWN_ANSWER_TESTS.lines().filter(|line| !line.is_empty());
        let mut num_tests = 0;
        for line in tests {
            let TestVector {
                description,
                prov_type,
                ikm,
                psk,
                payload,
                encap_randomness,
                dk,
                ek,
                pkh,
                provision_envelope,
                pts,
                secondary_uid: uid,
            } = serde_json::from_str(line).expect("valid test vector");

            // Check key derivation
            let recipient = RecvProvisionCiphertextState::new(&ikm, &psk, prov_type);
            assert!(
                recipient.sk == HpkePrivateKey::new(dk.to_vec()),
                "{description}: dk"
            );
            assert_eq!(recipient.public_key().as_slice(), ek, "{description}: ek");
            assert_eq!(recipient.public_key_hash(), pkh, "{description}: pkh");

            // Check the computed envelope, provision-time secret, and secondary unique ID match the expected ones
            let EncryptedProvisionMessage {
                envelope: computed_envelope,
                provision_time_secret: primary_pts,
                secondary_uid: primary_uid,
            } = encrypt_provision_message_deterministic(
                &encap_randomness,
                recipient.psk(),
                recipient.public_key(),
                &payload,
                prov_type,
            )
            .expect("valid public key");
            assert_eq!(
                computed_envelope, provision_envelope,
                "{description}: provision_envelope"
            );
            assert_eq!(primary_pts, pts, "{description}: primary's pts");
            assert_eq!(primary_uid, uid, "{description}: primary's secondary_uid");

            // Check that decryption produces the same payload, provision-time secret, and secondary unique ID
            let DecryptedProvisionEnvelope {
                provision_message: decrypted,
                provision_time_secret: secondary_pts,
                secondary_uid,
            } = recipient
                .decrypt_envelope(&provision_envelope)
                .expect("valid envelope");
            assert_eq!(decrypted, payload, "{description}: payload");
            assert_eq!(secondary_pts, pts, "{description}: secondary's pts");
            assert_eq!(
                secondary_uid, uid,
                "{description}: secondary's secondary_uid"
            );

            num_tests += 1;
        }

        // Check the test vectors were actually parsed
        assert_eq!(num_tests, 16);
    }
}
