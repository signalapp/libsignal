//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

//! Defines an `hpke-rs` provider for MLKEM1024-P384 with AES-256-GCM and TurboSHAKE256

use hmac::digest::{ExtendableOutput as _, Update as _};
use hpke_rs_crypto::error::Error as HpkeError;
use hpke_rs_crypto::types::{
    AeadAlgorithm, KemAlgorithm, SingleStageKdfAlgorithm, TwoStageKdfAlgorithm,
};
use hpke_rs_crypto::{HpkeCrypto, TryCryptoRng, TryRng};
use libcrux_ml_kem::mlkem1024::{
    self, MlKem1024Ciphertext, MlKem1024PrivateKey, MlKem1024PublicKey,
};
use signal_crypto::{Aes256GcmDecryption, Aes256GcmEncryption};
use turboshake::TurboShake256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// The length of an MLKEM1024-P384 decapsulation key in its seed form
const SEED_SIZE: usize = 32;

/// The length of an ML-KEM-1024 decapsulation key in its 64-byte seed form, `d || z`
const MLKEM_SEED_SIZE: usize = 64;

/// The number of random bytes ML-KEM encapsulation consumes
const MLKEM_ENCAPS_RANDOMNESS_SIZE: usize = 32;

/// The length of a P-384 scalar, which is also the length of the seed it is sampled from
const P384_SCALAR_SIZE: usize = 48;

/// The length of an uncompressed SEC1 P-384 point
const P384_POINT_SIZE: usize = 1 + 2 * P384_SCALAR_SIZE;

/// The number of random bytes MLKEM1024-P384 encapsulation consumes: the ML-KEM randomness followed by the seed for
/// the ephemeral P-384 scalar
pub(super) const ENCAPS_RANDOMNESS_SIZE: usize = MLKEM_ENCAPS_RANDOMNESS_SIZE + P384_SCALAR_SIZE;

/// The domain separation label for the hybrid KEM combiner
const COMBINER_LABEL: &[u8] = b"MLKEM1024-P384";

/// An implementation of [`HpkeCrypto`] that only supports the ciphersuite used by provisioning v2:
/// MLKEM1024-P384, TurboSHAKE256, and AES-256-GCM.
///
/// MLKEM1024-P384 is the hybrid KEM defined in [draft-irtf-cfrg-concrete-hybrid-kems], with the HPKE integration from
/// [draft-ietf-hpke-pq]. Encapsulation keys are `ek_PQ || ek_T` and ciphertexts are `ct_PQ || ct_T`, where the P-384
/// components are uncompressed SEC1 points. Decapsulation keys are represented in their 32-byte seed form, and expanded
/// on every use.
///
/// [draft-irtf-cfrg-concrete-hybrid-kems]: https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-concrete-hybrid-kems-03
/// [draft-ietf-hpke-pq]: https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq-05
#[derive(Debug)]
pub(super) struct CryptoProvider;

impl HpkeCrypto for CryptoProvider {
    type HpkePrng = OneTimePrefilledRng;

    fn name() -> String {
        "SignalProvisioningHpkeCryptoProvider".into()
    }

    fn supports_kdf(alg: hpke_rs_crypto::types::KdfAlgorithm) -> Result<(), HpkeError> {
        match alg {
            hpke_rs_crypto::types::KdfAlgorithm::TurboShake256 => Ok(()),
            _ => Err(HpkeError::UnknownKdfAlgorithm),
        }
    }

    fn supports_kem(alg: KemAlgorithm) -> Result<(), HpkeError> {
        match alg {
            KemAlgorithm::MlKem1024P384 => Ok(()),
            _ => Err(HpkeError::UnknownKemAlgorithm),
        }
    }

    fn supports_aead(alg: AeadAlgorithm) -> Result<(), HpkeError> {
        match alg {
            AeadAlgorithm::Aes256Gcm => Ok(()),
            _ => Err(HpkeError::UnknownAeadAlgorithm),
        }
    }

    fn kdf_extract(
        _alg: TwoStageKdfAlgorithm,
        _salt: &[u8],
        _ikm: &[u8],
    ) -> Result<Vec<u8>, HpkeError> {
        Err(HpkeError::UnknownKdfAlgorithm)
    }

    fn kdf_expand(
        _alg: TwoStageKdfAlgorithm,
        _prk: &[u8],
        _info: &[u8],
        _output_size: usize,
    ) -> Result<Vec<u8>, HpkeError> {
        Err(HpkeError::UnknownKdfAlgorithm)
    }

    fn kdf_derive(
        alg: SingleStageKdfAlgorithm,
        ikm: &[u8],
        l: usize,
    ) -> Result<Vec<u8>, HpkeError> {
        match alg {
            SingleStageKdfAlgorithm::TurboShake256 => {}
            _ => return Err(HpkeError::UnknownKdfAlgorithm),
        }

        let output = TurboShake256::default()
            .chain(ikm)
            .finalize_boxed(l)
            .into_vec();
        Ok(output)
    }

    fn dh(_alg: KemAlgorithm, _pk: &[u8], _sk: &[u8]) -> Result<Vec<u8>, HpkeError> {
        unimplemented!("unused with MLKEM1024-P384");
    }

    fn secret_to_public(_alg: KemAlgorithm, _sk: &[u8]) -> Result<Vec<u8>, HpkeError> {
        unimplemented!("unused with MLKEM1024-P384");
    }

    fn dh_validate_sk(_alg: KemAlgorithm, _sk: &[u8]) -> Result<Vec<u8>, HpkeError> {
        unimplemented!("unused with MLKEM1024-P384");
    }

    fn kem_key_gen(
        _alg: KemAlgorithm,
        _prng: &mut Self::HpkePrng,
    ) -> Result<(Vec<u8>, Vec<u8>), HpkeError> {
        unimplemented!("hpke-rs generates MLKEM1024-P384 keys with kem_key_gen_derand");
    }

    fn kem_key_gen_derand(alg: KemAlgorithm, seed: &[u8]) -> Result<(Vec<u8>, Vec<u8>), HpkeError> {
        match alg {
            KemAlgorithm::MlKem1024P384 => {}
            _ => return Err(HpkeError::UnknownKemAlgorithm),
        }

        let seed: &[u8; SEED_SIZE] = seed
            .try_into()
            .map_err(|_| HpkeError::InsufficientRandomness)?;
        let ExpandedKeyPair { ek_pq, ek_t, .. } = expand_seed(seed);
        Ok(([&ek_pq.as_slice()[..], &ek_t].concat(), seed.to_vec()))
    }

    fn kem_encaps(
        _alg: KemAlgorithm,
        _pk_r: &[u8],
        _prng: &mut Self::HpkePrng,
    ) -> Result<(Vec<u8>, Vec<u8>), HpkeError> {
        unimplemented!("hpke-rs only calls this if kem_encaps_derand is unsupported");
    }

    fn kem_encaps_derand(
        alg: KemAlgorithm,
        pk_r: &[u8],
        randomness: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), HpkeError> {
        match alg {
            KemAlgorithm::MlKem1024P384 => {}
            _ => return Err(HpkeError::UnknownKemAlgorithm),
        }

        let randomness: &[u8; ENCAPS_RANDOMNESS_SIZE] = randomness
            .try_into()
            .map_err(|_| HpkeError::InsufficientRandomness)?;
        let (randomness_pq, seed_e) = randomness
            .split_first_chunk::<MLKEM_ENCAPS_RANDOMNESS_SIZE>()
            .expect("randomness is long enough");
        let (ek_pq, ek_t) = parse_public_key(pk_r).ok_or(HpkeError::KemInvalidPublicKey)?;
        // Cannot panic because parse_public_key checked the length
        let ek_t_bytes = &pk_r[MlKem1024PublicKey::len()..];

        let (ct_pq, ss_pq) = mlkem1024::encapsulate(&ek_pq, *randomness_pq);

        let sk_e = libcrux_p384::PrivateKey::try_from(seed_e)
            .expect("uniform 48 B strings are valid P-384 secret keys except with prob 2^-192");
        let mut ct_t = [0; P384_POINT_SIZE];
        libcrux_p384::PublicKey::from(&sk_e).to_uncompressed(&mut ct_t);
        let ss_t = ek_t.ecdh(&sk_e);

        let shared_secret = combine(ss_pq.as_slice(), ss_t.as_ref(), &ct_t, ek_t_bytes);
        Ok((shared_secret, [&ct_pq.as_slice()[..], &ct_t].concat()))
    }

    fn kem_decaps(alg: KemAlgorithm, ct: &[u8], sk_r: &[u8]) -> Result<Vec<u8>, HpkeError> {
        match alg {
            KemAlgorithm::MlKem1024P384 => {}
            _ => return Err(HpkeError::UnknownKemAlgorithm),
        }

        let (ct_pq, ct_t) = ct
            .split_at_checked(MlKem1024Ciphertext::len())
            .ok_or(HpkeError::KemInvalidCiphertext)?;
        let ct_pq =
            MlKem1024Ciphertext::try_from(ct_pq).map_err(|_| HpkeError::KemInvalidCiphertext)?;
        let pk_e = libcrux_p384::PublicKey::from_uncompressed(ct_t)
            .map_err(|_| HpkeError::KemInvalidCiphertext)?;
        let seed: &[u8; SEED_SIZE] = sk_r
            .try_into()
            .map_err(|_| HpkeError::KemInvalidSecretKey)?;
        let ExpandedKeyPair {
            dk_pq, dk_t, ek_t, ..
        } = expand_seed(seed);

        let ss_pq = mlkem1024::decapsulate(&dk_pq, &ct_pq);
        let ss_t = pk_e.ecdh(&dk_t);
        Ok(combine(ss_pq.as_slice(), ss_t.as_ref(), ct_t, &ek_t))
    }

    fn aead_seal(
        alg: AeadAlgorithm,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        msg: &[u8],
    ) -> Result<Vec<u8>, HpkeError> {
        match alg {
            AeadAlgorithm::Aes256Gcm => {}
            _ => return Err(HpkeError::UnknownAeadAlgorithm),
        }

        let mut enc =
            Aes256GcmEncryption::new(key, nonce, aad).map_err(|_| HpkeError::AeadInvalidNonce)?;
        let mut output = Vec::with_capacity(msg.len() + Aes256GcmEncryption::TAG_SIZE);
        output.extend_from_slice(msg);
        enc.encrypt(&mut output);
        output.extend_from_slice(&enc.compute_tag());
        Ok(output)
    }

    fn aead_open(
        alg: AeadAlgorithm,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        msg: &[u8],
    ) -> Result<Vec<u8>, HpkeError> {
        match alg {
            AeadAlgorithm::Aes256Gcm => {}
            _ => return Err(HpkeError::UnknownAeadAlgorithm),
        }

        let mut dec =
            Aes256GcmDecryption::new(key, nonce, aad).map_err(|_| HpkeError::AeadInvalidNonce)?;
        let (msg, tag) = msg
            .split_last_chunk::<{ Aes256GcmDecryption::TAG_SIZE }>()
            .ok_or(HpkeError::AeadInvalidCiphertext)?;
        let mut output = msg.to_vec();
        dec.decrypt(&mut output);
        dec.verify_tag(tag).map_err(|_| HpkeError::AeadOpenError)?;
        Ok(output)
    }
}

/// The component keys of an MLKEM1024-P384 key pair
struct ExpandedKeyPair {
    dk_pq: MlKem1024PrivateKey,
    ek_pq: MlKem1024PublicKey,
    dk_t: libcrux_p384::PrivateKey,
    ek_t: [u8; P384_POINT_SIZE],
}

/// Expands an MLKEM1024-P384 decapsulation key seed into its component key pairs
fn expand_seed(seed: &[u8; SEED_SIZE]) -> ExpandedKeyPair {
    let expanded = Zeroizing::new(libcrux_sha3::shake256::<
        { MLKEM_SEED_SIZE + P384_SCALAR_SIZE },
    >(seed));
    let (seed_pq, seed_t) = expanded
        .split_first_chunk::<MLKEM_SEED_SIZE>()
        .expect("expanded seed is long enough");

    let (dk_pq, ek_pq) = mlkem1024::generate_key_pair(*seed_pq).into_parts();
    let dk_t = libcrux_p384::PrivateKey::try_from(seed_t)
        .expect("uniform 48 B strings are valid P-384 secret keys except with prob 2^-192");
    let mut ek_t = [0; P384_POINT_SIZE];
    libcrux_p384::PublicKey::from(&dk_t).to_uncompressed(&mut ek_t);

    ExpandedKeyPair {
        dk_pq,
        ek_pq,
        dk_t,
        ek_t,
    }
}

/// The C2PRI combiner from draft-irtf-cfrg-hybrid-kems: `SHA3-256(ss_PQ || ss_T || ct_T || ek_T || label)`
fn combine(ss_pq: &[u8], ss_t: &[u8], ct_t: &[u8], ek_t: &[u8]) -> Vec<u8> {
    let mut hasher = libcrux_sha3::Sha3_256Hasher::new();
    for input in [ss_pq, ss_t, ct_t, ek_t, COMBINER_LABEL] {
        hasher
            .update(input)
            .expect("SHA3 accepts input of any length");
    }
    hasher.finish_to_owned().to_vec()
}

/// Parses a serialized MLKEM1024-P384 public key, returning `None` if it has the wrong length, the ML-KEM-1024 part is
/// not canonically encoded (FIPS 203 §7.2), or the P-384 part is not an uncompressed point on the curve.
fn parse_public_key(pk: &[u8]) -> Option<(MlKem1024PublicKey, libcrux_p384::PublicKey)> {
    let (ek_pq, ek_t) = pk.split_at_checked(MlKem1024PublicKey::len())?;
    let ek_pq = MlKem1024PublicKey::try_from(ek_pq).ok()?;
    let ek_t = libcrux_p384::PublicKey::from_uncompressed(ek_t).ok()?;
    mlkem1024::validate_public_key(&ek_pq).then_some((ek_pq, ek_t))
}

/// Returns `true` iff `pk` is a validly encoded MLKEM1024-P384 public key
pub(super) fn is_valid_public_key(pk: &[u8; super::PUBKEY_SIZE]) -> bool {
    parse_public_key(pk).is_some()
}

/// An RNG which already contains all the bytes it will ever return, and can only be called once, for
/// [`ENCAPS_RANDOMNESS_SIZE`] bytes. This exists so we can make a single HPKE encapsulation deterministic for
/// known-answer tests.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(super) struct OneTimePrefilledRng(Option<[u8; ENCAPS_RANDOMNESS_SIZE]>);

/// Error indicating that the desired operation on a [`OneTimePrefilledRng`] is not supported.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub(super) struct NotSupported;

impl OneTimePrefilledRng {
    pub(super) fn new(randomness: Option<&[u8; ENCAPS_RANDOMNESS_SIZE]>) -> Self {
        OneTimePrefilledRng(randomness.copied())
    }
}

impl TryRng for OneTimePrefilledRng {
    type Error = NotSupported;

    fn try_next_u32(&mut self) -> Result<u32, NotSupported> {
        Err(NotSupported)
    }

    fn try_next_u64(&mut self) -> Result<u64, NotSupported> {
        Err(NotSupported)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), NotSupported> {
        let dst: &mut [u8; ENCAPS_RANDOMNESS_SIZE] = dst.try_into().map_err(|_| NotSupported)?;

        let src_slice = self.0.as_ref().ok_or(NotSupported)?;
        *dst = *src_slice;

        // Zeroize the contents of this RNG and mark it None
        self.0.zeroize();

        Ok(())
    }
}

impl TryCryptoRng for OneTimePrefilledRng {}

#[cfg(test)]
mod test {
    use std::convert::Infallible;

    use hpke::{Kem as _, Serializable as _};
    use hpke_rs::{Hpke, Mode};
    use hpke_rs_crypto::types::KdfAlgorithm;
    use rand::Rng as _;

    use super::*;

    /// An RNG that returns the given bytes in order, so the `hpke` crate consumes the same randomness as our provider.
    // This is needed separately from `super::OneTimePrefilledRng` because `hpke` makes two separate calls for
    // randomness (first MLKEM, then P-384), and the other one only permits one call.
    struct PrefilledRng<'a>(&'a [u8]);

    impl TryRng for PrefilledRng<'_> {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            unimplemented!()
        }

        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            unimplemented!()
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
            let (bytes, rest) = self.0.split_at(dst.len());
            dst.copy_from_slice(bytes);
            self.0 = rest;
            Ok(())
        }
    }

    impl TryCryptoRng for PrefilledRng<'_> {}

    /// Checks that our provider agrees with the `hpke` crate on PSK-mode encapsulation, decapsulation, and export
    #[test]
    fn matches_hpke_crate() {
        type Kem = hpke::kem::MlKem1024P384;
        type Kdf = hpke::kdf::KdfTurboShake256;
        type Aead = hpke::aead::AesGcm256;

        let mut rng = rand::rng();
        let ikm: [u8; 32] = rng.random();
        let psk: [u8; 32] = rng.random();
        let randomness: [u8; ENCAPS_RANDOMNESS_SIZE] = rng.random();
        let (info, psk_id, exporter_context) = (b"info", b"psk id", b"exporter context");

        let mut ours = Hpke::<CryptoProvider>::new_with_rng(
            Mode::Psk,
            KemAlgorithm::MlKem1024P384,
            KdfAlgorithm::TurboShake256,
            AeadAlgorithm::Aes256Gcm,
            OneTimePrefilledRng::new(Some(&randomness)),
        );
        let (our_sk, our_pk) = ours.derive_key_pair(&ikm).unwrap().into_keys();
        let (our_enc, our_sender) = ours
            .setup_sender(&our_pk, info, Some(&psk), Some(psk_id), None)
            .unwrap();
        let our_receiver = ours
            .setup_receiver(&our_enc, &our_sk, info, Some(&psk), Some(psk_id), None)
            .unwrap();

        let (their_sk, their_pk) = Kem::derive_keypair(&ikm);
        let psk_bundle = hpke::PskBundle::new(&psk, psk_id).unwrap();
        let (their_enc, their_sender) = hpke::setup_sender_with_rng::<Aead, Kdf, Kem>(
            &hpke::OpModeS::Psk(psk_bundle),
            &their_pk,
            info,
            &mut PrefilledRng(&randomness),
        )
        .unwrap();
        let their_receiver = hpke::setup_receiver::<Aead, Kdf, Kem>(
            &hpke::OpModeR::Psk(psk_bundle),
            &their_sk,
            &their_enc,
            info,
        )
        .unwrap();

        assert_eq!(our_pk.as_slice(), their_pk.to_bytes().as_slice());
        assert_eq!(our_enc, their_enc.to_bytes().as_slice());

        let mut their_export = [0; 32];
        their_sender
            .export(exporter_context, &mut their_export)
            .unwrap();
        let mut their_receiver_export = [0; 32];
        their_receiver
            .export(exporter_context, &mut their_receiver_export)
            .unwrap();
        assert_eq!(their_receiver_export, their_export);
        assert_eq!(
            our_sender.export(exporter_context, 32).unwrap(),
            their_export
        );
        assert_eq!(
            our_receiver.export(exporter_context, 32).unwrap(),
            their_export
        );
    }
}
