//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

use libsignal_bridge_macros::*;
use libsignal_bridge_types::provisioning::{
    BridgeDecryptedProvisionEnvelope, BridgeEncryptedProvisionMessage, ProvisioningOrArgumentError,
    ProvisioningPublicKey, ProvisioningPublicKeyV2, RecvProvisionCiphertextStateV2,
};
use libsignal_core::curve::KeyType;
use libsignal_protocol::SignalProtocolError;
use libsignal_provisioning::v1::{RecvProvisionCiphertextState, encrypt_provision_message};
use libsignal_provisioning::{ProvisioningError, ProvisioningType, v2};
use rand::TryRngCore as _;

use crate::support::*;
use crate::*;

bridge_handle_fns!(ProvisioningPublicKey, clone = false);
bridge_handle_fns!(ProvisioningPublicKeyV2, clone = false);
bridge_handle_fns!(RecvProvisionCiphertextState, clone = false);
bridge_handle_fns!(RecvProvisionCiphertextStateV2, clone = false);

// No `nice`. The app-language constructors need the raw handle.
#[bridge_fn]
fn ProvisioningPublicKey_Deserialize(pubkey_bytes: &[u8]) -> ProvisioningPublicKey {
    ProvisioningPublicKey(pubkey_bytes.into())
}

#[bridge_fn(nice = true)]
fn ProvisioningPublicKey_Serialize(key: BridgeHandleRef<'_, ProvisioningPublicKey>) -> Vec<u8> {
    key.0.to_vec()
}

// Node has no nice converter for returning an owned handle
#[bridge_fn(nice = true, nice_node = false)]
fn RecvProvisionCiphertextState_Generate() -> RecvProvisionCiphertextState {
    let mut rng = rand::rngs::OsRng.unwrap_err();
    RecvProvisionCiphertextState::generate(&mut rng)
}

// Node has no `nice` converter for returning an owned handle
#[bridge_fn(nice = true, nice_node = false)]
fn RecvProvisionCiphertextState_GetPublicKey(
    state: BridgeHandleRef<'_, RecvProvisionCiphertextState>,
) -> ProvisioningPublicKey {
    ProvisioningPublicKey(state.public_key().into())
}

#[bridge_fn(nice = true)]
fn RecvProvisionCiphertextState_DecryptEnvelope(
    state: BridgeHandleRef<'_, RecvProvisionCiphertextState>,
    envelope: &[u8],
) -> Result<Vec<u8>, ProvisioningError> {
    state.decrypt_envelope(envelope)
}

#[bridge_fn(nice = true)]
fn Provisioning_EncryptProvisionMessage(
    secondary_public_key: BridgeHandleRef<'_, ProvisioningPublicKey>,
    provision_message: &[u8],
) -> Result<Vec<u8>, SignalProtocolError> {
    // This function only fails on a bad public key. We report that explicitly as a key error, since
    // apps treat a ProvisioningError as an invalid message.
    let pubkey_bytes = &*secondary_public_key.0;
    let secondary_public_key = pubkey_bytes
        .try_into()
        .map_err(|_| SignalProtocolError::BadKeyLength(KeyType::Djb, pubkey_bytes.len()))?;
    let mut rng = rand::rngs::OsRng.unwrap_err();
    encrypt_provision_message(&mut rng, secondary_public_key, provision_message).map_err(
        |e| match e {
            ProvisioningError::InvalidPubkeyVer(key_type) => {
                SignalProtocolError::BadKeyType(key_type)
            }
            ProvisioningError::MalformedPubkey
            | ProvisioningError::InvalidProtobuf
            | ProvisioningError::MalformedBody
            | ProvisioningError::InvalidBodyVer(_)
            | ProvisioningError::NonContributoryKey
            | ProvisioningError::InvalidMac
            | ProvisioningError::InvalidPadding
            | ProvisioningError::InvalidHpkeSealedMessage
            | ProvisioningError::PublicKeyHashMismatch => {
                unreachable!("encryption of a 33-byte key only fails on its type byte, but got {e}")
            }
        },
    )
}

#[bridge_fn(nice = true)]
fn ProvisioningV2_EncryptProvisionMessage(
    secondary_public_key: BridgeHandleRef<'_, ProvisioningPublicKeyV2>,
    psk: [u8; 32],
    provision_message: &[u8],
    provisioning_type: AsType<ProvisioningType, u8>,
    linking_secrets_blob: Option<Vec<u8>>,
) -> Result<BridgeEncryptedProvisionMessage, ProvisioningError> {
    let mut rng = rand::rngs::OsRng.unwrap_err();
    let encrypted = v2::encrypt_provision_message(
        &mut rng,
        &psk,
        &secondary_public_key.0,
        provision_message,
        provisioning_type.into_inner(),
    )?;
    Ok(BridgeEncryptedProvisionMessage::new(
        encrypted,
        linking_secrets_blob.as_deref(),
    ))
}

// No `nice`. The app-language constructors need the raw handle.
#[bridge_fn]
fn ProvisioningPublicKeyV2_Deserialize(
    public_key: &[u8],
    expected_public_key_hash: [u8; 32],
) -> Result<ProvisioningPublicKeyV2, ProvisioningError> {
    v2::verify_public_key(public_key, &expected_public_key_hash).map(ProvisioningPublicKeyV2)
}

// Node has no `nice` converter for returning an owned handle
#[bridge_fn(nice = true, nice_node = false)]
fn RecvProvisionCiphertextStateV2_Generate(
    provisioning_type: AsType<ProvisioningType, u8>,
) -> RecvProvisionCiphertextStateV2 {
    let mut rng = rand::rngs::OsRng.unwrap_err();
    RecvProvisionCiphertextStateV2::new(v2::RecvProvisionCiphertextState::generate(
        &mut rng,
        provisioning_type.into_inner(),
    ))
}

#[bridge_fn(nice = true)]
fn RecvProvisionCiphertextStateV2_GetPublicKey(
    state: BridgeHandleRef<'_, RecvProvisionCiphertextStateV2>,
) -> Vec<u8> {
    state.public_key().to_vec()
}

#[bridge_fn(nice = true)]
fn RecvProvisionCiphertextStateV2_GetPublicKeyHash(
    state: BridgeHandleRef<'_, RecvProvisionCiphertextStateV2>,
) -> [u8; 32] {
    state.public_key_hash()
}

#[bridge_fn(nice = true)]
fn RecvProvisionCiphertextStateV2_GetPsk(
    state: BridgeHandleRef<'_, RecvProvisionCiphertextStateV2>,
) -> Result<[u8; 32], IllegalArgumentError> {
    state.psk()
}

#[bridge_fn(nice = true)]
fn RecvProvisionCiphertextStateV2_DecryptEnvelope(
    state: BridgeHandleRef<'_, RecvProvisionCiphertextStateV2>,
    envelope: &[u8],
) -> Result<BridgeDecryptedProvisionEnvelope, ProvisioningOrArgumentError> {
    state.decrypt_envelope(envelope).map(Into::into)
}
