//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

/**
 * Version 2 of the encryption of the messages a primary device sends to provision (link) a
 * secondary device, which adds a post-quantum KEM and a preshared key from the secondary's
 * provisioning QR code.
 *
 * @module ProvisioningV2
 */

import type { Bytes } from '@signalapp/types';

import type {
  InvalidProvisioningMessageError,
  LibSignalErrorBase,
  ProvisioningPublicKeyMismatch,
} from './Errors.js';
import * as Native from './Native.js';
import * as NativeNice from './NativeNice.js';
import { provisioningTypeArgConverter } from './NiceConverters.js';
import type {
  AuthProvisioningService,
  ProvisioningSession,
  UnauthProvisioningService,
} from './net.js';

/** The kind of provisioning operation a provisioning message is encrypted for. */
export type ProvisioningType =
  /** Linking a new secondary device to an existing account. */
  | 'link'
  /** Re-registering an account on a new device, transferring from the old one. */
  | 'rereg';

/**
 * An encrypted provisioning message, sent from the primary to the secondary.
 *
 * The primary gets one from {@link encryptProvisionMessage} and sends it with
 * {@link AuthProvisioningService.sendProvisioningMessage}. The secondary's
 * {@link ProvisioningSession} receives and decrypts it.
 */
export class ProvisionEnvelope {
  readonly _serialized: Bytes;

  private constructor(serialized: Bytes) {
    this._serialized = serialized;
  }

  static _fromSerialized(serialized: Bytes): ProvisionEnvelope {
    return new ProvisionEnvelope(serialized);
  }

  /**
   * The serialized envelope, for apps that deliver it themselves instead of with
   * {@link AuthProvisioningService.sendProvisioningMessage}. The secondary decrypts it with
   * {@link RecvProvisionCiphertextState.decryptEnvelope}.
   */
  serialize(): Bytes {
    return Uint8Array.from(this._serialized);
  }
}

/**
 * The public key a secondary device uses to receive a {@link ProvisionEnvelope}.
 *
 * The secondary's session from {@link UnauthProvisioningService.openProvisioningSession} generates
 * and uploads it. The primary fetches it with
 * {@link AuthProvisioningService.getProvisioningPublicKey} and encrypts to it with
 * {@link encryptProvisionMessage}.
 */
export class ProvisioningPublicKey {
  readonly _nativeHandle: Native.ProvisioningPublicKeyV2;

  private constructor(handle: Native.ProvisioningPublicKeyV2) {
    this._nativeHandle = handle;
  }

  static _fromNativeHandle(
    handle: Native.ProvisioningPublicKeyV2
  ): ProvisioningPublicKey {
    return new ProvisioningPublicKey(handle);
  }

  /**
   * Wraps a serialized public key that the primary got from somewhere other than the secondary's
   * QR code, such as a server relaying it, once the key is checked against the hash from the QR
   * code.
   *
   * Use this when the secondary uses {@link RecvProvisionCiphertextState} instead of a
   * {@link ProvisioningSession}. `publicKey` is {@link RecvProvisionCiphertextState.publicKey}, and
   * `expectedPublicKeyHash` is the 32-byte {@link RecvProvisionCiphertextState.publicKeyHash} from
   * the secondary's QR code.
   *
   * @throws {ProvisioningPublicKeyMismatch} if `publicKey` doesn't hash to
   *   `expectedPublicKeyHash`, meaning whoever relayed it substituted a key the secondary didn't
   *   generate
   * @throws {InvalidProvisioningMessageError} if `publicKey` has the wrong length
   */
  static verified({
    publicKey,
    expectedPublicKeyHash,
  }: {
    publicKey: Bytes;
    expectedPublicKeyHash: Bytes;
  }): ProvisioningPublicKey {
    return new ProvisioningPublicKey(
      Native.ProvisioningPublicKeyV2_Deserialize(
        publicKey,
        expectedPublicKeyHash
      )
    );
  }
}

/**
 * A secondary device's keypair and preshared key, for apps that carry provisioning messages between
 * devices themselves instead of with a {@link ProvisioningSession}.
 *
 * The secondary makes {@link RecvProvisionCiphertextState.publicKey} available to the primary through any channel, such as its
 * own server, and shows the primary {@link RecvProvisionCiphertextState.publicKeyHash} and {@link RecvProvisionCiphertextState.psk} out of band, as a
 * {@link ProvisioningSession} does in its QR code. The primary checks the key with
 * {@link ProvisioningPublicKey.verified} and encrypts to it with {@link encryptProvisionMessage}.
 *
 * {@link RecvProvisionCiphertextState.decryptEnvelope} can only be called once. It erases the secrets whether or not it
 * succeeds, so generate a new state for every attempt.
 */
export class RecvProvisionCiphertextState {
  readonly _nativeHandle: Native.RecvProvisionCiphertextStateV2;

  private constructor(handle: Native.RecvProvisionCiphertextStateV2) {
    this._nativeHandle = handle;
  }

  /** Generates a new state with a fresh keypair and preshared key. */
  static generate(
    provisioningType: ProvisioningType
  ): RecvProvisionCiphertextState {
    return new RecvProvisionCiphertextState(
      Native.RecvProvisionCiphertextStateV2_Generate(
        provisioningTypeArgConverter(provisioningType)
      )
    );
  }

  /**
   * The serialized public key the primary should encrypt to, which the secondary makes available
   * to the primary. Too large for a QR code.
   */
  get publicKey(): Bytes {
    return NativeNice.RecvProvisionCiphertextStateV2_GetPublicKey({
      state: this,
    });
  }

  /** The 32-byte hash of {@link RecvProvisionCiphertextState.publicKey}, which the secondary shows the primary out of band. */
  get publicKeyHash(): Bytes {
    return NativeNice.RecvProvisionCiphertextStateV2_GetPublicKeyHash({
      state: this,
    });
  }

  /**
   * The 32-byte preshared key, which the secondary shows the primary out of band.
   *
   * @throws {LibSignalErrorBase} with the generic error code if {@link RecvProvisionCiphertextState.decryptEnvelope} has already
   *   been called, which erases it
   */
  get psk(): Bytes {
    return NativeNice.RecvProvisionCiphertextStateV2_GetPsk({ state: this });
  }

  /**
   * Decrypts an envelope from the primary, returning the underlying serialized `ProvisionMessage`
   * or `RegistrationProvisionMessage` and this device's linking secrets blob.
   *
   * This erases the state's secrets whether or not it succeeds, so it can only be called once.
   *
   * @throws {InvalidProvisioningMessageError} if the envelope is malformed, was not encrypted to
   *   this state, or has been tampered with
   * @throws {LibSignalErrorBase} with the generic error code if this has already been called
   */
  decryptEnvelope(envelope: Bytes): DecryptedProvisionEnvelope {
    const { provisionMessage, linkingSecretsBlob } =
      NativeNice.RecvProvisionCiphertextStateV2_DecryptEnvelope({
        state: this,
        envelope,
      });
    return { provisionMessage, linkingSecretsBlob };
  }
}

/** The result of {@link encryptProvisionMessage}. */
export type EncryptedProvisionMessage = Readonly<{
  /** The envelope to send to the secondary. */
  envelope: ProvisionEnvelope;
  /**
   * The linking secrets blob passed to {@link encryptProvisionMessage}, with this secondary's
   * secrets appended.
   *
   * When linking, store this in place of the old blob once
   * {@link AuthProvisioningService.sendProvisioningMessage} succeeds. If sending fails, discard it
   * and keep the old blob. When re-registering, there's no need to store it.
   */
  linkingSecretsBlob: Bytes;
}>;

/**
 * Everything the secondary puts in its provisioning QR code, from
 * {@link ProvisioningSession.qrCodeContents}.
 */
export type ProvisioningQrCodeContents = Readonly<{
  /** The 16-byte address that the primary should send its provisioning message to. */
  address: Bytes;
  /** The 32-byte hash of the secondary's public key, which the primary checks the key against. */
  publicKeyHash: Bytes;
  /** The 32-byte preshared key the primary should encrypt with. */
  psk: Bytes;
}>;

/**
 * A decrypted provisioning message, from {@link ProvisioningSession.provisionMessage} or
 * {@link RecvProvisionCiphertextState.decryptEnvelope}.
 */
export type DecryptedProvisionEnvelope = Readonly<{
  /** The serialized `ProvisionMessage` or `RegistrationProvisionMessage` sent by the primary. */
  provisionMessage: Bytes;
  /**
   * Secrets shared with the primary. When linking, this device must store it. When re-registering,
   * there's no need to store it.
   */
  linkingSecretsBlob: Bytes;
}>;

/**
 * Encrypts a serialized `ProvisionMessage` or `RegistrationProvisionMessage` to a secondary device,
 * returning the envelope to send and an updated linking secrets blob.
 *
 * `secondaryPublicKey` is the secondary's public key, from
 * {@link AuthProvisioningService.getProvisioningPublicKey}. `psk` is the preshared key from the
 * secondary's provisioning QR code, i.e. {@link ProvisioningQrCodeContents.psk}, and must be 32
 * bytes. `linkingSecretsBlob` is the linking secrets blob this device has stored, or `null` if it
 * has none yet.
 *
 * @throws {InvalidProvisioningMessageError} if `secondaryPublicKey` is not a valid public key
 */
export function encryptProvisionMessage({
  secondaryPublicKey,
  psk,
  provisionMessage,
  provisioningType,
  linkingSecretsBlob,
}: {
  secondaryPublicKey: ProvisioningPublicKey;
  psk: Bytes;
  provisionMessage: Bytes;
  provisioningType: ProvisioningType;
  linkingSecretsBlob: Bytes | null;
}): EncryptedProvisionMessage {
  const encrypted = NativeNice.ProvisioningV2_EncryptProvisionMessage({
    secondaryPublicKey,
    psk,
    provisionMessage,
    provisioningType,
    linkingSecretsBlob,
  });
  return {
    envelope: ProvisionEnvelope._fromSerialized(encrypted.envelope),
    linkingSecretsBlob: encrypted.linkingSecretsBlob,
  };
}
