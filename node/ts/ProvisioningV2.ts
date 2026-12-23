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

import type { InvalidProvisioningMessageError } from './Errors.js';
import * as Native from './Native.js';
import * as NativeNice from './NativeNice.js';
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

/** A decrypted provisioning message, from {@link ProvisioningSession.provisionMessage}. */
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
