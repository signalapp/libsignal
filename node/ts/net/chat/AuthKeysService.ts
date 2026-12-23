//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import type { Bytes } from '@signalapp/types';

import { RequestOptions, AuthenticatedChatConnection } from '../Chat.js';
import * as NativeNice from '../../NativeNice.js';
import type { ServiceIdNotFound, StandardNetworkError } from '../../Errors.js';
import type { PublicKey } from '../../EcKeys.js';
import type { ServiceId, ServiceIdKind } from '../../Address.js';
import type { KEMPublicKey } from '../../KemKeys.js';
import type { DeviceSpecifier, PreKeysResponse } from './PreKeys.js';
// eslint-disable-next-line @typescript-eslint/no-unused-vars -- doesn't understand JSDoc namepaths.
import type { UnauthKeysService } from './UnauthKeysService.js';

declare module '../Chat' {
  // eslint-disable-next-line @typescript-eslint/no-empty-object-type
  interface AuthenticatedChatConnection extends AuthKeysService {}
}

export type PreKeyCounts = {
  /**
   * The approximate number of one-time EC pre-keys stored for the
   * authenticated device and associated with the caller's ACI.
   */
  aciEcPreKeyCount: number;
  /**
   * The approximate number of one-time KEM pre-keys stored for the
   * authenticated device and associated with the caller's ACI.
   */
  aciKemPreKeyCount: number;
  /**
   * The approximate number of one-time EC pre-keys stored for the
   * authenticated device and associated with the caller's PNI.
   */
  pniEcPreKeyCount: number;
  /**
   * The approximate number of one-time KEM pre-keys stored for the
   * authenticated device and associated with the caller's PNI.
   */
  pniKemPreKeyCount: number;
};

/**
 * A one-time elliptic-curve pre-key, as uploaded to the server.
 *
 * This is only the public half of the key; the private half never leaves the
 * device.
 */
export type PublicEcPreKey = {
  /**
   * A locally-unique identifier for this key, which peers using this key to
   * encrypt messages will provide so the private key can be looked up.
   *
   * Must be non-negative and less than `1 << 31`.
   */
  keyId: number;
  /**
   * The public key.
   */
  publicKey: PublicKey;
};

/**
 * A signed EC pre-key, as uploaded to the server.
 *
 * This is only the public half of the key; the private half never leaves the
 * device.
 */
export type PublicSignedEcPreKey = {
  /**
   * A locally-unique identifier for this key, which peers using this key to
   * encrypt messages will provide so the private key can be looked up.
   *
   * Must be non-negative and less than `1 << 31`.
   */
  keyId: number;
  /**
   * The public key.
   */
  publicKey: PublicKey;
  /**
   * The signature of the public key by the appropriate identity key.
   */
  signature: Bytes;
};

/**
 * A KEM pre-key, as uploaded to the server.
 *
 * This is only the public half of the key; the private half never leaves the
 * device.
 */
export type PublicKemPreKey = {
  /**
   * A locally-unique identifier for this key, which peers using this key to
   * encrypt messages will provide so the private key can be looked up.
   *
   * Must be non-negative and less than `1 << 31`.
   */
  keyId: number;
  /**
   * The public key.
   */
  publicKey: KEMPublicKey;
  /**
   * The signature of the public key by the appropriate identity key.
   */
  signature: Bytes;
};

export interface AuthKeysService {
  /**
   * Retrieves an approximate count of the number of the various kinds of
   * one-time pre-keys stored for the authenticated device.
   *
   * @throws {StandardNetworkError}
   */
  getPreKeyCount: (options?: RequestOptions) => Promise<PreKeyCounts>;

  /**
   * Fetch the prekeys for a given target user
   *
   * This identifies you to the server, so prefer
   * {@link UnauthKeysService#getPreKeys} whenever you have some form of
   * sealed-sender authorization for the target.
   *
   * @throws {ServiceIdNotFound} if the requested identity or device does
   * not exist or device has no available prekeys.
   * @throws {StandardNetworkError}
   */
  getPreKeys: (
    request: {
      target: ServiceId;
      device: DeviceSpecifier;
    },
    options?: RequestOptions
  ) => Promise<PreKeysResponse>;

  /**
   * Uploads a new set of one-time EC pre-keys for the authenticated device,
   * clearing any previously-stored one-time EC pre-keys for `identity`.
   *
   * `preKeys` must contain between 1 and 100 keys.
   *
   * @throws {StandardNetworkError}
   */
  setOneTimeEcPreKeys: (
    request: {
      identity: ServiceIdKind;
      preKeys: ReadonlyArray<PublicEcPreKey>;
    },
    options?: RequestOptions
  ) => Promise<void>;

  /**
   * Uploads a new set of one-time KEM pre-keys for the authenticated device,
   * clearing any previously-stored one-time KEM pre-keys for `identity`.
   *
   * `preKeys` must contain between 1 and 100 keys.
   *
   * @throws {StandardNetworkError}
   */
  setOneTimeKemPreKeys: (
    request: {
      identity: ServiceIdKind;
      preKeys: ReadonlyArray<PublicKemPreKey>;
    },
    options?: RequestOptions
  ) => Promise<void>;

  /**
   * Uploads a new signed EC pre-key for the authenticated device,
   * clearing the previously-stored signed EC pre-key for `identity`.
   *
   * @throws {StandardNetworkError}
   */
  setSignedEcPreKey: (
    request: {
      identity: ServiceIdKind;
      preKey: PublicSignedEcPreKey;
    },
    options?: RequestOptions
  ) => Promise<void>;

  /**
   * Uploads a new last-resort KEM pre-key for the authenticated device,
   * clearing the previously-stored last-resort KEM pre-key for `identity`.
   *
   * @throws {StandardNetworkError}
   */
  setLastResortKemPreKey: (
    request: {
      identity: ServiceIdKind;
      preKey: PublicKemPreKey;
    },
    options?: RequestOptions
  ) => Promise<void>;
}

AuthenticatedChatConnection.prototype.getPreKeyCount = async function (
  options?: RequestOptions
): Promise<PreKeyCounts> {
  return await NativeNice.AuthenticatedChatConnection_get_pre_key_count({
    asyncContext: this.asyncContext,
    abortSignal: options?.abortSignal,
    chat: this.chatService,
  });
};

AuthenticatedChatConnection.prototype.getPreKeys = async function (
  { target, device },
  options?: RequestOptions
): Promise<PreKeysResponse> {
  return await NativeNice.AuthenticatedChatConnection_get_pre_keys({
    asyncContext: this.asyncContext,
    abortSignal: options?.abortSignal,
    chat: this.chatService,
    target,
    device,
  });
};

AuthenticatedChatConnection.prototype.setOneTimeEcPreKeys = async function (
  { identity, preKeys },
  options?: RequestOptions
): Promise<void> {
  const ids = new Uint32Array(preKeys.length);
  const keys = new Array<PublicKey>(preKeys.length);
  preKeys.forEach((next, i) => {
    ids[i] = next.keyId;
    keys[i] = next.publicKey;
  });

  return await NativeNice.AuthenticatedChatConnection_set_one_time_ec_pre_keys({
    asyncContext: this.asyncContext,
    abortSignal: options?.abortSignal,
    chat: this.chatService,
    identityType: identity,
    preKeyIds: ids,
    preKeyData: keys,
  });
};

AuthenticatedChatConnection.prototype.setOneTimeKemPreKeys = async function (
  { identity, preKeys },
  options?: RequestOptions
): Promise<void> {
  const ids = new Uint32Array(preKeys.length);
  const keys = new Array<KEMPublicKey>(preKeys.length);
  const signatures = new Array<Bytes>(preKeys.length);
  preKeys.forEach((next, i) => {
    ids[i] = next.keyId;
    keys[i] = next.publicKey;
    signatures[i] = next.signature;
  });

  return await NativeNice.AuthenticatedChatConnection_set_one_time_kem_pre_keys(
    {
      asyncContext: this.asyncContext,
      abortSignal: options?.abortSignal,
      chat: this.chatService,
      identityType: identity,
      preKeyIds: ids,
      preKeyData: keys,
      preKeySignatures: signatures,
    }
  );
};

AuthenticatedChatConnection.prototype.setSignedEcPreKey = async function (
  { identity, preKey: { keyId, publicKey, signature } },
  options?: RequestOptions
): Promise<void> {
  return await NativeNice.AuthenticatedChatConnection_set_signed_ec_pre_key({
    asyncContext: this.asyncContext,
    abortSignal: options?.abortSignal,
    chat: this.chatService,
    identityType: identity,
    id: keyId,
    key: publicKey,
    signature,
  });
};

AuthenticatedChatConnection.prototype.setLastResortKemPreKey = async function (
  { identity, preKey: { keyId, publicKey, signature } },
  options?: RequestOptions
): Promise<void> {
  return await NativeNice.AuthenticatedChatConnection_set_last_resort_kem_pre_key(
    {
      asyncContext: this.asyncContext,
      abortSignal: options?.abortSignal,
      chat: this.chatService,
      identityType: identity,
      id: keyId,
      key: publicKey,
      signature,
    }
  );
};
