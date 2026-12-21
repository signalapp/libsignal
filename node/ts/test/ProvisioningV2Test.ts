//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import type { Bytes } from '@signalapp/types';
import { assert, expect } from 'chai';

import { ErrorCode, LibSignalErrorBase } from '../Errors.js';
import * as ProvisioningV2 from '../ProvisioningV2.js';
import * as util from './util.js';

util.initLogger();

/** Asserts that `fn` throws a {@link LibSignalErrorBase} with the given code */
function assertThrowsCode(fn: () => unknown, code: ErrorCode): void {
  expect(fn).to.throw(LibSignalErrorBase).with.property('code', code);
}

/** Encrypts `message` the way a primary would, after checking the secondary's public key against its hash. */
function encrypt(
  secondary: ProvisioningV2.RecvProvisionCiphertextState,
  message: Bytes,
  provisioningType: ProvisioningV2.ProvisioningType = 'link',
  linkingSecretsBlob: Bytes | null = null
): ProvisioningV2.EncryptedProvisionMessage {
  return ProvisioningV2.encryptProvisionMessage({
    secondaryPublicKey: ProvisioningV2.ProvisioningPublicKey.verified({
      publicKey: secondary.publicKey,
      expectedPublicKeyHash: secondary.publicKeyHash,
    }),
    psk: secondary.psk,
    provisionMessage: message,
    provisioningType,
    linkingSecretsBlob,
  });
}

describe('ProvisioningV2', () => {
  it('round-trips a provision message', () => {
    for (const provisioningType of ['link', 'rereg'] as const) {
      const secondary =
        ProvisioningV2.RecvProvisionCiphertextState.generate(provisioningType);
      assert.lengthOf(secondary.publicKey, 1665);
      assert.lengthOf(secondary.publicKeyHash, 32);
      assert.lengthOf(secondary.psk, 32);

      const message = new TextEncoder().encode('provision message');
      const existingBlob = new Uint8Array(64).fill(0x11);
      const encrypted = encrypt(
        secondary,
        message,
        provisioningType,
        existingBlob
      );
      const decrypted = secondary.decryptEnvelope(
        encrypted.envelope.serialize()
      );
      assert.deepEqual(decrypted.provisionMessage, message);

      // The primary appends the same 64-byte entry the secondary gets.
      assert.lengthOf(decrypted.linkingSecretsBlob, 64);
      assert.deepEqual(
        encrypted.linkingSecretsBlob,
        Uint8Array.of(...existingBlob, ...decrypted.linkingSecretsBlob)
      );
    }
  });

  it('decrypts only once', () => {
    const secondary =
      ProvisioningV2.RecvProvisionCiphertextState.generate('link');
    const publicKey = secondary.publicKey;
    const envelope = encrypt(
      secondary,
      Uint8Array.of(1, 2, 3)
    ).envelope.serialize();
    secondary.decryptEnvelope(envelope);

    // The public parts remain, but the secrets are gone.
    assert.deepEqual(secondary.publicKey, publicKey);
    assertThrowsCode(() => secondary.psk, ErrorCode.Generic);
    assertThrowsCode(
      () => secondary.decryptEnvelope(envelope),
      ErrorCode.Generic
    );
  });

  it('erases the state after a failed decryption', () => {
    const secondary =
      ProvisioningV2.RecvProvisionCiphertextState.generate('link');
    const envelope = encrypt(
      secondary,
      Uint8Array.of(1, 2, 3)
    ).envelope.serialize();
    assertThrowsCode(
      () => secondary.decryptEnvelope(Uint8Array.of(0xff)),
      ErrorCode.InvalidProvisioningMessage
    );
    assertThrowsCode(
      () => secondary.decryptEnvelope(envelope),
      ErrorCode.Generic
    );
  });

  it('rejects an envelope for a different recipient or type', () => {
    // Every failed attempt uses up a state, so each case gets its own.
    const other = ProvisioningV2.RecvProvisionCiphertextState.generate('link');
    const wrongRecipient =
      ProvisioningV2.RecvProvisionCiphertextState.generate('link');
    const toOther = encrypt(other, Uint8Array.of(1, 2, 3)).envelope.serialize();

    const wrongType =
      ProvisioningV2.RecvProvisionCiphertextState.generate('link');
    const asRereg = encrypt(
      wrongType,
      Uint8Array.of(1, 2, 3),
      'rereg'
    ).envelope.serialize();

    for (const [state, envelope] of [
      [wrongRecipient, toOther],
      [wrongType, asRereg],
    ] as const) {
      assertThrowsCode(
        () => state.decryptEnvelope(envelope),
        ErrorCode.InvalidProvisioningMessage
      );
    }
  });

  it('checks public keys against their hash', () => {
    const secondary =
      ProvisioningV2.RecvProvisionCiphertextState.generate('link');
    const other = ProvisioningV2.RecvProvisionCiphertextState.generate('link');

    assertThrowsCode(
      () =>
        ProvisioningV2.ProvisioningPublicKey.verified({
          publicKey: secondary.publicKey,
          expectedPublicKeyHash: other.publicKeyHash,
        }),
      ErrorCode.ProvisioningPublicKeyMismatch
    );
    assertThrowsCode(
      () =>
        ProvisioningV2.ProvisioningPublicKey.verified({
          publicKey: secondary.publicKey.subarray(1),
          expectedPublicKeyHash: secondary.publicKeyHash,
        }),
      ErrorCode.InvalidProvisioningMessage
    );
    expect(() =>
      ProvisioningV2.ProvisioningPublicKey.verified({
        publicKey: secondary.publicKey,
        expectedPublicKeyHash: secondary.publicKeyHash.subarray(1),
      })
    ).to.throw(TypeError);
  });
});
