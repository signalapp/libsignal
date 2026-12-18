//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import type { Bytes } from '@signalapp/types';
import { config, expect, use } from 'chai';
import chaiAsPromised from 'chai-as-promised';

import * as Native from '../../Native.js';
import * as NativeNice from '../../NativeNice.js';
import * as ProvisioningV2 from '../../ProvisioningV2.js';
import * as util from '../util.js';
import { AuthProvisioningService, TokioAsyncContext } from '../../net.js';
import { connectAuth, defineTestGrpcCases } from './ServiceTestUtils.js';
import { ErrorCode, LibSignalErrorBase } from '../../Errors.js';

use(chaiAsPromised);

util.initLogger();
config.truncateThreshold = 0;

describe('AuthProvisioningService', () => {
  describe('getProvisioningPublicKey', () => {
    defineTestGrpcCases(
      NativeNice.TESTING_GetProvisioningPublicKeyTests(),
      connectAuth<AuthProvisioningService>,
      async (
        chat: AuthProvisioningService,
        [address, expectedPublicKeyHash]: [Bytes, Bytes],
        resp: NativeNice.GetProvisioningPublicKeyOut
      ) => {
        const out = chat.getProvisioningPublicKey({
          address,
          expectedPublicKeyHash,
        });
        if (resp === 'addressNotFound') {
          await expect(out)
            .to.eventually.be.rejectedWith(LibSignalErrorBase)
            .and.deep.include({ code: ErrorCode.ProvisioningAddressNotFound });
        } else if (resp === 'publicKeyMismatch') {
          await expect(out)
            .to.eventually.be.rejectedWith(LibSignalErrorBase)
            .and.deep.include({
              code: ErrorCode.ProvisioningPublicKeyMismatch,
            });
        } else if ('success' in resp) {
          const secondaryPublicKey = await out;
          const encrypt = (linkingSecretsBlob: Bytes | null) =>
            ProvisioningV2.encryptProvisionMessage({
              secondaryPublicKey,
              psk: new Uint8Array(32),
              provisionMessage: new TextEncoder().encode('hello'),
              provisioningType: 'link',
              linkingSecretsBlob,
            });

          // Check that the linkingSecretsBlob has 64B entries and is append-only
          const first = encrypt(null);
          expect(first.linkingSecretsBlob).to.have.length(64);
          const second = encrypt(first.linkingSecretsBlob);
          expect(second.linkingSecretsBlob).to.have.length(128);
          expect(second.linkingSecretsBlob.subarray(0, 64)).to.deep.equal(
            first.linkingSecretsBlob
          );
          expect(second.linkingSecretsBlob.subarray(64)).to.not.deep.equal(
            first.linkingSecretsBlob
          );

          // Check that encryption with a too-short PSK fails
          expect(() =>
            ProvisioningV2.encryptProvisionMessage({
              secondaryPublicKey,
              psk: new Uint8Array(31),
              provisionMessage: new TextEncoder().encode('hello'),
              provisioningType: 'link',
              linkingSecretsBlob: null,
            })
          ).to.throw(TypeError);
        } else {
          resp satisfies { unexpected: string };
          await expect(out)
            .to.eventually.be.rejectedWith(LibSignalErrorBase, resp.unexpected)
            .and.deep.include({ code: ErrorCode.IoError });
        }
      }
    );
  });

  describe('getProvisioningPublicKey argument checks', () => {
    for (const [address, expectedPublicKeyHash] of [
      [new Uint8Array(15), new Uint8Array(32)],
      [new Uint8Array(16), new Uint8Array(33)],
    ]) {
      it(`rejects a ${address.length}-byte address and ${expectedPublicKeyHash.length}-byte hash`, async () => {
        const tokio = new TokioAsyncContext(Native.TokioAsyncContext_new());
        const [chat] = connectAuth<AuthProvisioningService>(tokio);
        await expect(
          chat.getProvisioningPublicKey({ address, expectedPublicKeyHash })
        ).to.eventually.be.rejectedWith(TypeError);
      });
    }
  });

  describe('sendProvisioningMessage', () => {
    defineTestGrpcCases(
      NativeNice.TESTING_SendProvisioningMessageTests(),
      connectAuth<AuthProvisioningService>,
      async (
        chat: AuthProvisioningService,
        [address, envelope]: [Bytes, Bytes],
        resp: NativeNice.SendProvisioningMessageOut
      ) => {
        const out = chat.sendProvisioningMessage({
          address,
          envelope: ProvisioningV2.ProvisionEnvelope._fromSerialized(envelope),
        });
        if (resp === 'success') {
          await out;
        } else if (resp === 'addressNotFound') {
          await expect(out)
            .to.eventually.be.rejectedWith(LibSignalErrorBase)
            .and.deep.include({ code: ErrorCode.ProvisioningAddressNotFound });
        } else {
          resp satisfies { unexpected: string };
          await expect(out)
            .to.eventually.be.rejectedWith(LibSignalErrorBase, resp.unexpected)
            .and.deep.include({ code: ErrorCode.IoError });
        }
      }
    );

    it('rejects a wrong-length address', async () => {
      const tokio = new TokioAsyncContext(Native.TokioAsyncContext_new());
      const [chat] = connectAuth<AuthProvisioningService>(tokio);
      await expect(
        chat.sendProvisioningMessage({
          address: new Uint8Array(17),
          envelope: ProvisioningV2.ProvisionEnvelope._fromSerialized(
            new TextEncoder().encode('envelope')
          ),
        })
      ).to.eventually.be.rejectedWith(TypeError);
    });
  });
});
