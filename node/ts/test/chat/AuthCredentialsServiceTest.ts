//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import { config, expect, use } from 'chai';
import chaiAsPromised from 'chai-as-promised';

import * as NativeNice from '../../NativeNice.js';
import * as util from '../util.js';
import { AuthCredentialsService } from '../../net.js';
import { PublicKey } from '../../EcKeys.js';
import { connectAuth, defineTestGrpcCases } from './ServiceTestUtils.js';
import { ErrorCode, LibSignalErrorBase } from '../../Errors.js';

use(chaiAsPromised);

util.initLogger();
config.truncateThreshold = 0;

describe('AuthCredentialsService', () => {
  describe('getSenderCertificates', () => {
    defineTestGrpcCases(
      NativeNice.TESTING_GetSenderCertificatesTests(),
      connectAuth<AuthCredentialsService>,
      async (
        chat: AuthCredentialsService,
        {
          aci,
          deviceId,
          e164,
          trustRoot,
          now,
        }: NativeNice.GetSenderCertificatesArgs,
        resp: NativeNice.GetSenderCertificatesOut
      ) => {
        const out = chat.getSenderCertificates({
          aci,
          deviceId,
          e164,
          trustRoots: [PublicKey.deserialize(trustRoot)],
          now: new Date(now),
        });
        switch (resp) {
          case 'invalidResponse':
            await expect(out)
              .to.eventually.be.rejectedWith(LibSignalErrorBase)
              .and.deep.include({
                code: ErrorCode.IoError,
              });
            break;
          case 'phoneNumberMismatch':
            await expect(out)
              .to.eventually.be.rejectedWith(LibSignalErrorBase)
              .and.deep.include({
                code: ErrorCode.PhoneNumberMismatch,
              });
            break;
          default: {
            const { withE164, withoutE164 } = await out;
            expect(withE164?.serialize()).to.deep.equal(
              resp.success.withE164?.serialize()
            );
            expect(withoutE164.serialize()).to.deep.equal(
              resp.success.withoutE164.serialize()
            );
          }
        }
      }
    );
  });
});
