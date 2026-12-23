//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import { config, expect, use } from 'chai';
import chaiAsPromised from 'chai-as-promised';

import * as NativeNice from '../../NativeNice.js';
import * as util from '../util.js';
import { UnauthOneTimeDonationsService } from '../../net.js';
import { connectUnauth, defineTestGrpcCases } from './ServiceTestUtils.js';
import { ErrorCode, LibSignalErrorBase } from '../../Errors.js';

use(chaiAsPromised);

util.initLogger();
config.truncateThreshold = 0;

describe('UnauthOneTimeDonationService', () => {
  describe('createStripeBoost', () => {
    defineTestGrpcCases(
      NativeNice.TESTING_CreateStripeBoostTests(),
      connectUnauth<UnauthOneTimeDonationsService>,
      async (
        chat: UnauthOneTimeDonationsService,
        {
          currency,
          amount,
          level,
          paymentMethod,
          donationPermit,
        }: NativeNice.CreateStripeBoostArgs,
        resp: NativeNice.CreateStripeBoostOut
      ) => {
        const out = chat.createStripeBoost({
          currency,
          amount: Number(amount),
          level,
          paymentMethod,
          donationPermit,
        });
        if ('success' in resp) {
          expect(await out).to.eq(resp.success);
        } else if ('failure' in resp) {
          switch (resp.failure) {
            case 'invalidDonationPermit':
              await expect(out)
                .to.eventually.be.rejectedWith(LibSignalErrorBase)
                .and.deep.include({
                  code: ErrorCode.InvalidDonationPermit,
                });
              break;
            case 'invalidSelection':
              await expect(out)
                .to.eventually.be.rejectedWith(LibSignalErrorBase)
                .and.deep.include({
                  code: ErrorCode.InvalidDonationSelection,
                });
              break;
            default:
              resp.failure satisfies never;
              throw new Error('Unreachable!');
          }
        } else {
          resp satisfies never;
          throw new Error('Unreachable!');
        }
      }
    );
  });
});
