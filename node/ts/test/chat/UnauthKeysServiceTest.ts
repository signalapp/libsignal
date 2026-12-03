//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import { assert, config, expect, use } from 'chai';
import chaiAsPromised from 'chai-as-promised';

import * as NativeNice from '../../NativeNice.js';
import * as util from '../util.js';
import { UnauthKeysService } from '../../net.js';
import { GroupSendFullToken } from '../../zkgroup/index.js';
import {
  connectUnauth,
  defineTestGrpcCases,
  expectGetPreKeysResult,
} from './ServiceTestUtils.js';
import { PublicKey } from '../../EcKeys.js';
import { ErrorCode, LibSignalErrorBase } from '../../Errors.js';

use(chaiAsPromised);

util.initLogger();
config.truncateThreshold = 0;

describe('UnauthKeysService', () => {
  describe('getPreKeys', () => {
    defineTestGrpcCases(
      NativeNice.TESTING_UnauthGetPreKeysTests(),
      connectUnauth<UnauthKeysService>,
      async (chat, request, expected) => {
        const { target, deviceId } = request;
        const auth =
          typeof request.auth === 'object' && 'groupSendToken' in request.auth
            ? new GroupSendFullToken(request.auth.groupSendToken)
            : request.auth;

        await expectGetPreKeysResult(
          chat.getPreKeys({
            target,
            device: deviceId < 0 ? 'all' : { deviceId },
            auth,
          }),
          expected
        );
      }
    );
  });

  describe('checkIdentityKeys', () => {
    defineTestGrpcCases({
      tests: NativeNice.TESTING_CheckIdentityKeysTests(),
      connect: connectUnauth<UnauthKeysService>,
      matchFullRequestBody: true,
      async check(chat, request, expected) {
        const stream = chat.checkIdentityKeys({
          entries: request,
        });

        let [actualItems, maybeError] = await util.collectUntilError(stream);

        for (const nextExpected of expected) {
          if (typeof nextExpected === 'object') {
            const actualItem = actualItems.shift();
            assert.isDefined(actualItem);
            assert(nextExpected.item.target.isEqual(actualItem.target));
            if (
              nextExpected.item.outcome === null ||
              nextExpected.item.outcome === 'notFound'
            ) {
              assert.strictEqual(nextExpected.item.outcome, actualItem.newKey);
            } else {
              // Can't use assert.instanceOf because the constructor is private.
              assert(actualItem.newKey instanceof PublicKey);
              assert(nextExpected.item.outcome.equals(actualItem.newKey));
            }
          } else {
            switch (nextExpected) {
              case 'invalidDataInStream':
                expect(maybeError)
                  .instanceOf(LibSignalErrorBase)
                  .with.property('code', ErrorCode.IoError);
                maybeError = null;
                break;
              default:
                nextExpected satisfies never;
            }
          }
        }
        expect(actualItems).deep.equals([]);
        void expect(maybeError).is.null;
      },
    });
  });
});
