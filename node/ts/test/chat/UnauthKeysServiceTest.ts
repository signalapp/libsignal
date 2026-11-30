//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import { config } from 'chai';

import * as NativeNice from '../../NativeNice.js';
import * as util from '../util.js';
import { UnauthKeysService } from '../../net.js';
import { GroupSendFullToken } from '../../zkgroup/index.js';
import {
  connectUnauth,
  defineTestGrpcCases,
  expectGetPreKeysResult,
} from './ServiceTestUtils.js';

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
});
