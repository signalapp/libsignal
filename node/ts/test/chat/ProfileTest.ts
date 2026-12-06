//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import { config, expect, use } from 'chai';
import chaiAsPromised from 'chai-as-promised';

import * as util from '../util.js';
import { AvatarCdnUrlValidationConfig } from '../../net/chat/Profile.js';

use(chaiAsPromised);

util.initLogger();
config.truncateThreshold = 0;

describe('AvatarCdnUrlValidationConfig', () => {
  it('validates URLs', () => {
    const c = AvatarCdnUrlValidationConfig.fromUrlPrefixes([
      'https://example.com/',
    ]);
    expect(c.validateUrl('https://not.example.com/foo.png')).to.equal(false);
    expect(c.validateUrl('https://example.com/foo.png')).to.equal(true);
  });
});
