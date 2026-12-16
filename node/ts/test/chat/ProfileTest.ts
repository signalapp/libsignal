//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import { config, expect, use } from 'chai';
import chaiAsPromised from 'chai-as-promised';

import * as util from '../util.js';
import {
  AvatarCdnUrlValidationConfig,
  computeProfileV2Etag,
} from '../../net/chat/Profile.js';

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

describe('computeProfileV2Etag', () => {
  it('works', () => {
    // These tests are taken from profile_utils.rs
    expect(
      computeProfileV2Etag({
        data: new TextEncoder().encode('profile-data'),
        paymentAddress: new TextEncoder().encode('payment-address'),
        identityKey: new TextEncoder().encode('identity-key'),
        unidentifiedAccessKeyFingerprint: new TextEncoder().encode(
          'uak-checksum'
        ),
        unrestrictedUnidentifiedAccess: true,
        badgeIds: ['badge-a', 'badge-b'],
      })
    ).to.deep.equal(util.fromBase64('zrvx5cC+UDrLzQ=='));
    const empty = new Uint8Array(0);
    expect(
      computeProfileV2Etag({
        data: empty,
        paymentAddress: empty,
        identityKey: empty,
        unidentifiedAccessKeyFingerprint: empty,
        unrestrictedUnidentifiedAccess: false,
        badgeIds: [],
      })
    ).to.deep.equal(util.fromBase64('6NXrB3FC907RoA=='));
  });
});
