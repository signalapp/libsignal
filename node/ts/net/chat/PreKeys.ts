//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import type { Bytes } from '@signalapp/types';
import type { PublicKey } from '../../EcKeys.js';
import type { PreKeyBundle } from '../../ProtocolTypes.js';

export type DeviceSpecifier = 'all' | { deviceId: number };

export type PreKeysResponse = {
  identityKey: PublicKey;
  /** One bundle per requested device, sorted by device ID. */
  preKeyBundles: PreKeyBundle[];
  /**
   * A fingerprint of the account's unidentified access key (previously called
   * the "verifier" in client apps), which can be used to detect that your copy
   * of the key is out of date before sending a message.
   *
   * `null` if the account has no unidentified access key, or if the request was
   * for a PNI.
   */
  unidentifiedAccessKeyFingerprint: Bytes | null;
  /**
   * Whether the account accepts sealed sender messages from anyone.
   *
   * Always `false` if the request was for a PNI.
   */
  unrestrictedUnidentifiedAccess: boolean;
};
