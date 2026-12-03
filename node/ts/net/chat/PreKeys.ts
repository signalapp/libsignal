//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import type { PublicKey } from '../../EcKeys.js';
import type { PreKeyBundle } from '../../ProtocolTypes.js';

export type DeviceSpecifier = 'all' | { deviceId: number };

export type PreKeys = {
  identityKey: PublicKey;
  preKeyBundles: PreKeyBundle[];
};
