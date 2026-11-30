//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import type { Bytes } from '@signalapp/types';

import { RequestOptions, UnauthenticatedChatConnection } from '../Chat.js';
import * as NativeNice from '../../NativeNice.js';
import { ServiceId } from '../../Address.js';
import type { DeviceSpecifier, PreKeys } from './PreKeys.js';
// eslint-disable-next-line @typescript-eslint/no-unused-vars -- doesn't understand JSDoc namepaths.
import type { AuthKeysService } from './AuthKeysService.js';
import GroupSendFullToken from '../../zkgroup/groupsend/GroupSendFullToken.js';
import type {
  RequestUnauthorizedError,
  ServiceIdNotFound,
} from '../../Errors.js';

export { type DeviceSpecifier, type PreKeys } from './PreKeys.js';

declare module '../Chat' {
  // eslint-disable-next-line @typescript-eslint/no-empty-object-type
  interface UnauthenticatedChatConnection extends UnauthKeysService {}
}

export interface UnauthKeysService {
  /**
   * Fetch the prekeys for a given target user
   *
   * This is the version to use when you have some form of sealed-sender
   * authorization for the target; otherwise, see
   * {@link AuthKeysService#getPreKeys}.
   *
   * @throws {RequestUnauthorizedError} if `auth` is not valid for the target
   * @throws {ServiceIdNotFound} if the requested identity or device does
   * not exist or device has no available prekeys.
   */
  getPreKeys: (
    request: {
      target: ServiceId;
      device: DeviceSpecifier;
      auth: { accessKey: Bytes } | GroupSendFullToken | 'unrestricted';
    },
    options?: RequestOptions
  ) => Promise<PreKeys>;
}

UnauthenticatedChatConnection.prototype.getPreKeys = async function (
  request: {
    auth: { accessKey: Bytes } | GroupSendFullToken | 'unrestricted';
    target: ServiceId;
    device: DeviceSpecifier;
  },
  options?: RequestOptions
): Promise<PreKeys> {
  const common = {
    asyncContext: this._asyncContext,
    abortSignal: options?.abortSignal,
    chat: this._chatService,
    target: request.target,
    device: request.device,
  };
  return request.auth === 'unrestricted'
    ? NativeNice.UnauthenticatedChatConnection_get_pre_keys_unrestricted_auth(
        common
      )
    : request.auth instanceof GroupSendFullToken
    ? NativeNice.UnauthenticatedChatConnection_get_pre_keys_group_auth({
        ...common,
        auth: request.auth,
      })
    : NativeNice.UnauthenticatedChatConnection_get_pre_keys_access_key_auth({
        ...common,
        auth: request.auth.accessKey,
      });
};
