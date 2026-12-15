//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import type { Bytes } from '@signalapp/types';

import { RequestOptions, UnauthenticatedChatConnection } from '../Chat.js';
import * as NativeNice from '../../NativeNice.js';
import * as NiceConverters from '../../NiceConverters.js';
import { ServiceId } from '../../Address.js';
import type { DeviceSpecifier, PreKeysResponse } from './PreKeys.js';
// eslint-disable-next-line @typescript-eslint/no-unused-vars -- doesn't understand JSDoc namepaths.
import type { AuthKeysService } from './AuthKeysService.js';
import GroupSendFullToken from '../../zkgroup/groupsend/GroupSendFullToken.js';
import type { PublicKey } from '../../EcKeys.js';
import type {
  RequestUnauthorizedError,
  ServiceIdNotFound,
  StandardNetworkError,
} from '../../Errors.js';

export { type DeviceSpecifier, type PreKeysResponse } from './PreKeys.js';

declare module '../Chat' {
  // eslint-disable-next-line @typescript-eslint/no-empty-object-type
  interface UnauthenticatedChatConnection extends UnauthKeysService {}
}

export type CheckIdentityKeysItem = {
  target: ServiceId;
  newKey: PublicKey | null | 'notFound';
};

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
  ) => Promise<PreKeysResponse>;

  /**
   * Batch-checks the identity keys of the given target service IDs.
   *
   * For each target, there will be a response of
   * - `null`, meaning the provided identity key matches the server's view
   * - a new key, meaning the provided key did not match
   * - `'notFound'`, meaning the target service ID does not exist (possibly a user that is no longer
   *   registered)
   *
   * The operation is not atomic and responses may be returned as the server completes individual
   * checks. The stream may be terminated at any time with the standard Signal network exceptions
   * ({@link StandardNetworkError}). If an error is encountered, not all requests may be reflected
   * in the responses. However, there is no need to retry the items that did receive a response.
   */
  checkIdentityKeys: (request: {
    entries: ReadonlyArray<{ target: ServiceId; identityKey: PublicKey }>;
  }) => ReadableStream<CheckIdentityKeysItem>;
}

UnauthenticatedChatConnection.prototype.getPreKeys = async function (
  request: {
    auth: { accessKey: Bytes } | GroupSendFullToken | 'unrestricted';
    target: ServiceId;
    device: DeviceSpecifier;
  },
  options?: RequestOptions
): Promise<PreKeysResponse> {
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

UnauthenticatedChatConnection.prototype.checkIdentityKeys = function ({
  entries: items,
}) {
  const makeStream =
    NativeNice.UnauthenticatedChatConnection_check_identity_keys({
      chat: this._chatService,
      // FIXME: This copy can go away if NativeNice takes ReadonlyArray.
      items: [...items],
    });
  return makeStream(this._asyncContext).pipeThrough(
    new TransformStream({
      transform: ({ target, outcome }, controller) => {
        controller.enqueue({
          target: ServiceId.parseFromServiceIdFixedWidthBinary(target),
          newKey: NiceConverters.identityKeyOutcomeConverter(outcome),
        });
      },
    })
  );
};
