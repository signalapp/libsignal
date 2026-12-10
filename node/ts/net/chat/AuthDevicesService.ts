//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import type { IsEqual } from 'type-fest';
import type { Bytes } from '@signalapp/types';

import { RequestOptions, AuthenticatedChatConnection } from '../Chat.js';
import * as NativeNice from '../../NativeNice.js';
import type { AssertTrue } from '../../internal.js';
import type { DeviceIdNotFound, StandardNetworkError } from '../../Errors.js';

declare module '../Chat' {
  // eslint-disable-next-line @typescript-eslint/no-empty-object-type
  interface AuthenticatedChatConnection extends AuthDevicesService {}
}

export type LinkedDevice = {
  /**
   * The account-local DeviceId for the device
   */
  id: number;
  /**
   * A sequence of bytes that encodes an encrypted human-readable name for
   * this device.
   */
  encryptedName: Bytes;
  /**
   * The approximate time, in milliseconds since the epoch, at which this
   * device last connected to the server.
   */
  lastSeen: number;
  /**
   * The registration ID of the given device.
   */
  registrationId: number;
  /**
   * A sequence of bytes that encodes the time, in milliseconds, since the epoch, at which this
   * device was attached to its parent account.
   */
  createdAtCiphertext: Bytes;
};

/**
 * A feature that a device may declare support for.
 */
export type DeviceCapability =
  | 'storage'
  | 'transfer'
  | 'attachmentBackfill'
  | 'sparsePostQuantumRatchet'
  | 'usernameChangeSyncMessage'
  | 'optionalPhoneNumber'
  | 'replyPrivately'
  | 'contactDelete'
  | 'adminRemoveAndDelete';

// Must be kept in sync with DeviceCapabilityInternal in rust/bridge/shared/types/src/net/chat.rs.
// This fails to compile if the generated NativeNice.DeviceCapabilityInternal has different cases.
type _DeviceCapabilityMatchesBridge = AssertTrue<
  IsEqual<DeviceCapability, NativeNice.DeviceCapabilityInternal>
>;

export interface AuthDevicesService {
  /**
   * Set the name of the given device ID to the provided encrypted name.
   *
   * @param encryptedName Must be between 1 and 225 bytes long
   *
   * @throws {DeviceIdNotFound} if the device id is invalid.
   */
  setDeviceName: (
    request: {
      deviceId: number;
      encryptedName: Bytes;
    },
    options?: RequestOptions
  ) => Promise<void>;
  /**
   * Change the password of the current device.
   *
   * Changing the password invalidates the connection. This may result in this
   * call returning a transport error even when the password change has taken
   * effect, similar to `AuthAccountsService.deleteAccount`.
   *
   * If this call returns a transport error, keep both passwords and try to
   * reconnect with the new password. A successful connection confirms the
   * password change.
   *
   * @param newPassword Must be between 32 and 255 characters long
   *
   * @throws {StandardNetworkError}
   */
  changeDevicePassword: (
    request: {
      newPassword: string;
    },
    options?: RequestOptions
  ) => Promise<void>;
  /**
   * Remove a linked device from the current account.
   *
   * Linked devices may only remove themselves, and primary devices may remove
   * any device other than themselves; the server rejects anything else as a
   * programmer error.
   *
   * Removing a device ID that is not on the account also succeeds, so a caller
   * retrying a removal sees the same result as the original call. This is not
   * true idempotency, though: device IDs are small and get reused, so if a new
   * device is linked and assigned `deviceId` between two calls, the second call
   * removes that new device.
   *
   * @throws {StandardNetworkError}
   */
  removeDevice: (
    request: {
      deviceId: number;
    },
    options?: RequestOptions
  ) => Promise<void>;
  /**
   * List the devices associated with the current account.
   *
   * @throws {StandardNetworkError}
   */
  getDevices: (options?: RequestOptions) => Promise<Array<LinkedDevice>>;
  /**
   * Declares that the current device supports the specified features.
   *
   * The provided set of capabilities replaces the device's previously declared
   * capabilities; a capability not listed is cleared.
   *
   * @param request.capabilities The {@link DeviceCapability} values supported
   * by the current device.
   *
   * @throws {StandardNetworkError}
   */
  setCapabilities: (
    request: {
      capabilities: ReadonlySet<DeviceCapability>;
    },
    options?: RequestOptions
  ) => Promise<void>;
  /**
   * Remove any push tokens associated with the current device.
   *
   * After this call, the server will assume the current device will
   * periodically poll for new messages.
   *
   * @throws {StandardNetworkError}
   */
  clearPushToken: (options?: RequestOptions) => Promise<void>;
}

AuthenticatedChatConnection.prototype.setDeviceName = async function (
  {
    deviceId,
    encryptedName,
  }: {
    deviceId: number;
    encryptedName: Bytes;
  },
  options?: RequestOptions
): Promise<void> {
  return await NativeNice.AuthenticatedChatConnection_set_device_name({
    asyncContext: this.asyncContext,
    abortSignal: options?.abortSignal,
    chat: this.chatService,
    deviceId,
    encryptedName,
  });
};

AuthenticatedChatConnection.prototype.changeDevicePassword = async function (
  {
    newPassword,
  }: {
    newPassword: string;
  },
  options?: RequestOptions
): Promise<void> {
  return await NativeNice.AuthenticatedChatConnection_change_device_password({
    asyncContext: this.asyncContext,
    abortSignal: options?.abortSignal,
    chat: this.chatService,
    newPassword,
  });
};

AuthenticatedChatConnection.prototype.removeDevice = async function (
  {
    deviceId,
  }: {
    deviceId: number;
  },
  options?: RequestOptions
): Promise<void> {
  return await NativeNice.AuthenticatedChatConnection_remove_device({
    asyncContext: this.asyncContext,
    abortSignal: options?.abortSignal,
    chat: this.chatService,
    deviceId,
  });
};

AuthenticatedChatConnection.prototype.getDevices = async function (
  options?: RequestOptions
): Promise<Array<LinkedDevice>> {
  return await NativeNice.AuthenticatedChatConnection_get_devices({
    asyncContext: this.asyncContext,
    abortSignal: options?.abortSignal,
    chat: this.chatService,
  });
};

AuthenticatedChatConnection.prototype.setCapabilities = async function (
  {
    capabilities,
  }: {
    capabilities: ReadonlySet<DeviceCapability>;
  },
  options?: RequestOptions
): Promise<void> {
  return await NativeNice.AuthenticatedChatConnection_set_capabilities({
    asyncContext: this.asyncContext,
    abortSignal: options?.abortSignal,
    chat: this.chatService,
    capabilities: Array.from(capabilities),
  });
};

AuthenticatedChatConnection.prototype.clearPushToken = async function (
  options?: RequestOptions
): Promise<void> {
  return await NativeNice.AuthenticatedChatConnection_clear_push_token({
    asyncContext: this.asyncContext,
    abortSignal: options?.abortSignal,
    chat: this.chatService,
  });
};
