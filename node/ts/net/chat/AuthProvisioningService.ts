//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import type { Bytes } from '@signalapp/types';

import { RequestOptions, AuthenticatedChatConnection } from '../Chat.js';
import * as Native from '../../Native.js';
import * as NativeNice from '../../NativeNice.js';
import * as ProvisioningV2 from '../../ProvisioningV2.js';
import type {
  ProvisioningAddressNotFound,
  ProvisioningPublicKeyMismatch,
  StandardNetworkError,
} from '../../Errors.js';

declare module '../Chat' {
  // eslint-disable-next-line @typescript-eslint/no-empty-object-type
  interface AuthenticatedChatConnection extends AuthProvisioningService {}
}

/** Network operations used by an existing device (the "primary") to provision a new device. */
export interface AuthProvisioningService {
  /**
   * Fetches the public key the secondary uploaded for the provisioning session at `address`.
   *
   * The key is only returned if it hashes to `expectedPublicKeyHash`. A mismatch means the server
   * returned a key the secondary didn't generate, and is reported as
   * {@link ProvisioningPublicKeyMismatch}.
   *
   * @param request.address the address from the secondary's provisioning QR code. Must be 16 bytes.
   * @param request.expectedPublicKeyHash the public key hash from the secondary's provisioning QR
   * code. Must be 32 bytes.
   * @returns the secondary's public key, to pass to
   * {@link ProvisioningV2.encryptProvisionMessage}
   * @throws {ProvisioningAddressNotFound} if no provisioning session is open at `address`
   * @throws {ProvisioningPublicKeyMismatch} if the key couldn't be verified; ask the user to scan
   *   the QR code again
   * @throws {StandardNetworkError}
   */
  getProvisioningPublicKey: (
    request: { address: Bytes; expectedPublicKeyHash: Bytes },
    options?: RequestOptions
  ) => Promise<ProvisioningV2.ProvisioningPublicKey>;

  /**
   * Sends an envelope to the secondary with an open provisioning session at `address`, resolving
   * once the server has completely sent it to the secondary.
   *
   * @param request.address the address from the secondary's provisioning QR code. Must be 16 bytes.
   * @param request.envelope the `envelope` returned by
   * {@link ProvisioningV2.encryptProvisionMessage}. Envelopes over 96 KiB are rejected with a
   * generic `Error`, but real provisioning messages are nowhere close to that.
   * @throws {ProvisioningAddressNotFound} if no provisioning session is open at `address`
   * @throws {StandardNetworkError}
   */
  sendProvisioningMessage: (
    request: { address: Bytes; envelope: ProvisioningV2.ProvisionEnvelope },
    options?: RequestOptions
  ) => Promise<void>;
}

AuthenticatedChatConnection.prototype.getProvisioningPublicKey =
  async function (
    { address, expectedPublicKeyHash },
    options?
  ): Promise<ProvisioningV2.ProvisioningPublicKey> {
    return ProvisioningV2.ProvisioningPublicKey._fromNativeHandle(
      await this.asyncContext.makeCancellable(
        options?.abortSignal,
        Native.AuthenticatedChatConnection_get_provisioning_public_key(
          this.asyncContext,
          this.chatService,
          address,
          expectedPublicKeyHash
        )
      )
    );
  };

AuthenticatedChatConnection.prototype.sendProvisioningMessage = async function (
  { address, envelope },
  options?
): Promise<void> {
  return await NativeNice.AuthenticatedChatConnection_send_provisioning_message(
    {
      asyncContext: this.asyncContext,
      abortSignal: options?.abortSignal,
      chat: this.chatService,
      address,
      envelope: envelope._serialized,
    }
  );
};
