//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import { RequestOptions, UnauthenticatedChatConnection } from '../Chat.js';
import * as Native from '../../Native.js';
import * as NativeNice from '../../NativeNice.js';
import { provisioningTypeArgConverter } from '../../NiceConverters.js';
import type * as ProvisioningV2 from '../../ProvisioningV2.js';
import type { TokioAsyncContext } from '../../net.js';
import type {
  InvalidProvisioningMessageError,
  IoError,
  LibSignalErrorBase,
  ProvisioningSessionExpired,
  StandardNetworkError,
} from '../../Errors.js';

declare module '../Chat' {
  // eslint-disable-next-line @typescript-eslint/no-empty-object-type
  interface UnauthenticatedChatConnection extends UnauthProvisioningService {}
}

/** Network operations used by a device that is being provisioned (the "secondary"). */
export interface UnauthProvisioningService {
  /**
   * Opens a provisioning session over gRPC for the primary to send to.
   *
   * Each call generates a fresh keypair and preshared key and opens a new provisioning session
   * with them. Thus, opening multiple sessions, or retrying, will use fresh secrets every time.
   *
   * Wait for {@link ProvisioningSession.qrCodeContents} to show the primary the QR code, then for
   * {@link ProvisioningSession.provisionMessage} to receive and decrypt what the primary sends.
   */
  openProvisioningSession: (request: {
    provisioningType: ProvisioningV2.ProvisioningType;
  }) => ProvisioningSession;
}

UnauthenticatedChatConnection.prototype.openProvisioningSession = function ({
  provisioningType,
}): ProvisioningSession {
  return ProvisioningSession._fromNativeHandle(
    this._asyncContext,
    Native.UnauthenticatedChatConnection_open_provisioning_session(
      this._chatService,
      provisioningTypeArgConverter(provisioningType)
    )
  );
};

/**
 * A provisioning session opened by the secondary with
 * {@link UnauthProvisioningService.openProvisioningSession}.
 *
 * The session owns the secondary's keypair and preshared key. It provides the
 * {@link ProvisioningSession.qrCodeContents} for the secondary to show the primary, then decrypts
 * the primary's {@link ProvisioningSession.provisionMessage}. Its secrets are erased once it
 * decrypts that message. Call {@link ProvisioningSession.close} when the session is no longer
 * needed, so that it doesn't stay open until it's garbage-collected.
 */
export class ProvisioningSession {
  readonly _nativeHandle: Native.ProvisioningSession;

  private constructor(
    private readonly asyncContext: TokioAsyncContext,
    handle: Native.ProvisioningSession
  ) {
    this._nativeHandle = handle;
  }

  static _fromNativeHandle(
    asyncContext: TokioAsyncContext,
    handle: Native.ProvisioningSession
  ): ProvisioningSession {
    return new ProvisioningSession(asyncContext, handle);
  }

  /**
   * Waits for the session's address, then returns everything the secondary should show the
   * primary in its provisioning QR code.
   *
   * Once the address has arrived, later calls return immediately. There is no built-in timeout.
   * Apply your own.
   *
   * @throws {ProvisioningSessionExpired} if the server closed the session first
   * @throws {LibSignalErrorBase} with the generic error code if
   *   {@link ProvisioningSession.provisionMessage} has already been called
   * @throws {StandardNetworkError}
   */
  async qrCodeContents(
    options?: RequestOptions
  ): Promise<ProvisioningV2.ProvisioningQrCodeContents> {
    return await NativeNice.ProvisioningSession_qr_code_contents({
      asyncContext: this.asyncContext,
      abortSignal: options?.abortSignal,
      session: this,
    });
  }

  /**
   * Waits for the primary's provisioning message and decrypts it, returning the underlying
   * serialized `ProvisionMessage` or `RegistrationProvisionMessage`, along with the provision-time
   * secret and this secondary's unique identifier.
   *
   * Call this only after {@link ProvisioningSession.qrCodeContents} has
   * returned, since the primary can't send anything until it has scanned the QR
   * code. This can only be called once.
   *
   * There is no built-in timeout. The server should end the stream after 90 sec, but don't rely
   * on that.
   *
   * @throws {ProvisioningSessionExpired} if the server closed the session before the primary sent
   *   anything; the secondary should open a new session
   * @throws {InvalidProvisioningMessageError} if the primary's message could not be decrypted
   * @throws {LibSignalErrorBase} with the generic error code if called before
   *   {@link ProvisioningSession.qrCodeContents} has returned, or more than once
   * @throws {StandardNetworkError}
   */
  async provisionMessage(
    options?: RequestOptions
  ): Promise<ProvisioningV2.DecryptedProvisionEnvelope> {
    const { provisionMessage, linkingSecretsBlob } =
      await NativeNice.ProvisioningSession_provision_message({
        asyncContext: this.asyncContext,
        abortSignal: options?.abortSignal,
        session: this,
      });
    return { provisionMessage, linkingSecretsBlob };
  }

  /**
   * Closes the gRPC session and erases its secrets.
   *
   * Any pending call to {@link ProvisioningSession.qrCodeContents} or
   * {@link ProvisioningSession.provisionMessage} rejects with an {@link IoError}, as does any
   * later call.
   */
  close(): void {
    Native.ProvisioningSession_close(this);
  }
}
