//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

package org.signal.libsignal.net

import org.signal.libsignal.internal.CompletableFuture
import org.signal.libsignal.internal.NativeNice
import org.signal.libsignal.internal.liftExceptions
import org.signal.libsignal.internal.mapWithCancellation
import org.signal.libsignal.provisioning.v2.ProvisionEnvelope
import org.signal.libsignal.provisioning.v2.ProvisioningPublicKey

/**
 * Errors that [AuthProvisioningService.getProvisioningPublicKey] can produce, in addition to the
 * generic request errors.
 */
public sealed interface GetProvisioningPublicKeyError : BadRequestError

/** Network operations used by an existing device (the "primary") to provision a new device. */
public class AuthProvisioningService(
  private val connection: AuthenticatedChatConnection,
) {
  /**
   * Fetches the public key the secondary uploaded for the provisioning session at [address].
   *
   * The key is only returned if it hashes to [expectedPublicKeyHash]. A mismatch means the server
   * returned a key the secondary didn't generate, and is reported as a
   * [ProvisioningPublicKeyMismatchException].
   *
   * @param address the address from the secondary's provisioning QR code. Must be 16 bytes.
   * @param expectedPublicKeyHash the public key hash from the secondary's provisioning QR code.
   *   Must be 32 bytes.
   *
   * All exceptions are mapped into [RequestResult]; unexpected ones will be treated as
   * [RequestResult.ApplicationError]. A [ProvisioningAddressNotFoundException] means no
   * provisioning session is open at `address`. A [ProvisioningPublicKeyMismatchException] means
   * the key couldn't be verified; ask the user to scan the QR code again.
   */
  public fun getProvisioningPublicKey(
    address: ByteArray,
    expectedPublicKeyHash: ByteArray,
  ): CompletableFuture<RequestResult<ProvisioningPublicKey, GetProvisioningPublicKeyError>> =
    liftExceptions {
      NativeNice.AuthenticatedChatConnection_get_provisioning_public_key(
        asyncCtx = connection.tokioAsyncContext,
        chat = connection,
        address = address,
        expectedPublicKeyHash = expectedPublicKeyHash,
      )
    }.mapWithCancellation(
      onSuccess = { RequestResult.Success(it) },
      onError = { err -> err.toRequestResult<GetProvisioningPublicKeyError>() },
    )

  /**
   * Sends an envelope to the secondary with an open provisioning session at [address], completing
   * once the server has completely sent it to the secondary.
   *
   * @param address the address from the secondary's provisioning QR code. Must be 16 bytes.
   * @param envelope the [org.signal.libsignal.provisioning.v2.EncryptedProvisionMessage.envelope]
   *   returned by [org.signal.libsignal.provisioning.v2.Provisioning.encryptProvisionMessage].
   *   An envelope over 96 KiB is reported as a [RequestResult.ApplicationError] wrapping an
   *   [AssertionError], but real provisioning messages are nowhere close to that.
   *
   * All exceptions are mapped into [RequestResult]; unexpected ones will be treated as
   * [RequestResult.ApplicationError]. A [ProvisioningAddressNotFoundException] means no
   * provisioning session is open at `address`.
   */
  public fun sendProvisioningMessage(
    address: ByteArray,
    envelope: ProvisionEnvelope,
  ): CompletableFuture<RequestResult<Unit, ProvisioningAddressNotFoundException>> =
    liftExceptions {
      NativeNice.AuthenticatedChatConnection_send_provisioning_message(
        asyncCtx = connection.tokioAsyncContext,
        chat = connection,
        address = address,
        envelope = envelope.serialized,
      )
    }.mapWithCancellation(
      onSuccess = { RequestResult.Success(Unit) },
      onError = { err -> err.toRequestResult<ProvisioningAddressNotFoundException>() },
    )
}
