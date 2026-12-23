//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

package org.signal.libsignal.net

import org.signal.libsignal.internal.CompletableFuture
import org.signal.libsignal.internal.NativeNice
import org.signal.libsignal.internal.liftExceptions
import org.signal.libsignal.internal.mapWithCancellation
import org.signal.libsignal.metadata.certificate.SenderCertificate
import org.signal.libsignal.protocol.DeviceId
import org.signal.libsignal.protocol.ServiceId.Aci
import org.signal.libsignal.protocol.ecc.ECPublicKey
import java.time.Instant

/**
 * The certificates the current device attaches to its sealed sender messages.
 */
public data class SenderCertificates(
  /** `null` if the account has no phone number. */
  public val withE164: SenderCertificate?,
  public val withoutE164: SenderCertificate,
)

public class AuthCredentialsService(
  private val connection: AuthenticatedChatConnection,
) {
  /**
   * Fetches certificates that identify the current device to the recipients of its sealed sender
   * messages.
   *
   * Both certificates are fetched together so the server does not learn which one the caller will
   * use. Each is checked against the given account, device, phone number and trust roots, and will
   * not expire within the hour.
   *
   * All exceptions are mapped into [RequestResult]; unexpected ones will be treated as
   * [RequestResult.ApplicationError]. A [PhoneNumberMismatchException] indicates the server's phone
   * number for the account does not match [e164], usually because the number was changed on another
   * device and this device has not processed that change yet.
   *
   * @param e164 `null` if the account has no phone number
   * @param now defaults to the current time if not provided
   */
  public fun getSenderCertificates(
    aci: Aci,
    deviceId: DeviceId,
    e164: String?,
    trustRoots: List<ECPublicKey>,
    now: Instant = Instant.now(),
  ): CompletableFuture<RequestResult<SenderCertificates, PhoneNumberMismatchException>> =
    liftExceptions {
      NativeNice.AuthenticatedChatConnection_get_sender_certificates(
        asyncCtx = connection.tokioAsyncContext,
        chat = connection,
        aci = aci,
        deviceId = deviceId,
        e164 = e164,
        trustRoots = trustRoots,
        now = now,
      )
    }.mapWithCancellation(
      onSuccess = { RequestResult.Success(it) },
      onError = { err -> err.toRequestResult<PhoneNumberMismatchException>() },
    )
}
