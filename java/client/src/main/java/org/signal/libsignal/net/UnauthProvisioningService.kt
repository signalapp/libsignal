//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

package org.signal.libsignal.net

import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import org.signal.libsignal.internal.Native
import org.signal.libsignal.internal.NativeNice
import org.signal.libsignal.internal.await
import org.signal.libsignal.provisioning.ProvisioningType
import org.signal.libsignal.provisioning.v2.DecryptedProvisionEnvelope
import org.signal.libsignal.provisioning.v2.ProvisioningQrCodeContents

/** An event in a provisioning session opened with [UnauthProvisioningService.openSession]. */
public sealed interface ProvisioningSessionEvent {
  /** The session is ready. The secondary shows [qrCodeContents] to the primary in a QR code. */
  public class QrCodeReady internal constructor(
    public val qrCodeContents: ProvisioningQrCodeContents,
  ) : ProvisioningSessionEvent

  /** The primary's provisioning message has arrived and been decrypted. */
  public class ProvisioningDataReceived internal constructor(
    public val provisionMessage: DecryptedProvisionEnvelope,
  ) : ProvisioningSessionEvent
}

/** Network operations used by a device that is being provisioned (the "secondary"). */
public class UnauthProvisioningService(
  private val connection: UnauthenticatedChatConnection,
) {
  /**
   * Opens a provisioning session over gRPC and waits for the primary to provision this device.
   *
   * Each collection of the returned flow generates a fresh keypair and preshared key and opens a new provisioning
   * session with them. Thus, collecting multiple times, or retrying, will use fresh secrets every time.
   *
   * The flow emits a [ProvisioningSessionEvent.QrCodeReady] followed by a
   * [ProvisioningSessionEvent.ProvisioningDataReceived], then completes. The session's secrets are erased once it
   * decrypts the primary's message. Cancelling the collection closes the gRPC session.
   *
   * There is no built-in timeout waiting for [ProvisioningSessionEvent.QrCodeReady]. Apply your own.
   * There is also no built-in timeout waiting for [ProvisioningSessionEvent.ProvisioningDataReceived].
   * The server should end the stream after 90 sec, but don't rely on that.
   *
   * The flow may be terminated at any time with the standard Signal network exceptions. In
   * addition, it terminates with:
   * - [ProvisioningSessionExpiredException] if the server closed the session before the primary
   *   sent anything; collect the flow again to open a new session.
   * - [org.signal.libsignal.protocol.InvalidMessageException] if the primary's provisioning
   *   message could not be decrypted.
   *
   * You can use [Throwable.toRequestResult] to classify exceptions produced by the flow similarly
   * to the non-streaming endpoints.
   */
  public fun openSession(provisioningType: ProvisioningType): Flow<ProvisioningSessionEvent> =
    flow {
      val session =
        NativeNice.UnauthenticatedChatConnection_open_provisioning_session(
          chat = connection,
          provisioningType = provisioningType,
        )
      try {
        val qrCodeContents =
          NativeNice
            .ProvisioningSession_qr_code_contents(asyncCtx = connection.tokioAsyncContext, session = session)
            .await()
        emit(ProvisioningSessionEvent.QrCodeReady(qrCodeContents))
        val (provisionMessage, linkingSecretsBlob) =
          NativeNice
            .ProvisioningSession_provision_message(asyncCtx = connection.tokioAsyncContext, session = session)
            .await()
        emit(
          ProvisioningSessionEvent.ProvisioningDataReceived(
            DecryptedProvisionEnvelope(provisionMessage, linkingSecretsBlob),
          ),
        )
      } finally {
        // Close the session right away, rather than when it's garbage-collected, whether the flow
        // completed, failed, or was cancelled.
        Native.ProvisioningSession_close(session)
      }
    }
}
