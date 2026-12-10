//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

package org.signal.libsignal.net

import org.signal.libsignal.internal.CompletableFuture
import org.signal.libsignal.internal.DeviceCapabilityInternal
import org.signal.libsignal.internal.NativeNice
import org.signal.libsignal.internal.liftExceptions
import org.signal.libsignal.internal.mapWithCancellation
import org.signal.libsignal.protocol.DeviceId
import java.time.Instant

public data class LinkedDevice(
  /**
   * The identifier for the device within an account
   */
  val id: DeviceId,
  /**
   * A sequence of bytes that encodes an encrypted human-readable name for
   * this device.
   */
  val encryptedName: ByteArray,
  /**
   * The approximate time at which this device last connected to the server.
   */
  val lastSeen: Instant,
  /**
   * The registration ID of the given device.
   */
  val registrationId: Int,
  /**
   * A sequence of bytes that encodes the time, in milliseconds, since the epoch, at which this
   * device was attached to its parent account.
   */
  val createdAtCiphertext: ByteArray,
) {
  override fun equals(other: Any?): Boolean {
    if (this === other) return true
    if (javaClass != other?.javaClass) return false

    other as LinkedDevice

    if (id != other.id) return false
    if (lastSeen != other.lastSeen) return false
    if (registrationId != other.registrationId) return false
    if (!encryptedName.contentEquals(other.encryptedName)) return false
    if (!createdAtCiphertext.contentEquals(other.createdAtCiphertext)) return false

    return true
  }

  override fun hashCode(): Int {
    var result = id
    result = 31 * result + lastSeen.hashCode()
    result = 31 * result + registrationId
    result = 31 * result + encryptedName.contentHashCode()
    result = 31 * result + createdAtCiphertext.contentHashCode()
    return result
  }
}

/**
 * A feature that a device may declare support for.
 */
public enum class DeviceCapability {
  /** Support for Signal's storage service. */
  STORAGE,

  /** Support for transferring data between devices. */
  TRANSFER,

  /** Support for attachment backfill. */
  ATTACHMENT_BACKFILL,

  /** Support for sparse post-quantum ratchets. */
  SPARSE_POST_QUANTUM_RATCHET,

  /** Support for username-change sync messages. */
  USERNAME_CHANGE_SYNC_MESSAGE,

  /** Support for accounts without a phone number. */
  OPTIONAL_PHONE_NUMBER,

  /** Support for replying privately to a group message. */
  REPLY_PRIVATELY,

  /** Support for contact deletion. */
  CONTACT_DELETE,

  /** Support for group admins removing a member and deleting their messages. */
  ADMIN_REMOVE_AND_DELETE,
  ;

  internal companion object {
    internal fun fromInternal(it: DeviceCapabilityInternal): DeviceCapability =
      when (it) {
        DeviceCapabilityInternal.Storage -> STORAGE
        DeviceCapabilityInternal.Transfer -> TRANSFER
        DeviceCapabilityInternal.AttachmentBackfill -> ATTACHMENT_BACKFILL
        DeviceCapabilityInternal.SparsePostQuantumRatchet -> SPARSE_POST_QUANTUM_RATCHET
        DeviceCapabilityInternal.UsernameChangeSyncMessage -> USERNAME_CHANGE_SYNC_MESSAGE
        DeviceCapabilityInternal.OptionalPhoneNumber -> OPTIONAL_PHONE_NUMBER
        DeviceCapabilityInternal.ReplyPrivately -> REPLY_PRIVATELY
        DeviceCapabilityInternal.ContactDelete -> CONTACT_DELETE
        DeviceCapabilityInternal.AdminRemoveAndDelete -> ADMIN_REMOVE_AND_DELETE
      }
  }
}

// Public for testing; "internal" doesn't work with tests.
public fun DeviceCapability.toInternal(): DeviceCapabilityInternal =
  when (this) {
    DeviceCapability.STORAGE -> DeviceCapabilityInternal.Storage
    DeviceCapability.TRANSFER -> DeviceCapabilityInternal.Transfer
    DeviceCapability.ATTACHMENT_BACKFILL -> DeviceCapabilityInternal.AttachmentBackfill
    DeviceCapability.SPARSE_POST_QUANTUM_RATCHET -> DeviceCapabilityInternal.SparsePostQuantumRatchet
    DeviceCapability.USERNAME_CHANGE_SYNC_MESSAGE -> DeviceCapabilityInternal.UsernameChangeSyncMessage
    DeviceCapability.OPTIONAL_PHONE_NUMBER -> DeviceCapabilityInternal.OptionalPhoneNumber
    DeviceCapability.REPLY_PRIVATELY -> DeviceCapabilityInternal.ReplyPrivately
    DeviceCapability.CONTACT_DELETE -> DeviceCapabilityInternal.ContactDelete
    DeviceCapability.ADMIN_REMOVE_AND_DELETE -> DeviceCapabilityInternal.AdminRemoveAndDelete
  }

public class AuthDevicesService(
  private val connection: AuthenticatedChatConnection,
) {
  /**
   * Set the name of the given device ID to the provided encrypted name.
   *
   * @param encryptedName Must be between 1 and 225 bytes long
   *
   * All exceptions are mapped into [RequestResult]; unexpected ones will be treated as
   * [RequestResult.ApplicationError]. A [DeviceIdNotFoundException] indicates the recipient
   * device specified by `deviceId` could not be found.
   */
  public fun setDeviceName(
    deviceId: DeviceId,
    encryptedName: ByteArray,
  ): CompletableFuture<RequestResult<Unit, DeviceIdNotFoundException>> =
    liftExceptions {
      NativeNice
        .AuthenticatedChatConnection_set_device_name(
          asyncCtx = connection.tokioAsyncContext,
          chat = connection,
          deviceId = deviceId,
          encryptedName = encryptedName,
        )
    }.mapWithCancellation(
      onSuccess = { RequestResult.Success(Unit) },
      onError = { err -> err.toRequestResult<DeviceIdNotFoundException>() },
    )

  /**
   * Remove a linked device from the current account.
   *
   * Linked devices may only remove themselves, and primary devices may remove any device other
   * than themselves; the server rejects anything else as a programmer error.
   *
   * Removing a device ID that is not on the account also succeeds, so a caller retrying a removal
   * sees the same result as the original call. This is not true idempotency, though: device IDs are
   * small and get reused, so if a new device is linked and assigned [deviceId] between two calls,
   * the second call removes that new device.
   *
   * All exceptions are mapped into [RequestResult]; unexpected ones will be treated as
   * [RequestResult.ApplicationError].
   */
  public fun removeDevice(
    deviceId: org.signal.libsignal.protocol.DeviceId,
  ): CompletableFuture<RequestResult<Unit, Nothing>> =
    liftExceptions {
      NativeNice
        .AuthenticatedChatConnection_remove_device(
          asyncCtx = connection.tokioAsyncContext,
          chat = connection,
          deviceId = deviceId,
        )
    }.mapWithCancellation(
      onSuccess = { RequestResult.Success(Unit) },
      onError = { err -> err.toRequestResult() },
    )

  /**
   * Change the password of the current device.
   *
   * Changing the password invalidates the connection. This may result in this call returning a
   * transport error even when the password change has taken effect, similar to
   * [AuthAccountsService.deleteAccount].
   *
   * If this call returns a transport error, keep both passwords and try to reconnect with the new
   * password. A successful connection confirms the password change.
   *
   * @param newPassword Must be between 32 and 255 characters long
   *
   * All exceptions are mapped into [RequestResult]; unexpected ones will be treated as
   * [RequestResult.ApplicationError].
   */
  public fun changeDevicePassword(newPassword: String): CompletableFuture<RequestResult<Unit, Nothing>> =
    liftExceptions {
      NativeNice
        .AuthenticatedChatConnection_change_device_password(
          asyncCtx = connection.tokioAsyncContext,
          chat = connection,
          newPassword = newPassword,
        )
    }.mapWithCancellation(
      onSuccess = { RequestResult.Success(Unit) },
      onError = { err -> err.toRequestResult() },
    )

  /**
   * List the devices associated with the current account.
   */
  public fun getDevices(): CompletableFuture<RequestResult<List<LinkedDevice>, Nothing>> =
    liftExceptions {
      NativeNice
        .AuthenticatedChatConnection_get_devices(
          asyncCtx = connection.tokioAsyncContext,
          chat = connection,
        )
    }.mapWithCancellation(
      onSuccess = { RequestResult.Success(it) },
      onError = { err -> err.toRequestResult() },
    )

  /**
   * Declares that the current device supports the specified features.
   *
   * The provided set of capabilities replaces the device's previously declared capabilities; a
   * capability not listed is cleared.
   *
   * @param capabilities The [DeviceCapability] values supported by the current device.
   *
   * All exceptions are mapped into [RequestResult]; unexpected ones will be treated as
   * [RequestResult.ApplicationError].
   */
  public fun setCapabilities(capabilities: Set<DeviceCapability>): CompletableFuture<RequestResult<Unit, Nothing>> =
    liftExceptions {
      NativeNice
        .AuthenticatedChatConnection_set_capabilities(
          asyncCtx = connection.tokioAsyncContext,
          chat = connection,
          capabilities = capabilities.map { it.toInternal() },
        )
    }.mapWithCancellation(
      onSuccess = { RequestResult.Success(Unit) },
      onError = { err -> err.toRequestResult() },
    )

  /**
   * Sets the FCM push token the server should use to send new message notifications to the
   * authenticated device.
   *
   * @param fcmToken Must not be empty
   *
   * All exceptions are mapped into [RequestResult]; unexpected ones will be treated as
   * [RequestResult.ApplicationError].
   */
  public fun setPushToken(fcmToken: String): CompletableFuture<RequestResult<Unit, Nothing>> =
    liftExceptions {
      NativeNice
        .AuthenticatedChatConnection_set_push_token_fcm(
          asyncCtx = connection.tokioAsyncContext,
          chat = connection,
          fcmToken = fcmToken,
        )
    }.mapWithCancellation(
      onSuccess = { RequestResult.Success(Unit) },
      onError = { err -> err.toRequestResult() },
    )

  /**
   * Remove any push tokens associated with the current device.
   *
   * After this call, the server will assume the current device will periodically poll for new
   * messages.
   */
  public fun clearPushToken(): CompletableFuture<RequestResult<Unit, Nothing>> =
    liftExceptions {
      NativeNice
        .AuthenticatedChatConnection_clear_push_token(
          asyncCtx = connection.tokioAsyncContext,
          chat = connection,
        )
    }.mapWithCancellation(
      onSuccess = { RequestResult.Success(Unit) },
      onError = { err -> err.toRequestResult() },
    )
}
