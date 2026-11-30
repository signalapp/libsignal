//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

package org.signal.libsignal.net

import org.signal.libsignal.internal.CompletableFuture
import org.signal.libsignal.internal.NativeNice
import org.signal.libsignal.internal.liftExceptions
import org.signal.libsignal.internal.mapWithCancellation
import org.signal.libsignal.protocol.IdentityKey
import org.signal.libsignal.protocol.ServiceId
import org.signal.libsignal.protocol.ecc.ECPublicKey
import org.signal.libsignal.protocol.state.PreKeyBundle

public sealed class DeviceSpecifier {
  public object AllDevices : DeviceSpecifier()

  public data class SpecificDevice(
    val deviceId: Int,
  ) : DeviceSpecifier()

  /** The encoding expected by the native `getPreKeys` entry points. */
  internal fun toNative(): Int =
    when (this) {
      is SpecificDevice -> {
        require(deviceId >= 0)
        deviceId
      }

      is AllDevices -> {
        -1
      }
    }
}

/** Converts the result of the native `getPreKeys` entry points. */
internal fun preKeysFromNative(out: Any): Pair<IdentityKey, List<PreKeyBundle>> {
  val (publicKey, preKeyBundles) = out as Pair<*, *>
  @Suppress("UNCHECKED_CAST") // The cast _is_ checked because Arrays don't use type erasure
  return Pair(
    IdentityKey(publicKey as ECPublicKey),
    (preKeyBundles as Array<PreKeyBundle>).toList(),
  )
}

public sealed interface GetPreKeysError : BadRequestError

public class UnauthKeysService(
  private val connection: UnauthenticatedChatConnection,
) {
  /**
   * Fetch the prekeys for a given target user
   *
   * This is the version to use when you have some form of sealed-sender authorization for the
   * target; otherwise, see [AuthKeysService.getPreKeys].
   *
   * All exceptions are mapped into [RequestResult]; unexpected ones will be treated as
   * [RequestResult.ApplicationError]. A [RequestUnauthorizedException] means `auth` is not valid
   * for the target. A [ServiceIdNotFoundException] means that the requested identity or device does
   * not exist or device has no available prekeys.
   */
  public fun getPreKeys(
    target: ServiceId,
    device: DeviceSpecifier,
    auth: UserBasedAuthorization,
  ): CompletableFuture<RequestResult<Pair<IdentityKey, List<PreKeyBundle>>, GetPreKeysError>> =
    liftExceptions {
      when (auth) {
        is UserBasedAuthorization.AccessKey -> {
          NativeNice.UnauthenticatedChatConnection_get_pre_keys_access_key_auth(
            asyncCtx = connection.tokioAsyncContext,
            chat = connection,
            auth = auth.bytes,
            target = target,
            device = device,
          )
        }

        is UserBasedAuthorization.GroupSend -> {
          NativeNice.UnauthenticatedChatConnection_get_pre_keys_group_auth(
            asyncCtx = connection.tokioAsyncContext,
            chat = connection,
            auth = auth.token,
            target = target,
            device = device,
          )
        }

        is UserBasedAuthorization.UnrestrictedUnauthenticatedAccess -> {
          NativeNice.UnauthenticatedChatConnection_get_pre_keys_unrestricted_auth(
            asyncCtx = connection.tokioAsyncContext,
            chat = connection,
            target = target,
            device = device,
          )
        }
      }
    }.mapWithCancellation(
      onSuccess = { RequestResult.Success(it) },
      onError = { err -> err.toRequestResult<GetPreKeysError>() },
    )
}
