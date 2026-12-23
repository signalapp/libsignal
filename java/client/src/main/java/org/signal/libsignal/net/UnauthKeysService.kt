//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

package org.signal.libsignal.net

import kotlinx.coroutines.flow.Flow
import org.signal.libsignal.internal.BridgeCheckIdentityKeysInput
import org.signal.libsignal.internal.BridgeCheckIdentityKeysItem
import org.signal.libsignal.internal.CalledFromNative
import org.signal.libsignal.internal.CompletableFuture
import org.signal.libsignal.internal.Native
import org.signal.libsignal.internal.NativeNice
import org.signal.libsignal.internal.liftExceptions
import org.signal.libsignal.internal.mapWithCancellation
import org.signal.libsignal.internal.wrapStream
import org.signal.libsignal.protocol.IdentityKey
import org.signal.libsignal.protocol.ServiceId
import org.signal.libsignal.protocol.ecc.ECPublicKey
import org.signal.libsignal.protocol.state.PreKeyBundle
import java.util.Objects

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

/**
 * The identity key and pre-key bundles for an account, as returned by
 * [UnauthKeysService.getPreKeys] and [AuthKeysService.getPreKeys].
 */
public data class PreKeysResponse(
  public val identityKey: IdentityKey,
  /** One bundle per requested device, sorted by device ID. */
  public val preKeyBundles: List<PreKeyBundle>,
  /**
   * A fingerprint of the account's unidentified access key (previously called the "verifier" in
   * client apps), which can be used to detect that your copy of the key is out of date before
   * sending a message.
   *
   * Null if the account has no unidentified access key, or if the request was for a PNI.
   */
  public val unidentifiedAccessKeyFingerprint: ByteArray?,
  /**
   * Whether the account accepts sealed sender messages from anyone.
   *
   * Always false if the request was for a PNI.
   */
  public val unrestrictedUnidentifiedAccess: Boolean,
) {
  @CalledFromNative
  internal constructor(
    identityKey: ECPublicKey,
    preKeyBundles: Array<PreKeyBundle>,
    unidentifiedAccessKeyFingerprint: ByteArray?,
    unrestrictedUnidentifiedAccess: Boolean,
  ) : this(
    IdentityKey(identityKey),
    preKeyBundles.toList(),
    unidentifiedAccessKeyFingerprint,
    unrestrictedUnidentifiedAccess,
  )

  // Because there's a ByteArray field
  override fun equals(other: Any?): Boolean =
    other is PreKeysResponse &&
      identityKey == other.identityKey &&
      preKeyBundles == other.preKeyBundles &&
      unidentifiedAccessKeyFingerprint.contentEquals(other.unidentifiedAccessKeyFingerprint) &&
      unrestrictedUnidentifiedAccess == other.unrestrictedUnidentifiedAccess

  override fun hashCode(): Int =
    Objects.hash(
      identityKey,
      preKeyBundles,
      unidentifiedAccessKeyFingerprint.contentHashCode(),
      unrestrictedUnidentifiedAccess,
    )
}

public sealed interface GetPreKeysError : BadRequestError

public sealed class CheckIdentityKeysOutcome(
  public val target: ServiceId,
) {
  /** The provided identity key matches the server's view. */
  public class Matched(
    target: ServiceId,
  ) : CheckIdentityKeysOutcome(target)

  /** The provided key did not match, this is the up-to-date key. */
  public class NewKey(
    target: ServiceId,
    public val key: IdentityKey,
  ) : CheckIdentityKeysOutcome(target)

  /** The target service ID does not exist (possibly a user that is no longer registered). */
  public class NotFound(
    target: ServiceId,
  ) : CheckIdentityKeysOutcome(target)

  public companion object {
    // Public for testing, not intended for general use.
    @JvmStatic
    public fun fromFfi(raw: BridgeCheckIdentityKeysItem): CheckIdentityKeysOutcome =
      when (raw.outcome) {
        null -> Matched(raw.target)
        Unit -> NotFound(raw.target)
        else -> NewKey(raw.target, raw.outcome as IdentityKey)
      }

    @JvmStatic
    internal fun caseFromFfi(raw: Long): Any? =
      when (raw) {
        0L -> null
        -1L -> Unit
        else -> IdentityKey(raw)
      }
  }

  override fun equals(other: Any?): Boolean {
    if (javaClass != other?.javaClass) {
      return false
    }
    other as CheckIdentityKeysOutcome
    if (target != other.target) {
      return false
    }
    return when (other) {
      is NewKey -> (this as NewKey).key == other.key
      is Matched, is NotFound -> true
    }
  }

  override fun hashCode(): Int {
    // Omitting subclass fields is valid for hash codes,
    // and hashing this class is unlikely. Let's keep it simple.
    return target.hashCode()
  }
}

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
  ): CompletableFuture<RequestResult<PreKeysResponse, GetPreKeysError>> =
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

  /**
   * Batch-checks the identity keys of the given target service IDs.
   *
   * The operation is not atomic and responses may be returned as the server completes individual
   * checks. The stream may be terminated at any time with the standard Signal network exceptions.
   * You can use [Throwable.toRequestResult] to classify exceptions produced by the flow similarly
   * to the non-streaming endpoints. If an error is encountered, not all requests may be reflected
   * in the responses. However, there is no need to retry the items that did receive a response.
   *
   * The flow can only be collected once; trying to collect it multiple times will throw
   * [IllegalStateException].
   */
  public fun checkIdentityKeys(entries: Sequence<Pair<ServiceId, IdentityKey>>): Flow<CheckIdentityKeysOutcome> {
    val stream =
      NativeNice.UnauthenticatedChatConnection_check_identity_keys(
        chat = connection,
        items = entries.map { BridgeCheckIdentityKeysInput(it.first, it.second) }.toList(),
      )
    return wrapStream(
      connection.tokioAsyncContext,
      stream,
      pull = { asyncRuntime, stream ->
        NativeNice.CheckIdentityKeysStream_next(asyncRuntime, stream).thenApply { Pair(it.chunk, it.termination) }
      },
      convertItem = CheckIdentityKeysOutcome::fromFfi,
      cancel = Native::CheckIdentityKeysStream_cancel,
    )
  }
}
