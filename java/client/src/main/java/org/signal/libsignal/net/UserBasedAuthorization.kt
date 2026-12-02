//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

package org.signal.libsignal.net

import org.signal.libsignal.internal.UserBasedAuthorizationInternal
import org.signal.libsignal.zkgroup.groupsend.GroupSendFullToken

public sealed class UserBasedAuthorization : UserBasedSendAuthorization {
  internal abstract fun toInternal(): UserBasedAuthorizationInternal

  public data class AccessKey(
    val bytes: ByteArray,
  ) : UserBasedAuthorization() {
    // Because the default equals+hashCode compare based on identity, not value
    override fun equals(other: Any?): Boolean {
      if (this === other) return true
      if (javaClass != other?.javaClass) return false

      other as AccessKey

      if (!bytes.contentEquals(other.bytes)) return false

      return true
    }

    override fun hashCode(): Int = bytes.contentHashCode()

    override fun toInternal(): UserBasedAuthorizationInternal = UserBasedAuthorizationInternal.AccessKey(bytes)
  }

  public data class GroupSend(
    val token: GroupSendFullToken,
  ) : UserBasedAuthorization() {
    override fun toInternal(): UserBasedAuthorizationInternal = UserBasedAuthorizationInternal.GroupSend(token)
  }

  public object UnrestrictedUnauthenticatedAccess : UserBasedAuthorization() {
    override fun toInternal(): UserBasedAuthorizationInternal =
      UserBasedAuthorizationInternal.UnrestrictedUnauthenticatedAccess
  }
}
