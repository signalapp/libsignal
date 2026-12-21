//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

package org.signal.libsignal.provisioning.v2

import org.signal.libsignal.internal.Native
import org.signal.libsignal.internal.NativeHandleGuard
import org.signal.libsignal.net.ProvisioningPublicKeyMismatchException
import org.signal.libsignal.protocol.InvalidMessageException

/**
 * The public key a secondary device uses to receive a [ProvisionEnvelope].
 *
 * The secondary's provisioning session generates and uploads it. The primary fetches it with
 * [org.signal.libsignal.net.AuthProvisioningService.getProvisioningPublicKey] and encrypts to it with
 * [Provisioning.encryptProvisionMessage].
 */
public class ProvisioningPublicKey internal constructor(
  nativeHandle: Long,
) : NativeHandleGuard.SimpleOwner(
    NativeHandleGuard.SimpleOwner.throwIfNull(nativeHandle),
  ) {
  /**
   * Wraps a serialized public key that the primary got from somewhere other than the secondary's QR
   * code, such as a server relaying it, once the key is checked against the hash from the QR code.
   *
   * Use this when the secondary uses [RecvProvisionCiphertextState] instead of a provisioning
   * session.
   *
   * @param publicKey the serialized public key, i.e. [RecvProvisionCiphertextState.publicKey]
   * @param expectedPublicKeyHash the public key hash from the secondary's QR code, i.e.
   *   [RecvProvisionCiphertextState.publicKeyHash]. Must be 32 bytes.
   * @throws ProvisioningPublicKeyMismatchException if `publicKey` doesn't hash to
   *   `expectedPublicKeyHash`, meaning whoever relayed it substituted a key the secondary didn't
   *   generate
   * @throws InvalidMessageException if `publicKey` has the wrong length
   * @throws IllegalArgumentException if `expectedPublicKeyHash` is not 32 bytes
   */
  @Throws(ProvisioningPublicKeyMismatchException::class, InvalidMessageException::class)
  public constructor(
    publicKey: ByteArray,
    expectedPublicKeyHash: ByteArray,
  ) : this(Native.ProvisioningPublicKeyV2_Deserialize(publicKey, expectedPublicKeyHash))

  protected override fun release(nativeHandle: Long) {
    Native.ProvisioningPublicKeyV2_Destroy(nativeHandle)
  }
}
