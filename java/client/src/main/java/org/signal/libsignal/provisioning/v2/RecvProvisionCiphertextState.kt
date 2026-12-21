//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

package org.signal.libsignal.provisioning.v2

import org.signal.libsignal.internal.Native
import org.signal.libsignal.internal.NativeHandleGuard
import org.signal.libsignal.internal.NativeNice
import org.signal.libsignal.protocol.InvalidMessageException
import org.signal.libsignal.provisioning.ProvisioningType

/**
 * A secondary device's keypair and preshared key, for apps that carry provisioning messages between
 * devices themselves instead of with a provisioning session.
 *
 * The secondary makes [publicKey] available to the primary through any channel, such as its own
 * server, and shows the primary [publicKeyHash] and [psk] out of band, as a provisioning session
 * does in its QR code. The primary checks the key by constructing a [ProvisioningPublicKey] from it
 * and the hash, and encrypts to it with [Provisioning.encryptProvisionMessage].
 *
 * [decryptEnvelope] can only be called once. It erases the secrets whether or not it succeeds, so
 * generate a new state for every attempt.
 */
public class RecvProvisionCiphertextState internal constructor(
  nativeHandle: Long,
) : NativeHandleGuard.SimpleOwner(
    NativeHandleGuard.SimpleOwner.throwIfNull(nativeHandle),
  ) {
  public companion object {
    /** Generates a new state with a fresh keypair and preshared key. */
    @JvmStatic
    public fun generate(provisioningType: ProvisioningType): RecvProvisionCiphertextState =
      NativeNice.RecvProvisionCiphertextStateV2_Generate(provisioningType)
  }

  protected override fun release(nativeHandle: Long) {
    Native.RecvProvisionCiphertextStateV2_Destroy(nativeHandle)
  }

  /**
   * The serialized public key the primary should encrypt to, which the secondary makes available to
   * the primary. Too large for a QR code.
   */
  public val publicKey: ByteArray
    get() = NativeNice.RecvProvisionCiphertextStateV2_GetPublicKey(this)

  /** The 32-byte hash of [publicKey], which the secondary shows the primary out of band. */
  public val publicKeyHash: ByteArray
    get() = NativeNice.RecvProvisionCiphertextStateV2_GetPublicKeyHash(this)

  /**
   * The 32-byte preshared key, which the secondary shows the primary out of band.
   *
   * @throws IllegalArgumentException if [decryptEnvelope] has already been called, which erases it
   */
  public val psk: ByteArray
    get() = NativeNice.RecvProvisionCiphertextStateV2_GetPsk(this)

  /**
   * Decrypts an envelope from the primary, returning the underlying serialized `ProvisionMessage` or
   * `RegistrationProvisionMessage` and this device's linking secrets blob.
   *
   * This erases the state's secrets whether or not it succeeds, so it can only be called once.
   *
   * @throws InvalidMessageException if the envelope is malformed, was not encrypted to this state,
   *   or has been tampered with
   * @throws IllegalArgumentException if this has already been called
   */
  @Throws(InvalidMessageException::class)
  public fun decryptEnvelope(envelope: ByteArray): DecryptedProvisionEnvelope {
    val (provisionMessage, linkingSecretsBlob) =
      NativeNice.RecvProvisionCiphertextStateV2_DecryptEnvelope(this, envelope)
    return DecryptedProvisionEnvelope(provisionMessage, linkingSecretsBlob)
  }
}
