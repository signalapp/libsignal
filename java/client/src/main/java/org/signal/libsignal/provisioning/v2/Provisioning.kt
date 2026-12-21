//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

package org.signal.libsignal.provisioning.v2

import org.signal.libsignal.internal.NativeNice
import org.signal.libsignal.protocol.InvalidMessageException
import org.signal.libsignal.provisioning.ProvisioningType

/** The result of [Provisioning.encryptProvisionMessage]. */
public class EncryptedProvisionMessage internal constructor(
  /** The envelope to send to the secondary. */
  public val envelope: ProvisionEnvelope,
  /**
   * The linking secrets blob passed to [Provisioning.encryptProvisionMessage], with this
   * secondary's secrets appended.
   *
   * When linking, store this in place of the old blob once
   * [org.signal.libsignal.net.AuthProvisioningService.sendProvisioningMessage] succeeds. If sending
   * fails, discard it and keep the old blob. When re-registering, there's no need to store it.
   */
  public val linkingSecretsBlob: ByteArray,
)

/**
 * A decrypted provisioning message, from
 * [org.signal.libsignal.net.ProvisioningSessionEvent.ProvisioningDataReceived] or
 * [RecvProvisionCiphertextState.decryptEnvelope].
 */
public class DecryptedProvisionEnvelope internal constructor(
  /** The serialized `ProvisionMessage` or `RegistrationProvisionMessage` sent by the primary. */
  public val provisionMessage: ByteArray,
  /**
   * Secrets shared with the primary. When linking, this device must store it. When re-registering,
   * there's no need to store it.
   */
  public val linkingSecretsBlob: ByteArray,
)

public object Provisioning {
  /**
   * Encrypts a serialized `ProvisionMessage` or `RegistrationProvisionMessage` to a secondary
   * device, returning the envelope to send and an updated linking secrets blob.
   *
   * @param secondaryPublicKey the secondary's public key, from
   *   [org.signal.libsignal.net.AuthProvisioningService.getProvisioningPublicKey]
   * @param psk the preshared key from the secondary's provisioning QR code, i.e.
   *   [ProvisioningQrCodeContents.psk]. Must be 32 bytes.
   * @param linkingSecretsBlob the linking secrets blob this device has stored, or null if it has
   *   none yet
   * @throws InvalidMessageException if `secondaryPublicKey` is not a valid public key
   * @throws IllegalArgumentException if `psk` has the wrong length
   */
  @JvmStatic
  @Throws(InvalidMessageException::class)
  public fun encryptProvisionMessage(
    secondaryPublicKey: ProvisioningPublicKey,
    psk: ByteArray,
    provisionMessage: ByteArray,
    provisioningType: ProvisioningType,
    linkingSecretsBlob: ByteArray?,
  ): EncryptedProvisionMessage {
    val (envelope, newLinkingSecretsBlob) =
      NativeNice.ProvisioningV2_EncryptProvisionMessage(
        secondaryPublicKey,
        psk,
        provisionMessage,
        provisioningType,
        linkingSecretsBlob,
      )
    return EncryptedProvisionMessage(ProvisionEnvelope(envelope), newLinkingSecretsBlob)
  }
}
