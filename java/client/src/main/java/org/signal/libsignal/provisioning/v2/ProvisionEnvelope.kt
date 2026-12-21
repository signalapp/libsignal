//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

package org.signal.libsignal.provisioning.v2

/**
 * An encrypted provisioning message, sent from the primary to the secondary.
 *
 * The primary gets one from [Provisioning.encryptProvisionMessage] and sends it with
 * [org.signal.libsignal.net.AuthProvisioningService.sendProvisioningMessage]. The secondary's
 * provisioning session receives and decrypts it.
 */
public class ProvisionEnvelope internal constructor(
  internal val serialized: ByteArray,
) {
  /**
   * The serialized envelope, for apps that deliver it themselves instead of with
   * [org.signal.libsignal.net.AuthProvisioningService.sendProvisioningMessage]. The secondary
   * decrypts it with [RecvProvisionCiphertextState.decryptEnvelope].
   */
  public fun serialize(): ByteArray = serialized.copyOf()
}
