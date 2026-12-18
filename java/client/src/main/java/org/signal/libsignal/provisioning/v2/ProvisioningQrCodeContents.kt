//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

package org.signal.libsignal.provisioning.v2

/**
 * Everything the secondary puts in its provisioning QR code, from
 * [org.signal.libsignal.net.ProvisioningSessionEvent.QrCodeReady].
 */
public class ProvisioningQrCodeContents internal constructor(
  /** The 16-byte address that the primary should send its provisioning message to. */
  public val address: ByteArray,
  /** The 32-byte hash of the secondary's public key, which the primary checks the key against. */
  public val publicKeyHash: ByteArray,
  /** The 32-byte preshared key the primary should encrypt with. */
  public val psk: ByteArray,
)
