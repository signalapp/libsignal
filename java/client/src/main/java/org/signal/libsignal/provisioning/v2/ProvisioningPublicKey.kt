//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

package org.signal.libsignal.provisioning.v2

import org.signal.libsignal.internal.Native
import org.signal.libsignal.internal.NativeHandleGuard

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
  protected override fun release(nativeHandle: Long) {
    Native.ProvisioningPublicKeyV2_Destroy(nativeHandle)
  }
}
