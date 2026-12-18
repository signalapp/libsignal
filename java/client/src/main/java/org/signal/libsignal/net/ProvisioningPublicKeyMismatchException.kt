//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

package org.signal.libsignal.net

import org.signal.libsignal.internal.CalledFromNative
import java.io.IOException

/**
 * The provisioning public key the server returned doesn't match the hash from the secondary's QR
 * code, so it isn't the key the secondary generated.
 */
public class ProvisioningPublicKeyMismatchException :
  IOException,
  GetProvisioningPublicKeyError {
  @CalledFromNative
  public constructor(message: String) : super(message)
}
