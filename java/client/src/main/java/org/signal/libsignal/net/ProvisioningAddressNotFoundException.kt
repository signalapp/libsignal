//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

package org.signal.libsignal.net

import org.signal.libsignal.internal.CalledFromNative
import java.io.IOException

/**
 * No provisioning session is open at the given address, either because it never existed or
 * because it has already closed.
 */
public class ProvisioningAddressNotFoundException :
  IOException,
  GetProvisioningPublicKeyError {
  @CalledFromNative
  public constructor(message: String) : super(message)
}
