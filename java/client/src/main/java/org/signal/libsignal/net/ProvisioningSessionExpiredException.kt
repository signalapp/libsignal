//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

package org.signal.libsignal.net

import org.signal.libsignal.internal.CalledFromNative
import java.io.IOException

/**
 * The provisioning session closed before the primary sent a provisioning message.
 *
 * The secondary should generate a new key and open a new session.
 */
public class ProvisioningSessionExpiredException :
  IOException,
  BadRequestError {
  @CalledFromNative
  public constructor(message: String) : super(message)
}
