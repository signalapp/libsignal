//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

package org.signal.libsignal.provisioning

/** The kind of provisioning operation a provisioning message is encrypted for. */
public enum class ProvisioningType {
  // The order of these cases must match the Rust enum, since they are bridged by ordinal.

  /** Linking a new secondary device to an existing account. */
  LINK,

  /** Re-registering an account on a new device, transferring from the old one. */
  REREG,
}
