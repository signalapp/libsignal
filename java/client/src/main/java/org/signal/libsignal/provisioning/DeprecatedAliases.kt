//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

package org.signal.libsignal.provisioning

@Deprecated(
  message = "moved to org.signal.libsignal.provisioning.v1",
  replaceWith = ReplaceWith("Provisioning", "org.signal.libsignal.provisioning.v1.Provisioning"),
)
public typealias Provisioning = org.signal.libsignal.provisioning.v1.Provisioning

@Deprecated(
  message = "moved to org.signal.libsignal.provisioning.v1",
  replaceWith = ReplaceWith("ProvisioningPublicKey", "org.signal.libsignal.provisioning.v1.ProvisioningPublicKey"),
)
public typealias ProvisioningPublicKey = org.signal.libsignal.provisioning.v1.ProvisioningPublicKey

@Deprecated(
  message = "moved to org.signal.libsignal.provisioning.v1",
  replaceWith =
    ReplaceWith(
      "RecvProvisionCiphertextState",
      "org.signal.libsignal.provisioning.v1.RecvProvisionCiphertextState",
    ),
)
public typealias RecvProvisionCiphertextState = org.signal.libsignal.provisioning.v1.RecvProvisionCiphertextState
