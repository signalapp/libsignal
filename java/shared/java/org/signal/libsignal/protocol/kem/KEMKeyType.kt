//
// Copyright 2023 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

package org.signal.libsignal.protocol.kem

public enum class KEMKeyType(
  public val type: Int,
) {
  KYBER_1024(8),

  /** FIPS 203. Use for prekeys only when both peers support the ML-KEM-1024 PQXDH key schedule. */
  ML_KEM_1024(10),
}
