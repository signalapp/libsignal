//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

package org.signal.libsignal.net

import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class AvatarCdnUrlValidationConfigTest {
  @Test
  fun testAvatarCdnUrlValidationConfig() {
    val config = AvatarCdnUrlValidationConfig.fromUrlPrefixes(listOf("https://example.com/"))
    assertFalse(config.validateUrl("https://not.example.com/foo.png"))
    assertTrue(config.validateUrl("https://example.com/test.png"))
  }
}
