//
// Copyright 2024 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

package org.signal.libsignal.net;

import static org.junit.Assert.assertArrayEquals;

import java.util.Collections;
import java.util.Locale;
import org.junit.Test;

public class NetworkTest {
  private static final String USER_AGENT = "test";

  @Test
  public void languageCodesForLocale() {
    assertArrayEquals(new String[0], Network.languageCodesForLocale(null));
    assertArrayEquals(new String[0], Network.languageCodesForLocale(Locale.ROOT));
    assertArrayEquals(new String[] {"de"}, Network.languageCodesForLocale(Locale.GERMAN));
    assertArrayEquals(new String[] {"de-DE"}, Network.languageCodesForLocale(Locale.GERMANY));
  }

  @Test
  public void networkChange() {
    // There's no feedback from this, we're just making sure it doesn't normally crash or throw.
    var net =
        new Network(
            Network.Environment.STAGING,
            USER_AGENT,
            Collections.emptyMap(),
            Network.BuildVariant.PRODUCTION);
    net.onNetworkChange();
  }
}
