//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

package org.signal.libsignal.net

import org.signal.libsignal.internal.CalledFromNative
import java.io.IOException

/**
 * The server's phone number for the account does not match the one provided.
 *
 * This usually means the local number is out of date: the account's number was changed on another
 * device, and this device has not processed that change yet. Finish processing incoming messages,
 * then retry with the current number.
 */
public class PhoneNumberMismatchException :
  IOException,
  BadRequestError {
  @CalledFromNative
  public constructor(message: String) : super(message) {
  }
}
