//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

package org.signal.libsignal.net

import kotlinx.coroutines.test.runTest
import org.signal.libsignal.internal.CreateStripeBoostError
import org.signal.libsignal.internal.CreateStripeBoostOut
import org.signal.libsignal.internal.NativeTestingNice
import kotlin.test.Test
import kotlin.test.assertEquals

class UnauthOneTimeDonationServiceTest {
  @Test
  fun testCreateStripeBoost() {
    runTest {
      GrpcTestCase.runTests(
        NativeTestingNice.TESTING_CreateStripeBoostTests(),
        { tokio, listener ->
          UnauthenticatedChatConnection.fakeConnect(tokio, listener, Network.Environment.STAGING)
        },
        ::UnauthOneTimeDonationsService,
        invoke = { chat, req ->
          chat.createStripeBoost(
            currency = req.currency,
            amount = req.amount,
            level = req.level,
            paymentMethod = req.paymentMethod,
            donationPermit = req.donationPermit,
          )
        },
        check = { expected, actual ->
          when (expected) {
            is CreateStripeBoostOut.Failure -> {
              when (expected._0) {
                CreateStripeBoostError.InvalidDonationPermit -> {
                  actual
                    .assertNonSuccess<_, _, InvalidDonationPermitException>()
                }

                CreateStripeBoostError.InvalidSelection -> {
                  actual
                    .assertNonSuccess<_, _, InvalidDonationSelectionException>()
                }
              }
            }

            is CreateStripeBoostOut.Success -> {
              assertEquals(expected._0, actual.assertSuccess())
            }
          }
        },
      )
    }
  }
}
