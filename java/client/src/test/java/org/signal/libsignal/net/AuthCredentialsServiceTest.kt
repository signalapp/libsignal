//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

package org.signal.libsignal.net

import kotlinx.coroutines.test.runTest
import org.signal.libsignal.internal.GetSenderCertificatesOut
import org.signal.libsignal.internal.NativeTestingNice
import org.signal.libsignal.protocol.ecc.ECPublicKey
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertIs

class AuthCredentialsServiceTest {
  @Test
  fun testGetSenderCertificates() =
    runTest {
      GrpcTestCase.runTests(
        NativeTestingNice.TESTING_GetSenderCertificatesTests(),
        AuthenticatedChatConnection::fakeConnect,
        ::AuthCredentialsService,
        invoke = { chat, args ->
          chat.getSenderCertificates(
            args.aci,
            args.deviceId,
            args.e164,
            listOf(ECPublicKey(args.trustRoot)),
            args.now,
          )
        },
        check = { expected, actual ->
          when (expected) {
            is GetSenderCertificatesOut.Success -> {
              val result = assertIs<RequestResult.Success<SenderCertificates>>(actual).result
              assertContentEquals(expected._0.withE164?.serialized, result.withE164?.serialized)
              assertContentEquals(expected._0.withoutE164.serialized, result.withoutE164.serialized)
            }

            GetSenderCertificatesOut.InvalidResponse -> {
              assertIs<UnexpectedResponseException>(
                assertIs<RequestResult.ApplicationError>(actual).cause,
              )
            }

            GetSenderCertificatesOut.PhoneNumberMismatch -> {
              actual.assertNonSuccess<_, _, PhoneNumberMismatchException>()
            }
          }
        },
      )
    }
}
