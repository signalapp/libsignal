//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

package org.signal.libsignal.net

import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.test.runTest
import org.signal.libsignal.internal.CheckIdentityKeysOut
import org.signal.libsignal.internal.GetPreKeysOut
import org.signal.libsignal.internal.NativeTestingNice
import org.signal.libsignal.internal.TestingUserBasedAuthorization
import org.signal.libsignal.zkgroup.groupsend.GroupSendFullToken
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs

class UnauthKeysServiceTest {
  @Test
  fun testGetPreKeys() =
    runTest {
      GrpcTestCase.runTests(
        NativeTestingNice.TESTING_UnauthGetPreKeysTests(),
        newConnection = { tokioAsyncContext, listener ->
          UnauthenticatedChatConnection.fakeConnect(
            tokioAsyncContext,
            listener,
            Network.Environment.STAGING,
          )
        },
        ::UnauthKeysService,
        invoke = { service, request ->
          val auth =
            when (val auth = request.auth) {
              is TestingUserBasedAuthorization.AccessKey -> {
                UserBasedAuthorization.AccessKey(auth.key)
              }

              is TestingUserBasedAuthorization.GroupSendToken -> {
                UserBasedAuthorization.GroupSend(GroupSendFullToken(auth.token))
              }

              TestingUserBasedAuthorization.Unrestricted -> {
                UserBasedAuthorization.UnrestrictedUnauthenticatedAccess
              }
            }
          service.getPreKeys(
            request.target,
            if (request.deviceId < 0) DeviceSpecifier.AllDevices else DeviceSpecifier.SpecificDevice(request.deviceId),
            auth,
          )
        },
        check = ::checkGetPreKeysResult,
      )
    }

  @Test
  fun testCheckIdentityKeys() =
    runTest {
      GrpcTestCase.runSuspendingTests(
        NativeTestingNice.TESTING_CheckIdentityKeysTests(),
        { asyncRuntime, listener ->
          UnauthenticatedChatConnection.fakeConnect(
            asyncRuntime,
            listener,
            Network.Environment.STAGING,
          )
        },
        ::UnauthKeysService,
        matchFullRequestBody = true,
        invoke = { chat, items ->
          val inputs = items.asSequence().map { it.target to it.identityKey }
          chat
            .checkIdentityKeys(inputs)
            .map { it as Any }
            .catch { emit(it.toRequestResult() as Any) }
            .toList()
        },
        check = { expected, actual ->
          val actualIter = actual.iterator()
          for (entry in expected) {
            val next = actualIter.next()
            when (entry) {
              is CheckIdentityKeysOut.Item -> {
                assertIs<CheckIdentityKeysOutcome>(next)
                assertEquals(CheckIdentityKeysOutcome.fromFfi(entry._0), next)
              }

              is CheckIdentityKeysOut.InvalidDataInStream -> {
                val error = assertIs<RequestResult.ApplicationError>(next)
                assertIs<UnexpectedResponseException>(error.cause)
              }
            }
          }
          assertFalse(actualIter.hasNext())
        },
      )
    }
}

/** Shared by the tests for [UnauthKeysService.getPreKeys] and [AuthKeysService.getPreKeys]. */
internal fun checkGetPreKeysResult(
  expected: GetPreKeysOut,
  actual: RequestResult<PreKeysResponse, GetPreKeysError>,
) {
  when (expected) {
    is GetPreKeysOut.Success -> {
      val preKeys = assertIs<RequestResult.Success<PreKeysResponse>>(actual).result
      assertContentEquals(expected.identityKey, preKeys.identityKey.serialize())
      assertEquals(expected.bundleCount, preKeys.preKeyBundles.size)
      assertContentEquals(expected.unidentifiedAccessKeyFingerprint, preKeys.unidentifiedAccessKeyFingerprint)
      assertEquals(expected.unrestrictedUnidentifiedAccess, preKeys.unrestrictedUnidentifiedAccess)
    }

    GetPreKeysOut.NotFound -> {
      assertIs<ServiceIdNotFoundException>(assertIs<RequestResult.NonSuccess<GetPreKeysError>>(actual).error)
    }

    GetPreKeysOut.Unauthorized -> {
      assertIs<RequestUnauthorizedException>(assertIs<RequestResult.NonSuccess<GetPreKeysError>>(actual).error)
    }

    GetPreKeysOut.Unexpected -> {
      assertIs<RequestResult.ApplicationError>(actual)
    }
  }
}
