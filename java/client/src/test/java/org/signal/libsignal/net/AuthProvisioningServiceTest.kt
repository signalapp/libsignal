//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

package org.signal.libsignal.net

import kotlinx.coroutines.test.runTest
import org.signal.libsignal.internal.GetProvisioningPublicKeyOut
import org.signal.libsignal.internal.NativeTestingNice
import org.signal.libsignal.internal.SendProvisioningMessageOut
import org.signal.libsignal.internal.TokioAsyncContext
import org.signal.libsignal.internal.await
import org.signal.libsignal.provisioning.ProvisioningType
import org.signal.libsignal.provisioning.v2.ProvisionEnvelope
import org.signal.libsignal.provisioning.v2.Provisioning
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull

// ProvisionEnvelope's constructor is internal, and these tests also run in the Android test module,
// which can't see the client module's internals. Use reflection to expose it for testing.
private fun provisionEnvelope(serialized: ByteArray): ProvisionEnvelope =
  ProvisionEnvelope::class.java.getConstructor(ByteArray::class.java).newInstance(serialized)

class AuthProvisioningServiceTest {
  private val psk = ByteArray(32)

  @Test
  fun testGetProvisioningPublicKey() =
    runTest {
      GrpcTestCase.runTests(
        NativeTestingNice.TESTING_GetProvisioningPublicKeyTests(),
        AuthenticatedChatConnection::fakeConnect,
        ::AuthProvisioningService,
        invoke = { service, (address, expectedPublicKeyHash) ->
          service.getProvisioningPublicKey(address, expectedPublicKeyHash)
        },
        check = { expected, actual ->
          when (expected) {
            is GetProvisioningPublicKeyOut.Success -> {
              // The key is opaque, so check it by encrypting to it.
              val key = actual.assertSuccess()

              fun encrypt(linkingSecretsBlob: ByteArray?) =
                Provisioning.encryptProvisionMessage(
                  key,
                  psk,
                  "hello".toByteArray(),
                  ProvisioningType.LINK,
                  linkingSecretsBlob,
                )

              // Check that the linkingSecretsBlob has 64B entries and is append-only
              val first = encrypt(null)
              assertEquals(64, first.linkingSecretsBlob.size)
              val second = encrypt(first.linkingSecretsBlob)
              assertEquals(128, second.linkingSecretsBlob.size)
              assertContentEquals(first.linkingSecretsBlob, second.linkingSecretsBlob.copyOfRange(0, 64))
              assertFalse(first.linkingSecretsBlob.contentEquals(second.linkingSecretsBlob.copyOfRange(64, 128)))

              // Check that encryption with a too-short PSK fails
              assertFailsWith<IllegalArgumentException> {
                Provisioning.encryptProvisionMessage(
                  key,
                  ByteArray(31),
                  "hello".toByteArray(),
                  ProvisioningType.LINK,
                  null,
                )
              }
            }

            GetProvisioningPublicKeyOut.AddressNotFound -> {
              actual.assertNonSuccess<_, _, ProvisioningAddressNotFoundException>()
            }

            GetProvisioningPublicKeyOut.PublicKeyMismatch -> {
              actual.assertNonSuccess<_, _, ProvisioningPublicKeyMismatchException>()
            }

            is GetProvisioningPublicKeyOut.Unexpected -> {
              val cause = assertIs<UnexpectedResponseException>(assertIs<RequestResult.ApplicationError>(actual).cause)
              assertContains(assertNotNull(cause.message), expected._0)
            }
          }
        },
      )
    }

  @Test
  fun testSendProvisioningMessage() =
    runTest {
      GrpcTestCase.runTests(
        NativeTestingNice.TESTING_SendProvisioningMessageTests(),
        AuthenticatedChatConnection::fakeConnect,
        ::AuthProvisioningService,
        invoke = { service, (address, envelope) ->
          service.sendProvisioningMessage(address, provisionEnvelope(envelope))
        },
        check = { expected, actual ->
          when (expected) {
            SendProvisioningMessageOut.Success -> {
              actual.assertSuccess()
            }

            SendProvisioningMessageOut.AddressNotFound -> {
              actual.assertNonSuccess<_, _, ProvisioningAddressNotFoundException>()
            }

            is SendProvisioningMessageOut.Unexpected -> {
              val cause = assertIs<UnexpectedResponseException>(assertIs<RequestResult.ApplicationError>(actual).cause)
              assertContains(assertNotNull(cause.message), expected._0)
            }
          }
        },
      )
    }

  @Test
  fun testWrongLengthArguments() =
    runTest {
      val tokioAsyncContext = TokioAsyncContext()
      val (chat, _) = AuthenticatedChatConnection.fakeConnect(tokioAsyncContext, NoOpListener())
      val service = AuthProvisioningService(chat)
      for ((address, expectedPublicKeyHash) in listOf(
        Pair(ByteArray(15), ByteArray(32)),
        Pair(ByteArray(16), ByteArray(33)),
      )) {
        val result = service.getProvisioningPublicKey(address, expectedPublicKeyHash).await()
        assertIs<IllegalArgumentException>(assertIs<RequestResult.ApplicationError>(result).cause)
      }

      val wrongAddress =
        service.sendProvisioningMessage(ByteArray(17), provisionEnvelope("envelope".toByteArray())).await()
      assertIs<IllegalArgumentException>(assertIs<RequestResult.ApplicationError>(wrongAddress).cause)
    }
}
