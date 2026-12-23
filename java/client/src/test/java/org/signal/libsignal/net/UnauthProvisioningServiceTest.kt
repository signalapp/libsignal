//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

package org.signal.libsignal.net

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.signal.libsignal.internal.TokioAsyncContext
import org.signal.libsignal.internal.await
import org.signal.libsignal.provisioning.ProvisioningType
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.time.Duration.Companion.seconds

class UnauthProvisioningServiceTest {
  @Test
  fun testEachCollectionUploadsNewKey() =
    runTest {
      val (chat, fakeRemote) =
        UnauthenticatedChatConnection.fakeConnect(TokioAsyncContext(), NoOpListener(), Network.Environment.STAGING)
      val flow = UnauthProvisioningService(chat).openSession(ProvisioningType.LINK)

      suspend fun collectAndGetUpload(): ByteArray =
        coroutineScope {
          val collection = launch { flow.collect {} }
          val (request, _) =
            withContext(Dispatchers.Default.limitedParallelism(1)) {
              withTimeout(5.seconds) { fakeRemote.getNextIncomingGrpcRequest().await() }
            }
          collection.cancel()
          request.body
        }

      // Retrying the flow must not reuse the secrets of the earlier session.
      assertFalse(collectAndGetUpload().contentEquals(collectAndGetUpload()))
    }
}
