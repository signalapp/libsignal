//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

package org.signal.libsignal.net

import kotlinx.coroutines.test.runTest
import org.signal.libsignal.internal.DeviceCapabilityInternal
import org.signal.libsignal.internal.NativeTestingNice
import org.signal.libsignal.internal.RemoveDeviceOut
import org.signal.libsignal.internal.SetDeviceNameOut
import org.signal.libsignal.net.assertNonSuccess
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

// Not DeviceCapability.fromInternal: that's internal to the library, and the Android build compiles
// these tests as a separate module.
//
// This `when` is deliberately exhaustive: it stops compiling if the internal type gains a
// variant that the public enum does not expose, so the two stay in sync.
internal fun DeviceCapabilityInternal.toDeviceCapability(): DeviceCapability =
  when (this) {
    DeviceCapabilityInternal.Storage -> DeviceCapability.STORAGE
    DeviceCapabilityInternal.Transfer -> DeviceCapability.TRANSFER
    DeviceCapabilityInternal.AttachmentBackfill -> DeviceCapability.ATTACHMENT_BACKFILL
    DeviceCapabilityInternal.SparsePostQuantumRatchet -> DeviceCapability.SPARSE_POST_QUANTUM_RATCHET
    DeviceCapabilityInternal.UsernameChangeSyncMessage -> DeviceCapability.USERNAME_CHANGE_SYNC_MESSAGE
    DeviceCapabilityInternal.OptionalPhoneNumber -> DeviceCapability.OPTIONAL_PHONE_NUMBER
    DeviceCapabilityInternal.ReplyPrivately -> DeviceCapability.REPLY_PRIVATELY
    DeviceCapabilityInternal.ContactDelete -> DeviceCapability.CONTACT_DELETE
    DeviceCapabilityInternal.AdminRemoveAndDelete -> DeviceCapability.ADMIN_REMOVE_AND_DELETE
  }

class AuthDevicesServiceTest {
  @Test
  fun testSetDeviceName() =
    runTest {
      GrpcTestCase.runTests(
        NativeTestingNice.TESTING_SetDeviceNameTests(),
        AuthenticatedChatConnection::fakeConnect,
        ::AuthDevicesService,
        invoke = { chat, req ->
          chat.setDeviceName(
            deviceId = req.id,
            encryptedName = req.encryptedName,
          )
        },
        check = { expected, actual ->
          when (expected) {
            SetDeviceNameOut.Success -> assertIs<RequestResult.Success<Unit>>(actual)
            SetDeviceNameOut.DeviceNotFound -> actual.assertNonSuccess<_, _, DeviceIdNotFoundException>()
          }
        },
      )
    }

  @Test
  fun testSetCapabilities() =
    runTest {
      GrpcTestCase.runTests(
        NativeTestingNice.TESTING_SetCapabilitiesTests(),
        AuthenticatedChatConnection::fakeConnect,
        ::AuthDevicesService,
        invoke = { chat, req ->
          chat.setCapabilities(req.capabilities.map { it.toDeviceCapability() }.toSet())
        },
        check = { _, actual ->
          assertIs<RequestResult.Success<Unit>>(actual)
        },
      )
    }

  @Test
  fun testSetPushTokenFcm() =
    runTest {
      GrpcTestCase.runTests(
        NativeTestingNice.TESTING_SetPushTokenFcmTests(),
        AuthenticatedChatConnection::fakeConnect,
        ::AuthDevicesService,
        invoke = { chat, req ->
          chat.setPushToken(fcmToken = req)
        },
        check = { _, actual ->
          assertIs<RequestResult.Success<Unit>>(actual)
        },
      )
    }

  @Test
  fun testRemoveDevice() =
    runTest {
      GrpcTestCase.runTests(
        NativeTestingNice.TESTING_RemoveDeviceTests(),
        AuthenticatedChatConnection::fakeConnect,
        ::AuthDevicesService,
        invoke = { chat, req ->
          chat.removeDevice(deviceId = req.id)
        },
        check = { expected, actual ->
          when (expected) {
            RemoveDeviceOut.Success -> assertIs<RequestResult.Success<Unit>>(actual)
          }
        },
      )
    }

  @Test
  fun testChangeDevicePassword() =
    runTest {
      GrpcTestCase.runTests(
        NativeTestingNice.TESTING_ChangeDevicePasswordTests(),
        AuthenticatedChatConnection::fakeConnect,
        ::AuthDevicesService,
        invoke = { chat, req ->
          chat.changeDevicePassword(newPassword = req)
        },
        check = { _, actual ->
          assertIs<RequestResult.Success<Unit>>(actual)
        },
      )
    }

  @Test
  fun testGetDevices() =
    runTest {
      GrpcTestCase.runTests(
        NativeTestingNice.TESTING_GetDevicesTests(),
        AuthenticatedChatConnection::fakeConnect,
        ::AuthDevicesService,
        invoke = { chat, req ->
          chat.getDevices()
        },
        check = { expected, actual ->
          assertEquals(
            expected.devices,
            assertIs<RequestResult.Success<List<LinkedDevice>>>(actual).result,
          )
        },
      )
    }

  @Test
  fun testClearPushToken() =
    runTest {
      GrpcTestCase.runTests(
        NativeTestingNice.TESTING_ClearPushTokenTests(),
        AuthenticatedChatConnection::fakeConnect,
        ::AuthDevicesService,
        invoke = { chat, req ->
          chat.clearPushToken()
        },
        check = { expected, actual ->
          assertIs<RequestResult.Success<Unit>>(actual)
        },
      )
    }
}
