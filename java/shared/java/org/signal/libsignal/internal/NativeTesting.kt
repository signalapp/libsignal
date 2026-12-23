//
// Copyright (C) 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

// WARNING: this file was automatically generated

@file:Suppress(
  "ktlint:standard:function-naming",
  "ktlint:standard:property-naming",
  "ktlint:standard:filename",
  "ktlint:standard:max-line-length",
)

package org.signal.libsignal.internal

import org.signal.libsignal.internal.NativeHandleGuard.SimpleOwner
import org.signal.libsignal.net.internal.BridgeChatListener
import org.signal.libsignal.net.internal.BridgeProvisioningListener
import org.signal.libsignal.net.internal.ConnectChatBridge
import org.signal.libsignal.protocol.SignedPublicPreKey
import org.signal.libsignal.protocol.groups.state.SenderKeyStore
import org.signal.libsignal.protocol.logging.Log
import org.signal.libsignal.protocol.logging.SignalProtocolLogger
import org.signal.libsignal.protocol.message.CiphertextMessage
import org.signal.libsignal.protocol.state.IdentityKeyStore
import org.signal.libsignal.protocol.state.KyberPreKeyStore
import org.signal.libsignal.protocol.state.PreKeyStore
import org.signal.libsignal.protocol.state.SessionStore
import org.signal.libsignal.protocol.state.SignedPreKeyStore
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.Path
import java.util.Map
import java.util.UUID
import java.util.concurrent.Future

// Public so we can call methods on this from Android on-device test code,
// which behaves differently from unit test code with respect to visibility.
// Once https://youtrack.jetbrains.com/issue/KT-66351 is fixed we can make
// this internal.
public object NativeTesting {
  init {
    // Ensure the Native class is loaded, which means the .so is loaded.
    Native.ensureLoaded()
  }

  @JvmStatic
  public external fun ComparableBackup_Destroy(handle: ObjectHandle): Unit

  @JvmStatic
  public external fun ComparableBackup_GetComparableString(backup: ObjectHandle): String

  @JvmStatic
  public external fun ComparableBackup_GetUnknownFields(backup: ObjectHandle): Array<Object>

  @JvmStatic
  @Throws(Exception::class)
  public external fun ComparableBackup_ReadUnencrypted(
    stream: InputStream,
    len: Long,
    purpose: Int,
  ): ObjectHandle

  @JvmStatic
  public external fun FakeChatConnection_Destroy(handle: ObjectHandle): Unit

  @JvmStatic
  public external fun FakeChatRemoteEnd_Destroy(handle: ObjectHandle): Unit

  @JvmStatic
  public external fun FakeChatResponse_Destroy(handle: ObjectHandle): Unit

  @JvmStatic
  public external fun FakeChatServer_Destroy(handle: ObjectHandle): Unit

  @JvmStatic
  public external fun GrpcTestCaseBridgedResponse_Destroy(handle: ObjectHandle): Unit

  @JvmStatic
  public external fun OtherTestingHandleType_Destroy(handle: ObjectHandle): Unit

  @JvmStatic
  @Throws(Exception::class)
  public external fun SessionRecord_GetAliceBaseKey(obj: ObjectHandle): ByteArray

  @JvmStatic
  public external fun TESTING_AcquireSemaphoreAndGet(
    asyncRuntime: ObjectHandle,
    semaphore: ObjectHandle,
    valueHolder: ObjectHandle,
  ): CompletableFuture<Int>

  @JvmStatic
  public external fun TESTING_AnswerChallengeTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_AuthGetPreKeysTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_BackupDeleteAllTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_BackupListMediaTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_BackupRefreshTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_BackupSetPublicKeyTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_BridgedStringMap_dump_to_json(map: ObjectHandle): String

  @JvmStatic
  public external fun TESTING_BulkPullFromStream_Cancel(stream: ObjectHandle): Unit

  @JvmStatic
  public external fun TESTING_BulkPullFromStream_New(
    contents: Array<Object>,
    endWithError: Boolean,
  ): ObjectHandle

  @JvmStatic
  public external fun TESTING_BulkPullFromStream_NextChunk(
    asyncRuntime: ObjectHandle,
    stream: ObjectHandle,
  ): CompletableFuture<Object>

  @JvmStatic
  @Throws(Exception::class)
  public external fun TESTING_CdsiLookupErrorConvert(errorDescription: String): Unit

  @JvmStatic
  public external fun TESTING_CdsiLookupResponseConvert(asyncRuntime: ObjectHandle): CompletableFuture<Object>

  @JvmStatic
  public external fun TESTING_ChangeDevicePasswordTests(): Array<Object>

  @JvmStatic
  @Throws(Exception::class)
  public external fun TESTING_ChatConnectErrorConvert(errorDescription: String): Unit

  @JvmStatic
  public external fun TESTING_ChatRequestGetBody(request: ObjectHandle): ByteArray

  @JvmStatic
  public external fun TESTING_ChatRequestGetHeaderNames(request: ObjectHandle): Array<Object>

  @JvmStatic
  public external fun TESTING_ChatRequestGetHeaderValue(
    request: ObjectHandle,
    headerName: String,
  ): String

  @JvmStatic
  public external fun TESTING_ChatRequestGetMethod(request: ObjectHandle): String

  @JvmStatic
  public external fun TESTING_ChatRequestGetPath(request: ObjectHandle): String

  @JvmStatic
  public external fun TESTING_ChatResponseConvert(bodyPresent: Boolean): Object

  @JvmStatic
  @Throws(Exception::class)
  public external fun TESTING_ChatSendErrorConvert(errorDescription: String): Unit

  @JvmStatic
  public external fun TESTING_CheckIdentityKeysTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_CheckSvrCredentialsTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_ClearPushTokenTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_ClearRegistrationLockTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_ConfirmTotpKeyTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_ConfirmUsernameTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_ConnectionManager_isUsingProxy(manager: ObjectHandle): Int

  @JvmStatic
  public external fun TESTING_ConvertOptionalUuid(present: Boolean): UUID?

  @JvmStatic
  public external fun TESTING_CopyBackupMediaTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_CreateDonationPermitsTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_CreateLoginReceiptCredentialTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_CreateOTP(
    username: String,
    secret: ByteArray,
  ): String

  @JvmStatic
  public external fun TESTING_CreateOTPFromBase64(
    username: String,
    secret: String,
  ): String

  @JvmStatic
  public external fun TESTING_CreateStripeBoostTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_DeleteAccountTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_DeleteAvatarTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_DeleteBackupMediaTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_DeleteUsernameHashTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_DeleteUsernameLinkTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_DowncastViaAsTypeOnReturn(x: Long): Int

  @JvmStatic
  public external fun TESTING_EnableDeterministicRngForTesting(): Unit

  @JvmStatic
  public external fun TESTING_ErrorOnBorrowAsync(_input: Object): Unit

  @JvmStatic
  public external fun TESTING_ErrorOnBorrowIo(
    asyncRuntime: ObjectHandle,
    _input: Object,
  ): CompletableFuture<Void?>

  @JvmStatic
  public external fun TESTING_ErrorOnBorrowSync(_input: Object): Unit

  @JvmStatic
  public external fun TESTING_ErrorOnReturnAsync(_needsCleanup: Object): Object

  @JvmStatic
  public external fun TESTING_ErrorOnReturnIo(
    asyncRuntime: ObjectHandle,
    _needsCleanup: Object,
  ): CompletableFuture<Object>

  @JvmStatic
  public external fun TESTING_ErrorOnReturnSync(_needsCleanup: Object): Object

  @JvmStatic
  public external fun TESTING_ExtendAvatarTtlTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_FakeChatConnection_Create(
    tokio: ObjectHandle,
    listener: BridgeChatListener,
    grpcOverridesJoinedByNewlines: String,
    alertsJoinedByNewlines: String,
  ): ObjectHandle

  @JvmStatic
  public external fun TESTING_FakeChatConnection_CreateProvisioning(
    tokio: ObjectHandle,
    listener: BridgeProvisioningListener,
  ): ObjectHandle

  @JvmStatic
  public external fun TESTING_FakeChatConnection_TakeAuthenticatedChat(chat: ObjectHandle): ObjectHandle

  @JvmStatic
  public external fun TESTING_FakeChatConnection_TakeProvisioningChat(chat: ObjectHandle): ObjectHandle

  @JvmStatic
  public external fun TESTING_FakeChatConnection_TakeRemote(chat: ObjectHandle): ObjectHandle

  @JvmStatic
  public external fun TESTING_FakeChatConnection_TakeUnauthenticatedChat(chat: ObjectHandle): ObjectHandle

  @JvmStatic
  public external fun TESTING_FakeChatRemoteEnd_GrpcFrameForMessageLength(len: Int): ByteArray

  @JvmStatic
  public external fun TESTING_FakeChatRemoteEnd_InjectConnectionInterrupted(chat: ObjectHandle): Unit

  @JvmStatic
  public external fun TESTING_FakeChatRemoteEnd_NextGrpcMessage(
    input: ByteArray,
    offset: Int,
  ): Pair<Int, Int>

  @JvmStatic
  public external fun TESTING_FakeChatRemoteEnd_ReceiveIncomingGrpcRequest(
    asyncRuntime: ObjectHandle,
    chat: ObjectHandle,
  ): CompletableFuture<Pair<ObjectHandle, Long>?>

  @JvmStatic
  public external fun TESTING_FakeChatRemoteEnd_ReceiveIncomingRequest(
    asyncRuntime: ObjectHandle,
    chat: ObjectHandle,
  ): CompletableFuture<Pair<ObjectHandle, Long>?>

  @JvmStatic
  public external fun TESTING_FakeChatRemoteEnd_SendRawServerRequest(
    chat: ObjectHandle,
    bytes: ByteArray,
  ): Unit

  @JvmStatic
  public external fun TESTING_FakeChatRemoteEnd_SendRawServerResponse(
    chat: ObjectHandle,
    bytes: ByteArray,
  ): Unit

  @JvmStatic
  public external fun TESTING_FakeChatRemoteEnd_SendServerGrpcResponse(
    asyncRuntime: ObjectHandle,
    chat: ObjectHandle,
    response: ObjectHandle,
  ): CompletableFuture<Void?>

  @JvmStatic
  public external fun TESTING_FakeChatRemoteEnd_SendServerGrpcTestCaseResponse(
    asyncRuntime: ObjectHandle,
    chat: ObjectHandle,
    id: Long,
    response: ObjectHandle,
  ): CompletableFuture<Void?>

  @JvmStatic
  public external fun TESTING_FakeChatRemoteEnd_SendServerResponse(
    chat: ObjectHandle,
    response: ObjectHandle,
  ): Unit

  @JvmStatic
  public external fun TESTING_FakeChatResponse_Create(
    id: Long,
    status: Int,
    message: String,
    headers: Array<Object>,
    body: ByteArray?,
  ): ObjectHandle

  @JvmStatic
  public external fun TESTING_FakeChatServer_Create(): ObjectHandle

  @JvmStatic
  public external fun TESTING_FakeChatServer_GetNextRemote(
    asyncRuntime: ObjectHandle,
    server: ObjectHandle,
  ): CompletableFuture<ObjectHandle>

  @JvmStatic
  public external fun TESTING_FakeRegistrationSession_CreateSession(
    asyncRuntime: ObjectHandle,
    createSession: Object,
    chat: ObjectHandle,
  ): CompletableFuture<ObjectHandle>

  @JvmStatic
  public external fun TESTING_FinishMfaVerificationTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_FinishWebAuthnRegistrationTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_FutureCancellationCounter_Create(initialValue: Int): ObjectHandle

  @JvmStatic
  public external fun TESTING_FutureCancellationCounter_WaitForCount(
    asyncRuntime: ObjectHandle,
    count: ObjectHandle,
    target: Int,
  ): CompletableFuture<Void?>

  @JvmStatic
  public external fun TESTING_FutureFailure(
    asyncRuntime: ObjectHandle,
    _input: Int,
  ): CompletableFuture<Int>

  @JvmStatic
  public external fun TESTING_FutureIncrementOnCancel(
    asyncRuntime: ObjectHandle,
    _guard: ObjectHandle,
  ): CompletableFuture<Void?>

  @JvmStatic
  public external fun TESTING_FutureProducesOtherPointerType(
    asyncRuntime: ObjectHandle,
    input: String,
  ): CompletableFuture<ObjectHandle>

  @JvmStatic
  public external fun TESTING_FutureProducesPointerType(
    asyncRuntime: ObjectHandle,
    input: Int,
  ): CompletableFuture<ObjectHandle>

  @JvmStatic
  public external fun TESTING_FutureSuccess(
    asyncRuntime: ObjectHandle,
    input: Int,
  ): CompletableFuture<Int>

  @JvmStatic
  public external fun TESTING_FutureThrowsCustomErrorType(asyncRuntime: ObjectHandle): CompletableFuture<Void?>

  @JvmStatic
  public external fun TESTING_FutureThrowsPoisonErrorType(asyncRuntime: ObjectHandle): CompletableFuture<Void?>

  @JvmStatic
  public external fun TESTING_GenerateTotpKeyTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_GetAccountDataReportTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_GetAccountIdentityTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_GetAvatarCredentialTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_GetAvatarUploadFormLegacyTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_GetAvatarUploadFormTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_GetBackupCdnCredentialsTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_GetBackupSvrBCredentialsTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_GetBadgesTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_GetCapabilitiesTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_GetCurrencyConversionsTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_GetDevicesTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_GetEntitlementsTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_GetMediaBackupInfoTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_GetMessageBackupInfoTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_GetPreKeyCountTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_GetProductConfigurationTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_GetProfileKeyCredentialTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_GetProfileTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_GetProvisioningPublicKeyTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_GetSenderCertificatesTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_GetStickerUploadFormTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_GetSubscriptionReceiptCredentialTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_InputStreamReadIntoZeroLengthSlice(capsAlphabetInput: InputStream): ByteArray

  @JvmStatic
  public external fun TESTING_JoinStringArray(
    array: Array<Object>,
    joinWith: String,
  ): String

  @JvmStatic
  @Throws(Exception::class)
  public external fun TESTING_KeyTransChatSendError(): Unit

  @JvmStatic
  @Throws(Exception::class)
  public external fun TESTING_KeyTransFatalVerificationFailure(): Unit

  @JvmStatic
  @Throws(Exception::class)
  public external fun TESTING_KeyTransNonFatalVerificationFailure(): Unit

  @JvmStatic
  public external fun TESTING_KeyTransStoredAccountData(): ByteArray

  @JvmStatic
  public external fun TESTING_ListMfaKeysTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_LookUpUsernameLinkTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_MyNiceTypeEnum_identity(x: Object): Object

  @JvmStatic
  public external fun TESTING_MyNiceTypeEnum_to_string(x: Object): String

  @JvmStatic
  public external fun TESTING_MyNiceTypeSimpleEnum_identity(x: Object): Object

  @JvmStatic
  public external fun TESTING_MyNiceTypeSimpleEnum_to_string(x: Object): String

  @JvmStatic
  public external fun TESTING_MyNiceTypeStruct_identity(x: Object): Object

  @JvmStatic
  public external fun TESTING_MyNiceTypeStruct_to_string(x: Object): String

  @JvmStatic
  public external fun TESTING_MySimpleTestEnum_BridgeVec_identity(x: Array<*>): Array<*>

  @JvmStatic
  public external fun TESTING_MySimpleTestEnum_BridgeVec_to_string(x: Array<*>): String

  @JvmStatic
  public external fun TESTING_MySimpleTestEnum_identity(x: Object): Object

  @JvmStatic
  public external fun TESTING_MySimpleTestEnum_to_string(x: Object): String

  @JvmStatic
  public external fun TESTING_MyTestEnum_identity(x: Object): Object

  @JvmStatic
  public external fun TESTING_MyTestEnum_to_string(x: Object): String

  @JvmStatic
  public external fun TESTING_MyTestPoint_identity(x: Object): Object

  @JvmStatic
  public external fun TESTING_MyTestPoint_to_string(x: Object): String

  @JvmStatic
  public external fun TESTING_MyTestStruct_identity(x: Object): Object

  @JvmStatic
  public external fun TESTING_MyTestStruct_to_string(x: Object): String

  @JvmStatic
  public external fun TESTING_NonSuspendingBackgroundThreadRuntime_Destroy(handle: ObjectHandle): Unit

  @JvmStatic
  public external fun TESTING_NonSuspendingBackgroundThreadRuntime_New(): ObjectHandle

  @JvmStatic
  public external fun TESTING_OtherTestingHandleType_getValue(handle: ObjectHandle): String

  @JvmStatic
  public external fun TESTING_PanicInBodyAsync(_input: Object): Unit

  @JvmStatic
  public external fun TESTING_PanicInBodyIo(
    asyncRuntime: ObjectHandle,
    _input: Object,
  ): CompletableFuture<Void?>

  @JvmStatic
  public external fun TESTING_PanicInBodySync(_input: Object): Unit

  @JvmStatic
  public external fun TESTING_PanicOnBorrowAsync(_input: Object): Unit

  @JvmStatic
  public external fun TESTING_PanicOnBorrowIo(
    asyncRuntime: ObjectHandle,
    _input: Object,
  ): CompletableFuture<Void?>

  @JvmStatic
  public external fun TESTING_PanicOnBorrowSync(_input: Object): Unit

  @JvmStatic
  public external fun TESTING_PanicOnLoadAsync(
    _needsCleanup: Object,
    _input: Object,
  ): Unit

  @JvmStatic
  public external fun TESTING_PanicOnLoadIo(
    asyncRuntime: ObjectHandle,
    _needsCleanup: Object,
    _input: Object,
  ): CompletableFuture<Void?>

  @JvmStatic
  public external fun TESTING_PanicOnLoadSync(
    _needsCleanup: Object,
    _input: Object,
  ): Unit

  @JvmStatic
  public external fun TESTING_PanicOnReturnAsync(_needsCleanup: Object): Object

  @JvmStatic
  public external fun TESTING_PanicOnReturnIo(
    asyncRuntime: ObjectHandle,
    _needsCleanup: Object,
  ): CompletableFuture<Object>

  @JvmStatic
  public external fun TESTING_PanicOnReturnSync(_needsCleanup: Object): Object

  @JvmStatic
  public external fun TESTING_ProcessBytestringArray(input: Array<ByteBuffer>): Array<ByteArray>

  @JvmStatic
  public external fun TESTING_ProfileFieldMaxLengths(): Array<*>

  @JvmStatic
  public external fun TESTING_RedeemBackupReceiptTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_RedeemDonationReceiptTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_RegisterAccountResponse_CreateTestValue(): ObjectHandle

  @JvmStatic
  public external fun TESTING_RegisterAccountResponse_CreateTestValueWithoutPhoneNumber(): ObjectHandle

  @JvmStatic
  @Throws(Exception::class)
  public external fun TESTING_RegistrationService_CheckSvr2CredentialsErrorConvert(errorDescription: String): Unit

  @JvmStatic
  public external fun TESTING_RegistrationService_CheckSvr2CredentialsResponseConvert(): Map<*, *>

  @JvmStatic
  @Throws(Exception::class)
  public external fun TESTING_RegistrationService_CreateSessionErrorConvert(errorDescription: String): Unit

  @JvmStatic
  @Throws(Exception::class)
  public external fun TESTING_RegistrationService_RegisterAccountErrorConvert(errorDescription: String): Unit

  @JvmStatic
  @Throws(Exception::class)
  public external fun TESTING_RegistrationService_RequestVerificationCodeErrorConvert(errorDescription: String): Unit

  @JvmStatic
  @Throws(Exception::class)
  public external fun TESTING_RegistrationService_ResumeSessionErrorConvert(errorDescription: String): Unit

  @JvmStatic
  @Throws(Exception::class)
  public external fun TESTING_RegistrationService_SubmitVerificationErrorConvert(errorDescription: String): Unit

  @JvmStatic
  @Throws(Exception::class)
  public external fun TESTING_RegistrationService_UpdateSessionErrorConvert(errorDescription: String): Unit

  @JvmStatic
  public external fun TESTING_RegistrationSessionInfoConvert(): ObjectHandle

  @JvmStatic
  public external fun TESTING_RemoveDeviceTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_RemoveMfaKeyTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_ReportMessageTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_ReserveUsernameHashTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_ReturnIoError(): Throwable

  @JvmStatic
  public external fun TESTING_ReturnPair(): Pair<Int, String>

  @JvmStatic
  public external fun TESTING_ReturnSomeIoError(present: Boolean): Throwable?

  @JvmStatic
  public external fun TESTING_ReturnStringArray(): Array<Object>

  @JvmStatic
  public external fun TESTING_RoundTripI32(input: Int): Int

  @JvmStatic
  public external fun TESTING_RoundTripU16(input: Int): Int

  @JvmStatic
  public external fun TESTING_RoundTripU32(input: Int): Int

  @JvmStatic
  public external fun TESTING_RoundTripU64(input: Long): Long

  @JvmStatic
  public external fun TESTING_RoundTripU8(input: Int): Int

  @JvmStatic
  public external fun TESTING_SendProvisioningMessageTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_SetCapabilitiesTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_SetDeviceNameTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_SetDiscoverableByPhoneNumberTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_SetLastResortKemPreKeyTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_SetMfaKeyMetadataTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_SetOneTimeEcPreKeysTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_SetOneTimeKemPreKeysTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_SetProfileTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_SetProfileValidationTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_SetPushTokenFcmTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_SetRegistrationLockTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_SetRegistrationRecoveryPasswordTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_SetSignedEcPreKeyTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_SetUsernameLinkTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_SetZkCredentialKeyTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_SignedPublicPreKey_CheckBridgesCorrectly(
    sourcePublicKey: ObjectHandle,
    signedPreKey: SignedPublicPreKey<*>,
  ): Unit

  @JvmStatic
  public external fun TESTING_StartMfaVerificationTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_StartWebAuthnRegistrationTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_SubmitCallQualitySurveyTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_TestStreamChunk_return(): Object

  @JvmStatic
  public external fun TESTING_TestingHandleType_getValue(handle: ObjectHandle): Int

  @JvmStatic
  public external fun TESTING_TestingIntBox_Get(myIntBox: SimpleOwner): Int

  @JvmStatic
  public external fun TESTING_TestingIntBox_New(value: Int): ObjectHandle

  @JvmStatic
  public external fun TESTING_TokioAsyncContext_AttachBlockingThreadToJVMPermanently(
    context: ObjectHandle,
    jvm: Object,
  ): Unit

  @JvmStatic
  public external fun TESTING_TokioAsyncContext_FutureSuccessBytes(
    asyncRuntime: ObjectHandle,
    count: Int,
  ): CompletableFuture<ByteArray>

  @JvmStatic
  public external fun TESTING_TokioAsyncContext_NewSingleThreaded(): ObjectHandle

  @JvmStatic
  public external fun TESTING_TokioAsyncFuture(
    asyncRuntime: ObjectHandle,
    input: Int,
  ): CompletableFuture<Int>

  @JvmStatic
  public external fun TESTING_UnauthGetCapabilitiesTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_UnauthGetPreKeysTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_UnauthGetProfileTests(): Array<Object>

  @JvmStatic
  public external fun TESTING_conversion_BridgeVecData32_identity(x: Array<*>): Array<*>

  @JvmStatic
  public external fun TESTING_conversion_BridgeVecData32_to_string(x: Array<*>): String

  @JvmStatic
  public external fun TESTING_conversion_BridgeVecString_identity(x: Array<*>): Array<*>

  @JvmStatic
  public external fun TESTING_conversion_BridgeVecString_to_string(x: Array<*>): String

  @JvmStatic
  public external fun TESTING_conversion_Data32_identity(x: ByteArray): ByteArray

  @JvmStatic
  public external fun TESTING_conversion_Data32_to_string(x: ByteArray): String

  @JvmStatic
  public external fun TESTING_conversion_Data_VecU8_identity(x: ByteArray): ByteArray

  @JvmStatic
  public external fun TESTING_conversion_Data_VecU8_to_string(x: ByteArray): String

  @JvmStatic
  public external fun TESTING_conversion_Data_identity(x: ByteArray): ByteArray

  @JvmStatic
  public external fun TESTING_conversion_Data_to_string(x: ByteArray): String

  @JvmStatic
  public external fun TESTING_conversion_DeviceId_identity(x: Int): Int

  @JvmStatic
  public external fun TESTING_conversion_DeviceId_to_string(x: Int): String

  @JvmStatic
  public external fun TESTING_conversion_Float_identity(x: Float): Float

  @JvmStatic
  public external fun TESTING_conversion_Float_to_string(x: Float): String

  @JvmStatic
  public external fun TESTING_conversion_MapStringMySimpleTestEnum_identity(x: Array<*>): Array<*>

  @JvmStatic
  public external fun TESTING_conversion_MapStringMySimpleTestEnum_to_string(x: Array<*>): String

  @JvmStatic
  public external fun TESTING_conversion_MapStringString_identity(x: Array<*>): Array<*>

  @JvmStatic
  public external fun TESTING_conversion_MapStringString_to_string(x: Array<*>): String

  @JvmStatic
  public external fun TESTING_conversion_OptionBool_identity(x: Boolean?): Boolean?

  @JvmStatic
  public external fun TESTING_conversion_OptionBool_to_string(x: Boolean?): String

  @JvmStatic
  public external fun TESTING_conversion_OptionalBytes_identity(x: ByteArray?): ByteArray?

  @JvmStatic
  public external fun TESTING_conversion_OptionalBytes_to_string(x: ByteArray?): String

  @JvmStatic
  public external fun TESTING_conversion_OptionalData32_identity(x: ByteArray?): ByteArray?

  @JvmStatic
  public external fun TESTING_conversion_OptionalData32_to_string(x: ByteArray?): String

  @JvmStatic
  public external fun TESTING_conversion_OptionalFloat_identity(x: Float?): Float?

  @JvmStatic
  public external fun TESTING_conversion_OptionalFloat_to_string(x: Float?): String

  @JvmStatic
  public external fun TESTING_conversion_OptionalString_identity(x: String?): String?

  @JvmStatic
  public external fun TESTING_conversion_OptionalString_to_string(x: String?): String

  @JvmStatic
  public external fun TESTING_conversion_PairStringMySimpleTestEnum_identity(x: Array<*>): Pair<String, Object>

  @JvmStatic
  public external fun TESTING_conversion_PairStringMySimpleTestEnum_to_string(x: Array<*>): String

  @JvmStatic
  public external fun TESTING_conversion_PairStringString_identity(x: Array<*>): Pair<String, String>

  @JvmStatic
  public external fun TESTING_conversion_PairStringString_to_string(x: Array<*>): String

  @JvmStatic
  public external fun TESTING_conversion_ServiceId_identity(x: ByteArray): ByteArray

  @JvmStatic
  public external fun TESTING_conversion_ServiceId_to_string(x: ByteArray): String

  @JvmStatic
  public external fun TESTING_conversion_Timestamp_identity(x: Long): Long

  @JvmStatic
  public external fun TESTING_conversion_Timestamp_to_string(x: Long): String

  @JvmStatic
  public external fun TESTING_conversion_Uuid_identity(x: UUID): UUID

  @JvmStatic
  public external fun TESTING_conversion_Uuid_to_string(x: UUID): String

  @JvmStatic
  public external fun TESTING_conversion_bool_identity(x: Boolean): Boolean

  @JvmStatic
  public external fun TESTING_conversion_bool_to_string(x: Boolean): String

  @JvmStatic
  public external fun TESTING_conversion_i32_identity(x: Int): Int

  @JvmStatic
  public external fun TESTING_conversion_i32_to_string(x: Int): String

  @JvmStatic
  public external fun TESTING_conversion_string_identity(x: String): String

  @JvmStatic
  public external fun TESTING_conversion_u16_identity(x: Int): Int

  @JvmStatic
  public external fun TESTING_conversion_u16_to_string(x: Int): String

  @JvmStatic
  public external fun TESTING_conversion_u8_identity(x: Int): Int

  @JvmStatic
  public external fun TESTING_conversion_u8_to_string(x: Int): String

  @JvmStatic
  public external fun TestStream_Destroy(handle: ObjectHandle): Unit

  @JvmStatic
  public external fun TestingFutureCancellationCounter_Destroy(handle: ObjectHandle): Unit

  @JvmStatic
  public external fun TestingHandleType_Destroy(handle: ObjectHandle): Unit

  @JvmStatic
  public external fun TestingIntBox_Destroy(handle: ObjectHandle): Unit

  @JvmStatic
  public external fun TestingSemaphore_AddPermits(
    semaphore: ObjectHandle,
    permits: Int,
  ): Unit

  @JvmStatic
  public external fun TestingSemaphore_Destroy(handle: ObjectHandle): Unit

  @JvmStatic
  public external fun TestingSemaphore_New(initial: Int): ObjectHandle

  @JvmStatic
  public external fun TestingValueHolder_Destroy(handle: ObjectHandle): Unit

  @JvmStatic
  public external fun TestingValueHolder_Get(holder: ObjectHandle): Int

  @JvmStatic
  public external fun TestingValueHolder_New(value: Int): ObjectHandle

  @JvmStatic
  public external fun test_only_fn_returns_123(): Int
}
