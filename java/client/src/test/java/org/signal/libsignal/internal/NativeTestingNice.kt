//
// Copyright (C) 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

// WARNING: this file was automatically generated

@file:Suppress(
  "ktlint:standard:function-naming",
  "ktlint:standard:property-naming",
  "ktlint:standard:class-naming",
  "ktlint:standard:filename",
  "ktlint:standard:max-line-length",
  "ktlint:standard:no-consecutive-comments",
  "PLATFORM_CLASS_MAPPED_TO_KOTLIN",
)

package org.signal.libsignal.internal

import org.signal.libsignal.internal.NativeNiceHelpers.argPairConverter
import org.signal.libsignal.internal.NativeNiceHelpers.convertToObject
import org.signal.libsignal.internal.NativeNiceHelpers.downcastFromObject
import org.signal.libsignal.internal.NativeNiceHelpers.identity
import org.signal.libsignal.internal.NativeNiceHelpers.longMapReturnConverter
import org.signal.libsignal.internal.NativeNiceHelpers.mapBridgeVecArg
import org.signal.libsignal.internal.NativeNiceHelpers.mapBridgeVecReturn
import org.signal.libsignal.internal.NativeNiceHelpers.mapPair
import org.signal.libsignal.internal.NativeNiceHelpers.stringMapArgConverter
import org.signal.libsignal.internal.NativeNiceHelpers.stringMapReturnConverter

public data class AnswerChallengeArgs(
  public val token: String,
  public val answer: org.signal.libsignal.internal.BridgeChallengeAnswer,
)

public data class AuthGetPreKeysArgs(
  public val target: org.signal.libsignal.protocol.ServiceId,
  public val deviceId: Int,
)

public sealed class AuthGetProfileError {
  public data object ProfileNotFound : AuthGetProfileError()

  public data class ProfileDecodeError(
    public val logSafe: String,
  ) : AuthGetProfileError()
}

public sealed class CheckIdentityKeysOut {
  public data class Item(
    public val _0: org.signal.libsignal.internal.BridgeCheckIdentityKeysItem,
  ) : CheckIdentityKeysOut()

  public data object InvalidDataInStream : CheckIdentityKeysOut()
}

public data class CheckSvrCredentialsArgs(
  public val number: String,
  public val passwords: List<String>,
)

public data class ConfirmTotpKeyArgs(
  public val oneTimePassword: Int,
  public val name: String,
  public val createdAt: java.time.Instant,
  public val svrKey: ByteArray,
)

public sealed class ConfirmTotpKeyOut {
  public data class Success(
    public val _0: Int,
  ) : ConfirmTotpKeyOut()

  public data object OneTimePasswordNotVerified : ConfirmTotpKeyOut()

  public data object TooManyMfaKeys : ConfirmTotpKeyOut()
}

public data class ConfirmUsernameArgs(
  public val username: String,
  public val usernameCiphertext: ByteArray,
)

public sealed class ConfirmUsernameOut {
  public data class Success(
    public val _0: java.util.UUID,
  ) : ConfirmUsernameOut()

  public data object ReservationNotFound : ConfirmUsernameOut()

  public data object UsernameNotAvailable : ConfirmUsernameOut()
}

public sealed class CopyBackupMediaOut {
  public data class Item(
    public val _0: org.signal.libsignal.internal.BridgeCopyBackupMediaOutcome,
  ) : CopyBackupMediaOut()

  public data object InvalidDataInStream : CopyBackupMediaOut()

  public data object CredentialRejected : CopyBackupMediaOut()

  public data object CredentialRejectedWithoutAppropriateServerInfo : CopyBackupMediaOut()
}

public data class CreateDonationPermitsArgs(
  public val requestContext: org.signal.libsignal.zkgroup.donation.DonationPermitRequestContext,
  public val serverParams: org.signal.libsignal.internal.ServerPublicParamsSerialized,
)

public sealed class CreateDonationPermitsOut {
  public data class Success(
    public val _0: List<org.signal.libsignal.zkgroup.donation.DonationPermit>,
  ) : CreateDonationPermitsOut()

  public data class UnexpectedError(
    public val contains: String,
  ) : CreateDonationPermitsOut()
}

public data class CreateLoginReceiptCredentialArgs(
  public val paymentProcessor: org.signal.libsignal.net.PaymentProvider,
  public val purchaseIdentifier: String,
  public val receiptCredentialRequestContext: org.signal.libsignal.zkgroup.receipts.ReceiptCredentialRequestContext,
  public val serverParams: org.signal.libsignal.internal.ServerPublicParamsSerialized,
  public val purchaseTime: java.time.Instant,
  public val expectedLevel: org.signal.libsignal.net.LoginReceiptLevel,
)

public sealed class CreateLoginReceiptCredentialOut {
  public data class Success(
    public val _0: org.signal.libsignal.zkgroup.receipts.ReceiptCredential,
  ) : CreateLoginReceiptCredentialOut()

  public data class UnexpectedError(
    public val contains: String,
  ) : CreateLoginReceiptCredentialOut()

  public data class ExplicitError(
    public val _0: org.signal.libsignal.internal.ReceiptCredentialError,
  ) : CreateLoginReceiptCredentialOut()
}

public data class CreateStripeBoostArgs(
  public val currency: String,
  public val amount: Long,
  public val level: org.signal.libsignal.net.OneTimeBoostLevel,
  public val paymentMethod: org.signal.libsignal.net.StripePaymentMethod,
  public val donationPermit: org.signal.libsignal.zkgroup.donation.DonationPermit,
)

public sealed class CreateStripeBoostError {
  public data object InvalidSelection : CreateStripeBoostError()

  public data object InvalidDonationPermit : CreateStripeBoostError()
}

public sealed class CreateStripeBoostOut {
  public data class Success(
    public val _0: String,
  ) : CreateStripeBoostOut()

  public data class Failure(
    public val _0: org.signal.libsignal.internal.CreateStripeBoostError,
  ) : CreateStripeBoostOut()
}

public sealed class DeleteBackupMediaOut {
  public data class Item(
    public val _0: org.signal.libsignal.net.DeleteBackupMediaItem,
  ) : DeleteBackupMediaOut()

  public data object InvalidDataInStream : DeleteBackupMediaOut()

  public data object CredentialRejected : DeleteBackupMediaOut()

  public data object CredentialRejectedWithoutAppropriateServerInfo : DeleteBackupMediaOut()
}

public sealed class ExtendAvatarTtlOut {
  public data class Found(
    public val _0: String,
  ) : ExtendAvatarTtlOut()

  public data object NotFound : ExtendAvatarTtlOut()

  public data object InvalidCredentials : ExtendAvatarTtlOut()
}

public sealed class FinishMfaVerificationOut {
  public data object Success : FinishMfaVerificationOut()

  public data object FailedToVerify : FinishMfaVerificationOut()
}

public data class FinishWebAuthnRegistrationArgs(
  public val attestationObject: ByteArray,
  public val collectedClientDataJson: String,
  public val name: String,
  public val createdAt: java.time.Instant,
  public val svrKey: ByteArray,
)

public sealed class FinishWebAuthnRegistrationOut {
  public data class Success(
    public val _0: Int,
  ) : FinishWebAuthnRegistrationOut()

  public data object WebAuthnRegistrationUnsuccessful : FinishWebAuthnRegistrationOut()

  public data object TooManyMfaKeys : FinishWebAuthnRegistrationOut()
}

public sealed class GenerateTotpKeyOut {
  public data class Success(
    public val _0: org.signal.libsignal.internal.BridgePendingTotpKey,
  ) : GenerateTotpKeyOut()

  public data object TooManyTotpKeys : GenerateTotpKeyOut()

  public data object TooManyMfaKeys : GenerateTotpKeyOut()
}

public sealed class GetAccountDataReportOut {
  public data class Success(
    public val _0: org.signal.libsignal.net.AccountDataReport,
  ) : GetAccountDataReportOut()

  public data object Malformed : GetAccountDataReportOut()
}

public sealed class GetAccountIdentityOut {
  public data class Success(
    public val _0: org.signal.libsignal.internal.BridgeAccountIdentity,
  ) : GetAccountIdentityOut()

  public data object MissingIdentifiers : GetAccountIdentityOut()
}

public data class GetAvatarCredentialArgs(
  public val aci: org.signal.libsignal.protocol.ServiceId.Aci,
  public val keyPair: org.signal.libsignal.zkgroup.ZkCredentialKeyPair,
  public val rotationId: Long,
  public val serverPublicParams: org.signal.libsignal.zkgroup.GenericServerPublicParams,
  public val currentTimeSeconds: Long,
)

public data class GetAvatarUploadFormArgs(
  public val credential: org.signal.libsignal.zkgroup.avatars.AvatarUploadCredentialPresentation,
  public val uploadLength: Int,
)

public data class GetAvatarUploadFormLegacyArgs(
  public val aci: org.signal.libsignal.protocol.ServiceId.Aci,
  public val profileKey: org.signal.libsignal.zkgroup.profiles.ProfileKey,
)

public sealed class GetAvatarUploadFormOut {
  public data class Success(
    public val _0: org.signal.libsignal.net.S3UploadForm,
  ) : GetAvatarUploadFormOut()

  public data object InvalidCredential : GetAvatarUploadFormOut()
}

public sealed class GetCapabilitiesOut {
  public data class Success(
    public val _0: List<org.signal.libsignal.internal.DeviceCapabilityInternal>,
  ) : GetCapabilitiesOut()

  public data object Malformed : GetCapabilitiesOut()
}

public sealed class GetCdnCredentialsOut {
  public data class Success(
    public val _0: org.signal.libsignal.net.BackupCdnCredentials,
  ) : GetCdnCredentialsOut()

  public data object CredentialRejected : GetCdnCredentialsOut()

  public data object MissingResponse : GetCdnCredentialsOut()
}

public data class GetDevicesOut(
  public val devices: List<org.signal.libsignal.net.LinkedDevice>,
)

public sealed class GetEntitlementsOut {
  public data class Success(
    public val _0: org.signal.libsignal.net.AccountEntitlements,
  ) : GetEntitlementsOut()

  public data object Malformed : GetEntitlementsOut()
}

public sealed class GetMediaBackupInfoOut {
  public data class Success(
    public val _0: org.signal.libsignal.net.MediaBackupInfo,
  ) : GetMediaBackupInfoOut()

  public data object CredentialRejected : GetMediaBackupInfoOut()

  public data object MissingResponse : GetMediaBackupInfoOut()
}

public sealed class GetMessageBackupInfoOut {
  public data class Success(
    public val _0: org.signal.libsignal.net.MessageBackupInfo,
  ) : GetMessageBackupInfoOut()

  public data object CredentialRejected : GetMessageBackupInfoOut()

  public data object MissingResponse : GetMessageBackupInfoOut()
}

public sealed class GetPreKeysOut {
  public data class Success(
    public val identityKey: ByteArray,
    public val bundleCount: Int,
    public val unidentifiedAccessKeyFingerprint: ByteArray?,
    public val unrestrictedUnidentifiedAccess: Boolean,
  ) : GetPreKeysOut()

  public data object NotFound : GetPreKeysOut()

  public data object Unauthorized : GetPreKeysOut()

  public data object Unexpected : GetPreKeysOut()
}

public data class GetProfileArgs(
  public val aci: org.signal.libsignal.protocol.ServiceId.Aci,
  public val profileKey: org.signal.libsignal.zkgroup.profiles.ProfileKey,
  public val etag: ByteArray?,
  public val avatarCdnConfigValidUrls: List<String>,
)

public data class GetProfileKeyCredentialArgs(
  public val profileKeyRequestContext: org.signal.libsignal.zkgroup.profiles.ProfileKeyCredentialRequestContext,
  public val serverParams: org.signal.libsignal.internal.ServerPublicParamsSerialized,
)

public sealed class GetProfileKeyCredentialOut {
  public data class Success(
    public val _0: org.signal.libsignal.zkgroup.profiles.ExpiringProfileKeyCredential,
  ) : GetProfileKeyCredentialOut()

  public data class UnexpectedError(
    public val contains: String,
  ) : GetProfileKeyCredentialOut()

  public data class ExplicitError(
    public val _0: org.signal.libsignal.internal.ProfileKeyCredentialRequestError,
  ) : GetProfileKeyCredentialOut()
}

public sealed class GetProfileOut {
  public data class Success(
    public val _0: org.signal.libsignal.net.FetchedProfile?,
  ) : GetProfileOut()

  public data class Failure(
    public val _0: org.signal.libsignal.internal.AuthGetProfileError,
  ) : GetProfileOut()
}

public sealed class GetProvisioningPublicKeyOut {
  public data class Success(
    public val _0: ByteArray,
  ) : GetProvisioningPublicKeyOut()

  public data object AddressNotFound : GetProvisioningPublicKeyOut()

  public data object PublicKeyMismatch : GetProvisioningPublicKeyOut()

  public data class Unexpected(
    public val _0: String,
  ) : GetProvisioningPublicKeyOut()
}

public data class GetSenderCertificatesArgs(
  public val aci: org.signal.libsignal.protocol.ServiceId.Aci,
  public val deviceId: org.signal.libsignal.protocol.DeviceId,
  public val e164: String?,
  public val trustRoot: ByteArray,
  public val now: java.time.Instant,
)

public sealed class GetSenderCertificatesOut {
  public data class Success(
    public val _0: org.signal.libsignal.net.SenderCertificates,
  ) : GetSenderCertificatesOut()

  public data object InvalidResponse : GetSenderCertificatesOut()

  public data object PhoneNumberMismatch : GetSenderCertificatesOut()
}

public sealed class GetStickerUploadFormsOut {
  public data class Success(
    public val _0: org.signal.libsignal.net.GetStickerUploadFormsResponse,
  ) : GetStickerUploadFormsOut()

  public data object Invalid : GetStickerUploadFormsOut()
}

public data class GetSubscriptionReceiptCredentialArgs(
  public val subscriberId: ByteArray,
  public val receiptCredentialRequestContext: org.signal.libsignal.zkgroup.receipts.ReceiptCredentialRequestContext,
  public val serverParams: org.signal.libsignal.internal.ServerPublicParamsSerialized,
)

public sealed class GetSubscriptionReceiptCredentialOut {
  public data class Success(
    public val _0: org.signal.libsignal.zkgroup.receipts.ReceiptCredential,
  ) : GetSubscriptionReceiptCredentialOut()

  public data class UnexpectedError(
    public val contains: String,
  ) : GetSubscriptionReceiptCredentialOut()

  public data class ExplicitError(
    public val _0: org.signal.libsignal.internal.ReceiptCredentialError,
  ) : GetSubscriptionReceiptCredentialOut()
}

public sealed class GetSvrBCredentialsOut {
  public data class Success(
    public val username: String,
    public val password: String,
  ) : GetSvrBCredentialsOut()

  public data object CredentialRejected : GetSvrBCredentialsOut()

  public data object MissingResponse : GetSvrBCredentialsOut()
}

public data class ListMediaArgs(
  public val cursor: String?,
  public val limit: Int,
)

public sealed class ListMediaOut {
  public data class Page(
    public val _0: org.signal.libsignal.net.ListBackupMediaResponse,
  ) : ListMediaOut()

  public data object MalformedMediaId : ListMediaOut()

  public data object CredentialRejected : ListMediaOut()

  public data object MissingResponse : ListMediaOut()
}

public data class ListMfaKeysArgs(
  public val svrKey: ByteArray,
)

public sealed class ListMfaKeysOut {
  public data class Success(
    public val _0: List<org.signal.libsignal.internal.BridgeConfirmedMfaKey>,
  ) : ListMfaKeysOut()
}

public data class LookUpUsernameLinkArgs(
  public val uuid: java.util.UUID,
  public val entropy: ByteArray,
)

public sealed class LookUpUsernameLinkOut {
  public data class Success(
    public val _0: String,
  ) : LookUpUsernameLinkOut()

  public data object NotFound : LookUpUsernameLinkOut()

  public data object LinkDataTooShort : LookUpUsernameLinkOut()

  public data object MissingResponse : LookUpUsernameLinkOut()
}

/*
// org.signal.libsignal.internal.MyNiceTypeEnum

public sealed class MyNiceTypeEnumNot {
  public data object Unit : MyNiceTypeEnumNot()

  public data class Single(
    public val _0: Int,
  ) : MyNiceTypeEnumNot()
}

*/

/*
// org.signal.libsignal.internal.MyNiceTypeSimpleEnum

public sealed class MyNiceTypeSimpleEnumNot {
  public data object A : MyNiceTypeSimpleEnumNot()

  public data object B : MyNiceTypeSimpleEnumNot()
}

*/

/*
// org.signal.libsignal.internal.MyNiceTypeStruct

public data class MyNiceTypeStructNot(
  public val x: Int,
  public val y: Int,
)

*/

public sealed class MySimpleTestEnum {
  public data object A : MySimpleTestEnum()

  public data object B : MySimpleTestEnum()
}

public sealed class MyTestEnum {
  public data object Unit : MyTestEnum()

  public data class Single(
    public val _0: Int,
  ) : MyTestEnum()

  public data class SingleNamed(
    public val x: Int,
  ) : MyTestEnum()

  public data class Double(
    public val _0: Int,
    public val _1: Int,
  ) : MyTestEnum()

  public data class Record(
    public val personName: String,
    public val personAge: Int,
    public val position: org.signal.libsignal.internal.MyTestPoint,
    public val funStruct: org.signal.libsignal.internal.MyTestStruct,
  ) : MyTestEnum()
}

public data class MyTestPoint(
  public val _0: Int,
  public val _1: Int,
)

public data class MyTestStruct(
  public val myNumericField: Int,
  public val myStringField: String,
)

public sealed class ProfileKeyCredentialRequestError {
  public data object AuthFailed : ProfileKeyCredentialRequestError()

  public data object ProfileNotFound : ProfileKeyCredentialRequestError()
}

public sealed class ReceiptCredentialError {
  public data object PaymentStillProcessing : ReceiptCredentialError()

  public data class PaymentRequired(
    public val chargeFailure: List<org.signal.libsignal.net.ChargeFailure>,
  ) : ReceiptCredentialError()

  public data object PaymentNotFound : ReceiptCredentialError()

  public data object ReceiptAlreadyIssued : ReceiptCredentialError()
}

public sealed class RedeemBackupReceiptOut {
  public data object Success : RedeemBackupReceiptOut()

  public data object InvalidReceipt : RedeemBackupReceiptOut()

  public data object MissingBackupId : RedeemBackupReceiptOut()

  public data object MissingResponse : RedeemBackupReceiptOut()
}

public data class RedeemDonationReceiptArgs(
  public val presentation: org.signal.libsignal.zkgroup.receipts.ReceiptCredentialPresentation,
  public val visibility: org.signal.libsignal.net.BadgeVisibility,
)

public sealed class RedeemDonationReceiptOut {
  public data object Success : RedeemDonationReceiptOut()

  public data object InvalidReceipt : RedeemDonationReceiptOut()

  public data object AlreadyRedeemed : RedeemDonationReceiptOut()

  public data class UnexpectedError(
    public val contains: String,
  ) : RedeemDonationReceiptOut()
}

public data class RemoveDeviceArgs(
  public val id: Int,
)

public sealed class RemoveDeviceOut {
  public data object Success : RemoveDeviceOut()
}

public data class RemoveMfaKeyArgs(
  public val keyId: Int,
)

public sealed class RemoveMfaKeyOut {
  public data object Success : RemoveMfaKeyOut()
}

public data class ReportMessageArgs(
  public val source: org.signal.libsignal.protocol.ServiceId.Aci,
  public val messageGuid: java.util.UUID,
  public val reportSpamToken: ByteArray,
)

public data class ReserveUsernameHashArgs(
  public val usernames: List<ByteArray>,
)

public sealed class ReserveUsernameHashOut {
  public data class Success(
    public val _0: ByteArray,
  ) : ReserveUsernameHashOut()

  public data object UsernameNotAvailable : ReserveUsernameHashOut()
}

public sealed class SendProvisioningMessageOut {
  public data object Success : SendProvisioningMessageOut()

  public data object AddressNotFound : SendProvisioningMessageOut()

  public data class Unexpected(
    public val _0: String,
  ) : SendProvisioningMessageOut()
}

public data class ServerPublicParamsSerialized(
  public val bytes: ByteArray,
)

public data class SetCapabilitiesArgs(
  public val capabilities: List<org.signal.libsignal.internal.DeviceCapabilityInternal>,
)

public data class SetDeviceNameArgs(
  public val id: Int,
  public val encryptedName: ByteArray,
)

public sealed class SetDeviceNameOut {
  public data object Success : SetDeviceNameOut()

  public data object DeviceNotFound : SetDeviceNameOut()
}

public data class SetLastResortKemPreKeyArgs(
  public val identity: Int,
  public val preKey: org.signal.libsignal.internal.TestingAnySignedPreKey,
)

public data class SetMfaKeyMetadataArgs(
  public val keyId: Int,
  public val name: String,
  public val createdAt: java.time.Instant,
  public val svrKey: ByteArray,
)

public sealed class SetMfaKeyMetadataOut {
  public data object Success : SetMfaKeyMetadataOut()

  public data object KeyNotFound : SetMfaKeyMetadataOut()
}

public data class SetOneTimeEcPreKeysArgs(
  public val identity: Int,
  public val preKeys: List<Pair<Int, ByteArray>>,
)

public data class SetOneTimeKemPreKeysArgs(
  public val identity: Int,
  public val preKeys: List<org.signal.libsignal.internal.TestingAnySignedPreKey>,
)

public data class SetProfileArgs(
  public val rngSeed: Long,
  public val aci: org.signal.libsignal.protocol.ServiceId.Aci,
  public val profileKey: org.signal.libsignal.zkgroup.profiles.ProfileKey,
  public val profile: org.signal.libsignal.net.Profile,
  public val expectedCurrentDataHash: ByteArray?,
  public val expectedCurrentProfileKeyVersion: org.signal.libsignal.zkgroup.profiles.ProfileKeyVersion?,
  public val avatarCdnConfigValidUrls: List<String>,
)

public sealed class SetProfileError {
  public data class InvalidProfile(
    public val _0: org.signal.libsignal.net.ProfileValidationError,
  ) : SetProfileError()

  public data object ExpectedDataWriteConflict : SetProfileError()

  public data class ExpectedVersionWriteConflict(
    public val currentProfileVersion: org.signal.libsignal.zkgroup.profiles.ProfileKeyVersion?,
  ) : SetProfileError()

  public data object PaymentsForbiddenInRegion : SetProfileError()

  public data object IndeterminatePhoneNumberSharingDisallowedOnOutgoingProfiles : SetProfileError()
}

public sealed class SetProfileOut {
  public data class Success(
    public val _0: ByteArray,
  ) : SetProfileOut()

  public data class Failure(
    public val _0: org.signal.libsignal.internal.SetProfileError,
  ) : SetProfileOut()
}

public data class SetSignedEcPreKeyArgs(
  public val identity: Int,
  public val preKey: org.signal.libsignal.internal.TestingAnySignedPreKey,
)

public data class SetUsernameLinkArgs(
  public val usernameCiphertext: ByteArray,
  public val keepLinkHandle: Boolean,
)

public sealed class SetUsernameLinkOut {
  public data class Success(
    public val _0: java.util.UUID,
  ) : SetUsernameLinkOut()

  public data object UsernameNotSet : SetUsernameLinkOut()
}

public sealed class SimpleBackupTestOut {
  public data object Success : SimpleBackupTestOut()

  public data object CredentialRejected : SimpleBackupTestOut()

  public data object MissingResponse : SimpleBackupTestOut()
}

public sealed class StartMfaVerificationOut {
  public data class Success(
    public val _0: org.signal.libsignal.net.StartMfaVerificationResponse,
  ) : StartMfaVerificationOut()

  public data object Malformed : StartMfaVerificationOut()
}

public sealed class StartWebAuthnRegistrationOut {
  public data class Success(
    public val _0: org.signal.libsignal.internal.BridgeWebAuthnCreateParameters,
  ) : StartWebAuthnRegistrationOut()

  public data object TooManyMfaKeys : StartWebAuthnRegistrationOut()
}

public data class TestStreamChunk(
  public val chunk: List<String>,
  public val termination: Any?,
)

public data class TestingAnySignedPreKey(
  public val id: Int,
  public val key: ByteArray,
  public val sig: ByteArray,
)

public sealed class TestingUserBasedAuthorization {
  public data class AccessKey(
    public val key: ByteArray,
  ) : TestingUserBasedAuthorization()

  public data class GroupSendToken(
    public val token: ByteArray,
  ) : TestingUserBasedAuthorization()

  public data object Unrestricted : TestingUserBasedAuthorization()
}

public data class UnauthGetCapabilitiesArgs(
  public val aci: org.signal.libsignal.protocol.ServiceId.Aci,
  public val auth: org.signal.libsignal.internal.UserBasedAuthorizationInternal,
)

public sealed class UnauthGetCapabilitiesError {
  public data object AccountNotFound : UnauthGetCapabilitiesError()

  public data object FailedUnidentifiedAuthorization : UnauthGetCapabilitiesError()
}

public sealed class UnauthGetCapabilitiesOut {
  public data class Success(
    public val _0: List<org.signal.libsignal.internal.DeviceCapabilityInternal>,
  ) : UnauthGetCapabilitiesOut()

  public data class Failure(
    public val _0: org.signal.libsignal.internal.UnauthGetCapabilitiesError,
  ) : UnauthGetCapabilitiesOut()
}

public data class UnauthGetPreKeysArgs(
  public val auth: org.signal.libsignal.internal.TestingUserBasedAuthorization,
  public val target: org.signal.libsignal.protocol.ServiceId,
  public val deviceId: Int,
)

public data class UnauthGetProfileArgs(
  public val inner: org.signal.libsignal.internal.GetProfileArgs,
  public val auth: org.signal.libsignal.internal.UnauthProfileAuthorization,
)

public sealed class UnauthGetProfileError {
  public data object ProfileNotFound : UnauthGetProfileError()

  public data class ProfileDecodeError(
    public val logSafe: String,
  ) : UnauthGetProfileError()

  public data object FailedUnidentifiedAuthorization : UnauthGetProfileError()
}

public sealed class UnauthGetProfileOut {
  public data class Success(
    public val _0: org.signal.libsignal.net.FetchedProfile?,
  ) : UnauthGetProfileOut()

  public data class Failure(
    public val _0: org.signal.libsignal.internal.UnauthGetProfileError,
  ) : UnauthGetProfileOut()
}

public object AnswerChallengeArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    token: Any?,
    answer: Any?,
  ): Any? =
    AnswerChallengeArgs(
      token =
        identity(token as String),
      answer =
        downcastFromObject<org.signal.libsignal.internal.BridgeChallengeAnswer>(answer as Object),
    )
}

public object AuthGetPreKeysArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    target: Any?,
    device_id: Any?,
  ): Any? =
    AuthGetPreKeysArgs(
      target =
        org.signal.libsignal.protocol.ServiceId
          .parseFromFixedWidthBinary(target as ByteArray),
      deviceId =
        identity(device_id as Int),
    )
}

public object AuthGetProfileError_ProfileNotFound_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = AuthGetProfileError.ProfileNotFound
}

public object AuthGetProfileError_ProfileDecodeError_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(log_safe: Any?): Any? =
    AuthGetProfileError.ProfileDecodeError(
      logSafe =
        identity(log_safe as String),
    )
}

public object BadgeVisibility_DoNotSet_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = org.signal.libsignal.net.BadgeVisibility.DoNotSet
}

public object BadgeVisibility_SetVisible_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = org.signal.libsignal.net.BadgeVisibility.SetVisible
}

public object BadgeVisibility_SetPrimary_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = org.signal.libsignal.net.BadgeVisibility.SetPrimary
}

public object BridgeChallengeAnswer_Push_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    BridgeChallengeAnswer.Push(
      _0 =
        identity(_0 as String),
    )
}

public object BridgeChallengeAnswer_Captcha_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    BridgeChallengeAnswer.Captcha(
      _0 =
        identity(_0 as String),
    )
}

public object BridgeCheckIdentityKeysInput_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    target: Any?,
    identity_key: Any?,
  ): Any? =
    BridgeCheckIdentityKeysInput(
      target =
        org.signal.libsignal.protocol.ServiceId
          .parseFromFixedWidthBinary(target as ByteArray),
      identityKey =
        (
          { handle: ObjectHandle ->
            org.signal.libsignal.protocol
              .IdentityKey(
                org.signal.libsignal.protocol.ecc
                  .ECPublicKey(handle),
              )
          }
        )(identity_key as ObjectHandle),
    )
}

public object BridgeCopyBackupMediaItem_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    source_attachment_cdn: Any?,
    source_key: Any?,
    object_length: Any?,
    media_id: Any?,
    encryption_key: Any?,
  ): Any? =
    org.signal.libsignal.net.CopyBackupMediaItem(
      sourceAttachmentCdn =
        identity(source_attachment_cdn as Int),
      sourceKey =
        identity(source_key as String),
      objectLength =
        identity(object_length as Long),
      mediaId =
        identity(media_id as ByteArray),
      encryptionKey =
        identity(encryption_key as ByteArray),
    )
}

public object BridgeMfaVerificationCredential_Totp_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(password: Any?): Any? =
    org.signal.libsignal.net.MfaVerificationCredential.Totp(
      password =
        identity(password as Int),
    )
}

public object BridgeMfaVerificationCredential_WebAuthn_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(json: Any?): Any? =
    org.signal.libsignal.net.MfaVerificationCredential.WebAuthn(
      json =
        identity(json as String),
    )
}

public object CallQualitySurveyInternal_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    user_satisfied: Any?,
    call_quality_issues: Any?,
    additional_issues_description: Any?,
    debug_log_url: Any?,
    start_timestamp: Any?,
    end_timestamp: Any?,
    call_type: Any?,
    success: Any?,
    call_end_reason: Any?,
    connection_rtt_median: Any?,
    audio_rtt_median: Any?,
    video_rtt_median: Any?,
    audio_recv_jitter_median: Any?,
    video_recv_jitter_median: Any?,
    audio_send_jitter_median: Any?,
    video_send_jitter_median: Any?,
    audio_recv_packet_loss_fraction: Any?,
    video_recv_packet_loss_fraction: Any?,
    audio_send_packet_loss_fraction: Any?,
    video_send_packet_loss_fraction: Any?,
    call_telemetry: Any?,
    call_id_hash: Any?,
  ): Any? =
    org.signal.libsignal.net.CallQualitySurvey(
      userSatisfied =
        identity(user_satisfied as Boolean),
      callQualityIssues =
        mapBridgeVecReturn<String, String>({ identity(it) })(call_quality_issues as Array<*>),
      additionalIssuesDescription =
        ({ x: String? -> x?.let { identity(it) } })(additional_issues_description as String?),
      debugLogUrl =
        ({ x: String? -> x?.let { identity(it) } })(debug_log_url as String?),
      startTimestamp =
        (java.time.Instant::ofEpochMilli)(start_timestamp as Long),
      endTimestamp =
        (java.time.Instant::ofEpochMilli)(end_timestamp as Long),
      callType =
        identity(call_type as String),
      success =
        identity(success as Boolean),
      callEndReason =
        identity(call_end_reason as String),
      connectionRttMedian =
        identity(connection_rtt_median as Float?),
      audioRttMedian =
        identity(audio_rtt_median as Float?),
      videoRttMedian =
        identity(video_rtt_median as Float?),
      audioRecvJitterMedian =
        identity(audio_recv_jitter_median as Float?),
      videoRecvJitterMedian =
        identity(video_recv_jitter_median as Float?),
      audioSendJitterMedian =
        identity(audio_send_jitter_median as Float?),
      videoSendJitterMedian =
        identity(video_send_jitter_median as Float?),
      audioRecvPacketLossFraction =
        identity(audio_recv_packet_loss_fraction as Float?),
      videoRecvPacketLossFraction =
        identity(video_recv_packet_loss_fraction as Float?),
      audioSendPacketLossFraction =
        identity(audio_send_packet_loss_fraction as Float?),
      videoSendPacketLossFraction =
        identity(video_send_packet_loss_fraction as Float?),
      callTelemetry =
        ({ x: ByteArray? -> x?.let { identity(it) } })(call_telemetry as ByteArray?),
      callIdHash =
        ({ x: ByteArray? -> x?.let { identity(it) } })(call_id_hash as ByteArray?),
    )
}

public object CheckIdentityKeysOut_Item_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    CheckIdentityKeysOut.Item(
      _0 =
        downcastFromObject<org.signal.libsignal.internal.BridgeCheckIdentityKeysItem>(_0 as Object),
    )
}

public object CheckIdentityKeysOut_InvalidDataInStream_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = CheckIdentityKeysOut.InvalidDataInStream
}

public object CheckSvrCredentialsArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    number: Any?,
    passwords: Any?,
  ): Any? =
    CheckSvrCredentialsArgs(
      number =
        identity(number as String),
      passwords =
        mapBridgeVecReturn<String, String>({ identity(it) })(passwords as Array<*>),
    )
}

public object ConfirmTotpKeyArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    one_time_password: Any?,
    name: Any?,
    created_at: Any?,
    svr_key: Any?,
  ): Any? =
    ConfirmTotpKeyArgs(
      oneTimePassword =
        identity(one_time_password as Int),
      name =
        identity(name as String),
      createdAt =
        (java.time.Instant::ofEpochMilli)(created_at as Long),
      svrKey =
        identity(svr_key as ByteArray),
    )
}

public object ConfirmTotpKeyOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    ConfirmTotpKeyOut.Success(
      _0 =
        identity(_0 as Int),
    )
}

public object ConfirmTotpKeyOut_OneTimePasswordNotVerified_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = ConfirmTotpKeyOut.OneTimePasswordNotVerified
}

public object ConfirmTotpKeyOut_TooManyMfaKeys_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = ConfirmTotpKeyOut.TooManyMfaKeys
}

public object ConfirmUsernameArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    username: Any?,
    username_ciphertext: Any?,
  ): Any? =
    ConfirmUsernameArgs(
      username =
        identity(username as String),
      usernameCiphertext =
        identity(username_ciphertext as ByteArray),
    )
}

public object ConfirmUsernameOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    ConfirmUsernameOut.Success(
      _0 =
        identity(_0 as java.util.UUID),
    )
}

public object ConfirmUsernameOut_ReservationNotFound_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = ConfirmUsernameOut.ReservationNotFound
}

public object ConfirmUsernameOut_UsernameNotAvailable_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = ConfirmUsernameOut.UsernameNotAvailable
}

public object CopyBackupMediaOut_Item_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    CopyBackupMediaOut.Item(
      _0 =
        downcastFromObject<org.signal.libsignal.internal.BridgeCopyBackupMediaOutcome>(_0 as Object),
    )
}

public object CopyBackupMediaOut_InvalidDataInStream_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = CopyBackupMediaOut.InvalidDataInStream
}

public object CopyBackupMediaOut_CredentialRejected_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = CopyBackupMediaOut.CredentialRejected
}

public object CopyBackupMediaOut_CredentialRejectedWithoutAppropriateServerInfo_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = CopyBackupMediaOut.CredentialRejectedWithoutAppropriateServerInfo
}

public object CreateDonationPermitsArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    request_context: Any?,
    server_params: Any?,
  ): Any? =
    CreateDonationPermitsArgs(
      requestContext =
        (
          { x: ByteArray ->
            org.signal.libsignal.zkgroup.donation
              .DonationPermitRequestContext(x)
          }
        )(request_context as ByteArray),
      serverParams =
        downcastFromObject<org.signal.libsignal.internal.ServerPublicParamsSerialized>(
          server_params as Object,
        ),
    )
}

public object CreateDonationPermitsOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    CreateDonationPermitsOut.Success(
      _0 =
        mapBridgeVecReturn<ByteArray, org.signal.libsignal.zkgroup.donation.DonationPermit>({
          (
            { x: ByteArray ->
              org.signal.libsignal.zkgroup.donation
                .DonationPermit(x)
            }
          )(it)
        })(_0 as Array<*>),
    )
}

public object CreateDonationPermitsOut_UnexpectedError_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(contains: Any?): Any? =
    CreateDonationPermitsOut.UnexpectedError(
      contains =
        identity(contains as String),
    )
}

public object CreateLoginReceiptCredentialArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    payment_processor: Any?,
    purchase_identifier: Any?,
    receipt_credential_request_context: Any?,
    server_params: Any?,
    purchase_time: Any?,
    expected_level: Any?,
  ): Any? =
    CreateLoginReceiptCredentialArgs(
      paymentProcessor =
        downcastFromObject<org.signal.libsignal.net.PaymentProvider>(payment_processor as Object),
      purchaseIdentifier =
        identity(purchase_identifier as String),
      receiptCredentialRequestContext =
        (
          { x: ByteArray ->
            org.signal.libsignal.zkgroup.receipts
              .ReceiptCredentialRequestContext(x)
          }
        )(receipt_credential_request_context as ByteArray),
      serverParams =
        downcastFromObject<org.signal.libsignal.internal.ServerPublicParamsSerialized>(
          server_params as Object,
        ),
      purchaseTime =
        (java.time.Instant::ofEpochMilli)(purchase_time as Long),
      expectedLevel =
        downcastFromObject<org.signal.libsignal.net.LoginReceiptLevel>(expected_level as Object),
    )
}

public object CreateLoginReceiptCredentialOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    CreateLoginReceiptCredentialOut.Success(
      _0 =
        (
          { x: ByteArray ->
            org.signal.libsignal.zkgroup.receipts
              .ReceiptCredential(x)
          }
        )(_0 as ByteArray),
    )
}

public object CreateLoginReceiptCredentialOut_UnexpectedError_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(contains: Any?): Any? =
    CreateLoginReceiptCredentialOut.UnexpectedError(
      contains =
        identity(contains as String),
    )
}

public object CreateLoginReceiptCredentialOut_ExplicitError_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    CreateLoginReceiptCredentialOut.ExplicitError(
      _0 =
        downcastFromObject<org.signal.libsignal.internal.ReceiptCredentialError>(_0 as Object),
    )
}

public object CreateStripeBoostArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    currency: Any?,
    amount: Any?,
    level: Any?,
    payment_method: Any?,
    donation_permit: Any?,
  ): Any? =
    CreateStripeBoostArgs(
      currency =
        identity(currency as String),
      amount =
        identity(amount as Long),
      level =
        downcastFromObject<org.signal.libsignal.net.OneTimeBoostLevel>(level as Object),
      paymentMethod =
        downcastFromObject<org.signal.libsignal.net.StripePaymentMethod>(payment_method as Object),
      donationPermit =
        (
          { x: ByteArray ->
            org.signal.libsignal.zkgroup.donation
              .DonationPermit(x)
          }
        )(donation_permit as ByteArray),
    )
}

public object CreateStripeBoostError_InvalidSelection_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = CreateStripeBoostError.InvalidSelection
}

public object CreateStripeBoostError_InvalidDonationPermit_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = CreateStripeBoostError.InvalidDonationPermit
}

public object CreateStripeBoostOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    CreateStripeBoostOut.Success(
      _0 =
        identity(_0 as String),
    )
}

public object CreateStripeBoostOut_Failure_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    CreateStripeBoostOut.Failure(
      _0 =
        downcastFromObject<org.signal.libsignal.internal.CreateStripeBoostError>(_0 as Object),
    )
}

public object DeleteBackupMediaOut_Item_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    DeleteBackupMediaOut.Item(
      _0 =
        downcastFromObject<org.signal.libsignal.net.DeleteBackupMediaItem>(_0 as Object),
    )
}

public object DeleteBackupMediaOut_InvalidDataInStream_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = DeleteBackupMediaOut.InvalidDataInStream
}

public object DeleteBackupMediaOut_CredentialRejected_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = DeleteBackupMediaOut.CredentialRejected
}

public object DeleteBackupMediaOut_CredentialRejectedWithoutAppropriateServerInfo_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = DeleteBackupMediaOut.CredentialRejectedWithoutAppropriateServerInfo
}

public object ExtendAvatarTtlOut_Found_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    ExtendAvatarTtlOut.Found(
      _0 =
        identity(_0 as String),
    )
}

public object ExtendAvatarTtlOut_NotFound_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = ExtendAvatarTtlOut.NotFound
}

public object ExtendAvatarTtlOut_InvalidCredentials_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = ExtendAvatarTtlOut.InvalidCredentials
}

public object FinishMfaVerificationOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = FinishMfaVerificationOut.Success
}

public object FinishMfaVerificationOut_FailedToVerify_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = FinishMfaVerificationOut.FailedToVerify
}

public object FinishWebAuthnRegistrationArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    attestation_object: Any?,
    collected_client_data_json: Any?,
    name: Any?,
    created_at: Any?,
    svr_key: Any?,
  ): Any? =
    FinishWebAuthnRegistrationArgs(
      attestationObject =
        identity(attestation_object as ByteArray),
      collectedClientDataJson =
        identity(collected_client_data_json as String),
      name =
        identity(name as String),
      createdAt =
        (java.time.Instant::ofEpochMilli)(created_at as Long),
      svrKey =
        identity(svr_key as ByteArray),
    )
}

public object FinishWebAuthnRegistrationOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    FinishWebAuthnRegistrationOut.Success(
      _0 =
        identity(_0 as Int),
    )
}

public object FinishWebAuthnRegistrationOut_WebAuthnRegistrationUnsuccessful_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = FinishWebAuthnRegistrationOut.WebAuthnRegistrationUnsuccessful
}

public object FinishWebAuthnRegistrationOut_TooManyMfaKeys_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = FinishWebAuthnRegistrationOut.TooManyMfaKeys
}

public object GenerateTotpKeyOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    GenerateTotpKeyOut.Success(
      _0 =
        downcastFromObject<org.signal.libsignal.internal.BridgePendingTotpKey>(_0 as Object),
    )
}

public object GenerateTotpKeyOut_TooManyTotpKeys_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = GenerateTotpKeyOut.TooManyTotpKeys
}

public object GenerateTotpKeyOut_TooManyMfaKeys_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = GenerateTotpKeyOut.TooManyMfaKeys
}

public object GetAccountDataReportOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    GetAccountDataReportOut.Success(
      _0 =
        downcastFromObject<org.signal.libsignal.net.AccountDataReport>(_0 as Object),
    )
}

public object GetAccountDataReportOut_Malformed_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = GetAccountDataReportOut.Malformed
}

public object GetAccountIdentityOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    GetAccountIdentityOut.Success(
      _0 =
        downcastFromObject<org.signal.libsignal.internal.BridgeAccountIdentity>(_0 as Object),
    )
}

public object GetAccountIdentityOut_MissingIdentifiers_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = GetAccountIdentityOut.MissingIdentifiers
}

public object GetAvatarCredentialArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    aci: Any?,
    key_pair: Any?,
    rotation_id: Any?,
    server_public_params: Any?,
    current_time_seconds: Any?,
  ): Any? =
    GetAvatarCredentialArgs(
      aci =
        org.signal.libsignal.protocol.ServiceId.Aci
          .parseFromFixedWidthBinary(aci as ByteArray),
      keyPair =
        (
          { x: ByteArray ->
            org.signal.libsignal.zkgroup
              .ZkCredentialKeyPair(x)
          }
        )(key_pair as ByteArray),
      rotationId =
        identity(rotation_id as Long),
      serverPublicParams =
        (
          { x: ByteArray ->
            org.signal.libsignal.zkgroup
              .GenericServerPublicParams(x)
          }
        )(server_public_params as ByteArray),
      currentTimeSeconds =
        identity(current_time_seconds as Long),
    )
}

public object GetAvatarUploadFormArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    credential: Any?,
    upload_length: Any?,
  ): Any? =
    GetAvatarUploadFormArgs(
      credential =
        (
          { x: ByteArray ->
            org.signal.libsignal.zkgroup.avatars
              .AvatarUploadCredentialPresentation(x)
          }
        )(credential as ByteArray),
      uploadLength =
        identity(upload_length as Int),
    )
}

public object GetAvatarUploadFormLegacyArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    aci: Any?,
    profile_key: Any?,
  ): Any? =
    GetAvatarUploadFormLegacyArgs(
      aci =
        org.signal.libsignal.protocol.ServiceId.Aci
          .parseFromFixedWidthBinary(aci as ByteArray),
      profileKey =
        (
          { x: ByteArray ->
            org.signal.libsignal.zkgroup.profiles
              .ProfileKey(x)
          }
        )(profile_key as ByteArray),
    )
}

public object GetAvatarUploadFormOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    GetAvatarUploadFormOut.Success(
      _0 =
        downcastFromObject<org.signal.libsignal.net.S3UploadForm>(_0 as Object),
    )
}

public object GetAvatarUploadFormOut_InvalidCredential_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = GetAvatarUploadFormOut.InvalidCredential
}

public object GetCapabilitiesOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    GetCapabilitiesOut.Success(
      _0 =
        mapBridgeVecReturn<Object, org.signal.libsignal.internal.DeviceCapabilityInternal>({
          downcastFromObject<org.signal.libsignal.internal.DeviceCapabilityInternal>(it)
        })(_0 as Array<*>),
    )
}

public object GetCapabilitiesOut_Malformed_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = GetCapabilitiesOut.Malformed
}

public object GetCdnCredentialsOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    GetCdnCredentialsOut.Success(
      _0 =
        org.signal.libsignal.net.BackupCdnCredentials
          .fromFfiHeaders(_0 as Array<Object>),
    )
}

public object GetCdnCredentialsOut_CredentialRejected_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = GetCdnCredentialsOut.CredentialRejected
}

public object GetCdnCredentialsOut_MissingResponse_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = GetCdnCredentialsOut.MissingResponse
}

public object GetDevicesOut_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(devices: Any?): Any? =
    GetDevicesOut(
      devices =
        mapBridgeVecReturn<Object, org.signal.libsignal.net.LinkedDevice>({
          downcastFromObject<org.signal.libsignal.net.LinkedDevice>(it)
        })(devices as Array<*>),
    )
}

public object GetEntitlementsOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    GetEntitlementsOut.Success(
      _0 =
        downcastFromObject<org.signal.libsignal.net.AccountEntitlements>(_0 as Object),
    )
}

public object GetEntitlementsOut_Malformed_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = GetEntitlementsOut.Malformed
}

public object GetMediaBackupInfoOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    GetMediaBackupInfoOut.Success(
      _0 =
        downcastFromObject<org.signal.libsignal.net.MediaBackupInfo>(_0 as Object),
    )
}

public object GetMediaBackupInfoOut_CredentialRejected_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = GetMediaBackupInfoOut.CredentialRejected
}

public object GetMediaBackupInfoOut_MissingResponse_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = GetMediaBackupInfoOut.MissingResponse
}

public object GetMessageBackupInfoOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    GetMessageBackupInfoOut.Success(
      _0 =
        downcastFromObject<org.signal.libsignal.net.MessageBackupInfo>(_0 as Object),
    )
}

public object GetMessageBackupInfoOut_CredentialRejected_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = GetMessageBackupInfoOut.CredentialRejected
}

public object GetMessageBackupInfoOut_MissingResponse_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = GetMessageBackupInfoOut.MissingResponse
}

public object GetPreKeysOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    identity_key: Any?,
    bundle_count: Any?,
    unidentified_access_key_fingerprint: Any?,
    unrestricted_unidentified_access: Any?,
  ): Any? =
    GetPreKeysOut.Success(
      identityKey =
        identity(identity_key as ByteArray),
      bundleCount =
        identity(bundle_count as Int),
      unidentifiedAccessKeyFingerprint =
        (
          { x: ByteArray? ->
            x?.let { identity(it) }
          }
        )(unidentified_access_key_fingerprint as ByteArray?),
      unrestrictedUnidentifiedAccess =
        identity(unrestricted_unidentified_access as Boolean),
    )
}

public object GetPreKeysOut_NotFound_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = GetPreKeysOut.NotFound
}

public object GetPreKeysOut_Unauthorized_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = GetPreKeysOut.Unauthorized
}

public object GetPreKeysOut_Unexpected_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = GetPreKeysOut.Unexpected
}

public object GetProfileArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    aci: Any?,
    profile_key: Any?,
    etag: Any?,
    avatar_cdn_config_valid_urls: Any?,
  ): Any? =
    GetProfileArgs(
      aci =
        org.signal.libsignal.protocol.ServiceId.Aci
          .parseFromFixedWidthBinary(aci as ByteArray),
      profileKey =
        (
          { x: ByteArray ->
            org.signal.libsignal.zkgroup.profiles
              .ProfileKey(x)
          }
        )(profile_key as ByteArray),
      etag =
        ({ x: ByteArray? -> x?.let { identity(it) } })(etag as ByteArray?),
      avatarCdnConfigValidUrls =
        mapBridgeVecReturn<String, String>({ identity(it) })(avatar_cdn_config_valid_urls as Array<*>),
    )
}

public object GetProfileKeyCredentialArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    profile_key_request_context: Any?,
    server_params: Any?,
  ): Any? =
    GetProfileKeyCredentialArgs(
      profileKeyRequestContext =
        org.signal.libsignal.zkgroup.profiles.ProfileKeyCredentialRequestContext(
          profile_key_request_context as ByteArray,
        ),
      serverParams =
        downcastFromObject<org.signal.libsignal.internal.ServerPublicParamsSerialized>(
          server_params as Object,
        ),
    )
}

public object GetProfileKeyCredentialOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    GetProfileKeyCredentialOut.Success(
      _0 =
        org.signal.libsignal.zkgroup.profiles
          .ExpiringProfileKeyCredential(_0 as ByteArray),
    )
}

public object GetProfileKeyCredentialOut_UnexpectedError_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(contains: Any?): Any? =
    GetProfileKeyCredentialOut.UnexpectedError(
      contains =
        identity(contains as String),
    )
}

public object GetProfileKeyCredentialOut_ExplicitError_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    GetProfileKeyCredentialOut.ExplicitError(
      _0 =
        downcastFromObject<org.signal.libsignal.internal.ProfileKeyCredentialRequestError>(_0 as Object),
    )
}

public object GetProfileOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    GetProfileOut.Success(
      _0 =
        (
          { x: Object? ->
            x?.let { downcastFromObject<org.signal.libsignal.net.FetchedProfile>(it) }
          }
        )(_0 as Object?),
    )
}

public object GetProfileOut_Failure_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    GetProfileOut.Failure(
      _0 =
        downcastFromObject<org.signal.libsignal.internal.AuthGetProfileError>(_0 as Object),
    )
}

public object GetProvisioningPublicKeyOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    GetProvisioningPublicKeyOut.Success(
      _0 =
        identity(_0 as ByteArray),
    )
}

public object GetProvisioningPublicKeyOut_AddressNotFound_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = GetProvisioningPublicKeyOut.AddressNotFound
}

public object GetProvisioningPublicKeyOut_PublicKeyMismatch_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = GetProvisioningPublicKeyOut.PublicKeyMismatch
}

public object GetProvisioningPublicKeyOut_Unexpected_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    GetProvisioningPublicKeyOut.Unexpected(
      _0 =
        identity(_0 as String),
    )
}

public object GetSenderCertificatesArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    aci: Any?,
    device_id: Any?,
    e164: Any?,
    trust_root: Any?,
    now: Any?,
  ): Any? =
    GetSenderCertificatesArgs(
      aci =
        org.signal.libsignal.protocol.ServiceId.Aci
          .parseFromFixedWidthBinary(aci as ByteArray),
      deviceId =
        identity(device_id as org.signal.libsignal.protocol.DeviceId),
      e164 =
        ({ x: String? -> x?.let { identity(it) } })(e164 as String?),
      trustRoot =
        identity(trust_root as ByteArray),
      now =
        (java.time.Instant::ofEpochMilli)(now as Long),
    )
}

public object GetSenderCertificatesOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    GetSenderCertificatesOut.Success(
      _0 =
        downcastFromObject<org.signal.libsignal.net.SenderCertificates>(_0 as Object),
    )
}

public object GetSenderCertificatesOut_InvalidResponse_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = GetSenderCertificatesOut.InvalidResponse
}

public object GetSenderCertificatesOut_PhoneNumberMismatch_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = GetSenderCertificatesOut.PhoneNumberMismatch
}

public object GetStickerUploadFormsOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    GetStickerUploadFormsOut.Success(
      _0 =
        downcastFromObject<org.signal.libsignal.net.GetStickerUploadFormsResponse>(_0 as Object),
    )
}

public object GetStickerUploadFormsOut_Invalid_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = GetStickerUploadFormsOut.Invalid
}

public object GetSubscriptionReceiptCredentialArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    subscriber_id: Any?,
    receipt_credential_request_context: Any?,
    server_params: Any?,
  ): Any? =
    GetSubscriptionReceiptCredentialArgs(
      subscriberId =
        identity(subscriber_id as ByteArray),
      receiptCredentialRequestContext =
        (
          { x: ByteArray ->
            org.signal.libsignal.zkgroup.receipts
              .ReceiptCredentialRequestContext(x)
          }
        )(receipt_credential_request_context as ByteArray),
      serverParams =
        downcastFromObject<org.signal.libsignal.internal.ServerPublicParamsSerialized>(
          server_params as Object,
        ),
    )
}

public object GetSubscriptionReceiptCredentialOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    GetSubscriptionReceiptCredentialOut.Success(
      _0 =
        (
          { x: ByteArray ->
            org.signal.libsignal.zkgroup.receipts
              .ReceiptCredential(x)
          }
        )(_0 as ByteArray),
    )
}

public object GetSubscriptionReceiptCredentialOut_UnexpectedError_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(contains: Any?): Any? =
    GetSubscriptionReceiptCredentialOut.UnexpectedError(
      contains =
        identity(contains as String),
    )
}

public object GetSubscriptionReceiptCredentialOut_ExplicitError_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    GetSubscriptionReceiptCredentialOut.ExplicitError(
      _0 =
        downcastFromObject<org.signal.libsignal.internal.ReceiptCredentialError>(_0 as Object),
    )
}

public object GetSvrBCredentialsOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    username: Any?,
    password: Any?,
  ): Any? =
    GetSvrBCredentialsOut.Success(
      username =
        identity(username as String),
      password =
        identity(password as String),
    )
}

public object GetSvrBCredentialsOut_CredentialRejected_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = GetSvrBCredentialsOut.CredentialRejected
}

public object GetSvrBCredentialsOut_MissingResponse_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = GetSvrBCredentialsOut.MissingResponse
}

public object ListMediaArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    cursor: Any?,
    limit: Any?,
  ): Any? =
    ListMediaArgs(
      cursor =
        ({ x: String? -> x?.let { identity(it) } })(cursor as String?),
      limit =
        identity(limit as Int),
    )
}

public object ListMediaOut_Page_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    ListMediaOut.Page(
      _0 =
        downcastFromObject<org.signal.libsignal.net.ListBackupMediaResponse>(_0 as Object),
    )
}

public object ListMediaOut_MalformedMediaId_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = ListMediaOut.MalformedMediaId
}

public object ListMediaOut_CredentialRejected_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = ListMediaOut.CredentialRejected
}

public object ListMediaOut_MissingResponse_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = ListMediaOut.MissingResponse
}

public object ListMfaKeysArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(svr_key: Any?): Any? =
    ListMfaKeysArgs(
      svrKey =
        identity(svr_key as ByteArray),
    )
}

public object ListMfaKeysOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    ListMfaKeysOut.Success(
      _0 =
        mapBridgeVecReturn<Object, org.signal.libsignal.internal.BridgeConfirmedMfaKey>({
          downcastFromObject<org.signal.libsignal.internal.BridgeConfirmedMfaKey>(it)
        })(_0 as Array<*>),
    )
}

public object LoginReceiptLevel_Normal_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = org.signal.libsignal.net.LoginReceiptLevel.Normal
}

public object LoginReceiptLevel_Sandbox_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = org.signal.libsignal.net.LoginReceiptLevel.Sandbox
}

public object LookUpUsernameLinkArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    uuid: Any?,
    entropy: Any?,
  ): Any? =
    LookUpUsernameLinkArgs(
      uuid =
        identity(uuid as java.util.UUID),
      entropy =
        identity(entropy as ByteArray),
    )
}

public object LookUpUsernameLinkOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    LookUpUsernameLinkOut.Success(
      _0 =
        identity(_0 as String),
    )
}

public object LookUpUsernameLinkOut_NotFound_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = LookUpUsernameLinkOut.NotFound
}

public object LookUpUsernameLinkOut_LinkDataTooShort_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = LookUpUsernameLinkOut.LinkDataTooShort
}

public object LookUpUsernameLinkOut_MissingResponse_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = LookUpUsernameLinkOut.MissingResponse
}

public object MyNiceTypeEnumNot_Unit_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = org.signal.libsignal.internal.MyNiceTypeEnum.Unit
}

public object MyNiceTypeEnumNot_Single_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    org.signal.libsignal.internal.MyNiceTypeEnum.Single(
      _0 =
        identity(_0 as Int),
    )
}

public object MyNiceTypeSimpleEnumNot_A_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = org.signal.libsignal.internal.MyNiceTypeSimpleEnum.A
}

public object MyNiceTypeSimpleEnumNot_B_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = org.signal.libsignal.internal.MyNiceTypeSimpleEnum.B
}

public object MyNiceTypeStructNot_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    x: Any?,
    y: Any?,
  ): Any? =
    org.signal.libsignal.internal.MyNiceTypeStruct(
      x =
        identity(x as Int),
      y =
        identity(y as Int),
    )
}

public object MySimpleTestEnum_A_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = MySimpleTestEnum.A
}

public object MySimpleTestEnum_B_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = MySimpleTestEnum.B
}

public object MyTestEnum_Unit_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = MyTestEnum.Unit
}

public object MyTestEnum_Single_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    MyTestEnum.Single(
      _0 =
        identity(_0 as Int),
    )
}

public object MyTestEnum_SingleNamed_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(x: Any?): Any? =
    MyTestEnum.SingleNamed(
      x =
        identity(x as Int),
    )
}

public object MyTestEnum_Double_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    _0: Any?,
    _1: Any?,
  ): Any? =
    MyTestEnum.Double(
      _0 =
        identity(_0 as Int),
      _1 =
        identity(_1 as Int),
    )
}

public object MyTestEnum_Record_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    person_name: Any?,
    person_age: Any?,
    position: Any?,
    fun_struct: Any?,
  ): Any? =
    MyTestEnum.Record(
      personName =
        identity(person_name as String),
      personAge =
        identity(person_age as Int),
      position =
        downcastFromObject<org.signal.libsignal.internal.MyTestPoint>(position as Object),
      funStruct =
        downcastFromObject<org.signal.libsignal.internal.MyTestStruct>(fun_struct as Object),
    )
}

public object MyTestPoint_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    _0: Any?,
    _1: Any?,
  ): Any? =
    MyTestPoint(
      _0 =
        identity(_0 as Int),
      _1 =
        identity(_1 as Int),
    )
}

public object MyTestStruct_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    my_numeric_field: Any?,
    my_string_field: Any?,
  ): Any? =
    MyTestStruct(
      myNumericField =
        identity(my_numeric_field as Int),
      myStringField =
        identity(my_string_field as String),
    )
}

public object OneTimeBoostLevel_OneTime_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = org.signal.libsignal.net.OneTimeBoostLevel.OneTime
}

public object OneTimeBoostLevel_GiftDonation_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = org.signal.libsignal.net.OneTimeBoostLevel.GiftDonation
}

public object ProfileKeyCredentialRequestError_AuthFailed_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = ProfileKeyCredentialRequestError.AuthFailed
}

public object ProfileKeyCredentialRequestError_ProfileNotFound_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = ProfileKeyCredentialRequestError.ProfileNotFound
}

public object ReceiptCredentialError_PaymentStillProcessing_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = ReceiptCredentialError.PaymentStillProcessing
}

public object ReceiptCredentialError_PaymentRequired_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(charge_failure: Any?): Any? =
    ReceiptCredentialError.PaymentRequired(
      chargeFailure =
        mapBridgeVecReturn<Object, org.signal.libsignal.net.ChargeFailure>({
          downcastFromObject<org.signal.libsignal.net.ChargeFailure>(it)
        })(charge_failure as Array<*>),
    )
}

public object ReceiptCredentialError_PaymentNotFound_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = ReceiptCredentialError.PaymentNotFound
}

public object ReceiptCredentialError_ReceiptAlreadyIssued_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = ReceiptCredentialError.ReceiptAlreadyIssued
}

public object RedeemBackupReceiptOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = RedeemBackupReceiptOut.Success
}

public object RedeemBackupReceiptOut_InvalidReceipt_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = RedeemBackupReceiptOut.InvalidReceipt
}

public object RedeemBackupReceiptOut_MissingBackupId_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = RedeemBackupReceiptOut.MissingBackupId
}

public object RedeemBackupReceiptOut_MissingResponse_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = RedeemBackupReceiptOut.MissingResponse
}

public object RedeemDonationReceiptArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    presentation: Any?,
    visibility: Any?,
  ): Any? =
    RedeemDonationReceiptArgs(
      presentation =
        org.signal.libsignal.zkgroup.receipts
          .ReceiptCredentialPresentation(presentation as ByteArray),
      visibility =
        downcastFromObject<org.signal.libsignal.net.BadgeVisibility>(visibility as Object),
    )
}

public object RedeemDonationReceiptOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = RedeemDonationReceiptOut.Success
}

public object RedeemDonationReceiptOut_InvalidReceipt_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = RedeemDonationReceiptOut.InvalidReceipt
}

public object RedeemDonationReceiptOut_AlreadyRedeemed_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = RedeemDonationReceiptOut.AlreadyRedeemed
}

public object RedeemDonationReceiptOut_UnexpectedError_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(contains: Any?): Any? =
    RedeemDonationReceiptOut.UnexpectedError(
      contains =
        identity(contains as String),
    )
}

public object RemoveDeviceArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(id: Any?): Any? =
    RemoveDeviceArgs(
      id =
        identity(id as Int),
    )
}

public object RemoveDeviceOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = RemoveDeviceOut.Success
}

public object RemoveMfaKeyArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(key_id: Any?): Any? =
    RemoveMfaKeyArgs(
      keyId =
        identity(key_id as Int),
    )
}

public object RemoveMfaKeyOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = RemoveMfaKeyOut.Success
}

public object ReportMessageArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    source: Any?,
    message_guid: Any?,
    report_spam_token: Any?,
  ): Any? =
    ReportMessageArgs(
      source =
        org.signal.libsignal.protocol.ServiceId.Aci
          .parseFromFixedWidthBinary(source as ByteArray),
      messageGuid =
        identity(message_guid as java.util.UUID),
      reportSpamToken =
        identity(report_spam_token as ByteArray),
    )
}

public object ReserveUsernameHashArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(usernames: Any?): Any? =
    ReserveUsernameHashArgs(
      usernames =
        mapBridgeVecReturn<ByteArray, ByteArray>({ identity(it) })(usernames as Array<*>),
    )
}

public object ReserveUsernameHashOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    ReserveUsernameHashOut.Success(
      _0 =
        identity(_0 as ByteArray),
    )
}

public object ReserveUsernameHashOut_UsernameNotAvailable_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = ReserveUsernameHashOut.UsernameNotAvailable
}

public object SendProvisioningMessageOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = SendProvisioningMessageOut.Success
}

public object SendProvisioningMessageOut_AddressNotFound_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = SendProvisioningMessageOut.AddressNotFound
}

public object SendProvisioningMessageOut_Unexpected_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    SendProvisioningMessageOut.Unexpected(
      _0 =
        identity(_0 as String),
    )
}

public object ServerPublicParamsSerialized_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(bytes: Any?): Any? =
    ServerPublicParamsSerialized(
      bytes =
        identity(bytes as ByteArray),
    )
}

public object SetCapabilitiesArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(capabilities: Any?): Any? =
    SetCapabilitiesArgs(
      capabilities =
        mapBridgeVecReturn<Object, org.signal.libsignal.internal.DeviceCapabilityInternal>({
          downcastFromObject<org.signal.libsignal.internal.DeviceCapabilityInternal>(it)
        })(capabilities as Array<*>),
    )
}

public object SetDeviceNameArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    id: Any?,
    encrypted_name: Any?,
  ): Any? =
    SetDeviceNameArgs(
      id =
        identity(id as Int),
      encryptedName =
        identity(encrypted_name as ByteArray),
    )
}

public object SetDeviceNameOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = SetDeviceNameOut.Success
}

public object SetDeviceNameOut_DeviceNotFound_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = SetDeviceNameOut.DeviceNotFound
}

public object SetLastResortKemPreKeyArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    identity: Any?,
    pre_key: Any?,
  ): Any? =
    SetLastResortKemPreKeyArgs(
      identity =
        identity(identity as Int),
      preKey =
        downcastFromObject<org.signal.libsignal.internal.TestingAnySignedPreKey>(pre_key as Object),
    )
}

public object SetMfaKeyMetadataArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    key_id: Any?,
    name: Any?,
    created_at: Any?,
    svr_key: Any?,
  ): Any? =
    SetMfaKeyMetadataArgs(
      keyId =
        identity(key_id as Int),
      name =
        identity(name as String),
      createdAt =
        (java.time.Instant::ofEpochMilli)(created_at as Long),
      svrKey =
        identity(svr_key as ByteArray),
    )
}

public object SetMfaKeyMetadataOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = SetMfaKeyMetadataOut.Success
}

public object SetMfaKeyMetadataOut_KeyNotFound_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = SetMfaKeyMetadataOut.KeyNotFound
}

public object SetOneTimeEcPreKeysArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    identity: Any?,
    pre_keys: Any?,
  ): Any? =
    SetOneTimeEcPreKeysArgs(
      identity =
        identity(identity as Int),
      preKeys =
        mapBridgeVecReturn<Pair<Int, ByteArray>, Pair<Int, ByteArray>>({
          mapPair<Int, ByteArray, Int, ByteArray>({ identity(it) }, { identity(it) })(it)
        })(pre_keys as Array<*>),
    )
}

public object SetOneTimeKemPreKeysArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    identity: Any?,
    pre_keys: Any?,
  ): Any? =
    SetOneTimeKemPreKeysArgs(
      identity =
        identity(identity as Int),
      preKeys =
        mapBridgeVecReturn<Object, org.signal.libsignal.internal.TestingAnySignedPreKey>({
          downcastFromObject<org.signal.libsignal.internal.TestingAnySignedPreKey>(it)
        })(pre_keys as Array<*>),
    )
}

public object SetProfileArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    rng_seed: Any?,
    aci: Any?,
    profile_key: Any?,
    profile: Any?,
    expected_current_data_hash: Any?,
    expected_current_profile_key_version: Any?,
    avatar_cdn_config_valid_urls: Any?,
  ): Any? =
    SetProfileArgs(
      rngSeed =
        identity(rng_seed as Long),
      aci =
        org.signal.libsignal.protocol.ServiceId.Aci
          .parseFromFixedWidthBinary(aci as ByteArray),
      profileKey =
        (
          { x: ByteArray ->
            org.signal.libsignal.zkgroup.profiles
              .ProfileKey(x)
          }
        )(profile_key as ByteArray),
      profile =
        downcastFromObject<org.signal.libsignal.net.Profile>(profile as Object),
      expectedCurrentDataHash =
        (
          { x: ByteArray? ->
            x?.let { identity(it) }
          }
        )(expected_current_data_hash as ByteArray?),
      expectedCurrentProfileKeyVersion =
        (
          { x: ByteArray? ->
            x?.let {
              (
                { profileKeyHex: ByteArray ->
                  org.signal.libsignal.zkgroup.profiles
                    .ProfileKeyVersion(profileKeyHex)
                }
              )(it)
            }
          }
        )(expected_current_profile_key_version as ByteArray?),
      avatarCdnConfigValidUrls =
        mapBridgeVecReturn<String, String>({ identity(it) })(avatar_cdn_config_valid_urls as Array<*>),
    )
}

public object SetProfileError_InvalidProfile_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    SetProfileError.InvalidProfile(
      _0 =
        downcastFromObject<org.signal.libsignal.net.ProfileValidationError>(_0 as Object),
    )
}

public object SetProfileError_ExpectedDataWriteConflict_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = SetProfileError.ExpectedDataWriteConflict
}

public object SetProfileError_ExpectedVersionWriteConflict_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(current_profile_version: Any?): Any? =
    SetProfileError.ExpectedVersionWriteConflict(
      currentProfileVersion =
        (
          { x: ByteArray? ->
            x?.let {
              (
                { profileKeyHex: ByteArray ->
                  org.signal.libsignal.zkgroup.profiles
                    .ProfileKeyVersion(profileKeyHex)
                }
              )(it)
            }
          }
        )(current_profile_version as ByteArray?),
    )
}

public object SetProfileError_PaymentsForbiddenInRegion_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = SetProfileError.PaymentsForbiddenInRegion
}

public object SetProfileError_IndeterminatePhoneNumberSharingDisallowedOnOutgoingProfiles_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = SetProfileError.IndeterminatePhoneNumberSharingDisallowedOnOutgoingProfiles
}

public object SetProfileOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    SetProfileOut.Success(
      _0 =
        identity(_0 as ByteArray),
    )
}

public object SetProfileOut_Failure_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    SetProfileOut.Failure(
      _0 =
        downcastFromObject<org.signal.libsignal.internal.SetProfileError>(_0 as Object),
    )
}

public object SetSignedEcPreKeyArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    identity: Any?,
    pre_key: Any?,
  ): Any? =
    SetSignedEcPreKeyArgs(
      identity =
        identity(identity as Int),
      preKey =
        downcastFromObject<org.signal.libsignal.internal.TestingAnySignedPreKey>(pre_key as Object),
    )
}

public object SetUsernameLinkArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    username_ciphertext: Any?,
    keep_link_handle: Any?,
  ): Any? =
    SetUsernameLinkArgs(
      usernameCiphertext =
        identity(username_ciphertext as ByteArray),
      keepLinkHandle =
        identity(keep_link_handle as Boolean),
    )
}

public object SetUsernameLinkOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    SetUsernameLinkOut.Success(
      _0 =
        identity(_0 as java.util.UUID),
    )
}

public object SetUsernameLinkOut_UsernameNotSet_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = SetUsernameLinkOut.UsernameNotSet
}

public object SimpleBackupTestOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = SimpleBackupTestOut.Success
}

public object SimpleBackupTestOut_CredentialRejected_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = SimpleBackupTestOut.CredentialRejected
}

public object SimpleBackupTestOut_MissingResponse_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = SimpleBackupTestOut.MissingResponse
}

public object StartMfaVerificationOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    StartMfaVerificationOut.Success(
      _0 =
        downcastFromObject<org.signal.libsignal.net.StartMfaVerificationResponse>(_0 as Object),
    )
}

public object StartMfaVerificationOut_Malformed_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = StartMfaVerificationOut.Malformed
}

public object StartWebAuthnRegistrationOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    StartWebAuthnRegistrationOut.Success(
      _0 =
        downcastFromObject<org.signal.libsignal.internal.BridgeWebAuthnCreateParameters>(_0 as Object),
    )
}

public object StartWebAuthnRegistrationOut_TooManyMfaKeys_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = StartWebAuthnRegistrationOut.TooManyMfaKeys
}

public object StripePaymentMethod_Card_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = org.signal.libsignal.net.StripePaymentMethod.Card
}

public object StripePaymentMethod_SepaDebit_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = org.signal.libsignal.net.StripePaymentMethod.SepaDebit
}

public object StripePaymentMethod_Ideal_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = org.signal.libsignal.net.StripePaymentMethod.Ideal
}

public object TestStreamChunk_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    chunk: Any?,
    termination: Any?,
  ): Any? =
    TestStreamChunk(
      chunk =
        mapBridgeVecReturn<String, String>({ identity(it) })(chunk as Array<*>),
      termination =
        identity(termination as Object?),
    )
}

public object TestingAnySignedPreKey_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    id: Any?,
    key: Any?,
    sig: Any?,
  ): Any? =
    TestingAnySignedPreKey(
      id =
        identity(id as Int),
      key =
        identity(key as ByteArray),
      sig =
        identity(sig as ByteArray),
    )
}

public object TestingUserBasedAuthorization_AccessKey_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(key: Any?): Any? =
    TestingUserBasedAuthorization.AccessKey(
      key =
        identity(key as ByteArray),
    )
}

public object TestingUserBasedAuthorization_GroupSendToken_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(token: Any?): Any? =
    TestingUserBasedAuthorization.GroupSendToken(
      token =
        identity(token as ByteArray),
    )
}

public object TestingUserBasedAuthorization_Unrestricted_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = TestingUserBasedAuthorization.Unrestricted
}

public object UnauthGetCapabilitiesArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    aci: Any?,
    auth: Any?,
  ): Any? =
    UnauthGetCapabilitiesArgs(
      aci =
        org.signal.libsignal.protocol.ServiceId.Aci
          .parseFromFixedWidthBinary(aci as ByteArray),
      auth =
        downcastFromObject<org.signal.libsignal.internal.UserBasedAuthorizationInternal>(auth as Object),
    )
}

public object UnauthGetCapabilitiesError_AccountNotFound_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = UnauthGetCapabilitiesError.AccountNotFound
}

public object UnauthGetCapabilitiesError_FailedUnidentifiedAuthorization_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = UnauthGetCapabilitiesError.FailedUnidentifiedAuthorization
}

public object UnauthGetCapabilitiesOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    UnauthGetCapabilitiesOut.Success(
      _0 =
        mapBridgeVecReturn<Object, org.signal.libsignal.internal.DeviceCapabilityInternal>({
          downcastFromObject<org.signal.libsignal.internal.DeviceCapabilityInternal>(it)
        })(_0 as Array<*>),
    )
}

public object UnauthGetCapabilitiesOut_Failure_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    UnauthGetCapabilitiesOut.Failure(
      _0 =
        downcastFromObject<org.signal.libsignal.internal.UnauthGetCapabilitiesError>(_0 as Object),
    )
}

public object UnauthGetPreKeysArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    auth: Any?,
    target: Any?,
    device_id: Any?,
  ): Any? =
    UnauthGetPreKeysArgs(
      auth =
        downcastFromObject<org.signal.libsignal.internal.TestingUserBasedAuthorization>(auth as Object),
      target =
        org.signal.libsignal.protocol.ServiceId
          .parseFromFixedWidthBinary(target as ByteArray),
      deviceId =
        identity(device_id as Int),
    )
}

public object UnauthGetProfileArgs_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    inner: Any?,
    auth: Any?,
  ): Any? =
    UnauthGetProfileArgs(
      inner =
        downcastFromObject<org.signal.libsignal.internal.GetProfileArgs>(inner as Object),
      auth =
        downcastFromObject<org.signal.libsignal.internal.UnauthProfileAuthorization>(auth as Object),
    )
}

public object UnauthGetProfileError_ProfileNotFound_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = UnauthGetProfileError.ProfileNotFound
}

public object UnauthGetProfileError_ProfileDecodeError_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(log_safe: Any?): Any? =
    UnauthGetProfileError.ProfileDecodeError(
      logSafe =
        identity(log_safe as String),
    )
}

public object UnauthGetProfileError_FailedUnidentifiedAuthorization_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = UnauthGetProfileError.FailedUnidentifiedAuthorization
}

public object UnauthGetProfileOut_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    UnauthGetProfileOut.Success(
      _0 =
        (
          { x: Object? ->
            x?.let { downcastFromObject<org.signal.libsignal.net.FetchedProfile>(it) }
          }
        )(_0 as Object?),
    )
}

public object UnauthGetProfileOut_Failure_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    UnauthGetProfileOut.Failure(
      _0 =
        downcastFromObject<org.signal.libsignal.internal.UnauthGetProfileError>(_0 as Object),
    )
}

public object UnauthProfileAuthorization_AccessKey_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    UnauthProfileAuthorization.AccessKey(
      _0 =
        identity(_0 as ByteArray),
    )
}

public object UnauthProfileAuthorization_GroupSend_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    UnauthProfileAuthorization.GroupSend(
      _0 =
        (
          { x: ByteArray ->
            org.signal.libsignal.zkgroup.groupsend
              .GroupSendFullToken(x)
          }
        )(_0 as ByteArray),
    )
}

public object UserBasedAuthorizationInternal_AccessKey_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    UserBasedAuthorizationInternal.AccessKey(
      _0 =
        identity(_0 as ByteArray),
    )
}

public object UserBasedAuthorizationInternal_GroupSend_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    UserBasedAuthorizationInternal.GroupSend(
      _0 =
        (
          { x: ByteArray ->
            org.signal.libsignal.zkgroup.groupsend
              .GroupSendFullToken(x)
          }
        )(_0 as ByteArray),
    )
}

public object UserBasedAuthorizationInternal_UnrestrictedUnauthenticatedAccess_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = UserBasedAuthorizationInternal.UnrestrictedUnauthenticatedAccess
}

public sealed class MyNiceTypeEnumNot_FfiArgType

@CalledFromNative
public object MyNiceTypeEnumNot_Unit_FfiArgType : MyNiceTypeEnumNot_FfiArgType()

public fun org.signal.libsignal.internal.MyNiceTypeEnum.Unit.toFfiArgType(): MyNiceTypeEnumNot_Unit_FfiArgType =
  MyNiceTypeEnumNot_Unit_FfiArgType

@CalledFromNative
@Suppress("ktlint:standard:backing-property-naming")
public class MyNiceTypeEnumNot_Single_FfiArgType : MyNiceTypeEnumNot_FfiArgType {
  @CalledFromNative
  internal val _0: Int
  internal constructor(
    _0: Int,
  ) {
    this._0 = _0
  }
}

public fun org.signal.libsignal.internal.MyNiceTypeEnum.Single.toFfiArgType(): MyNiceTypeEnumNot_Single_FfiArgType =
  MyNiceTypeEnumNot_Single_FfiArgType(
    _0 = identity(_0),
  )

public fun org.signal.libsignal.internal.MyNiceTypeEnum.toFfiArgTypeObject(): Object =
  convertToObject(
    when (this) {
      is org.signal.libsignal.internal.MyNiceTypeEnum.Unit -> this.toFfiArgType()
      is org.signal.libsignal.internal.MyNiceTypeEnum.Single -> this.toFfiArgType()
    },
  )

public sealed class MyNiceTypeSimpleEnumNot_FfiArgType

@CalledFromNative
public object MyNiceTypeSimpleEnumNot_A_FfiArgType : MyNiceTypeSimpleEnumNot_FfiArgType()

public fun org.signal.libsignal.internal.MyNiceTypeSimpleEnum.A.toFfiArgType(): MyNiceTypeSimpleEnumNot_A_FfiArgType =
  MyNiceTypeSimpleEnumNot_A_FfiArgType

@CalledFromNative
public object MyNiceTypeSimpleEnumNot_B_FfiArgType : MyNiceTypeSimpleEnumNot_FfiArgType()

public fun org.signal.libsignal.internal.MyNiceTypeSimpleEnum.B.toFfiArgType(): MyNiceTypeSimpleEnumNot_B_FfiArgType =
  MyNiceTypeSimpleEnumNot_B_FfiArgType

public fun org.signal.libsignal.internal.MyNiceTypeSimpleEnum.toFfiArgTypeObject(): Object =
  convertToObject(
    when (this) {
      is org.signal.libsignal.internal.MyNiceTypeSimpleEnum.A -> this.toFfiArgType()
      is org.signal.libsignal.internal.MyNiceTypeSimpleEnum.B -> this.toFfiArgType()
    },
  )

@CalledFromNative
@Suppress("ktlint:standard:backing-property-naming")
public class MyNiceTypeStructNot_FfiArgType {
  @CalledFromNative
  internal val x: Int

  @CalledFromNative
  internal val y: Int
  internal constructor(
    x: Int,
    y: Int,
  ) {
    this.x = x
    this.y = y
  }
}

public fun org.signal.libsignal.internal.MyNiceTypeStruct.toFfiArgType(): MyNiceTypeStructNot_FfiArgType =
  MyNiceTypeStructNot_FfiArgType(
    x = identity(x),
    y = identity(y),
  )

public fun org.signal.libsignal.internal.MyNiceTypeStruct.toFfiArgTypeObject(): Object =
  convertToObject(this.toFfiArgType())

public sealed class MySimpleTestEnum_FfiArgType

@CalledFromNative
public object MySimpleTestEnum_A_FfiArgType : MySimpleTestEnum_FfiArgType()

public fun MySimpleTestEnum.A.toFfiArgType(): MySimpleTestEnum_A_FfiArgType = MySimpleTestEnum_A_FfiArgType

@CalledFromNative
public object MySimpleTestEnum_B_FfiArgType : MySimpleTestEnum_FfiArgType()

public fun MySimpleTestEnum.B.toFfiArgType(): MySimpleTestEnum_B_FfiArgType = MySimpleTestEnum_B_FfiArgType

public fun MySimpleTestEnum.toFfiArgTypeObject(): Object =
  convertToObject(
    when (this) {
      is MySimpleTestEnum.A -> this.toFfiArgType()
      is MySimpleTestEnum.B -> this.toFfiArgType()
    },
  )

public sealed class MyTestEnum_FfiArgType

@CalledFromNative
public object MyTestEnum_Unit_FfiArgType : MyTestEnum_FfiArgType()

public fun MyTestEnum.Unit.toFfiArgType(): MyTestEnum_Unit_FfiArgType = MyTestEnum_Unit_FfiArgType

@CalledFromNative
@Suppress("ktlint:standard:backing-property-naming")
public class MyTestEnum_Single_FfiArgType : MyTestEnum_FfiArgType {
  @CalledFromNative
  internal val _0: Int
  internal constructor(
    _0: Int,
  ) {
    this._0 = _0
  }
}

public fun MyTestEnum.Single.toFfiArgType(): MyTestEnum_Single_FfiArgType =
  MyTestEnum_Single_FfiArgType(
    _0 = identity(_0),
  )

@CalledFromNative
@Suppress("ktlint:standard:backing-property-naming")
public class MyTestEnum_SingleNamed_FfiArgType : MyTestEnum_FfiArgType {
  @CalledFromNative
  internal val x: Int
  internal constructor(
    x: Int,
  ) {
    this.x = x
  }
}

public fun MyTestEnum.SingleNamed.toFfiArgType(): MyTestEnum_SingleNamed_FfiArgType =
  MyTestEnum_SingleNamed_FfiArgType(
    x = identity(x),
  )

@CalledFromNative
@Suppress("ktlint:standard:backing-property-naming")
public class MyTestEnum_Double_FfiArgType : MyTestEnum_FfiArgType {
  @CalledFromNative
  internal val _0: Int

  @CalledFromNative
  internal val _1: Int
  internal constructor(
    _0: Int,
    _1: Int,
  ) {
    this._0 = _0
    this._1 = _1
  }
}

public fun MyTestEnum.Double.toFfiArgType(): MyTestEnum_Double_FfiArgType =
  MyTestEnum_Double_FfiArgType(
    _0 = identity(_0),
    _1 = identity(_1),
  )

@CalledFromNative
@Suppress("ktlint:standard:backing-property-naming")
public class MyTestEnum_Record_FfiArgType : MyTestEnum_FfiArgType {
  @CalledFromNative
  internal val person_name: Any?

  @CalledFromNative
  internal val person_age: Int

  @CalledFromNative
  internal val position: Any?

  @CalledFromNative
  internal val fun_struct: Any?
  internal constructor(
    person_name: Any?,
    person_age: Int,
    position: Any?,
    fun_struct: Any?,
  ) {
    this.person_name = person_name
    this.person_age = person_age
    this.position = position
    this.fun_struct = fun_struct
  }
}

public fun MyTestEnum.Record.toFfiArgType(): MyTestEnum_Record_FfiArgType =
  MyTestEnum_Record_FfiArgType(
    person_name = identity(personName),
    person_age = identity(personAge),
    position = (org.signal.libsignal.internal.MyTestPoint::toFfiArgTypeObject)(position),
    fun_struct = (org.signal.libsignal.internal.MyTestStruct::toFfiArgTypeObject)(funStruct),
  )

public fun MyTestEnum.toFfiArgTypeObject(): Object =
  convertToObject(
    when (this) {
      is MyTestEnum.Unit -> this.toFfiArgType()
      is MyTestEnum.Single -> this.toFfiArgType()
      is MyTestEnum.SingleNamed -> this.toFfiArgType()
      is MyTestEnum.Double -> this.toFfiArgType()
      is MyTestEnum.Record -> this.toFfiArgType()
    },
  )

@CalledFromNative
@Suppress("ktlint:standard:backing-property-naming")
public class MyTestPoint_FfiArgType {
  @CalledFromNative
  internal val _0: Int

  @CalledFromNative
  internal val _1: Int
  internal constructor(
    _0: Int,
    _1: Int,
  ) {
    this._0 = _0
    this._1 = _1
  }
}

public fun MyTestPoint.toFfiArgType(): MyTestPoint_FfiArgType =
  MyTestPoint_FfiArgType(
    _0 = identity(_0),
    _1 = identity(_1),
  )

public fun MyTestPoint.toFfiArgTypeObject(): Object = convertToObject(this.toFfiArgType())

@CalledFromNative
@Suppress("ktlint:standard:backing-property-naming")
public class MyTestStruct_FfiArgType {
  @CalledFromNative
  internal val my_numeric_field: Int

  @CalledFromNative
  internal val my_string_field: Any?
  internal constructor(
    my_numeric_field: Int,
    my_string_field: Any?,
  ) {
    this.my_numeric_field = my_numeric_field
    this.my_string_field = my_string_field
  }
}

public fun MyTestStruct.toFfiArgType(): MyTestStruct_FfiArgType =
  MyTestStruct_FfiArgType(
    my_numeric_field = identity(myNumericField),
    my_string_field = identity(myStringField),
  )

public fun MyTestStruct.toFfiArgTypeObject(): Object = convertToObject(this.toFfiArgType())

public object NativeTestingNice {
  public fun TESTING_AnswerChallengeTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.AnswerChallengeArgs, Boolean>> {
    val ffiOut =
      NativeTesting.TESTING_AnswerChallengeTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Boolean, org.signal.libsignal.internal.AnswerChallengeArgs, Boolean>({
        downcastFromObject<org.signal.libsignal.internal.AnswerChallengeArgs>(it)
      }, { identity(it) })(ffiOut)
  }

  public fun TESTING_AuthGetPreKeysTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.AuthGetPreKeysArgs, org.signal.libsignal.internal.GetPreKeysOut>> {
    val ffiOut =
      NativeTesting.TESTING_AuthGetPreKeysTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Object, org.signal.libsignal.internal.AuthGetPreKeysArgs, org.signal.libsignal.internal.GetPreKeysOut>({
        downcastFromObject<org.signal.libsignal.internal.AuthGetPreKeysArgs>(it)
      }, { downcastFromObject<org.signal.libsignal.internal.GetPreKeysOut>(it) })(ffiOut)
  }

  public fun TESTING_BackupDeleteAllTests(): List<org.signal.libsignal.net.GrpcTestCase<Void?, org.signal.libsignal.internal.SimpleBackupTestOut>> {
    val ffiOut =
      NativeTesting.TESTING_BackupDeleteAllTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Void?, Object, Void?, org.signal.libsignal.internal.SimpleBackupTestOut>({
        identity(it)
      }, { downcastFromObject<org.signal.libsignal.internal.SimpleBackupTestOut>(it) })(ffiOut)
  }

  public fun TESTING_BackupListMediaTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.ListMediaArgs, org.signal.libsignal.internal.ListMediaOut>> {
    val ffiOut =
      NativeTesting.TESTING_BackupListMediaTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Object, org.signal.libsignal.internal.ListMediaArgs, org.signal.libsignal.internal.ListMediaOut>({
        downcastFromObject<org.signal.libsignal.internal.ListMediaArgs>(it)
      }, { downcastFromObject<org.signal.libsignal.internal.ListMediaOut>(it) })(ffiOut)
  }

  public fun TESTING_BackupRefreshTests(): List<org.signal.libsignal.net.GrpcTestCase<Void?, org.signal.libsignal.internal.SimpleBackupTestOut>> {
    val ffiOut =
      NativeTesting.TESTING_BackupRefreshTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Void?, Object, Void?, org.signal.libsignal.internal.SimpleBackupTestOut>({
        identity(it)
      }, { downcastFromObject<org.signal.libsignal.internal.SimpleBackupTestOut>(it) })(ffiOut)
  }

  public fun TESTING_BackupSetPublicKeyTests(): List<org.signal.libsignal.net.GrpcTestCase<Void?, org.signal.libsignal.internal.SimpleBackupTestOut>> {
    val ffiOut =
      NativeTesting.TESTING_BackupSetPublicKeyTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Void?, Object, Void?, org.signal.libsignal.internal.SimpleBackupTestOut>({
        identity(it)
      }, { downcastFromObject<org.signal.libsignal.internal.SimpleBackupTestOut>(it) })(ffiOut)
  }

  public fun TESTING_ChangeDevicePasswordTests(): List<org.signal.libsignal.net.GrpcTestCase<String, Void?>> {
    val ffiOut =
      NativeTesting.TESTING_ChangeDevicePasswordTests()

    return org.signal.libsignal.net.GrpcTestCase.resultConverter<String, Void?, String, Void?>({
      identity(it)
    }, { identity(it) })(ffiOut)
  }

  public fun TESTING_CheckIdentityKeysTests(): List<org.signal.libsignal.net.GrpcTestCase<List<org.signal.libsignal.internal.BridgeCheckIdentityKeysInput>, List<org.signal.libsignal.internal.CheckIdentityKeysOut>>> {
    val ffiOut =
      NativeTesting.TESTING_CheckIdentityKeysTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Array<*>, Array<*>, List<org.signal.libsignal.internal.BridgeCheckIdentityKeysInput>, List<org.signal.libsignal.internal.CheckIdentityKeysOut>>({
        mapBridgeVecReturn<Object, org.signal.libsignal.internal.BridgeCheckIdentityKeysInput>({
          downcastFromObject<org.signal.libsignal.internal.BridgeCheckIdentityKeysInput>(it)
        })(it)
      }, {
        mapBridgeVecReturn<Object, org.signal.libsignal.internal.CheckIdentityKeysOut>({
          downcastFromObject<org.signal.libsignal.internal.CheckIdentityKeysOut>(it)
        })(it)
      })(ffiOut)
  }

  public fun TESTING_CheckSvrCredentialsTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.CheckSvrCredentialsArgs, List<Pair<String, org.signal.libsignal.net.AuthCheckResult>>>> {
    val ffiOut =
      NativeTesting.TESTING_CheckSvrCredentialsTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Array<*>, org.signal.libsignal.internal.CheckSvrCredentialsArgs, List<Pair<String, org.signal.libsignal.net.AuthCheckResult>>>({
        downcastFromObject<org.signal.libsignal.internal.CheckSvrCredentialsArgs>(it)
      }, {
        mapBridgeVecReturn<Pair<String, Object>, Pair<String, org.signal.libsignal.net.AuthCheckResult>>({
          mapPair<String, Object, String, org.signal.libsignal.net.AuthCheckResult>({
            identity(it)
          }, { downcastFromObject<org.signal.libsignal.net.AuthCheckResult>(it) })(it)
        })(it)
      })(ffiOut)
  }

  public fun TESTING_ClearPushTokenTests(): List<org.signal.libsignal.net.GrpcTestCase<Void?, Void?>> {
    val ffiOut =
      NativeTesting.TESTING_ClearPushTokenTests()

    return org.signal.libsignal.net.GrpcTestCase.resultConverter<Void?, Void?, Void?, Void?>({
      identity(it)
    }, { identity(it) })(ffiOut)
  }

  public fun TESTING_ClearRegistrationLockTests(): List<org.signal.libsignal.net.GrpcTestCase<Void?, Void?>> {
    val ffiOut =
      NativeTesting.TESTING_ClearRegistrationLockTests()

    return org.signal.libsignal.net.GrpcTestCase.resultConverter<Void?, Void?, Void?, Void?>({
      identity(it)
    }, { identity(it) })(ffiOut)
  }

  public fun TESTING_ConfirmTotpKeyTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.ConfirmTotpKeyArgs, org.signal.libsignal.internal.ConfirmTotpKeyOut>> {
    val ffiOut =
      NativeTesting.TESTING_ConfirmTotpKeyTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Object, org.signal.libsignal.internal.ConfirmTotpKeyArgs, org.signal.libsignal.internal.ConfirmTotpKeyOut>({
        downcastFromObject<org.signal.libsignal.internal.ConfirmTotpKeyArgs>(it)
      }, { downcastFromObject<org.signal.libsignal.internal.ConfirmTotpKeyOut>(it) })(ffiOut)
  }

  public fun TESTING_ConfirmUsernameTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.ConfirmUsernameArgs, org.signal.libsignal.internal.ConfirmUsernameOut>> {
    val ffiOut =
      NativeTesting.TESTING_ConfirmUsernameTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Object, org.signal.libsignal.internal.ConfirmUsernameArgs, org.signal.libsignal.internal.ConfirmUsernameOut>({
        downcastFromObject<org.signal.libsignal.internal.ConfirmUsernameArgs>(it)
      }, { downcastFromObject<org.signal.libsignal.internal.ConfirmUsernameOut>(it) })(ffiOut)
  }

  public fun TESTING_CopyBackupMediaTests(): List<org.signal.libsignal.net.GrpcTestCase<List<org.signal.libsignal.net.CopyBackupMediaItem>, List<org.signal.libsignal.internal.CopyBackupMediaOut>>> {
    val ffiOut =
      NativeTesting.TESTING_CopyBackupMediaTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Array<*>, Array<*>, List<org.signal.libsignal.net.CopyBackupMediaItem>, List<org.signal.libsignal.internal.CopyBackupMediaOut>>({
        mapBridgeVecReturn<Object, org.signal.libsignal.net.CopyBackupMediaItem>({
          downcastFromObject<org.signal.libsignal.net.CopyBackupMediaItem>(it)
        })(it)
      }, {
        mapBridgeVecReturn<Object, org.signal.libsignal.internal.CopyBackupMediaOut>({
          downcastFromObject<org.signal.libsignal.internal.CopyBackupMediaOut>(it)
        })(it)
      })(ffiOut)
  }

  public fun TESTING_CreateDonationPermitsTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.CreateDonationPermitsArgs, org.signal.libsignal.internal.CreateDonationPermitsOut>> {
    val ffiOut =
      NativeTesting.TESTING_CreateDonationPermitsTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Object, org.signal.libsignal.internal.CreateDonationPermitsArgs, org.signal.libsignal.internal.CreateDonationPermitsOut>({
        downcastFromObject<org.signal.libsignal.internal.CreateDonationPermitsArgs>(it)
      }, { downcastFromObject<org.signal.libsignal.internal.CreateDonationPermitsOut>(it) })(ffiOut)
  }

  public fun TESTING_CreateLoginReceiptCredentialTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.CreateLoginReceiptCredentialArgs, org.signal.libsignal.internal.CreateLoginReceiptCredentialOut>> {
    val ffiOut =
      NativeTesting.TESTING_CreateLoginReceiptCredentialTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Object, org.signal.libsignal.internal.CreateLoginReceiptCredentialArgs, org.signal.libsignal.internal.CreateLoginReceiptCredentialOut>({
        downcastFromObject<org.signal.libsignal.internal.CreateLoginReceiptCredentialArgs>(it)
      }, { downcastFromObject<org.signal.libsignal.internal.CreateLoginReceiptCredentialOut>(it) })(ffiOut)
  }

  public fun TESTING_CreateStripeBoostTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.CreateStripeBoostArgs, org.signal.libsignal.internal.CreateStripeBoostOut>> {
    val ffiOut =
      NativeTesting.TESTING_CreateStripeBoostTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Object, org.signal.libsignal.internal.CreateStripeBoostArgs, org.signal.libsignal.internal.CreateStripeBoostOut>({
        downcastFromObject<org.signal.libsignal.internal.CreateStripeBoostArgs>(it)
      }, { downcastFromObject<org.signal.libsignal.internal.CreateStripeBoostOut>(it) })(ffiOut)
  }

  public fun TESTING_DeleteAccountTests(): List<org.signal.libsignal.net.GrpcTestCase<Void?, Void?>> {
    val ffiOut =
      NativeTesting.TESTING_DeleteAccountTests()

    return org.signal.libsignal.net.GrpcTestCase.resultConverter<Void?, Void?, Void?, Void?>({
      identity(it)
    }, { identity(it) })(ffiOut)
  }

  public fun TESTING_DeleteAvatarTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.zkgroup.avatars.AvatarUploadCredentialPresentation, Boolean>> {
    val ffiOut =
      NativeTesting.TESTING_DeleteAvatarTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<ByteArray, Boolean, org.signal.libsignal.zkgroup.avatars.AvatarUploadCredentialPresentation, Boolean>({
        (
          { x: ByteArray ->
            org.signal.libsignal.zkgroup.avatars
              .AvatarUploadCredentialPresentation(x)
          }
        )(it)
      }, { identity(it) })(ffiOut)
  }

  public fun TESTING_DeleteBackupMediaTests(): List<org.signal.libsignal.net.GrpcTestCase<List<org.signal.libsignal.net.DeleteBackupMediaItem>, List<org.signal.libsignal.internal.DeleteBackupMediaOut>>> {
    val ffiOut =
      NativeTesting.TESTING_DeleteBackupMediaTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Array<*>, Array<*>, List<org.signal.libsignal.net.DeleteBackupMediaItem>, List<org.signal.libsignal.internal.DeleteBackupMediaOut>>({
        mapBridgeVecReturn<Object, org.signal.libsignal.net.DeleteBackupMediaItem>({
          downcastFromObject<org.signal.libsignal.net.DeleteBackupMediaItem>(it)
        })(it)
      }, {
        mapBridgeVecReturn<Object, org.signal.libsignal.internal.DeleteBackupMediaOut>({
          downcastFromObject<org.signal.libsignal.internal.DeleteBackupMediaOut>(it)
        })(it)
      })(ffiOut)
  }

  public fun TESTING_DeleteUsernameHashTests(): List<org.signal.libsignal.net.GrpcTestCase<Void?, Void?>> {
    val ffiOut =
      NativeTesting.TESTING_DeleteUsernameHashTests()

    return org.signal.libsignal.net.GrpcTestCase.resultConverter<Void?, Void?, Void?, Void?>({
      identity(it)
    }, { identity(it) })(ffiOut)
  }

  public fun TESTING_DeleteUsernameLinkTests(): List<org.signal.libsignal.net.GrpcTestCase<Void?, Void?>> {
    val ffiOut =
      NativeTesting.TESTING_DeleteUsernameLinkTests()

    return org.signal.libsignal.net.GrpcTestCase.resultConverter<Void?, Void?, Void?, Void?>({
      identity(it)
    }, { identity(it) })(ffiOut)
  }

  public fun TESTING_ExtendAvatarTtlTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.zkgroup.avatars.AvatarUploadCredentialPresentation, org.signal.libsignal.internal.ExtendAvatarTtlOut>> {
    val ffiOut =
      NativeTesting.TESTING_ExtendAvatarTtlTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<ByteArray, Object, org.signal.libsignal.zkgroup.avatars.AvatarUploadCredentialPresentation, org.signal.libsignal.internal.ExtendAvatarTtlOut>({
        (
          { x: ByteArray ->
            org.signal.libsignal.zkgroup.avatars
              .AvatarUploadCredentialPresentation(x)
          }
        )(it)
      }, { downcastFromObject<org.signal.libsignal.internal.ExtendAvatarTtlOut>(it) })(ffiOut)
  }

  public fun TESTING_FinishMfaVerificationTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.net.MfaVerificationCredential, org.signal.libsignal.internal.FinishMfaVerificationOut>> {
    val ffiOut =
      NativeTesting.TESTING_FinishMfaVerificationTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Object, org.signal.libsignal.net.MfaVerificationCredential, org.signal.libsignal.internal.FinishMfaVerificationOut>({
        downcastFromObject<org.signal.libsignal.net.MfaVerificationCredential>(it)
      }, { downcastFromObject<org.signal.libsignal.internal.FinishMfaVerificationOut>(it) })(ffiOut)
  }

  public fun TESTING_FinishWebAuthnRegistrationTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.FinishWebAuthnRegistrationArgs, org.signal.libsignal.internal.FinishWebAuthnRegistrationOut>> {
    val ffiOut =
      NativeTesting.TESTING_FinishWebAuthnRegistrationTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Object, org.signal.libsignal.internal.FinishWebAuthnRegistrationArgs, org.signal.libsignal.internal.FinishWebAuthnRegistrationOut>({
        downcastFromObject<org.signal.libsignal.internal.FinishWebAuthnRegistrationArgs>(it)
      }, { downcastFromObject<org.signal.libsignal.internal.FinishWebAuthnRegistrationOut>(it) })(ffiOut)
  }

  public fun TESTING_GenerateTotpKeyTests(): List<org.signal.libsignal.net.GrpcTestCase<Void?, org.signal.libsignal.internal.GenerateTotpKeyOut>> {
    val ffiOut =
      NativeTesting.TESTING_GenerateTotpKeyTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Void?, Object, Void?, org.signal.libsignal.internal.GenerateTotpKeyOut>({
        identity(it)
      }, { downcastFromObject<org.signal.libsignal.internal.GenerateTotpKeyOut>(it) })(ffiOut)
  }

  public fun TESTING_GetAccountDataReportTests(): List<org.signal.libsignal.net.GrpcTestCase<Void?, org.signal.libsignal.internal.GetAccountDataReportOut>> {
    val ffiOut =
      NativeTesting.TESTING_GetAccountDataReportTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Void?, Object, Void?, org.signal.libsignal.internal.GetAccountDataReportOut>({
        identity(it)
      }, { downcastFromObject<org.signal.libsignal.internal.GetAccountDataReportOut>(it) })(ffiOut)
  }

  public fun TESTING_GetAccountIdentityTests(): List<org.signal.libsignal.net.GrpcTestCase<Void?, org.signal.libsignal.internal.GetAccountIdentityOut>> {
    val ffiOut =
      NativeTesting.TESTING_GetAccountIdentityTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Void?, Object, Void?, org.signal.libsignal.internal.GetAccountIdentityOut>({
        identity(it)
      }, { downcastFromObject<org.signal.libsignal.internal.GetAccountIdentityOut>(it) })(ffiOut)
  }

  public fun TESTING_GetAvatarCredentialTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.GetAvatarCredentialArgs, org.signal.libsignal.zkgroup.avatars.AvatarUploadCredential?>> {
    val ffiOut =
      NativeTesting.TESTING_GetAvatarCredentialTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, ByteArray?, org.signal.libsignal.internal.GetAvatarCredentialArgs, org.signal.libsignal.zkgroup.avatars.AvatarUploadCredential?>({
        downcastFromObject<org.signal.libsignal.internal.GetAvatarCredentialArgs>(it)
      }, {
        (
          { x: ByteArray? ->
            x?.let {
              (
                { x: ByteArray ->
                  org.signal.libsignal.zkgroup.avatars
                    .AvatarUploadCredential(x)
                }
              )(it)
            }
          }
        )(it)
      })(ffiOut)
  }

  public fun TESTING_GetAvatarUploadFormLegacyTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.GetAvatarUploadFormLegacyArgs, org.signal.libsignal.net.S3UploadForm>> {
    val ffiOut =
      NativeTesting.TESTING_GetAvatarUploadFormLegacyTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Object, org.signal.libsignal.internal.GetAvatarUploadFormLegacyArgs, org.signal.libsignal.net.S3UploadForm>({
        downcastFromObject<org.signal.libsignal.internal.GetAvatarUploadFormLegacyArgs>(it)
      }, { downcastFromObject<org.signal.libsignal.net.S3UploadForm>(it) })(ffiOut)
  }

  public fun TESTING_GetAvatarUploadFormTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.GetAvatarUploadFormArgs, org.signal.libsignal.internal.GetAvatarUploadFormOut>> {
    val ffiOut =
      NativeTesting.TESTING_GetAvatarUploadFormTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Object, org.signal.libsignal.internal.GetAvatarUploadFormArgs, org.signal.libsignal.internal.GetAvatarUploadFormOut>({
        downcastFromObject<org.signal.libsignal.internal.GetAvatarUploadFormArgs>(it)
      }, { downcastFromObject<org.signal.libsignal.internal.GetAvatarUploadFormOut>(it) })(ffiOut)
  }

  public fun TESTING_GetBackupCdnCredentialsTests(): List<org.signal.libsignal.net.GrpcTestCase<Int, org.signal.libsignal.internal.GetCdnCredentialsOut>> {
    val ffiOut =
      NativeTesting.TESTING_GetBackupCdnCredentialsTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Int, Object, Int, org.signal.libsignal.internal.GetCdnCredentialsOut>({
        identity(it)
      }, { downcastFromObject<org.signal.libsignal.internal.GetCdnCredentialsOut>(it) })(ffiOut)
  }

  public fun TESTING_GetBackupSvrBCredentialsTests(): List<org.signal.libsignal.net.GrpcTestCase<Void?, org.signal.libsignal.internal.GetSvrBCredentialsOut>> {
    val ffiOut =
      NativeTesting.TESTING_GetBackupSvrBCredentialsTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Void?, Object, Void?, org.signal.libsignal.internal.GetSvrBCredentialsOut>({
        identity(it)
      }, { downcastFromObject<org.signal.libsignal.internal.GetSvrBCredentialsOut>(it) })(ffiOut)
  }

  public fun TESTING_GetBadgesTests(): List<org.signal.libsignal.net.GrpcTestCase<ByteArray?, org.signal.libsignal.net.TaggedBadges?>> {
    val ffiOut =
      NativeTesting.TESTING_GetBadgesTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<ByteArray?, Object?, ByteArray?, org.signal.libsignal.net.TaggedBadges?>({
        (
          { x: ByteArray? ->
            x?.let {
              identity(it)
            }
          }
        )(it)
      }, {
        (
          { x: Object? ->
            x?.let {
              downcastFromObject<org.signal.libsignal.net.TaggedBadges>(
                it,
              )
            }
          }
        )(it)
      })(ffiOut)
  }

  public fun TESTING_GetCapabilitiesTests(): List<org.signal.libsignal.net.GrpcTestCase<Void?, org.signal.libsignal.internal.GetCapabilitiesOut>> {
    val ffiOut =
      NativeTesting.TESTING_GetCapabilitiesTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Void?, Object, Void?, org.signal.libsignal.internal.GetCapabilitiesOut>({
        identity(it)
      }, { downcastFromObject<org.signal.libsignal.internal.GetCapabilitiesOut>(it) })(ffiOut)
  }

  public fun TESTING_GetCurrencyConversionsTests(): List<org.signal.libsignal.net.GrpcTestCase<Void?, org.signal.libsignal.internal.CurrencyConversionsInternal>> {
    val ffiOut =
      NativeTesting.TESTING_GetCurrencyConversionsTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Void?, Object, Void?, org.signal.libsignal.internal.CurrencyConversionsInternal>({
        identity(it)
      }, { downcastFromObject<org.signal.libsignal.internal.CurrencyConversionsInternal>(it) })(ffiOut)
  }

  public fun TESTING_GetDevicesTests(): List<org.signal.libsignal.net.GrpcTestCase<Void?, org.signal.libsignal.internal.GetDevicesOut>> {
    val ffiOut =
      NativeTesting.TESTING_GetDevicesTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Void?, Object, Void?, org.signal.libsignal.internal.GetDevicesOut>({
        identity(it)
      }, { downcastFromObject<org.signal.libsignal.internal.GetDevicesOut>(it) })(ffiOut)
  }

  public fun TESTING_GetEntitlementsTests(): List<org.signal.libsignal.net.GrpcTestCase<Void?, org.signal.libsignal.internal.GetEntitlementsOut>> {
    val ffiOut =
      NativeTesting.TESTING_GetEntitlementsTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Void?, Object, Void?, org.signal.libsignal.internal.GetEntitlementsOut>({
        identity(it)
      }, { downcastFromObject<org.signal.libsignal.internal.GetEntitlementsOut>(it) })(ffiOut)
  }

  public fun TESTING_GetMediaBackupInfoTests(): List<org.signal.libsignal.net.GrpcTestCase<Void?, org.signal.libsignal.internal.GetMediaBackupInfoOut>> {
    val ffiOut =
      NativeTesting.TESTING_GetMediaBackupInfoTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Void?, Object, Void?, org.signal.libsignal.internal.GetMediaBackupInfoOut>({
        identity(it)
      }, { downcastFromObject<org.signal.libsignal.internal.GetMediaBackupInfoOut>(it) })(ffiOut)
  }

  public fun TESTING_GetMessageBackupInfoTests(): List<org.signal.libsignal.net.GrpcTestCase<Void?, org.signal.libsignal.internal.GetMessageBackupInfoOut>> {
    val ffiOut =
      NativeTesting.TESTING_GetMessageBackupInfoTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Void?, Object, Void?, org.signal.libsignal.internal.GetMessageBackupInfoOut>({
        identity(it)
      }, { downcastFromObject<org.signal.libsignal.internal.GetMessageBackupInfoOut>(it) })(ffiOut)
  }

  public fun TESTING_GetPreKeyCountTests(): List<org.signal.libsignal.net.GrpcTestCase<Void?, org.signal.libsignal.net.PreKeyCounts>> {
    val ffiOut =
      NativeTesting.TESTING_GetPreKeyCountTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Void?, Object, Void?, org.signal.libsignal.net.PreKeyCounts>({
        identity(it)
      }, { downcastFromObject<org.signal.libsignal.net.PreKeyCounts>(it) })(ffiOut)
  }

  public fun TESTING_GetProductConfigurationTests(): List<org.signal.libsignal.net.GrpcTestCase<Void?, org.signal.libsignal.net.PurchaseProductConfiguration>> {
    val ffiOut =
      NativeTesting.TESTING_GetProductConfigurationTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Void?, Object, Void?, org.signal.libsignal.net.PurchaseProductConfiguration>({
        identity(it)
      }, { downcastFromObject<org.signal.libsignal.net.PurchaseProductConfiguration>(it) })(ffiOut)
  }

  public fun TESTING_GetProfileKeyCredentialTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.GetProfileKeyCredentialArgs, org.signal.libsignal.internal.GetProfileKeyCredentialOut>> {
    val ffiOut =
      NativeTesting.TESTING_GetProfileKeyCredentialTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Object, org.signal.libsignal.internal.GetProfileKeyCredentialArgs, org.signal.libsignal.internal.GetProfileKeyCredentialOut>({
        downcastFromObject<org.signal.libsignal.internal.GetProfileKeyCredentialArgs>(it)
      }, { downcastFromObject<org.signal.libsignal.internal.GetProfileKeyCredentialOut>(it) })(ffiOut)
  }

  public fun TESTING_GetProfileTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.GetProfileArgs, org.signal.libsignal.internal.GetProfileOut>> {
    val ffiOut =
      NativeTesting.TESTING_GetProfileTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Object, org.signal.libsignal.internal.GetProfileArgs, org.signal.libsignal.internal.GetProfileOut>({
        downcastFromObject<org.signal.libsignal.internal.GetProfileArgs>(it)
      }, { downcastFromObject<org.signal.libsignal.internal.GetProfileOut>(it) })(ffiOut)
  }

  public fun TESTING_GetProvisioningPublicKeyTests(): List<org.signal.libsignal.net.GrpcTestCase<Pair<ByteArray, ByteArray>, org.signal.libsignal.internal.GetProvisioningPublicKeyOut>> {
    val ffiOut =
      NativeTesting.TESTING_GetProvisioningPublicKeyTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Pair<ByteArray, ByteArray>, Object, Pair<ByteArray, ByteArray>, org.signal.libsignal.internal.GetProvisioningPublicKeyOut>({
        mapPair<ByteArray, ByteArray, ByteArray, ByteArray>({
          identity(it)
        }, {
          identity(it)
        })(it)
      }, { downcastFromObject<org.signal.libsignal.internal.GetProvisioningPublicKeyOut>(it) })(ffiOut)
  }

  public fun TESTING_GetSenderCertificatesTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.GetSenderCertificatesArgs, org.signal.libsignal.internal.GetSenderCertificatesOut>> {
    val ffiOut =
      NativeTesting.TESTING_GetSenderCertificatesTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Object, org.signal.libsignal.internal.GetSenderCertificatesArgs, org.signal.libsignal.internal.GetSenderCertificatesOut>({
        downcastFromObject<org.signal.libsignal.internal.GetSenderCertificatesArgs>(it)
      }, { downcastFromObject<org.signal.libsignal.internal.GetSenderCertificatesOut>(it) })(ffiOut)
  }

  public fun TESTING_GetStickerUploadFormTests(): List<org.signal.libsignal.net.GrpcTestCase<Int, org.signal.libsignal.internal.GetStickerUploadFormsOut>> {
    val ffiOut =
      NativeTesting.TESTING_GetStickerUploadFormTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Int, Object, Int, org.signal.libsignal.internal.GetStickerUploadFormsOut>({
        identity(it)
      }, { downcastFromObject<org.signal.libsignal.internal.GetStickerUploadFormsOut>(it) })(ffiOut)
  }

  public fun TESTING_GetSubscriptionReceiptCredentialTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.GetSubscriptionReceiptCredentialArgs, org.signal.libsignal.internal.GetSubscriptionReceiptCredentialOut>> {
    val ffiOut =
      NativeTesting.TESTING_GetSubscriptionReceiptCredentialTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Object, org.signal.libsignal.internal.GetSubscriptionReceiptCredentialArgs, org.signal.libsignal.internal.GetSubscriptionReceiptCredentialOut>({
        downcastFromObject<org.signal.libsignal.internal.GetSubscriptionReceiptCredentialArgs>(it)
      }, { downcastFromObject<org.signal.libsignal.internal.GetSubscriptionReceiptCredentialOut>(it) })(ffiOut)
  }

  public fun TESTING_ListMfaKeysTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.ListMfaKeysArgs, org.signal.libsignal.internal.ListMfaKeysOut>> {
    val ffiOut =
      NativeTesting.TESTING_ListMfaKeysTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Object, org.signal.libsignal.internal.ListMfaKeysArgs, org.signal.libsignal.internal.ListMfaKeysOut>({
        downcastFromObject<org.signal.libsignal.internal.ListMfaKeysArgs>(it)
      }, { downcastFromObject<org.signal.libsignal.internal.ListMfaKeysOut>(it) })(ffiOut)
  }

  public fun TESTING_LookUpUsernameLinkTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.LookUpUsernameLinkArgs, org.signal.libsignal.internal.LookUpUsernameLinkOut>> {
    val ffiOut =
      NativeTesting.TESTING_LookUpUsernameLinkTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Object, org.signal.libsignal.internal.LookUpUsernameLinkArgs, org.signal.libsignal.internal.LookUpUsernameLinkOut>({
        downcastFromObject<org.signal.libsignal.internal.LookUpUsernameLinkArgs>(it)
      }, { downcastFromObject<org.signal.libsignal.internal.LookUpUsernameLinkOut>(it) })(ffiOut)
  }

  public fun TESTING_MyNiceTypeEnum_identity(
    x: org.signal.libsignal.internal.MyNiceTypeEnum,
  ): org.signal.libsignal.internal.MyNiceTypeEnum {
    val ffi_x = (org.signal.libsignal.internal.MyNiceTypeEnum::toFfiArgTypeObject)(x)
    val ffiOut =
      NativeTesting.TESTING_MyNiceTypeEnum_identity(
        ffi_x,
      )

    return downcastFromObject<org.signal.libsignal.internal.MyNiceTypeEnum>(ffiOut)
  }

  public fun TESTING_MyNiceTypeEnum_to_string(x: org.signal.libsignal.internal.MyNiceTypeEnum): String {
    val ffi_x = (org.signal.libsignal.internal.MyNiceTypeEnum::toFfiArgTypeObject)(x)
    val ffiOut =
      NativeTesting.TESTING_MyNiceTypeEnum_to_string(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_MyNiceTypeSimpleEnum_identity(
    x: org.signal.libsignal.internal.MyNiceTypeSimpleEnum,
  ): org.signal.libsignal.internal.MyNiceTypeSimpleEnum {
    val ffi_x = (org.signal.libsignal.internal.MyNiceTypeSimpleEnum::toFfiArgTypeObject)(x)
    val ffiOut =
      NativeTesting.TESTING_MyNiceTypeSimpleEnum_identity(
        ffi_x,
      )

    return downcastFromObject<org.signal.libsignal.internal.MyNiceTypeSimpleEnum>(ffiOut)
  }

  public fun TESTING_MyNiceTypeSimpleEnum_to_string(x: org.signal.libsignal.internal.MyNiceTypeSimpleEnum): String {
    val ffi_x = (org.signal.libsignal.internal.MyNiceTypeSimpleEnum::toFfiArgTypeObject)(x)
    val ffiOut =
      NativeTesting.TESTING_MyNiceTypeSimpleEnum_to_string(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_MyNiceTypeStruct_identity(
    x: org.signal.libsignal.internal.MyNiceTypeStruct,
  ): org.signal.libsignal.internal.MyNiceTypeStruct {
    val ffi_x = (org.signal.libsignal.internal.MyNiceTypeStruct::toFfiArgTypeObject)(x)
    val ffiOut =
      NativeTesting.TESTING_MyNiceTypeStruct_identity(
        ffi_x,
      )

    return downcastFromObject<org.signal.libsignal.internal.MyNiceTypeStruct>(ffiOut)
  }

  public fun TESTING_MyNiceTypeStruct_to_string(x: org.signal.libsignal.internal.MyNiceTypeStruct): String {
    val ffi_x = (org.signal.libsignal.internal.MyNiceTypeStruct::toFfiArgTypeObject)(x)
    val ffiOut =
      NativeTesting.TESTING_MyNiceTypeStruct_to_string(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_MySimpleTestEnum_BridgeVec_identity(
    x: List<org.signal.libsignal.internal.MySimpleTestEnum>,
  ): List<org.signal.libsignal.internal.MySimpleTestEnum> {
    val ffi_x =
      mapBridgeVecArg<Object, org.signal.libsignal.internal.MySimpleTestEnum>({
        (org.signal.libsignal.internal.MySimpleTestEnum::toFfiArgTypeObject)(it)
      })(x)
    val ffiOut =
      NativeTesting.TESTING_MySimpleTestEnum_BridgeVec_identity(
        ffi_x,
      )

    return mapBridgeVecReturn<Object, org.signal.libsignal.internal.MySimpleTestEnum>({
      downcastFromObject<org.signal.libsignal.internal.MySimpleTestEnum>(it)
    })(ffiOut)
  }

  public fun TESTING_MySimpleTestEnum_BridgeVec_to_string(
    x: List<org.signal.libsignal.internal.MySimpleTestEnum>,
  ): String {
    val ffi_x =
      mapBridgeVecArg<Object, org.signal.libsignal.internal.MySimpleTestEnum>({
        (org.signal.libsignal.internal.MySimpleTestEnum::toFfiArgTypeObject)(it)
      })(x)
    val ffiOut =
      NativeTesting.TESTING_MySimpleTestEnum_BridgeVec_to_string(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_MySimpleTestEnum_identity(
    x: org.signal.libsignal.internal.MySimpleTestEnum,
  ): org.signal.libsignal.internal.MySimpleTestEnum {
    val ffi_x = (org.signal.libsignal.internal.MySimpleTestEnum::toFfiArgTypeObject)(x)
    val ffiOut =
      NativeTesting.TESTING_MySimpleTestEnum_identity(
        ffi_x,
      )

    return downcastFromObject<org.signal.libsignal.internal.MySimpleTestEnum>(ffiOut)
  }

  public fun TESTING_MySimpleTestEnum_to_string(x: org.signal.libsignal.internal.MySimpleTestEnum): String {
    val ffi_x = (org.signal.libsignal.internal.MySimpleTestEnum::toFfiArgTypeObject)(x)
    val ffiOut =
      NativeTesting.TESTING_MySimpleTestEnum_to_string(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_MyTestEnum_identity(
    x: org.signal.libsignal.internal.MyTestEnum,
  ): org.signal.libsignal.internal.MyTestEnum {
    val ffi_x = (org.signal.libsignal.internal.MyTestEnum::toFfiArgTypeObject)(x)
    val ffiOut =
      NativeTesting.TESTING_MyTestEnum_identity(
        ffi_x,
      )

    return downcastFromObject<org.signal.libsignal.internal.MyTestEnum>(ffiOut)
  }

  public fun TESTING_MyTestEnum_to_string(x: org.signal.libsignal.internal.MyTestEnum): String {
    val ffi_x = (org.signal.libsignal.internal.MyTestEnum::toFfiArgTypeObject)(x)
    val ffiOut =
      NativeTesting.TESTING_MyTestEnum_to_string(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_MyTestPoint_identity(
    x: org.signal.libsignal.internal.MyTestPoint,
  ): org.signal.libsignal.internal.MyTestPoint {
    val ffi_x = (org.signal.libsignal.internal.MyTestPoint::toFfiArgTypeObject)(x)
    val ffiOut =
      NativeTesting.TESTING_MyTestPoint_identity(
        ffi_x,
      )

    return downcastFromObject<org.signal.libsignal.internal.MyTestPoint>(ffiOut)
  }

  public fun TESTING_MyTestPoint_to_string(x: org.signal.libsignal.internal.MyTestPoint): String {
    val ffi_x = (org.signal.libsignal.internal.MyTestPoint::toFfiArgTypeObject)(x)
    val ffiOut =
      NativeTesting.TESTING_MyTestPoint_to_string(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_MyTestStruct_identity(
    x: org.signal.libsignal.internal.MyTestStruct,
  ): org.signal.libsignal.internal.MyTestStruct {
    val ffi_x = (org.signal.libsignal.internal.MyTestStruct::toFfiArgTypeObject)(x)
    val ffiOut =
      NativeTesting.TESTING_MyTestStruct_identity(
        ffi_x,
      )

    return downcastFromObject<org.signal.libsignal.internal.MyTestStruct>(ffiOut)
  }

  public fun TESTING_MyTestStruct_to_string(x: org.signal.libsignal.internal.MyTestStruct): String {
    val ffi_x = (org.signal.libsignal.internal.MyTestStruct::toFfiArgTypeObject)(x)
    val ffiOut =
      NativeTesting.TESTING_MyTestStruct_to_string(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_ProfileFieldMaxLengths(): List<Pair<org.signal.libsignal.net.ProfileFieldWithMaxLength, Int>> {
    val ffiOut =
      NativeTesting.TESTING_ProfileFieldMaxLengths()

    return mapBridgeVecReturn<Pair<Object, Int>, Pair<org.signal.libsignal.net.ProfileFieldWithMaxLength, Int>>({
      mapPair<Object, Int, org.signal.libsignal.net.ProfileFieldWithMaxLength, Int>({
        downcastFromObject<org.signal.libsignal.net.ProfileFieldWithMaxLength>(it)
      }, { identity(it) })(it)
    })(ffiOut)
  }

  public fun TESTING_RedeemBackupReceiptTests(): List<org.signal.libsignal.net.GrpcTestCase<ByteArray, org.signal.libsignal.internal.RedeemBackupReceiptOut>> {
    val ffiOut =
      NativeTesting.TESTING_RedeemBackupReceiptTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<ByteArray, Object, ByteArray, org.signal.libsignal.internal.RedeemBackupReceiptOut>({
        identity(it)
      }, { downcastFromObject<org.signal.libsignal.internal.RedeemBackupReceiptOut>(it) })(ffiOut)
  }

  public fun TESTING_RedeemDonationReceiptTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.RedeemDonationReceiptArgs, org.signal.libsignal.internal.RedeemDonationReceiptOut>> {
    val ffiOut =
      NativeTesting.TESTING_RedeemDonationReceiptTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Object, org.signal.libsignal.internal.RedeemDonationReceiptArgs, org.signal.libsignal.internal.RedeemDonationReceiptOut>({
        downcastFromObject<org.signal.libsignal.internal.RedeemDonationReceiptArgs>(it)
      }, { downcastFromObject<org.signal.libsignal.internal.RedeemDonationReceiptOut>(it) })(ffiOut)
  }

  public fun TESTING_RemoveDeviceTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.RemoveDeviceArgs, org.signal.libsignal.internal.RemoveDeviceOut>> {
    val ffiOut =
      NativeTesting.TESTING_RemoveDeviceTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Object, org.signal.libsignal.internal.RemoveDeviceArgs, org.signal.libsignal.internal.RemoveDeviceOut>({
        downcastFromObject<org.signal.libsignal.internal.RemoveDeviceArgs>(it)
      }, { downcastFromObject<org.signal.libsignal.internal.RemoveDeviceOut>(it) })(ffiOut)
  }

  public fun TESTING_RemoveMfaKeyTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.RemoveMfaKeyArgs, org.signal.libsignal.internal.RemoveMfaKeyOut>> {
    val ffiOut =
      NativeTesting.TESTING_RemoveMfaKeyTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Object, org.signal.libsignal.internal.RemoveMfaKeyArgs, org.signal.libsignal.internal.RemoveMfaKeyOut>({
        downcastFromObject<org.signal.libsignal.internal.RemoveMfaKeyArgs>(it)
      }, { downcastFromObject<org.signal.libsignal.internal.RemoveMfaKeyOut>(it) })(ffiOut)
  }

  public fun TESTING_ReportMessageTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.ReportMessageArgs, Void?>> {
    val ffiOut =
      NativeTesting.TESTING_ReportMessageTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Void?, org.signal.libsignal.internal.ReportMessageArgs, Void?>({
        downcastFromObject<org.signal.libsignal.internal.ReportMessageArgs>(it)
      }, { identity(it) })(ffiOut)
  }

  public fun TESTING_ReserveUsernameHashTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.ReserveUsernameHashArgs, org.signal.libsignal.internal.ReserveUsernameHashOut>> {
    val ffiOut =
      NativeTesting.TESTING_ReserveUsernameHashTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Object, org.signal.libsignal.internal.ReserveUsernameHashArgs, org.signal.libsignal.internal.ReserveUsernameHashOut>({
        downcastFromObject<org.signal.libsignal.internal.ReserveUsernameHashArgs>(it)
      }, { downcastFromObject<org.signal.libsignal.internal.ReserveUsernameHashOut>(it) })(ffiOut)
  }

  public fun TESTING_ReturnIoError(): Throwable {
    val ffiOut =
      NativeTesting.TESTING_ReturnIoError()

    return identity(ffiOut)
  }

  public fun TESTING_ReturnSomeIoError(present: Boolean): Throwable? {
    val ffi_present = identity(present)
    val ffiOut =
      NativeTesting.TESTING_ReturnSomeIoError(
        ffi_present,
      )

    return ({ x: Throwable? -> x?.let { identity(it) } })(ffiOut)
  }

  public fun TESTING_SendProvisioningMessageTests(): List<org.signal.libsignal.net.GrpcTestCase<Pair<ByteArray, ByteArray>, org.signal.libsignal.internal.SendProvisioningMessageOut>> {
    val ffiOut =
      NativeTesting.TESTING_SendProvisioningMessageTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Pair<ByteArray, ByteArray>, Object, Pair<ByteArray, ByteArray>, org.signal.libsignal.internal.SendProvisioningMessageOut>({
        mapPair<ByteArray, ByteArray, ByteArray, ByteArray>({
          identity(it)
        }, {
          identity(it)
        })(it)
      }, { downcastFromObject<org.signal.libsignal.internal.SendProvisioningMessageOut>(it) })(ffiOut)
  }

  public fun TESTING_SetCapabilitiesTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.SetCapabilitiesArgs, Void?>> {
    val ffiOut =
      NativeTesting.TESTING_SetCapabilitiesTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Void?, org.signal.libsignal.internal.SetCapabilitiesArgs, Void?>({
        downcastFromObject<org.signal.libsignal.internal.SetCapabilitiesArgs>(it)
      }, { identity(it) })(ffiOut)
  }

  public fun TESTING_SetDeviceNameTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.SetDeviceNameArgs, org.signal.libsignal.internal.SetDeviceNameOut>> {
    val ffiOut =
      NativeTesting.TESTING_SetDeviceNameTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Object, org.signal.libsignal.internal.SetDeviceNameArgs, org.signal.libsignal.internal.SetDeviceNameOut>({
        downcastFromObject<org.signal.libsignal.internal.SetDeviceNameArgs>(it)
      }, { downcastFromObject<org.signal.libsignal.internal.SetDeviceNameOut>(it) })(ffiOut)
  }

  public fun TESTING_SetDiscoverableByPhoneNumberTests(): List<org.signal.libsignal.net.GrpcTestCase<Boolean, Void?>> {
    val ffiOut =
      NativeTesting.TESTING_SetDiscoverableByPhoneNumberTests()

    return org.signal.libsignal.net.GrpcTestCase.resultConverter<Boolean, Void?, Boolean, Void?>({
      identity(it)
    }, { identity(it) })(ffiOut)
  }

  public fun TESTING_SetLastResortKemPreKeyTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.SetLastResortKemPreKeyArgs, Void?>> {
    val ffiOut =
      NativeTesting.TESTING_SetLastResortKemPreKeyTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Void?, org.signal.libsignal.internal.SetLastResortKemPreKeyArgs, Void?>({
        downcastFromObject<org.signal.libsignal.internal.SetLastResortKemPreKeyArgs>(it)
      }, { identity(it) })(ffiOut)
  }

  public fun TESTING_SetMfaKeyMetadataTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.SetMfaKeyMetadataArgs, org.signal.libsignal.internal.SetMfaKeyMetadataOut>> {
    val ffiOut =
      NativeTesting.TESTING_SetMfaKeyMetadataTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Object, org.signal.libsignal.internal.SetMfaKeyMetadataArgs, org.signal.libsignal.internal.SetMfaKeyMetadataOut>({
        downcastFromObject<org.signal.libsignal.internal.SetMfaKeyMetadataArgs>(it)
      }, { downcastFromObject<org.signal.libsignal.internal.SetMfaKeyMetadataOut>(it) })(ffiOut)
  }

  public fun TESTING_SetOneTimeEcPreKeysTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.SetOneTimeEcPreKeysArgs, Void?>> {
    val ffiOut =
      NativeTesting.TESTING_SetOneTimeEcPreKeysTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Void?, org.signal.libsignal.internal.SetOneTimeEcPreKeysArgs, Void?>({
        downcastFromObject<org.signal.libsignal.internal.SetOneTimeEcPreKeysArgs>(it)
      }, { identity(it) })(ffiOut)
  }

  public fun TESTING_SetOneTimeKemPreKeysTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.SetOneTimeKemPreKeysArgs, Void?>> {
    val ffiOut =
      NativeTesting.TESTING_SetOneTimeKemPreKeysTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Void?, org.signal.libsignal.internal.SetOneTimeKemPreKeysArgs, Void?>({
        downcastFromObject<org.signal.libsignal.internal.SetOneTimeKemPreKeysArgs>(it)
      }, { identity(it) })(ffiOut)
  }

  public fun TESTING_SetProfileTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.SetProfileArgs, org.signal.libsignal.internal.SetProfileOut>> {
    val ffiOut =
      NativeTesting.TESTING_SetProfileTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Object, org.signal.libsignal.internal.SetProfileArgs, org.signal.libsignal.internal.SetProfileOut>({
        downcastFromObject<org.signal.libsignal.internal.SetProfileArgs>(it)
      }, { downcastFromObject<org.signal.libsignal.internal.SetProfileOut>(it) })(ffiOut)
  }

  public fun TESTING_SetProfileValidationTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.SetProfileArgs, org.signal.libsignal.internal.SetProfileOut>> {
    val ffiOut =
      NativeTesting.TESTING_SetProfileValidationTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Object, org.signal.libsignal.internal.SetProfileArgs, org.signal.libsignal.internal.SetProfileOut>({
        downcastFromObject<org.signal.libsignal.internal.SetProfileArgs>(it)
      }, { downcastFromObject<org.signal.libsignal.internal.SetProfileOut>(it) })(ffiOut)
  }

  public fun TESTING_SetPushTokenFcmTests(): List<org.signal.libsignal.net.GrpcTestCase<String, Void?>> {
    val ffiOut =
      NativeTesting.TESTING_SetPushTokenFcmTests()

    return org.signal.libsignal.net.GrpcTestCase.resultConverter<String, Void?, String, Void?>({
      identity(it)
    }, { identity(it) })(ffiOut)
  }

  public fun TESTING_SetRegistrationLockTests(): List<org.signal.libsignal.net.GrpcTestCase<ByteArray, Void?>> {
    val ffiOut =
      NativeTesting.TESTING_SetRegistrationLockTests()

    return org.signal.libsignal.net.GrpcTestCase.resultConverter<ByteArray, Void?, ByteArray, Void?>({
      identity(it)
    }, { identity(it) })(ffiOut)
  }

  public fun TESTING_SetRegistrationRecoveryPasswordTests(): List<org.signal.libsignal.net.GrpcTestCase<ByteArray, Void?>> {
    val ffiOut =
      NativeTesting.TESTING_SetRegistrationRecoveryPasswordTests()

    return org.signal.libsignal.net.GrpcTestCase.resultConverter<ByteArray, Void?, ByteArray, Void?>({
      identity(it)
    }, { identity(it) })(ffiOut)
  }

  public fun TESTING_SetSignedEcPreKeyTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.SetSignedEcPreKeyArgs, Void?>> {
    val ffiOut =
      NativeTesting.TESTING_SetSignedEcPreKeyTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Void?, org.signal.libsignal.internal.SetSignedEcPreKeyArgs, Void?>({
        downcastFromObject<org.signal.libsignal.internal.SetSignedEcPreKeyArgs>(it)
      }, { identity(it) })(ffiOut)
  }

  public fun TESTING_SetUsernameLinkTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.SetUsernameLinkArgs, org.signal.libsignal.internal.SetUsernameLinkOut>> {
    val ffiOut =
      NativeTesting.TESTING_SetUsernameLinkTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Object, org.signal.libsignal.internal.SetUsernameLinkArgs, org.signal.libsignal.internal.SetUsernameLinkOut>({
        downcastFromObject<org.signal.libsignal.internal.SetUsernameLinkArgs>(it)
      }, { downcastFromObject<org.signal.libsignal.internal.SetUsernameLinkOut>(it) })(ffiOut)
  }

  public fun TESTING_SetZkCredentialKeyTests(): List<org.signal.libsignal.net.GrpcTestCase<Void?, Pair<org.signal.libsignal.zkgroup.ZkCredentialKeyPair, Long>?>> {
    val ffiOut =
      NativeTesting.TESTING_SetZkCredentialKeyTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Void?, Pair<ByteArray, Long>?, Void?, Pair<org.signal.libsignal.zkgroup.ZkCredentialKeyPair, Long>?>({
        identity(it)
      }, {
        (
          { x: Pair<ByteArray, Long>? ->
            x?.let {
              mapPair<ByteArray, Long, org.signal.libsignal.zkgroup.ZkCredentialKeyPair, Long>({
                (
                  { x: ByteArray ->
                    org.signal.libsignal.zkgroup
                      .ZkCredentialKeyPair(x)
                  }
                )(it)
              }, { identity(it) })(it)
            }
          }
        )(it)
      })(ffiOut)
  }

  public fun TESTING_StartMfaVerificationTests(): List<org.signal.libsignal.net.GrpcTestCase<Void?, org.signal.libsignal.internal.StartMfaVerificationOut>> {
    val ffiOut =
      NativeTesting.TESTING_StartMfaVerificationTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Void?, Object, Void?, org.signal.libsignal.internal.StartMfaVerificationOut>({
        identity(it)
      }, { downcastFromObject<org.signal.libsignal.internal.StartMfaVerificationOut>(it) })(ffiOut)
  }

  public fun TESTING_StartWebAuthnRegistrationTests(): List<org.signal.libsignal.net.GrpcTestCase<Void?, org.signal.libsignal.internal.StartWebAuthnRegistrationOut>> {
    val ffiOut =
      NativeTesting.TESTING_StartWebAuthnRegistrationTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Void?, Object, Void?, org.signal.libsignal.internal.StartWebAuthnRegistrationOut>({
        identity(it)
      }, { downcastFromObject<org.signal.libsignal.internal.StartWebAuthnRegistrationOut>(it) })(ffiOut)
  }

  public fun TESTING_SubmitCallQualitySurveyTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.net.CallQualitySurvey, Void?>> {
    val ffiOut =
      NativeTesting.TESTING_SubmitCallQualitySurveyTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Void?, org.signal.libsignal.net.CallQualitySurvey, Void?>({
        downcastFromObject<org.signal.libsignal.net.CallQualitySurvey>(it)
      }, { identity(it) })(ffiOut)
  }

  public fun TESTING_TestStreamChunk_return(): org.signal.libsignal.internal.TestStreamChunk {
    val ffiOut =
      NativeTesting.TESTING_TestStreamChunk_return()

    return downcastFromObject<org.signal.libsignal.internal.TestStreamChunk>(ffiOut)
  }

  public fun TESTING_TestingIntBox_Get(myIntBox: org.signal.libsignal.internal.TestingIntBox): Int {
    val ffi_my_int_box = identity(myIntBox)
    val ffiOut =
      NativeTesting.TESTING_TestingIntBox_Get(
        ffi_my_int_box,
      )

    return identity(ffiOut)
  }

  public fun TESTING_TokioAsyncContext_FutureSuccessBytes(
    asyncCtx: TokioAsyncContext,
    count: Int,
  ): CompletableFuture<ByteArray> {
    val ffi_count = identity(count)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        NativeTesting.TESTING_TokioAsyncContext_FutureSuccessBytes(
          asyncCtxHandle.nativeHandle(),
          ffi_count,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun TESTING_UnauthGetCapabilitiesTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.UnauthGetCapabilitiesArgs, org.signal.libsignal.internal.UnauthGetCapabilitiesOut>> {
    val ffiOut =
      NativeTesting.TESTING_UnauthGetCapabilitiesTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Object, org.signal.libsignal.internal.UnauthGetCapabilitiesArgs, org.signal.libsignal.internal.UnauthGetCapabilitiesOut>({
        downcastFromObject<org.signal.libsignal.internal.UnauthGetCapabilitiesArgs>(it)
      }, { downcastFromObject<org.signal.libsignal.internal.UnauthGetCapabilitiesOut>(it) })(ffiOut)
  }

  public fun TESTING_UnauthGetPreKeysTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.UnauthGetPreKeysArgs, org.signal.libsignal.internal.GetPreKeysOut>> {
    val ffiOut =
      NativeTesting.TESTING_UnauthGetPreKeysTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Object, org.signal.libsignal.internal.UnauthGetPreKeysArgs, org.signal.libsignal.internal.GetPreKeysOut>({
        downcastFromObject<org.signal.libsignal.internal.UnauthGetPreKeysArgs>(it)
      }, { downcastFromObject<org.signal.libsignal.internal.GetPreKeysOut>(it) })(ffiOut)
  }

  public fun TESTING_UnauthGetProfileTests(): List<org.signal.libsignal.net.GrpcTestCase<org.signal.libsignal.internal.UnauthGetProfileArgs, org.signal.libsignal.internal.UnauthGetProfileOut>> {
    val ffiOut =
      NativeTesting.TESTING_UnauthGetProfileTests()

    return org.signal.libsignal.net.GrpcTestCase
      .resultConverter<Object, Object, org.signal.libsignal.internal.UnauthGetProfileArgs, org.signal.libsignal.internal.UnauthGetProfileOut>({
        downcastFromObject<org.signal.libsignal.internal.UnauthGetProfileArgs>(it)
      }, { downcastFromObject<org.signal.libsignal.internal.UnauthGetProfileOut>(it) })(ffiOut)
  }

  public fun TESTING_conversion_BridgeVecData32_identity(x: List<ByteArray>): List<ByteArray> {
    val ffi_x = mapBridgeVecArg<ByteArray, ByteArray>({ identity(it) })(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_BridgeVecData32_identity(
        ffi_x,
      )

    return mapBridgeVecReturn<ByteArray, ByteArray>({ identity(it) })(ffiOut)
  }

  public fun TESTING_conversion_BridgeVecData32_to_string(x: List<ByteArray>): String {
    val ffi_x = mapBridgeVecArg<ByteArray, ByteArray>({ identity(it) })(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_BridgeVecData32_to_string(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_BridgeVecString_identity(x: List<String>): List<String> {
    val ffi_x = mapBridgeVecArg<String, String>({ identity(it) })(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_BridgeVecString_identity(
        ffi_x,
      )

    return mapBridgeVecReturn<String, String>({ identity(it) })(ffiOut)
  }

  public fun TESTING_conversion_BridgeVecString_to_string(x: List<String>): String {
    val ffi_x = mapBridgeVecArg<String, String>({ identity(it) })(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_BridgeVecString_to_string(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_Data32_identity(x: ByteArray): ByteArray {
    val ffi_x = identity(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_Data32_identity(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_Data32_to_string(x: ByteArray): String {
    val ffi_x = identity(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_Data32_to_string(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_Data_VecU8_identity(x: ByteArray): ByteArray {
    val ffi_x = identity(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_Data_VecU8_identity(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_Data_VecU8_to_string(x: ByteArray): String {
    val ffi_x = identity(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_Data_VecU8_to_string(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_Data_identity(x: ByteArray): ByteArray {
    val ffi_x = identity(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_Data_identity(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_Data_to_string(x: ByteArray): String {
    val ffi_x = identity(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_Data_to_string(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_DeviceId_identity(
    x: org.signal.libsignal.protocol.DeviceId,
  ): org.signal.libsignal.protocol.DeviceId {
    val ffi_x = identity(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_DeviceId_identity(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_DeviceId_to_string(x: org.signal.libsignal.protocol.DeviceId): String {
    val ffi_x = identity(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_DeviceId_to_string(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_Float_identity(x: Float): Float {
    val ffi_x = identity(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_Float_identity(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_Float_to_string(x: Float): String {
    val ffi_x = identity(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_Float_to_string(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_MapStringMySimpleTestEnum_identity(
    x: Map<String, org.signal.libsignal.internal.MySimpleTestEnum>,
  ): Map<String, org.signal.libsignal.internal.MySimpleTestEnum> {
    val ffi_x =
      stringMapArgConverter<Object, org.signal.libsignal.internal.MySimpleTestEnum>({
        (org.signal.libsignal.internal.MySimpleTestEnum::toFfiArgTypeObject)(it)
      })(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_MapStringMySimpleTestEnum_identity(
        ffi_x,
      )

    return stringMapReturnConverter<Object, org.signal.libsignal.internal.MySimpleTestEnum>({
      downcastFromObject<org.signal.libsignal.internal.MySimpleTestEnum>(it)
    })(ffiOut)
  }

  public fun TESTING_conversion_MapStringMySimpleTestEnum_to_string(
    x: Map<String, org.signal.libsignal.internal.MySimpleTestEnum>,
  ): String {
    val ffi_x =
      stringMapArgConverter<Object, org.signal.libsignal.internal.MySimpleTestEnum>({
        (org.signal.libsignal.internal.MySimpleTestEnum::toFfiArgTypeObject)(it)
      })(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_MapStringMySimpleTestEnum_to_string(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_MapStringString_identity(x: Map<String, String>): Map<String, String> {
    val ffi_x = stringMapArgConverter<String, String>({ identity(it) })(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_MapStringString_identity(
        ffi_x,
      )

    return stringMapReturnConverter<String, String>({ identity(it) })(ffiOut)
  }

  public fun TESTING_conversion_MapStringString_to_string(x: Map<String, String>): String {
    val ffi_x = stringMapArgConverter<String, String>({ identity(it) })(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_MapStringString_to_string(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_OptionBool_identity(x: Boolean?): Boolean? {
    val ffi_x = identity(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_OptionBool_identity(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_OptionBool_to_string(x: Boolean?): String {
    val ffi_x = identity(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_OptionBool_to_string(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_OptionalBytes_identity(x: ByteArray?): ByteArray? {
    val ffi_x = identity(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_OptionalBytes_identity(
        ffi_x,
      )

    return ({ x: ByteArray? -> x?.let { identity(it) } })(ffiOut)
  }

  public fun TESTING_conversion_OptionalBytes_to_string(x: ByteArray?): String {
    val ffi_x = identity(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_OptionalBytes_to_string(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_OptionalData32_identity(x: ByteArray?): ByteArray? {
    val ffi_x = identity(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_OptionalData32_identity(
        ffi_x,
      )

    return ({ x: ByteArray? -> x?.let { identity(it) } })(ffiOut)
  }

  public fun TESTING_conversion_OptionalData32_to_string(x: ByteArray?): String {
    val ffi_x = identity(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_OptionalData32_to_string(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_OptionalFloat_identity(x: Float?): Float? {
    val ffi_x = identity(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_OptionalFloat_identity(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_OptionalFloat_to_string(x: Float?): String {
    val ffi_x = identity(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_OptionalFloat_to_string(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_OptionalString_identity(x: String?): String? {
    val ffi_x = identity(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_OptionalString_identity(
        ffi_x,
      )

    return ({ x: String? -> x?.let { identity(it) } })(ffiOut)
  }

  public fun TESTING_conversion_OptionalString_to_string(x: String?): String {
    val ffi_x = identity(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_OptionalString_to_string(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_PairStringMySimpleTestEnum_identity(
    x: Pair<String, org.signal.libsignal.internal.MySimpleTestEnum>,
  ): Pair<String, org.signal.libsignal.internal.MySimpleTestEnum> {
    val ffi_x =
      argPairConverter<String, Object, String, org.signal.libsignal.internal.MySimpleTestEnum>({
        identity(it)
      }, { (org.signal.libsignal.internal.MySimpleTestEnum::toFfiArgTypeObject)(it) })(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_PairStringMySimpleTestEnum_identity(
        ffi_x,
      )

    return mapPair<String, Object, String, org.signal.libsignal.internal.MySimpleTestEnum>({
      identity(it)
    }, { downcastFromObject<org.signal.libsignal.internal.MySimpleTestEnum>(it) })(ffiOut)
  }

  public fun TESTING_conversion_PairStringMySimpleTestEnum_to_string(
    x: Pair<String, org.signal.libsignal.internal.MySimpleTestEnum>,
  ): String {
    val ffi_x =
      argPairConverter<String, Object, String, org.signal.libsignal.internal.MySimpleTestEnum>({
        identity(it)
      }, { (org.signal.libsignal.internal.MySimpleTestEnum::toFfiArgTypeObject)(it) })(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_PairStringMySimpleTestEnum_to_string(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_PairStringString_identity(x: Pair<String, String>): Pair<String, String> {
    val ffi_x = argPairConverter<String, String, String, String>({ identity(it) }, { identity(it) })(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_PairStringString_identity(
        ffi_x,
      )

    return mapPair<String, String, String, String>({ identity(it) }, { identity(it) })(ffiOut)
  }

  public fun TESTING_conversion_PairStringString_to_string(x: Pair<String, String>): String {
    val ffi_x = argPairConverter<String, String, String, String>({ identity(it) }, { identity(it) })(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_PairStringString_to_string(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_ServiceId_identity(
    x: org.signal.libsignal.protocol.ServiceId,
  ): org.signal.libsignal.protocol.ServiceId {
    val ffi_x = (org.signal.libsignal.protocol.ServiceId::toServiceIdFixedWidthBinary)(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_ServiceId_identity(
        ffi_x,
      )

    return org.signal.libsignal.protocol.ServiceId
      .parseFromFixedWidthBinary(ffiOut)
  }

  public fun TESTING_conversion_ServiceId_to_string(x: org.signal.libsignal.protocol.ServiceId): String {
    val ffi_x = (org.signal.libsignal.protocol.ServiceId::toServiceIdFixedWidthBinary)(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_ServiceId_to_string(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_Timestamp_identity(x: java.time.Instant): java.time.Instant {
    val ffi_x = (java.time.Instant::toEpochMilli)(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_Timestamp_identity(
        ffi_x,
      )

    return (java.time.Instant::ofEpochMilli)(ffiOut)
  }

  public fun TESTING_conversion_Timestamp_to_string(x: java.time.Instant): String {
    val ffi_x = (java.time.Instant::toEpochMilli)(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_Timestamp_to_string(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_Uuid_identity(x: java.util.UUID): java.util.UUID {
    val ffi_x = identity(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_Uuid_identity(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_Uuid_to_string(x: java.util.UUID): String {
    val ffi_x = identity(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_Uuid_to_string(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_bool_identity(x: Boolean): Boolean {
    val ffi_x = identity(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_bool_identity(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_bool_to_string(x: Boolean): String {
    val ffi_x = identity(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_bool_to_string(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_i32_identity(x: Int): Int {
    val ffi_x = identity(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_i32_identity(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_i32_to_string(x: Int): String {
    val ffi_x = identity(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_i32_to_string(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_string_identity(x: String): String {
    val ffi_x = identity(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_string_identity(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_u16_identity(x: Int): Int {
    val ffi_x = identity(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_u16_identity(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_u16_to_string(x: Int): String {
    val ffi_x = identity(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_u16_to_string(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_u8_identity(x: Int): Int {
    val ffi_x = identity(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_u8_identity(
        ffi_x,
      )

    return identity(ffiOut)
  }

  public fun TESTING_conversion_u8_to_string(x: Int): String {
    val ffi_x = identity(x)
    val ffiOut =
      NativeTesting.TESTING_conversion_u8_to_string(
        ffi_x,
      )

    return identity(ffiOut)
  }
}
