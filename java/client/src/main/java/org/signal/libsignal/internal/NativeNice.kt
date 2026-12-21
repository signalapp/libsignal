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

/*
// org.signal.libsignal.net.AccountDataReport

public data class AccountDataReportInternal(
  public val json: String,
  public val text: String,
)

*/

/*
// org.signal.libsignal.net.AccountEntitlements

public data class AccountEntitlements(
  public val badges: List<org.signal.libsignal.net.BadgeEntitlement>,
  public val backup: org.signal.libsignal.net.BackupEntitlement?,
)

*/

/*
// org.signal.libsignal.net.AuthCheckResult

public sealed class AuthCheckResult {
  public data object Match : AuthCheckResult()

  public data object NoMatch : AuthCheckResult()

  public data object Invalid : AuthCheckResult()
}

*/

/*
// org.signal.libsignal.net.PurchaseProductConfiguration.BackupConfiguration

public data class BackupConfiguration(
  public val levels: Map<Long, org.signal.libsignal.net.PurchaseProductConfiguration.BackupLevelConfiguration>,
  public val freeTierMediaDays: Int,
)

*/

/*
// org.signal.libsignal.net.BackupEntitlement

public data class BackupEntitlement(
  public val level: Long,
  public val expiration: java.time.Instant,
)

*/

/*
// org.signal.libsignal.net.PurchaseProductConfiguration.BackupLevelConfiguration

public data class BackupLevelConfiguration(
  public val storageAllowanceBytes: Long,
  public val playProductId: String,
  public val mediaTtlDays: Int,
)

*/

/*
// org.signal.libsignal.net.Badge

public data class Badge(
  public val id: String,
  public val category: String,
  public val name: String,
  public val description: String,
  public val sprites6: List<String>,
  public val svg: String,
  public val svgs: List<org.signal.libsignal.net.BadgeSvg>,
)

*/

/*
// org.signal.libsignal.net.BadgeEntitlement

public data class BadgeEntitlement(
  public val badgeId: String,
  public val expiration: java.time.Instant,
  public val visible: Boolean,
)

*/

/*
// org.signal.libsignal.net.PurchaseProductConfiguration.BadgeLevelConfiguration

public data class BadgeLevelConfiguration(
  public val badgeId: String,
  public val badgeDurationSeconds: Int?,
)

*/

/*
// org.signal.libsignal.net.BadgeSvg

public data class BadgeSvg(
  public val light: String,
  public val dark: String,
)

*/

/*
// org.signal.libsignal.net.BadgeVisibility

public sealed class BadgeVisibility {
  public data object DoNotSet : BadgeVisibility()

  public data object SetVisible : BadgeVisibility()

  public data object SetPrimary : BadgeVisibility()
}

*/

public data class BridgeAccountIdentity(
  public val aci: org.signal.libsignal.protocol.ServiceId.Aci,
  public val pni: org.signal.libsignal.protocol.ServiceId.Pni?,
  public val e164: String?,
  public val usernameHash: ByteArray?,
  public val usernameLinkHandle: java.util.UUID?,
)

public sealed class BridgeChallengeAnswer {
  public data class Push(
    public val _0: String,
  ) : BridgeChallengeAnswer()

  public data class Captcha(
    public val _0: String,
  ) : BridgeChallengeAnswer()
}

public data class BridgeCheckIdentityKeysInput(
  public val target: org.signal.libsignal.protocol.ServiceId,
  public val identityKey: org.signal.libsignal.protocol.IdentityKey,
)

public data class BridgeCheckIdentityKeysItem(
  public val target: org.signal.libsignal.protocol.ServiceId,
  public val outcome: Any?,
)

public data class BridgeConfirmedMfaKey(
  public val id: Int,
  public val metadata: org.signal.libsignal.internal.BridgeConfirmedMfaKeyMetadata,
  public val kind: org.signal.libsignal.internal.BridgeMfaKeyKind,
)

public sealed class BridgeConfirmedMfaKeyMetadata {
  public data class Metadata(
    public val _0: org.signal.libsignal.internal.BridgeMfaMetadata,
  ) : BridgeConfirmedMfaKeyMetadata()

  public data object Unreadable : BridgeConfirmedMfaKeyMetadata()
}

/*
// org.signal.libsignal.net.CopyBackupMediaItem

public data class BridgeCopyBackupMediaItem(
  public val sourceAttachmentCdn: Int,
  public val sourceKey: String,
  public val objectLength: Long,
  public val mediaId: ByteArray,
  public val encryptionKey: ByteArray,
)

*/

public data class BridgeCopyBackupMediaOutcome(
  public val mediaId: ByteArray,
  public val result: org.signal.libsignal.internal.BridgeCopyBackupMediaResult,
)

public sealed class BridgeCopyBackupMediaResult {
  public data class Success(
    public val cdn: Int,
  ) : BridgeCopyBackupMediaResult()

  public data object SourceNotFound : BridgeCopyBackupMediaResult()

  public data object WrongSourceLength : BridgeCopyBackupMediaResult()

  public data object OutOfSpace : BridgeCopyBackupMediaResult()
}

public data class BridgeDecryptedProvisionEnvelope(
  public val provisionMessage: ByteArray,
  public val linkingSecretsBlob: ByteArray,
)

/*
// org.signal.libsignal.net.DeleteBackupMediaItem

public data class BridgeDeleteBackupMediaItem(
  public val mediaId: ByteArray,
  public val cdn: Int,
)

*/

public data class BridgeEncryptedProvisionMessage(
  public val envelope: ByteArray,
  public val linkingSecretsBlob: ByteArray,
)

/*
// org.signal.libsignal.net.MediaBackupInfo

public data class BridgeMediaBackupInfo(
  public val backupDir: String,
  public val mediaDir: String,
  public val usedSpace: Long,
)

*/

/*
// org.signal.libsignal.net.MessageBackupInfo

public data class BridgeMessageBackupInfo(
  public val backupDir: String,
  public val cdn: Int,
  public val backupName: String,
)

*/

public sealed class BridgeMfaKeyKind {
  public data object Totp : BridgeMfaKeyKind()

  public data object WebAuthn : BridgeMfaKeyKind()

  public data object Unknown : BridgeMfaKeyKind()
}

public data class BridgeMfaMetadata(
  public val name: String,
  public val createdAt: java.time.Instant,
)

/*
// org.signal.libsignal.net.MfaVerificationCredential

public sealed class BridgeMfaVerificationCredential {
  public data class Totp(
    public val password: Int,
  ) : BridgeMfaVerificationCredential()

  public data class WebAuthn(
    public val json: String,
  ) : BridgeMfaVerificationCredential()
}

*/

public data class BridgePendingTotpKey(
  public val key: ByteArray,
  public val parameters: org.signal.libsignal.internal.BridgeTotpParameters,
)

/*
// org.signal.libsignal.net.PreKeyCounts

public data class BridgePreKeyCounts(
  public val aciEcPreKeyCount: Int,
  public val aciKemPreKeyCount: Int,
  public val pniEcPreKeyCount: Int,
  public val pniKemPreKeyCount: Int,
)

*/

public data class BridgeTotpParameters(
  public val algorithm: String,
  public val passwordLength: Int,
  public val timeStepSeconds: Int,
)

/*
// org.signal.libsignal.net.WebAuthnAuthenticationParameters

public data class BridgeWebAuthnAuthenticationParameters(
  public val challenge: ByteArray,
  public val timeoutSeconds: Int,
  public val allowedCredentialIds: List<ByteArray>,
)

*/

public data class BridgeWebAuthnCreateParameters(
  public val userHandle: ByteArray,
  public val allowedAlgorithms: List<Int>,
  public val excludeCredentialIds: List<ByteArray>,
)

/*
// org.signal.libsignal.net.CallQualitySurvey

public data class CallQualitySurveyInternal(
  public val userSatisfied: Boolean,
  public val callQualityIssues: List<String>,
  public val additionalIssuesDescription: String?,
  public val debugLogUrl: String?,
  public val startTimestamp: java.time.Instant,
  public val endTimestamp: java.time.Instant,
  public val callType: String,
  public val success: Boolean,
  public val callEndReason: String,
  public val connectionRttMedian: Float?,
  public val audioRttMedian: Float?,
  public val videoRttMedian: Float?,
  public val audioRecvJitterMedian: Float?,
  public val videoRecvJitterMedian: Float?,
  public val audioSendJitterMedian: Float?,
  public val videoSendJitterMedian: Float?,
  public val audioRecvPacketLossFraction: Float?,
  public val videoRecvPacketLossFraction: Float?,
  public val audioSendPacketLossFraction: Float?,
  public val videoSendPacketLossFraction: Float?,
  public val callTelemetry: ByteArray?,
  public val callIdHash: ByteArray?,
)

*/

/*
// org.signal.libsignal.net.ChargeFailure

public data class ChargeFailure(
  public val processor: org.signal.libsignal.net.PaymentProvider,
  public val code: String,
  public val message: String,
  public val outcomeNetworkStatus: String?,
  public val outcomeReason: String?,
  public val outcomeType: String?,
)

*/

public data class CheckIdentityKeysNextChunk(
  public val chunk: List<org.signal.libsignal.internal.BridgeCheckIdentityKeysItem>,
  public val termination: Any?,
)

public data class CopyBackupMediaNextChunk(
  public val chunk: List<org.signal.libsignal.internal.BridgeCopyBackupMediaOutcome>,
  public val termination: Any?,
)

/*
// org.signal.libsignal.net.PurchaseProductConfiguration.CurrencyConfiguration

public data class CurrencyConfiguration(
  public val minimum: Long,
  public val oneTimeDonationAmounts: Map<Long, LongArray>,
  public val subscriptionAmounts: Map<Long, Long>,
  public val backupSubscriptionAmounts: Map<Long, Long>,
  public val supportedPaymentMethods: List<org.signal.libsignal.net.PaymentMethod>,
)

*/

public data class CurrencyConversionsInternal(
  public val timestampMs: java.time.Instant,
  public val currencies: List<org.signal.libsignal.internal.CurrencyInternal>,
)

public data class CurrencyInternal(
  public val base: String,
  public val conversions: List<Pair<String, String>>,
)

public data class DeleteBackupMediaNextChunk(
  public val chunk: List<org.signal.libsignal.net.DeleteBackupMediaItem>,
  public val termination: Any?,
)

public sealed class DeviceCapabilityInternal {
  public data object Storage : DeviceCapabilityInternal()

  public data object Transfer : DeviceCapabilityInternal()

  public data object AttachmentBackfill : DeviceCapabilityInternal()

  public data object SparsePostQuantumRatchet : DeviceCapabilityInternal()

  public data object UsernameChangeSyncMessage : DeviceCapabilityInternal()

  public data object OptionalPhoneNumber : DeviceCapabilityInternal()

  public data object ReplyPrivately : DeviceCapabilityInternal()

  public data object ContactDelete : DeviceCapabilityInternal()

  public data object AdminRemoveAndDelete : DeviceCapabilityInternal()
}

/*
// org.signal.libsignal.net.FetchedProfile

public data class FetchedProfile(
  public val profile: org.signal.libsignal.net.Profile,
  public val etag: ByteArray?,
  public val v2DataHash: ByteArray?,
  public val identityKey: org.signal.libsignal.protocol.IdentityKey,
  public val unidentifiedAccessKeyFingerprint: ByteArray?,
  public val unrestrictedUnidentifiedAccess: Boolean,
)

*/

/*
// org.signal.libsignal.net.GetStickerUploadFormsResponse

public data class GetStickerUploadFormsResponse(
  public val packId: String,
  public val manifestUploadForm: org.signal.libsignal.net.S3UploadForm,
  public val stickerUploadForms: List<org.signal.libsignal.net.S3UploadForm>,
)

*/

/*
// org.signal.libsignal.net.LinkedDevice

public data class LinkedDeviceInternal(
  public val id: org.signal.libsignal.protocol.DeviceId,
  public val encryptedName: ByteArray,
  public val lastSeen: java.time.Instant,
  public val registrationId: Int,
  public val createdAtCiphertext: ByteArray,
)

*/

/*
// org.signal.libsignal.net.ListBackupMediaResponse.Item

public data class ListMediaItem(
  public val cdn: Int,
  public val mediaId: ByteArray,
  public val objectLength: Long,
)

*/

/*
// org.signal.libsignal.net.ListBackupMediaResponse

public data class ListMediaResponse(
  public val items: List<org.signal.libsignal.net.ListBackupMediaResponse.Item>,
  public val backupDir: String,
  public val mediaDir: String,
  public val cursor: String?,
)

*/

/*
// org.signal.libsignal.net.PurchaseProductConfiguration.LoginConfiguration

public data class LoginConfiguration(
  public val level: Long,
  public val playProductId: String,
  public val playOptionId: String,
  public val appStoreProductId: String,
)

*/

/*
// org.signal.libsignal.net.LoginReceiptLevel

public sealed class LoginReceiptLevel {
  public data object Normal : LoginReceiptLevel()

  public data object Sandbox : LoginReceiptLevel()
}

*/

/*
// org.signal.libsignal.net.OneTimeBoostLevel

public sealed class OneTimeBoostLevel {
  public data object OneTime : OneTimeBoostLevel()

  public data object GiftDonation : OneTimeBoostLevel()
}

*/

/*
// org.signal.libsignal.net.PaymentMethod

public sealed class PaymentMethodInternal {
  public data object Card : PaymentMethodInternal()

  public data object SepaDebit : PaymentMethodInternal()

  public data object Ideal : PaymentMethodInternal()

  public data object PayPal : PaymentMethodInternal()

  public data object GooglePlayBilling : PaymentMethodInternal()

  public data object AppleAppStore : PaymentMethodInternal()
}

*/

/*
// org.signal.libsignal.net.PaymentProvider

public sealed class PaymentProviderInternal {
  public data object GooglePlayBilling : PaymentProviderInternal()

  public data object AppleAppStore : PaymentProviderInternal()

  public data object Stripe : PaymentProviderInternal()

  public data object Braintree : PaymentProviderInternal()
}

*/

/*
// org.signal.libsignal.net.Profile

public data class Profile(
  public val givenName: String,
  public val familyName: String,
  public val about: String,
  public val aboutEmoji: String,
  public val avatar: String?,
  public val phoneNumberSharing: Boolean?,
  public val paymentAddress: ByteArray?,
  public val badgeIds: List<String>,
)

*/

/*
// org.signal.libsignal.net.ProfileFieldWithMaxLength

public sealed class ProfileFieldWithMaxLength {
  public data object GivenName : ProfileFieldWithMaxLength()

  public data object FamilyName : ProfileFieldWithMaxLength()

  public data object About : ProfileFieldWithMaxLength()

  public data object AboutEmoji : ProfileFieldWithMaxLength()

  public data object Avatar : ProfileFieldWithMaxLength()

  public data object PaymentAddress : ProfileFieldWithMaxLength()
}

*/

/*
// org.signal.libsignal.net.ProfileValidationError

public sealed class ProfileValidationErrorInternal {
  public data class FieldTooLong(
    public val field: org.signal.libsignal.net.ProfileFieldWithMaxLength,
    public val len: Int,
    public val maxLen: Int,
  ) : ProfileValidationErrorInternal()

  public data object AvatarUrlInvalid : ProfileValidationErrorInternal()
}

*/

/*
// org.signal.libsignal.provisioning.v2.ProvisioningQrCodeContents

public data class ProvisioningQrCodeContents(
  public val address: ByteArray,
  public val publicKeyHash: ByteArray,
  public val psk: ByteArray,
)

*/

/*
// org.signal.libsignal.net.PurchaseProductConfiguration

public data class PurchaseProductConfiguration(
  public val currencies: Map<String, org.signal.libsignal.net.PurchaseProductConfiguration.CurrencyConfiguration>,
  public val badgeLevels: Map<Long, org.signal.libsignal.net.PurchaseProductConfiguration.BadgeLevelConfiguration>,
  public val backup: org.signal.libsignal.net.PurchaseProductConfiguration.BackupConfiguration,
  public val sepaMaximumEuros: Long,
  public val login: org.signal.libsignal.net.PurchaseProductConfiguration.LoginConfiguration,
)

*/

/*
// org.signal.libsignal.net.S3UploadForm

public data class S3UploadFormInternal(
  public val key: String,
  public val credential: String,
  public val acl: String,
  public val algorithm: String,
  public val date: String,
  public val policy: String,
  public val signature: String,
)

*/

/*
// org.signal.libsignal.net.SenderCertificates

public data class SenderCertificatesInternal(
  public val withE164: org.signal.libsignal.metadata.certificate.SenderCertificate?,
  public val withoutE164: org.signal.libsignal.metadata.certificate.SenderCertificate,
)

*/

/*
// org.signal.libsignal.net.StartMfaVerificationResponse

public data class StartMfaVerificationResponse(
  public val hasTotp: Boolean,
  public val webauthnParams: org.signal.libsignal.net.WebAuthnAuthenticationParameters?,
)

*/

/*
// org.signal.libsignal.net.StripePaymentMethod

public sealed class StripePaymentMethod {
  public data object Card : StripePaymentMethod()

  public data object SepaDebit : StripePaymentMethod()

  public data object Ideal : StripePaymentMethod()
}

*/

/*
// org.signal.libsignal.net.TaggedBadges

public data class TaggedBadges(
  public val badges: Map<String, org.signal.libsignal.net.Badge>,
  public val etag: ByteArray,
)

*/

public sealed class UnauthProfileAuthorization {
  public data class AccessKey(
    public val _0: ByteArray,
  ) : UnauthProfileAuthorization()

  public data class GroupSend(
    public val _0: org.signal.libsignal.zkgroup.groupsend.GroupSendFullToken,
  ) : UnauthProfileAuthorization()
}

public sealed class UserBasedAuthorizationInternal {
  public data class AccessKey(
    public val _0: ByteArray,
  ) : UserBasedAuthorizationInternal()

  public data class GroupSend(
    public val _0: org.signal.libsignal.zkgroup.groupsend.GroupSendFullToken,
  ) : UserBasedAuthorizationInternal()

  public data object UnrestrictedUnauthenticatedAccess : UserBasedAuthorizationInternal()
}

public object AccountDataReportInternal_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    json: Any?,
    text: Any?,
  ): Any? =
    org.signal.libsignal.net.AccountDataReport(
      json =
        identity(json as String),
      text =
        identity(text as String),
    )
}

public object AccountEntitlements_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    badges: Any?,
    backup: Any?,
  ): Any? =
    org.signal.libsignal.net.AccountEntitlements(
      badges =
        mapBridgeVecReturn<Object, org.signal.libsignal.net.BadgeEntitlement>({
          downcastFromObject<org.signal.libsignal.net.BadgeEntitlement>(it)
        })(badges as Array<*>),
      backup =
        (
          { x: Object? ->
            x?.let { downcastFromObject<org.signal.libsignal.net.BackupEntitlement>(it) }
          }
        )(backup as Object?),
    )
}

public object AuthCheckResult_Match_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = org.signal.libsignal.net.AuthCheckResult.Match
}

public object AuthCheckResult_NoMatch_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = org.signal.libsignal.net.AuthCheckResult.NoMatch
}

public object AuthCheckResult_Invalid_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = org.signal.libsignal.net.AuthCheckResult.Invalid
}

public object BackupConfiguration_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    levels: Any?,
    free_tier_media_days: Any?,
  ): Any? =
    org.signal.libsignal.net.PurchaseProductConfiguration.BackupConfiguration(
      levels =
        longMapReturnConverter<Object, org.signal.libsignal.net.PurchaseProductConfiguration.BackupLevelConfiguration>({
          downcastFromObject<org.signal.libsignal.net.PurchaseProductConfiguration.BackupLevelConfiguration>(
            it,
          )
        })(levels as Array<*>),
      freeTierMediaDays =
        identity(free_tier_media_days as Int),
    )
}

public object BackupEntitlement_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    level: Any?,
    expiration: Any?,
  ): Any? =
    org.signal.libsignal.net.BackupEntitlement(
      level =
        identity(level as Long),
      expiration =
        (java.time.Instant::ofEpochMilli)(expiration as Long),
    )
}

public object BackupLevelConfiguration_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    storage_allowance_bytes: Any?,
    play_product_id: Any?,
    media_ttl_days: Any?,
  ): Any? =
    org.signal.libsignal.net.PurchaseProductConfiguration.BackupLevelConfiguration(
      storageAllowanceBytes =
        identity(storage_allowance_bytes as Long),
      playProductId =
        identity(play_product_id as String),
      mediaTtlDays =
        identity(media_ttl_days as Int),
    )
}

public object Badge_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    id: Any?,
    category: Any?,
    name: Any?,
    description: Any?,
    sprites6: Any?,
    svg: Any?,
    svgs: Any?,
  ): Any? =
    org.signal.libsignal.net.Badge(
      id =
        identity(id as String),
      category =
        identity(category as String),
      name =
        identity(name as String),
      description =
        identity(description as String),
      sprites6 =
        mapBridgeVecReturn<String, String>({ identity(it) })(sprites6 as Array<*>),
      svg =
        identity(svg as String),
      svgs =
        mapBridgeVecReturn<Object, org.signal.libsignal.net.BadgeSvg>({
          downcastFromObject<org.signal.libsignal.net.BadgeSvg>(it)
        })(svgs as Array<*>),
    )
}

public object BadgeEntitlement_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    badge_id: Any?,
    expiration: Any?,
    visible: Any?,
  ): Any? =
    org.signal.libsignal.net.BadgeEntitlement(
      badgeId =
        identity(badge_id as String),
      expiration =
        (java.time.Instant::ofEpochMilli)(expiration as Long),
      visible =
        identity(visible as Boolean),
    )
}

public object BadgeLevelConfiguration_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    badge_id: Any?,
    badge_duration_seconds: Any?,
  ): Any? =
    org.signal.libsignal.net.PurchaseProductConfiguration.BadgeLevelConfiguration(
      badgeId =
        identity(badge_id as String),
      badgeDurationSeconds =
        ({ x: Int -> if (x < 0) null else x })(badge_duration_seconds as Int),
    )
}

public object BadgeSvg_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    light: Any?,
    dark: Any?,
  ): Any? =
    org.signal.libsignal.net.BadgeSvg(
      light =
        identity(light as String),
      dark =
        identity(dark as String),
    )
}

public object BridgeAccountIdentity_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    aci: Any?,
    pni: Any?,
    e164: Any?,
    username_hash: Any?,
    username_link_handle: Any?,
  ): Any? =
    BridgeAccountIdentity(
      aci =
        org.signal.libsignal.protocol.ServiceId.Aci
          .parseFromFixedWidthBinary(aci as ByteArray),
      pni =
        (
          { x: ByteArray? ->
            x?.let {
              org.signal.libsignal.protocol.ServiceId.Pni
                .parseFromFixedWidthBinary(it)
            }
          }
        )(pni as ByteArray?),
      e164 =
        ({ x: String? -> x?.let { identity(it) } })(e164 as String?),
      usernameHash =
        ({ x: ByteArray? -> x?.let { identity(it) } })(username_hash as ByteArray?),
      usernameLinkHandle =
        ({ x: java.util.UUID? -> x?.let { identity(it) } })(username_link_handle as java.util.UUID?),
    )
}

public object BridgeCheckIdentityKeysItem_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    target: Any?,
    outcome: Any?,
  ): Any? =
    BridgeCheckIdentityKeysItem(
      target =
        org.signal.libsignal.protocol.ServiceId
          .parseFromFixedWidthBinary(target as ByteArray),
      outcome =
        (org.signal.libsignal.net.CheckIdentityKeysOutcome::caseFromFfi)(outcome as Long),
    )
}

public object BridgeConfirmedMfaKey_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    id: Any?,
    metadata: Any?,
    kind: Any?,
  ): Any? =
    BridgeConfirmedMfaKey(
      id =
        identity(id as Int),
      metadata =
        downcastFromObject<org.signal.libsignal.internal.BridgeConfirmedMfaKeyMetadata>(metadata as Object),
      kind =
        downcastFromObject<org.signal.libsignal.internal.BridgeMfaKeyKind>(kind as Object),
    )
}

public object BridgeConfirmedMfaKeyMetadata_Metadata_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(_0: Any?): Any? =
    BridgeConfirmedMfaKeyMetadata.Metadata(
      _0 =
        downcastFromObject<org.signal.libsignal.internal.BridgeMfaMetadata>(_0 as Object),
    )
}

public object BridgeConfirmedMfaKeyMetadata_Unreadable_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = BridgeConfirmedMfaKeyMetadata.Unreadable
}

public object BridgeCopyBackupMediaOutcome_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    media_id: Any?,
    result: Any?,
  ): Any? =
    BridgeCopyBackupMediaOutcome(
      mediaId =
        identity(media_id as ByteArray),
      result =
        downcastFromObject<org.signal.libsignal.internal.BridgeCopyBackupMediaResult>(result as Object),
    )
}

public object BridgeCopyBackupMediaResult_Success_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(cdn: Any?): Any? =
    BridgeCopyBackupMediaResult.Success(
      cdn =
        identity(cdn as Int),
    )
}

public object BridgeCopyBackupMediaResult_SourceNotFound_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = BridgeCopyBackupMediaResult.SourceNotFound
}

public object BridgeCopyBackupMediaResult_WrongSourceLength_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = BridgeCopyBackupMediaResult.WrongSourceLength
}

public object BridgeCopyBackupMediaResult_OutOfSpace_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = BridgeCopyBackupMediaResult.OutOfSpace
}

public object BridgeDecryptedProvisionEnvelope_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    provision_message: Any?,
    linking_secrets_blob: Any?,
  ): Any? =
    BridgeDecryptedProvisionEnvelope(
      provisionMessage =
        identity(provision_message as ByteArray),
      linkingSecretsBlob =
        identity(linking_secrets_blob as ByteArray),
    )
}

public object BridgeDeleteBackupMediaItem_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    media_id: Any?,
    cdn: Any?,
  ): Any? =
    org.signal.libsignal.net.DeleteBackupMediaItem(
      mediaId =
        identity(media_id as ByteArray),
      cdn =
        identity(cdn as Int),
    )
}

public object BridgeEncryptedProvisionMessage_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    envelope: Any?,
    linking_secrets_blob: Any?,
  ): Any? =
    BridgeEncryptedProvisionMessage(
      envelope =
        identity(envelope as ByteArray),
      linkingSecretsBlob =
        identity(linking_secrets_blob as ByteArray),
    )
}

public object BridgeMediaBackupInfo_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    backup_dir: Any?,
    media_dir: Any?,
    used_space: Any?,
  ): Any? =
    org.signal.libsignal.net.MediaBackupInfo(
      backupDir =
        identity(backup_dir as String),
      mediaDir =
        identity(media_dir as String),
      usedSpace =
        identity(used_space as Long),
    )
}

public object BridgeMessageBackupInfo_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    backup_dir: Any?,
    cdn: Any?,
    backup_name: Any?,
  ): Any? =
    org.signal.libsignal.net.MessageBackupInfo(
      backupDir =
        identity(backup_dir as String),
      cdn =
        identity(cdn as Int),
      backupName =
        identity(backup_name as String),
    )
}

public object BridgeMfaKeyKind_Totp_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = BridgeMfaKeyKind.Totp
}

public object BridgeMfaKeyKind_WebAuthn_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = BridgeMfaKeyKind.WebAuthn
}

public object BridgeMfaKeyKind_Unknown_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = BridgeMfaKeyKind.Unknown
}

public object BridgeMfaMetadata_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    name: Any?,
    created_at: Any?,
  ): Any? =
    BridgeMfaMetadata(
      name =
        identity(name as String),
      createdAt =
        (java.time.Instant::ofEpochMilli)(created_at as Long),
    )
}

public object BridgePendingTotpKey_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    key: Any?,
    parameters: Any?,
  ): Any? =
    BridgePendingTotpKey(
      key =
        identity(key as ByteArray),
      parameters =
        downcastFromObject<org.signal.libsignal.internal.BridgeTotpParameters>(parameters as Object),
    )
}

public object BridgePreKeyCounts_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    aci_ec_pre_key_count: Any?,
    aci_kem_pre_key_count: Any?,
    pni_ec_pre_key_count: Any?,
    pni_kem_pre_key_count: Any?,
  ): Any? =
    org.signal.libsignal.net.PreKeyCounts(
      aciEcPreKeyCount =
        identity(aci_ec_pre_key_count as Int),
      aciKemPreKeyCount =
        identity(aci_kem_pre_key_count as Int),
      pniEcPreKeyCount =
        identity(pni_ec_pre_key_count as Int),
      pniKemPreKeyCount =
        identity(pni_kem_pre_key_count as Int),
    )
}

public object BridgeTotpParameters_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    algorithm: Any?,
    password_length: Any?,
    time_step_seconds: Any?,
  ): Any? =
    BridgeTotpParameters(
      algorithm =
        identity(algorithm as String),
      passwordLength =
        identity(password_length as Int),
      timeStepSeconds =
        identity(time_step_seconds as Int),
    )
}

public object BridgeWebAuthnAuthenticationParameters_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    challenge: Any?,
    timeout_seconds: Any?,
    allowed_credential_ids: Any?,
  ): Any? =
    org.signal.libsignal.net.WebAuthnAuthenticationParameters(
      challenge =
        identity(challenge as ByteArray),
      timeoutSeconds =
        identity(timeout_seconds as Int),
      allowedCredentialIds =
        mapBridgeVecReturn<ByteArray, ByteArray>({ identity(it) })(allowed_credential_ids as Array<*>),
    )
}

public object BridgeWebAuthnCreateParameters_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    user_handle: Any?,
    allowed_algorithms: Any?,
    exclude_credential_ids: Any?,
  ): Any? =
    BridgeWebAuthnCreateParameters(
      userHandle =
        identity(user_handle as ByteArray),
      allowedAlgorithms =
        mapBridgeVecReturn<Int, Int>({ identity(it) })(allowed_algorithms as Array<*>),
      excludeCredentialIds =
        mapBridgeVecReturn<ByteArray, ByteArray>({ identity(it) })(exclude_credential_ids as Array<*>),
    )
}

public object ChargeFailure_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    processor: Any?,
    code: Any?,
    message: Any?,
    outcome_network_status: Any?,
    outcome_reason: Any?,
    outcome_type: Any?,
  ): Any? =
    org.signal.libsignal.net.ChargeFailure(
      processor =
        downcastFromObject<org.signal.libsignal.net.PaymentProvider>(processor as Object),
      code =
        identity(code as String),
      message =
        identity(message as String),
      outcomeNetworkStatus =
        ({ x: String? -> x?.let { identity(it) } })(outcome_network_status as String?),
      outcomeReason =
        ({ x: String? -> x?.let { identity(it) } })(outcome_reason as String?),
      outcomeType =
        ({ x: String? -> x?.let { identity(it) } })(outcome_type as String?),
    )
}

public object CheckIdentityKeysNextChunk_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    chunk: Any?,
    termination: Any?,
  ): Any? =
    CheckIdentityKeysNextChunk(
      chunk =
        mapBridgeVecReturn<Object, org.signal.libsignal.internal.BridgeCheckIdentityKeysItem>({
          downcastFromObject<org.signal.libsignal.internal.BridgeCheckIdentityKeysItem>(it)
        })(chunk as Array<*>),
      termination =
        identity(termination as Object?),
    )
}

public object CopyBackupMediaNextChunk_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    chunk: Any?,
    termination: Any?,
  ): Any? =
    CopyBackupMediaNextChunk(
      chunk =
        mapBridgeVecReturn<Object, org.signal.libsignal.internal.BridgeCopyBackupMediaOutcome>({
          downcastFromObject<org.signal.libsignal.internal.BridgeCopyBackupMediaOutcome>(it)
        })(chunk as Array<*>),
      termination =
        identity(termination as Object?),
    )
}

public object CurrencyConfiguration_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    minimum: Any?,
    one_time_donation_amounts: Any?,
    subscription_amounts: Any?,
    backup_subscription_amounts: Any?,
    supported_payment_methods: Any?,
  ): Any? =
    org.signal.libsignal.net.PurchaseProductConfiguration.CurrencyConfiguration(
      minimum =
        identity(minimum as Long),
      oneTimeDonationAmounts =
        longMapReturnConverter<LongArray, LongArray>(
          { identity(it) },
        )(one_time_donation_amounts as Array<*>),
      subscriptionAmounts =
        longMapReturnConverter<Long, Long>({ identity(it) })(subscription_amounts as Array<*>),
      backupSubscriptionAmounts =
        longMapReturnConverter<Long, Long>({ identity(it) })(backup_subscription_amounts as Array<*>),
      supportedPaymentMethods =
        mapBridgeVecReturn<Object, org.signal.libsignal.net.PaymentMethod>({
          downcastFromObject<org.signal.libsignal.net.PaymentMethod>(it)
        })(supported_payment_methods as Array<*>),
    )
}

public object CurrencyConversionsInternal_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    timestamp_ms: Any?,
    currencies: Any?,
  ): Any? =
    CurrencyConversionsInternal(
      timestampMs =
        (java.time.Instant::ofEpochMilli)(timestamp_ms as Long),
      currencies =
        mapBridgeVecReturn<Object, org.signal.libsignal.internal.CurrencyInternal>({
          downcastFromObject<org.signal.libsignal.internal.CurrencyInternal>(it)
        })(currencies as Array<*>),
    )
}

public object CurrencyInternal_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    base: Any?,
    conversions: Any?,
  ): Any? =
    CurrencyInternal(
      base =
        identity(base as String),
      conversions =
        mapBridgeVecReturn<Pair<String, String>, Pair<String, String>>({
          mapPair<String, String, String, String>({ identity(it) }, { identity(it) })(it)
        })(conversions as Array<*>),
    )
}

public object DeleteBackupMediaNextChunk_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    chunk: Any?,
    termination: Any?,
  ): Any? =
    DeleteBackupMediaNextChunk(
      chunk =
        mapBridgeVecReturn<Object, org.signal.libsignal.net.DeleteBackupMediaItem>({
          downcastFromObject<org.signal.libsignal.net.DeleteBackupMediaItem>(it)
        })(chunk as Array<*>),
      termination =
        identity(termination as Object?),
    )
}

public object DeviceCapabilityInternal_Storage_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = DeviceCapabilityInternal.Storage
}

public object DeviceCapabilityInternal_Transfer_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = DeviceCapabilityInternal.Transfer
}

public object DeviceCapabilityInternal_AttachmentBackfill_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = DeviceCapabilityInternal.AttachmentBackfill
}

public object DeviceCapabilityInternal_SparsePostQuantumRatchet_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = DeviceCapabilityInternal.SparsePostQuantumRatchet
}

public object DeviceCapabilityInternal_UsernameChangeSyncMessage_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = DeviceCapabilityInternal.UsernameChangeSyncMessage
}

public object DeviceCapabilityInternal_OptionalPhoneNumber_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = DeviceCapabilityInternal.OptionalPhoneNumber
}

public object DeviceCapabilityInternal_ReplyPrivately_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = DeviceCapabilityInternal.ReplyPrivately
}

public object DeviceCapabilityInternal_ContactDelete_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = DeviceCapabilityInternal.ContactDelete
}

public object DeviceCapabilityInternal_AdminRemoveAndDelete_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = DeviceCapabilityInternal.AdminRemoveAndDelete
}

public object FetchedProfile_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    profile: Any?,
    etag: Any?,
    v2_data_hash: Any?,
    identity_key: Any?,
    unidentified_access_key_fingerprint: Any?,
    unrestricted_unidentified_access: Any?,
  ): Any? =
    org.signal.libsignal.net.FetchedProfile(
      profile =
        downcastFromObject<org.signal.libsignal.net.Profile>(profile as Object),
      etag =
        ({ x: ByteArray? -> x?.let { identity(it) } })(etag as ByteArray?),
      v2DataHash =
        ({ x: ByteArray? -> x?.let { identity(it) } })(v2_data_hash as ByteArray?),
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

public object GetStickerUploadFormsResponse_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    pack_id: Any?,
    manifest_upload_form: Any?,
    sticker_upload_forms: Any?,
  ): Any? =
    org.signal.libsignal.net.GetStickerUploadFormsResponse(
      packId =
        identity(pack_id as String),
      manifestUploadForm =
        downcastFromObject<org.signal.libsignal.net.S3UploadForm>(manifest_upload_form as Object),
      stickerUploadForms =
        mapBridgeVecReturn<Object, org.signal.libsignal.net.S3UploadForm>({
          downcastFromObject<org.signal.libsignal.net.S3UploadForm>(it)
        })(sticker_upload_forms as Array<*>),
    )
}

public object LinkedDeviceInternal_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    id: Any?,
    encrypted_name: Any?,
    last_seen: Any?,
    registration_id: Any?,
    created_at_ciphertext: Any?,
  ): Any? =
    org.signal.libsignal.net.LinkedDevice(
      id =
        identity(id as org.signal.libsignal.protocol.DeviceId),
      encryptedName =
        identity(encrypted_name as ByteArray),
      lastSeen =
        (java.time.Instant::ofEpochMilli)(last_seen as Long),
      registrationId =
        identity(registration_id as Int),
      createdAtCiphertext =
        identity(created_at_ciphertext as ByteArray),
    )
}

public object ListMediaItem_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    cdn: Any?,
    media_id: Any?,
    object_length: Any?,
  ): Any? =
    org.signal.libsignal.net.ListBackupMediaResponse.Item(
      cdn =
        identity(cdn as Int),
      mediaId =
        identity(media_id as ByteArray),
      objectLength =
        identity(object_length as Long),
    )
}

public object ListMediaResponse_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    items: Any?,
    backup_dir: Any?,
    media_dir: Any?,
    cursor: Any?,
  ): Any? =
    org.signal.libsignal.net.ListBackupMediaResponse(
      items =
        mapBridgeVecReturn<Object, org.signal.libsignal.net.ListBackupMediaResponse.Item>({
          downcastFromObject<org.signal.libsignal.net.ListBackupMediaResponse.Item>(it)
        })(items as Array<*>),
      backupDir =
        identity(backup_dir as String),
      mediaDir =
        identity(media_dir as String),
      cursor =
        ({ x: String? -> x?.let { identity(it) } })(cursor as String?),
    )
}

public object LoginConfiguration_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    level: Any?,
    play_product_id: Any?,
    play_option_id: Any?,
    app_store_product_id: Any?,
  ): Any? =
    org.signal.libsignal.net.PurchaseProductConfiguration.LoginConfiguration(
      level =
        identity(level as Long),
      playProductId =
        identity(play_product_id as String),
      playOptionId =
        identity(play_option_id as String),
      appStoreProductId =
        identity(app_store_product_id as String),
    )
}

public object PaymentMethodInternal_Card_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = org.signal.libsignal.net.PaymentMethod.Card
}

public object PaymentMethodInternal_SepaDebit_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = org.signal.libsignal.net.PaymentMethod.SepaDebit
}

public object PaymentMethodInternal_Ideal_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = org.signal.libsignal.net.PaymentMethod.Ideal
}

public object PaymentMethodInternal_PayPal_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = org.signal.libsignal.net.PaymentMethod.PayPal
}

public object PaymentMethodInternal_GooglePlayBilling_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = org.signal.libsignal.net.PaymentMethod.GooglePlayBilling
}

public object PaymentMethodInternal_AppleAppStore_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = org.signal.libsignal.net.PaymentMethod.AppleAppStore
}

public object PaymentProviderInternal_GooglePlayBilling_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = org.signal.libsignal.net.PaymentProvider.GooglePlayBilling
}

public object PaymentProviderInternal_AppleAppStore_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = org.signal.libsignal.net.PaymentProvider.AppleAppStore
}

public object PaymentProviderInternal_Stripe_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = org.signal.libsignal.net.PaymentProvider.Stripe
}

public object PaymentProviderInternal_Braintree_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = org.signal.libsignal.net.PaymentProvider.Braintree
}

public object Profile_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    given_name: Any?,
    family_name: Any?,
    about: Any?,
    about_emoji: Any?,
    avatar: Any?,
    phone_number_sharing: Any?,
    payment_address: Any?,
    badge_ids: Any?,
  ): Any? =
    org.signal.libsignal.net.Profile(
      givenName =
        identity(given_name as String),
      familyName =
        identity(family_name as String),
      about =
        identity(about as String),
      aboutEmoji =
        identity(about_emoji as String),
      avatar =
        ({ x: String? -> x?.let { identity(it) } })(avatar as String?),
      phoneNumberSharing =
        identity(phone_number_sharing as Boolean?),
      paymentAddress =
        ({ x: ByteArray? -> x?.let { identity(it) } })(payment_address as ByteArray?),
      badgeIds =
        mapBridgeVecReturn<String, String>({ identity(it) })(badge_ids as Array<*>),
    )
}

public object ProfileFieldWithMaxLength_GivenName_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = org.signal.libsignal.net.ProfileFieldWithMaxLength.GivenName
}

public object ProfileFieldWithMaxLength_FamilyName_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = org.signal.libsignal.net.ProfileFieldWithMaxLength.FamilyName
}

public object ProfileFieldWithMaxLength_About_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = org.signal.libsignal.net.ProfileFieldWithMaxLength.About
}

public object ProfileFieldWithMaxLength_AboutEmoji_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = org.signal.libsignal.net.ProfileFieldWithMaxLength.AboutEmoji
}

public object ProfileFieldWithMaxLength_Avatar_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = org.signal.libsignal.net.ProfileFieldWithMaxLength.Avatar
}

public object ProfileFieldWithMaxLength_PaymentAddress_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = org.signal.libsignal.net.ProfileFieldWithMaxLength.PaymentAddress
}

public object ProfileValidationErrorInternal_FieldTooLong_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    field: Any?,
    len: Any?,
    max_len: Any?,
  ): Any? =
    org.signal.libsignal.net.ProfileValidationError.FieldTooLong(
      field =
        downcastFromObject<org.signal.libsignal.net.ProfileFieldWithMaxLength>(field as Object),
      len =
        identity(len as Int),
      maxLen =
        identity(max_len as Int),
    )
}

public object ProfileValidationErrorInternal_AvatarUrlInvalid_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(): Any? = org.signal.libsignal.net.ProfileValidationError.AvatarUrlInvalid
}

public object ProvisioningQrCodeContents_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    address: Any?,
    public_key_hash: Any?,
    psk: Any?,
  ): Any? =
    org.signal.libsignal.provisioning.v2.ProvisioningQrCodeContents(
      address =
        identity(address as ByteArray),
      publicKeyHash =
        identity(public_key_hash as ByteArray),
      psk =
        identity(psk as ByteArray),
    )
}

public object PurchaseProductConfiguration_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    currencies: Any?,
    badge_levels: Any?,
    backup: Any?,
    sepa_maximum_euros: Any?,
    login: Any?,
  ): Any? =
    org.signal.libsignal.net.PurchaseProductConfiguration(
      currencies =
        stringMapReturnConverter<Object, org.signal.libsignal.net.PurchaseProductConfiguration.CurrencyConfiguration>({
          downcastFromObject<org.signal.libsignal.net.PurchaseProductConfiguration.CurrencyConfiguration>(
            it,
          )
        })(currencies as Array<*>),
      badgeLevels =
        longMapReturnConverter<Object, org.signal.libsignal.net.PurchaseProductConfiguration.BadgeLevelConfiguration>({
          downcastFromObject<org.signal.libsignal.net.PurchaseProductConfiguration.BadgeLevelConfiguration>(
            it,
          )
        })(badge_levels as Array<*>),
      backup =
        downcastFromObject<org.signal.libsignal.net.PurchaseProductConfiguration.BackupConfiguration>(
          backup as Object,
        ),
      sepaMaximumEuros =
        identity(sepa_maximum_euros as Long),
      login =
        downcastFromObject<org.signal.libsignal.net.PurchaseProductConfiguration.LoginConfiguration>(
          login as Object,
        ),
    )
}

public object S3UploadFormInternal_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    key: Any?,
    credential: Any?,
    acl: Any?,
    algorithm: Any?,
    date: Any?,
    policy: Any?,
    signature: Any?,
  ): Any? =
    org.signal.libsignal.net.S3UploadForm(
      key =
        identity(key as String),
      credential =
        identity(credential as String),
      acl =
        identity(acl as String),
      algorithm =
        identity(algorithm as String),
      date =
        identity(date as String),
      policy =
        identity(policy as String),
      signature =
        identity(signature as String),
    )
}

public object SenderCertificatesInternal_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    with_e164: Any?,
    without_e164: Any?,
  ): Any? =
    org.signal.libsignal.net.SenderCertificates(
      withE164 =
        (
          { handle: ObjectHandle ->
            if (handle ==
              0L
            ) {
              null
            } else {
              org.signal.libsignal.metadata.certificate
                .SenderCertificate(handle)
            }
          }
        )(with_e164 as ObjectHandle),
      withoutE164 =
        org.signal.libsignal.metadata.certificate
          .SenderCertificate(without_e164 as ObjectHandle),
    )
}

public object StartMfaVerificationResponse_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    has_totp: Any?,
    webauthn_params: Any?,
  ): Any? =
    org.signal.libsignal.net.StartMfaVerificationResponse(
      hasTotp =
        identity(has_totp as Boolean),
      webauthnParams =
        (
          { x: Object? ->
            x?.let { downcastFromObject<org.signal.libsignal.net.WebAuthnAuthenticationParameters>(it) }
          }
        )(webauthn_params as Object?),
    )
}

public object TaggedBadges_ReturnConverter {
  @CalledFromNative
  @JvmStatic
  @JvmName("fromNative")
  internal fun fromNative(
    badges: Any?,
    etag: Any?,
  ): Any? =
    org.signal.libsignal.net.TaggedBadges(
      badges =
        stringMapReturnConverter<Object, org.signal.libsignal.net.Badge>({
          downcastFromObject<org.signal.libsignal.net.Badge>(it)
        })(badges as Array<*>),
      etag =
        identity(etag as ByteArray),
    )
}

public sealed class BadgeVisibility_FfiArgType

@CalledFromNative
public object BadgeVisibility_DoNotSet_FfiArgType : BadgeVisibility_FfiArgType()

public fun org.signal.libsignal.net.BadgeVisibility.DoNotSet.toFfiArgType(): BadgeVisibility_DoNotSet_FfiArgType =
  BadgeVisibility_DoNotSet_FfiArgType

@CalledFromNative
public object BadgeVisibility_SetVisible_FfiArgType : BadgeVisibility_FfiArgType()

public fun org.signal.libsignal.net.BadgeVisibility.SetVisible.toFfiArgType(): BadgeVisibility_SetVisible_FfiArgType =
  BadgeVisibility_SetVisible_FfiArgType

@CalledFromNative
public object BadgeVisibility_SetPrimary_FfiArgType : BadgeVisibility_FfiArgType()

public fun org.signal.libsignal.net.BadgeVisibility.SetPrimary.toFfiArgType(): BadgeVisibility_SetPrimary_FfiArgType =
  BadgeVisibility_SetPrimary_FfiArgType

public fun org.signal.libsignal.net.BadgeVisibility.toFfiArgTypeObject(): Object =
  convertToObject(
    when (this) {
      is org.signal.libsignal.net.BadgeVisibility.DoNotSet -> this.toFfiArgType()
      is org.signal.libsignal.net.BadgeVisibility.SetVisible -> this.toFfiArgType()
      is org.signal.libsignal.net.BadgeVisibility.SetPrimary -> this.toFfiArgType()
    },
  )

public sealed class BridgeChallengeAnswer_FfiArgType

@CalledFromNative
@Suppress("ktlint:standard:backing-property-naming")
public class BridgeChallengeAnswer_Push_FfiArgType : BridgeChallengeAnswer_FfiArgType {
  @CalledFromNative
  internal val _0: Any?
  internal constructor(
    _0: Any?,
  ) {
    this._0 = _0
  }
}

public fun BridgeChallengeAnswer.Push.toFfiArgType(): BridgeChallengeAnswer_Push_FfiArgType =
  BridgeChallengeAnswer_Push_FfiArgType(
    _0 = identity(_0),
  )

@CalledFromNative
@Suppress("ktlint:standard:backing-property-naming")
public class BridgeChallengeAnswer_Captcha_FfiArgType : BridgeChallengeAnswer_FfiArgType {
  @CalledFromNative
  internal val _0: Any?
  internal constructor(
    _0: Any?,
  ) {
    this._0 = _0
  }
}

public fun BridgeChallengeAnswer.Captcha.toFfiArgType(): BridgeChallengeAnswer_Captcha_FfiArgType =
  BridgeChallengeAnswer_Captcha_FfiArgType(
    _0 = identity(_0),
  )

public fun BridgeChallengeAnswer.toFfiArgTypeObject(): Object =
  convertToObject(
    when (this) {
      is BridgeChallengeAnswer.Push -> this.toFfiArgType()
      is BridgeChallengeAnswer.Captcha -> this.toFfiArgType()
    },
  )

@CalledFromNative
@Suppress("ktlint:standard:backing-property-naming")
public class BridgeCheckIdentityKeysInput_FfiArgType {
  @CalledFromNative
  internal val target: Any?

  @CalledFromNative
  internal val identity_key: Any?
  internal constructor(
    target: Any?,
    identity_key: Any?,
  ) {
    this.target = target
    this.identity_key = identity_key
  }
}

public fun BridgeCheckIdentityKeysInput.toFfiArgType(): BridgeCheckIdentityKeysInput_FfiArgType =
  BridgeCheckIdentityKeysInput_FfiArgType(
    target = (org.signal.libsignal.protocol.ServiceId::toServiceIdFixedWidthBinary)(target),
    identity_key = (org.signal.libsignal.protocol.IdentityKey::getPublicKey)(identityKey),
  )

public fun BridgeCheckIdentityKeysInput.toFfiArgTypeObject(): Object = convertToObject(this.toFfiArgType())

@CalledFromNative
@Suppress("ktlint:standard:backing-property-naming")
public class BridgeCopyBackupMediaItem_FfiArgType {
  @CalledFromNative
  internal val source_attachment_cdn: Int

  @CalledFromNative
  internal val source_key: Any?

  @CalledFromNative
  internal val object_length: Long

  @CalledFromNative
  internal val media_id: Any?

  @CalledFromNative
  internal val encryption_key: Any?
  internal constructor(
    source_attachment_cdn: Int,
    source_key: Any?,
    object_length: Long,
    media_id: Any?,
    encryption_key: Any?,
  ) {
    this.source_attachment_cdn = source_attachment_cdn
    this.source_key = source_key
    this.object_length = object_length
    this.media_id = media_id
    this.encryption_key = encryption_key
  }
}

public fun org.signal.libsignal.net.CopyBackupMediaItem.toFfiArgType(): BridgeCopyBackupMediaItem_FfiArgType =
  BridgeCopyBackupMediaItem_FfiArgType(
    source_attachment_cdn = identity(sourceAttachmentCdn),
    source_key = identity(sourceKey),
    object_length = identity(objectLength),
    media_id = identity(mediaId),
    encryption_key = identity(encryptionKey),
  )

public fun org.signal.libsignal.net.CopyBackupMediaItem.toFfiArgTypeObject(): Object =
  convertToObject(this.toFfiArgType())

@CalledFromNative
@Suppress("ktlint:standard:backing-property-naming")
public class BridgeDeleteBackupMediaItem_FfiArgType {
  @CalledFromNative
  internal val media_id: Any?

  @CalledFromNative
  internal val cdn: Int
  internal constructor(
    media_id: Any?,
    cdn: Int,
  ) {
    this.media_id = media_id
    this.cdn = cdn
  }
}

public fun org.signal.libsignal.net.DeleteBackupMediaItem.toFfiArgType(): BridgeDeleteBackupMediaItem_FfiArgType =
  BridgeDeleteBackupMediaItem_FfiArgType(
    media_id = identity(mediaId),
    cdn = identity(cdn),
  )

public fun org.signal.libsignal.net.DeleteBackupMediaItem.toFfiArgTypeObject(): Object =
  convertToObject(this.toFfiArgType())

public sealed class BridgeMfaVerificationCredential_FfiArgType

@CalledFromNative
@Suppress("ktlint:standard:backing-property-naming")
public class BridgeMfaVerificationCredential_Totp_FfiArgType : BridgeMfaVerificationCredential_FfiArgType {
  @CalledFromNative
  internal val password: Int
  internal constructor(
    password: Int,
  ) {
    this.password = password
  }
}

public fun org.signal.libsignal.net.MfaVerificationCredential.Totp.toFfiArgType(): BridgeMfaVerificationCredential_Totp_FfiArgType =
  BridgeMfaVerificationCredential_Totp_FfiArgType(
    password = identity(password),
  )

@CalledFromNative
@Suppress("ktlint:standard:backing-property-naming")
public class BridgeMfaVerificationCredential_WebAuthn_FfiArgType : BridgeMfaVerificationCredential_FfiArgType {
  @CalledFromNative
  internal val json: Any?
  internal constructor(
    json: Any?,
  ) {
    this.json = json
  }
}

public fun org.signal.libsignal.net.MfaVerificationCredential.WebAuthn.toFfiArgType(): BridgeMfaVerificationCredential_WebAuthn_FfiArgType =
  BridgeMfaVerificationCredential_WebAuthn_FfiArgType(
    json = identity(json),
  )

public fun org.signal.libsignal.net.MfaVerificationCredential.toFfiArgTypeObject(): Object =
  convertToObject(
    when (this) {
      is org.signal.libsignal.net.MfaVerificationCredential.Totp -> this.toFfiArgType()
      is org.signal.libsignal.net.MfaVerificationCredential.WebAuthn -> this.toFfiArgType()
    },
  )

@CalledFromNative
@Suppress("ktlint:standard:backing-property-naming")
public class CallQualitySurveyInternal_FfiArgType {
  @CalledFromNative
  internal val user_satisfied: Boolean

  @CalledFromNative
  internal val call_quality_issues: Any?

  @CalledFromNative
  internal val additional_issues_description: Any?

  @CalledFromNative
  internal val debug_log_url: Any?

  @CalledFromNative
  internal val start_timestamp: Long

  @CalledFromNative
  internal val end_timestamp: Long

  @CalledFromNative
  internal val call_type: Any?

  @CalledFromNative
  internal val success: Boolean

  @CalledFromNative
  internal val call_end_reason: Any?

  @CalledFromNative
  internal val connection_rtt_median: Any?

  @CalledFromNative
  internal val audio_rtt_median: Any?

  @CalledFromNative
  internal val video_rtt_median: Any?

  @CalledFromNative
  internal val audio_recv_jitter_median: Any?

  @CalledFromNative
  internal val video_recv_jitter_median: Any?

  @CalledFromNative
  internal val audio_send_jitter_median: Any?

  @CalledFromNative
  internal val video_send_jitter_median: Any?

  @CalledFromNative
  internal val audio_recv_packet_loss_fraction: Any?

  @CalledFromNative
  internal val video_recv_packet_loss_fraction: Any?

  @CalledFromNative
  internal val audio_send_packet_loss_fraction: Any?

  @CalledFromNative
  internal val video_send_packet_loss_fraction: Any?

  @CalledFromNative
  internal val call_telemetry: Any?

  @CalledFromNative
  internal val call_id_hash: Any?
  internal constructor(
    user_satisfied: Boolean,
    call_quality_issues: Any?,
    additional_issues_description: Any?,
    debug_log_url: Any?,
    start_timestamp: Long,
    end_timestamp: Long,
    call_type: Any?,
    success: Boolean,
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
  ) {
    this.user_satisfied = user_satisfied
    this.call_quality_issues = call_quality_issues
    this.additional_issues_description = additional_issues_description
    this.debug_log_url = debug_log_url
    this.start_timestamp = start_timestamp
    this.end_timestamp = end_timestamp
    this.call_type = call_type
    this.success = success
    this.call_end_reason = call_end_reason
    this.connection_rtt_median = connection_rtt_median
    this.audio_rtt_median = audio_rtt_median
    this.video_rtt_median = video_rtt_median
    this.audio_recv_jitter_median = audio_recv_jitter_median
    this.video_recv_jitter_median = video_recv_jitter_median
    this.audio_send_jitter_median = audio_send_jitter_median
    this.video_send_jitter_median = video_send_jitter_median
    this.audio_recv_packet_loss_fraction = audio_recv_packet_loss_fraction
    this.video_recv_packet_loss_fraction = video_recv_packet_loss_fraction
    this.audio_send_packet_loss_fraction = audio_send_packet_loss_fraction
    this.video_send_packet_loss_fraction = video_send_packet_loss_fraction
    this.call_telemetry = call_telemetry
    this.call_id_hash = call_id_hash
  }
}

public fun org.signal.libsignal.net.CallQualitySurvey.toFfiArgType(): CallQualitySurveyInternal_FfiArgType =
  CallQualitySurveyInternal_FfiArgType(
    user_satisfied = identity(userSatisfied),
    call_quality_issues =
      mapBridgeVecArg<String, String>({
        identity(it)
      })(callQualityIssues),
    additional_issues_description = identity(additionalIssuesDescription),
    debug_log_url = identity(debugLogUrl),
    start_timestamp = (java.time.Instant::toEpochMilli)(startTimestamp),
    end_timestamp = (java.time.Instant::toEpochMilli)(endTimestamp),
    call_type = identity(callType),
    success = identity(success),
    call_end_reason = identity(callEndReason),
    connection_rtt_median = identity(connectionRttMedian),
    audio_rtt_median = identity(audioRttMedian),
    video_rtt_median = identity(videoRttMedian),
    audio_recv_jitter_median = identity(audioRecvJitterMedian),
    video_recv_jitter_median = identity(videoRecvJitterMedian),
    audio_send_jitter_median = identity(audioSendJitterMedian),
    video_send_jitter_median = identity(videoSendJitterMedian),
    audio_recv_packet_loss_fraction = identity(audioRecvPacketLossFraction),
    video_recv_packet_loss_fraction = identity(videoRecvPacketLossFraction),
    audio_send_packet_loss_fraction = identity(audioSendPacketLossFraction),
    video_send_packet_loss_fraction = identity(videoSendPacketLossFraction),
    call_telemetry = identity(callTelemetry),
    call_id_hash = identity(callIdHash),
  )

public fun org.signal.libsignal.net.CallQualitySurvey.toFfiArgTypeObject(): Object =
  convertToObject(this.toFfiArgType())

public sealed class DeviceCapabilityInternal_FfiArgType

@CalledFromNative
public object DeviceCapabilityInternal_Storage_FfiArgType : DeviceCapabilityInternal_FfiArgType()

public fun DeviceCapabilityInternal.Storage.toFfiArgType(): DeviceCapabilityInternal_Storage_FfiArgType =
  DeviceCapabilityInternal_Storage_FfiArgType

@CalledFromNative
public object DeviceCapabilityInternal_Transfer_FfiArgType : DeviceCapabilityInternal_FfiArgType()

public fun DeviceCapabilityInternal.Transfer.toFfiArgType(): DeviceCapabilityInternal_Transfer_FfiArgType =
  DeviceCapabilityInternal_Transfer_FfiArgType

@CalledFromNative
public object DeviceCapabilityInternal_AttachmentBackfill_FfiArgType : DeviceCapabilityInternal_FfiArgType()

public fun DeviceCapabilityInternal.AttachmentBackfill.toFfiArgType(): DeviceCapabilityInternal_AttachmentBackfill_FfiArgType =
  DeviceCapabilityInternal_AttachmentBackfill_FfiArgType

@CalledFromNative
public object DeviceCapabilityInternal_SparsePostQuantumRatchet_FfiArgType : DeviceCapabilityInternal_FfiArgType()

public fun DeviceCapabilityInternal.SparsePostQuantumRatchet.toFfiArgType(): DeviceCapabilityInternal_SparsePostQuantumRatchet_FfiArgType =
  DeviceCapabilityInternal_SparsePostQuantumRatchet_FfiArgType

@CalledFromNative
public object DeviceCapabilityInternal_UsernameChangeSyncMessage_FfiArgType : DeviceCapabilityInternal_FfiArgType()

public fun DeviceCapabilityInternal.UsernameChangeSyncMessage.toFfiArgType(): DeviceCapabilityInternal_UsernameChangeSyncMessage_FfiArgType =
  DeviceCapabilityInternal_UsernameChangeSyncMessage_FfiArgType

@CalledFromNative
public object DeviceCapabilityInternal_OptionalPhoneNumber_FfiArgType : DeviceCapabilityInternal_FfiArgType()

public fun DeviceCapabilityInternal.OptionalPhoneNumber.toFfiArgType(): DeviceCapabilityInternal_OptionalPhoneNumber_FfiArgType =
  DeviceCapabilityInternal_OptionalPhoneNumber_FfiArgType

@CalledFromNative
public object DeviceCapabilityInternal_ReplyPrivately_FfiArgType : DeviceCapabilityInternal_FfiArgType()

public fun DeviceCapabilityInternal.ReplyPrivately.toFfiArgType(): DeviceCapabilityInternal_ReplyPrivately_FfiArgType =
  DeviceCapabilityInternal_ReplyPrivately_FfiArgType

@CalledFromNative
public object DeviceCapabilityInternal_ContactDelete_FfiArgType : DeviceCapabilityInternal_FfiArgType()

public fun DeviceCapabilityInternal.ContactDelete.toFfiArgType(): DeviceCapabilityInternal_ContactDelete_FfiArgType =
  DeviceCapabilityInternal_ContactDelete_FfiArgType

@CalledFromNative
public object DeviceCapabilityInternal_AdminRemoveAndDelete_FfiArgType : DeviceCapabilityInternal_FfiArgType()

public fun DeviceCapabilityInternal.AdminRemoveAndDelete.toFfiArgType(): DeviceCapabilityInternal_AdminRemoveAndDelete_FfiArgType =
  DeviceCapabilityInternal_AdminRemoveAndDelete_FfiArgType

public fun DeviceCapabilityInternal.toFfiArgTypeObject(): Object =
  convertToObject(
    when (this) {
      is DeviceCapabilityInternal.Storage -> this.toFfiArgType()
      is DeviceCapabilityInternal.Transfer -> this.toFfiArgType()
      is DeviceCapabilityInternal.AttachmentBackfill -> this.toFfiArgType()
      is DeviceCapabilityInternal.SparsePostQuantumRatchet -> this.toFfiArgType()
      is DeviceCapabilityInternal.UsernameChangeSyncMessage -> this.toFfiArgType()
      is DeviceCapabilityInternal.OptionalPhoneNumber -> this.toFfiArgType()
      is DeviceCapabilityInternal.ReplyPrivately -> this.toFfiArgType()
      is DeviceCapabilityInternal.ContactDelete -> this.toFfiArgType()
      is DeviceCapabilityInternal.AdminRemoveAndDelete -> this.toFfiArgType()
    },
  )

public sealed class LoginReceiptLevel_FfiArgType

@CalledFromNative
public object LoginReceiptLevel_Normal_FfiArgType : LoginReceiptLevel_FfiArgType()

public fun org.signal.libsignal.net.LoginReceiptLevel.Normal.toFfiArgType(): LoginReceiptLevel_Normal_FfiArgType =
  LoginReceiptLevel_Normal_FfiArgType

@CalledFromNative
public object LoginReceiptLevel_Sandbox_FfiArgType : LoginReceiptLevel_FfiArgType()

public fun org.signal.libsignal.net.LoginReceiptLevel.Sandbox.toFfiArgType(): LoginReceiptLevel_Sandbox_FfiArgType =
  LoginReceiptLevel_Sandbox_FfiArgType

public fun org.signal.libsignal.net.LoginReceiptLevel.toFfiArgTypeObject(): Object =
  convertToObject(
    when (this) {
      is org.signal.libsignal.net.LoginReceiptLevel.Normal -> this.toFfiArgType()
      is org.signal.libsignal.net.LoginReceiptLevel.Sandbox -> this.toFfiArgType()
    },
  )

public sealed class OneTimeBoostLevel_FfiArgType

@CalledFromNative
public object OneTimeBoostLevel_OneTime_FfiArgType : OneTimeBoostLevel_FfiArgType()

public fun org.signal.libsignal.net.OneTimeBoostLevel.OneTime.toFfiArgType(): OneTimeBoostLevel_OneTime_FfiArgType =
  OneTimeBoostLevel_OneTime_FfiArgType

@CalledFromNative
public object OneTimeBoostLevel_GiftDonation_FfiArgType : OneTimeBoostLevel_FfiArgType()

public fun org.signal.libsignal.net.OneTimeBoostLevel.GiftDonation.toFfiArgType(): OneTimeBoostLevel_GiftDonation_FfiArgType =
  OneTimeBoostLevel_GiftDonation_FfiArgType

public fun org.signal.libsignal.net.OneTimeBoostLevel.toFfiArgTypeObject(): Object =
  convertToObject(
    when (this) {
      is org.signal.libsignal.net.OneTimeBoostLevel.OneTime -> this.toFfiArgType()
      is org.signal.libsignal.net.OneTimeBoostLevel.GiftDonation -> this.toFfiArgType()
    },
  )

public sealed class PaymentProviderInternal_FfiArgType

@CalledFromNative
public object PaymentProviderInternal_GooglePlayBilling_FfiArgType : PaymentProviderInternal_FfiArgType()

public fun org.signal.libsignal.net.PaymentProvider.GooglePlayBilling.toFfiArgType(): PaymentProviderInternal_GooglePlayBilling_FfiArgType =
  PaymentProviderInternal_GooglePlayBilling_FfiArgType

@CalledFromNative
public object PaymentProviderInternal_AppleAppStore_FfiArgType : PaymentProviderInternal_FfiArgType()

public fun org.signal.libsignal.net.PaymentProvider.AppleAppStore.toFfiArgType(): PaymentProviderInternal_AppleAppStore_FfiArgType =
  PaymentProviderInternal_AppleAppStore_FfiArgType

@CalledFromNative
public object PaymentProviderInternal_Stripe_FfiArgType : PaymentProviderInternal_FfiArgType()

public fun org.signal.libsignal.net.PaymentProvider.Stripe.toFfiArgType(): PaymentProviderInternal_Stripe_FfiArgType =
  PaymentProviderInternal_Stripe_FfiArgType

@CalledFromNative
public object PaymentProviderInternal_Braintree_FfiArgType : PaymentProviderInternal_FfiArgType()

public fun org.signal.libsignal.net.PaymentProvider.Braintree.toFfiArgType(): PaymentProviderInternal_Braintree_FfiArgType =
  PaymentProviderInternal_Braintree_FfiArgType

public fun org.signal.libsignal.net.PaymentProvider.toFfiArgTypeObject(): Object =
  convertToObject(
    when (this) {
      is org.signal.libsignal.net.PaymentProvider.GooglePlayBilling -> this.toFfiArgType()
      is org.signal.libsignal.net.PaymentProvider.AppleAppStore -> this.toFfiArgType()
      is org.signal.libsignal.net.PaymentProvider.Stripe -> this.toFfiArgType()
      is org.signal.libsignal.net.PaymentProvider.Braintree -> this.toFfiArgType()
    },
  )

@CalledFromNative
@Suppress("ktlint:standard:backing-property-naming")
public class Profile_FfiArgType {
  @CalledFromNative
  internal val given_name: Any?

  @CalledFromNative
  internal val family_name: Any?

  @CalledFromNative
  internal val about: Any?

  @CalledFromNative
  internal val about_emoji: Any?

  @CalledFromNative
  internal val avatar: Any?

  @CalledFromNative
  internal val phone_number_sharing: Any?

  @CalledFromNative
  internal val payment_address: Any?

  @CalledFromNative
  internal val badge_ids: Any?
  internal constructor(
    given_name: Any?,
    family_name: Any?,
    about: Any?,
    about_emoji: Any?,
    avatar: Any?,
    phone_number_sharing: Any?,
    payment_address: Any?,
    badge_ids: Any?,
  ) {
    this.given_name = given_name
    this.family_name = family_name
    this.about = about
    this.about_emoji = about_emoji
    this.avatar = avatar
    this.phone_number_sharing = phone_number_sharing
    this.payment_address = payment_address
    this.badge_ids = badge_ids
  }
}

public fun org.signal.libsignal.net.Profile.toFfiArgType(): Profile_FfiArgType =
  Profile_FfiArgType(
    given_name = identity(givenName),
    family_name = identity(familyName),
    about = identity(about),
    about_emoji = identity(aboutEmoji),
    avatar = identity(avatar),
    phone_number_sharing = identity(phoneNumberSharing),
    payment_address = identity(paymentAddress),
    badge_ids =
      mapBridgeVecArg<String, String>({
        identity(it)
      })(badgeIds),
  )

public fun org.signal.libsignal.net.Profile.toFfiArgTypeObject(): Object = convertToObject(this.toFfiArgType())

public sealed class StripePaymentMethod_FfiArgType

@CalledFromNative
public object StripePaymentMethod_Card_FfiArgType : StripePaymentMethod_FfiArgType()

public fun org.signal.libsignal.net.StripePaymentMethod.Card.toFfiArgType(): StripePaymentMethod_Card_FfiArgType =
  StripePaymentMethod_Card_FfiArgType

@CalledFromNative
public object StripePaymentMethod_SepaDebit_FfiArgType : StripePaymentMethod_FfiArgType()

public fun org.signal.libsignal.net.StripePaymentMethod.SepaDebit.toFfiArgType(): StripePaymentMethod_SepaDebit_FfiArgType =
  StripePaymentMethod_SepaDebit_FfiArgType

@CalledFromNative
public object StripePaymentMethod_Ideal_FfiArgType : StripePaymentMethod_FfiArgType()

public fun org.signal.libsignal.net.StripePaymentMethod.Ideal.toFfiArgType(): StripePaymentMethod_Ideal_FfiArgType =
  StripePaymentMethod_Ideal_FfiArgType

public fun org.signal.libsignal.net.StripePaymentMethod.toFfiArgTypeObject(): Object =
  convertToObject(
    when (this) {
      is org.signal.libsignal.net.StripePaymentMethod.Card -> this.toFfiArgType()
      is org.signal.libsignal.net.StripePaymentMethod.SepaDebit -> this.toFfiArgType()
      is org.signal.libsignal.net.StripePaymentMethod.Ideal -> this.toFfiArgType()
    },
  )

public sealed class UnauthProfileAuthorization_FfiArgType

@CalledFromNative
@Suppress("ktlint:standard:backing-property-naming")
public class UnauthProfileAuthorization_AccessKey_FfiArgType : UnauthProfileAuthorization_FfiArgType {
  @CalledFromNative
  internal val _0: Any?
  internal constructor(
    _0: Any?,
  ) {
    this._0 = _0
  }
}

public fun UnauthProfileAuthorization.AccessKey.toFfiArgType(): UnauthProfileAuthorization_AccessKey_FfiArgType =
  UnauthProfileAuthorization_AccessKey_FfiArgType(
    _0 = identity(_0),
  )

@CalledFromNative
@Suppress("ktlint:standard:backing-property-naming")
public class UnauthProfileAuthorization_GroupSend_FfiArgType : UnauthProfileAuthorization_FfiArgType {
  @CalledFromNative
  internal val _0: Any?
  internal constructor(
    _0: Any?,
  ) {
    this._0 = _0
  }
}

public fun UnauthProfileAuthorization.GroupSend.toFfiArgType(): UnauthProfileAuthorization_GroupSend_FfiArgType =
  UnauthProfileAuthorization_GroupSend_FfiArgType(
    _0 = (org.signal.libsignal.zkgroup.groupsend.GroupSendFullToken::getInternalContentsForJNI)(_0),
  )

public fun UnauthProfileAuthorization.toFfiArgTypeObject(): Object =
  convertToObject(
    when (this) {
      is UnauthProfileAuthorization.AccessKey -> this.toFfiArgType()
      is UnauthProfileAuthorization.GroupSend -> this.toFfiArgType()
    },
  )

public sealed class UserBasedAuthorizationInternal_FfiArgType

@CalledFromNative
@Suppress("ktlint:standard:backing-property-naming")
public class UserBasedAuthorizationInternal_AccessKey_FfiArgType : UserBasedAuthorizationInternal_FfiArgType {
  @CalledFromNative
  internal val _0: Any?
  internal constructor(
    _0: Any?,
  ) {
    this._0 = _0
  }
}

public fun UserBasedAuthorizationInternal.AccessKey.toFfiArgType(): UserBasedAuthorizationInternal_AccessKey_FfiArgType =
  UserBasedAuthorizationInternal_AccessKey_FfiArgType(
    _0 = identity(_0),
  )

@CalledFromNative
@Suppress("ktlint:standard:backing-property-naming")
public class UserBasedAuthorizationInternal_GroupSend_FfiArgType : UserBasedAuthorizationInternal_FfiArgType {
  @CalledFromNative
  internal val _0: Any?
  internal constructor(
    _0: Any?,
  ) {
    this._0 = _0
  }
}

public fun UserBasedAuthorizationInternal.GroupSend.toFfiArgType(): UserBasedAuthorizationInternal_GroupSend_FfiArgType =
  UserBasedAuthorizationInternal_GroupSend_FfiArgType(
    _0 = (org.signal.libsignal.zkgroup.groupsend.GroupSendFullToken::getInternalContentsForJNI)(_0),
  )

@CalledFromNative
public object UserBasedAuthorizationInternal_UnrestrictedUnauthenticatedAccess_FfiArgType : UserBasedAuthorizationInternal_FfiArgType()

public fun UserBasedAuthorizationInternal.UnrestrictedUnauthenticatedAccess.toFfiArgType(): UserBasedAuthorizationInternal_UnrestrictedUnauthenticatedAccess_FfiArgType =
  UserBasedAuthorizationInternal_UnrestrictedUnauthenticatedAccess_FfiArgType

public fun UserBasedAuthorizationInternal.toFfiArgTypeObject(): Object =
  convertToObject(
    when (this) {
      is UserBasedAuthorizationInternal.AccessKey -> this.toFfiArgType()
      is UserBasedAuthorizationInternal.GroupSend -> this.toFfiArgType()
      is UserBasedAuthorizationInternal.UnrestrictedUnauthenticatedAccess -> this.toFfiArgType()
    },
  )

public object NativeNice {
  public fun AuthenticatedChatConnection_answer_challenge(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    token: String,
    answer: org.signal.libsignal.internal.BridgeChallengeAnswer,
  ): CompletableFuture<Boolean> {
    val ffi_chat = identity(chat)
    val ffi_token = identity(token)
    val ffi_answer = (org.signal.libsignal.internal.BridgeChallengeAnswer::toFfiArgTypeObject)(answer)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_answer_challenge(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_token,
          ffi_answer,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun AuthenticatedChatConnection_change_device_password(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    newPassword: String,
  ): CompletableFuture<Void?> {
    val ffi_chat = identity(chat)
    val ffi_new_password = identity(newPassword)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_change_device_password(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_new_password,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun AuthenticatedChatConnection_clear_push_token(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
  ): CompletableFuture<Void?> {
    val ffi_chat = identity(chat)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_clear_push_token(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun AuthenticatedChatConnection_clear_registration_lock(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
  ): CompletableFuture<Void?> {
    val ffi_chat = identity(chat)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_clear_registration_lock(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun AuthenticatedChatConnection_confirm_totp_key(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    oneTimePassword: Int,
    name: String,
    createdAt: java.time.Instant,
    svrKey: ByteArray,
    rng: org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting?,
  ): CompletableFuture<Int> {
    val ffi_chat = identity(chat)
    val ffi_one_time_password = identity(oneTimePassword)
    val ffi_name = identity(name)
    val ffi_created_at = (java.time.Instant::toEpochMilli)(createdAt)
    val ffi_svr_key = identity(svrKey)
    val ffi_rng =
      org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting
        .toFfi(rng)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_confirm_totp_key(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_one_time_password,
          ffi_name,
          ffi_created_at,
          ffi_svr_key,
          ffi_rng,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun AuthenticatedChatConnection_confirm_username(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    username: String,
    usernameCiphertext: ByteArray,
    rng: org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting?,
  ): CompletableFuture<java.util.UUID> {
    val ffi_chat = identity(chat)
    val ffi_username = identity(username)
    val ffi_username_ciphertext = identity(usernameCiphertext)
    val ffi_rng =
      org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting
        .toFfi(rng)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_confirm_username(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_username,
          ffi_username_ciphertext,
          ffi_rng,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun AuthenticatedChatConnection_create_donation_permits(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    requestContext: org.signal.libsignal.zkgroup.donation.DonationPermitRequestContext,
    serverParams: org.signal.libsignal.zkgroup.ServerPublicParams,
  ): CompletableFuture<List<org.signal.libsignal.zkgroup.donation.DonationPermit>> {
    val ffi_chat = identity(chat)
    val ffi_request_context =
      (org.signal.libsignal.zkgroup.donation.DonationPermitRequestContext::getInternalContentsForJNI)(
        requestContext,
      )
    val ffi_server_params = identity(serverParams)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_create_donation_permits(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_request_context,
          ffi_server_params,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply {
        mapBridgeVecReturn<ByteArray, org.signal.libsignal.zkgroup.donation.DonationPermit>({
          (
            { x: ByteArray ->
              org.signal.libsignal.zkgroup.donation
                .DonationPermit(x)
            }
          )(it)
        })(it)
      }
  }

  public fun AuthenticatedChatConnection_delete_account(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
  ): CompletableFuture<Void?> {
    val ffi_chat = identity(chat)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_delete_account(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun AuthenticatedChatConnection_delete_username_hash(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
  ): CompletableFuture<Void?> {
    val ffi_chat = identity(chat)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_delete_username_hash(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun AuthenticatedChatConnection_delete_username_link(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
  ): CompletableFuture<Void?> {
    val ffi_chat = identity(chat)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_delete_username_link(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun AuthenticatedChatConnection_finish_mfa_verification(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    credential: org.signal.libsignal.net.MfaVerificationCredential,
  ): CompletableFuture<Void?> {
    val ffi_chat = identity(chat)
    val ffi_credential = (org.signal.libsignal.net.MfaVerificationCredential::toFfiArgTypeObject)(credential)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_finish_mfa_verification(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_credential,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun AuthenticatedChatConnection_finish_web_authn_registration(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    attestationObject: ByteArray,
    collectedClientDataJson: String,
    name: String,
    createdAt: java.time.Instant,
    svrKey: ByteArray,
    rng: org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting?,
  ): CompletableFuture<Int> {
    val ffi_chat = identity(chat)
    val ffi_attestation_object = identity(attestationObject)
    val ffi_collected_client_data_json = identity(collectedClientDataJson)
    val ffi_name = identity(name)
    val ffi_created_at = (java.time.Instant::toEpochMilli)(createdAt)
    val ffi_svr_key = identity(svrKey)
    val ffi_rng =
      org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting
        .toFfi(rng)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_finish_web_authn_registration(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_attestation_object,
          ffi_collected_client_data_json,
          ffi_name,
          ffi_created_at,
          ffi_svr_key,
          ffi_rng,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun AuthenticatedChatConnection_generate_totp_key(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
  ): CompletableFuture<org.signal.libsignal.internal.BridgePendingTotpKey> {
    val ffi_chat = identity(chat)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_generate_totp_key(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply { downcastFromObject<org.signal.libsignal.internal.BridgePendingTotpKey>(it) }
  }

  public fun AuthenticatedChatConnection_get_account_data_report(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
  ): CompletableFuture<org.signal.libsignal.net.AccountDataReport> {
    val ffi_chat = identity(chat)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_get_account_data_report(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply { downcastFromObject<org.signal.libsignal.net.AccountDataReport>(it) }
  }

  public fun AuthenticatedChatConnection_get_account_identity(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
  ): CompletableFuture<org.signal.libsignal.internal.BridgeAccountIdentity> {
    val ffi_chat = identity(chat)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_get_account_identity(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply { downcastFromObject<org.signal.libsignal.internal.BridgeAccountIdentity>(it) }
  }

  public fun AuthenticatedChatConnection_get_avatar_credential(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    aci: org.signal.libsignal.protocol.ServiceId.Aci,
    keyPair: org.signal.libsignal.zkgroup.ZkCredentialKeyPair,
    rotationId: Long,
    serverPublicParams: org.signal.libsignal.zkgroup.GenericServerPublicParams,
    currentTimeSeconds: Long,
    rng: org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting?,
  ): CompletableFuture<org.signal.libsignal.zkgroup.avatars.AvatarUploadCredential> {
    val ffi_chat = identity(chat)
    val ffi_aci = (org.signal.libsignal.protocol.ServiceId.Aci::toServiceIdFixedWidthBinary)(aci)
    val ffi_key_pair = (org.signal.libsignal.zkgroup.ZkCredentialKeyPair::getInternalContentsForJNI)(keyPair)
    val ffi_rotation_id = identity(rotationId)
    val ffi_server_public_params =
      (org.signal.libsignal.zkgroup.GenericServerPublicParams::getInternalContentsForJNI)(serverPublicParams)
    val ffi_current_time_seconds = identity(currentTimeSeconds)
    val ffi_rng =
      org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting
        .toFfi(rng)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_get_avatar_credential(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_aci,
          ffi_key_pair,
          ffi_rotation_id,
          ffi_server_public_params,
          ffi_current_time_seconds,
          ffi_rng,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply {
        (
          { x: ByteArray ->
            org.signal.libsignal.zkgroup.avatars
              .AvatarUploadCredential(x)
          }
        )(it)
      }
  }

  public fun AuthenticatedChatConnection_get_avatar_upload_form_legacy(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    aci: org.signal.libsignal.protocol.ServiceId.Aci,
    profileKey: org.signal.libsignal.zkgroup.profiles.ProfileKey,
  ): CompletableFuture<org.signal.libsignal.net.S3UploadForm> {
    val ffi_chat = identity(chat)
    val ffi_aci = (org.signal.libsignal.protocol.ServiceId.Aci::toServiceIdFixedWidthBinary)(aci)
    val ffi_profile_key =
      (org.signal.libsignal.zkgroup.profiles.ProfileKey::getInternalContentsForJNI)(profileKey)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_get_avatar_upload_form_legacy(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_aci,
          ffi_profile_key,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply { downcastFromObject<org.signal.libsignal.net.S3UploadForm>(it) }
  }

  public fun AuthenticatedChatConnection_get_badges(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    etag: ByteArray?,
  ): CompletableFuture<org.signal.libsignal.net.TaggedBadges?> {
    val ffi_chat = identity(chat)
    val ffi_etag = identity(etag)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_get_badges(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_etag,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply {
        (
          { x: Object? ->
            x?.let { downcastFromObject<org.signal.libsignal.net.TaggedBadges>(it) }
          }
        )(it)
      }
  }

  public fun AuthenticatedChatConnection_get_capabilities(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
  ): CompletableFuture<List<org.signal.libsignal.internal.DeviceCapabilityInternal>> {
    val ffi_chat = identity(chat)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_get_capabilities(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply {
        mapBridgeVecReturn<Object, org.signal.libsignal.internal.DeviceCapabilityInternal>({
          downcastFromObject<org.signal.libsignal.internal.DeviceCapabilityInternal>(it)
        })(it)
      }
  }

  public fun AuthenticatedChatConnection_get_currency_conversions(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
  ): CompletableFuture<org.signal.libsignal.internal.CurrencyConversionsInternal> {
    val ffi_chat = identity(chat)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_get_currency_conversions(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply { downcastFromObject<org.signal.libsignal.internal.CurrencyConversionsInternal>(it) }
  }

  public fun AuthenticatedChatConnection_get_devices(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
  ): CompletableFuture<List<org.signal.libsignal.net.LinkedDevice>> {
    val ffi_chat = identity(chat)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_get_devices(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply {
        mapBridgeVecReturn<Object, org.signal.libsignal.net.LinkedDevice>({
          downcastFromObject<org.signal.libsignal.net.LinkedDevice>(it)
        })(it)
      }
  }

  public fun AuthenticatedChatConnection_get_entitlements(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
  ): CompletableFuture<org.signal.libsignal.net.AccountEntitlements> {
    val ffi_chat = identity(chat)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_get_entitlements(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply { downcastFromObject<org.signal.libsignal.net.AccountEntitlements>(it) }
  }

  public fun AuthenticatedChatConnection_get_pre_key_count(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
  ): CompletableFuture<org.signal.libsignal.net.PreKeyCounts> {
    val ffi_chat = identity(chat)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_get_pre_key_count(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply { downcastFromObject<org.signal.libsignal.net.PreKeyCounts>(it) }
  }

  public fun AuthenticatedChatConnection_get_pre_keys(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    target: org.signal.libsignal.protocol.ServiceId,
    device: org.signal.libsignal.net.DeviceSpecifier,
  ): CompletableFuture<org.signal.libsignal.net.PreKeysResponse> {
    val ffi_chat = identity(chat)
    val ffi_target = (org.signal.libsignal.protocol.ServiceId::toServiceIdFixedWidthBinary)(target)
    val ffi_device = (org.signal.libsignal.net.DeviceSpecifier::toNative)(device)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_get_pre_keys(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_target,
          ffi_device,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply { downcastFromObject<org.signal.libsignal.net.PreKeysResponse>(it) }
  }

  public fun AuthenticatedChatConnection_get_profile(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    aci: org.signal.libsignal.protocol.ServiceId.Aci,
    profileKey: org.signal.libsignal.zkgroup.profiles.ProfileKey,
    etag: ByteArray?,
    avatarCdnConfig: org.signal.libsignal.net.AvatarCdnUrlValidationConfig,
  ): CompletableFuture<org.signal.libsignal.net.FetchedProfile?> {
    val ffi_chat = identity(chat)
    val ffi_aci = (org.signal.libsignal.protocol.ServiceId.Aci::toServiceIdFixedWidthBinary)(aci)
    val ffi_profile_key =
      (org.signal.libsignal.zkgroup.profiles.ProfileKey::getInternalContentsForJNI)(profileKey)
    val ffi_etag = identity(etag)
    val ffi_avatar_cdn_config = identity(avatarCdnConfig)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_get_profile(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_aci,
          ffi_profile_key,
          ffi_etag,
          ffi_avatar_cdn_config,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply {
        (
          { x: Object? ->
            x?.let { downcastFromObject<org.signal.libsignal.net.FetchedProfile>(it) }
          }
        )(it)
      }
  }

  public fun AuthenticatedChatConnection_get_provisioning_public_key(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    address: ByteArray,
    expectedPublicKeyHash: ByteArray,
  ): CompletableFuture<org.signal.libsignal.provisioning.v2.ProvisioningPublicKey> {
    val ffi_chat = identity(chat)
    val ffi_address = identity(address)
    val ffi_expected_public_key_hash = identity(expectedPublicKeyHash)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_get_provisioning_public_key(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_address,
          ffi_expected_public_key_hash,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply {
        org.signal.libsignal.provisioning.v2
          .ProvisioningPublicKey(it)
      }
  }

  public fun AuthenticatedChatConnection_get_sender_certificates(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    aci: org.signal.libsignal.protocol.ServiceId.Aci,
    deviceId: org.signal.libsignal.protocol.DeviceId,
    e164: String?,
    trustRoots: List<org.signal.libsignal.protocol.ecc.ECPublicKey>,
    now: java.time.Instant,
  ): CompletableFuture<org.signal.libsignal.net.SenderCertificates> {
    val ffi_chat = identity(chat)
    val ffi_aci = (org.signal.libsignal.protocol.ServiceId.Aci::toServiceIdFixedWidthBinary)(aci)
    val ffi_device_id = identity(deviceId)
    val ffi_e164 = identity(e164)
    val ffi_trust_roots =
      mapBridgeVecArg<org.signal.libsignal.protocol.ecc.ECPublicKey, org.signal.libsignal.protocol.ecc.ECPublicKey>({
        identity(it)
      })(trustRoots)
    val ffi_now = (java.time.Instant::toEpochMilli)(now)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_get_sender_certificates(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_aci,
          ffi_device_id,
          ffi_e164,
          ffi_trust_roots,
          ffi_now,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply { downcastFromObject<org.signal.libsignal.net.SenderCertificates>(it) }
  }

  public fun AuthenticatedChatConnection_get_sticker_upload_forms(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    numberOfStickers: Int,
  ): CompletableFuture<org.signal.libsignal.net.GetStickerUploadFormsResponse> {
    val ffi_chat = identity(chat)
    val ffi_number_of_stickers = identity(numberOfStickers)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_get_sticker_upload_forms(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_number_of_stickers,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply { downcastFromObject<org.signal.libsignal.net.GetStickerUploadFormsResponse>(it) }
  }

  public fun AuthenticatedChatConnection_list_mfa_keys(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    svrKey: ByteArray,
  ): CompletableFuture<List<org.signal.libsignal.internal.BridgeConfirmedMfaKey>> {
    val ffi_chat = identity(chat)
    val ffi_svr_key = identity(svrKey)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_list_mfa_keys(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_svr_key,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply {
        mapBridgeVecReturn<Object, org.signal.libsignal.internal.BridgeConfirmedMfaKey>({
          downcastFromObject<org.signal.libsignal.internal.BridgeConfirmedMfaKey>(it)
        })(it)
      }
  }

  public fun AuthenticatedChatConnection_redeem_backup_receipt(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    presentation: org.signal.libsignal.zkgroup.receipts.ReceiptCredentialPresentation,
  ): CompletableFuture<Void?> {
    val ffi_chat = identity(chat)
    val ffi_presentation =
      (org.signal.libsignal.zkgroup.internal.ByteArray::getInternalContentsForJNI)(presentation)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_redeem_backup_receipt(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_presentation,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun AuthenticatedChatConnection_redeem_donation_receipt(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    presentation: org.signal.libsignal.zkgroup.receipts.ReceiptCredentialPresentation,
    visibility: org.signal.libsignal.net.BadgeVisibility,
  ): CompletableFuture<Void?> {
    val ffi_chat = identity(chat)
    val ffi_presentation =
      (org.signal.libsignal.zkgroup.internal.ByteArray::getInternalContentsForJNI)(presentation)
    val ffi_visibility = (org.signal.libsignal.net.BadgeVisibility::toFfiArgTypeObject)(visibility)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_redeem_donation_receipt(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_presentation,
          ffi_visibility,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun AuthenticatedChatConnection_remove_device(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    deviceId: org.signal.libsignal.protocol.DeviceId,
  ): CompletableFuture<Void?> {
    val ffi_chat = identity(chat)
    val ffi_device_id = identity(deviceId)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_remove_device(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_device_id,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun AuthenticatedChatConnection_remove_mfa_key(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    keyId: Int,
  ): CompletableFuture<Void?> {
    val ffi_chat = identity(chat)
    val ffi_key_id = identity(keyId)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_remove_mfa_key(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_key_id,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun AuthenticatedChatConnection_report_message(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    source: org.signal.libsignal.protocol.ServiceId.Aci,
    messageGuid: java.util.UUID,
    reportSpamToken: ByteArray,
  ): CompletableFuture<Void?> {
    val ffi_chat = identity(chat)
    val ffi_source = (org.signal.libsignal.protocol.ServiceId.Aci::toServiceIdFixedWidthBinary)(source)
    val ffi_message_guid = identity(messageGuid)
    val ffi_report_spam_token = identity(reportSpamToken)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_report_message(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_source,
          ffi_message_guid,
          ffi_report_spam_token,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun AuthenticatedChatConnection_reserve_username_hash(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    usernameHashes: List<ByteArray>,
  ): CompletableFuture<ByteArray> {
    val ffi_chat = identity(chat)
    val ffi_username_hashes = mapBridgeVecArg<ByteArray, ByteArray>({ identity(it) })(usernameHashes)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_reserve_username_hash(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_username_hashes,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun AuthenticatedChatConnection_send_provisioning_message(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    address: ByteArray,
    envelope: ByteArray,
  ): CompletableFuture<Void?> {
    val ffi_chat = identity(chat)
    val ffi_address = identity(address)
    val ffi_envelope = identity(envelope)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_send_provisioning_message(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_address,
          ffi_envelope,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun AuthenticatedChatConnection_set_capabilities(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    capabilities: List<org.signal.libsignal.internal.DeviceCapabilityInternal>,
  ): CompletableFuture<Void?> {
    val ffi_chat = identity(chat)
    val ffi_capabilities =
      mapBridgeVecArg<Object, org.signal.libsignal.internal.DeviceCapabilityInternal>({
        (org.signal.libsignal.internal.DeviceCapabilityInternal::toFfiArgTypeObject)(it)
      })(capabilities)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_set_capabilities(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_capabilities,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun AuthenticatedChatConnection_set_device_name(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    deviceId: org.signal.libsignal.protocol.DeviceId,
    encryptedName: ByteArray,
  ): CompletableFuture<Void?> {
    val ffi_chat = identity(chat)
    val ffi_device_id = identity(deviceId)
    val ffi_encrypted_name = identity(encryptedName)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_set_device_name(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_device_id,
          ffi_encrypted_name,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun AuthenticatedChatConnection_set_discoverable_by_phone_number(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    discoverable: Boolean,
  ): CompletableFuture<Void?> {
    val ffi_chat = identity(chat)
    val ffi_discoverable = identity(discoverable)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_set_discoverable_by_phone_number(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_discoverable,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun AuthenticatedChatConnection_set_last_resort_kem_pre_key(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    identityType: org.signal.libsignal.protocol.ServiceId.Kind,
    id: Int,
    key: org.signal.libsignal.protocol.kem.KEMPublicKey,
    signature: ByteArray,
  ): CompletableFuture<Void?> {
    val ffi_chat = identity(chat)
    val ffi_identity_type = (org.signal.libsignal.protocol.ServiceId.Kind::ordinal)(identityType)
    val ffi_id = identity(id)
    val ffi_key = identity(key)
    val ffi_signature = identity(signature)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_set_last_resort_kem_pre_key(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_identity_type,
          ffi_id,
          ffi_key,
          ffi_signature,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun AuthenticatedChatConnection_set_mfa_key_metadata(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    keyId: Int,
    name: String,
    createdAt: java.time.Instant,
    svrKey: ByteArray,
    rng: org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting?,
  ): CompletableFuture<Void?> {
    val ffi_chat = identity(chat)
    val ffi_key_id = identity(keyId)
    val ffi_name = identity(name)
    val ffi_created_at = (java.time.Instant::toEpochMilli)(createdAt)
    val ffi_svr_key = identity(svrKey)
    val ffi_rng =
      org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting
        .toFfi(rng)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_set_mfa_key_metadata(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_key_id,
          ffi_name,
          ffi_created_at,
          ffi_svr_key,
          ffi_rng,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun AuthenticatedChatConnection_set_one_time_ec_pre_keys(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    identityType: org.signal.libsignal.protocol.ServiceId.Kind,
    preKeyIds: IntArray,
    preKeyData: List<org.signal.libsignal.protocol.ecc.ECPublicKey>,
  ): CompletableFuture<Void?> {
    val ffi_chat = identity(chat)
    val ffi_identity_type = (org.signal.libsignal.protocol.ServiceId.Kind::ordinal)(identityType)
    val ffi_pre_key_ids = identity(preKeyIds)
    val ffi_pre_key_data =
      mapBridgeVecArg<org.signal.libsignal.protocol.ecc.ECPublicKey, org.signal.libsignal.protocol.ecc.ECPublicKey>({
        identity(it)
      })(preKeyData)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_set_one_time_ec_pre_keys(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_identity_type,
          ffi_pre_key_ids,
          ffi_pre_key_data,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun AuthenticatedChatConnection_set_one_time_kem_pre_keys(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    identityType: org.signal.libsignal.protocol.ServiceId.Kind,
    preKeyIds: IntArray,
    preKeyData: List<org.signal.libsignal.protocol.kem.KEMPublicKey>,
    preKeySignatures: List<ByteArray>,
  ): CompletableFuture<Void?> {
    val ffi_chat = identity(chat)
    val ffi_identity_type = (org.signal.libsignal.protocol.ServiceId.Kind::ordinal)(identityType)
    val ffi_pre_key_ids = identity(preKeyIds)
    val ffi_pre_key_data =
      mapBridgeVecArg<org.signal.libsignal.protocol.kem.KEMPublicKey, org.signal.libsignal.protocol.kem.KEMPublicKey>({
        identity(it)
      })(preKeyData)
    val ffi_pre_key_signatures = mapBridgeVecArg<ByteArray, ByteArray>({ identity(it) })(preKeySignatures)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_set_one_time_kem_pre_keys(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_identity_type,
          ffi_pre_key_ids,
          ffi_pre_key_data,
          ffi_pre_key_signatures,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun AuthenticatedChatConnection_set_profile(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    rng: org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting?,
    aci: org.signal.libsignal.protocol.ServiceId.Aci,
    profileKey: org.signal.libsignal.zkgroup.profiles.ProfileKey,
    profile: org.signal.libsignal.net.Profile,
    expectedCurrentDataHash: ByteArray?,
    expectedCurrentProfileKeyVersion: org.signal.libsignal.zkgroup.profiles.ProfileKeyVersion?,
    avatarCdnConfig: org.signal.libsignal.net.AvatarCdnUrlValidationConfig,
  ): CompletableFuture<ByteArray> {
    val ffi_chat = identity(chat)
    val ffi_rng =
      org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting
        .toFfi(rng)
    val ffi_aci = (org.signal.libsignal.protocol.ServiceId.Aci::toServiceIdFixedWidthBinary)(aci)
    val ffi_profile_key =
      (org.signal.libsignal.zkgroup.profiles.ProfileKey::getInternalContentsForJNI)(profileKey)
    val ffi_profile = (org.signal.libsignal.net.Profile::toFfiArgTypeObject)(profile)
    val ffi_expected_current_data_hash = identity(expectedCurrentDataHash)
    val ffi_expected_current_profile_key_version =
      (
        { optionArg: org.signal.libsignal.zkgroup.profiles.ProfileKeyVersion? ->
          optionArg?.let<org.signal.libsignal.zkgroup.profiles.ProfileKeyVersion, ByteArray> {
            (org.signal.libsignal.zkgroup.profiles.ProfileKeyVersion::getContents)(it)
          }
        }
      )(expectedCurrentProfileKeyVersion)
    val ffi_avatar_cdn_config = identity(avatarCdnConfig)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_set_profile(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_rng,
          ffi_aci,
          ffi_profile_key,
          ffi_profile,
          ffi_expected_current_data_hash,
          ffi_expected_current_profile_key_version,
          ffi_avatar_cdn_config,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun AuthenticatedChatConnection_set_push_token_fcm(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    fcmToken: String,
  ): CompletableFuture<Void?> {
    val ffi_chat = identity(chat)
    val ffi_fcm_token = identity(fcmToken)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_set_push_token_fcm(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_fcm_token,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun AuthenticatedChatConnection_set_registration_lock(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    svrKey: ByteArray,
  ): CompletableFuture<Void?> {
    val ffi_chat = identity(chat)
    val ffi_svr_key = identity(svrKey)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_set_registration_lock(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_svr_key,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun AuthenticatedChatConnection_set_registration_recovery_password(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    svrKey: ByteArray,
  ): CompletableFuture<Void?> {
    val ffi_chat = identity(chat)
    val ffi_svr_key = identity(svrKey)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_set_registration_recovery_password(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_svr_key,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun AuthenticatedChatConnection_set_signed_ec_pre_key(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    identityType: org.signal.libsignal.protocol.ServiceId.Kind,
    id: Int,
    key: org.signal.libsignal.protocol.ecc.ECPublicKey,
    signature: ByteArray,
  ): CompletableFuture<Void?> {
    val ffi_chat = identity(chat)
    val ffi_identity_type = (org.signal.libsignal.protocol.ServiceId.Kind::ordinal)(identityType)
    val ffi_id = identity(id)
    val ffi_key = identity(key)
    val ffi_signature = identity(signature)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_set_signed_ec_pre_key(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_identity_type,
          ffi_id,
          ffi_key,
          ffi_signature,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun AuthenticatedChatConnection_set_username_link(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    usernameCiphertext: ByteArray,
    keepLinkHandle: Boolean,
  ): CompletableFuture<java.util.UUID> {
    val ffi_chat = identity(chat)
    val ffi_username_ciphertext = identity(usernameCiphertext)
    val ffi_keep_link_handle = identity(keepLinkHandle)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_set_username_link(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_username_ciphertext,
          ffi_keep_link_handle,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun AuthenticatedChatConnection_set_zk_credential_key(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
    rng: org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting?,
  ): CompletableFuture<Pair<org.signal.libsignal.zkgroup.ZkCredentialKeyPair, Long>> {
    val ffi_chat = identity(chat)
    val ffi_rng =
      org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting
        .toFfi(rng)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_set_zk_credential_key(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_rng,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply {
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

  public fun AuthenticatedChatConnection_start_mfa_verification(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
  ): CompletableFuture<org.signal.libsignal.net.StartMfaVerificationResponse> {
    val ffi_chat = identity(chat)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_start_mfa_verification(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply { downcastFromObject<org.signal.libsignal.net.StartMfaVerificationResponse>(it) }
  }

  public fun AuthenticatedChatConnection_start_web_authn_registration(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.AuthenticatedChatConnection,
  ): CompletableFuture<org.signal.libsignal.internal.BridgeWebAuthnCreateParameters> {
    val ffi_chat = identity(chat)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.AuthenticatedChatConnection_start_web_authn_registration(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply { downcastFromObject<org.signal.libsignal.internal.BridgeWebAuthnCreateParameters>(it) }
  }

  public fun AvatarCdnUrlValidationConfig_new(
    validUrlPrefixes: List<String>,
  ): org.signal.libsignal.net.AvatarCdnUrlValidationConfig {
    val ffi_valid_url_prefixes = mapBridgeVecArg<String, String>({ identity(it) })(validUrlPrefixes)
    val ffiOut =
      Native.AvatarCdnUrlValidationConfig_new(
        ffi_valid_url_prefixes,
      )

    return org.signal.libsignal.net
      .AvatarCdnUrlValidationConfig(ffiOut)
  }

  public fun AvatarCdnUrlValidationConfig_validate_url(
    config: org.signal.libsignal.net.AvatarCdnUrlValidationConfig,
    url: String,
  ): Boolean {
    val ffi_config = identity(config)
    val ffi_url = identity(url)
    val ffiOut =
      Native.AvatarCdnUrlValidationConfig_validate_url(
        ffi_config,
        ffi_url,
      )

    return identity(ffiOut)
  }

  public fun CheckIdentityKeysStream_next(
    asyncCtx: TokioAsyncContext,
    stream: org.signal.libsignal.net.internal.CheckIdentityKeysStream,
  ): CompletableFuture<org.signal.libsignal.internal.CheckIdentityKeysNextChunk> {
    val ffi_stream = identity(stream)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.CheckIdentityKeysStream_next(
          asyncCtxHandle.nativeHandle(),
          ffi_stream,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply { downcastFromObject<org.signal.libsignal.internal.CheckIdentityKeysNextChunk>(it) }
  }

  public fun CopyBackupMediaStream_next(
    asyncCtx: TokioAsyncContext,
    stream: org.signal.libsignal.net.internal.CopyBackupMediaStream,
  ): CompletableFuture<org.signal.libsignal.internal.CopyBackupMediaNextChunk> {
    val ffi_stream = identity(stream)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.CopyBackupMediaStream_next(
          asyncCtxHandle.nativeHandle(),
          ffi_stream,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply { downcastFromObject<org.signal.libsignal.internal.CopyBackupMediaNextChunk>(it) }
  }

  public fun DeleteBackupMediaStream_next(
    asyncCtx: TokioAsyncContext,
    stream: org.signal.libsignal.net.internal.DeleteBackupMediaStream,
  ): CompletableFuture<org.signal.libsignal.internal.DeleteBackupMediaNextChunk> {
    val ffi_stream = identity(stream)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.DeleteBackupMediaStream_next(
          asyncCtxHandle.nativeHandle(),
          ffi_stream,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply { downcastFromObject<org.signal.libsignal.internal.DeleteBackupMediaNextChunk>(it) }
  }

  public fun ProvisioningPublicKey_Serialize(
    key: org.signal.libsignal.provisioning.v1.ProvisioningPublicKey,
  ): ByteArray {
    val ffi_key = identity(key)
    val ffiOut =
      Native.ProvisioningPublicKey_Serialize(
        ffi_key,
      )

    return identity(ffiOut)
  }

  public fun ProvisioningSession_provision_message(
    asyncCtx: TokioAsyncContext,
    session: org.signal.libsignal.net.internal.ProvisioningSessionHandle,
  ): CompletableFuture<org.signal.libsignal.internal.BridgeDecryptedProvisionEnvelope> {
    val ffi_session = identity(session)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.ProvisioningSession_provision_message(
          asyncCtxHandle.nativeHandle(),
          ffi_session,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply { downcastFromObject<org.signal.libsignal.internal.BridgeDecryptedProvisionEnvelope>(it) }
  }

  public fun ProvisioningSession_qr_code_contents(
    asyncCtx: TokioAsyncContext,
    session: org.signal.libsignal.net.internal.ProvisioningSessionHandle,
  ): CompletableFuture<org.signal.libsignal.provisioning.v2.ProvisioningQrCodeContents> {
    val ffi_session = identity(session)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.ProvisioningSession_qr_code_contents(
          asyncCtxHandle.nativeHandle(),
          ffi_session,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply { downcastFromObject<org.signal.libsignal.provisioning.v2.ProvisioningQrCodeContents>(it) }
  }

  public fun ProvisioningV2_EncryptProvisionMessage(
    secondaryPublicKey: org.signal.libsignal.provisioning.v2.ProvisioningPublicKey,
    psk: ByteArray,
    provisionMessage: ByteArray,
    provisioningType: org.signal.libsignal.provisioning.ProvisioningType,
    linkingSecretsBlob: ByteArray?,
  ): org.signal.libsignal.internal.BridgeEncryptedProvisionMessage {
    val ffi_secondary_public_key = identity(secondaryPublicKey)
    val ffi_psk = identity(psk)
    val ffi_provision_message = identity(provisionMessage)
    val ffi_provisioning_type = (org.signal.libsignal.provisioning.ProvisioningType::ordinal)(provisioningType)
    val ffi_linking_secrets_blob = identity(linkingSecretsBlob)
    val ffiOut =
      Native.ProvisioningV2_EncryptProvisionMessage(
        ffi_secondary_public_key,
        ffi_psk,
        ffi_provision_message,
        ffi_provisioning_type,
        ffi_linking_secrets_blob,
      )

    return downcastFromObject<org.signal.libsignal.internal.BridgeEncryptedProvisionMessage>(ffiOut)
  }

  public fun Provisioning_EncryptProvisionMessage(
    secondaryPublicKey: org.signal.libsignal.provisioning.v1.ProvisioningPublicKey,
    provisionMessage: ByteArray,
  ): ByteArray {
    val ffi_secondary_public_key = identity(secondaryPublicKey)
    val ffi_provision_message = identity(provisionMessage)
    val ffiOut =
      Native.Provisioning_EncryptProvisionMessage(
        ffi_secondary_public_key,
        ffi_provision_message,
      )

    return identity(ffiOut)
  }

  public fun RecvProvisionCiphertextStateV2_DecryptEnvelope(
    state: org.signal.libsignal.provisioning.v2.RecvProvisionCiphertextState,
    envelope: ByteArray,
  ): org.signal.libsignal.internal.BridgeDecryptedProvisionEnvelope {
    val ffi_state = identity(state)
    val ffi_envelope = identity(envelope)
    val ffiOut =
      Native.RecvProvisionCiphertextStateV2_DecryptEnvelope(
        ffi_state,
        ffi_envelope,
      )

    return downcastFromObject<org.signal.libsignal.internal.BridgeDecryptedProvisionEnvelope>(ffiOut)
  }

  public fun RecvProvisionCiphertextStateV2_Generate(
    provisioningType: org.signal.libsignal.provisioning.ProvisioningType,
  ): org.signal.libsignal.provisioning.v2.RecvProvisionCiphertextState {
    val ffi_provisioning_type = (org.signal.libsignal.provisioning.ProvisioningType::ordinal)(provisioningType)
    val ffiOut =
      Native.RecvProvisionCiphertextStateV2_Generate(
        ffi_provisioning_type,
      )

    return org.signal.libsignal.provisioning.v2
      .RecvProvisionCiphertextState(ffiOut)
  }

  public fun RecvProvisionCiphertextStateV2_GetPsk(
    state: org.signal.libsignal.provisioning.v2.RecvProvisionCiphertextState,
  ): ByteArray {
    val ffi_state = identity(state)
    val ffiOut =
      Native.RecvProvisionCiphertextStateV2_GetPsk(
        ffi_state,
      )

    return identity(ffiOut)
  }

  public fun RecvProvisionCiphertextStateV2_GetPublicKey(
    state: org.signal.libsignal.provisioning.v2.RecvProvisionCiphertextState,
  ): ByteArray {
    val ffi_state = identity(state)
    val ffiOut =
      Native.RecvProvisionCiphertextStateV2_GetPublicKey(
        ffi_state,
      )

    return identity(ffiOut)
  }

  public fun RecvProvisionCiphertextStateV2_GetPublicKeyHash(
    state: org.signal.libsignal.provisioning.v2.RecvProvisionCiphertextState,
  ): ByteArray {
    val ffi_state = identity(state)
    val ffiOut =
      Native.RecvProvisionCiphertextStateV2_GetPublicKeyHash(
        ffi_state,
      )

    return identity(ffiOut)
  }

  public fun RecvProvisionCiphertextState_DecryptEnvelope(
    state: org.signal.libsignal.provisioning.v1.RecvProvisionCiphertextState,
    envelope: ByteArray,
  ): ByteArray {
    val ffi_state = identity(state)
    val ffi_envelope = identity(envelope)
    val ffiOut =
      Native.RecvProvisionCiphertextState_DecryptEnvelope(
        ffi_state,
        ffi_envelope,
      )

    return identity(ffiOut)
  }

  public fun RecvProvisionCiphertextState_Generate(): org.signal.libsignal.provisioning.v1.RecvProvisionCiphertextState {
    val ffiOut =
      Native.RecvProvisionCiphertextState_Generate()

    return org.signal.libsignal.provisioning.v1
      .RecvProvisionCiphertextState(ffiOut)
  }

  public fun RecvProvisionCiphertextState_GetPublicKey(
    state: org.signal.libsignal.provisioning.v1.RecvProvisionCiphertextState,
  ): org.signal.libsignal.provisioning.v1.ProvisioningPublicKey {
    val ffi_state = identity(state)
    val ffiOut =
      Native.RecvProvisionCiphertextState_GetPublicKey(
        ffi_state,
      )

    return org.signal.libsignal.provisioning.v1
      .ProvisioningPublicKey(ffiOut)
  }

  public fun SvrKey_DeriveLoggingKey(svrKey: ByteArray): ByteArray {
    val ffi_svr_key = identity(svrKey)
    val ffiOut =
      Native.SvrKey_DeriveLoggingKey(
        ffi_svr_key,
      )

    return identity(ffiOut)
  }

  public fun SvrKey_DeriveRegistrationLock(svrKey: ByteArray): ByteArray {
    val ffi_svr_key = identity(svrKey)
    val ffiOut =
      Native.SvrKey_DeriveRegistrationLock(
        ffi_svr_key,
      )

    return identity(ffiOut)
  }

  public fun SvrKey_DeriveRegistrationRecoveryPassword(svrKey: ByteArray): ByteArray {
    val ffi_svr_key = identity(svrKey)
    val ffiOut =
      Native.SvrKey_DeriveRegistrationRecoveryPassword(
        ffi_svr_key,
      )

    return identity(ffiOut)
  }

  public fun SvrKey_DeriveStorageServiceKey(svrKey: ByteArray): ByteArray {
    val ffi_svr_key = identity(svrKey)
    val ffiOut =
      Native.SvrKey_DeriveStorageServiceKey(
        ffi_svr_key,
      )

    return identity(ffiOut)
  }

  public fun UnauthenticatedChatConnection_account_exists(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.UnauthenticatedChatConnection,
    account: org.signal.libsignal.protocol.ServiceId,
  ): CompletableFuture<Boolean> {
    val ffi_chat = identity(chat)
    val ffi_account = (org.signal.libsignal.protocol.ServiceId::toServiceIdFixedWidthBinary)(account)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.UnauthenticatedChatConnection_account_exists(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_account,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun UnauthenticatedChatConnection_backup_copy_media(
    chat: org.signal.libsignal.net.UnauthenticatedChatConnection,
    credential: org.signal.libsignal.zkgroup.backups.BackupAuthCredential,
    serverKeys: org.signal.libsignal.zkgroup.GenericServerPublicParams,
    signingKey: org.signal.libsignal.protocol.ecc.ECPrivateKey,
    items: List<org.signal.libsignal.net.CopyBackupMediaItem>,
    rng: org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting?,
  ): org.signal.libsignal.net.internal.CopyBackupMediaStream {
    val ffi_chat = identity(chat)
    val ffi_credential =
      (org.signal.libsignal.zkgroup.backups.BackupAuthCredential::getInternalContentsForJNI)(credential)
    val ffi_server_keys =
      (org.signal.libsignal.zkgroup.GenericServerPublicParams::getInternalContentsForJNI)(serverKeys)
    val ffi_signing_key = identity(signingKey)
    val ffi_items =
      mapBridgeVecArg<Object, org.signal.libsignal.net.CopyBackupMediaItem>({
        (org.signal.libsignal.net.CopyBackupMediaItem::toFfiArgTypeObject)(it)
      })(items)
    val ffi_rng =
      org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting
        .toFfi(rng)
    val ffiOut =
      Native.UnauthenticatedChatConnection_backup_copy_media(
        ffi_chat,
        ffi_credential,
        ffi_server_keys,
        ffi_signing_key,
        ffi_items,
        ffi_rng,
      )

    return org.signal.libsignal.net.internal
      .CopyBackupMediaStream(ffiOut)
  }

  public fun UnauthenticatedChatConnection_backup_delete_all(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.UnauthenticatedChatConnection,
    credential: org.signal.libsignal.zkgroup.backups.BackupAuthCredential,
    serverKeys: org.signal.libsignal.zkgroup.GenericServerPublicParams,
    signingKey: org.signal.libsignal.protocol.ecc.ECPrivateKey,
    rng: org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting?,
  ): CompletableFuture<Void?> {
    val ffi_chat = identity(chat)
    val ffi_credential =
      (org.signal.libsignal.zkgroup.backups.BackupAuthCredential::getInternalContentsForJNI)(credential)
    val ffi_server_keys =
      (org.signal.libsignal.zkgroup.GenericServerPublicParams::getInternalContentsForJNI)(serverKeys)
    val ffi_signing_key = identity(signingKey)
    val ffi_rng =
      org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting
        .toFfi(rng)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.UnauthenticatedChatConnection_backup_delete_all(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_credential,
          ffi_server_keys,
          ffi_signing_key,
          ffi_rng,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun UnauthenticatedChatConnection_backup_delete_media(
    chat: org.signal.libsignal.net.UnauthenticatedChatConnection,
    credential: org.signal.libsignal.zkgroup.backups.BackupAuthCredential,
    serverKeys: org.signal.libsignal.zkgroup.GenericServerPublicParams,
    signingKey: org.signal.libsignal.protocol.ecc.ECPrivateKey,
    items: List<org.signal.libsignal.net.DeleteBackupMediaItem>,
    rng: org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting?,
  ): org.signal.libsignal.net.internal.DeleteBackupMediaStream {
    val ffi_chat = identity(chat)
    val ffi_credential =
      (org.signal.libsignal.zkgroup.backups.BackupAuthCredential::getInternalContentsForJNI)(credential)
    val ffi_server_keys =
      (org.signal.libsignal.zkgroup.GenericServerPublicParams::getInternalContentsForJNI)(serverKeys)
    val ffi_signing_key = identity(signingKey)
    val ffi_items =
      mapBridgeVecArg<Object, org.signal.libsignal.net.DeleteBackupMediaItem>({
        (org.signal.libsignal.net.DeleteBackupMediaItem::toFfiArgTypeObject)(it)
      })(items)
    val ffi_rng =
      org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting
        .toFfi(rng)
    val ffiOut =
      Native.UnauthenticatedChatConnection_backup_delete_media(
        ffi_chat,
        ffi_credential,
        ffi_server_keys,
        ffi_signing_key,
        ffi_items,
        ffi_rng,
      )

    return org.signal.libsignal.net.internal
      .DeleteBackupMediaStream(ffiOut)
  }

  public fun UnauthenticatedChatConnection_backup_get_cdn_credentials(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.UnauthenticatedChatConnection,
    credential: org.signal.libsignal.zkgroup.backups.BackupAuthCredential,
    serverKeys: org.signal.libsignal.zkgroup.GenericServerPublicParams,
    signingKey: org.signal.libsignal.protocol.ecc.ECPrivateKey,
    cdn: Int,
    rng: org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting?,
  ): CompletableFuture<org.signal.libsignal.net.BackupCdnCredentials> {
    val ffi_chat = identity(chat)
    val ffi_credential =
      (org.signal.libsignal.zkgroup.backups.BackupAuthCredential::getInternalContentsForJNI)(credential)
    val ffi_server_keys =
      (org.signal.libsignal.zkgroup.GenericServerPublicParams::getInternalContentsForJNI)(serverKeys)
    val ffi_signing_key = identity(signingKey)
    val ffi_cdn = identity(cdn)
    val ffi_rng =
      org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting
        .toFfi(rng)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.UnauthenticatedChatConnection_backup_get_cdn_credentials(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_credential,
          ffi_server_keys,
          ffi_signing_key,
          ffi_cdn,
          ffi_rng,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply {
        org.signal.libsignal.net.BackupCdnCredentials
          .fromFfiHeaders(it)
      }
  }

  public fun UnauthenticatedChatConnection_backup_get_media_backup_info(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.UnauthenticatedChatConnection,
    credential: org.signal.libsignal.zkgroup.backups.BackupAuthCredential,
    serverKeys: org.signal.libsignal.zkgroup.GenericServerPublicParams,
    signingKey: org.signal.libsignal.protocol.ecc.ECPrivateKey,
    rng: org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting?,
  ): CompletableFuture<org.signal.libsignal.net.MediaBackupInfo> {
    val ffi_chat = identity(chat)
    val ffi_credential =
      (org.signal.libsignal.zkgroup.backups.BackupAuthCredential::getInternalContentsForJNI)(credential)
    val ffi_server_keys =
      (org.signal.libsignal.zkgroup.GenericServerPublicParams::getInternalContentsForJNI)(serverKeys)
    val ffi_signing_key = identity(signingKey)
    val ffi_rng =
      org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting
        .toFfi(rng)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.UnauthenticatedChatConnection_backup_get_media_backup_info(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_credential,
          ffi_server_keys,
          ffi_signing_key,
          ffi_rng,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply { downcastFromObject<org.signal.libsignal.net.MediaBackupInfo>(it) }
  }

  public fun UnauthenticatedChatConnection_backup_get_message_backup_info(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.UnauthenticatedChatConnection,
    credential: org.signal.libsignal.zkgroup.backups.BackupAuthCredential,
    serverKeys: org.signal.libsignal.zkgroup.GenericServerPublicParams,
    signingKey: org.signal.libsignal.protocol.ecc.ECPrivateKey,
    rng: org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting?,
  ): CompletableFuture<org.signal.libsignal.net.MessageBackupInfo> {
    val ffi_chat = identity(chat)
    val ffi_credential =
      (org.signal.libsignal.zkgroup.backups.BackupAuthCredential::getInternalContentsForJNI)(credential)
    val ffi_server_keys =
      (org.signal.libsignal.zkgroup.GenericServerPublicParams::getInternalContentsForJNI)(serverKeys)
    val ffi_signing_key = identity(signingKey)
    val ffi_rng =
      org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting
        .toFfi(rng)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.UnauthenticatedChatConnection_backup_get_message_backup_info(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_credential,
          ffi_server_keys,
          ffi_signing_key,
          ffi_rng,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply { downcastFromObject<org.signal.libsignal.net.MessageBackupInfo>(it) }
  }

  public fun UnauthenticatedChatConnection_backup_get_svrb_credentials(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.UnauthenticatedChatConnection,
    credential: org.signal.libsignal.zkgroup.backups.BackupAuthCredential,
    serverKeys: org.signal.libsignal.zkgroup.GenericServerPublicParams,
    signingKey: org.signal.libsignal.protocol.ecc.ECPrivateKey,
    rng: org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting?,
  ): CompletableFuture<Pair<String, String>> {
    val ffi_chat = identity(chat)
    val ffi_credential =
      (org.signal.libsignal.zkgroup.backups.BackupAuthCredential::getInternalContentsForJNI)(credential)
    val ffi_server_keys =
      (org.signal.libsignal.zkgroup.GenericServerPublicParams::getInternalContentsForJNI)(serverKeys)
    val ffi_signing_key = identity(signingKey)
    val ffi_rng =
      org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting
        .toFfi(rng)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.UnauthenticatedChatConnection_backup_get_svrb_credentials(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_credential,
          ffi_server_keys,
          ffi_signing_key,
          ffi_rng,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply { mapPair<String, String, String, String>({ identity(it) }, { identity(it) })(it) }
  }

  public fun UnauthenticatedChatConnection_backup_list_media(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.UnauthenticatedChatConnection,
    credential: org.signal.libsignal.zkgroup.backups.BackupAuthCredential,
    serverKeys: org.signal.libsignal.zkgroup.GenericServerPublicParams,
    signingKey: org.signal.libsignal.protocol.ecc.ECPrivateKey,
    cursor: String,
    limit: Int,
    rng: org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting?,
  ): CompletableFuture<org.signal.libsignal.net.ListBackupMediaResponse> {
    val ffi_chat = identity(chat)
    val ffi_credential =
      (org.signal.libsignal.zkgroup.backups.BackupAuthCredential::getInternalContentsForJNI)(credential)
    val ffi_server_keys =
      (org.signal.libsignal.zkgroup.GenericServerPublicParams::getInternalContentsForJNI)(serverKeys)
    val ffi_signing_key = identity(signingKey)
    val ffi_cursor = identity(cursor)
    val ffi_limit = identity(limit)
    val ffi_rng =
      org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting
        .toFfi(rng)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.UnauthenticatedChatConnection_backup_list_media(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_credential,
          ffi_server_keys,
          ffi_signing_key,
          ffi_cursor,
          ffi_limit,
          ffi_rng,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply { downcastFromObject<org.signal.libsignal.net.ListBackupMediaResponse>(it) }
  }

  public fun UnauthenticatedChatConnection_backup_refresh(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.UnauthenticatedChatConnection,
    credential: org.signal.libsignal.zkgroup.backups.BackupAuthCredential,
    serverKeys: org.signal.libsignal.zkgroup.GenericServerPublicParams,
    signingKey: org.signal.libsignal.protocol.ecc.ECPrivateKey,
    rng: org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting?,
  ): CompletableFuture<Void?> {
    val ffi_chat = identity(chat)
    val ffi_credential =
      (org.signal.libsignal.zkgroup.backups.BackupAuthCredential::getInternalContentsForJNI)(credential)
    val ffi_server_keys =
      (org.signal.libsignal.zkgroup.GenericServerPublicParams::getInternalContentsForJNI)(serverKeys)
    val ffi_signing_key = identity(signingKey)
    val ffi_rng =
      org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting
        .toFfi(rng)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.UnauthenticatedChatConnection_backup_refresh(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_credential,
          ffi_server_keys,
          ffi_signing_key,
          ffi_rng,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun UnauthenticatedChatConnection_backup_set_public_key(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.UnauthenticatedChatConnection,
    credential: org.signal.libsignal.zkgroup.backups.BackupAuthCredential,
    serverKeys: org.signal.libsignal.zkgroup.GenericServerPublicParams,
    signingKey: org.signal.libsignal.protocol.ecc.ECPrivateKey,
    rng: org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting?,
  ): CompletableFuture<Void?> {
    val ffi_chat = identity(chat)
    val ffi_credential =
      (org.signal.libsignal.zkgroup.backups.BackupAuthCredential::getInternalContentsForJNI)(credential)
    val ffi_server_keys =
      (org.signal.libsignal.zkgroup.GenericServerPublicParams::getInternalContentsForJNI)(serverKeys)
    val ffi_signing_key = identity(signingKey)
    val ffi_rng =
      org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting
        .toFfi(rng)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.UnauthenticatedChatConnection_backup_set_public_key(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_credential,
          ffi_server_keys,
          ffi_signing_key,
          ffi_rng,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun UnauthenticatedChatConnection_check_identity_keys(
    chat: org.signal.libsignal.net.UnauthenticatedChatConnection,
    items: List<org.signal.libsignal.internal.BridgeCheckIdentityKeysInput>,
  ): org.signal.libsignal.net.internal.CheckIdentityKeysStream {
    val ffi_chat = identity(chat)
    val ffi_items =
      mapBridgeVecArg<Object, org.signal.libsignal.internal.BridgeCheckIdentityKeysInput>({
        (org.signal.libsignal.internal.BridgeCheckIdentityKeysInput::toFfiArgTypeObject)(it)
      })(items)
    val ffiOut =
      Native.UnauthenticatedChatConnection_check_identity_keys(
        ffi_chat,
        ffi_items,
      )

    return org.signal.libsignal.net.internal
      .CheckIdentityKeysStream(ffiOut)
  }

  public fun UnauthenticatedChatConnection_check_svr_credentials(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.UnauthenticatedChatConnection,
    number: String,
    credentials: List<String>,
  ): CompletableFuture<List<Pair<String, org.signal.libsignal.net.AuthCheckResult>>> {
    val ffi_chat = identity(chat)
    val ffi_number = identity(number)
    val ffi_credentials = mapBridgeVecArg<String, String>({ identity(it) })(credentials)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.UnauthenticatedChatConnection_check_svr_credentials(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_number,
          ffi_credentials,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply {
        mapBridgeVecReturn<Pair<String, Object>, Pair<String, org.signal.libsignal.net.AuthCheckResult>>({
          mapPair<String, Object, String, org.signal.libsignal.net.AuthCheckResult>({
            identity(it)
          }, { downcastFromObject<org.signal.libsignal.net.AuthCheckResult>(it) })(it)
        })(it)
      }
  }

  public fun UnauthenticatedChatConnection_create_login_receipt_credential(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.UnauthenticatedChatConnection,
    paymentProcessor: org.signal.libsignal.net.PaymentProvider,
    purchaseIdentifier: String,
    receiptCredentialRequestContext: org.signal.libsignal.zkgroup.receipts.ReceiptCredentialRequestContext,
    serverParams: org.signal.libsignal.zkgroup.ServerPublicParams,
    purchaseTime: java.time.Instant,
    expectedLevel: org.signal.libsignal.net.LoginReceiptLevel,
  ): CompletableFuture<org.signal.libsignal.zkgroup.receipts.ReceiptCredential> {
    val ffi_chat = identity(chat)
    val ffi_payment_processor = (org.signal.libsignal.net.PaymentProvider::toFfiArgTypeObject)(paymentProcessor)
    val ffi_purchase_identifier = identity(purchaseIdentifier)
    val ffi_receipt_credential_request_context =
      (org.signal.libsignal.zkgroup.receipts.ReceiptCredentialRequestContext::getInternalContentsForJNI)(
        receiptCredentialRequestContext,
      )
    val ffi_server_params = identity(serverParams)
    val ffi_purchase_time = (java.time.Instant::toEpochMilli)(purchaseTime)
    val ffi_expected_level = (org.signal.libsignal.net.LoginReceiptLevel::toFfiArgTypeObject)(expectedLevel)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.UnauthenticatedChatConnection_create_login_receipt_credential(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_payment_processor,
          ffi_purchase_identifier,
          ffi_receipt_credential_request_context,
          ffi_server_params,
          ffi_purchase_time,
          ffi_expected_level,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply {
        (
          { x: ByteArray ->
            org.signal.libsignal.zkgroup.receipts
              .ReceiptCredential(x)
          }
        )(it)
      }
  }

  public fun UnauthenticatedChatConnection_create_stripe_boost(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.UnauthenticatedChatConnection,
    currency: String,
    amount: Long,
    level: org.signal.libsignal.net.OneTimeBoostLevel,
    paymentMethod: org.signal.libsignal.net.StripePaymentMethod,
    donationPermit: org.signal.libsignal.zkgroup.donation.DonationPermit,
  ): CompletableFuture<String> {
    val ffi_chat = identity(chat)
    val ffi_currency = identity(currency)
    val ffi_amount = identity(amount)
    val ffi_level = (org.signal.libsignal.net.OneTimeBoostLevel::toFfiArgTypeObject)(level)
    val ffi_payment_method = (org.signal.libsignal.net.StripePaymentMethod::toFfiArgTypeObject)(paymentMethod)
    val ffi_donation_permit =
      (org.signal.libsignal.zkgroup.donation.DonationPermit::getInternalContentsForJNI)(donationPermit)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.UnauthenticatedChatConnection_create_stripe_boost(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_currency,
          ffi_amount,
          ffi_level,
          ffi_payment_method,
          ffi_donation_permit,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun UnauthenticatedChatConnection_delete_avatar(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.UnauthenticatedChatConnection,
    credential: org.signal.libsignal.zkgroup.avatars.AvatarUploadCredentialPresentation,
  ): CompletableFuture<Void?> {
    val ffi_chat = identity(chat)
    val ffi_credential =
      (org.signal.libsignal.zkgroup.avatars.AvatarUploadCredentialPresentation::getInternalContentsForJNI)(
        credential,
      )
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.UnauthenticatedChatConnection_delete_avatar(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_credential,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }

  public fun UnauthenticatedChatConnection_extend_avatar_ttl(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.UnauthenticatedChatConnection,
    credential: org.signal.libsignal.zkgroup.avatars.AvatarUploadCredentialPresentation,
  ): CompletableFuture<String?> {
    val ffi_chat = identity(chat)
    val ffi_credential =
      (org.signal.libsignal.zkgroup.avatars.AvatarUploadCredentialPresentation::getInternalContentsForJNI)(
        credential,
      )
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.UnauthenticatedChatConnection_extend_avatar_ttl(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_credential,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply { ({ x: String? -> x?.let { identity(it) } })(it) }
  }

  public fun UnauthenticatedChatConnection_get_avatar_upload_form(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.UnauthenticatedChatConnection,
    credential: org.signal.libsignal.zkgroup.avatars.AvatarUploadCredentialPresentation,
    uploadLength: Int,
  ): CompletableFuture<org.signal.libsignal.net.S3UploadForm> {
    val ffi_chat = identity(chat)
    val ffi_credential =
      (org.signal.libsignal.zkgroup.avatars.AvatarUploadCredentialPresentation::getInternalContentsForJNI)(
        credential,
      )
    val ffi_upload_length = identity(uploadLength)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.UnauthenticatedChatConnection_get_avatar_upload_form(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_credential,
          ffi_upload_length,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply { downcastFromObject<org.signal.libsignal.net.S3UploadForm>(it) }
  }

  public fun UnauthenticatedChatConnection_get_capabilities(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.UnauthenticatedChatConnection,
    aci: org.signal.libsignal.protocol.ServiceId.Aci,
    auth: org.signal.libsignal.internal.UserBasedAuthorizationInternal,
  ): CompletableFuture<List<org.signal.libsignal.internal.DeviceCapabilityInternal>> {
    val ffi_chat = identity(chat)
    val ffi_aci = (org.signal.libsignal.protocol.ServiceId.Aci::toServiceIdFixedWidthBinary)(aci)
    val ffi_auth = (org.signal.libsignal.internal.UserBasedAuthorizationInternal::toFfiArgTypeObject)(auth)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.UnauthenticatedChatConnection_get_capabilities(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_aci,
          ffi_auth,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply {
        mapBridgeVecReturn<Object, org.signal.libsignal.internal.DeviceCapabilityInternal>({
          downcastFromObject<org.signal.libsignal.internal.DeviceCapabilityInternal>(it)
        })(it)
      }
  }

  public fun UnauthenticatedChatConnection_get_pre_keys_access_key_auth(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.UnauthenticatedChatConnection,
    auth: ByteArray,
    target: org.signal.libsignal.protocol.ServiceId,
    device: org.signal.libsignal.net.DeviceSpecifier,
  ): CompletableFuture<org.signal.libsignal.net.PreKeysResponse> {
    val ffi_chat = identity(chat)
    val ffi_auth = identity(auth)
    val ffi_target = (org.signal.libsignal.protocol.ServiceId::toServiceIdFixedWidthBinary)(target)
    val ffi_device = (org.signal.libsignal.net.DeviceSpecifier::toNative)(device)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.UnauthenticatedChatConnection_get_pre_keys_access_key_auth(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_auth,
          ffi_target,
          ffi_device,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply { downcastFromObject<org.signal.libsignal.net.PreKeysResponse>(it) }
  }

  public fun UnauthenticatedChatConnection_get_pre_keys_group_auth(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.UnauthenticatedChatConnection,
    auth: org.signal.libsignal.zkgroup.groupsend.GroupSendFullToken,
    target: org.signal.libsignal.protocol.ServiceId,
    device: org.signal.libsignal.net.DeviceSpecifier,
  ): CompletableFuture<org.signal.libsignal.net.PreKeysResponse> {
    val ffi_chat = identity(chat)
    val ffi_auth = (org.signal.libsignal.zkgroup.groupsend.GroupSendFullToken::getInternalContentsForJNI)(auth)
    val ffi_target = (org.signal.libsignal.protocol.ServiceId::toServiceIdFixedWidthBinary)(target)
    val ffi_device = (org.signal.libsignal.net.DeviceSpecifier::toNative)(device)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.UnauthenticatedChatConnection_get_pre_keys_group_auth(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_auth,
          ffi_target,
          ffi_device,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply { downcastFromObject<org.signal.libsignal.net.PreKeysResponse>(it) }
  }

  public fun UnauthenticatedChatConnection_get_pre_keys_unrestricted_auth(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.UnauthenticatedChatConnection,
    target: org.signal.libsignal.protocol.ServiceId,
    device: org.signal.libsignal.net.DeviceSpecifier,
  ): CompletableFuture<org.signal.libsignal.net.PreKeysResponse> {
    val ffi_chat = identity(chat)
    val ffi_target = (org.signal.libsignal.protocol.ServiceId::toServiceIdFixedWidthBinary)(target)
    val ffi_device = (org.signal.libsignal.net.DeviceSpecifier::toNative)(device)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.UnauthenticatedChatConnection_get_pre_keys_unrestricted_auth(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_target,
          ffi_device,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply { downcastFromObject<org.signal.libsignal.net.PreKeysResponse>(it) }
  }

  public fun UnauthenticatedChatConnection_get_product_configuration(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.UnauthenticatedChatConnection,
  ): CompletableFuture<org.signal.libsignal.net.PurchaseProductConfiguration> {
    val ffi_chat = identity(chat)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.UnauthenticatedChatConnection_get_product_configuration(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply { downcastFromObject<org.signal.libsignal.net.PurchaseProductConfiguration>(it) }
  }

  public fun UnauthenticatedChatConnection_get_profile(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.UnauthenticatedChatConnection,
    aci: org.signal.libsignal.protocol.ServiceId.Aci,
    profileKey: org.signal.libsignal.zkgroup.profiles.ProfileKey,
    auth: org.signal.libsignal.internal.UnauthProfileAuthorization,
    etag: ByteArray?,
    avatarCdnConfig: org.signal.libsignal.net.AvatarCdnUrlValidationConfig,
  ): CompletableFuture<org.signal.libsignal.net.FetchedProfile?> {
    val ffi_chat = identity(chat)
    val ffi_aci = (org.signal.libsignal.protocol.ServiceId.Aci::toServiceIdFixedWidthBinary)(aci)
    val ffi_profile_key =
      (org.signal.libsignal.zkgroup.profiles.ProfileKey::getInternalContentsForJNI)(profileKey)
    val ffi_auth = (org.signal.libsignal.internal.UnauthProfileAuthorization::toFfiArgTypeObject)(auth)
    val ffi_etag = identity(etag)
    val ffi_avatar_cdn_config = identity(avatarCdnConfig)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.UnauthenticatedChatConnection_get_profile(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_aci,
          ffi_profile_key,
          ffi_auth,
          ffi_etag,
          ffi_avatar_cdn_config,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply {
        (
          { x: Object? ->
            x?.let { downcastFromObject<org.signal.libsignal.net.FetchedProfile>(it) }
          }
        )(it)
      }
  }

  public fun UnauthenticatedChatConnection_get_profile_key_credential(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.UnauthenticatedChatConnection,
    profileKeyRequestContext: org.signal.libsignal.zkgroup.profiles.ProfileKeyCredentialRequestContext,
    serverParams: org.signal.libsignal.zkgroup.ServerPublicParams,
  ): CompletableFuture<org.signal.libsignal.zkgroup.profiles.ExpiringProfileKeyCredential> {
    val ffi_chat = identity(chat)
    val ffi_profile_key_request_context =
      (org.signal.libsignal.zkgroup.internal.ByteArray::getInternalContentsForJNI)(profileKeyRequestContext)
    val ffi_server_params = identity(serverParams)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.UnauthenticatedChatConnection_get_profile_key_credential(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_profile_key_request_context,
          ffi_server_params,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply {
        org.signal.libsignal.zkgroup.profiles
          .ExpiringProfileKeyCredential(it)
      }
  }

  public fun UnauthenticatedChatConnection_get_subscription_receipt_credential(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.UnauthenticatedChatConnection,
    subscriberId: ByteArray,
    receiptCredentialRequestContext: org.signal.libsignal.zkgroup.receipts.ReceiptCredentialRequestContext,
    serverParams: org.signal.libsignal.zkgroup.ServerPublicParams,
  ): CompletableFuture<org.signal.libsignal.zkgroup.receipts.ReceiptCredential> {
    val ffi_chat = identity(chat)
    val ffi_subscriber_id = identity(subscriberId)
    val ffi_receipt_credential_request_context =
      (org.signal.libsignal.zkgroup.receipts.ReceiptCredentialRequestContext::getInternalContentsForJNI)(
        receiptCredentialRequestContext,
      )
    val ffi_server_params = identity(serverParams)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.UnauthenticatedChatConnection_get_subscription_receipt_credential(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_subscriber_id,
          ffi_receipt_credential_request_context,
          ffi_server_params,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
      .thenApply {
        (
          { x: ByteArray ->
            org.signal.libsignal.zkgroup.receipts
              .ReceiptCredential(x)
          }
        )(it)
      }
  }

  public fun UnauthenticatedChatConnection_open_provisioning_session(
    chat: org.signal.libsignal.net.UnauthenticatedChatConnection,
    provisioningType: org.signal.libsignal.provisioning.ProvisioningType,
  ): org.signal.libsignal.net.internal.ProvisioningSessionHandle {
    val ffi_chat = identity(chat)
    val ffi_provisioning_type = (org.signal.libsignal.provisioning.ProvisioningType::ordinal)(provisioningType)
    val ffiOut =
      Native.UnauthenticatedChatConnection_open_provisioning_session(
        ffi_chat,
        ffi_provisioning_type,
      )

    return org.signal.libsignal.net.internal
      .ProvisioningSessionHandle(ffiOut)
  }

  public fun UnauthenticatedChatConnection_submit_call_quality_survey(
    asyncCtx: TokioAsyncContext,
    chat: org.signal.libsignal.net.UnauthenticatedChatConnection,
    survey: org.signal.libsignal.net.CallQualitySurvey,
  ): CompletableFuture<Void?> {
    val ffi_chat = identity(chat)
    val ffi_survey = (org.signal.libsignal.net.CallQualitySurvey::toFfiArgTypeObject)(survey)
    val ffiOut =
      NativeHandleGuard(asyncCtx).use { asyncCtxHandle ->
        Native.UnauthenticatedChatConnection_submit_call_quality_survey(
          asyncCtxHandle.nativeHandle(),
          ffi_chat,
          ffi_survey,
        )
      }
    return ffiOut
      .makeCancelable(asyncCtx)
  }
}
