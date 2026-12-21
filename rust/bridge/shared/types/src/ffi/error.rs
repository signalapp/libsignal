//
// Copyright 2020-2021 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

use std::borrow::Cow;
use std::fmt;

use assert_matches::assert_matches;
use attest::enclave::Error as EnclaveError;
use attest::hsm_enclave::Error as HsmEnclaveError;
use device_transfer::Error as DeviceTransferError;
use libsignal_account_keys::Error as PinError;
use libsignal_bridge_macros::IsCType;
use libsignal_core::LogSafeDisplay;
use libsignal_net::infra::errors::TransportConnectError;
use libsignal_net::infra::ws::WebSocketConnectError;
use libsignal_net_chat::api::RateLimitChallenge;
use libsignal_net_chat::api::backups::{BackupAuthCredentialRejected, GetUploadFormFailure};
use libsignal_net_chat::api::keytrans::Error as KeyTransError;
use libsignal_net_chat::api::messages::{MismatchedDeviceError, UploadTooLarge};
use libsignal_net_chat::api::purchase::ChargeFailure;
use libsignal_net_chat::api::registration::{RegistrationLock, VerificationCodeNotDeliverable};
use libsignal_net_chat::grpc::devices::DeviceIdNotFoundInAccount;
use libsignal_net_chat::grpc::keys::{GetPreKeysFailure, PreKeysNotFound};
use libsignal_net_chat::grpc::one_time_donations::CreateStripeBoostError;
use libsignal_net_chat::grpc::profiles::{
    AuthGetProfileError, SetProfileError, UnauthGetProfileError,
};
use libsignal_net_chat::grpc::usernames::UsernameNotAvailable;
use libsignal_net_chat::grpc::{login_purchase, subscriptions};
use libsignal_protocol::*;
use signal_crypto::Error as SignalCryptoError;
use usernames::{UsernameError, UsernameLinkError};
use zkgroup::profiles::ProfileKeyVersion;
use zkgroup::{ZkGroupDeserializationFailure, ZkGroupVerificationFailure};

use super::{FutureCancelled, NullPointerError, UnexpectedPanic};
use crate::support::{IllegalArgumentError, WithContext, describe_panic};

#[derive(Debug, Clone, Copy, IsCType)]
#[repr(C)]
#[capi(must_export, export_name = "ErrorCode")]
pub enum SignalErrorCode {
    #[allow(dead_code)]
    UnknownError = 1,
    InvalidState,
    InternalError,
    NullParameter,
    InvalidArgument,
    InvalidType,
    InvalidUtf8String,
    Cancelled,

    ProtobufError,

    LegacyCiphertextVersion,
    UnknownCiphertextVersion,
    UnrecognizedMessageVersion,

    InvalidMessage,
    SealedSenderSelfSend,

    InvalidKey,
    InvalidSignature,
    InvalidAttestationData,

    FingerprintVersionMismatch,
    FingerprintParsingError,

    UntrustedIdentity,

    InvalidKeyIdentifier,

    SessionNotFound,
    InvalidRegistrationId,
    InvalidSession,
    InvalidSenderKeySession,
    InvalidProtocolAddress,

    DuplicatedMessage,

    CallbackError,

    VerificationFailure,

    UsernameCannotBeEmpty,
    UsernameCannotStartWithDigit,
    UsernameMissingSeparator,
    UsernameBadDiscriminatorCharacter,
    UsernameBadNicknameCharacter,
    UsernameTooShort,
    UsernameTooLong,
    UsernameLinkInvalidEntropyDataLength,
    UsernameLinkInvalid,

    UsernameDiscriminatorCannotBeEmpty,
    UsernameDiscriminatorCannotBeZero,
    UsernameDiscriminatorCannotBeSingleDigit,
    UsernameDiscriminatorCannotHaveLeadingZeros,
    UsernameDiscriminatorTooLarge,

    IoError,
    #[allow(dead_code)]
    InvalidMediaInput,
    #[allow(dead_code)]
    UnsupportedMediaInput,

    ConnectionTimedOut,
    NetworkProtocol,
    RateLimited,
    WebSocket,
    CdsiInvalidToken,
    ConnectionFailed,
    ChatServiceInactive,
    RequestTimedOut,
    RateLimitChallenge,
    PossibleCaptiveNetwork,

    SvrDataMissing,
    SvrRestoreFailed,
    SvrRotationMachineTooManySteps,
    SvrRequestFailed,

    AppExpired,
    DeviceDeregistered,
    ConnectionInvalidated,
    ConnectedElsewhere,

    BackupValidation,

    RegistrationInvalidSessionId,
    RegistrationUnknown,
    RegistrationSessionNotFound,
    RegistrationNotReadyForVerification,
    RegistrationSendVerificationCodeFailed,
    RegistrationCodeNotDeliverable,
    RegistrationSessionUpdateRejected,
    RegistrationCredentialsCouldNotBeParsed,
    RegistrationDeviceTransferPossible,
    RegistrationRecoveryVerificationFailed,
    RegistrationLock,
    RegisterAccountRequestRejected,
    RegistrationRecoveryPasswordRequired,
    RegistrationOneTimePasswordRequired,
    RegistrationInvalidSession,
    RegistrationInvalidReceipt,

    KeyTransparencyError,
    KeyTransparencyVerificationFailed,

    RequestUnauthorized,
    MismatchedDevices,

    ServiceIdNotFound,
    UploadTooLarge,

    DeviceIdNotFound,
    UsernameNotAvailable,
    UsernameNotSet,
    UsernameReservationNotFound,
    InvalidReceipt,
    MissingBackupId,

    ReceiptCredentialErrorPaymentStillProcessing,
    ReceiptCredentialErrorPaymentRequired,
    ReceiptCredentialErrorPaymentNotFound,
    ReceiptCredentialErrorReceiptAlreadyIssued,
    TooManyTotpKeys,
    TooManyMfaKeys,
    MfaNotVerified,
    MfaKeyNotFound,
    WebAuthnRegistrationUnsuccessful,

    ProfileNotFound,

    ReceiptAlreadyRedeemed,
    InvalidAvatarUploadCredentialPresentation,
    AccountMissingZkCredentialKey,

    SetProfileInvalidProfile,
    SetProfileExpectedDataWriteConflict,
    SetProfileExpectedVersionWriteConflict,
    SetProfilePaymentsForbiddenInRegion,

    ProfileCantBeDecoded,

    InvalidDonationSelection,
    InvalidDonationPermit,

    PhoneNumberMismatch,

    ProvisioningAddressNotFound,
    ProvisioningSessionExpired,
    ProvisioningPublicKeyMismatch,
}

pub trait UpcastAsAny {
    fn upcast_as_any(&self) -> &dyn std::any::Any;
}
impl<T: std::any::Any> UpcastAsAny for T {
    fn upcast_as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// Error returned when asking for an attribute of an error that doesn't support that attribute.
pub struct WrongErrorKind;

pub struct FingerprintVersions {
    pub theirs: u32,
    pub ours: u32,
}

/// A trait for *bridged* error representations specifically.
///
/// This should be used for any errors that need to provide additional properties *themselves,* but
/// if they merely delegate to another error, or have no additional properties at all, prefer
/// implementing [`IntoFfiError`] instead, using [`SimpleError`] for the cases that don't need
/// special handling.
#[allow(rustdoc::private_intra_doc_links)]
pub trait FfiError: UpcastAsAny + fmt::Debug + Send + 'static {
    fn describe(&self) -> Cow<'_, str>;
    fn code(&self) -> SignalErrorCode;

    fn provide_address(&self) -> Result<ProtocolAddress, WrongErrorKind> {
        Err(WrongErrorKind)
    }
    fn provide_uuid(&self) -> Result<uuid::Uuid, WrongErrorKind> {
        Err(WrongErrorKind)
    }
    fn provide_invalid_address(&self) -> Result<(&str, u32), WrongErrorKind> {
        Err(WrongErrorKind)
    }
    fn provide_retry_after_seconds(&self) -> Result<u32, WrongErrorKind> {
        Err(WrongErrorKind)
    }
    fn provide_tries_remaining(&self) -> Result<u32, WrongErrorKind> {
        Err(WrongErrorKind)
    }
    fn provide_unknown_fields(&self) -> Result<Vec<String>, WrongErrorKind> {
        Err(WrongErrorKind)
    }
    fn provide_registration_code_not_deliverable(
        &self,
    ) -> Result<&VerificationCodeNotDeliverable, WrongErrorKind> {
        Err(WrongErrorKind)
    }
    fn provide_registration_lock(&self) -> Result<&RegistrationLock, WrongErrorKind> {
        Err(WrongErrorKind)
    }
    fn provide_rate_limit_challenge(&self) -> Result<&RateLimitChallenge, WrongErrorKind> {
        Err(WrongErrorKind)
    }
    fn provide_fingerprint_versions(&self) -> Result<FingerprintVersions, WrongErrorKind> {
        Err(WrongErrorKind)
    }
    fn provide_mismatched_device_errors(&self) -> Result<&[MismatchedDeviceError], WrongErrorKind> {
        Err(WrongErrorKind)
    }
    fn provide_charge_failure(&self) -> Result<Option<ChargeFailure>, WrongErrorKind> {
        Err(WrongErrorKind)
    }
    fn provide_profile_validation_error(
        &self,
    ) -> Result<crate::net::chat::remote_derives::ProfileValidationErrorInternal, WrongErrorKind>
    {
        Err(WrongErrorKind)
    }
    fn provide_current_profile_version(&self) -> Result<Option<ProfileKeyVersion>, WrongErrorKind> {
        Err(WrongErrorKind)
    }
}

/// An [`FfiError`] that only has a code and message.
#[derive(Debug)]
struct SimpleError {
    code: SignalErrorCode,
    message: Cow<'static, str>,
}

impl FfiError for SimpleError {
    fn describe(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.message)
    }

    fn code(&self) -> SignalErrorCode {
        self.code
    }
}

impl SimpleError {
    fn new(code: SignalErrorCode, message: impl Into<Cow<'static, str>>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// The top-level error type (opaquely) returned to C clients when something goes wrong.
///
/// Ideally this would use [ThinBox][], and then we wouldn't need an extra level of indirection when
/// returning it to C, but unfortunately that isn't stable yet.
///
/// [ThinBox]: https://doc.rust-lang.org/std/boxed/struct.ThinBox.html
#[derive(Debug, IsCType)]
#[capi(opaque, export_name = "FfiError")]
pub struct SignalFfiError(std::panic::AssertUnwindSafe<Box<dyn FfiError + Send>>);

impl SignalFfiError {
    pub fn downcast_ref<T: FfiError>(&self) -> Option<&T> {
        (*self.0).upcast_as_any().downcast_ref()
    }

    #[cold]
    pub fn into_raw_box_for_ffi(self) -> *mut Self {
        Box::into_raw(Box::new(self))
    }
}

/// SignalFfiError is a typed wrapper around a Box, and as such it's reasonable for it to have the
/// same Deref behavior as a Box. All the interesting functionality is present on the [`FfiError`]
/// trait.
impl std::ops::Deref for SignalFfiError {
    type Target = dyn FfiError;

    fn deref(&self) -> &Self::Target {
        &**self.0
    }
}

impl fmt::Display for SignalFfiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.describe())
    }
}

/// A slightly more convenient version of `From`/`Into` for [`SignalFfiError`].
///
/// We have a lot of errors, so the convenience is worth it. The main improvement is that the return
/// type only has to make it to the `FfiError` state.
pub trait IntoFfiError {
    fn into_ffi_error(self) -> impl Into<SignalFfiError>;
}

impl<T: FfiError> IntoFfiError for T {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        // The AssertUnwindSafe isn't fully justified -- if an error has interior mutability *and*
        // makes use of it via FfiError's callbacks *and* there's a panic during one of those
        // callbacks, we'd be in trouble. But panics while handling errors would be a problem
        // regardless, and the error will almost certainly be destroyed after that.
        SignalFfiError(std::panic::AssertUnwindSafe(Box::new(self)))
    }
}

impl FfiError for std::convert::Infallible {
    fn describe(&self) -> Cow<'_, str> {
        match *self {}
    }

    fn code(&self) -> SignalErrorCode {
        match *self {}
    }
}

impl<T: IntoFfiError> From<T> for SignalFfiError {
    fn from(value: T) -> Self {
        value.into_ffi_error().into()
    }
}

impl IntoFfiError for IllegalArgumentError {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        SimpleError::new(SignalErrorCode::InvalidArgument, self.0)
    }
}

#[derive(Debug)]
struct InvalidRegistrationId {
    peer_addr: ProtocolAddress,
    invalid_id: u32,
}

impl FfiError for InvalidRegistrationId {
    fn describe(&self) -> Cow<'_, str> {
        format!(
            "session for {} has invalid registration ID {:X}",
            self.peer_addr, self.invalid_id
        )
        .into()
    }

    fn code(&self) -> SignalErrorCode {
        SignalErrorCode::InvalidRegistrationId
    }

    fn provide_address(&self) -> Result<ProtocolAddress, WrongErrorKind> {
        Ok(self.peer_addr.clone())
    }
}

#[derive(Debug)]
struct InvalidSenderKeySession {
    distribution_id: uuid::Uuid,
}

impl FfiError for InvalidSenderKeySession {
    fn describe(&self) -> Cow<'_, str> {
        format!(
            "invalid sender key session with distribution ID {}",
            self.distribution_id
        )
        .into()
    }

    fn code(&self) -> SignalErrorCode {
        SignalErrorCode::InvalidSenderKeySession
    }

    fn provide_uuid(&self) -> Result<uuid::Uuid, WrongErrorKind> {
        Ok(self.distribution_id)
    }
}

#[derive(Debug)]
struct InvalidProtocolAddress {
    name: String,
    device_id: u32,
}

impl FfiError for InvalidProtocolAddress {
    fn describe(&self) -> Cow<'_, str> {
        format!(
            "protocol address is invalid: {}.{}",
            self.name, self.device_id,
        )
        .into()
    }

    fn code(&self) -> SignalErrorCode {
        SignalErrorCode::InvalidProtocolAddress
    }

    fn provide_invalid_address(&self) -> Result<(&str, u32), WrongErrorKind> {
        Ok((&self.name, self.device_id))
    }
}

impl IntoFfiError for SignalProtocolError {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        let code = match &self {
            &Self::InvalidSenderKeySession { distribution_id } => {
                return SignalFfiError::from(InvalidSenderKeySession { distribution_id });
            }
            Self::InvalidRegistrationId(_, _) => {
                // Re-match as owned.
                return assert_matches!(
                    self,
                    Self::InvalidRegistrationId(peer_addr, invalid_id) =>
                    InvalidRegistrationId {
                        peer_addr, invalid_id
                    }
                )
                .into();
            }
            Self::InvalidProtocolAddress { .. } => {
                // Re-match as owned.
                return assert_matches!(
                    self,
                    Self::InvalidProtocolAddress { name, device_id } =>
                    InvalidProtocolAddress {
                        name, device_id
                    }
                )
                .into();
            }

            Self::InvalidArgument(_) => SignalErrorCode::InvalidArgument,
            Self::InvalidState(_, _) => SignalErrorCode::InvalidState,
            Self::InvalidProtobufEncoding => SignalErrorCode::ProtobufError,
            Self::CiphertextMessageTooShort(_)
            | Self::InvalidMessage(_, _)
            | Self::InvalidSealedSenderMessage(_)
            | Self::BadKEMCiphertextLength(_, _) => SignalErrorCode::InvalidMessage,
            Self::LegacyCiphertextVersion(_) => SignalErrorCode::LegacyCiphertextVersion,
            Self::UnrecognizedCiphertextVersion(_) => SignalErrorCode::UnknownCiphertextVersion,
            Self::UnrecognizedMessageVersion(_) | Self::UnknownSealedSenderVersion(_) => {
                SignalErrorCode::UnrecognizedMessageVersion
            }
            Self::NoKeyTypeIdentifier
            | Self::BadKeyType(_)
            | Self::BadKeyLength(_, _)
            | Self::InvalidKeyAgreement
            | Self::InvalidMacKeyLength(_)
            | Self::BadKEMKeyType(_)
            | Self::WrongKEMKeyType(_, _)
            | Self::BadKEMKeyLength(_, _)
            | Self::BadKEMPublicKey(_) => SignalErrorCode::InvalidKey,
            Self::SignatureValidationFailed => SignalErrorCode::InvalidSignature,
            Self::UntrustedIdentity(_) => SignalErrorCode::UntrustedIdentity,
            Self::InvalidPreKeyId | Self::InvalidSignedPreKeyId | Self::InvalidKyberPreKeyId => {
                SignalErrorCode::InvalidKeyIdentifier
            }
            Self::NoSenderKeyState { .. } | Self::SessionNotFound(_) => {
                SignalErrorCode::SessionNotFound
            }
            Self::InvalidSessionStructure(_) => SignalErrorCode::InvalidSession,
            Self::DuplicatedMessage(_, _) => SignalErrorCode::DuplicatedMessage,
            Self::FfiBindingError(_) => SignalErrorCode::InternalError,
            Self::ApplicationCallbackError(_, _) => SignalErrorCode::CallbackError,
            Self::SealedSenderSelfSend => SignalErrorCode::SealedSenderSelfSend,
            Self::UnknownSealedSenderServerCertificateId(_) => SignalErrorCode::VerificationFailure,
        };

        SimpleError::new(code, self.to_string()).into()
    }
}

impl FfiError for libsignal_protocol::FingerprintError {
    fn describe(&self) -> Cow<'_, str> {
        self.to_string().into()
    }

    fn code(&self) -> SignalErrorCode {
        match self {
            Self::VersionMismatch { .. } => SignalErrorCode::FingerprintVersionMismatch,
            Self::ParsingError(_) => SignalErrorCode::FingerprintParsingError,
            Self::InvalidIterationCount(_) => SignalErrorCode::InvalidArgument,
        }
    }

    fn provide_fingerprint_versions(&self) -> Result<FingerprintVersions, WrongErrorKind> {
        match self {
            &Self::VersionMismatch { theirs, ours } => Ok(FingerprintVersions { theirs, ours }),
            _ => Err(WrongErrorKind),
        }
    }
}

impl IntoFfiError for DeviceTransferError {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        let code = match self {
            Self::KeyDecodingFailed => SignalErrorCode::InvalidKey,
            Self::InternalError(_) => SignalErrorCode::InternalError,
        };
        SimpleError::new(code, format!("Device transfer operation failed: {self}"))
    }
}

impl IntoFfiError for HsmEnclaveError {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        let code = match self {
            Self::HSMCommunicationError(_) | Self::HSMHandshakeError(_) => {
                SignalErrorCode::InvalidMessage
            }
            Self::TrustedCodeError => SignalErrorCode::UntrustedIdentity,
            Self::InvalidPublicKeyError => SignalErrorCode::InvalidKey,
            Self::InvalidCodeHashError => SignalErrorCode::InvalidArgument,
            Self::InvalidBridgeStateError => SignalErrorCode::InvalidState,
        };
        SimpleError::new(code, format!("HSM enclave operation failed: {self}"))
    }
}

impl IntoFfiError for EnclaveError {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        let message = format!("SGX operation failed: {self}");
        let code = match self {
            Self::AttestationError(_) | Self::NoiseError(_) | Self::NoiseHandshakeError(_) => {
                SignalErrorCode::InvalidMessage
            }
            Self::AttestationDataError { .. } => SignalErrorCode::InvalidAttestationData,
            Self::InvalidBridgeStateError => SignalErrorCode::InvalidState,
        };
        SimpleError::new(code, message)
    }
}

impl IntoFfiError for PinError {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        let code = match self {
            Self::Argon2Error(_) | Self::DecodingError(_) | Self::MrenclaveLookupError => {
                SignalErrorCode::InvalidArgument
            }
        };
        SimpleError::new(code, self.to_string())
    }
}

impl IntoFfiError for libsignal_provisioning::ProvisioningError {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        let code = match self {
            Self::InvalidProtobuf
            | Self::MalformedPubkey
            | Self::MalformedBody
            | Self::InvalidBodyVer(_)
            | Self::NonContributoryKey
            | Self::InvalidPubkeyVer(_)
            | Self::InvalidMac
            | Self::InvalidPadding
            | Self::InvalidHpkeSealedMessage => SignalErrorCode::InvalidMessage,
            Self::PublicKeyHashMismatch => SignalErrorCode::ProvisioningPublicKeyMismatch,
        };
        SimpleError::new(code, format!("Provisioning failed: {self}"))
    }
}

impl IntoFfiError for SignalCryptoError {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        let code = match self {
            Self::UnknownAlgorithm(_, _)
            | Self::InvalidKeySize
            | Self::InvalidNonceSize
            | Self::InvalidInputSize => SignalErrorCode::InvalidArgument,
            Self::InvalidTag => SignalErrorCode::InvalidMessage,
        };
        SimpleError::new(code, format!("Cryptographic operation failed: {self}"))
    }
}

impl IntoFfiError for ZkGroupVerificationFailure {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        SimpleError::new(SignalErrorCode::VerificationFailure, self.to_string())
    }
}

impl IntoFfiError for ZkGroupDeserializationFailure {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        SimpleError::new(SignalErrorCode::InvalidType, self.to_string())
    }
}

impl IntoFfiError for UsernameError {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        let code = match self {
            Self::MissingSeparator => SignalErrorCode::UsernameMissingSeparator,
            Self::NicknameCannotBeEmpty => SignalErrorCode::UsernameCannotBeEmpty,
            Self::NicknameCannotStartWithDigit => SignalErrorCode::UsernameCannotStartWithDigit,
            Self::BadNicknameCharacter => SignalErrorCode::UsernameBadNicknameCharacter,
            Self::NicknameTooShort => SignalErrorCode::UsernameTooShort,
            Self::NicknameTooLong => SignalErrorCode::UsernameTooLong,
            Self::DiscriminatorCannotBeEmpty => SignalErrorCode::UsernameDiscriminatorCannotBeEmpty,
            Self::DiscriminatorCannotBeZero => SignalErrorCode::UsernameDiscriminatorCannotBeZero,
            Self::DiscriminatorCannotBeSingleDigit => {
                SignalErrorCode::UsernameDiscriminatorCannotBeSingleDigit
            }
            Self::DiscriminatorCannotHaveLeadingZeros => {
                SignalErrorCode::UsernameDiscriminatorCannotHaveLeadingZeros
            }
            Self::BadDiscriminatorCharacter => SignalErrorCode::UsernameBadDiscriminatorCharacter,
            Self::DiscriminatorTooLarge => SignalErrorCode::UsernameDiscriminatorTooLarge,
        };
        SimpleError::new(code, self.to_string())
    }
}

impl IntoFfiError for usernames::ProofVerificationFailure {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        SimpleError::new(SignalErrorCode::VerificationFailure, self.to_string())
    }
}

impl IntoFfiError for UsernameLinkError {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        let code = match self {
            Self::InputDataTooLong => SignalErrorCode::UsernameTooLong,
            Self::InvalidEntropyDataLength => SignalErrorCode::UsernameLinkInvalidEntropyDataLength,
            Self::UsernameLinkDataTooShort
            | Self::HmacMismatch
            | Self::BadCiphertext
            | Self::InvalidDecryptedDataStructure => SignalErrorCode::UsernameLinkInvalid,
        };
        SimpleError::new(code, self.to_string())
    }
}

impl IntoFfiError for std::io::Error {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        // Special case: if the error being boxed is an IoError containing a SignalProtocolError,
        // extract the SignalProtocolError up front.
        match self.downcast::<SignalProtocolError>() {
            Ok(inner) => inner.into_ffi_error().into(),
            Err(original) => {
                SimpleError::new(SignalErrorCode::IoError, format!("IO error: {original}")).into()
            }
        }
    }
}

impl IntoFfiError for libsignal_net::cdsi::LookupError {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        let result: SignalFfiError = match self {
            Self::CdsiProtocol(_) | Self::EnclaveProtocol(_) | Self::Server { .. } => {
                SimpleError::new(
                    SignalErrorCode::NetworkProtocol,
                    format!("Protocol error: {self}"),
                )
                .into()
            }
            Self::AttestationError(inner) => inner.into(),
            Self::RateLimited(inner) => inner.into(),
            Self::InvalidToken => SimpleError::new(
                SignalErrorCode::CdsiInvalidToken,
                "CDSI request token was invalid",
            )
            .into(),
            Self::ConnectTransport(e) => {
                SimpleError::new(SignalErrorCode::IoError, format!("IO error: {e}")).into()
            }
            Self::WebSocket(e) => {
                SimpleError::new(SignalErrorCode::WebSocket, format!("WebSocket error: {e}")).into()
            }
            Self::AllConnectionAttemptsFailed => SimpleError::new(
                SignalErrorCode::ConnectionFailed,
                "No connection attempts succeeded before timeout",
            )
            .into(),
            Self::InvalidArgument { .. } => SimpleError::new(
                SignalErrorCode::InvalidArgument,
                format!("invalid argument: {self}"),
            )
            .into(),
        };
        result
    }
}

impl IntoFfiError for libsignal_net::chat::ConnectError {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        match self {
            // Special case for self-signed certs, in case the app wants to tell the user to switch
            // networks.
            Self::WebSocket(WebSocketConnectError::Transport(
                ref e @ TransportConnectError::SslFailedHandshake(ref reason),
            )) if reason.is_possible_captive_network() => {
                SimpleError::new(SignalErrorCode::PossibleCaptiveNetwork, e.to_string()).into()
            }
            Self::WebSocket(e) => {
                SimpleError::new(SignalErrorCode::WebSocket, format!("WebSocket error: {e}")).into()
            }
            Self::AllAttemptsFailed { .. } | Self::InvalidConnectionConfiguration => {
                SimpleError::new(SignalErrorCode::ConnectionFailed, "Connection failed").into()
            }
            Self::Timeout => {
                SimpleError::new(SignalErrorCode::ConnectionTimedOut, "Connect timed out").into()
            }
            Self::AppExpired => SimpleError::new(SignalErrorCode::AppExpired, "App expired").into(),
            Self::DeviceDeregistered => SimpleError::new(
                SignalErrorCode::DeviceDeregistered,
                "Device deregistered or delinked",
            )
            .into(),
            Self::RetryLater(retry_later) => retry_later.into_ffi_error().into(),
        }
    }
}

impl FfiError for libsignal_net::infra::errors::RetryLater {
    fn code(&self) -> SignalErrorCode {
        SignalErrorCode::RateLimited
    }

    fn describe(&self) -> Cow<'_, str> {
        let Self {
            retry_after_seconds,
        } = self;
        format!("Rate limited; try again after {retry_after_seconds}s").into()
    }

    fn provide_retry_after_seconds(&self) -> Result<u32, WrongErrorKind> {
        Ok(self.retry_after_seconds)
    }
}

impl IntoFfiError for libsignal_net::chat::SendError {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        match self {
            Self::WebSocket(e) => {
                SimpleError::new(SignalErrorCode::WebSocket, format!("WebSocket error: {e}"))
            }
            Self::IncomingDataInvalid => SimpleError::new(
                SignalErrorCode::NetworkProtocol,
                format!("Protocol error: {self}"),
            ),
            Self::RequestHasInvalidHeader => SimpleError::new(
                SignalErrorCode::InternalError,
                format!("internal error: {self}"),
            ),
            Self::RequestTimedOut => {
                SimpleError::new(SignalErrorCode::RequestTimedOut, "Request timed out")
            }
            Self::Disconnected => SimpleError::new(
                SignalErrorCode::ChatServiceInactive,
                "Chat service disconnected",
            ),
            Self::ConnectionInvalidated => SimpleError::new(
                SignalErrorCode::ConnectionInvalidated,
                "Connection invalidated",
            ),
            Self::ConnectedElsewhere => {
                SimpleError::new(SignalErrorCode::ConnectedElsewhere, "Connected elsewhere")
            }
        }
    }
}

impl<E: IntoFfiError> IntoFfiError
    for libsignal_net_chat::api::RequestError<E, libsignal_net_chat::api::DisconnectedError>
where
    libsignal_net_chat::api::RequestError<E>: std::fmt::Display,
{
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        match self {
            Self::Timeout => SignalFfiError::from(SimpleError::new(
                SignalErrorCode::RequestTimedOut,
                self.to_string(),
            )),
            Self::Unexpected { log_safe: _ } => {
                SimpleError::new(SignalErrorCode::NetworkProtocol, self.to_string()).into()
            }
            Self::ServerSideError => {
                // TODO: "IO error" isn't really apt at all, but it is an existing error code that
                // the iOS app considers retryable.
                SimpleError::new(SignalErrorCode::IoError, self.to_string()).into()
            }
            Self::Other(err) => err.into_ffi_error().into(),
            Self::RetryLater(retry_later) => retry_later.into(),
            Self::Challenge(challenge) => challenge.into(),
            Self::Disconnected(d) => d.into_ffi_error().into(),
        }
    }
}

impl FfiError for libsignal_net_chat::api::messages::MultiRecipientSendFailure {
    fn describe(&self) -> Cow<'_, str> {
        self.to_string().into()
    }

    fn code(&self) -> SignalErrorCode {
        match self {
            Self::Unauthorized => SignalErrorCode::RequestUnauthorized,
            Self::MismatchedDevices(_) => SignalErrorCode::MismatchedDevices,
        }
    }

    fn provide_mismatched_device_errors(&self) -> Result<&[MismatchedDeviceError], WrongErrorKind> {
        match self {
            Self::Unauthorized => Err(WrongErrorKind),
            Self::MismatchedDevices(mismatched_device_errors) => Ok(mismatched_device_errors),
        }
    }
}

impl FfiError for libsignal_net_chat::api::messages::SealedSendFailure {
    fn describe(&self) -> Cow<'_, str> {
        self.to_string().into()
    }

    fn code(&self) -> SignalErrorCode {
        match self {
            Self::Unauthorized => SignalErrorCode::RequestUnauthorized,
            Self::ServiceIdNotFound => SignalErrorCode::ServiceIdNotFound,
            Self::MismatchedDevices(_) => SignalErrorCode::MismatchedDevices,
        }
    }

    fn provide_mismatched_device_errors(&self) -> Result<&[MismatchedDeviceError], WrongErrorKind> {
        match self {
            Self::Unauthorized | Self::ServiceIdNotFound => Err(WrongErrorKind),
            Self::MismatchedDevices(mismatched_device_error) => {
                Ok(std::slice::from_ref(mismatched_device_error))
            }
        }
    }
}

impl FfiError for libsignal_net_chat::api::messages::UnsealedSendFailure {
    fn describe(&self) -> Cow<'_, str> {
        self.to_string().into()
    }

    fn code(&self) -> SignalErrorCode {
        match self {
            Self::ServiceIdNotFound => SignalErrorCode::ServiceIdNotFound,
            Self::MismatchedDevices(_) => SignalErrorCode::MismatchedDevices,
        }
    }

    fn provide_mismatched_device_errors(&self) -> Result<&[MismatchedDeviceError], WrongErrorKind> {
        match self {
            Self::ServiceIdNotFound => Err(WrongErrorKind),
            Self::MismatchedDevices(mismatched_device_error) => {
                Ok(std::slice::from_ref(mismatched_device_error))
            }
        }
    }
}

impl IntoFfiError for UploadTooLarge {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        SimpleError::new(SignalErrorCode::UploadTooLarge, self.to_string())
    }
}

impl IntoFfiError for GetUploadFormFailure {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        SimpleError::new(
            match self {
                GetUploadFormFailure::Unauthorized => SignalErrorCode::RequestUnauthorized,
                GetUploadFormFailure::UploadTooLarge => SignalErrorCode::UploadTooLarge,
            },
            self.to_string(),
        )
    }
}

impl IntoFfiError for BackupAuthCredentialRejected {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        SimpleError::new(SignalErrorCode::RequestUnauthorized, self.to_string())
    }
}

impl IntoFfiError for GetPreKeysFailure {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        let code = match self {
            GetPreKeysFailure::Unauthorized => SignalErrorCode::RequestUnauthorized,
            GetPreKeysFailure::NotFound => SignalErrorCode::ServiceIdNotFound,
        };
        SimpleError::new(code, self.to_string())
    }
}

impl IntoFfiError for PreKeysNotFound {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        SimpleError::new(SignalErrorCode::ServiceIdNotFound, self.to_string())
    }
}

impl IntoFfiError for DeviceIdNotFoundInAccount {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        SimpleError::new(SignalErrorCode::DeviceIdNotFound, self.to_string())
    }
}

impl IntoFfiError for libsignal_net_chat::grpc::provisioning::GetProvisioningPublicKeyError {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        let code = match self {
            Self::AddressNotFound => SignalErrorCode::ProvisioningAddressNotFound,
            Self::PublicKeyMismatch => SignalErrorCode::ProvisioningPublicKeyMismatch,
        };
        SimpleError::new(code, self.to_string())
    }
}

impl IntoFfiError for libsignal_net_chat::grpc::provisioning::SendProvisioningMessageError {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        let code = match self {
            Self::AddressNotFound => SignalErrorCode::ProvisioningAddressNotFound,
        };
        SimpleError::new(code, self.to_string())
    }
}

impl IntoFfiError for libsignal_net_chat::grpc::provisioning::ProvisioningSessionExpired {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        SimpleError::new(
            SignalErrorCode::ProvisioningSessionExpired,
            self.to_string(),
        )
    }
}

impl IntoFfiError for libsignal_net_chat::grpc::provisioning::ReceiveProvisionMessageError {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        let code = match self {
            Self::SessionExpired => SignalErrorCode::ProvisioningSessionExpired,
            Self::InvalidEnvelope => SignalErrorCode::InvalidMessage,
        };
        SimpleError::new(code, self.to_string())
    }
}

impl IntoFfiError for UsernameNotAvailable {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        SimpleError::new(SignalErrorCode::UsernameNotAvailable, self.to_string())
    }
}

impl IntoFfiError for libsignal_net_chat::grpc::backups::RedeemBackupReceiptFailure {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        let code = match self {
            Self::InvalidOrExpiredReceipt => SignalErrorCode::InvalidReceipt,
            Self::MissingBackupId => SignalErrorCode::MissingBackupId,
        };
        SimpleError::new(code, self.to_string())
    }
}

impl IntoFfiError for libsignal_net_chat::api::DisconnectedError {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        let code = match self {
            Self::ConnectedElsewhere => SignalErrorCode::ConnectedElsewhere,
            Self::ConnectionInvalidated => SignalErrorCode::ConnectionInvalidated,
            Self::Transport { .. } => SignalErrorCode::IoError,
            Self::Closed => SignalErrorCode::ChatServiceInactive,
        };
        SimpleError::new(code, self.to_string())
    }
}

impl IntoFfiError for KeyTransError {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        let message = self.to_string();
        let code = match self {
            Self::VerificationFailed(libsignal_keytrans::Error::VerificationFailed(_)) => {
                SignalErrorCode::KeyTransparencyVerificationFailed
            }
            Self::VerificationFailed(_) | Self::InvalidResponse(_) | Self::InvalidRequest(_) => {
                SignalErrorCode::KeyTransparencyError
            }
        };
        SimpleError::new(code, message)
    }
}

impl FfiError for RateLimitChallenge {
    fn describe(&self) -> Cow<'_, str> {
        self.to_string().into()
    }

    fn code(&self) -> SignalErrorCode {
        SignalErrorCode::RateLimitChallenge
    }
    fn provide_rate_limit_challenge(&self) -> Result<&RateLimitChallenge, WrongErrorKind> {
        Ok(self)
    }
}

mod registration {
    use libsignal_net_chat::api::registration::{
        CheckSvr2CredentialsError, CreateSessionError, RegisterAccountError,
        RequestVerificationCodeError, ResumeSessionError, SubmitVerificationError,
        UpdateSessionError,
    };
    use libsignal_net_chat::registration::RequestError;

    use super::*;

    // We require Display but not LogSafeDisplay for `E` because we will only format other cases of
    // Self.
    impl<E> IntoFfiError for RequestError<E>
    where
        E: std::fmt::Display + IntoFfiError,
    {
        fn into_ffi_error(self) -> impl Into<SignalFfiError> {
            match self {
                RequestError::Timeout => SignalFfiError::from(SimpleError::new(
                    SignalErrorCode::RequestTimedOut,
                    self.to_string(),
                )),
                RequestError::ServerSideError | RequestError::Unexpected { log_safe: _ } => {
                    SimpleError::new(SignalErrorCode::RegistrationUnknown, self.to_string()).into()
                }
                RequestError::Other(err) => err.into_ffi_error().into(),
                RequestError::RetryLater(retry_later) => retry_later.into(),
                RequestError::Challenge(challenge) => challenge.into(),
                RequestError::Disconnected(d) => d.into_ffi_error().into(),
            }
        }
    }

    impl IntoFfiError for CreateSessionError
    where
        Self: LogSafeDisplay,
    {
        fn into_ffi_error(self) -> impl Into<SignalFfiError> {
            let code = match &self {
                Self::InvalidSessionId => SignalErrorCode::RegistrationInvalidSessionId,
            };
            SimpleError::new(code, self.to_string())
        }
    }

    impl IntoFfiError for ResumeSessionError
    where
        Self: LogSafeDisplay,
    {
        fn into_ffi_error(self) -> impl Into<SignalFfiError> {
            let code = match &self {
                Self::InvalidSessionId => SignalErrorCode::RegistrationInvalidSessionId,
                Self::SessionNotFound => SignalErrorCode::RegistrationSessionNotFound,
            };
            SimpleError::new(code, self.to_string())
        }
    }

    impl IntoFfiError for RequestVerificationCodeError
    where
        Self: LogSafeDisplay,
    {
        fn into_ffi_error(self) -> impl Into<SignalFfiError> {
            let code = match &self {
                Self::InvalidSessionId => SignalErrorCode::RegistrationInvalidSessionId,
                Self::SessionNotFound => SignalErrorCode::RegistrationSessionNotFound,
                Self::NotReadyForVerification(_) => {
                    SignalErrorCode::RegistrationNotReadyForVerification
                }
                Self::SendFailed(_) => SignalErrorCode::RegistrationSendVerificationCodeFailed,
                Self::CodeNotDeliverable(_) => {
                    // Re-match as owned.
                    return SignalFfiError::from(
                        assert_matches!(self, Self::CodeNotDeliverable(inner) => inner),
                    );
                }
            };
            SimpleError::new(code, self.to_string()).into()
        }
    }

    impl FfiError for VerificationCodeNotDeliverable {
        fn describe(&self) -> Cow<'_, str> {
            "the code could not be delivered".into()
        }

        fn code(&self) -> SignalErrorCode {
            SignalErrorCode::RegistrationCodeNotDeliverable
        }

        fn provide_registration_code_not_deliverable(
            &self,
        ) -> Result<&VerificationCodeNotDeliverable, WrongErrorKind> {
            Ok(self)
        }
    }

    impl IntoFfiError for UpdateSessionError
    where
        Self: LogSafeDisplay,
    {
        fn into_ffi_error(self) -> impl Into<SignalFfiError> {
            let code = match &self {
                Self::Rejected => SignalErrorCode::RegistrationSessionUpdateRejected,
            };
            SimpleError::new(code, self.to_string())
        }
    }

    impl IntoFfiError for SubmitVerificationError
    where
        Self: LogSafeDisplay,
    {
        fn into_ffi_error(self) -> impl Into<SignalFfiError> {
            let code = match &self {
                Self::InvalidSessionId => SignalErrorCode::RegistrationInvalidSessionId,
                Self::SessionNotFound => SignalErrorCode::RegistrationSessionNotFound,
                Self::NotReadyForVerification(_) => {
                    SignalErrorCode::RegistrationNotReadyForVerification
                }
            };
            SimpleError::new(code, self.to_string())
        }
    }

    impl IntoFfiError for CheckSvr2CredentialsError
    where
        Self: LogSafeDisplay,
    {
        fn into_ffi_error(self) -> impl Into<SignalFfiError> {
            let code = match &self {
                Self::CredentialsCouldNotBeParsed => {
                    SignalErrorCode::RegistrationCredentialsCouldNotBeParsed
                }
            };
            SimpleError::new(code, self.to_string())
        }
    }

    impl IntoFfiError for RegisterAccountError
    where
        Self: LogSafeDisplay,
    {
        fn into_ffi_error(self) -> impl Into<SignalFfiError> {
            let code = match &self {
                Self::DeviceTransferIsPossibleButNotSkipped => {
                    SignalErrorCode::RegistrationDeviceTransferPossible
                }
                Self::RegistrationRecoveryVerificationFailed => {
                    SignalErrorCode::RegistrationRecoveryVerificationFailed
                }
                Self::RequestRejected => SignalErrorCode::RegisterAccountRequestRejected,
                Self::InvalidSession => SignalErrorCode::RegistrationInvalidSession,
                Self::InvalidReceipt => SignalErrorCode::RegistrationInvalidReceipt,
                Self::RecoveryPasswordRequired => {
                    SignalErrorCode::RegistrationRecoveryPasswordRequired
                }
                Self::OneTimePasswordRequired => {
                    SignalErrorCode::RegistrationOneTimePasswordRequired
                }
                Self::RegistrationLock(_) => {
                    // Re-match as owned.
                    return SignalFfiError::from(
                        assert_matches!(self, Self::RegistrationLock(inner) => inner),
                    );
                }
            };
            SimpleError::new(code, self.to_string()).into()
        }
    }

    impl FfiError for RegistrationLock {
        fn describe(&self) -> Cow<'_, str> {
            "registration lock is enabled".into()
        }

        fn code(&self) -> SignalErrorCode {
            SignalErrorCode::RegistrationLock
        }

        fn provide_registration_lock(&self) -> Result<&RegistrationLock, WrongErrorKind> {
            Ok(self)
        }
    }
}

impl IntoFfiError for http::uri::InvalidUri {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        SimpleError::new(
            SignalErrorCode::InvalidArgument,
            format!("invalid argument: {self}"),
        )
    }
}

#[cfg(feature = "signal-media")]
impl IntoFfiError for signal_media::sanitize::mp4::Error {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        match self {
            Self::Io(e) => e.into_ffi_error().into(),
            Self::Parse(e) => {
                use signal_media::sanitize::mp4::ParseError;
                let code = match e.kind {
                    ParseError::InvalidBoxLayout
                    | ParseError::InvalidInput
                    | ParseError::MissingRequiredBox { .. }
                    | ParseError::TruncatedBox => SignalErrorCode::InvalidMediaInput,

                    ParseError::UnsupportedBoxLayout
                    | ParseError::UnsupportedBox { .. }
                    | ParseError::UnsupportedFormat { .. } => {
                        SignalErrorCode::UnsupportedMediaInput
                    }
                };
                SimpleError::new(code, format!("Mp4 sanitizer failed to parse mp4 file: {e}"))
                    .into()
            }
        }
    }
}

#[cfg(feature = "signal-media")]
impl IntoFfiError for signal_media::sanitize::webp::Error {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        match self {
            Self::Io(e) => e.into_ffi_error().into(),
            Self::Parse(e) => {
                use signal_media::sanitize::webp::ParseError;
                let code = match e.kind {
                    ParseError::InvalidChunkLayout
                    | ParseError::InvalidInput
                    | ParseError::InvalidVp8lPrefixCode
                    | ParseError::MissingRequiredChunk { .. }
                    | ParseError::TruncatedChunk => SignalErrorCode::InvalidMediaInput,

                    ParseError::UnsupportedChunk { .. }
                    | ParseError::UnsupportedVp8lVersion { .. } => {
                        SignalErrorCode::UnsupportedMediaInput
                    }
                };
                SimpleError::new(
                    code,
                    format!("WebP sanitizer failed to parse webp file: {e}"),
                )
                .into()
            }
        }
    }
}

impl FfiError for libsignal_message_backup::ReadError {
    fn describe(&self) -> Cow<'_, str> {
        self.to_string().into()
    }

    fn code(&self) -> SignalErrorCode {
        SignalErrorCode::BackupValidation
    }

    fn provide_unknown_fields(&self) -> Result<Vec<String>, WrongErrorKind> {
        Ok(self
            .found_unknown_fields
            .iter()
            .map(ToString::to_string)
            .collect())
    }
}

impl IntoFfiError for NullPointerError {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        SimpleError::new(SignalErrorCode::NullParameter, "null pointer")
    }
}

impl IntoFfiError for UnexpectedPanic {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        SimpleError::new(
            SignalErrorCode::InternalError,
            format!("unexpected panic: {}", describe_panic(&self.0)),
        )
    }
}

impl IntoFfiError for std::str::Utf8Error {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        SimpleError::new(SignalErrorCode::InvalidUtf8String, "invalid UTF8 string")
    }
}

impl IntoFfiError for FutureCancelled {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        SimpleError::new(SignalErrorCode::Cancelled, "cancelled")
    }
}

#[derive(Debug)]
struct SvrRestoreFailed {
    tries_remaining: u32,
}

impl FfiError for SvrRestoreFailed {
    fn describe(&self) -> Cow<'_, str> {
        format!(
            "Failure to restore data; {} tries remaining",
            self.tries_remaining
        )
        .into()
    }

    fn code(&self) -> SignalErrorCode {
        SignalErrorCode::SvrRestoreFailed
    }

    fn provide_tries_remaining(&self) -> Result<u32, WrongErrorKind> {
        Ok(self.tries_remaining)
    }
}

impl IntoFfiError for libsignal_net::svrb::Error
where
    Self: LogSafeDisplay,
{
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        use libsignal_net::infra::ws::WebSocketConnectError;
        match self {
            e @ Self::AllConnectionAttemptsFailed => {
                SimpleError::new(SignalErrorCode::ConnectionFailed, e.to_string()).into()
            }
            Self::Connect(e) => match e {
                WebSocketConnectError::Transport(e) => {
                    SimpleError::new(SignalErrorCode::IoError, format!("IO error: {e}")).into()
                }
                WebSocketConnectError::WebSocketError(e) => {
                    SimpleError::new(SignalErrorCode::WebSocket, format!("WebSocket error: {e}"))
                        .into()
                }
            },
            Self::RateLimited(inner) => inner.into_ffi_error().into(),
            Self::Service(e) => {
                SimpleError::new(SignalErrorCode::WebSocket, format!("WebSocket error: {e}")).into()
            }
            Self::AttestationError(inner) => inner.into_ffi_error().into(),
            e @ Self::Protocol(_) => {
                SimpleError::new(SignalErrorCode::NetworkProtocol, e.to_string()).into()
            }
            Self::RestoreFailed(tries_remaining) => SvrRestoreFailed { tries_remaining }.into(),
            e @ Self::DataMissing => {
                SimpleError::new(SignalErrorCode::SvrDataMissing, e.to_string()).into()
            }
            e @ (Self::PreviousBackupDataInvalid
            | Self::MetadataInvalid(_)
            | Self::DecryptionError(_)) => {
                SimpleError::new(SignalErrorCode::InvalidArgument, e.to_string()).into()
            }
        }
    }
}

pub type SignalFfiResult<T> = Result<T, SignalFfiError>;

/// Represents an error returned by a callback, following the C conventions that 0 means "success".
#[derive(Debug)]
pub struct CallbackError {
    value: std::num::NonZeroI32,
}

impl CallbackError {
    /// Returns `Ok(())` if `value` is zero; otherwise, wraps the value in `Self` as an error.
    pub fn check(value: i32) -> Result<(), Self> {
        match std::num::NonZeroI32::try_from(value).ok() {
            None => Ok(()),
            Some(value) => Err(Self { value }),
        }
    }

    pub fn log_on_error(operation: &str, value: i32) {
        match Self::check(value) {
            Ok(()) => {}
            Err(value) => log::error!("failed '{operation}' with {value}"),
        }
    }
}

impl fmt::Display for CallbackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "error code {}", self.value)
    }
}

impl std::error::Error for CallbackError {}

impl From<WithContext<CallbackError>> for SignalProtocolError {
    fn from(value: WithContext<CallbackError>) -> Self {
        let WithContext { operation, inner } = value;
        SignalProtocolError::for_application_callback(operation)(inner)
    }
}

/// This is overly general, but in practice is only used to handle errors converting callback
/// results.
impl From<WithContext<SignalFfiError>> for SignalProtocolError {
    fn from(value: WithContext<SignalFfiError>) -> Self {
        let WithContext {
            operation: _,
            inner,
        } = value;
        SignalProtocolError::FfiBindingError(inner.to_string())
    }
}

impl From<WithContext<CallbackError>> for std::io::Error {
    fn from(value: WithContext<CallbackError>) -> Self {
        std::io::Error::other(SignalProtocolError::from(value))
    }
}

/// This is overly general, but in practice is only used to handle errors converting callback
/// results.
impl From<WithContext<SignalFfiError>> for std::io::Error {
    fn from(value: WithContext<SignalFfiError>) -> Self {
        let WithContext {
            operation: _,
            inner,
        } = value;
        std::io::Error::other(inner.to_string())
    }
}

impl IntoFfiError for libsignal_net_chat::grpc::usernames::UsernameNotSet {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        SimpleError::new(SignalErrorCode::UsernameNotSet, self.to_string())
    }
}

impl IntoFfiError for libsignal_net_chat::grpc::usernames::ConfirmUsernameError {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        use libsignal_net_chat::grpc::usernames::ConfirmUsernameError;
        let code = match self {
            ConfirmUsernameError::ReservationNotFound => {
                SignalErrorCode::UsernameReservationNotFound
            }
            ConfirmUsernameError::UsernameNotAvailable => SignalErrorCode::UsernameNotAvailable,
        };
        SimpleError::new(code, self.to_string())
    }
}

impl FfiError for login_purchase::ReceiptCredentialError {
    fn provide_charge_failure(&self) -> Result<Option<ChargeFailure>, WrongErrorKind> {
        if let Self::PaymentRequired { charge_failure } = self {
            Ok(charge_failure.as_ref().map(|x| (**x).clone()))
        } else {
            Err(WrongErrorKind)
        }
    }

    fn describe(&self) -> Cow<'_, str> {
        self.to_string().into()
    }

    fn code(&self) -> SignalErrorCode {
        match self {
            Self::PaymentStillProcessing => {
                SignalErrorCode::ReceiptCredentialErrorPaymentStillProcessing
            }
            Self::PaymentRequired { .. } => SignalErrorCode::ReceiptCredentialErrorPaymentRequired,
            Self::PaymentNotFound => SignalErrorCode::ReceiptCredentialErrorPaymentNotFound,
            Self::ReceiptAlreadyIssued => {
                SignalErrorCode::ReceiptCredentialErrorReceiptAlreadyIssued
            }
        }
    }
}

impl FfiError for subscriptions::ReceiptCredentialError {
    fn provide_charge_failure(&self) -> Result<Option<ChargeFailure>, WrongErrorKind> {
        if let Self::PaymentRequired { charge_failure } = self {
            Ok(charge_failure.as_ref().map(|x| (**x).clone()))
        } else {
            Err(WrongErrorKind)
        }
    }

    fn describe(&self) -> Cow<'_, str> {
        self.to_string().into()
    }

    fn code(&self) -> SignalErrorCode {
        match self {
            Self::NoPaidInvoice => SignalErrorCode::ReceiptCredentialErrorPaymentStillProcessing,
            Self::PaymentRequired { .. } => SignalErrorCode::ReceiptCredentialErrorPaymentRequired,
            Self::SubscriberNotFound => SignalErrorCode::ReceiptCredentialErrorPaymentNotFound,
            Self::ReceiptAlreadyIssued => {
                SignalErrorCode::ReceiptCredentialErrorReceiptAlreadyIssued
            }
        }
    }
}

impl IntoFfiError for libsignal_net_chat::grpc::accounts::GenerateTotpKeyError {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        let code = match self {
            Self::TooManyTotpKeys => SignalErrorCode::TooManyTotpKeys,
            Self::TooManyMfaKeys => SignalErrorCode::TooManyMfaKeys,
        };
        SimpleError::new(code, self.to_string())
    }
}

impl IntoFfiError for libsignal_net_chat::grpc::accounts::ConfirmTotpKeyError {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        let code = match self {
            Self::OneTimePasswordNotVerified => SignalErrorCode::MfaNotVerified,
            Self::TooManyMfaKeys => SignalErrorCode::TooManyMfaKeys,
        };
        SimpleError::new(code, self.to_string())
    }
}

impl IntoFfiError for libsignal_net_chat::grpc::accounts::StartWebAuthnRegistrationError {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        let code = match self {
            Self::TooManyMfaKeys => SignalErrorCode::TooManyMfaKeys,
        };
        SimpleError::new(code, self.to_string())
    }
}

impl IntoFfiError for CreateStripeBoostError {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        let code = match self {
            CreateStripeBoostError::InvalidSelection => SignalErrorCode::InvalidDonationSelection,
            CreateStripeBoostError::InvalidDonationPermit => SignalErrorCode::InvalidDonationPermit,
        };
        SimpleError::new(code, self.to_string())
    }
}

impl IntoFfiError for libsignal_net_chat::grpc::accounts::FinishWebAuthnRegistrationError {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        let code = match self {
            Self::WebAuthnRegistrationUnsuccessful => {
                SignalErrorCode::WebAuthnRegistrationUnsuccessful
            }
            Self::TooManyMfaKeys => SignalErrorCode::TooManyMfaKeys,
        };
        SimpleError::new(code, self.to_string())
    }
}

impl IntoFfiError for libsignal_net_chat::grpc::accounts::MfaKeyNotFound {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        SimpleError::new(SignalErrorCode::MfaKeyNotFound, self.to_string())
    }
}

impl IntoFfiError for libsignal_net_chat::grpc::credentials::PhoneNumberMismatch {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        SimpleError::new(SignalErrorCode::PhoneNumberMismatch, self.to_string())
    }
}

impl IntoFfiError for libsignal_net_chat::grpc::accounts::MfaVerificationFailed {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        SimpleError::new(SignalErrorCode::MfaNotVerified, self.to_string())
    }
}

impl IntoFfiError for libsignal_net_chat::api::profiles::ProfileKeyCredentialRequestError {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        let code = match self {
            Self::AuthFailed => SignalErrorCode::RequestUnauthorized,
            Self::ProfileNotFound => SignalErrorCode::ProfileNotFound,
        };
        SimpleError::new(code, self.to_string())
    }
}

impl IntoFfiError for libsignal_net_chat::grpc::donations::RedeemDonationReceiptFailure {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        let code = match self {
            Self::InvalidReceipt => SignalErrorCode::InvalidReceipt,
            Self::AlreadyRedeemed => SignalErrorCode::ReceiptAlreadyRedeemed,
        };
        SimpleError::new(code, self.to_string())
    }
}

impl IntoFfiError for crate::provisioning::ProvisioningOrArgumentError {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        match self {
            Self::Provisioning(e) => SignalFfiError::from(e),
            Self::Argument(e) => SignalFfiError::from(e),
        }
    }
}

impl<E> IntoFfiError for crate::support::RequestOrArgumentError<E>
where
    libsignal_net_chat::api::RequestError<E>: IntoFfiError,
{
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        match self {
            Self::Request(e) => SignalFfiError::from(e),
            Self::Argument(e) => SignalFfiError::from(e),
        }
    }
}

impl IntoFfiError
    for libsignal_net_chat::grpc::profiles::InvalidAvatarUploadCredentialPresentation
{
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        SimpleError::new(
            SignalErrorCode::InvalidAvatarUploadCredentialPresentation,
            self.to_string(),
        )
    }
}

impl IntoFfiError for libsignal_net_chat::grpc::profiles::AccountMissingZkCredentialKey {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        SimpleError::new(
            SignalErrorCode::AccountMissingZkCredentialKey,
            self.to_string(),
        )
    }
}

impl IntoFfiError for libsignal_net_chat::grpc::profiles::GetCapabilitiesError {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        SimpleError::new(
            match &self {
                libsignal_net_chat::grpc::profiles::GetCapabilitiesError::AccountNotFound => SignalErrorCode::ServiceIdNotFound,
                libsignal_net_chat::grpc::profiles::GetCapabilitiesError::FailedUnidentifiedAuthorization => SignalErrorCode::RequestUnauthorized,
            },
            self.to_string(),
        )
    }
}

impl IntoFfiError for AuthGetProfileError {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        SimpleError::new(
            match self {
                AuthGetProfileError::ProfileNotFound => SignalErrorCode::ProfileNotFound,
                AuthGetProfileError::ProfileDecodeError { log_safe: _ } => {
                    SignalErrorCode::ProfileCantBeDecoded
                }
            },
            self.to_string(),
        )
    }
}

impl IntoFfiError for UnauthGetProfileError {
    fn into_ffi_error(self) -> impl Into<SignalFfiError> {
        SimpleError::new(
            match self {
                UnauthGetProfileError::ProfileNotFound => SignalErrorCode::ProfileNotFound,
                UnauthGetProfileError::ProfileDecodeError { log_safe: _ } => {
                    SignalErrorCode::ProfileCantBeDecoded
                }
                UnauthGetProfileError::FailedUnidentifiedAuthorization => {
                    SignalErrorCode::RequestUnauthorized
                }
            },
            self.to_string(),
        )
    }
}

impl FfiError for SetProfileError {
    fn describe(&self) -> Cow<'_, str> {
        self.to_string().into()
    }

    fn code(&self) -> SignalErrorCode {
        match self {
            SetProfileError::InvalidProfile(_) => SignalErrorCode::SetProfileInvalidProfile,
            SetProfileError::ExpectedDataWriteConflict => {
                SignalErrorCode::SetProfileExpectedDataWriteConflict
            }
            SetProfileError::ExpectedVersionWriteConflict { .. } => {
                SignalErrorCode::SetProfileExpectedVersionWriteConflict
            }
            SetProfileError::PaymentsForbiddenInRegion => {
                SignalErrorCode::SetProfilePaymentsForbiddenInRegion
            }
            SetProfileError::IndeterminatePhoneNumberSharingDisallowedOnOutgoingProfiles => {
                SignalErrorCode::InvalidArgument
            }
        }
    }

    fn provide_current_profile_version(&self) -> Result<Option<ProfileKeyVersion>, WrongErrorKind> {
        if let SetProfileError::ExpectedVersionWriteConflict {
            current_profile_version,
        } = self
        {
            Ok(*current_profile_version)
        } else {
            Err(WrongErrorKind)
        }
    }

    fn provide_profile_validation_error(
        &self,
    ) -> Result<crate::net::chat::remote_derives::ProfileValidationErrorInternal, WrongErrorKind>
    {
        if let SetProfileError::InvalidProfile(e) = self {
            Ok((*e).into())
        } else {
            Err(WrongErrorKind)
        }
    }
}
