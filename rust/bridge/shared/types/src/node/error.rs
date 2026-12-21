//
// Copyright 2021 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

use std::borrow::Cow;
use std::fmt;

use libsignal_net::infra::errors::{RetryLater, TransportConnectError};
use libsignal_net::infra::ws::WebSocketConnectError;
use libsignal_net_chat::api::backups::{BackupAuthCredentialRejected, GetUploadFormFailure};
use libsignal_net_chat::api::messages::UploadTooLarge;
use libsignal_net_chat::grpc::devices::DeviceIdNotFoundInAccount;
use libsignal_net_chat::grpc::keys::{GetPreKeysFailure, PreKeysNotFound};
use libsignal_net_chat::grpc::one_time_donations::CreateStripeBoostError;
use libsignal_net_chat::grpc::profiles::{
    AuthGetProfileError, ProfileValidationError, SetProfileError, UnauthGetProfileError,
};
use libsignal_net_chat::grpc::usernames::UsernameNotAvailable;
use libsignal_net_chat::grpc::{login_purchase, subscriptions};
use neon::thread::LocalKey;
#[cfg(feature = "signal-media")]
use signal_media::sanitize::mp4::{Error as Mp4Error, ParseError as Mp4ParseError};
#[cfg(feature = "signal-media")]
use signal_media::sanitize::webp::{Error as WebpError, ParseError as WebpParseError};

use super::*;
use crate::support::{IllegalArgumentError, WithContext};

static ERRORS_MODULE: LocalKey<Root<JsObject>> = LocalKey::new();
const ERROR_CLASS_NAME: &str = "LibSignalErrorBase";

#[expect(non_snake_case)]
fn node_registerErrors(mut cx: FunctionContext) -> JsResult<JsValue> {
    let errors_module = cx.argument::<JsObject>(0)?;
    _ = ERRORS_MODULE.get_or_try_init(&mut cx, |cx| {
        Ok::<_, std::convert::Infallible>(errors_module.root(cx))
    });
    Ok(cx.undefined().upcast())
}
node_register!(registerErrors);

fn no_extra_properties<'cx>(cx: &mut Cx<'cx>) -> JsResult<'cx, JsValue> {
    Ok(cx.undefined().upcast())
}

fn new_js_error<'cx>(
    cx: &mut Cx<'cx>,
    name: Option<&str>,
    message: &str,
    operation: &str,
    make_extra_props: impl FnOnce(&mut Cx<'cx>) -> JsResult<'cx, JsValue>,
) -> Handle<'cx, JsError> {
    let result = cx.try_catch(|cx| {
        let errors_module: Handle<JsObject> = match ERRORS_MODULE.get(cx) {
            Some(root) => root.to_inner(cx),
            None => cx.throw_error("registerErrors not called")?,
        };
        let error_class: Handle<JsFunction> = errors_module.get(cx, ERROR_CLASS_NAME)?;
        let name_arg = match name {
            Some(name) => cx.string(name).upcast::<JsValue>(),
            None => cx.undefined().upcast(),
        };
        let extra_props_arg = make_extra_props(cx)?;

        let args = (
            cx.string(message),
            name_arg,
            cx.string(operation),
            extra_props_arg,
        );
        error_class.construct_with(cx).args(args).apply(cx)
    });
    result.unwrap_or_else(|failure| {
        let failure_str = failure.to_string(cx).map(|s| s.value(cx)).ok();
        let failure_msg = failure_str.as_deref().unwrap_or("(could not print error)");

        let name = name.unwrap_or("LibSignalError");
        log::warn!("could not construct {name}: {failure_msg}");

        // Make sure we still throw something.
        JsError::error(cx, message).expect("JsError::error only returns Ok")
    })
}

/// [`std::error::Error`] implementer that wraps a thrown value.
#[derive(Debug, Default)]
pub struct ThrownException {
    error: Option<Root<JsError>>,
    message: String,
}

impl ThrownException {
    pub fn from_value<'a>(cx: &mut FunctionContext<'a>, error: Handle<'a, JsValue>) -> Self {
        let message = error
            .to_string(cx)
            .map(|s| s.value(cx))
            .unwrap_or_else(|_: neon::result::Throw| "<unknown JavaScript error>".into());
        let error = error.downcast::<JsError, _>(cx).ok().map(|e| e.root(cx));
        Self { error, message }
    }
}

impl From<&str> for ThrownException {
    fn from(value: &str) -> Self {
        Self {
            error: None,
            message: value.to_owned(),
        }
    }
}

impl std::fmt::Display for ThrownException {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for ThrownException {}

/// Describes how to convert a Rust error into a JavaScript error.
///
/// Errors that do not delegate to other errors, customize their messages, or provide extra
/// properties can implement [`SimpleNodeError`] instead.
///
/// See also `Errors.ts`.
pub trait SignalNodeError {
    fn into_throwable<'cx>(self, cx: &mut Cx<'cx>, operation_name: &str) -> Handle<'cx, JsError>;
}

/// Provides a simple [`SignalNodeError`] implementation.
///
/// Implementing types get a straightforward blanket implementation of
/// [`SignalNodeError`] that converts to a generic error with
/// [`self.to_string()`](ToString::to_string) as the error message.
pub trait SimpleNodeError: ToString {
    /// The specific error code the resulting object will use, with `None` representing a generic
    /// failure.
    fn js_error_name(&self) -> Option<&'static str> {
        None
    }
}

impl<S: SimpleNodeError> SignalNodeError for S {
    fn into_throwable<'cx>(self, cx: &mut Cx<'cx>, operation_name: &str) -> Handle<'cx, JsError> {
        let message = self.to_string();
        let name = self.js_error_name();
        new_js_error(cx, name, &message, operation_name, no_extra_properties)
    }
}

const INVALID_MEDIA_INPUT: &str = "InvalidMediaInput";
const IO_ERROR: &str = "IoError";
const UNSUPPORTED_MEDIA_INPUT: &str = "UnsupportedMediaInput";

impl SimpleNodeError for IllegalArgumentError {}

impl SignalNodeError for SignalProtocolError {
    fn into_throwable<'cx>(self, cx: &mut Cx<'cx>, operation_name: &str) -> Handle<'cx, JsError> {
        let message = self.to_string();
        match self {
            SignalProtocolError::DuplicatedMessage(..) => new_js_error(
                cx,
                Some("DuplicatedMessage"),
                &message,
                operation_name,
                no_extra_properties,
            ),
            SignalProtocolError::SealedSenderSelfSend => new_js_error(
                cx,
                Some("SealedSenderSelfSend"),
                &message,
                operation_name,
                no_extra_properties,
            ),
            SignalProtocolError::UntrustedIdentity(addr) => {
                let make_extra_props = |cx: &mut Cx<'cx>| {
                    let props = cx.empty_object();
                    let addr_string = cx.string(addr.name());
                    props.prop(cx, "_addr").set(addr_string)?;
                    Ok(props.upcast())
                };
                new_js_error(
                    cx,
                    Some("UntrustedIdentity"),
                    &message,
                    operation_name,
                    make_extra_props,
                )
            }
            SignalProtocolError::InvalidRegistrationId(addr, _value) => {
                let make_extra_props = |cx: &mut Cx<'cx>| {
                    let props = cx.empty_object();
                    let addr = addr.clone().convert_into(cx)?;
                    props.prop(cx, "_addr").set(addr)?;
                    Ok(props.upcast())
                };
                new_js_error(
                    cx,
                    Some("InvalidRegistrationId"),
                    &message,
                    operation_name,
                    make_extra_props,
                )
            }
            SignalProtocolError::InvalidProtocolAddress { name, device_id } => {
                let make_extra_props = |cx: &mut Cx<'cx>| {
                    let props = cx.empty_object();
                    let name = cx.string(name);
                    props.prop(cx, "name").set(name)?;
                    let device_id = cx.number(device_id);
                    props.prop(cx, "deviceId").set(device_id)?;
                    Ok(props.upcast())
                };
                new_js_error(
                    cx,
                    Some("InvalidProtocolAddress"),
                    &message,
                    operation_name,
                    make_extra_props,
                )
            }
            SignalProtocolError::InvalidSessionStructure(..) => new_js_error(
                cx,
                Some("InvalidSession"),
                &message,
                operation_name,
                no_extra_properties,
            ),
            SignalProtocolError::InvalidSenderKeySession { distribution_id } => {
                let make_extra_props = |cx: &mut Cx<'cx>| {
                    let props = cx.empty_object();
                    let distribution_id_str =
                        cx.string(format!("{:x}", distribution_id.as_hyphenated()));
                    props.prop(cx, "distribution_id").set(distribution_id_str)?;
                    Ok(props.upcast())
                };
                new_js_error(
                    cx,
                    Some("InvalidSenderKeySession"),
                    &message,
                    operation_name,
                    make_extra_props,
                )
            }
            _ => new_js_error(cx, None, &message, operation_name, no_extra_properties),
        }
    }
}

impl SimpleNodeError for libsignal_protocol::FingerprintError {}

impl SimpleNodeError for device_transfer::Error {}

impl SimpleNodeError for attest::hsm_enclave::Error {}

impl SimpleNodeError for attest::enclave::Error {}

impl SimpleNodeError for signal_crypto::Error {}

impl SimpleNodeError for libsignal_provisioning::ProvisioningError {
    fn js_error_name(&self) -> Option<&'static str> {
        match self {
            Self::InvalidProtobuf
            | Self::MalformedPubkey
            | Self::MalformedBody
            | Self::InvalidBodyVer(_)
            | Self::NonContributoryKey
            | Self::InvalidPubkeyVer(_)
            | Self::InvalidMac
            | Self::InvalidPadding
            | Self::InvalidHpkeSealedMessage => Some("InvalidProvisioningMessage"),
            Self::PublicKeyHashMismatch => Some("ProvisioningPublicKeyMismatch"),
        }
    }
}

impl SimpleNodeError for libsignal_account_keys::Error {}

impl SignalNodeError for libsignal_net::svr2::Error {
    fn into_throwable<'cx>(self, cx: &mut Cx<'cx>, operation_name: &str) -> Handle<'cx, JsError> {
        let (name, make_props) = match &self {
            Self::Service(_)
            | Self::AllConnectionAttemptsFailed
            | Self::Connect(_)
            | Self::Protocol(_) => (Some(IO_ERROR), None),
            Self::RateLimited(inner) => return inner.into_throwable(cx, operation_name),
            Self::AttestationError(_) => (Some("SvrAttestationError"), None),
            Self::RestoreFailed { tries_left } => {
                let tries_remaining = *tries_left;
                (
                    Some("SvrRestoreFailed"),
                    Some(move |cx: &mut Cx<'cx>| {
                        let props = cx.empty_object();
                        let tries_remaining = tries_remaining.convert_into(cx)?;
                        props.prop(cx, "triesRemaining").set(tries_remaining)?;
                        Ok(props.upcast())
                    }),
                )
            }
            Self::DataMissing => (Some("SvrDataMissing"), None),
            Self::DecryptionError => (Some("SvrInvalidData"), None),
            Self::DataMismatch => (Some("SvrDataMismatch"), None),
        };

        let message = self.to_string();
        match make_props {
            Some(f) => new_js_error(cx, name, &message, operation_name, f),
            None => new_js_error(cx, name, &message, operation_name, no_extra_properties),
        }
    }
}

impl SignalNodeError for libsignal_net::svrb::Error {
    fn into_throwable<'cx>(self, cx: &mut Cx<'cx>, operation_name: &str) -> Handle<'cx, JsError> {
        let (name, make_props) = match &self {
            Self::Service(_)
            | Self::AllConnectionAttemptsFailed
            | Self::Connect(_)
            | Self::Protocol(_) => (Some(IO_ERROR), None),
            Self::RateLimited(inner) => return inner.into_throwable(cx, operation_name),
            Self::AttestationError(_) => (Some("SvrAttestationError"), None),
            Self::RestoreFailed(tries_remaining) => (
                Some("SvrRestoreFailed"),
                Some(move |cx: &mut Cx<'cx>| {
                    let props = cx.empty_object();
                    let tries_remaining = tries_remaining.convert_into(cx)?;
                    props.prop(cx, "triesRemaining").set(tries_remaining)?;
                    Ok(props.upcast())
                }),
            ),
            Self::DataMissing => (Some("SvrDataMissing"), None),
            Self::PreviousBackupDataInvalid => (Some("SvrInvalidData"), None),
            Self::MetadataInvalid(_) => (Some("SvrInvalidData"), None),
            Self::DecryptionError(_) => (Some("SvrInvalidData"), None),
        };

        let message = self.to_string();
        match make_props {
            Some(f) => new_js_error(cx, name, &message, operation_name, f),
            None => new_js_error(cx, name, &message, operation_name, no_extra_properties),
        }
    }
}

impl SimpleNodeError for zkgroup::ZkGroupVerificationFailure {}

impl SimpleNodeError for zkgroup::ZkGroupDeserializationFailure {}

impl SimpleNodeError for usernames::UsernameError {
    fn js_error_name(&self) -> Option<&'static str> {
        Some(match self {
            Self::BadNicknameCharacter => "BadNicknameCharacter",
            Self::NicknameTooShort => "NicknameTooShort",
            Self::NicknameTooLong => "NicknameTooLong",
            Self::NicknameCannotBeEmpty => "NicknameCannotBeEmpty",
            Self::NicknameCannotStartWithDigit => "CannotStartWithDigit",
            Self::MissingSeparator => "MissingSeparator",
            Self::DiscriminatorCannotBeEmpty => "DiscriminatorCannotBeEmpty",
            Self::DiscriminatorCannotBeZero => "DiscriminatorCannotBeZero",
            Self::DiscriminatorCannotBeSingleDigit => "DiscriminatorCannotBeSingleDigit",
            Self::DiscriminatorCannotHaveLeadingZeros => "DiscriminatorCannotHaveLeadingZeros",
            Self::BadDiscriminatorCharacter => "BadDiscriminatorCharacter",
            Self::DiscriminatorTooLarge => "DiscriminatorTooLarge",
        })
    }
}

impl SimpleNodeError for usernames::ProofVerificationFailure {}

impl SimpleNodeError for usernames::UsernameLinkError {
    fn js_error_name(&self) -> Option<&'static str> {
        match self {
            Self::InputDataTooLong => Some("InputDataTooLong"),
            Self::InvalidEntropyDataLength => Some("InvalidEntropyDataLength"),
            Self::UsernameLinkDataTooShort
            | Self::HmacMismatch
            | Self::BadCiphertext
            | Self::InvalidDecryptedDataStructure => Some("InvalidUsernameLinkEncryptedData"),
        }
    }
}

#[cfg(feature = "signal-media")]
impl SimpleNodeError for Mp4Error {
    fn js_error_name(&self) -> Option<&'static str> {
        Some(match self {
            Mp4Error::Io(_) => IO_ERROR,
            Mp4Error::Parse(err) => match err.kind {
                Mp4ParseError::InvalidBoxLayout
                | Mp4ParseError::InvalidInput
                | Mp4ParseError::MissingRequiredBox(_)
                | Mp4ParseError::TruncatedBox => INVALID_MEDIA_INPUT,
                Mp4ParseError::UnsupportedBox(_)
                | Mp4ParseError::UnsupportedBoxLayout
                | Mp4ParseError::UnsupportedFormat(_) => UNSUPPORTED_MEDIA_INPUT,
            },
        })
    }
}

#[cfg(feature = "signal-media")]
impl SimpleNodeError for WebpError {
    fn js_error_name(&self) -> Option<&'static str> {
        Some(match self {
            WebpError::Io(_) => IO_ERROR,
            WebpError::Parse(err) => match err.kind {
                WebpParseError::InvalidChunkLayout
                | WebpParseError::InvalidInput
                | WebpParseError::InvalidVp8lPrefixCode
                | WebpParseError::MissingRequiredChunk(_)
                | WebpParseError::TruncatedChunk => INVALID_MEDIA_INPUT,
                WebpParseError::UnsupportedChunk(_) | WebpParseError::UnsupportedVp8lVersion(_) => {
                    UNSUPPORTED_MEDIA_INPUT
                }
            },
        })
    }
}

impl SignalNodeError for std::io::Error {
    fn into_throwable<'cx>(
        mut self,
        cx: &mut Cx<'cx>,
        _operation_name: &str,
    ) -> Handle<'cx, JsError> {
        let exception = (self.kind() == std::io::ErrorKind::Other)
            .then(|| {
                self.get_mut()
                    .and_then(|e| e.downcast_mut::<ThrownException>())
            })
            .flatten()
            .map(std::mem::take);

        let error_string = match exception {
            Some(ThrownException {
                error: Some(e),
                message: _,
            }) => return e.into_inner(cx),
            Some(ThrownException {
                error: None,
                message,
            }) => message,
            None => self.to_string(),
        };
        JsError::error(cx, error_string).expect("JsError::error always returns Ok")
    }
}

impl SignalNodeError for libsignal_net::chat::ConnectError {
    fn into_throwable<'cx>(self, cx: &mut Cx<'cx>, operation_name: &str) -> Handle<'cx, JsError> {
        let name = match self {
            Self::AppExpired => "AppExpired",
            Self::DeviceDeregistered => "DeviceDelinked",
            Self::RetryLater(retry_later) => {
                return retry_later.into_throwable(cx, operation_name);
            }
            // Special case for self-signed certs, in case the app wants to tell the user to switch
            // networks.
            Self::WebSocket(WebSocketConnectError::Transport(
                TransportConnectError::SslFailedHandshake(ref reason),
            )) if reason.is_possible_captive_network() => "PossibleCaptiveNetwork",
            Self::WebSocket(_)
            | Self::Timeout
            | Self::AllAttemptsFailed
            | Self::InvalidConnectionConfiguration =>
            // TODO: Distinguish retryable errors from proper failures?
            {
                IO_ERROR
            }
        };
        let message = self.to_string();
        new_js_error(
            cx,
            Some(name),
            &message,
            operation_name,
            no_extra_properties,
        )
    }
}

impl SimpleNodeError for libsignal_net::chat::SendError {
    fn js_error_name(&self) -> Option<&'static str> {
        match self {
            Self::Disconnected => Some("ChatServiceInactive"),
            Self::ConnectionInvalidated => Some("ConnectionInvalidated"),
            Self::ConnectedElsewhere => Some("ConnectedElsewhere"),
            Self::WebSocket(_)
            | Self::IncomingDataInvalid
            | Self::RequestHasInvalidHeader
            | Self::RequestTimedOut =>
            // TODO: Distinguish retryable errors from proper failures?
            {
                Some(IO_ERROR)
            }
        }
    }
}

impl SignalNodeError for libsignal_net::infra::errors::RetryLater {
    fn into_throwable<'cx>(self, cx: &mut Cx<'cx>, operation_name: &str) -> Handle<'cx, JsError> {
        let properties = move |cx: &mut Cx<'cx>| {
            let props = cx.empty_object();
            let retry_after = self.retry_after_seconds.convert_into(cx)?;
            props.prop(cx, "retryAfterSecs").set(retry_after)?;
            Ok(props.upcast())
        };
        let message = self.to_string();
        new_js_error(
            cx,
            Some("RateLimitedError"),
            &message,
            operation_name,
            properties,
        )
    }
}

impl SignalNodeError for libsignal_net_chat::api::RateLimitChallenge {
    fn into_throwable<'cx>(self, cx: &mut Cx<'cx>, operation_name: &str) -> Handle<'cx, JsError> {
        let message = self.to_string();
        let Self {
            token,
            options,
            retry_later,
        } = self;
        let properties = move |cx: &mut Cx<'cx>| {
            let token = cx.string(token);
            let options = options.into_boxed_slice().convert_into(cx)?.upcast();
            let set_constructor: Handle<'_, JsFunction> = cx.global("Set")?;
            let options = set_constructor.construct(cx, [options])?;
            let props = cx.empty_object();
            let retry_later = retry_later
                .map(
                    |RetryLater {
                         retry_after_seconds,
                     }| cx.number(retry_after_seconds),
                )
                .map(|x| x.as_value(cx))
                .unwrap_or_else(|| cx.null().as_value(cx));
            props.prop(cx, "token").set(token)?;
            props.prop(cx, "options").set(options)?;
            props.prop(cx, "retryAfterSecs").set(retry_later)?;
            Ok(props.upcast())
        };
        new_js_error(
            cx,
            Some("RateLimitChallengeError"),
            &message,
            operation_name,
            properties,
        )
    }
}

impl SimpleNodeError for http::uri::InvalidUri {
    fn js_error_name(&self) -> Option<&'static str> {
        Some("InvalidUri")
    }
}

impl SignalNodeError for libsignal_net::cdsi::LookupError {
    fn into_throwable<'cx>(self, cx: &mut Cx<'cx>, operation_name: &str) -> Handle<'cx, JsError> {
        let name = match self {
            Self::RateLimited(retry_later) => {
                return retry_later.into_throwable(cx, operation_name);
            }
            Self::AttestationError(e) => return e.into_throwable(cx, operation_name),
            Self::InvalidArgument { server_reason: _ } => None,
            Self::InvalidToken => Some("CdsiInvalidToken"),
            Self::AllConnectionAttemptsFailed
            | Self::ConnectTransport(_)
            | Self::WebSocket(_)
            | Self::CdsiProtocol(_)
            | Self::EnclaveProtocol(_)
            | Self::Server { reason: _ } => Some(IO_ERROR),
        };
        let message = self.to_string();
        new_js_error(cx, name, &message, operation_name, no_extra_properties)
    }
}

impl<E: SignalNodeError> SignalNodeError for libsignal_net_chat::api::RequestError<E> {
    fn into_throwable<'cx>(self, cx: &mut Cx<'cx>, operation_name: &str) -> Handle<'cx, JsError> {
        let io_error_message: Cow<'static, str> = match self {
            Self::Other(inner) => return inner.into_throwable(cx, operation_name),
            Self::Challenge(challenge) => {
                return challenge.into_throwable(cx, operation_name);
            }
            Self::RetryLater(retry_later) => {
                return retry_later.into_throwable(cx, operation_name);
            }
            Self::Disconnected(disconnected) => {
                return disconnected.into_throwable(cx, operation_name);
            }
            Self::Timeout => {
                return libsignal_net::chat::SendError::RequestTimedOut
                    .into_throwable(cx, operation_name);
            }
            Self::Unexpected { log_safe } => log_safe.into(),
            Self::ServerSideError => "server-side error".into(),
        };
        new_js_error(
            cx,
            Some(IO_ERROR),
            &io_error_message,
            operation_name,
            no_extra_properties,
        )
    }
}

impl SignalNodeError for std::convert::Infallible {
    fn into_throwable<'cx>(self, _cx: &mut Cx<'cx>, _operation_name: &str) -> Handle<'cx, JsError> {
        match self {}
    }
}

impl SimpleNodeError for UploadTooLarge {
    fn js_error_name(&self) -> Option<&'static str> {
        Some("UploadTooLarge")
    }
}

impl SimpleNodeError for GetUploadFormFailure {
    fn js_error_name(&self) -> Option<&'static str> {
        match self {
            GetUploadFormFailure::Unauthorized => Some("RequestUnauthorized"),
            GetUploadFormFailure::UploadTooLarge => Some("UploadTooLarge"),
        }
    }
}

impl SimpleNodeError for BackupAuthCredentialRejected {
    fn js_error_name(&self) -> Option<&'static str> {
        Some("RequestUnauthorized")
    }
}

/// Returns a function that produces the extra properties for a `MismatchedDevices`
/// `LibSignalError`.
///
/// See [`new_js_error`].
fn extra_props_for_mismatched_devices<'cx>(
    mismatched_device_errors: impl IntoIterator<
        Item = libsignal_net_chat::api::messages::MismatchedDeviceError,
    >,
) -> impl FnOnce(&mut Cx<'cx>) -> JsResult<'cx, JsValue> {
    move |cx| {
        let errors_module: Handle<JsObject> = match ERRORS_MODULE.get(cx) {
            Some(root) => root.to_inner(cx),
            None => cx.throw_error("registerErrors not called")?,
        };
        // We want to use the actual class so it can have a real ServiceId object as a
        // field, which isn't currently accessible to the Rust side of the bridge.
        let mismatched_device_entry_cls: Handle<JsFunction> =
            errors_module.get(cx, "MismatchedDevicesEntry")?;
        let mismatched_device_entry_array = cx.empty_array();
        for (error, i) in mismatched_device_errors.into_iter().zip(0..) {
            let js_entry = error.convert_into(cx)?;
            let js_entry_with_strong_type =
                mismatched_device_entry_cls.construct(cx, [js_entry.upcast()])?;
            mismatched_device_entry_array
                .prop(cx, i)
                .set(js_entry_with_strong_type)?;
        }

        let props = JsObject::new(cx);
        props
            .prop(cx, "entries")
            .set(mismatched_device_entry_array)?;
        Ok(props.upcast())
    }
}

impl SignalNodeError for libsignal_net_chat::api::messages::MultiRecipientSendFailure {
    fn into_throwable<'cx>(self, cx: &mut Cx<'cx>, operation_name: &str) -> Handle<'cx, JsError> {
        let msg = self.to_string();
        match self {
            Self::Unauthorized => new_js_error(
                cx,
                Some("RequestUnauthorized"),
                &msg,
                operation_name,
                no_extra_properties,
            ),
            Self::MismatchedDevices(mismatched_device_errors) => new_js_error(
                cx,
                Some("MismatchedDevices"),
                &msg,
                operation_name,
                extra_props_for_mismatched_devices(mismatched_device_errors),
            ),
        }
    }
}

impl SignalNodeError for libsignal_net_chat::api::messages::SealedSendFailure {
    fn into_throwable<'cx>(self, cx: &mut Cx<'cx>, operation_name: &str) -> Handle<'cx, JsError> {
        let msg = self.to_string();
        match self {
            Self::ServiceIdNotFound => new_js_error(
                cx,
                Some("ServiceIdNotFound"),
                &msg,
                operation_name,
                no_extra_properties,
            ),
            Self::Unauthorized => new_js_error(
                cx,
                Some("RequestUnauthorized"),
                &msg,
                operation_name,
                no_extra_properties,
            ),
            Self::MismatchedDevices(mismatched_device_error) => new_js_error(
                cx,
                Some("MismatchedDevices"),
                &msg,
                operation_name,
                extra_props_for_mismatched_devices([mismatched_device_error]),
            ),
        }
    }
}

impl SimpleNodeError for DeviceIdNotFoundInAccount {
    fn js_error_name(&self) -> Option<&'static str> {
        Some("DeviceIdNotFound")
    }
}

impl SimpleNodeError for libsignal_net_chat::grpc::provisioning::GetProvisioningPublicKeyError {
    fn js_error_name(&self) -> Option<&'static str> {
        Some(match self {
            Self::AddressNotFound => "ProvisioningAddressNotFound",
            Self::PublicKeyMismatch => "ProvisioningPublicKeyMismatch",
        })
    }
}

impl SimpleNodeError for libsignal_net_chat::grpc::provisioning::SendProvisioningMessageError {
    fn js_error_name(&self) -> Option<&'static str> {
        match self {
            Self::AddressNotFound => Some("ProvisioningAddressNotFound"),
        }
    }
}

impl SimpleNodeError for libsignal_net_chat::grpc::provisioning::ProvisioningSessionExpired {
    fn js_error_name(&self) -> Option<&'static str> {
        Some("ProvisioningSessionExpired")
    }
}

impl SimpleNodeError for libsignal_net_chat::grpc::provisioning::ReceiveProvisionMessageError {
    fn js_error_name(&self) -> Option<&'static str> {
        match self {
            Self::SessionExpired => Some("ProvisioningSessionExpired"),
            Self::InvalidEnvelope => Some("InvalidProvisioningMessage"),
        }
    }
}

impl SimpleNodeError for UsernameNotAvailable {
    fn js_error_name(&self) -> Option<&'static str> {
        Some("UsernameNotAvailable")
    }
}

impl SignalNodeError for libsignal_net_chat::api::messages::UnsealedSendFailure {
    fn into_throwable<'cx>(self, cx: &mut Cx<'cx>, operation_name: &str) -> Handle<'cx, JsError> {
        let msg = self.to_string();
        match self {
            Self::ServiceIdNotFound => new_js_error(
                cx,
                Some("ServiceIdNotFound"),
                &msg,
                operation_name,
                no_extra_properties,
            ),
            Self::MismatchedDevices(mismatched_device_error) => new_js_error(
                cx,
                Some("MismatchedDevices"),
                &msg,
                operation_name,
                extra_props_for_mismatched_devices([mismatched_device_error]),
            ),
        }
    }
}

impl SimpleNodeError for libsignal_net_chat::grpc::backups::RedeemBackupReceiptFailure {
    fn js_error_name(&self) -> Option<&'static str> {
        match self {
            Self::InvalidOrExpiredReceipt => Some("InvalidReceipt"),
            Self::MissingBackupId => Some("MissingBackupId"),
        }
    }
}

mod registration {
    use libsignal_net::auth::Auth;
    use libsignal_net_chat::api::registration::{
        CheckSvr2CredentialsError, CreateSessionError, RegisterAccountError, RegistrationLock,
        RegistrationSession, RequestVerificationCodeError, ResumeSessionError,
        SubmitVerificationError, UpdateSessionError, VerificationCodeNotDeliverable,
    };
    use libsignal_net_chat::registration::RequestError;

    use super::*;

    impl<E: Into<BridgedErrorVariant> + std::fmt::Display> SignalNodeError for RequestError<E> {
        fn into_throwable<'cx>(
            self,
            cx: &mut Cx<'cx>,
            operation_name: &str,
        ) -> Handle<'cx, JsError> {
            let inner = match self {
                RequestError::Other(inner) => inner.into(),
                RequestError::Timeout => {
                    return libsignal_net::chat::SendError::RequestTimedOut
                        .into_throwable(cx, operation_name);
                }
                e @ (RequestError::Unexpected { log_safe: _ } | RequestError::ServerSideError) => {
                    return new_js_error(
                        cx,
                        None,
                        &e.to_string(),
                        operation_name,
                        no_extra_properties,
                    );
                }
                RequestError::RetryLater(retry_later) => {
                    return retry_later.into_throwable(cx, operation_name);
                }
                RequestError::Challenge(challenge) => {
                    return challenge.into_throwable(cx, operation_name);
                }
                RequestError::Disconnected(d) => match d {},
            };
            SignalNodeError::into_throwable(inner, cx, operation_name)
        }
    }

    enum BridgedErrorVariant {
        SessionNotFound,
        InvalidSessionId,
        RequestInvalid,
        RequestRejected,
        NotReadyForVerification(Option<RegistrationSession>),
        VerificationSendFailed(Option<RegistrationSession>),
        VerificationNotDeliverable(VerificationCodeNotDeliverable),
        RegistrationLock(RegistrationLock),
        RecoveryVerificationFailed,
        DeviceTransferPossibleNotSkipped,
        RegisterAccountRequestRejected,
        InvalidSession,
        InvalidReceipt,
        RecoveryPasswordRequired,
        OneTimePasswordRequired,
    }

    impl SignalNodeError for BridgedErrorVariant {
        fn into_throwable<'cx>(
            self,
            cx: &mut Cx<'cx>,
            operation_name: &str,
        ) -> Handle<'cx, JsError> {
            let mut err_with_state = |session: RegistrationSession, typ: &str, msg: &str| {
                new_js_error(cx, Some(typ), msg, operation_name, move |cx| {
                    let props = cx.empty_object();
                    let session = session.convert_into(cx)?;
                    props.prop(cx, "_sessionState").set(session)?;
                    Ok(props.upcast())
                })
            };
            let (name, message) = match self {
                Self::VerificationNotDeliverable(VerificationCodeNotDeliverable {
                    reason,
                    permanent_failure,
                }) => {
                    return new_js_error(
                        cx,
                        Some("RegistrationVerificationCodeNotDeliverable"),
                        "the verification code could not be delivered",
                        operation_name,
                        move |cx| {
                            let props = cx.empty_object();
                            let reason = cx.string(reason);
                            props.prop(cx, "reason").set(reason)?;
                            let permanent_failure = cx.boolean(permanent_failure);
                            props.prop(cx, "permanentFailure").set(permanent_failure)?;
                            Ok(props.upcast())
                        },
                    );
                }
                Self::RegistrationLock(RegistrationLock {
                    time_remaining,
                    svr2_credentials,
                }) => {
                    let secs = time_remaining.as_secs();
                    return new_js_error(
                        cx,
                        Some("RegistrationLock"),
                        "registration is locked",
                        operation_name,
                        move |cx| {
                            let props = cx.empty_object();
                            let time_remaining_seconds = cx.number(secs as f64);
                            props
                                .prop(cx, "timeRemainingSeconds")
                                .set(time_remaining_seconds)?;
                            match &svr2_credentials {
                                Some(Auth { username, password }) => {
                                    let svr2_username = cx.string(username);
                                    props.prop(cx, "svr2Username").set(svr2_username)?;
                                    let svr2_password = cx.string(password);
                                    props.prop(cx, "svr2Password").set(svr2_password)?;
                                }
                                None => {
                                    let null = cx.null();
                                    props.prop(cx, "svr2Username").set(null)?;
                                    let null = cx.null();
                                    props.prop(cx, "svr2Password").set(null)?;
                                }
                            }
                            Ok(props.upcast())
                        },
                    );
                }
                Self::VerificationSendFailed(maybe_state) => {
                    const TYPE: &str = "RegistrationVerificationSendFailed";
                    const MESSAGE: &str = "sending the verification code failed";
                    if let Some(session) = maybe_state {
                        return err_with_state(session, TYPE, MESSAGE);
                    } else {
                        (TYPE, MESSAGE)
                    }
                }
                Self::NotReadyForVerification(maybe_state) => {
                    const TYPE: &str = "RegistrationSessionNotReadyForVerification";
                    const MESSAGE: &str = "the session is not ready for verification";
                    if let Some(session) = maybe_state {
                        return err_with_state(session, TYPE, MESSAGE);
                    } else {
                        (TYPE, MESSAGE)
                    }
                }
                Self::SessionNotFound => (
                    "RegistrationSessionNotFound",
                    "no verification session found for the session ID",
                ),
                Self::InvalidSessionId => {
                    ("RegistrationSessionIdInvalid", "the session ID was invalid")
                }
                Self::RequestInvalid => (
                    "RegistrationRequestInvalid",
                    "the request did not pass server validation",
                ),
                Self::RequestRejected => (
                    "RegistrationRequestRejected",
                    "the information provided was rejected",
                ),
                Self::RecoveryVerificationFailed => (
                    "RegistrationRecoveryVerificationFailed",
                    "the recovery password was not accepted",
                ),
                Self::DeviceTransferPossibleNotSkipped => (
                    "RegistrationDeviceTransferPossibleNotSkipped",
                    "device transfer is possible but wasn't explicitly skipped",
                ),
                Self::RegisterAccountRequestRejected => (
                    "RegisterAccountRequestRejected",
                    "the server rejected the request",
                ),
                Self::InvalidSession => (
                    "RegistrationInvalidSession",
                    "the verification session is unverified or no longer exists",
                ),
                Self::InvalidReceipt => (
                    "RegistrationInvalidReceipt",
                    "the receipt credential presentation was not accepted",
                ),
                Self::RecoveryPasswordRequired => (
                    "RegistrationRecoveryPasswordRequired",
                    "a recovery password is required",
                ),
                Self::OneTimePasswordRequired => (
                    "RegistrationOneTimePasswordRequired",
                    "a valid one-time password is required",
                ),
            };
            new_js_error(cx, Some(name), message, operation_name, no_extra_properties)
        }
    }

    impl From<CreateSessionError> for BridgedErrorVariant {
        fn from(value: CreateSessionError) -> Self {
            match value {
                CreateSessionError::InvalidSessionId => Self::InvalidSessionId,
            }
        }
    }

    impl From<ResumeSessionError> for BridgedErrorVariant {
        fn from(value: ResumeSessionError) -> Self {
            match value {
                ResumeSessionError::InvalidSessionId => Self::InvalidSessionId,
                ResumeSessionError::SessionNotFound => Self::SessionNotFound,
            }
        }
    }

    impl From<UpdateSessionError> for BridgedErrorVariant {
        fn from(value: UpdateSessionError) -> Self {
            match value {
                UpdateSessionError::Rejected => Self::RequestRejected,
            }
        }
    }

    impl From<RequestVerificationCodeError> for BridgedErrorVariant {
        fn from(value: RequestVerificationCodeError) -> Self {
            match value {
                RequestVerificationCodeError::InvalidSessionId => Self::InvalidSessionId,
                RequestVerificationCodeError::SessionNotFound => Self::SessionNotFound,
                RequestVerificationCodeError::NotReadyForVerification(state) => {
                    Self::NotReadyForVerification(state)
                }
                RequestVerificationCodeError::SendFailed(state) => {
                    Self::VerificationSendFailed(state)
                }
                RequestVerificationCodeError::CodeNotDeliverable(not_deliverable) => {
                    Self::VerificationNotDeliverable(not_deliverable)
                }
            }
        }
    }

    impl From<SubmitVerificationError> for BridgedErrorVariant {
        fn from(value: SubmitVerificationError) -> Self {
            match value {
                SubmitVerificationError::InvalidSessionId => Self::InvalidSessionId,
                SubmitVerificationError::SessionNotFound => Self::SessionNotFound,
                SubmitVerificationError::NotReadyForVerification(state) => {
                    Self::NotReadyForVerification(state)
                }
            }
        }
    }

    impl From<CheckSvr2CredentialsError> for BridgedErrorVariant {
        fn from(value: CheckSvr2CredentialsError) -> Self {
            match value {
                CheckSvr2CredentialsError::CredentialsCouldNotBeParsed => Self::RequestInvalid,
            }
        }
    }

    impl From<RegisterAccountError> for BridgedErrorVariant {
        fn from(value: RegisterAccountError) -> Self {
            match value {
                RegisterAccountError::DeviceTransferIsPossibleButNotSkipped => {
                    Self::DeviceTransferPossibleNotSkipped
                }
                RegisterAccountError::RegistrationRecoveryVerificationFailed => {
                    Self::RecoveryVerificationFailed
                }
                RegisterAccountError::RegistrationLock(registration_lock) => {
                    Self::RegistrationLock(registration_lock)
                }
                RegisterAccountError::RequestRejected => Self::RegisterAccountRequestRejected,
                RegisterAccountError::InvalidSession => Self::InvalidSession,
                RegisterAccountError::InvalidReceipt => Self::InvalidReceipt,
                RegisterAccountError::RecoveryPasswordRequired => Self::RecoveryPasswordRequired,
                RegisterAccountError::OneTimePasswordRequired => Self::OneTimePasswordRequired,
            }
        }
    }
}

impl SimpleNodeError for CancellationError {
    fn js_error_name(&self) -> Option<&'static str> {
        Some("Cancelled")
    }
}

impl SignalNodeError for libsignal_message_backup::ReadError {
    fn into_throwable<'cx>(self, cx: &mut Cx<'cx>, operation_name: &str) -> Handle<'cx, JsError> {
        let libsignal_message_backup::ReadError {
            error,
            found_unknown_fields,
        } = self;
        let message = error.to_string();
        let make_props = |cx: &mut Cx<'cx>| {
            let props = cx.empty_object();
            let unknown_field_messages = found_unknown_fields.convert_into(cx)?;
            props
                .prop(cx, "unknownFields")
                .set(unknown_field_messages)?;
            Ok(props.upcast())
        };
        new_js_error(
            cx,
            Some("BackupValidation"),
            &message,
            operation_name,
            make_props,
        )
    }
}

impl SimpleNodeError for libsignal_net_chat::api::DisconnectedError {
    fn js_error_name(&self) -> Option<&'static str> {
        Some(match self {
            Self::ConnectedElsewhere => "ConnectedElsewhere",
            Self::ConnectionInvalidated => "ConnectionInvalidated",
            Self::Transport { .. } => IO_ERROR,
            Self::Closed => "ChatServiceInactive",
        })
    }
}

impl SimpleNodeError for GetPreKeysFailure {
    fn js_error_name(&self) -> Option<&'static str> {
        Some(match self {
            GetPreKeysFailure::Unauthorized => "RequestUnauthorized",
            GetPreKeysFailure::NotFound => "ServiceIdNotFound",
        })
    }
}

impl SimpleNodeError for PreKeysNotFound {
    fn js_error_name(&self) -> Option<&'static str> {
        Some("ServiceIdNotFound")
    }
}

impl SimpleNodeError for libsignal_net_chat::api::keytrans::Error {
    fn js_error_name(&self) -> Option<&'static str> {
        use libsignal_keytrans::Error as KtError;
        Some(match self {
            libsignal_net_chat::api::keytrans::Error::VerificationFailed(
                KtError::VerificationFailed(_),
            ) => "KeyTransparencyVerificationFailed",
            libsignal_net_chat::api::keytrans::Error::VerificationFailed(_)
            | libsignal_net_chat::api::keytrans::Error::InvalidResponse(_)
            | libsignal_net_chat::api::keytrans::Error::InvalidRequest(_) => "KeyTransparencyError",
        })
    }
}

impl From<WithContext<ThrownException>> for SignalProtocolError {
    fn from(value: WithContext<ThrownException>) -> Self {
        let WithContext { operation, inner } = value;
        SignalProtocolError::ApplicationCallbackError(operation, Box::new(inner))
    }
}

impl From<WithContext<ThrownException>> for std::io::Error {
    fn from(value: WithContext<ThrownException>) -> Self {
        let WithContext {
            operation: _,
            inner,
        } = value;
        Self::other(inner)
    }
}

impl SimpleNodeError for libsignal_net_chat::grpc::usernames::UsernameNotSet {
    fn js_error_name(&self) -> Option<&'static str> {
        Some("UsernameNotSet")
    }
}

impl SimpleNodeError for libsignal_net_chat::grpc::usernames::ConfirmUsernameError {
    fn js_error_name(&self) -> Option<&'static str> {
        Some(match self {
            Self::ReservationNotFound => "UsernameReservationNotFound",
            Self::UsernameNotAvailable => "UsernameNotAvailable",
        })
    }
}

impl SignalNodeError for login_purchase::ReceiptCredentialError {
    fn into_throwable<'cx>(self, cx: &mut Cx<'cx>, operation_name: &str) -> Handle<'cx, JsError> {
        let message = self.to_string();
        let name = match &self {
            Self::PaymentStillProcessing => "ReceiptCredentialErrorPaymentStillProcessing",
            Self::PaymentRequired { .. } => "ReceiptCredentialErrorPaymentRequired",
            Self::PaymentNotFound => "ReceiptCredentialErrorPaymentNotFound",
            Self::ReceiptAlreadyIssued => "ReceiptCredentialErrorReceiptAlreadyIssued",
        };
        new_js_error(cx, Some(name), &message, operation_name, |cx| {
            if let Self::PaymentRequired { charge_failure } = self {
                let props = cx.empty_object();
                // We can't use the nice converters here because we _directly_ throw an
                // unconverted value.
                let charge_failure: Handle<JsValue> = charge_failure
                    .map(|cf| Ok(cf.convert_into(cx)?.upcast()))
                    .transpose()?
                    .unwrap_or_else(|| cx.null().upcast());
                props.prop(cx, "_chargeFailure").set(charge_failure)?;
                Ok(props.upcast())
            } else {
                no_extra_properties(cx)
            }
        })
    }
}

impl SignalNodeError for subscriptions::ReceiptCredentialError {
    fn into_throwable<'cx>(self, cx: &mut Cx<'cx>, operation_name: &str) -> Handle<'cx, JsError> {
        let message = self.to_string();
        let name = match &self {
            Self::NoPaidInvoice => "ReceiptCredentialErrorPaymentStillProcessing",
            Self::PaymentRequired { .. } => "ReceiptCredentialErrorPaymentRequired",
            Self::SubscriberNotFound => "ReceiptCredentialErrorPaymentNotFound",
            Self::ReceiptAlreadyIssued => "ReceiptCredentialErrorReceiptAlreadyIssued",
        };
        new_js_error(cx, Some(name), &message, operation_name, |cx| {
            if let Self::PaymentRequired { charge_failure } = self {
                let props = cx.empty_object();
                // We can't use the nice converters here because we _directly_ throw an
                // unconverted value.
                let charge_failure: Handle<JsValue> = charge_failure
                    .map(|cf| Ok(cf.convert_into(cx)?.upcast()))
                    .transpose()?
                    .unwrap_or_else(|| cx.null().upcast());
                props.prop(cx, "_chargeFailure").set(charge_failure)?;
                Ok(props.upcast())
            } else {
                no_extra_properties(cx)
            }
        })
    }
}

impl SimpleNodeError for libsignal_net_chat::grpc::accounts::GenerateTotpKeyError {
    fn js_error_name(&self) -> Option<&'static str> {
        Some(match self {
            Self::TooManyTotpKeys => "TooManyTotpKeys",
            Self::TooManyMfaKeys => "TooManyMfaKeys",
        })
    }
}

impl SimpleNodeError for libsignal_net_chat::grpc::accounts::ConfirmTotpKeyError {
    fn js_error_name(&self) -> Option<&'static str> {
        Some(match self {
            Self::OneTimePasswordNotVerified => "MfaNotVerified",
            Self::TooManyMfaKeys => "TooManyMfaKeys",
        })
    }
}

impl SimpleNodeError for libsignal_net_chat::grpc::accounts::StartWebAuthnRegistrationError {
    fn js_error_name(&self) -> Option<&'static str> {
        Some(match self {
            Self::TooManyMfaKeys => "TooManyMfaKeys",
        })
    }
}

impl SimpleNodeError for libsignal_net_chat::grpc::accounts::FinishWebAuthnRegistrationError {
    fn js_error_name(&self) -> Option<&'static str> {
        Some(match self {
            Self::WebAuthnRegistrationUnsuccessful => "WebAuthnRegistrationUnsuccessful",
            Self::TooManyMfaKeys => "TooManyMfaKeys",
        })
    }
}

impl SimpleNodeError for CreateStripeBoostError {
    fn js_error_name(&self) -> Option<&'static str> {
        Some(match self {
            CreateStripeBoostError::InvalidSelection => "InvalidDonationSelection",
            CreateStripeBoostError::InvalidDonationPermit => "InvalidDonationPermit",
        })
    }
}

impl SimpleNodeError for libsignal_net_chat::grpc::accounts::MfaKeyNotFound {
    fn js_error_name(&self) -> Option<&'static str> {
        Some("MfaKeyNotFound")
    }
}

impl SimpleNodeError for libsignal_net_chat::grpc::credentials::PhoneNumberMismatch {
    fn js_error_name(&self) -> Option<&'static str> {
        Some("PhoneNumberMismatch")
    }
}

impl SimpleNodeError for libsignal_net_chat::grpc::accounts::MfaVerificationFailed {
    fn js_error_name(&self) -> Option<&'static str> {
        Some("MfaNotVerified")
    }
}

impl SimpleNodeError for libsignal_net_chat::api::profiles::ProfileKeyCredentialRequestError {
    fn js_error_name(&self) -> Option<&'static str> {
        Some(match self {
            Self::AuthFailed => "RequestUnauthorized",
            Self::ProfileNotFound => "ProfileNotFound",
        })
    }
}

impl SimpleNodeError for libsignal_net_chat::grpc::donations::RedeemDonationReceiptFailure {
    fn js_error_name(&self) -> Option<&'static str> {
        Some(match self {
            Self::InvalidReceipt => "InvalidReceipt",
            Self::AlreadyRedeemed => "ReceiptAlreadyRedeemed",
        })
    }
}

impl SignalNodeError for crate::provisioning::ProvisioningOrArgumentError {
    fn into_throwable<'cx>(self, cx: &mut Cx<'cx>, operation_name: &str) -> Handle<'cx, JsError> {
        match self {
            Self::Provisioning(e) => e.into_throwable(cx, operation_name),
            Self::Argument(e) => e.into_throwable(cx, operation_name),
        }
    }
}

impl<E> SignalNodeError for crate::support::RequestOrArgumentError<E>
where
    libsignal_net_chat::api::RequestError<E>: SignalNodeError,
{
    fn into_throwable<'cx>(self, cx: &mut Cx<'cx>, operation_name: &str) -> Handle<'cx, JsError> {
        match self {
            Self::Request(e) => e.into_throwable(cx, operation_name),
            Self::Argument(e) => e.into_throwable(cx, operation_name),
        }
    }
}

impl SignalNodeError
    for libsignal_net_chat::grpc::profiles::InvalidAvatarUploadCredentialPresentation
{
    fn into_throwable<'cx>(self, cx: &mut Cx<'cx>, operation_name: &str) -> Handle<'cx, JsError> {
        new_js_error(
            cx,
            Some("InvalidAvatarUploadCredentialPresentation"),
            &self.to_string(),
            operation_name,
            no_extra_properties,
        )
    }
}

impl SignalNodeError for libsignal_net_chat::grpc::profiles::AccountMissingZkCredentialKey {
    fn into_throwable<'cx>(self, cx: &mut Cx<'cx>, operation_name: &str) -> Handle<'cx, JsError> {
        new_js_error(
            cx,
            Some("AccountMissingZkCredentialKey"),
            &self.to_string(),
            operation_name,
            no_extra_properties,
        )
    }
}

impl SignalNodeError for SetProfileError {
    fn into_throwable<'cx>(self, cx: &mut Cx<'cx>, operation_name: &str) -> Handle<'cx, JsError> {
        match self {
            SetProfileError::InvalidProfile(profile_validation_error) => new_js_error(
                cx,
                Some("SetProfileInvalidProfile"),
                &self.to_string(),
                operation_name,
                |cx| {
                    use libsignal_net_chat::grpc::profiles::ProfileFieldWithMaxLength::*;
                    let props = cx.empty_object();
                    let value: Handle<JsValue> = match profile_validation_error {
                        ProfileValidationError::FieldTooLong {
                            field,
                            len,
                            max_len,
                        } => {
                            let field = cx.string(match field {
                                GivenName => "givenName",
                                FamilyName => "familyName",
                                About => "about",
                                AboutEmoji => "aboutEmoji",
                                Avatar => "avatar",
                                PaymentAddress => "paymentAddress",
                            });
                            let len = cx.number(i32::try_from(len).expect("fits in i32"));
                            let max_len = cx.number(i32::try_from(max_len).expect("fits in i32"));
                            let err = cx.empty_object();
                            err.prop(cx, "field").set(field)?;
                            err.prop(cx, "len").set(len)?;
                            err.prop(cx, "maxLen").set(max_len)?;
                            let wrapper = cx.empty_object();
                            wrapper.prop(cx, "fieldTooLong").set(err)?;
                            wrapper.upcast()
                        }
                        ProfileValidationError::AvatarUrlInvalid => {
                            cx.string("avatarUrlInvalid").upcast()
                        }
                    };
                    props.prop(cx, "_profileValidationError").set(value)?;
                    Ok(props.upcast())
                },
            ),
            SetProfileError::ExpectedDataWriteConflict => new_js_error(
                cx,
                Some("SetProfileExpectedDataWriteConflict"),
                &self.to_string(),
                operation_name,
                no_extra_properties,
            ),
            SetProfileError::ExpectedVersionWriteConflict {
                current_profile_version,
            } => new_js_error(
                cx,
                Some("SetProfileExpectedVersionWriteConflict"),
                &self.to_string(),
                operation_name,
                |cx| {
                    let props = cx.empty_object();
                    let value = if let Some(current_profile_version) = current_profile_version {
                        JsUint8Array::from_slice(cx, &current_profile_version.hex_bytes())?
                            .upcast::<JsValue>()
                    } else {
                        JsNull::new(cx).upcast()
                    };
                    props.prop(cx, "_currentProfileVersion").set(value)?;
                    Ok(props.upcast())
                },
            ),
            SetProfileError::PaymentsForbiddenInRegion => new_js_error(
                cx,
                Some("SetProfilePaymentsForbiddenInRegion"),
                &self.to_string(),
                operation_name,
                no_extra_properties,
            ),
            SetProfileError::IndeterminatePhoneNumberSharingDisallowedOnOutgoingProfiles => {
                new_js_error(
                    cx,
                    Some("IoError"),
                    &self.to_string(),
                    operation_name,
                    no_extra_properties,
                )
            }
        }
    }
}

impl SignalNodeError for AuthGetProfileError {
    fn into_throwable<'cx>(self, cx: &mut Cx<'cx>, operation_name: &str) -> Handle<'cx, JsError> {
        new_js_error(
            cx,
            Some(match self {
                AuthGetProfileError::ProfileNotFound => "ProfileNotFound",
                AuthGetProfileError::ProfileDecodeError { log_safe: _ } => "ProfileCantBeDecoded",
            }),
            &self.to_string(),
            operation_name,
            no_extra_properties,
        )
    }
}

impl SignalNodeError for UnauthGetProfileError {
    fn into_throwable<'cx>(self, cx: &mut Cx<'cx>, operation_name: &str) -> Handle<'cx, JsError> {
        new_js_error(
            cx,
            Some(match self {
                UnauthGetProfileError::ProfileNotFound => "ProfileNotFound",
                UnauthGetProfileError::ProfileDecodeError { log_safe: _ } => "ProfileCantBeDecoded",
                UnauthGetProfileError::FailedUnidentifiedAuthorization => "RequestUnauthorized",
            }),
            &self.to_string(),
            operation_name,
            no_extra_properties,
        )
    }
}

impl SimpleNodeError for libsignal_net_chat::grpc::profiles::GetCapabilitiesError {
    fn js_error_name(&self) -> Option<&'static str> {
        Some(match self {
            libsignal_net_chat::grpc::profiles::GetCapabilitiesError::AccountNotFound => "ServiceIdNotFound",
            libsignal_net_chat::grpc::profiles::GetCapabilitiesError::FailedUnidentifiedAuthorization => "RequestUnauthorized",
        })
    }
}
