//
// Copyright 2020-2021 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//
use std::convert::Infallible;
use std::error::Error;
use std::ffi::CString;
use std::fmt::{Debug, Display};
use std::io::Error as IoError;
use std::marker::PhantomData;
use std::ptr::NonNull;

use attest::enclave::Error as EnclaveError;
use attest::hsm_enclave::Error as HsmEnclaveError;
use derive_where::derive_where;
use device_transfer::Error as DeviceTransferError;
use http::uri::InvalidUri;
pub use jni::objects::{
    AutoElements, JByteArray, JClass, JLongArray, JObject, JObjectArray, JString, JValue,
    JValueOwned, ReleaseMode,
};
use jni::objects::{Global, JThrowable};
use jni::strings::JNIString;
pub use jni::sys::{jboolean, jdouble, jint, jlong};
use jni::{JavaVM, bind_java_type};
use libsignal_account_keys::Error as PinError;
use libsignal_core::try_scoped;
use libsignal_net::chat::{ConnectError as ChatConnectError, SendError as ChatSendError};
use libsignal_net::infra::errors::{RetryLater, TransportConnectError};
use libsignal_net::infra::ws::{WebSocketConnectError, WebSocketError};
use libsignal_net::svrb::Error as SvrbError;
use libsignal_net_chat::api::backups::{BackupAuthCredentialRejected, GetUploadFormFailure};
use libsignal_net_chat::api::messages::UploadTooLarge;
use libsignal_net_chat::api::{RateLimitChallenge, RequestError as ChatRequestError};
use libsignal_net_chat::grpc::devices::DeviceIdNotFoundInAccount;
use libsignal_net_chat::grpc::one_time_donations::CreateStripeBoostError;
use libsignal_net_chat::grpc::profiles::{
    AuthGetProfileError, SetProfileError, UnauthGetProfileError,
};
use libsignal_net_chat::grpc::usernames::UsernameNotAvailable;
use libsignal_net_chat::grpc::{login_purchase, subscriptions};
use libsignal_protocol::*;
use signal_crypto::Error as SignalCryptoError;
use usernames::{UsernameError, UsernameLinkError};
use zkgroup::{ZkGroupDeserializationFailure, ZkGroupVerificationFailure};

use crate::net::cdsi::CdsiError;
use crate::support::{IllegalArgumentError, WithContext};

#[macro_use]
mod args;
pub use args::*;

mod chat;
pub use chat::*;

mod call_method;
pub use call_method::*;

mod class_lookup;
pub use class_lookup::*;

#[macro_use]
mod convert;
pub use convert::*;

mod error;
pub use error::*;

mod futures;
pub use futures::*;

mod io;
pub use io::*;

#[derive(Clone, Copy, Debug, Default)]
#[repr(transparent)]
// TODO: get rid of this in favor of operating on java native holders, directly.
pub struct ObjectHandle(pub jlong);
kt_spelling! {
    ObjectHandle => "ObjectHandle",
}
impl ConvertibleFromJValue<'_> for ObjectHandle {
    const SIGNATURE: jni::signature::FieldSignature<'static> = jni::jni_sig!(jlong);
    fn try_convert(_env: &mut jni::Env<'_>, value: JValueOwned<'_>) -> jni::errors::Result<Self> {
        let addr = value.try_into()?;
        Ok(ObjectHandle(addr))
    }
}
impl<'a> From<ObjectHandle> for JValueOwned<'a> {
    fn from(value: ObjectHandle) -> Self {
        value.0.into()
    }
}

// This should be replaced with signal_bind_java_type! at some point.
#[macro_export]
macro_rules! jni_custom_spellings {
    ($(
        #[kt = $kt_spelling:expr]
        pub struct $ident:ident<$lifetime:lifetime>(pub $inner:ty);
    )*) => {$(
        #[derive(Debug, Default, ref_cast::RefCast)]
        #[repr(transparent)]
        pub struct $ident<$lifetime>(pub $inner);
        impl<'a> $crate::jni::ConvertibleFromJValue<'a> for $ident<'a> {
            const SIGNATURE: ::jni::signature::FieldSignature<'static> = ::jni::jni_sig!(JObject);
            fn try_convert(
                env: &mut ::jni::Env<'a>,
                value: ::jni::JValueOwned<'a>,
            ) -> ::jni::errors::Result<Self> {
                env.cast_local::<$inner>(value.into_object()?).map($ident)
            }
        }
        unsafe impl $crate::jni::HasKtSpelling for $ident<'_> {
            #[cfg(feature = "metadata")]
            fn register_kt_spelling(_ctx: &mut $crate::metadata::jni::KtMetadataContext) -> String {
                $kt_spelling.to_string()
            }
        }
        impl<'a> From<$ident<'a>> for ::jni::objects::JObject<'a> {
            fn from(value: $ident<'a>) -> Self {
                value.0.into()
            }
        }
        impl<$lifetime> AsRef<$inner> for $ident<$lifetime> {
            #[inline(always)]
            fn as_ref(&self) -> &$inner {
                &self.0
            }
        }
        impl<$lifetime> $crate::jni::IsNullableReference for $ident<$lifetime>
            where $inner: $crate::jni::IsNullableReference
        {}
    )*};
}

jni_custom_spellings! {
    #[kt = "Array<ByteArray>"]
    pub struct JavaArrayOfByteArray<'a>(pub JObjectArray<'a>);
    #[kt = "Array<ByteBuffer>"]
    pub struct JavaByteBufferArray<'a>(pub JObjectArray<'a>);
    #[kt = "UUID"]
    pub struct JavaUUID<'a>(pub JObject<'a>);
    #[kt = "CiphertextMessage"]
    pub struct JavaCiphertextMessage<'a>(pub JObject<'a>);
    #[kt = "Array<*>"]
    pub struct JavaArrayStar<'a>(pub JObjectArray<'a>);
    #[kt = "SignedPublicPreKey<*>"]
    pub struct JavaSignedPublicPreKey<'a>(pub JObject<'a>);
    #[kt = "SimpleOwner"]
    pub struct JavaSimpleOwner<'a>(pub JObject<'a>);
    #[kt = "Float?"]
    pub struct JavaOptionalFloat<'a>(pub JObject<'a>);
    #[kt = "Boolean?"]
    pub struct JavaOptionalBoolean<'a>(pub JObject<'a>);
}

pub type JavaObject<'a> = JObject<'a>;
pub type JavaMap<'a> = JMap<'a>;

/// Return type marker for `bridge_fn`s that return Result, which gen_java_decl.py will pick out
/// when generating Native.java.
pub type Throwing<T> = T;

pub trait IsNullableReference {}
impl<T: jni::refs::Reference> IsNullableReference for T {}
impl<A, B> IsNullableReference for JavaPair<'_, A, B> {}

/// Type marker for arguments that are nullable, which gen_java_decl.py will pick out when
/// generating Native.kt.
#[repr(transparent)]
#[derive(Debug, Default, Clone, Copy)]
pub struct Nullable<T>(pub T);
unsafe impl<T: HasKtSpelling + IsNullableReference> HasKtSpelling for Nullable<T> {
    #[cfg(feature = "metadata")]
    fn register_kt_spelling(ctx: &mut KtMetadataContext) -> String {
        let t = T::register_kt_spelling(ctx);
        format!("{t}?")
    }
}
impl<'a, T: ConvertibleFromJValue<'a> + IsNullableReference> ConvertibleFromJValue<'a>
    for Nullable<T>
{
    const SIGNATURE: jni::signature::FieldSignature<'static> = T::SIGNATURE;

    fn try_convert(env: &mut jni::Env<'a>, value: JValueOwned<'a>) -> jni::errors::Result<Self> {
        T::try_convert(env, value).map(Nullable)
    }
}
impl<'a, T: IsNullableReference + Into<JValueOwned<'a>>> From<Nullable<T>> for JValueOwned<'a> {
    fn from(value: Nullable<T>) -> Self {
        value.0.into()
    }
}

// Nullable<ObjectHandle> was special cased.
unsafe impl HasKtSpelling for Nullable<ObjectHandle> {
    #[cfg(feature = "metadata")]
    fn register_kt_spelling(_ctx: &mut KtMetadataContext) -> String {
        "ObjectHandle".to_string()
    }
}
impl<'a> ConvertibleFromJValue<'a> for Nullable<ObjectHandle> {
    const SIGNATURE: jni::signature::FieldSignature<'static> = jni::jni_sig!(jlong);

    fn try_convert(env: &mut jni::Env<'a>, value: JValueOwned<'a>) -> jni::errors::Result<Self> {
        ObjectHandle::try_convert(env, value).map(Nullable)
    }
}
impl From<Nullable<ObjectHandle>> for JValueOwned<'_> {
    fn from(value: Nullable<ObjectHandle>) -> Self {
        value.0.into()
    }
}

impl<'a> TryFrom<JValueOwned<'a>> for Nullable<jni::objects::JObject<'a>> {
    type Error = jni::errors::Error;
    fn try_from(value: JValueOwned<'a>) -> Result<Self, Self::Error> {
        jni::objects::JObject::try_from(value).map(Nullable)
    }
}

/// A Java wrapper for a `CompletableFuture` type.
#[derive(Default)]
#[repr(transparent)] // Ensures that the representation is the same as JObject.
pub struct JavaCompletableFuture<'a, T> {
    future_object: JObject<'a>,
    result: PhantomData<fn(T)>,
}

impl<'a, T> From<JObject<'a>> for JavaCompletableFuture<'a, T> {
    fn from(future_object: JObject<'a>) -> Self {
        Self {
            future_object,
            result: PhantomData,
        }
    }
}

impl<'a, T> From<JavaCompletableFuture<'a, T>> for JObject<'a> {
    fn from(value: JavaCompletableFuture<'a, T>) -> Self {
        value.future_object
    }
}

unsafe impl<'a, T: HasKtSpelling> HasKtSpelling for JavaCompletableFuture<'a, T> {
    #[cfg(feature = "metadata")]
    fn register_kt_spelling(ctx: &mut KtMetadataContext) -> String {
        let t = T::register_kt_spelling(ctx);
        if t == "Unit" {
            "CompletableFuture<Void?>".to_string()
        } else {
            format!("CompletableFuture<{t}>")
        }
    }
}

/// A Java wrapper for a `Pair` type.
#[derive_where(Default)]
#[repr(transparent)] // Ensures that the representation is the same as JObject.
pub struct JavaPair<'a, A, B> {
    pair_object: JObject<'a>,
    a: PhantomData<A>,
    b: PhantomData<B>,
}

impl<'a, A, B> From<JObject<'a>> for JavaPair<'a, A, B> {
    fn from(pair_object: JObject<'a>) -> Self {
        Self {
            pair_object,
            a: PhantomData,
            b: PhantomData,
        }
    }
}

impl<'a, A, B> From<JavaPair<'a, A, B>> for JObject<'a> {
    fn from(value: JavaPair<'a, A, B>) -> Self {
        value.pair_object
    }
}

impl<'a, A, B> TryFrom<JValueOwned<'a>> for JavaPair<'a, A, B> {
    type Error = BridgeLayerError;

    fn try_from(value: JValueOwned<'a>) -> Result<Self, Self::Error> {
        let type_name = value.type_name();
        Ok(Self::from(value.l().map_err(|_| {
            BridgeLayerError::unexpected_jni_result_type("method", type_name)
        })?))
    }
}

bind_java_type! {
    /// A stripped-down version of [`jni::objects::JMap`] for Android 23 compatibility.
    ///
    /// We may be able to remove this in the future: <https://github.com/jni-rs/jni-rs/issues/824>
    pub JMap => java.util.Map,
    methods {
        fn put(key: JObject, value: JObject) -> JObject,
    }
}

impl JniError for BridgeLayerError {
    fn to_throwable_impl<'a>(
        &self,
        env: &mut jni::Env<'a>,
    ) -> Result<JObject<'a>, BridgeLayerError> {
        let class_name = match self.as_ref() {
            BridgeLayerErrorInner::CallbackException(_callback, exception) => {
                return env
                    .new_local_ref(exception.as_obj())
                    .expect_no_exceptions()
                    .map(Into::into);
            }

            BridgeLayerErrorInner::UnexpectedPanic(_)
            | BridgeLayerErrorInner::BadJniParameter(_)
            | BridgeLayerErrorInner::UnexpectedJniResultType(_, _) => {
                // java.lang.AssertionError has a slightly different signature.
                let message = new_jstring_from_owned_utf8(env, self.to_string())?;
                return new_instance(
                    env,
                    ClassName("java.lang.AssertionError"),
                    jni_args!((message => java.lang.Object) -> void),
                );
            }

            BridgeLayerErrorInner::NullPointer(_) => ClassName("java.lang.NullPointerException"),
            BridgeLayerErrorInner::BadArgument(_)
            | BridgeLayerErrorInner::IntegerOverflow(_)
            | BridgeLayerErrorInner::IncorrectArrayLength { .. } => {
                ClassName("java.lang.IllegalArgumentException")
            }

            BridgeLayerErrorInner::Jni(jni::errors::Error::NoClassDefFound { .. }) => {
                ClassName("java.lang.NoClassDefFoundError")
            }
            BridgeLayerErrorInner::Jni(_) => ClassName("java.lang.RuntimeException"),
        };
        make_single_message_throwable(env, self.to_string(), class_name)
    }
}

impl JniError for IllegalArgumentError {
    fn to_throwable_impl<'a>(
        &self,
        env: &mut jni::Env<'a>,
    ) -> Result<JObject<'a>, BridgeLayerError> {
        make_single_message_throwable(
            env,
            self.0.clone().into_owned(),
            ClassName("java.lang.IllegalArgumentException"),
        )
    }
}

impl MessageOnlyExceptionJniError for GetUploadFormFailure {
    fn exception_class(&self) -> ClassName<'static> {
        match self {
            GetUploadFormFailure::Unauthorized => {
                ClassName("org.signal.libsignal.net.RequestUnauthorizedException")
            }
            GetUploadFormFailure::UploadTooLarge => {
                ClassName("org.signal.libsignal.net.UploadTooLargeException")
            }
        }
    }
}

impl MessageOnlyExceptionJniError for UploadTooLarge {
    fn exception_class(&self) -> ClassName<'static> {
        ClassName("org.signal.libsignal.net.UploadTooLargeException")
    }
}

impl JniError for login_purchase::ReceiptCredentialError {
    fn to_throwable_impl<'a>(
        &self,
        env: &mut jni::Env<'a>,
    ) -> Result<JObject<'a>, BridgeLayerError> {
        make_single_message_throwable(
            env,
            self.to_string(),
            ClassName(match self {
                Self::PaymentStillProcessing => {
                    "org.signal.libsignal.net.ReceiptCredentialException$PaymentStillProcessing"
                }
                Self::PaymentNotFound => {
                    "org.signal.libsignal.net.ReceiptCredentialException$PaymentNotFound"
                }
                Self::ReceiptAlreadyIssued => {
                    "org.signal.libsignal.net.ReceiptCredentialException$ReceiptAlreadyIssued"
                }
                Self::PaymentRequired { charge_failure } => {
                    let message = new_jstring_from_owned_utf8(env, self.to_string())?;
                    let charge_failure = charge_failure
                        .clone()
                        .map(|cf| cf.convert_into(env))
                        .transpose()?
                        .unwrap_or_default();
                    return new_instance(
                        env,
                        ClassName(
                            "org.signal.libsignal.net.ReceiptCredentialException$PaymentRequired",
                        ),
                        jni_args!((
                            message => java.lang.String,
                            charge_failure => org.signal.libsignal.net.ChargeFailure,
                        ) -> void),
                    );
                }
            }),
        )
    }
}
#[cfg(feature = "metadata")]
#[linkme::distributed_slice(crate::metadata::jni::JNI_ITEMS)]
static _FORCE_ERROR_CLASS_CONVERTERS_TO_BE_EMITTED: crate::metadata::FnWithModule<
    crate::metadata::jni::KtMetadataContext,
> = crate::metadata::FnWithModule {
    module_path: module_path!(),
    apply: |ctx| {
        use libsignal_net_chat::api::purchase::ChargeFailure;

        use crate::net::chat::remote_derives::ProfileValidationErrorInternal;
        ChargeFailure::register_kt_result_converter(ctx);
        ProfileValidationErrorInternal::register_kt_result_converter(ctx);
    },
};

impl JniError for subscriptions::ReceiptCredentialError {
    fn to_throwable_impl<'a>(
        &self,
        env: &mut jni::Env<'a>,
    ) -> Result<JObject<'a>, BridgeLayerError> {
        make_single_message_throwable(
            env,
            self.to_string(),
            ClassName(match self {
                Self::NoPaidInvoice => {
                    "org.signal.libsignal.net.ReceiptCredentialException$PaymentStillProcessing"
                }
                Self::SubscriberNotFound => {
                    "org.signal.libsignal.net.ReceiptCredentialException$PaymentNotFound"
                }
                Self::ReceiptAlreadyIssued => {
                    "org.signal.libsignal.net.ReceiptCredentialException$ReceiptAlreadyIssued"
                }
                Self::PaymentRequired { charge_failure } => {
                    let message = new_jstring_from_owned_utf8(env, self.to_string())?;
                    let charge_failure = charge_failure
                        .clone()
                        .map(|cf| cf.convert_into(env))
                        .transpose()?
                        .unwrap_or_default();
                    return new_instance(
                        env,
                        ClassName(
                            "org.signal.libsignal.net.ReceiptCredentialException$PaymentRequired",
                        ),
                        jni_args!((
                            message => java.lang.String,
                            charge_failure => org.signal.libsignal.net.ChargeFailure,
                        ) -> void),
                    );
                }
            }),
        )
    }
}

impl MessageOnlyExceptionJniError for BackupAuthCredentialRejected {
    fn exception_class(&self) -> ClassName<'static> {
        ClassName("org.signal.libsignal.net.RequestUnauthorizedException")
    }
}

impl JniError for SignalProtocolError {
    fn to_throwable_impl<'a>(
        &self,
        env: &mut jni::Env<'a>,
    ) -> Result<JObject<'a>, BridgeLayerError> {
        let class_name = match self {
            SignalProtocolError::ApplicationCallbackError(_callback, exception) => {
                if let Some(exception) = <dyn Error>::downcast_ref::<ThrownException>(&**exception)
                {
                    return env
                        .new_local_ref(exception.as_obj())
                        .expect_no_exceptions()
                        .map(Into::into);
                }

                ClassName("java.lang.RuntimeException")
            }

            SignalProtocolError::UntrustedIdentity(addr) => {
                let addr_name = env
                    .new_string(addr.name())
                    .check_exceptions(env, "SignalProtocolError::to_throwable")?;
                return new_instance(
                    env,
                    ClassName("org.signal.libsignal.protocol.UntrustedIdentityException"),
                    jni_args!((addr_name => java.lang.String) -> void),
                );
            }
            SignalProtocolError::SessionNotFound(SessionNotFound { address, op: _ }) => {
                let message = new_jstring_from_owned_utf8(env, self.to_string())?;
                let addr_object = if let Some(address) = address {
                    protocol_address_to_jobject(env, address)?
                } else {
                    JObject::null()
                };
                return new_instance(
                    env,
                    ClassName("org.signal.libsignal.protocol.NoSessionException"),
                    jni_args!((
                        addr_object => org.signal.libsignal.protocol.SignalProtocolAddress,
                        message => java.lang.String,
                    ) -> void),
                );
            }

            SignalProtocolError::InvalidRegistrationId(addr, _value) => {
                let addr_object = protocol_address_to_jobject(env, addr)?;
                let message = new_jstring_from_owned_utf8(env, self.to_string())?;
                return new_instance(
                    env,
                    ClassName("org.signal.libsignal.protocol.InvalidRegistrationIdException"),
                    jni_args!((
                        addr_object => org.signal.libsignal.protocol.SignalProtocolAddress,
                        message => java.lang.String,
                    ) -> void),
                );
            }
            SignalProtocolError::InvalidSenderKeySession { distribution_id } => {
                let distribution_id = distribution_id.convert_into(env)?;
                let message = new_jstring_from_owned_utf8(env, self.to_string())?;
                return new_instance(
                    env,
                    ClassName(
                        "org.signal.libsignal.protocol.groups.InvalidSenderKeySessionException",
                    ),
                    jni_args!((
                        distribution_id => java.util.UUID,
                        message => java.lang.String,
                    ) -> void),
                );
            }

            SignalProtocolError::SealedSenderSelfSend => {
                return new_instance(
                    env,
                    ClassName("org.signal.libsignal.metadata.SelfSendException"),
                    jni_args!(() -> void),
                );
            }

            SignalProtocolError::InvalidState(_, _) => ClassName("java.lang.IllegalStateException"),

            SignalProtocolError::InvalidProtocolAddress {
                name: _,
                device_id: _,
            }
            | SignalProtocolError::InvalidArgument(_) => {
                ClassName("java.lang.IllegalArgumentException")
            }
            SignalProtocolError::FfiBindingError(_) => ClassName("java.lang.RuntimeException"),

            SignalProtocolError::DuplicatedMessage(_, _) => {
                ClassName("org.signal.libsignal.protocol.DuplicateMessageException")
            }

            SignalProtocolError::InvalidPreKeyId
            | SignalProtocolError::InvalidSignedPreKeyId
            | SignalProtocolError::InvalidKyberPreKeyId => {
                ClassName("org.signal.libsignal.protocol.InvalidKeyIdException")
            }

            SignalProtocolError::NoKeyTypeIdentifier
            | SignalProtocolError::SignatureValidationFailed
            | SignalProtocolError::UnknownSealedSenderServerCertificateId(_)
            | SignalProtocolError::BadKeyType(_)
            | SignalProtocolError::BadKeyLength(_, _)
            | SignalProtocolError::InvalidKeyAgreement
            | SignalProtocolError::InvalidMacKeyLength(_)
            | SignalProtocolError::BadKEMKeyType(_)
            | SignalProtocolError::WrongKEMKeyType(_, _)
            | SignalProtocolError::BadKEMKeyLength(_, _)
            | SignalProtocolError::BadKEMPublicKey(_) => {
                ClassName("org.signal.libsignal.protocol.InvalidKeyException")
            }

            SignalProtocolError::NoSenderKeyState { .. } => {
                ClassName("org.signal.libsignal.protocol.NoSessionException")
            }

            SignalProtocolError::InvalidSessionStructure(_) => {
                ClassName("org.signal.libsignal.protocol.InvalidSessionException")
            }

            SignalProtocolError::InvalidMessage(..)
            | SignalProtocolError::CiphertextMessageTooShort(_)
            | SignalProtocolError::InvalidProtobufEncoding
            | SignalProtocolError::InvalidSealedSenderMessage(_)
            | SignalProtocolError::BadKEMCiphertextLength(_, _) => {
                ClassName("org.signal.libsignal.protocol.InvalidMessageException")
            }
            SignalProtocolError::UnrecognizedCiphertextVersion(_)
            | SignalProtocolError::UnrecognizedMessageVersion(_)
            | SignalProtocolError::UnknownSealedSenderVersion(_) => {
                ClassName("org.signal.libsignal.protocol.InvalidVersionException")
            }

            SignalProtocolError::LegacyCiphertextVersion(_) => {
                ClassName("org.signal.libsignal.protocol.LegacyMessageException")
            }
        };

        make_single_message_throwable(env, self.to_string(), class_name)
    }
}

impl JniError for libsignal_protocol::FingerprintError {
    fn to_throwable_impl<'a>(
        &self,
        env: &mut jni::Env<'a>,
    ) -> Result<JObject<'a>, BridgeLayerError> {
        let class_name = match self {
            Self::VersionMismatch { theirs, ours } => {
                return new_instance(
                    env,
                    ClassName(
                        "org.signal.libsignal.protocol.fingerprint.FingerprintVersionMismatchException",
                    ),
                    jni_args!((*theirs as jint => int, *ours as jint => int) -> void),
                );
            }
            Self::ParsingError(_) => {
                ClassName("org.signal.libsignal.protocol.fingerprint.FingerprintParsingException")
            }
            Self::InvalidIterationCount(_) => ClassName("java.lang.IllegalArgumentException"),
        };
        make_single_message_throwable(env, self.to_string(), class_name)
    }
}

impl MessageOnlyExceptionJniError for AllConnectionAttemptsFailed {
    fn exception_class(&self) -> ClassName<'static> {
        ClassName("org.signal.libsignal.net.NetworkException")
    }
}

fn make_single_message_throwable<'a>(
    env: &mut jni::Env<'a>,
    message: String,
    class: ClassName<'static>,
) -> Result<JObject<'a>, BridgeLayerError> {
    let message = new_jstring_from_owned_utf8(env, message)?;
    new_instance(env, class, jni_args!((message => java.lang.String) -> void))
}

impl JniError for IoError {
    fn to_throwable_impl<'a>(
        &self,
        env: &mut jni::Env<'a>,
    ) -> Result<JObject<'a>, BridgeLayerError> {
        if self.kind() == std::io::ErrorKind::Other {
            let thrown_exception = self
                .get_ref()
                .and_then(|e| e.downcast_ref::<ThrownException>())
                .map(ThrownException::as_obj);

            if let Some(exception) = thrown_exception {
                return env
                    .new_local_ref::<&JObject>(exception.as_ref())
                    .expect_no_exceptions();
            }
        }

        make_single_message_throwable(env, self.to_string(), ClassName("java.io.IOException"))
    }
}

impl JniError for libsignal_message_backup::ReadError {
    fn to_throwable_impl<'a>(
        &self,
        env: &mut jni::Env<'a>,
    ) -> Result<JObject<'a>, BridgeLayerError> {
        let Self {
            error,
            found_unknown_fields,
        } = self;

        let message = error.to_string().convert_into(env)?;
        let found_unknown_fields = found_unknown_fields
            .iter()
            .map(|field| field.to_string())
            .collect::<Vec<_>>()
            .into_boxed_slice()
            .convert_into(env)?;
        new_instance(
            env,
            ClassName("org.signal.libsignal.messagebackup.ValidationError"),
            jni_args!((message => java.lang.String, found_unknown_fields => [java.lang.String]) -> void),
        )
    }
}

impl MessageOnlyExceptionJniError for SignalCryptoError {
    fn exception_class(&self) -> ClassName<'static> {
        match self {
            SignalCryptoError::UnknownAlgorithm(_, _)
            | SignalCryptoError::InvalidInputSize
            | SignalCryptoError::InvalidNonceSize => {
                ClassName("java.lang.IllegalArgumentException")
            }
            SignalCryptoError::InvalidKeySize => {
                ClassName("org.signal.libsignal.protocol.InvalidKeyException")
            }
            SignalCryptoError::InvalidTag => {
                ClassName("org.signal.libsignal.protocol.InvalidMessageException")
            }
        }
    }
}

impl MessageOnlyExceptionJniError for libsignal_provisioning::ProvisioningError {
    fn exception_class(&self) -> ClassName<'static> {
        match self {
            Self::InvalidProtobuf
            | Self::MalformedPubkey
            | Self::MalformedBody
            | Self::InvalidBodyVer(_)
            | Self::NonContributoryKey
            | Self::InvalidPubkeyVer(_)
            | Self::InvalidMac
            | Self::InvalidPadding
            | Self::InvalidHpkeSealedMessage => {
                ClassName("org.signal.libsignal.protocol.InvalidMessageException")
            }
            Self::PublicKeyHashMismatch => {
                ClassName("org.signal.libsignal.net.ProvisioningPublicKeyMismatchException")
            }
        }
    }
}

impl MessageOnlyExceptionJniError for DeviceTransferError {
    fn exception_class(&self) -> ClassName<'static> {
        match self {
            DeviceTransferError::InternalError(_) | DeviceTransferError::KeyDecodingFailed => {
                ClassName("java.lang.RuntimeException")
            }
        }
    }
}

impl MessageOnlyExceptionJniError for HsmEnclaveError {
    fn exception_class(&self) -> ClassName<'static> {
        match self {
            HsmEnclaveError::HSMHandshakeError(_) | HsmEnclaveError::HSMCommunicationError(_) => {
                ClassName("org.signal.libsignal.hsmenclave.EnclaveCommunicationFailureException")
            }
            HsmEnclaveError::TrustedCodeError => {
                ClassName("org.signal.libsignal.hsmenclave.TrustedCodeMismatchException")
            }
            HsmEnclaveError::InvalidPublicKeyError | HsmEnclaveError::InvalidCodeHashError => {
                ClassName("java.lang.IllegalArgumentException")
            }
            HsmEnclaveError::InvalidBridgeStateError => {
                ClassName("java.lang.IllegalStateException")
            }
        }
    }
}

impl MessageOnlyExceptionJniError for EnclaveError {
    fn exception_class(&self) -> ClassName<'static> {
        match self {
            EnclaveError::NoiseHandshakeError(_) | EnclaveError::NoiseError(_) => {
                ClassName("org.signal.libsignal.sgxsession.SgxCommunicationFailureException")
            }
            EnclaveError::AttestationError(_) => {
                ClassName("org.signal.libsignal.attest.AttestationFailedException")
            }
            EnclaveError::AttestationDataError { .. } => {
                ClassName("org.signal.libsignal.attest.AttestationDataException")
            }
            EnclaveError::InvalidBridgeStateError => ClassName("java.lang.IllegalStateException"),
        }
    }
}

impl MessageOnlyExceptionJniError for PinError {
    fn exception_class(&self) -> ClassName<'static> {
        match self {
            PinError::Argon2Error(_)
            | PinError::DecodingError(_)
            | PinError::MrenclaveLookupError => ClassName("java.lang.IllegalArgumentException"),
        }
    }
}

impl MessageOnlyExceptionJniError for ZkGroupDeserializationFailure {
    fn exception_class(&self) -> ClassName<'static> {
        ClassName("org.signal.libsignal.zkgroup.InvalidInputException")
    }
}

impl MessageOnlyExceptionJniError for ZkGroupVerificationFailure {
    fn exception_class(&self) -> ClassName<'static> {
        ClassName("org.signal.libsignal.zkgroup.VerificationFailedException")
    }
}

impl MessageOnlyExceptionJniError for UsernameError {
    fn exception_class(&self) -> ClassName<'static> {
        match self {
            UsernameError::NicknameCannotBeEmpty => {
                ClassName("org.signal.libsignal.usernames.CannotBeEmptyException")
            }
            UsernameError::NicknameCannotStartWithDigit => {
                ClassName("org.signal.libsignal.usernames.CannotStartWithDigitException")
            }
            UsernameError::MissingSeparator => {
                ClassName("org.signal.libsignal.usernames.MissingSeparatorException")
            }
            UsernameError::BadNicknameCharacter => {
                ClassName("org.signal.libsignal.usernames.BadNicknameCharacterException")
            }
            UsernameError::NicknameTooShort => {
                ClassName("org.signal.libsignal.usernames.NicknameTooShortException")
            }
            UsernameError::NicknameTooLong => {
                ClassName("org.signal.libsignal.usernames.NicknameTooLongException")
            }
            UsernameError::DiscriminatorCannotBeEmpty => {
                ClassName("org.signal.libsignal.usernames.DiscriminatorCannotBeEmptyException")
            }
            UsernameError::DiscriminatorCannotBeZero => {
                ClassName("org.signal.libsignal.usernames.DiscriminatorCannotBeZeroException")
            }
            UsernameError::DiscriminatorCannotBeSingleDigit => ClassName(
                "org.signal.libsignal.usernames.DiscriminatorCannotBeSingleDigitException",
            ),
            UsernameError::DiscriminatorCannotHaveLeadingZeros => ClassName(
                "org.signal.libsignal.usernames.DiscriminatorCannotHaveLeadingZerosException",
            ),
            UsernameError::BadDiscriminatorCharacter => {
                ClassName("org.signal.libsignal.usernames.BadDiscriminatorCharacterException")
            }
            UsernameError::DiscriminatorTooLarge => {
                ClassName("org.signal.libsignal.usernames.DiscriminatorTooLargeException")
            }
        }
    }
}

impl MessageOnlyExceptionJniError for usernames::ProofVerificationFailure {
    fn exception_class(&self) -> ClassName<'static> {
        ClassName("org.signal.libsignal.usernames.ProofVerificationFailureException")
    }
}

impl MessageOnlyExceptionJniError for UsernameLinkError {
    fn exception_class(&self) -> ClassName<'static> {
        match self {
            UsernameLinkError::InputDataTooLong => {
                ClassName("org.signal.libsignal.usernames.UsernameLinkInputDataTooLong")
            }
            UsernameLinkError::InvalidEntropyDataLength => {
                ClassName("org.signal.libsignal.usernames.UsernameLinkInvalidEntropyDataLength")
            }
            _ => ClassName("org.signal.libsignal.usernames.UsernameLinkInvalidLinkData"),
        }
    }
}

#[cfg(feature = "signal-media")]
impl MessageOnlyExceptionJniError for signal_media::sanitize::mp4::ParseErrorReport {
    fn exception_class(&self) -> ClassName<'static> {
        ClassName("org.signal.libsignal.media.ParseException")
    }
}

#[cfg(feature = "signal-media")]
impl MessageOnlyExceptionJniError for signal_media::sanitize::webp::ParseErrorReport {
    fn exception_class(&self) -> ClassName<'static> {
        ClassName("org.signal.libsignal.media.ParseException")
    }
}

mod registration {
    use libsignal_core::try_scoped;
    use libsignal_net::auth::Auth;
    use libsignal_net_chat::api::registration::{
        CheckSvr2CredentialsError, CreateSessionError, InvalidSessionId, RegisterAccountError,
        RegistrationLock, RequestVerificationCodeError, ResumeSessionError,
        SubmitVerificationError, UpdateSessionError, VerificationCodeNotDeliverable,
    };
    use libsignal_net_chat::registration::RequestError;

    use super::*;

    impl<E: JniError> JniError for RequestError<E> {
        fn to_throwable_impl<'a>(
            &self,
            env: &mut jni::Env<'a>,
        ) -> Result<JObject<'a>, BridgeLayerError> {
            let message = match self {
                RequestError::Other(inner) => return inner.to_throwable_impl(env),
                RequestError::Timeout => {
                    return libsignal_net::chat::SendError::RequestTimedOut.to_throwable_impl(env);
                }
                RequestError::RetryLater(retry_later) => return retry_later.to_throwable_impl(env),
                RequestError::Unexpected { log_safe } => log_safe.to_owned(),
                RequestError::Challenge(rate_limit_challenge) => {
                    return rate_limit_challenge.to_throwable_impl(env);
                }
                RequestError::ServerSideError => self.to_string(),
                RequestError::Disconnected(d) => match *d {},
            };
            make_single_message_throwable(
                env,
                message,
                ClassName("org.signal.libsignal.net.RegistrationException"),
            )
        }
    }

    impl MessageOnlyExceptionJniError for InvalidSessionId {
        fn exception_class(&self) -> ClassName<'static> {
            ClassName("org.signal.libsignal.net.RegistrationSessionIdInvalidException")
        }
    }

    fn session_not_found<'a>(
        env: &mut jni::Env<'a>,
        message: String,
    ) -> Result<JObject<'a>, BridgeLayerError> {
        make_single_message_throwable(
            env,
            message,
            ClassName("org.signal.libsignal.net.RegistrationSessionNotFoundException"),
        )
    }
    fn not_ready_for_verification<'a>(
        env: &mut jni::Env<'a>,
        message: String,
    ) -> Result<JObject<'a>, BridgeLayerError> {
        make_single_message_throwable(
            env,
            message,
            ClassName("org.signal.libsignal.net.RegistrationSessionNotReadyException"),
        )
    }

    impl JniError for CreateSessionError {
        fn to_throwable_impl<'a>(
            &self,
            env: &mut jni::Env<'a>,
        ) -> Result<JObject<'a>, BridgeLayerError> {
            match self {
                CreateSessionError::InvalidSessionId => InvalidSessionId.to_throwable_impl(env),
            }
        }
    }

    impl JniError for ResumeSessionError {
        fn to_throwable_impl<'a>(
            &self,
            env: &mut jni::Env<'a>,
        ) -> Result<JObject<'a>, BridgeLayerError> {
            match self {
                ResumeSessionError::InvalidSessionId => InvalidSessionId.to_throwable_impl(env),
                ResumeSessionError::SessionNotFound => session_not_found(env, self.to_string()),
            }
        }
    }

    impl MessageOnlyExceptionJniError for UpdateSessionError {
        fn exception_class(&self) -> ClassName<'static> {
            match self {
                UpdateSessionError::Rejected => {
                    ClassName("org.signal.libsignal.net.RegistrationException")
                }
            }
        }
    }

    impl JniError for RequestVerificationCodeError {
        fn to_throwable_impl<'a>(
            &self,
            env: &mut jni::Env<'a>,
        ) -> Result<JObject<'a>, BridgeLayerError> {
            match self {
                RequestVerificationCodeError::InvalidSessionId => {
                    InvalidSessionId.to_throwable_impl(env)
                }
                RequestVerificationCodeError::SessionNotFound => {
                    session_not_found(env, self.to_string())
                }
                RequestVerificationCodeError::NotReadyForVerification(_) => {
                    not_ready_for_verification(env, self.to_string())
                }
                RequestVerificationCodeError::SendFailed(_) => make_single_message_throwable(
                    env,
                    self.to_string(),
                    ClassName("org.signal.libsignal.net.RegistrationSessionSendCodeException"),
                ),
                RequestVerificationCodeError::CodeNotDeliverable(
                    VerificationCodeNotDeliverable {
                        reason,
                        permanent_failure,
                    },
                ) => {
                    let message = new_jstring_from_owned_utf8(env, self.to_string())?;
                    let reason = env
                        .new_string(reason)
                        .check_exceptions(env, "RequestVerificationCodeError::to_throwable")?;
                    let args = jni_args!((message => java.lang.String, reason => java.lang.String, *permanent_failure => boolean) -> void);
                    new_instance(
                        env,
                        ClassName(
                            "org.signal.libsignal.net.RegistrationCodeNotDeliverableException",
                        ),
                        args,
                    )
                }
            }
        }
    }

    impl JniError for SubmitVerificationError {
        fn to_throwable_impl<'a>(
            &self,
            env: &mut jni::Env<'a>,
        ) -> Result<JObject<'a>, BridgeLayerError> {
            match self {
                SubmitVerificationError::InvalidSessionId => {
                    InvalidSessionId.to_throwable_impl(env)
                }
                SubmitVerificationError::SessionNotFound => {
                    session_not_found(env, self.to_string())
                }
                SubmitVerificationError::NotReadyForVerification(_) => {
                    not_ready_for_verification(env, self.to_string())
                }
            }
        }
    }

    impl MessageOnlyExceptionJniError for CheckSvr2CredentialsError {
        fn exception_class(&self) -> ClassName<'static> {
            match self {
                CheckSvr2CredentialsError::CredentialsCouldNotBeParsed => {
                    ClassName("org.signal.libsignal.net.RegistrationException")
                }
            }
        }
    }

    impl JniError for RegisterAccountError {
        fn to_throwable_impl<'a>(
            &self,
            env: &mut jni::Env<'a>,
        ) -> Result<JObject<'a>, BridgeLayerError> {
            let class_name = match self {
                RegisterAccountError::RegistrationLock(registration_lock) => {
                    let class_name =
                        ClassName("org.signal.libsignal.net.RegistrationLockException");
                    let RegistrationLock {
                        time_remaining,
                        svr2_credentials,
                    } = registration_lock;
                    let time_remaining_seconds: i64 =
                        time_remaining.as_secs().try_into().map_err(|_| {
                            BridgeLayerError::integer_overflow(
                                "RegistrationLock.time_remaining_seconds too large".to_owned(),
                            )
                        })?;
                    let (svr2_username, svr2_password) = try_scoped(|| match svr2_credentials {
                        Some(Auth { username, password }) => Ok((
                            JObject::from(env.new_string(username)?),
                            JObject::from(env.new_string(password)?),
                        )),
                        None => Ok((JObject::null(), JObject::null())),
                    })
                    .check_exceptions(env, "RegisterAccountError::to_throwable")?;
                    return new_instance(
                        env,
                        class_name,
                        jni_args!((time_remaining_seconds => long, svr2_username => java.lang.String, svr2_password => java.lang.String) -> void),
                    );
                }
                RegisterAccountError::DeviceTransferIsPossibleButNotSkipped => {
                    ClassName("org.signal.libsignal.net.DeviceTransferPossibleException")
                }
                RegisterAccountError::RegistrationRecoveryVerificationFailed => {
                    ClassName("org.signal.libsignal.net.RegistrationRecoveryFailedException")
                }
                RegisterAccountError::RequestRejected => {
                    ClassName("org.signal.libsignal.net.RegisterAccountRequestRejectedException")
                }
                RegisterAccountError::InvalidSession => {
                    ClassName("org.signal.libsignal.net.RegistrationInvalidSessionException")
                }
                RegisterAccountError::InvalidReceipt => {
                    ClassName("org.signal.libsignal.net.RegistrationInvalidReceiptException")
                }
                RegisterAccountError::RecoveryPasswordRequired => ClassName(
                    "org.signal.libsignal.net.RegistrationRecoveryPasswordRequiredException",
                ),
                RegisterAccountError::OneTimePasswordRequired => ClassName(
                    "org.signal.libsignal.net.RegistrationOneTimePasswordRequiredException",
                ),
            };

            make_single_message_throwable(env, self.to_string(), class_name)
        }
    }
}

impl JniError for CdsiError {
    fn to_throwable_impl<'a>(
        &self,
        env: &mut jni::Env<'a>,
    ) -> Result<JObject<'a>, BridgeLayerError> {
        let class = match *self {
            CdsiError::RateLimited(retry_later) => {
                return retry_later.to_throwable_impl(env);
            }
            CdsiError::InvalidToken => {
                ClassName("org.signal.libsignal.net.CdsiInvalidTokenException")
            }
            CdsiError::Protocol | CdsiError::CdsiProtocol(_) | CdsiError::Server { reason: _ } => {
                ClassName("org.signal.libsignal.net.CdsiProtocolException")
            }
        };
        make_single_message_throwable(env, self.to_string(), class)
    }
}

impl MessageOnlyExceptionJniError for WebSocketError {
    fn exception_class(&self) -> ClassName<'static> {
        match self {
            WebSocketError::Http(_) => {
                // In practice, all WebSocket HTTP errors come from multi-route connections, so any
                // that make it to the point of bridging are considered to have resulted from a
                // successful *connection* that then gets an error status code, and so we use
                // NetworkProtocolException instead of NetworkException. We may want to revisit
                // assuming that *here*, though.
                ClassName("org.signal.libsignal.net.NetworkProtocolException")
            }

            _ => ClassName("org.signal.libsignal.net.NetworkException"),
        }
    }
}

impl MessageOnlyExceptionJniError for InvalidUri {
    fn exception_class(&self) -> ClassName<'static> {
        ClassName("java.net.MalformedURLException")
    }
}

impl JniError for ChatConnectError {
    fn to_throwable_impl<'a>(
        &self,
        env: &mut jni::Env<'a>,
    ) -> Result<JObject<'a>, BridgeLayerError> {
        let class = match *self {
            ChatConnectError::RetryLater(retry_later) => return retry_later.to_throwable_impl(env),
            ChatConnectError::AppExpired => {
                ClassName("org.signal.libsignal.net.AppExpiredException")
            }
            ChatConnectError::DeviceDeregistered => {
                ClassName("org.signal.libsignal.net.DeviceDeregisteredException")
            }
            // Special case for self-signed certs, in case the app wants to tell the user to switch
            // networks.
            ChatConnectError::WebSocket(WebSocketConnectError::Transport(
                TransportConnectError::SslFailedHandshake(ref reason),
            )) if reason.is_possible_captive_network() => {
                ClassName("org.signal.libsignal.net.PossibleCaptiveNetworkException")
            }
            ChatConnectError::WebSocket(_)
            | ChatConnectError::Timeout
            | ChatConnectError::AllAttemptsFailed
            | ChatConnectError::InvalidConnectionConfiguration => {
                ClassName("org.signal.libsignal.net.ChatServiceException")
            }
        };
        make_single_message_throwable(env, self.to_string(), class)
    }
}

impl MessageOnlyExceptionJniError for ChatSendError {
    fn exception_class(&self) -> ClassName<'static> {
        match self {
            ChatSendError::Disconnected => {
                ClassName("org.signal.libsignal.net.ChatServiceInactiveException")
            }
            ChatSendError::ConnectionInvalidated => {
                ClassName("org.signal.libsignal.net.ConnectionInvalidatedException")
            }
            ChatSendError::ConnectedElsewhere => {
                ClassName("org.signal.libsignal.net.ConnectedElsewhereException")
            }
            ChatSendError::WebSocket(_) => {
                ClassName("org.signal.libsignal.net.TransportFailureException")
            }
            ChatSendError::IncomingDataInvalid
            | ChatSendError::RequestHasInvalidHeader
            | ChatSendError::RequestTimedOut => {
                ClassName("org.signal.libsignal.net.ChatServiceException")
            }
        }
    }
}

impl JniError for SvrbError {
    fn to_throwable_impl<'a>(
        &self,
        env: &mut jni::Env<'a>,
    ) -> Result<JObject<'a>, BridgeLayerError> {
        match self {
            SvrbError::RestoreFailed(tries_remaining) => {
                let message = new_jstring_from_owned_utf8(env, self.to_string())?;
                let tries_remaining_int: i32 = (*tries_remaining).try_into().map_err(|_| {
                    BridgeLayerError::integer_overflow("tries_remaining too large".to_owned())
                })?;
                new_instance(
                    env,
                    ClassName("org.signal.libsignal.svr.RestoreFailedException"),
                    jni_args!((message => java.lang.String, tries_remaining_int => int) -> void),
                )
            }
            SvrbError::DataMissing => make_single_message_throwable(
                env,
                self.to_string(),
                ClassName("org.signal.libsignal.svr.DataMissingException"),
            ),
            SvrbError::AttestationError(inner) => inner.to_throwable_impl(env),
            SvrbError::Protocol(_) => make_single_message_throwable(
                env,
                self.to_string(),
                ClassName("org.signal.libsignal.net.NetworkProtocolException"),
            ),
            SvrbError::Connect(_)
            | SvrbError::Service(_)
            | SvrbError::AllConnectionAttemptsFailed => make_single_message_throwable(
                env,
                self.to_string(),
                ClassName("org.signal.libsignal.net.NetworkException"),
            ),
            SvrbError::RateLimited(inner) => inner.to_throwable_impl(env),
            SvrbError::PreviousBackupDataInvalid
            | SvrbError::MetadataInvalid(_)
            | SvrbError::DecryptionError(_) => make_single_message_throwable(
                env,
                self.to_string(),
                ClassName("org.signal.libsignal.svr.InvalidSvrBDataException"),
            ),
        }
    }
}

impl MessageOnlyExceptionJniError for libsignal_net_chat::api::DisconnectedError {
    fn exception_class(&self) -> ClassName<'static> {
        match self {
            Self::ConnectedElsewhere => ChatSendError::ConnectedElsewhere.exception_class(),
            Self::ConnectionInvalidated => ChatSendError::ConnectionInvalidated.exception_class(),
            Self::Transport { .. } => {
                ClassName("org.signal.libsignal.net.TransportFailureException")
            }
            Self::Closed => ChatSendError::Disconnected.exception_class(),
        }
    }
}

impl MessageOnlyExceptionJniError for libsignal_net_chat::api::keytrans::Error {
    fn exception_class(&self) -> ClassName<'static> {
        match self {
            Self::VerificationFailed(libsignal_keytrans::Error::VerificationFailed(_)) => {
                ClassName("org.signal.libsignal.keytrans.VerificationFailedException")
            }
            Self::VerificationFailed(_) | Self::InvalidResponse(_) | Self::InvalidRequest(_) => {
                ClassName("org.signal.libsignal.keytrans.KeyTransparencyException")
            }
        }
    }
}

impl MessageOnlyExceptionJniError for TestingError {
    fn exception_class(&self) -> ClassName<'static> {
        self.exception_class
    }
}

impl JniError for Infallible {
    fn to_throwable_impl<'a>(
        &self,
        _env: &mut jni::Env<'a>,
    ) -> Result<JObject<'a>, BridgeLayerError> {
        match *self {}
    }
}

impl JniError for RetryLater {
    fn to_throwable_impl<'a>(
        &self,
        env: &mut jni::Env<'a>,
    ) -> Result<JObject<'a>, BridgeLayerError> {
        let Self {
            retry_after_seconds,
        } = self;
        new_instance(
            env,
            ClassName("org.signal.libsignal.net.RetryLaterException"),
            jni_args!(((*retry_after_seconds).into() => long) -> void),
        )
    }
}

impl JniError for RateLimitChallenge {
    fn to_throwable_impl<'a>(
        &self,
        env: &mut jni::Env<'a>,
    ) -> Result<JObject<'a>, BridgeLayerError> {
        let Self {
            token,
            options,
            retry_later,
        } = self;
        let message = new_jstring_from_owned_utf8(env, self.to_string())?;
        let token = env
            .new_string(token)
            .check_exceptions(env, "RateLimitChallenge")?;
        let options = options.as_slice().convert_into(env)?;
        let retry_later = retry_later
            .as_ref()
            .map(
                |RetryLater {
                     retry_after_seconds,
                 }| i64::from(*retry_after_seconds),
            )
            .unwrap_or(-1);
        new_instance(
            env,
            ClassName("org.signal.libsignal.net.RateLimitChallengeException"),
            jni_args!((
                message => java.lang.String,
                token => java.lang.String,
                options => [org.signal.libsignal.net.ChallengeOption],
                retry_later => long,
            ) -> void),
        )
    }
}

impl<E: JniError> JniError for ChatRequestError<E> {
    fn to_throwable_impl<'a>(
        &self,
        env: &mut jni::Env<'a>,
    ) -> Result<JObject<'a>, BridgeLayerError> {
        match self {
            ChatRequestError::Timeout => make_single_message_throwable(
                env,
                "Request timed out".to_owned(),
                ClassName("org.signal.libsignal.net.TimeoutException"),
            ),
            ChatRequestError::Disconnected(disconnected) => disconnected.to_throwable_impl(env),
            ChatRequestError::RetryLater(retry_later) => retry_later.to_throwable_impl(env),
            ChatRequestError::Challenge(challenge) => challenge.to_throwable_impl(env),
            ChatRequestError::ServerSideError => make_single_message_throwable(
                env,
                "Server-side error".to_owned(),
                ClassName("org.signal.libsignal.net.ServerSideErrorException"),
            ),
            ChatRequestError::Unexpected { log_safe } => make_single_message_throwable(
                env,
                format!("Unexpected error: {}", log_safe),
                ClassName("org.signal.libsignal.net.UnexpectedResponseException"),
            ),
            ChatRequestError::Other(inner) => inner.to_throwable_impl(env),
        }
    }
}

impl JniError for libsignal_net_chat::api::messages::MultiRecipientSendFailure {
    fn to_throwable_impl<'a>(
        &self,
        env: &mut jni::Env<'a>,
    ) -> Result<JObject<'a>, BridgeLayerError> {
        let message = self.to_string();
        match self {
            Self::Unauthorized => make_single_message_throwable(
                env,
                message,
                ClassName("org.signal.libsignal.net.RequestUnauthorizedException"),
            ),
            Self::MismatchedDevices(mismatched_device_errors) => {
                let java_error_entries = mismatched_device_errors.convert_into(env)?;
                let message = message.convert_into(env)?;
                new_instance(
                    env,
                    ClassName("org.signal.libsignal.net.MismatchedDeviceException"),
                    jni_args!((
                        message => java.lang.String,
                        java_error_entries => [org.signal.libsignal.net.MismatchedDeviceException::Entry]
                    ) -> void),
                )
            }
        }
    }
}

impl MessageOnlyExceptionJniError for DeviceIdNotFoundInAccount {
    fn exception_class(&self) -> ClassName<'static> {
        ClassName("org.signal.libsignal.net.DeviceIdNotFoundException")
    }
}

impl MessageOnlyExceptionJniError
    for libsignal_net_chat::grpc::provisioning::GetProvisioningPublicKeyError
{
    fn exception_class(&self) -> ClassName<'static> {
        match self {
            Self::AddressNotFound => {
                ClassName("org.signal.libsignal.net.ProvisioningAddressNotFoundException")
            }
            Self::PublicKeyMismatch => {
                ClassName("org.signal.libsignal.net.ProvisioningPublicKeyMismatchException")
            }
        }
    }
}

impl MessageOnlyExceptionJniError
    for libsignal_net_chat::grpc::provisioning::SendProvisioningMessageError
{
    fn exception_class(&self) -> ClassName<'static> {
        match self {
            Self::AddressNotFound => {
                ClassName("org.signal.libsignal.net.ProvisioningAddressNotFoundException")
            }
        }
    }
}

impl MessageOnlyExceptionJniError
    for libsignal_net_chat::grpc::provisioning::ProvisioningSessionExpired
{
    fn exception_class(&self) -> ClassName<'static> {
        ClassName("org.signal.libsignal.net.ProvisioningSessionExpiredException")
    }
}

impl MessageOnlyExceptionJniError
    for libsignal_net_chat::grpc::provisioning::ReceiveProvisionMessageError
{
    fn exception_class(&self) -> ClassName<'static> {
        match self {
            Self::SessionExpired => {
                ClassName("org.signal.libsignal.net.ProvisioningSessionExpiredException")
            }
            Self::InvalidEnvelope => {
                ClassName("org.signal.libsignal.protocol.InvalidMessageException")
            }
        }
    }
}

impl MessageOnlyExceptionJniError for UsernameNotAvailable {
    fn exception_class(&self) -> ClassName<'static> {
        ClassName("org.signal.libsignal.net.UsernameNotAvailableException")
    }
}

impl JniError for libsignal_net_chat::api::messages::SealedSendFailure {
    fn to_throwable_impl<'a>(
        &self,
        env: &mut jni::Env<'a>,
    ) -> Result<JObject<'a>, BridgeLayerError> {
        let message = self.to_string();
        match self {
            Self::ServiceIdNotFound => make_single_message_throwable(
                env,
                message,
                ClassName("org.signal.libsignal.net.ServiceIdNotFoundException"),
            ),
            Self::Unauthorized => make_single_message_throwable(
                env,
                message,
                ClassName("org.signal.libsignal.net.RequestUnauthorizedException"),
            ),
            Self::MismatchedDevices(mismatched_device_error) => {
                let java_error_entries =
                    std::slice::from_ref(mismatched_device_error).convert_into(env)?;
                let message = message.convert_into(env)?;
                new_instance(
                    env,
                    ClassName("org.signal.libsignal.net.MismatchedDeviceException"),
                    jni_args!((
                        message => java.lang.String,
                        java_error_entries => [org.signal.libsignal.net.MismatchedDeviceException::Entry]
                    ) -> void),
                )
            }
        }
    }
}

impl JniError for libsignal_net_chat::api::messages::UnsealedSendFailure {
    fn to_throwable_impl<'a>(
        &self,
        env: &mut jni::Env<'a>,
    ) -> Result<JObject<'a>, BridgeLayerError> {
        let message = self.to_string();
        match self {
            Self::ServiceIdNotFound => make_single_message_throwable(
                env,
                message,
                ClassName("org.signal.libsignal.net.ServiceIdNotFoundException"),
            ),
            Self::MismatchedDevices(mismatched_device_error) => {
                let java_error_entries =
                    std::slice::from_ref(mismatched_device_error).convert_into(env)?;
                let message = message.convert_into(env)?;
                new_instance(
                    env,
                    ClassName("org.signal.libsignal.net.MismatchedDeviceException"),
                    jni_args!((
                        message => java.lang.String,
                        java_error_entries => [org.signal.libsignal.net.MismatchedDeviceException::Entry]
                    ) -> void),
                )
            }
        }
    }
}

impl MessageOnlyExceptionJniError for libsignal_net_chat::grpc::keys::GetPreKeysFailure {
    fn exception_class(&self) -> ClassName<'static> {
        match self {
            Self::Unauthorized => {
                ClassName("org.signal.libsignal.net.RequestUnauthorizedException")
            }
            Self::NotFound => ClassName("org.signal.libsignal.net.ServiceIdNotFoundException"),
        }
    }
}

impl MessageOnlyExceptionJniError for libsignal_net_chat::grpc::keys::PreKeysNotFound {
    fn exception_class(&self) -> ClassName<'static> {
        ClassName("org.signal.libsignal.net.ServiceIdNotFoundException")
    }
}

impl MessageOnlyExceptionJniError
    for libsignal_net_chat::grpc::backups::RedeemBackupReceiptFailure
{
    fn exception_class(&self) -> ClassName<'static> {
        match self {
            Self::InvalidOrExpiredReceipt => {
                ClassName("org.signal.libsignal.net.InvalidReceiptException")
            }
            Self::MissingBackupId => ClassName("org.signal.libsignal.net.MissingBackupIdException"),
        }
    }
}

/// Translates errors into Java exceptions.
///
/// Exceptions thrown in callbacks will be rethrown; all other errors will be mapped to an
/// appropriate Java exception class and thrown.
#[cold]
fn throw_error(env: &mut jni::Env, error: SignalJniError) {
    match error.to_throwable(env) {
        Err(failure) => log::error!("failed to create exception for {error}: {failure}"),
        Ok(throwable) => {
            let result = env.throw(throwable);
            if let Err(failure) = result
                && !matches!(failure, jni::errors::Error::JavaException)
            {
                log::error!("failed to throw exception for {error}: {failure}");
            }
        }
    }
}

/// Like [`jni::errors::ThrowRuntimeExAndDefault`], but with our custom handling for panics and JNI errors.
struct ThrowAsBridgeLayerErrorAndDefault;

impl<T: Default> jni::errors::ErrorPolicy<T, jni::errors::Error>
    for ThrowAsBridgeLayerErrorAndDefault
{
    type Captures<'unowned_env_local: 'native_method, 'native_method> = ();

    fn on_panic<'unowned_env_local: 'native_method, 'native_method>(
        env: &mut jni::Env<'unowned_env_local>,
        _captures: &mut Self::Captures<'unowned_env_local, 'native_method>,
        payload: Box<dyn std::any::Any + Send + 'static>,
    ) -> jni::errors::Result<T> {
        throw_error(env, BridgeLayerError::unexpected_panic(payload).into());
        Ok(T::default())
    }

    fn on_error<'unowned_env_local: 'native_method, 'native_method>(
        env: &mut jni::Env<'unowned_env_local>,
        _cap: &mut Self::Captures<'unowned_env_local, 'native_method>,
        err: jni::errors::Error,
    ) -> jni::errors::Result<T> {
        throw_error(env, BridgeLayerError::jni(err).into());
        Ok(T::default())
    }
}

#[inline(always)]
pub fn run_ffi_safe<'local, F, R>(env: &mut jni::EnvUnowned<'local>, f: F) -> R
where
    F: for<'a> FnOnce(&'a mut jni::Env<'local>) -> Result<R, SignalJniError>
        + std::panic::UnwindSafe,
    R: Default,
{
    env.with_env(|env| {
        Ok(f(env).unwrap_or_else(|e| {
            throw_error(env, e);
            R::default()
        }))
    })
    .resolve::<ThrowAsBridgeLayerErrorAndDefault>()
}

/// Looks up a class by name and constructs a new instance using [`new_object`].
pub fn new_instance<'output, const LEN: usize>(
    env: &mut jni::Env<'output>,
    class_name: ClassName<'static>,
    args: JniArgs<(), LEN>,
) -> Result<JObject<'output>, BridgeLayerError> {
    try_scoped(|| {
        let class = find_class(env, class_name)?;
        new_object(env, class, args)
    })
    .check_exceptions(env, class_name.0)
}

/// Reuses the buffer of `contents` to create a `java.lang.String`.
///
/// This still requires O(N) work to verify that the string is free of NUL bytes and also characters
/// outside the Unicode BMP, which are represented differently in Java's Modified UTF-8. But it will
/// save a copy and re-encoding loop if those checks pass, which is the vast majority of our
/// Strings.
///
/// Produces a `BridgeLayerError` that never represents an exception, per the documentation of the
/// [`JString`] creation APIs.
pub fn new_jstring_from_owned_utf8<'output>(
    env: &mut jni::Env<'output>,
    contents: String,
) -> Result<JString<'output>, BridgeLayerError> {
    // This is the same crate used by jni 0.22 to manipulate MUTF-8.
    if simd_cesu8::mutf8::needs_encoded(&contents) {
        return JString::new(env, contents.as_str()).expect_no_exceptions();
    }

    // SAFETY: Both preconditions are checked by `needs_encoded` (embedded NULs are not valid
    // MUTF-8).
    let contents = unsafe { CString::from_vec_unchecked(contents.into()) };
    let contents_jni = unsafe { JNIString::from_cstring(contents) };

    JString::from_jni_str(env, contents_jni.borrowed()).expect_no_exceptions()
}

/// Constructs a Java object from the given boxed Rust value.
///
/// Assumes there's a corresponding constructor that takes a single `long` to represent the address.
pub fn jobject_from_native_handle<'a>(
    env: &mut jni::Env<'a>,
    class_name: ClassName<'static>,
    boxed_handle: ObjectHandle,
) -> Result<JObject<'a>, BridgeLayerError> {
    new_instance(env, class_name, jni_args!((boxed_handle.0 => long) -> void))
}

/// Constructs a Java SignalProtocolAddress from a ProtocolAddress value.
///
/// A convenience wrapper around `jobject_from_native_handle` for SignalProtocolAddress.
fn protocol_address_to_jobject<'a>(
    env: &mut jni::Env<'a>,
    address: &ProtocolAddress,
) -> Result<JObject<'a>, BridgeLayerError> {
    let handle = address.clone().convert_into(env)?;
    jobject_from_native_handle(
        env,
        ClassName("org.signal.libsignal.protocol.SignalProtocolAddress"),
        handle,
    )
}

/// Verifies that a Java object is a non-`null` instance of the given class.
pub fn check_jobject_type(
    env: &mut jni::Env,
    obj: &JObject,
    class_name: ClassName<'static>,
) -> Result<(), BridgeLayerError> {
    if obj.is_null() {
        return Err(BridgeLayerError::null_pointer(Some(class_name.0)));
    }

    let class = find_class(env, class_name).check_exceptions(env, class_name.0)?;

    if !env.is_instance_of(obj, class).expect_no_exceptions()? {
        return Err(BridgeLayerError::bad_jni_parameter(class_name.0));
    }

    Ok(())
}

pub fn map_native_handle_if_matching_jobject<'a, T: BridgeHandle, U>(
    env: &mut jni::Env,
    foreign: &JObject<'a>,
    class_name: ClassName<'static>,
    make_result: impl FnOnce(&'a T) -> U,
) -> Result<Option<U>, BridgeLayerError> {
    let cls = find_class(env, class_name).check_exceptions(env, class_name.0)?;
    if env
        .is_instance_of(foreign, cls)
        .check_exceptions(env, class_name.0)?
    {
        let handle: jlong = call_method_checked(
            env,
            foreign,
            "unsafeNativeHandleWithoutGuard",
            jni_args!(() -> long),
        )?;
        Ok(Some(make_result(unsafe {
            T::native_handle_cast(handle)?.as_ref()
        })))
    } else {
        Ok(None)
    }
}

/// Wraps [`jni::Env::with_local_frame`] to check exceptions thrown by `with_local_frame` itself.
pub fn with_local_frame<T, E: From<BridgeLayerError>>(
    env: &mut jni::Env<'_>,
    capacity: usize,
    context: &'static str,
    body: impl FnOnce(&mut jni::Env<'_>) -> Result<T, E>,
) -> Result<T, E> {
    // jni::Env::with_local_frame requires that the return error type be From<jni::errors::Error>.
    // We don't want to provide that, so we have to manually save *our* error (or success) into a
    // local instead.
    let mut result = None;
    let result_for_callback = &mut result;
    env.with_local_frame(capacity, move |env| {
        *result_for_callback = Some(body(env));
        Ok(())
    })
    .check_exceptions(env, context)?;
    result.expect("successful exit from with_local_frame")
}

/// Wraps [`jni::Env::with_local_frame_returning_local`] to check exceptions thrown by
/// `with_local_frame_returning_local` itself.
pub fn with_local_frame_returning_local<'env>(
    env: &mut jni::Env<'env>,
    capacity: usize,
    context: &'static str,
    body: impl for<'local> FnOnce(&mut jni::Env<'local>) -> SignalJniResult<JObject<'local>>,
) -> SignalJniResult<JObject<'env>> {
    // jni::Env::with_local_frame_returning_local requires that the return error type be
    // From<jni::errors::Error>. We don't want to provide that, so we have to manually save *our*
    // error into a local instead.
    let mut maybe_error = None;
    let error_for_callback = &mut maybe_error;
    let result = env
        .with_local_frame_returning_local::<_, JObject<'_>, _>(capacity, move |env| {
            body(env).or_else(|e| {
                *error_for_callback = Some(e);
                Ok(JObject::null())
            })
        })
        .check_exceptions(env, context)?;
    if let Some(error) = maybe_error {
        return Err(error);
    }
    Ok(result)
}

/// Calls a Java method, then clones the Rust value from the result.
///
/// The Java method is assumed to return a type that implements the
/// `NativeHandleGuard.Owner` interface.
pub fn get_object_with_native_handle<T: BridgeHandle + Clone, const LEN: usize>(
    env: &mut jni::Env,
    store_obj: &JObject,
    callback_args: JniArgs<JObject<'_>, LEN>,
    callback_fn: &'static str,
) -> Result<Option<T>, BridgeLayerError> {
    with_local_frame(env, 64, callback_fn, |env| {
        let obj = call_method_checked(
            env,
            store_obj,
            callback_fn,
            callback_args.for_nested_frame(),
        )?;
        if obj.is_null() {
            return Ok(None);
        }

        let handle: jlong = call_method_checked(
            env,
            obj,
            "unsafeNativeHandleWithoutGuard",
            jni_args!(() -> long),
        )?;
        if handle == 0 {
            return Ok(None);
        }

        let object = unsafe { T::native_handle_cast(handle)?.as_ref() };
        Ok(Some(object.clone()))
    })
}

/// Calls a method, then serializes the result.
///
/// The method is assumed to return a type with a `byte[] serialize()` method.
pub fn get_object_with_serialization<const LEN: usize>(
    env: &mut jni::Env,
    store_obj: &JObject,
    callback_args: JniArgs<JObject<'_>, LEN>,
    callback_fn: &'static str,
) -> Result<Option<Vec<u8>>, BridgeLayerError> {
    with_local_frame(env, 64, callback_fn, |env| {
        let obj = call_method_checked(
            env,
            store_obj,
            callback_fn,
            callback_args.for_nested_frame(),
        )?;

        if obj.is_null() {
            return Ok(None);
        }

        let bytes = call_method_checked(env, obj, "serialize", jni_args!(() -> [byte]))?;
        let bytes: JByteArray = env.cast_local::<JByteArray>(bytes).expect_no_exceptions()?;

        Ok(Some(
            env.convert_byte_array(bytes)
                .check_exceptions(env, "serialize")?,
        ))
    })
}

/// Like [CiphertextMessage], but non-owning.
///
/// Java has an interface for CiphertextMessage instead of an opaque handle, so we need to do extra
/// work to bridge it back to Rust.
#[derive(Clone, Copy)]
pub enum CiphertextMessageRef<'a> {
    SignalMessage(&'a SignalMessage),
    PreKeySignalMessage(&'a PreKeySignalMessage),
    SenderKeyMessage(&'a SenderKeyMessage),
    PlaintextContent(&'a PlaintextContent),
}

impl<'a> CiphertextMessageRef<'a> {
    pub fn message_type(self) -> CiphertextMessageType {
        match self {
            CiphertextMessageRef::SignalMessage(_) => CiphertextMessageType::Whisper,
            CiphertextMessageRef::PreKeySignalMessage(_) => CiphertextMessageType::PreKey,
            CiphertextMessageRef::SenderKeyMessage(_) => CiphertextMessageType::SenderKey,
            CiphertextMessageRef::PlaintextContent(_) => CiphertextMessageType::Plaintext,
        }
    }

    pub fn serialize(self) -> &'a [u8] {
        match self {
            CiphertextMessageRef::SignalMessage(x) => x.serialized(),
            CiphertextMessageRef::PreKeySignalMessage(x) => x.serialized(),
            CiphertextMessageRef::SenderKeyMessage(x) => x.serialized(),
            CiphertextMessageRef::PlaintextContent(x) => x.serialized(),
        }
    }
}

impl libsignal_net_chat::api::messages::UnsealedMessageContents for CiphertextMessageRef<'_> {
    fn message_type(&self) -> libsignal_protocol::CiphertextMessageType {
        (*self).message_type()
    }

    fn serialize(&self) -> &[u8] {
        (*self).serialize()
    }
}

/// Used by [`bridge_handle_fns`](crate::support::bridge_handle_fns).
///
/// Not intended to be invoked directly.
#[macro_export]
macro_rules! jni_bridge_handle_destroy {
    ( $typ:ty as $jni_name:ident ) => {
        ::paste::paste! {
            const _: () = {
                use $crate::jni::ObjectHandle;
                #[libsignal_bridge_macros::bridge_fn(node = false, ffi = false)]
                fn [<$jni_name _Destroy>](handle: ObjectHandle) {
                    let handle = handle.0;
                    if handle != 0 {
                        let handle = unsafe {
                            ::std::sync::Arc::from_raw(
                                <$typ as $crate::jni::BridgeHandle>::native_handle_cast(handle)
                                    .expect("valid")
                                    .as_ptr(),
                            )
                        };
                        std::mem::drop(handle);
                    }
                }
            };
        }
    };
}

/// A constant **non-cryptographic** hash function for type tagging purposes.
///
/// With only 8 bits collisions are certainly possible, but hopefully uncommon enough to still catch
/// simple mistakes, especially since mistaken types are probably defined near each other.
pub const fn hash_location_for_type_tag(file: &'static str, line: u32) -> u8 {
    // A const implementation of FNV-1a, a simple hash function in the public domain.
    // http://www.isthe.com/chongo/tech/comp/fnv/index.html
    const fn update(mut hash: u32, b: u8) -> u32 {
        hash ^= b as u32;
        hash = hash.wrapping_mul(16777619u32);
        hash
    }

    let mut hash = 2166136261u32;

    let mut i = 0;
    while i < file.len() {
        hash = update(hash, file.as_bytes()[i]);
        i += 1;
    }
    let [line_a, line_b, line_c, line_d] = line.to_le_bytes();
    hash = update(hash, line_a);
    hash = update(hash, line_b);
    hash = update(hash, line_c);
    hash = update(hash, line_d);

    // One level of XOR-folding, as recommended by the section
    // "For tiny x < 16 bit values, we recommend using a 32 bit FNV-1 hash as follows":
    hash ^= hash >> 8;
    (hash & 0xFF) as u8
}

/// A wrapper around a [`JavaVM`] that forces scoped use.
///
/// Intended for getting back to [`jni::Env`] on the current thread without needing exclusive access
/// to the original `Env` instance. Don't use the original `Env` or other `EnvHandle`s while within
/// [`Self::with_local_frame`].
struct EnvHandle<'a> {
    vm: JavaVM,
    local: PhantomData<jni::Env<'a>>,
}

impl<'a> EnvHandle<'a> {
    fn new(env: &jni::Env<'a>) -> Self {
        Self {
            vm: env.get_java_vm().expect("can get VM"),
            local: PhantomData,
        }
    }

    /// See [`with_local_frame`].
    fn with_local_frame<T, E: From<BridgeLayerError>>(
        &mut self,
        capacity: usize,
        context: &'static str,
        body: impl FnOnce(&mut jni::Env<'_>) -> Result<T, E>,
    ) -> Result<T, E> {
        self.vm
            .with_top_local_frame(|env| {
                Ok::<_, jni::errors::Error>(with_local_frame(env, capacity, context, body))
            })
            .unwrap_or_else(|e| Err(BridgeLayerError::jni(e).into()))
    }
}

/// A standard idiom for a callback object usable from any thread, used by `bridge_callbacks`.
pub struct GlobalAndVM {
    vm: JavaVM,
    object: Global<JObject<'static>>,
}

impl GlobalAndVM {
    pub fn new(
        env: &mut jni::Env<'_>,
        object: &JObject,
        expected_class: ClassName<'static>,
    ) -> Result<Self, BridgeLayerError> {
        check_jobject_type(env, object, expected_class)?;
        Ok(Self {
            vm: env.get_java_vm().expect("can get VM"),
            object: env.new_global_ref(object).expect("can get env"),
        })
    }

    pub fn attach<T, E>(
        &self,
        name: &'static str,
        operation: impl FnOnce(&mut jni::Env<'_>, &JObject<'_>) -> Result<T, BridgeLayerError>,
    ) -> Result<T, E>
    where
        E: From<WithContext<BridgeLayerError>>,
    {
        self.vm
            .attach_current_thread_for_scope(|env| -> jni::errors::Result<_> {
                Ok(operation(env, self.object.as_ref()).map_err(|e| {
                    WithContext {
                        operation: name,
                        inner: e,
                    }
                    .into()
                }))
            })
            .unwrap_or_else(|e| {
                Err(WithContext {
                    operation: name,
                    inner: BridgeLayerError::jni(e),
                }
                .into())
            })
    }

    pub fn attach_and_log_on_error(
        &self,
        name: &'static str,
        operation: impl FnOnce(&mut jni::Env<'_>, &JObject<'_>) -> Result<(), BridgeLayerError>,
    ) {
        self.attach(name, operation)
            .unwrap_or_else(|e: WithContext<BridgeLayerError>| {
                log::error!("failed to report {name}: {}", e.inner)
            })
    }
}

/// A helper to convert a primitive value, like `int`, to its boxed types, like `Integer`.
///
/// A value that's already an object will be unchanged. A `void` "value" will be converted to
/// `null`.
pub fn box_primitive_if_needed<'a>(
    env: &mut jni::Env<'a>,
    value: JValueOwned<'a>,
) -> Result<JObject<'a>, BridgeLayerError> {
    match value {
        JValueOwned::Object(object) => Ok(object),
        JValueOwned::Byte(v) => new_instance(
            env,
            ClassName("java.lang.Byte"),
            jni_args!((v => byte) -> void),
        ),
        JValueOwned::Char(v) => new_instance(
            env,
            ClassName("java.lang.Character"),
            jni_args!((v => char) -> void),
        ),
        JValueOwned::Short(v) => new_instance(
            env,
            ClassName("java.lang.Short"),
            jni_args!((v => short) -> void),
        ),
        JValueOwned::Int(v) => new_instance(
            env,
            ClassName("java.lang.Integer"),
            jni_args!((v => int) -> void),
        ),
        JValueOwned::Long(v) => new_instance(
            env,
            ClassName("java.lang.Long"),
            jni_args!((v => long) -> void),
        ),
        JValueOwned::Bool(v) => new_instance(
            env,
            ClassName("java.lang.Boolean"),
            jni_args!((v => boolean) -> void),
        ),
        JValueOwned::Float(v) => new_instance(
            env,
            ClassName("java.lang.Float"),
            jni_args!((v => float) -> void),
        ),
        JValueOwned::Double(v) => new_instance(
            env,
            ClassName("java.lang.Double"),
            jni_args!((v => double) -> void),
        ),
        JValueOwned::Void => Ok(JObject::null()),
    }
}

/// *Safely* constructs a [`MethodSignature`](jni::signature::MethodSignature) from
/// [`FieldSignature`](jni::signature::FieldSignature)s.
///
/// ```
/// # use libsignal_bridge_types::jni_method_signature;
/// assert_eq!(
///     jni::jni_sig!(() -> void),
///     jni_method_signature!(() => jni::jni_sig!(void))
/// );
///
/// const OBJECT_SIG: jni::signature::FieldSignature<'static> = jni::jni_sig!(java.lang.Object);
/// const TEST_SIG: jni::signature::MethodSignature<'static, 'static> =
///    jni_method_signature!((OBJECT_SIG, OBJECT_SIG, jni::jni_sig!(long)) => jni::jni_sig!(int));
///
/// assert_eq!(
///     jni::jni_sig!((java.lang.Object, java.lang.Object, long) -> int),
///     TEST_SIG,
/// );
/// ```
#[macro_export]
macro_rules! jni_method_signature {
    (($($args:expr),*$(,)?) => $result:expr) => {
        const {
            // Do some type-checking up front for better errors.
            $(let _: &::jni::signature::FieldSignature<'static> = &$args;)*
            let _: &::jni::signature::FieldSignature<'static> = &$result;
            let sig_str = ::jni::strings::JNIStr::from_cstr(
                match ::std::ffi::CStr::from_bytes_with_nul(
                    ::const_str::concat_bytes!("(", $($args.sig().to_bytes(),)* ")", $result.sig().to_bytes(), "\0")
                ) {
                    Ok(s) => s,
                    Err(_) => panic!("signatures never have embedded NULs"),
                },
            ).unwrap();
            // Use an extra explicit layer of `const` to force this array to be allocated
            // statically.
            let args = const { &[$($args.ty()),*] };
            unsafe {
                ::jni::signature::MethodSignature::from_raw_parts(sig_str, args, $result.ty())
            }
        }
    };
}

impl MessageOnlyExceptionJniError for libsignal_net_chat::grpc::usernames::UsernameNotSet {
    fn exception_class(&self) -> ClassName<'static> {
        ClassName("org.signal.libsignal.net.UsernameNotSetException")
    }
}

impl MessageOnlyExceptionJniError for libsignal_net_chat::grpc::usernames::ConfirmUsernameError {
    fn exception_class(&self) -> ClassName<'static> {
        match self {
            Self::ReservationNotFound => {
                ClassName("org.signal.libsignal.net.UsernameReservationNotFoundException")
            }
            Self::UsernameNotAvailable => {
                ClassName("org.signal.libsignal.net.UsernameNotAvailableException")
            }
        }
    }
}

impl MessageOnlyExceptionJniError for libsignal_net_chat::grpc::accounts::GenerateTotpKeyError {
    fn exception_class(&self) -> ClassName<'static> {
        match self {
            Self::TooManyTotpKeys => ClassName("org.signal.libsignal.net.TooManyTotpKeysException"),
            Self::TooManyMfaKeys => ClassName("org.signal.libsignal.net.TooManyMfaKeysException"),
        }
    }
}

impl MessageOnlyExceptionJniError for libsignal_net_chat::grpc::accounts::ConfirmTotpKeyError {
    fn exception_class(&self) -> ClassName<'static> {
        match self {
            Self::OneTimePasswordNotVerified => {
                ClassName("org.signal.libsignal.net.MfaNotVerifiedException")
            }
            Self::TooManyMfaKeys => ClassName("org.signal.libsignal.net.TooManyMfaKeysException"),
        }
    }
}

impl MessageOnlyExceptionJniError
    for libsignal_net_chat::grpc::accounts::StartWebAuthnRegistrationError
{
    fn exception_class(&self) -> ClassName<'static> {
        match self {
            Self::TooManyMfaKeys => ClassName("org.signal.libsignal.net.TooManyMfaKeysException"),
        }
    }
}

impl MessageOnlyExceptionJniError
    for libsignal_net_chat::grpc::accounts::FinishWebAuthnRegistrationError
{
    fn exception_class(&self) -> ClassName<'static> {
        match self {
            Self::WebAuthnRegistrationUnsuccessful => {
                ClassName("org.signal.libsignal.net.WebAuthnRegistrationUnsuccessfulException")
            }
            Self::TooManyMfaKeys => ClassName("org.signal.libsignal.net.TooManyMfaKeysException"),
        }
    }
}

impl MessageOnlyExceptionJniError for libsignal_net_chat::grpc::accounts::MfaKeyNotFound {
    fn exception_class(&self) -> ClassName<'static> {
        ClassName("org.signal.libsignal.net.MfaKeyNotFoundException")
    }
}

impl MessageOnlyExceptionJniError for libsignal_net_chat::grpc::credentials::PhoneNumberMismatch {
    fn exception_class(&self) -> ClassName<'static> {
        ClassName("org.signal.libsignal.net.PhoneNumberMismatchException")
    }
}

impl MessageOnlyExceptionJniError for libsignal_net_chat::grpc::accounts::MfaVerificationFailed {
    fn exception_class(&self) -> ClassName<'static> {
        ClassName("org.signal.libsignal.net.MfaNotVerifiedException")
    }
}

impl JniError for crate::provisioning::ProvisioningOrArgumentError {
    fn to_throwable_impl<'a>(
        &self,
        env: &mut jni::Env<'a>,
    ) -> Result<JObject<'a>, BridgeLayerError> {
        match self {
            Self::Provisioning(e) => e.to_throwable_impl(env),
            Self::Argument(e) => e.to_throwable_impl(env),
        }
    }
}

impl<E: JniError> JniError for crate::support::RequestOrArgumentError<E> {
    fn to_throwable_impl<'a>(
        &self,
        env: &mut jni::Env<'a>,
    ) -> Result<JObject<'a>, BridgeLayerError> {
        match self {
            Self::Request(e) => e.to_throwable_impl(env),
            Self::Argument(e) => e.to_throwable_impl(env),
        }
    }
}

impl MessageOnlyExceptionJniError
    for libsignal_net_chat::api::profiles::ProfileKeyCredentialRequestError
{
    fn exception_class(&self) -> ClassName<'static> {
        match self {
            Self::AuthFailed => ClassName("org.signal.libsignal.net.RequestUnauthorizedException"),
            Self::ProfileNotFound => ClassName("org.signal.libsignal.net.ProfileNotFoundException"),
        }
    }
}

impl MessageOnlyExceptionJniError
    for libsignal_net_chat::grpc::donations::RedeemDonationReceiptFailure
{
    fn exception_class(&self) -> ClassName<'static> {
        match self {
            Self::InvalidReceipt => ClassName("org.signal.libsignal.net.InvalidReceiptException"),
            Self::AlreadyRedeemed => {
                ClassName("org.signal.libsignal.net.ReceiptAlreadyRedeemedException")
            }
        }
    }
}

impl JniError for libsignal_net_chat::grpc::profiles::InvalidAvatarUploadCredentialPresentation {
    fn to_throwable_impl<'a>(
        &self,
        env: &mut jni::Env<'a>,
    ) -> Result<JObject<'a>, BridgeLayerError> {
        let message = self.to_string();
        make_single_message_throwable(
            env,
            message,
            ClassName(
                "org.signal.libsignal.net.InvalidAvatarUploadCredentialPresentationException",
            ),
        )
    }
}

impl JniError for libsignal_net_chat::grpc::profiles::AccountMissingZkCredentialKey {
    fn to_throwable_impl<'a>(
        &self,
        env: &mut jni::Env<'a>,
    ) -> Result<JObject<'a>, BridgeLayerError> {
        let message = self.to_string();
        make_single_message_throwable(
            env,
            message,
            ClassName("org.signal.libsignal.net.AccountMissingZkCredentialKeyException"),
        )
    }
}

impl JniError for SetProfileError {
    fn to_throwable_impl<'a>(
        &self,
        env: &mut jni::Env<'a>,
    ) -> Result<JObject<'a>, BridgeLayerError> {
        let message = self.to_string();
        match self {
            SetProfileError::InvalidProfile(profile_validation_error) => {
                let message = new_jstring_from_owned_utf8(env, message)?;
                let profile_validation_error =
                    crate::net::chat::remote_derives::ProfileValidationErrorInternal::from(
                        *profile_validation_error,
                    );
                // The derived return nice converter is the identity function, so we don't need to
                // do any further conversion here.
                let profile_validation_error = profile_validation_error.convert_into(env)?;
                new_instance(
                    env,
                    ClassName("org.signal.libsignal.net.SetProfileException$InvalidProfile"),
                    jni_args!((
                        profile_validation_error => org.signal.libsignal.net.ProfileValidationError,
                        message => java.lang.String
                    ) -> void),
                )
            }
            SetProfileError::ExpectedVersionWriteConflict {
                current_profile_version,
            } => {
                let message = new_jstring_from_owned_utf8(env, message)?;
                let current_profile_version =
                    if let Some(current_profile_version) = current_profile_version {
                        let hex_bytes: JByteArray = current_profile_version.convert_into(env)?;
                        new_instance(
                            env,
                            ClassName("org.signal.libsignal.zkgroup.profiles.ProfileKeyVersion"),
                            jni_args!((hex_bytes => [jbyte]) -> void),
                        )?
                    } else {
                        JObject::null()
                    };
                new_instance(
                    env,
                    ClassName(
                        "org.signal.libsignal.net.SetProfileException$ExpectedVersionWriteConflict",
                    ),
                    jni_args!((
                        current_profile_version => org.signal.libsignal.zkgroup.profiles.ProfileKeyVersion,
                        message => java.lang.String
                    ) -> void),
                )
            }
            SetProfileError::ExpectedDataWriteConflict => make_single_message_throwable(
                env,
                message,
                ClassName("org.signal.libsignal.net.SetProfileException$ExpectedDataWriteConflict"),
            ),
            SetProfileError::PaymentsForbiddenInRegion => make_single_message_throwable(
                env,
                message,
                ClassName("org.signal.libsignal.net.SetProfileException$PaymentsForbiddenInRegion"),
            ),
            SetProfileError::IndeterminatePhoneNumberSharingDisallowedOnOutgoingProfiles => {
                make_single_message_throwable(
                    env,
                    message,
                    ClassName("java.lang.IllegalArgumentException"),
                )
            }
        }
    }
}

impl MessageOnlyExceptionJniError for AuthGetProfileError {
    fn exception_class(&self) -> ClassName<'static> {
        match self {
            AuthGetProfileError::ProfileNotFound => {
                ClassName("org.signal.libsignal.net.ProfileNotFoundException")
            }
            AuthGetProfileError::ProfileDecodeError { log_safe: _ } => {
                ClassName("org.signal.libsignal.net.ProfileCantBeDecodedException")
            }
        }
    }
}

impl MessageOnlyExceptionJniError for UnauthGetProfileError {
    fn exception_class(&self) -> ClassName<'static> {
        match self {
            UnauthGetProfileError::ProfileNotFound => {
                ClassName("org.signal.libsignal.net.ProfileNotFoundException")
            }
            UnauthGetProfileError::ProfileDecodeError { log_safe: _ } => {
                ClassName("org.signal.libsignal.net.ProfileCantBeDecodedException")
            }
            UnauthGetProfileError::FailedUnidentifiedAuthorization => {
                ClassName("org.signal.libsignal.net.RequestUnauthorizedException")
            }
        }
    }
}

impl MessageOnlyExceptionJniError for libsignal_net_chat::grpc::profiles::GetCapabilitiesError {
    fn exception_class(&self) -> ClassName<'static> {
        ClassName(match self {
            libsignal_net_chat::grpc::profiles::GetCapabilitiesError::AccountNotFound => "org.signal.libsignal.net.ServiceIdNotFoundException",
            libsignal_net_chat::grpc::profiles::GetCapabilitiesError::FailedUnidentifiedAuthorization => "org.signal.libsignal.net.RequestUnauthorizedException",
        })
    }
}

impl MessageOnlyExceptionJniError for CreateStripeBoostError {
    fn exception_class(&self) -> ClassName<'static> {
        ClassName(match self {
            CreateStripeBoostError::InvalidSelection => {
                "org.signal.libsignal.net.InvalidDonationSelectionException"
            }
            CreateStripeBoostError::InvalidDonationPermit => {
                "org.signal.libsignal.net.InvalidDonationPermitException"
            }
        })
    }
}
