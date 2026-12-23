//
// Copyright 2020-2022 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

use std::collections::HashMap;
use std::hash::BuildHasher;
use std::num::ParseIntError;
use std::ops::Deref;
use std::sync::Arc;

use itertools::Itertools as _;
use jni::objects::{JByteBuffer, JIntArray, JObjectArray};
use jni::refs::{Auto, IntoAuto as _, Reference};
use jni::signature::FieldSignature;
use jni::sys::{JNI_FALSE, JNI_TRUE, jbyte, jfloat};
use jni::{jni_sig, jni_str};
use libsignal_account_keys::{AccountEntropyPool, InvalidAccountEntropyPool};
use libsignal_core::try_scoped;
use libsignal_net::cdsi::LookupResponseEntry;
use libsignal_net_chat::api::UploadForm;
use libsignal_net_chat::grpc::keys::{DeviceSpecifier, PreKeysResponse};
use libsignal_net_chat::stream_util::BulkPolledStreamTerminationReason;
use paste::paste;
use ref_cast::RefCast as _;
use zkgroup::PROFILE_KEY_VERSION_ENCODED_LEN;
use zkgroup::avatars::AvatarUploadCredential;
use zkgroup::groups::GroupSendFullToken;
use zkgroup::profiles::ProfileKeyVersion;

use super::*;
use crate::crypto::RandomNumberGenerator;
use crate::io::{InputStream, SyncInputStream};
use crate::message_backup::MessageBackupValidationOutcome;
use crate::net::chat::remote_derives::BridgeWebAuthnAuthenticationParameters;
use crate::net::chat::{
    ChatListener, JavaBridgeChatListener, JavaBridgeProvisioningListener, JniChatListener,
    JniProvisioningListener, ProvisioningListener, ReceiptLevelHashMap,
};
use crate::net::registration::{ConnectChatBridge, RegistrationPushToken};
use crate::protocol::StrictPreKeyId;
use crate::protocol::storage::{
    JavaIdentityKeyStore, JavaKyberPreKeyStore, JavaPreKeyStore, JavaSenderKeyStore,
    JavaSessionStore, JavaSignedPreKeyStore, JniBridgeIdentityKeyStore, JniBridgeKyberPreKeyStore,
    JniBridgePreKeyStore, JniBridgeSenderKeyStore, JniBridgeSessionStore,
    JniBridgeSignedPreKeyStore,
};
use crate::support::{
    Array, AsType, BridgeHandleRef, BridgeVec, BridgedCallbacks, DisplayIntLabel,
    FixedLengthBincodeSerializable, Serialized, U31, U53, U63, extend_lifetime,
};

#[cfg(feature = "metadata")]
mod metadata {
    use crate::metadata::NiceType;
    pub use crate::metadata::jni::*;

    pub trait NiceArgConverter {
        fn register_kt_arg_converter(ctx: &mut KtMetadataContext) -> KtArgConverter;
        fn register_kt_nice_type(ctx: &mut KtMetadataContext) -> NiceType {
            Self::register_kt_arg_converter(ctx).nice_type
        }
    }
    pub trait NiceResultConverter {
        fn register_kt_result_converter(ctx: &mut KtMetadataContext) -> KtReturnConverter;
        fn register_kt_nice_type(ctx: &mut KtMetadataContext) -> NiceType {
            Self::register_kt_result_converter(ctx).nice_type
        }
    }
}
#[cfg(feature = "metadata")]
pub use metadata::*;
macro_rules! nice_identity_arg_converter {
    ($typ:ty, $kt:expr) => {
        #[cfg(feature = "metadata")]
        impl NiceArgConverter for $typ {
            fn register_kt_arg_converter(_ctx: &mut KtMetadataContext) -> KtArgConverter {
                KtArgConverter {
                    nice_type: $kt.into(),
                    ffi_type: $kt.into(),
                    ffi_field_type_erased: ffi_field_type_erased::<Self>(),
                    converter_function: "identity".to_string(),
                }
            }
        }
    };
}
macro_rules! nice_identity_result_converter {
    ($typ:ty, $kt:expr) => {
        #[cfg(feature = "metadata")]
        impl NiceResultConverter for $typ {
            fn register_kt_result_converter(_ctx: &mut KtMetadataContext) -> KtReturnConverter {
                KtReturnConverter {
                    nice_type: $kt.into(),
                    ffi_type: $kt.into(),
                    converter_function: "identity".to_string(),
                }
            }
        }
    };
}

/// A helper function to get the kt_erased_field_type for an argument type.
#[cfg(feature = "metadata")]
fn ffi_field_type_erased<'a, 'b: 'a, 'c: 'b, 'd, T: ArgTypeInfo<'a, 'b, 'c>>() -> String {
    let sig = <<T as ArgTypeInfo>::ArgType as ConvertibleFromJValue>::SIGNATURE;
    match sig.ty() {
        jni::signature::JavaType::Primitive(primitive) => match primitive {
            jni::signature::Primitive::Boolean => "Boolean",
            jni::signature::Primitive::Byte => "Byte",
            jni::signature::Primitive::Char => "Char",
            jni::signature::Primitive::Double => "Double",
            jni::signature::Primitive::Float => "Float",
            jni::signature::Primitive::Int => "Int",
            jni::signature::Primitive::Long => "Long",
            jni::signature::Primitive::Short => "Short",
            jni::signature::Primitive::Void => "Unit",
        },
        jni::signature::JavaType::Object | jni::signature::JavaType::Array => {
            assert_eq!(&sig, &jni_sig!(JObject));
            "Any?"
        }
    }
    .to_string()
}

/// # Safety
/// The kt spelling of this type must match the Rust representation.
///
/// The JNI layer, effectively, is performing a transmute. Putting, e.g. `Bool` for what should be
/// a `jobject` might cause a segfault. Putting `Map<*, *>` for what should be `String` will cause
/// the `jobject` to be unsafely transmuted to a string, which could also cause segfaults.
pub unsafe trait HasKtSpelling {
    #[cfg(feature = "metadata")]
    fn register_kt_spelling(ctx: &mut KtMetadataContext) -> String;
}

macro_rules! kt_spelling {
    ($($ty:ty => $spelling:expr),*$(,)?) => {$(
        unsafe impl HasKtSpelling for $ty {
            #[cfg(feature = "metadata")]
            fn register_kt_spelling(_ctx: &mut KtMetadataContext) -> String {
                $spelling.to_string()
            }
        }
    )*};
}

kt_spelling! {
    () => "Unit",
    jboolean => "Boolean",
    jbyte => "Byte",
    jint => "Int",
    jlong => "Long",
    jfloat => "Float",
    jdouble => "Double",
    // TODO: This should be Any
    JObject<'_> => "Object",
    // TODO: This should be Array<*>
    JObjectArray<'_> => "Array<Object>",
    JClass<'_> => "Class<*>",
    JString<'_> => "String",
    JThrowable<'_> => "Throwable",
    JByteArray<'_> => "ByteArray",
    JIntArray<'_> => "IntArray",
    JLongArray<'_> => "LongArray",
    JavaMap<'_> => "Map<*, *>",
}
unsafe impl<A: HasKtSpelling, B: HasKtSpelling> HasKtSpelling for JavaPair<'_, A, B> {
    #[cfg(feature = "metadata")]
    fn register_kt_spelling(ctx: &mut KtMetadataContext) -> String {
        let a = A::register_kt_spelling(ctx);
        let b = B::register_kt_spelling(ctx);
        format!("Pair<{a}, {b}>")
    }
}

/// Describes how to convert a [`JValueOwned`] into a more specific Java type.
///
/// For primitives (`jint`, `jchar`, etc), this is just the corresponding `TryInto` implementation.
/// For objects, this is `try_into` (or `into_object`) followed by a downcast.
pub trait ConvertibleFromJValue<'a>: Sized {
    const SIGNATURE: ::jni::signature::FieldSignature<'static>;
    fn try_convert(env: &mut jni::Env<'a>, value: JValueOwned<'a>) -> jni::errors::Result<Self>;
}
macro_rules! convertible_reference {
    ($($ty:ty),*$(,)?) => {$(
        impl<'a> ConvertibleFromJValue<'a> for $ty {
            const SIGNATURE: jni::signature::FieldSignature<'static> = jni::jni_sig!(JObject);
            fn try_convert(env: &mut jni::Env<'a>, value: JValueOwned<'a>) -> jni::errors::Result<Self> {
                env.cast_local::<Self>(value.into_object()?)
            }
        }
    )*};
}
macro_rules! convertible_primitive {
    ($($ty:ident),*$(,)?) => {$(
        impl ConvertibleFromJValue<'_> for ::jni::sys::$ty {
            const SIGNATURE: jni::signature::FieldSignature<'static> = jni::jni_sig!($ty);
            fn try_convert(_env: &mut jni::Env<'_>, value: JValueOwned<'_>) -> jni::errors::Result<Self> {
                value.try_into()
            }
        }
    )*};
}
convertible_primitive!(jboolean, jint, jlong, jbyte, jshort, jfloat, jdouble);
convertible_reference!(
    JObject<'a>,
    JString<'a>,
    JObjectArray<'a>,
    JIntArray<'a>,
    JByteArray<'a>,
    JLongArray<'a>,
);

/// Converts arguments from their JNI form to their Rust form.
///
/// `ArgTypeInfo` has two required methods: `borrow` and `load_from`. The use site looks like this:
///
/// ```no_run
/// # use libsignal_bridge_types::jni::*;
/// # struct Foo;
/// # impl SimpleArgTypeInfo<'_> for Foo {
/// #     type ArgType = i32;
/// #     fn convert_from(env: &mut jni::Env, foreign: &i32) -> Result<Self, BridgeLayerError> { Ok(Foo) }
/// # }
/// # fn test(env: &mut jni::Env, jni_arg: i32) -> Result<(), BridgeLayerError> {
/// let mut jni_arg_borrowed = Foo::borrow(env, &jni_arg)?;
/// let rust_arg = Foo::load_from(&mut jni_arg_borrowed);
/// #     Ok(())
/// # }
/// ```
///
/// The `'context` lifetime allows for borrowed values to depend on the current JNI stack frame;
/// that is, they can be assured that referenced objects will not be GC'd out from under them. The
/// `'param` lifetime allows for depending on the current *Rust* stack frame, which is necessary for
/// some `jni::Env` APIs.
///
/// `ArgTypeInfo` is used to implement the `bridge_fn` macro, but can also be used outside it.
///
/// If the Rust type can be directly loaded from `ArgType` with no local storage needed, implement
/// [`SimpleArgTypeInfo`] instead.
///
/// Implementers should also see the `jni_arg_type` macro in `convert.rs`.
pub trait ArgTypeInfo<'storage, 'param: 'storage, 'context: 'param>: Sized {
    /// The JNI form of the argument (e.g. `jni::jint`).
    type ArgType: ConvertibleFromJValue<'context> + HasKtSpelling + 'param;
    /// Local storage for the argument (ideally borrowed rather than copied).
    type StoredType: 'storage;
    /// "Borrows" the data in `foreign`, usually to establish a local lifetime or owning type.
    fn borrow(
        env: &mut jni::Env<'context>,
        foreign: &Self::ArgType,
    ) -> Result<Self::StoredType, BridgeLayerError>;
    /// Loads the Rust value from the data that's been `stored` by [`borrow()`](Self::borrow()).
    fn load_from(stored: &'storage mut Self::StoredType) -> Self;
}

/// A simpler interface for [`ArgTypeInfo`] for when no local storage is needed.
///
/// This trait is easier to use when writing JNI functions manually:
///
/// ```no_run
/// # use libsignal_bridge_types::jni::*;
/// # use jni::objects::JObject;
/// # struct Foo;
/// impl<'a> SimpleArgTypeInfo<'a> for Foo {
///     type ArgType = JObject<'a>;
///     fn convert_from(env: &mut jni::Env, foreign: &JObject<'a>) -> Result<Self, BridgeLayerError> {
///         // ...
///         # Ok(Foo)
///     }
/// }
///
/// # fn test<'a>(env: &mut jni::Env<'a>, jni_arg: JObject<'a>) -> Result<(), BridgeLayerError> {
/// let rust_arg = Foo::convert_from(env, &jni_arg)?;
/// #     Ok(())
/// # }
/// ```
///
/// However, some types do need the full flexibility of `ArgTypeInfo`.
pub trait SimpleArgTypeInfo<'a>: Sized {
    /// The JNI form of the argument (e.g. `jint`).
    type ArgType: ConvertibleFromJValue<'a> + HasKtSpelling + 'a;
    /// Converts the data in `foreign` to the Rust type.
    fn convert_from(
        env: &mut jni::Env<'a>,
        foreign: &Self::ArgType,
    ) -> Result<Self, BridgeLayerError>;
}

impl<'storage, 'param: 'storage, 'context: 'param, T> ArgTypeInfo<'storage, 'param, 'context> for T
where
    T: SimpleArgTypeInfo<'context> + 'storage,
{
    type ArgType = <Self as SimpleArgTypeInfo<'context>>::ArgType;
    type StoredType = Option<Self>;
    fn borrow(
        env: &mut jni::Env<'context>,
        foreign: &Self::ArgType,
    ) -> Result<Self::StoredType, BridgeLayerError> {
        Ok(Some(Self::convert_from(env, foreign)?))
    }
    fn load_from(stored: &'storage mut Self::StoredType) -> Self {
        stored.take().expect("only called once")
    }
}

/// A variation of [`ArgTypeInfo`] for callback results.
///
/// All [`SimpleArgTypeInfo`] implementations are reusable for this, but the general [`ArgTypeInfo`]
/// allows borrowing from the foreign value and a callback result can't do that.
///
/// Note that because a JNI type signature is required, while [`SimpleArgTypeInfo`] doesn't provide
/// one, the blanket implementation for `CallbackResultTypeInfo` also requires [`ResultTypeInfo`].
/// If this is not available, you'll have to provide a manual implementation of
/// `CallbackResultTypeInfo` instead.
pub trait CallbackResultTypeInfo<'a>: Sized {
    type ResultType;
    const JNI_RESULT_SIGNATURE: Option<FieldSignature<'static>>;
    fn convert_from_callback(
        env: &mut jni::Env<'a>,
        foreign: Self::ResultType,
    ) -> Result<Self, BridgeLayerError>;
}
impl<'a, T: CallbackResultTypeInfo<'a>> CallbackResultTypeDeclInfo<'a> for T {
    type ResultType = T::ResultType;
}
impl<'a, T, E> CallbackResultTypeDeclInfo<'a> for Result<T, E>
where
    T: CallbackResultTypeInfo<'a>,
    E: Into<crate::jni::SignalJniError>,
{
    type ResultType = T::ResultType;
}

/// A helper to abstract over [`CallbackResultTypeInfo`] implementers and also top-level `Result`s.
///
/// Used by the `bridge_fn` macro. Not intended to be used directly in most cases.
pub trait CallbackResultTypeDeclInfo<'a>: Sized {
    type ResultType;
}

impl<'a, T: SimpleArgTypeInfo<'a> + ResultTypeInfo<'a>> CallbackResultTypeInfo<'a> for T {
    type ResultType = <T as SimpleArgTypeInfo<'a>>::ArgType;
    const JNI_RESULT_SIGNATURE: Option<FieldSignature<'static>> =
        <T as ResultTypeInfo<'a>>::JNI_SIGNATURE;

    fn convert_from_callback(
        env: &mut jni::Env<'a>,
        foreign: Self::ResultType,
    ) -> Result<Self, BridgeLayerError> {
        Self::convert_from(env, &foreign)
    }
}

/// Converts result values from their Rust form to their FFI form.
///
/// `ResultTypeInfo` is used to implement the `bridge_fn` macro, but can also be used outside it.
/// `ResultTypeInfo` is also used for callback arguments in the `bridge_callback` macro.
///
/// ```no_run
/// # use libsignal_bridge_types::jni::*;
/// # use jni::objects::JString;
/// # struct Foo;
/// # impl<'a> ResultTypeInfo<'a> for Foo {
/// #     type ResultType = JString<'a>;
/// #     fn convert_into(self, env: &mut jni::Env<'a>) -> Result<JString<'a>, BridgeLayerError> { todo!() }
/// # }
/// # fn test<'a>(env: &mut jni::Env<'a>) -> Result<(), BridgeLayerError> {
/// #     let rust_result = Foo;
/// let jni_result = rust_result.convert_into(env)?;
/// #     Ok(())
/// # }
/// ```
pub trait ResultTypeInfo<'a>: Sized {
    /// The JNI form of the result (e.g. `jint`).
    type ResultType: Into<JValueOwned<'a>> + HasKtSpelling;

    /// The JNI signature of the result type.
    ///
    /// Use [`jni_sig`] to fill this in properly. In particular, for class types this should be a
    /// *specific* class, not just "Object".
    ///
    /// Defaulted to `None` because most types aren't used in a context where the signature is
    /// needed.
    const JNI_SIGNATURE: Option<FieldSignature<'static>> = None;

    /// Converts the data in `self` to the JNI type, similar to `try_into()`.
    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError>;
}

/// A helper to abstract over [`ResultTypeInfo`] implementers and also top-level `Result`s.
///
/// Used by the `bridge_fn` macro. Not intended to be used directly in most cases.
pub trait ResultTypeDeclInfo<'a>: Sized {
    type ResultType;
}
impl<'a, T: ResultTypeInfo<'a>> ResultTypeDeclInfo<'a> for T {
    type ResultType = T::ResultType;
}
impl<'a, T, E> ResultTypeDeclInfo<'a> for Result<T, E>
where
    T: ResultTypeInfo<'a>,
    E: Into<crate::jni::SignalJniError>,
{
    type ResultType = T::ResultType;
}

/// Supports values `0..=Integer.MAX_VALUE`.
///
/// Negative `int` values are *not* reinterpreted as large `u32` values.
/// Note that this is different from the implementation of [`ResultTypeInfo`] for `u32`.
impl SimpleArgTypeInfo<'_> for u32 {
    type ArgType = jint;
    fn convert_from(_env: &mut jni::Env, foreign: &jint) -> Result<Self, BridgeLayerError> {
        if *foreign < 0 {
            return Err(BridgeLayerError::integer_overflow(format!(
                "{foreign} to u32"
            )));
        }
        Ok(*foreign as u32)
    }
}
nice_identity_arg_converter!(u32, "Int");

/// Supports values `0..=Integer.MAX_VALUE`. Negative values are considered `None`.
///
/// Note that this is different from the implementation of [`ResultTypeInfo`] for `Option<u32>`.
impl SimpleArgTypeInfo<'_> for Option<u32> {
    type ArgType = jint;
    fn convert_from(env: &mut jni::Env, foreign: &jint) -> Result<Self, BridgeLayerError> {
        if *foreign < 0 {
            Ok(None)
        } else {
            u32::convert_from(env, foreign).map(Some)
        }
    }
}

/// Reinterprets the bits of the Java `long` as a `u64`.
impl SimpleArgTypeInfo<'_> for u64 {
    type ArgType = jlong;
    fn convert_from(_env: &mut jni::Env, foreign: &jlong) -> Result<Self, BridgeLayerError> {
        Ok(*foreign as u64)
    }
}

impl SimpleArgTypeInfo<'_> for f64 {
    type ArgType = jdouble;
    fn convert_from(_env: &mut jni::Env, foreign: &jdouble) -> Result<Self, BridgeLayerError> {
        Ok(*foreign)
    }
}

/// Supports values `0..=Long.MAX_VALUE`.
///
/// Negative `long` values are *not* reinterpreted as large `u64` values.
/// Note that this is different from the implementation of [`ResultTypeInfo`] for `u64`.
impl SimpleArgTypeInfo<'_> for crate::protocol::Timestamp {
    type ArgType = jlong;
    fn convert_from(_env: &mut jni::Env, foreign: &jlong) -> Result<Self, BridgeLayerError> {
        if *foreign < 0 {
            return Err(BridgeLayerError::integer_overflow(format!(
                "{foreign} to Timestamp (u64)"
            )));
        }
        Ok(Self::from_epoch_millis(*foreign as u64))
    }
}
#[cfg(feature = "metadata")]
impl NiceArgConverter for crate::protocol::Timestamp {
    fn register_kt_arg_converter(_ctx: &mut KtMetadataContext) -> KtArgConverter {
        KtArgConverter {
            nice_type: "java.time.Instant".to_string(),
            ffi_type: "Long".to_string(),
            ffi_field_type_erased: ffi_field_type_erased::<Self>(),
            converter_function: "(java.time.Instant::toEpochMilli)".to_string(),
        }
    }
}

impl SimpleArgTypeInfo<'_> for RandomNumberGenerator {
    type ArgType = jlong;
    fn convert_from(
        _env: &mut jni::Env<'_>,
        foreign: &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        Ok((*foreign).into())
    }
}
#[cfg(feature = "metadata")]
impl NiceArgConverter for RandomNumberGenerator {
    fn register_kt_arg_converter(_ctx: &mut KtMetadataContext) -> KtArgConverter {
        KtArgConverter {
            nice_type: "org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting?"
                .to_string(),
            ffi_type: "Long".to_string(),
            ffi_field_type_erased: ffi_field_type_erased::<Self>(),
            converter_function:
                "org.signal.libsignal.net.DeterministicRandomSeedUseOnlyForTesting.toFfi"
                    .to_string(),
        }
    }
}

/// Supports values `0..=Long.MAX_VALUE`.
///
/// Negative `long` values are *not* reinterpreted as large `u64` values.
/// Note that this is different from the implementation of [`ResultTypeInfo`] for `u64`.
impl SimpleArgTypeInfo<'_> for crate::zkgroup::Timestamp {
    type ArgType = jlong;
    fn convert_from(_env: &mut jni::Env, foreign: &jlong) -> Result<Self, BridgeLayerError> {
        if *foreign < 0 {
            return Err(BridgeLayerError::integer_overflow(format!(
                "{foreign} to Timestamp (u64)"
            )));
        }
        Ok(Self::from_epoch_seconds(*foreign as u64))
    }
}

/// [`DeviceSpecifier::AllDevices`] is encoded as `-1`
impl SimpleArgTypeInfo<'_> for DeviceSpecifier {
    type ArgType = jint;

    fn convert_from(
        _env: &mut jni::Env<'_>,
        foreign: &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        if *foreign == -1 {
            Ok(Self::AllDevices)
        } else {
            u8::try_from(*foreign)
                .ok()
                .and_then(|id| DeviceId::new(id).ok())
                .map(DeviceSpecifier::Specific)
                .ok_or_else(|| {
                    BridgeLayerError::integer_overflow("Illegal DeviceSpecifier value".to_string())
                })
        }
    }
}
#[cfg(feature = "metadata")]
impl NiceArgConverter for DeviceSpecifier {
    fn register_kt_arg_converter(_ctx: &mut KtMetadataContext) -> KtArgConverter {
        KtArgConverter {
            nice_type: "org.signal.libsignal.net.DeviceSpecifier".to_owned(),
            ffi_type: "Int".to_owned(),
            ffi_field_type_erased: ffi_field_type_erased::<Self>(),
            converter_function: "(org.signal.libsignal.net.DeviceSpecifier::toNative)".to_owned(),
        }
    }
}

impl<'a> SimpleArgTypeInfo<'a> for DeviceId {
    type ArgType = <u8 as SimpleArgTypeInfo<'a>>::ArgType;
    fn convert_from(
        env: &mut jni::Env<'a>,
        foreign: &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        let foreign = <u8 as SimpleArgTypeInfo<'a>>::convert_from(env, foreign)?;
        DeviceId::new(foreign)
            .map_err(|_| BridgeLayerError::bad_argument("Invalid DeviceId".to_string()))
    }
}
nice_identity_arg_converter!(DeviceId, "org.signal.libsignal.protocol.DeviceId");

/// Supports all valid byte values `0..=255`.
impl SimpleArgTypeInfo<'_> for u8 {
    type ArgType = jint;
    fn convert_from(_env: &mut jni::Env, foreign: &jint) -> Result<Self, BridgeLayerError> {
        u8::try_from(*foreign)
            .map_err(|_| BridgeLayerError::integer_overflow(format!("{foreign} to u8")))
    }
}
nice_identity_arg_converter!(u8, "Int");

/// Supports all valid u16 values `0..=65536`.
impl SimpleArgTypeInfo<'_> for u16 {
    type ArgType = jint;
    fn convert_from(_env: &mut jni::Env, foreign: &jint) -> Result<Self, BridgeLayerError> {
        u16::try_from(*foreign)
            .map_err(|_| BridgeLayerError::integer_overflow(format!("{foreign} to u16")))
    }
}
nice_identity_arg_converter!(u16, "Int");

impl<'a> SimpleArgTypeInfo<'a> for String {
    type ArgType = JString<'a>;
    fn convert_from(env: &mut jni::Env, foreign: &JString<'a>) -> Result<Self, BridgeLayerError> {
        if foreign.is_null() {
            return Err(BridgeLayerError::null_pointer(Some("java.lang.String")));
        }
        foreign
            .try_to_string(env)
            .check_exceptions(env, "String::convert_from")
    }
}
nice_identity_arg_converter!(String, "String");

impl<'a> SimpleArgTypeInfo<'a> for Option<String> {
    type ArgType = Nullable<JString<'a>>;
    fn convert_from(
        env: &mut jni::Env<'a>,
        Nullable(foreign): &Nullable<JString<'a>>,
    ) -> Result<Self, BridgeLayerError> {
        if foreign.is_null() {
            Ok(None)
        } else {
            String::convert_from(env, foreign).map(Some)
        }
    }
}
nice_identity_arg_converter!(Option<String>, "String?");

impl<'a> SimpleArgTypeInfo<'a> for uuid::Uuid {
    type ArgType = JavaUUID<'a>;
    fn convert_from(
        env: &mut jni::Env,
        JavaUUID(foreign): &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        check_jobject_type(env, foreign, ClassName("java.util.UUID"))?;
        let args = jni_args!(() -> long);
        let msb: jlong = call_method_checked(env, foreign, "getMostSignificantBits", args.clone())?;
        let lsb: jlong = call_method_checked(env, foreign, "getLeastSignificantBits", args)?;

        let mut bytes = [0u8; 16];
        bytes[..8].copy_from_slice(&msb.to_be_bytes());
        bytes[8..].copy_from_slice(&lsb.to_be_bytes());
        Ok(uuid::Uuid::from_bytes(bytes))
    }
}
nice_identity_arg_converter!(uuid::Uuid, "java.util.UUID");

impl<'a> SimpleArgTypeInfo<'a> for libsignal_core::E164 {
    type ArgType = <String as SimpleArgTypeInfo<'a>>::ArgType;
    fn convert_from(
        env: &mut jni::Env<'a>,
        foreign: &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        let e164 = String::convert_from(env, foreign)?;
        let e164 = e164.parse().map_err(|_: ParseIntError| {
            BridgeLayerError::bad_argument(format!("'{e164}' is not an e164"))
        })?;
        Ok(e164)
    }
}

impl<'a> SimpleArgTypeInfo<'a> for Option<libsignal_core::E164> {
    type ArgType = Nullable<<String as SimpleArgTypeInfo<'a>>::ArgType>;
    fn convert_from(
        env: &mut jni::Env<'a>,
        Nullable(foreign): &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        if foreign.is_null() {
            return Ok(None);
        }
        let res = libsignal_core::E164::convert_from(env, foreign)?;
        Ok(Some(res))
    }
}

impl<'a> SimpleArgTypeInfo<'a> for AccountEntropyPool {
    type ArgType = <String as SimpleArgTypeInfo<'a>>::ArgType;
    fn convert_from(
        env: &mut jni::Env<'a>,
        foreign: &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        let pool = String::convert_from(env, foreign)?;
        pool.parse().map_err(|e: InvalidAccountEntropyPool| {
            BridgeLayerError::bad_argument(format!("bad account entropy pool: {e}"))
        })
    }
}

impl<'a, T> SimpleArgTypeInfo<'a> for StrictPreKeyId<T>
where
    T: From<u32>,
{
    type ArgType = jint;

    fn convert_from(
        _env: &mut jni::Env<'a>,
        foreign: &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        StrictPreKeyId::try_from(*foreign as u32)
            .map_err(|e| BridgeLayerError::bad_argument(e.to_string()))
    }
}
#[cfg(feature = "metadata")]
impl<T> NiceArgConverter for StrictPreKeyId<T>
where
    T: From<u32>,
{
    fn register_kt_arg_converter(ctx: &mut KtMetadataContext) -> KtArgConverter {
        i32::register_kt_arg_converter(ctx)
    }
}

impl<'a> SimpleArgTypeInfo<'a> for Vec<u8> {
    type ArgType = JByteArray<'a>;

    fn convert_from(
        env: &mut jni::Env<'a>,
        foreign: &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        try_scoped(|| {
            let len = foreign.len(env)?;
            let mut out = vec![0_u8; len];
            foreign.get_region(env, 0, zerocopy::transmute_mut!(out.as_mut_slice()))?;
            Ok(out)
        })
        .check_exceptions(env, "Vec<u8>::convert_from()")
    }
}
nice_identity_arg_converter!(Vec<u8>, "ByteArray");

impl<'a> SimpleArgTypeInfo<'a>
    for libsignal_net_chat::api::messages::MultiRecipientSendAuthorization
{
    type ArgType = Nullable<JByteArray<'a>>;
    fn convert_from(
        env: &mut jni::Env<'a>,
        Nullable(foreign): &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        // If we ever have more than two options, we won't be able to just use null for one of them,
        // but for now this is convenient.
        if foreign.is_null() {
            Ok(Self::Story)
        } else {
            let mut elements_guard = <&[u8]>::borrow(env, foreign)?;
            let bytes = <&[u8]>::load_from(&mut elements_guard);
            let token =
                zkgroup::deserialize(bytes).map_err(|_: ZkGroupDeserializationFailure| {
                    BridgeLayerError::bad_argument("bad GroupSendFullToken".into())
                })?;
            Ok(Self::Group(token))
        }
    }
}

macro_rules! zkgroup_serialize_type {
    ($ty:ty, $deser:expr, $cls:expr) => {
        impl<'a> SimpleArgTypeInfo<'a> for $ty {
            type ArgType = JByteArray<'a>;
            fn convert_from(
                env: &mut jni::Env<'a>,
                foreign: &Self::ArgType,
            ) -> Result<Self, BridgeLayerError> {
                let mut elements_guard = <&[u8]>::borrow(env, foreign)?;
                let bytes = <&[u8]>::load_from(&mut elements_guard);
                let token = ($deser)(bytes).map_err(|_: ZkGroupDeserializationFailure| {
                    BridgeLayerError::bad_argument(concat!("bad ", stringify!($ty)).into())
                })?;
                Ok(token)
            }
        }

        #[cfg(feature = "metadata")]
        impl NiceArgConverter for $ty {
            fn register_kt_arg_converter(_ctx: &mut KtMetadataContext) -> KtArgConverter {
                KtArgConverter {
                    nice_type: $cls.to_string(),
                    ffi_type: "ByteArray".to_string(),
                    ffi_field_type_erased: ffi_field_type_erased::<Self>(),
                    converter_function: format!("({}::getInternalContentsForJNI)", $cls),
                }
            }
        }

        impl<'a> ResultTypeInfo<'a> for $ty {
            type ResultType = JByteArray<'a>;
            fn convert_into(
                self,
                env: &mut jni::Env<'a>,
            ) -> Result<Self::ResultType, BridgeLayerError> {
                zkgroup::serialize(&self).convert_into(env)
            }
        }

        #[cfg(feature = "metadata")]
        impl NiceResultConverter for $ty {
            fn register_kt_result_converter(_ctx: &mut KtMetadataContext) -> KtReturnConverter {
                KtReturnConverter {
                    nice_type: $cls.to_string(),
                    ffi_type: "ByteArray".to_string(),
                    converter_function: format!("({{ x: ByteArray -> {}(x) }})", $cls),
                }
            }
        }
    };
    ($ty:ty, $cls:expr) => {
        zkgroup_serialize_type!($ty, zkgroup::deserialize, $cls);
    };
}
zkgroup_serialize_type!(
    GroupSendFullToken,
    "org.signal.libsignal.zkgroup.groupsend.GroupSendFullToken"
);
zkgroup_serialize_type!(
    zkgroup::backups::BackupAuthCredential,
    "org.signal.libsignal.zkgroup.backups.BackupAuthCredential"
);
zkgroup_serialize_type!(
    zkgroup::generic_server_params::GenericServerPublicParams,
    TryFrom::try_from,
    "org.signal.libsignal.zkgroup.GenericServerPublicParams"
);
zkgroup_serialize_type!(
    zkgroup::receipts::ReceiptCredential,
    "org.signal.libsignal.zkgroup.receipts.ReceiptCredential"
);
zkgroup_serialize_type!(
    zkgroup::receipts::ReceiptCredentialRequestContext,
    "org.signal.libsignal.zkgroup.receipts.ReceiptCredentialRequestContext"
);
zkgroup_serialize_type!(
    zkgroup::receipts::ReceiptCredentialPresentation,
    "org.signal.libsignal.zkgroup.receipts.ReceiptCredentialPresentation"
);
zkgroup_serialize_type!(
    zkgroup::donations::DonationPermitRequestContext,
    "org.signal.libsignal.zkgroup.donation.DonationPermitRequestContext"
);
zkgroup_serialize_type!(
    zkgroup::donations::DonationPermit,
    "org.signal.libsignal.zkgroup.donation.DonationPermit"
);
zkgroup_serialize_type!(
    zkgroup::zk_credential_key::ZkCredentialPublicKey,
    "org.signal.libsignal.zkgroup.ZkCredentialPublicKey"
);
zkgroup_serialize_type!(
    zkgroup::zk_credential_key::ZkCredentialKeyPair,
    "org.signal.libsignal.zkgroup.ZkCredentialKeyPair"
);
zkgroup_serialize_type!(
    zkgroup::avatars::AvatarUploadCredentialPresentation,
    "org.signal.libsignal.zkgroup.avatars.AvatarUploadCredentialPresentation"
);
zkgroup_serialize_type!(
    zkgroup::profiles::ProfileKey,
    "org.signal.libsignal.zkgroup.profiles.ProfileKey"
);
zkgroup_serialize_type!(
    zkgroup::avatars::AvatarUploadCredential,
    "org.signal.libsignal.zkgroup.avatars.AvatarUploadCredential"
);

impl<'a> SimpleArgTypeInfo<'a> for ProfileKeyVersion {
    type ArgType = JByteArray<'a>;

    fn convert_from(
        env: &mut jni::Env<'a>,
        foreign: &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        let len = foreign
            .len(env)
            .check_exceptions(env, "ProfileKeyVersion::SimpleArgTypeInfo, get length")?;
        if len != PROFILE_KEY_VERSION_ENCODED_LEN {
            return Err(BridgeLayerError::bad_argument(
                "ProfileKeyVersion has wrong byte count".into(),
            ));
        }
        let mut hex_buf = [0_u8; PROFILE_KEY_VERSION_ENCODED_LEN];
        let hex_buf_i8: &mut [i8; PROFILE_KEY_VERSION_ENCODED_LEN] =
            zerocopy::transmute_mut!(&mut hex_buf);
        foreign
            .get_region(env, 0, hex_buf_i8.as_mut_slice())
            .check_exceptions(env, "ProfileKeyVersion::SimpleArgTypeInfo, get bytes")?;
        ProfileKeyVersion::from_hex_bytes(&hex_buf).map_err(|_| {
            BridgeLayerError::bad_argument("ProfileKeyVersion bytes aren't hex-encoded".into())
        })
    }
}
#[cfg(feature = "metadata")]
impl NiceArgConverter for ProfileKeyVersion {
    fn register_kt_arg_converter(_ctx: &mut KtMetadataContext) -> KtArgConverter {
        KtArgConverter {
            nice_type: "org.signal.libsignal.zkgroup.profiles.ProfileKeyVersion".into(),
            ffi_type: "ByteArray".into(),
            ffi_field_type_erased: ffi_field_type_erased::<Self>(),
            converter_function:
                "(org.signal.libsignal.zkgroup.profiles.ProfileKeyVersion::getContents)".into(),
        }
    }
}
impl<'a> ResultTypeInfo<'a> for ProfileKeyVersion {
    type ResultType = JByteArray<'a>;

    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        let hex_buf = self.hex_bytes();
        JByteArray::new(env, PROFILE_KEY_VERSION_ENCODED_LEN)
            .and_then(|buf| {
                let hex_buf_i8: &[i8; PROFILE_KEY_VERSION_ENCODED_LEN] =
                    zerocopy::transmute_ref!(&hex_buf);
                buf.set_region(env, 0, hex_buf_i8.as_slice())?;
                Ok(buf)
            })
            .check_exceptions(env, "ProfileKeyVersion::convert_into()")
    }
}
#[cfg(feature = "metadata")]
impl NiceResultConverter for ProfileKeyVersion {
    fn register_kt_result_converter(_ctx: &mut KtMetadataContext) -> KtReturnConverter {
        KtReturnConverter {
            nice_type: "org.signal.libsignal.zkgroup.profiles.ProfileKeyVersion".into(),
            ffi_type: "ByteArray".into(),
            converter_function: "({ profileKeyHex: ByteArray -> org.signal.libsignal.zkgroup.profiles.ProfileKeyVersion(profileKeyHex) })".into(),
        }
    }
}

impl<'a> SimpleArgTypeInfo<'a> for Box<[u8]> {
    type ArgType = JByteArray<'a>;

    fn convert_from(
        env: &mut jni::Env<'a>,
        foreign: &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        let vec = env
            .convert_byte_array(foreign)
            .check_exceptions(env, "Box<[u8]>::convert_from")?;
        Ok(vec.into_boxed_slice())
    }
}

/// Copies from `int[]` into `Box<[u32]>`, reinterpreting negative values as large positive values.
///
/// Note that this is different from the implementation of [`ArgTypeInfo`] for plain `u32`.
impl<'a> SimpleArgTypeInfo<'a> for Box<[u32]> {
    type ArgType = JIntArray<'a>;

    fn convert_from(
        env: &mut jni::Env<'a>,
        foreign: &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        let len = foreign
            .len(env)
            .check_exceptions(env, "Box<[u32]>::convert_from")?;
        let mut vec = vec![0; len];
        foreign
            .get_region(env, 0, zerocopy::transmute_mut!(&mut vec[..]))
            .check_exceptions(env, "Box<[u32]>::convert_from")?;
        Ok(vec.into_boxed_slice())
    }
}

impl<'a, T> SimpleArgTypeInfo<'a> for Vec<StrictPreKeyId<T>>
where
    T: From<u32>,
{
    type ArgType = JIntArray<'a>;

    fn convert_from(
        env: &mut jni::Env<'a>,
        foreign: &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        let len = foreign
            .len(env)
            .check_exceptions(env, "Vec<StrictPreKeyId>::convert_from")?;
        let mut vec = vec![0u32; len];
        foreign
            .get_region(env, 0, zerocopy::transmute_mut!(&mut vec[..]))
            .check_exceptions(env, "Vec<[StrictPreKeyId]>::convert_from")?;
        vec.into_iter()
            .map(StrictPreKeyId::try_from)
            .try_collect()
            .map_err(|e| BridgeLayerError::bad_argument(e.to_string()))
    }
}
#[cfg(feature = "metadata")]
impl<T> NiceArgConverter for Vec<StrictPreKeyId<T>>
where
    T: From<u32>,
{
    fn register_kt_arg_converter(_ctx: &mut KtMetadataContext) -> KtArgConverter {
        KtArgConverter {
            nice_type: "IntArray".into(),
            ffi_type: "IntArray".into(),
            ffi_field_type_erased: ffi_field_type_erased::<Self>(),
            converter_function: "identity".to_string(),
        }
    }
}

impl<'a> SimpleArgTypeInfo<'a> for Box<[String]> {
    type ArgType = JObjectArray<'a>;

    fn convert_from(
        env: &mut jni::Env<'a>,
        foreign: &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        try_scoped(|| {
            let len = foreign.len(env)?;
            (0..len)
                .map(|i| {
                    let next = foreign.get_element(env, i)?;
                    let next = Auto::new(JString::cast_local(env, next)?);
                    next.try_to_string(env)
                })
                .try_collect()
        })
        .check_exceptions(env, "Box<[String]>::convert_from")
    }
}

impl<'storage, 'param: 'storage, 'context: 'param> ArgTypeInfo<'storage, 'param, 'context>
    for &'storage libsignal_account_keys::BackupKey
{
    // This needs to be a `Send`-able value so so that the async task that holds
    // it can be migrated between threads.
    type StoredType = libsignal_account_keys::BackupKey;
    type ArgType = JByteArray<'context>;

    fn borrow(
        env: &mut jni::Env<'context>,
        foreign: &Self::ArgType,
    ) -> Result<Self::StoredType, BridgeLayerError> {
        use libsignal_account_keys::BACKUP_KEY_LEN;
        let elements = unsafe { foreign.get_elements(env, ReleaseMode::NoCopyBack) }
            .check_exceptions(env, "<&[u8; LEN]>::borrow")?;
        if elements.len() != BACKUP_KEY_LEN {
            return Err(BridgeLayerError::incorrect_array_length(
                BACKUP_KEY_LEN,
                elements.len(),
            ));
        }
        Ok(libsignal_account_keys::BackupKey(
            zerocopy::IntoBytes::as_bytes(&*elements)
                .try_into()
                .expect("checked in construction"),
        ))
    }

    fn load_from(stored: &'storage mut Self::StoredType) -> Self {
        stored
    }
}

impl<'a> SimpleArgTypeInfo<'a> for libsignal_net::chat::LanguageList {
    type ArgType = JObjectArray<'a>;

    fn convert_from(
        env: &mut jni::Env<'a>,
        foreign: &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        let entries = Box::<[String]>::convert_from(env, foreign)?;
        libsignal_net::chat::LanguageList::parse(&entries)
            .map_err(|_| BridgeLayerError::bad_argument("invalid language in list".to_owned()))
    }
}

impl<'a> SimpleArgTypeInfo<'a> for Option<Box<[u8]>> {
    type ArgType = Nullable<JByteArray<'a>>;

    fn convert_from(
        env: &mut jni::Env<'a>,
        Nullable(foreign): &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        if foreign.is_null() {
            return Ok(None);
        }
        let res = Box::<[u8]>::convert_from(env, foreign)?;
        Ok(Some(res))
    }
}

impl<'storage, 'param: 'storage, 'context: 'param> ArgTypeInfo<'storage, 'param, 'context>
    for &'storage [u8]
{
    type ArgType = JByteArray<'context>;
    type StoredType = AutoElements<'context, jbyte, JByteArray<'context>>;
    fn borrow(
        env: &mut jni::Env<'context>,
        foreign: &Self::ArgType,
    ) -> Result<Self::StoredType, BridgeLayerError> {
        let foreign = env
            .new_local_ref(foreign)
            .check_exceptions(env, "<&[u8]>::borrow")?;
        // https://github.com/jni-rs/jni-rs/issues/814
        #[allow(deprecated)]
        unsafe { env.get_array_elements(foreign, ReleaseMode::NoCopyBack) }
            .check_exceptions(env, "<&[u8]>::borrow")
    }
    fn load_from(stored: &'storage mut Self::StoredType) -> &'storage [u8] {
        // Deref `stored` to the contained slice of [jbyte] ([i8]), then cast that to [u8].
        zerocopy::IntoBytes::as_bytes(&**stored)
    }
}
nice_identity_arg_converter!(&[u8], "ByteArray");

impl<'storage, 'param: 'storage, 'context: 'param> ArgTypeInfo<'storage, 'param, 'context>
    for Option<&'storage [u8]>
{
    type ArgType = Nullable<JByteArray<'context>>;
    type StoredType = Option<AutoElements<'context, jbyte, JByteArray<'context>>>;
    fn borrow(
        env: &mut jni::Env<'context>,
        Nullable(foreign): &Self::ArgType,
    ) -> Result<Self::StoredType, BridgeLayerError> {
        if foreign.is_null() {
            Ok(None)
        } else {
            <&'storage [u8]>::borrow(env, foreign).map(Some)
        }
    }
    fn load_from(stored: &'storage mut Self::StoredType) -> Option<&'storage [u8]> {
        stored.as_mut().map(ArgTypeInfo::load_from)
    }
}

impl<'storage, 'param: 'storage, 'context: 'param> ArgTypeInfo<'storage, 'param, 'context>
    for &'storage mut [u8]
{
    type ArgType = JByteArray<'context>;
    type StoredType = AutoElements<'context, jbyte, JByteArray<'context>>;
    fn borrow(
        env: &mut jni::Env<'context>,
        foreign: &Self::ArgType,
    ) -> Result<Self::StoredType, BridgeLayerError> {
        let foreign = env
            .new_local_ref(foreign)
            .check_exceptions(env, "<&[u8; LEN]>::borrow")?;
        // https://github.com/jni-rs/jni-rs/issues/814
        #[allow(deprecated)]
        unsafe { env.get_array_elements(foreign, ReleaseMode::CopyBack) }
            .check_exceptions(env, "<&mut [u8]>::borrow")
    }
    fn load_from(stored: &'storage mut Self::StoredType) -> &'storage mut [u8] {
        // Deref `stored` to the contained slice of [jbyte] ([i8]), then cast that to [u8].
        zerocopy::IntoBytes::as_mut_bytes(&mut **stored)
    }
}

impl<'storage, 'param: 'storage, 'context: 'param> ArgTypeInfo<'storage, 'param, 'context>
    for crate::support::ServiceIdSequence<'storage>
{
    type ArgType = JByteArray<'context>;
    type StoredType = AutoElements<'context, jbyte, JByteArray<'context>>;

    fn borrow(
        env: &mut jni::Env<'context>,
        foreign: &Self::ArgType,
    ) -> Result<Self::StoredType, BridgeLayerError> {
        <&'storage [u8]>::borrow(env, foreign)
    }

    fn load_from(stored: &'storage mut Self::StoredType) -> Self {
        let buffer = <&'storage [u8]>::load_from(stored);
        Self::parse(buffer)
    }
}

/// Represents a sequence of byte arrays as `ByteBuffer[]`.
///
/// We use a ByteBuffer instead of a `byte[]` because ByteBuffer can expose its storage without
/// having to "release" it afterwards; as long as the object is live, the storage is valid. By
/// contrast, `byte[][]` can't have all of its elements borrowed at once, because the `jni` crate is
/// strict about the lifetimes for that.
impl<'storage, 'param: 'storage, 'context: 'param> ArgTypeInfo<'storage, 'param, 'context>
    for &'storage [&'storage [u8]]
{
    type StoredType = Vec<&'storage [u8]>;
    type ArgType = JavaByteBufferArray<'context>;

    fn borrow(
        env: &mut jni::Env<'context>,
        JavaByteBufferArray(foreign): &Self::ArgType,
    ) -> Result<Self::StoredType, BridgeLayerError> {
        #[derive(derive_more::From)]
        enum JniErrorOrNull {
            Jni(#[from] jni::errors::Error),
            Null(&'static str),
        }
        try_scoped(|| {
            let len = foreign.len(env)?;
            (0..len)
                .map(|i| {
                    let next = foreign.get_element(env, i)?;
                    let next = Auto::new(JByteBuffer::cast_local(env, next)?);
                    let len = env.get_direct_buffer_capacity(&next)?;
                    let addr = env.get_direct_buffer_address(&next)?;
                    if !addr.is_null() {
                        Ok(unsafe { std::slice::from_raw_parts(addr, len) })
                    } else {
                        if len != 0 {
                            return Err(JniErrorOrNull::Null("ByteBuffer direct address"));
                        }
                        Ok([].as_slice())
                    }
                })
                .collect()
        })
        .or_else(|e| match e {
            JniErrorOrNull::Jni(jni_error) => {
                Err(jni_error).check_exceptions(env, "<&[&[u8]]>::convert_from")
            }
            JniErrorOrNull::Null(message) => Err(BridgeLayerError::null_pointer(Some(message))),
        })
    }

    fn load_from(stored: &'storage mut Self::StoredType) -> Self {
        stored
    }
}

impl<'a> SimpleArgTypeInfo<'a> for Vec<Vec<u8>> {
    type ArgType = JavaArrayOfByteArray<'a>;

    fn convert_from(
        env: &mut jni::Env<'a>,
        JavaArrayOfByteArray(foreign): &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        try_scoped(|| {
            let len = foreign.len(env)?;
            (0..len)
                .map(|i| {
                    let next = foreign.get_element(env, i)?;
                    let next = Auto::new(JByteArray::cast_local(env, next)?);
                    env.convert_byte_array(&next)
                })
                .collect()
        })
        .check_exceptions(env, "Vec<Vec<u8>>::convert_from")
    }
}

impl<'storage, 'param: 'storage, 'context: 'param, T: ArgTypeInfo<'storage, 'param, 'context>>
    ArgTypeInfo<'storage, 'param, 'context> for BridgeVec<T>
where
    // TODO: support primitives later, which would have completely different array semantics.
    T::ArgType: ConvertibleFromJValue<'context> + Into<JObject<'param>>,
{
    type ArgType = JavaArrayStar<'context>;
    type StoredType = Vec<T::StoredType>;

    fn borrow(
        env: &mut jni::Env<'context>,
        JavaArrayStar(foreign): &Self::ArgType,
    ) -> Result<Self::StoredType, BridgeLayerError> {
        let (foreign, len) = env
            .as_cast::<JObjectArray>(foreign)
            .and_then(|foreign| {
                let len = foreign.len(env)?;
                Ok((foreign, len))
            })
            .check_exceptions(env, "BridgeVec::borrow")?;
        let mut stored = Vec::with_capacity(len);
        for i in 0..len {
            let elem = Auto::<T::ArgType>::new(
                foreign
                    .get_element(env, i)
                    .and_then(|obj| T::ArgType::try_convert(env, obj.into()))
                    .check_exceptions(env, "BridgeVec::borrow")?,
            );
            stored.push(T::borrow(env, elem.deref())?);
        }
        Ok(stored)
    }

    fn load_from(stored: &'storage mut Self::StoredType) -> Self {
        BridgeVec(stored.iter_mut().map(T::load_from).collect())
    }
}
#[cfg(feature = "metadata")]
impl<T: NiceArgConverter> NiceArgConverter for BridgeVec<T> {
    fn register_kt_arg_converter(ctx: &mut KtMetadataContext) -> KtArgConverter {
        let t = T::register_kt_arg_converter(ctx);
        KtArgConverter {
            nice_type: format!("List<{}>", t.nice_type),
            ffi_type: "Array<*>".to_string(),
            ffi_field_type_erased: "Any?".to_string(),
            converter_function: format!(
                "mapBridgeVecArg<{}, {}>({{ {}(it) }})",
                t.ffi_type, t.nice_type, t.converter_function
            ),
        }
    }
}

/// An IdentityKey is small enough to Copy if used as an argument.
impl<'a> SimpleArgTypeInfo<'a> for IdentityKey {
    type ArgType = <BridgeHandleRef<'a, PublicKey> as ArgTypeInfo<'a, 'a, 'a>>::ArgType;

    fn convert_from(
        env: &mut jni::Env<'a>,
        foreign: &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        let mut borrowed = BridgeHandleRef::<PublicKey>::borrow(env, foreign)?;
        let copied = **BridgeHandleRef::load_from(&mut borrowed);
        Ok(IdentityKey::new(copied))
    }
}
#[cfg(feature = "metadata")]
impl NiceArgConverter for IdentityKey {
    fn register_kt_arg_converter(_ctx: &mut KtMetadataContext) -> KtArgConverter {
        KtArgConverter {
            nice_type: "org.signal.libsignal.protocol.IdentityKey".to_owned(),
            ffi_type: "org.signal.libsignal.protocol.ecc.ECPublicKey".to_owned(),
            ffi_field_type_erased: ffi_field_type_erased::<Self>(),
            converter_function: "(org.signal.libsignal.protocol.IdentityKey::getPublicKey)"
                .to_owned(),
        }
    }
}

impl<'a> ResultTypeInfo<'a> for IdentityKey {
    type ResultType = <PublicKey as ResultTypeInfo<'a>>::ResultType;

    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        self.into_public_key().convert_into(env)
    }
}
#[cfg(feature = "metadata")]
impl NiceResultConverter for IdentityKey {
    fn register_kt_result_converter(ctx: &mut KtMetadataContext) -> KtReturnConverter {
        let public_key = <PublicKey as NiceResultConverter>::register_kt_result_converter(ctx);
        KtReturnConverter {
            nice_type: "org.signal.libsignal.protocol.IdentityKey".into(),
            ffi_type: public_key.ffi_type.clone(),
            converter_function: format!(
                "({{ handle: {} -> org.signal.libsignal.protocol.IdentityKey({}(handle)) }})",
                public_key.ffi_type, public_key.converter_function
            ),
        }
    }
}

impl<
    'storage,
    'param: 'storage,
    'context: 'param,
    T: BridgeHandleWrapperClass + 'static + Send + Sync,
> ArgTypeInfo<'storage, 'param, 'context> for BridgeHandleRef<'storage, T>
{
    type ArgType = JavaSimpleOwner<'context>;
    type StoredType = Arc<T>;

    fn borrow(
        env: &mut jni::Env<'context>,
        JavaSimpleOwner(foreign): &Self::ArgType,
    ) -> Result<Self::StoredType, BridgeLayerError> {
        check_jobject_type(env, foreign, ClassName(T::WRAPPER_CLASS))?;
        let foreign: jlong = env
            .get_field(foreign, jni_str!("nativeHandle"), jni_sig!(long))
            .and_then(JValueOwned::j)
            .check_exceptions(env, "BridgeHandleRef::load_from")?;
        let addr = unsafe { T::native_handle_cast(foreign)? };
        let owned = unsafe { T::from_raw_without_consuming(addr) };
        Ok(owned)
    }

    fn load_from(stored: &'storage mut Self::StoredType) -> Self {
        let stored: &T = &*stored;
        BridgeHandleRef::from(stored)
    }
}
#[cfg(feature = "metadata")]
impl<T: 'static + Send + Sync + BridgeHandleWrapperClass> NiceArgConverter
    for BridgeHandleRef<'_, T>
{
    fn register_kt_arg_converter(_ctx: &mut KtMetadataContext) -> KtArgConverter {
        KtArgConverter {
            nice_type: T::WRAPPER_CLASS.into(),
            ffi_type: T::WRAPPER_CLASS.into(),
            ffi_field_type_erased: ffi_field_type_erased::<Self>(),
            converter_function: "identity".to_string(),
        }
    }
}

macro_rules! bridge_trait {
    ($name:ident $(<$life:lifetime>)?, $load:expr) => {
        paste! {
            impl<'storage, 'param: 'storage, 'context: 'param> ArgTypeInfo<'storage, 'param, 'context>
                for &'storage mut dyn $name
            {
                type ArgType = [<Java $name>]<'context>;
                type StoredType = BridgedCallbacks<[<JniBridge $name>]$(<$life>)?>;
                fn borrow(
                    env: &mut jni::Env<'context>,
                    store: &Self::ArgType,
                ) -> Result<Self::StoredType, BridgeLayerError> {
                    Ok(BridgedCallbacks([<JniBridge $name>]::new(
                        env, store,
                    )?))
                }
                fn load_from(
                    stored: &'storage mut Self::StoredType,
                ) -> Self {
                    ($load)(stored)
                }
            }
        }
    };
    ($name:ident) => {
        bridge_trait!($name, std::convert::identity);
    };
}

bridge_trait!(IdentityKeyStore);
bridge_trait!(PreKeyStore);
bridge_trait!(SenderKeyStore);
bridge_trait!(SessionStore);
bridge_trait!(SignedPreKeyStore);
bridge_trait!(KyberPreKeyStore);
bridge_trait!(
    InputStream<'context>,
    |x: &'storage mut Self::StoredType| &mut x.0
);
bridge_trait!(
    SyncInputStream<'context>,
    |x: &'storage mut Self::StoredType| &mut x.0
);

impl<'a> CallbackResultTypeInfo<'a> for PublicKey {
    type ResultType = JObject<'a>;
    const JNI_RESULT_SIGNATURE: Option<FieldSignature<'static>> =
        Some(jni_sig!(org.signal.libsignal.internal.NativeHandleGuard::Owner));

    fn convert_from_callback(
        env: &mut jni::Env<'a>,
        foreign: Self::ResultType,
    ) -> Result<Self, BridgeLayerError> {
        <Option<PublicKey>>::convert_from_callback(env, Nullable(foreign))?
            .ok_or(BridgeLayerError::null_pointer(Some("PublicKey")))
    }
}

impl<'a> CallbackResultTypeInfo<'a> for Option<PublicKey> {
    type ResultType = Nullable<JObject<'a>>;
    const JNI_RESULT_SIGNATURE: Option<FieldSignature<'static>> =
        Some(jni_sig!(org.signal.libsignal.internal.NativeHandleGuard::Owner));

    fn convert_from_callback(
        env: &mut jni::Env<'a>,
        Nullable(foreign): Self::ResultType,
    ) -> Result<Self, BridgeLayerError> {
        if foreign.is_null() {
            Ok(None)
        } else {
            let handle: jlong = call_method_checked(
                env,
                foreign,
                "unsafeNativeHandleWithoutGuard",
                jni_args!(() -> long),
            )?;
            let object: &PublicKey = unsafe { BridgeHandle::native_handle_cast(handle)?.as_ref() };
            Ok(Some(*object))
        }
    }
}

impl<'a> CallbackResultTypeInfo<'a> for PrivateKey {
    type ResultType = JObject<'a>;
    const JNI_RESULT_SIGNATURE: Option<FieldSignature<'static>> =
        Some(jni_sig!(org.signal.libsignal.internal.NativeHandleGuard::Owner));

    fn convert_from_callback(
        env: &mut jni::Env<'a>,
        foreign: Self::ResultType,
    ) -> Result<Self, BridgeLayerError> {
        if foreign.is_null() {
            Err(BridgeLayerError::null_pointer(Some("PrivateKey")))
        } else {
            let handle: jlong = call_method_checked(
                env,
                foreign,
                "unsafeNativeHandleWithoutGuard",
                jni_args!(() -> long),
            )?;
            let object: &PrivateKey = unsafe { BridgeHandle::native_handle_cast(handle)?.as_ref() };
            Ok(*object)
        }
    }
}

impl<'a> CallbackResultTypeInfo<'a> for Option<PreKeyRecord> {
    type ResultType = Nullable<JObject<'a>>;
    const JNI_RESULT_SIGNATURE: Option<FieldSignature<'static>> =
        Some(jni_sig!(org.signal.libsignal.internal.NativeHandleGuard::Owner));

    fn convert_from_callback(
        env: &mut jni::Env<'a>,
        Nullable(foreign): Self::ResultType,
    ) -> Result<Self, BridgeLayerError> {
        if foreign.is_null() {
            Ok(None)
        } else {
            let handle: jlong = call_method_checked(
                env,
                foreign,
                "unsafeNativeHandleWithoutGuard",
                jni_args!(() -> long),
            )?;
            let object: &PreKeyRecord =
                unsafe { BridgeHandle::native_handle_cast(handle)?.as_ref() };
            Ok(Some(object.clone()))
        }
    }
}

impl<'a> CallbackResultTypeInfo<'a> for Option<SignedPreKeyRecord> {
    type ResultType = Nullable<JObject<'a>>;
    const JNI_RESULT_SIGNATURE: Option<FieldSignature<'static>> =
        Some(jni_sig!(org.signal.libsignal.internal.NativeHandleGuard::Owner));

    fn convert_from_callback(
        env: &mut jni::Env<'a>,
        Nullable(foreign): Self::ResultType,
    ) -> Result<Self, BridgeLayerError> {
        if foreign.is_null() {
            Ok(None)
        } else {
            let handle: jlong = call_method_checked(
                env,
                foreign,
                "unsafeNativeHandleWithoutGuard",
                jni_args!(() -> long),
            )?;
            let object: &SignedPreKeyRecord =
                unsafe { BridgeHandle::native_handle_cast(handle)?.as_ref() };
            Ok(Some(object.clone()))
        }
    }
}

impl<'a> CallbackResultTypeInfo<'a> for Option<KyberPreKeyRecord> {
    type ResultType = Nullable<JObject<'a>>;
    const JNI_RESULT_SIGNATURE: Option<FieldSignature<'static>> =
        Some(jni_sig!(org.signal.libsignal.internal.NativeHandleGuard::Owner));

    fn convert_from_callback(
        env: &mut jni::Env<'a>,
        Nullable(foreign): Self::ResultType,
    ) -> Result<Self, BridgeLayerError> {
        if foreign.is_null() {
            Ok(None)
        } else {
            let handle: jlong = call_method_checked(
                env,
                foreign,
                "unsafeNativeHandleWithoutGuard",
                jni_args!(() -> long),
            )?;
            let object: &KyberPreKeyRecord =
                unsafe { BridgeHandle::native_handle_cast(handle)?.as_ref() };
            Ok(Some(object.clone()))
        }
    }
}

impl<'a> CallbackResultTypeInfo<'a> for Option<SessionRecord> {
    type ResultType = Nullable<JObject<'a>>;
    const JNI_RESULT_SIGNATURE: Option<FieldSignature<'static>> =
        Some(jni_sig!(org.signal.libsignal.internal.NativeHandleGuard::Owner));

    fn convert_from_callback(
        env: &mut jni::Env<'a>,
        Nullable(foreign): Self::ResultType,
    ) -> Result<Self, BridgeLayerError> {
        if foreign.is_null() {
            Ok(None)
        } else {
            let handle: jlong = call_method_checked(
                env,
                foreign,
                "unsafeNativeHandleWithoutGuard",
                jni_args!(() -> long),
            )?;
            let object: &SessionRecord =
                unsafe { BridgeHandle::native_handle_cast(handle)?.as_ref() };
            Ok(Some(object.clone()))
        }
    }
}
impl<'a> CallbackResultTypeInfo<'a> for Option<SenderKeyRecord> {
    type ResultType = Nullable<JObject<'a>>;
    const JNI_RESULT_SIGNATURE: Option<FieldSignature<'static>> =
        Some(jni_sig!(org.signal.libsignal.internal.NativeHandleGuard::Owner));

    fn convert_from_callback(
        env: &mut jni::Env<'a>,
        Nullable(foreign): Self::ResultType,
    ) -> Result<Self, BridgeLayerError> {
        if foreign.is_null() {
            Ok(None)
        } else {
            let handle: jlong = call_method_checked(
                env,
                foreign,
                "unsafeNativeHandleWithoutGuard",
                jni_args!(() -> long),
            )?;
            let object: &SenderKeyRecord =
                unsafe { BridgeHandle::native_handle_cast(handle)?.as_ref() };
            Ok(Some(object.clone()))
        }
    }
}

impl<'storage, 'param: 'storage, 'context: 'param> ArgTypeInfo<'storage, 'param, 'context>
    for Option<Box<dyn ChatListener>>
{
    type ArgType = JavaBridgeChatListener<'context>;
    type StoredType = Option<JniChatListener>;
    fn borrow(
        env: &mut jni::Env<'context>,
        store: &Self::ArgType,
    ) -> Result<Self::StoredType, BridgeLayerError> {
        if store.0.is_null() {
            Ok(None)
        } else {
            Ok(Some(JniChatListener::new(env, store)?))
        }
    }
    fn load_from(stored: &'storage mut Self::StoredType) -> Self {
        stored.take().map(|j| Box::new(j) as Box<_>)
    }
}

impl<'storage, 'param: 'storage, 'context: 'param> ArgTypeInfo<'storage, 'param, 'context>
    for Box<dyn ChatListener>
{
    type ArgType = JavaBridgeChatListener<'context>;
    type StoredType = Option<JniChatListener>;
    fn borrow(
        env: &mut jni::Env<'context>,
        store: &Self::ArgType,
    ) -> Result<Self::StoredType, BridgeLayerError> {
        if store.0.is_null() {
            return Err(BridgeLayerError::null_pointer(Some("BridgeChatListener")));
        }
        Ok(Some(JniChatListener::new(env, store)?))
    }
    fn load_from(stored: &'storage mut Self::StoredType) -> Self {
        Box::new(stored.take().expect("not previously taken"))
    }
}

impl<'storage, 'param: 'storage, 'context: 'param> ArgTypeInfo<'storage, 'param, 'context>
    for Box<dyn ProvisioningListener>
{
    type ArgType = JavaBridgeProvisioningListener<'context>;
    type StoredType = Option<JniProvisioningListener>;
    fn borrow(
        env: &mut jni::Env<'context>,
        store: &Self::ArgType,
    ) -> Result<Self::StoredType, BridgeLayerError> {
        if store.0.is_null() {
            return Err(BridgeLayerError::null_pointer(Some(
                "BridgeProvisioningListener",
            )));
        }
        Ok(Some(JniProvisioningListener::new(env, store)?))
    }
    fn load_from(stored: &'storage mut Self::StoredType) -> Self {
        Box::new(stored.take().expect("not previously taken"))
    }
}

impl<'storage, 'param: 'storage, 'context: 'param> ArgTypeInfo<'storage, 'param, 'context>
    for Box<dyn ConnectChatBridge>
{
    type ArgType = JavaConnectChatBridge<'context>;
    type StoredType = Option<JniConnectChatBridge>;
    fn borrow(
        env: &mut jni::Env<'context>,
        JavaConnectChatBridge(store): &Self::ArgType,
    ) -> Result<Self::StoredType, BridgeLayerError> {
        JniConnectChatBridge::new(env, store).map(Some)
    }
    fn load_from(stored: &'storage mut Self::StoredType) -> Self {
        Box::new(stored.take().expect("not previously taken"))
    }
}

/// A translation from a Java interface where the implementing class wraps the Rust handle.
impl<'a> SimpleArgTypeInfo<'a> for CiphertextMessageRef<'a> {
    type ArgType = JavaCiphertextMessage<'a>;
    fn convert_from(
        env: &mut jni::Env,
        JavaCiphertextMessage(foreign): &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        if foreign.is_null() {
            return Err(BridgeLayerError::null_pointer(Some("CipherTextMessageRef")));
        }

        None.or_else(|| {
            map_native_handle_if_matching_jobject(
                env,
                foreign,
                ClassName("org.signal.libsignal.protocol.message.SignalMessage"),
                Self::SignalMessage,
            )
            .transpose()
        })
        .or_else(|| {
            map_native_handle_if_matching_jobject(
                env,
                foreign,
                ClassName("org.signal.libsignal.protocol.message.PreKeySignalMessage"),
                Self::PreKeySignalMessage,
            )
            .transpose()
        })
        .or_else(|| {
            map_native_handle_if_matching_jobject(
                env,
                foreign,
                ClassName("org.signal.libsignal.protocol.message.SenderKeyMessage"),
                Self::SenderKeyMessage,
            )
            .transpose()
        })
        .or_else(|| {
            map_native_handle_if_matching_jobject(
                env,
                foreign,
                ClassName("org.signal.libsignal.protocol.message.PlaintextContent"),
                Self::PlaintextContent,
            )
            .transpose()
        })
        .unwrap_or(Err(BridgeLayerError::bad_argument(
            "unknown CiphertextMessage subclass".to_string(),
        )))
    }
}

#[cfg(not(target_os = "android"))]
impl<'a> ResultTypeInfo<'a> for crate::cds2::Cds2Metrics {
    type ResultType = JMap<'a>;

    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        let jobj = new_instance(env, ClassName("java.util.HashMap"), jni_args!(() -> void))?;
        let jmap =
            JMap::cast_local(env, jobj).check_exceptions(env, "Cds2Metrics::convert_into")?;

        const LONG_CLASS_NAME: ClassName<'_> = ClassName("java.lang.Long");
        let long_class = find_class(env, LONG_CLASS_NAME).expect_no_exceptions()?;
        for (k, v) in self.0 {
            let k = k.convert_into(env)?;
            let v = new_object(env, &long_class, jni_args!((v => long) -> void))
                .check_exceptions(env, LONG_CLASS_NAME.0)?;
            jmap.put(env, &k, &v).check_exceptions(env, "put")?;
        }
        Ok(jmap)
    }
}

impl ResultTypeInfo<'_> for () {
    type ResultType = ();
    const JNI_SIGNATURE: Option<FieldSignature<'static>> = Some(jni_sig!(void));
    fn convert_into(self, _env: &mut jni::Env) -> Result<Self::ResultType, BridgeLayerError> {
        Ok(self)
    }
}
nice_identity_result_converter!((), "Void?");

impl CallbackResultTypeInfo<'_> for () {
    type ResultType = ();
    const JNI_RESULT_SIGNATURE: Option<FieldSignature<'static>> = Some(jni_sig!(void));

    fn convert_from_callback(
        _env: &mut jni::Env<'_>,
        _foreign: Self::ResultType,
    ) -> Result<Self, BridgeLayerError> {
        Ok(())
    }
}

impl ResultTypeInfo<'_> for bool {
    type ResultType = jboolean;
    const JNI_SIGNATURE: Option<FieldSignature<'static>> = Some(jni_sig!(boolean));
    fn convert_into(self, _env: &mut jni::Env) -> Result<Self::ResultType, BridgeLayerError> {
        Ok(if self { JNI_TRUE } else { JNI_FALSE })
    }
}
nice_identity_result_converter!(bool, "Boolean");
nice_identity_arg_converter!(bool, "Boolean");

/// Supports all valid byte values `0..=255`.
impl ResultTypeInfo<'_> for u8 {
    type ResultType = jint;
    const JNI_SIGNATURE: Option<FieldSignature<'static>> = Some(jni_sig!(int));
    fn convert_into(self, _env: &mut jni::Env) -> Result<Self::ResultType, BridgeLayerError> {
        Ok(self as jint)
    }
}
nice_identity_result_converter!(u8, "Int");

/// Supports all valid byte values `0..=65536`.
impl ResultTypeInfo<'_> for u16 {
    type ResultType = jint;
    fn convert_into(self, _env: &mut jni::Env) -> Result<Self::ResultType, BridgeLayerError> {
        Ok(self as jint)
    }
}
nice_identity_result_converter!(u16, "Int");

/// Reinterprets the bits of the `u32` as a Java `int`.
///
/// Note that this is different from the implementation of [`ArgTypeInfo`] for `u32`.
impl ResultTypeInfo<'_> for u32 {
    type ResultType = jint;
    const JNI_SIGNATURE: Option<FieldSignature<'static>> = Some(jni_sig!(int));
    fn convert_into(self, _env: &mut jni::Env) -> Result<Self::ResultType, BridgeLayerError> {
        // Note that we don't check bounds here.
        Ok(self as jint)
    }
}

/// Reinterprets the bits of the `u32` as a Java `int`. Returns `-1` for `None`.
///
/// Note that this is different from the implementation of [`ArgTypeInfo`] for `Option<u32>`.
impl ResultTypeInfo<'_> for Option<u32> {
    type ResultType = jint;
    fn convert_into(self, _env: &mut jni::Env) -> Result<Self::ResultType, BridgeLayerError> {
        // Note that we don't check bounds here.
        Ok(self.unwrap_or(u32::MAX) as jint)
    }
}

/// Reinterprets the bits of the `u64` as a Java `long`.
impl ResultTypeInfo<'_> for u64 {
    type ResultType = jlong;
    fn convert_into(self, _env: &mut jni::Env) -> Result<Self::ResultType, BridgeLayerError> {
        // Note that we don't check bounds here.
        Ok(self as jlong)
    }
}

impl ResultTypeInfo<'_> for U31 {
    type ResultType = jint;
    const JNI_SIGNATURE: Option<FieldSignature<'static>> = Some(jni_sig!(int));
    fn convert_into(self, env: &mut jni::Env) -> Result<Self::ResultType, BridgeLayerError> {
        // Note that we don't check bounds here.
        i32::from(self).convert_into(env)
    }
}
nice_identity_result_converter!(U31, "Int");

impl ResultTypeInfo<'_> for U53 {
    type ResultType = jlong;
    const JNI_SIGNATURE: Option<FieldSignature<'static>> = Some(jni_sig!(long));
    fn convert_into(self, env: &mut jni::Env) -> Result<Self::ResultType, BridgeLayerError> {
        // Note that we don't check bounds here.
        i64::from(self).convert_into(env)
    }
}
nice_identity_result_converter!(U53, "Long");

impl ResultTypeInfo<'_> for U63 {
    type ResultType = jlong;
    const JNI_SIGNATURE: Option<FieldSignature<'static>> = Some(jni_sig!(long));
    fn convert_into(self, env: &mut jni::Env) -> Result<Self::ResultType, BridgeLayerError> {
        // Note that we don't check bounds here.
        i64::from(self).convert_into(env)
    }
}
nice_identity_result_converter!(U63, "Long");

/// Uses a compact i32 representation for the bridge, but the nice type goes back to a boxed `Int?`.
impl ResultTypeInfo<'_> for Option<U31> {
    type ResultType = jint;
    fn convert_into(self, env: &mut jni::Env<'_>) -> Result<Self::ResultType, BridgeLayerError> {
        self.map_or(-1, i32::from).convert_into(env)
    }
}
#[cfg(feature = "metadata")]
impl NiceResultConverter for Option<U31> {
    fn register_kt_result_converter(_ctx: &mut KtMetadataContext) -> KtReturnConverter {
        KtReturnConverter {
            nice_type: "Int?".to_string(),
            ffi_type: "Int".to_string(),
            converter_function: "({ x: Int -> if (x < 0) null else x })".to_string(),
        }
    }
}

/// Reinterprets the bits of the timestamp's `u64` as a Java `long`.
///
/// Note that this is different from the implementation of [`ArgTypeInfo`] for `Timestamp`.
impl ResultTypeInfo<'_> for crate::protocol::Timestamp {
    type ResultType = jlong;
    const JNI_SIGNATURE: Option<FieldSignature<'static>> = Some(jni_sig!(long));
    fn convert_into(self, _env: &mut jni::Env) -> Result<Self::ResultType, BridgeLayerError> {
        // Note that we don't check bounds here.
        Ok(self.epoch_millis() as jlong)
    }
}
#[cfg(feature = "metadata")]
impl NiceResultConverter for crate::protocol::Timestamp {
    fn register_kt_result_converter(_ctx: &mut KtMetadataContext) -> KtReturnConverter {
        KtReturnConverter {
            nice_type: "java.time.Instant".to_string(),
            ffi_type: "Long".to_string(),
            converter_function: "(java.time.Instant::ofEpochMilli)".to_string(),
        }
    }
}

/// Reinterprets the bits of the `u64` as a Java `long`. Returns `-1` for `None`.
///
/// Note that this is different from the implementation of [`ArgTypeInfo`] for `Option<u64>`.
impl ResultTypeInfo<'_> for Option<u64> {
    type ResultType = jlong;
    fn convert_into(self, _env: &mut jni::Env) -> Result<Self::ResultType, BridgeLayerError> {
        // Note that we don't check bounds here.
        Ok(self.unwrap_or(u64::MAX) as jlong)
    }
}

/// Reinterprets the bits of the timestamp's `u64` as a Java `long`.
///
/// Note that this is different from the implementation of [`ArgTypeInfo`] for `Timestamp`.
impl ResultTypeInfo<'_> for crate::zkgroup::Timestamp {
    type ResultType = jlong;
    fn convert_into(self, _env: &mut jni::Env) -> Result<Self::ResultType, BridgeLayerError> {
        // Note that we don't check bounds here.
        Ok(self.epoch_seconds() as jlong)
    }
}

macro_rules! impl_result_type_info_for_option {
    ($typ:ty, $result_ty:ty) => {
        impl<'a> ResultTypeInfo<'a> for Option<$typ> {
            type ResultType = Nullable<$result_ty>;
            // Nullability is not reflected in the JNI signature.
            const JNI_SIGNATURE: Option<FieldSignature<'static>> =
                <$typ as ResultTypeInfo<'a>>::JNI_SIGNATURE;
            fn convert_into(
                self,
                env: &mut jni::Env<'a>,
            ) -> Result<Self::ResultType, BridgeLayerError> {
                match self {
                    None => Ok(Nullable::default()),
                    Some(inner) => inner.convert_into(env).map(Nullable),
                }
            }
        }
    };
    ($typ:ty) => {
        impl_result_type_info_for_option!($typ, <$typ as ResultTypeInfo<'a>>::ResultType);
    };
}

impl<'a> ResultTypeInfo<'a> for String {
    type ResultType = JString<'a>;
    const JNI_SIGNATURE: Option<FieldSignature<'static>> = Some(jni_sig!(java.lang.String));
    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        new_jstring_from_owned_utf8(env, self)
    }
}
nice_identity_result_converter!(String, "String");
impl_result_type_info_for_option!(String);

impl<'a> ResultTypeInfo<'a> for &str {
    type ResultType = JString<'a>;
    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        env.new_string(self)
            .check_exceptions(env, "<&str>::convert_into")
    }
}
impl_result_type_info_for_option!(&str, JString<'a>);

impl<'a> ResultTypeInfo<'a> for DeviceId {
    type ResultType = <u8 as ResultTypeInfo<'a>>::ResultType;
    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        u8::from(self).convert_into(env)
    }
}
nice_identity_result_converter!(DeviceId, "org.signal.libsignal.protocol.DeviceId");

impl<'a> ResultTypeInfo<'a> for &[u8] {
    type ResultType = JByteArray<'a>;
    const JNI_SIGNATURE: Option<FieldSignature<'static>> = Some(jni_sig!([byte]));
    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        env.byte_array_from_slice(self)
            .check_exceptions(env, "<&[u8]>::convert_into")
    }
}
impl_result_type_info_for_option!(&[u8], JByteArray<'a>);

impl<'a> ResultTypeInfo<'a> for Vec<u8> {
    type ResultType = JByteArray<'a>;
    const JNI_SIGNATURE: Option<FieldSignature<'static>> = <&'static [u8]>::JNI_SIGNATURE;
    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        self.deref().convert_into(env)
    }
}
nice_identity_result_converter!(Vec<u8>, "ByteArray");
impl_result_type_info_for_option!(Vec<u8>);

impl<'a> ResultTypeInfo<'a> for Vec<i64> {
    type ResultType = JLongArray<'a>;
    const JNI_SIGNATURE: Option<FieldSignature<'static>> = Some(jni_sig!([long]));
    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        JLongArray::new(env, self.len())
            .and_then(|array| {
                array.set_region(env, 0, &self)?;
                Ok(array)
            })
            .check_exceptions(env, "Vec<i64>::convert_into")
    }
}
nice_identity_result_converter!(Vec<i64>, "LongArray");

impl<'a> ResultTypeInfo<'a> for Vec<U53> {
    type ResultType = JLongArray<'a>;
    const JNI_SIGNATURE: Option<FieldSignature<'static>> = Some(jni_sig!([long]));
    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        // Vecs are good at reusing storage.
        self.into_iter()
            .map(i64::from)
            .collect_vec()
            .convert_into(env)
    }
}
nice_identity_result_converter!(Vec<U53>, "LongArray");

impl<'a> ResultTypeInfo<'a> for bytes::Bytes {
    type ResultType = JByteArray<'a>;
    const JNI_SIGNATURE: Option<FieldSignature<'static>> = <&'static [u8]>::JNI_SIGNATURE;
    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        self.deref().convert_into(env)
    }
}

impl<'a> SimpleArgTypeInfo<'a> for Option<Vec<u8>> {
    type ArgType = Nullable<JByteArray<'a>>;

    fn convert_from(
        env: &mut jni::Env<'a>,
        Nullable(foreign): &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        if foreign.is_null() {
            Ok(None)
        } else {
            Vec::<u8>::convert_from(env, foreign).map(Some)
        }
    }
}
nice_identity_arg_converter!(Option<Vec<u8>>, "ByteArray?");

impl<'a, const LEN: usize> SimpleArgTypeInfo<'a> for [u8; LEN] {
    type ArgType = JByteArray<'a>;

    fn convert_from(
        env: &mut jni::Env<'a>,
        foreign: &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        let elements = unsafe { foreign.get_elements(env, ReleaseMode::NoCopyBack) }
            .check_exceptions(env, "<&[u8; LEN]>::borrow")?;
        <&[u8; LEN]>::try_from(zerocopy::IntoBytes::as_bytes(&elements[..]))
            .map_err(|_| BridgeLayerError::incorrect_array_length(LEN, elements.len()))
            .copied()
    }
}
#[cfg(feature = "metadata")]
impl<const LEN: usize> NiceArgConverter for [u8; LEN] {
    fn register_kt_arg_converter(_ctx: &mut KtMetadataContext) -> KtArgConverter {
        KtArgConverter {
            nice_type: "ByteArray".to_string(),
            ffi_type: "ByteArray".to_string(),
            ffi_field_type_erased: ffi_field_type_erased::<Self>(),
            converter_function: "identity".to_string(),
        }
    }
}

impl<'a, const LEN: usize> SimpleArgTypeInfo<'a> for Option<[u8; LEN]> {
    type ArgType = Nullable<JByteArray<'a>>;

    fn convert_from(
        env: &mut jni::Env<'a>,
        Nullable(foreign): &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        if foreign.is_null() {
            Ok(None)
        } else {
            <[u8; LEN]>::convert_from(env, foreign).map(Some)
        }
    }
}
#[cfg(feature = "metadata")]
impl<const LEN: usize> NiceArgConverter for Option<[u8; LEN]> {
    fn register_kt_arg_converter(_ctx: &mut KtMetadataContext) -> KtArgConverter {
        KtArgConverter {
            nice_type: "ByteArray?".to_string(),
            ffi_type: "ByteArray?".to_string(),
            ffi_field_type_erased: ffi_field_type_erased::<Self>(),
            converter_function: "identity".to_string(),
        }
    }
}

impl<'a, const LEN: usize> ResultTypeInfo<'a> for Option<[u8; LEN]> {
    type ResultType = Nullable<JByteArray<'a>>;

    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        if let Some(x) = self {
            Ok(Nullable(x.convert_into(env)?))
        } else {
            Ok(Nullable(JByteArray::null()))
        }
    }
}

impl<'storage, 'param: 'storage, 'context: 'param, const LEN: usize>
    ArgTypeInfo<'storage, 'param, 'context> for &'storage [u8; LEN]
{
    type ArgType = JByteArray<'context>;
    type StoredType = AutoElements<'context, jbyte, JByteArray<'context>>;
    fn borrow(
        env: &mut jni::Env<'context>,
        foreign: &Self::ArgType,
    ) -> Result<Self::StoredType, BridgeLayerError> {
        let foreign = env
            .new_local_ref(foreign)
            .check_exceptions(env, "<&[u8; LEN]>::borrow")?;
        // https://github.com/jni-rs/jni-rs/issues/814
        #[allow(deprecated)]
        let elements = unsafe { env.get_array_elements(foreign, ReleaseMode::NoCopyBack) }
            .check_exceptions(env, "<&[u8; LEN]>::borrow")?;
        if elements.len() != LEN {
            return Err(BridgeLayerError::incorrect_array_length(
                LEN,
                elements.len(),
            ));
        }
        Ok(elements)
    }
    fn load_from(stored: &'storage mut Self::StoredType) -> &'storage [u8; LEN] {
        // Deref `stored` to the contained slice of [jbyte] ([i8]), then cast that to [u8],
        // then convert the fixed-sized array [u8; LEN]
        zerocopy::IntoBytes::as_bytes(&**stored)
            .try_into()
            .expect("checked in construction")
    }
}

impl<'storage, 'param: 'storage, 'context: 'param, const LEN: usize>
    ArgTypeInfo<'storage, 'param, 'context> for Option<&'storage [u8; LEN]>
{
    type ArgType = Nullable<JByteArray<'context>>;
    type StoredType = Option<AutoElements<'context, jbyte, JByteArray<'context>>>;
    fn borrow(
        env: &mut jni::Env<'context>,
        Nullable(foreign): &Self::ArgType,
    ) -> Result<Self::StoredType, BridgeLayerError> {
        if foreign.is_null() {
            Ok(None)
        } else {
            <&'storage [u8; LEN]>::borrow(env, foreign).map(Some)
        }
    }
    fn load_from(stored: &'storage mut Self::StoredType) -> Self {
        stored.as_mut().map(ArgTypeInfo::load_from)
    }
}

impl<'a, const LEN: usize> ResultTypeInfo<'a> for [u8; LEN] {
    type ResultType = JByteArray<'a>;
    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        self.as_ref().convert_into(env)
    }
}
#[cfg(feature = "metadata")]
impl<const LEN: usize> NiceResultConverter for [u8; LEN] {
    fn register_kt_result_converter(_ctx: &mut KtMetadataContext) -> KtReturnConverter {
        KtReturnConverter {
            nice_type: "ByteArray".to_string(),
            ffi_type: "ByteArray".to_string(),
            converter_function: "identity".to_string(),
        }
    }
}

impl<'a> ResultTypeInfo<'a> for uuid::Uuid {
    const JNI_SIGNATURE: Option<FieldSignature<'static>> = Some(jni_sig!(java.util.UUID));
    type ResultType = JavaUUID<'a>;
    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        let uuid_bytes: [u8; 16] = *self.as_bytes();
        let (msb, lsb) = uuid_bytes.split_at(8);
        new_instance(
            env,
            ClassName("java.util.UUID"),
            jni_args!((
                jlong::from_be_bytes(msb.try_into().expect("correct length")) => long,
                jlong::from_be_bytes(lsb.try_into().expect("correct length")) => long,
            ) -> void),
        )
        .map(JavaUUID)
    }
}
nice_identity_result_converter!(uuid::Uuid, "java.util.UUID");
impl_result_type_info_for_option!(uuid::Uuid);

/// A translation to a Java interface where the implementing class wraps the Rust handle.
impl<'a> ResultTypeInfo<'a> for CiphertextMessage {
    type ResultType = JavaCiphertextMessage<'a>;
    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        match self {
            CiphertextMessage::SignalMessage(m) => {
                let message = m.convert_into(env)?;
                jobject_from_native_handle(
                    env,
                    ClassName("org.signal.libsignal.protocol.message.SignalMessage"),
                    message,
                )
            }
            CiphertextMessage::PreKeySignalMessage(m) => {
                let message = m.convert_into(env)?;
                jobject_from_native_handle(
                    env,
                    ClassName("org.signal.libsignal.protocol.message.PreKeySignalMessage"),
                    message,
                )
            }
            CiphertextMessage::SenderKeyMessage(m) => {
                let message = m.convert_into(env)?;
                jobject_from_native_handle(
                    env,
                    ClassName("org.signal.libsignal.protocol.message.SenderKeyMessage"),
                    message,
                )
            }
            CiphertextMessage::PlaintextContent(m) => {
                let message = m.convert_into(env)?;
                jobject_from_native_handle(
                    env,
                    ClassName("org.signal.libsignal.protocol.message.PlaintextContent"),
                    message,
                )
            }
        }
        .map(JavaCiphertextMessage)
    }
}

impl<'a> ResultTypeInfo<'a> for Option<JObject<'a>> {
    type ResultType = JObject<'a>;
    fn convert_into(self, _env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        Ok(self.unwrap_or_default())
    }
}

/// The offset, in bits, to store an 8-bit type tag in a pointer.
///
/// The top 8 bits of (64-bit) pointers get used for OS-based pointer integrity checks on some
/// devices. The bottom 48 are the extent of a "normal" address space on both x86_64 and aarch64.
/// That leaves 8 bits in the middle for us to store our own type tag. As long as we don't deploy to
/// a server with a memory space bigger than a terabyte, we should be good.
const TYPE_TAG_POINTER_OFFSET: usize = 48;

/// A marker for Rust objects exposed as opaque handles (pointers converted to `jlong`).
///
/// When we do this, we hand the lifetime over to the app. Since we don't know how long the object
/// will be kept alive, it can't (safely) have references to anything with a non-static lifetime.
pub trait BridgeHandle: Sized + 'static {
    const TYPE_TAG: u8;

    /// Casts the given handle as a `NonNull<T>`.
    ///
    /// Does some rudimentary checks that the handle probably does represent a real object, but
    /// cannot guarantee it.
    unsafe fn native_handle_cast(handle: jlong) -> Result<NonNull<Self>, BridgeLayerError> {
        if handle == 0 {
            return Err(BridgeLayerError::null_pointer(None));
        }

        let addr = if cfg!(feature = "jni-type-tagging") {
            if ((handle >> TYPE_TAG_POINTER_OFFSET) & 0xFF) as u8 != Self::TYPE_TAG {
                return Err(BridgeLayerError::bad_jni_parameter(std::any::type_name::<
                    Self,
                >()));
            }
            handle & !(0xFF << TYPE_TAG_POINTER_OFFSET)
        } else {
            handle
        };

        // We could add additional validity checks here (alignment, "not a very low address", etc)
        // but the type tag is already a good check that we haven't been handed garbage.

        // SAFETY: For this to fail, we would have needed to be passed a handle that has a correct
        // type tag but no actual address. However, NonNull does require a *mut* pointer, and with
        // shared access that may or may not be safe. It's up to call sites to get this right.
        Ok(unsafe { NonNull::new_unchecked(addr as *mut Self) })
    }

    /// Converts from a raw pointer decoded by `native_handle_cast` into an owned reference.
    ///
    /// SAFETY: `raw` must have actually come from `encode_as_handle` followed by
    /// `native_handle_cast`.
    unsafe fn from_raw_without_consuming(raw: NonNull<Self>) -> Arc<Self> {
        let ptr = raw.as_ptr().cast_const();
        unsafe {
            Arc::increment_strong_count(ptr);
            Arc::from_raw(ptr)
        }
    }

    /// Converts `boxed_value` to a raw pointer and then encodes it as a handle.
    fn encode_as_handle(boxed_value: Arc<Self>) -> ObjectHandle {
        let mut addr = Arc::into_raw(boxed_value) as jlong;
        if cfg!(feature = "jni-type-tagging") {
            assert!(
                (addr >> TYPE_TAG_POINTER_OFFSET) & 0xFF == 0,
                "type-tag bits already in use"
            );
            addr |= (Self::TYPE_TAG as jlong) << TYPE_TAG_POINTER_OFFSET;
        }
        ObjectHandle(addr)
    }
}

impl<'storage, 'param: 'storage, 'context: 'param, T: BridgeHandle>
    ArgTypeInfo<'storage, 'param, 'context> for Option<&'storage T>
where
    &'storage T:
        ArgTypeInfo<'storage, 'param, 'context, ArgType = ObjectHandle, StoredType = Arc<T>>,
{
    type ArgType = ObjectHandle;
    type StoredType = Option<Arc<T>>;

    fn borrow(
        env: &mut jni::Env<'context>,
        foreign: &Self::ArgType,
    ) -> Result<Self::StoredType, BridgeLayerError> {
        if foreign.0 == 0 {
            Ok(None)
        } else {
            <&T>::borrow(env, foreign).map(Some)
        }
    }

    fn load_from(stored: &'storage mut Self::StoredType) -> Self {
        stored.as_deref()
    }
}
pub trait BridgeHandleWrapperClass: BridgeHandle {
    // TODO: when we upgrade to jni 0.22, replace this with bind_java_type!
    const WRAPPER_CLASS: &'static str;
}

impl<'storage, 'param: 'storage, 'context: 'param, T> ArgTypeInfo<'storage, 'param, 'context>
    for &'storage [&'storage T]
where
    &'storage T:
        ArgTypeInfo<'storage, 'param, 'context, ArgType = ObjectHandle, StoredType = Arc<T>>,
{
    type ArgType = JLongArray<'context>;
    // Stored in this order so the references get dropped before the owners.
    type StoredType = (Vec<&'storage T>, Vec<Arc<T>>);
    fn borrow(
        env: &mut jni::Env<'context>,
        foreign: &Self::ArgType,
    ) -> Result<Self::StoredType, BridgeLayerError> {
        let array = unsafe { foreign.get_elements(env, ReleaseMode::NoCopyBack) }
            .check_exceptions(env, "<&[&T]>::borrow")?;
        let mut result_arcs = Vec::with_capacity(array.len());
        let mut result_refs = Vec::with_capacity(array.len());
        for raw_handle in array.iter() {
            let raw_handle = ObjectHandle(*raw_handle);
            let raw_handle = &raw_handle;
            // SAFETY: ArgTypeInfo for BridgeHandles doesn't actually care about the lifetime of the
            // parameter used to pass the handle address around.
            let arc = <&T>::borrow(env, unsafe { extend_lifetime(raw_handle) })?;
            // SAFETY: This address is kept alive as long as any of the Arcs are kept alive, which
            // they will be.
            result_refs.push(unsafe { extend_lifetime(&*arc) });
            result_arcs.push(arc);
        }
        Ok((result_refs, result_arcs))
    }
    fn load_from(stored: &'storage mut Self::StoredType) -> &'storage [&'storage T] {
        &stored.0
    }
}

// Based on the `&'storage [&'storage T]` implementation above.
impl<'storage, 'param: 'storage, 'context: 'param> ArgTypeInfo<'storage, 'param, 'context>
    for &'storage [CiphertextMessageRef<'storage>]
{
    type ArgType = JObjectArray<'context>;
    // Stored in this order so the references get dropped before the owners.
    // https://doc.rust-lang.org/reference/destructors.html#r-destructors.operation
    type StoredType = (
        Vec<CiphertextMessageRef<'static>>,
        Vec<Arc<dyn Send + Sync + std::panic::UnwindSafe + std::panic::RefUnwindSafe + 'static>>,
    );
    fn borrow(
        env: &mut jni::Env<'context>,
        foreign: &Self::ArgType,
    ) -> Result<Self::StoredType, BridgeLayerError> {
        type StoredGuarantees =
            dyn Send + Sync + std::panic::UnwindSafe + std::panic::RefUnwindSafe + 'static;

        let len = foreign
            .len(env)
            .check_exceptions(env, "<&[CiphertextMessageRef]>::borrow")?;
        let mut result_arcs = Vec::with_capacity(len);
        let mut result_refs = Vec::with_capacity(len);
        for i in 0..len {
            let java_object = Auto::new(
                foreign
                    .get_element(env, i)
                    .check_exceptions(env, "<&[CiphertextMessageRef]>::borrow")?,
            );
            let some_ref =
                CiphertextMessageRef::borrow(env, JavaCiphertextMessage::ref_cast(&java_object))?
                    .expect("always borrowed as Some");
            // SAFETY: These references are all *currently* alive, so we should be able to get to
            // their owning Arc.
            let arc = match some_ref {
                CiphertextMessageRef::SignalMessage(m) => unsafe {
                    BridgeHandle::from_raw_without_consuming(NonNull::from(m))
                        as Arc<StoredGuarantees>
                },
                CiphertextMessageRef::PreKeySignalMessage(m) => unsafe {
                    BridgeHandle::from_raw_without_consuming(NonNull::from(m))
                        as Arc<StoredGuarantees>
                },
                CiphertextMessageRef::SenderKeyMessage(m) => unsafe {
                    BridgeHandle::from_raw_without_consuming(NonNull::from(m))
                        as Arc<StoredGuarantees>
                },
                CiphertextMessageRef::PlaintextContent(m) => unsafe {
                    BridgeHandle::from_raw_without_consuming(NonNull::from(m))
                        as Arc<StoredGuarantees>
                },
            };
            // SAFETY: The plain references inside the CiphertextMessageRef will be kept alive as
            // long as any of the Arcs are kept alive, which they will be.
            result_refs.push(unsafe {
                std::mem::transmute::<CiphertextMessageRef<'_>, CiphertextMessageRef<'static>>(
                    some_ref,
                )
            });
            result_arcs.push(arc);
        }
        Ok((result_refs, result_arcs))
    }

    fn load_from(
        stored: &'storage mut Self::StoredType,
    ) -> &'storage [CiphertextMessageRef<'storage>] {
        &stored.0
    }
}

impl<T: BridgeHandle> ResultTypeInfo<'_> for T {
    type ResultType = ObjectHandle;
    const JNI_SIGNATURE: Option<FieldSignature<'static>> = Some(jni_sig!(long));
    fn convert_into(self, _env: &mut jni::Env) -> Result<Self::ResultType, BridgeLayerError> {
        Ok(T::encode_as_handle(Arc::new(self)))
    }
}

impl<T: BridgeHandle> ResultTypeInfo<'_> for Option<T> {
    type ResultType = Nullable<ObjectHandle>;
    const JNI_SIGNATURE: Option<FieldSignature<'static>> = T::JNI_SIGNATURE;
    fn convert_into(self, env: &mut jni::Env) -> Result<Self::ResultType, BridgeLayerError> {
        match self {
            Some(obj) => obj.convert_into(env).map(Nullable),
            None => Ok(Nullable(ObjectHandle(0))),
        }
    }
}

impl<'a> ResultTypeInfo<'a> for UploadForm {
    type ResultType = JObject<'a>;
    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        let UploadForm {
            cdn,
            key,
            headers,
            signed_upload_url,
        } = self;
        let cdn: jint = cdn as jint;
        let key = new_jstring_from_owned_utf8(env, key)?;
        let signed_upload_url = new_jstring_from_owned_utf8(env, signed_upload_url)?;
        let headers = headers.convert_into(env)?;
        let class = find_class(env, ClassName("org.signal.libsignal.net.UploadForm"))
            .check_exceptions(env, "UploadForm::convert_into")?;
        call_static_method_checked(
            env,
            &class,
            "fromNative",
            jni_args!(
                (
                    cdn => int,
                    key => java.lang.String,
                    headers => [java.lang.Object],
                    signed_upload_url => java.lang.String,
                ) -> org.signal.libsignal.net.UploadForm
            ),
        )
    }
}

impl<'a> ResultTypeInfo<'a> for libsignal_net_chat::api::backups::CdnCredentials {
    type ResultType = JObjectArray<'a>;

    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        let Self { headers } = self;
        headers.convert_into(env)
    }
}
#[cfg(feature = "metadata")]
impl NiceResultConverter for libsignal_net_chat::api::backups::CdnCredentials {
    fn register_kt_result_converter(_ctx: &mut KtMetadataContext) -> KtReturnConverter {
        KtReturnConverter {
            nice_type: "org.signal.libsignal.net.BackupCdnCredentials".to_owned(),
            // Ideally this would be "Array<Pair<String, String>>", but we don't currently preserve
            // that much type information.
            ffi_type: "Array<Object>".to_owned(),
            converter_function: "org.signal.libsignal.net.BackupCdnCredentials.fromFfiHeaders"
                .to_owned(),
        }
    }
}

impl<
    'storage,
    'param: 'storage,
    'context: 'param,
    T: ArgTypeInfo<'storage, 'param, 'context>,
    S: BuildHasher + Default,
> ArgTypeInfo<'storage, 'param, 'context> for HashMap<String, T, S>
where
    T::ArgType: Into<JObject<'param>>,
{
    type ArgType = JavaArrayStar<'context>;
    type StoredType = Vec<(String, T::StoredType)>;

    fn borrow(
        env: &mut jni::Env<'context>,
        foreign: &Self::ArgType,
    ) -> Result<Self::StoredType, BridgeLayerError> {
        const CONTEXT: &str = "HashMap<String, T>::borrow()";
        let len = foreign.0.len(env).check_exceptions(env, CONTEXT)?;
        if !len.is_multiple_of(2) {
            return Err(BridgeLayerError::bad_argument(
                "odd number of elements in map array".into(),
            ));
        }
        let count = len / 2;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let (key, value) = foreign
                .0
                .get_element(env, i * 2)
                .and_then(|key| env.cast_local::<JString>(key))
                .and_then(|key| key.auto().try_to_string(env))
                .and_then(|key| {
                    foreign
                        .0
                        .get_element(env, i * 2 + 1)
                        .and_then(|value| T::ArgType::try_convert(env, value.into()))
                        .map(|value| (key, value))
                })
                .check_exceptions(env, CONTEXT)?;
            let value = T::borrow(env, &value.auto())?;
            out.push((key, value));
        }
        Ok(out)
    }

    fn load_from(stored: &'storage mut Self::StoredType) -> Self {
        stored
            .iter_mut()
            .map(|(k, v)| (std::mem::take(k), T::load_from(v)))
            .collect()
    }
}

#[cfg(feature = "metadata")]
impl<'a, 'b: 'a, 'c: 'b, T: NiceArgConverter, S> NiceArgConverter for HashMap<String, T, S>
where
    HashMap<String, T, S>: ArgTypeInfo<'a, 'b, 'c>,
{
    fn register_kt_arg_converter(ctx: &mut KtMetadataContext) -> KtArgConverter {
        let t = T::register_kt_arg_converter(ctx);
        KtArgConverter {
            nice_type: format!("Map<String, {}>", t.nice_type),
            ffi_type: "Array<*>".into(),
            ffi_field_type_erased: ffi_field_type_erased::<Self>(),
            converter_function: format!(
                "stringMapArgConverter<{}, {}>({{ {}(it) }})",
                t.ffi_type, t.nice_type, t.converter_function
            ),
        }
    }
}

/// Converts to an array of alternating keys and values.
///
/// This minimizes allocations compared to, say, an array of pairs.
impl<'a, T: ResultTypeInfo<'a>, S> ResultTypeInfo<'a> for HashMap<String, T, S> {
    type ResultType = JavaArrayStar<'a>;

    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        const CONTEXT: &str = "HashMap<String, T>::convert_into()";
        let arr = JObjectArray::<JObject>::new(env, self.len() * 2, JObject::null())
            .check_exceptions(env, CONTEXT)?;
        for (i, (k, v)) in self.into_iter().enumerate() {
            let v = v.convert_into(env)?;
            let v = box_primitive_if_needed(env, v.into())?.auto();
            JString::from_str(env, k)
                .map(|k| k.auto())
                .and_then(|k| arr.set_element(env, i * 2, k))
                .and_then(|()| arr.set_element(env, i * 2 + 1, v))
                .check_exceptions(env, CONTEXT)?;
        }
        Ok(JavaArrayStar(arr))
    }
}
#[cfg(feature = "metadata")]
impl<T: NiceResultConverter, S> NiceResultConverter for HashMap<String, T, S> {
    fn register_kt_result_converter(ctx: &mut KtMetadataContext) -> KtReturnConverter {
        let t = T::register_kt_result_converter(ctx);
        KtReturnConverter {
            nice_type: format!("Map<String, {}>", t.nice_type),
            ffi_type: "Array<*>".into(),
            converter_function: format!(
                "stringMapReturnConverter<{}, {}>({{ {}(it) }})",
                t.ffi_type, t.nice_type, t.converter_function
            ),
        }
    }
}

/// Converts to an array of alternating keys and values.
///
/// This minimizes allocations compared to, say, an array of pairs.
impl<'a, T: ResultTypeInfo<'a>> ResultTypeInfo<'a> for ReceiptLevelHashMap<T> {
    type ResultType = JavaArrayStar<'a>;

    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        const CONTEXT: &str = "ReceiptLevelHashMap<T>::convert_into()";
        let arr = JObjectArray::<JObject>::new(env, self.len() * 2, JObject::null())
            .check_exceptions(env, CONTEXT)?;
        for (i, (k, v)) in self.into_iter().enumerate() {
            // Preserve all bits of a receipt level.
            let k = k as jlong;
            let k = box_primitive_if_needed(env, k.into())?.auto();
            let v = v.convert_into(env)?;
            let v = box_primitive_if_needed(env, v.into())?.auto();
            arr.set_element(env, i * 2, k)
                .and_then(|()| arr.set_element(env, i * 2 + 1, v))
                .check_exceptions(env, CONTEXT)?;
        }
        Ok(JavaArrayStar(arr))
    }
}
#[cfg(feature = "metadata")]
impl<T: NiceResultConverter> NiceResultConverter for ReceiptLevelHashMap<T> {
    fn register_kt_result_converter(ctx: &mut KtMetadataContext) -> KtReturnConverter {
        let t = T::register_kt_result_converter(ctx);
        KtReturnConverter {
            nice_type: format!("Map<Long, {}>", t.nice_type),
            ffi_type: "Array<*>".into(),
            converter_function: format!(
                "longMapReturnConverter<{}, {}>({{ {}(it) }})",
                t.ffi_type, t.nice_type, t.converter_function
            ),
        }
    }
}

impl<
    'storage,
    'param: 'storage,
    'context: 'param,
    A: ArgTypeInfo<'storage, 'param, 'context>,
    B: ArgTypeInfo<'storage, 'param, 'context>,
> ArgTypeInfo<'storage, 'param, 'context> for (A, B)
where
    A::ArgType: Into<JObject<'param>>,
    B::ArgType: Into<JObject<'param>>,
{
    type ArgType = JavaArrayStar<'context>;
    type StoredType = (A::StoredType, B::StoredType);

    fn borrow(
        env: &mut jni::Env<'context>,
        foreign: &Self::ArgType,
    ) -> Result<Self::StoredType, BridgeLayerError> {
        let (a, b) = foreign
            .0
            .get_element(env, 0)
            .and_then(|a| foreign.0.get_element(env, 1).map(|b| (a, b)))
            .check_exceptions(env, "(A, B)::borrow()")?;
        let a = A::ArgType::try_convert(env, a.into()).check_exceptions(env, "(A, B)::borrow()")?;
        let b = B::ArgType::try_convert(env, b.into()).check_exceptions(env, "(A, B)::borrow()")?;
        let a = A::borrow(env, &a.auto())?;
        let b = B::borrow(env, &b.auto())?;
        Ok((a, b))
    }

    fn load_from(stored: &'storage mut Self::StoredType) -> Self {
        (A::load_from(&mut stored.0), B::load_from(&mut stored.1))
    }
}
#[cfg(feature = "metadata")]
impl<'a, 'b: 'a, 'c: 'b, A: NiceArgConverter, B: NiceArgConverter> NiceArgConverter for (A, B)
where
    (A, B): ArgTypeInfo<'a, 'b, 'c>,
{
    fn register_kt_arg_converter(ctx: &mut KtMetadataContext) -> KtArgConverter {
        let a = A::register_kt_arg_converter(ctx);
        let b = B::register_kt_arg_converter(ctx);
        KtArgConverter {
            nice_type: format!("Pair<{}, {}>", a.nice_type, b.nice_type),
            ffi_type: "Array<*>".into(),
            ffi_field_type_erased: ffi_field_type_erased::<Self>(),
            converter_function: format!(
                "argPairConverter<{}, {}, {}, {}>({{ {}(it) }}, {{ {}(it) }})",
                a.ffi_type,
                b.ffi_type,
                a.nice_type,
                b.nice_type,
                a.converter_function,
                b.converter_function
            ),
        }
    }
}

impl<'a, A: ResultTypeInfo<'a>, B: ResultTypeInfo<'a>> ResultTypeInfo<'a> for (A, B) {
    type ResultType = JavaPair<'a, A::ResultType, B::ResultType>;
    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        let a = self.0.convert_into(env)?;
        let a = box_primitive_if_needed(env, a.into())?;
        let b = self.1.convert_into(env)?;
        let b = box_primitive_if_needed(env, b.into())?;
        Ok(new_instance(
            env,
            ClassName("kotlin.Pair"),
            jni_args!((a => java.lang.Object, b => java.lang.Object) -> void),
        )?
        .into())
    }
}
#[cfg(feature = "metadata")]
impl<A: NiceResultConverter, B: NiceResultConverter> NiceResultConverter for (A, B) {
    fn register_kt_result_converter(ctx: &mut KtMetadataContext) -> KtReturnConverter {
        let a = A::register_kt_result_converter(ctx);
        let b = B::register_kt_result_converter(ctx);
        KtReturnConverter {
            nice_type: format!("Pair<{}, {}>", a.nice_type, b.nice_type),
            ffi_type: format!("Pair<{}, {}>", a.ffi_type, b.ffi_type),
            converter_function: format!(
                "mapPair<{}, {}, {}, {}>({{ {}(it) }}, {{ {}(it) }})",
                a.ffi_type,
                b.ffi_type,
                a.nice_type,
                b.nice_type,
                a.converter_function,
                b.converter_function
            ),
        }
    }
}

impl<'a, A: CallbackResultTypeInfo<'a>, B: CallbackResultTypeInfo<'a>> CallbackResultTypeInfo<'a>
    for (A, B)
where
    A::ResultType: From<JObject<'a>>,
    B::ResultType: From<JObject<'a>>,
{
    type ResultType = JavaPair<'a, A::ResultType, B::ResultType>;
    const JNI_RESULT_SIGNATURE: Option<FieldSignature<'static>> = Some(jni_sig!(kotlin.Pair));
    fn convert_from_callback(
        env: &mut jni::Env<'a>,
        foreign: Self::ResultType,
    ) -> Result<Self, BridgeLayerError> {
        let first = call_method_checked(
            env,
            &foreign.pair_object,
            "getFirst",
            jni_args!(() -> java.lang.Object),
        )?;
        let second = call_method_checked(
            env,
            &foreign.pair_object,
            "getSecond",
            jni_args!(() -> java.lang.Object),
        )?;
        Ok((
            A::convert_from_callback(env, first.into())?,
            B::convert_from_callback(env, second.into())?,
        ))
    }
}

impl<'a, A: ResultTypeInfo<'a>, B: ResultTypeInfo<'a>> ResultTypeInfo<'a> for Option<(A, B)> {
    type ResultType = Nullable<JavaPair<'a, A::ResultType, B::ResultType>>;
    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        let Some(value) = self else {
            return Ok(Default::default());
        };
        value.convert_into(env).map(Nullable)
    }
}

impl<'a, A: ResultTypeInfo<'a>, B: ResultTypeInfo<'a>> ResultTypeInfo<'a> for Vec<(A, B)> {
    type ResultType = JObjectArray<'a>;
    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        let element_class = find_class(env, ClassName("kotlin.Pair"))
            .check_exceptions(env, "Vec<(A, B)>::convert_into")?;
        make_object_array(env, element_class, self)
    }
}

/// Implements the nice converters for `ServiceId` and its narrower forms, which all cross the
/// bridge as Service-Id-FixedWidthBinary. `$kt` is the Kotlin class the app sees.
macro_rules! nice_service_id_arg_converter {
    ($typ:ty, $kt:expr) => {
        #[cfg(feature = "metadata")]
        impl NiceArgConverter for $typ {
            fn register_kt_arg_converter(_ctx: &mut KtMetadataContext) -> KtArgConverter {
                KtArgConverter {
                    nice_type: $kt.into(),
                    ffi_type: "ByteArray".to_string(),
                    ffi_field_type_erased: ffi_field_type_erased::<Self>(),
                    converter_function: format!("({}::toServiceIdFixedWidthBinary)", $kt),
                }
            }
        }
    };
}
macro_rules! nice_service_id_result_converter {
    ($typ:ty, $kt:expr) => {
        #[cfg(feature = "metadata")]
        impl NiceResultConverter for $typ {
            fn register_kt_result_converter(_ctx: &mut KtMetadataContext) -> KtReturnConverter {
                KtReturnConverter {
                    nice_type: $kt.into(),
                    ffi_type: "ByteArray".to_string(),
                    converter_function: format!("{}.parseFromFixedWidthBinary", $kt),
                }
            }
        }
    };
}

impl<'a> ResultTypeInfo<'a> for ServiceId {
    type ResultType = JByteArray<'a>;
    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        env.byte_array_from_slice(&self.service_id_fixed_width_binary())
            .check_exceptions(env, "ServiceId::convert_into")
    }
}
nice_service_id_result_converter!(ServiceId, "org.signal.libsignal.protocol.ServiceId");

impl<'a> ResultTypeInfo<'a> for Aci {
    type ResultType = JByteArray<'a>;
    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        ServiceId::from(self).convert_into(env)
    }
}
nice_service_id_result_converter!(Aci, "org.signal.libsignal.protocol.ServiceId.Aci");

impl<'a> ResultTypeInfo<'a> for Pni {
    type ResultType = JByteArray<'a>;
    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        ServiceId::from(self).convert_into(env)
    }
}
nice_service_id_result_converter!(Pni, "org.signal.libsignal.protocol.ServiceId.Pni");

impl_result_type_info_for_option!(Aci);
impl_result_type_info_for_option!(Pni);

impl<'a, T> SimpleArgTypeInfo<'a> for Serialized<T>
where
    T: FixedLengthBincodeSerializable
        + for<'x> serde::Deserialize<'x>
        + partial_default::PartialDefault,
{
    type ArgType = JByteArray<'a>;

    fn convert_from(
        env: &mut jni::Env<'a>,
        foreign: &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        // Ideally we would deserialize directly to &T::Array. However, trying to require that
        // T::Array: ArgTypeInfo is pretty much impossible with the lifetimes SimpleArgTypeInfo
        // provides; we'd have to drop back to ArgTypeInfo for Serialized<T>.
        let mut borrowed_array = <&[u8]>::borrow(env, foreign)?;
        let bytes = <&[u8]>::load_from(&mut borrowed_array);
        assert_eq!(
            bytes.len(),
            T::Array::LEN,
            "{} should have been validated on creation",
            std::any::type_name::<T>()
        );
        let result: T = zkgroup::deserialize(bytes).unwrap_or_else(|_| {
            panic!(
                "{} should have been validated on creation",
                std::any::type_name::<T>()
            )
        });
        Ok(Serialized::from(result))
    }
}

#[cfg(feature = "metadata")]
impl<T> NiceArgConverter for Serialized<T>
where
    T: FixedLengthBincodeSerializable,
    for<'a> Serialized<T>: SimpleArgTypeInfo<'a>,
{
    fn register_kt_arg_converter(_ctx: &mut KtMetadataContext) -> KtArgConverter {
        assert!(
            !T::JNI_CLASS.is_empty(),
            "need to specify JNI_CLASS for {} to use it with nice bridging",
            std::any::type_name::<T>()
        );
        KtArgConverter {
            nice_type: T::JNI_CLASS.to_owned(),
            ffi_type: "ByteArray".to_owned(),
            ffi_field_type_erased: ffi_field_type_erased::<Self>(),
            converter_function:
                "(org.signal.libsignal.zkgroup.internal.ByteArray::getInternalContentsForJNI)"
                    .to_owned(),
        }
    }
}

impl<'a> SimpleArgTypeInfo<'a> for ObjectHandle {
    type ArgType = ObjectHandle;

    fn convert_from(
        _env: &mut jni::Env<'a>,
        foreign: &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        Ok(*foreign)
    }
}

impl<'a, T, P, const LABEL: u128> SimpleArgTypeInfo<'a> for AsType<T, P, LABEL>
where
    P: SimpleArgTypeInfo<'a> + TryInto<T, Error: Display>,
{
    type ArgType = P::ArgType;

    fn convert_from(
        env: &mut jni::Env<'a>,
        foreign: &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        let p = P::convert_from(env, foreign)?;
        p.try_into()
            .map_err(|e| {
                BridgeLayerError::bad_argument(format!(
                    "invalid {} {}: {e}",
                    std::any::type_name::<T>(),
                    DisplayIntLabel(LABEL),
                ))
            })
            .map(AsType::from)
    }
}

// Note that we do *not* have a blanket NiceArgConverter impl for AsType;
// the nice form of each type is going to be different.
#[cfg(feature = "metadata")]
impl<const LABEL: u128> NiceArgConverter for AsType<ServiceIdKind, u8, LABEL> {
    fn register_kt_arg_converter(_ctx: &mut KtMetadataContext) -> KtArgConverter {
        KtArgConverter {
            nice_type: "org.signal.libsignal.protocol.ServiceId.Kind".to_owned(),
            ffi_type: "Int".to_owned(),
            ffi_field_type_erased: ffi_field_type_erased::<Self>(),
            converter_function: "(org.signal.libsignal.protocol.ServiceId.Kind::ordinal)"
                .to_owned(),
        }
    }
}

#[cfg(feature = "metadata")]
impl<const LABEL: u128> NiceArgConverter
    for AsType<libsignal_provisioning::ProvisioningType, u8, LABEL>
{
    fn register_kt_arg_converter(_ctx: &mut KtMetadataContext) -> KtArgConverter {
        KtArgConverter {
            nice_type: "org.signal.libsignal.provisioning.ProvisioningType".to_owned(),
            ffi_type: "Int".to_owned(),
            ffi_field_type_erased: ffi_field_type_erased::<Self>(),
            converter_function: "(org.signal.libsignal.provisioning.ProvisioningType::ordinal)"
                .to_owned(),
        }
    }
}

impl<'a, T, P, const LABEL: u128> ResultTypeInfo<'a> for AsType<T, P, LABEL>
where
    P: TryFrom<T, Error: Display> + ResultTypeInfo<'a>,
{
    type ResultType = P::ResultType;
    const JNI_SIGNATURE: Option<FieldSignature<'static>> = P::JNI_SIGNATURE;
    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        P::try_from(self.into_inner())
            .unwrap_or_else(|e| {
                // If we get here, libsignal is at fault for trying to use 'P' to pass values of type 'T'.
                panic!(
                    "unable to convert {} {} to {}: {e}",
                    std::any::type_name::<T>(),
                    DisplayIntLabel(LABEL),
                    std::any::type_name::<P>(),
                )
            })
            .convert_into(env)
    }
}

// Note that we do *not* have a blanket NiceResultConverter impl for AsType;
// the nice form of each type is going to be different.
#[cfg(feature = "metadata")]
impl<const LABEL: u128> NiceResultConverter for AsType<u32, i32, LABEL> {
    fn register_kt_result_converter(_ctx: &mut KtMetadataContext) -> KtReturnConverter {
        KtReturnConverter {
            nice_type: "Int".into(),
            ffi_type: "Int".into(),
            converter_function: "identity".to_string(),
        }
    }
}
#[cfg(feature = "metadata")]
impl<const LABEL: u128> NiceResultConverter for AsType<u64, i64, LABEL> {
    fn register_kt_result_converter(_ctx: &mut KtMetadataContext) -> KtReturnConverter {
        KtReturnConverter {
            nice_type: "Long".into(),
            ffi_type: "Long".into(),
            converter_function: "identity".to_string(),
        }
    }
}

impl<'a> SimpleArgTypeInfo<'a> for ServiceId {
    type ArgType = JByteArray<'a>;
    fn convert_from(env: &mut jni::Env, foreign: &Self::ArgType) -> Result<Self, BridgeLayerError> {
        env.convert_byte_array(foreign)
            .ok()
            .and_then(|vec| vec.try_into().ok())
            .as_ref()
            .and_then(Self::parse_from_service_id_fixed_width_binary)
            .ok_or_else(|| {
                BridgeLayerError::bad_argument("invalid Service-Id-FixedWidthBinary".to_string())
            })
    }
}
nice_service_id_arg_converter!(ServiceId, "org.signal.libsignal.protocol.ServiceId");

impl<'a> SimpleArgTypeInfo<'a> for Aci {
    type ArgType = JByteArray<'a>;
    fn convert_from(
        env: &mut jni::Env<'a>,
        foreign: &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        ServiceId::convert_from(env, foreign)?
            .try_into()
            .map_err(|_| BridgeLayerError::bad_argument("not an ACI".to_string()))
    }
}
nice_service_id_arg_converter!(Aci, "org.signal.libsignal.protocol.ServiceId.Aci");

impl<'a> SimpleArgTypeInfo<'a> for Pni {
    type ArgType = JByteArray<'a>;
    fn convert_from(
        env: &mut jni::Env<'a>,
        foreign: &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        ServiceId::convert_from(env, foreign)?
            .try_into()
            .map_err(|_| BridgeLayerError::bad_argument("not a PNI".to_string()))
    }
}

impl<'a> SimpleArgTypeInfo<'a> for bool {
    type ArgType = jboolean;
    fn convert_from(
        _: &mut jni::Env<'a>,
        foreign: &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        Ok(*foreign)
    }
}

impl<'a> SimpleArgTypeInfo<'a> for libsignal_net_chat::api::registration::CreateSession {
    type ArgType = JObject<'a>;

    fn convert_from(
        env: &mut jni::Env<'a>,
        foreign: &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        check_jobject_type(
            env,
            foreign,
            ClassName("org.signal.libsignal.net.RegistrationService$CreateSession"),
        )?;

        let fields = try_scoped(|| {
            let number = env
                .get_field(foreign, jni_str!("number"), jni_sig!(java.lang.String))?
                .l()?;
            let number = Auto::new(JString::cast_local(env, number)?);
            let push_token = env
                .get_field(
                    foreign,
                    jni_str!("fcmPushToken"),
                    jni_sig!(java.lang.String),
                )?
                .l()?;
            let push_token = Auto::new(JString::cast_local(env, push_token)?);
            let mcc = Auto::new(
                env.get_field(foreign, jni_str!("mcc"), jni_sig!(java.lang.String))?
                    .l()?,
            );
            let mnc = Auto::new(
                env.get_field(foreign, jni_str!("mnc"), jni_sig!(java.lang.String))?
                    .l()?,
            );
            let number = number.try_to_string(env)?;

            let mut from_nullable_string =
                |obj: Auto<'_, JObject<'_>>| -> jni::errors::Result<Option<String>> {
                    (!obj.is_null())
                        .then(|| {
                            JString::cast_local(env, obj.unwrap())?
                                .auto()
                                .try_to_string(env)
                        })
                        .transpose()
                };
            Ok((
                number,
                push_token,
                from_nullable_string(mcc)?,
                from_nullable_string(mnc)?,
            ))
        })
        .check_exceptions(env, "CreateSession::convert_from")?;
        let (number, push_token, mcc, mnc) = fields;

        let push_token = SimpleArgTypeInfo::convert_from(env, &*push_token)?;

        Ok(Self {
            number,
            push_token,
            mcc,
            mnc,
        })
    }
}

impl<'a> SimpleArgTypeInfo<'a> for RegistrationPushToken {
    type ArgType = JString<'a>;
    fn convert_from(
        env: &mut jni::Env<'a>,
        foreign: &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        // Java push tokens are always FCM.
        Ok(Self::Fcm {
            push_token: String::convert_from(env, foreign)?,
        })
    }
}

impl<'a> SimpleArgTypeInfo<'a> for Option<RegistrationPushToken> {
    type ArgType = JString<'a>;
    fn convert_from(
        env: &mut jni::Env<'a>,
        foreign: &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        if foreign.is_null() {
            Ok(None)
        } else {
            RegistrationPushToken::convert_from(env, foreign).map(Some)
        }
    }
}

impl<'a> SimpleArgTypeInfo<'a> for crate::net::registration::SignedPublicPreKey {
    type ArgType = JavaSignedPublicPreKey<'a>;
    fn convert_from(
        env: &mut jni::Env<'a>,
        JavaSignedPublicPreKey(obj): &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        check_jobject_type(
            env,
            obj,
            ClassName("org.signal.libsignal.protocol.SignedPublicPreKey"),
        )?;

        let values = try_scoped(|| {
            let key_id = env.get_field(obj, jni_str!("id"), jni_sig!(int))?.i()?;

            let public_key = env
                .get_field(
                    obj,
                    jni_str!("publicKey"),
                    jni_sig!(org.signal.libsignal.protocol.SerializablePublicKey),
                )?
                .l()?;

            let signature = env
                .get_field(obj, jni_str!("signature"), jni_sig!([byte]))?
                .l()?;
            let signature = env.cast_local::<JByteArray>(signature)?;

            Ok((key_id, public_key, signature))
        })
        .check_exceptions(env, "SignedPreKeyBody::convert_from")?;

        let (key_id, public_key, signature) = values;

        let key_id = key_id.try_into().map_err(|_| {
            BridgeLayerError::integer_overflow("id field is out of bounds".to_owned())
        })?;

        let public_key = {
            None.or_else(|| {
                map_native_handle_if_matching_jobject(
                    env,
                    &public_key,
                    ClassName("org.signal.libsignal.protocol.ecc.ECPublicKey"),
                    PublicKey::serialize,
                )
                .transpose()
            })
            .or_else(|| {
                map_native_handle_if_matching_jobject(
                    env,
                    &public_key,
                    ClassName("org.signal.libsignal.protocol.kem.KEMPublicKey"),
                    kem::PublicKey::serialize,
                )
                .transpose()
            })
            .unwrap_or_else(|| {
                Err(BridgeLayerError::bad_argument(
                    "publicKey type is not supported".to_owned(),
                ))
            })?
        };
        let signature = <Box<[u8]>>::convert_from(env, &signature)?;

        Ok(Self {
            key_id,
            public_key,
            signature,
        })
    }
}

/// For testing purposes
impl<'a> SimpleArgTypeInfo<'a> for ::jni::JavaVM {
    type ArgType = JObject<'a>;

    fn convert_from(
        env: &mut jni::Env<'a>,
        _placeholder_parameter: &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        env.get_java_vm()
            .check_exceptions(env, "JavaVM::convert_from")
    }
}

impl<'a, T> ResultTypeInfo<'a> for Serialized<T>
where
    T: FixedLengthBincodeSerializable + serde::Serialize,
{
    type ResultType = JByteArray<'a>;

    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        let result = zkgroup::serialize(self.deref());
        result.convert_into(env)
    }
}
#[cfg(feature = "metadata")]
impl<T> NiceResultConverter for Serialized<T>
where
    T: FixedLengthBincodeSerializable,
{
    fn register_kt_result_converter(_ctx: &mut KtMetadataContext) -> KtReturnConverter {
        assert!(
            !T::JNI_CLASS.is_empty(),
            "need to specify JNI_CLASS for {} to use it with nice bridging",
            std::any::type_name::<T>()
        );
        KtReturnConverter {
            nice_type: T::JNI_CLASS.to_owned(),
            ffi_type: "ByteArray".to_owned(),
            converter_function: T::JNI_CLASS.to_owned(),
        }
    }
}

impl<'a> ResultTypeInfo<'a> for libsignal_net::cdsi::LookupResponse {
    type ResultType = JObject<'a>;

    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        let Self {
            records,
            debug_permits_used,
        } = self;

        let entries_hashmap =
            new_instance(env, ClassName("java.util.HashMap"), jni_args!(() -> void))?;
        let entries_jmap = JMap::cast_local(env, entries_hashmap)
            .check_exceptions(env, "LookupResponse::convert_into")?;

        const ENTRY_CLASS: ClassName =
            ClassName("org.signal.libsignal.net.CdsiLookupResponse$Entry");
        let entry_class =
            find_class(env, ENTRY_CLASS).check_exceptions(env, "LookupResponse::convert_into")?;

        for entry in records {
            let LookupResponseEntry { aci, e164, pni } = entry;
            let aci = Auto::new(
                aci.map(|aci| aci.convert_into(env))
                    .transpose()?
                    .unwrap_or_default(),
            );
            let pni = Auto::new(
                pni.map(|pni| pni.convert_into(env))
                    .transpose()?
                    .unwrap_or_default(),
            );
            let e164 = Auto::new(JObject::from(new_jstring_from_owned_utf8(
                env,
                e164.to_string(),
            )?));

            let entry = Auto::new(
                new_object(
                    env,
                    &entry_class,
                    jni_args!( (aci => [byte], pni => [byte]) -> void),
                )
                .check_exceptions(env, "LookupResponse::convert_into")?,
            );

            entries_jmap
                .put(env, &e164, &entry)
                .check_exceptions(env, "put")?;
        }

        new_instance(
            env,
            ClassName("org.signal.libsignal.net.CdsiLookupResponse"),
            jni_args!((entries_jmap => java.util.Map, debug_permits_used => int) -> void),
        )
    }
}

impl<'a> ResultTypeInfo<'a> for libsignal_net::chat::Response {
    type ResultType = JObject<'a>;

    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        let Self {
            status,
            message,
            body,
            headers,
        } = self;

        // body
        let body = body.as_deref().unwrap_or(&[]);
        let body_arr = env
            .byte_array_from_slice(body)
            .check_exceptions(env, "Response::convert_into")?;

        // message
        let message_local = new_jstring_from_owned_utf8(env, message.unwrap_or_default())?;

        // headers
        let headers_map = new_instance(env, ClassName("java.util.HashMap"), jni_args!(() -> void))?;
        let headers_jmap =
            JMap::cast_local(env, headers_map).check_exceptions(env, "Response::convert_into")?;
        for (name, value) in headers.iter() {
            let name_str = env
                .new_string(name.as_str())
                .check_exceptions(env, "Response::convert_into")?;
            let value_str = env
                .new_string(value.to_str().expect("valid header value"))
                .check_exceptions(env, "Response::convert_into")?;
            headers_jmap
                .put(env, &name_str, &value_str)
                .check_exceptions(env, "put")?;
        }

        new_instance(
            env,
            ClassName("org.signal.libsignal.net.ChatConnection$Response"),
            jni_args!((
                status.as_u16().into() => int,
                message_local => java.lang.String,
                headers_jmap => java.util.Map,
                body_arr => [byte]
            ) -> void),
        )
    }
}

impl<'a> ResultTypeInfo<'a> for libsignal_net_chat::api::ChallengeOption {
    type ResultType = JObject<'a>;

    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        try_scoped(|| {
            let class = find_class(env, ClassName("org.signal.libsignal.net.ChallengeOption"))?;

            let field_name = match self {
                Self::PushChallenge => jni_str!("PUSH_CHALLENGE"),
                Self::Captcha => jni_str!("CAPTCHA"),
            };
            env.get_static_field(
                class,
                field_name,
                jni_sig!(org.signal.libsignal.net.ChallengeOption),
            )?
            .l()
        })
        .check_exceptions(env, "ChallengeOption::convert_into")
    }
}

impl<'a> SimpleArgTypeInfo<'a> for f32 {
    type ArgType = ::jni::sys::jfloat;

    fn convert_from(
        _env: &mut jni::Env<'a>,
        foreign: &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        Ok(*foreign)
    }
}
nice_identity_arg_converter!(f32, "Float");
impl<'a> SimpleArgTypeInfo<'a> for Option<f32> {
    type ArgType = JavaOptionalFloat<'a>;

    fn convert_from(
        env: &mut jni::Env<'a>,
        JavaOptionalFloat(foreign): &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        if foreign.is_null() {
            return Ok(None);
        }
        Ok(Some(call_method_checked(
            env,
            foreign,
            "floatValue",
            jni_args!(() -> float),
        )?))
    }
}
nice_identity_arg_converter!(Option<f32>, "Float?");

impl<'a> ResultTypeInfo<'a> for Option<f32> {
    type ResultType = JavaOptionalFloat<'a>;
    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        if let Some(x) = self {
            new_instance(
                env,
                ClassName("java.lang.Float"),
                jni_args!((x => float) -> void),
            )
            .map(JavaOptionalFloat)
        } else {
            Ok(Default::default())
        }
    }
}
nice_identity_result_converter!(Option<f32>, "Float?");

impl<'a> ResultTypeInfo<'a> for f32 {
    type ResultType = ::jni::sys::jfloat;

    fn convert_into(self, _env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        Ok(self)
    }
}
nice_identity_result_converter!(f32, "Float");

impl<'a> SimpleArgTypeInfo<'a> for Option<bool> {
    type ArgType = JavaOptionalBoolean<'a>;

    fn convert_from(
        env: &mut jni::Env<'a>,
        JavaOptionalBoolean(foreign): &Self::ArgType,
    ) -> Result<Self, BridgeLayerError> {
        if foreign.is_null() {
            return Ok(None);
        }
        Ok(Some(call_method_checked(
            env,
            foreign,
            "booleanValue",
            jni_args!(() -> bool),
        )?))
    }
}
nice_identity_arg_converter!(Option<bool>, "Boolean?");

impl<'a> ResultTypeInfo<'a> for Option<bool> {
    type ResultType = JavaOptionalBoolean<'a>;
    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        if let Some(x) = self {
            box_primitive_if_needed(env, JValueOwned::from(x)).map(JavaOptionalBoolean)
        } else {
            Ok(Default::default())
        }
    }
}
nice_identity_result_converter!(Option<bool>, "Boolean?");

impl<'a> ResultTypeInfo<'a> for &'_ [libsignal_net_chat::api::ChallengeOption] {
    type ResultType = JObjectArray<'a>;

    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        let element_class = find_class(env, ClassName("org.signal.libsignal.net.ChallengeOption"))
            .check_exceptions(env, "ChallengeOption::convert_into")?;
        make_object_array(env, element_class, self.iter().copied())
    }
}

impl<'a> ResultTypeInfo<'a> for Box<[libsignal_net_chat::api::ChallengeOption]> {
    type ResultType = JObjectArray<'a>;

    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        (&*self).convert_into(env)
    }
}

impl<'a> ResultTypeInfo<'a> for Vec<ServiceId> {
    type ResultType = JObjectArray<'a>;

    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        let element_class = JByteArray::lookup_class(env, &loader_context().unwrap_or_default())
            .and_then(|cls| env.new_local_ref(&*cls))
            .check_exceptions(env, "Vec<ServiceId>::convert_into")?;
        make_object_array(env, element_class, self)
    }
}

impl<'a> ResultTypeInfo<'a> for Vec<Vec<u8>> {
    type ResultType = JavaArrayOfByteArray<'a>;
    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        let element_type = JByteArray::lookup_class(env, &loader_context().unwrap_or_default())
            .check_exceptions(env, "Vec<Vec<u8>>::convert_into()")?;
        make_object_array_mapped(env, &element_type, self, |env, x| {
            Ok(x.convert_into(env)?.into())
        })
        .map(JavaArrayOfByteArray)
    }
}

impl<'a> ResultTypeInfo<'a> for &'_ libsignal_net_chat::api::messages::MismatchedDeviceError {
    type ResultType = JObject<'a>;

    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        let libsignal_net_chat::api::messages::MismatchedDeviceError {
            account,
            missing_devices,
            extra_devices,
            stale_devices,
        } = self;

        fn convert_device_list<'a>(
            env: &mut jni::Env<'a>,
            input: &[DeviceId],
        ) -> Result<JIntArray<'a>, BridgeLayerError> {
            let array = env
                .new_int_array(input.len())
                .check_exceptions(env, "MismatchedDeviceError::convert_into")?;
            let mut elems = unsafe { array.get_elements(env, ReleaseMode::CopyBack) }
                .check_exceptions(env, "MismatchedDeviceError::convert_into")?;

            for (elem, id) in elems.iter_mut().zip(input) {
                *elem = u8::from(*id).into();
            }

            // `elems` borrows from `array`, so we have to drop it before we return.
            drop(elems);
            Ok(array)
        }

        let account_bytes = account.convert_into(env)?;
        let missing_devices = convert_device_list(env, missing_devices)?;
        let extra_devices = convert_device_list(env, extra_devices)?;
        let stale_devices = convert_device_list(env, stale_devices)?;

        new_instance(
            env,
            ClassName("org.signal.libsignal.net.MismatchedDeviceException$Entry"),
            jni_args!((
                account_bytes => [byte],
                missing_devices => [int],
                extra_devices => [int],
                stale_devices => [int]
            ) -> void),
        )
    }
}

impl<'a> ResultTypeInfo<'a> for &'_ [libsignal_net_chat::api::messages::MismatchedDeviceError] {
    type ResultType = JObjectArray<'a>;

    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        let element_class = find_class(
            env,
            ClassName("org.signal.libsignal.net.MismatchedDeviceException$Entry"),
        )
        .check_exceptions(env, "MismatchedDeviceError::convert_into")?;
        make_object_array(env, element_class, self)
    }
}

impl<'a> ResultTypeInfo<'a> for libsignal_net_chat::api::registration::RegisterResponseBadge {
    type ResultType = JObject<'a>;

    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        const CLASS_NAME: ClassName<'_> =
            ClassName("org.signal.libsignal.net.RegisterAccountResponse$BadgeEntitlement");
        let class = find_class(env, CLASS_NAME)
            .check_exceptions(env, "RegisterResponseBadge::convert_into")?;

        let Self {
            id,
            visible,
            expiration,
        } = self;

        let expiration_seconds = expiration.as_secs().convert_into(env)?;
        let id = new_jstring_from_owned_utf8(env, id)?;
        new_object(
            env,
            class,
            jni_args!((
                    id => java.lang.String,
                    visible => boolean,
                    expiration_seconds => long
                ) -> void),
        )
        .check_exceptions(env, "RegisterResponseBadge::convert_into")
    }
}

impl<'a, T: FixedLengthBincodeSerializable + serde::Serialize> ResultTypeInfo<'a>
    for Vec<Serialized<T>>
{
    type ResultType = JObjectArray<'a>;

    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        let element_class = find_class(env, ClassName("java.lang.Object"))
            .check_exceptions(env, "Vec<Serialized<T>>::convert_into")?;
        make_object_array(env, element_class, self)
    }
}

impl<'a> ResultTypeInfo<'a>
    for Box<[libsignal_net_chat::api::registration::RegisterResponseBadge]>
{
    type ResultType = JObjectArray<'a>;

    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        let element_class = find_class(
            env,
            ClassName("org.signal.libsignal.net.RegisterAccountResponse$BadgeEntitlement"),
        )
        .check_exceptions(env, "RegisterResponseBadge::convert_into")?;
        make_object_array(env, element_class, self)
    }
}

impl<'a> ResultTypeInfo<'a>
    for libsignal_net_chat::api::registration::CheckSvr2CredentialsResponse
{
    type ResultType = JMap<'a>;
    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        const RESULT_CLASS_NAME: &str =
            "org.signal.libsignal.net.RegistrationService$Svr2CredentialsResult";
        let jobj = new_instance(env, ClassName("java.util.HashMap"), jni_args!(() -> void))?;
        let (jmap, response_class) = try_scoped(|| {
            Ok((
                JMap::cast_local(env, jobj)?,
                find_class(env, ClassName(RESULT_CLASS_NAME))?,
            ))
        })
        .check_exceptions(env, "CheckSvr2CredentialsResponse::convert_into")?;

        let Self { matches } = self;
        for (k, v) in matches {
            let k = k.convert_into(env)?;
            let name = match v {
                libsignal_net_chat::api::registration::Svr2CredentialsResult::Match => {
                    jni_str!("MATCH")
                }
                libsignal_net_chat::api::registration::Svr2CredentialsResult::NoMatch => {
                    jni_str!("NO_MATCH")
                }
                libsignal_net_chat::api::registration::Svr2CredentialsResult::Invalid => {
                    jni_str!("INVALID")
                }
            };
            let v = env
                .get_static_field(
                    &response_class,
                    name,
                    jni_sig!(org.signal.libsignal.net.RegistrationService::Svr2CredentialsResult),
                )
                .and_then(|v| v.l())
                .check_exceptions(env, "Svr2CredentialsResult")?;
            jmap.put(env, &k, &v).check_exceptions(env, "put")?;
        }
        Ok(jmap)
    }
}

impl<'a, T: JniError + Send + 'static> ResultTypeInfo<'a> for crate::support::BridgedError<T> {
    type ResultType = JThrowable<'a>;
    const JNI_SIGNATURE: Option<FieldSignature<'static>> = Some(jni_sig!(java.lang.Throwable));

    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        Some(self).convert_into(env).map(|Nullable(value)| value)
    }
}
#[cfg(feature = "metadata")]
impl<T> NiceResultConverter for crate::support::BridgedError<T> {
    fn register_kt_result_converter(_ctx: &mut KtMetadataContext) -> KtReturnConverter {
        KtReturnConverter {
            nice_type: "Throwable".to_string(),
            ffi_type: "Throwable".to_string(),
            converter_function: "identity".to_string(),
        }
    }
}

impl<'a, T: JniError + Send + 'static> ResultTypeInfo<'a>
    for Option<crate::support::BridgedError<T>>
{
    type ResultType = Nullable<JThrowable<'a>>;
    const JNI_SIGNATURE: Option<FieldSignature<'static>> = Some(jni_sig!(java.lang.Throwable));

    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        match self {
            None => Ok(Nullable(JThrowable::null())),
            Some(crate::support::BridgedError(e)) => {
                SignalJniError::from(e).to_throwable(env).map(Nullable)
            }
        }
    }
}

impl<'a, T: JniError + Send + 'static> ResultTypeInfo<'a>
    for Option<BulkPolledStreamTerminationReason<T>>
{
    type ResultType = Nullable<JObject<'a>>;
    const JNI_SIGNATURE: Option<FieldSignature<'static>> = Some(jni_sig!(java.lang.Object));

    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        match self {
            Some(BulkPolledStreamTerminationReason::Error(e)) => crate::support::BridgedError(e)
                .convert_into(env)
                .map(JObject::from)
                .map(Nullable),
            Some(BulkPolledStreamTerminationReason::Finished) => {
                find_class(env, ClassName("kotlin.Unit"))
                    .and_then(|unit_class| {
                        env.get_static_field(
                            unit_class,
                            jni_str!("INSTANCE"),
                            jni_sig!(kotlin.Unit),
                        )
                    })
                    .and_then(JValueOwned::into_object)
                    .map(Nullable)
                    .check_exceptions(env, "kotlin.Unit")
            }
            None => Ok(Nullable(JObject::null())),
        }
    }
}
#[cfg(feature = "metadata")]
impl<T> NiceResultConverter for Option<BulkPolledStreamTerminationReason<T>> {
    fn register_kt_result_converter(_ctx: &mut KtMetadataContext) -> KtReturnConverter {
        // Kotlin doesn't have a union type `(Unit | Throwable)`; we'll leave it to consumers to
        // deal with.
        KtReturnConverter {
            nice_type: "Any?".to_string(),
            ffi_type: "Object?".to_string(),
            converter_function: "identity".to_string(),
        }
    }
}

// This constant isn't available from libc on windows.
const MAP_FAILED: *mut std::ffi::c_void = !0 as *mut std::ffi::c_void;
#[cfg(not(windows))]
#[test]
fn test_map_failed_matches() {
    assert_eq!(libc::MAP_FAILED, MAP_FAILED);
}

/// A low-level three-state enum: 0 (fingerprint matched), `MAP_FAILED` (account not found), or a
/// valid pointer (new key).
///
/// `MAP_FAILED` was chosen because it's an existing C pointer sentinel value, even though it won't
/// be aligned to match `PublicKey`. This is fine as long as we don't try to load from it
/// (which wouldn't work anyway) or convert it to a reference.
impl<'a> ResultTypeInfo<'a> for libsignal_net_chat::grpc::keys::IdentityKeyOutcome {
    type ResultType = i64;
    const JNI_SIGNATURE: Option<FieldSignature<'static>> = Some(jni_sig!(long));

    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        match self {
            Self::NewKey(key) => key.convert_into(env).map(|handle| handle.0),
            Self::AccountNotFound => Ok(MAP_FAILED
                .addr()
                .cast_signed()
                .try_into()
                .expect("i64 > isize")),
            Self::Matched => Ok(0),
        }
    }
}
#[cfg(feature = "metadata")]
impl NiceResultConverter for libsignal_net_chat::grpc::keys::IdentityKeyOutcome {
    fn register_kt_result_converter(_ctx: &mut KtMetadataContext) -> KtReturnConverter {
        KtReturnConverter {
            // Kotlin doesn't have a union type `(Unit | IdentityKey)`; we'll leave it to consumers
            // to deal with.
            nice_type: "Any?".to_string(),
            ffi_type: "Long".to_string(),
            converter_function: "(org.signal.libsignal.net.CheckIdentityKeysOutcome::caseFromFfi)"
                .to_string(),
        }
    }
}

impl<'a> ResultTypeInfo<'a> for PreKeysResponse {
    type ResultType = JObject<'a>;

    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        let Nullable(unidentified_access_key_fingerprint) =
            self.unidentified_access_key_fingerprint.convert_into(env)?;
        let unrestricted_unidentified_access = self.unrestricted_unidentified_access;
        let ik = self.identity_key.into_public_key().convert_into(env)?;
        let ik = new_instance(
            env,
            ClassName("org.signal.libsignal.protocol.ecc.ECPublicKey"),
            jni_args!((
                ik.0 => long
            ) -> void),
        )?;
        let element_class = find_class(
            env,
            ClassName("org.signal.libsignal.protocol.state.PreKeyBundle"),
        )
        .check_exceptions(env, "PreKeysResponse::convert_into")?;
        let pre_key_bundles =
            make_object_array_mapped(env, &element_class, self.pre_key_bundles, |env, bundle| {
                let handle = bundle.convert_into(env)?;
                new_object(
                    env,
                    &element_class,
                    jni_args!((
                        handle.0 => long
                    ) -> void),
                )
                .check_exceptions(env, "PreKeysResponse::convert_into")
            })?;
        new_instance(
            env,
            ClassName("org.signal.libsignal.net.PreKeysResponse"),
            jni_args!((
                ik => org.signal.libsignal.protocol.ecc.ECPublicKey,
                pre_key_bundles => [org.signal.libsignal.protocol.state.PreKeyBundle],
                unidentified_access_key_fingerprint => [byte],
                unrestricted_unidentified_access => boolean,
            ) -> void),
        )
    }
}
#[cfg(feature = "metadata")]
impl NiceResultConverter for PreKeysResponse {
    fn register_kt_result_converter(_ctx: &mut KtMetadataContext) -> KtReturnConverter {
        KtReturnConverter {
            nice_type: "org.signal.libsignal.net.PreKeysResponse".to_owned(),
            ffi_type: "Object".to_owned(),
            converter_function: "downcastFromObject<org.signal.libsignal.net.PreKeysResponse>"
                .to_owned(),
        }
    }
}

/// Converts each element of `it` to a Java object by invoking `map(env, item)`, storing the result
/// in an array.
pub fn make_object_array_mapped<'a, It, Map>(
    env: &mut jni::Env<'a>,
    element_type: &JClass<'a>,
    it: It,
    mut map: Map,
) -> Result<JObjectArray<'a>, BridgeLayerError>
where
    It: IntoIterator<IntoIter: ExactSizeIterator>,
    Map: FnMut(&mut jni::Env<'a>, It::Item) -> Result<JObject<'a>, BridgeLayerError>,
{
    let it = it.into_iter();
    let len = it.len();
    let array = env
        .new_object_array(
            len.try_into().map_err(|_| {
                // This is not *really* the correct error, it will produce an
                // IllegalArgumentException even though we're making a result. But also we shouldn't
                // in practice try to return arrays of 2 billion objects.
                BridgeLayerError::integer_overflow(format!("{len}_usize to i32"))
            })?,
            element_type,
            JavaObject::null(),
        )
        .check_exceptions(env, "make_object_array")?;

    for (index, next) in it.enumerate() {
        let value = Auto::new(map(env, next)?);
        array
            .set_element(env, index, value)
            .check_exceptions(env, "make_object_array")?
    }

    Ok(array)
}

/// Converts each element of `it` to a Java object, storing the result in an array.
fn make_object_array<'a, It>(
    env: &mut jni::Env<'a>,
    element_type: JClass<'a>,
    it: It,
) -> Result<JObjectArray<'a>, BridgeLayerError>
where
    It: IntoIterator<
            Item: ResultTypeInfo<'a, ResultType: Into<JObject<'a>>>,
            IntoIter: ExactSizeIterator,
        >,
{
    make_object_array_mapped(env, &element_type, it, |env, x| {
        Ok(x.convert_into(env)?.into())
    })
}

impl<'a, T: ResultTypeInfo<'a>> ResultTypeInfo<'a> for BridgeVec<T> {
    type ResultType = JavaArrayStar<'a>;

    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        // TODO: in the future, use a fully correct array type
        let element_class = JObject::lookup_class(env, &loader_context().unwrap_or_default())
            .check_exceptions(env, "BridgeVec::convert_into")?;
        make_object_array_mapped(env, &element_class, self.0, |env, value| {
            let value = value.convert_into(env)?;
            box_primitive_if_needed(env, value.into())
        })
        .map(JavaArrayStar)
    }
}
#[cfg(feature = "metadata")]
impl<T: NiceResultConverter> NiceResultConverter for BridgeVec<T> {
    fn register_kt_result_converter(ctx: &mut KtMetadataContext) -> KtReturnConverter {
        let t = T::register_kt_result_converter(ctx);
        KtReturnConverter {
            nice_type: format!("List<{}>", t.nice_type),
            ffi_type: "Array<*>".to_string(),
            converter_function: format!(
                "mapBridgeVecReturn<{}, {}>({{ {}(it) }})",
                t.ffi_type, t.nice_type, t.converter_function
            ),
        }
    }
}

impl<'a> ResultTypeInfo<'a> for Box<[String]> {
    type ResultType = JObjectArray<'a>;
    const JNI_SIGNATURE: Option<FieldSignature<'static>> = Some(jni_sig!([java.lang.String]));
    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        let element_class = find_class(env, ClassName("java.lang.String"))
            .check_exceptions(env, "Box<[String]>::convert_into")?;
        make_object_array(env, element_class, self)
    }
}

impl<'a> ResultTypeInfo<'a> for Box<[Vec<u8>]> {
    type ResultType = JavaArrayOfByteArray<'a>;
    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        let element_class = JByteArray::lookup_class(env, &loader_context().unwrap_or_default())
            .and_then(|cls| env.new_local_ref(&*cls))
            .check_exceptions(env, "Vec<ServiceId>::convert_into")?;
        make_object_array(env, element_class, self).map(JavaArrayOfByteArray)
    }
}

impl<'a> ResultTypeInfo<'a> for MessageBackupValidationOutcome {
    type ResultType = JObject<'a>;

    fn convert_into(self, env: &mut jni::Env<'a>) -> Result<Self::ResultType, BridgeLayerError> {
        let Self {
            error_message,
            found_unknown_fields,
        } = self;

        let element_class = find_class(env, ClassName("java.lang.String"))
            .check_exceptions(env, "MessageBackupValidationOutcome::convert_into")?;
        let unknown_fields = make_object_array(
            env,
            element_class,
            found_unknown_fields.into_iter().map(|f| f.to_string()),
        )?;
        let Nullable(error_message) = error_message.convert_into(env)?;

        new_instance(
            env,
            ClassName("kotlin.Pair"),
            jni_args!((error_message => java.lang.Object, unknown_fields => java.lang.Object) -> void),
        )
    }
}

/// Implementation of [`bridge_as_handle`](crate::support::bridge_as_handle) for JNI.
#[macro_export]
macro_rules! jni_bridge_as_handle {
    ( $typ:ty as false $(, $($_:tt)*)? ) => {};
    ( $typ:ty as $jni_name:ident $(, jni_class=$jni_class:expr)? ) => {
        impl $crate::jni::BridgeHandle for $typ {
            const TYPE_TAG: u8 = $crate::jni::hash_location_for_type_tag(file!(), line!());
        }

        // Unfortunately we have to implement these explicitly because
        // `impl ArgTypeInfo for &T where T: BridgeHandle`
        // conflicts (theoretically) with
        // `impl ArgTypeInfo for T where T: SimpleArgTypeInfo`
        impl<'storage, 'param: 'storage, 'context: 'param>
            $crate::jni::ArgTypeInfo<'storage, 'param, 'context> for &'storage $typ
        {
            type ArgType = $crate::jni::ObjectHandle;
            type StoredType = ::std::sync::Arc<$typ>;

            fn borrow(
                _env: &mut ::jni::Env<'context>,
                foreign: &Self::ArgType,
            ) -> ::std::result::Result<Self::StoredType, $crate::jni::BridgeLayerError> {
                let addr =
                    unsafe { <$typ as $crate::jni::BridgeHandle>::native_handle_cast(foreign.0)? };
                let owned = unsafe {
                    <$typ as $crate::jni::BridgeHandle>::from_raw_without_consuming(addr)
                };
                Ok(owned)
            }

            fn load_from(stored: &'storage mut Self::StoredType) -> Self {
                &*stored
            }
        }

        impl<'storage, 'param: 'storage, 'context: 'param>
            $crate::jni::ArgTypeInfo<'storage, 'param, 'context> for &'storage mut $typ
        {
            type ArgType = $crate::jni::ObjectHandle;
            type StoredType = ::std::sync::Arc<$typ>;

            fn borrow(
                _env: &mut ::jni::Env<'context>,
                foreign: &Self::ArgType,
            ) -> ::std::result::Result<Self::StoredType, $crate::jni::BridgeLayerError> {
                let addr =
                    unsafe { <$typ as $crate::jni::BridgeHandle>::native_handle_cast(foreign.0)? };
                let owned = unsafe {
                    <$typ as $crate::jni::BridgeHandle>::from_raw_without_consuming(addr)
                };
                // This isn't perfect; the way we have things set up won't catch *later* uses of
                // this object from Java while the modification is in progress. We'd have to use a
                // proper Mutex/RwLock for that. But it's better than the nothing we had before.
                assert_eq!(
                    Self::StoredType::strong_count(&owned),
                    2, // one covered by `owned`, one outstanding from `encode_as_handle`
                    "modifying a {} while in use elsewhere",
                    ::std::any::type_name::<$typ>()
                );
                Ok(owned)
            }

            fn load_from(stored: &'storage mut Self::StoredType) -> Self {
                // This is a manual version of the unstable Arc::get_mut_unchecked.
                // https://github.com/rust-lang/rust/issues/63292
                // We can't use get_mut because we *have* cloned a second Arc.
                unsafe {
                    Self::StoredType::as_ptr(stored)
                        .cast_mut()
                        .as_mut()
                        .expect("cannot be null")
                }
            }
        }
        $(
            impl $crate::jni::BridgeHandleWrapperClass for $typ {
                const WRAPPER_CLASS: &str = $jni_class;
            }

            #[cfg(feature = "metadata")]
            impl $crate::jni::NiceResultConverter for $typ {
                fn register_kt_result_converter(
                    _ctx: &mut $crate::jni::KtMetadataContext
                ) -> $crate::jni::KtReturnConverter {
                    $crate::jni::KtReturnConverter {
                        nice_type: $jni_class.to_owned(),
                        ffi_type: "ObjectHandle".to_owned(),
                        converter_function: $jni_class.to_owned(),
                    }
                }
            }
        )?
    };
    ( $typ:ty $(, jni_class = $jni_class:expr)? ) => {
        // `paste!` turns the type back into an identifier.
        // We can't specify an identifier here because the main `bridge_as_handle!` accepts any type
        // and just passes it down.
        ::paste::paste! {
            $crate::jni_bridge_as_handle!($typ as $typ$(, jni_class=$jni_class)?);
        }
    };
}

#[macro_export]
macro_rules! jni_bridge_handle_fns {
    ( $typ:ty as false $(, $($_:tt)*)? ) => {};
    ( $typ:ty as $jni_name:ident ) => {
        $crate::jni_bridge_handle_destroy!($typ as $jni_name);
    };
    ( $typ:ty ) => {
        // `paste!` turns the type back into an identifier.
        // We can't specify an identifier here because the main `bridge_handle_fns!` accepts any type
        // and just passes it down.
        ::paste::paste! {
            $crate::jni_bridge_handle_fns!($typ as $typ);
        }
    };
}

impl SimpleArgTypeInfo<'_> for i32 {
    type ArgType = Self;
    fn convert_from(_env: &mut jni::Env, foreign: &Self) -> Result<Self, BridgeLayerError> {
        Ok(*foreign)
    }
}
impl ResultTypeInfo<'_> for i32 {
    type ResultType = Self;
    fn convert_into(self, _env: &mut jni::Env) -> Result<Self, BridgeLayerError> {
        Ok(self)
    }
}
nice_identity_result_converter!(i32, "Int");
nice_identity_arg_converter!(i32, "Int");

impl SimpleArgTypeInfo<'_> for i64 {
    type ArgType = Self;
    fn convert_from(_env: &mut jni::Env, foreign: &Self) -> Result<Self, BridgeLayerError> {
        Ok(*foreign)
    }
}
impl ResultTypeInfo<'_> for i64 {
    type ResultType = Self;
    fn convert_into(self, _env: &mut jni::Env) -> Result<Self, BridgeLayerError> {
        Ok(self)
    }
}
nice_identity_result_converter!(i64, "Long");
nice_identity_arg_converter!(i64, "Long");

impl_result_type_info_for_option!(BridgeWebAuthnAuthenticationParameters);
impl_result_type_info_for_option!(crate::net::chat::remote_derives::TaggedBadges);
impl_result_type_info_for_option!(AvatarUploadCredential);
impl_result_type_info_for_option!(crate::net::chat::remote_derives::BackupEntitlement);
impl_result_type_info_for_option!(ProfileKeyVersion);
impl_result_type_info_for_option!(crate::net::chat::remote_derives::FetchedProfile);

macro_rules! simple_arg_type_option {
    ($ty:ty) => {
        impl<'a> SimpleArgTypeInfo<'a> for Option<$ty> {
            type ArgType = Nullable<<$ty as SimpleArgTypeInfo<'a>>::ArgType>;
            fn convert_from(
                env: &mut jni::Env<'a>,
                Nullable(foreign): &Self::ArgType,
            ) -> Result<Self, BridgeLayerError> {
                if foreign.is_null() {
                    Ok(None)
                } else {
                    SimpleArgTypeInfo::convert_from(env, foreign).map(Some)
                }
            }
        }
        #[cfg(feature = "metadata")]
        impl NiceArgConverter for Option<$ty> {
            fn register_kt_arg_converter(ctx: &mut KtMetadataContext) -> KtArgConverter {
                let inner = <$ty as NiceArgConverter>::register_kt_arg_converter(ctx);
                KtArgConverter {
                    nice_type: format!("{}?", inner.nice_type),
                    ffi_type: format!("{}?", inner.ffi_type),
                    ffi_field_type_erased: ffi_field_type_erased::<Self>(),
                    converter_function: format!(
                        "({{ optionArg: {}? -> optionArg?.let<{}, {}> {{ {}(it) }} }})",
                        inner.nice_type, inner.nice_type, inner.ffi_type, inner.converter_function
                    ),
                }
            }
        }
    };
}
simple_arg_type_option!(ProfileKeyVersion);

#[cfg(feature = "metadata")]
impl NiceResultConverter for Option<SenderCertificate> {
    fn register_kt_result_converter(ctx: &mut KtMetadataContext) -> KtReturnConverter {
        let non_optional = SenderCertificate::register_kt_result_converter(ctx);
        KtReturnConverter {
            nice_type: format!("{}?", non_optional.nice_type),
            // A null handle is 0, not a null reference.
            converter_function: format!(
                "({{ handle: {} -> if (handle == 0L) null else {}(handle) }})",
                non_optional.ffi_type, non_optional.converter_function
            ),
            ffi_type: non_optional.ffi_type,
        }
    }
}

#[cfg(feature = "metadata")]
impl<T, U> NiceResultConverter for Option<T>
where
    Self: ResultTypeInfo<'static, ResultType = Nullable<U>>,
    T: NiceResultConverter,
    U: IsNullableReference,
{
    fn register_kt_result_converter(ctx: &mut KtMetadataContext) -> KtReturnConverter {
        let non_optional = T::register_kt_result_converter(ctx);
        KtReturnConverter {
            nice_type: format!("{}?", non_optional.nice_type),
            ffi_type: format!("{}?", non_optional.ffi_type),
            converter_function: format!(
                "({{ x: {}? -> x?.let {{ {}(it) }} }})",
                non_optional.ffi_type, non_optional.converter_function
            ),
        }
    }
}
