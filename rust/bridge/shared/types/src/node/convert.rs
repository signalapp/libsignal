//
// Copyright 2021-2022 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

use std::cell::RefCell;
use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::fmt::Display;
use std::hash::{BuildHasher, Hasher};
use std::num::ParseIntError;
use std::ops::{Deref, DerefMut, RangeInclusive};
use std::slice;

use itertools::Itertools as _;
use libsignal_account_keys::{AccountEntropyPool, InvalidAccountEntropyPool};
use libsignal_net_chat::api::UploadForm;
use libsignal_net_chat::grpc::keys::{DeviceSpecifier, PreKeysResponse};
use libsignal_net_chat::stream_util::BulkPolledStreamTerminationReason;
use neon::types::JsBigInt;
use paste::paste;
use zkgroup::ZkGroupDeserializationFailure;
use zkgroup::groups::GroupSendFullToken;
use zkgroup::profiles::ProfileKeyVersion;

use super::*;
use crate::crypto::RandomNumberGenerator;
use crate::io::{InputStream, SyncInputStream};
use crate::message_backup::MessageBackupValidationOutcome;
use crate::net::chat::{
    ChatListener, NodeChatListener, NodeProvisioningListener, ProvisioningListener,
    ReceiptLevelHashMap,
};
use crate::protocol::StrictPreKeyId;
use crate::protocol::storage::{
    NodeBridgeIdentityKeyStore, NodeBridgeKyberPreKeyStore, NodeBridgePreKeyStore,
    NodeBridgeSenderKeyStore, NodeBridgeSessionStore, NodeBridgeSignedPreKeyStore,
};
use crate::support::{
    Array, AsType, BridgeHandleRef, BridgeVec, BridgedCallbacks, DisplayIntLabel,
    FixedLengthBincodeSerializable, Serialized, U31, U53, U63, extend_lifetime,
};

#[cfg(feature = "metadata")]
mod metadata {
    use super::*;
    use crate::metadata::NiceType;
    pub use crate::metadata::node::*;

    pub trait NiceArgConverter {
        fn register_ts_arg_converter(ctx: &mut TsMetadataContext) -> TsArgConverter;
        fn register_ts_nice_type(ctx: &mut TsMetadataContext) -> NiceType {
            Self::register_ts_arg_converter(ctx).nice_type
        }
    }
    pub trait NiceResultConverter {
        fn register_ts_result_converter(ctx: &mut TsMetadataContext) -> TsReturnConverter;
        fn register_ts_nice_type(ctx: &mut TsMetadataContext) -> NiceType {
            Self::register_ts_result_converter(ctx).nice_type
        }
    }

    pub fn make_array_type<'a, T: ResultTypeInfo<'a>>(ctx: &mut TsMetadataContext) -> String {
        format!("Array<{}>", T::register_ts_ffi_type(ctx))
    }
}
#[cfg(feature = "metadata")]
pub use metadata::*;

/// Shorthand to implement `register_ts_ffi_type()`
macro_rules! register_ts_ffi_type {
    ($text:expr) => {
        #[cfg(feature = "metadata")]
        fn register_ts_ffi_type(_: &mut TsMetadataContext) -> String {
            $text.into()
        }
    };
}

macro_rules! nice_identity_arg_converter {
    ($typ:ty) => {
        #[cfg(feature = "metadata")]
        impl NiceArgConverter for $typ {
            fn register_ts_arg_converter(ctx: &mut TsMetadataContext) -> TsArgConverter {
                let ty = <$typ as ArgTypeInfo>::register_ts_ffi_type(ctx);
                TsArgConverter {
                    nice_type: ty.clone(),
                    ffi_type: ty.clone(),
                    converter_function: "identity".into(),
                }
            }
        }
    };
}
macro_rules! nice_identity_result_converter {
    ($(<$($generic:ident $(: $bound:tt)?),+>)? $typ:path) => {
        #[cfg(feature = "metadata")]
        impl $(<$($generic $(: $bound)?),+>)? NiceResultConverter for $typ {
            fn register_ts_result_converter(ctx: &mut TsMetadataContext) -> TsReturnConverter {
                let ty = <$typ as ResultTypeInfo>::register_ts_ffi_type(ctx);
                TsReturnConverter {
                    nice_type: ty.clone(),
                    ffi_type: ty.clone(),
                    converter_function: "identity".into(),
                }
            }
        }
    };
}

/// Converts arguments from their JavaScript form to their Rust form.
///
/// `ArgTypeInfo` has two required methods: `borrow` and `load_from`. The use site looks like this:
///
/// ```no_run
/// # use libsignal_bridge_types::node::*;
/// # use neon::prelude::*;
/// # struct Foo;
/// # impl SimpleArgTypeInfo for Foo {
/// #     type ArgType = JsObject;
/// #     fn convert_from(cx: &mut FunctionContext, _: Handle<JsObject>) -> NeonResult<Self> {
/// #         Ok(Foo)
/// #     }
/// #     #[cfg(feature = "metadata")]
/// #     fn register_ts_ffi_type(ctx: &mut libsignal_bridge_types::metadata::node::TsMetadataContext) -> String {
/// #         unimplemented!()
/// #     }
/// # }
/// # fn test<'a>(cx: &mut FunctionContext<'a>, js_arg: Handle<'a, JsObject>) -> NeonResult<()> {
/// let mut js_arg_borrowed = Foo::borrow(cx, js_arg)?;
/// let rust_arg = Foo::load_from(&mut js_arg_borrowed);
/// #     Ok(())
/// # }
/// ```
///
/// The `'context` lifetime allows for borrowed values to depend on the current JS stack frame;
/// that is, they can be assured that referenced objects will not be GC'd out from under them.
///
/// `ArgTypeInfo` is used to implement the `bridge_fn` macro, but can also be used outside it.
///
/// If the Rust type can be directly loaded from `ArgType` with no local storage needed,
/// implement [`SimpleArgTypeInfo`] instead.
pub trait ArgTypeInfo<'storage, 'context: 'storage>: Sized {
    /// The JavaScript form of the argument (e.g. `JsNumber`).
    type ArgType: neon::types::Value;
    /// Local storage for the argument (ideally borrowed rather than copied).
    type StoredType: 'storage;
    /// "Borrows" the data in `foreign`, usually to establish a local lifetime or owning type.
    fn borrow(
        cx: &mut FunctionContext<'context>,
        foreign: Handle<'context, Self::ArgType>,
    ) -> NeonResult<Self::StoredType>;
    /// Loads the Rust value from the data that's been `stored` by [`borrow()`](Self::borrow()).
    fn load_from(stored: &'storage mut Self::StoredType) -> Self;

    #[cfg(feature = "metadata")]
    /// What TypeScript type represents the values that can be successfully converted by this impl?
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String;
}

/// Converts arguments from their JavaScript form and saves them for use in an `async` function.
///
/// `AsyncArgTypeInfo` works very similarly to `ArgTypeInfo`, but with the added restriction that
/// the stored type is `'static` so that it can be used in an `async` closure. Additionally, the
/// stored type implements `[neon::prelude::Finalize]` so that it can be cleaned up in a JavaScript
/// context. This allows storing persistent references to JavaScript objects.
///
/// Conceptually, the use site for `AsyncArgTypeInfo` looks like this:
///
/// ```no_run
/// # use libsignal_bridge_types::node::*;
/// # use neon::prelude::*;
/// # extern crate signal_neon_futures;
/// # struct Foo;
/// # impl SimpleArgTypeInfo for Foo {
/// #     type ArgType = JsObject;
/// #     fn convert_from(cx: &mut FunctionContext, _: Handle<JsObject>) -> NeonResult<Self> {
/// #         Ok(Foo)
/// #     }
/// #     #[cfg(feature = "metadata")]
/// #     fn register_ts_ffi_type(ctx: &mut libsignal_bridge_types::metadata::node::TsMetadataContext) -> String {
/// #         unimplemented!()
/// #     }
/// # }
/// # fn test<'a>(mut cx: FunctionContext<'a>, js_arg: Handle<'a, JsObject>) -> NeonResult<()> {
/// // DO NOT COPY THIS CODE - DOES NOT HANDLE ERRORS CORRECTLY
/// let mut js_arg_stored = Foo::save_async_arg(&mut cx, js_arg)?;
/// let promise = signal_neon_futures::promise(&mut cx, async move {
///     let rust_arg = Foo::load_async_arg(&mut js_arg_stored);
///     // ...
///     signal_neon_futures::settle_promise(|cx| {
///         js_arg_stored.finalize(cx);
///         // ...
///         # Ok(cx.undefined())
///     })
/// })?;
/// #     Ok(())
/// # }
/// ```
///
/// The full implementation generated by `bridge_fn` will correctly finalize local storage when
/// there are errors as well. It is not recommended to use `AsyncArgTypeInfo` manually.
///
/// If the Rust type can be directly loaded from `ArgType` with no extra local storage needed,
/// implement [`SimpleArgTypeInfo`] instead.
pub trait AsyncArgTypeInfo<'storage>: Sized {
    /// The JavaScript form of the argument (e.g. `JsNumber`).
    type ArgType: neon::types::Value;
    /// Local storage for the argument that can outlive the current JavaScript context.
    type StoredType: 'static + Finalize;
    /// Saves the data in `foreign` so that it can be used in an `async` context.
    fn save_async_arg<'context>(
        cx: &mut FunctionContext<'context>,
        foreign: Handle<'context, Self::ArgType>,
    ) -> NeonResult<Self::StoredType>;
    /// Loads the Rust value from the data that's been `stored` by
    /// [`save_async_arg()`](Self::save_async_arg()).
    fn load_async_arg(stored: &'storage mut Self::StoredType) -> Self;
    #[cfg(feature = "metadata")]
    /// What TypeScript type represents the values that can be successfully converted by this impl?
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String;
}

/// A simpler interface for [`ArgTypeInfo`] and [`AsyncArgTypeInfo`] for when no separate local
/// storage is needed.
///
/// This trait is easier to use when writing Neon functions manually:
///
/// ```no_run
/// # use libsignal_bridge_types::node::*;
/// # use neon::prelude::*;
/// # struct Foo;
/// impl SimpleArgTypeInfo for Foo {
///     type ArgType = JsObject;
///     fn convert_from(cx: &mut FunctionContext, _: Handle<JsObject>) -> NeonResult<Self> {
///         // ...
///         # Ok(Foo)
///     }
///     // You can also use register_ts_ffi_type!() to simplify this declaration.
///     #[cfg(feature = "metadata")]
///     fn register_ts_ffi_type(ctx: &mut libsignal_bridge_types::metadata::node::TsMetadataContext) -> String {
///         "FooTypescriptType".into()
///     }
/// }
///
/// # fn test<'a>(mut cx: FunctionContext<'a>, js_arg: Handle<'a, JsObject>) -> NeonResult<()> {
/// let rust_arg = Foo::convert_from(&mut cx, js_arg)?;
/// #     Ok(())
/// # }
/// ```
///
/// However, some types do need the full flexibility of `ArgTypeInfo` or `AsyncArgTypeInfo`.
pub trait SimpleArgTypeInfo: Sized + 'static {
    /// The JavaScript form of the argument (e.g. `JsNumber`).
    type ArgType: neon::types::Value;
    /// Converts the data in `foreign` to the Rust type.
    fn convert_from<'a>(
        cx: &mut FunctionContext<'a>,
        foreign: Handle<'a, Self::ArgType>,
    ) -> NeonResult<Self>;
    #[cfg(feature = "metadata")]
    /// What TypeScript type represents the values that can be successfully converted by this impl?
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String;
}

impl<'a, T> ArgTypeInfo<'a, 'a> for T
where
    T: SimpleArgTypeInfo,
{
    type ArgType = T::ArgType;
    type StoredType = Option<Self>;
    fn borrow(
        cx: &mut FunctionContext<'a>,
        foreign: Handle<'a, Self::ArgType>,
    ) -> NeonResult<Self::StoredType> {
        Ok(Some(Self::convert_from(cx, foreign)?))
    }
    fn load_from(stored: &'a mut Self::StoredType) -> Self {
        stored.take().expect("should only be loaded once")
    }
    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        <T as SimpleArgTypeInfo>::register_ts_ffi_type(ctx)
    }
}

impl<'storage, T> AsyncArgTypeInfo<'storage> for T
where
    T: SimpleArgTypeInfo,
{
    type ArgType = T::ArgType;
    type StoredType = DefaultFinalize<Option<Self>>;
    fn save_async_arg<'context>(
        cx: &mut FunctionContext<'context>,
        foreign: Handle<'context, Self::ArgType>,
    ) -> NeonResult<Self::StoredType> {
        Ok(DefaultFinalize(Some(Self::convert_from(cx, foreign)?)))
    }
    fn load_async_arg(stored: &'storage mut Self::StoredType) -> Self {
        stored.0.take().expect("should only be loaded once")
    }
    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        <T as SimpleArgTypeInfo>::register_ts_ffi_type(ctx)
    }
}

/// A variation of [`ArgTypeInfo`] for callback results.
///
/// All [`SimpleArgTypeInfo`] implementations are reusable for this, but the general [`ArgTypeInfo`]
/// allows borrowing from the foreign value and a callback result can't do that.
pub trait CallbackResultTypeInfo: Sized {
    /// The JavaScript form of the argument (e.g. `JsNumber`).
    type ResultType: neon::types::Value;
    /// Converts the data in `foreign` to the Rust type.
    fn convert_from_callback<'a>(
        cx: &mut FunctionContext<'a>,
        foreign: Handle<'a, Self::ResultType>,
    ) -> NeonResult<Self>;
    #[cfg(feature = "metadata")]
    /// What TypeScript type represents the values that can be successfully converted by this impl?
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String;
}

impl<T: SimpleArgTypeInfo> CallbackResultTypeInfo for T {
    type ResultType = T::ArgType;

    fn convert_from_callback<'a>(
        cx: &mut FunctionContext<'a>,
        foreign: Handle<'a, Self::ResultType>,
    ) -> NeonResult<Self> {
        Self::convert_from(cx, foreign)
    }
    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        <T as SimpleArgTypeInfo>::register_ts_ffi_type(ctx)
    }
}

impl<T: CallbackResultTypeInfo> CallbackResultTypeInfo for Option<T> {
    type ResultType = JsValue;

    fn convert_from_callback<'a>(
        cx: &mut FunctionContext<'a>,
        foreign: Handle<'a, Self::ResultType>,
    ) -> NeonResult<Self> {
        if foreign.downcast::<JsNull, _>(cx).is_ok() {
            return Ok(None);
        }
        let non_optional_value = foreign.downcast_or_throw::<T::ResultType, _>(cx)?;
        T::convert_from_callback(cx, non_optional_value).map(Some)
    }
    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        format!("({} | null)", T::register_ts_ffi_type(ctx))
    }
}

// Implement AsyncArgTypeInfo for a slice of SessionRecords outside of
// the node_bridge_as_handle macro since we don't want to use async for
// the HsmEnclave module.
// FIXME: This is necessarily a cloning API.
// We should try to avoid cloning data when possible.
impl<'a> AsyncArgTypeInfo<'a> for &'a [SessionRecord] {
    type ArgType = JsArray;
    type StoredType = DefaultFinalize<Vec<SessionRecord>>;
    fn save_async_arg(
        cx: &mut FunctionContext,
        array: Handle<Self::ArgType>,
    ) -> NeonResult<Self::StoredType> {
        let len = array.len(cx);
        let result = (0..len)
            .map(|i| {
                let wrapper: Handle<JsObject> = array.get(cx, i)?;
                let value_box: Handle<DefaultJsBox<std::cell::RefCell<SessionRecord>>> =
                    wrapper.get(cx, NATIVE_HANDLE_PROPERTY)?;
                let cell: &std::cell::RefCell<_> = &***value_box;
                let result = cell.borrow().clone();
                Ok(result)
            })
            .collect::<NeonResult<_>>()?;
        Ok(DefaultFinalize(result))
    }
    fn load_async_arg(stored: &'a mut Self::StoredType) -> Self {
        &stored.0
    }
    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        format!("Array<{}>", <&SessionRecord>::register_ts_ffi_type(ctx))
    }
}

/// Converts result values from their Rust form to their JavaScript form.
///
/// `ResultTypeInfo` is used to implement the `bridge_fn` macro, but can also be used outside it.
/// `ResultTypeInfo` is also used for callback arguments in the `bridge_callback` macro.
///
/// ```no_run
/// # use libsignal_bridge_types::node::*;
/// # use neon::prelude::*;
/// # struct Foo;
/// # impl<'a> ResultTypeInfo<'a> for Foo {
/// #     type ResultType = JsNumber;
/// #     fn convert_into(self, _cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
/// #         unimplemented!()
/// #     }
/// #     #[cfg(feature = "metadata")]
/// #     fn register_ts_ffi_type(ctx: &mut libsignal_bridge_types::metadata::node::TsMetadataContext) -> String {
/// #         unimplemented!()
/// #     }
/// # }
/// # fn test(mut cx: FunctionContext) -> NeonResult<()> {
/// #     let rust_result = Foo;
/// let js_result = rust_result.convert_into(&mut cx)?;
/// #     Ok(())
/// # }
/// ```
pub trait ResultTypeInfo<'a>: Sized {
    /// The JavaScript form of the result (e.g. `JsNumber`).
    type ResultType: neon::types::Value;
    /// Converts the data in `self` to the JavaScript type, similar to `try_into()`.
    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType>;
    #[cfg(feature = "metadata")]
    /// What TypeScript type represents this return type?
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String;
}

/// Returns `true` if `value` represents an integer within the given range.
fn can_convert_js_number_to_int(value: f64, valid_range: RangeInclusive<f64>) -> bool {
    value.is_finite() && value.fract() == 0.0 && valid_range.contains(&value)
}

// 2**53 - 1, the maximum "safe" integer representable in an f64.
// https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Number/MAX_SAFE_INTEGER
pub(super) const MAX_SAFE_JS_INTEGER: f64 = 9007199254740991.0;
pub(super) const MIN_SAFE_JS_INTEGER: f64 = -9007199254740991.0;

/// Converts non-negative numbers up to [`Number.MAX_SAFE_INTEGER`][].
///
/// [`Number.MAX_SAFE_INTEGER`]: https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Number/MAX_SAFE_INTEGER
impl SimpleArgTypeInfo for crate::protocol::Timestamp {
    type ArgType = JsNumber;
    fn convert_from(cx: &mut FunctionContext, foreign: Handle<Self::ArgType>) -> NeonResult<Self> {
        let value = foreign.value(cx);
        if !can_convert_js_number_to_int(value, 0.0..=MAX_SAFE_JS_INTEGER) {
            return cx.throw_range_error(format!("cannot convert {value} to Timestamp (u64)"));
        }
        #[expect(clippy::cast_possible_truncation)]
        Ok(Self::from_epoch_millis(value as u64))
    }
    register_ts_ffi_type!("Timestamp");
}
nice_identity_arg_converter!(crate::protocol::Timestamp);

impl SimpleArgTypeInfo for RandomNumberGenerator {
    type ArgType = JsNumber;
    fn convert_from(cx: &mut FunctionContext, foreign: Handle<Self::ArgType>) -> NeonResult<Self> {
        let value = foreign.value(cx);
        if !can_convert_js_number_to_int(value, MIN_SAFE_JS_INTEGER..=MAX_SAFE_JS_INTEGER) {
            return cx.throw_range_error(format!("cannot convert {value} to RNG seed (u64)"));
        }
        #[expect(clippy::cast_possible_truncation)]
        Ok(Self::from(value as i64))
    }
    register_ts_ffi_type!("RandomNumberGenerator");
}
#[cfg(feature = "metadata")]
impl NiceArgConverter for RandomNumberGenerator {
    fn register_ts_arg_converter(_ctx: &mut TsMetadataContext) -> TsArgConverter {
        TsArgConverter {
            nice_type: "(Rng | undefined)".to_string(),
            ffi_type: "RandomNumberGenerator".to_string(),
            converter_function: "(__rng) => __rng?.__deterministicRngSeedForTesting ?? -1"
                .to_string(),
        }
    }
}

/// Converts non-negative numbers up to [`Number.MAX_SAFE_INTEGER`][].
///
/// [`Number.MAX_SAFE_INTEGER`]: https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Number/MAX_SAFE_INTEGER
impl SimpleArgTypeInfo for crate::zkgroup::Timestamp {
    type ArgType = JsNumber;
    fn convert_from(cx: &mut FunctionContext, foreign: Handle<Self::ArgType>) -> NeonResult<Self> {
        let value = foreign.value(cx);
        if !can_convert_js_number_to_int(value, 0.0..=MAX_SAFE_JS_INTEGER) {
            return cx.throw_range_error(format!("cannot convert {value} to Timestamp (u64)"));
        }
        #[expect(clippy::cast_possible_truncation)]
        Ok(Self::from_epoch_seconds(value as u64))
    }
    register_ts_ffi_type!("Timestamp");
}

impl SimpleArgTypeInfo for u64 {
    type ArgType = JsBigInt;
    fn convert_from(cx: &mut FunctionContext, foreign: Handle<Self::ArgType>) -> NeonResult<Self> {
        foreign
            .to_u64(cx)
            .or_else(|_| cx.throw_range_error("value out of range for Rust u64"))
    }
    register_ts_ffi_type!("bigint");
}
nice_identity_arg_converter!(u64);

impl SimpleArgTypeInfo for i64 {
    type ArgType = JsBigInt;
    fn convert_from(cx: &mut FunctionContext, foreign: Handle<Self::ArgType>) -> NeonResult<Self> {
        foreign
            .to_i64(cx)
            .or_else(|_| cx.throw_range_error("value out of range for Rust i64"))
    }
    register_ts_ffi_type!("bigint");
}
nice_identity_arg_converter!(i64);

impl SimpleArgTypeInfo for f64 {
    type ArgType = JsNumber;
    fn convert_from(cx: &mut FunctionContext, foreign: Handle<Self::ArgType>) -> NeonResult<Self> {
        Ok(foreign.value(cx))
    }
    register_ts_ffi_type!("number");
}

impl SimpleArgTypeInfo for String {
    type ArgType = JsString;
    fn convert_from(cx: &mut FunctionContext, foreign: Handle<Self::ArgType>) -> NeonResult<Self> {
        Ok(foreign.value(cx))
    }
    register_ts_ffi_type!("string");
}
nice_identity_arg_converter!(String);

impl SimpleArgTypeInfo for uuid::Uuid {
    type ArgType = JsUint8Array;
    fn convert_from(cx: &mut FunctionContext, foreign: Handle<Self::ArgType>) -> NeonResult<Self> {
        uuid::Uuid::from_slice(foreign.as_slice(cx))
            .or_else(|_| cx.throw_type_error("UUIDs have 16 bytes"))
    }
    register_ts_ffi_type!("Uuid");
}
#[cfg(feature = "metadata")]
impl NiceArgConverter for uuid::Uuid {
    fn register_ts_arg_converter(_ctx: &mut TsMetadataContext) -> TsArgConverter {
        TsArgConverter {
            nice_type: "uuid.Uuid".to_string(),
            ffi_type: "Bytes".to_string(),
            converter_function: "uuid.parse".to_string(),
        }
    }
}

/// Implements the nice converters for `ServiceId` and its narrower forms, which all cross the
/// bridge as Service-Id-FixedWidthBinary. `$ts` is the TypeScript class the app sees, and
/// `$arg_converter` the hand-written function in NiceConverters.ts that unwraps it.
macro_rules! nice_service_id_arg_converter {
    ($typ:ty, $ts:expr, $arg_converter:expr) => {
        #[cfg(feature = "metadata")]
        impl NiceArgConverter for $typ {
            fn register_ts_arg_converter(ctx: &mut TsMetadataContext) -> TsArgConverter {
                TsArgConverter {
                    nice_type: $ts.into(),
                    ffi_type: <$typ as ArgTypeInfo>::register_ts_ffi_type(ctx),
                    converter_function: $arg_converter.into(),
                }
            }
        }
    };
}
macro_rules! nice_service_id_result_converter {
    ($typ:ty, $ts:expr) => {
        #[cfg(feature = "metadata")]
        impl NiceResultConverter for $typ {
            fn register_ts_result_converter(ctx: &mut TsMetadataContext) -> TsReturnConverter {
                TsReturnConverter {
                    nice_type: $ts.into(),
                    ffi_type: <$typ as ResultTypeInfo>::register_ts_ffi_type(ctx),
                    // Wrapped in a closure rather than passed as a bare method reference,
                    // because the method relies on `this` and may be handed to e.g. `liftNull`.
                    converter_function: format!(
                        "((__bytes: Bytes) => {}.parseFromServiceIdFixedWidthBinary(__bytes))",
                        $ts
                    ),
                }
            }
        }
    };
}

impl SimpleArgTypeInfo for libsignal_protocol::ServiceId {
    type ArgType = JsUint8Array;
    fn convert_from(cx: &mut FunctionContext, foreign: Handle<Self::ArgType>) -> NeonResult<Self> {
        foreign
            .as_slice(cx)
            .try_into()
            .ok()
            .and_then(Self::parse_from_service_id_fixed_width_binary)
            .ok_or_else(|| {
                cx.throw_type_error::<_, ()>("invalid Service-Id-FixedWidthBinary")
                    .expect_err("throw_type_error always produces Err")
            })
    }
    register_ts_ffi_type!("Bytes");
}
nice_service_id_arg_converter!(ServiceId, "ServiceId", "serviceIdArgConverter");

impl SimpleArgTypeInfo for libsignal_protocol::Aci {
    type ArgType = JsUint8Array;
    fn convert_from<'a>(
        cx: &mut FunctionContext<'a>,
        foreign: Handle<'a, Self::ArgType>,
    ) -> NeonResult<Self> {
        libsignal_protocol::ServiceId::convert_from(cx, foreign)?
            .try_into()
            .or_else(|_| cx.throw_type_error("not an ACI"))
    }
    register_ts_ffi_type!("Bytes");
}
nice_service_id_arg_converter!(Aci, "Aci", "serviceIdArgConverter");

impl SimpleArgTypeInfo for libsignal_protocol::Pni {
    type ArgType = JsUint8Array;
    fn convert_from<'a>(
        cx: &mut FunctionContext<'a>,
        foreign: Handle<'a, Self::ArgType>,
    ) -> NeonResult<Self> {
        libsignal_protocol::ServiceId::convert_from(cx, foreign)?
            .try_into()
            .or_else(|_| cx.throw_type_error("not a PNI"))
    }
    register_ts_ffi_type!("Bytes");
}

impl SimpleArgTypeInfo for libsignal_core::E164 {
    type ArgType = <String as SimpleArgTypeInfo>::ArgType;
    fn convert_from<'a>(
        cx: &mut FunctionContext<'a>,
        e164: Handle<'a, Self::ArgType>,
    ) -> NeonResult<Self> {
        let e164 = String::convert_from(cx, e164)?;
        e164.parse()
            .or_else(|_: ParseIntError| cx.throw_type_error("not an E164"))
    }
    register_ts_ffi_type!("string");
}

impl CallbackResultTypeInfo for PublicKey {
    type ResultType = DefaultJsBox<JsBoxContentsFor<PublicKey>>;

    fn convert_from_callback(
        _cx: &mut FunctionContext,
        foreign: Handle<Self::ResultType>,
    ) -> NeonResult<Self> {
        Ok(foreign.as_inner().0)
    }
    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        <Self as ResultTypeInfo>::register_ts_ffi_type(ctx)
    }
}

impl CallbackResultTypeInfo for PrivateKey {
    type ResultType = DefaultJsBox<JsBoxContentsFor<PrivateKey>>;

    fn convert_from_callback(
        _cx: &mut FunctionContext,
        foreign: Handle<Self::ResultType>,
    ) -> NeonResult<Self> {
        Ok(foreign.as_inner().0)
    }
    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        <Self as ResultTypeInfo>::register_ts_ffi_type(ctx)
    }
}
impl<const LEN: usize> SimpleArgTypeInfo for [u8; LEN] {
    type ArgType = JsUint8Array;
    fn convert_from(cx: &mut FunctionContext, foreign: Handle<Self::ArgType>) -> NeonResult<Self> {
        foreign.as_slice(cx).try_into().ok().ok_or_else(|| {
            cx.throw_type_error::<_, ()>(&format!("Expected {LEN} bytes"))
                .expect_err("throw_type_error always produces Err")
        })
    }
    register_ts_ffi_type!("Bytes");
}
#[cfg(feature = "metadata")]
impl<const LEN: usize> NiceArgConverter for [u8; LEN] {
    fn register_ts_arg_converter(_ctx: &mut TsMetadataContext) -> TsArgConverter {
        TsArgConverter {
            nice_type: "Bytes".to_string(),
            ffi_type: "Bytes".to_string(),
            converter_function: "identity".to_string(),
        }
    }
}

impl SimpleArgTypeInfo for DeviceSpecifier {
    type ArgType = JsNumber;

    fn convert_from(cx: &mut FunctionContext, foreign: Handle<Self::ArgType>) -> NeonResult<Self> {
        let foreign_float = foreign.value(cx);
        #[allow(clippy::cast_possible_truncation)]
        let foreign = foreign_float as i32;
        if foreign as f64 != foreign_float {
            return cx.throw_range_error("DeviceSpecifier value wasn't an i32");
        }
        if foreign == -1 {
            Ok(Self::AllDevices)
        } else {
            u8::try_from(foreign)
                .ok()
                .and_then(|id| DeviceId::new(id).ok())
                .map(DeviceSpecifier::Specific)
                .ok_or_else(|| {
                    cx.throw_range_error::<_, ()>("Illegal DeviceSpecifier value")
                        .expect_err("throw_range_error always produces Err")
                })
        }
    }
    register_ts_ffi_type!("number");
}
#[cfg(feature = "metadata")]
impl NiceArgConverter for DeviceSpecifier {
    fn register_ts_arg_converter(_ctx: &mut TsMetadataContext) -> TsArgConverter {
        TsArgConverter {
            nice_type: "DeviceSpecifier".to_owned(),
            ffi_type: "number".to_owned(),
            converter_function: "deviceSpecifierArgConverter".to_owned(),
        }
    }
}

impl CallbackResultTypeInfo for PreKeyRecord {
    type ResultType = DefaultJsBox<JsBoxContentsFor<PreKeyRecord>>;

    fn convert_from_callback(
        _cx: &mut FunctionContext,
        foreign: Handle<Self::ResultType>,
    ) -> NeonResult<Self> {
        Ok(foreign.as_inner().0.clone())
    }
    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        <Self as ResultTypeInfo>::register_ts_ffi_type(ctx)
    }
}

impl CallbackResultTypeInfo for SignedPreKeyRecord {
    type ResultType = DefaultJsBox<JsBoxContentsFor<SignedPreKeyRecord>>;

    fn convert_from_callback(
        _cx: &mut FunctionContext,
        foreign: Handle<Self::ResultType>,
    ) -> NeonResult<Self> {
        Ok(foreign.as_inner().0.clone())
    }
    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        <Self as ResultTypeInfo>::register_ts_ffi_type(ctx)
    }
}

impl CallbackResultTypeInfo for KyberPreKeyRecord {
    type ResultType = DefaultJsBox<JsBoxContentsFor<KyberPreKeyRecord>>;

    fn convert_from_callback(
        _cx: &mut FunctionContext,
        foreign: Handle<Self::ResultType>,
    ) -> NeonResult<Self> {
        Ok(foreign.as_inner().0.clone())
    }
    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        <Self as ResultTypeInfo>::register_ts_ffi_type(ctx)
    }
}

impl CallbackResultTypeInfo for SessionRecord {
    type ResultType = DefaultJsBox<JsBoxContentsFor<SessionRecord>>;

    fn convert_from_callback(
        _cx: &mut FunctionContext,
        foreign: Handle<Self::ResultType>,
    ) -> NeonResult<Self> {
        Ok(foreign.as_inner().borrow().clone())
    }
    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        <Self as ResultTypeInfo>::register_ts_ffi_type(ctx)
    }
}

impl CallbackResultTypeInfo for SenderKeyRecord {
    type ResultType = DefaultJsBox<JsBoxContentsFor<SenderKeyRecord>>;

    fn convert_from_callback(
        _cx: &mut FunctionContext,
        foreign: Handle<Self::ResultType>,
    ) -> NeonResult<Self> {
        Ok(foreign.as_inner().0.clone())
    }
    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        <Self as ResultTypeInfo>::register_ts_ffi_type(ctx)
    }
}

impl SimpleArgTypeInfo for AccountEntropyPool {
    type ArgType = <String as SimpleArgTypeInfo>::ArgType;
    fn convert_from<'a>(
        cx: &mut FunctionContext<'a>,
        foreign: Handle<'a, Self::ArgType>,
    ) -> NeonResult<Self> {
        let pool = String::convert_from(cx, foreign)?;
        pool.parse().or_else(|e: InvalidAccountEntropyPool| {
            cx.throw_type_error(format!("bad account entropy pool: {e}"))
        })
    }
    register_ts_ffi_type!("AccountEntropyPool");
}

impl SimpleArgTypeInfo for DeviceId {
    type ArgType = <u8 as SimpleArgTypeInfo>::ArgType;
    fn convert_from<'a>(
        cx: &mut FunctionContext<'a>,
        foreign: Handle<'a, Self::ArgType>,
    ) -> NeonResult<Self> {
        let raw = <u8 as SimpleArgTypeInfo>::convert_from(cx, foreign)?;
        match DeviceId::new(raw) {
            Ok(id) => Ok(id),
            Err(_) => cx.throw_range_error("Invalid DeviceId"),
        }
    }
    register_ts_ffi_type!("number");
}
#[cfg(feature = "metadata")]
impl NiceArgConverter for DeviceId {
    fn register_ts_arg_converter(_ctx: &mut TsMetadataContext) -> TsArgConverter {
        TsArgConverter {
            nice_type: "DeviceId".to_string(),
            ffi_type: "number".to_string(),
            converter_function: "identity".to_string(),
        }
    }
}

/// An IdentityKey is small enough to Copy if used as an argument.
impl SimpleArgTypeInfo for IdentityKey {
    type ArgType = <BridgeHandleRef<'static, PublicKey> as AsyncArgTypeInfo<'static>>::ArgType;

    fn convert_from<'a>(
        cx: &mut FunctionContext<'a>,
        foreign: Handle<'a, Self::ArgType>,
    ) -> NeonResult<Self> {
        let mut borrowed = BridgeHandleRef::<PublicKey>::borrow(cx, foreign)?;
        let copied = **BridgeHandleRef::<PublicKey>::load_from(&mut borrowed);
        Ok(IdentityKey::new(copied))
    }

    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        <BridgeHandleRef<PublicKey> as AsyncArgTypeInfo<'static>>::register_ts_ffi_type(ctx)
    }
}
#[cfg(feature = "metadata")]
impl NiceArgConverter for IdentityKey {
    fn register_ts_arg_converter(_ctx: &mut TsMetadataContext) -> TsArgConverter {
        TsArgConverter {
            nice_type: "EcKeys.PublicKey".to_owned(),
            ffi_type: "Wrapper<PublicKey>".to_owned(),
            converter_function: "identity".to_string(),
        }
    }
}

impl<'a> ResultTypeInfo<'a> for IdentityKey {
    type ResultType = <PublicKey as ResultTypeInfo<'a>>::ResultType;

    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        self.into_public_key().convert_into(cx)
    }

    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        <PublicKey as ResultTypeInfo<'a>>::register_ts_ffi_type(ctx)
    }
}
#[cfg(feature = "metadata")]
impl NiceResultConverter for IdentityKey {
    fn register_ts_result_converter(_ctx: &mut TsMetadataContext) -> TsReturnConverter {
        TsReturnConverter {
            nice_type: "EcKeys.PublicKey".into(),
            ffi_type: "PublicKey".into(),
            converter_function: "EcKeys.PublicKey._fromNativeHandle".into(),
        }
    }
}

#[cfg(feature = "metadata")]
impl NiceResultConverter for SenderCertificate {
    fn register_ts_result_converter(ctx: &mut TsMetadataContext) -> TsReturnConverter {
        TsReturnConverter {
            nice_type: "ProtocolTypes.SenderCertificate".into(),
            ffi_type: <Self as ResultTypeInfo>::register_ts_ffi_type(ctx),
            // A bare method reference trips eslint's unbound-method rule when passed to
            // `liftNull`.
            converter_function: "((handle: Native.SenderCertificate) => \
                ProtocolTypes.SenderCertificate._fromNativeHandle(handle))"
                .into(),
        }
    }
}

impl<T> SimpleArgTypeInfo for StrictPreKeyId<T>
where
    T: From<u32> + 'static,
{
    type ArgType = JsNumber;

    fn convert_from<'a>(
        cx: &mut FunctionContext<'a>,
        foreign: Handle<'a, Self::ArgType>,
    ) -> NeonResult<Self> {
        StrictPreKeyId::try_from(u32::convert_from(cx, foreign)?)
            .or_else(|e| cx.throw_range_error(e.to_string()))
    }
    register_ts_ffi_type!("number");
}
#[cfg(feature = "metadata")]
impl<T> NiceArgConverter for StrictPreKeyId<T>
where
    T: From<u32> + 'static,
{
    fn register_ts_arg_converter(ctx: &mut TsMetadataContext) -> TsArgConverter {
        u32::register_ts_arg_converter(ctx)
    }
}

impl SimpleArgTypeInfo for libsignal_net_chat::api::messages::MultiRecipientSendAuthorization {
    type ArgType = JsValue;
    fn convert_from(cx: &mut FunctionContext, foreign: Handle<Self::ArgType>) -> NeonResult<Self> {
        // If we ever have more than two options, we won't be able to just use null for one of them,
        // but for now this is convenient.
        if foreign.is_a::<JsNull, _>(cx) {
            Ok(Self::Story)
        } else {
            let elements = foreign.downcast_or_throw::<JsUint8Array, _>(cx)?;
            let bytes = elements.as_slice(cx);
            let token =
                zkgroup::deserialize(bytes).or_else(|_: ZkGroupDeserializationFailure| {
                    cx.throw_type_error("bad GroupSendFullToken")
                })?;
            Ok(Self::Group(token))
        }
    }
    register_ts_ffi_type!("(Bytes | null)");
}

macro_rules! zkgroup_serialize_type {
    ($ty:ty, $deser:expr, $cls:expr) => {
        impl SimpleArgTypeInfo for $ty {
            type ArgType = JsUint8Array;

            fn convert_from(
                cx: &mut FunctionContext,
                foreign: Handle<Self::ArgType>,
            ) -> NeonResult<Self> {
                let elements = foreign.downcast_or_throw::<JsUint8Array, _>(cx)?;
                let bytes = elements.as_slice(cx);
                ($deser)(bytes).or_else(|_: ZkGroupDeserializationFailure| {
                    cx.throw_type_error(concat!("bad ", stringify!($ty)))
                })
            }
            register_ts_ffi_type!("Bytes");
        }

        #[cfg(feature = "metadata")]
        impl NiceArgConverter for $ty {
            fn register_ts_arg_converter(_ctx: &mut TsMetadataContext) -> TsArgConverter {
                TsArgConverter {
                    nice_type: format!("zkgroup.{}", $cls),
                    ffi_type: "Bytes".to_string(),
                    converter_function: "ByteArray.prototype.getContents.call".to_string(),
                }
            }
        }

        impl<'a> ResultTypeInfo<'a> for $ty {
            type ResultType = <Vec<u8> as ResultTypeInfo<'a>>::ResultType;
            fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
                zkgroup::serialize(&self).convert_into(cx)
            }
            #[cfg(feature = "metadata")]
            fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
                <Vec<u8> as ResultTypeInfo<'a>>::register_ts_ffi_type(ctx)
            }
        }
        #[cfg(feature = "metadata")]
        impl NiceResultConverter for $ty {
            fn register_ts_result_converter(_ctx: &mut TsMetadataContext) -> TsReturnConverter {
                TsReturnConverter {
                    nice_type: format!("zkgroup.{}", $cls),
                    ffi_type: "Bytes".to_string(),
                    converter_function: format!("((x: Bytes) => new zkgroup.{}(x))", $cls),
                }
            }
        }
    };
    ($ty:ty, $cls:expr) => {
        zkgroup_serialize_type!($ty, zkgroup::deserialize, $cls);
    };
}
zkgroup_serialize_type!(GroupSendFullToken, "GroupSendFullToken");
zkgroup_serialize_type!(
    zkgroup::backups::BackupAuthCredential,
    "BackupAuthCredential"
);
zkgroup_serialize_type!(
    zkgroup::generic_server_params::GenericServerPublicParams,
    TryFrom::try_from,
    "GenericServerPublicParams"
);
zkgroup_serialize_type!(zkgroup::receipts::ReceiptCredential, "ReceiptCredential");
zkgroup_serialize_type!(
    zkgroup::receipts::ReceiptCredentialRequestContext,
    "ReceiptCredentialRequestContext"
);
zkgroup_serialize_type!(
    zkgroup::receipts::ReceiptCredentialPresentation,
    "ReceiptCredentialPresentation"
);
zkgroup_serialize_type!(
    zkgroup::donations::DonationPermitRequestContext,
    "DonationPermitRequestContext"
);
zkgroup_serialize_type!(zkgroup::donations::DonationPermit, "DonationPermit");
zkgroup_serialize_type!(
    zkgroup::zk_credential_key::ZkCredentialPublicKey,
    "ZkCredentialPublicKey"
);
zkgroup_serialize_type!(
    zkgroup::zk_credential_key::ZkCredentialKeyPair,
    "ZkCredentialKeyPair"
);
zkgroup_serialize_type!(
    zkgroup::avatars::AvatarUploadCredentialPresentation,
    "AvatarUploadCredentialPresentation"
);
zkgroup_serialize_type!(zkgroup::profiles::ProfileKey, "ProfileKey");
zkgroup_serialize_type!(
    zkgroup::avatars::AvatarUploadCredential,
    "AvatarUploadCredential"
);

impl SimpleArgTypeInfo for ProfileKeyVersion {
    type ArgType = JsUint8Array;

    fn convert_from(cx: &mut FunctionContext, foreign: Handle<Self::ArgType>) -> NeonResult<Self> {
        ProfileKeyVersion::from_hex_bytes(foreign.as_slice(cx))
            .or_else(|_| cx.throw_error("Invalid ProfileKeyVersion hex bytes"))
    }

    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(_ctx: &mut TsMetadataContext) -> String {
        "Bytes".into()
    }
}
#[cfg(feature = "metadata")]
impl NiceArgConverter for ProfileKeyVersion {
    fn register_ts_arg_converter(_ctx: &mut TsMetadataContext) -> TsArgConverter {
        TsArgConverter {
            nice_type: "zkgroup.ProfileKeyVersion".into(),
            ffi_type: "Bytes".into(),
            converter_function: "((profileKeyVersion: zkgroup.ProfileKeyVersion) => profileKeyVersion.getContents())".to_string(),
        }
    }
}
impl<'a> ResultTypeInfo<'a> for ProfileKeyVersion {
    type ResultType = JsUint8Array;

    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        JsUint8Array::from_slice(cx, &self.hex_bytes())
    }

    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(_ctx: &mut TsMetadataContext) -> String {
        "Bytes".into()
    }
}
#[cfg(feature = "metadata")]
impl NiceResultConverter for ProfileKeyVersion {
    fn register_ts_result_converter(_ctx: &mut TsMetadataContext) -> TsReturnConverter {
        TsReturnConverter {
            nice_type: "zkgroup.ProfileKeyVersion".into(),
            ffi_type: "Bytes".into(),
            converter_function: "((x: Bytes) => new zkgroup.ProfileKeyVersion(x))".into(),
        }
    }
}

// Used for callback results.
impl SimpleArgTypeInfo for () {
    type ArgType = JsUndefined;
    fn convert_from(
        _cx: &mut FunctionContext,
        _foreign: Handle<Self::ArgType>,
    ) -> NeonResult<Self> {
        Ok(())
    }
    register_ts_ffi_type!("void");
}

impl SimpleArgTypeInfo for bool {
    type ArgType = JsBoolean;
    fn convert_from(cx: &mut FunctionContext, foreign: Handle<Self::ArgType>) -> NeonResult<Self> {
        Ok(foreign.value(cx))
    }
    register_ts_ffi_type!("boolean");
}
nice_identity_arg_converter!(bool);

impl SimpleArgTypeInfo for Box<[u8]> {
    type ArgType = JsUint8Array;

    fn convert_from(cx: &mut FunctionContext, foreign: Handle<Self::ArgType>) -> NeonResult<Self> {
        Ok(foreign.as_slice(cx).to_vec().into())
    }
    register_ts_ffi_type!("Bytes");
}
nice_identity_arg_converter!(Box<[u8]>);

impl SimpleArgTypeInfo for Box<[u32]> {
    type ArgType = JsUint32Array;

    fn convert_from(cx: &mut FunctionContext, foreign: Handle<Self::ArgType>) -> NeonResult<Self> {
        Ok(foreign.as_slice(cx).to_vec().into())
    }
    register_ts_ffi_type!("Uint32Array<ArrayBuffer>");
}

impl<T> SimpleArgTypeInfo for Vec<StrictPreKeyId<T>>
where
    T: From<u32> + 'static,
{
    type ArgType = JsUint32Array;

    fn convert_from(cx: &mut FunctionContext, foreign: Handle<Self::ArgType>) -> NeonResult<Self> {
        let slice = foreign.as_slice(cx);
        slice
            .iter()
            .copied()
            .map(StrictPreKeyId::try_from)
            .try_collect()
            .or_else(|e| cx.throw_range_error(e.to_string()))
    }
    register_ts_ffi_type!("Uint32Array<ArrayBuffer>");
}
#[cfg(feature = "metadata")]
impl<T> NiceArgConverter for Vec<StrictPreKeyId<T>>
where
    T: From<u32> + 'static,
{
    fn register_ts_arg_converter(ctx: &mut TsMetadataContext) -> TsArgConverter {
        let ty = <Self as ArgTypeInfo>::register_ts_ffi_type(ctx);
        TsArgConverter {
            nice_type: ty.clone(),
            ffi_type: ty.clone(),
            converter_function: "identity".into(),
        }
    }
}

impl SimpleArgTypeInfo for Box<[String]> {
    type ArgType = JsArray;

    fn convert_from(cx: &mut FunctionContext, foreign: Handle<Self::ArgType>) -> NeonResult<Self> {
        let count = foreign.len(cx);
        (0..count)
            .map(|i| {
                let next = foreign.get(cx, i)?;
                String::convert_from(cx, next)
            })
            .collect()
    }
    register_ts_ffi_type!("Array<string>");
}

impl SimpleArgTypeInfo for libsignal_net::chat::LanguageList {
    type ArgType = JsArray;

    fn convert_from<'a>(
        cx: &mut FunctionContext<'a>,
        foreign: Handle<'a, Self::ArgType>,
    ) -> NeonResult<Self> {
        let entries = Box::<[String]>::convert_from(cx, foreign)?;
        libsignal_net::chat::LanguageList::parse(&entries)
            .or_else(|_| cx.throw_error("invalid language in list"))
    }
    register_ts_ffi_type!("Array<string>");
}

impl SimpleArgTypeInfo for libsignal_net_chat::api::registration::CreateSession {
    type ArgType = JsObject;

    fn convert_from(cx: &mut FunctionContext, foreign: Handle<Self::ArgType>) -> NeonResult<Self> {
        let number = foreign.get::<JsString, _, _>(cx, "number")?.value(cx);
        let mcc = foreign
            .get_opt::<JsString, _, _>(cx, "mcc")?
            .map(|s| s.value(cx));
        let mnc = foreign
            .get_opt::<JsString, _, _>(cx, "mnc")?
            .map(|s| s.value(cx));
        let push_token = None;
        Ok(Self {
            number,
            push_token,
            mcc,
            mnc,
        })
    }
    register_ts_ffi_type!("RegistrationCreateSessionRequest");
}

impl SimpleArgTypeInfo for libsignal_net_chat::api::registration::SignedPreKeyBody<Box<[u8]>> {
    type ArgType = JsObject;
    fn convert_from(cx: &mut FunctionContext, foreign: Handle<Self::ArgType>) -> NeonResult<Self> {
        let key_id = foreign.get(cx, "keyId")?;
        let key_id = u32::convert_from(cx, key_id)?;

        let public_key: Handle<'_, JsUint8Array> = foreign.get(cx, "publicKey")?;
        let public_key_bytes = public_key.as_slice(cx).into();

        let signature: Handle<'_, JsUint8Array> = foreign.get(cx, "signature")?;
        let signature = signature.as_slice(cx).into();
        Ok(Self {
            key_id,
            public_key: public_key_bytes,
            signature,
        })
    }
    register_ts_ffi_type!("SignedPublicPreKey");
}

/// Converts `null` to `None`, passing through all other values.
impl<'storage, 'context: 'storage, T> ArgTypeInfo<'storage, 'context> for Option<T>
where
    T: ArgTypeInfo<'storage, 'context>,
{
    type ArgType = JsValue;
    type StoredType = Option<T::StoredType>;
    fn borrow(
        cx: &mut FunctionContext<'context>,
        foreign: Handle<'context, Self::ArgType>,
    ) -> NeonResult<Self::StoredType> {
        if foreign.downcast::<JsNull, _>(cx).is_ok() {
            return Ok(None);
        }
        let non_optional_value = foreign.downcast_or_throw::<T::ArgType, _>(cx)?;
        T::borrow(cx, non_optional_value).map(Some)
    }
    fn load_from(stored: &'storage mut Self::StoredType) -> Self {
        stored.as_mut().map(T::load_from)
    }
    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        format!("({} | null)", T::register_ts_ffi_type(ctx))
    }
}

/// Converts `null` to `None`, passing through all other values.
impl<'storage, T> AsyncArgTypeInfo<'storage> for Option<T>
where
    T: AsyncArgTypeInfo<'storage>,
{
    type ArgType = JsValue;
    type StoredType = Option<T::StoredType>;
    fn save_async_arg<'context>(
        cx: &mut FunctionContext<'context>,
        foreign: Handle<'context, Self::ArgType>,
    ) -> NeonResult<Self::StoredType> {
        if foreign.downcast::<JsNull, _>(cx).is_ok() {
            return Ok(None);
        }
        let non_optional_value = foreign.downcast_or_throw::<T::ArgType, _>(cx)?;
        Ok(Some(T::save_async_arg(cx, non_optional_value)?))
    }
    fn load_async_arg(stored: &'storage mut Self::StoredType) -> Self {
        stored.as_mut().map(T::load_async_arg)
    }
    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        format!("({} | null)", T::register_ts_ffi_type(ctx))
    }
}

#[cfg(feature = "metadata")]
impl<T: NiceArgConverter> NiceArgConverter for Option<T> {
    fn register_ts_arg_converter(ctx: &mut TsMetadataContext) -> TsArgConverter {
        let t = T::register_ts_arg_converter(ctx);
        TsArgConverter {
            nice_type: format!("({} | null)", t.nice_type),
            ffi_type: format!("({} | null)", t.ffi_type),
            converter_function: format!("liftNull({})", t.converter_function),
        }
    }
}

/// Calculates a checksum to verify that a buffer wasn't mutated out from under us.
///
/// By default, this only checks the first 1024 bytes of the buffer, but it will check the entire
/// buffer if debug logging is enabled (`log::Level::Debug`).
fn calculate_checksum_for_immutable_buffer(buffer: &[u8]) -> u64 {
    let mut hasher = DefaultHasher::new();
    const LIMIT: usize = 1024;
    if log::log_enabled!(log::Level::Debug) || buffer.len() < LIMIT {
        hasher.write(buffer);
    } else {
        hasher.write(&buffer[..LIMIT]);
    }
    hasher.finish()
}

/// A wrapper around `&[u8]` that also stores a checksum, to be validated on Drop.
#[derive(derive_more::Deref)]
pub struct AssumedImmutableBuffer<'a> {
    #[deref]
    buffer: &'a [u8],
    hash: u64,
}

impl<'a> AssumedImmutableBuffer<'a> {
    /// Loads and checksums a slice from `handle`.
    ///
    /// [A JsUint8Array owns its storage][napi], so it's safe to assume the buffer won't get
    /// deallocated. What's unsafe is assuming that no one else will modify the buffer while we
    /// have a reference to it, which is why we checksum it. (We can't stop the Rust compiler from
    /// potentially optimizing out that checksum, though.)
    ///
    /// [napi]: https://nodejs.org/api/n-api.html#n_api_napi_get_buffer_info
    pub fn new<'b>(cx: &impl Context<'b>, handle: Handle<'a, JsUint8Array>) -> Self {
        let buf = handle.as_slice(cx);
        let extended_lifetime_buffer = if buf.is_empty() {
            &[]
        } else {
            unsafe { extend_lifetime::<'_, 'a, [u8]>(buf) }
        };
        let hash = calculate_checksum_for_immutable_buffer(extended_lifetime_buffer);
        Self {
            buffer: extended_lifetime_buffer,
            hash,
        }
    }
}

/// Logs an error (but does not panic) if the buffer's contents have changed.
impl Drop for AssumedImmutableBuffer<'_> {
    fn drop(&mut self) {
        if self.hash != calculate_checksum_for_immutable_buffer(self.buffer) {
            log::error!("buffer modified while in use");
        }
    }
}

/// Loads from a JsUint8Array, assuming it won't be mutated while in use.
/// See [`AssumedImmutableBuffer`].
impl<'storage, 'context: 'storage> ArgTypeInfo<'storage, 'context> for &'storage [u8] {
    type ArgType = JsUint8Array;
    type StoredType = AssumedImmutableBuffer<'context>;
    fn borrow(
        cx: &mut FunctionContext,
        foreign: Handle<'context, Self::ArgType>,
    ) -> NeonResult<Self::StoredType> {
        Ok(AssumedImmutableBuffer::new(cx, foreign))
    }
    fn load_from(stored: &'storage mut Self::StoredType) -> Self {
        stored.buffer
    }
    register_ts_ffi_type!("Bytes");
}
nice_identity_arg_converter!(&[u8]);

/// A wrapper around a persisted JavaScript buffer and a pointer/length pair.
///
/// Like [`AssumedImmutableBuffer`], `PersistentAssumedImmutableBuffer` also stores a checksum,
/// to be validated on Finalize.
///
/// A `PersistentAssumedImmutableBuffer` **cannot be dropped**; instead, it must be explicitly
/// finalized in a JavaScript context, as it contains a [`neon::handle::Root`].
pub struct PersistentAssumedImmutableBuffer {
    owner: Root<JsUint8Array>,
    buffer_start: *const u8,
    buffer_len: usize,
    hash: u64,
}

impl PersistentAssumedImmutableBuffer {
    /// Establishes a GC root for `buffer`, then loads and checksums a slice from it.
    ///
    /// [A JsUint8Array owns its storage][napi], so it's safe to assume the buffer won't get
    /// deallocated. What's unsafe is assuming that no one else will modify the buffer while we
    /// have a reference to it, which is why we checksum it. (We can't stop the Rust compiler from
    /// potentially optimizing out that checksum, though.)
    ///
    /// [napi]: https://nodejs.org/api/n-api.html#n_api_napi_get_buffer_info
    fn new<'a>(cx: &mut impl Context<'a>, buffer: Handle<JsUint8Array>) -> Self {
        let owner = buffer.root(cx);
        let buffer_as_slice = buffer.as_slice(cx);
        let buffer_start = if buffer_as_slice.is_empty() {
            std::ptr::null()
        } else {
            buffer_as_slice.as_ptr()
        };
        Self {
            owner,
            buffer_start,
            buffer_len: buffer_as_slice.len(),
            hash: calculate_checksum_for_immutable_buffer(buffer_as_slice),
        }
    }
}

impl Deref for PersistentAssumedImmutableBuffer {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        if self.buffer_start.is_null() {
            &[]
        } else {
            // See `new()` for the safety guarantee.
            unsafe { slice::from_raw_parts(self.buffer_start, self.buffer_len) }
        }
    }
}

// PersistentAssumedImmutableBuffer is not automatically Send because it contains a pointer.
// We're already assuming (and checking) that the contents of the buffer won't be modified
// while in use, and we know it won't be deallocated (see above).
unsafe impl Send for PersistentAssumedImmutableBuffer {}

/// Logs an error (but does not panic) if the buffer's contents have changed.
impl Finalize for PersistentAssumedImmutableBuffer {
    fn finalize<'a, C: Context<'a>>(self, cx: &mut C) {
        if self.hash != calculate_checksum_for_immutable_buffer(&self) {
            log::error!("buffer modified while in use");
        }
        self.owner.finalize(cx)
    }
}

/// Persists the JsUint8Array, assuming it won't be mutated while in use.
/// See [`PersistentAssumedImmutableBuffer`].
impl<'a> AsyncArgTypeInfo<'a> for &'a [u8] {
    type ArgType = JsUint8Array;
    type StoredType = PersistentAssumedImmutableBuffer;
    fn save_async_arg(
        cx: &mut FunctionContext,
        foreign: Handle<Self::ArgType>,
    ) -> NeonResult<Self::StoredType> {
        Ok(PersistentAssumedImmutableBuffer::new(cx, foreign))
    }
    fn load_async_arg(stored: &'a mut Self::StoredType) -> Self {
        &*stored
    }
    register_ts_ffi_type!("Bytes");
}

/// See [`AssumedImmutableBuffer`].
impl<'storage, 'context: 'storage> ArgTypeInfo<'storage, 'context>
    for crate::support::ServiceIdSequence<'storage>
{
    type ArgType = JsUint8Array;
    type StoredType = AssumedImmutableBuffer<'context>;
    fn borrow(
        cx: &mut FunctionContext,
        foreign: Handle<'context, Self::ArgType>,
    ) -> NeonResult<Self::StoredType> {
        Ok(AssumedImmutableBuffer::new(cx, foreign))
    }
    fn load_from(stored: &'storage mut Self::StoredType) -> Self {
        Self::parse(&*stored)
    }
    register_ts_ffi_type!("Bytes");
}

/// See [`PersistentAssumedImmutableBuffer`].
impl<'a> AsyncArgTypeInfo<'a> for crate::support::ServiceIdSequence<'a> {
    type ArgType = JsUint8Array;
    type StoredType = PersistentAssumedImmutableBuffer;
    fn save_async_arg(
        cx: &mut FunctionContext,
        foreign: Handle<Self::ArgType>,
    ) -> NeonResult<Self::StoredType> {
        Ok(PersistentAssumedImmutableBuffer::new(cx, foreign))
    }
    fn load_async_arg(stored: &'a mut Self::StoredType) -> Self {
        Self::parse(&*stored)
    }
    register_ts_ffi_type!("Bytes");
}

impl<'storage, 'context: 'storage> ArgTypeInfo<'storage, 'context>
    for &'storage [&'storage [u8]]
{
    type ArgType = JsArray;
    type StoredType = (Vec<AssumedImmutableBuffer<'context>>, Vec<&'storage [u8]>);

    fn borrow(
        cx: &mut FunctionContext<'context>,
        foreign: Handle<'context, Self::ArgType>,
    ) -> NeonResult<Self::StoredType> {
        let count = foreign.len(cx);
        let mut checked_buffers = Vec::with_capacity(count.try_into().expect("32-bit sizes"));
        // This is a second copy of the storage with the hashes dropped. That's not very
        // efficient, but it's not likely to be a performance bottleneck either.
        let mut unchecked_buffers = Vec::with_capacity(count.try_into().expect("32-bit sizes"));
        for i in 0..count {
            let next = foreign.get(cx, i)?;
            let checked_buffer = AssumedImmutableBuffer::new(cx, next);
            let unchecked_buffer = checked_buffer.buffer;
            checked_buffers.push(checked_buffer);
            unchecked_buffers.push(unchecked_buffer);
        }
        Ok((checked_buffers, unchecked_buffers))
    }

    fn load_from(stored: &'storage mut Self::StoredType) -> Self {
        &stored.1
    }
    register_ts_ffi_type!("Array<Bytes>");
}

impl SimpleArgTypeInfo for Vec<u8> {
    type ArgType = JsUint8Array;
    fn convert_from(cx: &mut FunctionContext, foreign: Handle<Self::ArgType>) -> NeonResult<Self> {
        Ok(foreign.as_slice(cx).to_vec())
    }
    register_ts_ffi_type!("Bytes");
}
nice_identity_arg_converter!(Vec<u8>);

impl SimpleArgTypeInfo for Vec<Vec<u8>> {
    type ArgType = JsArray;

    fn convert_from(cx: &mut FunctionContext, foreign: Handle<Self::ArgType>) -> NeonResult<Self> {
        let count = foreign.len(cx);
        (0..count)
            .map(|i| {
                let next: Handle<JsUint8Array> = foreign.get(cx, i)?;
                Ok(next.as_slice(cx).to_vec())
            })
            .collect()
    }
    register_ts_ffi_type!("Array<Bytes>");
}

macro_rules! bridge_trait {
    ($name:ident, $load:expr) => {
        paste! {
            impl<'a> AsyncArgTypeInfo<'a> for &'a mut dyn $name {
                type ArgType = JsObject;
                type StoredType = BridgedCallbacks<[<NodeBridge $name>]>;
                fn save_async_arg(
                    cx: &mut FunctionContext,
                    foreign: Handle<Self::ArgType>,
                ) -> NeonResult<Self::StoredType> {
                    Ok(BridgedCallbacks([<NodeBridge $name>]::new(cx, foreign)?))
                }
                fn load_async_arg(stored: &'a mut Self::StoredType) -> Self {
                    ($load)(stored)
                }
                #[cfg(feature = "metadata")]
                fn register_ts_ffi_type(_ctx: &mut TsMetadataContext) -> String {
                    stringify!($name).into()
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
bridge_trait!(InputStream, |x: &'a mut Self::StoredType| &mut x.0);

impl SimpleArgTypeInfo for Box<dyn ChatListener> {
    type ArgType = JsObject;

    fn convert_from(cx: &mut FunctionContext, foreign: Handle<Self::ArgType>) -> NeonResult<Self> {
        Ok(Box::new(NodeChatListener::new(cx, foreign)?))
    }
    register_ts_ffi_type!("ChatListener");
}

impl SimpleArgTypeInfo for Box<dyn ProvisioningListener> {
    type ArgType = JsObject;

    fn convert_from(cx: &mut FunctionContext, foreign: Handle<Self::ArgType>) -> NeonResult<Self> {
        Ok(Box::new(NodeProvisioningListener::new(cx, foreign)?))
    }
    register_ts_ffi_type!("ProvisioningListener");
}

impl<'a> AsyncArgTypeInfo<'a> for Box<dyn crate::net::registration::ConnectChatBridge> {
    type ArgType = JsObject;
    type StoredType = Option<crate::node::chat::NodeConnectChatFactory>;

    fn save_async_arg(
        cx: &mut FunctionContext,
        foreign: Handle<Self::ArgType>,
    ) -> NeonResult<Self::StoredType> {
        crate::node::chat::NodeConnectChatFactory::from_connection_manager_wrapper(cx, foreign)
            .map(Some)
    }

    fn load_async_arg(stored: &'a mut Self::StoredType) -> Self {
        Box::new(stored.take().expect("only loaded once"))
    }
    register_ts_ffi_type!("ConnectChatBridge");
}

impl<'storage, 'context: 'storage> ArgTypeInfo<'storage, 'context>
    for &'storage mut dyn SyncInputStream
{
    type ArgType = JsUint8Array;
    type StoredType = NodeSyncInputStream<'context>;

    fn borrow(
        cx: &mut FunctionContext<'context>,
        foreign: Handle<'context, Self::ArgType>,
    ) -> NeonResult<Self::StoredType> {
        Ok(NodeSyncInputStream::new(AssumedImmutableBuffer::new(
            cx, foreign,
        )))
    }

    fn load_from(stored: &'storage mut Self::StoredType) -> Self {
        stored
    }
    register_ts_ffi_type!("SyncInputStream");
}

impl<'storage, 'context: 'storage> ArgTypeInfo<'storage, 'context>
    for &'storage libsignal_account_keys::BackupKey
{
    type ArgType = JsTypedArray<u8>;
    type StoredType = AssumedImmutableBuffer<'context>;
    fn borrow(
        cx: &mut FunctionContext<'context>,
        foreign: Handle<'context, Self::ArgType>,
    ) -> NeonResult<Self::StoredType> {
        <&[u8; libsignal_account_keys::BACKUP_KEY_LEN]>::borrow(cx, foreign)
    }
    fn load_from(stored: &'storage mut Self::StoredType) -> Self {
        <&[u8; libsignal_account_keys::BACKUP_KEY_LEN]>::load_from(stored).into()
    }
    register_ts_ffi_type!("Bytes");
}

impl<'storage> AsyncArgTypeInfo<'storage> for &'storage libsignal_account_keys::BackupKey {
    type ArgType = JsTypedArray<u8>;
    type StoredType = PersistentAssumedImmutableBuffer;
    fn save_async_arg<'context>(
        cx: &mut FunctionContext<'context>,
        foreign: Handle<'context, Self::ArgType>,
    ) -> NeonResult<Self::StoredType> {
        <&[u8; libsignal_account_keys::BACKUP_KEY_LEN]>::save_async_arg(cx, foreign)
    }
    fn load_async_arg(stored: &'storage mut Self::StoredType) -> Self {
        <&[u8; libsignal_account_keys::BACKUP_KEY_LEN]>::load_async_arg(stored).into()
    }
    register_ts_ffi_type!("Bytes");
}

impl<'storage, 'context: 'storage, T: ArgTypeInfo<'storage, 'context>, S: BuildHasher + Default>
    ArgTypeInfo<'storage, 'context> for HashMap<String, T, S>
{
    type ArgType = JsArray;
    type StoredType = Vec<(String, T::StoredType)>;

    fn borrow(
        cx: &mut FunctionContext<'context>,
        foreign: Handle<'context, Self::ArgType>,
    ) -> NeonResult<Self::StoredType> {
        let len = foreign.len(cx);
        if !len.is_multiple_of(2) {
            return cx.throw_range_error("Expected even array for map");
        }
        let count = len / 2;
        let mut out = Vec::with_capacity(usize::try_from(count).expect("u32->usize"));
        for i in 0..count {
            let k: Handle<JsString> = foreign.prop(cx, i * 2).get()?;
            let v = foreign.prop(cx, i * 2 + 1).get()?;
            out.push((k.value(cx), T::borrow(cx, v)?));
        }
        Ok(out)
    }

    fn load_from(stored: &'storage mut Self::StoredType) -> Self {
        stored
            .iter_mut()
            .map(|(k, v)| (std::mem::take(k), T::load_from(v)))
            .collect()
    }

    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        let t = T::register_ts_ffi_type(ctx);
        format!("StringMapFfiContents<{}>", t)
    }
}

impl<'storage, T: AsyncArgTypeInfo<'storage>, S: BuildHasher + Default> AsyncArgTypeInfo<'storage>
    for HashMap<String, T, S>
{
    type ArgType = JsArray;
    type StoredType = Vec<(String, T::StoredType)>;

    fn save_async_arg(
        cx: &mut FunctionContext,
        foreign: Handle<Self::ArgType>,
    ) -> NeonResult<Self::StoredType> {
        let len = foreign.len(cx);
        if !len.is_multiple_of(2) {
            return cx.throw_range_error("Expected even array for map");
        }
        let count = len / 2;
        let mut out = Vec::with_capacity(usize::try_from(count).expect("u32->usize"));
        for i in 0..count {
            let k: Handle<JsString> = foreign.prop(cx, i * 2).get()?;
            let v = foreign.prop(cx, i * 2 + 1).get()?;
            out.push((k.value(cx), T::save_async_arg(cx, v)?));
        }
        Ok(out)
    }

    fn load_async_arg(stored: &'storage mut Self::StoredType) -> Self {
        stored
            .iter_mut()
            .map(|(k, v)| (std::mem::take(k), T::load_async_arg(v)))
            .collect()
    }

    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        let t = T::register_ts_ffi_type(ctx);
        format!("StringMapFfiContents<{}>", t)
    }
}

#[cfg(feature = "metadata")]
impl<T: NiceArgConverter, S> NiceArgConverter for HashMap<String, T, S> {
    fn register_ts_arg_converter(ctx: &mut TsMetadataContext) -> TsArgConverter {
        let t = T::register_ts_arg_converter(ctx);
        TsArgConverter {
            nice_type: format!("Map<string, {}>", t.nice_type),
            ffi_type: format!("StringMapFfiContents<{}>", t.ffi_type),
            converter_function: format!(
                "stringMapArgConverter<{}, {}>({})",
                t.ffi_type, t.nice_type, t.converter_function
            ),
        }
    }
}

/// Converts to an array of alternating keys and values.
///
/// This minimizes allocations compared to, say, an array of pairs.
impl<'a, T: ResultTypeInfo<'a>, S> ResultTypeInfo<'a> for HashMap<String, T, S> {
    type ResultType = JsArray;

    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        let out = cx.empty_array();
        for (i, (k, v)) in (0..).zip(self) {
            let k = cx.string(k);
            let v = v.convert_into(cx)?;
            out.prop(cx, i * 2).set(k)?;
            out.prop(cx, i * 2 + 1).set(v)?;
        }
        Ok(out)
    }

    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        let t = T::register_ts_ffi_type(ctx);
        format!("StringMapFfiContents<{}>", t)
    }
}
#[cfg(feature = "metadata")]
impl<T: NiceResultConverter, S> NiceResultConverter for HashMap<String, T, S> {
    fn register_ts_result_converter(ctx: &mut TsMetadataContext) -> TsReturnConverter {
        let t = T::register_ts_result_converter(ctx);
        TsReturnConverter {
            nice_type: format!("Map<string, {}>", t.nice_type),
            ffi_type: format!("StringMapFfiContents<{}>", t.ffi_type),
            converter_function: format!(
                "stringMapResultConverter<{}, {}>({})",
                t.ffi_type, t.nice_type, t.converter_function
            ),
        }
    }
}

/// Converts to an array of alternating keys and values.
///
/// This minimizes allocations compared to, say, an array of pairs.
impl<'a, T: ResultTypeInfo<'a>> ResultTypeInfo<'a> for ReceiptLevelHashMap<T> {
    type ResultType = JsArray;

    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        let out = cx.empty_array();
        for (i, (k, v)) in (0..).zip(self) {
            let k = JsBigInt::from_u64(cx, k);
            let v = v.convert_into(cx)?;
            out.prop(cx, i * 2).set(k)?;
            out.prop(cx, i * 2 + 1).set(v)?;
        }
        Ok(out)
    }

    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        let t = T::register_ts_ffi_type(ctx);
        format!("BigIntMapFfiContents<{}>", t)
    }
}
#[cfg(feature = "metadata")]
impl<T: NiceResultConverter> NiceResultConverter for ReceiptLevelHashMap<T> {
    fn register_ts_result_converter(ctx: &mut TsMetadataContext) -> TsReturnConverter {
        let t = T::register_ts_result_converter(ctx);
        TsReturnConverter {
            nice_type: format!("Map<bigint, {}>", t.nice_type),
            ffi_type: format!("BigIntMapFfiContents<{}>", t.ffi_type),
            converter_function: format!(
                "bigintMapResultConverter<{}, {}>({})",
                t.ffi_type, t.nice_type, t.converter_function
            ),
        }
    }
}

impl<'storage, 'context: 'storage, T: ArgTypeInfo<'storage, 'context>>
    ArgTypeInfo<'storage, 'context> for BridgeVec<T>
{
    type ArgType = JsArray;

    type StoredType = Vec<T::StoredType>;

    fn borrow(
        cx: &mut FunctionContext<'context>,
        foreign: Handle<'context, Self::ArgType>,
    ) -> NeonResult<Self::StoredType> {
        let len = foreign.len(cx);
        let mut out = Vec::with_capacity(usize::try_from(len).expect("u32->usize"));
        for i in 0..len {
            let raw = foreign.get(cx, i)?;
            out.push(T::borrow(cx, raw)?);
        }
        Ok(out)
    }

    fn load_from(stored: &'storage mut Self::StoredType) -> Self {
        BridgeVec(stored.iter_mut().map(T::load_from).collect())
    }

    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        format!("Array<{}>", T::register_ts_ffi_type(ctx))
    }
}
impl<'storage, T: AsyncArgTypeInfo<'storage>> AsyncArgTypeInfo<'storage> for BridgeVec<T> {
    type ArgType = JsArray;

    type StoredType = Vec<T::StoredType>;

    fn save_async_arg(
        cx: &mut FunctionContext,
        foreign: Handle<Self::ArgType>,
    ) -> NeonResult<Self::StoredType> {
        let len = foreign.len(cx);
        let mut out = Vec::with_capacity(usize::try_from(len).expect("u32->usize"));
        for i in 0..len {
            let raw = foreign.get(cx, i)?;
            out.push(T::save_async_arg(cx, raw)?);
        }
        Ok(out)
    }

    fn load_async_arg(stored: &'storage mut Self::StoredType) -> Self {
        BridgeVec(stored.iter_mut().map(T::load_async_arg).collect())
    }

    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        format!("Array<{}>", T::register_ts_ffi_type(ctx))
    }
}
#[cfg(feature = "metadata")]
impl<T: NiceArgConverter> NiceArgConverter for BridgeVec<T> {
    fn register_ts_arg_converter(ctx: &mut TsMetadataContext) -> TsArgConverter {
        let t = T::register_ts_arg_converter(ctx);
        TsArgConverter {
            nice_type: format!("Array<{}>", t.nice_type),
            ffi_type: format!("Array<{}>", t.ffi_type),
            converter_function: format!(
                "((arr: Array<{}>) => arr.map({}))",
                t.nice_type, t.converter_function
            ),
        }
    }
}

impl<'a> ResultTypeInfo<'a> for bool {
    type ResultType = JsBoolean;
    fn convert_into(self, cx: &mut Cx<'a>) -> NeonResult<Handle<'a, Self::ResultType>> {
        Ok(cx.boolean(self))
    }
    register_ts_ffi_type!("boolean");
}
nice_identity_result_converter!(bool);

/// Converts non-negative values up to [`Number.MAX_SAFE_INTEGER`][].
///
/// [`Number.MAX_SAFE_INTEGER`]: https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Number/MAX_SAFE_INTEGER
impl<'a> ResultTypeInfo<'a> for crate::protocol::Timestamp {
    type ResultType = JsNumber;
    fn convert_into(self, cx: &mut Cx<'a>) -> NeonResult<Handle<'a, Self::ResultType>> {
        let result = self.epoch_millis() as f64;
        if result > MAX_SAFE_JS_INTEGER {
            cx.throw_range_error(format!(
                "precision loss during conversion of {} to f64",
                self.epoch_millis()
            ))?;
        }
        Ok(cx.number(result))
    }
    register_ts_ffi_type!("Timestamp");
}
nice_identity_result_converter!(crate::protocol::Timestamp);

/// Converts non-negative values up to [`Number.MAX_SAFE_INTEGER`][].
///
/// [`Number.MAX_SAFE_INTEGER`]: https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Number/MAX_SAFE_INTEGER
impl<'a> ResultTypeInfo<'a> for crate::zkgroup::Timestamp {
    type ResultType = JsNumber;
    fn convert_into(self, cx: &mut Cx<'a>) -> NeonResult<Handle<'a, Self::ResultType>> {
        let result = self.epoch_seconds() as f64;
        if result > MAX_SAFE_JS_INTEGER {
            cx.throw_range_error(format!(
                "precision loss during conversion of {} to f64",
                self.epoch_seconds()
            ))?;
        }
        Ok(cx.number(result))
    }
    register_ts_ffi_type!("Timestamp");
}

impl<'a> ResultTypeInfo<'a> for u64 {
    type ResultType = JsBigInt;

    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        Ok(JsBigInt::from_u64(cx, self))
    }
    register_ts_ffi_type!("bigint");
}
nice_identity_result_converter!(u64);

impl<'a> ResultTypeInfo<'a> for i64 {
    type ResultType = JsBigInt;

    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        Ok(JsBigInt::from_i64(cx, self))
    }
    register_ts_ffi_type!("bigint");
}
nice_identity_result_converter!(i64);

impl<'a> ResultTypeInfo<'a> for U31 {
    type ResultType = JsNumber;

    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        Ok(cx.number(f64::from(self)))
    }
    register_ts_ffi_type!("number");
}
nice_identity_result_converter!(U31);

impl<'a> ResultTypeInfo<'a> for U53 {
    type ResultType = JsNumber;

    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        Ok(cx.number(f64::from(self)))
    }
    register_ts_ffi_type!("number");
}
nice_identity_result_converter!(U53);

impl<'a> ResultTypeInfo<'a> for U63 {
    type ResultType = JsBigInt;

    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        u64::from(self).convert_into(cx)
    }
    register_ts_ffi_type!("bigint");
}
nice_identity_result_converter!(U63);

impl<'a> ResultTypeInfo<'a> for String {
    type ResultType = JsString;
    fn convert_into(self, cx: &mut Cx<'a>) -> NeonResult<Handle<'a, Self::ResultType>> {
        self.deref().convert_into(cx)
    }
    register_ts_ffi_type!("string");
}
nice_identity_result_converter!(String);

impl<'a> ResultTypeInfo<'a> for &str {
    type ResultType = JsString;
    fn convert_into(self, cx: &mut Cx<'a>) -> NeonResult<Handle<'a, Self::ResultType>> {
        Ok(cx.string(self))
    }
    register_ts_ffi_type!("string");
}

impl<'a> ResultTypeInfo<'a> for &[u8] {
    type ResultType = JsUint8Array;
    fn convert_into(self, cx: &mut Cx<'a>) -> NeonResult<Handle<'a, Self::ResultType>> {
        JsUint8Array::from_slice(cx, self)
    }
    register_ts_ffi_type!("Bytes");
}

impl<'a> ResultTypeInfo<'a> for uuid::Uuid {
    type ResultType = JsUint8Array;
    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        JsUint8Array::from_slice(cx, self.as_bytes())
    }
    register_ts_ffi_type!("Uuid");
}
#[cfg(feature = "metadata")]
impl NiceResultConverter for uuid::Uuid {
    fn register_ts_result_converter(_ctx: &mut TsMetadataContext) -> TsReturnConverter {
        TsReturnConverter {
            nice_type: "uuid.Uuid".to_string(),
            ffi_type: "Bytes".to_string(),
            converter_function: "uuid.stringify".to_string(),
        }
    }
}

impl<'a> ResultTypeInfo<'a> for libsignal_protocol::ServiceId {
    type ResultType = JsUint8Array;
    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        JsUint8Array::from_slice(cx, &self.service_id_fixed_width_binary())
    }
    register_ts_ffi_type!("Bytes");
}
nice_service_id_result_converter!(ServiceId, "ServiceId");

impl<'a> ResultTypeInfo<'a> for libsignal_protocol::Aci {
    type ResultType = JsUint8Array;
    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        libsignal_protocol::ServiceId::from(self).convert_into(cx)
    }
    register_ts_ffi_type!("Bytes");
}
nice_service_id_result_converter!(Aci, "Aci");

impl<'a> ResultTypeInfo<'a> for libsignal_protocol::Pni {
    type ResultType = JsUint8Array;
    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        libsignal_protocol::ServiceId::from(self).convert_into(cx)
    }
    register_ts_ffi_type!("Bytes");
}
nice_service_id_result_converter!(Pni, "Pni");

/// Converts `None` to `null`, passing through all other values.
impl<'a, T: ResultTypeInfo<'a>> ResultTypeInfo<'a> for Option<T> {
    type ResultType = JsValue;
    fn convert_into(self, cx: &mut Cx<'a>) -> NeonResult<Handle<'a, Self::ResultType>> {
        match self {
            Some(value) => Ok(value.convert_into(cx)?.upcast()),
            None => Ok(cx.null().upcast()),
        }
    }
    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        format!("({} | null)", T::register_ts_ffi_type(ctx))
    }
}

#[cfg(feature = "metadata")]
impl<T: NiceResultConverter> NiceResultConverter for Option<T> {
    fn register_ts_result_converter(ctx: &mut TsMetadataContext) -> TsReturnConverter {
        let t = T::register_ts_result_converter(ctx);
        TsReturnConverter {
            nice_type: format!("({} | null)", t.nice_type),
            ffi_type: format!("({} | null)", t.ffi_type),
            converter_function: format!("liftNull({})", t.converter_function),
        }
    }
}

impl<'a> ResultTypeInfo<'a> for Vec<u8> {
    type ResultType = JsUint8Array;
    fn convert_into(self, cx: &mut Cx<'a>) -> NeonResult<Handle<'a, Self::ResultType>> {
        JsUint8Array::from_slice(cx, &self)
    }
    register_ts_ffi_type!("Bytes");
}
nice_identity_result_converter!(Vec<u8>);

impl<'a> ResultTypeInfo<'a> for Vec<U53> {
    // We can't really get an "efficient" bridging for this type.
    // - Uint32Array is too small, obviously
    // - BigUint64Array would work, but the use of U53 as the bridging type suggests use as `number`
    // - Float64Array is compatible with `number` and guarantees a contiguous buffer,
    //   but has restricted operations.
    // - Array<number> is probably slightly worse than Float64Array in terms of allocation,
    //   but offers the most flexibility for the caller.
    type ResultType = JsArray;
    fn convert_into(self, cx: &mut Cx<'a>) -> NeonResult<Handle<'a, Self::ResultType>> {
        BridgeVec::<U53>::from(self).convert_into(cx)
    }
    register_ts_ffi_type!("Array<number>");
}
nice_identity_result_converter!(Vec<U53>);

impl<'a> ResultTypeInfo<'a> for bytes::Bytes {
    type ResultType = JsUint8Array;
    fn convert_into(self, cx: &mut Cx<'a>) -> NeonResult<Handle<'a, Self::ResultType>> {
        JsUint8Array::from_slice(cx, &self)
    }
    register_ts_ffi_type!("Bytes");
}

impl<'a> ResultTypeInfo<'a> for &[&str] {
    type ResultType = JsArray;
    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        make_array(cx, self.iter().copied())
    }
    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        make_array_type::<&str>(ctx)
    }
}

impl<'a> ResultTypeInfo<'a> for Box<[String]> {
    type ResultType = JsArray;
    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        make_array(cx, self)
    }
    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        make_array_type::<String>(ctx)
    }
}

impl<'a> ResultTypeInfo<'a> for Box<[Vec<u8>]> {
    type ResultType = JsArray;
    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        make_array(cx, self)
    }
    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        make_array_type::<Vec<u8>>(ctx)
    }
}

impl<'a> ResultTypeInfo<'a> for DeviceId {
    type ResultType = <u8 as ResultTypeInfo<'a>>::ResultType;

    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        u8::from(self).convert_into(cx)
    }

    register_ts_ffi_type!("number");
}
#[cfg(feature = "metadata")]
impl NiceResultConverter for DeviceId {
    fn register_ts_result_converter(_ctx: &mut TsMetadataContext) -> TsReturnConverter {
        TsReturnConverter {
            nice_type: "DeviceId".to_string(),
            ffi_type: "number".to_string(),
            converter_function: "identity".to_string(),
        }
    }
}

fn make_array<'a, It>(cx: &mut Cx<'a>, it: It) -> JsResult<'a, JsArray>
where
    It: IntoIterator<IntoIter: ExactSizeIterator, Item: ResultTypeInfo<'a>>,
{
    let it = it.into_iter();
    let array = JsArray::new(cx, it.len());
    for (next, i) in it.zip(0..) {
        let message = next.convert_into(cx)?;
        array.prop(cx, i).set(message)?;
    }
    Ok(array)
}

/// Loads from a JsUint8Array, assuming it won't be mutated while in use.
/// See [`AssumedImmutableBuffer`].
impl<'storage, 'context: 'storage, const LEN: usize> ArgTypeInfo<'storage, 'context>
    for &'storage [u8; LEN]
{
    type ArgType = JsUint8Array;
    type StoredType = AssumedImmutableBuffer<'context>;
    fn borrow(
        cx: &mut FunctionContext,
        foreign: Handle<'context, Self::ArgType>,
    ) -> NeonResult<Self::StoredType> {
        let result = AssumedImmutableBuffer::new(cx, foreign);
        if result.buffer.len() != LEN {
            cx.throw_error(format!(
                "buffer has incorrect length {} (expected {})",
                result.buffer.len(),
                LEN
            ))?;
        }
        Ok(result)
    }
    fn load_from(stored: &'storage mut Self::StoredType) -> Self {
        stored.buffer.try_into().expect("checked length already")
    }
    register_ts_ffi_type!("Bytes");
}

/// Loads from a JsUint8Array, assuming it won't be mutated while in use.
/// See [`PersistentAssumedImmutableBuffer`].
impl<'storage, const LEN: usize> AsyncArgTypeInfo<'storage> for &'storage [u8; LEN] {
    type ArgType = JsUint8Array;
    type StoredType = PersistentAssumedImmutableBuffer;
    register_ts_ffi_type!("Bytes");
    fn save_async_arg(
        cx: &mut FunctionContext,
        foreign: Handle<Self::ArgType>,
    ) -> NeonResult<Self::StoredType> {
        let result = PersistentAssumedImmutableBuffer::new(cx, foreign);
        if result.len() != LEN {
            cx.throw_error(format!(
                "buffer has incorrect length {} (expected {})",
                result.len(),
                LEN
            ))?;
        }
        Ok(result)
    }
    fn load_async_arg(stored: &'storage mut Self::StoredType) -> Self {
        (&**stored).try_into().expect("checked length already")
    }
}

impl<'a> ResultTypeInfo<'a> for UploadForm {
    type ResultType = JsObject;
    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        let UploadForm {
            cdn,
            key,
            headers,
            signed_upload_url,
        } = self;
        let obj = cx.empty_object();
        let cdn = cx.number(cdn as f64);
        obj.prop(cx, "cdn").set(cdn)?;
        let key = cx.string(key);
        obj.prop(cx, "key").set(key)?;
        let headers_arr = cx.empty_array();
        for ((k, v), i) in headers.into_iter().zip(0..) {
            let pair = (k, v).convert_into(cx)?;
            headers_arr.prop(cx, i).set(pair)?;
        }
        obj.prop(cx, "headers").set(headers_arr)?;
        let signed_upload_url = cx.string(signed_upload_url);
        obj.prop(cx, "signedUploadUrl").set(signed_upload_url)?;
        Ok(obj)
    }
    register_ts_ffi_type!("UploadForm");
}

impl<'a> ResultTypeInfo<'a> for libsignal_net_chat::api::backups::CdnCredentials {
    type ResultType = JsArray;

    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        let Self { headers } = self;
        let headers_arr = cx.empty_array();
        for ((k, v), i) in headers.into_iter().zip(0..) {
            let pair = (k, v).convert_into(cx)?;
            headers_arr.prop(cx, i).set(pair)?;
        }
        Ok(headers_arr)
    }

    register_ts_ffi_type!("[[string, string]]");
}
#[cfg(feature = "metadata")]
impl NiceResultConverter for libsignal_net_chat::api::backups::CdnCredentials {
    fn register_ts_result_converter(_ctx: &mut TsMetadataContext) -> TsReturnConverter {
        TsReturnConverter {
            nice_type: "CdnCredentials".to_owned(),
            ffi_type: "[[string, string]]".to_owned(),
            converter_function: "cdnCredentialReturnConverter".to_owned(),
        }
    }
}

impl<'a> ResultTypeInfo<'a> for PreKeysResponse {
    type ResultType = JsObject;

    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        let unidentified_access_key_fingerprint =
            self.unidentified_access_key_fingerprint.convert_into(cx)?;
        let unrestricted_unidentified_access = cx.boolean(self.unrestricted_unidentified_access);
        let identity_key = self.identity_key.into_public_key().convert_into(cx)?;
        let pre_key_bundles = cx.empty_array();
        for (i, bundle) in self.pre_key_bundles.into_iter().enumerate() {
            let bundle = bundle.convert_into(cx)?;
            pre_key_bundles.set(
                cx,
                u32::try_from(i).expect("We don't have u32::MAX prekeys"),
                bundle,
            )?;
        }
        let obj = cx.empty_object();
        obj.prop(cx, "identityKey").set(identity_key)?;
        obj.prop(cx, "preKeyBundles").set(pre_key_bundles)?;
        obj.prop(cx, "unidentifiedAccessKeyFingerprint")
            .set(unidentified_access_key_fingerprint)?;
        obj.prop(cx, "unrestrictedUnidentifiedAccess")
            .set(unrestricted_unidentified_access)?;
        Ok(obj)
    }
    register_ts_ffi_type!("PreKeysResponse");
}
#[cfg(feature = "metadata")]
impl NiceResultConverter for PreKeysResponse {
    fn register_ts_result_converter(_ctx: &mut TsMetadataContext) -> TsReturnConverter {
        TsReturnConverter {
            nice_type: "PreKeysResponse".to_owned(),
            ffi_type: "PreKeysResponse".to_owned(),
            converter_function: "preKeysReturnConverter".to_owned(),
        }
    }
}

impl<'a, const LEN: usize> ResultTypeInfo<'a> for [u8; LEN] {
    type ResultType = JsUint8Array;
    fn convert_into(self, cx: &mut Cx<'a>) -> NeonResult<Handle<'a, Self::ResultType>> {
        self.as_ref().convert_into(cx)
    }
    register_ts_ffi_type!("Bytes");
}
#[cfg(feature = "metadata")]
impl<const LEN: usize> NiceResultConverter for [u8; LEN] {
    fn register_ts_result_converter(_ctx: &mut TsMetadataContext) -> TsReturnConverter {
        TsReturnConverter {
            nice_type: "Bytes".to_string(),
            ffi_type: "Bytes".to_string(),
            converter_function: "identity".to_string(),
        }
    }
}

impl<'a, T: ResultTypeInfo<'a>> ResultTypeInfo<'a> for NeonResult<T> {
    type ResultType = T::ResultType;
    fn convert_into(self, cx: &mut Cx<'a>) -> NeonResult<Handle<'a, Self::ResultType>> {
        self?.convert_into(cx)
    }
    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        T::register_ts_ffi_type(ctx)
    }
}

impl<'a> ResultTypeInfo<'a> for () {
    type ResultType = JsUndefined;
    fn convert_into(self, cx: &mut Cx<'a>) -> NeonResult<Handle<'a, Self::ResultType>> {
        Ok(cx.undefined())
    }
    register_ts_ffi_type!("void");
}
#[cfg(feature = "metadata")]
impl NiceResultConverter for () {
    fn register_ts_result_converter(_ctx: &mut TsMetadataContext) -> TsReturnConverter {
        TsReturnConverter {
            nice_type: "void".to_owned(),
            ffi_type: "void".to_owned(),
            converter_function: "identity".to_owned(),
        }
    }
}

impl<
    'storage,
    'context: 'storage,
    A: ArgTypeInfo<'storage, 'context>,
    B: ArgTypeInfo<'storage, 'context>,
> ArgTypeInfo<'storage, 'context> for (A, B)
{
    type ArgType = JsArray;
    type StoredType = (A::StoredType, B::StoredType);

    fn borrow(
        cx: &mut FunctionContext<'context>,
        foreign: Handle<'context, Self::ArgType>,
    ) -> NeonResult<Self::StoredType> {
        let a = foreign.prop(cx, 0).get()?;
        let b = foreign.prop(cx, 1).get()?;
        let a = A::borrow(cx, a)?;
        let b = B::borrow(cx, b)?;
        Ok((a, b))
    }

    fn load_from(stored: &'storage mut Self::StoredType) -> Self {
        (A::load_from(&mut stored.0), B::load_from(&mut stored.1))
    }

    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        let a = A::register_ts_ffi_type(ctx);
        let b = B::register_ts_ffi_type(ctx);
        format!("[{a}, {b}]")
    }
}
impl<'storage, A: AsyncArgTypeInfo<'storage>, B: AsyncArgTypeInfo<'storage>>
    AsyncArgTypeInfo<'storage> for (A, B)
{
    type ArgType = JsArray;
    type StoredType = (A::StoredType, B::StoredType);

    fn save_async_arg(
        cx: &mut FunctionContext,
        foreign: Handle<Self::ArgType>,
    ) -> NeonResult<Self::StoredType> {
        let a = foreign.prop(cx, 0).get()?;
        let b = foreign.prop(cx, 1).get()?;
        let a = A::save_async_arg(cx, a)?;
        let b = B::save_async_arg(cx, b)?;
        Ok((a, b))
    }

    fn load_async_arg(stored: &'storage mut Self::StoredType) -> Self {
        (
            A::load_async_arg(&mut stored.0),
            B::load_async_arg(&mut stored.1),
        )
    }

    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        let a = A::register_ts_ffi_type(ctx);
        let b = B::register_ts_ffi_type(ctx);
        format!("[{a}, {b}]")
    }
}

#[cfg(feature = "metadata")]
impl<A: NiceArgConverter, B: NiceArgConverter> NiceArgConverter for (A, B) {
    fn register_ts_arg_converter(ctx: &mut TsMetadataContext) -> TsArgConverter {
        let a = A::register_ts_arg_converter(ctx);
        let b = B::register_ts_arg_converter(ctx);
        TsArgConverter {
            nice_type: format!("[{}, {}]", a.nice_type, b.nice_type),
            ffi_type: format!("[{}, {}]", a.ffi_type, b.ffi_type),
            converter_function: format!(
                "([a, b]: [{}, {}]): [{}, {}] => [({})(a), ({})(b)]",
                a.nice_type,
                b.nice_type,
                a.ffi_type,
                b.ffi_type,
                a.converter_function,
                b.converter_function
            ),
        }
    }
}

impl<'a, A: ResultTypeInfo<'a>, B: ResultTypeInfo<'a>> ResultTypeInfo<'a> for (A, B) {
    type ResultType = JsArray;
    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        let a = self.0.convert_into(cx)?;
        let b = self.1.convert_into(cx)?;
        let result = cx.empty_array();
        result.prop(cx, 0).set(a)?;
        result.prop(cx, 1).set(b)?;
        Ok(result)
    }
    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        let a = A::register_ts_ffi_type(ctx);
        let b = B::register_ts_ffi_type(ctx);
        format!("[{a}, {b}]")
    }
}
#[cfg(feature = "metadata")]
impl<A: NiceResultConverter, B: NiceResultConverter> NiceResultConverter for (A, B) {
    fn register_ts_result_converter(ctx: &mut TsMetadataContext) -> TsReturnConverter {
        let a = A::register_ts_result_converter(ctx);
        let b = B::register_ts_result_converter(ctx);
        TsReturnConverter {
            nice_type: format!("[{}, {}]", a.nice_type, b.nice_type),
            ffi_type: format!("[{}, {}]", a.ffi_type, b.ffi_type),
            converter_function: format!(
                "([a, b]: [{}, {}]): [{}, {}] => [({})(a), ({})(b)]",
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

impl<A: CallbackResultTypeInfo, B: CallbackResultTypeInfo> CallbackResultTypeInfo for (A, B) {
    type ResultType = JsArray;
    fn convert_from_callback(
        cx: &mut FunctionContext,
        foreign: Handle<Self::ResultType>,
    ) -> NeonResult<Self> {
        let a = foreign.get(cx, 0)?;
        let b = foreign.get(cx, 1)?;
        let a = A::convert_from_callback(cx, a)?;
        let b = B::convert_from_callback(cx, b)?;
        Ok((a, b))
    }
    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        let a = A::register_ts_ffi_type(ctx);
        let b = B::register_ts_ffi_type(ctx);
        format!("[{a}, {b}]")
    }
}

impl<'a, A: ResultTypeInfo<'a>, B: ResultTypeInfo<'a>> ResultTypeInfo<'a> for Vec<(A, B)> {
    type ResultType = JsArray;
    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        make_array(cx, self)
    }
    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        make_array_type::<(A, B)>(ctx)
    }
}

impl<'a> ResultTypeInfo<'a> for MessageBackupValidationOutcome {
    type ResultType = JsObject;

    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        let Self {
            error_message,
            found_unknown_fields,
        } = self;
        let error_message = error_message.convert_into(cx)?;
        let unknown_field_messages = found_unknown_fields.as_slice().convert_into(cx)?;

        let obj = JsObject::new(cx);
        obj.prop(cx, "errorMessage").set(error_message)?;
        obj.prop(cx, "unknownFieldMessages")
            .set(unknown_field_messages)?;

        Ok(obj)
    }
    register_ts_ffi_type!("MessageBackupValidationOutcome");
}

impl<'a> ResultTypeInfo<'a> for &[libsignal_message_backup::FoundUnknownField] {
    type ResultType = JsArray;

    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        make_array(cx, self.iter().map(ToString::to_string))
    }
    register_ts_ffi_type!("Array<string>");
}

trait OrUndefined<'a> {
    fn or_undefined(self, cx: &mut impl Context<'a>) -> Handle<'a, JsValue>;
}

impl<'a, V: Value> OrUndefined<'a> for Option<Handle<'a, V>> {
    fn or_undefined(self, cx: &mut impl Context<'a>) -> Handle<'a, JsValue> {
        self.map(|v| v.as_value(cx))
            .unwrap_or_else(|| cx.undefined().as_value(cx))
    }
}

impl<'a, T: ResultTypeInfo<'a>> ResultTypeInfo<'a> for BridgeVec<T> {
    type ResultType = JsArray;

    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        make_array(cx, self.0)
    }

    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        make_array_type::<T>(ctx)
    }
}
#[cfg(feature = "metadata")]
impl<T: NiceResultConverter> NiceResultConverter for BridgeVec<T> {
    fn register_ts_result_converter(ctx: &mut TsMetadataContext) -> TsReturnConverter {
        let converter = T::register_ts_result_converter(ctx);
        TsReturnConverter {
            nice_type: format!("Array<{}>", converter.nice_type),
            ffi_type: format!("Array<{}>", converter.ffi_type),
            converter_function: format!(
                "((arr: Array<{}>) => arr.map({}))",
                converter.ffi_type, converter.converter_function
            ),
        }
    }
}

impl<'a> ResultTypeInfo<'a> for libsignal_net::chat::Response {
    type ResultType = JsObject;
    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        let Self {
            status,
            message,
            body,
            headers,
        } = self;
        let obj = JsObject::new(cx);

        let headers_arr = JsArray::new(cx, headers.len());
        for ((name, value), i) in headers.iter().zip(0..) {
            let name = cx.string(name.as_str());
            let value = cx.string(value.to_str().expect("valid header value"));
            let entry = JsArray::new(cx, 2);
            entry.prop(cx, 0).set(name)?;
            entry.prop(cx, 1).set(value)?;
            headers_arr.prop(cx, i).set(entry)?;
        }

        let status = cx.number(status.as_u16());
        let message = match message {
            Some(m) => cx.string(m).as_value(cx),
            None => cx.undefined().as_value(cx),
        };
        let body = match body {
            Some(b) => b.convert_into(cx)?.as_value(cx),
            None => cx.undefined().as_value(cx),
        };

        obj.prop(cx, "status").set(status)?;
        obj.prop(cx, "message").set(message)?;
        obj.prop(cx, "body").set(body)?;
        obj.prop(cx, "headers").set(headers_arr)?;

        Ok(obj)
    }
    register_ts_ffi_type!("ChatResponse");
}

impl<'a> ResultTypeInfo<'a> for libsignal_net::cdsi::LookupResponse {
    type ResultType = JsObject;
    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        fn to_key_value<'a>(
            cx: &mut Cx<'a>,
            libsignal_net::cdsi::LookupResponseEntry { e164, aci, pni }:
             libsignal_net::cdsi::LookupResponseEntry,
        ) -> NeonResult<(Handle<'a, JsString>, Handle<'a, JsObject>)> {
            let e164 = cx.string(e164.to_string());
            let value = cx.empty_object();

            let pni = pni
                .map(|s| cx.string(s.service_id_string()))
                .or_undefined(cx);
            let aci = aci
                .map(|s| cx.string(s.service_id_string()))
                .or_undefined(cx);
            value.prop(cx, "pni").set(pni)?;
            value.prop(cx, "aci").set(aci)?;
            Ok((e164, value))
        }

        let Self {
            records,
            debug_permits_used,
        } = self;

        let map_constructor: Handle<'_, JsFunction> =
            cx.global("Map").expect("Map constructor exists");
        let num_elements = records.len();

        // Construct a JS Map by calling its constructor with an array of [K, V] arrays.
        let entries = JsArray::new(cx, num_elements);
        for (record, i) in records.into_iter().zip(0..) {
            let (key, value) = to_key_value(cx, record)?;
            let entry = JsArray::new(cx, 2);
            entry.prop(cx, 0).set(key)?;
            entry.prop(cx, 1).set(value)?;
            entries.prop(cx, i).set(entry)?;
        }

        let iterable = entries.as_value(cx);
        let map = map_constructor.construct(cx, [iterable])?;
        let debug_permits_used = JsNumber::new(cx, debug_permits_used);

        let output = JsObject::new(cx);
        output.prop(cx, "entries").set(map)?;
        output
            .prop(cx, "debugPermitsUsed")
            .set(debug_permits_used)?;
        Ok(output)
    }
    register_ts_ffi_type!("LookupResponse");
}

impl<'a> ResultTypeInfo<'a> for libsignal_net_chat::api::ChallengeOption {
    type ResultType = JsString;
    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        Ok(cx.string(match self {
            Self::PushChallenge => "pushChallenge",
            Self::Captcha => "captcha",
        }))
    }
    register_ts_ffi_type!("ChallengeOption");
}

impl<'a> ResultTypeInfo<'a> for Box<[libsignal_net_chat::api::ChallengeOption]> {
    type ResultType = JsArray;
    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        make_array(cx, self)
    }
    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        make_array_type::<libsignal_net_chat::api::ChallengeOption>(ctx)
    }
}

impl<'a> ResultTypeInfo<'a> for libsignal_net_chat::api::messages::MismatchedDeviceError {
    type ResultType = JsObject;
    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        let js_account = self.account.convert_into(cx)?;
        let js_missing_devices = make_array(cx, self.missing_devices.into_iter().map(u32::from))?;
        let js_extra_devices = make_array(cx, self.extra_devices.into_iter().map(u32::from))?;
        let js_stale_devices = make_array(cx, self.stale_devices.into_iter().map(u32::from))?;

        let result = JsObject::new(cx);
        result.prop(cx, "account").set(js_account)?;
        result.prop(cx, "missingDevices").set(js_missing_devices)?;
        result.prop(cx, "extraDevices").set(js_extra_devices)?;
        result.prop(cx, "staleDevices").set(js_stale_devices)?;
        Ok(result)
    }
    register_ts_ffi_type!("MismatchedDeviceError");
}

impl<'a> ResultTypeInfo<'a> for Vec<ServiceId> {
    type ResultType = JsArray;
    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        make_array(cx, self)
    }
    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        make_array_type::<ServiceId>(ctx)
    }
}

impl<'a> ResultTypeInfo<'a>
    for Box<[libsignal_net_chat::api::registration::RegisterResponseBadge]>
{
    type ResultType = JsArray;
    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        make_array(cx, self)
    }
    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        make_array_type::<libsignal_net_chat::api::registration::RegisterResponseBadge>(ctx)
    }
}

impl<'a> ResultTypeInfo<'a> for libsignal_net_chat::api::registration::RegisterResponseBadge {
    type ResultType = JsObject;
    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        let Self {
            id,
            visible,
            expiration,
        } = self;
        let obj = cx.empty_object();

        let id = cx.string(id);
        obj.prop(cx, "id").set(id)?;

        let visible = cx.boolean(visible);
        obj.prop(cx, "visible").set(visible)?;

        let expiration_seconds = cx.number(expiration.as_secs_f64());
        obj.prop(cx, "expirationSeconds").set(expiration_seconds)?;

        Ok(obj)
    }
    register_ts_ffi_type!("RegisterResponseBadge");
}

impl<'a> ResultTypeInfo<'a>
    for libsignal_net_chat::api::registration::CheckSvr2CredentialsResponse
{
    type ResultType = JsObject;
    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        let Self { matches } = self;
        let map_constructor: Handle<'_, JsFunction> =
            cx.global("Map").expect("Map constructor exists");
        let num_elements = matches.len();

        // Construct a JS Map by calling its constructor with an array of [K, V] arrays.
        let entries = JsArray::new(cx, num_elements);
        for ((token, outcome), i) in matches.into_iter().zip(0..) {
            let (key, value) = {
                let outcome: &str = outcome.as_ref();
                (cx.string(token), cx.string(outcome))
            };
            let entry = JsArray::new(cx, 2);
            entry.prop(cx, 0).set(key)?;
            entry.prop(cx, 1).set(value)?;
            entries.prop(cx, i).set(entry)?;
        }
        let entries = entries.as_value(cx);

        map_constructor.construct(cx, [entries])
    }
    register_ts_ffi_type!("CheckSvr2CredentialsResponse");
}

impl<'a> ResultTypeInfo<'a> for libsignal_net_chat::grpc::keys::IdentityKeyOutcome {
    type ResultType = JsValue;
    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        match self {
            Self::Matched => Ok(cx.null().upcast()),
            Self::NewKey(identity_key) => Ok(identity_key.convert_into(cx)?.upcast()),
            Self::AccountNotFound => Ok(cx.string("notFound").upcast()),
        }
    }
    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        format!(
            "({}|'notFound'|null)",
            <PublicKey as ResultTypeInfo<'a>>::register_ts_ffi_type(ctx)
        )
    }
}
#[cfg(feature = "metadata")]
impl NiceResultConverter for libsignal_net_chat::grpc::keys::IdentityKeyOutcome {
    fn register_ts_result_converter(ctx: &mut TsMetadataContext) -> TsReturnConverter {
        TsReturnConverter {
            nice_type: format!(
                "({}|'notFound'|null)",
                <IdentityKey as NiceResultConverter>::register_ts_nice_type(ctx)
            ),
            ffi_type: Self::register_ts_ffi_type(ctx),
            converter_function: "identityKeyOutcomeConverter".to_owned(),
        }
    }
}

impl<'a, T: SignalNodeError> ResultTypeInfo<'a> for crate::support::BridgedError<T> {
    type ResultType = JsValue;

    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        Ok(self.0.into_throwable(cx, "BridgedError").upcast())
    }
    register_ts_ffi_type!("Error");
}
nice_identity_result_converter!(<T: SignalNodeError> crate::support::BridgedError<T>);

impl<'a, T: SignalNodeError> ResultTypeInfo<'a> for BulkPolledStreamTerminationReason<T> {
    type ResultType = JsValue;

    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        match self {
            BulkPolledStreamTerminationReason::Finished => {
                // We could use any non-null placeholder here, but let's use one that fits
                // TypeScript idioms.
                Ok(cx.string("finished").upcast())
            }
            BulkPolledStreamTerminationReason::Error(e) => {
                Ok(crate::support::BridgedError(e).convert_into(cx)?.upcast())
            }
        }
    }
    register_ts_ffi_type!("(\"finished\"|Error)");
}
nice_identity_result_converter!(<T: SignalNodeError> BulkPolledStreamTerminationReason<T>);

macro_rules! full_range_integer {
    ($typ:ty) => {
        #[doc = "Converts all valid integer values for the type."]
        impl SimpleArgTypeInfo for $typ {
            type ArgType = JsNumber;
            fn convert_from(
                cx: &mut FunctionContext,
                foreign: Handle<Self::ArgType>,
            ) -> NeonResult<Self> {
                let value = foreign.value(cx);
                if !can_convert_js_number_to_int(value, <$typ>::MIN.into()..=<$typ>::MAX.into()) {
                    return cx.throw_range_error(format!(
                        "cannot convert {} to {}",
                        value,
                        stringify!($typ),
                    ));
                }
                #[allow(clippy::cast_possible_truncation)]
                Ok(value as $typ)
            }
            register_ts_ffi_type!("number");
        }
        #[doc = "Converts all valid integer values for the type."]
        impl<'a> ResultTypeInfo<'a> for $typ {
            type ResultType = JsNumber;
            fn convert_into(self, cx: &mut Cx<'a>) -> NeonResult<Handle<'a, Self::ResultType>> {
                Ok(cx.number(self as f64))
            }
            register_ts_ffi_type!("number");
        }
        #[cfg(feature = "metadata")]
        impl NiceArgConverter for $typ {
            fn register_ts_arg_converter(_ctx: &mut TsMetadataContext) -> TsArgConverter {
                TsArgConverter {
                    nice_type: "number".to_string(),
                    ffi_type: "number".to_string(),
                    converter_function: "identity".to_string(),
                }
            }
        }
        #[cfg(feature = "metadata")]
        impl NiceResultConverter for $typ {
            fn register_ts_result_converter(_ctx: &mut TsMetadataContext) -> TsReturnConverter {
                TsReturnConverter {
                    nice_type: "number".to_string(),
                    ffi_type: "number".to_string(),
                    converter_function: "identity".to_string(),
                }
            }
        }
    };
}

full_range_integer!(u8);
full_range_integer!(u16);
full_range_integer!(u32);
full_range_integer!(i32);

impl<T, P, const LABEL: u128> SimpleArgTypeInfo for AsType<T, P, LABEL>
where
    T: 'static,
    P: SimpleArgTypeInfo + TryInto<T, Error: Display> + 'static,
{
    type ArgType = P::ArgType;

    fn convert_from<'a>(
        cx: &mut FunctionContext<'a>,
        foreign: Handle<'a, Self::ArgType>,
    ) -> NeonResult<Self> {
        let p = P::convert_from(cx, foreign)?;
        match p.try_into() {
            Ok(t) => Ok(AsType::from(t)),
            Err(e) => cx.throw_type_error(format!(
                "invalid {} {}: {e}",
                std::any::type_name::<T>(),
                DisplayIntLabel(LABEL),
            )),
        }
    }
    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        P::register_ts_ffi_type(ctx)
    }
}

// Note that we do *not* have a blanket NiceArgConverter impl for AsType;
// the nice form of each type is going to be different.
#[cfg(feature = "metadata")]
impl<const LABEL: u128> NiceArgConverter for AsType<ServiceIdKind, u8, LABEL> {
    fn register_ts_arg_converter(_ctx: &mut TsMetadataContext) -> TsArgConverter {
        TsArgConverter {
            nice_type: "ServiceIdKind".to_owned(),
            ffi_type: "number".to_owned(),
            converter_function: "Number".to_owned(),
        }
    }
}

#[cfg(feature = "metadata")]
impl<const LABEL: u128> NiceArgConverter
    for AsType<libsignal_provisioning::ProvisioningType, u8, LABEL>
{
    fn register_ts_arg_converter(_ctx: &mut TsMetadataContext) -> TsArgConverter {
        TsArgConverter {
            nice_type: "ProvisioningType".to_owned(),
            ffi_type: "number".to_owned(),
            converter_function: "provisioningTypeArgConverter".to_owned(),
        }
    }
}

impl<'a, T, P, const LABEL: u128> ResultTypeInfo<'a> for AsType<T, P, LABEL>
where
    P: TryFrom<T, Error: Display> + ResultTypeInfo<'a>,
{
    type ResultType = P::ResultType;
    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        P::try_from(self.into_inner())
            .unwrap_or_else(|e| {
                // If we get here, libsignal is at fault for trying to use 'P' to pass values of type 'T'.
                panic!(
                    "unable to convert {} {} to {}: {e}",
                    std::any::type_name::<T>(),
                    DisplayIntLabel(LABEL),
                    std::any::type_name::<P>()
                )
            })
            .convert_into(cx)
    }
    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        P::register_ts_ffi_type(ctx)
    }
}

// Note that we do *not* have a blanket NiceResultConverter impl for AsType;
// the nice form of each type is going to be different.
#[cfg(feature = "metadata")]
impl<const LABEL: u128> NiceResultConverter for AsType<u32, i32, LABEL> {
    fn register_ts_result_converter(ctx: &mut TsMetadataContext) -> TsReturnConverter {
        let ty = <AsType<u32, i32> as ResultTypeInfo>::register_ts_ffi_type(ctx);
        TsReturnConverter {
            nice_type: ty.clone(),
            ffi_type: ty.clone(),
            converter_function: "identity".into(),
        }
    }
}
#[cfg(feature = "metadata")]
impl<const LABEL: u128> NiceResultConverter for AsType<u64, i64, LABEL> {
    fn register_ts_result_converter(ctx: &mut TsMetadataContext) -> TsReturnConverter {
        let ty = <AsType<u64, i64> as ResultTypeInfo>::register_ts_ffi_type(ctx);
        TsReturnConverter {
            nice_type: ty.clone(),
            ffi_type: ty.clone(),
            converter_function: "identity".into(),
        }
    }
}

impl SimpleArgTypeInfo for f32 {
    type ArgType = JsNumber;

    #[allow(clippy::cast_possible_truncation)]
    fn convert_from(cx: &mut FunctionContext, foreign: Handle<Self::ArgType>) -> NeonResult<Self> {
        let foreign = foreign.value(cx);
        Ok(foreign as f32)
    }

    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(_ctx: &mut TsMetadataContext) -> String {
        "number".to_string()
    }
}
nice_identity_arg_converter!(f32);
impl<'a> ResultTypeInfo<'a> for f32 {
    type ResultType = JsNumber;

    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        Ok(cx.number(self))
    }

    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(_ctx: &mut TsMetadataContext) -> String {
        "number".to_string()
    }
}
nice_identity_result_converter!(f32);

impl<T> SimpleArgTypeInfo for Serialized<T>
where
    T: FixedLengthBincodeSerializable
        + for<'a> serde::Deserialize<'a>
        + partial_default::PartialDefault,
{
    type ArgType = JsUint8Array;

    fn convert_from(cx: &mut FunctionContext, foreign: Handle<Self::ArgType>) -> NeonResult<Self> {
        let bytes = foreign.as_slice(cx);
        assert!(
            bytes.len() == T::Array::LEN,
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

    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        let name = T::name();
        ctx.opaque_types.insert(name.clone());
        format!("Serialized<{name}>")
    }
}

#[cfg(feature = "metadata")]
impl<T> NiceArgConverter for Serialized<T>
where
    T: FixedLengthBincodeSerializable,
{
    fn register_ts_arg_converter(_ctx: &mut TsMetadataContext) -> TsArgConverter {
        TsArgConverter {
            // If we ever want to use FixedLengthBincodeSerializable for non-zkgroup types,
            // we can add a module name as a trait requirement.
            nice_type: format!("zkgroup.{}", T::name()),
            ffi_type: "Bytes".to_owned(),
            converter_function: "ByteArray.prototype.getContents.call".to_owned(),
        }
    }
}

impl<'a, T> crate::node::ResultTypeInfo<'a> for Serialized<T>
where
    T: FixedLengthBincodeSerializable + serde::Serialize,
{
    type ResultType = JsUint8Array;

    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        let result = zkgroup::serialize(self.deref());
        result.convert_into(cx)
    }
    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        let name = T::name();
        ctx.opaque_types.insert(name.clone());
        format!("Serialized<{name}>")
    }
}
#[cfg(feature = "metadata")]
impl<T> NiceResultConverter for Serialized<T>
where
    T: FixedLengthBincodeSerializable,
{
    fn register_ts_result_converter(_ctx: &mut TsMetadataContext) -> TsReturnConverter {
        TsReturnConverter {
            // If we ever want to use FixedLengthBincodeSerializable for non-zkgroup types,
            // we can add a module name as a trait requirement.
            nice_type: format!("zkgroup.{}", T::name()),
            ffi_type: "Bytes".to_owned(),
            converter_function: format!("(x => new zkgroup.{}(x))", T::name()),
        }
    }
}

#[cfg(feature = "metadata")]
impl NiceResultConverter for crate::net::chat::CopyBackupMediaStream {
    fn register_ts_result_converter(_ctx: &mut TsMetadataContext) -> TsReturnConverter {
        TsReturnConverter {
            nice_type: concat!(
                "(",
                "(asyncContext: TokioAsyncContext)",
                // Note that we delay converting this to a nice type for TS module dependency cycle
                // reasons.
                "=> ReadableStream<Native.ReturnFfiBridgeCopyBackupMediaOutcome>",
                ")"
            )
            .to_owned(),
            ffi_type: "Native.CopyBackupMediaStream".to_owned(),
            converter_function: "copyBackupMediaStreamConverter".to_owned(),
        }
    }
}

#[cfg(feature = "metadata")]
impl NiceResultConverter for crate::net::chat::DeleteBackupMediaStream {
    fn register_ts_result_converter(_ctx: &mut TsMetadataContext) -> TsReturnConverter {
        TsReturnConverter {
            nice_type: concat!(
                "(",
                "(asyncContext: TokioAsyncContext)",
                // Note that we delay converting this to a nice type for TS module dependency cycle
                // reasons.
                "=> ReadableStream<Native.ReturnFfiBridgeDeleteBackupMediaItem>",
                ")"
            )
            .to_owned(),
            ffi_type: "Native.DeleteBackupMediaStream".to_owned(),
            converter_function: "deleteBackupMediaStreamConverter".to_owned(),
        }
    }
}

#[cfg(feature = "metadata")]
impl NiceResultConverter for crate::net::chat::CheckIdentityKeysStream {
    fn register_ts_result_converter(_ctx: &mut TsMetadataContext) -> TsReturnConverter {
        TsReturnConverter {
            nice_type: concat!(
                "(",
                "(asyncContext: TokioAsyncContext)",
                // Note that we delay converting this to a nice type for TS module dependency cycle
                // reasons.
                "=> ReadableStream<Native.ReturnFfiBridgeCheckIdentityKeysItem>",
                ")"
            )
            .to_owned(),
            ffi_type: "Native.CheckIdentityKeysStream".to_owned(),
            converter_function: "checkIdentityKeysStreamConverter".to_owned(),
        }
    }
}

// We provide this manually rather than relying on BridgedAsValue for use in errors.
impl<'a> ResultTypeInfo<'a> for libsignal_net_chat::api::purchase::ChargeFailure {
    type ResultType = JsObject;

    fn convert_into(self, cx: &mut Cx<'a>) -> JsResult<'a, Self::ResultType> {
        use libsignal_net_chat::api::purchase::PaymentProvider;
        let Self {
            processor,
            code,
            message,
            outcome_network_status,
            outcome_reason,
            outcome_type,
        } = self;
        let obj = cx.empty_object();
        let processor = match processor {
            PaymentProvider::GooglePlayBilling => "googlePlayBilling",
            PaymentProvider::AppleAppStore => "appleAppStore",
            PaymentProvider::Stripe => "stripe",
            PaymentProvider::Braintree => "braintree",
        };
        let null: Handle<JsValue> = cx.null().upcast();
        for (k, v) in [
            ("processor", Some(processor)),
            ("code", Some(&code)),
            ("message", Some(&message)),
            ("outcomeNetworkStatus", outcome_network_status.as_deref()),
            ("outcomeReason", outcome_reason.as_deref()),
            ("outcomeType", outcome_type.as_deref()),
        ] {
            let v = v
                .map(|x| cx.string(x).upcast::<JsValue>())
                .unwrap_or_else(|| null);
            obj.prop(cx, k).set(v)?;
        }
        Ok(obj.upcast())
    }

    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(_ctx: &mut TsMetadataContext) -> String {
        "ChargeFailure".to_string() // defined in Errors.ts
    }
}
nice_identity_result_converter!(libsignal_net_chat::api::purchase::ChargeFailure);

/// The name of the property on JavaScript objects that wrap a boxed Rust value.
pub(crate) const NATIVE_HANDLE_PROPERTY: &str = "_nativeHandle";

/// A marker trait for Rust objects exposed to JavaScript through [`neon::types::JsBox`].
///
/// Since this trait is used as a marker and implemented through a macro,
/// operations that might differ across types have been factored into the [`BridgeHandleStrategy`]
/// trait. The [`bridge_as_handle`](crate::support::bridge_as_handle) macro will automatically choose the
/// correct strategy.
pub trait BridgeHandle: Send + Sized + 'static {
    /// Factors out operations that differ between mutable and immutable bridge handles.
    type Strategy: BridgeHandleStrategy<Self>;
    #[cfg(feature = "metadata")]
    /// What TypeScript type represents the raw (i.e. un`Wrapped<>`) FFI handle?
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String;
}

/// Factors out operations that differ between mutable and immutable bridge handles.
///
/// See the [`BridgeHandle`] trait.
pub trait BridgeHandleStrategy<T> {
    /// If the Rust object needs any additional wrapping before being boxed by Neon,
    /// this type can be used.
    type JsBoxContents: From<T> + Send + 'static;
}

/// A phantom type for immutable bridge handles.
///
/// See [`BridgeHandleStrategy<T>`].
pub struct Immutable<T>(std::marker::PhantomData<T>);

/// A phantom type for mutable bridge handles.
///
/// See [`BridgeHandleStrategy<T>`].
pub struct Mutable<T>(std::marker::PhantomData<T>);

/// Immutable handles need no extra boxing.
impl<T: BridgeHandle> BridgeHandleStrategy<T> for Immutable<T> {
    type JsBoxContents = T;
}

/// Mutable handles use a [`RefCell`] for safety.
impl<T: BridgeHandle> BridgeHandleStrategy<T> for Mutable<T> {
    type JsBoxContents = RefCell<T>;
}

/// Shorthand for `T::Strategy::JsBoxContents` when `T: `[`BridgeHandle`], which Rust can't always
/// resolve.
type JsBoxContentsFor<T> =
    <<T as BridgeHandle>::Strategy as BridgeHandleStrategy<T>>::JsBoxContents;

impl<'a, T: BridgeHandle> ResultTypeInfo<'a> for T {
    type ResultType = JsValue;
    fn convert_into(self, cx: &mut Cx<'a>) -> NeonResult<Handle<'a, Self::ResultType>> {
        Ok(cx
            .boxed(DefaultFinalize(JsBoxContentsFor::<T>::from(self)))
            .upcast())
    }
    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        T::register_ts_ffi_type(ctx)
    }
}
/// Used to access a boxed Rust value.
///
/// Some Rust values boxed for JavaScript are stored directly, but mutable values need to be wrapped
/// in a RefCell for safety. BorrowedJsBoxedBridgeHandle abstracts over that with the `Borrowed`
/// parameter, which represents the active borrow. For immutable values `Borrowed` will be a simple
/// reference (`&`); for mutable values it will be [`std::cell::Ref`] or [`std::cell::RefMut`].
///
/// Once created, the value can be accessed using the usual [`Deref`] and [`DerefMut`] operations.
///
/// Also stores the JavaScript handle that owns the JsBox to ensure that the Rust value is kept
/// alive.
///
/// # Example
///
/// ```no_run
/// # use libsignal_bridge_types::node::{BridgeHandle, BorrowedJsBoxedBridgeHandle, Mutable};
/// # use neon::prelude::*;
/// # use std::cell::{RefCell, RefMut};
/// #
/// struct Counter(usize);
/// # impl Counter { fn increment(&mut self) { self.0 += 1 } }
/// # impl BridgeHandle for Counter {
/// #     type Strategy = Mutable<Counter>;
/// #     #[cfg(feature = "metadata")]
/// #     fn register_ts_ffi_type(ctx: &mut libsignal_bridge_types::metadata::node::TsMetadataContext) -> String {
/// #         unimplemented!()
/// #     }
/// # }
///
/// # fn test<'a>(cx: &mut impl Context<'a>, wrapper: Handle<'a, JsObject>) -> NeonResult<()> {
/// let mut borrowed_handle: BorrowedJsBoxedBridgeHandle<RefMut<Counter>> =
///   BorrowedJsBoxedBridgeHandle::from_wrapper(cx, wrapper, RefCell::borrow_mut)?;
/// borrowed_handle.increment(); // DerefMut allows accessing the Counter inside.
/// #   Ok(())
/// # }
/// ```
pub struct BorrowedJsBoxedBridgeHandle<'a, Borrowed: Deref<Target: BridgeHandle> + 'a> {
    /// Keeps the data alive by functioning as an active GC reference.
    _owned: Handle<'a, DefaultJsBox<JsBoxContentsFor<Borrowed::Target>>>,
    /// Provides access to the data.
    borrowed: Borrowed,
}

impl<'a, Borrowed: Deref<Target: BridgeHandle> + 'a> BorrowedJsBoxedBridgeHandle<'a, Borrowed> {
    /// Creates a BorrowedJsBoxedBridgeHandle by accessing `wrapper`, assuming it does in fact
    /// reference a boxed Rust value under the `_nativeHandle` property.
    ///
    /// The `borrow` callback will be used to get an active reference for the Rust value. For
    /// example, if the "box contents" for this handle use a [`RefCell`], `borrow` might be
    /// [`RefCell::borrow_mut`] to get a mutable reference out. For a plain value, `borrow` can be
    /// the identity function.
    pub fn from_wrapper(
        cx: &mut impl Context<'a>,
        wrapper: Handle<'a, JsObject>,
        borrow: fn(&'a JsBoxContentsFor<Borrowed::Target>) -> Borrowed,
    ) -> NeonResult<Self> {
        let js_boxed_bridge_handle: Handle<'a, DefaultJsBox<JsBoxContentsFor<Borrowed::Target>>> =
            wrapper.get(cx, NATIVE_HANDLE_PROPERTY)?;
        Ok(Self {
            _owned: js_boxed_bridge_handle,
            borrowed: borrow(js_boxed_bridge_handle.as_inner()),
        })
    }
}

impl<'a, Borrowed: Deref<Target: BridgeHandle> + 'a> Deref
    for BorrowedJsBoxedBridgeHandle<'a, Borrowed>
{
    type Target = Borrowed::Target;

    fn deref(&self) -> &Self::Target {
        self.borrowed.deref()
    }
}

impl<'a, Borrowed: DerefMut<Target: BridgeHandle + 'static> + 'a> DerefMut
    for BorrowedJsBoxedBridgeHandle<'a, Borrowed>
{
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.borrowed.deref_mut()
    }
}

/// Safely persists a boxed Rust value by treating its JavaScript wrapper as a GC root.
///
/// A `PersistentBorrowedJsBoxedBridgeHandle` **cannot be dropped**; instead, it must be explicitly
/// finalized in a JavaScript context, as it contains a [`neon::handle::Root`].
pub struct PersistentBorrowedJsBoxedBridgeHandle<T: Send + Sync + 'static> {
    owner: Root<JsObject>,
    value_ref: &'static T,
}

impl<T: BridgeHandle<Strategy = Immutable<T>> + Sync> PersistentBorrowedJsBoxedBridgeHandle<T> {
    /// Persists `wrapper`, assuming it does in fact reference a boxed Rust value under the
    /// `_nativeHandle` property.
    ///
    /// Note that this only works for immutable handles, since
    /// `PersistentBorrowedJsBoxedBridgeHandle` does not allow customizing how the box is accessed.
    pub fn new<'a>(cx: &mut impl Context<'a>, wrapper: Handle<JsObject>) -> NeonResult<Self> {
        let value_box: Handle<DefaultJsBox<T>> = wrapper.get(cx, NATIVE_HANDLE_PROPERTY)?;
        let value_ref = &***value_box;
        // We must create the root after all failable operations.
        let owner = wrapper.root(cx);
        // We're unsafely assuming that `self.owner` will maintain a reference to the JsBox
        // containing the storage referenced by `self.value_ref`.
        // N-API won't let us put a JsBox in a Root, so this indirection is necessary.
        // Once we believe the JsBox is kept alive, the safety is the same as for
        // BorrowedJsBoxedBridgeHandle.
        Ok(Self {
            owner,
            value_ref: unsafe { extend_lifetime(value_ref) },
        })
    }
}

impl<T: Send + Sync + 'static> Deref for PersistentBorrowedJsBoxedBridgeHandle<T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.value_ref
    }
}

impl<T: Send + Sync + 'static> Finalize for PersistentBorrowedJsBoxedBridgeHandle<T> {
    fn finalize<'a, C: Context<'a>>(self, cx: &mut C) {
        self.owner.finalize(cx)
    }
}

/// Synchronous borrow of `&'a T` from a `JsArray` of wrappers with `_nativeHandle: JsBox<T>`.
///
/// Modeled after `PersistentArrayOfBorrowedJsBoxedBridgeHandles` but for sync contexts.
///
/// Holds the array `Handle<'a, JsArray>` so wrappers (and their `JsBox<T>`) remain reachable
/// for the lifetime `'a` of the current Neon handle scope.
pub struct ArrayOfBorrowedJsBoxedBridgeHandles<'a, T> {
    // Explicitly show the ownership relationship of the parent array for lifetime of the struct.
    _owner: Handle<'a, JsArray>,
    value_refs: Vec<&'a T>,
}

impl<'a, T: BridgeHandle<Strategy = Immutable<T>>> ArrayOfBorrowedJsBoxedBridgeHandles<'a, T> {
    /// Creates a new array of borrowed handles from a JavaScript array.
    ///
    /// The array must contain objects with a `_nativeHandle` property pointing to a boxed Rust value.
    pub(crate) fn new(cx: &mut impl Context<'a>, array: Handle<'a, JsArray>) -> NeonResult<Self> {
        let len = array.len(cx);
        let value_refs = (0..len)
            .map(|i| {
                let element: Handle<JsObject> = array.get(cx, i)?;
                let value_box: Handle<DefaultJsBox<T>> = element.get(cx, NATIVE_HANDLE_PROPERTY)?;
                // Use as_inner() to get a reference with lifetime 'a (the handle scope)
                // This is safe because the array handle keeps everything alive for 'a, and the handle is
                // immutable so we should not have any aliasing issues.
                let value_ref: &'a T = value_box.as_inner();
                Ok(value_ref)
            })
            .collect::<NeonResult<Vec<&'a T>>>()?;
        Ok(Self {
            _owner: array,
            value_refs,
        })
    }

    pub(crate) fn value_refs(&self) -> &[&T] {
        &self.value_refs
    }
}

/// Safely persists an array of boxed Rust values by treating the array as a GC root.
///
/// The array must contain wrapper objects that refer to an underlying `JsBox<T>`.
///
/// A `PersistentArrayOfBorrowedJsBoxedBridgeHandles` **cannot be dropped**; instead, it must be
/// explicitly finalized in a JavaScript context, as it contains a [`neon::handle::Root`].
pub struct PersistentArrayOfBorrowedJsBoxedBridgeHandles<T: Send + Sync + 'static> {
    owner: Root<JsArray>,
    // We're unsafely assuming that `owner` will the boxed references in `value_refs` alive.
    // `owner` can't be deallocated out from under us, but it could be mutated.
    value_refs: Vec<&'static T>,
}

impl<T: BridgeHandle<Strategy = Immutable<T>> + Sync>
    PersistentArrayOfBorrowedJsBoxedBridgeHandles<T>
{
    /// Persists `array`, assuming it does in fact contain an array of objects referencing a boxed
    /// Rust value under the `_nativeHandle` property.
    ///
    /// Note that this only works for immutable handles, since
    /// `PersistentArrayOfBorrowedJsBoxedBridgeHandles` does not allow customizing how the boxes are
    /// accessed.
    pub(crate) fn new<'a>(cx: &mut impl Context<'a>, array: Handle<JsArray>) -> NeonResult<Self> {
        let len = array.len(cx);
        let value_refs = (0..len)
            .map(|i| {
                let element: Handle<JsObject> = array.get(cx, i)?;
                let value_box: Handle<DefaultJsBox<T>> = element.get(cx, NATIVE_HANDLE_PROPERTY)?;
                // We're unsafely assuming that
                // (1) the JS array will not be modified while the
                //     PersistentArrayOfBorrowedJsBoxedBridgeHandles is in use.
                // (2) each object in the array will continue to reference the JsBox we are
                //     borrowing from below.
                // Once we believe the JsBox is kept alive, the safety is the same as for
                // BorrowedJsBoxedBridgeHandle.
                Ok(unsafe { extend_lifetime::<'_, 'static, T>(&**value_box) })
            })
            .collect::<NeonResult<Vec<&'static T>>>()?;

        // We must create the root after all failable operations.
        let owner = array.root(cx);
        Ok(Self { owner, value_refs })
    }

    pub(crate) fn value_refs(&self) -> &[&T] {
        &self.value_refs
    }
}

impl<T: Send + Sync + 'static> Finalize for PersistentArrayOfBorrowedJsBoxedBridgeHandles<T> {
    fn finalize<'a, C: Context<'a>>(self, cx: &mut C) {
        self.owner.finalize(cx)
    }
}

impl<'storage, 'context: 'storage, T: 'static + Send + Sync> ArgTypeInfo<'storage, 'context>
    for BridgeHandleRef<'storage, T>
where
    &'storage T: ArgTypeInfo<'storage, 'context>,
{
    type ArgType = <&'storage T as ArgTypeInfo<'storage, 'context>>::ArgType;
    type StoredType = <&'storage T as ArgTypeInfo<'storage, 'context>>::StoredType;
    fn borrow(
        cx: &mut FunctionContext<'context>,
        foreign: Handle<'context, Self::ArgType>,
    ) -> NeonResult<Self::StoredType> {
        <&'storage T>::borrow(cx, foreign)
    }

    fn load_from(stored: &'storage mut Self::StoredType) -> Self {
        <&'storage T>::load_from(stored).into()
    }
    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        <&'storage T>::register_ts_ffi_type(ctx)
    }
}
impl<'storage, T: 'static + Send + Sync> AsyncArgTypeInfo<'storage> for BridgeHandleRef<'storage, T>
where
    &'storage T: AsyncArgTypeInfo<'storage>,
{
    type ArgType = <&'storage T as AsyncArgTypeInfo<'storage>>::ArgType;
    type StoredType = <&'storage T as AsyncArgTypeInfo<'storage>>::StoredType;
    fn save_async_arg<'context>(
        cx: &mut FunctionContext<'context>,
        foreign: Handle<'context, Self::ArgType>,
    ) -> NeonResult<Self::StoredType> {
        <&'storage T as AsyncArgTypeInfo<'storage>>::save_async_arg(cx, foreign)
    }

    fn load_async_arg(stored: &'storage mut Self::StoredType) -> Self {
        <&'storage T as AsyncArgTypeInfo<'storage>>::load_async_arg(stored).into()
    }

    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        <&'storage T as AsyncArgTypeInfo<'storage>>::register_ts_ffi_type(ctx)
    }
}
#[cfg(feature = "metadata")]
impl<'a, T: 'static + Send + Sync> NiceArgConverter for BridgeHandleRef<'a, T>
where
    &'a T: NiceArgConverter,
{
    fn register_ts_arg_converter(ctx: &mut TsMetadataContext) -> TsArgConverter {
        <&'a T>::register_ts_arg_converter(ctx)
    }
}

impl<'storage, T: BridgeHandle<Strategy = Immutable<T>> + Sync> AsyncArgTypeInfo<'storage>
    for &'storage [&'storage T]
{
    type ArgType = JsArray;
    type StoredType = PersistentArrayOfBorrowedJsBoxedBridgeHandles<T>;
    fn save_async_arg(
        cx: &mut FunctionContext,
        foreign: Handle<Self::ArgType>,
    ) -> NeonResult<Self::StoredType> {
        PersistentArrayOfBorrowedJsBoxedBridgeHandles::new(cx, foreign)
    }
    fn load_async_arg(stored: &'storage mut Self::StoredType) -> Self {
        stored.value_refs()
    }
    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        format!("Array<Wrapper<{}>>", T::register_ts_ffi_type(ctx))
    }
}

impl<'storage, 'context: 'storage, T: BridgeHandle<Strategy = Immutable<T>> + Sync>
    ArgTypeInfo<'storage, 'context> for &'storage [&'storage T]
{
    type ArgType = JsArray;
    type StoredType = ArrayOfBorrowedJsBoxedBridgeHandles<'context, T>;

    fn borrow(
        cx: &mut FunctionContext<'context>,
        foreign: Handle<'context, Self::ArgType>,
    ) -> NeonResult<Self::StoredType> {
        ArrayOfBorrowedJsBoxedBridgeHandles::new(cx, foreign)
    }

    fn load_from(stored: &'storage mut Self::StoredType) -> Self {
        stored.value_refs()
    }

    #[cfg(feature = "metadata")]
    fn register_ts_ffi_type(ctx: &mut TsMetadataContext) -> String {
        format!("Array<Wrapper<{}>>", T::register_ts_ffi_type(ctx))
    }
}

/// Loads a Rust value from a wrapper JavaScript object and clones it.
///
/// Note that this is currently only implemented for mutable values, where cloning protects against
/// unwanted changes. Immutable values should use borrows instead.
fn clone_from_wrapper<'a, T: BridgeHandle<Strategy = Mutable<T>> + Clone>(
    cx: &mut impl Context<'a>,
    wrapper: Handle<'a, JsObject>,
) -> NeonResult<T> {
    let borrow = BorrowedJsBoxedBridgeHandle::from_wrapper(cx, wrapper, RefCell::<T>::borrow)?;
    Ok(borrow.deref().clone())
}

/// Clones each element in an array of JavaScript wrappers around Rust values.
///
/// Note that this is currently only implemented for mutable values, where cloning protects against
/// unwanted changes. Immutable values should use borrows instead.
pub fn clone_from_array_of_wrappers<'a, T: BridgeHandle<Strategy = Mutable<T>> + Clone>(
    cx: &mut impl Context<'a>,
    array: Handle<'_, JsArray>,
) -> NeonResult<Vec<T>> {
    let len = array.len(cx);
    (0..len)
        .map(|i| {
            let wrapper: Handle<JsObject> = array.get(cx, i)?;
            clone_from_wrapper(cx, wrapper)
        })
        .collect()
}

/// Implementation of [`bridge_as_handle`](crate::support::bridge_as_handle) for Node.
#[macro_export]
macro_rules! node_bridge_as_handle {
    ( $typ:ty as false $(, $($_:tt)*)? ) => {};
    ( $typ:ty as $node_name:ident $(, mut = false)? ) => {
        ::paste::paste! {
            impl node::BridgeHandle for $typ {
                type Strategy = node::Immutable<Self>;
                #[cfg(feature = "metadata")]
                fn register_ts_ffi_type(ctx: &mut $crate::metadata::node::TsMetadataContext) -> String {
                    ctx.opaque_types.insert(stringify!($typ).into());
                    stringify!($typ).into()
                }
            }
        }

        // ArgTypeInfo already has a blanket impl (SimpleArgTypeInfo),
        // so we have to declare this explicitly.
        impl<'storage, 'context: 'storage> node::ArgTypeInfo<'storage, 'context>
            for &'storage $typ
        {
            type ArgType = node::JsObject;
            type StoredType = node::BorrowedJsBoxedBridgeHandle<'context, &'context $typ>;
            fn borrow(
                cx: &mut node::FunctionContext<'context>,
                foreign: node::Handle<'context, Self::ArgType>,
            ) -> node::NeonResult<Self::StoredType> {
                Self::StoredType::from_wrapper(cx, foreign, std::convert::identity)
            }
            fn load_from(stored: &'storage mut Self::StoredType) -> Self {
                &*stored
            }
            #[cfg(feature = "metadata")]
            fn register_ts_ffi_type(ctx: &mut $crate::metadata::node::TsMetadataContext) -> String {
                format!("Wrapper<{}>", <$typ as $crate::node::BridgeHandle>::register_ts_ffi_type(ctx))
            }
        }

        #[cfg(feature = "metadata")]
        impl $crate::node::NiceArgConverter for &$typ {
            fn register_ts_arg_converter(
                ctx: &mut $crate::metadata::node::TsMetadataContext
            ) -> $crate::metadata::node::TsArgConverter {
                let ty = format!("Native.Wrapper<Native.{}>", <$typ as $crate::node::BridgeHandle>::register_ts_ffi_type(ctx));
                $crate::metadata::node::TsArgConverter {
                    nice_type: ty.clone(),
                    ffi_type: ty.clone(),
                    converter_function: "identity".to_string(),
                }
            }
        }

        // And likewise for AsyncArgTypeInfo.
        impl<'storage> node::AsyncArgTypeInfo<'storage> for &'storage $typ {
            type ArgType = node::JsObject;
            type StoredType = node::PersistentBorrowedJsBoxedBridgeHandle<$typ>;
            fn save_async_arg(
                cx: &mut node::FunctionContext,
                foreign: node::Handle<Self::ArgType>,
            ) -> node::NeonResult<Self::StoredType> {
                Self::StoredType::new(cx, foreign)
            }
            fn load_async_arg(stored: &'storage mut Self::StoredType) -> Self {
                &*stored
            }
            #[cfg(feature = "metadata")]
            fn register_ts_ffi_type(ctx: &mut $crate::metadata::node::TsMetadataContext) -> String {
                format!("Wrapper<{}>", <$typ as $crate::node::BridgeHandle>::register_ts_ffi_type(ctx))
            }
        }
    };
    ( $typ:ty as $node_name:ident, mut = true ) => {
        ::paste::paste! {
            impl node::BridgeHandle for $typ {
                type Strategy = node::Mutable<Self>;

                #[cfg(feature = "metadata")]
                fn register_ts_ffi_type(ctx: &mut $crate::metadata::node::TsMetadataContext) -> String {
                    ctx.opaque_types.insert(stringify!($typ).into());
                    stringify!($typ).into()
                }
            }
        }

        // ArgTypeInfo already has a blanket impl (SimpleArgTypeInfo),
        // so we have to declare these explicitly.
        impl<'storage, 'context: 'storage> node::ArgTypeInfo<'storage, 'context>
            for &'storage $typ
        {
            type ArgType = node::JsObject;
            type StoredType =
                node::BorrowedJsBoxedBridgeHandle<'context, std::cell::Ref<'context, $typ>>;
            fn borrow(
                cx: &mut node::FunctionContext<'context>,
                foreign: node::Handle<'context, Self::ArgType>,
            ) -> node::NeonResult<Self::StoredType> {
                Self::StoredType::from_wrapper(cx, foreign, std::cell::RefCell::borrow)
            }
            fn load_from(stored: &'storage mut Self::StoredType) -> Self {
                &*stored
            }
            #[cfg(feature = "metadata")]
            fn register_ts_ffi_type(ctx: &mut $crate::metadata::node::TsMetadataContext) -> String {
                format!("Wrapper<{}>", <$typ as $crate::node::BridgeHandle>::register_ts_ffi_type(ctx))
            }
        }
        impl<'storage, 'context: 'storage> node::ArgTypeInfo<'storage, 'context>
            for &'storage mut $typ
        {
            type ArgType = node::JsObject;
            type StoredType =
                node::BorrowedJsBoxedBridgeHandle<'context, std::cell::RefMut<'context, $typ>>;
            fn borrow(
                cx: &mut node::FunctionContext<'context>,
                foreign: node::Handle<'context, Self::ArgType>,
            ) -> node::NeonResult<Self::StoredType> {
                Self::StoredType::from_wrapper(cx, foreign, std::cell::RefCell::borrow_mut)
            }
            fn load_from(stored: &'storage mut Self::StoredType) -> Self {
                &mut *stored
            }
            #[cfg(feature = "metadata")]
            fn register_ts_ffi_type(ctx: &mut $crate::metadata::node::TsMetadataContext) -> String {
                format!("Wrapper<{}>", <$typ as $crate::node::BridgeHandle>::register_ts_ffi_type(ctx))
            }
        }
    };
    ( $typ:ty $(, mut = $_:tt)?) => {
        ::paste::paste! {
            $crate::node_bridge_as_handle!($typ as $typ $(, mut = $_)?);
        }
    };
}
