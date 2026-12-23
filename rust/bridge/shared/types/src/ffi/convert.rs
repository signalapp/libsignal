//
// Copyright 2020-2022 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

use std::collections::HashMap;
use std::ffi::{CStr, c_char, c_uchar};
use std::fmt::Display;
use std::hash::BuildHasher;
use std::num::{NonZeroU64, ParseIntError};
use std::ops::Deref;

use itertools::Itertools as _;
use libsignal_account_keys::{AccountEntropyPool, InvalidAccountEntropyPool};
use libsignal_net_chat::api::registration::PushToken;
use libsignal_net_chat::api::{ChallengeOption, UploadForm};
use libsignal_net_chat::grpc::keys::{DeviceSpecifier, PreKeysResponse};
use libsignal_net_chat::stream_util::BulkPolledStreamTerminationReason;
use paste::paste;
use uuid::Uuid;
use zkgroup::groups::GroupSendFullToken;
use zkgroup::profiles::ProfileKeyVersion;
use zkgroup::{PROFILE_KEY_VERSION_ENCODED_LEN, ZkGroupDeserializationFailure};

use super::*;
use crate::crypto::RandomNumberGenerator;
use crate::ffi;
use crate::ffi::FfiInputStreamStruct;
use crate::io::{FfiSyncInputStreamStruct, InputStream, SyncInputStream};
use crate::net::chat::{
    ChatListener, FfiChatListenerStruct, FfiProvisioningListenerStruct, ProvisioningListener,
    ReceiptLevelHashMap,
};
use crate::net::registration::{
    ConnectChatBridge, RegistrationCreateSessionRequest, RegistrationPushToken,
};
use crate::protocol::StrictPreKeyId;
use crate::protocol::storage::{
    FfiIdentityKeyStoreStruct, FfiKyberPreKeyStoreStruct, FfiPreKeyStoreStruct,
    FfiSenderKeyStoreStruct, FfiSessionStoreStruct, FfiSignedPreKeyStoreStruct,
};
use crate::support::{
    Array, AsType, BridgeHandleRef, BridgeVec, BridgedCallbacks, DisplayIntLabel,
    FixedLengthBincodeSerializable, IllegalArgumentError, Serialized, U31, U53, U63,
    extend_lifetime,
};

#[cfg(feature = "metadata")]
mod metadata {
    use crate::metadata::NiceType;
    pub use crate::metadata::ffi::*;

    pub trait NiceArgConverter {
        fn register_swift_arg_converter(ctx: &mut SwiftMetadataContext) -> SwiftArgConverter;
        fn register_swift_nice_type(ctx: &mut SwiftMetadataContext) -> NiceType {
            Self::register_swift_arg_converter(ctx).nice_type
        }
    }
    pub trait NiceResultConverter {
        fn register_swift_result_converter(ctx: &mut SwiftMetadataContext) -> SwiftReturnConverter;
        fn register_swift_nice_type(ctx: &mut SwiftMetadataContext) -> NiceType {
            Self::register_swift_result_converter(ctx).nice_type
        }
    }
}
#[cfg(feature = "metadata")]
pub use metadata::*;
macro_rules! nice_identity_arg_converter {
    ($typ:ty, $swift:expr) => {
        #[cfg(feature = "metadata")]
        impl NiceArgConverter for $typ {
            fn register_swift_arg_converter(_ctx: &mut SwiftMetadataContext) -> SwiftArgConverter {
                SwiftArgConverter {
                    nice_type: $swift.into(),
                    converter_type: format!("IdentityArgConverter<{}>", $swift),
                }
            }
        }
    };
}
macro_rules! nice_identity_result_converter {
    ($typ:ty, $swift:expr) => {
        #[cfg(feature = "metadata")]
        impl NiceResultConverter for $typ {
            fn register_swift_result_converter(
                _ctx: &mut SwiftMetadataContext,
            ) -> SwiftReturnConverter {
                SwiftReturnConverter {
                    nice_type: $swift.into(),
                    converter_type: format!("IdentityResultConverter<{}>", $swift),
                }
            }
        }
    };
}

/// Converts arguments from their FFI form to their Rust form.
///
/// `ArgTypeInfo` has two required methods: `borrow` and `load_from`. The use site looks like this:
///
/// ```
/// # use libsignal_bridge_types::ffi::*;
/// # struct Foo;
/// # impl SimpleArgTypeInfo for Foo {
/// #     type ArgType = isize;
/// #     fn convert_from(foreign: isize) -> SignalFfiResult<Self> { Ok(Foo) }
/// # }
/// # fn main() -> SignalFfiResult<()> {
/// #     let ffi_arg = 2;
/// let mut ffi_arg_borrowed = Foo::borrow(ffi_arg)?;
/// let rust_arg = Foo::load_from(&mut ffi_arg_borrowed);
/// #     Ok(())
/// # }
/// ```
///
/// `ArgTypeInfo` is used to implement the `bridge_fn` macro, but can also be used outside it.
///
/// If the Rust type can be directly loaded from `ArgType` with no local storage or lifetime needed,
/// implement [`SimpleArgTypeInfo`] instead.
///
/// Implementers should also see the `ffi_arg_type` macro in `convert.rs`.
pub trait ArgTypeInfo<'storage>: ArgTypeInfoBase {
    /// Local storage for the argument (ideally borrowed rather than copied).
    type StoredType: 'storage;
    /// "Borrows" the data in `foreign`, usually to establish a local lifetime or owning type.
    fn borrow(foreign: Self::ArgType) -> SignalFfiResult<Self::StoredType>;
    /// Loads the Rust value from the data that's been `stored` by [`borrow()`](Self::borrow()).
    fn load_from(stored: &'storage mut Self::StoredType) -> Self;
}

/// Contains the lifetime-invariant parts of [`ArgTypeInfo`].
///
/// If the Rust type can be directly loaded from `ArgType` with no local storage or lifetime needed,
/// implement [`SimpleArgTypeInfo`] instead.
pub trait ArgTypeInfoBase: Sized {
    /// The FFI form of the argument (e.g. `std::ffi::c_uchar`).
    type ArgType: IsCType;
}

/// A simpler interface for [`ArgTypeInfo`] for when no local storage is needed.
///
/// This trait is easier to use when writing FFI functions manually:
///
/// ```
/// # use libsignal_bridge_types::ffi::*;
/// # struct Foo;
/// impl SimpleArgTypeInfo for Foo {
///     type ArgType = isize;
///     fn convert_from(foreign: isize) -> SignalFfiResult<Self> {
///         // ...
///         # Ok(Foo)
///     }
/// }
///
/// # fn main() -> SignalFfiResult<()> {
/// #     let ffi_arg = 2;
/// let rust_arg = Foo::convert_from(ffi_arg)?;
/// #     Ok(())
/// # }
/// ```
///
/// However, some types do need the full flexibility of `ArgTypeInfo`.
pub trait SimpleArgTypeInfo: Sized {
    /// The FFI form of the argument (e.g. `std::ffi::c_uchar`).
    type ArgType: IsCType;
    /// Converts the data in `foreign` to the Rust type.
    fn convert_from(foreign: Self::ArgType) -> SignalFfiResult<Self>;
}
impl<T: SimpleArgTypeInfo> ArgTypeInfoBase for T {
    type ArgType = <Self as SimpleArgTypeInfo>::ArgType;
}
impl<'a, T> ArgTypeInfo<'a> for T
where
    T: SimpleArgTypeInfo + 'a,
{
    type StoredType = Option<Self>;
    fn borrow(foreign: Self::ArgType) -> SignalFfiResult<Self::StoredType> {
        Ok(Some(Self::convert_from(foreign)?))
    }
    fn load_from(stored: &'a mut Self::StoredType) -> Self {
        stored.take().expect("only called once")
    }
}

/// A variation of [`ArgTypeInfo`] for callback results.
///
/// All [`SimpleArgTypeInfo`] implementations are reusable for this, but the general [`ArgTypeInfo`]
/// allows borrowing from the foreign value and a callback result can't do that.
pub trait CallbackResultTypeInfo: Sized {
    /// The FFI form of the argument (e.g. `std::ffi::c_uchar`).
    type ResultType: IsCType;
    /// Converts the data in `foreign` to the Rust type.
    fn convert_from_callback(foreign: Self::ResultType) -> SignalFfiResult<Self>;
}

impl<T: SimpleArgTypeInfo> CallbackResultTypeInfo for T {
    type ResultType = <Self as SimpleArgTypeInfo>::ArgType;

    fn convert_from_callback(foreign: Self::ResultType) -> SignalFfiResult<Self> {
        T::convert_from(foreign)
    }
}

impl CallbackResultTypeInfo for () {
    type ResultType = std::ffi::c_void;
    fn convert_from_callback(_foreign: Self::ResultType) -> SignalFfiResult<Self> {
        Ok(())
    }
}

/// Converts result values from their Rust form to their FFI form.
///
/// `ResultTypeInfo` is used to implement the `bridge_fn` macro, but can also be used outside it.
///
/// ```
/// # use libsignal_bridge_types::ffi::*;
/// # struct Foo;
/// # impl ResultTypeInfo for Foo {
/// #     type ResultType = isize;
/// #     fn convert_into(self) -> SignalFfiResult<isize> { Ok(1) }
/// # }
/// # fn main() -> SignalFfiResult<()> {
/// #     let rust_result = Foo;
/// let ffi_result = rust_result.convert_into()?;
/// #     Ok(())
/// # }
/// ```
pub trait ResultTypeInfo: Sized {
    /// The FFI form of the result (e.g. `std::ffi::c_uchar`).
    type ResultType: IsCType;
    /// Converts the data in `self` to the FFI type, similar to `try_into()`.
    fn convert_into(self) -> SignalFfiResult<Self::ResultType>;
}

impl ArgTypeInfoBase for &'_ [u8] {
    type ArgType = BorrowedSliceOf<c_uchar>;
}
impl<'a> ArgTypeInfo<'a> for &'a [u8] {
    type StoredType = Self::ArgType;
    fn borrow(foreign: Self::ArgType) -> SignalFfiResult<Self::StoredType> {
        // Check preconditions up front.
        unsafe { foreign.as_slice()? };
        Ok(foreign)
    }
    fn load_from(stored: &'a mut Self::StoredType) -> Self {
        unsafe { stored.as_slice().expect("checked earlier") }
    }
}
#[cfg(feature = "metadata")]
impl NiceArgConverter for &[u8] {
    fn register_swift_arg_converter(_ctx: &mut SwiftMetadataContext) -> SwiftArgConverter {
        SwiftArgConverter {
            nice_type: "Data".to_string(),
            converter_type: "DataConverter".to_string(),
        }
    }
}

impl ArgTypeInfoBase for &'_ mut [u8] {
    type ArgType = BorrowedMutableSliceOf<c_uchar>;
}
impl<'a> ArgTypeInfo<'a> for &'a mut [u8] {
    type StoredType = Self::ArgType;
    fn borrow(mut foreign: Self::ArgType) -> SignalFfiResult<Self::StoredType> {
        // Check preconditions up front.
        unsafe { foreign.as_slice_mut()? };
        Ok(foreign)
    }
    fn load_from(stored: &'a mut Self::StoredType) -> Self {
        unsafe { stored.as_slice_mut().expect("checked earlier") }
    }
}

impl ResultTypeInfo for &'_ mut [u8] {
    type ResultType = BorrowedMutableSliceOf<c_uchar>;

    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        Ok(BorrowedMutableSliceOf {
            base: self.as_mut_ptr(),
            length: self.len(),
        })
    }
}

impl<'a> ArgTypeInfoBase for crate::support::ServiceIdSequence<'a> {
    type ArgType = <&'a [u8] as ArgTypeInfoBase>::ArgType;
}
impl<'a> ArgTypeInfo<'a> for crate::support::ServiceIdSequence<'a> {
    type StoredType = Self::ArgType;

    fn borrow(foreign: Self::ArgType) -> SignalFfiResult<Self::StoredType> {
        <&'a [u8]>::borrow(foreign)
    }

    fn load_from(stored: &'a mut Self::StoredType) -> Self {
        let buffer = <&'a [u8]>::load_from(stored);
        Self::parse(buffer)
    }
}

impl SimpleArgTypeInfo for Vec<u8> {
    type ArgType = BorrowedSliceOf<u8>;

    fn convert_from(foreign: Self::ArgType) -> SignalFfiResult<Self> {
        Ok(unsafe { foreign.as_slice() }?.to_vec())
    }
}
#[cfg(feature = "metadata")]
impl NiceArgConverter for Vec<u8> {
    fn register_swift_arg_converter(ctx: &mut SwiftMetadataContext) -> SwiftArgConverter {
        <&[u8]>::register_swift_arg_converter(ctx)
    }
}

impl ArgTypeInfoBase for &'_ [&'_ [u8]] {
    type ArgType = BorrowedSliceOf<BorrowedSliceOf<u8>>;
}
impl<'a> ArgTypeInfo<'a> for &'a [&'a [u8]] {
    type StoredType = Vec<&'a [u8]>;

    fn borrow(foreign: Self::ArgType) -> SignalFfiResult<Self::StoredType> {
        let slices = unsafe { foreign.as_slice()? };
        slices
            .iter()
            .map(|next| unsafe {
                let next_slice = next.as_slice()?;
                // The lifetime of `next.as_slice()` is tied to the lifetime of `slices`. However,
                // we expect all of the slices in the argument to outlive this function call. (We
                // could make this safer by following the Java bridge in providing the parameter as
                // a reference rather than a value, at the expense of making the ArgTypeInfo traits
                // more complicated.)
                //
                // We *do* know that 'a won't outlive the function call, because ArgTypeInfo
                // constrains its 'a to the lifetime of the storage. That's why we're not using
                // SimpleArgTypeInfo here, even though we could.
                Ok(extend_lifetime::<'_, 'a, _>(next_slice))
            })
            .collect()
    }

    fn load_from(stored: &'a mut Self::StoredType) -> Self {
        stored
    }
}

impl SimpleArgTypeInfo for Vec<Vec<u8>> {
    type ArgType = BorrowedSliceOf<BorrowedSliceOf<u8>>;

    fn convert_from(foreign: Self::ArgType) -> SignalFfiResult<Self> {
        let slices = unsafe { foreign.as_slice()? };
        slices
            .iter()
            .map(|next| Ok(unsafe { next.as_slice()? }.to_vec()))
            .collect()
    }
}

impl<T: ArgTypeInfoBase> ArgTypeInfoBase for BridgeVec<T> {
    type ArgType = BorrowedSliceOf<T::ArgType>;
}
impl<'a, T: ArgTypeInfo<'a>> ArgTypeInfo<'a> for BridgeVec<T> {
    type StoredType = Vec<T::StoredType>;

    fn borrow(foreign: Self::ArgType) -> SignalFfiResult<Self::StoredType> {
        let mut out = Vec::with_capacity(foreign.length);
        for borrowed in unsafe { foreign.as_slice()? } {
            let owned = unsafe {
                // SAFETY: ArgTypes are C types, which means they _morally_ implement Copy.
                (borrowed as *const T::ArgType).read()
            };
            out.push(T::borrow(owned)?);
        }
        Ok(out)
    }

    fn load_from(stored: &'a mut Self::StoredType) -> Self {
        BridgeVec(stored.iter_mut().map(T::load_from).collect())
    }
}
#[cfg(feature = "metadata")]
impl<T: NiceArgConverter + ArgTypeInfo<'static>> NiceArgConverter for BridgeVec<T> {
    fn register_swift_arg_converter(ctx: &mut SwiftMetadataContext) -> SwiftArgConverter {
        let t = T::register_swift_arg_converter(ctx);
        let borrowed_slice = <BorrowedSliceOf<T::ArgType> as IsCType>::register_c_type(ctx);
        SwiftArgConverter {
            nice_type: format!("[{}]", t.nice_type),
            converter_type: format!(
                "ArrayArgConverter<{}, {}>",
                t.converter_type,
                borrowed_slice.swift_name(),
            ),
        }
    }
}

impl<T: ResultTypeInfo> ResultTypeInfo for BridgeVec<T> {
    type ResultType = OwnedBufferOfMaxAligned<T::ResultType>;

    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        const {
            assert!(
                std::mem::align_of::<T>() <= OwnedBufferOfMaxAligned::<T::ResultType>::ALIGNMENT
            );
        }
        let length = self.0.len();
        let layout = OwnedBufferOfMaxAligned::<T::ResultType>::layout_for_count(length);
        if layout.size() == 0 {
            for x in self.0 {
                x.convert_into()?;
            }
            return Ok(OwnedBufferOfMaxAligned {
                base: std::ptr::null_mut(),
                length,
                size_bytes: 0,
            });
        }
        debug_assert_eq!(
            layout.align(),
            OwnedBufferOfMaxAligned::<T::ResultType>::ALIGNMENT
        );
        debug_assert_eq!(
            layout,
            OwnedBufferOfMaxAligned::<std::ffi::c_void>::layout_for_size_bytes(layout.size())
        );
        // TODO: leaks memory on error, just like pair
        let base = unsafe {
            // SAFETY: we've checked that layout.size != 0
            std::alloc::alloc(layout)
        };
        if base.is_null() {
            std::alloc::handle_alloc_error(layout);
        }
        let base = base as *mut T::ResultType;
        for (i, value) in self.0.into_iter().enumerate() {
            let value = value.convert_into()?;
            assert!(i < length);
            unsafe {
                // SAFETY: this resulting pointer will be in bounds
                let ptr = base.add(i);
                ptr.write(value);
            }
        }
        Ok(OwnedBufferOfMaxAligned {
            base,
            length,
            size_bytes: layout.size(),
        })
    }
}
#[cfg(feature = "metadata")]
impl<T: NiceResultConverter + ResultTypeInfo> NiceResultConverter for BridgeVec<T> {
    fn register_swift_result_converter(ctx: &mut SwiftMetadataContext) -> SwiftReturnConverter {
        let t = T::register_swift_result_converter(ctx);
        let buffer = <OwnedBufferOfMaxAligned<T::ResultType> as IsCType>::register_c_type(ctx);
        SwiftReturnConverter {
            nice_type: format!("[{}]", t.nice_type),
            converter_type: format!(
                "ArrayReturnConverter<{}, {}>",
                t.converter_type,
                buffer.swift_name()
            ),
        }
    }
}

impl SimpleArgTypeInfo for DeviceId {
    type ArgType = u8;

    fn convert_from(foreign: Self::ArgType) -> SignalFfiResult<Self> {
        DeviceId::new(foreign).map_err(|_| IllegalArgumentError::new("Invalid DeviceId").into())
    }
}
#[cfg(feature = "metadata")]
impl NiceArgConverter for DeviceId {
    fn register_swift_arg_converter(_ctx: &mut SwiftMetadataContext) -> SwiftArgConverter {
        SwiftArgConverter {
            nice_type: "DeviceId".to_string(),
            converter_type: "DeviceIdConverter".to_string(),
        }
    }
}

impl<const LEN: usize> SimpleArgTypeInfo for &mut [u8; LEN] {
    type ArgType = *mut [u8; LEN];
    #[allow(clippy::not_unsafe_ptr_arg_deref)]
    fn convert_from(input: Self::ArgType) -> SignalFfiResult<Self> {
        unsafe { input.as_mut() }.ok_or_else(|| NullPointerError.into())
    }
}

/// `u32::MAX` (`UINT_MAX`, `~0u`) is used to represent `None` here.
impl SimpleArgTypeInfo for Option<u32> {
    type ArgType = u32;
    fn convert_from(foreign: u32) -> SignalFfiResult<Self> {
        if foreign == u32::MAX {
            Ok(None)
        } else {
            Ok(Some(foreign))
        }
    }
}

/// Converts a non-`NULL` C string to a Rust String.
impl SimpleArgTypeInfo for String {
    type ArgType = *const c_char;
    #[allow(clippy::not_unsafe_ptr_arg_deref)]
    fn convert_from(foreign: *const c_char) -> SignalFfiResult<Self> {
        if foreign.is_null() {
            return Err(NullPointerError.into());
        }

        match unsafe { CStr::from_ptr(foreign).to_str() } {
            Ok(s) => Ok(s.to_owned()),
            Err(e) => Err(e.into()),
        }
    }
}
#[cfg(feature = "metadata")]
impl NiceArgConverter for String {
    fn register_swift_arg_converter(_ctx: &mut SwiftMetadataContext) -> SwiftArgConverter {
        SwiftArgConverter {
            nice_type: "String".to_string(),
            converter_type: "StringConverter".to_string(),
        }
    }
}

/// Converts a possibly-`NULL` C string to a Rust String (or `None`).
impl SimpleArgTypeInfo for Option<String> {
    type ArgType = *const c_char;
    fn convert_from(foreign: *const c_char) -> SignalFfiResult<Self> {
        if foreign.is_null() {
            Ok(None)
        } else {
            String::convert_from(foreign).map(Some)
        }
    }
}
#[cfg(feature = "metadata")]
impl NiceArgConverter for Option<String> {
    fn register_swift_arg_converter(_ctx: &mut SwiftMetadataContext) -> SwiftArgConverter {
        SwiftArgConverter {
            nice_type: "String?".to_string(),
            converter_type: "OptionalStringConverter".to_string(),
        }
    }
}

impl SimpleArgTypeInfo for uuid::Uuid {
    type ArgType = super::Uuid;
    #[allow(clippy::not_unsafe_ptr_arg_deref)]
    fn convert_from(foreign: Self::ArgType) -> SignalFfiResult<Self> {
        Ok(uuid::Uuid::from_bytes(foreign.bytes))
    }
}
#[cfg(feature = "metadata")]
impl NiceArgConverter for uuid::Uuid {
    fn register_swift_arg_converter(_ctx: &mut SwiftMetadataContext) -> SwiftArgConverter {
        SwiftArgConverter {
            nice_type: "UUID".to_string(),
            converter_type: "UuidNiceConverter".to_string(),
        }
    }
}

impl ResultTypeInfo for uuid::Uuid {
    type ResultType = super::Uuid;
    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        Ok(super::Uuid {
            bytes: *self.as_bytes(),
        })
    }
}
#[cfg(feature = "metadata")]
impl NiceResultConverter for uuid::Uuid {
    fn register_swift_result_converter(_ctx: &mut SwiftMetadataContext) -> SwiftReturnConverter {
        SwiftReturnConverter {
            nice_type: "UUID".to_string(),
            converter_type: "UuidNiceConverter".to_string(),
        }
    }
}

/// Implements the nice converters for `ServiceId` and its narrower forms, which all cross the
/// bridge as Service-Id-FixedWidthBinary. `$swift` is the Swift type the app sees; its converter is
/// hand-written in NiceBridgingUtils.swift as `<$swift>Converter`.
macro_rules! nice_service_id_arg_converter {
    ($typ:ty, $swift:expr) => {
        #[cfg(feature = "metadata")]
        impl NiceArgConverter for $typ {
            fn register_swift_arg_converter(_ctx: &mut SwiftMetadataContext) -> SwiftArgConverter {
                SwiftArgConverter {
                    nice_type: $swift.into(),
                    converter_type: format!("{}Converter", $swift),
                }
            }
        }
    };
}
macro_rules! nice_service_id_result_converter {
    ($typ:ty, $swift:expr) => {
        #[cfg(feature = "metadata")]
        impl NiceResultConverter for $typ {
            fn register_swift_result_converter(
                _ctx: &mut SwiftMetadataContext,
            ) -> SwiftReturnConverter {
                SwiftReturnConverter {
                    nice_type: $swift.into(),
                    converter_type: format!("{}Converter", $swift),
                }
            }
        }
    };
}

impl SimpleArgTypeInfo for libsignal_protocol::ServiceId {
    type ArgType = *const libsignal_protocol::ServiceIdFixedWidthBinaryBytes;
    #[allow(clippy::not_unsafe_ptr_arg_deref)]
    fn convert_from(foreign: Self::ArgType) -> SignalFfiResult<Self> {
        match unsafe { foreign.as_ref() } {
            Some(array) => {
                libsignal_protocol::ServiceId::parse_from_service_id_fixed_width_binary(array)
                    .ok_or_else(|| {
                        IllegalArgumentError::new("invalid Service-Id-FixedWidthBinary").into()
                    })
            }
            None => Err(NullPointerError.into()),
        }
    }
}
nice_service_id_arg_converter!(ServiceId, "ServiceId");

impl ResultTypeInfo for libsignal_protocol::ServiceId {
    type ResultType = libsignal_protocol::ServiceIdFixedWidthBinaryBytes;
    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        Ok(self.service_id_fixed_width_binary())
    }
}
nice_service_id_result_converter!(ServiceId, "ServiceId");

impl SimpleArgTypeInfo for libsignal_protocol::Aci {
    type ArgType = <libsignal_protocol::ServiceId as SimpleArgTypeInfo>::ArgType;
    fn convert_from(foreign: Self::ArgType) -> SignalFfiResult<Self> {
        libsignal_protocol::ServiceId::convert_from(foreign)?
            .try_into()
            .map_err(|_| IllegalArgumentError::new("not an ACI").into())
    }
}
nice_service_id_arg_converter!(Aci, "Aci");

impl ResultTypeInfo for libsignal_protocol::Aci {
    type ResultType = libsignal_protocol::ServiceIdFixedWidthBinaryBytes;
    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        libsignal_protocol::ServiceId::from(self).convert_into()
    }
}
nice_service_id_result_converter!(Aci, "Aci");

impl SimpleArgTypeInfo for libsignal_protocol::Pni {
    type ArgType = <libsignal_protocol::ServiceId as SimpleArgTypeInfo>::ArgType;
    fn convert_from(foreign: Self::ArgType) -> SignalFfiResult<Self> {
        libsignal_protocol::ServiceId::convert_from(foreign)?
            .try_into()
            .map_err(|_| IllegalArgumentError::new("not a PNI").into())
    }
}

impl ResultTypeInfo for libsignal_protocol::Pni {
    type ResultType = libsignal_protocol::ServiceIdFixedWidthBinaryBytes;
    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        libsignal_protocol::ServiceId::from(self).convert_into()
    }
}
nice_service_id_result_converter!(Pni, "Pni");

fn parse_e164(s: &str) -> SignalFfiResult<libsignal_core::E164> {
    let parsed = s
        .parse()
        .map_err(|_: ParseIntError| IllegalArgumentError::new(format!("{s} is not an e164")))?;
    Ok(parsed)
}

impl SimpleArgTypeInfo for libsignal_core::E164 {
    type ArgType = <String as SimpleArgTypeInfo>::ArgType;
    fn convert_from(e164: Self::ArgType) -> SignalFfiResult<Self> {
        let e164 = String::convert_from(e164)?;
        parse_e164(&e164)
    }
}

impl SimpleArgTypeInfo for Option<libsignal_core::E164> {
    type ArgType = <Option<String> as SimpleArgTypeInfo>::ArgType;
    fn convert_from(e164: Self::ArgType) -> SignalFfiResult<Self> {
        let e164 = Option::<String>::convert_from(e164)?;
        let parsed = e164.as_deref().map(parse_e164).transpose()?;
        Ok(parsed)
    }
}

impl SimpleArgTypeInfo for AccountEntropyPool {
    type ArgType = <String as SimpleArgTypeInfo>::ArgType;

    fn convert_from(foreign: Self::ArgType) -> SignalFfiResult<Self> {
        let string = String::convert_from(foreign)?;
        string.parse().map_err(|e: InvalidAccountEntropyPool| {
            IllegalArgumentError::new(format!("bad account entropy pool: {e}")).into()
        })
    }
}

impl<T> SimpleArgTypeInfo for StrictPreKeyId<T>
where
    T: From<u32>,
{
    type ArgType = u32;

    fn convert_from(foreign: Self::ArgType) -> SignalFfiResult<Self> {
        StrictPreKeyId::try_from(foreign)
            .map_err(|e| IllegalArgumentError::new(e.to_string()).into())
    }
}
#[cfg(feature = "metadata")]
impl<T> NiceArgConverter for StrictPreKeyId<T>
where
    T: From<u32>,
{
    fn register_swift_arg_converter(ctx: &mut SwiftMetadataContext) -> SwiftArgConverter {
        u32::register_swift_arg_converter(ctx)
    }
}

impl SimpleArgTypeInfo for libsignal_net_chat::api::messages::MultiRecipientSendAuthorization {
    type ArgType = BorrowedSliceOf<c_uchar>;

    fn convert_from(foreign: Self::ArgType) -> SignalFfiResult<Self> {
        let slice = unsafe { foreign.as_slice()? };
        // If we ever have more than two options, we won't be able to just use "empty" for one of
        // them, but for now this is convenient.
        if slice.is_empty() {
            Ok(Self::Story)
        } else {
            let token =
                zkgroup::deserialize(slice).map_err(|_: ZkGroupDeserializationFailure| {
                    IllegalArgumentError::new("bad GroupSendFullToken")
                })?;
            Ok(Self::Group(token))
        }
    }
}

macro_rules! zkgroup_serialize_type {
    ($ty:ty, $deser:expr, $swift_ty:expr) => {
        impl SimpleArgTypeInfo for $ty {
            type ArgType = BorrowedSliceOf<c_uchar>;

            fn convert_from(foreign: Self::ArgType) -> SignalFfiResult<Self> {
                let slice = unsafe { foreign.as_slice()? };
                let token = ($deser)(slice).map_err(|_: ZkGroupDeserializationFailure| {
                    IllegalArgumentError::new(concat!("bad ", stringify!($ty)))
                })?;
                Ok(token)
            }
        }
        #[cfg(feature = "metadata")]
        impl NiceArgConverter for $ty {
            fn register_swift_arg_converter(_ctx: &mut SwiftMetadataContext) -> SwiftArgConverter {
                SwiftArgConverter {
                    nice_type: $swift_ty.to_string(),
                    converter_type: format!("ByteArrayConverter<{}>", $swift_ty),
                }
            }
        }
        impl ResultTypeInfo for $ty {
            type ResultType = <Vec<u8> as ResultTypeInfo>::ResultType;
            fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
                zkgroup::serialize(&self).convert_into()
            }
        }
        #[cfg(feature = "metadata")]
        impl NiceResultConverter for $ty {
            fn register_swift_result_converter(
                _ctx: &mut SwiftMetadataContext,
            ) -> SwiftReturnConverter {
                SwiftReturnConverter {
                    nice_type: $swift_ty.to_string(),
                    converter_type: format!("ByteArrayConverter<{}>", $swift_ty),
                }
            }
        }
    };
    ($ty:ty, $swift_ty:expr) => {
        zkgroup_serialize_type!($ty, zkgroup::deserialize, $swift_ty);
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
    type ArgType = <[u8; PROFILE_KEY_VERSION_ENCODED_LEN] as SimpleArgTypeInfo>::ArgType;

    fn convert_from(foreign: Self::ArgType) -> SignalFfiResult<Self> {
        let raw =
            <[u8; PROFILE_KEY_VERSION_ENCODED_LEN] as SimpleArgTypeInfo>::convert_from(foreign)?;
        Ok(ProfileKeyVersion::from_hex_bytes(&raw)
            .map_err(|_| IllegalArgumentError::new("ProfileKeyVersion invalid hex bytes"))?)
    }
}
#[cfg(feature = "metadata")]
impl NiceArgConverter for ProfileKeyVersion {
    fn register_swift_arg_converter(_ctx: &mut SwiftMetadataContext) -> SwiftArgConverter {
        SwiftArgConverter {
            nice_type: "ProfileKeyVersion".into(),
            converter_type: "ProfileKeyVersionArgConverter".into(),
        }
    }
}
impl ResultTypeInfo for ProfileKeyVersion {
    type ResultType = <[u8; PROFILE_KEY_VERSION_ENCODED_LEN] as ResultTypeInfo>::ResultType;

    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        self.hex_bytes().convert_into()
    }
}
#[cfg(feature = "metadata")]
impl NiceResultConverter for ProfileKeyVersion {
    fn register_swift_result_converter(_ctx: &mut SwiftMetadataContext) -> SwiftReturnConverter {
        SwiftReturnConverter {
            nice_type: "ProfileKeyVersion".into(),
            converter_type: "ProfileKeyVersionReturnConverter".into(),
        }
    }
}

impl SimpleArgTypeInfo for Box<[u8]> {
    type ArgType = BorrowedSliceOf<c_uchar>;

    fn convert_from(foreign: Self::ArgType) -> SignalFfiResult<Self> {
        let slice = unsafe { foreign.as_slice()? };
        Ok(slice.into())
    }
}
#[cfg(feature = "metadata")]
impl NiceArgConverter for Box<[u8]> {
    fn register_swift_arg_converter(ctx: &mut SwiftMetadataContext) -> SwiftArgConverter {
        <&[u8]>::register_swift_arg_converter(ctx)
    }
}

impl SimpleArgTypeInfo for Box<[u32]> {
    type ArgType = BorrowedSliceOf<u32>;

    fn convert_from(foreign: Self::ArgType) -> SignalFfiResult<Self> {
        let slice = unsafe { foreign.as_slice()? };
        Ok(slice.into())
    }
}

impl<T> SimpleArgTypeInfo for Vec<StrictPreKeyId<T>>
where
    T: From<u32>,
{
    type ArgType = BorrowedSliceOf<u32>;

    fn convert_from(foreign: Self::ArgType) -> SignalFfiResult<Self> {
        let slice = unsafe { foreign.as_slice()? };
        slice
            .iter()
            .copied()
            .map(StrictPreKeyId::try_from)
            .try_collect()
            .map_err(|e| IllegalArgumentError::new(e.to_string()).into())
    }
}
#[cfg(feature = "metadata")]
impl<T> NiceArgConverter for Vec<StrictPreKeyId<T>>
where
    T: From<u32>,
{
    fn register_swift_arg_converter(ctx: &mut SwiftMetadataContext) -> SwiftArgConverter {
        let borrowed_slice = <BorrowedSliceOf<u32> as IsCType>::register_c_type(ctx);
        SwiftArgConverter {
            nice_type: "[UInt32]".to_string(),
            converter_type: format!(
                "ArrayArgConverter<IdentityArgConverter, {}>",
                borrowed_slice.swift_name()
            ),
        }
    }
}

impl<const LEN: usize> SimpleArgTypeInfo for &'_ [u8; LEN] {
    type ArgType = *const [u8; LEN];
    #[allow(clippy::not_unsafe_ptr_arg_deref)]
    fn convert_from(arg: *const [u8; LEN]) -> SignalFfiResult<Self> {
        unsafe { arg.as_ref() }.ok_or(NullPointerError.into())
    }
}

impl<const LEN: usize> SimpleArgTypeInfo for [u8; LEN] {
    type ArgType = *const [u8; LEN];
    #[allow(clippy::not_unsafe_ptr_arg_deref)]
    fn convert_from(arg: *const [u8; LEN]) -> SignalFfiResult<Self> {
        unsafe { arg.as_ref() }
            .ok_or(NullPointerError.into())
            .copied()
    }
}

#[cfg(feature = "metadata")]
impl<const LEN: usize> NiceArgConverter for [u8; LEN] {
    fn register_swift_arg_converter(ctx: &mut SwiftMetadataContext) -> SwiftArgConverter {
        ctx.fixed_byte_array_lengths.insert(LEN);
        SwiftArgConverter {
            nice_type: "Data".to_string(),
            converter_type: format!(
                "FixedByteArrayConverter<{}>",
                names::fixed_byte_array_helper(LEN)
            ),
        }
    }
}

impl<const LEN: usize> SimpleArgTypeInfo for Option<&'_ [u8; LEN]> {
    type ArgType = *const [u8; LEN];
    #[allow(clippy::not_unsafe_ptr_arg_deref)]
    fn convert_from(arg: Self::ArgType) -> SignalFfiResult<Self> {
        Ok(unsafe { arg.as_ref() })
    }
}

impl<const LEN: usize> SimpleArgTypeInfo for Option<[u8; LEN]> {
    type ArgType = *const [u8; LEN];
    #[allow(clippy::not_unsafe_ptr_arg_deref)]
    fn convert_from(arg: Self::ArgType) -> SignalFfiResult<Self> {
        Ok(unsafe { arg.as_ref() }.copied())
    }
}

#[cfg(feature = "metadata")]
impl<const LEN: usize> NiceArgConverter for Option<[u8; LEN]> {
    fn register_swift_arg_converter(ctx: &mut SwiftMetadataContext) -> SwiftArgConverter {
        ctx.fixed_byte_array_lengths.insert(LEN);
        SwiftArgConverter {
            nice_type: "Data?".to_string(),
            converter_type: format!(
                "OptionalFixedByteArrayConverter<{}>",
                names::fixed_byte_array_helper(LEN)
            ),
        }
    }
}

impl<const LEN: usize> ResultTypeInfo for [u8; LEN] {
    type ResultType = [u8; LEN];
    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        Ok(self)
    }
}

#[cfg(feature = "metadata")]
impl<const LEN: usize> NiceResultConverter for [u8; LEN] {
    fn register_swift_result_converter(ctx: &mut SwiftMetadataContext) -> SwiftReturnConverter {
        ctx.fixed_byte_array_lengths.insert(LEN);
        SwiftReturnConverter {
            nice_type: "Data".to_string(),
            converter_type: format!(
                "FixedByteArrayConverter<{}>",
                names::fixed_byte_array_helper(LEN)
            ),
        }
    }
}

impl<const LEN: usize> ResultTypeInfo for Option<[u8; LEN]> {
    type ResultType = OptionalOf<<[u8; LEN] as ResultTypeInfo>::ResultType>;

    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        Ok(if let Some(x) = self {
            OptionalOf::some(x.convert_into()?)
        } else {
            OptionalOf::NONE
        })
    }
}
#[cfg(feature = "metadata")]
impl<const LEN: usize> NiceResultConverter for Option<[u8; LEN]> {
    fn register_swift_result_converter(ctx: &mut SwiftMetadataContext) -> SwiftReturnConverter {
        let opt = OptionalOf::<<[u8; LEN] as ResultTypeInfo>::ResultType>::register_c_type(ctx);
        let opt = opt.swift_name();
        let ty = <[u8; LEN] as NiceResultConverter>::register_swift_result_converter(ctx);
        SwiftReturnConverter {
            nice_type: format!("{}?", ty.nice_type),
            converter_type: format!("OptionalReturnConverter<{}, {opt}>", ty.converter_type),
        }
    }
}

impl SimpleArgTypeInfo for Box<[String]> {
    type ArgType = BorrowedBytestringArray;
    fn convert_from(foreign: Self::ArgType) -> SignalFfiResult<Self> {
        unsafe { foreign.iter()? }
            .map(|bytes| {
                Ok(std::str::from_utf8(bytes)
                    .map_err(|_| IllegalArgumentError::new("invalid UTF-8"))?
                    .to_owned())
            })
            .try_collect()
    }
}

impl SimpleArgTypeInfo for Option<Box<[u8]>> {
    type ArgType = OptionalBorrowedSliceOf<c_uchar>;

    fn convert_from(foreign: Self::ArgType) -> SignalFfiResult<Self> {
        let OptionalBorrowedSliceOf { present, value } = foreign;
        let slice = present.then(|| unsafe { value.as_slice() }).transpose()?;
        Ok(slice.map(Box::from))
    }
}

impl SimpleArgTypeInfo for libsignal_net::chat::LanguageList {
    type ArgType = <Box<[String]> as SimpleArgTypeInfo>::ArgType;

    fn convert_from(foreign: Self::ArgType) -> SignalFfiResult<Self> {
        let entries: Vec<&str> = unsafe { foreign.iter()? }
            .map(|bytes| {
                std::str::from_utf8(bytes).map_err(|_| IllegalArgumentError::new("invalid UTF-8"))
            })
            .try_collect()?;
        Ok(libsignal_net::chat::LanguageList::parse(&entries)
            .map_err(|_| IllegalArgumentError::new("invalid language in list"))?)
    }
}

impl SimpleArgTypeInfo for &libsignal_account_keys::BackupKey {
    type ArgType = *const crate::net::svrb::BackupKeyBytes;

    #[allow(clippy::not_unsafe_ptr_arg_deref)]
    fn convert_from(arg: Self::ArgType) -> SignalFfiResult<Self> {
        unsafe { arg.as_ref() }
            .ok_or(NullPointerError.into())
            .map(Into::into)
    }
}

macro_rules! bridge_trait {
    ($name:ident, $load:expr) => {
        paste! {
            impl ArgTypeInfoBase for &'_ mut dyn $name {
                type ArgType = crate::ffi::ConstPointer< [<Ffi $name Struct >] >;
            }
            impl<'a> ArgTypeInfo<'a> for &'a mut dyn $name {
                type StoredType = BridgedCallbacks<OwnedCallbackStruct< [<Ffi $name Struct >] >>;
                #[allow(clippy::not_unsafe_ptr_arg_deref)]
                fn borrow(foreign: Self::ArgType) -> SignalFfiResult<Self::StoredType> {
                    match unsafe { foreign.into_inner().as_ref() } {
                        None => Err(NullPointerError.into()),
                        Some(store) => Ok(BridgedCallbacks(OwnedCallbackStruct(store.clone()))),
                    }
                }
                fn load_from(stored: &'a mut Self::StoredType) -> Self {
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
bridge_trait!(InputStream, |x: &'a mut Self::StoredType| &mut x.0);
bridge_trait!(SyncInputStream, |x: &'a mut Self::StoredType| &mut x.0);

impl ArgTypeInfoBase for Box<dyn ChatListener> {
    type ArgType = crate::ffi::ConstPointer<FfiChatListenerStruct>;
}
impl<'a> ArgTypeInfo<'a> for Box<dyn ChatListener> {
    type StoredType = Option<Box<dyn ChatListener>>;
    #[allow(clippy::not_unsafe_ptr_arg_deref)]
    fn borrow(foreign: Self::ArgType) -> SignalFfiResult<Self::StoredType> {
        Ok(Some(unsafe {
            Box::new(OwnedCallbackStruct(
                foreign
                    .into_inner()
                    .as_ref()
                    .ok_or(NullPointerError)?
                    .clone(),
            ))
        }))
    }
    fn load_from(stored: &'a mut Self::StoredType) -> Self {
        stored.take().expect("not previously taken")
    }
}

impl ArgTypeInfoBase for Option<Box<dyn ChatListener>> {
    type ArgType = crate::ffi::ConstPointer<FfiChatListenerStruct>;
}
impl<'a> ArgTypeInfo<'a> for Option<Box<dyn ChatListener>> {
    type StoredType = Option<Box<dyn ChatListener>>;
    #[allow(clippy::not_unsafe_ptr_arg_deref)]
    fn borrow(foreign: Self::ArgType) -> SignalFfiResult<Self::StoredType> {
        Ok(unsafe {
            foreign
                .into_inner()
                .as_ref()
                .map(|f| Box::new(OwnedCallbackStruct(f.clone())) as Box<_>)
        })
    }
    fn load_from(stored: &'a mut Self::StoredType) -> Self {
        stored.take().map(|b| b as Box<_>)
    }
}

impl ArgTypeInfoBase for Box<dyn ProvisioningListener> {
    type ArgType = crate::ffi::ConstPointer<FfiProvisioningListenerStruct>;
}
impl<'a> ArgTypeInfo<'a> for Box<dyn ProvisioningListener> {
    type StoredType = Option<Box<dyn ProvisioningListener>>;
    #[allow(clippy::not_unsafe_ptr_arg_deref)]
    fn borrow(foreign: Self::ArgType) -> SignalFfiResult<Self::StoredType> {
        Ok(Some(unsafe {
            Box::new(OwnedCallbackStruct(
                foreign
                    .into_inner()
                    .as_ref()
                    .ok_or(NullPointerError)?
                    .clone(),
            ))
        }))
    }
    fn load_from(stored: &'a mut Self::StoredType) -> Self {
        stored.take().expect("not previously taken")
    }
}

impl SimpleArgTypeInfo for Box<dyn ConnectChatBridge> {
    type ArgType = ConstPointer<FfiConnectChatBridgeStruct>;
    fn convert_from(foreign: Self::ArgType) -> SignalFfiResult<Self> {
        let foreign = unsafe { foreign.into_inner().as_ref() }.ok_or(NullPointerError)?;
        Ok(Box::new(FfiConnectChatBridge::new(foreign)?))
    }
}

impl SimpleArgTypeInfo for RegistrationPushToken {
    type ArgType = *const std::ffi::c_char;
    fn convert_from(foreign: Self::ArgType) -> SignalFfiResult<Self> {
        // FFI is only used from Apple platforms.
        Ok(Self::Apn {
            push_token: String::convert_from(foreign)?,
        })
    }
}

impl SimpleArgTypeInfo for RegistrationCreateSessionRequest {
    type ArgType = FfiRegistrationCreateSessionRequest;

    fn convert_from(foreign: Self::ArgType) -> SignalFfiResult<Self> {
        let FfiRegistrationCreateSessionRequest {
            number,
            push_token,
            mcc,
            mnc,
        } = foreign;
        let push_token: Option<String> = SimpleArgTypeInfo::convert_from(push_token)?;

        // The FFI bindings are only used for Swift, which is used on Apple platforms.
        let push_token = push_token.map(|push_token| PushToken::Apn { push_token });

        Ok(Self {
            number: String::convert_from(number)?,
            push_token,
            mcc: SimpleArgTypeInfo::convert_from(mcc)?,
            mnc: SimpleArgTypeInfo::convert_from(mnc)?,
        })
    }
}

impl SimpleArgTypeInfo for crate::net::registration::SignedPublicPreKey {
    type ArgType = FfiSignedPublicPreKey;
    fn convert_from(foreign: Self::ArgType) -> SignalFfiResult<Self> {
        let FfiSignedPublicPreKey {
            key_id,
            public_key_type,
            public_key,
            signature,
        } = foreign;
        let public_key = match &public_key_type {
            FfiPublicKeyType::ECC => <&PublicKey>::convert_from(ConstPointer {
                raw: public_key.cast(),
            })?
            .serialize(),
            FfiPublicKeyType::Kyber => <&kem::PublicKey>::convert_from(ConstPointer {
                raw: public_key.cast(),
            })?
            .serialize(),
        };
        let signature = unsafe { signature.as_slice()? }.into();
        Ok(Self {
            key_id,
            public_key,
            signature,
        })
    }
}

impl SimpleArgTypeInfo for DeviceSpecifier {
    type ArgType = i32;

    fn convert_from(foreign: Self::ArgType) -> SignalFfiResult<Self> {
        if foreign == -1 {
            Ok(DeviceSpecifier::AllDevices)
        } else {
            Ok(DeviceSpecifier::Specific(foreign.try_into().map_err(
                |_| IllegalArgumentError::new("bad DeviceSpecifier"),
            )?))
        }
    }
}
#[cfg(feature = "metadata")]
impl NiceArgConverter for DeviceSpecifier {
    fn register_swift_arg_converter(_ctx: &mut SwiftMetadataContext) -> SwiftArgConverter {
        SwiftArgConverter {
            nice_type: "DeviceSpecifier".to_owned(),
            converter_type: "DeviceSpecifierConverter".to_owned(),
        }
    }
}

impl<T: ResultTypeInfo, E> ResultTypeInfo for Result<T, E>
where
    E: IntoFfiError,
{
    type ResultType = T::ResultType;
    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        T::convert_into(self?)
    }
}

impl<T: IntoFfiError> ResultTypeInfo for crate::support::BridgedError<T> {
    type ResultType = *mut SignalFfiError;

    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        Some(self).convert_into()
    }
}
#[cfg(feature = "metadata")]
impl<T> NiceResultConverter for crate::support::BridgedError<T> {
    fn register_swift_result_converter(_ctx: &mut SwiftMetadataContext) -> SwiftReturnConverter {
        SwiftReturnConverter {
            nice_type: "Error".to_string(),
            converter_type: "ErrorConverter".to_string(),
        }
    }
}

impl<T: IntoFfiError> ResultTypeInfo for Option<crate::support::BridgedError<T>> {
    type ResultType = *mut SignalFfiError;

    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        Ok(match self {
            None => std::ptr::null_mut(),
            Some(crate::support::BridgedError(e)) => SignalFfiError::from(e).into_raw_box_for_ffi(),
        })
    }
}
#[cfg(feature = "metadata")]
impl<T> NiceResultConverter for Option<crate::support::BridgedError<T>> {
    fn register_swift_result_converter(_ctx: &mut SwiftMetadataContext) -> SwiftReturnConverter {
        SwiftReturnConverter {
            nice_type: "Error?".to_string(),
            converter_type: "OptionalErrorConverter".to_string(),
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

/// A low-level three-state enum: 0 (still going), `MAP_FAILED` (finished), or a valid pointer
/// (error).
///
/// `MAP_FAILED` was chosen because it's an existing C pointer sentinel value, even though it won't
/// be aligned to match `SignalFfiError`. This is fine as long as we don't try to load from it
/// (which wouldn't work anyway) or convert it to a reference.
#[repr(C)]
#[derive(IsCType)]
pub struct FfiBulkPolledStreamTerminationReason {
    raw: *mut SignalFfiError,
}

impl<T: IntoFfiError> ResultTypeInfo for Option<BulkPolledStreamTerminationReason<T>> {
    type ResultType = FfiBulkPolledStreamTerminationReason;

    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        let raw = match self {
            Some(BulkPolledStreamTerminationReason::Error(e)) => {
                crate::support::BridgedError(e).convert_into()?
            }
            Some(BulkPolledStreamTerminationReason::Finished) => MAP_FAILED.cast(),
            None => std::ptr::null_mut(),
        };
        Ok(FfiBulkPolledStreamTerminationReason { raw })
    }
}
#[cfg(feature = "metadata")]
impl<T> NiceResultConverter for Option<BulkPolledStreamTerminationReason<T>> {
    fn register_swift_result_converter(_ctx: &mut SwiftMetadataContext) -> SwiftReturnConverter {
        SwiftReturnConverter {
            nice_type: "BulkPolledStreamTermination?".to_string(),
            converter_type: "BulkPolledStreamTerminationConverter".to_string(),
        }
    }
}

/// A low-level three-state enum: 0 (fingerprint matched), `MAP_FAILED` (account not found), or a
/// valid pointer (new key).
///
/// `MAP_FAILED` was chosen because it's an existing C pointer sentinel value, even though it won't
/// be aligned to match `PublicKey`. This is fine as long as we don't try to load from it
/// (which wouldn't work anyway) or convert it to a reference.
#[repr(C)]
#[derive(IsCType)]
pub struct FfiIdentityKeyOutcome {
    raw: *mut PublicKey,
}

impl ResultTypeInfo for libsignal_net_chat::grpc::keys::IdentityKeyOutcome {
    type ResultType = FfiIdentityKeyOutcome;

    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        let raw = match self {
            Self::NewKey(key) => key.convert_into()?.into_inner(),
            Self::AccountNotFound => MAP_FAILED.cast(),
            Self::Matched => std::ptr::null_mut(),
        };
        Ok(FfiIdentityKeyOutcome { raw })
    }
}
#[cfg(feature = "metadata")]
impl NiceResultConverter for libsignal_net_chat::grpc::keys::IdentityKeyOutcome {
    fn register_swift_result_converter(_ctx: &mut SwiftMetadataContext) -> SwiftReturnConverter {
        SwiftReturnConverter {
            nice_type: "CheckIdentityKeysItem.Outcome".to_string(),
            converter_type: "CheckIdentityKeysItem.Outcome.Converter".to_string(),
        }
    }
}

/// Allocates and returns a new Rust-owned C string.
impl ResultTypeInfo for String {
    type ResultType = *const std::ffi::c_char;
    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        let mut buf = Vec::from(self);
        buf.push(0);
        Ok(CString::from_vec_with_nul(buf)
            .expect("No NULL characters in string being returned to C")
            .into_raw())
    }
}
#[cfg(feature = "metadata")]
impl NiceResultConverter for String {
    fn register_swift_result_converter(_ctx: &mut SwiftMetadataContext) -> SwiftReturnConverter {
        SwiftReturnConverter {
            nice_type: "String".to_string(),
            converter_type: "StringConverter".to_string(),
        }
    }
}

/// Allocates and returns a new Rust-owned C string (or `NULL`).
impl ResultTypeInfo for Option<String> {
    type ResultType = *const std::ffi::c_char;
    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        match self {
            Some(s) => s.convert_into(),
            None => Ok(std::ptr::null()),
        }
    }
}
#[cfg(feature = "metadata")]
impl NiceResultConverter for Option<String> {
    fn register_swift_result_converter(_ctx: &mut SwiftMetadataContext) -> SwiftReturnConverter {
        SwiftReturnConverter {
            nice_type: "String?".to_string(),
            converter_type: "OptionalStringConverter".to_string(),
        }
    }
}

/// Allocates and returns a new Rust-owned C string.
impl ResultTypeInfo for &str {
    type ResultType = *const std::ffi::c_char;
    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        let cstr = CString::new(self).expect("No NULL characters in string being returned to C");
        Ok(cstr.into_raw())
    }
}

/// Allocates and returns a new Rust-owned C string (or `NULL`).
impl ResultTypeInfo for Option<&str> {
    type ResultType = *const std::ffi::c_char;
    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        match self {
            Some(s) => s.convert_into(),
            None => Ok(std::ptr::null()),
        }
    }
}

/// Allocates and returns an array of Rust-owned C strings.
impl ResultTypeInfo for Box<[String]> {
    type ResultType = StringArray;
    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        Ok(StringArray::from_iter(&*self))
    }
}

/// Allocates and returns an array of Rust-owned bytestrings.
impl ResultTypeInfo for Box<[Vec<u8>]> {
    type ResultType = BytestringArray;
    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        Ok(BytestringArray::from_iter(&*self))
    }
}

impl ResultTypeInfo for Vec<u8> {
    type ResultType = OwnedBufferOf<std::ffi::c_uchar>;
    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        Ok(OwnedBufferOf::from(self.into_boxed_slice()))
    }
}
#[cfg(feature = "metadata")]
impl NiceResultConverter for Vec<u8> {
    fn register_swift_result_converter(_ctx: &mut SwiftMetadataContext) -> SwiftReturnConverter {
        SwiftReturnConverter {
            nice_type: "Data".to_string(),
            converter_type: "DataConverter".to_string(),
        }
    }
}

// Array<UInt64> is the correct choice for this type, so we can use BridgeVec's implementation.
// (Note U53 is exported as UInt64.)
impl ResultTypeInfo for Vec<U53> {
    type ResultType = <BridgeVec<U53> as ResultTypeInfo>::ResultType;
    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        BridgeVec::<U53>::from(self).convert_into()
    }
}
#[cfg(feature = "metadata")]
impl NiceResultConverter for Vec<U53> {
    fn register_swift_result_converter(ctx: &mut SwiftMetadataContext) -> SwiftReturnConverter {
        BridgeVec::<U53>::register_swift_result_converter(ctx)
    }
}

impl ResultTypeInfo for bytes::Bytes {
    type ResultType = OwnedBufferOf<std::ffi::c_uchar>;
    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        Vec::from(self).convert_into()
    }
}

impl ResultTypeInfo for &[u8] {
    type ResultType = OwnedBufferOf<std::ffi::c_uchar>;
    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        self.to_vec().convert_into()
    }
}

impl ResultTypeInfo for Option<&[u8]> {
    type ResultType = OwnedBufferOf<std::ffi::c_uchar>;
    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        Ok(self
            .map(|slice| {
                let owned = OwnedBufferOf::from(Box::from(slice));
                // A boxed slice always has a non-null base pointer, even when
                // the length is zero.
                debug_assert_ne!(owned.base, std::ptr::null_mut());
                owned
            })
            .unwrap_or(OwnedBufferOf {
                base: std::ptr::null_mut(),
                length: 0,
            }))
    }
}

/// `u32::MAX` (`UINT_MAX`, `~0u`) is used to represent `None` here.
impl ResultTypeInfo for Option<u32> {
    type ResultType = u32;
    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        Ok(self.unwrap_or(u32::MAX))
    }
}

/// [`u64::MAX`] (`~0u`) is used to represent `None` here.
impl ResultTypeInfo for Option<u64> {
    type ResultType = u64;
    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        Ok(self.unwrap_or(u64::MAX))
    }
}

/// Uses a compact u32 representation for the bridge, but the nice type goes back to a boxed `UInt32?`.
impl ResultTypeInfo for Option<U31> {
    type ResultType = u32;
    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        self.map_or(u32::MAX, u32::from).convert_into()
    }
}
#[cfg(feature = "metadata")]
impl NiceResultConverter for Option<U31> {
    fn register_swift_result_converter(_ctx: &mut SwiftMetadataContext) -> SwiftReturnConverter {
        SwiftReturnConverter {
            nice_type: "UInt32?".to_string(),
            converter_type: "NonHighBitConverter<UInt32>".to_string(),
        }
    }
}

impl SimpleArgTypeInfo for crate::protocol::Timestamp {
    type ArgType = u64;
    fn convert_from(foreign: Self::ArgType) -> SignalFfiResult<Self> {
        Ok(Self::from_epoch_millis(foreign))
    }
}
#[cfg(feature = "metadata")]
impl NiceArgConverter for crate::protocol::Timestamp {
    fn register_swift_arg_converter(_ctx: &mut SwiftMetadataContext) -> SwiftArgConverter {
        SwiftArgConverter {
            nice_type: "Date".to_string(),
            converter_type: "TimestampConverter".to_string(),
        }
    }
}

impl SimpleArgTypeInfo for RandomNumberGenerator {
    type ArgType = i64;
    fn convert_from(foreign: Self::ArgType) -> SignalFfiResult<Self> {
        Ok(foreign.into())
    }
}
#[cfg(feature = "metadata")]
impl NiceArgConverter for RandomNumberGenerator {
    fn register_swift_arg_converter(_ctx: &mut SwiftMetadataContext) -> SwiftArgConverter {
        SwiftArgConverter {
            nice_type: "Int64".to_owned(),
            converter_type: "IdentityArgConverter".to_owned(),
        }
    }
}

impl ResultTypeInfo for crate::protocol::Timestamp {
    type ResultType = u64;
    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        Ok(self.epoch_millis())
    }
}
#[cfg(feature = "metadata")]
impl NiceResultConverter for crate::protocol::Timestamp {
    fn register_swift_result_converter(_ctx: &mut SwiftMetadataContext) -> SwiftReturnConverter {
        SwiftReturnConverter {
            nice_type: "Date".to_string(),
            converter_type: "TimestampConverter".to_string(),
        }
    }
}

impl SimpleArgTypeInfo for crate::zkgroup::Timestamp {
    type ArgType = u64;
    fn convert_from(foreign: Self::ArgType) -> SignalFfiResult<Self> {
        Ok(Self::from_epoch_seconds(foreign))
    }
}

impl ResultTypeInfo for crate::zkgroup::Timestamp {
    type ResultType = u64;
    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        Ok(self.epoch_seconds())
    }
}

impl ResultTypeInfo for Box<[ChallengeOption]> {
    type ResultType = <Vec<u8> as ResultTypeInfo>::ResultType;
    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        static_assertions::assert_eq_size!(ChallengeOption, u8);
        static_assertions::assert_eq_align!(ChallengeOption, u8);
        // The compiler can optimize this iterated conversion away to nothing.
        Ok(IntoIterator::into_iter(self)
            .map(|r| r as u8)
            .collect::<Box<_>>()
            .into())
    }
}

impl ResultTypeInfo for &[ChallengeOption] {
    type ResultType = <Vec<u8> as ResultTypeInfo>::ResultType;
    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        Box::<[_]>::from(self).convert_into()
    }
}

impl ResultTypeInfo for Vec<ServiceId> {
    type ResultType = OwnedBufferOf<ServiceIdFixedWidthBinaryBytes>;

    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        Ok(self
            .into_iter()
            .map(|id| id.service_id_fixed_width_binary())
            .collect::<Box<[_]>>()
            .into())
    }
}

impl ResultTypeInfo for &'_ [libsignal_net_chat::api::messages::MismatchedDeviceError] {
    type ResultType = OwnedBufferOf<FfiMismatchedDevicesError>;

    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        Ok(self
            .iter()
            .map(|entry| FfiMismatchedDevicesError {
                account: entry.account.service_id_fixed_width_binary(),
                missing_devices: entry
                    .missing_devices
                    .iter()
                    .map(|&id| id.into())
                    .collect::<Box<[_]>>()
                    .into(),
                extra_devices: entry
                    .extra_devices
                    .iter()
                    .map(|&id| id.into())
                    .collect::<Box<[_]>>()
                    .into(),
                stale_devices: entry
                    .stale_devices
                    .iter()
                    .map(|&id| id.into())
                    .collect::<Box<[_]>>()
                    .into(),
            })
            .collect::<Box<[_]>>()
            .into())
    }
}

impl ResultTypeInfo for Box<[libsignal_net_chat::api::registration::RegisterResponseBadge]> {
    type ResultType = OwnedBufferOf<FfiRegisterResponseBadge>;

    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        let converted = IntoIterator::into_iter(self)
            .map(ResultTypeInfo::convert_into)
            .try_collect();
        Ok(Box::into(converted?))
    }
}

impl ResultTypeInfo for libsignal_net_chat::api::registration::RegisterResponseBadge {
    type ResultType = FfiRegisterResponseBadge;

    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        let Self {
            id,
            visible,
            expiration,
        } = self;
        Ok(FfiRegisterResponseBadge {
            id: id.convert_into()?,
            visible,
            expiration_secs: expiration.as_secs_f64(),
        })
    }
}

/// A marker for Rust objects exposed as opaque pointers.
///
/// When we do this, we hand the lifetime over to the app. Since we don't know how long the object
/// will be kept alive, it can't (safely) have references to anything with a non-static lifetime.
pub trait BridgeHandle: IsCType + 'static {}

impl<T: BridgeHandle> SimpleArgTypeInfo for &T {
    type ArgType = ConstPointer<T>;
    #[allow(clippy::not_unsafe_ptr_arg_deref)]
    fn convert_from(foreign: ConstPointer<T>) -> SignalFfiResult<Self> {
        unsafe { native_handle_cast(foreign.into_inner()) }
    }
}

impl<'a, T: BridgeHandle + 'static + Send + Sync> SimpleArgTypeInfo for BridgeHandleRef<'a, T> {
    type ArgType = <&'a T as SimpleArgTypeInfo>::ArgType;
    fn convert_from(foreign: Self::ArgType) -> SignalFfiResult<Self> {
        <&T as SimpleArgTypeInfo>::convert_from(foreign).map(From::from)
    }
}
#[cfg(feature = "metadata")]
impl<'a, T: BridgeHandle + 'static + Send + Sync> NiceArgConverter for BridgeHandleRef<'a, T>
where
    &'a T: NiceArgConverter,
{
    fn register_swift_arg_converter(ctx: &mut SwiftMetadataContext) -> SwiftArgConverter {
        <&'a T>::register_swift_arg_converter(ctx)
    }
}

impl<T: BridgeHandle> SimpleArgTypeInfo for Option<&T> {
    type ArgType = ConstPointer<T>;
    fn convert_from(foreign: ConstPointer<T>) -> SignalFfiResult<Self> {
        if foreign.raw.is_null() {
            Ok(None)
        } else {
            <&T>::convert_from(foreign).map(Some)
        }
    }
}

impl<T: BridgeHandle> SimpleArgTypeInfo for &mut T {
    type ArgType = MutPointer<T>;
    #[allow(clippy::not_unsafe_ptr_arg_deref)]
    fn convert_from(foreign: MutPointer<T>) -> SignalFfiResult<Self> {
        unsafe { native_handle_cast_mut(foreign.raw) }
    }
}

// Deliberately provide a more general signature than we need; it helps with declarations.
#[expect(clippy::needless_lifetimes)]
impl<'outer, 'inner, T: BridgeHandle> ArgTypeInfoBase for &'outer [&'inner T] {
    type ArgType = BorrowedSliceOf<ConstPointer<T>>;
}
impl<'a, T: BridgeHandle> ArgTypeInfo<'a> for &'a [&'a T] {
    // SAFETY: This `'static` depends entirely on the original argument outliving the uses.
    // That's the intent for `BorrowedSliceOf`, but it's a subtle requirement for async code!
    type StoredType = BorrowedSliceOf<&'static T>;
    fn borrow(foreign: Self::ArgType) -> SignalFfiResult<Self::StoredType> {
        // Check preconditions up front.
        let slice_of_pointers = unsafe { foreign.as_slice() }?;
        if slice_of_pointers.contains(&ConstPointer {
            raw: std::ptr::null(),
        }) {
            return Err(NullPointerError.into());
        }

        let base_ptr_for_slice_of_refs = foreign.base.cast::<&'static T>();

        Ok(BorrowedSliceOf {
            base: base_ptr_for_slice_of_refs,
            length: foreign.length,
        })
    }
    fn load_from(input: &'a mut Self::StoredType) -> Self {
        unsafe { input.as_slice() }.expect("already checked")
    }
}

impl ArgTypeInfoBase for &'_ SignalFfiError {
    type ArgType = *const SignalFfiError;
}
impl<'a> ArgTypeInfo<'a> for &'a SignalFfiError {
    type StoredType = *const SignalFfiError;

    fn borrow(foreign: Self::ArgType) -> SignalFfiResult<Self::StoredType> {
        if foreign.is_null() {
            return Err(NullPointerError.into());
        }
        Ok(foreign)
    }

    fn load_from(stored: &'a mut Self::StoredType) -> Self {
        unsafe { stored.as_ref() }.expect("non-null checked above")
    }
}
nice_identity_arg_converter!(&'_ SignalFfiError, "SignalFfiErrorRef?");

impl<T: BridgeHandle> ResultTypeInfo for T {
    type ResultType = MutPointer<T>;
    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        Ok(Box::into_raw(Box::new(self)).into())
    }
}

impl<T: BridgeHandle> ResultTypeInfo for Option<T> {
    type ResultType = MutPointer<T>;
    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        match self {
            Some(obj) => obj.convert_into(),
            None => Ok(MutPointer::from(std::ptr::null_mut())),
        }
    }
}

#[allow(clippy::not_unsafe_ptr_arg_deref)]
impl<T> SimpleArgTypeInfo for Serialized<T>
where
    T: FixedLengthBincodeSerializable<Array: IsCType>
        + for<'a> serde::Deserialize<'a>
        + partial_default::PartialDefault,
{
    type ArgType = *const T::Array;

    fn convert_from(foreign: Self::ArgType) -> SignalFfiResult<Self> {
        let array = unsafe { foreign.as_ref() }.ok_or(NullPointerError)?;
        let result: T = zkgroup::deserialize(array.as_ref()).unwrap_or_else(|_| {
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
{
    fn register_swift_arg_converter(ctx: &mut SwiftMetadataContext) -> SwiftArgConverter {
        ctx.fixed_byte_array_lengths.insert(T::Array::LEN);
        let name = T::name();
        SwiftArgConverter {
            converter_type: format!(
                "FixedLengthSerializedConverter<{name}, {}>",
                names::fixed_byte_array_helper(T::Array::LEN)
            ),
            nice_type: name,
        }
    }
}

impl<T, P, const LABEL: u128> SimpleArgTypeInfo for AsType<T, P, LABEL>
where
    P: TryInto<T, Error: Display> + SimpleArgTypeInfo,
{
    type ArgType = P::ArgType;

    fn convert_from(foreign: Self::ArgType) -> SignalFfiResult<Self> {
        let p = P::convert_from(foreign)?;
        p.try_into()
            .map_err(|e| {
                IllegalArgumentError::new(format!(
                    "invalid {} {}: {e}",
                    std::any::type_name::<T>(),
                    DisplayIntLabel(LABEL),
                ))
                .into()
            })
            .map(AsType::from)
    }
}

// Note that we do *not* have a blanket NiceArgConverter impl for AsType;
// the nice form of each type is going to be different.
#[cfg(feature = "metadata")]
impl<const LABEL: u128> NiceArgConverter for AsType<ServiceIdKind, u8, LABEL> {
    fn register_swift_arg_converter(_ctx: &mut SwiftMetadataContext) -> SwiftArgConverter {
        SwiftArgConverter {
            nice_type: "ServiceIdKind".to_owned(),
            converter_type: "ServiceIdKindConverter".to_owned(),
        }
    }
}

#[cfg(feature = "metadata")]
impl<const LABEL: u128> NiceArgConverter
    for AsType<libsignal_provisioning::ProvisioningType, u8, LABEL>
{
    fn register_swift_arg_converter(_ctx: &mut SwiftMetadataContext) -> SwiftArgConverter {
        SwiftArgConverter {
            nice_type: "ProvisioningType".to_owned(),
            converter_type: "ProvisioningTypeConverter".to_owned(),
        }
    }
}

impl<T, P, const LABEL: u128> ResultTypeInfo for AsType<T, P, LABEL>
where
    P: TryFrom<T, Error: Display> + ResultTypeInfo,
{
    type ResultType = P::ResultType;

    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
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
            .convert_into()
    }
}

// Note that we do *not* have a blanket NiceResultConverter impl for AsType;
// the nice form of each type is going to be different.
#[cfg(feature = "metadata")]
impl<const LABEL: u128> NiceResultConverter for AsType<u32, i32, LABEL> {
    fn register_swift_result_converter(_ctx: &mut SwiftMetadataContext) -> SwiftReturnConverter {
        SwiftReturnConverter {
            nice_type: "Int32".into(),
            converter_type: "IdentityResultConverter<Int32>".into(),
        }
    }
}
#[cfg(feature = "metadata")]
impl<const LABEL: u128> NiceResultConverter for AsType<u64, i64, LABEL> {
    fn register_swift_result_converter(_ctx: &mut SwiftMetadataContext) -> SwiftReturnConverter {
        SwiftReturnConverter {
            nice_type: "Int64".into(),
            converter_type: "IdentityResultConverter<Int64>".into(),
        }
    }
}

impl<T> ResultTypeInfo for Serialized<T>
where
    T: FixedLengthBincodeSerializable<Array: IsCType> + serde::Serialize,
{
    type ResultType = T::Array;

    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        let result = zkgroup::serialize(self.deref());
        Ok(result.as_slice().try_into().expect("wrong serialized size"))
    }
}
#[cfg(feature = "metadata")]
impl<T> NiceResultConverter for Serialized<T>
where
    T: FixedLengthBincodeSerializable,
{
    fn register_swift_result_converter(ctx: &mut SwiftMetadataContext) -> SwiftReturnConverter {
        ctx.fixed_byte_array_lengths.insert(T::Array::LEN);
        let name = T::name();
        SwiftReturnConverter {
            converter_type: format!(
                "FixedLengthSerializedConverter<{name}, {}>",
                names::fixed_byte_array_helper(T::Array::LEN)
            ),
            nice_type: name,
        }
    }
}

impl ResultTypeInfo for DeviceId {
    type ResultType = u8;
    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        Ok(self.into())
    }
}
#[cfg(feature = "metadata")]
impl NiceResultConverter for DeviceId {
    fn register_swift_result_converter(_ctx: &mut SwiftMetadataContext) -> SwiftReturnConverter {
        SwiftReturnConverter {
            nice_type: "DeviceId".to_string(),
            converter_type: "DeviceIdConverter".to_string(),
        }
    }
}

impl ResultTypeInfo for () {
    /// Ideally we wouldn't return *anything,* but C doesn't support that.
    type ResultType = bool;

    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        Ok(false)
    }
}
#[cfg(feature = "metadata")]
impl NiceResultConverter for () {
    fn register_swift_result_converter(_ctx: &mut SwiftMetadataContext) -> SwiftReturnConverter {
        SwiftReturnConverter {
            nice_type: "Void".to_owned(),
            converter_type: "VoidConverter".to_owned(),
        }
    }
}

impl<T: ArgTypeInfoBase, S> ArgTypeInfoBase for HashMap<String, T, S> {
    type ArgType = <BridgeVec<(String, T)> as ArgTypeInfoBase>::ArgType;
}
impl<'storage, T: ArgTypeInfo<'storage>, S: BuildHasher + Default> ArgTypeInfo<'storage>
    for HashMap<String, T, S>
{
    type StoredType = <BridgeVec<(String, T)> as ArgTypeInfo<'storage>>::StoredType;

    fn borrow(foreign: Self::ArgType) -> SignalFfiResult<Self::StoredType> {
        <BridgeVec<(String, T)> as ArgTypeInfo<'storage>>::borrow(foreign)
    }

    fn load_from(stored: &'storage mut Self::StoredType) -> Self {
        stored
            .iter_mut()
            .map(|(k, v)| (k.take().expect("only tooken once"), T::load_from(v)))
            .collect()
    }
}

#[cfg(feature = "metadata")]
impl<T: NiceArgConverter + ArgTypeInfoBase, S> NiceArgConverter for HashMap<String, T, S> {
    fn register_swift_arg_converter(ctx: &mut SwiftMetadataContext) -> SwiftArgConverter {
        let t = T::register_swift_arg_converter(ctx);
        let pair_type =
            <PairOf<<String as ArgTypeInfoBase>::ArgType, T::ArgType> as IsCType>::register_c_type(
                ctx,
            );
        let slice_type = <BorrowedSliceOf<PairOf<<String as ArgTypeInfoBase>::ArgType, T::ArgType>> as IsCType>::register_c_type(ctx);
        SwiftArgConverter {
            nice_type: format!("[String:{}]", t.nice_type),
            converter_type: format!(
                "StringMapArgConverter<{}, {}, {}>",
                t.converter_type,
                slice_type.swift_name(),
                pair_type.swift_name(),
            ),
        }
    }
}

impl<T: ResultTypeInfo, S> ResultTypeInfo for HashMap<String, T, S> {
    type ResultType = <BridgeVec<(String, T)> as ResultTypeInfo>::ResultType;

    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        // TODO: we could avoid the intermediate copy into a Vec<>. Not worth it at this time.
        BridgeVec(self.into_iter().collect()).convert_into()
    }
}

#[cfg(feature = "metadata")]
impl<T: NiceResultConverter + ResultTypeInfo, S> NiceResultConverter for HashMap<String, T, S> {
    fn register_swift_result_converter(ctx: &mut SwiftMetadataContext) -> SwiftReturnConverter {
        let t = T::register_swift_result_converter(ctx);
        let pair_type =
            <PairOf<<String as ResultTypeInfo>::ResultType, T::ResultType> as IsCType>::register_c_type(
                ctx,
            );
        let buffer_type = <OwnedBufferOfMaxAligned<
            PairOf<<String as ResultTypeInfo>::ResultType, T::ResultType>,
        > as IsCType>::register_c_type(ctx);
        SwiftReturnConverter {
            nice_type: format!("[String:{}]", t.nice_type),
            converter_type: format!(
                "StringMapReturnConverter<{}, {}, {}>",
                t.converter_type,
                buffer_type.swift_name(),
                pair_type.swift_name(),
            ),
        }
    }
}

impl<T: ResultTypeInfo> ResultTypeInfo for ReceiptLevelHashMap<T> {
    type ResultType = <BridgeVec<(u64, T)> as ResultTypeInfo>::ResultType;

    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        // TODO: we could avoid the intermediate copy into a Vec<>. Not worth it at this time.
        BridgeVec(self.into_iter().collect()).convert_into()
    }
}

#[cfg(feature = "metadata")]
impl<T: NiceResultConverter + ResultTypeInfo> NiceResultConverter for ReceiptLevelHashMap<T> {
    fn register_swift_result_converter(ctx: &mut SwiftMetadataContext) -> SwiftReturnConverter {
        let t = T::register_swift_result_converter(ctx);
        let pair_type =
            <PairOf<<u64 as ResultTypeInfo>::ResultType, T::ResultType> as IsCType>::register_c_type(
                ctx,
            );
        let buffer_type = <OwnedBufferOfMaxAligned<
            PairOf<<u64 as ResultTypeInfo>::ResultType, T::ResultType>,
        > as IsCType>::register_c_type(ctx);
        SwiftReturnConverter {
            nice_type: format!("[UInt64:{}]", t.nice_type),
            converter_type: format!(
                "IntMapReturnConverter<{}, {}, {}>",
                t.converter_type,
                buffer_type.swift_name(),
                pair_type.swift_name(),
            ),
        }
    }
}

impl<A: ArgTypeInfoBase, B: ArgTypeInfoBase> ArgTypeInfoBase for (A, B) {
    type ArgType = PairOf<A::ArgType, B::ArgType>;
}
impl<'storage, A: ArgTypeInfo<'storage>, B: ArgTypeInfo<'storage>> ArgTypeInfo<'storage>
    for (A, B)
{
    type StoredType = (A::StoredType, B::StoredType);

    fn borrow(foreign: Self::ArgType) -> SignalFfiResult<Self::StoredType> {
        // NOTE: this can leak memory if the first conversion fails.
        Ok((A::borrow(foreign.first)?, B::borrow(foreign.second)?))
    }

    fn load_from(stored: &'storage mut Self::StoredType) -> Self {
        (A::load_from(&mut stored.0), B::load_from(&mut stored.1))
    }
}
#[cfg(feature = "metadata")]
impl<A: NiceArgConverter + ArgTypeInfoBase, B: NiceArgConverter + ArgTypeInfoBase> NiceArgConverter
    for (A, B)
{
    fn register_swift_arg_converter(ctx: &mut SwiftMetadataContext) -> SwiftArgConverter {
        let a = A::register_swift_arg_converter(ctx);
        let b = B::register_swift_arg_converter(ctx);
        SwiftArgConverter {
            nice_type: format!("({}, {})", a.nice_type, b.nice_type),
            converter_type: format!(
                "PairOfArgConverter<{}, {}, {}>",
                a.converter_type,
                b.converter_type,
                PairOf::<A::ArgType, B::ArgType>::register_c_type(ctx).swift_name(),
            ),
        }
    }
}

impl<A: ResultTypeInfo, B: ResultTypeInfo> ResultTypeInfo for (A, B) {
    type ResultType = PairOf<A::ResultType, B::ResultType>;

    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        Ok(PairOf {
            first: self.0.convert_into()?,
            // TODO: if self.1.convert_into() fails, we may leak memory
            second: self.1.convert_into()?,
        })
    }
}
#[cfg(feature = "metadata")]
impl<A: NiceResultConverter + ResultTypeInfo, B: NiceResultConverter + ResultTypeInfo>
    NiceResultConverter for (A, B)
{
    fn register_swift_result_converter(ctx: &mut SwiftMetadataContext) -> SwiftReturnConverter {
        let a = A::register_swift_result_converter(ctx);
        let b = B::register_swift_result_converter(ctx);
        SwiftReturnConverter {
            nice_type: format!("({}, {})", a.nice_type, b.nice_type),
            converter_type: format!(
                "PairOfResultConverter<{}, {}, {}>",
                a.converter_type,
                b.converter_type,
                <(A, B) as ResultTypeInfo>::ResultType::register_c_type(ctx).swift_name()
            ),
        }
    }
}

impl<A: ResultTypeInfo, B: ResultTypeInfo> ResultTypeInfo for Vec<(A, B)> {
    type ResultType = <BridgeVec<(A, B)> as ResultTypeInfo>::ResultType;

    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        BridgeVec(self).convert_into()
    }
}

#[cfg(feature = "metadata")]
impl<A: NiceResultConverter + ResultTypeInfo, B: NiceResultConverter + ResultTypeInfo>
    NiceResultConverter for Vec<(A, B)>
{
    fn register_swift_result_converter(ctx: &mut SwiftMetadataContext) -> SwiftReturnConverter {
        <BridgeVec<(A, B)>>::register_swift_result_converter(ctx)
    }
}

impl<A: ResultTypeInfo, B: ResultTypeInfo> ResultTypeInfo for Option<(A, B)> {
    type ResultType = OptionalOf<PairOf<A::ResultType, B::ResultType>>;

    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        match self {
            Some(value) => Ok(OptionalOf::some(value.convert_into()?)),
            None => Ok(OptionalOf::NONE),
        }
    }
}
#[cfg(feature = "metadata")]
impl<A: NiceResultConverter + ResultTypeInfo, B: NiceResultConverter + ResultTypeInfo>
    NiceResultConverter for Option<(A, B)>
{
    fn register_swift_result_converter(ctx: &mut SwiftMetadataContext) -> SwiftReturnConverter {
        let opt = OptionalOf::<<(A, B) as ResultTypeInfo>::ResultType>::register_c_type(ctx);
        let opt = opt.swift_name();
        let ty = <(A, B) as NiceResultConverter>::register_swift_result_converter(ctx);
        SwiftReturnConverter {
            nice_type: format!("{}?", ty.nice_type),
            converter_type: format!("OptionalReturnConverter<{}, {opt}>", ty.converter_type),
        }
    }
}

impl ResultTypeInfo for libsignal_net::cdsi::LookupResponse {
    type ResultType = FfiCdsiLookupResponse;
    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        let Self {
            records,
            debug_permits_used,
        } = self;

        let entries = records
            .into_iter()
            .map(|e| FfiCdsiLookupResponseEntry {
                e164: NonZeroU64::from(e.e164).into(),
                aci: e.aci.map(Uuid::from).unwrap_or(Uuid::nil()).into_bytes(),
                pni: e.pni.map(Uuid::from).unwrap_or(Uuid::nil()).into_bytes(),
            })
            .collect::<Vec<_>>()
            .into_boxed_slice()
            .into();

        Ok(FfiCdsiLookupResponse {
            entries,
            debug_permits_used,
        })
    }
}

impl ResultTypeInfo for PreKeysResponse {
    type ResultType = ffi::FfiPreKeysResponse;

    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        let unidentified_access_key_fingerprint =
            self.unidentified_access_key_fingerprint.convert_into()?;
        Ok(ffi::FfiPreKeysResponse {
            identity_key: Box::into_raw(Box::new(self.identity_key.into_public_key())).into(),
            pre_key_bundles: OwnedBufferOf::from(
                self.pre_key_bundles
                    .into_iter()
                    .map(|x| MutPointer::from(Box::into_raw(Box::new(x))))
                    .collect::<Vec<_>>()
                    .into_boxed_slice(),
            ),
            unidentified_access_key_fingerprint,
            unrestricted_unidentified_access: self.unrestricted_unidentified_access,
        })
    }
}
#[cfg(feature = "metadata")]
impl NiceResultConverter for PreKeysResponse {
    fn register_swift_result_converter(ctx: &mut SwiftMetadataContext) -> SwiftReturnConverter {
        <Option<[u8; 32]> as NiceResultConverter>::register_swift_result_converter(ctx);
        SwiftReturnConverter {
            nice_type: "PreKeysResponse".to_owned(),
            converter_type: "PreKeysResponseConverter".to_owned(),
        }
    }
}

/// An IdentityKey is small enough to Copy if used as an argument.
impl SimpleArgTypeInfo for IdentityKey {
    type ArgType = <BridgeHandleRef<'static, PublicKey> as ArgTypeInfoBase>::ArgType;

    fn convert_from(foreign: Self::ArgType) -> SignalFfiResult<Self> {
        let mut borrowed = BridgeHandleRef::<PublicKey>::borrow(foreign)?;
        let copied = **BridgeHandleRef::load_from(&mut borrowed);
        Ok(IdentityKey::new(copied))
    }
}
#[cfg(feature = "metadata")]
impl NiceArgConverter for IdentityKey {
    fn register_swift_arg_converter(_ctx: &mut SwiftMetadataContext) -> SwiftArgConverter {
        SwiftArgConverter {
            nice_type: "IdentityKey".into(),
            converter_type: "IdentityKeyByValueArgConverter".to_owned(),
        }
    }
}

impl ResultTypeInfo for IdentityKey {
    type ResultType = <PublicKey as ResultTypeInfo>::ResultType;

    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        self.into_public_key().convert_into()
    }
}
#[cfg(feature = "metadata")]
impl NiceResultConverter for IdentityKey {
    fn register_swift_result_converter(_ctx: &mut SwiftMetadataContext) -> SwiftReturnConverter {
        SwiftReturnConverter {
            nice_type: "IdentityKey".into(),
            converter_type: "IdentityKeyResultConverter".into(),
        }
    }
}

#[cfg(feature = "metadata")]
impl NiceResultConverter for Option<SenderCertificate> {
    fn register_swift_result_converter(_ctx: &mut SwiftMetadataContext) -> SwiftReturnConverter {
        SwiftReturnConverter {
            nice_type: "SenderCertificate?".into(),
            converter_type:
                "OptionalBridgeHandleConverter<SignalMutPointerSenderCertificate, SenderCertificate>"
                    .into(),
        }
    }
}

impl ResultTypeInfo for UploadForm {
    type ResultType = FfiUploadForm;
    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        let UploadForm {
            cdn,
            key,
            headers,
            signed_upload_url,
        } = self;
        let mut header_keys = Vec::with_capacity(headers.len());
        let mut header_values = Vec::with_capacity(headers.len());
        for (k, v) in headers.into_iter() {
            header_keys.push(k.convert_into()?);
            header_values.push(v.convert_into()?);
        }
        Ok(FfiUploadForm {
            cdn,
            key: key.convert_into()?,
            header_keys: OwnedBufferOf::from(header_keys.into_boxed_slice()),
            header_values: OwnedBufferOf::from(header_values.into_boxed_slice()),
            signed_upload_url: signed_upload_url.convert_into()?,
        })
    }
}

impl ResultTypeInfo for libsignal_net_chat::api::backups::CdnCredentials {
    type ResultType = PairOf<OwnedBufferOf<CStringPtr>, OwnedBufferOf<CStringPtr>>;

    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        let Self { headers } = self;
        let mut header_keys = Vec::with_capacity(headers.len());
        let mut header_values = Vec::with_capacity(headers.len());
        for (k, v) in headers.into_iter() {
            header_keys.push(k.convert_into()?);
            header_values.push(v.convert_into()?);
        }
        Ok(PairOf {
            first: header_keys.into_boxed_slice().into(),
            second: header_values.into_boxed_slice().into(),
        })
    }
}
#[cfg(feature = "metadata")]
impl NiceResultConverter for libsignal_net_chat::api::backups::CdnCredentials {
    fn register_swift_result_converter(_ctx: &mut SwiftMetadataContext) -> SwiftReturnConverter {
        SwiftReturnConverter {
            nice_type: "BackupCdnCredentials".to_owned(),
            converter_type: "BackupCdnCredentialsConverter".to_owned(),
        }
    }
}

impl ResultTypeInfo for libsignal_net::chat::Response {
    type ResultType = FfiChatResponse;

    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        let Self {
            status,
            message,
            body,
            headers,
        } = self;

        let header_strings: Vec<*const c_char> = headers
            .iter()
            .map(|(k, v)| {
                // We only support string values for now (see chat_websocket.proto).
                format!(
                    "{}:{}",
                    k,
                    v.to_str().expect("Chat never produces non-string headers")
                )
                .convert_into()
            })
            .collect::<SignalFfiResult<_>>()?;

        Ok(FfiChatResponse {
            status: status.as_u16(),
            message: message.unwrap_or_default().convert_into()?,
            headers: OwnedBufferOf::from(header_strings.into_boxed_slice()),
            body: body.unwrap_or_default().convert_into()?,
        })
    }
}

impl ResultTypeInfo for libsignal_net_chat::api::registration::CheckSvr2CredentialsResponse {
    type ResultType = FfiCheckSvr2CredentialsResponse;
    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        let Self { matches } = self;
        let entries = matches
            .into_iter()
            .map(|(key, value)| {
                let mut bytes = key.into_bytes();
                bytes.push(value as u8);
                bytes
            })
            .collect_vec();
        Ok(FfiCheckSvr2CredentialsResponse {
            entries: entries.into_boxed_slice().convert_into()?,
        })
    }
}

/// Defines an `extern "C"` function for cloning the given type.
#[macro_export]
macro_rules! ffi_bridge_handle_clone {
    ( $typ:ty as $ffi_name:ident ) => {
        ::paste::paste! {
            #[unsafe(export_name = concat!(
                env!("LIBSIGNAL_BRIDGE_FN_PREFIX_FFI"),
                stringify!($ffi_name),
                "_clone",
            ))]
            #[$crate::ffi::capi::c_export]
            pub unsafe extern "C" fn [<__bridge_handle_ffi_ $ffi_name _clone>](
                new_obj: *mut ffi::MutPointer<$typ>,
                obj: ffi::ConstPointer<$typ>,
            ) -> *mut $crate::ffi::SignalFfiError {
                $crate::ffi::run_ffi_safe(|| unsafe {
                    let obj = $crate::ffi::native_handle_cast::<$typ>(obj.into_inner())?;
                    $crate::ffi::write_result_to::<$typ>(new_obj, obj.clone())
                })
            }
        }
    };
}

/// Implements `crate::ffi::BridgeHandle` for the given type.
#[macro_export]
macro_rules! ffi_bridge_as_handle {
    ( $typ:ty as false $(, $($_:tt)*)? ) => {};
    ( $typ:ty as $ffi_name:ident $(, swift_type = $swift_type:expr)? ) => {
        impl $crate::ffi::BridgeHandle for $typ {}
        /// # Safety
        /// `LAYOUT` is `None`, so `Self` is treated as opaque.
        unsafe impl $crate::ffi::capi::IsCType for $typ {
            const LAYOUT: Option<$crate::ffi::capi::CTypeMemoryLayoutTyped<Self>> = None;
            #[cfg(feature = "metadata")]
            fn register_c_type_inner(
                _ctx: &mut $crate::metadata::ffi::SwiftMetadataContext
            ) -> $crate::metadata::ffi::capi::CType {
                use $crate::metadata::ffi::capi::*;
                let type_name = format!("Signal{}", stringify!($typ));
                CType {
                    rust_type: RustType::of::<Self>(),
                    dependencies: Default::default(),
                    type_name: type_name.clone(),
                    swift_name: None,
                    ptr_type_name: None,
                    mangling_component: stringify!($typ).to_string(),
                    utility_typedefs: format!("typedef struct {type_name} {type_name};").into(),
                    layout: None,
                }
            }
        }
        // Unfortunately this conflicts with the blanket impl for the trait if done generically.
        impl $crate::ffi::CallbackResultTypeInfo for $typ {
            type ResultType = $crate::ffi::MutPointer<$typ>;
            fn convert_from_callback(
                foreign: Self::ResultType,
            ) -> $crate::ffi::SignalFfiResult<Self> {
                let foreign = foreign.into_inner();
                if foreign.is_null() {
                    return Err($crate::ffi::NullPointerError.into());
                }
                Ok(unsafe { *Box::from_raw(foreign) })
            }
        }
        $(
            #[cfg(feature = "metadata")]
            impl $crate::ffi::NiceArgConverter for &$typ {
                fn register_swift_arg_converter(
                    _ctx: &mut $crate::metadata::ffi::SwiftMetadataContext
                ) -> $crate::metadata::ffi::SwiftArgConverter {
                    $crate::metadata::ffi::SwiftArgConverter {
                        nice_type: $swift_type.into(),
                        converter_type: format!(
                            "BridgeHandleRefConverter<SignalMutPointer{}, {}>",
                            stringify!($typ),
                            $swift_type,
                        ),
                    }
                }
            }
            #[cfg(feature = "metadata")]
            impl $crate::ffi::NiceArgConverter for &mut $typ {
                fn register_swift_arg_converter(
                    _ctx: &mut $crate::metadata::ffi::SwiftMetadataContext
                ) -> $crate::metadata::ffi::SwiftArgConverter {
                    $crate::metadata::ffi::SwiftArgConverter {
                        nice_type: $swift_type.into(),
                        converter_type: format!(
                            "BridgeHandleMutRefConverter<SignalMutPointer{}, {}>",
                            stringify!($typ),
                            $swift_type,
                        ),
                    }
                }
            }
            #[cfg(feature = "metadata")]
            impl $crate::ffi::NiceResultConverter for $typ {
                fn register_swift_result_converter(
                    _ctx: &mut $crate::metadata::ffi::SwiftMetadataContext
                ) -> $crate::metadata::ffi::SwiftReturnConverter {
                    $crate::metadata::ffi::SwiftReturnConverter {
                        nice_type: $swift_type.into(),
                        converter_type: format!(
                            "BridgeHandleConverter<SignalMutPointer{}, {}>",
                            stringify!($typ),
                            $swift_type,
                        ),
                    }
                 }
             }
        )?
    };
    ( $typ:ty $(, swift_type = $swift_type:expr)? ) => {
        ::paste::paste! {
            $crate::ffi_bridge_as_handle!($typ as [<$typ:snake>]$(, swift_type = $swift_type)? );
        }
    };
}

/// Defines boilerplate `extern "C"` functions for the given type.
#[macro_export]
macro_rules! ffi_bridge_handle_fns {
    ( $typ:ty as false $(, $($_:tt)*)? ) => {};
    ( $typ:ty as $ffi_name:ident, clone = false ) => {
        $crate::ffi_bridge_handle_destroy!($typ as $ffi_name);
    };
    ( $typ:ty as $ffi_name:ident ) => {
        $crate::ffi_bridge_handle_fns!($typ as $ffi_name, clone = false);
        $crate::ffi_bridge_handle_clone!($typ as $ffi_name);
    };
    ( $typ:ty $(, clone = $_:tt)? ) => {
        ::paste::paste! {
            $crate::ffi_bridge_handle_fns!($typ as [<$typ:snake>] $(, clone = $_)? );
        }
    };
}

// This can't be done generically because it would conflict with the blanket impl, and it *also*
// can't be done as part of the common `bridge_as_handle!` macro because when used outside this
// crate it would violate the orphan rule. Perhaps there'll be a workaround later.
macro_rules! optional_callback_result_type {
    ($typ:ty) => {
        impl CallbackResultTypeInfo for Option<$typ> {
            type ResultType = MutPointer<$typ>;

            fn convert_from_callback(foreign: Self::ResultType) -> SignalFfiResult<Self> {
                if foreign == MutPointer::null() {
                    return Ok(None);
                }
                <$typ>::convert_from_callback(foreign).map(Some)
            }
        }
    };
}

optional_callback_result_type!(KyberPreKeyRecord);
optional_callback_result_type!(PreKeyRecord);
optional_callback_result_type!(PublicKey);
optional_callback_result_type!(SenderKeyRecord);
optional_callback_result_type!(SignedPreKeyRecord);
optional_callback_result_type!(SessionRecord);

impl<A: CallbackResultTypeInfo, B: CallbackResultTypeInfo> CallbackResultTypeInfo for (A, B) {
    type ResultType = PairOf<A::ResultType, B::ResultType>;

    fn convert_from_callback(foreign: Self::ResultType) -> SignalFfiResult<Self> {
        Ok((
            A::convert_from_callback(foreign.first)?,
            B::convert_from_callback(foreign.second)?,
        ))
    }
}

macro_rules! trivial {
    ($typ:ty, $swift:expr) => {
        impl SimpleArgTypeInfo for $typ {
            type ArgType = Self;
            fn convert_from(foreign: Self) -> SignalFfiResult<Self> {
                Ok(foreign)
            }
        }
        impl ResultTypeInfo for $typ {
            type ResultType = Self;
            fn convert_into(self) -> SignalFfiResult<Self> {
                Ok(self)
            }
        }
        nice_identity_arg_converter!($typ, $swift);
        nice_identity_result_converter!($typ, $swift);
    };
}

trivial!(i32, "Int32");
trivial!(u8, "UInt8");
trivial!(u16, "UInt16");
trivial!(u32, "UInt32");
trivial!(u64, "UInt64");
trivial!(i64, "Int64");
trivial!(usize, "UInt");
trivial!(bool, "Bool");
trivial!(f64, "Double");
trivial!(f32, "Float");

impl ResultTypeInfo for U31 {
    type ResultType = u32;
    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        u32::from(self).convert_into()
    }
}
nice_identity_result_converter!(U31, "UInt32");
impl ResultTypeInfo for U53 {
    type ResultType = u64;
    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        u64::from(self).convert_into()
    }
}
nice_identity_result_converter!(U53, "UInt64");
impl ResultTypeInfo for U63 {
    type ResultType = u64;
    fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
        u64::from(self).convert_into()
    }
}
nice_identity_result_converter!(U63, "UInt64");

macro_rules! return_optional {
    ($ty:ty) => {
        impl ResultTypeInfo for Option<$ty> {
            type ResultType = OptionalOf<<$ty as ResultTypeInfo>::ResultType>;

            fn convert_into(self) -> SignalFfiResult<Self::ResultType> {
                Ok(if let Some(x) = self {
                    OptionalOf::some(x.convert_into()?)
                } else {
                    OptionalOf::NONE
                })
            }
        }
        #[cfg(feature = "metadata")]
        impl NiceResultConverter for Option<$ty> {
            fn register_swift_result_converter(
                ctx: &mut SwiftMetadataContext,
            ) -> SwiftReturnConverter {
                let opt = OptionalOf::<<$ty as ResultTypeInfo>::ResultType>::register_c_type(ctx);
                let opt = opt.swift_name();
                let ty = <$ty as NiceResultConverter>::register_swift_result_converter(ctx);
                SwiftReturnConverter {
                    nice_type: format!("{}?", ty.nice_type),
                    converter_type: format!(
                        "OptionalReturnConverter<{}, {opt}>",
                        ty.converter_type
                    ),
                }
            }
        }
    };
}

macro_rules! simple_optional {
    ($ty:ty) => {
        impl SimpleArgTypeInfo for Option<$ty> {
            type ArgType = OptionalOf<<$ty as SimpleArgTypeInfo>::ArgType>;

            fn convert_from(foreign: Self::ArgType) -> SignalFfiResult<Self> {
                Ok(if foreign.present {
                    Some(<$ty as SimpleArgTypeInfo>::convert_from(unsafe {
                        foreign.value.assume_init_read()
                    })?)
                } else {
                    None
                })
            }
        }
        #[cfg(feature = "metadata")]
        impl NiceArgConverter for Option<$ty> {
            fn register_swift_arg_converter(ctx: &mut SwiftMetadataContext) -> SwiftArgConverter {
                let opt = <OptionalOf<<$ty as SimpleArgTypeInfo>::ArgType>>::register_c_type(ctx);
                let opt = opt.swift_name();
                let ty = <$ty as NiceArgConverter>::register_swift_arg_converter(ctx);
                SwiftArgConverter {
                    nice_type: format!("{}?", ty.nice_type),
                    converter_type: format!("OptionalArgConverter<{}, {opt}>", ty.converter_type),
                }
            }
        }
        return_optional!($ty);
    };
}
simple_optional!(f32);
simple_optional!(bool);
simple_optional!(Vec<u8>);
return_optional!(libsignal_protocol::Pni);
return_optional!(uuid::Uuid);
simple_optional!(ProfileKeyVersion);
simple_optional!(zkgroup::avatars::AvatarUploadCredential);
return_optional!(libsignal_net_chat::api::purchase::ChargeFailure);
return_optional!(crate::net::chat::remote_derives::BridgeWebAuthnAuthenticationParameters);
return_optional!(crate::net::chat::remote_derives::TaggedBadges);
return_optional!(crate::net::chat::remote_derives::BackupEntitlement);
return_optional!(crate::net::chat::remote_derives::FetchedProfile);

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn optional_buffer_convert() {
        {
            let owned_buffer = <Option<&[u8]>>::convert_into(Some(b"abcdef")).expect("can convert");
            assert_ne!(owned_buffer.base, std::ptr::null_mut());
            assert_eq!(owned_buffer.length, 6);
            let _ = unsafe { owned_buffer.into_box() };
        }

        {
            let owned_buffer = <Option<&[u8]>>::convert_into(Some(&[])).expect("can convert");
            assert_ne!(owned_buffer.base, std::ptr::null_mut());
            assert_eq!(owned_buffer.length, 0);
            let _ = unsafe { owned_buffer.into_box() };
        }

        {
            let owned_buffer = <Option<&[u8]>>::convert_into(None).expect("can convert");
            assert_eq!(owned_buffer.base, std::ptr::null_mut());
            assert_eq!(owned_buffer.length, 0);
            let _ = unsafe { owned_buffer.into_box() };
        }
    }
}
