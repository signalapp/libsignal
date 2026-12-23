//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

// WARNING: this file was automatically generated

// swiftlint:disable superfluous_disable_command
// swiftlint and swift-format disagree on some comma formatting
// swiftlint:disable comma
// swiftlint:disable large_tuple
// Some of our type names grow long
// swiftlint:disable type_name

// swiftlint:disable explicit_init_for_public_struct

#if !os(iOS) || targetEnvironment(simulator)

import Foundation
import SignalFfi
@testable import LibSignalClient

extension SignalBorrowedSliceOfMySimpleTestEnumFfiArg: SignalBorrowedSliceOf {

    public typealias Element = SignalMySimpleTestEnumFfiArg

    public init(
        generic_base: SignalType_ConstPointer_SignalMySimpleTestEnumFfiArg?,
        generic_length: size_t,
    ) {
        self.init(
            base: generic_base,
            length: generic_length,

        )
    }

    public var generic_base: SignalType_ConstPointer_SignalMySimpleTestEnumFfiArg? {
        get { self.base }
        set { base = newValue }
    }

    public var generic_length: size_t {
        get { self.length }
        set { length = newValue }
    }

}

extension SignalBorrowedSliceOfPairOfCStringPtrCStringPtr: SignalBorrowedSliceOf {

    public typealias Element = SignalPairOfCStringPtrCStringPtr

    public init(
        generic_base: SignalType_ConstPointer_SignalPairOfCStringPtrCStringPtr?,
        generic_length: size_t,
    ) {
        self.init(
            base: generic_base,
            length: generic_length,

        )
    }

    public var generic_base: SignalType_ConstPointer_SignalPairOfCStringPtrCStringPtr? {
        get { self.base }
        set { base = newValue }
    }

    public var generic_length: size_t {
        get { self.length }
        set { length = newValue }
    }

}

extension SignalBorrowedSliceOfPairOfCStringPtrMySimpleTestEnumFfiArg: SignalBorrowedSliceOf {

    public typealias Element = SignalPairOfCStringPtrMySimpleTestEnumFfiArg

    public init(
        generic_base: SignalType_ConstPointer_SignalPairOfCStringPtrMySimpleTestEnumFfiArg?,
        generic_length: size_t,
    ) {
        self.init(
            base: generic_base,
            length: generic_length,

        )
    }

    public var generic_base: SignalType_ConstPointer_SignalPairOfCStringPtrMySimpleTestEnumFfiArg? {
        get { self.base }
        set { base = newValue }
    }

    public var generic_length: size_t {
        get { self.length }
        set { length = newValue }
    }

}

extension SignalCPromiseRawPointer: SignalCPromise {

    public typealias Result = SignalType_ConstPointer_void?

    public init(
        generic_complete:
            SignalType_FunctionPointer_void_MutPointer_SignalFfiError_ConstPointer_ConstPointer_void_ConstPointer_void?,
        generic_context: SignalType_ConstPointer_void?,
        generic_cancellation_id: UInt64,
    ) {
        self.init(
            complete: generic_complete,
            context: generic_context,
            cancellation_id: generic_cancellation_id,

        )
    }

    public var generic_complete:
        SignalType_FunctionPointer_void_MutPointer_SignalFfiError_ConstPointer_ConstPointer_void_ConstPointer_void?
    {
        get { self.complete }
        set { complete = newValue }
    }

    public var generic_context: SignalType_ConstPointer_void? {
        get { self.context }
        set { context = newValue }
    }

    public var generic_cancellation_id: UInt64 {
        get { self.cancellation_id }
        set { cancellation_id = newValue }
    }

}

extension SignalCPromiseTestStreamChunkFfiResult: SignalCPromise {

    public typealias Result = SignalTestStreamChunkFfiResult

    public init(
        generic_complete:
            SignalType_FunctionPointer_void_MutPointer_SignalFfiError_ConstPointer_SignalTestStreamChunkFfiResult_ConstPointer_void?,
        generic_context: SignalType_ConstPointer_void?,
        generic_cancellation_id: UInt64,
    ) {
        self.init(
            complete: generic_complete,
            context: generic_context,
            cancellation_id: generic_cancellation_id,

        )
    }

    public var generic_complete:
        SignalType_FunctionPointer_void_MutPointer_SignalFfiError_ConstPointer_SignalTestStreamChunkFfiResult_ConstPointer_void?
    {
        get { self.complete }
        set { complete = newValue }
    }

    public var generic_context: SignalType_ConstPointer_void? {
        get { self.context }
        set { context = newValue }
    }

    public var generic_cancellation_id: UInt64 {
        get { self.cancellation_id }
        set { cancellation_id = newValue }
    }

}

extension SignalCPromiseMutPointerOtherTestingHandleType: SignalCPromise {

    public typealias Result = SignalMutPointerOtherTestingHandleType

    public init(
        generic_complete:
            SignalType_FunctionPointer_void_MutPointer_SignalFfiError_ConstPointer_SignalMutPointerOtherTestingHandleType_ConstPointer_void?,
        generic_context: SignalType_ConstPointer_void?,
        generic_cancellation_id: UInt64,
    ) {
        self.init(
            complete: generic_complete,
            context: generic_context,
            cancellation_id: generic_cancellation_id,

        )
    }

    public var generic_complete:
        SignalType_FunctionPointer_void_MutPointer_SignalFfiError_ConstPointer_SignalMutPointerOtherTestingHandleType_ConstPointer_void?
    {
        get { self.complete }
        set { complete = newValue }
    }

    public var generic_context: SignalType_ConstPointer_void? {
        get { self.context }
        set { context = newValue }
    }

    public var generic_cancellation_id: UInt64 {
        get { self.cancellation_id }
        set { cancellation_id = newValue }
    }

}

extension SignalCPromiseMutPointerTestingHandleType: SignalCPromise {

    public typealias Result = SignalMutPointerTestingHandleType

    public init(
        generic_complete:
            SignalType_FunctionPointer_void_MutPointer_SignalFfiError_ConstPointer_SignalMutPointerTestingHandleType_ConstPointer_void?,
        generic_context: SignalType_ConstPointer_void?,
        generic_cancellation_id: UInt64,
    ) {
        self.init(
            complete: generic_complete,
            context: generic_context,
            cancellation_id: generic_cancellation_id,

        )
    }

    public var generic_complete:
        SignalType_FunctionPointer_void_MutPointer_SignalFfiError_ConstPointer_SignalMutPointerTestingHandleType_ConstPointer_void?
    {
        get { self.complete }
        set { complete = newValue }
    }

    public var generic_context: SignalType_ConstPointer_void? {
        get { self.context }
        set { context = newValue }
    }

    public var generic_cancellation_id: UInt64 {
        get { self.cancellation_id }
        set { cancellation_id = newValue }
    }

}

extension SignalCPromiseMutPointerFakeChatRemoteEnd: SignalCPromise {

    public typealias Result = SignalMutPointerFakeChatRemoteEnd

    public init(
        generic_complete:
            SignalType_FunctionPointer_void_MutPointer_SignalFfiError_ConstPointer_SignalMutPointerFakeChatRemoteEnd_ConstPointer_void?,
        generic_context: SignalType_ConstPointer_void?,
        generic_cancellation_id: UInt64,
    ) {
        self.init(
            complete: generic_complete,
            context: generic_context,
            cancellation_id: generic_cancellation_id,

        )
    }

    public var generic_complete:
        SignalType_FunctionPointer_void_MutPointer_SignalFfiError_ConstPointer_SignalMutPointerFakeChatRemoteEnd_ConstPointer_void?
    {
        get { self.complete }
        set { complete = newValue }
    }

    public var generic_context: SignalType_ConstPointer_void? {
        get { self.context }
        set { context = newValue }
    }

    public var generic_cancellation_id: UInt64 {
        get { self.cancellation_id }
        set { cancellation_id = newValue }
    }

}

extension SignalCPromiseOptionalOfPairOfMutPointerHttpRequestu64: SignalCPromise {

    public typealias Result = SignalOptionalOfPairOfMutPointerHttpRequestu64

    public init(
        generic_complete:
            SignalType_FunctionPointer_void_MutPointer_SignalFfiError_ConstPointer_SignalOptionalOfPairOfMutPointerHttpRequestu64_ConstPointer_void?,
        generic_context: SignalType_ConstPointer_void?,
        generic_cancellation_id: UInt64,
    ) {
        self.init(
            complete: generic_complete,
            context: generic_context,
            cancellation_id: generic_cancellation_id,

        )
    }

    public var generic_complete:
        SignalType_FunctionPointer_void_MutPointer_SignalFfiError_ConstPointer_SignalOptionalOfPairOfMutPointerHttpRequestu64_ConstPointer_void?
    {
        get { self.complete }
        set { complete = newValue }
    }

    public var generic_context: SignalType_ConstPointer_void? {
        get { self.context }
        set { context = newValue }
    }

    public var generic_cancellation_id: UInt64 {
        get { self.cancellation_id }
        set { cancellation_id = newValue }
    }

}

extension SignalOptionalOfPairOfMutPointerHttpRequestu64: SignalOptionalOf {

    public typealias Contents = SignalPairOfMutPointerHttpRequestu64

    public init(
        generic_present: CBool,
        generic_value: SignalPairOfMutPointerHttpRequestu64,
    ) {
        self.init(
            present: generic_present,
            value: generic_value,

        )
    }

    public var generic_present: CBool {
        get { self.present }
        set { present = newValue }
    }

    public var generic_value: SignalPairOfMutPointerHttpRequestu64 {
        get { self.value }
        set { value = newValue }
    }

}

extension SignalOptionalOfPairOfOwnedBufferi64: SignalOptionalOf {

    public typealias Contents = SignalPairOfOwnedBufferi64

    public init(
        generic_present: CBool,
        generic_value: SignalPairOfOwnedBufferi64,
    ) {
        self.init(
            present: generic_present,
            value: generic_value,

        )
    }

    public var generic_present: CBool {
        get { self.present }
        set { present = newValue }
    }

    public var generic_value: SignalPairOfOwnedBufferi64 {
        get { self.value }
        set { value = newValue }
    }

}

extension SignalOwnedBufferOfMaxAlignedc_uchar32: SignalOwnedBufferOfMaxAligned {

    public typealias Element = SignalType_FixedArray32_uint8_t

    public init(
        generic_base: SignalType_MutPointer_FixedArray32_uint8_t?,
        generic_length: size_t,
        generic_size_bytes: size_t,
    ) {
        self.init(
            base: generic_base,
            length: generic_length,
            size_bytes: generic_size_bytes,

        )
    }

    public var generic_base: SignalType_MutPointer_FixedArray32_uint8_t? {
        get { self.base }
        set { base = newValue }
    }

    public var generic_length: size_t {
        get { self.length }
        set { length = newValue }
    }

    public var generic_size_bytes: size_t {
        get { self.size_bytes }
        set { size_bytes = newValue }
    }

}

extension SignalOwnedBufferOfMaxAlignedCheckIdentityKeysOutFfiResult: SignalOwnedBufferOfMaxAligned {

    public typealias Element = SignalCheckIdentityKeysOutFfiResult

    public init(
        generic_base: SignalType_MutPointer_SignalCheckIdentityKeysOutFfiResult?,
        generic_length: size_t,
        generic_size_bytes: size_t,
    ) {
        self.init(
            base: generic_base,
            length: generic_length,
            size_bytes: generic_size_bytes,

        )
    }

    public var generic_base: SignalType_MutPointer_SignalCheckIdentityKeysOutFfiResult? {
        get { self.base }
        set { base = newValue }
    }

    public var generic_length: size_t {
        get { self.length }
        set { length = newValue }
    }

    public var generic_size_bytes: size_t {
        get { self.size_bytes }
        set { size_bytes = newValue }
    }

}

extension SignalOwnedBufferOfMaxAlignedCopyBackupMediaOutFfiResult: SignalOwnedBufferOfMaxAligned {

    public typealias Element = SignalCopyBackupMediaOutFfiResult

    public init(
        generic_base: SignalType_MutPointer_SignalCopyBackupMediaOutFfiResult?,
        generic_length: size_t,
        generic_size_bytes: size_t,
    ) {
        self.init(
            base: generic_base,
            length: generic_length,
            size_bytes: generic_size_bytes,

        )
    }

    public var generic_base: SignalType_MutPointer_SignalCopyBackupMediaOutFfiResult? {
        get { self.base }
        set { base = newValue }
    }

    public var generic_length: size_t {
        get { self.length }
        set { length = newValue }
    }

    public var generic_size_bytes: size_t {
        get { self.size_bytes }
        set { size_bytes = newValue }
    }

}

extension SignalOwnedBufferOfMaxAlignedDeleteBackupMediaOutFfiResult: SignalOwnedBufferOfMaxAligned {

    public typealias Element = SignalDeleteBackupMediaOutFfiResult

    public init(
        generic_base: SignalType_MutPointer_SignalDeleteBackupMediaOutFfiResult?,
        generic_length: size_t,
        generic_size_bytes: size_t,
    ) {
        self.init(
            base: generic_base,
            length: generic_length,
            size_bytes: generic_size_bytes,

        )
    }

    public var generic_base: SignalType_MutPointer_SignalDeleteBackupMediaOutFfiResult? {
        get { self.base }
        set { base = newValue }
    }

    public var generic_length: size_t {
        get { self.length }
        set { length = newValue }
    }

    public var generic_size_bytes: size_t {
        get { self.size_bytes }
        set { size_bytes = newValue }
    }

}

extension SignalOwnedBufferOfMaxAlignedTestingAnySignedPreKeyFfiResult: SignalOwnedBufferOfMaxAligned {

    public typealias Element = SignalTestingAnySignedPreKeyFfiResult

    public init(
        generic_base: SignalType_MutPointer_SignalTestingAnySignedPreKeyFfiResult?,
        generic_length: size_t,
        generic_size_bytes: size_t,
    ) {
        self.init(
            base: generic_base,
            length: generic_length,
            size_bytes: generic_size_bytes,

        )
    }

    public var generic_base: SignalType_MutPointer_SignalTestingAnySignedPreKeyFfiResult? {
        get { self.base }
        set { base = newValue }
    }

    public var generic_length: size_t {
        get { self.length }
        set { length = newValue }
    }

    public var generic_size_bytes: size_t {
        get { self.size_bytes }
        set { size_bytes = newValue }
    }

}

extension SignalOwnedBufferOfMaxAlignedMySimpleTestEnumFfiResult: SignalOwnedBufferOfMaxAligned {

    public typealias Element = SignalMySimpleTestEnumFfiResult

    public init(
        generic_base: SignalType_MutPointer_SignalMySimpleTestEnumFfiResult?,
        generic_length: size_t,
        generic_size_bytes: size_t,
    ) {
        self.init(
            base: generic_base,
            length: generic_length,
            size_bytes: generic_size_bytes,

        )
    }

    public var generic_base: SignalType_MutPointer_SignalMySimpleTestEnumFfiResult? {
        get { self.base }
        set { base = newValue }
    }

    public var generic_length: size_t {
        get { self.length }
        set { length = newValue }
    }

    public var generic_size_bytes: size_t {
        get { self.size_bytes }
        set { size_bytes = newValue }
    }

}

extension SignalOwnedBufferOfMaxAlignedPairOfCStringPtrMySimpleTestEnumFfiResult: SignalOwnedBufferOfMaxAligned {

    public typealias Element = SignalPairOfCStringPtrMySimpleTestEnumFfiResult

    public init(
        generic_base: SignalType_MutPointer_SignalPairOfCStringPtrMySimpleTestEnumFfiResult?,
        generic_length: size_t,
        generic_size_bytes: size_t,
    ) {
        self.init(
            base: generic_base,
            length: generic_length,
            size_bytes: generic_size_bytes,

        )
    }

    public var generic_base: SignalType_MutPointer_SignalPairOfCStringPtrMySimpleTestEnumFfiResult? {
        get { self.base }
        set { base = newValue }
    }

    public var generic_length: size_t {
        get { self.length }
        set { length = newValue }
    }

    public var generic_size_bytes: size_t {
        get { self.size_bytes }
        set { size_bytes = newValue }
    }

}

extension SignalOwnedBufferOfMaxAlignedPairOfi32OwnedBuffer: SignalOwnedBufferOfMaxAligned {

    public typealias Element = SignalPairOfi32OwnedBuffer

    public init(
        generic_base: SignalType_MutPointer_SignalPairOfi32OwnedBuffer?,
        generic_length: size_t,
        generic_size_bytes: size_t,
    ) {
        self.init(
            base: generic_base,
            length: generic_length,
            size_bytes: generic_size_bytes,

        )
    }

    public var generic_base: SignalType_MutPointer_SignalPairOfi32OwnedBuffer? {
        get { self.base }
        set { base = newValue }
    }

    public var generic_length: size_t {
        get { self.length }
        set { length = newValue }
    }

    public var generic_size_bytes: size_t {
        get { self.size_bytes }
        set { size_bytes = newValue }
    }

}

extension SignalOwnedBufferOfMaxAlignedPairOfProfileFieldWithMaxLengthFfiResulti32: SignalOwnedBufferOfMaxAligned {

    public typealias Element = SignalPairOfProfileFieldWithMaxLengthFfiResulti32

    public init(
        generic_base: SignalType_MutPointer_SignalPairOfProfileFieldWithMaxLengthFfiResulti32?,
        generic_length: size_t,
        generic_size_bytes: size_t,
    ) {
        self.init(
            base: generic_base,
            length: generic_length,
            size_bytes: generic_size_bytes,

        )
    }

    public var generic_base: SignalType_MutPointer_SignalPairOfProfileFieldWithMaxLengthFfiResulti32? {
        get { self.base }
        set { base = newValue }
    }

    public var generic_length: size_t {
        get { self.length }
        set { length = newValue }
    }

    public var generic_size_bytes: size_t {
        get { self.size_bytes }
        set { size_bytes = newValue }
    }

}

extension SignalOwnedBufferOfMaxAlignedBridgeCheckIdentityKeysInputFfiResult: SignalOwnedBufferOfMaxAligned {

    public typealias Element = SignalBridgeCheckIdentityKeysInputFfiResult

    public init(
        generic_base: SignalType_MutPointer_SignalBridgeCheckIdentityKeysInputFfiResult?,
        generic_length: size_t,
        generic_size_bytes: size_t,
    ) {
        self.init(
            base: generic_base,
            length: generic_length,
            size_bytes: generic_size_bytes,

        )
    }

    public var generic_base: SignalType_MutPointer_SignalBridgeCheckIdentityKeysInputFfiResult? {
        get { self.base }
        set { base = newValue }
    }

    public var generic_length: size_t {
        get { self.length }
        set { length = newValue }
    }

    public var generic_size_bytes: size_t {
        get { self.size_bytes }
        set { size_bytes = newValue }
    }

}

extension SignalOwnedBufferOfMaxAlignedBridgeCopyBackupMediaItemFfiResult: SignalOwnedBufferOfMaxAligned {

    public typealias Element = SignalBridgeCopyBackupMediaItemFfiResult

    public init(
        generic_base: SignalType_MutPointer_SignalBridgeCopyBackupMediaItemFfiResult?,
        generic_length: size_t,
        generic_size_bytes: size_t,
    ) {
        self.init(
            base: generic_base,
            length: generic_length,
            size_bytes: generic_size_bytes,

        )
    }

    public var generic_base: SignalType_MutPointer_SignalBridgeCopyBackupMediaItemFfiResult? {
        get { self.base }
        set { base = newValue }
    }

    public var generic_length: size_t {
        get { self.length }
        set { length = newValue }
    }

    public var generic_size_bytes: size_t {
        get { self.size_bytes }
        set { size_bytes = newValue }
    }

}

extension SignalOwnedBufferOfMaxAlignedChargeFailureFfiResult: SignalOwnedBufferOfMaxAligned {

    public typealias Element = SignalChargeFailureFfiResult

    public init(
        generic_base: SignalType_MutPointer_SignalChargeFailureFfiResult?,
        generic_length: size_t,
        generic_size_bytes: size_t,
    ) {
        self.init(
            base: generic_base,
            length: generic_length,
            size_bytes: generic_size_bytes,

        )
    }

    public var generic_base: SignalType_MutPointer_SignalChargeFailureFfiResult? {
        get { self.base }
        set { base = newValue }
    }

    public var generic_length: size_t {
        get { self.length }
        set { length = newValue }
    }

    public var generic_size_bytes: size_t {
        get { self.size_bytes }
        set { size_bytes = newValue }
    }

}

extension SignalPairOfCStringPtrMySimpleTestEnumFfiArg: SignalPairOf {

    public typealias First = SignalCStringPtr?

    public typealias Second = SignalMySimpleTestEnumFfiArg

    public init(
        generic_first: SignalCStringPtr?,
        generic_second: SignalMySimpleTestEnumFfiArg,
    ) {
        self.init(
            first: generic_first,
            second: generic_second,

        )
    }

    public var generic_first: SignalCStringPtr? {
        get { self.first }
        set { first = newValue }
    }

    public var generic_second: SignalMySimpleTestEnumFfiArg {
        get { self.second }
        set { second = newValue }
    }

}

extension SignalPairOfCStringPtrMySimpleTestEnumFfiResult: SignalPairOf {

    public typealias First = SignalCStringPtr?

    public typealias Second = SignalMySimpleTestEnumFfiResult

    public init(
        generic_first: SignalCStringPtr?,
        generic_second: SignalMySimpleTestEnumFfiResult,
    ) {
        self.init(
            first: generic_first,
            second: generic_second,

        )
    }

    public var generic_first: SignalCStringPtr? {
        get { self.first }
        set { first = newValue }
    }

    public var generic_second: SignalMySimpleTestEnumFfiResult {
        get { self.second }
        set { second = newValue }
    }

}

extension SignalPairOfc_uchar16c_uchar32: SignalPairOf {

    public typealias First = SignalType_FixedArray16_uint8_t

    public typealias Second = SignalType_FixedArray32_uint8_t

    public init(
        generic_first: SignalType_FixedArray16_uint8_t,
        generic_second: SignalType_FixedArray32_uint8_t,
    ) {
        self.init(
            first: generic_first,
            second: generic_second,

        )
    }

    public var generic_first: SignalType_FixedArray16_uint8_t {
        get { self.first }
        set { first = newValue }
    }

    public var generic_second: SignalType_FixedArray32_uint8_t {
        get { self.second }
        set { second = newValue }
    }

}

extension SignalPairOfc_uchar16OwnedBuffer: SignalPairOf {

    public typealias First = SignalType_FixedArray16_uint8_t

    public typealias Second = SignalOwnedBuffer

    public init(
        generic_first: SignalType_FixedArray16_uint8_t,
        generic_second: SignalOwnedBuffer,
    ) {
        self.init(
            first: generic_first,
            second: generic_second,

        )
    }

    public var generic_first: SignalType_FixedArray16_uint8_t {
        get { self.first }
        set { first = newValue }
    }

    public var generic_second: SignalOwnedBuffer {
        get { self.second }
        set { second = newValue }
    }

}

extension SignalPairOfi32CStringPtr: SignalPairOf {

    public typealias First = Int32

    public typealias Second = SignalCStringPtr?

    public init(
        generic_first: Int32,
        generic_second: SignalCStringPtr?,
    ) {
        self.init(
            first: generic_first,
            second: generic_second,

        )
    }

    public var generic_first: Int32 {
        get { self.first }
        set { first = newValue }
    }

    public var generic_second: SignalCStringPtr? {
        get { self.second }
        set { second = newValue }
    }

}

extension SignalPairOfi32OwnedBuffer: SignalPairOf {

    public typealias First = Int32

    public typealias Second = SignalOwnedBuffer

    public init(
        generic_first: Int32,
        generic_second: SignalOwnedBuffer,
    ) {
        self.init(
            first: generic_first,
            second: generic_second,

        )
    }

    public var generic_first: Int32 {
        get { self.first }
        set { first = newValue }
    }

    public var generic_second: SignalOwnedBuffer {
        get { self.second }
        set { second = newValue }
    }

}

extension SignalPairOfMutPointerHttpRequestu64: SignalPairOf {

    public typealias First = SignalMutPointerHttpRequest

    public typealias Second = UInt64

    public init(
        generic_first: SignalMutPointerHttpRequest,
        generic_second: UInt64,
    ) {
        self.init(
            first: generic_first,
            second: generic_second,

        )
    }

    public var generic_first: SignalMutPointerHttpRequest {
        get { self.first }
        set { first = newValue }
    }

    public var generic_second: UInt64 {
        get { self.second }
        set { second = newValue }
    }

}

extension SignalPairOfProfileFieldWithMaxLengthFfiResulti32: SignalPairOf {

    public typealias First = SignalProfileFieldWithMaxLengthFfiResult

    public typealias Second = Int32

    public init(
        generic_first: SignalProfileFieldWithMaxLengthFfiResult,
        generic_second: Int32,
    ) {
        self.init(
            first: generic_first,
            second: generic_second,

        )
    }

    public var generic_first: SignalProfileFieldWithMaxLengthFfiResult {
        get { self.first }
        set { first = newValue }
    }

    public var generic_second: Int32 {
        get { self.second }
        set { second = newValue }
    }

}

extension SignalPairOfu32u32: SignalPairOf {

    public typealias First = UInt32

    public typealias Second = UInt32

    public init(
        generic_first: UInt32,
        generic_second: UInt32,
    ) {
        self.init(
            first: generic_first,
            second: generic_second,

        )
    }

    public var generic_first: UInt32 {
        get { self.first }
        set { first = newValue }
    }

    public var generic_second: UInt32 {
        get { self.second }
        set { second = newValue }
    }

}

internal enum FixedByteArrayHelper10: FixedByteArrayHelper {
    public typealias Ffi = (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8)
    public static func count() -> Int {
        10
    }
    public static func emptyFfi() -> Ffi {
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    }
}

internal enum FixedByteArrayHelper15: FixedByteArrayHelper {
    public typealias Ffi = (
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8
    )
    public static func count() -> Int {
        15
    }
    public static func emptyFfi() -> Ffi {
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    }
}

internal enum FixedByteArrayHelper16: FixedByteArrayHelper {
    public typealias Ffi = (
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8
    )
    public static func count() -> Int {
        16
    }
    public static func emptyFfi() -> Ffi {
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    }
}

internal enum FixedByteArrayHelper32: FixedByteArrayHelper {
    public typealias Ffi = (
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8
    )
    public static func count() -> Int {
        32
    }
    public static func emptyFfi() -> Ffi {
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    }
}

internal enum FixedByteArrayHelper64: FixedByteArrayHelper {
    public typealias Ffi = (
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8
    )
    public static func count() -> Int {
        64
    }
    public static func emptyFfi() -> Ffi {
        (
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
        )
    }
}

internal enum FixedByteArrayHelper153: FixedByteArrayHelper {
    public typealias Ffi = (
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8
    )
    public static func count() -> Int {
        153
    }
    public static func emptyFfi() -> Ffi {
        (
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0
        )
    }
}

internal enum FixedByteArrayHelper329: FixedByteArrayHelper {
    public typealias Ffi = (
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8
    )
    public static func count() -> Int {
        329
    }
    public static func emptyFfi() -> Ffi {
        (
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0
        )
    }
}

internal enum FixedByteArrayHelper473: FixedByteArrayHelper {
    public typealias Ffi = (
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8
    )
    public static func count() -> Int {
        473
    }
    public static func emptyFfi() -> Ffi {
        (
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0
        )
    }
}

internal enum FixedByteArrayHelper1665: FixedByteArrayHelper {
    public typealias Ffi = (
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
        UInt8
    )
    public static func count() -> Int {
        1665
    }
    public static func emptyFfi() -> Ffi {
        (
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0
        )
    }
}

internal struct AnswerChallengeArgs {
    var token: String
    var answer: ChallengeAnswer

}

internal struct AuthGetPreKeysArgs {
    var target: ServiceId
    var deviceId: Int32

}

internal enum AuthGetProfileError {
    case profileNotFound
    case profileDecodeError(logSafe: String)
}

internal enum CheckIdentityKeysOut {
    case item(CheckIdentityKeysItem)
    case invalidDataInStream
}

internal struct CheckSvrCredentialsArgs {
    var number: String
    var passwords: [String]

}

internal struct ConfirmTotpKeyArgs {
    var oneTimePassword: Int32
    var name: String
    var createdAt: Date
    var svrKey: Data

}

internal enum ConfirmTotpKeyOut {
    case success(Int32)
    case oneTimePasswordNotVerified
    case tooManyMfaKeys
}

internal struct ConfirmUsernameArgs {
    var username: String
    var usernameCiphertext: Data

}

internal enum ConfirmUsernameOut {
    case success(UUID)
    case reservationNotFound
    case usernameNotAvailable
}

internal enum CopyBackupMediaOut {
    case item(BridgeCopyBackupMediaOutcome)
    case invalidDataInStream
    case credentialRejected
    case credentialRejectedWithoutAppropriateServerInfo
}

internal struct CreateDonationPermitsArgs {
    var requestContext: DonationPermitRequestContext
    var serverParams: ServerPublicParamsSerialized

}

internal enum CreateDonationPermitsOut {
    case success([DonationPermit])
    case unexpectedError(contains: String)
}

internal struct CreateLoginReceiptCredentialArgs {
    var paymentProcessor: PaymentProvider
    var purchaseIdentifier: String
    var receiptCredentialRequestContext: ReceiptCredentialRequestContext
    var serverParams: ServerPublicParamsSerialized
    var purchaseTime: Date
    var expectedLevel: LoginReceiptLevel

}

internal enum CreateLoginReceiptCredentialOut {
    case success(ReceiptCredential)
    case unexpectedError(contains: String)
    case explicitError(ReceiptCredentialError)
}

internal struct CreateStripeBoostArgs {
    var currency: String
    var amount: Int64
    var level: OneTimeBoostLevel
    var paymentMethod: StripePaymentMethod
    var donationPermit: DonationPermit

}

internal enum CreateStripeBoostError {
    case invalidSelection
    case invalidDonationPermit
}

internal enum CreateStripeBoostOut {
    case success(String)
    case failure(CreateStripeBoostError)
}

internal enum DeleteBackupMediaOut {
    case item(BridgeDeleteBackupMediaItem)
    case invalidDataInStream
    case credentialRejected
    case credentialRejectedWithoutAppropriateServerInfo
}

internal enum ExtendAvatarTtlOut {
    case found(String)
    case notFound
    case invalidCredentials
}

internal enum FinishMfaVerificationOut {
    case success
    case failedToVerify
}

internal struct FinishWebAuthnRegistrationArgs {
    var attestationObject: Data
    var collectedClientDataJson: String
    var name: String
    var createdAt: Date
    var svrKey: Data

}

internal enum FinishWebAuthnRegistrationOut {
    case success(Int32)
    case webAuthnRegistrationUnsuccessful
    case tooManyMfaKeys
}

internal enum GenerateTotpKeyOut {
    case success(BridgePendingTotpKey)
    case tooManyTotpKeys
    case tooManyMfaKeys
}

internal enum GetAccountDataReportOut {
    case success(AccountDataReport)
    case malformed
}

internal enum GetAccountIdentityOut {
    case success(BridgeAccountIdentity)
    case missingIdentifiers
}

internal struct GetAvatarCredentialArgs {
    var aci: Aci
    var keyPair: ZkCredentialKeyPair
    var rotationId: Int64
    var serverPublicParams: GenericServerPublicParams
    var currentTimeSeconds: Int64

}

internal struct GetAvatarUploadFormArgs {
    var credential: AvatarUploadCredentialPresentation
    var uploadLength: Int32

}

internal struct GetAvatarUploadFormLegacyArgs {
    var aci: Aci
    var profileKey: ProfileKey

}

internal enum GetAvatarUploadFormOut {
    case success(S3UploadForm)
    case invalidCredential
}

internal enum GetCapabilitiesOut {
    case success([DeviceCapability])
    case malformed
}

internal enum GetCdnCredentialsOut {
    case success(BackupCdnCredentials)
    case credentialRejected
    case missingResponse
}

internal struct GetDevicesOut {
    var devices: [LinkedDevice]

}

internal enum GetEntitlementsOut {
    case success(AccountEntitlements)
    case malformed
}

internal enum GetMediaBackupInfoOut {
    case success(BridgeMediaBackupInfo)
    case credentialRejected
    case missingResponse
}

internal enum GetMessageBackupInfoOut {
    case success(BridgeMessageBackupInfo)
    case credentialRejected
    case missingResponse
}

internal enum GetPreKeysOut {
    case success(
        identityKey: Data,
        bundleCount: Int32,
        unidentifiedAccessKeyFingerprint: Data?,
        unrestrictedUnidentifiedAccess: Bool
    )
    case notFound
    case unauthorized
    case unexpected
}

internal struct GetProfileArgs {
    var aci: Aci
    var profileKey: ProfileKey
    var etag: Data?
    var avatarCdnConfigValidUrls: [String]

}

internal struct GetProfileKeyCredentialArgs {
    var profileKeyRequestContext: ProfileKeyCredentialRequestContext
    var serverParams: ServerPublicParamsSerialized

}

internal enum GetProfileKeyCredentialOut {
    case success(ExpiringProfileKeyCredential)
    case unexpectedError(contains: String)
    case explicitError(ProfileKeyCredentialRequestError)
}

internal enum GetProfileOut {
    case success(FetchedProfile?)
    case failure(AuthGetProfileError)
}

internal enum GetProvisioningPublicKeyOut {
    case success(Data)
    case addressNotFound
    case publicKeyMismatch
    case unexpected(String)
}

internal struct GetSenderCertificatesArgs {
    var aci: Aci
    var deviceId: DeviceId
    var e164: String?
    var trustRoot: Data
    var now: Date

}

internal enum GetSenderCertificatesOut {
    case success(SenderCertificates)
    case invalidResponse
    case phoneNumberMismatch
}

internal enum GetStickerUploadFormsOut {
    case success(GetStickerUploadFormsResponse)
    case invalid
}

internal struct GetSubscriptionReceiptCredentialArgs {
    var subscriberId: Data
    var receiptCredentialRequestContext: ReceiptCredentialRequestContext
    var serverParams: ServerPublicParamsSerialized

}

internal enum GetSubscriptionReceiptCredentialOut {
    case success(ReceiptCredential)
    case unexpectedError(contains: String)
    case explicitError(ReceiptCredentialError)
}

internal enum GetSvrBCredentialsOut {
    case success(username: String, password: String)
    case credentialRejected
    case missingResponse
}

internal struct ListMediaArgs {
    var cursor: String?
    var limit: Int32

}

internal enum ListMediaOut {
    case page(ListMediaResponse)
    case malformedMediaId
    case credentialRejected
    case missingResponse
}

internal struct ListMfaKeysArgs {
    var svrKey: Data

}

internal enum ListMfaKeysOut {
    case success([BridgeConfirmedMfaKey])
}

internal struct LookUpUsernameLinkArgs {
    var uuid: UUID
    var entropy: Data

}

internal enum LookUpUsernameLinkOut {
    case success(String)
    case notFound
    case linkDataTooShort
    case missingResponse
}

/*
// MyNiceTypeEnum

internal enum MyNiceTypeEnumNot {
    case unit
    case single(Int32)
}

*/

/*
// MyNiceTypeSimpleEnum

internal enum MyNiceTypeSimpleEnumNot {
    case a
    case b
}

*/

/*
// MyNiceTypeStruct

internal struct MyNiceTypeStructNot {
    var x: Int32
    var y: Int32

}

*/

internal enum MyRemoteDeriveEnum {
    case unit
    case tuple(Int32, Int32)
    case record(x: String, y: Int32)
}

internal struct MyRemoteDeriveStruct {
    var x: Int32
    var y: Int32

}

internal enum MySimpleTestEnum {
    case a
    case b
}

internal enum MyTestEnum {
    case unit
    case single(Int32)
    case singleNamed(x: Int32)
    case double(Int32, Int32)
    case record(personName: String, personAge: Int32, position: MyTestPoint, funStruct: MyTestStruct)
}

internal struct MyTestPoint {
    var _0: Int32
    var _1: Int32

    init(_ _0: Int32, _ _1: Int32, ) {
        self._0 = _0
        self._1 = _1

    }
    init(_0: Int32, _1: Int32, ) {
        self._0 = _0
        self._1 = _1

    }

}

internal struct MyTestStruct {
    var myNumericField: Int32
    var myStringField: String

}

internal enum ProfileKeyCredentialRequestError {
    case authFailed
    case profileNotFound
}

internal enum ReceiptCredentialError {
    case paymentStillProcessing
    case paymentRequired(chargeFailure: [ChargeFailure])
    case paymentNotFound
    case receiptAlreadyIssued
}

internal enum RedeemBackupReceiptOut {
    case success
    case invalidReceipt
    case missingBackupId
    case missingResponse
}

internal struct RedeemDonationReceiptArgs {
    var presentation: ReceiptCredentialPresentation
    var visibility: BadgeVisibility

}

internal enum RedeemDonationReceiptOut {
    case success
    case invalidReceipt
    case alreadyRedeemed
    case unexpectedError(contains: String)
}

internal struct RemoveDeviceArgs {
    var id: UInt8

}

internal enum RemoveDeviceOut {
    case success
}

internal struct RemoveMfaKeyArgs {
    var keyId: Int32

}

internal enum RemoveMfaKeyOut {
    case success
}

internal struct ReportMessageArgs {
    var source: Aci
    var messageGuid: UUID
    var reportSpamToken: Data

}

internal struct ReserveUsernameHashArgs {
    var usernames: [Data]

}

internal enum ReserveUsernameHashOut {
    case success(Data)
    case usernameNotAvailable
}

internal enum SendProvisioningMessageOut {
    case success
    case addressNotFound
    case unexpected(String)
}

internal struct ServerPublicParamsSerialized {
    var bytes: Data

}

internal struct SetCapabilitiesArgs {
    var capabilities: [DeviceCapability]

}

internal struct SetDeviceNameArgs {
    var id: UInt8
    var encryptedName: Data

}

internal enum SetDeviceNameOut {
    case success
    case deviceNotFound
}

internal struct SetLastResortKemPreKeyArgs {
    var identity: UInt8
    var preKey: TestingAnySignedPreKey

}

internal struct SetMfaKeyMetadataArgs {
    var keyId: Int32
    var name: String
    var createdAt: Date
    var svrKey: Data

}

internal enum SetMfaKeyMetadataOut {
    case success
    case keyNotFound
}

internal struct SetOneTimeEcPreKeysArgs {
    var identity: UInt8
    var preKeys: [(Int32, Data)]

}

internal struct SetOneTimeKemPreKeysArgs {
    var identity: UInt8
    var preKeys: [TestingAnySignedPreKey]

}

internal struct SetProfileArgs {
    var rngSeed: Int64
    var aci: Aci
    var profileKey: ProfileKey
    var profile: Profile
    var expectedCurrentDataHash: Data?
    var expectedCurrentProfileKeyVersion: ProfileKeyVersion?
    var avatarCdnConfigValidUrls: [String]

}

internal enum SetProfileError {
    case invalidProfile(ProfileValidationErrorInternal)
    case expectedDataWriteConflict
    case expectedVersionWriteConflict(currentProfileVersion: ProfileKeyVersion?)
    case paymentsForbiddenInRegion
    case indeterminatePhoneNumberSharingDisallowedOnOutgoingProfiles
}

internal enum SetProfileOut {
    case success(Data)
    case failure(SetProfileError)
}

internal struct SetSignedEcPreKeyArgs {
    var identity: UInt8
    var preKey: TestingAnySignedPreKey

}

internal struct SetUsernameLinkArgs {
    var usernameCiphertext: Data
    var keepLinkHandle: Bool

}

internal enum SetUsernameLinkOut {
    case success(UUID)
    case usernameNotSet
}

internal enum SimpleBackupTestOut {
    case success
    case credentialRejected
    case missingResponse
}

internal enum StartMfaVerificationOut {
    case success(StartMfaVerificationResponse)
    case malformed
}

internal enum StartWebAuthnRegistrationOut {
    case success(BridgeWebAuthnCreateParameters)
    case tooManyMfaKeys
}

internal struct TestStreamChunk {
    var chunk: [String]
    var termination: BulkPolledStreamTermination?

}

internal struct TestingAnySignedPreKey {
    var id: Int32
    var key: Data
    var sig: Data

}

internal enum TestingUserBasedAuthorization {
    case accessKey(key: Data)
    case groupSendToken(token: Data)
    case unrestricted
}

internal struct UnauthGetCapabilitiesArgs {
    var aci: Aci
    var auth: UserBasedAuthorization

}

internal enum UnauthGetCapabilitiesError {
    case accountNotFound
    case failedUnidentifiedAuthorization
}

internal enum UnauthGetCapabilitiesOut {
    case success([DeviceCapability])
    case failure(UnauthGetCapabilitiesError)
}

internal struct UnauthGetPreKeysArgs {
    var auth: TestingUserBasedAuthorization
    var target: ServiceId
    var deviceId: Int32

}

internal struct UnauthGetProfileArgs {
    var inner: GetProfileArgs
    var auth: UnauthProfileAuthorization

}

internal enum UnauthGetProfileError {
    case profileNotFound
    case profileDecodeError(logSafe: String)
    case failedUnidentifiedAuthorization
}

internal enum UnauthGetProfileOut {
    case success(FetchedProfile?)
    case failure(UnauthGetProfileError)
}

extension ProfileKeyCredentialRequestError: Equatable {}

extension ReceiptCredentialError: Equatable {}

internal enum DerivedReturnConverterAnswerChallengeArgs: NiceReturnConverter {
    typealias NiceReturn = AnswerChallengeArgs
    typealias FfiReturn = SignalAnswerChallengeArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalAnswerChallengeArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let token = Result { try StringConverter.convertReturn(consuming: ffiValue.token) }
        let answer = Result {
            try DerivedReturnConverterBridgeChallengeAnswer.convertReturn(consuming: ffiValue.answer)
        }

        return AnswerChallengeArgs(token: try token.get(), answer: try answer.get())
    }
}

internal enum DerivedReturnConverterAuthGetPreKeysArgs: NiceReturnConverter {
    typealias NiceReturn = AuthGetPreKeysArgs
    typealias FfiReturn = SignalAuthGetPreKeysArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalAuthGetPreKeysArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let target = Result { try ServiceIdConverter.convertReturn(consuming: ffiValue.target) }
        let device_id = Result { try IdentityResultConverter<Int32>.convertReturn(consuming: ffiValue.device_id) }

        return AuthGetPreKeysArgs(target: try target.get(), deviceId: try device_id.get())
    }
}

internal enum DerivedReturnConverterAuthGetProfileError: NiceReturnConverter {
    typealias NiceReturn = AuthGetProfileError
    typealias FfiReturn = SignalAuthGetProfileErrorFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalAuthGetProfileErrorFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalAuthGetProfileErrorFfiResultProfileNotFound:
            return AuthGetProfileError.profileNotFound
        case SignalAuthGetProfileErrorFfiResultProfileDecodeError:
            let log_safe = Result {
                try StringConverter.convertReturn(
                    consuming: ffiValue.profile_decode_error.log_safe
                )
            }
            return AuthGetProfileError.profileDecodeError(logSafe: try log_safe.get())
        default:
            throw SignalError.internalError("Unexpected enum tag for AuthGetProfileError: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterBadgeVisibility: NiceReturnConverter {
    typealias NiceReturn = BadgeVisibility
    typealias FfiReturn = SignalBadgeVisibilityFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalBadgeVisibilityFfiResult(0)
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue
        switch ffiTag {
        case SignalBadgeVisibilityFfiResultDoNotSet:
            return BadgeVisibility.doNotSet
        case SignalBadgeVisibilityFfiResultSetVisible:
            return BadgeVisibility.setVisible
        case SignalBadgeVisibilityFfiResultSetPrimary:
            return BadgeVisibility.setPrimary
        default:
            throw SignalError.internalError("Unexpected enum tag for BadgeVisibility: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterBridgeChallengeAnswer: NiceReturnConverter {
    typealias NiceReturn = ChallengeAnswer
    typealias FfiReturn = SignalBridgeChallengeAnswerFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalBridgeChallengeAnswerFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalBridgeChallengeAnswerFfiResultPush:
            let _0 = Result {
                try StringConverter.convertReturn(
                    consuming: ffiValue.push._0
                )
            }
            return ChallengeAnswer.push(try _0.get())
        case SignalBridgeChallengeAnswerFfiResultCaptcha:
            let _0 = Result {
                try StringConverter.convertReturn(
                    consuming: ffiValue.captcha._0
                )
            }
            return ChallengeAnswer.captcha(try _0.get())
        default:
            throw SignalError.internalError("Unexpected enum tag for BridgeChallengeAnswer: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterBridgeCheckIdentityKeysInput: NiceReturnConverter {
    typealias NiceReturn = BridgeCheckIdentityKeysInput
    typealias FfiReturn = SignalBridgeCheckIdentityKeysInputFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalBridgeCheckIdentityKeysInputFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let target = Result { try ServiceIdConverter.convertReturn(consuming: ffiValue.target) }
        let identity_key = Result { try IdentityKeyResultConverter.convertReturn(consuming: ffiValue.identity_key) }

        return BridgeCheckIdentityKeysInput(target: try target.get(), identityKey: try identity_key.get())
    }
}

internal enum DerivedReturnConverterBridgeCopyBackupMediaItem: NiceReturnConverter {
    typealias NiceReturn = BridgeCopyBackupMediaItem
    typealias FfiReturn = SignalBridgeCopyBackupMediaItemFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalBridgeCopyBackupMediaItemFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let source_attachment_cdn = Result {
            try IdentityResultConverter<Int32>.convertReturn(consuming: ffiValue.source_attachment_cdn)
        }
        let source_key = Result { try StringConverter.convertReturn(consuming: ffiValue.source_key) }
        let object_length = Result {
            try IdentityResultConverter<Int64>.convertReturn(consuming: ffiValue.object_length)
        }
        let media_id = Result {
            try FixedByteArrayConverter<FixedByteArrayHelper15>.convertReturn(consuming: ffiValue.media_id)
        }
        let encryption_key = Result {
            try FixedByteArrayConverter<FixedByteArrayHelper64>.convertReturn(consuming: ffiValue.encryption_key)
        }

        return BridgeCopyBackupMediaItem(
            sourceAttachmentCdn: try source_attachment_cdn.get(),
            sourceKey: try source_key.get(),
            objectLength: try object_length.get(),
            mediaId: try media_id.get(),
            encryptionKey: try encryption_key.get()
        )
    }
}

internal enum DerivedReturnConverterBridgeMfaVerificationCredential: NiceReturnConverter {
    typealias NiceReturn = BridgeMfaVerificationCredential
    typealias FfiReturn = SignalBridgeMfaVerificationCredentialFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalBridgeMfaVerificationCredentialFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalBridgeMfaVerificationCredentialFfiResultTotp:
            let password = Result {
                try IdentityResultConverter<Int32>.convertReturn(
                    consuming: ffiValue.totp.password
                )
            }
            return BridgeMfaVerificationCredential.totp(password: try password.get())
        case SignalBridgeMfaVerificationCredentialFfiResultWebAuthn:
            let json = Result {
                try StringConverter.convertReturn(
                    consuming: ffiValue.web_authn.json
                )
            }
            return BridgeMfaVerificationCredential.webAuthn(json: try json.get())
        default:
            throw SignalError.internalError("Unexpected enum tag for BridgeMfaVerificationCredential: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterCallQualitySurveyInternal: NiceReturnConverter {
    typealias NiceReturn = CallQualitySurvey
    typealias FfiReturn = SignalCallQualitySurveyInternalFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalCallQualitySurveyInternalFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let user_satisfied = Result {
            try IdentityResultConverter<Bool>.convertReturn(consuming: ffiValue.user_satisfied)
        }
        let call_quality_issues = Result {
            try ArrayReturnConverter<StringConverter, SignalOwnedBufferOfMaxAlignedCStringPtr>.convertReturn(
                consuming: ffiValue.call_quality_issues
            )
        }
        let additional_issues_description = Result {
            try OptionalStringConverter.convertReturn(consuming: ffiValue.additional_issues_description)
        }
        let debug_log_url = Result { try OptionalStringConverter.convertReturn(consuming: ffiValue.debug_log_url) }
        let start_timestamp = Result { try TimestampConverter.convertReturn(consuming: ffiValue.start_timestamp) }
        let end_timestamp = Result { try TimestampConverter.convertReturn(consuming: ffiValue.end_timestamp) }
        let call_type = Result { try StringConverter.convertReturn(consuming: ffiValue.call_type) }
        let success = Result { try IdentityResultConverter<Bool>.convertReturn(consuming: ffiValue.success) }
        let call_end_reason = Result { try StringConverter.convertReturn(consuming: ffiValue.call_end_reason) }
        let connection_rtt_median = Result {
            try OptionalReturnConverter<IdentityResultConverter<Float>, SignalOptionalOff32>.convertReturn(
                consuming: ffiValue.connection_rtt_median
            )
        }
        let audio_rtt_median = Result {
            try OptionalReturnConverter<IdentityResultConverter<Float>, SignalOptionalOff32>.convertReturn(
                consuming: ffiValue.audio_rtt_median
            )
        }
        let video_rtt_median = Result {
            try OptionalReturnConverter<IdentityResultConverter<Float>, SignalOptionalOff32>.convertReturn(
                consuming: ffiValue.video_rtt_median
            )
        }
        let audio_recv_jitter_median = Result {
            try OptionalReturnConverter<IdentityResultConverter<Float>, SignalOptionalOff32>.convertReturn(
                consuming: ffiValue.audio_recv_jitter_median
            )
        }
        let video_recv_jitter_median = Result {
            try OptionalReturnConverter<IdentityResultConverter<Float>, SignalOptionalOff32>.convertReturn(
                consuming: ffiValue.video_recv_jitter_median
            )
        }
        let audio_send_jitter_median = Result {
            try OptionalReturnConverter<IdentityResultConverter<Float>, SignalOptionalOff32>.convertReturn(
                consuming: ffiValue.audio_send_jitter_median
            )
        }
        let video_send_jitter_median = Result {
            try OptionalReturnConverter<IdentityResultConverter<Float>, SignalOptionalOff32>.convertReturn(
                consuming: ffiValue.video_send_jitter_median
            )
        }
        let audio_recv_packet_loss_fraction = Result {
            try OptionalReturnConverter<IdentityResultConverter<Float>, SignalOptionalOff32>.convertReturn(
                consuming: ffiValue.audio_recv_packet_loss_fraction
            )
        }
        let video_recv_packet_loss_fraction = Result {
            try OptionalReturnConverter<IdentityResultConverter<Float>, SignalOptionalOff32>.convertReturn(
                consuming: ffiValue.video_recv_packet_loss_fraction
            )
        }
        let audio_send_packet_loss_fraction = Result {
            try OptionalReturnConverter<IdentityResultConverter<Float>, SignalOptionalOff32>.convertReturn(
                consuming: ffiValue.audio_send_packet_loss_fraction
            )
        }
        let video_send_packet_loss_fraction = Result {
            try OptionalReturnConverter<IdentityResultConverter<Float>, SignalOptionalOff32>.convertReturn(
                consuming: ffiValue.video_send_packet_loss_fraction
            )
        }
        let call_telemetry = Result {
            try OptionalReturnConverter<DataConverter, SignalOptionalOfOwnedBuffer>.convertReturn(
                consuming: ffiValue.call_telemetry
            )
        }
        let call_id_hash = Result {
            try OptionalReturnConverter<DataConverter, SignalOptionalOfOwnedBuffer>.convertReturn(
                consuming: ffiValue.call_id_hash
            )
        }

        return CallQualitySurvey(
            userSatisfied: try user_satisfied.get(),
            callQualityIssues: try call_quality_issues.get(),
            additionalIssuesDescription: try additional_issues_description.get(),
            debugLogUrl: try debug_log_url.get(),
            startTimestamp: try start_timestamp.get(),
            endTimestamp: try end_timestamp.get(),
            callType: try call_type.get(),
            success: try success.get(),
            callEndReason: try call_end_reason.get(),
            connectionRttMedian: try connection_rtt_median.get(),
            audioRttMedian: try audio_rtt_median.get(),
            videoRttMedian: try video_rtt_median.get(),
            audioRecvJitterMedian: try audio_recv_jitter_median.get(),
            videoRecvJitterMedian: try video_recv_jitter_median.get(),
            audioSendJitterMedian: try audio_send_jitter_median.get(),
            videoSendJitterMedian: try video_send_jitter_median.get(),
            audioRecvPacketLossFraction: try audio_recv_packet_loss_fraction.get(),
            videoRecvPacketLossFraction: try video_recv_packet_loss_fraction.get(),
            audioSendPacketLossFraction: try audio_send_packet_loss_fraction.get(),
            videoSendPacketLossFraction: try video_send_packet_loss_fraction.get(),
            callTelemetry: try call_telemetry.get(),
            callIdHash: try call_id_hash.get()
        )
    }
}

internal enum DerivedReturnConverterCheckIdentityKeysOut: NiceReturnConverter {
    typealias NiceReturn = CheckIdentityKeysOut
    typealias FfiReturn = SignalCheckIdentityKeysOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalCheckIdentityKeysOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalCheckIdentityKeysOutFfiResultItem:
            let _0 = Result {
                try DerivedReturnConverterBridgeCheckIdentityKeysItem.convertReturn(
                    consuming: ffiValue.item._0
                )
            }
            return CheckIdentityKeysOut.item(try _0.get())
        case SignalCheckIdentityKeysOutFfiResultInvalidDataInStream:
            return CheckIdentityKeysOut.invalidDataInStream
        default:
            throw SignalError.internalError("Unexpected enum tag for CheckIdentityKeysOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterCheckSvrCredentialsArgs: NiceReturnConverter {
    typealias NiceReturn = CheckSvrCredentialsArgs
    typealias FfiReturn = SignalCheckSvrCredentialsArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalCheckSvrCredentialsArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let number = Result { try StringConverter.convertReturn(consuming: ffiValue.number) }
        let passwords = Result {
            try ArrayReturnConverter<StringConverter, SignalOwnedBufferOfMaxAlignedCStringPtr>.convertReturn(
                consuming: ffiValue.passwords
            )
        }

        return CheckSvrCredentialsArgs(number: try number.get(), passwords: try passwords.get())
    }
}

internal enum DerivedReturnConverterConfirmTotpKeyArgs: NiceReturnConverter {
    typealias NiceReturn = ConfirmTotpKeyArgs
    typealias FfiReturn = SignalConfirmTotpKeyArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalConfirmTotpKeyArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let one_time_password = Result {
            try IdentityResultConverter<Int32>.convertReturn(consuming: ffiValue.one_time_password)
        }
        let name = Result { try StringConverter.convertReturn(consuming: ffiValue.name) }
        let created_at = Result { try TimestampConverter.convertReturn(consuming: ffiValue.created_at) }
        let svr_key = Result {
            try FixedByteArrayConverter<FixedByteArrayHelper32>.convertReturn(consuming: ffiValue.svr_key)
        }

        return ConfirmTotpKeyArgs(
            oneTimePassword: try one_time_password.get(),
            name: try name.get(),
            createdAt: try created_at.get(),
            svrKey: try svr_key.get()
        )
    }
}

internal enum DerivedReturnConverterConfirmTotpKeyOut: NiceReturnConverter {
    typealias NiceReturn = ConfirmTotpKeyOut
    typealias FfiReturn = SignalConfirmTotpKeyOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalConfirmTotpKeyOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalConfirmTotpKeyOutFfiResultSuccess:
            let _0 = Result {
                try IdentityResultConverter<Int32>.convertReturn(
                    consuming: ffiValue.success._0
                )
            }
            return ConfirmTotpKeyOut.success(try _0.get())
        case SignalConfirmTotpKeyOutFfiResultOneTimePasswordNotVerified:
            return ConfirmTotpKeyOut.oneTimePasswordNotVerified
        case SignalConfirmTotpKeyOutFfiResultTooManyMfaKeys:
            return ConfirmTotpKeyOut.tooManyMfaKeys
        default:
            throw SignalError.internalError("Unexpected enum tag for ConfirmTotpKeyOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterConfirmUsernameArgs: NiceReturnConverter {
    typealias NiceReturn = ConfirmUsernameArgs
    typealias FfiReturn = SignalConfirmUsernameArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalConfirmUsernameArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let username = Result { try StringConverter.convertReturn(consuming: ffiValue.username) }
        let username_ciphertext = Result { try DataConverter.convertReturn(consuming: ffiValue.username_ciphertext) }

        return ConfirmUsernameArgs(username: try username.get(), usernameCiphertext: try username_ciphertext.get())
    }
}

internal enum DerivedReturnConverterConfirmUsernameOut: NiceReturnConverter {
    typealias NiceReturn = ConfirmUsernameOut
    typealias FfiReturn = SignalConfirmUsernameOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalConfirmUsernameOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalConfirmUsernameOutFfiResultSuccess:
            let _0 = Result {
                try UuidNiceConverter.convertReturn(
                    consuming: ffiValue.success._0
                )
            }
            return ConfirmUsernameOut.success(try _0.get())
        case SignalConfirmUsernameOutFfiResultReservationNotFound:
            return ConfirmUsernameOut.reservationNotFound
        case SignalConfirmUsernameOutFfiResultUsernameNotAvailable:
            return ConfirmUsernameOut.usernameNotAvailable
        default:
            throw SignalError.internalError("Unexpected enum tag for ConfirmUsernameOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterCopyBackupMediaOut: NiceReturnConverter {
    typealias NiceReturn = CopyBackupMediaOut
    typealias FfiReturn = SignalCopyBackupMediaOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalCopyBackupMediaOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalCopyBackupMediaOutFfiResultItem:
            let _0 = Result {
                try DerivedReturnConverterBridgeCopyBackupMediaOutcome.convertReturn(
                    consuming: ffiValue.item._0
                )
            }
            return CopyBackupMediaOut.item(try _0.get())
        case SignalCopyBackupMediaOutFfiResultInvalidDataInStream:
            return CopyBackupMediaOut.invalidDataInStream
        case SignalCopyBackupMediaOutFfiResultCredentialRejected:
            return CopyBackupMediaOut.credentialRejected
        case SignalCopyBackupMediaOutFfiResultCredentialRejectedWithoutAppropriateServerInfo:
            return CopyBackupMediaOut.credentialRejectedWithoutAppropriateServerInfo
        default:
            throw SignalError.internalError("Unexpected enum tag for CopyBackupMediaOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterCreateDonationPermitsArgs: NiceReturnConverter {
    typealias NiceReturn = CreateDonationPermitsArgs
    typealias FfiReturn = SignalCreateDonationPermitsArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalCreateDonationPermitsArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let request_context = Result {
            try ByteArrayConverter<DonationPermitRequestContext>.convertReturn(consuming: ffiValue.request_context)
        }
        let server_params = Result {
            try DerivedReturnConverterServerPublicParamsSerialized.convertReturn(consuming: ffiValue.server_params)
        }

        return CreateDonationPermitsArgs(
            requestContext: try request_context.get(),
            serverParams: try server_params.get()
        )
    }
}

internal enum DerivedReturnConverterCreateDonationPermitsOut: NiceReturnConverter {
    typealias NiceReturn = CreateDonationPermitsOut
    typealias FfiReturn = SignalCreateDonationPermitsOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalCreateDonationPermitsOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalCreateDonationPermitsOutFfiResultSuccess:
            let _0 = Result {
                try ArrayReturnConverter<ByteArrayConverter<DonationPermit>, SignalOwnedBufferOfMaxAlignedOwnedBuffer>
                    .convertReturn(
                        consuming: ffiValue.success._0
                    )
            }
            return CreateDonationPermitsOut.success(try _0.get())
        case SignalCreateDonationPermitsOutFfiResultUnexpectedError:
            let contains = Result {
                try StringConverter.convertReturn(
                    consuming: ffiValue.unexpected_error.contains
                )
            }
            return CreateDonationPermitsOut.unexpectedError(contains: try contains.get())
        default:
            throw SignalError.internalError("Unexpected enum tag for CreateDonationPermitsOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterCreateLoginReceiptCredentialArgs: NiceReturnConverter {
    typealias NiceReturn = CreateLoginReceiptCredentialArgs
    typealias FfiReturn = SignalCreateLoginReceiptCredentialArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalCreateLoginReceiptCredentialArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let payment_processor = Result {
            try DerivedReturnConverterPaymentProviderInternal.convertReturn(consuming: ffiValue.payment_processor)
        }
        let purchase_identifier = Result { try StringConverter.convertReturn(consuming: ffiValue.purchase_identifier) }
        let receipt_credential_request_context = Result {
            try ByteArrayConverter<ReceiptCredentialRequestContext>.convertReturn(
                consuming: ffiValue.receipt_credential_request_context
            )
        }
        let server_params = Result {
            try DerivedReturnConverterServerPublicParamsSerialized.convertReturn(consuming: ffiValue.server_params)
        }
        let purchase_time = Result { try TimestampConverter.convertReturn(consuming: ffiValue.purchase_time) }
        let expected_level = Result {
            try DerivedReturnConverterLoginReceiptLevel.convertReturn(consuming: ffiValue.expected_level)
        }

        return CreateLoginReceiptCredentialArgs(
            paymentProcessor: try payment_processor.get(),
            purchaseIdentifier: try purchase_identifier.get(),
            receiptCredentialRequestContext: try receipt_credential_request_context.get(),
            serverParams: try server_params.get(),
            purchaseTime: try purchase_time.get(),
            expectedLevel: try expected_level.get()
        )
    }
}

internal enum DerivedReturnConverterCreateLoginReceiptCredentialOut: NiceReturnConverter {
    typealias NiceReturn = CreateLoginReceiptCredentialOut
    typealias FfiReturn = SignalCreateLoginReceiptCredentialOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalCreateLoginReceiptCredentialOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalCreateLoginReceiptCredentialOutFfiResultSuccess:
            let _0 = Result {
                try ByteArrayConverter<ReceiptCredential>.convertReturn(
                    consuming: ffiValue.success._0
                )
            }
            return CreateLoginReceiptCredentialOut.success(try _0.get())
        case SignalCreateLoginReceiptCredentialOutFfiResultUnexpectedError:
            let contains = Result {
                try StringConverter.convertReturn(
                    consuming: ffiValue.unexpected_error.contains
                )
            }
            return CreateLoginReceiptCredentialOut.unexpectedError(contains: try contains.get())
        case SignalCreateLoginReceiptCredentialOutFfiResultExplicitError:
            let _0 = Result {
                try DerivedReturnConverterReceiptCredentialError.convertReturn(
                    consuming: ffiValue.explicit_error._0
                )
            }
            return CreateLoginReceiptCredentialOut.explicitError(try _0.get())
        default:
            throw SignalError.internalError("Unexpected enum tag for CreateLoginReceiptCredentialOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterCreateStripeBoostArgs: NiceReturnConverter {
    typealias NiceReturn = CreateStripeBoostArgs
    typealias FfiReturn = SignalCreateStripeBoostArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalCreateStripeBoostArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let currency = Result { try StringConverter.convertReturn(consuming: ffiValue.currency) }
        let amount = Result { try IdentityResultConverter<Int64>.convertReturn(consuming: ffiValue.amount) }
        let level = Result { try DerivedReturnConverterOneTimeBoostLevel.convertReturn(consuming: ffiValue.level) }
        let payment_method = Result {
            try DerivedReturnConverterStripePaymentMethod.convertReturn(consuming: ffiValue.payment_method)
        }
        let donation_permit = Result {
            try ByteArrayConverter<DonationPermit>.convertReturn(consuming: ffiValue.donation_permit)
        }

        return CreateStripeBoostArgs(
            currency: try currency.get(),
            amount: try amount.get(),
            level: try level.get(),
            paymentMethod: try payment_method.get(),
            donationPermit: try donation_permit.get()
        )
    }
}

internal enum DerivedReturnConverterCreateStripeBoostError: NiceReturnConverter {
    typealias NiceReturn = CreateStripeBoostError
    typealias FfiReturn = SignalCreateStripeBoostErrorFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalCreateStripeBoostErrorFfiResult(0)
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue
        switch ffiTag {
        case SignalCreateStripeBoostErrorFfiResultInvalidSelection:
            return CreateStripeBoostError.invalidSelection
        case SignalCreateStripeBoostErrorFfiResultInvalidDonationPermit:
            return CreateStripeBoostError.invalidDonationPermit
        default:
            throw SignalError.internalError("Unexpected enum tag for CreateStripeBoostError: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterCreateStripeBoostOut: NiceReturnConverter {
    typealias NiceReturn = CreateStripeBoostOut
    typealias FfiReturn = SignalCreateStripeBoostOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalCreateStripeBoostOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalCreateStripeBoostOutFfiResultSuccess:
            let _0 = Result {
                try StringConverter.convertReturn(
                    consuming: ffiValue.success._0
                )
            }
            return CreateStripeBoostOut.success(try _0.get())
        case SignalCreateStripeBoostOutFfiResultFailure:
            let _0 = Result {
                try DerivedReturnConverterCreateStripeBoostError.convertReturn(
                    consuming: ffiValue.failure._0
                )
            }
            return CreateStripeBoostOut.failure(try _0.get())
        default:
            throw SignalError.internalError("Unexpected enum tag for CreateStripeBoostOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterDeleteBackupMediaOut: NiceReturnConverter {
    typealias NiceReturn = DeleteBackupMediaOut
    typealias FfiReturn = SignalDeleteBackupMediaOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalDeleteBackupMediaOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalDeleteBackupMediaOutFfiResultItem:
            let _0 = Result {
                try DerivedReturnConverterBridgeDeleteBackupMediaItem.convertReturn(
                    consuming: ffiValue.item._0
                )
            }
            return DeleteBackupMediaOut.item(try _0.get())
        case SignalDeleteBackupMediaOutFfiResultInvalidDataInStream:
            return DeleteBackupMediaOut.invalidDataInStream
        case SignalDeleteBackupMediaOutFfiResultCredentialRejected:
            return DeleteBackupMediaOut.credentialRejected
        case SignalDeleteBackupMediaOutFfiResultCredentialRejectedWithoutAppropriateServerInfo:
            return DeleteBackupMediaOut.credentialRejectedWithoutAppropriateServerInfo
        default:
            throw SignalError.internalError("Unexpected enum tag for DeleteBackupMediaOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterExtendAvatarTtlOut: NiceReturnConverter {
    typealias NiceReturn = ExtendAvatarTtlOut
    typealias FfiReturn = SignalExtendAvatarTtlOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalExtendAvatarTtlOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalExtendAvatarTtlOutFfiResultFound:
            let _0 = Result {
                try StringConverter.convertReturn(
                    consuming: ffiValue.found._0
                )
            }
            return ExtendAvatarTtlOut.found(try _0.get())
        case SignalExtendAvatarTtlOutFfiResultNotFound:
            return ExtendAvatarTtlOut.notFound
        case SignalExtendAvatarTtlOutFfiResultInvalidCredentials:
            return ExtendAvatarTtlOut.invalidCredentials
        default:
            throw SignalError.internalError("Unexpected enum tag for ExtendAvatarTtlOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterFinishMfaVerificationOut: NiceReturnConverter {
    typealias NiceReturn = FinishMfaVerificationOut
    typealias FfiReturn = SignalFinishMfaVerificationOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalFinishMfaVerificationOutFfiResult(0)
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue
        switch ffiTag {
        case SignalFinishMfaVerificationOutFfiResultSuccess:
            return FinishMfaVerificationOut.success
        case SignalFinishMfaVerificationOutFfiResultFailedToVerify:
            return FinishMfaVerificationOut.failedToVerify
        default:
            throw SignalError.internalError("Unexpected enum tag for FinishMfaVerificationOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterFinishWebAuthnRegistrationArgs: NiceReturnConverter {
    typealias NiceReturn = FinishWebAuthnRegistrationArgs
    typealias FfiReturn = SignalFinishWebAuthnRegistrationArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalFinishWebAuthnRegistrationArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let attestation_object = Result { try DataConverter.convertReturn(consuming: ffiValue.attestation_object) }
        let collected_client_data_json = Result {
            try StringConverter.convertReturn(consuming: ffiValue.collected_client_data_json)
        }
        let name = Result { try StringConverter.convertReturn(consuming: ffiValue.name) }
        let created_at = Result { try TimestampConverter.convertReturn(consuming: ffiValue.created_at) }
        let svr_key = Result {
            try FixedByteArrayConverter<FixedByteArrayHelper32>.convertReturn(consuming: ffiValue.svr_key)
        }

        return FinishWebAuthnRegistrationArgs(
            attestationObject: try attestation_object.get(),
            collectedClientDataJson: try collected_client_data_json.get(),
            name: try name.get(),
            createdAt: try created_at.get(),
            svrKey: try svr_key.get()
        )
    }
}

internal enum DerivedReturnConverterFinishWebAuthnRegistrationOut: NiceReturnConverter {
    typealias NiceReturn = FinishWebAuthnRegistrationOut
    typealias FfiReturn = SignalFinishWebAuthnRegistrationOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalFinishWebAuthnRegistrationOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalFinishWebAuthnRegistrationOutFfiResultSuccess:
            let _0 = Result {
                try IdentityResultConverter<Int32>.convertReturn(
                    consuming: ffiValue.success._0
                )
            }
            return FinishWebAuthnRegistrationOut.success(try _0.get())
        case SignalFinishWebAuthnRegistrationOutFfiResultWebAuthnRegistrationUnsuccessful:
            return FinishWebAuthnRegistrationOut.webAuthnRegistrationUnsuccessful
        case SignalFinishWebAuthnRegistrationOutFfiResultTooManyMfaKeys:
            return FinishWebAuthnRegistrationOut.tooManyMfaKeys
        default:
            throw SignalError.internalError("Unexpected enum tag for FinishWebAuthnRegistrationOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterGenerateTotpKeyOut: NiceReturnConverter {
    typealias NiceReturn = GenerateTotpKeyOut
    typealias FfiReturn = SignalGenerateTotpKeyOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalGenerateTotpKeyOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalGenerateTotpKeyOutFfiResultSuccess:
            let _0 = Result {
                try DerivedReturnConverterBridgePendingTotpKey.convertReturn(
                    consuming: ffiValue.success._0
                )
            }
            return GenerateTotpKeyOut.success(try _0.get())
        case SignalGenerateTotpKeyOutFfiResultTooManyTotpKeys:
            return GenerateTotpKeyOut.tooManyTotpKeys
        case SignalGenerateTotpKeyOutFfiResultTooManyMfaKeys:
            return GenerateTotpKeyOut.tooManyMfaKeys
        default:
            throw SignalError.internalError("Unexpected enum tag for GenerateTotpKeyOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterGetAccountDataReportOut: NiceReturnConverter {
    typealias NiceReturn = GetAccountDataReportOut
    typealias FfiReturn = SignalGetAccountDataReportOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalGetAccountDataReportOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalGetAccountDataReportOutFfiResultSuccess:
            let _0 = Result {
                try DerivedReturnConverterAccountDataReportInternal.convertReturn(
                    consuming: ffiValue.success._0
                )
            }
            return GetAccountDataReportOut.success(try _0.get())
        case SignalGetAccountDataReportOutFfiResultMalformed:
            return GetAccountDataReportOut.malformed
        default:
            throw SignalError.internalError("Unexpected enum tag for GetAccountDataReportOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterGetAccountIdentityOut: NiceReturnConverter {
    typealias NiceReturn = GetAccountIdentityOut
    typealias FfiReturn = SignalGetAccountIdentityOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalGetAccountIdentityOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalGetAccountIdentityOutFfiResultSuccess:
            let _0 = Result {
                try DerivedReturnConverterBridgeAccountIdentity.convertReturn(
                    consuming: ffiValue.success._0
                )
            }
            return GetAccountIdentityOut.success(try _0.get())
        case SignalGetAccountIdentityOutFfiResultMissingIdentifiers:
            return GetAccountIdentityOut.missingIdentifiers
        default:
            throw SignalError.internalError("Unexpected enum tag for GetAccountIdentityOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterGetAvatarCredentialArgs: NiceReturnConverter {
    typealias NiceReturn = GetAvatarCredentialArgs
    typealias FfiReturn = SignalGetAvatarCredentialArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalGetAvatarCredentialArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let aci = Result { try AciConverter.convertReturn(consuming: ffiValue.aci) }
        let key_pair = Result {
            try ByteArrayConverter<ZkCredentialKeyPair>.convertReturn(consuming: ffiValue.key_pair)
        }
        let rotation_id = Result { try IdentityResultConverter<Int64>.convertReturn(consuming: ffiValue.rotation_id) }
        let server_public_params = Result {
            try ByteArrayConverter<GenericServerPublicParams>.convertReturn(consuming: ffiValue.server_public_params)
        }
        let current_time_seconds = Result {
            try IdentityResultConverter<Int64>.convertReturn(consuming: ffiValue.current_time_seconds)
        }

        return GetAvatarCredentialArgs(
            aci: try aci.get(),
            keyPair: try key_pair.get(),
            rotationId: try rotation_id.get(),
            serverPublicParams: try server_public_params.get(),
            currentTimeSeconds: try current_time_seconds.get()
        )
    }
}

internal enum DerivedReturnConverterGetAvatarUploadFormArgs: NiceReturnConverter {
    typealias NiceReturn = GetAvatarUploadFormArgs
    typealias FfiReturn = SignalGetAvatarUploadFormArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalGetAvatarUploadFormArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let credential = Result {
            try ByteArrayConverter<AvatarUploadCredentialPresentation>.convertReturn(consuming: ffiValue.credential)
        }
        let upload_length = Result {
            try IdentityResultConverter<Int32>.convertReturn(consuming: ffiValue.upload_length)
        }

        return GetAvatarUploadFormArgs(credential: try credential.get(), uploadLength: try upload_length.get())
    }
}

internal enum DerivedReturnConverterGetAvatarUploadFormLegacyArgs: NiceReturnConverter {
    typealias NiceReturn = GetAvatarUploadFormLegacyArgs
    typealias FfiReturn = SignalGetAvatarUploadFormLegacyArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalGetAvatarUploadFormLegacyArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let aci = Result { try AciConverter.convertReturn(consuming: ffiValue.aci) }
        let profile_key = Result { try ByteArrayConverter<ProfileKey>.convertReturn(consuming: ffiValue.profile_key) }

        return GetAvatarUploadFormLegacyArgs(aci: try aci.get(), profileKey: try profile_key.get())
    }
}

internal enum DerivedReturnConverterGetAvatarUploadFormOut: NiceReturnConverter {
    typealias NiceReturn = GetAvatarUploadFormOut
    typealias FfiReturn = SignalGetAvatarUploadFormOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalGetAvatarUploadFormOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalGetAvatarUploadFormOutFfiResultSuccess:
            let _0 = Result {
                try DerivedReturnConverterS3UploadFormInternal.convertReturn(
                    consuming: ffiValue.success._0
                )
            }
            return GetAvatarUploadFormOut.success(try _0.get())
        case SignalGetAvatarUploadFormOutFfiResultInvalidCredential:
            return GetAvatarUploadFormOut.invalidCredential
        default:
            throw SignalError.internalError("Unexpected enum tag for GetAvatarUploadFormOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterGetCapabilitiesOut: NiceReturnConverter {
    typealias NiceReturn = GetCapabilitiesOut
    typealias FfiReturn = SignalGetCapabilitiesOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalGetCapabilitiesOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalGetCapabilitiesOutFfiResultSuccess:
            let _0 = Result {
                try ArrayReturnConverter<
                    DerivedReturnConverterDeviceCapabilityInternal,
                    SignalOwnedBufferOfMaxAlignedDeviceCapabilityInternalFfiResult
                >.convertReturn(
                    consuming: ffiValue.success._0
                )
            }
            return GetCapabilitiesOut.success(try _0.get())
        case SignalGetCapabilitiesOutFfiResultMalformed:
            return GetCapabilitiesOut.malformed
        default:
            throw SignalError.internalError("Unexpected enum tag for GetCapabilitiesOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterGetCdnCredentialsOut: NiceReturnConverter {
    typealias NiceReturn = GetCdnCredentialsOut
    typealias FfiReturn = SignalGetCdnCredentialsOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalGetCdnCredentialsOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalGetCdnCredentialsOutFfiResultSuccess:
            let _0 = Result {
                try BackupCdnCredentialsConverter.convertReturn(
                    consuming: ffiValue.success._0
                )
            }
            return GetCdnCredentialsOut.success(try _0.get())
        case SignalGetCdnCredentialsOutFfiResultCredentialRejected:
            return GetCdnCredentialsOut.credentialRejected
        case SignalGetCdnCredentialsOutFfiResultMissingResponse:
            return GetCdnCredentialsOut.missingResponse
        default:
            throw SignalError.internalError("Unexpected enum tag for GetCdnCredentialsOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterGetDevicesOut: NiceReturnConverter {
    typealias NiceReturn = GetDevicesOut
    typealias FfiReturn = SignalGetDevicesOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalGetDevicesOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let devices = Result {
            try ArrayReturnConverter<
                DerivedReturnConverterLinkedDeviceInternal, SignalOwnedBufferOfMaxAlignedLinkedDeviceInternalFfiResult
            >.convertReturn(consuming: ffiValue.devices)
        }

        return GetDevicesOut(devices: try devices.get())
    }
}

internal enum DerivedReturnConverterGetEntitlementsOut: NiceReturnConverter {
    typealias NiceReturn = GetEntitlementsOut
    typealias FfiReturn = SignalGetEntitlementsOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalGetEntitlementsOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalGetEntitlementsOutFfiResultSuccess:
            let _0 = Result {
                try DerivedReturnConverterAccountEntitlements.convertReturn(
                    consuming: ffiValue.success._0
                )
            }
            return GetEntitlementsOut.success(try _0.get())
        case SignalGetEntitlementsOutFfiResultMalformed:
            return GetEntitlementsOut.malformed
        default:
            throw SignalError.internalError("Unexpected enum tag for GetEntitlementsOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterGetMediaBackupInfoOut: NiceReturnConverter {
    typealias NiceReturn = GetMediaBackupInfoOut
    typealias FfiReturn = SignalGetMediaBackupInfoOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalGetMediaBackupInfoOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalGetMediaBackupInfoOutFfiResultSuccess:
            let _0 = Result {
                try DerivedReturnConverterBridgeMediaBackupInfo.convertReturn(
                    consuming: ffiValue.success._0
                )
            }
            return GetMediaBackupInfoOut.success(try _0.get())
        case SignalGetMediaBackupInfoOutFfiResultCredentialRejected:
            return GetMediaBackupInfoOut.credentialRejected
        case SignalGetMediaBackupInfoOutFfiResultMissingResponse:
            return GetMediaBackupInfoOut.missingResponse
        default:
            throw SignalError.internalError("Unexpected enum tag for GetMediaBackupInfoOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterGetMessageBackupInfoOut: NiceReturnConverter {
    typealias NiceReturn = GetMessageBackupInfoOut
    typealias FfiReturn = SignalGetMessageBackupInfoOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalGetMessageBackupInfoOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalGetMessageBackupInfoOutFfiResultSuccess:
            let _0 = Result {
                try DerivedReturnConverterBridgeMessageBackupInfo.convertReturn(
                    consuming: ffiValue.success._0
                )
            }
            return GetMessageBackupInfoOut.success(try _0.get())
        case SignalGetMessageBackupInfoOutFfiResultCredentialRejected:
            return GetMessageBackupInfoOut.credentialRejected
        case SignalGetMessageBackupInfoOutFfiResultMissingResponse:
            return GetMessageBackupInfoOut.missingResponse
        default:
            throw SignalError.internalError("Unexpected enum tag for GetMessageBackupInfoOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterGetPreKeysOut: NiceReturnConverter {
    typealias NiceReturn = GetPreKeysOut
    typealias FfiReturn = SignalGetPreKeysOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalGetPreKeysOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalGetPreKeysOutFfiResultSuccess:
            let identity_key = Result {
                try DataConverter.convertReturn(
                    consuming: ffiValue.success.identity_key
                )
            }
            let bundle_count = Result {
                try IdentityResultConverter<Int32>.convertReturn(
                    consuming: ffiValue.success.bundle_count
                )
            }
            let unidentified_access_key_fingerprint = Result {
                try OptionalReturnConverter<FixedByteArrayConverter<FixedByteArrayHelper32>, SignalOptionalOfc_uchar32>
                    .convertReturn(
                        consuming: ffiValue.success.unidentified_access_key_fingerprint
                    )
            }
            let unrestricted_unidentified_access = Result {
                try IdentityResultConverter<Bool>.convertReturn(
                    consuming: ffiValue.success.unrestricted_unidentified_access
                )
            }
            return GetPreKeysOut.success(
                identityKey: try identity_key.get(),
                bundleCount: try bundle_count.get(),
                unidentifiedAccessKeyFingerprint: try unidentified_access_key_fingerprint.get(),
                unrestrictedUnidentifiedAccess: try unrestricted_unidentified_access.get()
            )
        case SignalGetPreKeysOutFfiResultNotFound:
            return GetPreKeysOut.notFound
        case SignalGetPreKeysOutFfiResultUnauthorized:
            return GetPreKeysOut.unauthorized
        case SignalGetPreKeysOutFfiResultUnexpected:
            return GetPreKeysOut.unexpected
        default:
            throw SignalError.internalError("Unexpected enum tag for GetPreKeysOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterGetProfileArgs: NiceReturnConverter {
    typealias NiceReturn = GetProfileArgs
    typealias FfiReturn = SignalGetProfileArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalGetProfileArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let aci = Result { try AciConverter.convertReturn(consuming: ffiValue.aci) }
        let profile_key = Result { try ByteArrayConverter<ProfileKey>.convertReturn(consuming: ffiValue.profile_key) }
        let etag = Result {
            try OptionalReturnConverter<FixedByteArrayConverter<FixedByteArrayHelper10>, SignalOptionalOfc_uchar10>
                .convertReturn(consuming: ffiValue.etag)
        }
        let avatar_cdn_config_valid_urls = Result {
            try ArrayReturnConverter<StringConverter, SignalOwnedBufferOfMaxAlignedCStringPtr>.convertReturn(
                consuming: ffiValue.avatar_cdn_config_valid_urls
            )
        }

        return GetProfileArgs(
            aci: try aci.get(),
            profileKey: try profile_key.get(),
            etag: try etag.get(),
            avatarCdnConfigValidUrls: try avatar_cdn_config_valid_urls.get()
        )
    }
}

internal enum DerivedReturnConverterGetProfileKeyCredentialArgs: NiceReturnConverter {
    typealias NiceReturn = GetProfileKeyCredentialArgs
    typealias FfiReturn = SignalGetProfileKeyCredentialArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalGetProfileKeyCredentialArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let profile_key_request_context = Result {
            try FixedLengthSerializedConverter<ProfileKeyCredentialRequestContext, FixedByteArrayHelper473>
                .convertReturn(consuming: ffiValue.profile_key_request_context)
        }
        let server_params = Result {
            try DerivedReturnConverterServerPublicParamsSerialized.convertReturn(consuming: ffiValue.server_params)
        }

        return GetProfileKeyCredentialArgs(
            profileKeyRequestContext: try profile_key_request_context.get(),
            serverParams: try server_params.get()
        )
    }
}

internal enum DerivedReturnConverterGetProfileKeyCredentialOut: NiceReturnConverter {
    typealias NiceReturn = GetProfileKeyCredentialOut
    typealias FfiReturn = SignalGetProfileKeyCredentialOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalGetProfileKeyCredentialOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalGetProfileKeyCredentialOutFfiResultSuccess:
            let _0 = Result {
                try FixedLengthSerializedConverter<ExpiringProfileKeyCredential, FixedByteArrayHelper153>.convertReturn(
                    consuming: ffiValue.success._0
                )
            }
            return GetProfileKeyCredentialOut.success(try _0.get())
        case SignalGetProfileKeyCredentialOutFfiResultUnexpectedError:
            let contains = Result {
                try StringConverter.convertReturn(
                    consuming: ffiValue.unexpected_error.contains
                )
            }
            return GetProfileKeyCredentialOut.unexpectedError(contains: try contains.get())
        case SignalGetProfileKeyCredentialOutFfiResultExplicitError:
            let _0 = Result {
                try DerivedReturnConverterProfileKeyCredentialRequestError.convertReturn(
                    consuming: ffiValue.explicit_error._0
                )
            }
            return GetProfileKeyCredentialOut.explicitError(try _0.get())
        default:
            throw SignalError.internalError("Unexpected enum tag for GetProfileKeyCredentialOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterGetProfileOut: NiceReturnConverter {
    typealias NiceReturn = GetProfileOut
    typealias FfiReturn = SignalGetProfileOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalGetProfileOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalGetProfileOutFfiResultSuccess:
            let _0 = Result {
                try OptionalReturnConverter<
                    DerivedReturnConverterFetchedProfile, SignalOptionalOfFetchedProfileFfiResult
                >.convertReturn(
                    consuming: ffiValue.success._0
                )
            }
            return GetProfileOut.success(try _0.get())
        case SignalGetProfileOutFfiResultFailure:
            let _0 = Result {
                try DerivedReturnConverterAuthGetProfileError.convertReturn(
                    consuming: ffiValue.failure._0
                )
            }
            return GetProfileOut.failure(try _0.get())
        default:
            throw SignalError.internalError("Unexpected enum tag for GetProfileOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterGetProvisioningPublicKeyOut: NiceReturnConverter {
    typealias NiceReturn = GetProvisioningPublicKeyOut
    typealias FfiReturn = SignalGetProvisioningPublicKeyOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalGetProvisioningPublicKeyOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalGetProvisioningPublicKeyOutFfiResultSuccess:
            let _0 = Result {
                try FixedByteArrayConverter<FixedByteArrayHelper1665>.convertReturn(
                    consuming: ffiValue.success._0
                )
            }
            return GetProvisioningPublicKeyOut.success(try _0.get())
        case SignalGetProvisioningPublicKeyOutFfiResultAddressNotFound:
            return GetProvisioningPublicKeyOut.addressNotFound
        case SignalGetProvisioningPublicKeyOutFfiResultPublicKeyMismatch:
            return GetProvisioningPublicKeyOut.publicKeyMismatch
        case SignalGetProvisioningPublicKeyOutFfiResultUnexpected:
            let _0 = Result {
                try StringConverter.convertReturn(
                    consuming: ffiValue.unexpected._0
                )
            }
            return GetProvisioningPublicKeyOut.unexpected(try _0.get())
        default:
            throw SignalError.internalError("Unexpected enum tag for GetProvisioningPublicKeyOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterGetSenderCertificatesArgs: NiceReturnConverter {
    typealias NiceReturn = GetSenderCertificatesArgs
    typealias FfiReturn = SignalGetSenderCertificatesArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalGetSenderCertificatesArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let aci = Result { try AciConverter.convertReturn(consuming: ffiValue.aci) }
        let device_id = Result { try DeviceIdConverter.convertReturn(consuming: ffiValue.device_id) }
        let e164 = Result { try OptionalStringConverter.convertReturn(consuming: ffiValue.e164) }
        let trust_root = Result { try DataConverter.convertReturn(consuming: ffiValue.trust_root) }
        let now = Result { try TimestampConverter.convertReturn(consuming: ffiValue.now) }

        return GetSenderCertificatesArgs(
            aci: try aci.get(),
            deviceId: try device_id.get(),
            e164: try e164.get(),
            trustRoot: try trust_root.get(),
            now: try now.get()
        )
    }
}

internal enum DerivedReturnConverterGetSenderCertificatesOut: NiceReturnConverter {
    typealias NiceReturn = GetSenderCertificatesOut
    typealias FfiReturn = SignalGetSenderCertificatesOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalGetSenderCertificatesOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalGetSenderCertificatesOutFfiResultSuccess:
            let _0 = Result {
                try DerivedReturnConverterSenderCertificatesInternal.convertReturn(
                    consuming: ffiValue.success._0
                )
            }
            return GetSenderCertificatesOut.success(try _0.get())
        case SignalGetSenderCertificatesOutFfiResultInvalidResponse:
            return GetSenderCertificatesOut.invalidResponse
        case SignalGetSenderCertificatesOutFfiResultPhoneNumberMismatch:
            return GetSenderCertificatesOut.phoneNumberMismatch
        default:
            throw SignalError.internalError("Unexpected enum tag for GetSenderCertificatesOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterGetStickerUploadFormsOut: NiceReturnConverter {
    typealias NiceReturn = GetStickerUploadFormsOut
    typealias FfiReturn = SignalGetStickerUploadFormsOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalGetStickerUploadFormsOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalGetStickerUploadFormsOutFfiResultSuccess:
            let _0 = Result {
                try DerivedReturnConverterGetStickerUploadFormsResponse.convertReturn(
                    consuming: ffiValue.success._0
                )
            }
            return GetStickerUploadFormsOut.success(try _0.get())
        case SignalGetStickerUploadFormsOutFfiResultInvalid:
            return GetStickerUploadFormsOut.invalid
        default:
            throw SignalError.internalError("Unexpected enum tag for GetStickerUploadFormsOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterGetSubscriptionReceiptCredentialArgs: NiceReturnConverter {
    typealias NiceReturn = GetSubscriptionReceiptCredentialArgs
    typealias FfiReturn = SignalGetSubscriptionReceiptCredentialArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalGetSubscriptionReceiptCredentialArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let subscriber_id = Result { try DataConverter.convertReturn(consuming: ffiValue.subscriber_id) }
        let receipt_credential_request_context = Result {
            try ByteArrayConverter<ReceiptCredentialRequestContext>.convertReturn(
                consuming: ffiValue.receipt_credential_request_context
            )
        }
        let server_params = Result {
            try DerivedReturnConverterServerPublicParamsSerialized.convertReturn(consuming: ffiValue.server_params)
        }

        return GetSubscriptionReceiptCredentialArgs(
            subscriberId: try subscriber_id.get(),
            receiptCredentialRequestContext: try receipt_credential_request_context.get(),
            serverParams: try server_params.get()
        )
    }
}

internal enum DerivedReturnConverterGetSubscriptionReceiptCredentialOut: NiceReturnConverter {
    typealias NiceReturn = GetSubscriptionReceiptCredentialOut
    typealias FfiReturn = SignalGetSubscriptionReceiptCredentialOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalGetSubscriptionReceiptCredentialOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalGetSubscriptionReceiptCredentialOutFfiResultSuccess:
            let _0 = Result {
                try ByteArrayConverter<ReceiptCredential>.convertReturn(
                    consuming: ffiValue.success._0
                )
            }
            return GetSubscriptionReceiptCredentialOut.success(try _0.get())
        case SignalGetSubscriptionReceiptCredentialOutFfiResultUnexpectedError:
            let contains = Result {
                try StringConverter.convertReturn(
                    consuming: ffiValue.unexpected_error.contains
                )
            }
            return GetSubscriptionReceiptCredentialOut.unexpectedError(contains: try contains.get())
        case SignalGetSubscriptionReceiptCredentialOutFfiResultExplicitError:
            let _0 = Result {
                try DerivedReturnConverterReceiptCredentialError.convertReturn(
                    consuming: ffiValue.explicit_error._0
                )
            }
            return GetSubscriptionReceiptCredentialOut.explicitError(try _0.get())
        default:
            throw SignalError.internalError("Unexpected enum tag for GetSubscriptionReceiptCredentialOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterGetSvrBCredentialsOut: NiceReturnConverter {
    typealias NiceReturn = GetSvrBCredentialsOut
    typealias FfiReturn = SignalGetSvrBCredentialsOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalGetSvrBCredentialsOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalGetSvrBCredentialsOutFfiResultSuccess:
            let username = Result {
                try StringConverter.convertReturn(
                    consuming: ffiValue.success.username
                )
            }
            let password = Result {
                try StringConverter.convertReturn(
                    consuming: ffiValue.success.password
                )
            }
            return GetSvrBCredentialsOut.success(username: try username.get(), password: try password.get())
        case SignalGetSvrBCredentialsOutFfiResultCredentialRejected:
            return GetSvrBCredentialsOut.credentialRejected
        case SignalGetSvrBCredentialsOutFfiResultMissingResponse:
            return GetSvrBCredentialsOut.missingResponse
        default:
            throw SignalError.internalError("Unexpected enum tag for GetSvrBCredentialsOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterListMediaArgs: NiceReturnConverter {
    typealias NiceReturn = ListMediaArgs
    typealias FfiReturn = SignalListMediaArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalListMediaArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let cursor = Result { try OptionalStringConverter.convertReturn(consuming: ffiValue.cursor) }
        let limit = Result { try IdentityResultConverter<Int32>.convertReturn(consuming: ffiValue.limit) }

        return ListMediaArgs(cursor: try cursor.get(), limit: try limit.get())
    }
}

internal enum DerivedReturnConverterListMediaOut: NiceReturnConverter {
    typealias NiceReturn = ListMediaOut
    typealias FfiReturn = SignalListMediaOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalListMediaOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalListMediaOutFfiResultPage:
            let _0 = Result {
                try DerivedReturnConverterListMediaResponse.convertReturn(
                    consuming: ffiValue.page._0
                )
            }
            return ListMediaOut.page(try _0.get())
        case SignalListMediaOutFfiResultMalformedMediaId:
            return ListMediaOut.malformedMediaId
        case SignalListMediaOutFfiResultCredentialRejected:
            return ListMediaOut.credentialRejected
        case SignalListMediaOutFfiResultMissingResponse:
            return ListMediaOut.missingResponse
        default:
            throw SignalError.internalError("Unexpected enum tag for ListMediaOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterListMfaKeysArgs: NiceReturnConverter {
    typealias NiceReturn = ListMfaKeysArgs
    typealias FfiReturn = SignalListMfaKeysArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalListMfaKeysArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let svr_key = Result {
            try FixedByteArrayConverter<FixedByteArrayHelper32>.convertReturn(consuming: ffiValue.svr_key)
        }

        return ListMfaKeysArgs(svrKey: try svr_key.get())
    }
}

internal enum DerivedReturnConverterListMfaKeysOut: NiceReturnConverter {
    typealias NiceReturn = ListMfaKeysOut
    typealias FfiReturn = SignalListMfaKeysOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalListMfaKeysOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalListMfaKeysOutFfiResultSuccess:
            let _0 = Result {
                try ArrayReturnConverter<
                    DerivedReturnConverterBridgeConfirmedMfaKey,
                    SignalOwnedBufferOfMaxAlignedBridgeConfirmedMfaKeyFfiResult
                >.convertReturn(
                    consuming: ffiValue.success._0
                )
            }
            return ListMfaKeysOut.success(try _0.get())
        default:
            throw SignalError.internalError("Unexpected enum tag for ListMfaKeysOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterLoginReceiptLevel: NiceReturnConverter {
    typealias NiceReturn = LoginReceiptLevel
    typealias FfiReturn = SignalLoginReceiptLevelFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalLoginReceiptLevelFfiResult(0)
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue
        switch ffiTag {
        case SignalLoginReceiptLevelFfiResultNormal:
            return LoginReceiptLevel.normal
        case SignalLoginReceiptLevelFfiResultSandbox:
            return LoginReceiptLevel.sandbox
        default:
            throw SignalError.internalError("Unexpected enum tag for LoginReceiptLevel: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterLookUpUsernameLinkArgs: NiceReturnConverter {
    typealias NiceReturn = LookUpUsernameLinkArgs
    typealias FfiReturn = SignalLookUpUsernameLinkArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalLookUpUsernameLinkArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let uuid = Result { try UuidNiceConverter.convertReturn(consuming: ffiValue.uuid) }
        let entropy = Result {
            try FixedByteArrayConverter<FixedByteArrayHelper32>.convertReturn(consuming: ffiValue.entropy)
        }

        return LookUpUsernameLinkArgs(uuid: try uuid.get(), entropy: try entropy.get())
    }
}

internal enum DerivedReturnConverterLookUpUsernameLinkOut: NiceReturnConverter {
    typealias NiceReturn = LookUpUsernameLinkOut
    typealias FfiReturn = SignalLookUpUsernameLinkOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalLookUpUsernameLinkOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalLookUpUsernameLinkOutFfiResultSuccess:
            let _0 = Result {
                try StringConverter.convertReturn(
                    consuming: ffiValue.success._0
                )
            }
            return LookUpUsernameLinkOut.success(try _0.get())
        case SignalLookUpUsernameLinkOutFfiResultNotFound:
            return LookUpUsernameLinkOut.notFound
        case SignalLookUpUsernameLinkOutFfiResultLinkDataTooShort:
            return LookUpUsernameLinkOut.linkDataTooShort
        case SignalLookUpUsernameLinkOutFfiResultMissingResponse:
            return LookUpUsernameLinkOut.missingResponse
        default:
            throw SignalError.internalError("Unexpected enum tag for LookUpUsernameLinkOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterMyNiceTypeEnumNot: NiceReturnConverter {
    typealias NiceReturn = MyNiceTypeEnum
    typealias FfiReturn = SignalMyNiceTypeEnumNotFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalMyNiceTypeEnumNotFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalMyNiceTypeEnumNotFfiResultUnit:
            return MyNiceTypeEnum.unit
        case SignalMyNiceTypeEnumNotFfiResultSingle:
            let _0 = Result {
                try IdentityResultConverter<Int32>.convertReturn(
                    consuming: ffiValue.single._0
                )
            }
            return MyNiceTypeEnum.single(try _0.get())
        default:
            throw SignalError.internalError("Unexpected enum tag for MyNiceTypeEnumNot: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterMyNiceTypeSimpleEnumNot: NiceReturnConverter {
    typealias NiceReturn = MyNiceTypeSimpleEnum
    typealias FfiReturn = SignalMyNiceTypeSimpleEnumNotFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalMyNiceTypeSimpleEnumNotFfiResult(0)
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue
        switch ffiTag {
        case SignalMyNiceTypeSimpleEnumNotFfiResultA:
            return MyNiceTypeSimpleEnum.a
        case SignalMyNiceTypeSimpleEnumNotFfiResultB:
            return MyNiceTypeSimpleEnum.b
        default:
            throw SignalError.internalError("Unexpected enum tag for MyNiceTypeSimpleEnumNot: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterMyNiceTypeStructNot: NiceReturnConverter {
    typealias NiceReturn = MyNiceTypeStruct
    typealias FfiReturn = SignalMyNiceTypeStructNotFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalMyNiceTypeStructNotFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let x = Result { try IdentityResultConverter<Int32>.convertReturn(consuming: ffiValue.x) }
        let y = Result { try IdentityResultConverter<Int32>.convertReturn(consuming: ffiValue.y) }

        return MyNiceTypeStruct(x: try x.get(), y: try y.get())
    }
}

internal enum DerivedReturnConverterMyRemoteDeriveEnum: NiceReturnConverter {
    typealias NiceReturn = MyRemoteDeriveEnum
    typealias FfiReturn = SignalMyRemoteDeriveEnumFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalMyRemoteDeriveEnumFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalMyRemoteDeriveEnumFfiResultUnit:
            return MyRemoteDeriveEnum.unit
        case SignalMyRemoteDeriveEnumFfiResultTuple:
            let _0 = Result {
                try IdentityResultConverter<Int32>.convertReturn(
                    consuming: ffiValue.tuple._0
                )
            }
            let _1 = Result {
                try IdentityResultConverter<Int32>.convertReturn(
                    consuming: ffiValue.tuple._1
                )
            }
            return MyRemoteDeriveEnum.tuple(try _0.get(), try _1.get())
        case SignalMyRemoteDeriveEnumFfiResultRecord:
            let x = Result {
                try StringConverter.convertReturn(
                    consuming: ffiValue.record.x
                )
            }
            let y = Result {
                try IdentityResultConverter<Int32>.convertReturn(
                    consuming: ffiValue.record.y
                )
            }
            return MyRemoteDeriveEnum.record(x: try x.get(), y: try y.get())
        default:
            throw SignalError.internalError("Unexpected enum tag for MyRemoteDeriveEnum: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterMyRemoteDeriveStruct: NiceReturnConverter {
    typealias NiceReturn = MyRemoteDeriveStruct
    typealias FfiReturn = SignalMyRemoteDeriveStructFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalMyRemoteDeriveStructFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let x = Result { try IdentityResultConverter<Int32>.convertReturn(consuming: ffiValue.x) }
        let y = Result { try IdentityResultConverter<Int32>.convertReturn(consuming: ffiValue.y) }

        return MyRemoteDeriveStruct(x: try x.get(), y: try y.get())
    }
}

internal enum DerivedReturnConverterMySimpleTestEnum: NiceReturnConverter {
    typealias NiceReturn = MySimpleTestEnum
    typealias FfiReturn = SignalMySimpleTestEnumFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalMySimpleTestEnumFfiResult(0)
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue
        switch ffiTag {
        case SignalMySimpleTestEnumFfiResultA:
            return MySimpleTestEnum.a
        case SignalMySimpleTestEnumFfiResultB:
            return MySimpleTestEnum.b
        default:
            throw SignalError.internalError("Unexpected enum tag for MySimpleTestEnum: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterMyTestEnum: NiceReturnConverter {
    typealias NiceReturn = MyTestEnum
    typealias FfiReturn = SignalMyTestEnumFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalMyTestEnumFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalMyTestEnumFfiResultUnit:
            return MyTestEnum.unit
        case SignalMyTestEnumFfiResultSingle:
            let _0 = Result {
                try IdentityResultConverter<Int32>.convertReturn(
                    consuming: ffiValue.single._0
                )
            }
            return MyTestEnum.single(try _0.get())
        case SignalMyTestEnumFfiResultSingleNamed:
            let x = Result {
                try IdentityResultConverter<Int32>.convertReturn(
                    consuming: ffiValue.single_named.x
                )
            }
            return MyTestEnum.singleNamed(x: try x.get())
        case SignalMyTestEnumFfiResultDouble:
            let _0 = Result {
                try IdentityResultConverter<Int32>.convertReturn(
                    consuming: ffiValue.double_._0
                )
            }
            let _1 = Result {
                try IdentityResultConverter<Int32>.convertReturn(
                    consuming: ffiValue.double_._1
                )
            }
            return MyTestEnum.double(try _0.get(), try _1.get())
        case SignalMyTestEnumFfiResultRecord:
            let person_name = Result {
                try StringConverter.convertReturn(
                    consuming: ffiValue.record.person_name
                )
            }
            let person_age = Result {
                try IdentityResultConverter<Int32>.convertReturn(
                    consuming: ffiValue.record.person_age
                )
            }
            let position = Result {
                try DerivedReturnConverterMyTestPoint.convertReturn(
                    consuming: ffiValue.record.position
                )
            }
            let fun_struct = Result {
                try DerivedReturnConverterMyTestStruct.convertReturn(
                    consuming: ffiValue.record.fun_struct
                )
            }
            return MyTestEnum.record(
                personName: try person_name.get(),
                personAge: try person_age.get(),
                position: try position.get(),
                funStruct: try fun_struct.get()
            )
        default:
            throw SignalError.internalError("Unexpected enum tag for MyTestEnum: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterMyTestPoint: NiceReturnConverter {
    typealias NiceReturn = MyTestPoint
    typealias FfiReturn = SignalMyTestPointFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalMyTestPointFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let _0 = Result { try IdentityResultConverter<Int32>.convertReturn(consuming: ffiValue._0) }
        let _1 = Result { try IdentityResultConverter<Int32>.convertReturn(consuming: ffiValue._1) }

        return MyTestPoint(_0: try _0.get(), _1: try _1.get())
    }
}

internal enum DerivedReturnConverterMyTestStruct: NiceReturnConverter {
    typealias NiceReturn = MyTestStruct
    typealias FfiReturn = SignalMyTestStructFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalMyTestStructFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let my_numeric_field = Result {
            try IdentityResultConverter<Int32>.convertReturn(consuming: ffiValue.my_numeric_field)
        }
        let my_string_field = Result { try StringConverter.convertReturn(consuming: ffiValue.my_string_field) }

        return MyTestStruct(myNumericField: try my_numeric_field.get(), myStringField: try my_string_field.get())
    }
}

internal enum DerivedReturnConverterOneTimeBoostLevel: NiceReturnConverter {
    typealias NiceReturn = OneTimeBoostLevel
    typealias FfiReturn = SignalOneTimeBoostLevelFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalOneTimeBoostLevelFfiResult(0)
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue
        switch ffiTag {
        case SignalOneTimeBoostLevelFfiResultOneTime:
            return OneTimeBoostLevel.oneTime
        case SignalOneTimeBoostLevelFfiResultGiftDonation:
            return OneTimeBoostLevel.giftDonation
        default:
            throw SignalError.internalError("Unexpected enum tag for OneTimeBoostLevel: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterProfileKeyCredentialRequestError: NiceReturnConverter {
    typealias NiceReturn = ProfileKeyCredentialRequestError
    typealias FfiReturn = SignalProfileKeyCredentialRequestErrorFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalProfileKeyCredentialRequestErrorFfiResult(0)
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue
        switch ffiTag {
        case SignalProfileKeyCredentialRequestErrorFfiResultAuthFailed:
            return ProfileKeyCredentialRequestError.authFailed
        case SignalProfileKeyCredentialRequestErrorFfiResultProfileNotFound:
            return ProfileKeyCredentialRequestError.profileNotFound
        default:
            throw SignalError.internalError("Unexpected enum tag for ProfileKeyCredentialRequestError: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterReceiptCredentialError: NiceReturnConverter {
    typealias NiceReturn = ReceiptCredentialError
    typealias FfiReturn = SignalReceiptCredentialErrorFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalReceiptCredentialErrorFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalReceiptCredentialErrorFfiResultPaymentStillProcessing:
            return ReceiptCredentialError.paymentStillProcessing
        case SignalReceiptCredentialErrorFfiResultPaymentRequired:
            let charge_failure = Result {
                try ArrayReturnConverter<
                    DerivedReturnConverterChargeFailure, SignalOwnedBufferOfMaxAlignedChargeFailureFfiResult
                >.convertReturn(
                    consuming: ffiValue.payment_required.charge_failure
                )
            }
            return ReceiptCredentialError.paymentRequired(chargeFailure: try charge_failure.get())
        case SignalReceiptCredentialErrorFfiResultPaymentNotFound:
            return ReceiptCredentialError.paymentNotFound
        case SignalReceiptCredentialErrorFfiResultReceiptAlreadyIssued:
            return ReceiptCredentialError.receiptAlreadyIssued
        default:
            throw SignalError.internalError("Unexpected enum tag for ReceiptCredentialError: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterRedeemBackupReceiptOut: NiceReturnConverter {
    typealias NiceReturn = RedeemBackupReceiptOut
    typealias FfiReturn = SignalRedeemBackupReceiptOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalRedeemBackupReceiptOutFfiResult(0)
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue
        switch ffiTag {
        case SignalRedeemBackupReceiptOutFfiResultSuccess:
            return RedeemBackupReceiptOut.success
        case SignalRedeemBackupReceiptOutFfiResultInvalidReceipt:
            return RedeemBackupReceiptOut.invalidReceipt
        case SignalRedeemBackupReceiptOutFfiResultMissingBackupId:
            return RedeemBackupReceiptOut.missingBackupId
        case SignalRedeemBackupReceiptOutFfiResultMissingResponse:
            return RedeemBackupReceiptOut.missingResponse
        default:
            throw SignalError.internalError("Unexpected enum tag for RedeemBackupReceiptOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterRedeemDonationReceiptArgs: NiceReturnConverter {
    typealias NiceReturn = RedeemDonationReceiptArgs
    typealias FfiReturn = SignalRedeemDonationReceiptArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalRedeemDonationReceiptArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let presentation = Result {
            try FixedLengthSerializedConverter<ReceiptCredentialPresentation, FixedByteArrayHelper329>.convertReturn(
                consuming: ffiValue.presentation
            )
        }
        let visibility = Result {
            try DerivedReturnConverterBadgeVisibility.convertReturn(consuming: ffiValue.visibility)
        }

        return RedeemDonationReceiptArgs(presentation: try presentation.get(), visibility: try visibility.get())
    }
}

internal enum DerivedReturnConverterRedeemDonationReceiptOut: NiceReturnConverter {
    typealias NiceReturn = RedeemDonationReceiptOut
    typealias FfiReturn = SignalRedeemDonationReceiptOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalRedeemDonationReceiptOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalRedeemDonationReceiptOutFfiResultSuccess:
            return RedeemDonationReceiptOut.success
        case SignalRedeemDonationReceiptOutFfiResultInvalidReceipt:
            return RedeemDonationReceiptOut.invalidReceipt
        case SignalRedeemDonationReceiptOutFfiResultAlreadyRedeemed:
            return RedeemDonationReceiptOut.alreadyRedeemed
        case SignalRedeemDonationReceiptOutFfiResultUnexpectedError:
            let contains = Result {
                try StringConverter.convertReturn(
                    consuming: ffiValue.unexpected_error.contains
                )
            }
            return RedeemDonationReceiptOut.unexpectedError(contains: try contains.get())
        default:
            throw SignalError.internalError("Unexpected enum tag for RedeemDonationReceiptOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterRemoveDeviceArgs: NiceReturnConverter {
    typealias NiceReturn = RemoveDeviceArgs
    typealias FfiReturn = SignalRemoveDeviceArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalRemoveDeviceArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let id = Result { try IdentityResultConverter<UInt8>.convertReturn(consuming: ffiValue.id) }

        return RemoveDeviceArgs(id: try id.get())
    }
}

internal enum DerivedReturnConverterRemoveDeviceOut: NiceReturnConverter {
    typealias NiceReturn = RemoveDeviceOut
    typealias FfiReturn = SignalRemoveDeviceOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalRemoveDeviceOutFfiResult(0)
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue
        switch ffiTag {
        case SignalRemoveDeviceOutFfiResultSuccess:
            return RemoveDeviceOut.success
        default:
            throw SignalError.internalError("Unexpected enum tag for RemoveDeviceOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterRemoveMfaKeyArgs: NiceReturnConverter {
    typealias NiceReturn = RemoveMfaKeyArgs
    typealias FfiReturn = SignalRemoveMfaKeyArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalRemoveMfaKeyArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let key_id = Result { try IdentityResultConverter<Int32>.convertReturn(consuming: ffiValue.key_id) }

        return RemoveMfaKeyArgs(keyId: try key_id.get())
    }
}

internal enum DerivedReturnConverterRemoveMfaKeyOut: NiceReturnConverter {
    typealias NiceReturn = RemoveMfaKeyOut
    typealias FfiReturn = SignalRemoveMfaKeyOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalRemoveMfaKeyOutFfiResult(0)
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue
        switch ffiTag {
        case SignalRemoveMfaKeyOutFfiResultSuccess:
            return RemoveMfaKeyOut.success
        default:
            throw SignalError.internalError("Unexpected enum tag for RemoveMfaKeyOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterReportMessageArgs: NiceReturnConverter {
    typealias NiceReturn = ReportMessageArgs
    typealias FfiReturn = SignalReportMessageArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalReportMessageArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let source = Result { try AciConverter.convertReturn(consuming: ffiValue.source) }
        let message_guid = Result { try UuidNiceConverter.convertReturn(consuming: ffiValue.message_guid) }
        let report_spam_token = Result { try DataConverter.convertReturn(consuming: ffiValue.report_spam_token) }

        return ReportMessageArgs(
            source: try source.get(),
            messageGuid: try message_guid.get(),
            reportSpamToken: try report_spam_token.get()
        )
    }
}

internal enum DerivedReturnConverterReserveUsernameHashArgs: NiceReturnConverter {
    typealias NiceReturn = ReserveUsernameHashArgs
    typealias FfiReturn = SignalReserveUsernameHashArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalReserveUsernameHashArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let usernames = Result {
            try ArrayReturnConverter<
                FixedByteArrayConverter<FixedByteArrayHelper32>, SignalOwnedBufferOfMaxAlignedc_uchar32
            >.convertReturn(consuming: ffiValue.usernames)
        }

        return ReserveUsernameHashArgs(usernames: try usernames.get())
    }
}

internal enum DerivedReturnConverterReserveUsernameHashOut: NiceReturnConverter {
    typealias NiceReturn = ReserveUsernameHashOut
    typealias FfiReturn = SignalReserveUsernameHashOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalReserveUsernameHashOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalReserveUsernameHashOutFfiResultSuccess:
            let _0 = Result {
                try FixedByteArrayConverter<FixedByteArrayHelper32>.convertReturn(
                    consuming: ffiValue.success._0
                )
            }
            return ReserveUsernameHashOut.success(try _0.get())
        case SignalReserveUsernameHashOutFfiResultUsernameNotAvailable:
            return ReserveUsernameHashOut.usernameNotAvailable
        default:
            throw SignalError.internalError("Unexpected enum tag for ReserveUsernameHashOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterSendProvisioningMessageOut: NiceReturnConverter {
    typealias NiceReturn = SendProvisioningMessageOut
    typealias FfiReturn = SignalSendProvisioningMessageOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalSendProvisioningMessageOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalSendProvisioningMessageOutFfiResultSuccess:
            return SendProvisioningMessageOut.success
        case SignalSendProvisioningMessageOutFfiResultAddressNotFound:
            return SendProvisioningMessageOut.addressNotFound
        case SignalSendProvisioningMessageOutFfiResultUnexpected:
            let _0 = Result {
                try StringConverter.convertReturn(
                    consuming: ffiValue.unexpected._0
                )
            }
            return SendProvisioningMessageOut.unexpected(try _0.get())
        default:
            throw SignalError.internalError("Unexpected enum tag for SendProvisioningMessageOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterServerPublicParamsSerialized: NiceReturnConverter {
    typealias NiceReturn = ServerPublicParamsSerialized
    typealias FfiReturn = SignalServerPublicParamsSerializedFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalServerPublicParamsSerializedFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let bytes = Result { try DataConverter.convertReturn(consuming: ffiValue.bytes) }

        return ServerPublicParamsSerialized(bytes: try bytes.get())
    }
}

internal enum DerivedReturnConverterSetCapabilitiesArgs: NiceReturnConverter {
    typealias NiceReturn = SetCapabilitiesArgs
    typealias FfiReturn = SignalSetCapabilitiesArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalSetCapabilitiesArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let capabilities = Result {
            try ArrayReturnConverter<
                DerivedReturnConverterDeviceCapabilityInternal,
                SignalOwnedBufferOfMaxAlignedDeviceCapabilityInternalFfiResult
            >.convertReturn(consuming: ffiValue.capabilities)
        }

        return SetCapabilitiesArgs(capabilities: try capabilities.get())
    }
}

internal enum DerivedReturnConverterSetDeviceNameArgs: NiceReturnConverter {
    typealias NiceReturn = SetDeviceNameArgs
    typealias FfiReturn = SignalSetDeviceNameArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalSetDeviceNameArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let id = Result { try IdentityResultConverter<UInt8>.convertReturn(consuming: ffiValue.id) }
        let encrypted_name = Result { try DataConverter.convertReturn(consuming: ffiValue.encrypted_name) }

        return SetDeviceNameArgs(id: try id.get(), encryptedName: try encrypted_name.get())
    }
}

internal enum DerivedReturnConverterSetDeviceNameOut: NiceReturnConverter {
    typealias NiceReturn = SetDeviceNameOut
    typealias FfiReturn = SignalSetDeviceNameOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalSetDeviceNameOutFfiResult(0)
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue
        switch ffiTag {
        case SignalSetDeviceNameOutFfiResultSuccess:
            return SetDeviceNameOut.success
        case SignalSetDeviceNameOutFfiResultDeviceNotFound:
            return SetDeviceNameOut.deviceNotFound
        default:
            throw SignalError.internalError("Unexpected enum tag for SetDeviceNameOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterSetLastResortKemPreKeyArgs: NiceReturnConverter {
    typealias NiceReturn = SetLastResortKemPreKeyArgs
    typealias FfiReturn = SignalSetLastResortKemPreKeyArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalSetLastResortKemPreKeyArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let identity = Result { try IdentityResultConverter<UInt8>.convertReturn(consuming: ffiValue.identity) }
        let pre_key = Result {
            try DerivedReturnConverterTestingAnySignedPreKey.convertReturn(consuming: ffiValue.pre_key)
        }

        return SetLastResortKemPreKeyArgs(identity: try identity.get(), preKey: try pre_key.get())
    }
}

internal enum DerivedReturnConverterSetMfaKeyMetadataArgs: NiceReturnConverter {
    typealias NiceReturn = SetMfaKeyMetadataArgs
    typealias FfiReturn = SignalSetMfaKeyMetadataArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalSetMfaKeyMetadataArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let key_id = Result { try IdentityResultConverter<Int32>.convertReturn(consuming: ffiValue.key_id) }
        let name = Result { try StringConverter.convertReturn(consuming: ffiValue.name) }
        let created_at = Result { try TimestampConverter.convertReturn(consuming: ffiValue.created_at) }
        let svr_key = Result {
            try FixedByteArrayConverter<FixedByteArrayHelper32>.convertReturn(consuming: ffiValue.svr_key)
        }

        return SetMfaKeyMetadataArgs(
            keyId: try key_id.get(),
            name: try name.get(),
            createdAt: try created_at.get(),
            svrKey: try svr_key.get()
        )
    }
}

internal enum DerivedReturnConverterSetMfaKeyMetadataOut: NiceReturnConverter {
    typealias NiceReturn = SetMfaKeyMetadataOut
    typealias FfiReturn = SignalSetMfaKeyMetadataOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalSetMfaKeyMetadataOutFfiResult(0)
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue
        switch ffiTag {
        case SignalSetMfaKeyMetadataOutFfiResultSuccess:
            return SetMfaKeyMetadataOut.success
        case SignalSetMfaKeyMetadataOutFfiResultKeyNotFound:
            return SetMfaKeyMetadataOut.keyNotFound
        default:
            throw SignalError.internalError("Unexpected enum tag for SetMfaKeyMetadataOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterSetOneTimeEcPreKeysArgs: NiceReturnConverter {
    typealias NiceReturn = SetOneTimeEcPreKeysArgs
    typealias FfiReturn = SignalSetOneTimeEcPreKeysArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalSetOneTimeEcPreKeysArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let identity = Result { try IdentityResultConverter<UInt8>.convertReturn(consuming: ffiValue.identity) }
        let pre_keys = Result {
            try ArrayReturnConverter<
                PairOfResultConverter<IdentityResultConverter<Int32>, DataConverter, SignalPairOfi32OwnedBuffer>,
                SignalOwnedBufferOfMaxAlignedPairOfi32OwnedBuffer
            >.convertReturn(consuming: ffiValue.pre_keys)
        }

        return SetOneTimeEcPreKeysArgs(identity: try identity.get(), preKeys: try pre_keys.get())
    }
}

internal enum DerivedReturnConverterSetOneTimeKemPreKeysArgs: NiceReturnConverter {
    typealias NiceReturn = SetOneTimeKemPreKeysArgs
    typealias FfiReturn = SignalSetOneTimeKemPreKeysArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalSetOneTimeKemPreKeysArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let identity = Result { try IdentityResultConverter<UInt8>.convertReturn(consuming: ffiValue.identity) }
        let pre_keys = Result {
            try ArrayReturnConverter<
                DerivedReturnConverterTestingAnySignedPreKey,
                SignalOwnedBufferOfMaxAlignedTestingAnySignedPreKeyFfiResult
            >.convertReturn(consuming: ffiValue.pre_keys)
        }

        return SetOneTimeKemPreKeysArgs(identity: try identity.get(), preKeys: try pre_keys.get())
    }
}

internal enum DerivedReturnConverterSetProfileArgs: NiceReturnConverter {
    typealias NiceReturn = SetProfileArgs
    typealias FfiReturn = SignalSetProfileArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalSetProfileArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let rng_seed = Result { try IdentityResultConverter<Int64>.convertReturn(consuming: ffiValue.rng_seed) }
        let aci = Result { try AciConverter.convertReturn(consuming: ffiValue.aci) }
        let profile_key = Result { try ByteArrayConverter<ProfileKey>.convertReturn(consuming: ffiValue.profile_key) }
        let profile = Result { try DerivedReturnConverterProfile.convertReturn(consuming: ffiValue.profile) }
        let expected_current_data_hash = Result {
            try OptionalReturnConverter<FixedByteArrayConverter<FixedByteArrayHelper32>, SignalOptionalOfc_uchar32>
                .convertReturn(consuming: ffiValue.expected_current_data_hash)
        }
        let expected_current_profile_key_version = Result {
            try OptionalReturnConverter<ProfileKeyVersionReturnConverter, SignalOptionalOfc_uchar64>.convertReturn(
                consuming: ffiValue.expected_current_profile_key_version
            )
        }
        let avatar_cdn_config_valid_urls = Result {
            try ArrayReturnConverter<StringConverter, SignalOwnedBufferOfMaxAlignedCStringPtr>.convertReturn(
                consuming: ffiValue.avatar_cdn_config_valid_urls
            )
        }

        return SetProfileArgs(
            rngSeed: try rng_seed.get(),
            aci: try aci.get(),
            profileKey: try profile_key.get(),
            profile: try profile.get(),
            expectedCurrentDataHash: try expected_current_data_hash.get(),
            expectedCurrentProfileKeyVersion: try expected_current_profile_key_version.get(),
            avatarCdnConfigValidUrls: try avatar_cdn_config_valid_urls.get()
        )
    }
}

internal enum DerivedReturnConverterSetProfileError: NiceReturnConverter {
    typealias NiceReturn = SetProfileError
    typealias FfiReturn = SignalSetProfileErrorFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalSetProfileErrorFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalSetProfileErrorFfiResultInvalidProfile:
            let _0 = Result {
                try DerivedReturnConverterProfileValidationErrorInternal.convertReturn(
                    consuming: ffiValue.invalid_profile._0
                )
            }
            return SetProfileError.invalidProfile(try _0.get())
        case SignalSetProfileErrorFfiResultExpectedDataWriteConflict:
            return SetProfileError.expectedDataWriteConflict
        case SignalSetProfileErrorFfiResultExpectedVersionWriteConflict:
            let current_profile_version = Result {
                try OptionalReturnConverter<ProfileKeyVersionReturnConverter, SignalOptionalOfc_uchar64>.convertReturn(
                    consuming: ffiValue.expected_version_write_conflict.current_profile_version
                )
            }
            return SetProfileError.expectedVersionWriteConflict(
                currentProfileVersion: try current_profile_version.get()
            )
        case SignalSetProfileErrorFfiResultPaymentsForbiddenInRegion:
            return SetProfileError.paymentsForbiddenInRegion
        case SignalSetProfileErrorFfiResultIndeterminatePhoneNumberSharingDisallowedOnOutgoingProfiles:
            return SetProfileError.indeterminatePhoneNumberSharingDisallowedOnOutgoingProfiles
        default:
            throw SignalError.internalError("Unexpected enum tag for SetProfileError: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterSetProfileOut: NiceReturnConverter {
    typealias NiceReturn = SetProfileOut
    typealias FfiReturn = SignalSetProfileOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalSetProfileOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalSetProfileOutFfiResultSuccess:
            let _0 = Result {
                try FixedByteArrayConverter<FixedByteArrayHelper32>.convertReturn(
                    consuming: ffiValue.success._0
                )
            }
            return SetProfileOut.success(try _0.get())
        case SignalSetProfileOutFfiResultFailure:
            let _0 = Result {
                try DerivedReturnConverterSetProfileError.convertReturn(
                    consuming: ffiValue.failure._0
                )
            }
            return SetProfileOut.failure(try _0.get())
        default:
            throw SignalError.internalError("Unexpected enum tag for SetProfileOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterSetSignedEcPreKeyArgs: NiceReturnConverter {
    typealias NiceReturn = SetSignedEcPreKeyArgs
    typealias FfiReturn = SignalSetSignedEcPreKeyArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalSetSignedEcPreKeyArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let identity = Result { try IdentityResultConverter<UInt8>.convertReturn(consuming: ffiValue.identity) }
        let pre_key = Result {
            try DerivedReturnConverterTestingAnySignedPreKey.convertReturn(consuming: ffiValue.pre_key)
        }

        return SetSignedEcPreKeyArgs(identity: try identity.get(), preKey: try pre_key.get())
    }
}

internal enum DerivedReturnConverterSetUsernameLinkArgs: NiceReturnConverter {
    typealias NiceReturn = SetUsernameLinkArgs
    typealias FfiReturn = SignalSetUsernameLinkArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalSetUsernameLinkArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let username_ciphertext = Result { try DataConverter.convertReturn(consuming: ffiValue.username_ciphertext) }
        let keep_link_handle = Result {
            try IdentityResultConverter<Bool>.convertReturn(consuming: ffiValue.keep_link_handle)
        }

        return SetUsernameLinkArgs(
            usernameCiphertext: try username_ciphertext.get(),
            keepLinkHandle: try keep_link_handle.get()
        )
    }
}

internal enum DerivedReturnConverterSetUsernameLinkOut: NiceReturnConverter {
    typealias NiceReturn = SetUsernameLinkOut
    typealias FfiReturn = SignalSetUsernameLinkOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalSetUsernameLinkOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalSetUsernameLinkOutFfiResultSuccess:
            let _0 = Result {
                try UuidNiceConverter.convertReturn(
                    consuming: ffiValue.success._0
                )
            }
            return SetUsernameLinkOut.success(try _0.get())
        case SignalSetUsernameLinkOutFfiResultUsernameNotSet:
            return SetUsernameLinkOut.usernameNotSet
        default:
            throw SignalError.internalError("Unexpected enum tag for SetUsernameLinkOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterSimpleBackupTestOut: NiceReturnConverter {
    typealias NiceReturn = SimpleBackupTestOut
    typealias FfiReturn = SignalSimpleBackupTestOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalSimpleBackupTestOutFfiResult(0)
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue
        switch ffiTag {
        case SignalSimpleBackupTestOutFfiResultSuccess:
            return SimpleBackupTestOut.success
        case SignalSimpleBackupTestOutFfiResultCredentialRejected:
            return SimpleBackupTestOut.credentialRejected
        case SignalSimpleBackupTestOutFfiResultMissingResponse:
            return SimpleBackupTestOut.missingResponse
        default:
            throw SignalError.internalError("Unexpected enum tag for SimpleBackupTestOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterStartMfaVerificationOut: NiceReturnConverter {
    typealias NiceReturn = StartMfaVerificationOut
    typealias FfiReturn = SignalStartMfaVerificationOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalStartMfaVerificationOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalStartMfaVerificationOutFfiResultSuccess:
            let _0 = Result {
                try DerivedReturnConverterStartMfaVerificationResponse.convertReturn(
                    consuming: ffiValue.success._0
                )
            }
            return StartMfaVerificationOut.success(try _0.get())
        case SignalStartMfaVerificationOutFfiResultMalformed:
            return StartMfaVerificationOut.malformed
        default:
            throw SignalError.internalError("Unexpected enum tag for StartMfaVerificationOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterStartWebAuthnRegistrationOut: NiceReturnConverter {
    typealias NiceReturn = StartWebAuthnRegistrationOut
    typealias FfiReturn = SignalStartWebAuthnRegistrationOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalStartWebAuthnRegistrationOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalStartWebAuthnRegistrationOutFfiResultSuccess:
            let _0 = Result {
                try DerivedReturnConverterBridgeWebAuthnCreateParameters.convertReturn(
                    consuming: ffiValue.success._0
                )
            }
            return StartWebAuthnRegistrationOut.success(try _0.get())
        case SignalStartWebAuthnRegistrationOutFfiResultTooManyMfaKeys:
            return StartWebAuthnRegistrationOut.tooManyMfaKeys
        default:
            throw SignalError.internalError("Unexpected enum tag for StartWebAuthnRegistrationOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterStripePaymentMethod: NiceReturnConverter {
    typealias NiceReturn = StripePaymentMethod
    typealias FfiReturn = SignalStripePaymentMethodFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalStripePaymentMethodFfiResult(0)
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue
        switch ffiTag {
        case SignalStripePaymentMethodFfiResultCard:
            return StripePaymentMethod.card
        case SignalStripePaymentMethodFfiResultSepaDebit:
            return StripePaymentMethod.sepaDebit
        case SignalStripePaymentMethodFfiResultIdeal:
            return StripePaymentMethod.ideal
        default:
            throw SignalError.internalError("Unexpected enum tag for StripePaymentMethod: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterTestStreamChunk: NiceReturnConverter {
    typealias NiceReturn = TestStreamChunk
    typealias FfiReturn = SignalTestStreamChunkFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalTestStreamChunkFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let chunk = Result {
            try ArrayReturnConverter<StringConverter, SignalOwnedBufferOfMaxAlignedCStringPtr>.convertReturn(
                consuming: ffiValue.chunk
            )
        }
        let termination = Result {
            try BulkPolledStreamTerminationConverter.convertReturn(consuming: ffiValue.termination)
        }

        return TestStreamChunk(chunk: try chunk.get(), termination: try termination.get())
    }
}

internal enum DerivedReturnConverterTestingAnySignedPreKey: NiceReturnConverter {
    typealias NiceReturn = TestingAnySignedPreKey
    typealias FfiReturn = SignalTestingAnySignedPreKeyFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalTestingAnySignedPreKeyFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let id = Result { try IdentityResultConverter<Int32>.convertReturn(consuming: ffiValue.id) }
        let key = Result { try DataConverter.convertReturn(consuming: ffiValue.key) }
        let sig = Result { try DataConverter.convertReturn(consuming: ffiValue.sig) }

        return TestingAnySignedPreKey(id: try id.get(), key: try key.get(), sig: try sig.get())
    }
}

internal enum DerivedReturnConverterTestingUserBasedAuthorization: NiceReturnConverter {
    typealias NiceReturn = TestingUserBasedAuthorization
    typealias FfiReturn = SignalTestingUserBasedAuthorizationFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalTestingUserBasedAuthorizationFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalTestingUserBasedAuthorizationFfiResultAccessKey:
            let key = Result {
                try DataConverter.convertReturn(
                    consuming: ffiValue.access_key.key
                )
            }
            return TestingUserBasedAuthorization.accessKey(key: try key.get())
        case SignalTestingUserBasedAuthorizationFfiResultGroupSendToken:
            let token = Result {
                try DataConverter.convertReturn(
                    consuming: ffiValue.group_send_token.token
                )
            }
            return TestingUserBasedAuthorization.groupSendToken(token: try token.get())
        case SignalTestingUserBasedAuthorizationFfiResultUnrestricted:
            return TestingUserBasedAuthorization.unrestricted
        default:
            throw SignalError.internalError("Unexpected enum tag for TestingUserBasedAuthorization: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterUnauthGetCapabilitiesArgs: NiceReturnConverter {
    typealias NiceReturn = UnauthGetCapabilitiesArgs
    typealias FfiReturn = SignalUnauthGetCapabilitiesArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalUnauthGetCapabilitiesArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let aci = Result { try AciConverter.convertReturn(consuming: ffiValue.aci) }
        let auth = Result {
            try DerivedReturnConverterUserBasedAuthorizationInternal.convertReturn(consuming: ffiValue.auth)
        }

        return UnauthGetCapabilitiesArgs(aci: try aci.get(), auth: try auth.get())
    }
}

internal enum DerivedReturnConverterUnauthGetCapabilitiesError: NiceReturnConverter {
    typealias NiceReturn = UnauthGetCapabilitiesError
    typealias FfiReturn = SignalUnauthGetCapabilitiesErrorFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalUnauthGetCapabilitiesErrorFfiResult(0)
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue
        switch ffiTag {
        case SignalUnauthGetCapabilitiesErrorFfiResultAccountNotFound:
            return UnauthGetCapabilitiesError.accountNotFound
        case SignalUnauthGetCapabilitiesErrorFfiResultFailedUnidentifiedAuthorization:
            return UnauthGetCapabilitiesError.failedUnidentifiedAuthorization
        default:
            throw SignalError.internalError("Unexpected enum tag for UnauthGetCapabilitiesError: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterUnauthGetCapabilitiesOut: NiceReturnConverter {
    typealias NiceReturn = UnauthGetCapabilitiesOut
    typealias FfiReturn = SignalUnauthGetCapabilitiesOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalUnauthGetCapabilitiesOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalUnauthGetCapabilitiesOutFfiResultSuccess:
            let _0 = Result {
                try ArrayReturnConverter<
                    DerivedReturnConverterDeviceCapabilityInternal,
                    SignalOwnedBufferOfMaxAlignedDeviceCapabilityInternalFfiResult
                >.convertReturn(
                    consuming: ffiValue.success._0
                )
            }
            return UnauthGetCapabilitiesOut.success(try _0.get())
        case SignalUnauthGetCapabilitiesOutFfiResultFailure:
            let _0 = Result {
                try DerivedReturnConverterUnauthGetCapabilitiesError.convertReturn(
                    consuming: ffiValue.failure._0
                )
            }
            return UnauthGetCapabilitiesOut.failure(try _0.get())
        default:
            throw SignalError.internalError("Unexpected enum tag for UnauthGetCapabilitiesOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterUnauthGetPreKeysArgs: NiceReturnConverter {
    typealias NiceReturn = UnauthGetPreKeysArgs
    typealias FfiReturn = SignalUnauthGetPreKeysArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalUnauthGetPreKeysArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let auth = Result {
            try DerivedReturnConverterTestingUserBasedAuthorization.convertReturn(consuming: ffiValue.auth)
        }
        let target = Result { try ServiceIdConverter.convertReturn(consuming: ffiValue.target) }
        let device_id = Result { try IdentityResultConverter<Int32>.convertReturn(consuming: ffiValue.device_id) }

        return UnauthGetPreKeysArgs(auth: try auth.get(), target: try target.get(), deviceId: try device_id.get())
    }
}

internal enum DerivedReturnConverterUnauthGetProfileArgs: NiceReturnConverter {
    typealias NiceReturn = UnauthGetProfileArgs
    typealias FfiReturn = SignalUnauthGetProfileArgsFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalUnauthGetProfileArgsFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {

        let inner = Result { try DerivedReturnConverterGetProfileArgs.convertReturn(consuming: ffiValue.inner) }
        let auth = Result {
            try DerivedReturnConverterUnauthProfileAuthorization.convertReturn(consuming: ffiValue.auth)
        }

        return UnauthGetProfileArgs(inner: try inner.get(), auth: try auth.get())
    }
}

internal enum DerivedReturnConverterUnauthGetProfileError: NiceReturnConverter {
    typealias NiceReturn = UnauthGetProfileError
    typealias FfiReturn = SignalUnauthGetProfileErrorFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalUnauthGetProfileErrorFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalUnauthGetProfileErrorFfiResultProfileNotFound:
            return UnauthGetProfileError.profileNotFound
        case SignalUnauthGetProfileErrorFfiResultProfileDecodeError:
            let log_safe = Result {
                try StringConverter.convertReturn(
                    consuming: ffiValue.profile_decode_error.log_safe
                )
            }
            return UnauthGetProfileError.profileDecodeError(logSafe: try log_safe.get())
        case SignalUnauthGetProfileErrorFfiResultFailedUnidentifiedAuthorization:
            return UnauthGetProfileError.failedUnidentifiedAuthorization
        default:
            throw SignalError.internalError("Unexpected enum tag for UnauthGetProfileError: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterUnauthGetProfileOut: NiceReturnConverter {
    typealias NiceReturn = UnauthGetProfileOut
    typealias FfiReturn = SignalUnauthGetProfileOutFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalUnauthGetProfileOutFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalUnauthGetProfileOutFfiResultSuccess:
            let _0 = Result {
                try OptionalReturnConverter<
                    DerivedReturnConverterFetchedProfile, SignalOptionalOfFetchedProfileFfiResult
                >.convertReturn(
                    consuming: ffiValue.success._0
                )
            }
            return UnauthGetProfileOut.success(try _0.get())
        case SignalUnauthGetProfileOutFfiResultFailure:
            let _0 = Result {
                try DerivedReturnConverterUnauthGetProfileError.convertReturn(
                    consuming: ffiValue.failure._0
                )
            }
            return UnauthGetProfileOut.failure(try _0.get())
        default:
            throw SignalError.internalError("Unexpected enum tag for UnauthGetProfileOut: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterUnauthProfileAuthorization: NiceReturnConverter {
    typealias NiceReturn = UnauthProfileAuthorization
    typealias FfiReturn = SignalUnauthProfileAuthorizationFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalUnauthProfileAuthorizationFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalUnauthProfileAuthorizationFfiResultAccessKey:
            let _0 = Result {
                try FixedByteArrayConverter<FixedByteArrayHelper16>.convertReturn(
                    consuming: ffiValue.access_key._0
                )
            }
            return UnauthProfileAuthorization.accessKey(try _0.get())
        case SignalUnauthProfileAuthorizationFfiResultGroupSend:
            let _0 = Result {
                try ByteArrayConverter<GroupSendFullToken>.convertReturn(
                    consuming: ffiValue.group_send._0
                )
            }
            return UnauthProfileAuthorization.groupSend(try _0.get())
        default:
            throw SignalError.internalError("Unexpected enum tag for UnauthProfileAuthorization: \(ffiTag)")
        }
    }
}

internal enum DerivedReturnConverterUserBasedAuthorizationInternal: NiceReturnConverter {
    typealias NiceReturn = UserBasedAuthorization
    typealias FfiReturn = SignalUserBasedAuthorizationInternalFfiResult
    static func emptyFfiReturn() -> FfiReturn {
        SignalUserBasedAuthorizationInternalFfiResult()
    }
    static func convertReturn(consuming ffiValue: FfiReturn) throws -> NiceReturn {
        let ffiTag = ffiValue.tag
        switch ffiTag {
        case SignalUserBasedAuthorizationInternalFfiResultAccessKey:
            let _0 = Result {
                try FixedByteArrayConverter<FixedByteArrayHelper16>.convertReturn(
                    consuming: ffiValue.access_key._0
                )
            }
            return UserBasedAuthorization.accessKey(try _0.get())
        case SignalUserBasedAuthorizationInternalFfiResultGroupSend:
            let _0 = Result {
                try ByteArrayConverter<GroupSendFullToken>.convertReturn(
                    consuming: ffiValue.group_send._0
                )
            }
            return UserBasedAuthorization.groupSend(try _0.get())
        case SignalUserBasedAuthorizationInternalFfiResultUnrestrictedUnauthenticatedAccess:
            return UserBasedAuthorization.unrestrictedUnauthenticatedAccess
        default:
            throw SignalError.internalError("Unexpected enum tag for UserBasedAuthorizationInternal: \(ffiTag)")
        }
    }
}

internal enum MyNiceTypeEnumNotArgConverterKeepAlive {
    case unit(())
    case single((IdentityArgConverter<Int32>.KeepAlive?))
}

internal enum DerivedArgConverterMyNiceTypeEnumNot: NiceArgConverter {
    typealias NiceArg = MyNiceTypeEnum
    typealias FfiArg = SignalMyNiceTypeEnumNotFfiArg
    typealias KeepAlive = MyNiceTypeEnumNotArgConverterKeepAlive
    static func convertArg(_ niceArg: NiceArg) -> (FfiArg, KeepAlive?) {
        switch niceArg {

        case .unit:
            return (
                SignalMyNiceTypeEnumNotFfiArg.init(
                    tag: SignalMyNiceTypeEnumNotFfiArgUnit,
                    .init(),
                ),
                nil,
            )

        case .single(
            let _0,
        ):

            let (_0_ffi, _0_keepalive):
                (
                    IdentityArgConverter<Int32>.FfiArg,
                    IdentityArgConverter<Int32>.KeepAlive?,
                ) = IdentityArgConverter<Int32>.convertArg(_0)

            let ffiStructArg = SignalMyNiceTypeEnumNotFfiArgSignalSingle_Body(_0: _0_ffi, )
            let ffiStructKeepAlive: (IdentityArgConverter<Int32>.KeepAlive?, )? =
                (_0_keepalive != nil || false)
                ? (_0_keepalive,)
                : nil

            return (
                SignalMyNiceTypeEnumNotFfiArg.init(
                    tag: SignalMyNiceTypeEnumNotFfiArgSingle,
                    .init(single: ffiStructArg),
                ),
                ffiStructKeepAlive.map { .single($0) },
            )

        }
    }
    static func convertArgBorrowed<Result>(
        _ niceArg: NiceArg,
        _ niceThunk: (FfiArg) throws -> Result,
    ) rethrows -> Result {
        switch niceArg {

        case .unit:
            return try niceThunk(
                SignalMyNiceTypeEnumNotFfiArg.init(
                    tag: SignalMyNiceTypeEnumNotFfiArgUnit,
                    .init(),
                )
            )

        case .single(
            let _0,
        ):

            return try IdentityArgConverter<Int32>.convertArgBorrowed(_0) {
                ffi__0 in

                return try niceThunk(
                    SignalMyNiceTypeEnumNotFfiArg.init(
                        tag: SignalMyNiceTypeEnumNotFfiArgSingle,
                        .init(
                            single:
                                SignalMyNiceTypeEnumNotFfiArgSignalSingle_Body(
                                    _0: ffi__0,
                                )
                        ),
                    )
                )

            }

        }
    }
}

internal enum DerivedArgConverterMyNiceTypeSimpleEnumNot: NiceArgConverter {
    typealias NiceArg = MyNiceTypeSimpleEnum
    typealias FfiArg = SignalMyNiceTypeSimpleEnumNotFfiArg
    typealias KeepAlive = ()
    static func convertArg(_ niceArg: NiceArg) -> (FfiArg, KeepAlive?) {
        switch niceArg {

        case .a:
            return (SignalMyNiceTypeSimpleEnumNotFfiArgA, nil)

        case .b:
            return (SignalMyNiceTypeSimpleEnumNotFfiArgB, nil)

        }
    }
    static func convertArgBorrowed<Result>(
        _ niceArg: NiceArg,
        _ niceThunk: (FfiArg) throws -> Result,
    ) rethrows -> Result {
        switch niceArg {

        case .a:
            return try niceThunk(SignalMyNiceTypeSimpleEnumNotFfiArgA)

        case .b:
            return try niceThunk(SignalMyNiceTypeSimpleEnumNotFfiArgB)

        }
    }
}

internal enum DerivedArgConverterMyNiceTypeStructNot: NiceArgConverter {
    typealias NiceArg = MyNiceTypeStruct
    typealias FfiArg = SignalMyNiceTypeStructNotFfiArg

    typealias KeepAlive = (IdentityArgConverter<Int32>.KeepAlive?, IdentityArgConverter<Int32>.KeepAlive?, )
    static func convertArg(_ niceArg: NiceArg) -> (FfiArg, KeepAlive?) {
        let x = niceArg.x
        let y = niceArg.y

        let (x_ffi, x_keepalive):
            (
                IdentityArgConverter<Int32>.FfiArg,
                IdentityArgConverter<Int32>.KeepAlive?,
            ) = IdentityArgConverter<Int32>.convertArg(x)
        let (y_ffi, y_keepalive):
            (
                IdentityArgConverter<Int32>.FfiArg,
                IdentityArgConverter<Int32>.KeepAlive?,
            ) = IdentityArgConverter<Int32>.convertArg(y)

        let ffiStructArg = FfiArg(x: x_ffi, y: y_ffi, )
        let ffiStructKeepAlive: (IdentityArgConverter<Int32>.KeepAlive?, IdentityArgConverter<Int32>.KeepAlive?, )? =
            (x_keepalive != nil || y_keepalive != nil || false)
            ? (x_keepalive, y_keepalive,)
            : nil

        return (ffiStructArg, ffiStructKeepAlive)
    }
    static func convertArgBorrowed<Result>(
        _ niceArg: NiceArg,
        _ niceThunk: (FfiArg) throws -> Result,
    ) rethrows -> Result {
        let x = niceArg.x
        let y = niceArg.y

        return try IdentityArgConverter<Int32>.convertArgBorrowed(x) {
            ffi_x in
            return try IdentityArgConverter<Int32>.convertArgBorrowed(y) {
                ffi_y in

                return try niceThunk(
                    FfiArg(
                        x: ffi_x,
                        y: ffi_y,
                    )
                )

            }
        }

    }
}

internal enum MyRemoteDeriveEnumArgConverterKeepAlive {
    case unit(())
    case tuple((IdentityArgConverter<Int32>.KeepAlive?, IdentityArgConverter<Int32>.KeepAlive?))
    case record((StringConverter.KeepAlive?, IdentityArgConverter<Int32>.KeepAlive?))
}

internal enum DerivedArgConverterMyRemoteDeriveEnum: NiceArgConverter {
    typealias NiceArg = MyRemoteDeriveEnum
    typealias FfiArg = SignalMyRemoteDeriveEnumFfiArg
    typealias KeepAlive = MyRemoteDeriveEnumArgConverterKeepAlive
    static func convertArg(_ niceArg: NiceArg) -> (FfiArg, KeepAlive?) {
        switch niceArg {

        case .unit:
            return (
                SignalMyRemoteDeriveEnumFfiArg.init(
                    tag: SignalMyRemoteDeriveEnumFfiArgUnit,
                    .init(),
                ),
                nil,
            )

        case .tuple(
            let _0,
            let _1,
        ):

            let (_0_ffi, _0_keepalive):
                (
                    IdentityArgConverter<Int32>.FfiArg,
                    IdentityArgConverter<Int32>.KeepAlive?,
                ) = IdentityArgConverter<Int32>.convertArg(_0)
            let (_1_ffi, _1_keepalive):
                (
                    IdentityArgConverter<Int32>.FfiArg,
                    IdentityArgConverter<Int32>.KeepAlive?,
                ) = IdentityArgConverter<Int32>.convertArg(_1)

            let ffiStructArg = SignalMyRemoteDeriveEnumFfiArgSignalTuple_Body(_0: _0_ffi, _1: _1_ffi, )
            let ffiStructKeepAlive:
                (IdentityArgConverter<Int32>.KeepAlive?, IdentityArgConverter<Int32>.KeepAlive?, )? =
                    (_0_keepalive != nil || _1_keepalive != nil || false)
                    ? (_0_keepalive, _1_keepalive,)
                    : nil

            return (
                SignalMyRemoteDeriveEnumFfiArg.init(
                    tag: SignalMyRemoteDeriveEnumFfiArgTuple,
                    .init(tuple: ffiStructArg),
                ),
                ffiStructKeepAlive.map { .tuple($0) },
            )

        case .record(
            let x,
            let y,
        ):

            let (x_ffi, x_keepalive):
                (
                    StringConverter.FfiArg,
                    StringConverter.KeepAlive?,
                ) = StringConverter.convertArg(x)
            let (y_ffi, y_keepalive):
                (
                    IdentityArgConverter<Int32>.FfiArg,
                    IdentityArgConverter<Int32>.KeepAlive?,
                ) = IdentityArgConverter<Int32>.convertArg(y)

            let ffiStructArg = SignalMyRemoteDeriveEnumFfiArgSignalRecord_Body(x: x_ffi, y: y_ffi, )
            let ffiStructKeepAlive: (StringConverter.KeepAlive?, IdentityArgConverter<Int32>.KeepAlive?, )? =
                (x_keepalive != nil || y_keepalive != nil || false)
                ? (x_keepalive, y_keepalive,)
                : nil

            return (
                SignalMyRemoteDeriveEnumFfiArg.init(
                    tag: SignalMyRemoteDeriveEnumFfiArgRecord,
                    .init(record: ffiStructArg),
                ),
                ffiStructKeepAlive.map { .record($0) },
            )

        }
    }
    static func convertArgBorrowed<Result>(
        _ niceArg: NiceArg,
        _ niceThunk: (FfiArg) throws -> Result,
    ) rethrows -> Result {
        switch niceArg {

        case .unit:
            return try niceThunk(
                SignalMyRemoteDeriveEnumFfiArg.init(
                    tag: SignalMyRemoteDeriveEnumFfiArgUnit,
                    .init(),
                )
            )

        case .tuple(
            let _0,
            let _1,
        ):

            return try IdentityArgConverter<Int32>.convertArgBorrowed(_0) {
                ffi__0 in
                return try IdentityArgConverter<Int32>.convertArgBorrowed(_1) {
                    ffi__1 in

                    return try niceThunk(
                        SignalMyRemoteDeriveEnumFfiArg.init(
                            tag: SignalMyRemoteDeriveEnumFfiArgTuple,
                            .init(
                                tuple:
                                    SignalMyRemoteDeriveEnumFfiArgSignalTuple_Body(
                                        _0: ffi__0,
                                        _1: ffi__1,
                                    )
                            ),
                        )
                    )

                }
            }

        case .record(
            let x,
            let y,
        ):

            return try StringConverter.convertArgBorrowed(x) {
                ffi_x in
                return try IdentityArgConverter<Int32>.convertArgBorrowed(y) {
                    ffi_y in

                    return try niceThunk(
                        SignalMyRemoteDeriveEnumFfiArg.init(
                            tag: SignalMyRemoteDeriveEnumFfiArgRecord,
                            .init(
                                record:
                                    SignalMyRemoteDeriveEnumFfiArgSignalRecord_Body(
                                        x: ffi_x,
                                        y: ffi_y,
                                    )
                            ),
                        )
                    )

                }
            }

        }
    }
}

internal enum DerivedArgConverterMyRemoteDeriveStruct: NiceArgConverter {
    typealias NiceArg = MyRemoteDeriveStruct
    typealias FfiArg = SignalMyRemoteDeriveStructFfiArg

    typealias KeepAlive = (IdentityArgConverter<Int32>.KeepAlive?, IdentityArgConverter<Int32>.KeepAlive?, )
    static func convertArg(_ niceArg: NiceArg) -> (FfiArg, KeepAlive?) {
        let x = niceArg.x
        let y = niceArg.y

        let (x_ffi, x_keepalive):
            (
                IdentityArgConverter<Int32>.FfiArg,
                IdentityArgConverter<Int32>.KeepAlive?,
            ) = IdentityArgConverter<Int32>.convertArg(x)
        let (y_ffi, y_keepalive):
            (
                IdentityArgConverter<Int32>.FfiArg,
                IdentityArgConverter<Int32>.KeepAlive?,
            ) = IdentityArgConverter<Int32>.convertArg(y)

        let ffiStructArg = FfiArg(x: x_ffi, y: y_ffi, )
        let ffiStructKeepAlive: (IdentityArgConverter<Int32>.KeepAlive?, IdentityArgConverter<Int32>.KeepAlive?, )? =
            (x_keepalive != nil || y_keepalive != nil || false)
            ? (x_keepalive, y_keepalive,)
            : nil

        return (ffiStructArg, ffiStructKeepAlive)
    }
    static func convertArgBorrowed<Result>(
        _ niceArg: NiceArg,
        _ niceThunk: (FfiArg) throws -> Result,
    ) rethrows -> Result {
        let x = niceArg.x
        let y = niceArg.y

        return try IdentityArgConverter<Int32>.convertArgBorrowed(x) {
            ffi_x in
            return try IdentityArgConverter<Int32>.convertArgBorrowed(y) {
                ffi_y in

                return try niceThunk(
                    FfiArg(
                        x: ffi_x,
                        y: ffi_y,
                    )
                )

            }
        }

    }
}

internal enum DerivedArgConverterMySimpleTestEnum: NiceArgConverter {
    typealias NiceArg = MySimpleTestEnum
    typealias FfiArg = SignalMySimpleTestEnumFfiArg
    typealias KeepAlive = ()
    static func convertArg(_ niceArg: NiceArg) -> (FfiArg, KeepAlive?) {
        switch niceArg {

        case .a:
            return (SignalMySimpleTestEnumFfiArgA, nil)

        case .b:
            return (SignalMySimpleTestEnumFfiArgB, nil)

        }
    }
    static func convertArgBorrowed<Result>(
        _ niceArg: NiceArg,
        _ niceThunk: (FfiArg) throws -> Result,
    ) rethrows -> Result {
        switch niceArg {

        case .a:
            return try niceThunk(SignalMySimpleTestEnumFfiArgA)

        case .b:
            return try niceThunk(SignalMySimpleTestEnumFfiArgB)

        }
    }
}

internal enum MyTestEnumArgConverterKeepAlive {
    case unit(())
    case single((IdentityArgConverter<Int32>.KeepAlive?))
    case singleNamed((IdentityArgConverter<Int32>.KeepAlive?))
    case double((IdentityArgConverter<Int32>.KeepAlive?, IdentityArgConverter<Int32>.KeepAlive?))
    case record(
        (
            StringConverter.KeepAlive?, IdentityArgConverter<Int32>.KeepAlive?,
            DerivedArgConverterMyTestPoint.KeepAlive?, DerivedArgConverterMyTestStruct.KeepAlive?
        )
    )
}

internal enum DerivedArgConverterMyTestEnum: NiceArgConverter {
    typealias NiceArg = MyTestEnum
    typealias FfiArg = SignalMyTestEnumFfiArg
    typealias KeepAlive = MyTestEnumArgConverterKeepAlive
    static func convertArg(_ niceArg: NiceArg) -> (FfiArg, KeepAlive?) {
        switch niceArg {

        case .unit:
            return (
                SignalMyTestEnumFfiArg.init(
                    tag: SignalMyTestEnumFfiArgUnit,
                    .init(),
                ),
                nil,
            )

        case .single(
            let _0,
        ):

            let (_0_ffi, _0_keepalive):
                (
                    IdentityArgConverter<Int32>.FfiArg,
                    IdentityArgConverter<Int32>.KeepAlive?,
                ) = IdentityArgConverter<Int32>.convertArg(_0)

            let ffiStructArg = SignalMyTestEnumFfiArgSignalSingle_Body(_0: _0_ffi, )
            let ffiStructKeepAlive: (IdentityArgConverter<Int32>.KeepAlive?, )? =
                (_0_keepalive != nil || false)
                ? (_0_keepalive,)
                : nil

            return (
                SignalMyTestEnumFfiArg.init(
                    tag: SignalMyTestEnumFfiArgSingle,
                    .init(single: ffiStructArg),
                ),
                ffiStructKeepAlive.map { .single($0) },
            )

        case .singleNamed(
            let x,
        ):

            let (x_ffi, x_keepalive):
                (
                    IdentityArgConverter<Int32>.FfiArg,
                    IdentityArgConverter<Int32>.KeepAlive?,
                ) = IdentityArgConverter<Int32>.convertArg(x)

            let ffiStructArg = SignalMyTestEnumFfiArgSignalSingleNamed_Body(x: x_ffi, )
            let ffiStructKeepAlive: (IdentityArgConverter<Int32>.KeepAlive?, )? =
                (x_keepalive != nil || false)
                ? (x_keepalive,)
                : nil

            return (
                SignalMyTestEnumFfiArg.init(
                    tag: SignalMyTestEnumFfiArgSingleNamed,
                    .init(single_named: ffiStructArg),
                ),
                ffiStructKeepAlive.map { .singleNamed($0) },
            )

        case .double(
            let _0,
            let _1,
        ):

            let (_0_ffi, _0_keepalive):
                (
                    IdentityArgConverter<Int32>.FfiArg,
                    IdentityArgConverter<Int32>.KeepAlive?,
                ) = IdentityArgConverter<Int32>.convertArg(_0)
            let (_1_ffi, _1_keepalive):
                (
                    IdentityArgConverter<Int32>.FfiArg,
                    IdentityArgConverter<Int32>.KeepAlive?,
                ) = IdentityArgConverter<Int32>.convertArg(_1)

            let ffiStructArg = SignalMyTestEnumFfiArgSignalDouble_Body(_0: _0_ffi, _1: _1_ffi, )
            let ffiStructKeepAlive:
                (IdentityArgConverter<Int32>.KeepAlive?, IdentityArgConverter<Int32>.KeepAlive?, )? =
                    (_0_keepalive != nil || _1_keepalive != nil || false)
                    ? (_0_keepalive, _1_keepalive,)
                    : nil

            return (
                SignalMyTestEnumFfiArg.init(
                    tag: SignalMyTestEnumFfiArgDouble,
                    .init(double_: ffiStructArg),
                ),
                ffiStructKeepAlive.map { .double($0) },
            )

        case .record(
            personName: let person_name,
            personAge: let person_age,
            let position,
            funStruct: let fun_struct,
        ):

            let (person_name_ffi, person_name_keepalive):
                (
                    StringConverter.FfiArg,
                    StringConverter.KeepAlive?,
                ) = StringConverter.convertArg(person_name)
            let (person_age_ffi, person_age_keepalive):
                (
                    IdentityArgConverter<Int32>.FfiArg,
                    IdentityArgConverter<Int32>.KeepAlive?,
                ) = IdentityArgConverter<Int32>.convertArg(person_age)
            let (position_ffi, position_keepalive):
                (
                    DerivedArgConverterMyTestPoint.FfiArg,
                    DerivedArgConverterMyTestPoint.KeepAlive?,
                ) = DerivedArgConverterMyTestPoint.convertArg(position)
            let (fun_struct_ffi, fun_struct_keepalive):
                (
                    DerivedArgConverterMyTestStruct.FfiArg,
                    DerivedArgConverterMyTestStruct.KeepAlive?,
                ) = DerivedArgConverterMyTestStruct.convertArg(fun_struct)

            let ffiStructArg = SignalMyTestEnumFfiArgSignalRecord_Body(
                person_name: person_name_ffi,
                person_age: person_age_ffi,
                position: position_ffi,
                fun_struct: fun_struct_ffi,
            )
            let ffiStructKeepAlive:
                (
                    StringConverter.KeepAlive?, IdentityArgConverter<Int32>.KeepAlive?,
                    DerivedArgConverterMyTestPoint.KeepAlive?, DerivedArgConverterMyTestStruct.KeepAlive?,
                )? =
                    (person_name_keepalive != nil || person_age_keepalive != nil || position_keepalive != nil
                        || fun_struct_keepalive != nil || false)
                    ? (person_name_keepalive, person_age_keepalive, position_keepalive, fun_struct_keepalive,)
                    : nil

            return (
                SignalMyTestEnumFfiArg.init(
                    tag: SignalMyTestEnumFfiArgRecord,
                    .init(record: ffiStructArg),
                ),
                ffiStructKeepAlive.map { .record($0) },
            )

        }
    }
    static func convertArgBorrowed<Result>(
        _ niceArg: NiceArg,
        _ niceThunk: (FfiArg) throws -> Result,
    ) rethrows -> Result {
        switch niceArg {

        case .unit:
            return try niceThunk(
                SignalMyTestEnumFfiArg.init(
                    tag: SignalMyTestEnumFfiArgUnit,
                    .init(),
                )
            )

        case .single(
            let _0,
        ):

            return try IdentityArgConverter<Int32>.convertArgBorrowed(_0) {
                ffi__0 in

                return try niceThunk(
                    SignalMyTestEnumFfiArg.init(
                        tag: SignalMyTestEnumFfiArgSingle,
                        .init(
                            single:
                                SignalMyTestEnumFfiArgSignalSingle_Body(
                                    _0: ffi__0,
                                )
                        ),
                    )
                )

            }

        case .singleNamed(
            let x,
        ):

            return try IdentityArgConverter<Int32>.convertArgBorrowed(x) {
                ffi_x in

                return try niceThunk(
                    SignalMyTestEnumFfiArg.init(
                        tag: SignalMyTestEnumFfiArgSingleNamed,
                        .init(
                            single_named:
                                SignalMyTestEnumFfiArgSignalSingleNamed_Body(
                                    x: ffi_x,
                                )
                        ),
                    )
                )

            }

        case .double(
            let _0,
            let _1,
        ):

            return try IdentityArgConverter<Int32>.convertArgBorrowed(_0) {
                ffi__0 in
                return try IdentityArgConverter<Int32>.convertArgBorrowed(_1) {
                    ffi__1 in

                    return try niceThunk(
                        SignalMyTestEnumFfiArg.init(
                            tag: SignalMyTestEnumFfiArgDouble,
                            .init(
                                double_:
                                    SignalMyTestEnumFfiArgSignalDouble_Body(
                                        _0: ffi__0,
                                        _1: ffi__1,
                                    )
                            ),
                        )
                    )

                }
            }

        case .record(
            personName: let person_name,
            personAge: let person_age,
            let position,
            funStruct: let fun_struct,
        ):

            return try StringConverter.convertArgBorrowed(person_name) {
                ffi_person_name in
                return try IdentityArgConverter<Int32>.convertArgBorrowed(person_age) {
                    ffi_person_age in
                    return try DerivedArgConverterMyTestPoint.convertArgBorrowed(position) {
                        ffi_position in
                        return try DerivedArgConverterMyTestStruct.convertArgBorrowed(fun_struct) {
                            ffi_fun_struct in

                            return try niceThunk(
                                SignalMyTestEnumFfiArg.init(
                                    tag: SignalMyTestEnumFfiArgRecord,
                                    .init(
                                        record:
                                            SignalMyTestEnumFfiArgSignalRecord_Body(
                                                person_name: ffi_person_name,
                                                person_age: ffi_person_age,
                                                position: ffi_position,
                                                fun_struct: ffi_fun_struct,
                                            )
                                    ),
                                )
                            )

                        }
                    }
                }
            }

        }
    }
}

internal enum DerivedArgConverterMyTestPoint: NiceArgConverter {
    typealias NiceArg = MyTestPoint
    typealias FfiArg = SignalMyTestPointFfiArg

    typealias KeepAlive = (IdentityArgConverter<Int32>.KeepAlive?, IdentityArgConverter<Int32>.KeepAlive?, )
    static func convertArg(_ niceArg: NiceArg) -> (FfiArg, KeepAlive?) {
        let _0 = niceArg._0
        let _1 = niceArg._1

        let (_0_ffi, _0_keepalive):
            (
                IdentityArgConverter<Int32>.FfiArg,
                IdentityArgConverter<Int32>.KeepAlive?,
            ) = IdentityArgConverter<Int32>.convertArg(_0)
        let (_1_ffi, _1_keepalive):
            (
                IdentityArgConverter<Int32>.FfiArg,
                IdentityArgConverter<Int32>.KeepAlive?,
            ) = IdentityArgConverter<Int32>.convertArg(_1)

        let ffiStructArg = FfiArg(_0: _0_ffi, _1: _1_ffi, )
        let ffiStructKeepAlive: (IdentityArgConverter<Int32>.KeepAlive?, IdentityArgConverter<Int32>.KeepAlive?, )? =
            (_0_keepalive != nil || _1_keepalive != nil || false)
            ? (_0_keepalive, _1_keepalive,)
            : nil

        return (ffiStructArg, ffiStructKeepAlive)
    }
    static func convertArgBorrowed<Result>(
        _ niceArg: NiceArg,
        _ niceThunk: (FfiArg) throws -> Result,
    ) rethrows -> Result {
        let _0 = niceArg._0
        let _1 = niceArg._1

        return try IdentityArgConverter<Int32>.convertArgBorrowed(_0) {
            ffi__0 in
            return try IdentityArgConverter<Int32>.convertArgBorrowed(_1) {
                ffi__1 in

                return try niceThunk(
                    FfiArg(
                        _0: ffi__0,
                        _1: ffi__1,
                    )
                )

            }
        }

    }
}

internal enum DerivedArgConverterMyTestStruct: NiceArgConverter {
    typealias NiceArg = MyTestStruct
    typealias FfiArg = SignalMyTestStructFfiArg

    typealias KeepAlive = (IdentityArgConverter<Int32>.KeepAlive?, StringConverter.KeepAlive?, )
    static func convertArg(_ niceArg: NiceArg) -> (FfiArg, KeepAlive?) {
        let my_numeric_field = niceArg.myNumericField
        let my_string_field = niceArg.myStringField

        let (my_numeric_field_ffi, my_numeric_field_keepalive):
            (
                IdentityArgConverter<Int32>.FfiArg,
                IdentityArgConverter<Int32>.KeepAlive?,
            ) = IdentityArgConverter<Int32>.convertArg(my_numeric_field)
        let (my_string_field_ffi, my_string_field_keepalive):
            (
                StringConverter.FfiArg,
                StringConverter.KeepAlive?,
            ) = StringConverter.convertArg(my_string_field)

        let ffiStructArg = FfiArg(my_numeric_field: my_numeric_field_ffi, my_string_field: my_string_field_ffi, )
        let ffiStructKeepAlive: (IdentityArgConverter<Int32>.KeepAlive?, StringConverter.KeepAlive?, )? =
            (my_numeric_field_keepalive != nil || my_string_field_keepalive != nil || false)
            ? (my_numeric_field_keepalive, my_string_field_keepalive,)
            : nil

        return (ffiStructArg, ffiStructKeepAlive)
    }
    static func convertArgBorrowed<Result>(
        _ niceArg: NiceArg,
        _ niceThunk: (FfiArg) throws -> Result,
    ) rethrows -> Result {
        let my_numeric_field = niceArg.myNumericField
        let my_string_field = niceArg.myStringField

        return try IdentityArgConverter<Int32>.convertArgBorrowed(my_numeric_field) {
            ffi_my_numeric_field in
            return try StringConverter.convertArgBorrowed(my_string_field) {
                ffi_my_string_field in

                return try niceThunk(
                    FfiArg(
                        my_numeric_field: ffi_my_numeric_field,
                        my_string_field: ffi_my_string_field,
                    )
                )

            }
        }

    }
}

internal enum NativeTestingNice {
    internal static func TESTING_AnswerChallengeTests() throws -> [GrpcTestCase<AnswerChallengeArgs, Bool>] {
        var rawOutput = GrpcTestCaseVecConverter<
            DerivedReturnConverterAnswerChallengeArgs, IdentityResultConverter<Bool>
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_answer_challenge_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<DerivedReturnConverterAnswerChallengeArgs, IdentityResultConverter<Bool>>
            .convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_AuthGetPreKeysTests() throws -> [GrpcTestCase<AuthGetPreKeysArgs, GetPreKeysOut>] {
        var rawOutput = GrpcTestCaseVecConverter<
            DerivedReturnConverterAuthGetPreKeysArgs, DerivedReturnConverterGetPreKeysOut
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_auth_get_pre_keys_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            DerivedReturnConverterAuthGetPreKeysArgs, DerivedReturnConverterGetPreKeysOut
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_BackupDeleteAllTests() throws -> [GrpcTestCase<Void, SimpleBackupTestOut>] {
        var rawOutput = GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterSimpleBackupTestOut>
            .emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_backup_delete_all_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterSimpleBackupTestOut>.convertReturn(
            consuming: rawOutput
        )

    }
    internal static func TESTING_BackupListMediaTests() throws -> [GrpcTestCase<ListMediaArgs, ListMediaOut>] {
        var rawOutput = GrpcTestCaseVecConverter<
            DerivedReturnConverterListMediaArgs, DerivedReturnConverterListMediaOut
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_backup_list_media_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<DerivedReturnConverterListMediaArgs, DerivedReturnConverterListMediaOut>
            .convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_BackupRefreshTests() throws -> [GrpcTestCase<Void, SimpleBackupTestOut>] {
        var rawOutput = GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterSimpleBackupTestOut>
            .emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_backup_refresh_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterSimpleBackupTestOut>.convertReturn(
            consuming: rawOutput
        )

    }
    internal static func TESTING_BackupSetPublicKeyTests() throws -> [GrpcTestCase<Void, SimpleBackupTestOut>] {
        var rawOutput = GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterSimpleBackupTestOut>
            .emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_backup_set_public_key_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterSimpleBackupTestOut>.convertReturn(
            consuming: rawOutput
        )

    }
    internal static func TESTING_ChangeDevicePasswordTests() throws -> [GrpcTestCase<String, Void>] {
        var rawOutput = GrpcTestCaseVecConverter<StringConverter, VoidConverter>.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_change_device_password_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<StringConverter, VoidConverter>.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_CheckIdentityKeysTests() throws -> [GrpcTestCase<
        [BridgeCheckIdentityKeysInput], [CheckIdentityKeysOut]
    >] {
        var rawOutput = GrpcTestCaseVecConverter<
            ArrayReturnConverter<
                DerivedReturnConverterBridgeCheckIdentityKeysInput,
                SignalOwnedBufferOfMaxAlignedBridgeCheckIdentityKeysInputFfiResult
            >,
            ArrayReturnConverter<
                DerivedReturnConverterCheckIdentityKeysOut, SignalOwnedBufferOfMaxAlignedCheckIdentityKeysOutFfiResult
            >
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_check_identity_keys_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            ArrayReturnConverter<
                DerivedReturnConverterBridgeCheckIdentityKeysInput,
                SignalOwnedBufferOfMaxAlignedBridgeCheckIdentityKeysInputFfiResult
            >,
            ArrayReturnConverter<
                DerivedReturnConverterCheckIdentityKeysOut, SignalOwnedBufferOfMaxAlignedCheckIdentityKeysOutFfiResult
            >
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_CheckSvrCredentialsTests() throws -> [GrpcTestCase<
        CheckSvrCredentialsArgs, [(String, AuthCheckResult)]
    >] {
        var rawOutput = GrpcTestCaseVecConverter<
            DerivedReturnConverterCheckSvrCredentialsArgs,
            ArrayReturnConverter<
                PairOfResultConverter<
                    StringConverter, DerivedReturnConverterAuthCheckResult,
                    SignalPairOfCStringPtrAuthCheckResultFfiResult
                >, SignalOwnedBufferOfMaxAlignedPairOfCStringPtrAuthCheckResultFfiResult
            >
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_check_svr_credentials_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            DerivedReturnConverterCheckSvrCredentialsArgs,
            ArrayReturnConverter<
                PairOfResultConverter<
                    StringConverter, DerivedReturnConverterAuthCheckResult,
                    SignalPairOfCStringPtrAuthCheckResultFfiResult
                >, SignalOwnedBufferOfMaxAlignedPairOfCStringPtrAuthCheckResultFfiResult
            >
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_ClearPushTokenTests() throws -> [GrpcTestCase<Void, Void>] {
        var rawOutput = GrpcTestCaseVecConverter<VoidConverter, VoidConverter>.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_clear_push_token_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<VoidConverter, VoidConverter>.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_ClearRegistrationLockTests() throws -> [GrpcTestCase<Void, Void>] {
        var rawOutput = GrpcTestCaseVecConverter<VoidConverter, VoidConverter>.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_clear_registration_lock_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<VoidConverter, VoidConverter>.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_ConfirmTotpKeyTests() throws -> [GrpcTestCase<ConfirmTotpKeyArgs, ConfirmTotpKeyOut>] {
        var rawOutput = GrpcTestCaseVecConverter<
            DerivedReturnConverterConfirmTotpKeyArgs, DerivedReturnConverterConfirmTotpKeyOut
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_confirm_totp_key_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            DerivedReturnConverterConfirmTotpKeyArgs, DerivedReturnConverterConfirmTotpKeyOut
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_ConfirmUsernameTests() throws -> [GrpcTestCase<
        ConfirmUsernameArgs, ConfirmUsernameOut
    >] {
        var rawOutput = GrpcTestCaseVecConverter<
            DerivedReturnConverterConfirmUsernameArgs, DerivedReturnConverterConfirmUsernameOut
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_confirm_username_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            DerivedReturnConverterConfirmUsernameArgs, DerivedReturnConverterConfirmUsernameOut
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_ConvertOptionalUuid(
        present: Bool,
    ) throws -> UUID? {
        try IdentityArgConverter<Bool>.convertArgBorrowed(present) { presentFfi in
            var rawOutput = OptionalReturnConverter<UuidNiceConverter, SignalOptionalOfUuid>.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_convert_optional_uuid(
                    &rawOutput,
                    presentFfi,
                )
            )
            return try OptionalReturnConverter<UuidNiceConverter, SignalOptionalOfUuid>.convertReturn(
                consuming: rawOutput
            )
        }

    }
    internal static func TESTING_CopyBackupMediaTests() throws -> [GrpcTestCase<
        [BridgeCopyBackupMediaItem], [CopyBackupMediaOut]
    >] {
        var rawOutput = GrpcTestCaseVecConverter<
            ArrayReturnConverter<
                DerivedReturnConverterBridgeCopyBackupMediaItem,
                SignalOwnedBufferOfMaxAlignedBridgeCopyBackupMediaItemFfiResult
            >,
            ArrayReturnConverter<
                DerivedReturnConverterCopyBackupMediaOut, SignalOwnedBufferOfMaxAlignedCopyBackupMediaOutFfiResult
            >
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_copy_backup_media_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            ArrayReturnConverter<
                DerivedReturnConverterBridgeCopyBackupMediaItem,
                SignalOwnedBufferOfMaxAlignedBridgeCopyBackupMediaItemFfiResult
            >,
            ArrayReturnConverter<
                DerivedReturnConverterCopyBackupMediaOut, SignalOwnedBufferOfMaxAlignedCopyBackupMediaOutFfiResult
            >
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_CreateDonationPermitsTests() throws -> [GrpcTestCase<
        CreateDonationPermitsArgs, CreateDonationPermitsOut
    >] {
        var rawOutput = GrpcTestCaseVecConverter<
            DerivedReturnConverterCreateDonationPermitsArgs, DerivedReturnConverterCreateDonationPermitsOut
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_create_donation_permits_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            DerivedReturnConverterCreateDonationPermitsArgs, DerivedReturnConverterCreateDonationPermitsOut
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_CreateLoginReceiptCredentialTests() throws -> [GrpcTestCase<
        CreateLoginReceiptCredentialArgs, CreateLoginReceiptCredentialOut
    >] {
        var rawOutput = GrpcTestCaseVecConverter<
            DerivedReturnConverterCreateLoginReceiptCredentialArgs,
            DerivedReturnConverterCreateLoginReceiptCredentialOut
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_create_login_receipt_credential_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            DerivedReturnConverterCreateLoginReceiptCredentialArgs,
            DerivedReturnConverterCreateLoginReceiptCredentialOut
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_CreateStripeBoostTests() throws -> [GrpcTestCase<
        CreateStripeBoostArgs, CreateStripeBoostOut
    >] {
        var rawOutput = GrpcTestCaseVecConverter<
            DerivedReturnConverterCreateStripeBoostArgs, DerivedReturnConverterCreateStripeBoostOut
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_create_stripe_boost_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            DerivedReturnConverterCreateStripeBoostArgs, DerivedReturnConverterCreateStripeBoostOut
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_DeleteAccountTests() throws -> [GrpcTestCase<Void, Void>] {
        var rawOutput = GrpcTestCaseVecConverter<VoidConverter, VoidConverter>.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_delete_account_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<VoidConverter, VoidConverter>.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_DeleteAvatarTests() throws -> [GrpcTestCase<AvatarUploadCredentialPresentation, Bool>]
    {
        var rawOutput = GrpcTestCaseVecConverter<
            ByteArrayConverter<AvatarUploadCredentialPresentation>, IdentityResultConverter<Bool>
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_delete_avatar_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            ByteArrayConverter<AvatarUploadCredentialPresentation>, IdentityResultConverter<Bool>
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_DeleteBackupMediaTests() throws -> [GrpcTestCase<
        [BridgeDeleteBackupMediaItem], [DeleteBackupMediaOut]
    >] {
        var rawOutput = GrpcTestCaseVecConverter<
            ArrayReturnConverter<
                DerivedReturnConverterBridgeDeleteBackupMediaItem,
                SignalOwnedBufferOfMaxAlignedBridgeDeleteBackupMediaItemFfiResult
            >,
            ArrayReturnConverter<
                DerivedReturnConverterDeleteBackupMediaOut, SignalOwnedBufferOfMaxAlignedDeleteBackupMediaOutFfiResult
            >
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_delete_backup_media_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            ArrayReturnConverter<
                DerivedReturnConverterBridgeDeleteBackupMediaItem,
                SignalOwnedBufferOfMaxAlignedBridgeDeleteBackupMediaItemFfiResult
            >,
            ArrayReturnConverter<
                DerivedReturnConverterDeleteBackupMediaOut, SignalOwnedBufferOfMaxAlignedDeleteBackupMediaOutFfiResult
            >
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_DeleteUsernameHashTests() throws -> [GrpcTestCase<Void, Void>] {
        var rawOutput = GrpcTestCaseVecConverter<VoidConverter, VoidConverter>.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_delete_username_hash_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<VoidConverter, VoidConverter>.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_DeleteUsernameLinkTests() throws -> [GrpcTestCase<Void, Void>] {
        var rawOutput = GrpcTestCaseVecConverter<VoidConverter, VoidConverter>.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_delete_username_link_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<VoidConverter, VoidConverter>.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_ExtendAvatarTtlTests() throws -> [GrpcTestCase<
        AvatarUploadCredentialPresentation, ExtendAvatarTtlOut
    >] {
        var rawOutput = GrpcTestCaseVecConverter<
            ByteArrayConverter<AvatarUploadCredentialPresentation>, DerivedReturnConverterExtendAvatarTtlOut
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_extend_avatar_ttl_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            ByteArrayConverter<AvatarUploadCredentialPresentation>, DerivedReturnConverterExtendAvatarTtlOut
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_FakeChatRemoteEnd_ReceiveIncomingGrpcRequest(
        asyncContext: TokioAsyncContext,
        chat: FakeChatRemote,
    ) async throws -> (ChatRequest.InternalRequest, UInt64)? {
        let rawOutput:
            OptionalReturnConverter<
                PairOfResultConverter<
                    BridgeHandleConverter<SignalMutPointerHttpRequest, ChatRequest.InternalRequest>,
                    IdentityResultConverter<UInt64>, SignalPairOfMutPointerHttpRequestu64
                >, SignalOptionalOfPairOfMutPointerHttpRequestu64
            >.FfiReturn =
                try await asyncContext.invokeAsyncFunction {
                    promiseFfi,
                    asyncContextFfi in
                    BridgeHandleRefConverter<SignalMutPointerFakeChatRemoteEnd, FakeChatRemote>.convertArgBorrowed(chat)
                    { chatFfi in
                        SignalFfi.signal_testing_fake_chat_remote_end_receive_incoming_grpc_request(
                            promiseFfi,
                            asyncContextFfi.const(),
                            chatFfi,
                        )
                    }
                }
        return try OptionalReturnConverter<
            PairOfResultConverter<
                BridgeHandleConverter<SignalMutPointerHttpRequest, ChatRequest.InternalRequest>,
                IdentityResultConverter<UInt64>, SignalPairOfMutPointerHttpRequestu64
            >, SignalOptionalOfPairOfMutPointerHttpRequestu64
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_FakeChatRemoteEnd_ReceiveIncomingRequest(
        asyncContext: TokioAsyncContext,
        chat: FakeChatRemote,
    ) async throws -> (ChatRequest.InternalRequest, UInt64)? {
        let rawOutput:
            OptionalReturnConverter<
                PairOfResultConverter<
                    BridgeHandleConverter<SignalMutPointerHttpRequest, ChatRequest.InternalRequest>,
                    IdentityResultConverter<UInt64>, SignalPairOfMutPointerHttpRequestu64
                >, SignalOptionalOfPairOfMutPointerHttpRequestu64
            >.FfiReturn =
                try await asyncContext.invokeAsyncFunction {
                    promiseFfi,
                    asyncContextFfi in
                    BridgeHandleRefConverter<SignalMutPointerFakeChatRemoteEnd, FakeChatRemote>.convertArgBorrowed(chat)
                    { chatFfi in
                        SignalFfi.signal_testing_fake_chat_remote_end_receive_incoming_request(
                            promiseFfi,
                            asyncContextFfi.const(),
                            chatFfi,
                        )
                    }
                }
        return try OptionalReturnConverter<
            PairOfResultConverter<
                BridgeHandleConverter<SignalMutPointerHttpRequest, ChatRequest.InternalRequest>,
                IdentityResultConverter<UInt64>, SignalPairOfMutPointerHttpRequestu64
            >, SignalOptionalOfPairOfMutPointerHttpRequestu64
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_FinishMfaVerificationTests() throws -> [GrpcTestCase<
        BridgeMfaVerificationCredential, FinishMfaVerificationOut
    >] {
        var rawOutput = GrpcTestCaseVecConverter<
            DerivedReturnConverterBridgeMfaVerificationCredential, DerivedReturnConverterFinishMfaVerificationOut
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_finish_mfa_verification_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            DerivedReturnConverterBridgeMfaVerificationCredential, DerivedReturnConverterFinishMfaVerificationOut
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_FinishWebAuthnRegistrationTests() throws -> [GrpcTestCase<
        FinishWebAuthnRegistrationArgs, FinishWebAuthnRegistrationOut
    >] {
        var rawOutput = GrpcTestCaseVecConverter<
            DerivedReturnConverterFinishWebAuthnRegistrationArgs, DerivedReturnConverterFinishWebAuthnRegistrationOut
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_finish_web_authn_registration_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            DerivedReturnConverterFinishWebAuthnRegistrationArgs, DerivedReturnConverterFinishWebAuthnRegistrationOut
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_GenerateTotpKeyTests() throws -> [GrpcTestCase<Void, GenerateTotpKeyOut>] {
        var rawOutput = GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterGenerateTotpKeyOut>
            .emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_generate_totp_key_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterGenerateTotpKeyOut>.convertReturn(
            consuming: rawOutput
        )

    }
    internal static func TESTING_GetAccountDataReportTests() throws -> [GrpcTestCase<Void, GetAccountDataReportOut>] {
        var rawOutput = GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterGetAccountDataReportOut>
            .emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_get_account_data_report_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterGetAccountDataReportOut>.convertReturn(
            consuming: rawOutput
        )

    }
    internal static func TESTING_GetAccountIdentityTests() throws -> [GrpcTestCase<Void, GetAccountIdentityOut>] {
        var rawOutput = GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterGetAccountIdentityOut>
            .emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_get_account_identity_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterGetAccountIdentityOut>.convertReturn(
            consuming: rawOutput
        )

    }
    internal static func TESTING_GetAvatarCredentialTests() throws -> [GrpcTestCase<
        GetAvatarCredentialArgs, AvatarUploadCredential?
    >] {
        var rawOutput = GrpcTestCaseVecConverter<
            DerivedReturnConverterGetAvatarCredentialArgs,
            OptionalReturnConverter<ByteArrayConverter<AvatarUploadCredential>, SignalOptionalOfOwnedBuffer>
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_get_avatar_credential_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            DerivedReturnConverterGetAvatarCredentialArgs,
            OptionalReturnConverter<ByteArrayConverter<AvatarUploadCredential>, SignalOptionalOfOwnedBuffer>
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_GetAvatarUploadFormLegacyTests() throws -> [GrpcTestCase<
        GetAvatarUploadFormLegacyArgs, S3UploadForm
    >] {
        var rawOutput = GrpcTestCaseVecConverter<
            DerivedReturnConverterGetAvatarUploadFormLegacyArgs, DerivedReturnConverterS3UploadFormInternal
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_get_avatar_upload_form_legacy_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            DerivedReturnConverterGetAvatarUploadFormLegacyArgs, DerivedReturnConverterS3UploadFormInternal
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_GetAvatarUploadFormTests() throws -> [GrpcTestCase<
        GetAvatarUploadFormArgs, GetAvatarUploadFormOut
    >] {
        var rawOutput = GrpcTestCaseVecConverter<
            DerivedReturnConverterGetAvatarUploadFormArgs, DerivedReturnConverterGetAvatarUploadFormOut
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_get_avatar_upload_form_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            DerivedReturnConverterGetAvatarUploadFormArgs, DerivedReturnConverterGetAvatarUploadFormOut
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_GetBackupCdnCredentialsTests() throws -> [GrpcTestCase<Int32, GetCdnCredentialsOut>] {
        var rawOutput = GrpcTestCaseVecConverter<
            IdentityResultConverter<Int32>, DerivedReturnConverterGetCdnCredentialsOut
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_get_backup_cdn_credentials_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<IdentityResultConverter<Int32>, DerivedReturnConverterGetCdnCredentialsOut>
            .convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_GetBackupSvrBCredentialsTests() throws -> [GrpcTestCase<Void, GetSvrBCredentialsOut>] {
        var rawOutput = GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterGetSvrBCredentialsOut>
            .emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_get_backup_svr_b_credentials_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterGetSvrBCredentialsOut>.convertReturn(
            consuming: rawOutput
        )

    }
    internal static func TESTING_GetBadgesTests() throws -> [GrpcTestCase<Data?, TaggedBadges?>] {
        var rawOutput = GrpcTestCaseVecConverter<
            OptionalReturnConverter<DataConverter, SignalOptionalOfOwnedBuffer>,
            OptionalReturnConverter<DerivedReturnConverterTaggedBadges, SignalOptionalOfTaggedBadgesFfiResult>
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_get_badges_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            OptionalReturnConverter<DataConverter, SignalOptionalOfOwnedBuffer>,
            OptionalReturnConverter<DerivedReturnConverterTaggedBadges, SignalOptionalOfTaggedBadgesFfiResult>
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_GetCapabilitiesTests() throws -> [GrpcTestCase<Void, GetCapabilitiesOut>] {
        var rawOutput = GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterGetCapabilitiesOut>
            .emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_get_capabilities_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterGetCapabilitiesOut>.convertReturn(
            consuming: rawOutput
        )

    }
    internal static func TESTING_GetCurrencyConversionsTests() throws -> [GrpcTestCase<
        Void, CurrencyConversionsInternal
    >] {
        var rawOutput = GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterCurrencyConversionsInternal>
            .emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_get_currency_conversions_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterCurrencyConversionsInternal>
            .convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_GetDevicesTests() throws -> [GrpcTestCase<Void, GetDevicesOut>] {
        var rawOutput = GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterGetDevicesOut>.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_get_devices_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterGetDevicesOut>.convertReturn(
            consuming: rawOutput
        )

    }
    internal static func TESTING_GetEntitlementsTests() throws -> [GrpcTestCase<Void, GetEntitlementsOut>] {
        var rawOutput = GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterGetEntitlementsOut>
            .emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_get_entitlements_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterGetEntitlementsOut>.convertReturn(
            consuming: rawOutput
        )

    }
    internal static func TESTING_GetMediaBackupInfoTests() throws -> [GrpcTestCase<Void, GetMediaBackupInfoOut>] {
        var rawOutput = GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterGetMediaBackupInfoOut>
            .emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_get_media_backup_info_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterGetMediaBackupInfoOut>.convertReturn(
            consuming: rawOutput
        )

    }
    internal static func TESTING_GetMessageBackupInfoTests() throws -> [GrpcTestCase<Void, GetMessageBackupInfoOut>] {
        var rawOutput = GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterGetMessageBackupInfoOut>
            .emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_get_message_backup_info_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterGetMessageBackupInfoOut>.convertReturn(
            consuming: rawOutput
        )

    }
    internal static func TESTING_GetPreKeyCountTests() throws -> [GrpcTestCase<Void, BridgePreKeyCounts>] {
        var rawOutput = GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterBridgePreKeyCounts>
            .emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_get_pre_key_count_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterBridgePreKeyCounts>.convertReturn(
            consuming: rawOutput
        )

    }
    internal static func TESTING_GetProductConfigurationTests() throws -> [GrpcTestCase<
        Void, PurchaseProductConfiguration
    >] {
        var rawOutput = GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterPurchaseProductConfiguration>
            .emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_get_product_configuration_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterPurchaseProductConfiguration>
            .convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_GetProfileKeyCredentialTests() throws -> [GrpcTestCase<
        GetProfileKeyCredentialArgs, GetProfileKeyCredentialOut
    >] {
        var rawOutput = GrpcTestCaseVecConverter<
            DerivedReturnConverterGetProfileKeyCredentialArgs, DerivedReturnConverterGetProfileKeyCredentialOut
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_get_profile_key_credential_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            DerivedReturnConverterGetProfileKeyCredentialArgs, DerivedReturnConverterGetProfileKeyCredentialOut
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_GetProfileTests() throws -> [GrpcTestCase<GetProfileArgs, GetProfileOut>] {
        var rawOutput = GrpcTestCaseVecConverter<
            DerivedReturnConverterGetProfileArgs, DerivedReturnConverterGetProfileOut
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_get_profile_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<DerivedReturnConverterGetProfileArgs, DerivedReturnConverterGetProfileOut>
            .convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_GetProvisioningPublicKeyTests() throws -> [GrpcTestCase<
        (Data, Data), GetProvisioningPublicKeyOut
    >] {
        var rawOutput = GrpcTestCaseVecConverter<
            PairOfResultConverter<
                FixedByteArrayConverter<FixedByteArrayHelper16>, FixedByteArrayConverter<FixedByteArrayHelper32>,
                SignalPairOfc_uchar16c_uchar32
            >, DerivedReturnConverterGetProvisioningPublicKeyOut
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_get_provisioning_public_key_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            PairOfResultConverter<
                FixedByteArrayConverter<FixedByteArrayHelper16>, FixedByteArrayConverter<FixedByteArrayHelper32>,
                SignalPairOfc_uchar16c_uchar32
            >, DerivedReturnConverterGetProvisioningPublicKeyOut
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_GetSenderCertificatesTests() throws -> [GrpcTestCase<
        GetSenderCertificatesArgs, GetSenderCertificatesOut
    >] {
        var rawOutput = GrpcTestCaseVecConverter<
            DerivedReturnConverterGetSenderCertificatesArgs, DerivedReturnConverterGetSenderCertificatesOut
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_get_sender_certificates_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            DerivedReturnConverterGetSenderCertificatesArgs, DerivedReturnConverterGetSenderCertificatesOut
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_GetStickerUploadFormTests() throws -> [GrpcTestCase<Int32, GetStickerUploadFormsOut>] {
        var rawOutput = GrpcTestCaseVecConverter<
            IdentityResultConverter<Int32>, DerivedReturnConverterGetStickerUploadFormsOut
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_get_sticker_upload_form_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            IdentityResultConverter<Int32>, DerivedReturnConverterGetStickerUploadFormsOut
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_GetSubscriptionReceiptCredentialTests() throws -> [GrpcTestCase<
        GetSubscriptionReceiptCredentialArgs, GetSubscriptionReceiptCredentialOut
    >] {
        var rawOutput = GrpcTestCaseVecConverter<
            DerivedReturnConverterGetSubscriptionReceiptCredentialArgs,
            DerivedReturnConverterGetSubscriptionReceiptCredentialOut
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_get_subscription_receipt_credential_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            DerivedReturnConverterGetSubscriptionReceiptCredentialArgs,
            DerivedReturnConverterGetSubscriptionReceiptCredentialOut
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_ListMfaKeysTests() throws -> [GrpcTestCase<ListMfaKeysArgs, ListMfaKeysOut>] {
        var rawOutput = GrpcTestCaseVecConverter<
            DerivedReturnConverterListMfaKeysArgs, DerivedReturnConverterListMfaKeysOut
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_list_mfa_keys_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<DerivedReturnConverterListMfaKeysArgs, DerivedReturnConverterListMfaKeysOut>
            .convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_LookUpUsernameLinkTests() throws -> [GrpcTestCase<
        LookUpUsernameLinkArgs, LookUpUsernameLinkOut
    >] {
        var rawOutput = GrpcTestCaseVecConverter<
            DerivedReturnConverterLookUpUsernameLinkArgs, DerivedReturnConverterLookUpUsernameLinkOut
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_look_up_username_link_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            DerivedReturnConverterLookUpUsernameLinkArgs, DerivedReturnConverterLookUpUsernameLinkOut
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_MyNiceTypeEnum_identity(
        x: MyNiceTypeEnum,
    ) throws -> MyNiceTypeEnum {
        try DerivedArgConverterMyNiceTypeEnumNot.convertArgBorrowed(x) { xFfi in
            var rawOutput = DerivedReturnConverterMyNiceTypeEnumNot.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_my_nice_type_enum_identity(
                    &rawOutput,
                    xFfi,
                )
            )
            return try DerivedReturnConverterMyNiceTypeEnumNot.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_MyNiceTypeEnum_to_string(
        x: MyNiceTypeEnum,
    ) throws -> String {
        try DerivedArgConverterMyNiceTypeEnumNot.convertArgBorrowed(x) { xFfi in
            var rawOutput = StringConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_my_nice_type_enum_to_string(
                    &rawOutput,
                    xFfi,
                )
            )
            return try StringConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_MyNiceTypeSimpleEnum_identity(
        x: MyNiceTypeSimpleEnum,
    ) throws -> MyNiceTypeSimpleEnum {
        try DerivedArgConverterMyNiceTypeSimpleEnumNot.convertArgBorrowed(x) { xFfi in
            var rawOutput = DerivedReturnConverterMyNiceTypeSimpleEnumNot.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_my_nice_type_simple_enum_identity(
                    &rawOutput,
                    xFfi,
                )
            )
            return try DerivedReturnConverterMyNiceTypeSimpleEnumNot.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_MyNiceTypeSimpleEnum_to_string(
        x: MyNiceTypeSimpleEnum,
    ) throws -> String {
        try DerivedArgConverterMyNiceTypeSimpleEnumNot.convertArgBorrowed(x) { xFfi in
            var rawOutput = StringConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_my_nice_type_simple_enum_to_string(
                    &rawOutput,
                    xFfi,
                )
            )
            return try StringConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_MyNiceTypeStruct_identity(
        x: MyNiceTypeStruct,
    ) throws -> MyNiceTypeStruct {
        try DerivedArgConverterMyNiceTypeStructNot.convertArgBorrowed(x) { xFfi in
            var rawOutput = DerivedReturnConverterMyNiceTypeStructNot.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_my_nice_type_struct_identity(
                    &rawOutput,
                    xFfi,
                )
            )
            return try DerivedReturnConverterMyNiceTypeStructNot.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_MyNiceTypeStruct_to_string(
        x: MyNiceTypeStruct,
    ) throws -> String {
        try DerivedArgConverterMyNiceTypeStructNot.convertArgBorrowed(x) { xFfi in
            var rawOutput = StringConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_my_nice_type_struct_to_string(
                    &rawOutput,
                    xFfi,
                )
            )
            return try StringConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_MyRemoteDeriveEnum_identity(
        x: MyRemoteDeriveEnum,
    ) throws -> MyRemoteDeriveEnum {
        try DerivedArgConverterMyRemoteDeriveEnum.convertArgBorrowed(x) { xFfi in
            var rawOutput = DerivedReturnConverterMyRemoteDeriveEnum.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_my_remote_derive_enum_identity(
                    &rawOutput,
                    xFfi,
                )
            )
            return try DerivedReturnConverterMyRemoteDeriveEnum.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_MyRemoteDeriveStruct_identity(
        x: MyRemoteDeriveStruct,
    ) throws -> MyRemoteDeriveStruct {
        try DerivedArgConverterMyRemoteDeriveStruct.convertArgBorrowed(x) { xFfi in
            var rawOutput = DerivedReturnConverterMyRemoteDeriveStruct.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_my_remote_derive_struct_identity(
                    &rawOutput,
                    xFfi,
                )
            )
            return try DerivedReturnConverterMyRemoteDeriveStruct.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_MySimpleTestEnum_BridgeVec_identity(
        x: [MySimpleTestEnum],
    ) throws -> [MySimpleTestEnum] {
        try ArrayArgConverter<DerivedArgConverterMySimpleTestEnum, SignalBorrowedSliceOfMySimpleTestEnumFfiArg>
            .convertArgBorrowed(x) { xFfi in
                var rawOutput = ArrayReturnConverter<
                    DerivedReturnConverterMySimpleTestEnum, SignalOwnedBufferOfMaxAlignedMySimpleTestEnumFfiResult
                >.emptyFfiReturn()
                try checkError(
                    SignalFfi.signal_testing_my_simple_test_enum_bridge_vec_identity(
                        &rawOutput,
                        xFfi,
                    )
                )
                return try ArrayReturnConverter<
                    DerivedReturnConverterMySimpleTestEnum, SignalOwnedBufferOfMaxAlignedMySimpleTestEnumFfiResult
                >.convertReturn(consuming: rawOutput)
            }

    }
    internal static func TESTING_MySimpleTestEnum_BridgeVec_to_string(
        x: [MySimpleTestEnum],
    ) throws -> String {
        try ArrayArgConverter<DerivedArgConverterMySimpleTestEnum, SignalBorrowedSliceOfMySimpleTestEnumFfiArg>
            .convertArgBorrowed(x) { xFfi in
                var rawOutput = StringConverter.emptyFfiReturn()
                try checkError(
                    SignalFfi.signal_testing_my_simple_test_enum_bridge_vec_to_string(
                        &rawOutput,
                        xFfi,
                    )
                )
                return try StringConverter.convertReturn(consuming: rawOutput)
            }

    }
    internal static func TESTING_MySimpleTestEnum_identity(
        x: MySimpleTestEnum,
    ) throws -> MySimpleTestEnum {
        try DerivedArgConverterMySimpleTestEnum.convertArgBorrowed(x) { xFfi in
            var rawOutput = DerivedReturnConverterMySimpleTestEnum.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_my_simple_test_enum_identity(
                    &rawOutput,
                    xFfi,
                )
            )
            return try DerivedReturnConverterMySimpleTestEnum.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_MySimpleTestEnum_to_string(
        x: MySimpleTestEnum,
    ) throws -> String {
        try DerivedArgConverterMySimpleTestEnum.convertArgBorrowed(x) { xFfi in
            var rawOutput = StringConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_my_simple_test_enum_to_string(
                    &rawOutput,
                    xFfi,
                )
            )
            return try StringConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_MyTestEnum_identity(
        x: MyTestEnum,
    ) throws -> MyTestEnum {
        try DerivedArgConverterMyTestEnum.convertArgBorrowed(x) { xFfi in
            var rawOutput = DerivedReturnConverterMyTestEnum.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_my_test_enum_identity(
                    &rawOutput,
                    xFfi,
                )
            )
            return try DerivedReturnConverterMyTestEnum.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_MyTestEnum_to_string(
        x: MyTestEnum,
    ) throws -> String {
        try DerivedArgConverterMyTestEnum.convertArgBorrowed(x) { xFfi in
            var rawOutput = StringConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_my_test_enum_to_string(
                    &rawOutput,
                    xFfi,
                )
            )
            return try StringConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_MyTestPoint_identity(
        x: MyTestPoint,
    ) throws -> MyTestPoint {
        try DerivedArgConverterMyTestPoint.convertArgBorrowed(x) { xFfi in
            var rawOutput = DerivedReturnConverterMyTestPoint.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_my_test_point_identity(
                    &rawOutput,
                    xFfi,
                )
            )
            return try DerivedReturnConverterMyTestPoint.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_MyTestPoint_to_string(
        x: MyTestPoint,
    ) throws -> String {
        try DerivedArgConverterMyTestPoint.convertArgBorrowed(x) { xFfi in
            var rawOutput = StringConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_my_test_point_to_string(
                    &rawOutput,
                    xFfi,
                )
            )
            return try StringConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_MyTestStruct_identity(
        x: MyTestStruct,
    ) throws -> MyTestStruct {
        try DerivedArgConverterMyTestStruct.convertArgBorrowed(x) { xFfi in
            var rawOutput = DerivedReturnConverterMyTestStruct.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_my_test_struct_identity(
                    &rawOutput,
                    xFfi,
                )
            )
            return try DerivedReturnConverterMyTestStruct.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_MyTestStruct_to_string(
        x: MyTestStruct,
    ) throws -> String {
        try DerivedArgConverterMyTestStruct.convertArgBorrowed(x) { xFfi in
            var rawOutput = StringConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_my_test_struct_to_string(
                    &rawOutput,
                    xFfi,
                )
            )
            return try StringConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_ProfileFieldMaxLengths() throws -> [(ProfileFieldWithMaxLength, Int32)] {
        var rawOutput = ArrayReturnConverter<
            PairOfResultConverter<
                DerivedReturnConverterProfileFieldWithMaxLength, IdentityResultConverter<Int32>,
                SignalPairOfProfileFieldWithMaxLengthFfiResulti32
            >, SignalOwnedBufferOfMaxAlignedPairOfProfileFieldWithMaxLengthFfiResulti32
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_profile_field_max_lengths(
                &rawOutput,
            )
        )
        return try ArrayReturnConverter<
            PairOfResultConverter<
                DerivedReturnConverterProfileFieldWithMaxLength, IdentityResultConverter<Int32>,
                SignalPairOfProfileFieldWithMaxLengthFfiResulti32
            >, SignalOwnedBufferOfMaxAlignedPairOfProfileFieldWithMaxLengthFfiResulti32
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_RedeemBackupReceiptTests() throws -> [GrpcTestCase<Data, RedeemBackupReceiptOut>] {
        var rawOutput = GrpcTestCaseVecConverter<DataConverter, DerivedReturnConverterRedeemBackupReceiptOut>
            .emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_redeem_backup_receipt_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<DataConverter, DerivedReturnConverterRedeemBackupReceiptOut>.convertReturn(
            consuming: rawOutput
        )

    }
    internal static func TESTING_RedeemDonationReceiptTests() throws -> [GrpcTestCase<
        RedeemDonationReceiptArgs, RedeemDonationReceiptOut
    >] {
        var rawOutput = GrpcTestCaseVecConverter<
            DerivedReturnConverterRedeemDonationReceiptArgs, DerivedReturnConverterRedeemDonationReceiptOut
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_redeem_donation_receipt_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            DerivedReturnConverterRedeemDonationReceiptArgs, DerivedReturnConverterRedeemDonationReceiptOut
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_RemoveDeviceTests() throws -> [GrpcTestCase<RemoveDeviceArgs, RemoveDeviceOut>] {
        var rawOutput = GrpcTestCaseVecConverter<
            DerivedReturnConverterRemoveDeviceArgs, DerivedReturnConverterRemoveDeviceOut
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_remove_device_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            DerivedReturnConverterRemoveDeviceArgs, DerivedReturnConverterRemoveDeviceOut
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_RemoveMfaKeyTests() throws -> [GrpcTestCase<RemoveMfaKeyArgs, RemoveMfaKeyOut>] {
        var rawOutput = GrpcTestCaseVecConverter<
            DerivedReturnConverterRemoveMfaKeyArgs, DerivedReturnConverterRemoveMfaKeyOut
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_remove_mfa_key_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            DerivedReturnConverterRemoveMfaKeyArgs, DerivedReturnConverterRemoveMfaKeyOut
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_ReportMessageTests() throws -> [GrpcTestCase<ReportMessageArgs, Void>] {
        var rawOutput = GrpcTestCaseVecConverter<DerivedReturnConverterReportMessageArgs, VoidConverter>
            .emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_report_message_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<DerivedReturnConverterReportMessageArgs, VoidConverter>.convertReturn(
            consuming: rawOutput
        )

    }
    internal static func TESTING_ReserveUsernameHashTests() throws -> [GrpcTestCase<
        ReserveUsernameHashArgs, ReserveUsernameHashOut
    >] {
        var rawOutput = GrpcTestCaseVecConverter<
            DerivedReturnConverterReserveUsernameHashArgs, DerivedReturnConverterReserveUsernameHashOut
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_reserve_username_hash_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            DerivedReturnConverterReserveUsernameHashArgs, DerivedReturnConverterReserveUsernameHashOut
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_ReturnIoError() throws -> Error {
        var rawOutput = ErrorConverter.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_return_io_error(
                &rawOutput,
            )
        )
        return try ErrorConverter.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_ReturnSomeIoError(
        present: Bool,
    ) throws -> Error? {
        try IdentityArgConverter<Bool>.convertArgBorrowed(present) { presentFfi in
            var rawOutput = OptionalErrorConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_return_some_io_error(
                    &rawOutput,
                    presentFfi,
                )
            )
            return try OptionalErrorConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_SendProvisioningMessageTests() throws -> [GrpcTestCase<
        (Data, Data), SendProvisioningMessageOut
    >] {
        var rawOutput = GrpcTestCaseVecConverter<
            PairOfResultConverter<
                FixedByteArrayConverter<FixedByteArrayHelper16>, DataConverter, SignalPairOfc_uchar16OwnedBuffer
            >, DerivedReturnConverterSendProvisioningMessageOut
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_send_provisioning_message_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            PairOfResultConverter<
                FixedByteArrayConverter<FixedByteArrayHelper16>, DataConverter, SignalPairOfc_uchar16OwnedBuffer
            >, DerivedReturnConverterSendProvisioningMessageOut
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_SetCapabilitiesTests() throws -> [GrpcTestCase<SetCapabilitiesArgs, Void>] {
        var rawOutput = GrpcTestCaseVecConverter<DerivedReturnConverterSetCapabilitiesArgs, VoidConverter>
            .emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_set_capabilities_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<DerivedReturnConverterSetCapabilitiesArgs, VoidConverter>.convertReturn(
            consuming: rawOutput
        )

    }
    internal static func TESTING_SetDeviceNameTests() throws -> [GrpcTestCase<SetDeviceNameArgs, SetDeviceNameOut>] {
        var rawOutput = GrpcTestCaseVecConverter<
            DerivedReturnConverterSetDeviceNameArgs, DerivedReturnConverterSetDeviceNameOut
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_set_device_name_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            DerivedReturnConverterSetDeviceNameArgs, DerivedReturnConverterSetDeviceNameOut
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_SetDiscoverableByPhoneNumberTests() throws -> [GrpcTestCase<Bool, Void>] {
        var rawOutput = GrpcTestCaseVecConverter<IdentityResultConverter<Bool>, VoidConverter>.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_set_discoverable_by_phone_number_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<IdentityResultConverter<Bool>, VoidConverter>.convertReturn(
            consuming: rawOutput
        )

    }
    internal static func TESTING_SetLastResortKemPreKeyTests() throws -> [GrpcTestCase<
        SetLastResortKemPreKeyArgs, Void
    >] {
        var rawOutput = GrpcTestCaseVecConverter<DerivedReturnConverterSetLastResortKemPreKeyArgs, VoidConverter>
            .emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_set_last_resort_kem_pre_key_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<DerivedReturnConverterSetLastResortKemPreKeyArgs, VoidConverter>
            .convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_SetMfaKeyMetadataTests() throws -> [GrpcTestCase<
        SetMfaKeyMetadataArgs, SetMfaKeyMetadataOut
    >] {
        var rawOutput = GrpcTestCaseVecConverter<
            DerivedReturnConverterSetMfaKeyMetadataArgs, DerivedReturnConverterSetMfaKeyMetadataOut
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_set_mfa_key_metadata_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            DerivedReturnConverterSetMfaKeyMetadataArgs, DerivedReturnConverterSetMfaKeyMetadataOut
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_SetOneTimeEcPreKeysTests() throws -> [GrpcTestCase<SetOneTimeEcPreKeysArgs, Void>] {
        var rawOutput = GrpcTestCaseVecConverter<DerivedReturnConverterSetOneTimeEcPreKeysArgs, VoidConverter>
            .emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_set_one_time_ec_pre_keys_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<DerivedReturnConverterSetOneTimeEcPreKeysArgs, VoidConverter>.convertReturn(
            consuming: rawOutput
        )

    }
    internal static func TESTING_SetOneTimeKemPreKeysTests() throws -> [GrpcTestCase<SetOneTimeKemPreKeysArgs, Void>] {
        var rawOutput = GrpcTestCaseVecConverter<DerivedReturnConverterSetOneTimeKemPreKeysArgs, VoidConverter>
            .emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_set_one_time_kem_pre_keys_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<DerivedReturnConverterSetOneTimeKemPreKeysArgs, VoidConverter>
            .convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_SetProfileTests() throws -> [GrpcTestCase<SetProfileArgs, SetProfileOut>] {
        var rawOutput = GrpcTestCaseVecConverter<
            DerivedReturnConverterSetProfileArgs, DerivedReturnConverterSetProfileOut
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_set_profile_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<DerivedReturnConverterSetProfileArgs, DerivedReturnConverterSetProfileOut>
            .convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_SetProfileValidationTests() throws -> [GrpcTestCase<SetProfileArgs, SetProfileOut>] {
        var rawOutput = GrpcTestCaseVecConverter<
            DerivedReturnConverterSetProfileArgs, DerivedReturnConverterSetProfileOut
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_set_profile_validation_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<DerivedReturnConverterSetProfileArgs, DerivedReturnConverterSetProfileOut>
            .convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_SetPushTokenApnsTests() throws -> [GrpcTestCase<String, Void>] {
        var rawOutput = GrpcTestCaseVecConverter<StringConverter, VoidConverter>.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_set_push_token_apns_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<StringConverter, VoidConverter>.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_SetRegistrationLockTests() throws -> [GrpcTestCase<Data, Void>] {
        var rawOutput = GrpcTestCaseVecConverter<FixedByteArrayConverter<FixedByteArrayHelper32>, VoidConverter>
            .emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_set_registration_lock_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<FixedByteArrayConverter<FixedByteArrayHelper32>, VoidConverter>
            .convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_SetRegistrationRecoveryPasswordTests() throws -> [GrpcTestCase<Data, Void>] {
        var rawOutput = GrpcTestCaseVecConverter<FixedByteArrayConverter<FixedByteArrayHelper32>, VoidConverter>
            .emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_set_registration_recovery_password_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<FixedByteArrayConverter<FixedByteArrayHelper32>, VoidConverter>
            .convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_SetSignedEcPreKeyTests() throws -> [GrpcTestCase<SetSignedEcPreKeyArgs, Void>] {
        var rawOutput = GrpcTestCaseVecConverter<DerivedReturnConverterSetSignedEcPreKeyArgs, VoidConverter>
            .emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_set_signed_ec_pre_key_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<DerivedReturnConverterSetSignedEcPreKeyArgs, VoidConverter>.convertReturn(
            consuming: rawOutput
        )

    }
    internal static func TESTING_SetUsernameLinkTests() throws -> [GrpcTestCase<
        SetUsernameLinkArgs, SetUsernameLinkOut
    >] {
        var rawOutput = GrpcTestCaseVecConverter<
            DerivedReturnConverterSetUsernameLinkArgs, DerivedReturnConverterSetUsernameLinkOut
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_set_username_link_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            DerivedReturnConverterSetUsernameLinkArgs, DerivedReturnConverterSetUsernameLinkOut
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_SetZkCredentialKeyTests() throws -> [GrpcTestCase<Void, (ZkCredentialKeyPair, Int64)?>]
    {
        var rawOutput = GrpcTestCaseVecConverter<
            VoidConverter,
            OptionalReturnConverter<
                PairOfResultConverter<
                    ByteArrayConverter<ZkCredentialKeyPair>, IdentityResultConverter<Int64>, SignalPairOfOwnedBufferi64
                >, SignalOptionalOfPairOfOwnedBufferi64
            >
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_set_zk_credential_key_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            VoidConverter,
            OptionalReturnConverter<
                PairOfResultConverter<
                    ByteArrayConverter<ZkCredentialKeyPair>, IdentityResultConverter<Int64>, SignalPairOfOwnedBufferi64
                >, SignalOptionalOfPairOfOwnedBufferi64
            >
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_StartMfaVerificationTests() throws -> [GrpcTestCase<Void, StartMfaVerificationOut>] {
        var rawOutput = GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterStartMfaVerificationOut>
            .emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_start_mfa_verification_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterStartMfaVerificationOut>.convertReturn(
            consuming: rawOutput
        )

    }
    internal static func TESTING_StartWebAuthnRegistrationTests() throws -> [GrpcTestCase<
        Void, StartWebAuthnRegistrationOut
    >] {
        var rawOutput = GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterStartWebAuthnRegistrationOut>
            .emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_start_web_authn_registration_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<VoidConverter, DerivedReturnConverterStartWebAuthnRegistrationOut>
            .convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_SubmitCallQualitySurveyTests() throws -> [GrpcTestCase<CallQualitySurvey, Void>] {
        var rawOutput = GrpcTestCaseVecConverter<DerivedReturnConverterCallQualitySurveyInternal, VoidConverter>
            .emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_submit_call_quality_survey_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<DerivedReturnConverterCallQualitySurveyInternal, VoidConverter>
            .convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_TestStreamChunk_return() throws -> TestStreamChunk {
        var rawOutput = DerivedReturnConverterTestStreamChunk.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_test_stream_chunk_return(
                &rawOutput,
            )
        )
        return try DerivedReturnConverterTestStreamChunk.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_TestingIntBox_Get(
        myIntBox my_int_box: TestingIntBox,
    ) throws -> Int32 {
        try BridgeHandleRefConverter<SignalMutPointerTestingIntBox, TestingIntBox>.convertArgBorrowed(my_int_box) {
            my_int_boxFfi in
            var rawOutput = IdentityResultConverter<Int32>.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_testing_int_box_get(
                    &rawOutput,
                    my_int_boxFfi,
                )
            )
            return try IdentityResultConverter<Int32>.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_TokioAsyncContext_FutureSuccessBytes(
        asyncContext: TokioAsyncContext,
        count: Int32,
    ) async throws -> Data {
        let rawOutput: DataConverter.FfiReturn =
            try await asyncContext.invokeAsyncFunction {
                promiseFfi,
                asyncContextFfi in
                IdentityArgConverter<Int32>.convertArgBorrowed(count) { countFfi in
                    SignalFfi.signal_testing_tokio_async_context_future_success_bytes(
                        promiseFfi,
                        asyncContextFfi.const(),
                        countFfi,
                    )
                }
            }
        return try DataConverter.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_UnauthGetCapabilitiesTests() throws -> [GrpcTestCase<
        UnauthGetCapabilitiesArgs, UnauthGetCapabilitiesOut
    >] {
        var rawOutput = GrpcTestCaseVecConverter<
            DerivedReturnConverterUnauthGetCapabilitiesArgs, DerivedReturnConverterUnauthGetCapabilitiesOut
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_unauth_get_capabilities_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            DerivedReturnConverterUnauthGetCapabilitiesArgs, DerivedReturnConverterUnauthGetCapabilitiesOut
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_UnauthGetPreKeysTests() throws -> [GrpcTestCase<UnauthGetPreKeysArgs, GetPreKeysOut>] {
        var rawOutput = GrpcTestCaseVecConverter<
            DerivedReturnConverterUnauthGetPreKeysArgs, DerivedReturnConverterGetPreKeysOut
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_unauth_get_pre_keys_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            DerivedReturnConverterUnauthGetPreKeysArgs, DerivedReturnConverterGetPreKeysOut
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_UnauthGetProfileTests() throws -> [GrpcTestCase<
        UnauthGetProfileArgs, UnauthGetProfileOut
    >] {
        var rawOutput = GrpcTestCaseVecConverter<
            DerivedReturnConverterUnauthGetProfileArgs, DerivedReturnConverterUnauthGetProfileOut
        >.emptyFfiReturn()
        try checkError(
            SignalFfi.signal_testing_unauth_get_profile_tests(
                &rawOutput,
            )
        )
        return try GrpcTestCaseVecConverter<
            DerivedReturnConverterUnauthGetProfileArgs, DerivedReturnConverterUnauthGetProfileOut
        >.convertReturn(consuming: rawOutput)

    }
    internal static func TESTING_conversion_BridgeVecData32_identity(
        x: [Data],
    ) throws -> [Data] {
        try ArrayArgConverter<FixedByteArrayConverter<FixedByteArrayHelper32>, SignalBorrowedSliceOfPtrToc_uchar32>
            .convertArgBorrowed(x) { xFfi in
                var rawOutput = ArrayReturnConverter<
                    FixedByteArrayConverter<FixedByteArrayHelper32>, SignalOwnedBufferOfMaxAlignedc_uchar32
                >.emptyFfiReturn()
                try checkError(
                    SignalFfi.signal_testing_conversion_bridge_vec_data32_identity(
                        &rawOutput,
                        xFfi,
                    )
                )
                return try ArrayReturnConverter<
                    FixedByteArrayConverter<FixedByteArrayHelper32>, SignalOwnedBufferOfMaxAlignedc_uchar32
                >.convertReturn(consuming: rawOutput)
            }

    }
    internal static func TESTING_conversion_BridgeVecData32_to_string(
        x: [Data],
    ) throws -> String {
        try ArrayArgConverter<FixedByteArrayConverter<FixedByteArrayHelper32>, SignalBorrowedSliceOfPtrToc_uchar32>
            .convertArgBorrowed(x) { xFfi in
                var rawOutput = StringConverter.emptyFfiReturn()
                try checkError(
                    SignalFfi.signal_testing_conversion_bridge_vec_data32_to_string(
                        &rawOutput,
                        xFfi,
                    )
                )
                return try StringConverter.convertReturn(consuming: rawOutput)
            }

    }
    internal static func TESTING_conversion_BridgeVecString_identity(
        x: [String],
    ) throws -> [String] {
        try ArrayArgConverter<StringConverter, SignalBorrowedSliceOfCStringPtr>.convertArgBorrowed(x) { xFfi in
            var rawOutput = ArrayReturnConverter<StringConverter, SignalOwnedBufferOfMaxAlignedCStringPtr>
                .emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_bridge_vec_string_identity(
                    &rawOutput,
                    xFfi,
                )
            )
            return try ArrayReturnConverter<StringConverter, SignalOwnedBufferOfMaxAlignedCStringPtr>.convertReturn(
                consuming: rawOutput
            )
        }

    }
    internal static func TESTING_conversion_BridgeVecString_to_string(
        x: [String],
    ) throws -> String {
        try ArrayArgConverter<StringConverter, SignalBorrowedSliceOfCStringPtr>.convertArgBorrowed(x) { xFfi in
            var rawOutput = StringConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_bridge_vec_string_to_string(
                    &rawOutput,
                    xFfi,
                )
            )
            return try StringConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_Data32_identity(
        x: Data,
    ) throws -> Data {
        try FixedByteArrayConverter<FixedByteArrayHelper32>.convertArgBorrowed(x) { xFfi in
            var rawOutput = FixedByteArrayConverter<FixedByteArrayHelper32>.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_data32_identity(
                    &rawOutput,
                    xFfi,
                )
            )
            return try FixedByteArrayConverter<FixedByteArrayHelper32>.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_Data32_to_string(
        x: Data,
    ) throws -> String {
        try FixedByteArrayConverter<FixedByteArrayHelper32>.convertArgBorrowed(x) { xFfi in
            var rawOutput = StringConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_data32_to_string(
                    &rawOutput,
                    xFfi,
                )
            )
            return try StringConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_Data_VecU8_identity(
        x: Data,
    ) throws -> Data {
        try DataConverter.convertArgBorrowed(x) { xFfi in
            var rawOutput = DataConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_data_vec_u8_identity(
                    &rawOutput,
                    xFfi,
                )
            )
            return try DataConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_Data_VecU8_to_string(
        x: Data,
    ) throws -> String {
        try DataConverter.convertArgBorrowed(x) { xFfi in
            var rawOutput = StringConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_data_vec_u8_to_string(
                    &rawOutput,
                    xFfi,
                )
            )
            return try StringConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_Data_identity(
        x: Data,
    ) throws -> Data {
        try DataConverter.convertArgBorrowed(x) { xFfi in
            var rawOutput = DataConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_data_identity(
                    &rawOutput,
                    xFfi,
                )
            )
            return try DataConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_Data_to_string(
        x: Data,
    ) throws -> String {
        try DataConverter.convertArgBorrowed(x) { xFfi in
            var rawOutput = StringConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_data_to_string(
                    &rawOutput,
                    xFfi,
                )
            )
            return try StringConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_DeviceId_identity(
        x: DeviceId,
    ) throws -> DeviceId {
        try DeviceIdConverter.convertArgBorrowed(x) { xFfi in
            var rawOutput = DeviceIdConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_device_id_identity(
                    &rawOutput,
                    xFfi,
                )
            )
            return try DeviceIdConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_DeviceId_to_string(
        x: DeviceId,
    ) throws -> String {
        try DeviceIdConverter.convertArgBorrowed(x) { xFfi in
            var rawOutput = StringConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_device_id_to_string(
                    &rawOutput,
                    xFfi,
                )
            )
            return try StringConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_Float_identity(
        x: Float,
    ) throws -> Float {
        try IdentityArgConverter<Float>.convertArgBorrowed(x) { xFfi in
            var rawOutput = IdentityResultConverter<Float>.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_float_identity(
                    &rawOutput,
                    xFfi,
                )
            )
            return try IdentityResultConverter<Float>.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_Float_to_string(
        x: Float,
    ) throws -> String {
        try IdentityArgConverter<Float>.convertArgBorrowed(x) { xFfi in
            var rawOutput = StringConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_float_to_string(
                    &rawOutput,
                    xFfi,
                )
            )
            return try StringConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_MapStringMySimpleTestEnum_identity(
        x: [String: MySimpleTestEnum],
    ) throws -> [String: MySimpleTestEnum] {
        try StringMapArgConverter<
            DerivedArgConverterMySimpleTestEnum, SignalBorrowedSliceOfPairOfCStringPtrMySimpleTestEnumFfiArg,
            SignalPairOfCStringPtrMySimpleTestEnumFfiArg
        >.convertArgBorrowed(x) { xFfi in
            var rawOutput = StringMapReturnConverter<
                DerivedReturnConverterMySimpleTestEnum,
                SignalOwnedBufferOfMaxAlignedPairOfCStringPtrMySimpleTestEnumFfiResult,
                SignalPairOfCStringPtrMySimpleTestEnumFfiResult
            >.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_map_string_my_simple_test_enum_identity(
                    &rawOutput,
                    xFfi,
                )
            )
            return try StringMapReturnConverter<
                DerivedReturnConverterMySimpleTestEnum,
                SignalOwnedBufferOfMaxAlignedPairOfCStringPtrMySimpleTestEnumFfiResult,
                SignalPairOfCStringPtrMySimpleTestEnumFfiResult
            >.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_MapStringMySimpleTestEnum_to_string(
        x: [String: MySimpleTestEnum],
    ) throws -> String {
        try StringMapArgConverter<
            DerivedArgConverterMySimpleTestEnum, SignalBorrowedSliceOfPairOfCStringPtrMySimpleTestEnumFfiArg,
            SignalPairOfCStringPtrMySimpleTestEnumFfiArg
        >.convertArgBorrowed(x) { xFfi in
            var rawOutput = StringConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_map_string_my_simple_test_enum_to_string(
                    &rawOutput,
                    xFfi,
                )
            )
            return try StringConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_MapStringString_identity(
        x: [String: String],
    ) throws -> [String: String] {
        try StringMapArgConverter<
            StringConverter, SignalBorrowedSliceOfPairOfCStringPtrCStringPtr, SignalPairOfCStringPtrCStringPtr
        >.convertArgBorrowed(x) { xFfi in
            var rawOutput = StringMapReturnConverter<
                StringConverter, SignalOwnedBufferOfMaxAlignedPairOfCStringPtrCStringPtr,
                SignalPairOfCStringPtrCStringPtr
            >.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_map_string_string_identity(
                    &rawOutput,
                    xFfi,
                )
            )
            return try StringMapReturnConverter<
                StringConverter, SignalOwnedBufferOfMaxAlignedPairOfCStringPtrCStringPtr,
                SignalPairOfCStringPtrCStringPtr
            >.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_MapStringString_to_string(
        x: [String: String],
    ) throws -> String {
        try StringMapArgConverter<
            StringConverter, SignalBorrowedSliceOfPairOfCStringPtrCStringPtr, SignalPairOfCStringPtrCStringPtr
        >.convertArgBorrowed(x) { xFfi in
            var rawOutput = StringConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_map_string_string_to_string(
                    &rawOutput,
                    xFfi,
                )
            )
            return try StringConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_OptionBool_identity(
        x: Bool?,
    ) throws -> Bool? {
        try OptionalArgConverter<IdentityArgConverter<Bool>, SignalOptionalOfbool>.convertArgBorrowed(x) { xFfi in
            var rawOutput = OptionalReturnConverter<IdentityResultConverter<Bool>, SignalOptionalOfbool>
                .emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_option_bool_identity(
                    &rawOutput,
                    xFfi,
                )
            )
            return try OptionalReturnConverter<IdentityResultConverter<Bool>, SignalOptionalOfbool>.convertReturn(
                consuming: rawOutput
            )
        }

    }
    internal static func TESTING_conversion_OptionBool_to_string(
        x: Bool?,
    ) throws -> String {
        try OptionalArgConverter<IdentityArgConverter<Bool>, SignalOptionalOfbool>.convertArgBorrowed(x) { xFfi in
            var rawOutput = StringConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_option_bool_to_string(
                    &rawOutput,
                    xFfi,
                )
            )
            return try StringConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_OptionalBytes_identity(
        x: Data?,
    ) throws -> Data? {
        try OptionalArgConverter<DataConverter, SignalOptionalOfBorrowedBuffer>.convertArgBorrowed(x) { xFfi in
            var rawOutput = OptionalReturnConverter<DataConverter, SignalOptionalOfOwnedBuffer>.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_optional_bytes_identity(
                    &rawOutput,
                    xFfi,
                )
            )
            return try OptionalReturnConverter<DataConverter, SignalOptionalOfOwnedBuffer>.convertReturn(
                consuming: rawOutput
            )
        }

    }
    internal static func TESTING_conversion_OptionalBytes_to_string(
        x: Data?,
    ) throws -> String {
        try OptionalArgConverter<DataConverter, SignalOptionalOfBorrowedBuffer>.convertArgBorrowed(x) { xFfi in
            var rawOutput = StringConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_optional_bytes_to_string(
                    &rawOutput,
                    xFfi,
                )
            )
            return try StringConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_OptionalData32_identity(
        x: Data?,
    ) throws -> Data? {
        try OptionalFixedByteArrayConverter<FixedByteArrayHelper32>.convertArgBorrowed(x) { xFfi in
            var rawOutput = OptionalReturnConverter<
                FixedByteArrayConverter<FixedByteArrayHelper32>, SignalOptionalOfc_uchar32
            >.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_optional_data32_identity(
                    &rawOutput,
                    xFfi,
                )
            )
            return try OptionalReturnConverter<
                FixedByteArrayConverter<FixedByteArrayHelper32>, SignalOptionalOfc_uchar32
            >.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_OptionalData32_to_string(
        x: Data?,
    ) throws -> String {
        try OptionalFixedByteArrayConverter<FixedByteArrayHelper32>.convertArgBorrowed(x) { xFfi in
            var rawOutput = StringConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_optional_data32_to_string(
                    &rawOutput,
                    xFfi,
                )
            )
            return try StringConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_OptionalFloat_identity(
        x: Float?,
    ) throws -> Float? {
        try OptionalArgConverter<IdentityArgConverter<Float>, SignalOptionalOff32>.convertArgBorrowed(x) { xFfi in
            var rawOutput = OptionalReturnConverter<IdentityResultConverter<Float>, SignalOptionalOff32>
                .emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_optional_float_identity(
                    &rawOutput,
                    xFfi,
                )
            )
            return try OptionalReturnConverter<IdentityResultConverter<Float>, SignalOptionalOff32>.convertReturn(
                consuming: rawOutput
            )
        }

    }
    internal static func TESTING_conversion_OptionalFloat_to_string(
        x: Float?,
    ) throws -> String {
        try OptionalArgConverter<IdentityArgConverter<Float>, SignalOptionalOff32>.convertArgBorrowed(x) { xFfi in
            var rawOutput = StringConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_optional_float_to_string(
                    &rawOutput,
                    xFfi,
                )
            )
            return try StringConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_OptionalString_identity(
        x: String?,
    ) throws -> String? {
        try OptionalStringConverter.convertArgBorrowed(x) { xFfi in
            var rawOutput = OptionalStringConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_optional_string_identity(
                    &rawOutput,
                    xFfi,
                )
            )
            return try OptionalStringConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_OptionalString_to_string(
        x: String?,
    ) throws -> String {
        try OptionalStringConverter.convertArgBorrowed(x) { xFfi in
            var rawOutput = StringConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_optional_string_to_string(
                    &rawOutput,
                    xFfi,
                )
            )
            return try StringConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_PairStringMySimpleTestEnum_identity(
        x: (String, MySimpleTestEnum),
    ) throws -> (String, MySimpleTestEnum) {
        try PairOfArgConverter<
            StringConverter, DerivedArgConverterMySimpleTestEnum, SignalPairOfCStringPtrMySimpleTestEnumFfiArg
        >.convertArgBorrowed(x) { xFfi in
            var rawOutput = PairOfResultConverter<
                StringConverter, DerivedReturnConverterMySimpleTestEnum, SignalPairOfCStringPtrMySimpleTestEnumFfiResult
            >.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_pair_string_my_simple_test_enum_identity(
                    &rawOutput,
                    xFfi,
                )
            )
            return try PairOfResultConverter<
                StringConverter, DerivedReturnConverterMySimpleTestEnum, SignalPairOfCStringPtrMySimpleTestEnumFfiResult
            >.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_PairStringMySimpleTestEnum_to_string(
        x: (String, MySimpleTestEnum),
    ) throws -> String {
        try PairOfArgConverter<
            StringConverter, DerivedArgConverterMySimpleTestEnum, SignalPairOfCStringPtrMySimpleTestEnumFfiArg
        >.convertArgBorrowed(x) { xFfi in
            var rawOutput = StringConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_pair_string_my_simple_test_enum_to_string(
                    &rawOutput,
                    xFfi,
                )
            )
            return try StringConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_PairStringString_identity(
        x: (String, String),
    ) throws -> (String, String) {
        try PairOfArgConverter<StringConverter, StringConverter, SignalPairOfCStringPtrCStringPtr>.convertArgBorrowed(x)
        { xFfi in
            var rawOutput = PairOfResultConverter<StringConverter, StringConverter, SignalPairOfCStringPtrCStringPtr>
                .emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_pair_string_string_identity(
                    &rawOutput,
                    xFfi,
                )
            )
            return try PairOfResultConverter<StringConverter, StringConverter, SignalPairOfCStringPtrCStringPtr>
                .convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_PairStringString_to_string(
        x: (String, String),
    ) throws -> String {
        try PairOfArgConverter<StringConverter, StringConverter, SignalPairOfCStringPtrCStringPtr>.convertArgBorrowed(x)
        { xFfi in
            var rawOutput = StringConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_pair_string_string_to_string(
                    &rawOutput,
                    xFfi,
                )
            )
            return try StringConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_ServiceId_identity(
        x: ServiceId,
    ) throws -> ServiceId {
        try ServiceIdConverter.convertArgBorrowed(x) { xFfi in
            var rawOutput = ServiceIdConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_service_id_identity(
                    &rawOutput,
                    xFfi,
                )
            )
            return try ServiceIdConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_ServiceId_to_string(
        x: ServiceId,
    ) throws -> String {
        try ServiceIdConverter.convertArgBorrowed(x) { xFfi in
            var rawOutput = StringConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_service_id_to_string(
                    &rawOutput,
                    xFfi,
                )
            )
            return try StringConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_Timestamp_identity(
        x: Date,
    ) throws -> Date {
        try TimestampConverter.convertArgBorrowed(x) { xFfi in
            var rawOutput = TimestampConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_timestamp_identity(
                    &rawOutput,
                    xFfi,
                )
            )
            return try TimestampConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_Timestamp_to_string(
        x: Date,
    ) throws -> String {
        try TimestampConverter.convertArgBorrowed(x) { xFfi in
            var rawOutput = StringConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_timestamp_to_string(
                    &rawOutput,
                    xFfi,
                )
            )
            return try StringConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_Uuid_identity(
        x: UUID,
    ) throws -> UUID {
        try UuidNiceConverter.convertArgBorrowed(x) { xFfi in
            var rawOutput = UuidNiceConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_uuid_identity(
                    &rawOutput,
                    xFfi,
                )
            )
            return try UuidNiceConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_Uuid_to_string(
        x: UUID,
    ) throws -> String {
        try UuidNiceConverter.convertArgBorrowed(x) { xFfi in
            var rawOutput = StringConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_uuid_to_string(
                    &rawOutput,
                    xFfi,
                )
            )
            return try StringConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_bool_identity(
        x: Bool,
    ) throws -> Bool {
        try IdentityArgConverter<Bool>.convertArgBorrowed(x) { xFfi in
            var rawOutput = IdentityResultConverter<Bool>.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_bool_identity(
                    &rawOutput,
                    xFfi,
                )
            )
            return try IdentityResultConverter<Bool>.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_bool_to_string(
        x: Bool,
    ) throws -> String {
        try IdentityArgConverter<Bool>.convertArgBorrowed(x) { xFfi in
            var rawOutput = StringConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_bool_to_string(
                    &rawOutput,
                    xFfi,
                )
            )
            return try StringConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_i32_identity(
        x: Int32,
    ) throws -> Int32 {
        try IdentityArgConverter<Int32>.convertArgBorrowed(x) { xFfi in
            var rawOutput = IdentityResultConverter<Int32>.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_i32_identity(
                    &rawOutput,
                    xFfi,
                )
            )
            return try IdentityResultConverter<Int32>.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_i32_to_string(
        x: Int32,
    ) throws -> String {
        try IdentityArgConverter<Int32>.convertArgBorrowed(x) { xFfi in
            var rawOutput = StringConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_i32_to_string(
                    &rawOutput,
                    xFfi,
                )
            )
            return try StringConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_string_identity(
        x: String,
    ) throws -> String {
        try StringConverter.convertArgBorrowed(x) { xFfi in
            var rawOutput = StringConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_string_identity(
                    &rawOutput,
                    xFfi,
                )
            )
            return try StringConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_u16_identity(
        x: UInt16,
    ) throws -> UInt16 {
        try IdentityArgConverter<UInt16>.convertArgBorrowed(x) { xFfi in
            var rawOutput = IdentityResultConverter<UInt16>.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_u16_identity(
                    &rawOutput,
                    xFfi,
                )
            )
            return try IdentityResultConverter<UInt16>.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_u16_to_string(
        x: UInt16,
    ) throws -> String {
        try IdentityArgConverter<UInt16>.convertArgBorrowed(x) { xFfi in
            var rawOutput = StringConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_u16_to_string(
                    &rawOutput,
                    xFfi,
                )
            )
            return try StringConverter.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_u8_identity(
        x: UInt8,
    ) throws -> UInt8 {
        try IdentityArgConverter<UInt8>.convertArgBorrowed(x) { xFfi in
            var rawOutput = IdentityResultConverter<UInt8>.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_u8_identity(
                    &rawOutput,
                    xFfi,
                )
            )
            return try IdentityResultConverter<UInt8>.convertReturn(consuming: rawOutput)
        }

    }
    internal static func TESTING_conversion_u8_to_string(
        x: UInt8,
    ) throws -> String {
        try IdentityArgConverter<UInt8>.convertArgBorrowed(x) { xFfi in
            var rawOutput = StringConverter.emptyFfiReturn()
            try checkError(
                SignalFfi.signal_testing_conversion_u8_to_string(
                    &rawOutput,
                    xFfi,
                )
            )
            return try StringConverter.convertReturn(consuming: rawOutput)
        }

    }
}

#endif
