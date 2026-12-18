//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import Foundation
import SignalFfi

internal protocol NiceArgConverter {
    associatedtype NiceArg
    associatedtype FfiArg
    associatedtype KeepAlive

    /// The resulting ``FfiArg`` should be valid so long as ``arg`` _and_ ``KeepAlive`` are kept alive
    ///
    /// Because ``arg`` will be kept alive by default, there's no need to explicitly return it with ``KeepAlive``
    static func convertArg(_ arg: NiceArg) -> (FfiArg, KeepAlive?)

    static func convertArgBorrowed<Result>(_ arg: NiceArg, _ thunk: (FfiArg) throws -> Result) rethrows -> Result
}

extension NiceArgConverter {
    static internal func genericArgBorrowed<Result>(
        _ arg: NiceArg,
        _ thunk: (FfiArg) throws -> Result
    ) rethrows -> Result {
        return try withExtendedLifetime(arg) {
            let (ffi, ka) = convertArg(arg)
            return try withExtendedLifetime(ka) {
                return try thunk(ffi)
            }
        }
    }
}

internal protocol NiceReturnConverter {
    associatedtype NiceReturn
    associatedtype FfiReturn

    static func emptyFfiReturn() -> FfiReturn
    /// ``consuming`` should be fully consumed (and freed if needed) even if this function throws.
    static func convertReturn(consuming value: FfiReturn) throws -> NiceReturn
}

/// This is only used for Promises, which can't actually return `void` in C.
internal struct VoidConverter: NiceReturnConverter {
    typealias NiceReturn = Void
    typealias FfiReturn = Bool

    static func emptyFfiReturn() -> Bool {
        false
    }
    static func convertReturn(consuming value: Bool) throws {
        _ = value
    }
}

internal struct DataConverter: NiceArgConverter, NiceReturnConverter {
    typealias NiceArg = Data
    typealias FfiArg = SignalBorrowedBuffer
    typealias KeepAlive = NSData
    typealias FfiReturn = SignalOwnedBuffer
    typealias NiceReturn = Data

    static func convertReturn(consuming value: FfiReturn) throws -> Data {
        Data(consuming: value)
    }

    static func emptyFfiReturn() -> SignalOwnedBuffer {
        SignalOwnedBuffer()
    }

    static func convertArg(_ arg: Data) -> (SignalBorrowedBuffer, NSData?) {
        let nsdata = arg as NSData
        return (
            SignalBorrowedBuffer(base: nsdata.bytes.assumingMemoryBound(to: UInt8.self), length: nsdata.length),
            nsdata
        )
    }

    static func convertArgBorrowed<Result>(
        _ arg: Data,
        _ thunk: (SignalBorrowedBuffer) throws -> Result
    ) rethrows -> Result {
        return try arg.withBorrowed(thunk)
    }
}

internal struct StringConverter: NiceArgConverter, NiceReturnConverter {
    typealias NiceArg = String
    typealias FfiArg = UnsafePointer<CChar>?
    typealias KeepAlive = NSString
    typealias FfiReturn = UnsafePointer<CChar>?
    typealias NiceReturn = String

    static func convertArg(_ arg: String) -> (UnsafePointer<CChar>?, NSString?) {
        let nsstring = arg as NSString
        return (nsstring.utf8String, nsstring)
    }

    static func convertArgBorrowed<Result>(
        _ arg: String,
        _ thunk: (UnsafePointer<CChar>?) throws -> Result
    ) rethrows -> Result {
        return try arg.withCString(thunk)
    }

    static func emptyFfiReturn() -> UnsafePointer<CChar>? {
        nil
    }

    static func convertReturn(consuming value: FfiReturn) throws -> NiceReturn {
        guard let value = value else {
            throw SignalError.invalidArgument("null CString")
        }
        defer { signal_free_string(value) }
        return String(cString: value)
    }
}

internal struct OptionalStringConverter: NiceReturnConverter, NiceArgConverter {
    typealias NiceArg = String?
    typealias FfiArg = UnsafePointer<CChar>?
    typealias KeepAlive = StringConverter.KeepAlive

    static func convertArg(_ arg: NiceArg) -> (FfiArg, KeepAlive?) {
        if let arg = arg {
            return StringConverter.convertArg(arg)
        } else {
            return (nil, nil)
        }
    }

    static func convertArgBorrowed<Result>(_ arg: NiceArg, _ thunk: (FfiArg) throws -> Result) rethrows -> Result {
        if let arg = arg {
            return try StringConverter.convertArgBorrowed(arg, thunk)
        } else {
            return try thunk(nil)
        }
    }

    typealias FfiReturn = UnsafePointer<CChar>?
    typealias NiceReturn = String?

    static func emptyFfiReturn() -> UnsafePointer<CChar>? {
        nil
    }

    static func convertReturn(consuming value: FfiReturn) throws -> NiceReturn {
        guard let value = value else {
            return nil
        }
        defer { signal_free_string(value) }
        return String(cString: value)
    }
}

internal protocol DefaultInit {
    init()
}
extension Bool: DefaultInit {}
extension Int64: DefaultInit {}
extension UInt64: DefaultInit {}
extension Int32: DefaultInit {}
extension UInt32: DefaultInit {}
extension Int16: DefaultInit {}
extension UInt16: DefaultInit {}
extension Int8: DefaultInit {}
extension UInt8: DefaultInit {}
extension Float: DefaultInit {}

internal enum IdentityResultConverter<T: DefaultInit>: NiceReturnConverter {
    typealias NiceReturn = T
    typealias FfiReturn = T

    static func emptyFfiReturn() -> T {
        return T()
    }

    static func convertReturn(consuming value: T) throws -> T {
        return value
    }
}
internal enum IdentityArgConverter<T>: NiceArgConverter {
    typealias NiceArg = T
    typealias FfiArg = T
    typealias KeepAlive = ()

    static func convertArg(_ arg: T) -> (T, ()?) {
        (arg, nil)
    }

    static func convertArgBorrowed<Result>(_ arg: T, _ thunk: (T) throws -> Result) rethrows -> Result {
        return try thunk(arg)
    }
}

internal struct ServiceIdConverter: NiceArgConverter, NiceReturnConverter {
    static func emptyFfiReturn() -> ServiceIdStorage {
        return (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    }

    static func convertArgBorrowed<Result>(
        _ arg: ServiceId,
        _ thunk: (UnsafePointer<ServiceIdStorage>) throws -> Result
    ) rethrows -> Result {
        return try arg.withPointerToFixedWidthBinary(thunk)
    }

    static func convertArg(_ arg: ServiceId) -> (UnsafePointer<ServiceIdStorage>, NSData?) {
        let data = arg.serviceIdFixedWidthBinary as NSData
        return (data.bytes.assumingMemoryBound(to: ServiceIdStorage.self), data)
    }

    static func convertReturn(consuming value: ServiceIdStorage) throws -> ServiceId {
        return try ServiceId.parseFrom(fixedWidthBinary: value)
    }

    typealias NiceArg = ServiceId
    typealias FfiArg = UnsafePointer<ServiceIdStorage>
    typealias KeepAlive = NSData
    typealias NiceReturn = ServiceId
    typealias FfiReturn = ServiceIdStorage
}

internal struct AciConverter: NiceArgConverter, NiceReturnConverter {
    static func emptyFfiReturn() -> ServiceIdStorage {
        return ServiceIdConverter.emptyFfiReturn()
    }

    static func convertArgBorrowed<Result>(
        _ arg: Aci,
        _ thunk: (UnsafePointer<ServiceIdStorage>) throws -> Result
    ) rethrows -> Result {
        return try arg.withPointerToFixedWidthBinary(thunk)
    }

    static func convertArg(_ arg: Aci) -> (UnsafePointer<ServiceIdStorage>, NSData?) {
        return ServiceIdConverter.convertArg(arg)
    }

    static func convertReturn(consuming value: ServiceIdStorage) throws -> Aci {
        return try Aci.parseFrom(fixedWidthBinary: value)
    }

    typealias NiceArg = Aci
    typealias FfiArg = UnsafePointer<ServiceIdStorage>
    typealias KeepAlive = NSData
    typealias NiceReturn = Aci
    typealias FfiReturn = ServiceIdStorage
}

internal struct PniConverter: NiceReturnConverter {
    static func emptyFfiReturn() -> ServiceIdStorage {
        return ServiceIdConverter.emptyFfiReturn()
    }

    static func convertReturn(consuming value: ServiceIdStorage) throws -> Pni {
        return try Pni.parseFrom(fixedWidthBinary: value)
    }

    typealias NiceReturn = Pni
    typealias FfiReturn = ServiceIdStorage
}

internal struct BridgeHandleRefConverter<Ptr: SignalMutPointer, T: NativeHandleOwner<Ptr>>: NiceArgConverter {
    typealias NiceArg = T
    typealias FfiArg = Ptr.ConstPointer
    typealias KeepAlive = ()
    static func convertArg(_ arg: NiceArg) -> (FfiArg, KeepAlive?) {
        // Safe because arg will be kept alive by the caller
        return (arg.unsafeNativeHandle.const(), nil)
    }
    static func convertArgBorrowed<Result>(_ arg: NiceArg, _ thunk: (FfiArg) throws -> Result) rethrows -> Result {
        return try arg.withNativeHandle {
            try thunk($0.const())
        }
    }
}

internal struct BridgeHandleMutRefConverter<Ptr: SignalMutPointer, T: NativeHandleOwner<Ptr>>: NiceArgConverter {
    typealias NiceArg = T
    typealias FfiArg = Ptr
    typealias KeepAlive = ()

    static func convertArg(_ arg: NiceArg) -> (FfiArg, KeepAlive?) {
        // Safe because arg will be kept alive by the caller.
        return (arg.unsafeNativeHandle, nil)
    }

    static func convertArgBorrowed<Result>(_ arg: NiceArg, _ thunk: (FfiArg) throws -> Result) rethrows -> Result {
        return try arg.withNativeHandle(thunk)
    }
}

internal struct BridgeHandleConverter<Ptr: SignalMutPointer, T: NativeHandleOwner<Ptr>>: NiceReturnConverter {
    typealias NiceReturn = T
    typealias FfiReturn = Ptr
    static func emptyFfiReturn() -> Ptr {
        Ptr(untyped: nil)
    }
    static func convertReturn(consuming value: Ptr) throws -> T {
        return T(owned: NonNull(value)!)
    }
}

internal struct OptionalBridgeHandleConverter<Ptr: SignalMutPointer, T: NativeHandleOwner<Ptr>>: NiceReturnConverter {
    typealias NiceReturn = T?
    typealias FfiReturn = Ptr
    static func emptyFfiReturn() -> Ptr {
        Ptr(untyped: nil)
    }
    static func convertReturn(consuming value: Ptr) throws -> T? {
        return NonNull(value).map { T(owned: $0) }
    }
}

internal struct ByteArrayConverter<T: ByteArray>: NiceArgConverter, NiceReturnConverter {
    typealias NiceReturn = T
    typealias FfiReturn = SignalOwnedBuffer
    typealias NiceArg = T
    typealias FfiArg = SignalBorrowedBuffer
    typealias KeepAlive = NSData

    static func emptyFfiReturn() -> SignalOwnedBuffer {
        SignalOwnedBuffer()
    }
    static func convertReturn(consuming value: SignalOwnedBuffer) throws -> T {
        let data = try DataConverter.convertReturn(consuming: value)
        return try T(contents: data)
    }

    static func convertArg(_ arg: T) -> (FfiArg, KeepAlive?) {
        return DataConverter.convertArg(arg.serialize())
    }
    static func convertArgBorrowed<Result>(
        _ arg: T,
        _ thunk: (SignalBorrowedBuffer) throws -> Result
    ) rethrows -> Result {
        try arg.serialize().withBorrowed(thunk)
    }
}

internal enum FixedLengthSerializedConverter<T: ByteArray, Helper: FixedByteArrayHelper>: NiceArgConverter,
    NiceReturnConverter
{
    typealias NiceArg = T
    typealias FfiArg = UnsafePointer<Helper.Ffi>?
    typealias KeepAlive = NSData

    static func convertArg(_ arg: T) -> (FfiArg, KeepAlive?) {
        return FixedByteArrayConverter<Helper>.convertArg(arg.serialize())
    }
    static func convertArgBorrowed<Result>(
        _ arg: T,
        _ thunk: (FfiArg) throws -> Result
    ) rethrows -> Result {
        try FixedByteArrayConverter<Helper>.convertArgBorrowed(arg.serialize(), thunk)
    }

    typealias FfiReturn = Helper.Ffi
    typealias NiceReturn = T

    static func convertReturn(consuming value: Helper.Ffi) throws -> T {
        try T(contents: FixedByteArrayConverter<Helper>.convertReturn(consuming: value))
    }
    static func emptyFfiReturn() -> Helper.Ffi {
        FixedByteArrayConverter<Helper>.emptyFfiReturn()
    }
}

internal struct ErrorConverter: NiceReturnConverter {
    typealias NiceReturn = Error
    typealias FfiReturn = SignalFfiErrorRef?
    static func emptyFfiReturn() -> SignalFfiErrorRef? {
        nil
    }
    static func convertReturn(consuming value: SignalFfiErrorRef?) throws -> Error {
        convertError(value)!
    }
}

internal struct OptionalErrorConverter: NiceReturnConverter {
    typealias NiceReturn = Error?
    typealias FfiReturn = SignalFfiErrorRef?
    static func emptyFfiReturn() -> SignalFfiErrorRef? {
        nil
    }
    static func convertReturn(consuming value: SignalFfiErrorRef?) throws -> Error? {
        convertError(value)
    }
}

// The real MAP_FAILED constant lives in the C stdlib (Darwin, or Glibc for Linux testing)
// as a macro, so it's already part of the C library's ABI.
// But the Swift distribution shadows the macro to make sure it has a consistent type,
// and a side effect of that means it ends up being an opaque value.
// By redefining it here, we can inline it into the convert function.
internal let MAP_FAILED_BIT_PATTERN: Int = -1

internal struct BulkPolledStreamTerminationConverter: NiceReturnConverter {
    typealias NiceReturn = BulkPolledStreamTermination?
    typealias FfiReturn = SignalFfiBulkPolledStreamTerminationReason
    static func emptyFfiReturn() -> SignalFfiBulkPolledStreamTerminationReason {
        .init()
    }
    static func convertReturn(
        consuming value: SignalFfiBulkPolledStreamTerminationReason
    ) throws -> BulkPolledStreamTermination? {
        switch Int(bitPattern: value.raw) {
        case 0: nil
        case MAP_FAILED_BIT_PATTERN: .finished
        default: .error(try ErrorConverter.convertReturn(consuming: value.raw))
        }
    }
}

internal class StablePointerArray<Element> {
    internal let buffer: UnsafeMutableBufferPointer<Element>
    internal init(fromContentsOf elements: [Element]) {
        self.buffer = UnsafeMutableBufferPointer.allocate(capacity: elements.count)
        // initialize returns the index at the end of the buffer. We don't need it.
        _ = self.buffer.initialize(fromContentsOf: elements)
    }
    deinit {
        self.buffer.deinitialize()
        self.buffer.deallocate()
    }
}

internal protocol SignalBorrowedSliceOf {
    associatedtype Element
    init()
    init(
        generic_base: UnsafePointer<Element>?,
        generic_length: Int
    )
    var generic_base: UnsafePointer<Element>? { get set }
    var generic_length: Int { get set }
}

extension SignalBorrowedSliceOf {
    init(unsafeBufferPointer: UnsafeBufferPointer<Element>) {
        self.init(generic_base: unsafeBufferPointer.baseAddress, generic_length: unsafeBufferPointer.count)
    }
}

internal enum ArrayArgConverter<Converter: NiceArgConverter, BorrowedSlice: SignalBorrowedSliceOf>: NiceArgConverter
where BorrowedSlice.Element == Converter.FfiArg {
    typealias NiceArg = [Converter.NiceArg]
    typealias FfiArg = BorrowedSlice
    typealias KeepAlive = (StablePointerArray<Converter.FfiArg>, [Converter.KeepAlive])

    private static func convertArgCore(_ arg: [Converter.NiceArg]) -> ([Converter.FfiArg], [Converter.KeepAlive]) {
        var keepAlives: [Converter.KeepAlive] = []
        var contents: [Converter.FfiArg] = Array(reservingCapacity: arg.count)
        // We don't reserve capacity for keepAlives, since we might not add to it for many types
        for item in arg {
            let (ffi, ka) = Converter.convertArg(item)
            contents.append(ffi)
            if let ka = ka {
                keepAlives.append(ka)
            }
        }
        return (contents, keepAlives)
    }

    static func convertArgBorrowed<Result>(
        _ arg: [Converter.NiceArg],
        _ thunk: (FfiArg) throws -> Result
    ) rethrows -> Result {
        let (contents, keepAlives) = convertArgCore(arg)
        return try withExtendedLifetime(keepAlives) {
            try contents.withUnsafeBufferPointer { buf in
                try thunk(BorrowedSlice(unsafeBufferPointer: buf))
            }
        }
    }

    static func convertArg(_ arg: NiceArg) -> (FfiArg, KeepAlive?) {
        let (contents, keepAlives) = convertArgCore(arg)
        let contentsStable = StablePointerArray(fromContentsOf: contents)
        return (
            BorrowedSlice(unsafeBufferPointer: UnsafeBufferPointer(contentsStable.buffer)),
            (contentsStable, keepAlives)
        )
    }
}

internal protocol SignalOwnedBufferOfMaxAligned {
    associatedtype Element
    init()
    init(
        generic_base: UnsafeMutablePointer<Element>?,
        generic_length: Int,
        generic_size_bytes: Int,
    )
    var generic_base: UnsafeMutablePointer<Element>? { get set }
    var generic_length: Int { get set }
    var generic_size_bytes: Int { get set }
}

extension SignalOwnedBufferOfMaxAligned {
    func typeErased() -> SignalOwnedBufferOfMaxAlignedErased {
        SignalOwnedBufferOfMaxAlignedErased(
            base: UnsafeMutableRawPointer(self.generic_base),
            length: self.generic_length,
            size_bytes: self.generic_size_bytes,
        )
    }
    func buffer() -> UnsafeBufferPointer<Element> {
        UnsafeBufferPointer(start: self.generic_base, count: self.generic_length)
    }
}

internal enum ArrayReturnConverter<Converter: NiceReturnConverter, Buffer: SignalOwnedBufferOfMaxAligned>:
    NiceReturnConverter
where Buffer.Element == Converter.FfiReturn {
    typealias NiceReturn = [Converter.NiceReturn]
    typealias FfiReturn = Buffer

    static func emptyFfiReturn() -> FfiReturn {
        Buffer()
    }

    static func convertReturnForEach(consuming value: FfiReturn, _ thunk: (Converter.NiceReturn) -> Void) throws {
        defer {
            SignalFfi.signal_free_owned_buffer_of_max_aligned(value.typeErased())
        }
        let buffer = value.buffer()
        var err: (any Error)? = nil
        for x in buffer {
            // We want to consume all return values, even if there's an intermediate failure, to
            // avoid leaking memory.
            do {
                thunk(try Converter.convertReturn(consuming: x))
            } catch {
                err = error
            }
        }
        if let err = err {
            throw err
        }
    }

    static func convertReturn(consuming value: FfiReturn) throws -> NiceReturn {
        var out: NiceReturn = Array(reservingCapacity: value.buffer().count)
        try convertReturnForEach(consuming: value) { out.append($0) }
        return out
    }
}

internal struct BackupCdnCredentialsConverter: NiceReturnConverter {
    typealias NiceReturn = BackupCdnCredentials
    typealias FfiReturn = SignalPairOfOwnedBufferOfCStringPtrOwnedBufferOfCStringPtr

    static func emptyFfiReturn() -> FfiReturn {
        .init()
    }
    static func convertReturn(consuming value: FfiReturn) throws -> NiceReturn {
        defer {
            signal_free_list_of_strings(value.first)
            signal_free_list_of_strings(value.second)
        }

        if value.first.length != value.second.length {
            throw SignalError.internalError(
                "BackupCdnCredentials headers do not have the same number of names and values"
            )
        }

        let names = UnsafeBufferPointer(start: value.first.base, count: value.first.length)
        let values = UnsafeBufferPointer(start: value.second.base, count: value.second.length)
        var headers: [String: String] = .init(minimumCapacity: names.count)
        for (nextName, nextValue) in zip(names, values) {
            guard let nextName, let nextValue else {
                throw SignalError.internalError("null pointer in BackupCdnCredentials headers")
            }
            // Note that we don't free the Rust-allocated strings here;
            // signal_free_list_of_strings will take care of that.
            headers[String(cString: nextName)] = String(cString: nextValue)
        }

        return BackupCdnCredentials(headers: headers)
    }
}

internal protocol SignalPairOf {
    associatedtype First
    associatedtype Second
    init()
    init(generic_first: First, generic_second: Second)
    var generic_first: First { get set }
    var generic_second: Second { get set }
}

internal enum PairOfArgConverter<
    FirstConverter: NiceArgConverter,
    SecondConverter: NiceArgConverter,
    PairType: SignalPairOf
>: NiceArgConverter
where PairType.First == FirstConverter.FfiArg, PairType.Second == SecondConverter.FfiArg {
    typealias NiceArg = (FirstConverter.NiceArg, SecondConverter.NiceArg)
    typealias FfiArg = PairType
    typealias KeepAlive = (FirstConverter.KeepAlive?, SecondConverter.KeepAlive?)

    static func convertArg(_ arg: NiceArg) -> (FfiArg, KeepAlive?) {
        let (first, firstKa) = FirstConverter.convertArg(arg.0)
        let (second, secondKa) = SecondConverter.convertArg(arg.1)
        let arg = PairType(generic_first: first, generic_second: second)
        if firstKa != nil || secondKa != nil {
            return (arg, (firstKa, secondKa))
        } else {
            return (arg, nil)
        }
    }

    static func convertArgBorrowed<Result>(_ arg: NiceArg, _ thunk: (FfiArg) throws -> Result) rethrows -> Result {
        try FirstConverter.convertArgBorrowed(arg.0) { first in
            try SecondConverter.convertArgBorrowed(arg.1) { second in
                try thunk(PairType(generic_first: first, generic_second: second))
            }
        }
    }
}

internal enum PairOfResultConverter<
    FirstConverter: NiceReturnConverter,
    SecondConverter: NiceReturnConverter,
    PairType: SignalPairOf
>: NiceReturnConverter
where PairType.First == FirstConverter.FfiReturn, PairType.Second == SecondConverter.FfiReturn {
    typealias NiceReturn = (FirstConverter.NiceReturn, SecondConverter.NiceReturn)
    typealias FfiReturn = PairType

    static func emptyFfiReturn() -> FfiReturn {
        FfiReturn()
    }

    static func convertReturn(consuming value: FfiReturn) throws -> NiceReturn {
        let first = Result {
            try FirstConverter.convertReturn(consuming: value.generic_first)
        }
        let second = Result {
            try SecondConverter.convertReturn(consuming: value.generic_second)
        }
        return (try first.get(), try second.get())
    }

}

internal protocol FixedByteArrayHelper {
    associatedtype Ffi: Sendable
    static func count() -> Int
    static func emptyFfi() -> Ffi
    static func toData(_ ffi: Ffi) -> Data
}
extension FixedByteArrayHelper {
    static func toData(_ ffi: Ffi) -> Data {
        withUnsafeBytes(of: ffi) { Data($0) }
    }
}

internal enum FixedByteArrayConverter<Helper: FixedByteArrayHelper>: NiceArgConverter, NiceReturnConverter {
    static func convertArg(_ arg: Data) -> (FfiArg, KeepAlive?) {
        precondition(arg.count == Helper.count())
        let data = arg as NSData
        return (data.bytes.assumingMemoryBound(to: Helper.Ffi.self), data)
    }

    static func convertArgBorrowed<Result>(
        _ arg: Data,
        _ thunk: (FfiArg) throws -> Result
    ) rethrows -> Result {
        precondition(arg.count == Helper.count())
        return try arg.withUnsafeBytes {
            try thunk($0.assumingMemoryBound(to: Helper.Ffi.self).baseAddress!)
        }
    }

    static func emptyFfiReturn() -> Helper.Ffi {
        Helper.emptyFfi()
    }

    static func convertReturn(consuming value: Helper.Ffi) throws -> Data {
        Helper.toData(value)
    }

    typealias NiceArg = Data
    typealias FfiArg = UnsafePointer<Helper.Ffi>?
    typealias KeepAlive = NSData
    typealias NiceReturn = Data
    typealias FfiReturn = Helper.Ffi
}

internal enum OptionalFixedByteArrayConverter<Helper: FixedByteArrayHelper>: NiceArgConverter {
    typealias Inner = FixedByteArrayConverter<Helper>
    typealias NiceArg = Data?
    typealias FfiArg = Inner.FfiArg
    typealias KeepAlive = Inner.KeepAlive

    static func convertArg(_ arg: Data?) -> (FfiArg, KeepAlive?) {
        if let arg {
            return Inner.convertArg(arg)
        } else {
            return (nil, nil)
        }
    }

    static func convertArgBorrowed<Result>(
        _ arg: Data?,
        _ thunk: (FfiArg) throws -> Result
    ) rethrows -> Result {
        if let arg {
            return try Inner.convertArgBorrowed(arg, thunk)
        } else {
            return try thunk(nil)
        }
    }
}

internal enum UuidNiceConverter: NiceArgConverter, NiceReturnConverter {
    static func convertArg(_ arg: UUID) -> (SignalUuid, Never?) {
        (SignalUuid(bytes: arg.uuid), nil)
    }

    static func convertArgBorrowed<Result>(_ arg: UUID, _ thunk: (SignalUuid) throws -> Result) rethrows -> Result {
        try thunk(SignalUuid(bytes: arg.uuid))
    }

    static func emptyFfiReturn() -> SignalUuid {
        SignalUuid()
    }

    static func convertReturn(consuming value: SignalUuid) throws -> UUID {
        UUID(uuid: value.bytes)
    }

    typealias NiceArg = UUID
    typealias FfiArg = SignalUuid
    typealias KeepAlive = Never
    typealias NiceReturn = UUID
    typealias FfiReturn = SignalUuid
}

internal enum DeviceIdConverter: NiceArgConverter, NiceReturnConverter {
    typealias NiceArg = DeviceId
    typealias FfiArg = UInt8
    typealias KeepAlive = Never
    typealias NiceReturn = DeviceId
    typealias FfiReturn = UInt8
    static func convertArg(_ arg: NiceArg) -> (FfiArg, KeepAlive?) {
        (arg.uint8Value, nil)
    }
    static func convertArgBorrowed<Result>(_ arg: NiceArg, _ thunk: (FfiArg) throws -> Result) rethrows -> Result {
        try thunk(arg.uint8Value)
    }
    static func emptyFfiReturn() -> FfiReturn {
        0
    }
    static func convertReturn(consuming value: FfiReturn) throws -> NiceReturn {
        guard let out = DeviceId(validating: value) else {
            throw SignalError.internalError("Invalid DeviceId")
        }
        return out
    }
}

internal enum TimestampConverter: NiceArgConverter, NiceReturnConverter {
    static func convertDate(_ arg: Date) -> UInt64 {
        UInt64(arg.timeIntervalSince1970 * 1000.0)
    }

    static func convertArg(_ arg: Date) -> (UInt64, Never?) {
        (Self.convertDate(arg), nil)
    }

    static func convertArgBorrowed<Result>(_ arg: Date, _ thunk: (UInt64) throws -> Result) rethrows -> Result {
        try thunk(Self.convertDate(arg))
    }

    static func emptyFfiReturn() -> UInt64 {
        0
    }

    static func convertReturn(consuming value: UInt64) throws -> Date {
        Date(timeIntervalSince1970: TimeInterval(value) / 1000.0)
    }

    typealias NiceArg = Date
    typealias FfiArg = UInt64
    typealias KeepAlive = Never
    typealias NiceReturn = Date
    typealias FfiReturn = UInt64
}

internal protocol SignalOptionalOf {
    associatedtype Contents
    init()
    init(generic_present: CBool, generic_value: Contents)
    var generic_present: CBool { get set }
    var generic_value: Contents { get set }
}

internal enum OptionalArgConverter<Inner: NiceArgConverter, FfiOptional: SignalOptionalOf>: NiceArgConverter
where FfiOptional.Contents == Inner.FfiArg {
    typealias NiceArg = Inner.NiceArg?
    typealias FfiArg = FfiOptional
    typealias KeepAlive = Inner.KeepAlive

    static func convertArg(_ arg: Inner.NiceArg?) -> (FfiOptional, Inner.KeepAlive?) {
        if let arg = arg {
            let (ffi, keepAlive) = Inner.convertArg(arg)
            return (FfiOptional(generic_present: true, generic_value: ffi), keepAlive)
        } else {
            return (FfiOptional(), nil)
        }
    }

    static func convertArgBorrowed<Result>(
        _ arg: Inner.NiceArg?,
        _ thunk: (FfiOptional) throws -> Result
    ) rethrows -> Result {
        if let arg = arg {
            return try Inner.convertArgBorrowed(arg) {
                return try thunk(FfiOptional(generic_present: true, generic_value: $0))
            }
        } else {
            return try thunk(FfiOptional())
        }
    }
}

internal enum OptionalReturnConverter<Inner: NiceReturnConverter, FfiOptional: SignalOptionalOf>: NiceReturnConverter
where FfiOptional.Contents == Inner.FfiReturn {
    typealias NiceReturn = Inner.NiceReturn?
    typealias FfiReturn = FfiOptional

    static func emptyFfiReturn() -> FfiOptional {
        FfiOptional(generic_present: false, generic_value: Inner.emptyFfiReturn())
    }

    static func convertReturn(consuming value: FfiOptional) throws -> Inner.NiceReturn? {
        if value.generic_present {
            return try Inner.convertReturn(consuming: value.generic_value)
        } else {
            return nil
        }
    }
}

internal enum ServiceIdKindConverter: NiceArgConverter {
    typealias NiceArg = ServiceIdKind
    typealias FfiArg = UInt8
    typealias KeepAlive = Never

    static func convertArg(_ arg: ServiceIdKind) -> (UInt8, Never?) {
        (arg.rawValue, nil)
    }

    static func convertArgBorrowed<Result>(_ arg: ServiceIdKind, _ thunk: (UInt8) throws -> Result) rethrows -> Result {
        try thunk(arg.rawValue)
    }
}

internal enum ProvisioningTypeConverter: NiceArgConverter {
    typealias NiceArg = ProvisioningType
    typealias FfiArg = UInt8
    typealias KeepAlive = Never

    static func convertArg(_ arg: ProvisioningType) -> (UInt8, Never?) {
        (arg.rawValue, nil)
    }

    static func convertArgBorrowed<Result>(
        _ arg: ProvisioningType,
        _ thunk: (UInt8) throws -> Result
    ) rethrows -> Result {
        try thunk(arg.rawValue)
    }
}

internal enum DeviceSpecifierConverter: NiceArgConverter {
    typealias NiceArg = DeviceSpecifier
    typealias FfiArg = Int32
    typealias KeepAlive = Never

    static func convertArg(_ arg: DeviceSpecifier) -> (Int32, Never?) {
        switch arg {
        case .allDevices: (-1, nil)
        case .specificDevice(let id): (Int32(id.rawValue), nil)
        }
    }

    static func convertArgBorrowed<Result>(_ arg: DeviceSpecifier, _ thunk: (Int32) throws -> Result) rethrows -> Result
    {
        try thunk(convertArg(arg).0)
    }
}

internal enum PreKeysResponseConverter: NiceReturnConverter {
    typealias NiceReturn = PreKeysResponse
    typealias FfiReturn = SignalFfiPreKeysResponse

    static func emptyFfiReturn() -> FfiReturn {
        .init()
    }

    static func convertReturn(consuming value: FfiReturn) throws -> NiceReturn {
        let publicKey = PublicKey(owned: NonNull(value.identity_key)!)
        let preKeysRaw = UnsafeBufferPointer(start: value.pre_key_bundles.base, count: value.pre_key_bundles.length)
        let preKeys = preKeysRaw.map { PreKeyBundle(owned: NonNull($0)!) }
        signal_free_outer_buffer_list_of_prekey_bundles(value.pre_key_bundles)
        return PreKeysResponse(
            identityKey: IdentityKey(publicKey: publicKey),
            preKeyBundles: preKeys,
            unidentifiedAccessKeyFingerprint: try OptionalReturnConverter<
                FixedByteArrayConverter<FixedByteArrayHelper32>, SignalOptionalOfc_uchar32
            >.convertReturn(consuming: value.unidentified_access_key_fingerprint),
            unrestrictedUnidentifiedAccess: value.unrestricted_unidentified_access
        )
    }
}

internal enum StringMapArgConverter<
    ValueConverter: NiceArgConverter,
    BorrowedSlice: SignalBorrowedSliceOf,
    PairType: SignalPairOf
>: NiceArgConverter
where
    BorrowedSlice.Element == PairType, PairType.First == StringConverter.FfiArg,
    PairType.Second == ValueConverter.FfiArg
{
    typealias InnerConverter = ArrayArgConverter<
        PairOfArgConverter<StringConverter, ValueConverter, PairType>, BorrowedSlice
    >
    typealias NiceArg = [String: ValueConverter.NiceArg]
    typealias FfiArg = InnerConverter.FfiArg
    typealias KeepAlive = InnerConverter.KeepAlive

    static func convertArg(
        _ arg: [String: ValueConverter.NiceArg]
    ) -> (
        StringMapArgConverter<ValueConverter, BorrowedSlice, PairType>.InnerConverter.FfiArg,
        StringMapArgConverter<ValueConverter, BorrowedSlice, PairType>.InnerConverter.KeepAlive?
    ) {
        InnerConverter.convertArg(Array(arg))
    }

    static func convertArgBorrowed<Result>(
        _ arg: [String: ValueConverter.NiceArg],
        _ thunk: (StringMapArgConverter<ValueConverter, BorrowedSlice, PairType>.InnerConverter.FfiArg) throws -> Result
    ) rethrows -> Result {
        try InnerConverter.convertArgBorrowed(Array(arg), thunk)
    }
}

internal enum StringMapReturnConverter<
    ValueConverter: NiceReturnConverter,
    Buffer: SignalOwnedBufferOfMaxAligned,
    PairType: SignalPairOf
>: NiceReturnConverter
where
    Buffer.Element == PairType, PairType.First == StringConverter.FfiReturn,
    PairType.Second == ValueConverter.FfiReturn
{
    typealias InnerConverter = ArrayReturnConverter<
        PairOfResultConverter<StringConverter, ValueConverter, PairType>, Buffer
    >
    typealias NiceReturn = [String: ValueConverter.NiceReturn]
    typealias FfiReturn = InnerConverter.FfiReturn

    static func emptyFfiReturn() -> InnerConverter.FfiReturn {
        InnerConverter.emptyFfiReturn()
    }

    static func convertReturn(
        consuming value: StringMapReturnConverter<ValueConverter, Buffer, PairType>.InnerConverter.FfiReturn
    ) throws -> [String: ValueConverter.NiceReturn] {
        var out: NiceReturn = Dictionary(minimumCapacity: value.buffer().count)
        try InnerConverter.convertReturnForEach(consuming: value) { out[$0.0] = $0.1 }
        return out
    }
}

internal enum ProfileKeyVersionArgConverter: NiceArgConverter {
    typealias Inner = FixedByteArrayConverter<FixedByteArrayHelper64>

    typealias NiceArg = ProfileKeyVersion
    typealias FfiArg = Inner.FfiArg
    typealias KeepAlive = Inner.KeepAlive

    static func convertArg(_ arg: ProfileKeyVersion) -> (Inner.FfiArg, Inner.KeepAlive?) {
        Inner.convertArg(arg.serialize())
    }

    static func convertArgBorrowed<Result>(
        _ arg: ProfileKeyVersion,
        _ thunk: (Inner.FfiArg) throws -> Result
    ) rethrows -> Result {
        try Inner.convertArgBorrowed(arg.serialize(), thunk)
    }
}

internal enum ProfileKeyVersionReturnConverter: NiceReturnConverter {
    typealias Inner = FixedByteArrayConverter<FixedByteArrayHelper64>

    typealias NiceReturn = ProfileKeyVersion
    typealias FfiReturn = Inner.FfiReturn

    static func emptyFfiReturn() -> FfiReturn {
        Inner.emptyFfiReturn()
    }

    static func convertReturn(consuming value: FfiReturn) throws -> NiceReturn {
        try ProfileKeyVersion(contents: try Inner.convertReturn(consuming: value))
    }
}

internal enum IdentityKeyByValueArgConverter: NiceArgConverter {
    typealias Inner = BridgeHandleRefConverter<SignalMutPointerPublicKey, PublicKey>

    typealias NiceArg = IdentityKey
    typealias FfiArg = Inner.FfiArg
    typealias KeepAlive = Inner.KeepAlive

    static func convertArg(_ arg: NiceArg) -> (FfiArg, KeepAlive?) {
        Inner.convertArg(arg.publicKey)
    }
    static func convertArgBorrowed<Result>(_ arg: NiceArg, _ thunk: (FfiArg) throws -> Result) rethrows -> Result {
        try Inner.convertArgBorrowed(arg.publicKey, thunk)
    }
}

internal enum IdentityKeyResultConverter: NiceReturnConverter {
    typealias Inner = BridgeHandleConverter<SignalMutPointerPublicKey, PublicKey>

    typealias NiceReturn = IdentityKey
    typealias FfiReturn = Inner.FfiReturn

    static func emptyFfiReturn() -> Inner.FfiReturn {
        Inner.emptyFfiReturn()
    }

    static func convertReturn(consuming value: Inner.FfiReturn) throws -> IdentityKey {
        IdentityKey(publicKey: try Inner.convertReturn(consuming: value))
    }
}

internal enum IntMapReturnConverter<
    ValueConverter: NiceReturnConverter,
    Buffer: SignalOwnedBufferOfMaxAligned,
    PairType: SignalPairOf
>: NiceReturnConverter
where
    Buffer.Element == PairType,
    PairType.First: FixedWidthInteger & DefaultInit,
    PairType.Second == ValueConverter.FfiReturn
{
    typealias InnerConverter = ArrayReturnConverter<
        PairOfResultConverter<IdentityResultConverter<PairType.First>, ValueConverter, PairType>, Buffer
    >
    typealias NiceReturn = [PairType.First: ValueConverter.NiceReturn]
    typealias FfiReturn = InnerConverter.FfiReturn

    static func emptyFfiReturn() -> InnerConverter.FfiReturn {
        InnerConverter.emptyFfiReturn()
    }

    static func convertReturn(
        consuming value: FfiReturn
    ) throws -> [PairType.First: ValueConverter.NiceReturn] {
        var out: NiceReturn = Dictionary(minimumCapacity: value.buffer().count)
        try InnerConverter.convertReturnForEach(consuming: value) { out[$0.0] = $0.1 }
        return out
    }
}

internal enum NonHighBitConverter<T: FixedWidthInteger>: NiceReturnConverter {
    typealias NiceReturn = T?
    typealias FfiReturn = T

    static func emptyFfiReturn() -> T {
        .zero
    }

    static func convertReturn(consuming value: T) throws -> T? {
        if value.leadingZeroBitCount == 0 {
            return nil
        }
        return value
    }
}

extension CheckIdentityKeysItem.Outcome {
    internal enum Converter: NiceReturnConverter {
        typealias NiceReturn = CheckIdentityKeysItem.Outcome
        typealias FfiReturn = SignalFfiIdentityKeyOutcome

        static func emptyFfiReturn() -> SignalFfiIdentityKeyOutcome {
            SignalFfiIdentityKeyOutcome()
        }

        static func convertReturn(consuming value: SignalFfiIdentityKeyOutcome) throws -> NiceReturn {
            switch Int(bitPattern: value.raw) {
            case 0: .matched
            case MAP_FAILED_BIT_PATTERN: .notFound
            default: .newKey(IdentityKey(publicKey: PublicKey(owned: NonNull(untyped: value.raw))))
            }
        }
    }
}
