//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import Foundation
import SignalFfi

public enum DeviceSpecifier: Sendable {
    case allDevices
    case specificDevice(DeviceId)
}

/// The identity key and pre-key bundles for an account, as returned by
/// ``UnauthKeysService/getPreKeys(for:device:auth:)`` and
/// ``AuthKeysService/getPreKeys(for:device:)``.
public struct PreKeysResponse {
    public var identityKey: IdentityKey
    /// One bundle per requested device, sorted by device ID.
    public var preKeyBundles: [PreKeyBundle]
    /// A fingerprint of the account's unidentified access key (previously called the "verifier" in
    /// client apps), which can be used to detect that your copy of the key is out of date before
    /// sending a message.
    ///
    /// `nil` if the account has no unidentified access key, or if the request was for a PNI.
    public var unidentifiedAccessKeyFingerprint: Data?
    /// Whether the account accepts sealed sender messages from anyone.
    ///
    /// Always `false` if the request was for a PNI.
    public var unrestrictedUnidentifiedAccess: Bool

    public init(
        identityKey: IdentityKey,
        preKeyBundles: [PreKeyBundle],
        unidentifiedAccessKeyFingerprint: Data? = nil,
        unrestrictedUnidentifiedAccess: Bool
    ) {
        self.identityKey = identityKey
        self.preKeyBundles = preKeyBundles
        self.unidentifiedAccessKeyFingerprint = unidentifiedAccessKeyFingerprint
        self.unrestrictedUnidentifiedAccess = unrestrictedUnidentifiedAccess
    }
}

/// The result of ``UnauthKeysService/checkIdentityKeys(_:)``.
public struct CheckIdentityKeysItem: Sendable, Equatable {
    public var target: ServiceId
    public var outcome: Outcome
    public init(target: ServiceId, outcome: Outcome) {
        self.target = target
        self.outcome = outcome
    }

    public enum Outcome: Sendable, Equatable {
        /// The provided identity key matches the server's view.
        case matched
        /// The provided key did not match, this is the up-to-date key.
        case newKey(IdentityKey)
        /// The target service ID does not exist (possibly a user that is no longer registered)
        case notFound
    }
}

public protocol UnauthKeysService: Sendable {
    /// Fetch the prekeys for a given target user
    ///
    /// This is the version to use when you have some form of sealed-sender authorization for the
    /// target; otherwise, see ``AuthKeysService/getPreKeys(for:device:)``.
    ///
    /// - Throws:
    ///   - ``SignalError/requestUnauthorized(_:)`` if ``auth`` is not valid for the target
    ///   - ``SignalError/serviceIdNotFound(_:)`` if requested identity or device does not
    ///     exist, or device has no available prekeys.
    ///   - the standard Signal network errors
    func getPreKeys(
        for target: ServiceId,
        device: DeviceSpecifier,
        auth: UserBasedAuthorization,
    ) async throws -> PreKeysResponse

    /// Batch-checks the identity keys of the given target service IDs.
    ///
    /// The operation is not atomic and responses may be returned as the server completes individual
    /// checks. The stream may be terminated at any time with the standard Signal network errors. If
    /// an error is encountered, not all requests may be reflected in the responses. However, there
    /// is no need to retry the items that did receive a response.
    func checkIdentityKeys(
        _ entries: some Sequence<(ServiceId, IdentityKey)>
    ) throws -> ColdAsyncStream<CheckIdentityKeysItem>
}

extension UnauthenticatedChatConnection: UnauthKeysService {
    public func getPreKeys(
        for target: ServiceId,
        device: DeviceSpecifier,
        auth: UserBasedAuthorization,
    ) async throws -> PreKeysResponse {
        switch auth {
        case .accessKey(let accessKey):
            let authBytes = try ByteArray(newContents: accessKey, expectedLength: 16)
            return try await NativeNice.UnauthenticatedChatConnection_get_pre_keys_access_key_auth(
                asyncContext: self.tokioAsyncContext,
                chat: self,
                auth: authBytes.serialize(),
                target: target,
                device: device
            )
        case .groupSend(let groupSendFullToken):
            return try await NativeNice.UnauthenticatedChatConnection_get_pre_keys_group_auth(
                asyncContext: self.tokioAsyncContext,
                chat: self,
                auth: groupSendFullToken,
                target: target,
                device: device
            )
        case .unrestrictedUnauthenticatedAccess:
            return try await NativeNice.UnauthenticatedChatConnection_get_pre_keys_unrestricted_auth(
                asyncContext: self.tokioAsyncContext,
                chat: self,
                target: target,
                device: device
            )
        }
    }

    public func checkIdentityKeys(
        _ entries: some Sequence<(ServiceId, IdentityKey)>
    ) throws -> ColdAsyncStream<CheckIdentityKeysItem> {
        let stream = try NativeNice.UnauthenticatedChatConnection_check_identity_keys(
            chat: self,
            items: entries.map { .init(target: $0.0, identityKey: $0.1) }
        )

        return ColdAsyncStream(
            asyncContext: self.tokioAsyncContext,
            stream: stream,
            pull: NativeNice.CheckIdentityKeysStream_next,
            convert: { ($0.chunk, $0.termination) },
            cancel: signal_check_identity_keys_stream_cancel,
        )
    }
}

extension UnauthServiceSelector where Self == UnauthServiceSelectorHelper<any UnauthKeysService> {
    public static var keys: Self { .init() }
}

internal class CheckIdentityKeysStream: NativeHandleOwner<SignalMutPointerCheckIdentityKeysStream> {
    override class func destroyNativeHandle(
        _ handle: NonNull<SignalMutPointerCheckIdentityKeysStream>
    ) -> SignalFfiErrorRef? {
        signal_check_identity_keys_stream_destroy(handle.pointer)
    }
}

extension SignalMutPointerCheckIdentityKeysStream: SignalMutPointer {
    public typealias ConstPointer = SignalConstPointerCheckIdentityKeysStream

    public init(untyped: OpaquePointer?) {
        self.init(raw: untyped)
    }

    public func toOpaque() -> OpaquePointer? {
        self.raw
    }

    public func const() -> SignalConstPointerCheckIdentityKeysStream {
        .init(raw: self.raw)
    }

}
extension SignalConstPointerCheckIdentityKeysStream: SignalConstPointer {
    public func toOpaque() -> OpaquePointer? {
        self.raw
    }
}
