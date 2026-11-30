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
    ) async throws -> (
        IdentityKey,
        [PreKeyBundle]
    )
}

extension UnauthenticatedChatConnection: UnauthKeysService {
    public func getPreKeys(
        for target: ServiceId,
        device: DeviceSpecifier,
        auth: UserBasedAuthorization,
    ) async throws -> (
        IdentityKey,
        [PreKeyBundle]
    ) {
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
}

extension UnauthServiceSelector where Self == UnauthServiceSelectorHelper<any UnauthKeysService> {
    public static var keys: Self { .init() }
}
