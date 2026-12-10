//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import Foundation

public struct LinkedDevice: Equatable {
    /// The identifier for the device within an account.
    public let id: DeviceId
    /// A sequence of bytes that encodes an encrypted human-readable name for
    /// this device.
    public let encryptedName: Data
    /// The approximate time at which this device last connected to the server.
    public let lastSeen: Date
    /// The registration ID of the given device.
    public let registrationId: UInt16
    /// A sequence of bytes that encodes the time,
    /// in milliseconds since the epoch, at which this device was
    /// attached to its parent account.
    public let createdAtCiphertext: Data

    public init(
        id: DeviceId,
        encryptedName: Data,
        lastSeen: Date,
        registrationId: UInt16,
        createdAtCiphertext: Data
    ) {
        self.id = id
        self.encryptedName = encryptedName
        self.lastSeen = lastSeen
        self.registrationId = registrationId
        self.createdAtCiphertext = createdAtCiphertext
    }
}

/// A feature that a device may declare support for.
public enum DeviceCapability: Sendable, CaseIterable {
    // Must be kept in sync with DeviceCapabilityInternal in rust/bridge/shared/types/src/net/chat.rs.
    // The generated bridging code uses this type directly and refers to the cases by name.
    case storage
    case transfer
    case attachmentBackfill
    case sparsePostQuantumRatchet
    case usernameChangeSyncMessage
    case optionalPhoneNumber
    case replyPrivately
    case contactDelete
    case adminRemoveAndDelete
}

public protocol AuthDevicesService: Sendable {
    /// List the devices associated with the current account.
    ///
    /// - Throws:
    ///   - the standard Signal network errors
    func getDevices() async throws -> [LinkedDevice]
    /// Change the password of the current device.
    ///
    /// Changing the password invalidates the connection. This may result in
    /// this call returning a transport error even when the password change has
    /// taken effect, similar to ``AuthAccountsService/deleteAccount()``.
    ///
    /// If this call returns a transport error, keep both passwords and try to
    /// reconnect with the new password. A successful connection confirms the
    /// password change.
    ///
    /// - Parameters:
    ///   - newPassword: Must be between 32 and 255 characters long
    ///
    /// - Throws:
    ///   - the standard Signal network errors
    func changeDevicePassword(to newPassword: String) async throws
    /// Remove a linked device from the current account.
    ///
    /// Linked devices may only remove themselves, and primary devices may
    /// remove any device other than themselves; the server rejects anything
    /// else as a programmer error.
    ///
    /// Removing a device ID that is not on the account also succeeds, so a
    /// caller retrying a removal sees the same result as the original call.
    /// This is not true idempotency, though: device IDs are small and get
    /// reused, so if a new device is linked and assigned ``deviceId`` between
    /// two calls, the second call removes that new device.
    ///
    /// - Throws:
    ///   - the standard Signal network errors
    func removeDevice(deviceId: DeviceId) async throws
    /// Set the name of the given device ID to the provided encrypted name.
    ///
    /// - Parameters:
    ///   - encryptedDeviceName: Must be between 1 and 225 bytes long
    /// - Throws:
    ///   - ``SignalError/deviceIdNotFound(_:)`` if ``deviceId`` could not be found
    ///   - the standard Signal network errors
    func setDeviceName(deviceId: DeviceId, encryptedDeviceName: Data) async throws
    /// Declares that the current device supports the specified features.
    ///
    /// The provided set of capabilities replaces the device's previously
    /// declared capabilities; a capability not listed is cleared.
    ///
    /// - Parameter capabilities: The ``DeviceCapability`` values supported by
    ///   the current device.
    /// - Throws:
    ///   - the standard Signal network errors
    func setCapabilities(_ capabilities: Set<DeviceCapability>) async throws
    /// Sets the APNs device token the server should use to send new message
    /// notifications to the authenticated device.
    ///
    /// - Parameters:
    ///   - apnsToken: Must not be empty
    /// - Throws:
    ///   - the standard Signal network errors
    func setPushToken(apns apnsToken: String) async throws
    /// Remove any push tokens associated with the current device.
    ///
    /// After this call, the server will assume the current device will
    /// periodically poll for new messages.
    ///
    /// - Throws:
    ///   - the standard Signal network errors
    func clearPushToken() async throws
}

extension AuthenticatedChatConnection: AuthDevicesService {

    public func getDevices() async throws -> [LinkedDevice] {
        return try await NativeNice.AuthenticatedChatConnection_get_devices(
            asyncContext: self.tokioAsyncContext,
            chat: self,
        )
    }

    public func changeDevicePassword(to newPassword: String) async throws {
        return try await NativeNice.AuthenticatedChatConnection_change_device_password(
            asyncContext: self.tokioAsyncContext,
            chat: self,
            newPassword: newPassword
        )
    }

    public func removeDevice(deviceId: DeviceId) async throws {
        return try await NativeNice.AuthenticatedChatConnection_remove_device(
            asyncContext: self.tokioAsyncContext,
            chat: self,
            deviceId: deviceId
        )
    }

    public func setDeviceName(deviceId: DeviceId, encryptedDeviceName: Data) async throws {
        return try await NativeNice.AuthenticatedChatConnection_set_device_name(
            asyncContext: self.tokioAsyncContext,
            chat: self,
            deviceId: deviceId,
            encryptedName: encryptedDeviceName
        )
    }

    public func setCapabilities(_ capabilities: Set<DeviceCapability>) async throws {
        return try await NativeNice.AuthenticatedChatConnection_set_capabilities(
            asyncContext: self.tokioAsyncContext,
            chat: self,
            capabilities: Array(capabilities)
        )
    }

    public func setPushToken(apns apnsToken: String) async throws {
        return try await NativeNice.AuthenticatedChatConnection_set_push_token_apns(
            asyncContext: self.tokioAsyncContext,
            chat: self,
            apnsToken: apnsToken
        )
    }

    public func clearPushToken() async throws {
        return try await NativeNice.AuthenticatedChatConnection_clear_push_token(
            asyncContext: self.tokioAsyncContext,
            chat: self,
        )
    }

}

extension AuthServiceSelector where Self == AuthServiceSelectorHelper<any AuthDevicesService> {
    public static var devices: Self { .init() }
}
