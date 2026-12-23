//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import Foundation

/// Network operations used by an existing device (the "primary") to provision a new device.
public protocol AuthProvisioningService: Sendable {
    /// Fetches the public key the secondary uploaded for the provisioning session at `address`.
    ///
    /// The key is only returned if it hashes to `expectedPublicKeyHash`. A mismatch means the server returned a key
    /// the secondary didn't generate, and is reported as ``SignalError/provisioningPublicKeyMismatch(_:)``.
    ///
    /// - Parameters:
    ///   - address: The address from the secondary's provisioning QR code. Must be 16 bytes.
    ///   - expectedPublicKeyHash: The public key hash from the secondary's provisioning QR code. Must be 32 bytes.
    /// - Returns: The secondary's public key, to pass to ``ProvisioningV2/encryptProvisionMessage(secondaryPublicKey:psk:provisionMessage:provisioningType:linkingSecretsBlob:)``.
    /// - Throws:
    ///   - ``SignalError/provisioningAddressNotFound(_:)`` if no provisioning session is open at `address`
    ///   - ``SignalError/provisioningPublicKeyMismatch(_:)`` if the key couldn't be verified; ask the user to scan the
    ///     QR code again
    ///   - ``SignalError/invalidArgument(_:)`` if `address` or `expectedPublicKeyHash` has the wrong length
    ///   - the standard Signal network errors
    func getProvisioningPublicKey(
        address: Data,
        expectedPublicKeyHash: Data
    ) async throws -> ProvisioningV2.ProvisioningPublicKey

    /// Sends an envelope to the secondary with an open provisioning session at `address`,
    /// returning once the server has completely sent it to the secondary.
    ///
    /// - Parameters:
    ///   - address: The address from the secondary's provisioning QR code. Must be 16 bytes.
    ///   - envelope: The ``ProvisioningV2/EncryptedProvisionMessage/envelope`` returned by
    ///     ``ProvisioningV2/encryptProvisionMessage(secondaryPublicKey:psk:provisionMessage:provisioningType:linkingSecretsBlob:)``.
    /// - Throws:
    ///   - ``SignalError/provisioningAddressNotFound(_:)`` if no provisioning session is open at `address`
    ///   - ``SignalError/invalidArgument(_:)`` if `address` is not 16 bytes
    ///   - ``SignalError/internalError(_:)`` if `envelope` is larger than 96 KiB (real provisioning messages are
    ///     nowhere close to that)
    ///   - the standard Signal network errors
    func sendProvisioningMessage(address: Data, envelope: ProvisioningV2.ProvisionEnvelope) async throws
}

extension AuthenticatedChatConnection: AuthProvisioningService {
    public func getProvisioningPublicKey(
        address: Data,
        expectedPublicKeyHash: Data
    ) async throws -> ProvisioningV2.ProvisioningPublicKey {
        try await NativeNice.AuthenticatedChatConnection_get_provisioning_public_key(
            asyncContext: self.tokioAsyncContext,
            chat: self,
            address: try checkedByteCount(address, 16, "address"),
            expectedPublicKeyHash: try checkedByteCount(expectedPublicKeyHash, 32, "expectedPublicKeyHash")
        )
    }

    public func sendProvisioningMessage(address: Data, envelope: ProvisioningV2.ProvisionEnvelope) async throws {
        try await NativeNice.AuthenticatedChatConnection_send_provisioning_message(
            asyncContext: self.tokioAsyncContext,
            chat: self,
            address: try checkedByteCount(address, 16, "address"),
            envelope: envelope.serialized
        )
    }
}

extension AuthServiceSelector where Self == AuthServiceSelectorHelper<any AuthProvisioningService> {
    public static var provisioning: Self { .init() }
}
