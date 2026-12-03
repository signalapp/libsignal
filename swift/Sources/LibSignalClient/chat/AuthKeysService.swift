//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import Foundation

public struct PreKeyCounts: Equatable, Sendable {
    /// The approximate number of one-time EC pre-keys stored for the
    /// authenticated device and associated with the caller's ACI.
    public let aciEcPreKeyCount: UInt32
    /// The approximate number of one-time KEM pre-keys stored for the
    /// authenticated device and associated with the caller's ACI.
    public let aciKemPreKeyCount: UInt32
    /// The approximate number of one-time EC pre-keys stored for the
    /// authenticated device and associated with the caller's PNI.
    public let pniEcPreKeyCount: UInt32
    /// The approximate number of one-time KEM pre-keys stored for the
    /// authenticated device and associated with the caller's PNI.
    public let pniKemPreKeyCount: UInt32

    public init(
        aciEcPreKeyCount: UInt32,
        aciKemPreKeyCount: UInt32,
        pniEcPreKeyCount: UInt32,
        pniKemPreKeyCount: UInt32
    ) {
        self.aciEcPreKeyCount = aciEcPreKeyCount
        self.aciKemPreKeyCount = aciKemPreKeyCount
        self.pniEcPreKeyCount = pniEcPreKeyCount
        self.pniKemPreKeyCount = pniKemPreKeyCount
    }

    internal static func fromInternal(_ it: BridgePreKeyCounts) -> PreKeyCounts {
        PreKeyCounts(
            aciEcPreKeyCount: UInt32(exactly: it.aciEcPreKeyCount)!,
            aciKemPreKeyCount: UInt32(exactly: it.aciKemPreKeyCount)!,
            pniEcPreKeyCount: UInt32(exactly: it.pniEcPreKeyCount)!,
            pniKemPreKeyCount: UInt32(exactly: it.pniKemPreKeyCount)!,
        )
    }
}

/// A one-time elliptic-curve pre-key, as uploaded to the server.
///
/// This is only the public half of the key; the private half never leaves the
/// device.
public struct PublicEcPreKey: Sendable {
    /// A locally-unique identifier for this key, which peers using this key to
    /// encrypt messages will provide so the private key can be looked up.
    ///
    /// Must be less than `1 << 31` (`Int32.max`).
    public let keyId: UInt32
    /// The public key.
    public let publicKey: PublicKey

    public init(keyId: UInt32, publicKey: PublicKey) {
        self.keyId = keyId
        self.publicKey = publicKey
    }

    public init(_ record: PreKeyRecord) throws {
        self.init(keyId: record.id, publicKey: try record.publicKey())
    }
}

/// A signed elliptic-curve pre-key, as uploaded to the server.
///
/// This is only the public half of the key; the private half never leaves the
/// device.
public struct PublicSignedEcPreKey: Sendable {
    /// A locally-unique identifier for this key, which peers using this key to
    /// encrypt messages will provide so the private key can be looked up.
    ///
    /// Must be less than `1 << 31` (`Int32.max`).
    public let keyId: UInt32
    /// The public key.
    public let publicKey: PublicKey
    /// The signature of the public key by the appropriate identity key.
    public let signature: Data

    public init(keyId: UInt32, publicKey: PublicKey, signature: Data) {
        self.keyId = keyId
        self.publicKey = publicKey
        self.signature = signature
    }

    public init(_ record: SignedPreKeyRecord) throws {
        self.init(keyId: record.id, publicKey: try record.publicKey(), signature: record.signature)
    }
}

/// A KEM pre-key, as uploaded to the server.
///
/// This is only the public half of the key; the private half never leaves the
/// device.
public struct PublicKemPreKey: Sendable {
    /// A locally-unique identifier for this key, which peers using this key to
    /// encrypt messages will provide so the private key can be looked up.
    ///
    /// Must be less than `1 << 31` (`Int32.max`).
    public let keyId: UInt32
    /// The public key.
    public let publicKey: KEMPublicKey
    /// The signature of the public key by the appropriate identity key.
    public let signature: Data

    public init(keyId: UInt32, publicKey: KEMPublicKey, signature: Data) {
        self.keyId = keyId
        self.publicKey = publicKey
        self.signature = signature
    }

    public init(_ record: KyberPreKeyRecord) throws {
        self.init(keyId: record.id, publicKey: try record.publicKey(), signature: record.signature)
    }
}

public protocol AuthKeysService: Sendable {
    /// Retrieves an approximate count of the number of the various kinds of
    /// one-time pre-keys stored for the authenticated device.
    ///
    /// - Throws:
    ///   - the standard Signal network errors
    func getPreKeyCount() async throws -> PreKeyCounts

    /// Fetch the prekeys for a given target user
    ///
    /// This identifies you to the server, so prefer
    /// ``UnauthKeysService/getPreKeys(for:device:auth:)`` whenever you have some form of
    /// sealed-sender authorization for the target.
    ///
    /// - Throws:
    ///   - ``SignalError/serviceIdNotFound(_:)`` if requested identity or device does not
    ///     exist, or device has no available prekeys.
    ///   - the standard Signal network errors
    func getPreKeys(
        for target: ServiceId,
        device: DeviceSpecifier,
    ) async throws -> (
        IdentityKey,
        [PreKeyBundle]
    )

    /// Uploads a new set of one-time EC pre-keys for the authenticated device,
    /// clearing any previously-stored one-time EC pre-keys for `identity`.
    ///
    /// - Parameters:
    ///   - preKeys: Must contain between 1 and 100 keys
    /// - Throws:
    ///   - the standard Signal network errors
    func setOneTimeEcPreKeys(identity: ServiceIdKind, preKeys: [PublicEcPreKey]) async throws

    /// Uploads a new set of one-time KEM pre-keys for the authenticated device,
    /// clearing any previously-stored one-time KEM pre-keys for `identity`.
    ///
    /// - Parameters:
    ///   - preKeys: Must contain between 1 and 100 keys
    /// - Throws:
    ///   - the standard Signal network errors
    func setOneTimeKemPreKeys(identity: ServiceIdKind, preKeys: [PublicKemPreKey]) async throws

    /// Uploads a new signed EC pre-key for the authenticated device,
    /// clearing the previously-stored signed EC pre-key for `identity`.
    ///
    /// - Throws:
    ///   - the standard Signal network errors
    func setSignedEcPreKey(identity: ServiceIdKind, preKey: PublicSignedEcPreKey) async throws

    /// Uploads a new last-resort KEM pre-key for the authenticated device,
    /// clearing the previously-stored last-resort KEM pre-key for `identity`.
    ///
    /// - Throws:
    ///   - the standard Signal network errors
    func setLastResortKemPreKey(identity: ServiceIdKind, preKey: PublicKemPreKey) async throws
}

extension AuthenticatedChatConnection: AuthKeysService {

    public func getPreKeyCount() async throws -> PreKeyCounts {
        return PreKeyCounts.fromInternal(
            try await NativeNice.AuthenticatedChatConnection_get_pre_key_count(
                asyncContext: self.tokioAsyncContext,
                chat: self,
            )
        )
    }

    public func getPreKeys(
        for target: ServiceId,
        device: DeviceSpecifier,
    ) async throws -> (
        IdentityKey,
        [PreKeyBundle]
    ) {
        try await NativeNice.AuthenticatedChatConnection_get_pre_keys(
            asyncContext: self.tokioAsyncContext,
            chat: self,
            target: target,
            device: device,
        )
    }

    public func setOneTimeEcPreKeys(identity: ServiceIdKind, preKeys: [PublicEcPreKey]) async throws {
        var ids = [UInt32](reservingCapacity: preKeys.count)
        var keys = [PublicKey](reservingCapacity: preKeys.count)

        for next in preKeys {
            ids.append(next.keyId)
            keys.append(next.publicKey)
        }

        return try await NativeNice.AuthenticatedChatConnection_set_one_time_ec_pre_keys(
            asyncContext: self.tokioAsyncContext,
            chat: self,
            identityType: identity,
            preKeyIds: ids,
            preKeyData: keys,
        )
    }

    public func setOneTimeKemPreKeys(identity: ServiceIdKind, preKeys: [PublicKemPreKey]) async throws {
        var ids = [UInt32](reservingCapacity: preKeys.count)
        var keys = [KEMPublicKey](reservingCapacity: preKeys.count)
        var signatures = [Data](reservingCapacity: preKeys.count)

        for next in preKeys {
            ids.append(next.keyId)
            keys.append(next.publicKey)
            signatures.append(next.signature)
        }

        return try await NativeNice.AuthenticatedChatConnection_set_one_time_kem_pre_keys(
            asyncContext: self.tokioAsyncContext,
            chat: self,
            identityType: identity,
            preKeyIds: ids,
            preKeyData: keys,
            preKeySignatures: signatures,
        )
    }

    public func setSignedEcPreKey(identity: ServiceIdKind, preKey: PublicSignedEcPreKey) async throws {
        return
            try await NativeNice
            .AuthenticatedChatConnection_set_signed_ec_pre_key(
                asyncContext: self.tokioAsyncContext,
                chat: self,
                identityType: identity,
                id: preKey.keyId,
                key: preKey.publicKey,
                signature: preKey.signature,
            )
    }

    public func setLastResortKemPreKey(identity: ServiceIdKind, preKey: PublicKemPreKey) async throws {
        return
            try await NativeNice
            .AuthenticatedChatConnection_set_last_resort_kem_pre_key(
                asyncContext: self.tokioAsyncContext,
                chat: self,
                identityType: identity,
                id: preKey.keyId,
                key: preKey.publicKey,
                signature: preKey.signature,
            )
    }

}

extension AuthServiceSelector where Self == AuthServiceSelectorHelper<any AuthKeysService> {
    public static var keys: Self { .init() }
}
