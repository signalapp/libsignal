//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import Foundation
import SignalFfi

/// The kind of provisioning operation a provisioning message is encrypted for.
public enum ProvisioningType: UInt8, Sendable {
    // These raw values are passed across the bridge and must match the Rust enum.

    /// Linking a new secondary device to an existing account.
    case link = 0
    /// Re-registering an account on a new device, transferring from the old one.
    case rereg = 1
}

/// Version 2 of device provisioning, which encrypts with a post-quantum KEM and a preshared key from the secondary's
/// provisioning QR code.
public enum ProvisioningV2 {
    /// An encrypted provisioning message, sent from the primary to the secondary.
    ///
    /// The primary gets one from
    /// ``encryptProvisionMessage(secondaryPublicKey:psk:provisionMessage:provisioningType:linkingSecretsBlob:)`` and sends it with
    /// ``AuthProvisioningService/sendProvisioningMessage(address:envelope:)``. The secondary's provisioning session
    /// receives and decrypts it.
    public struct ProvisionEnvelope: Sendable {
        internal let serialized: Data

        internal init(_ serialized: Data) {
            self.serialized = serialized
        }

        /// The serialized envelope, for apps that deliver it themselves instead of with
        /// ``AuthProvisioningService/sendProvisioningMessage(address:envelope:)``. The secondary decrypts it with
        /// ``RecvProvisionCiphertextState/decryptEnvelope(_:)``.
        public func serialize() -> Data {
            self.serialized
        }
    }

    /// The public key a secondary device uses to receive a ``ProvisionEnvelope``.
    ///
    /// The secondary's provisioning session generates and uploads it. The primary fetches it with
    /// ``AuthProvisioningService/getProvisioningPublicKey(address:expectedPublicKeyHash:)`` and encrypts to it with
    /// ``encryptProvisionMessage(secondaryPublicKey:psk:provisionMessage:provisioningType:linkingSecretsBlob:)``.
    public class ProvisioningPublicKey: NativeHandleOwner<SignalMutPointerProvisioningPublicKeyV2>,
        @unchecked Sendable
    {
        /// Wraps a serialized public key that the primary got from somewhere other than the secondary's QR code, such
        /// as a server relaying it, once the key is checked against the hash from the QR code.
        ///
        /// Use this when the secondary uses ``RecvProvisionCiphertextState`` instead of a ``ProvisioningSession``.
        ///
        /// - Parameters:
        ///   - publicKey: The serialized public key, i.e. ``RecvProvisionCiphertextState/publicKey``.
        ///   - expectedPublicKeyHash: The public key hash from the secondary's QR code, i.e.
        ///     ``RecvProvisionCiphertextState/publicKeyHash``. Must be 32 bytes.
        /// - Throws:
        ///   - ``SignalError/provisioningPublicKeyMismatch(_:)`` if `publicKey` doesn't hash to `expectedPublicKeyHash`,
        ///     meaning whoever relayed it substituted a key the secondary didn't generate
        ///   - ``SignalError/invalidMessage(_:)`` if `publicKey` has the wrong length
        ///   - ``SignalError/invalidArgument(_:)`` if `expectedPublicKeyHash` is not 32 bytes
        public convenience init<Bytes: ContiguousBytes>(_ publicKey: Bytes, expectedPublicKeyHash: Data) throws {
            let expectedPublicKeyHash = try checkedByteCount(expectedPublicKeyHash, 32, "expectedPublicKeyHash")
            let handle = try publicKey.withUnsafeBorrowedBuffer { publicKeyFfi in
                try FixedByteArrayConverter<FixedByteArrayHelper32>.convertArgBorrowed(expectedPublicKeyHash) {
                    expectedPublicKeyHashFfi in
                    try invokeFnReturningValueByPointer(.init()) {
                        signal_provisioning_public_key_v2_deserialize($0, publicKeyFfi, expectedPublicKeyHashFfi)
                    }
                }
            }
            self.init(owned: NonNull(handle)!)
        }

        override internal class func destroyNativeHandle(
            _ handle: NonNull<SignalMutPointerProvisioningPublicKeyV2>
        ) -> SignalFfiErrorRef? {
            return signal_provisioning_public_key_v2_destroy(handle.pointer)
        }
    }

    /// The result of ``encryptProvisionMessage(secondaryPublicKey:psk:provisionMessage:provisioningType:linkingSecretsBlob:)``.
    public struct EncryptedProvisionMessage: Sendable {
        /// The envelope to send to the secondary.
        public let envelope: ProvisionEnvelope
        /// The linking secrets blob passed to
        /// ``encryptProvisionMessage(secondaryPublicKey:psk:provisionMessage:provisioningType:linkingSecretsBlob:)``,
        /// with this secondary's secrets appended.
        ///
        /// When linking, store this in place of the old blob once
        /// ``AuthProvisioningService/sendProvisioningMessage(address:envelope:)`` succeeds. If sending fails, discard
        /// it and keep the old blob. When re-registering, there's no need to store it.
        public let linkingSecretsBlob: Data

        internal init(envelope: ProvisionEnvelope, linkingSecretsBlob: Data) {
            self.envelope = envelope
            self.linkingSecretsBlob = linkingSecretsBlob
        }
    }

    /// Everything the secondary puts in its provisioning QR code, from ``ProvisioningSession/qrCodeContents()``.
    public struct ProvisioningQrCodeContents: Sendable {
        /// The 16-byte address that the primary should send its provisioning message to.
        public let address: Data
        /// The 32-byte hash of the secondary's public key, which the primary checks the fetched key against.
        public let publicKeyHash: Data
        /// The 32-byte preshared key the primary should encrypt with.
        public let psk: Data

        internal init(address: Data, publicKeyHash: Data, psk: Data) {
            self.address = address
            self.publicKeyHash = publicKeyHash
            self.psk = psk
        }
    }

    /// A decrypted provisioning message, from ``ProvisioningSession/provisionMessage()`` or
    /// ``RecvProvisionCiphertextState/decryptEnvelope(_:)``.
    public struct DecryptedProvisionEnvelope: Sendable {
        /// The serialized `ProvisionMessage` or `RegistrationProvisionMessage` sent by the primary.
        public let provisionMessage: Data
        /// Secrets shared with the primary. When linking, this device must store it. When re-registering, there's no
        /// need to store it.
        public let linkingSecretsBlob: Data

        internal init(provisionMessage: Data, linkingSecretsBlob: Data) {
            self.provisionMessage = provisionMessage
            self.linkingSecretsBlob = linkingSecretsBlob
        }
    }

    /// A secondary device's keypair and preshared key, for apps that carry provisioning messages between devices
    /// themselves instead of with a ``ProvisioningSession``.
    ///
    /// The secondary makes ``publicKey`` available to the primary through any channel, such as its own server, and
    /// shows the primary ``publicKeyHash`` and ``psk`` out of band, as a ``ProvisioningSession`` does in its QR code.
    /// The primary checks the key with ``ProvisioningPublicKey/init(_:expectedPublicKeyHash:)`` and encrypts to it with
    /// ``encryptProvisionMessage(secondaryPublicKey:psk:provisionMessage:provisioningType:linkingSecretsBlob:)``.
    ///
    /// ``decryptEnvelope(_:)`` can only be called once. It erases the secrets whether or not it succeeds, so generate a
    /// new state for every attempt.
    public class RecvProvisionCiphertextState: NativeHandleOwner<SignalMutPointerRecvProvisionCiphertextStateV2>,
        @unchecked Sendable
    {
        /// Generates a new state with a fresh keypair and preshared key.
        public static func generate(provisioningType: ProvisioningType) -> RecvProvisionCiphertextState {
            failOnError {
                try NativeNice.RecvProvisionCiphertextStateV2_Generate(provisioningType: provisioningType)
            }
        }

        override internal class func destroyNativeHandle(
            _ handle: NonNull<SignalMutPointerRecvProvisionCiphertextStateV2>
        ) -> SignalFfiErrorRef? {
            return signal_recv_provision_ciphertext_state_v2_destroy(handle.pointer)
        }

        /// The serialized public key the primary should encrypt to, which the secondary makes available to the
        /// primary. Too large for a QR code.
        public var publicKey: Data {
            failOnError {
                try NativeNice.RecvProvisionCiphertextStateV2_GetPublicKey(state: self)
            }
        }

        /// The 32-byte hash of ``publicKey``, which the secondary shows the primary out of band.
        public var publicKeyHash: Data {
            failOnError {
                try NativeNice.RecvProvisionCiphertextStateV2_GetPublicKeyHash(state: self)
            }
        }

        /// The 32-byte preshared key, which the secondary shows the primary out of band.
        ///
        /// - Throws: ``SignalError/invalidArgument(_:)`` if ``decryptEnvelope(_:)`` has already been called, which
        ///   erases it.
        public var psk: Data {
            get throws {
                try NativeNice.RecvProvisionCiphertextStateV2_GetPsk(state: self)
            }
        }

        /// Decrypts an envelope from the primary, returning the underlying serialized `ProvisionMessage` or
        /// `RegistrationProvisionMessage` and this device's linking secrets blob.
        ///
        /// This erases the state's secrets whether or not it succeeds, so it can only be called once.
        ///
        /// - Throws:
        ///   - ``SignalError/invalidMessage(_:)`` if the envelope is malformed, was not encrypted to this state, or
        ///     has been tampered with
        ///   - ``SignalError/invalidArgument(_:)`` if this has already been called
        public func decryptEnvelope<Bytes: ContiguousBytes>(_ envelope: Bytes) throws -> DecryptedProvisionEnvelope {
            let decrypted = try NativeNice.RecvProvisionCiphertextStateV2_DecryptEnvelope(
                state: self,
                envelope: envelope.withUnsafeBytes { Data($0) }
            )
            return DecryptedProvisionEnvelope(
                provisionMessage: decrypted.provisionMessage,
                linkingSecretsBlob: decrypted.linkingSecretsBlob
            )
        }
    }

    /// Encrypts a serialized `ProvisionMessage` or `RegistrationProvisionMessage` to a secondary device, returning the
    /// envelope to send and an updated linking secrets blob.
    ///
    /// - Parameters:
    ///   - secondaryPublicKey: The secondary's public key, from
    ///     ``AuthProvisioningService/getProvisioningPublicKey(address:expectedPublicKeyHash:)``.
    ///   - psk: The preshared key from the secondary's provisioning QR code, i.e.
    ///     ``ProvisioningQrCodeContents/psk``. Must be 32 bytes.
    ///   - linkingSecretsBlob: The linking secrets blob this device has stored, or `nil` if it has none yet.
    /// - Throws:
    ///   - ``SignalError/invalidMessage(_:)`` if `secondaryPublicKey` is not a valid public key
    ///   - ``SignalError/invalidArgument(_:)`` if `psk` is not 32 bytes
    public static func encryptProvisionMessage<MessageBytes: ContiguousBytes>(
        secondaryPublicKey: ProvisioningPublicKey,
        psk: Data,
        provisionMessage: MessageBytes,
        provisioningType: ProvisioningType,
        linkingSecretsBlob: Data?
    ) throws -> EncryptedProvisionMessage {
        let encrypted = try NativeNice.ProvisioningV2_EncryptProvisionMessage(
            secondaryPublicKey: secondaryPublicKey,
            psk: try checkedByteCount(psk, 32, "psk"),
            provisionMessage: provisionMessage.withUnsafeBytes { Data($0) },
            provisioningType: provisioningType,
            linkingSecretsBlob: linkingSecretsBlob
        )
        return EncryptedProvisionMessage(
            envelope: ProvisionEnvelope(encrypted.envelope),
            linkingSecretsBlob: encrypted.linkingSecretsBlob
        )
    }
}

/// Checks the length of a fixed-size argument before the generated bridge converts it, throwing
/// ``SignalError/invalidArgument(_:)`` instead of trapping if it's wrong.
internal func checkedByteCount(_ value: Data, _ count: Int, _ name: String) throws -> Data {
    guard value.count == count else {
        throw SignalError.invalidArgument("\(name) must be \(count) bytes (got \(value.count))")
    }
    return value
}

extension SignalMutPointerProvisioningPublicKeyV2: SignalMutPointer {
    public typealias ConstPointer = SignalConstPointerProvisioningPublicKeyV2

    public init(untyped: OpaquePointer?) {
        self.init(raw: untyped)
    }

    public func toOpaque() -> OpaquePointer? {
        self.raw
    }

    public func const() -> Self.ConstPointer {
        Self.ConstPointer(raw: self.raw)
    }
}

extension SignalConstPointerProvisioningPublicKeyV2: SignalConstPointer {
    public func toOpaque() -> OpaquePointer? {
        self.raw
    }
}

extension SignalMutPointerRecvProvisionCiphertextStateV2: SignalMutPointer {
    public typealias ConstPointer = SignalConstPointerRecvProvisionCiphertextStateV2

    public init(untyped: OpaquePointer?) {
        self.init(raw: untyped)
    }

    public func toOpaque() -> OpaquePointer? {
        self.raw
    }

    public func const() -> Self.ConstPointer {
        Self.ConstPointer(raw: self.raw)
    }
}

extension SignalConstPointerRecvProvisionCiphertextStateV2: SignalConstPointer {
    public func toOpaque() -> OpaquePointer? {
        self.raw
    }
}
