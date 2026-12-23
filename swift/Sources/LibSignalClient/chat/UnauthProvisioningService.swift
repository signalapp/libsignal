//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import Foundation
import SignalFfi

/// Network operations used by a device that is being provisioned (the "secondary").
public protocol UnauthProvisioningService: Sendable {
    /// Opens a provisioning session over gRPC for the primary to send to.
    ///
    /// Each call generates a fresh keypair and preshared key and opens a new provisioning session with them. Thus,
    /// opening multiple sessions, or retrying, will use fresh secrets every time.
    ///
    /// Wait for ``ProvisioningSession/qrCodeContents()`` to show the primary the QR code, then for
    /// ``ProvisioningSession/provisionMessage()`` to receive and decrypt what the primary sends.
    func openProvisioningSession(provisioningType: ProvisioningType) throws -> ProvisioningSession
}

extension UnauthenticatedChatConnection: UnauthProvisioningService {
    public func openProvisioningSession(provisioningType: ProvisioningType) throws -> ProvisioningSession {
        ProvisioningSession(
            handle: try NativeNice.UnauthenticatedChatConnection_open_provisioning_session(
                chat: self,
                provisioningType: provisioningType
            ),
            tokioAsyncContext: self.tokioAsyncContext
        )
    }
}

extension UnauthServiceSelector where Self == UnauthServiceSelectorHelper<any UnauthProvisioningService> {
    public static var provisioning: Self { .init() }
}

/// A provisioning session opened by the secondary with
/// ``UnauthProvisioningService/openProvisioningSession(provisioningType:)``.
///
/// The session owns the secondary's keypair and preshared key. It provides the ``qrCodeContents()`` for the secondary
/// to show the primary, then decrypts the primary's ``provisionMessage()``. Its secrets are erased once it decrypts
/// that message. Call ``close()`` when the session is no longer needed; releasing the session also closes the gRPC
/// session.
public final class ProvisioningSession: Sendable {
    private let handle: ProvisioningSessionHandle
    private let tokioAsyncContext: TokioAsyncContext

    fileprivate init(handle: ProvisioningSessionHandle, tokioAsyncContext: TokioAsyncContext) {
        self.handle = handle
        self.tokioAsyncContext = tokioAsyncContext
    }

    /// Waits for the session's address, then returns everything the secondary should show the primary in its
    /// provisioning QR code.
    ///
    /// Once the address has arrived, later calls return immediately. There is no built-in timeout. Apply your own.
    ///
    /// - Throws:
    ///   - ``SignalError/provisioningSessionExpired(_:)`` if the server closed the session first
    ///   - ``SignalError/invalidArgument(_:)`` if ``provisionMessage()`` has already been called
    ///   - the standard Signal network errors
    public func qrCodeContents() async throws -> ProvisioningV2.ProvisioningQrCodeContents {
        try await NativeNice.ProvisioningSession_qr_code_contents(
            asyncContext: self.tokioAsyncContext,
            session: self.handle
        )
    }

    /// Waits for the primary's provisioning message and decrypts it, returning the underlying serialized
    /// `ProvisionMessage` or `RegistrationProvisionMessage`, along with the provision-time secret and this secondary's
    /// unique identifier.
    ///
    /// Call this only after ``qrCodeContents()`` has returned, since the primary can't send anything until it has
    /// scanned the QR code. This can only be called once.
    ///
    /// There is no built-in timeout. The server should end the stream after 90 sec, but don't rely on that.
    ///
    /// - Throws:
    ///   - ``SignalError/provisioningSessionExpired(_:)`` if the server closed the session before the primary sent
    ///     anything; the secondary should open a new session
    ///   - ``SignalError/invalidMessage(_:)`` if the primary's message could not be decrypted
    ///   - ``SignalError/invalidArgument(_:)`` if called before ``qrCodeContents()`` has returned, or more than once
    ///   - the standard Signal network errors
    public func provisionMessage() async throws -> ProvisioningV2.DecryptedProvisionEnvelope {
        let decrypted = try await NativeNice.ProvisioningSession_provision_message(
            asyncContext: self.tokioAsyncContext,
            session: self.handle
        )
        return ProvisioningV2.DecryptedProvisionEnvelope(
            provisionMessage: decrypted.provisionMessage,
            linkingSecretsBlob: decrypted.linkingSecretsBlob
        )
    }

    /// Closes the gRPC session and erases its secrets, without waiting for the session to be released.
    ///
    /// Any pending call to ``qrCodeContents()`` or ``provisionMessage()`` throws
    /// ``SignalError/requestTimeoutError(_:)``, as does any later call.
    public func close() {
        failOnError {
            try self.handle.withNativeHandle { handle in
                try checkError(signal_provisioning_session_close(handle.const()))
            }
        }
    }
}

internal class ProvisioningSessionHandle: NativeHandleOwner<SignalMutPointerProvisioningSession>, @unchecked Sendable {
    override class func destroyNativeHandle(
        _ handle: NonNull<SignalMutPointerProvisioningSession>
    ) -> SignalFfiErrorRef? {
        signal_provisioning_session_destroy(handle.pointer)
    }
}

extension SignalMutPointerProvisioningSession: SignalMutPointer {
    public typealias ConstPointer = SignalConstPointerProvisioningSession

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

extension SignalConstPointerProvisioningSession: SignalConstPointer {
    public func toOpaque() -> OpaquePointer? {
        self.raw
    }
}
