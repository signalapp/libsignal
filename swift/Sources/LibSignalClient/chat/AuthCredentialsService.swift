//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import Foundation

/// The certificates the current device attaches to its sealed sender messages.
public struct SenderCertificates: Sendable {
    /// `nil` if the account has no phone number.
    public var withE164: SenderCertificate?
    public var withoutE164: SenderCertificate

    public init(withE164: SenderCertificate?, withoutE164: SenderCertificate) {
        self.withE164 = withE164
        self.withoutE164 = withoutE164
    }
}

public protocol AuthCredentialsService: Sendable {
    /// Fetches certificates that identify the current device to the recipients of its sealed
    /// sender messages.
    ///
    /// Both certificates are fetched together so the server does not learn which one the caller
    /// will use. Each is checked against the given account, device, phone number and trust roots,
    /// and will not expire within the hour.
    ///
    /// - Parameters:
    ///   - e164: `nil` if the account has no phone number.
    /// - Throws:
    ///   - ``SignalError/phoneNumberMismatch(_:)`` if the server's phone number for the account
    ///     does not match `e164`. This usually means the local number is out of date: the
    ///     account's number was changed on another device, and this device has not processed that
    ///     change yet. Finish processing incoming messages, then retry with the current number.
    ///   - the standard Signal network errors
    func getSenderCertificates(
        aci: Aci,
        deviceId: DeviceId,
        e164: String?,
        trustRoots: [PublicKey],
    ) async throws -> SenderCertificates
}

extension AuthenticatedChatConnection: AuthCredentialsService {
    public func getSenderCertificates(
        aci: Aci,
        deviceId: DeviceId,
        e164: String?,
        trustRoots: [PublicKey],
    ) async throws -> SenderCertificates {
        return try await self.getSenderCertificatesImpl(
            aci: aci,
            deviceId: deviceId,
            e164: e164,
            trustRoots: trustRoots,
        )
    }

    internal func getSenderCertificatesImpl(
        aci: Aci,
        deviceId: DeviceId,
        e164: String?,
        trustRoots: [PublicKey],
        now: Date = Date(),
    ) async throws -> SenderCertificates {
        return try await NativeNice.AuthenticatedChatConnection_get_sender_certificates(
            asyncContext: self.tokioAsyncContext,
            chat: self,
            aci: aci,
            deviceId: deviceId,
            e164: e164,
            trustRoots: trustRoots,
            now: now,
        )
    }
}

extension AuthServiceSelector where Self == AuthServiceSelectorHelper<any AuthCredentialsService> {
    public static var credentials: Self { .init() }
}
