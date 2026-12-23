//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import XCTest

@testable import LibSignalClient

// These testing endpoints aren't generated in device builds, to save on code size.
#if !os(iOS) || targetEnvironment(simulator)

class AuthCredentialsServiceTests: AuthChatServiceTestBase<any AuthCredentialsService> {
    override class var selector: SelectorCheck { .credentials }

    func testGetSenderCertificates() async throws {
        // The public API always uses the current time, so this skips the cases whose
        // certificates only pass with the `now` from the test case.
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000)
        let cases = try NativeTestingNice.TESTING_GetSenderCertificatesTests().filter {
            switch $0.response {
            case .success(let expected): return expected.withoutE164.expiration > nowMs
            case .invalidResponse, .phoneNumberMismatch: return true
            }
        }
        try await testGrpcCases(
            cases,
            invoke: { api, args in
                try await api.getSenderCertificates(
                    aci: args.aci,
                    deviceId: args.deviceId,
                    e164: args.e164,
                    trustRoots: [try PublicKey(args.trustRoot)],
                )
            },
            check: checkSenderCertificates
        )
    }
}

private func checkSenderCertificates(
    expected: GetSenderCertificatesOut,
    actual: Result<SenderCertificates, any Error>
) throws {
    switch expected {
    case .success(let expected):
        let actual = try actual.get()
        XCTAssertEqual(actual.withE164?.serialize(), expected.withE164?.serialize())
        XCTAssertEqual(actual.withoutE164.serialize(), expected.withoutE164.serialize())
    case .invalidResponse:
        do {
            _ = try actual.get()
            XCTFail("Expected exception")
        } catch SignalError.networkProtocolError(_) {}
    case .phoneNumberMismatch:
        do {
            _ = try actual.get()
            XCTFail("Expected exception")
        } catch SignalError.phoneNumberMismatch(_) {}
    }
}

class AuthCredentialsServiceImplTests: AuthChatServiceTestBase<AuthenticatedChatConnection> {
    override class var selector: SelectorCheck { .allAuthenticatedConnection }

    func testGetSenderCertificates() async throws {
        try await testGrpcCases(
            try NativeTestingNice.TESTING_GetSenderCertificatesTests(),
            invoke: { api, args in
                try await api.getSenderCertificatesImpl(
                    aci: args.aci,
                    deviceId: args.deviceId,
                    e164: args.e164,
                    trustRoots: [try PublicKey(args.trustRoot)],
                    now: args.now,
                )
            },
            check: checkSenderCertificates
        )
    }
}

#endif
