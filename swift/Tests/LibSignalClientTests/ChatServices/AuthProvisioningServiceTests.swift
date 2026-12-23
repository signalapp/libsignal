//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import XCTest

@testable import LibSignalClient

// These testing endpoints aren't generated in device builds, to save on code size.
#if !os(iOS) || targetEnvironment(simulator)

class AuthProvisioningServiceTests: AuthChatServiceTestBase<any AuthProvisioningService> {
    override class var selector: SelectorCheck { .provisioning }

    func testGetProvisioningPublicKey() async throws {
        try await testGrpcCases(
            try NativeTestingNice.TESTING_GetProvisioningPublicKeyTests(),
            invoke: { api, args in
                let (address, expectedPublicKeyHash) = args
                return try await api.getProvisioningPublicKey(
                    address: address,
                    expectedPublicKeyHash: expectedPublicKeyHash
                )
            },
            check: { expected, actual in
                switch expected {
                case .success:
                    let key = try actual.get()
                    let encrypt = { (linkingSecretsBlob: Data?) in
                        try ProvisioningV2.encryptProvisionMessage(
                            secondaryPublicKey: key,
                            psk: Data(count: 32),
                            provisionMessage: Data("hello".utf8),
                            provisioningType: .link,
                            linkingSecretsBlob: linkingSecretsBlob
                        )
                    }

                    // Check that the linkingSecretsBlob has 64B entries and is append-only
                    let first = try encrypt(nil)
                    XCTAssertEqual(64, first.linkingSecretsBlob.count)
                    let second = try encrypt(first.linkingSecretsBlob)
                    XCTAssertEqual(128, second.linkingSecretsBlob.count)
                    XCTAssertEqual(first.linkingSecretsBlob, second.linkingSecretsBlob.prefix(64))
                    XCTAssertNotEqual(first.linkingSecretsBlob, second.linkingSecretsBlob.suffix(64))

                    // Check that encryption with a too-short PSK fails
                    XCTAssertThrowsError(
                        try ProvisioningV2.encryptProvisionMessage(
                            secondaryPublicKey: key,
                            psk: Data(count: 31),
                            provisionMessage: Data("hello".utf8),
                            provisioningType: .link,
                            linkingSecretsBlob: nil
                        )
                    ) { err in
                        guard case SignalError.invalidArgument(_) = err else {
                            XCTFail("unexpected error: \(err)")
                            return
                        }
                    }
                case .addressNotFound:
                    XCTAssertThrowsError(try actual.get()) { err in
                        guard case SignalError.provisioningAddressNotFound(_) = err else {
                            XCTFail("unexpected error: \(err)")
                            return
                        }
                    }
                case .publicKeyMismatch:
                    XCTAssertThrowsError(try actual.get()) { err in
                        guard case SignalError.provisioningPublicKeyMismatch(_) = err else {
                            XCTFail("unexpected error: \(err)")
                            return
                        }
                    }
                case .unexpected(let contains):
                    XCTAssertThrowsError(try actual.get()) { err in
                        guard case SignalError.networkProtocolError(let message) = err else {
                            XCTFail("unexpected error: \(err)")
                            return
                        }
                        XCTAssert(message.contains(contains), message)
                    }
                }
            }
        )
    }

    func testSendProvisioningMessage() async throws {
        try await testGrpcCases(
            try NativeTestingNice.TESTING_SendProvisioningMessageTests(),
            invoke: { api, args in
                let (address, envelope) = args
                try await api.sendProvisioningMessage(
                    address: address,
                    envelope: ProvisioningV2.ProvisionEnvelope(envelope)
                )
            },
            check: { expected, actual in
                switch expected {
                case .success:
                    try actual.get()
                case .addressNotFound:
                    XCTAssertThrowsError(try actual.get()) { err in
                        guard case SignalError.provisioningAddressNotFound(_) = err else {
                            XCTFail("unexpected error: \(err)")
                            return
                        }
                    }
                case .unexpected(let contains):
                    XCTAssertThrowsError(try actual.get()) { err in
                        guard case SignalError.networkProtocolError(let message) = err else {
                            XCTFail("unexpected error: \(err)")
                            return
                        }
                        XCTAssert(message.contains(contains), message)
                    }
                }
            }
        )
    }

    func testWrongLengthArguments() async throws {
        for (address, expectedPublicKeyHash) in [
            (Data(count: 15), Data(count: 32)), (Data(count: 16), Data(count: 33)),
        ] {
            do {
                _ = try await self.api.getProvisioningPublicKey(
                    address: address,
                    expectedPublicKeyHash: expectedPublicKeyHash
                )
                XCTFail("should have failed")
            } catch SignalError.invalidArgument(_) {
            }
        }

        do {
            try await self.api.sendProvisioningMessage(
                address: Data(count: 17),
                envelope: ProvisioningV2.ProvisionEnvelope(Data("envelope".utf8))
            )
            XCTFail("should have failed")
        } catch SignalError.invalidArgument(_) {
        }
    }
}

#endif
