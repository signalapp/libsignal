//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import Foundation
import LibSignalClient
import XCTest

class ProvisioningV2Tests: TestCaseBase {
    /// Encrypts `message` the way a primary would, after checking the secondary's public key against its hash.
    private func encrypt(
        to secondary: ProvisioningV2.RecvProvisionCiphertextState,
        _ message: Data,
        provisioningType: ProvisioningType = .link,
        linkingSecretsBlob: Data? = nil
    ) throws -> ProvisioningV2.EncryptedProvisionMessage {
        try ProvisioningV2.encryptProvisionMessage(
            secondaryPublicKey: ProvisioningV2.ProvisioningPublicKey(
                secondary.publicKey,
                expectedPublicKeyHash: secondary.publicKeyHash
            ),
            psk: secondary.psk,
            provisionMessage: message,
            provisioningType: provisioningType,
            linkingSecretsBlob: linkingSecretsBlob
        )
    }

    func testRoundTrip() throws {
        for provisioningType in [ProvisioningType.link, .rereg] {
            let secondary = ProvisioningV2.RecvProvisionCiphertextState.generate(provisioningType: provisioningType)
            XCTAssertEqual(1665, secondary.publicKey.count)
            XCTAssertEqual(32, secondary.publicKeyHash.count)
            XCTAssertEqual(32, try secondary.psk.count)

            let message = Data("provision message".utf8)
            let existingBlob = Data(repeating: 0x11, count: 64)
            let encrypted = try encrypt(
                to: secondary,
                message,
                provisioningType: provisioningType,
                linkingSecretsBlob: existingBlob
            )
            let decrypted = try secondary.decryptEnvelope(encrypted.envelope.serialize())
            XCTAssertEqual(message, decrypted.provisionMessage)

            // The primary appends the same 64-byte entry the secondary gets.
            XCTAssertEqual(64, decrypted.linkingSecretsBlob.count)
            XCTAssertEqual(existingBlob + decrypted.linkingSecretsBlob, encrypted.linkingSecretsBlob)
        }
    }

    func testDecryptOnlyOnce() throws {
        let secondary = ProvisioningV2.RecvProvisionCiphertextState.generate(provisioningType: .link)
        let publicKey = secondary.publicKey
        let envelope = try encrypt(to: secondary, Data([1, 2, 3])).envelope.serialize()
        _ = try secondary.decryptEnvelope(envelope)

        // The public parts remain, but the secrets are gone.
        XCTAssertEqual(publicKey, secondary.publicKey)
        XCTAssertThrowsError(try secondary.psk) {
            guard case SignalError.invalidArgument(_) = $0 else {
                XCTFail("wrong error: \($0)")
                return
            }
        }
        XCTAssertThrowsError(try secondary.decryptEnvelope(envelope)) {
            guard case SignalError.invalidArgument(_) = $0 else {
                XCTFail("wrong error: \($0)")
                return
            }
        }
    }

    func testFailedDecryptionErasesState() throws {
        let secondary = ProvisioningV2.RecvProvisionCiphertextState.generate(provisioningType: .link)
        let envelope = try encrypt(to: secondary, Data([1, 2, 3])).envelope.serialize()
        XCTAssertThrowsError(try secondary.decryptEnvelope(Data([0xFF]))) {
            guard case SignalError.invalidMessage(_) = $0 else {
                XCTFail("wrong error: \($0)")
                return
            }
        }
        XCTAssertThrowsError(try secondary.decryptEnvelope(envelope)) {
            guard case SignalError.invalidArgument(_) = $0 else {
                XCTFail("wrong error: \($0)")
                return
            }
        }
    }

    func testWrongRecipientOrType() throws {
        // Every failed attempt uses up a state, so each case gets its own.
        let other = ProvisioningV2.RecvProvisionCiphertextState.generate(provisioningType: .link)
        let wrongRecipient = ProvisioningV2.RecvProvisionCiphertextState.generate(provisioningType: .link)
        let toOther = try encrypt(to: other, Data([1, 2, 3])).envelope.serialize()

        let wrongType = ProvisioningV2.RecvProvisionCiphertextState.generate(provisioningType: .link)
        let asRereg = try encrypt(to: wrongType, Data([1, 2, 3]), provisioningType: .rereg).envelope.serialize()

        for (state, envelope) in [(wrongRecipient, toOther), (wrongType, asRereg)] {
            XCTAssertThrowsError(try state.decryptEnvelope(envelope)) {
                guard case SignalError.invalidMessage(_) = $0 else {
                    XCTFail("wrong error: \($0)")
                    return
                }
            }
        }
    }

    func testPublicKeyChecks() throws {
        let secondary = ProvisioningV2.RecvProvisionCiphertextState.generate(provisioningType: .link)
        let other = ProvisioningV2.RecvProvisionCiphertextState.generate(provisioningType: .link)

        XCTAssertThrowsError(
            try ProvisioningV2.ProvisioningPublicKey(secondary.publicKey, expectedPublicKeyHash: other.publicKeyHash)
        ) {
            guard case SignalError.provisioningPublicKeyMismatch(_) = $0 else {
                XCTFail("wrong error: \($0)")
                return
            }
        }
        XCTAssertThrowsError(
            try ProvisioningV2.ProvisioningPublicKey(
                secondary.publicKey.dropLast(),
                expectedPublicKeyHash: secondary.publicKeyHash
            )
        ) {
            guard case SignalError.invalidMessage(_) = $0 else {
                XCTFail("wrong error: \($0)")
                return
            }
        }
        XCTAssertThrowsError(
            try ProvisioningV2.ProvisioningPublicKey(
                secondary.publicKey,
                expectedPublicKeyHash: secondary.publicKeyHash.dropLast()
            )
        ) {
            guard case SignalError.invalidArgument(_) = $0 else {
                XCTFail("wrong error: \($0)")
                return
            }
        }
    }
}
