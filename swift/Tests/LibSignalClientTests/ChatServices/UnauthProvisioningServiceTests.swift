//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import XCTest

@testable import LibSignalClient

// The fake chat connection isn't available in device builds.
#if !os(iOS) || targetEnvironment(simulator)

class UnauthProvisioningServiceTests: UnauthChatServiceTestBase<any UnauthProvisioningService> {
    override class var selector: SelectorCheck { .provisioning }

    func testProvisionMessageBeforeQrCodeContents() async throws {
        let session = try self.api.openProvisioningSession(provisioningType: .link)
        do {
            _ = try await session.provisionMessage()
            XCTFail("should have failed")
        } catch SignalError.invalidArgument(_) {
        }
    }

    func testCloseWithCallInFlight() async throws {
        let session = try self.api.openProvisioningSession(provisioningType: .link)
        // The fake server never sends an address, so this waits until the session is closed.
        let qrCodeContents = Task { try await session.qrCodeContents() }
        session.close()
        do {
            _ = try await qrCodeContents.value
            XCTFail("should have failed")
        } catch SignalError.requestTimeoutError(_) {
        }

        do {
            _ = try await session.provisionMessage()
            XCTFail("should have failed")
        } catch SignalError.requestTimeoutError(_) {
        }
    }
}

#endif
