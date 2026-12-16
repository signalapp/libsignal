//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import XCTest

@testable import LibSignalClient

// These testing endpoints aren't generated in device builds, to save on code size.
#if !os(iOS) || targetEnvironment(simulator)

class UnauthOneTimeDonationServiceTests: UnauthChatServiceTestBase<any UnauthOneTimeDonationsService> {
    override class var selector: SelectorCheck { .oneTimeDonations }

    func testCreateStripeBoost() async throws {
        try await testGrpcCases(
            try NativeTestingNice.TESTING_CreateStripeBoostTests(),
            invoke: { api, args in
                try await api.createStripeBoost(
                    currency: args.currency,
                    amount: UInt(args.amount),
                    level: args.level,
                    paymentMethod: args.paymentMethod,
                    donationPermit: args.donationPermit,
                )
            },
            check: { expected, actual in
                switch expected {
                case .success(let out):
                    XCTAssertEqual(out, try actual.get())
                case .failure(let e):
                    switch e {
                    case .invalidSelection:
                        do {
                            _ = try actual.get()
                            XCTFail("expected exception")
                        } catch SignalError.invalidDonationSelection(_) {}
                    case .invalidDonationPermit:
                        do {
                            _ = try actual.get()
                            XCTFail("expected exception")
                        } catch SignalError.invalidDonationPermit(_) {}
                    }
                }
            }
        )
    }
}

#endif
