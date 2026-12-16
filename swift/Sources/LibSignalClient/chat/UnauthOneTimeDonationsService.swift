//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import Foundation

public enum OneTimeBoostLevel: Sendable, Equatable {
    case oneTime
    case giftDonation
}

public enum StripePaymentMethod: Sendable, Equatable {
    case card
    case sepaDebit
    case ideal
}

public protocol UnauthOneTimeDonationsService: Sendable {
    /// Create a Stripe payment intent and return a client secret that can be used to complete the
    /// payment.
    ///
    /// Once the payment is complete, the paymentIntentId can be used with CreateBoostReceiptCredential
    ///
    /// - Parameters:
    ///   - currency: ISO 4217 currency code, case-insensitive (e.g. "usd", "EUR"). Must be exactly
    ///     3 bytes (enforced by the server)
    ///   - amount: The amount to pay in the currency's minor unit. Must be at least 1
    ///     (enforced by the server, and via libsignal assertion)
    ///   - donationPermit: it's okay to reuse this on retries. Reusing between successful requests
    ///     won't work, as a successful request will spend the permit.
    /// - Throws:
    ///   - ``SignalError/invalidDonationPermit(_:)`` if the donation permit
    ///     was invalid or was already spent
    ///   - ``SignalError/invalidDonationSelection(_:)`` if the currency is not
    ///     supported for the payment method, or the amount is outside the configured limits (e.g.
    ///     below the currency's minimum, above the SEPA Direct Debit maximum, above the
    ///     processor's currency maximum). The violated constraint may be present in the product
    ///     configuration, clients can attempt a refresh of
    ///     ``UnauthSubscriptionsService/getPurchaseProductConfiguration()`` before giving up.
    ///   - the standard Signal network errors
    /// - Returns:
    ///   - A client secret that can be used to complete a stripe PaymentIntent
    func createStripeBoost(
        currency: String,
        amount: UInt,
        level: OneTimeBoostLevel,
        paymentMethod: StripePaymentMethod,
        donationPermit: DonationPermit,
    ) async throws -> String
}

extension UnauthenticatedChatConnection: UnauthOneTimeDonationsService {
    public func createStripeBoost(
        currency: String,
        amount: UInt,
        level: OneTimeBoostLevel,
        paymentMethod: StripePaymentMethod,
        donationPermit: DonationPermit,
    ) async throws -> String {
        return try await NativeNice.UnauthenticatedChatConnection_create_stripe_boost(
            asyncContext: self.tokioAsyncContext,
            chat: self,
            currency: currency,
            amount: Int64(amount),
            level: level,
            paymentMethod: paymentMethod,
            donationPermit: donationPermit,
        )
    }

}

extension UnauthServiceSelector where Self == UnauthServiceSelectorHelper<any UnauthOneTimeDonationsService> {
    public static var oneTimeDonations: Self { .init() }
}
