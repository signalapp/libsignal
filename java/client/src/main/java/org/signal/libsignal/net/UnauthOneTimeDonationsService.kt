//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

package org.signal.libsignal.net

import org.signal.libsignal.internal.CalledFromNative
import org.signal.libsignal.internal.CompletableFuture
import org.signal.libsignal.internal.NativeNice
import org.signal.libsignal.internal.liftExceptions
import org.signal.libsignal.internal.mapWithCancellation
import java.io.IOException

public sealed class OneTimeBoostLevel {
  public data object OneTime : OneTimeBoostLevel()

  public data object GiftDonation : OneTimeBoostLevel()
}

public sealed class StripePaymentMethod {
  public data object Card : StripePaymentMethod()

  public data object SepaDebit : StripePaymentMethod()

  public data object Ideal : StripePaymentMethod()
}

public sealed interface CreateStripeBoostFailure : BadRequestError

/**
 * The donation parameters were invalid. See the request for more details.
 */
public class InvalidDonationSelectionException
  @CalledFromNative
  constructor(
    msg: String,
  ) : IOException(msg),
    CreateStripeBoostFailure

/**
 * Donation permit was invalid or already spent
 */
public class InvalidDonationPermitException
  @CalledFromNative
  constructor(
    msg: String,
  ) : IOException(msg),
    CreateStripeBoostFailure

public class UnauthOneTimeDonationsService(
  private val connection: UnauthenticatedChatConnection,
) {
  /**
   * Create a Stripe payment intent and return a client secret that can be used to complete the
   * payment.
   *
   * Once the payment is complete, the paymentIntentId can be used with CreateBoostReceiptCredential
   *
   * All exceptions are mapped into [RequestResult]; unexpected ones will be treated as
   * [RequestResult.ApplicationError]. A [CreateStripeBoostFailure] can also be returned. See the docs on those errors
   * for more information. An [InvalidDonationSelectionException] can be thrown if the currency is not supported for the
   * payment method, or the amount is outside the configured limits (e.g. below the currency's minimum, above
   * the SEPA Direct Debit maximum, above the processor's currency maximum).
   * The violated constraint may be present in the product configuration,
   * clients can attempt a refresh of [UnauthSubscriptionsService.getPurchaseProductConfiguration]
   * before giving up.
   *
   * @param currency ISO 4217 currency code, case-insensitive (e.g. "usd", "EUR"). Must be exactly 3 bytes
   * (enforced by the server)
   *
   * @param amount The amount to pay in the currency's minor unit
   * Must be at least 1 (enforced by the server, and via libsignal assertion)
   *
   * @param donationPermit It's okay to reuse this on retries. Reusing between successful
   * requests won’t work, as a successful request will spend the permit.
   *
   * @return A client secret that can be used to complete a stripe PaymentIntent
   */
  public fun createStripeBoost(
    currency: String,
    amount: Long,
    level: OneTimeBoostLevel,
    paymentMethod: StripePaymentMethod,
    donationPermit: org.signal.libsignal.zkgroup.donation.DonationPermit,
  ): CompletableFuture<RequestResult<String, CreateStripeBoostFailure>> =
    liftExceptions {
      NativeNice
        .UnauthenticatedChatConnection_create_stripe_boost(
          asyncCtx = connection.tokioAsyncContext,
          chat = connection,
          currency = currency,
          amount = amount,
          level = level,
          paymentMethod = paymentMethod,
          donationPermit = donationPermit,
        )
    }.mapWithCancellation(
      onSuccess = { RequestResult.Success(it) },
      onError = { err -> err.toRequestResult<CreateStripeBoostFailure>() },
    )
}
