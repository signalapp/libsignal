//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import { RequestOptions, UnauthenticatedChatConnection } from '../Chat.js';
import * as NativeNice from '../../NativeNice.js';
import type {
  StandardNetworkError,
  InvalidDonationPermit,
  InvalidDonationSelection,
} from '../../Errors.js';
import * as zkgroup from '../../zkgroup/index.js';
import type { AssertTrue } from '../../internal.js';
import type { IsEqual } from 'type-fest';

export type OneTimeBoostLevel = 'oneTime' | 'giftDonation';
type _OneTimeBoostLevelMatchesBridge = AssertTrue<
  IsEqual<OneTimeBoostLevel, NativeNice.OneTimeBoostLevel>
>;
export type StripePaymentMethod = 'card' | 'sepaDebit' | 'ideal';
type _StripePaymentMethodMatchesBridge = AssertTrue<
  IsEqual<StripePaymentMethod, NativeNice.StripePaymentMethod>
>;

declare module '../Chat' {
  // eslint-disable-next-line @typescript-eslint/no-empty-object-type
  interface UnauthenticatedChatConnection
    extends UnauthOneTimeDonationsService {}
}

export interface UnauthOneTimeDonationsService {
  /**
   * Create a Stripe payment intent and return a client secret that can be used
   * to complete the payment.
   *
   * Once the payment is complete, the paymentIntentId can be used with
   * CreateBoostReceiptCredential
   *
   * @param currency ISO 4217 currency code, case-insensitive (e.g. "usd", "EUR").
   * Must be exactly 3 bytes (enforced by the server)
   *
   * @param amount The amount to pay in the currency’s minor unit
   * Must be at least 1 (enforced by the server, and via libsignal assertion)
   *
   * @param donationPermit It's okay to reuse this on retries. Reusing between successful
   * requests won't work, as a successful request will spend the permit.
   *
   * @returns A client secret that can be used to complete a stripe PaymentIntent
   *
   * @throws {StandardNetworkError}
   * @throws {InvalidDonationPermit} if the donation permit was
   * invalid or already spent
   * @throws {InvalidDonationSelection} if the currency is not
   * supported for the payment method, or the amount is
   * outside the configured limits (e.g. below the currency's minimum, above
   * the SEPA Direct Debit maximum, above the processor's currency maximum).
   * The violated constraint may be present in the product configuration,
   * clients can attempt a refresh of
   * UnauthSubscriptionsService.getPurchaseProductConfiguration before giving up
   */
  createStripeBoost: (
    request: {
      currency: string;
      amount: number;
      level: OneTimeBoostLevel;
      paymentMethod: StripePaymentMethod;
      donationPermit: zkgroup.DonationPermit;
    },
    options?: RequestOptions
  ) => Promise<string>;
}
UnauthenticatedChatConnection.prototype.createStripeBoost = async function (
  { currency, amount, level, paymentMethod, donationPermit },
  options?: RequestOptions
): Promise<string> {
  return await NativeNice.UnauthenticatedChatConnection_create_stripe_boost({
    asyncContext: this._asyncContext,
    abortSignal: options?.abortSignal,
    chat: this._chatService,
    currency,
    amount: BigInt(amount),
    level,
    paymentMethod,
    donationPermit,
  });
};
