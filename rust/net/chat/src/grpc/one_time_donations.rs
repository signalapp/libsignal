//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

use displaydoc::Display;
use libsignal_net_grpc::proto::chat::errors::{FailedPrecondition, FailedZkAuthentication};
use libsignal_net_grpc::proto::chat::purchase::create_stripe_boost_response::Response as CreateStripeBoostResponseEnum;
use libsignal_net_grpc::proto::chat::purchase::one_time_donations_client::OneTimeDonationsClient;
use libsignal_net_grpc::proto::chat::purchase::{CreateStripeBoostRequest, PaymentMethod};
use zkgroup::donations::DonationPermit;

use crate::api::{RequestError, Unauth};
use crate::grpc::{GrpcServiceProvider, log_and_send};
use crate::logging::Redact;

#[derive(Clone, Copy, Debug, PartialEq, Eq, strum::VariantArray)]
pub enum StripePaymentMethod {
    Card,
    SepaDebit,
    Ideal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OneTimeBoostLevel {
    OneTime,
    GiftDonation,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Display)]
#[ignore_extra_doc_attributes]
pub enum CreateStripeBoostError {
    /// The currency is not supported for the payment method, or the amount is
    /// outside the configured limits
    ///
    /// (e.g. below the currency's minimum, above
    /// the SEPA Direct Debit maximum, above the processor's currency maximum).
    /// The violated constraint may be present in the product configuration,
    /// clients can attempt a refresh of `UnauthSubscriptionsService.getPurchaseProductConfiguration()`
    /// before giving up.
    InvalidSelection,
    /// Donation permit was invalid or already spent
    InvalidDonationPermit,
}

impl std::fmt::Display for Redact<CreateStripeBoostRequest> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Redact(CreateStripeBoostRequest {
            currency,
            amount: _,
            level,
            payment_method,
            donation_permit,
        }) = self;
        f.debug_struct("CreateStripeBoostRequest")
            .field("currency", &currency)
            .field("level", &level)
            .field("payment_method", &payment_method)
            .field("donation_permit.len()", &donation_permit.len())
            .finish_non_exhaustive()
    }
}

impl<T: GrpcServiceProvider> Unauth<T> {
    /// Create a Stripe payment intent and return a client secret that can be used to complete the
    /// payment.
    ///
    /// Once the payment is complete, the paymentIntentId can be used with CreateBoostReceiptCredential
    ///
    /// # Parameters
    /// - **`currency`**:  ISO 4217 currency code, case-insensitive (e.g. "usd", "EUR").
    ///   Must be exactly 3 bytes (enforced by the server)
    /// - **`amount`**: The amount to pay in the
    ///   [currency's minor unit](https://docs.stripe.com/currencies#minor-units)
    ///   Must be at least 1 (enforced by the server, and by assertion)
    /// - **`donation_permit`**: it's okay to reuse this on retries. Reusing between successful
    ///   requests won't work, as a successful request will spend the permit.
    /// # Returns
    /// A client secret that can be used to complete a stripe PaymentIntent
    pub async fn create_stripe_boost(
        &self,
        currency: String,
        amount: u64,
        level: OneTimeBoostLevel,
        payment_method: StripePaymentMethod,
        donation_permit: DonationPermit,
    ) -> Result<String, RequestError<CreateStripeBoostError>> {
        assert!(amount >= 1);
        let request = CreateStripeBoostRequest {
            currency,
            amount,
            level: match level {
                // These constants come from the protobuf.
                OneTimeBoostLevel::OneTime => 1,
                OneTimeBoostLevel::GiftDonation => 100,
            },
            payment_method: match payment_method {
                StripePaymentMethod::Card => PaymentMethod::Card.into(),
                StripePaymentMethod::SepaDebit => PaymentMethod::SepaDebit.into(),
                StripePaymentMethod::Ideal => PaymentMethod::Ideal.into(),
            },
            donation_permit: zkgroup::serialize(&donation_permit),
        };
        let log_safe_description = Redact(&request).to_string();
        let mut service = OneTimeDonationsClient::new(self.0.service());
        match log_and_send(Self::LOG_TAG, &log_safe_description, || {
            service.create_stripe_boost(request)
        })
        .await?
        .into_inner()
        .response
        .ok_or_else(|| RequestError::Unexpected {
            log_safe: "Missing response".into(),
        })? {
            CreateStripeBoostResponseEnum::ClientSecret(out) => Ok(out),
            CreateStripeBoostResponseEnum::InvalidSelection(FailedPrecondition { description }) => {
                log::warn!("CreateStripeBoost failed with invalid selection: {description:?}");
                Err(RequestError::Other(
                    CreateStripeBoostError::InvalidSelection,
                ))
            }
            CreateStripeBoostResponseEnum::PermitRejected(FailedZkAuthentication {
                description,
            }) => {
                log::warn!("CreateStripeBoost failed with permit rejected: {description:?}");
                Err(RequestError::Other(
                    CreateStripeBoostError::InvalidDonationPermit,
                ))
            }
        }
    }
}

pub mod test_cases {
    use std::num::NonZeroUsize;

    use libsignal_net_grpc::proto::chat::purchase::CreateStripeBoostResponse;
    use strum::VariantArray;

    use super::*;
    use crate::grpc::GrpcTestCase;

    pub struct CreateStripeBoostArgs {
        pub currency: String,
        pub amount: u64,
        pub level: OneTimeBoostLevel,
        pub payment_method: StripePaymentMethod,
        pub donation_permit: DonationPermit,
    }
    pub enum CreateStripeBoostOut {
        Success(String),
        Failure(CreateStripeBoostError),
    }
    pub fn create_stripe_boost_test_cases() -> Vec<
        GrpcTestCase<
            CreateStripeBoostArgs,
            CreateStripeBoostRequest,
            CreateStripeBoostResponse,
            CreateStripeBoostOut,
        >,
    > {
        use zkgroup::donations::*;
        let method = "/org.signal.chat.purchase.OneTimeDonations/CreateStripeBoost";
        let now = zkgroup::Timestamp::from_epoch_seconds(1_600_000_000);
        let secret = zkgroup::ServerSecretParams::generate([0x42; 32]);
        let public = secret.get_public_params();
        let expiration = DonationPermitResponse::default_expiration(now);
        let key_pair = DonationPermitDerivedKeyPair::for_expiration(expiration, &secret);
        let context = DonationPermitRequestContext::new(NonZeroUsize::MIN, [0x53; _]);
        let response = DonationPermitResponse::issue(context.request(), &key_pair, [0x64; _]);
        let permit = context
            .receive(response, &public, now)
            .expect("valid response")
            .pop()
            .expect("one permit");
        StripePaymentMethod::VARIANTS
            .iter()
            .copied()
            .map(|payment_method| GrpcTestCase {
                name: format!("Success {payment_method:?}"),
                method: method.into(),
                request: CreateStripeBoostArgs {
                    currency: "USD".into(),
                    amount: 123,
                    level: OneTimeBoostLevel::OneTime,
                    payment_method,
                    donation_permit: permit.clone(),
                },
                request_grpc: CreateStripeBoostRequest {
                    currency: "USD".into(),
                    amount: 123,
                    level: 1,
                    payment_method: match payment_method {
                        StripePaymentMethod::Card => PaymentMethod::Card.into(),
                        StripePaymentMethod::SepaDebit => PaymentMethod::SepaDebit.into(),
                        StripePaymentMethod::Ideal => PaymentMethod::Ideal.into(),
                    },
                    donation_permit: zkgroup::serialize(&permit),
                },
                response_grpc: CreateStripeBoostResponse {
                    response: Some(CreateStripeBoostResponseEnum::ClientSecret("token".into())),
                },
                response: CreateStripeBoostOut::Success("token".into()),
            })
            .chain([
                GrpcTestCase {
                    name: "Success gift donation".into(),
                    method: method.into(),
                    request: CreateStripeBoostArgs {
                        currency: "USD".into(),
                        amount: 123,
                        level: OneTimeBoostLevel::GiftDonation,
                        payment_method: StripePaymentMethod::Card,
                        donation_permit: permit.clone(),
                    },
                    request_grpc: CreateStripeBoostRequest {
                        currency: "USD".into(),
                        amount: 123,
                        level: 100,
                        payment_method: PaymentMethod::Card.into(),
                        donation_permit: zkgroup::serialize(&permit),
                    },
                    response_grpc: CreateStripeBoostResponse {
                        response: Some(CreateStripeBoostResponseEnum::ClientSecret("token".into())),
                    },
                    response: CreateStripeBoostOut::Success("token".into()),
                },
                GrpcTestCase {
                    name: "precondition violation".into(),
                    method: method.into(),
                    request: CreateStripeBoostArgs {
                        currency: "not a real currency".into(),
                        amount: 123,
                        level: OneTimeBoostLevel::GiftDonation,
                        payment_method: StripePaymentMethod::Card,
                        donation_permit: permit.clone(),
                    },
                    request_grpc: CreateStripeBoostRequest {
                        currency: "not a real currency".into(),
                        amount: 123,
                        level: 100,
                        payment_method: PaymentMethod::Card.into(),
                        donation_permit: zkgroup::serialize(&permit),
                    },
                    response_grpc: CreateStripeBoostResponse {
                        response: Some(CreateStripeBoostResponseEnum::InvalidSelection(
                            FailedPrecondition {
                                description: Default::default(),
                            },
                        )),
                    },
                    response: CreateStripeBoostOut::Failure(
                        CreateStripeBoostError::InvalidSelection,
                    ),
                },
                GrpcTestCase {
                    name: "permit rejected".into(),
                    method: method.into(),
                    request: CreateStripeBoostArgs {
                        currency: "USD".into(),
                        amount: 123,
                        level: OneTimeBoostLevel::GiftDonation,
                        payment_method: StripePaymentMethod::Card,
                        donation_permit: permit.clone(),
                    },
                    request_grpc: CreateStripeBoostRequest {
                        currency: "USD".into(),
                        amount: 123,
                        level: 100,
                        payment_method: PaymentMethod::Card.into(),
                        donation_permit: zkgroup::serialize(&permit),
                    },
                    response_grpc: CreateStripeBoostResponse {
                        response: Some(CreateStripeBoostResponseEnum::PermitRejected(
                            FailedZkAuthentication {
                                description: Default::default(),
                            },
                        )),
                    },
                    response: CreateStripeBoostOut::Failure(
                        CreateStripeBoostError::InvalidDonationPermit,
                    ),
                },
            ])
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use assert_matches::assert_matches;

    use super::test_cases::*;
    use super::*;
    use crate::grpc::testutil::run_tests;

    #[test]
    fn test_create_stripe_boost() {
        run_tests(
            create_stripe_boost_test_cases(),
            |unauth: Unauth<_>,
             CreateStripeBoostArgs {
                 currency,
                 amount,
                 level,
                 payment_method,
                 donation_permit,
             }| async move {
                unauth
                    .create_stripe_boost(currency, amount, level, payment_method, donation_permit)
                    .await
            },
            |expected, actual| match expected {
                CreateStripeBoostOut::Success(out) => assert_eq!(out, actual.expect("success")),
                CreateStripeBoostOut::Failure(e) => {
                    assert_matches!(actual.expect_err("failure"), RequestError::Other(o) if o == e)
                }
            },
        );
    }
}
