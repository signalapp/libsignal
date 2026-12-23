//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

//! Network operations for v2 device provisioning.
//!
//! The device being provisioned (the "secondary") calls [`Unauth::open_provisioning_session`] and
//! uses the returned [`ProvisioningSession`]. The existing device (the "primary") calls
//! [`Auth::get_provisioning_public_key`] and then [`Auth::send_provisioning_message`].

use std::convert::Infallible;

use futures_util::stream::BoxStream;
use futures_util::{Stream, StreamExt as _};
use libsignal_core::LogSafeDisplay;
use libsignal_net_grpc::proto::chat::errors::NotFound;
use libsignal_net_grpc::proto::chat::provisioning::provisioning_anonymous_client::ProvisioningAnonymousClient;
use libsignal_net_grpc::proto::chat::provisioning::provisioning_client::ProvisioningClient;
use libsignal_net_grpc::proto::chat::provisioning::{
    GetProvisioningPublicKeyRequest, GetProvisioningPublicKeyResponse,
    OpenProvisioningSessionRequest, ProvisioningSessionEvent as ProvisioningSessionEventProto,
    ProvisioningSessionStreamClosed, SendProvisioningMessageRequest,
    SendProvisioningMessageResponse, get_provisioning_public_key_response,
    provisioning_session_event, provisioning_session_stream_closed,
    send_provisioning_message_response,
};
use libsignal_net_grpc::proto::google;
use libsignal_provisioning::ProvisioningType;
use libsignal_provisioning::v2::{
    DecryptedProvisionEnvelope, PUBKEY_SIZE as V2_PUBKEY_SIZE, RecvProvisionCiphertextState,
    public_key_hash, public_key_hash_matches,
};
use rand::CryptoRng;

use super::{
    GrpcServiceProvider, StreamResult, log_and_send, send_request_with_streaming_response,
    single_matching_details,
};
use crate::api::{Auth, RequestError, Unauth};
use crate::logging::{Redact, RedactBytesAsHex};

/// The length of a provisioning address.
pub const PROVISIONING_ADDRESS_LEN: usize = 16;

/// The largest provisioning envelope the server accepts (96 KiB).
pub const MAX_PROVISIONING_ENVELOPE_LEN: usize = 96 * 1024;

/// An event received by the secondary during a provisioning session.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ProvisioningSessionEvent {
    /// The address the primary should send its provisioning message to. Always the first event.
    Address([u8; PROVISIONING_ADDRESS_LEN]),
    /// A serialized `ProvisionEnvelope` from the primary. Always the second and last event.
    Envelope(Vec<u8>),
}

/// Everything the secondary puts in its provisioning QR code.
pub struct ProvisioningQrCodeContents {
    /// The address the primary should send its provisioning message to
    pub address: [u8; PROVISIONING_ADDRESS_LEN],
    /// The hash of the secondary's public key, which the primary checks the fetched key against
    pub public_key_hash: [u8; 32],
    /// The preshared key the primary encrypts with
    pub psk: [u8; 32],
}

impl std::fmt::Debug for ProvisioningQrCodeContents {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProvisioningQrCodeContents")
            .finish_non_exhaustive()
    }
}

/// Failure modes for [`Auth::get_provisioning_public_key`].
#[derive(Debug, displaydoc::Display)]
pub enum GetProvisioningPublicKeyError {
    /// No provisioning session is open at the requested address
    AddressNotFound,
    /// The provisioning public key does not match the hash from the QR code
    PublicKeyMismatch,
}

impl LogSafeDisplay for GetProvisioningPublicKeyError {}

/// The provisioning session closed before the primary sent a provisioning message
#[derive(Debug, displaydoc::Display)]
pub struct ProvisioningSessionExpired;

impl LogSafeDisplay for ProvisioningSessionExpired {}

/// Failure modes for [`ProvisioningSession::provision_message`].
#[derive(Debug, displaydoc::Display)]
pub enum ReceiveProvisionMessageError {
    /// The provisioning session closed before the primary sent a provisioning message
    SessionExpired,
    /// The provisioning envelope from the primary is invalid
    InvalidEnvelope,
}

impl LogSafeDisplay for ReceiveProvisionMessageError {}

/// Failure modes for [`Auth::send_provisioning_message`].
#[derive(Debug, displaydoc::Display)]
pub enum SendProvisioningMessageError {
    /// No provisioning session is open at the requested address
    AddressNotFound,
}

impl LogSafeDisplay for SendProvisioningMessageError {}

/// Tracks which events the secondary has received, so out-of-order events can be rejected.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SessionState {
    AwaitingAddress,
    AwaitingEnvelope,
    Finished,
}

impl SessionState {
    /// Converts the next event from the server's stream, rejecting events that arrive out of
    /// order.
    fn accept(
        &mut self,
        ProvisioningSessionEventProto { response }: ProvisioningSessionEventProto,
    ) -> StreamResult<ProvisioningSessionEvent, ProvisioningSessionExpired> {
        let event = response.ok_or_else(|| RequestError::Unexpected {
            log_safe: "provisioning session event has no contents".to_owned(),
        })?;
        match (*self, event) {
            (
                SessionState::AwaitingAddress,
                provisioning_session_event::Response::Address(address),
            ) => {
                let address =
                    address
                        .as_slice()
                        .try_into()
                        .map_err(|_| RequestError::Unexpected {
                            log_safe: format!(
                                "malformed provisioning address ({} bytes)",
                                address.len()
                            ),
                        })?;
                *self = SessionState::AwaitingEnvelope;
                Ok(ProvisioningSessionEvent::Address(address))
            }
            (
                SessionState::AwaitingEnvelope,
                provisioning_session_event::Response::Message(envelope),
            ) => {
                *self = SessionState::Finished;
                Ok(ProvisioningSessionEvent::Envelope(envelope))
            }
            (SessionState::AwaitingAddress, provisioning_session_event::Response::Message(_)) => {
                Err(RequestError::Unexpected {
                    log_safe: "received provisioning envelope before address".to_owned(),
                })
            }
            (
                SessionState::AwaitingEnvelope | SessionState::Finished,
                provisioning_session_event::Response::Address(_),
            ) => Err(RequestError::Unexpected {
                log_safe: "received a second provisioning address".to_owned(),
            }),
            (SessionState::Finished, provisioning_session_event::Response::Message(_)) => {
                Err(RequestError::Unexpected {
                    log_safe: "received a second provisioning envelope".to_owned(),
                })
            }
        }
    }
}

/// Converts the status the server closes a provisioning session's stream with into an error.
fn session_close_error(
    status: &google::rpc::Status,
) -> StreamResult<Infallible, ProvisioningSessionExpired> {
    let closure = single_matching_details::<ProvisioningSessionStreamClosed>(&status.details)
        .ok_or_else(|| RequestError::Unexpected {
            log_safe: "stream closed with no reason".to_owned(),
        })?;
    let reason = closure.reason.ok_or_else(|| RequestError::Unexpected {
        log_safe: "missing reason in ProvisioningSessionStreamClosed".to_owned(),
    })?;
    match reason {
        provisioning_session_stream_closed::Reason::Timeout(()) => {
            Err(RequestError::Other(ProvisioningSessionExpired))
        }
    }
}

impl<T: GrpcServiceProvider> Unauth<T> {
    /// Generates a fresh keypair and preshared key, uploads the public key, and starts waiting for
    /// a provisioning message.
    ///
    /// The returned session owns the secrets, so every session uses new ones, and they are erased
    /// once the session decrypts its provisioning message or is dropped.
    pub fn open_provisioning_session<R: CryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        provisioning_ty: ProvisioningType,
    ) -> ProvisioningSession
    where
        T::Service: Send + 'static,
    {
        let state = RecvProvisionCiphertextState::generate(rng, provisioning_ty);
        ProvisioningSession {
            events: self.provisioning_session_events(state.public_key()).boxed(),
            state,
            address: None,
        }
    }

    /// Uploads the secondary's public key and starts waiting for a provisioning message.
    ///
    /// The returned stream yields a [`ProvisioningSessionEvent::Address`] first, then (if the
    /// primary sends one in time) a [`ProvisioningSessionEvent::Envelope`]. If the primary doesn't
    /// send anything in time, the server closes the session and the stream yields
    /// [`ProvisioningSessionExpired`]. Any error item means the stream is no longer worth reading
    /// from.
    ///
    /// This is private so that nothing can open a session without owning the matching secrets.
    fn provisioning_session_events(
        &self,
        public_key: &[u8; V2_PUBKEY_SIZE],
    ) -> impl Stream<Item = StreamResult<ProvisioningSessionEvent, ProvisioningSessionExpired>>
    + Send
    + 'static
    where
        T::Service: Send + 'static,
    {
        let mut state = SessionState::AwaitingAddress;
        send_request_with_streaming_response(
            Self::LOG_TAG,
            self.0.service(),
            || {
                Ok(OpenProvisioningSessionRequest {
                    public_key: public_key.to_vec(),
                })
            },
            |service, request| async move {
                ProvisioningAnonymousClient::new(service)
                    .open_provisioning_session(request)
                    .await
            },
            move |event| state.accept(event),
            session_close_error,
        )
    }
}

/// A provisioning session opened by the secondary with [`Unauth::open_provisioning_session`].
///
/// The session owns the secondary's keypair and preshared key. It hands out what the QR code needs
/// with [`Self::qr_code_contents`], and decrypts exactly one provisioning message with
/// [`Self::provision_message`], which consumes the session.
pub struct ProvisioningSession {
    events: BoxStream<'static, StreamResult<ProvisioningSessionEvent, ProvisioningSessionExpired>>,
    state: RecvProvisionCiphertextState,
    address: Option<[u8; PROVISIONING_ADDRESS_LEN]>,
}

impl ProvisioningSession {
    /// Waits for the session's address, then returns everything the secondary should put in its
    /// provisioning QR code.
    ///
    /// Once the address has arrived, later calls return immediately.
    pub async fn qr_code_contents(
        &mut self,
    ) -> Result<ProvisioningQrCodeContents, RequestError<ProvisioningSessionExpired>> {
        let address = match self.address {
            Some(address) => address,
            None => match self.events.next().await {
                Some(Ok(ProvisioningSessionEvent::Address(address))) => {
                    self.address = Some(address);
                    address
                }
                Some(Ok(ProvisioningSessionEvent::Envelope(_))) => {
                    unreachable!(
                        "provisioning_session_events rejects an envelope before the address"
                    )
                }
                Some(Err(e)) => return Err(e),
                None => {
                    return Err(RequestError::Unexpected {
                        log_safe: "provisioning session closed before sending an address"
                            .to_owned(),
                    });
                }
            },
        };
        Ok(ProvisioningQrCodeContents {
            address,
            public_key_hash: self.state.public_key_hash(),
            psk: *self.state.psk(),
        })
    }

    /// Whether [`Self::qr_code_contents`] has succeeded, which [`Self::provision_message`] requires.
    pub fn has_qr_code_contents(&self) -> bool {
        self.address.is_some()
    }

    /// Waits for the envelope from the primary and decrypts it.
    ///
    /// This must only be called after [`Self::qr_code_contents`] has succeeded, since the primary
    /// can't send anything until it has scanned the QR code. Calling it earlier is an error.
    ///
    /// Returns [`ReceiveProvisionMessageError::SessionExpired`] if the server closes the session
    /// before the primary sends anything; the secondary should then open a new session. The
    /// session's secrets are erased when this returns, whether or not it succeeds.
    pub async fn provision_message(
        mut self,
    ) -> Result<DecryptedProvisionEnvelope, RequestError<ReceiveProvisionMessageError>> {
        let expired = |e: RequestError<ProvisioningSessionExpired>| {
            e.flat_map_other(|ProvisioningSessionExpired| {
                RequestError::Other(ReceiveProvisionMessageError::SessionExpired)
            })
        };
        if self.address.is_none() {
            return Err(RequestError::Unexpected {
                log_safe: "provision_message called before qr_code_contents".to_owned(),
            });
        }
        let envelope = match self.events.next().await {
            Some(Ok(ProvisioningSessionEvent::Envelope(envelope))) => envelope,
            Some(Ok(ProvisioningSessionEvent::Address(_))) => {
                unreachable!("provisioning_session_events rejects a second address")
            }
            Some(Err(e)) => return Err(expired(e)),
            None => {
                return Err(RequestError::Unexpected {
                    log_safe: "provisioning session closed before sending an envelope".to_owned(),
                });
            }
        };
        self.state.decrypt_envelope(&envelope).map_err(|e| {
            log::warn!("provisioning envelope from the primary is invalid: {e}");
            RequestError::Other(ReceiveProvisionMessageError::InvalidEnvelope)
        })
    }
}

impl<T: GrpcServiceProvider> Auth<T> {
    /// Fetches the public key the secondary uploaded for the provisioning session at `address`.
    ///
    /// `expected_public_key_hash` is the public key hash from the secondary's QR code. The key is
    /// only returned if it matches; a mismatch is reported as
    /// [`GetProvisioningPublicKeyError::PublicKeyMismatch`], since it means the server returned a
    /// key the secondary didn't generate.
    pub async fn get_provisioning_public_key(
        &self,
        address: &[u8; PROVISIONING_ADDRESS_LEN],
        expected_public_key_hash: &[u8; 32],
    ) -> Result<[u8; V2_PUBKEY_SIZE], RequestError<GetProvisioningPublicKeyError>> {
        let mut client = ProvisioningClient::new(self.0.service());
        let request = GetProvisioningPublicKeyRequest {
            address: address.to_vec(),
        };
        let log_safe_description = Redact(&request).to_string();
        let GetProvisioningPublicKeyResponse { response } =
            log_and_send(Self::LOG_TAG, &log_safe_description, || {
                client.get_provisioning_public_key(request)
            })
            .await?
            .into_inner();

        let public_key = match response {
            Some(get_provisioning_public_key_response::Response::PublicKey(public_key)) => {
                public_key
            }
            Some(get_provisioning_public_key_response::Response::NotFound(NotFound {})) => {
                return Err(RequestError::Other(
                    GetProvisioningPublicKeyError::AddressNotFound,
                ));
            }
            None => {
                return Err(RequestError::Unexpected {
                    log_safe: "missing response".to_owned(),
                });
            }
        };

        let public_key: [u8; V2_PUBKEY_SIZE] =
            public_key
                .as_slice()
                .try_into()
                .map_err(|_| RequestError::Unexpected {
                    log_safe: format!(
                        "malformed provisioning public key ({} bytes)",
                        public_key.len()
                    ),
                })?;

        // This is the check that keeps the server from substituting its own key.
        if !public_key_hash_matches(&public_key, expected_public_key_hash) {
            return Err(RequestError::Other(
                GetProvisioningPublicKeyError::PublicKeyMismatch,
            ));
        }

        Ok(public_key)
    }

    /// Sends a serialized `ProvisionEnvelope` to the secondary with an open provisioning session
    /// at `address`.
    ///
    /// Returns once the server has completely sent the envelope to the secondary.
    ///
    /// # Panics
    ///
    /// Panics if `envelope` is longer than [`MAX_PROVISIONING_ENVELOPE_LEN`]. Real provisioning
    /// messages are nowhere near that size, so a longer envelope must be a bug in the caller.
    pub async fn send_provisioning_message(
        &self,
        address: &[u8; PROVISIONING_ADDRESS_LEN],
        envelope: &[u8],
    ) -> Result<(), RequestError<SendProvisioningMessageError>> {
        assert!(
            envelope.len() <= MAX_PROVISIONING_ENVELOPE_LEN,
            "provisioning envelope is {} bytes, more than the maximum of 96 KiB",
            envelope.len()
        );

        let mut client = ProvisioningClient::new(self.0.service());
        let request = SendProvisioningMessageRequest {
            address: address.to_vec(),
            message: envelope.to_vec(),
        };
        let log_safe_description = Redact(&request).to_string();
        let SendProvisioningMessageResponse { response } =
            log_and_send(Self::LOG_TAG, &log_safe_description, || {
                client.send_provisioning_message(request)
            })
            .await?
            .into_inner();

        match response {
            Some(send_provisioning_message_response::Response::Success(())) => Ok(()),
            Some(send_provisioning_message_response::Response::NotFound(NotFound {})) => Err(
                RequestError::Other(SendProvisioningMessageError::AddressNotFound),
            ),
            None => Err(RequestError::Unexpected {
                log_safe: "missing response".to_owned(),
            }),
        }
    }
}

impl std::fmt::Display for Redact<OpenProvisioningSessionRequest> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let OpenProvisioningSessionRequest { public_key } = &self.0;
        f.debug_struct("OpenProvisioningSessionRequest")
            .field("public_key", &format_args!("({} bytes)", public_key.len()))
            .finish()
    }
}

impl std::fmt::Display for Redact<GetProvisioningPublicKeyRequest> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let GetProvisioningPublicKeyRequest { address } = &self.0;
        f.debug_struct("GetProvisioningPublicKeyRequest")
            .field("address", &RedactBytesAsHex(address))
            .finish()
    }
}

impl std::fmt::Display for Redact<SendProvisioningMessageRequest> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let SendProvisioningMessageRequest { address, message } = &self.0;
        f.debug_struct("SendProvisioningMessageRequest")
            .field("address", &RedactBytesAsHex(address))
            .field("message", &format_args!("({} bytes)", message.len()))
            .finish()
    }
}

pub mod test_cases {
    #[cfg(test)]
    use libsignal_net::chat::fake::BodyWithTrailers;
    use rand::SeedableRng as _;

    use super::*;
    use crate::grpc::GrpcTestCase;
    #[cfg(test)]
    use crate::grpc::test_case_util::{status_for_server_side_error, stream};

    const TEST_ADDRESS: [u8; PROVISIONING_ADDRESS_LEN] = [0xaa; PROVISIONING_ADDRESS_LEN];

    /// The seed for the secondary's secrets in `provisioning_session_test_cases` and the key
    /// returned by [`get_provisioning_public_key_test_cases`]
    pub(super) const TEST_RNG_SEED: u64 = 0;

    #[cfg(test)]
    const TEST_PROVISION_MESSAGE: &[u8] = b"provision message";

    /// The secondary that a session opened with [`TEST_RNG_SEED`] and [`ProvisioningType::Link`]
    /// generates
    fn test_secondary() -> RecvProvisionCiphertextState {
        RecvProvisionCiphertextState::generate(
            &mut rand_chacha::ChaCha20Rng::seed_from_u64(TEST_RNG_SEED),
            ProvisioningType::Link,
        )
    }

    /// A valid MLKEM1024-P384 public key, so callers can encrypt to the key they fetch
    fn test_public_key() -> [u8; V2_PUBKEY_SIZE] {
        *test_secondary().public_key()
    }

    /// The status the server ends a provisioning session's stream with when it closes it early.
    #[cfg(test)]
    fn stream_closed_status(details: Vec<ProvisioningSessionStreamClosed>) -> tonic::Status {
        status_for_server_side_error(tonic::Code::Aborted, "STREAM_CLOSED", details)
    }

    /// The status the server ends a provisioning session's stream with when it times out.
    #[cfg(test)]
    fn timeout_status() -> tonic::Status {
        stream_closed_status(vec![ProvisioningSessionStreamClosed {
            reason: Some(provisioning_session_stream_closed::Reason::Timeout(())),
        }])
    }

    /// How a provisioning session that fails to deliver a provisioning message ends
    #[cfg(test)]
    #[derive(Debug)]
    pub(super) enum ProvisioningSessionFailure {
        Expired,
        InvalidEnvelope,
        Unexpected(&'static str),
    }

    /// The expected outcome of opening a session, getting its QR code contents, and then waiting
    /// for its provisioning message
    #[cfg(test)]
    #[derive(Debug)]
    pub(super) enum ProvisioningSessionOut {
        ProvisioningDataReceived {
            qr_code_contents: ProvisioningQrCodeContents,
            provision_message: Vec<u8>,
            provision_time_secret: [u8; 32],
            secondary_uid: [u8; 32],
        },
        FailedAfterQrCode {
            qr_code_contents: ProvisioningQrCodeContents,
            failure: ProvisioningSessionFailure,
        },
        FailedBeforeQrCode(ProvisioningSessionFailure),
    }

    /// Test cases for a session opened with [`TEST_RNG_SEED`] and [`ProvisioningType::Link`].
    #[cfg(test)]
    pub(super) fn provisioning_session_test_cases() -> Vec<
        GrpcTestCase<
            (),
            OpenProvisioningSessionRequest,
            http::Response<BodyWithTrailers>,
            ProvisioningSessionOut,
        >,
    > {
        use ProvisioningSessionFailure::*;
        use ProvisioningSessionOut::*;
        use provisioning_session_event::Response;

        let secondary = test_secondary();
        let qr_code_contents = || ProvisioningQrCodeContents {
            address: TEST_ADDRESS,
            public_key_hash: secondary.public_key_hash(),
            psk: *secondary.psk(),
        };
        let encrypt = |provisioning_ty| {
            libsignal_provisioning::v2::encrypt_provision_message(
                &mut rand_chacha::ChaCha20Rng::seed_from_u64(1),
                secondary.psk(),
                secondary.public_key(),
                TEST_PROVISION_MESSAGE,
                provisioning_ty,
            )
            .expect("valid public key")
        };
        let encrypted = encrypt(ProvisioningType::Link);

        let method = "/org.signal.chat.provisioning.ProvisioningAnonymous/OpenProvisioningSession";
        let event = |response| ProvisioningSessionEventProto {
            response: Some(response),
        };
        let address = || event(Response::Address(TEST_ADDRESS.to_vec()));
        let envelope = |contents: Vec<u8>| event(Response::Message(contents));

        let case = |name: &str, events, error, response| GrpcTestCase {
            name: name.to_owned(),
            method: method.to_owned(),
            request: (),
            request_grpc: OpenProvisioningSessionRequest {
                public_key: secondary.public_key().to_vec(),
            },
            response_grpc: stream(events, error),
            response,
        };

        vec![
            case(
                "provisioning data received",
                vec![address(), envelope(encrypted.envelope.clone())],
                None,
                ProvisioningDataReceived {
                    qr_code_contents: qr_code_contents(),
                    provision_message: TEST_PROVISION_MESSAGE.to_vec(),
                    provision_time_secret: encrypted.provision_time_secret,
                    secondary_uid: encrypted.secondary_uid,
                },
            ),
            case(
                "expired after QR code",
                vec![address()],
                Some(timeout_status()),
                FailedAfterQrCode {
                    qr_code_contents: qr_code_contents(),
                    failure: Expired,
                },
            ),
            case(
                "expired before QR code",
                vec![],
                Some(timeout_status()),
                FailedBeforeQrCode(Expired),
            ),
            case(
                "malformed envelope",
                vec![address(), envelope(b"not an envelope".to_vec())],
                None,
                FailedAfterQrCode {
                    qr_code_contents: qr_code_contents(),
                    failure: InvalidEnvelope,
                },
            ),
            case(
                "envelope for a different provisioning type",
                vec![
                    address(),
                    envelope(encrypt(ProvisioningType::Rereg).envelope),
                ],
                None,
                FailedAfterQrCode {
                    qr_code_contents: qr_code_contents(),
                    failure: InvalidEnvelope,
                },
            ),
            case(
                "closed before envelope",
                vec![address()],
                None,
                FailedAfterQrCode {
                    qr_code_contents: qr_code_contents(),
                    failure: Unexpected("provisioning session closed before sending an envelope"),
                },
            ),
            case(
                "envelope before address",
                vec![envelope(encrypted.envelope.clone())],
                None,
                FailedBeforeQrCode(Unexpected("received provisioning envelope before address")),
            ),
            case(
                "envelope then address",
                vec![envelope(encrypted.envelope.clone()), address()],
                None,
                FailedBeforeQrCode(Unexpected("received provisioning envelope before address")),
            ),
            case(
                "second address",
                vec![address(), address()],
                None,
                FailedAfterQrCode {
                    qr_code_contents: qr_code_contents(),
                    failure: Unexpected("received a second provisioning address"),
                },
            ),
            // Check that receiving extra stream events at the end doesn't produce an error
            case(
                "second envelope after provisioning data",
                vec![
                    address(),
                    envelope(encrypted.envelope.clone()),
                    envelope(encrypted.envelope.clone()),
                ],
                None,
                ProvisioningDataReceived {
                    qr_code_contents: qr_code_contents(),
                    provision_message: TEST_PROVISION_MESSAGE.to_vec(),
                    provision_time_secret: encrypted.provision_time_secret,
                    secondary_uid: encrypted.secondary_uid,
                },
            ),
            case(
                "address after provisioning data",
                vec![address(), envelope(encrypted.envelope.clone()), address()],
                None,
                ProvisioningDataReceived {
                    qr_code_contents: qr_code_contents(),
                    provision_message: TEST_PROVISION_MESSAGE.to_vec(),
                    provision_time_secret: encrypted.provision_time_secret,
                    secondary_uid: encrypted.secondary_uid,
                },
            ),
        ]
    }

    // Test-only; boxing the key would just add noise.
    #[expect(clippy::large_enum_variant)]
    #[derive(Debug)]
    pub enum GetProvisioningPublicKeyOut {
        Success([u8; V2_PUBKEY_SIZE]),
        AddressNotFound,
        PublicKeyMismatch,
        Unexpected(&'static str),
    }

    // Spelling out the test case types is clearer than a one-off alias.
    #[expect(clippy::type_complexity)]
    pub fn get_provisioning_public_key_test_cases() -> Vec<
        GrpcTestCase<
            ([u8; PROVISIONING_ADDRESS_LEN], [u8; 32]),
            GetProvisioningPublicKeyRequest,
            GetProvisioningPublicKeyResponse,
            GetProvisioningPublicKeyOut,
        >,
    > {
        use GetProvisioningPublicKeyOut::*;
        use get_provisioning_public_key_response::Response;

        let method = "/org.signal.chat.provisioning.Provisioning/GetProvisioningPublicKey";
        let request_grpc = GetProvisioningPublicKeyRequest {
            address: TEST_ADDRESS.to_vec(),
        };
        let public_key = test_public_key();
        let expected_hash = public_key_hash(&public_key);
        let mut wrong_hash = expected_hash;
        wrong_hash[0] ^= 1;

        let case = |name: &str, hash, response_grpc, response| GrpcTestCase {
            name: name.to_owned(),
            method: method.to_owned(),
            request: (TEST_ADDRESS, hash),
            request_grpc: request_grpc.clone(),
            response_grpc: GetProvisioningPublicKeyResponse {
                response: response_grpc,
            },
            response,
        };

        vec![
            case(
                "success",
                expected_hash,
                Some(Response::PublicKey(public_key.to_vec())),
                Success(public_key),
            ),
            case(
                "address not found",
                expected_hash,
                Some(Response::NotFound(NotFound {})),
                AddressNotFound,
            ),
            case(
                "hash mismatch",
                wrong_hash,
                Some(Response::PublicKey(public_key.to_vec())),
                PublicKeyMismatch,
            ),
            case(
                "short key",
                expected_hash,
                Some(Response::PublicKey(public_key[1..].to_vec())),
                Unexpected("malformed provisioning public key (1664 bytes)"),
            ),
            case(
                "long key",
                expected_hash,
                Some(Response::PublicKey([&public_key[..], &[0x5a]].concat())),
                Unexpected("malformed provisioning public key (1666 bytes)"),
            ),
            case(
                "missing response",
                expected_hash,
                None,
                Unexpected("missing response"),
            ),
        ]
    }

    #[derive(Debug)]
    pub enum SendProvisioningMessageOut {
        Success,
        AddressNotFound,
        Unexpected(&'static str),
    }

    // Spelling out the test case types is clearer than a one-off alias.
    #[expect(clippy::type_complexity)]
    pub fn send_provisioning_message_test_cases() -> Vec<
        GrpcTestCase<
            ([u8; PROVISIONING_ADDRESS_LEN], Vec<u8>),
            SendProvisioningMessageRequest,
            SendProvisioningMessageResponse,
            SendProvisioningMessageOut,
        >,
    > {
        use SendProvisioningMessageOut::*;
        use send_provisioning_message_response::Response;

        let method = "/org.signal.chat.provisioning.Provisioning/SendProvisioningMessage";
        let case = |name: &str, envelope: Vec<u8>, response_grpc, response| GrpcTestCase {
            name: name.to_owned(),
            method: method.to_owned(),
            request: (TEST_ADDRESS, envelope.clone()),
            request_grpc: SendProvisioningMessageRequest {
                address: TEST_ADDRESS.to_vec(),
                message: envelope,
            },
            response_grpc: SendProvisioningMessageResponse {
                response: response_grpc,
            },
            response,
        };

        vec![
            case(
                "success",
                b"envelope".to_vec(),
                Some(Response::Success(())),
                Success,
            ),
            case(
                "largest allowed envelope",
                vec![0x42; MAX_PROVISIONING_ENVELOPE_LEN],
                Some(Response::Success(())),
                Success,
            ),
            case(
                "address not found",
                b"envelope".to_vec(),
                Some(Response::NotFound(NotFound {})),
                AddressNotFound,
            ),
            case(
                "missing response",
                b"envelope".to_vec(),
                None,
                Unexpected("missing response"),
            ),
        ]
    }
}

#[cfg(test)]
mod test {
    use assert_matches::assert_matches;
    use futures_util::FutureExt as _;
    use rand::SeedableRng as _;
    use test_case::test_case;
    use tonic::Status;

    use super::test_cases::*;
    use super::*;
    use crate::api::DisconnectedError;
    use crate::grpc::test_case_util::stream;
    use crate::grpc::testutil::{
        RequestValidator, ok, req, run_tests, run_tests_with_generic_responses,
    };
    use crate::stream_util::collect_up_to_and_including_first_error;

    fn address_event(address: &[u8]) -> ProvisioningSessionEventProto {
        ProvisioningSessionEventProto {
            response: Some(provisioning_session_event::Response::Address(
                address.to_vec(),
            )),
        }
    }

    fn envelope_event(envelope: &[u8]) -> ProvisioningSessionEventProto {
        ProvisioningSessionEventProto {
            response: Some(provisioning_session_event::Response::Message(
                envelope.to_vec(),
            )),
        }
    }

    /// Feeds `events` to a fresh [`SessionState`] up to and including the first error, returning
    /// each converted event or the error message.
    fn accept_all(
        events: Vec<ProvisioningSessionEventProto>,
    ) -> Vec<Result<ProvisioningSessionEvent, String>> {
        let mut state = SessionState::AwaitingAddress;
        let mut results = vec![];
        for event in events {
            match state.accept(event) {
                Ok(event) => results.push(Ok(event)),
                Err(RequestError::Unexpected { log_safe }) => {
                    results.push(Err(log_safe));
                    break;
                }
                Err(e) => panic!("unexpected error: {e}"),
            }
        }
        results
    }

    #[test_case(
        vec![address_event(&ADDRESS), envelope_event(b"envelope")]
        => vec![
            Ok(ProvisioningSessionEvent::Address(ADDRESS)),
            Ok(ProvisioningSessionEvent::Envelope(b"envelope".to_vec())),
        ];
        "address then envelope"
    )]
    #[test_case(
        vec![envelope_event(b"envelope")]
        => vec![Err("received provisioning envelope before address".to_owned())];
        "envelope before address"
    )]
    #[test_case(
        vec![address_event(&ADDRESS), address_event(&ADDRESS)]
        => vec![
            Ok(ProvisioningSessionEvent::Address(ADDRESS)),
            Err("received a second provisioning address".to_owned()),
        ];
        "second address"
    )]
    #[test_case(
        vec![address_event(&ADDRESS), envelope_event(b"first"), envelope_event(b"second")]
        => vec![
            Ok(ProvisioningSessionEvent::Address(ADDRESS)),
            Ok(ProvisioningSessionEvent::Envelope(b"first".to_vec())),
            Err("received a second provisioning envelope".to_owned()),
        ];
        "second envelope"
    )]
    #[test_case(
        vec![address_event(&ADDRESS), envelope_event(b"envelope"), address_event(&ADDRESS)]
        => vec![
            Ok(ProvisioningSessionEvent::Address(ADDRESS)),
            Ok(ProvisioningSessionEvent::Envelope(b"envelope".to_vec())),
            Err("received a second provisioning address".to_owned()),
        ];
        "address after envelope"
    )]
    #[test_case(
        vec![address_event(&[0xaa; PROVISIONING_ADDRESS_LEN - 1])]
        => vec![Err("malformed provisioning address (15 bytes)".to_owned())];
        "short address"
    )]
    #[test_case(
        vec![address_event(&[0xaa; PROVISIONING_ADDRESS_LEN + 1])]
        => vec![Err("malformed provisioning address (17 bytes)".to_owned())];
        "long address"
    )]
    #[test_case(
        vec![ProvisioningSessionEventProto { response: None }]
        => vec![Err("provisioning session event has no contents".to_owned())];
        "empty event"
    )]
    fn test_session_state(
        events: Vec<ProvisioningSessionEventProto>,
    ) -> Vec<Result<ProvisioningSessionEvent, String>> {
        accept_all(events)
    }

    #[test_case(
        vec![ProvisioningSessionStreamClosed {
            reason: Some(provisioning_session_stream_closed::Reason::Timeout(())),
        }]
        => matches RequestError::Other(ProvisioningSessionExpired);
        "timeout"
    )]
    #[test_case(
        vec![]
        => matches RequestError::Unexpected { log_safe } if log_safe == "stream closed with no reason";
        "no details"
    )]
    #[test_case(
        vec![ProvisioningSessionStreamClosed { reason: None }]
        => matches RequestError::Unexpected { log_safe }
            if log_safe == "missing reason in ProvisioningSessionStreamClosed";
        "no reason"
    )]
    fn test_session_close_error(
        details: Vec<ProvisioningSessionStreamClosed>,
    ) -> RequestError<ProvisioningSessionExpired> {
        let status = google::rpc::Status {
            code: tonic::Code::Aborted.into(),
            message: "message".to_owned(),
            details: details
                .iter()
                .map(|detail| prost_types::Any::from_msg(detail).expect("can encode"))
                .collect(),
        };
        let Err(e) = session_close_error(&status);
        e
    }

    #[test]
    fn test_open_provisioning_session_disconnect() {
        let public_key = [0x5a; V2_PUBKEY_SIZE];
        let chat = Unauth(RequestValidator {
            expected: req(
                "/org.signal.chat.provisioning.ProvisioningAnonymous/OpenProvisioningSession",
                OpenProvisioningSessionRequest {
                    public_key: public_key.to_vec(),
                },
            ),
            response: stream(
                vec![ProvisioningSessionEventProto {
                    response: Some(provisioning_session_event::Response::Address(vec![
                        0xaa;
                        PROVISIONING_ADDRESS_LEN
                    ])),
                }],
                Some(Status::unavailable("")),
            ),
        });
        let events =
            collect_up_to_and_including_first_error(chat.provisioning_session_events(&public_key))
                .now_or_never()
                .expect("sync");
        assert_matches!(
            &events[..],
            [
                Ok(ProvisioningSessionEvent::Address(_)),
                Err(RequestError::Disconnected(DisconnectedError::Closed)),
            ]
        );
    }

    #[test]
    fn test_provisioning_session() {
        run_tests_with_generic_responses(
            provisioning_session_test_cases(),
            |chat: Unauth<_>, ()| async move {
                let mut session = chat.open_provisioning_session(
                    &mut rand_chacha::ChaCha20Rng::seed_from_u64(TEST_RNG_SEED),
                    ProvisioningType::Link,
                );
                match session.qr_code_contents().await {
                    Ok(qr_code_contents) => {
                        (Some(qr_code_contents), session.provision_message().await)
                    }
                    Err(e) => (
                        None,
                        Err(e.flat_map_other(|ProvisioningSessionExpired| {
                            RequestError::Other(ReceiveProvisionMessageError::SessionExpired)
                        })),
                    ),
                }
            },
            |expected, (qr_code_contents, result)| match expected {
                ProvisioningSessionOut::ProvisioningDataReceived {
                    qr_code_contents: expected_qr_code_contents,
                    provision_message,
                    provision_time_secret,
                    secondary_uid,
                } => {
                    assert_qr_code_contents_eq(expected_qr_code_contents, qr_code_contents);
                    let DecryptedProvisionEnvelope {
                        provision_message: actual_message,
                        provision_time_secret: actual_secret,
                        secondary_uid: actual_uid,
                    } = result.expect("provisioning data received");
                    assert_eq!(actual_message, provision_message);
                    assert_eq!(actual_secret, provision_time_secret);
                    assert_eq!(actual_uid, secondary_uid);
                }
                ProvisioningSessionOut::FailedAfterQrCode {
                    qr_code_contents: expected_qr_code_contents,
                    failure,
                } => {
                    assert_qr_code_contents_eq(expected_qr_code_contents, qr_code_contents);
                    assert_failure(failure, result.expect_err("failure"));
                }
                ProvisioningSessionOut::FailedBeforeQrCode(failure) => {
                    assert_matches!(qr_code_contents, None);
                    assert_failure(failure, result.expect_err("failure"));
                }
            },
        );
    }

    fn assert_qr_code_contents_eq(
        expected: ProvisioningQrCodeContents,
        actual: Option<ProvisioningQrCodeContents>,
    ) {
        let ProvisioningQrCodeContents {
            address,
            public_key_hash,
            psk,
        } = expected;
        let actual = actual.expect("QR code contents");
        assert_eq!(actual.address, address);
        assert_eq!(actual.public_key_hash, public_key_hash);
        assert_eq!(actual.psk, psk);
    }

    fn assert_failure(
        expected: ProvisioningSessionFailure,
        actual: RequestError<ReceiveProvisionMessageError>,
    ) {
        match expected {
            ProvisioningSessionFailure::Expired => assert_matches!(
                actual,
                RequestError::Other(ReceiveProvisionMessageError::SessionExpired)
            ),
            ProvisioningSessionFailure::InvalidEnvelope => assert_matches!(
                actual,
                RequestError::Other(ReceiveProvisionMessageError::InvalidEnvelope)
            ),
            ProvisioningSessionFailure::Unexpected(expected) => assert_matches!(
                actual,
                RequestError::Unexpected { log_safe } if log_safe == expected
            ),
        }
    }

    /// Wraps the given stream items in a [`ProvisioningSession`] with freshly generated secrets.
    fn session_from(
        events: Vec<StreamResult<ProvisioningSessionEvent, ProvisioningSessionExpired>>,
    ) -> ProvisioningSession {
        ProvisioningSession {
            events: futures_util::stream::iter(events).boxed(),
            state: RecvProvisionCiphertextState::generate(&mut rand::rng(), ProvisioningType::Link),
            address: None,
        }
    }

    const ADDRESS: [u8; PROVISIONING_ADDRESS_LEN] = [0xaa; PROVISIONING_ADDRESS_LEN];

    #[test]
    fn test_session_qr_code_contents() {
        let mut session = session_from(vec![Ok(ProvisioningSessionEvent::Address(ADDRESS))]);
        let expected_hash = session.state.public_key_hash();
        let expected_psk = *session.state.psk();

        // The address is cached rather than read from the stream again.
        for _ in 0..2 {
            let ProvisioningQrCodeContents {
                address,
                public_key_hash,
                psk,
            } = session
                .qr_code_contents()
                .now_or_never()
                .expect("sync")
                .expect("QR code contents");
            assert_eq!(address, ADDRESS);
            assert_eq!(public_key_hash, expected_hash);
            assert_eq!(psk, expected_psk);
        }
    }

    #[test]
    fn test_session_closed_before_address() {
        let mut session = session_from(vec![]);
        assert_matches!(
            session.qr_code_contents().now_or_never().expect("sync"),
            Err(RequestError::Unexpected { log_safe })
                if log_safe == "provisioning session closed before sending an address"
        );
    }

    #[test]
    fn test_session_provision_message_before_qr_code_contents() {
        let session = session_from(vec![Ok(ProvisioningSessionEvent::Address(ADDRESS))]);
        assert_matches!(
            session.provision_message().now_or_never().expect("sync"),
            Err(RequestError::Unexpected { log_safe })
                if log_safe == "provision_message called before qr_code_contents"
        );
    }

    /// Wraps the given stream items in a [`ProvisioningSession`] and reads its QR code contents, so
    /// the session is ready for [`ProvisioningSession::provision_message`].
    fn session_after_qr_code_contents(
        events: Vec<StreamResult<ProvisioningSessionEvent, ProvisioningSessionExpired>>,
    ) -> ProvisioningSession {
        let mut session = session_from(events);
        session
            .qr_code_contents()
            .now_or_never()
            .expect("sync")
            .expect("QR code contents");
        session
    }

    #[test]
    fn test_session_errors() {
        let mut session = session_from(vec![Err(RequestError::Timeout)]);
        assert_matches!(
            session.qr_code_contents().now_or_never().expect("sync"),
            Err(RequestError::Timeout)
        );

        let session = session_after_qr_code_contents(vec![
            Ok(ProvisioningSessionEvent::Address(ADDRESS)),
            Err(RequestError::Disconnected(DisconnectedError::Closed)),
        ]);
        assert_matches!(
            session.provision_message().now_or_never().expect("sync"),
            Err(RequestError::Disconnected(DisconnectedError::Closed))
        );
    }

    #[test]
    fn test_get_provisioning_public_key() {
        run_tests(
            get_provisioning_public_key_test_cases(),
            |chat: Auth<_>, (address, hash)| async move {
                chat.get_provisioning_public_key(&address, &hash).await
            },
            |expected, actual| match expected {
                GetProvisioningPublicKeyOut::Success(expected) => {
                    assert_eq!(expected, actual.expect("success"))
                }
                GetProvisioningPublicKeyOut::AddressNotFound => assert_matches!(
                    actual,
                    Err(RequestError::Other(
                        GetProvisioningPublicKeyError::AddressNotFound
                    ))
                ),
                GetProvisioningPublicKeyOut::PublicKeyMismatch => assert_matches!(
                    actual,
                    Err(RequestError::Other(
                        GetProvisioningPublicKeyError::PublicKeyMismatch
                    ))
                ),
                GetProvisioningPublicKeyOut::Unexpected(expected) => assert_matches!(
                    actual,
                    Err(RequestError::Unexpected { log_safe }) if log_safe == expected
                ),
            },
        );
    }

    #[test]
    fn test_send_provisioning_message() {
        run_tests(
            send_provisioning_message_test_cases(),
            |chat: Auth<_>, (address, envelope)| async move {
                chat.send_provisioning_message(&address, &envelope).await
            },
            |expected, actual| match expected {
                SendProvisioningMessageOut::Success => actual.expect("success"),
                SendProvisioningMessageOut::AddressNotFound => assert_matches!(
                    actual,
                    Err(RequestError::Other(
                        SendProvisioningMessageError::AddressNotFound
                    ))
                ),
                SendProvisioningMessageOut::Unexpected(expected) => assert_matches!(
                    actual,
                    Err(RequestError::Unexpected { log_safe }) if log_safe == expected
                ),
            },
        );
    }

    #[test]
    #[should_panic(expected = "more than the maximum of 96 KiB")]
    fn test_send_provisioning_message_too_large() {
        // The request should never be sent, so this validator would fail if it were.
        let chat = Auth(RequestValidator {
            expected: req("/never/sent", SendProvisioningMessageRequest::default()),
            response: ok(SendProvisioningMessageResponse::default()),
        });
        let _ = chat
            .send_provisioning_message(
                &[0xaa; PROVISIONING_ADDRESS_LEN],
                &vec![0; MAX_PROVISIONING_ENVELOPE_LEN + 1],
            )
            .now_or_never();
    }
}
