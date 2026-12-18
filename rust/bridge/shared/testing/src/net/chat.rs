//
// Copyright 2025 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

use ::zkgroup::avatars::{AvatarUploadCredential, AvatarUploadCredentialPresentation};
use ::zkgroup::zk_credential_key::ZkCredentialKeyPair;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use itertools::Itertools;
use libsignal_bridge_types::net::TokioAsyncContext;
use libsignal_bridge_types::net::chat::remote_derives::{
    BridgeMfaVerificationCredential, CallQualitySurveyInternal, CurrencyConversionsInternal,
    PurchaseProductConfiguration,
};
use libsignal_bridge_types::net::chat::{
    AuthenticatedChatConnection, BridgeCheckIdentityKeysInput, BridgeCopyBackupMediaItem,
    BridgeDeleteBackupMediaItem, BridgePreKeyCounts, ChatListener, HttpRequest,
    ProvisioningChatConnection, ProvisioningListener, UnauthenticatedChatConnection,
};
use libsignal_net::chat::fake::{BodyWithTrailers, FakeChatRemote};
use libsignal_net::chat::{
    ConnectError, RequestProto, Response as ChatResponse, ResponseProto, SendError,
};
use libsignal_net::infra::errors::RetryLater;
use libsignal_net_chat::api::S3UploadForm;
use libsignal_net_chat::grpc::accounts::ZkCredentialKeyRotationId;
use libsignal_net_chat::grpc::credentials::AuthCheckResult;
use libsignal_net_chat::grpc::profiles::ProfileFieldWithMaxLength;
use strum::VariantArray;

use crate::net::make_error_testing_enum;
use crate::*;

pub struct FakeChatConnection {
    chat: std::sync::Mutex<Option<libsignal_bridge_types::net::chat::FakeChatConnection>>,
    remote_end: std::sync::Mutex<Option<FakeChatRemote>>,
}

pub struct FakeChatServer {
    pub(crate) tx: tokio::sync::mpsc::UnboundedSender<FakeChatRemote>,
    remote_end: AsyncMutex<tokio::sync::mpsc::UnboundedReceiver<FakeChatRemote>>,
}

pub struct FakeChatRemoteEnd(FakeChatRemote);

pub struct FakeChatResponse(ResponseProto);

bridge_as_handle!(FakeChatConnection);
bridge_handle_fns!(FakeChatConnection, clone = false);
bridge_as_handle!(FakeChatRemoteEnd, swift_type = "FakeChatRemote");
bridge_handle_fns!(FakeChatRemoteEnd, clone = false);
bridge_as_handle!(FakeChatServer);
bridge_handle_fns!(FakeChatServer, clone = false);
bridge_as_handle!(FakeChatResponse);
bridge_handle_fns!(FakeChatResponse, clone = false);

// These aren't really guaranteed, but FakeChat* is only used for testing anyway.
impl std::panic::RefUnwindSafe for FakeChatServer {}
impl std::panic::RefUnwindSafe for FakeChatConnection {}
impl std::panic::RefUnwindSafe for FakeChatRemoteEnd {}

#[bridge_fn]
fn TESTING_FakeChatServer_Create() -> FakeChatServer {
    let (fake_chat_remote_tx, fake_chat_remote_rx) = tokio::sync::mpsc::unbounded_channel();

    FakeChatServer {
        tx: fake_chat_remote_tx,
        remote_end: fake_chat_remote_rx.into(),
    }
}

#[bridge_io(TokioAsyncContext)]
async fn TESTING_FakeChatServer_GetNextRemote(server: &FakeChatServer) -> FakeChatRemoteEnd {
    let remote = server
        .remote_end
        .lock()
        .await
        .recv()
        .await
        .expect("server still live");
    FakeChatRemoteEnd(remote)
}

#[bridge_fn]
fn TESTING_FakeChatConnection_Create(
    tokio: &TokioAsyncContext,
    listener: Box<dyn ChatListener>,
    grpc_overrides_joined_by_newlines: String,
    alerts_joined_by_newlines: String,
) -> FakeChatConnection {
    // "".split_terminator(...) produces [], while normal split() produces [""].
    // Leaking is unfortunate, but more expedient than mapping to remote config keys or similar.
    let grpc_overrides = String::leak(grpc_overrides_joined_by_newlines).split_terminator('\n');
    let alerts = alerts_joined_by_newlines.split_terminator('\n');

    let (chat, remote) = libsignal_bridge_types::net::chat::FakeChatConnection::new(
        tokio.handle(),
        listener.into_event_listener(),
        grpc_overrides,
        alerts,
    );
    FakeChatConnection {
        chat: Some(chat).into(),
        remote_end: Some(remote).into(),
    }
}

#[bridge_fn]
fn TESTING_FakeChatConnection_CreateProvisioning(
    tokio: &TokioAsyncContext,
    listener: Box<dyn ProvisioningListener>,
) -> FakeChatConnection {
    let (chat, remote) = libsignal_bridge_types::net::chat::FakeChatConnection::new(
        tokio.handle(),
        listener.into_event_listener(),
        [],
        [],
    );
    FakeChatConnection {
        chat: Some(chat).into(),
        remote_end: Some(remote).into(),
    }
}

#[bridge_fn]
fn TESTING_FakeChatConnection_TakeAuthenticatedChat(
    chat: &FakeChatConnection,
) -> AuthenticatedChatConnection {
    let chat = chat.chat.lock().expect("not poisoned").take();
    chat.expect("can't take chat twice").into_authenticated()
}

#[bridge_fn]
fn TESTING_FakeChatConnection_TakeUnauthenticatedChat(
    chat: &FakeChatConnection,
) -> UnauthenticatedChatConnection {
    let chat = chat.chat.lock().expect("not poisoned").take();
    chat.expect("can't take chat twice").into_unauthenticated()
}

#[bridge_fn]
fn TESTING_FakeChatConnection_TakeProvisioningChat(
    chat: &FakeChatConnection,
) -> ProvisioningChatConnection {
    let chat = chat.chat.lock().expect("not poisoned").take();
    chat.expect("can't take chat twice").into_provisioning()
}

#[bridge_fn]
fn TESTING_FakeChatConnection_TakeRemote(chat: &FakeChatConnection) -> FakeChatRemoteEnd {
    let chat = chat.remote_end.lock().expect("not poisoned").take();
    FakeChatRemoteEnd(chat.expect("can't take chat twice"))
}

#[bridge_fn]
fn TESTING_FakeChatRemoteEnd_SendRawServerRequest(chat: &FakeChatRemoteEnd, bytes: &[u8]) {
    chat.0
        .send_request(prost::Message::decode(bytes).expect("invalid Request proto"))
        .expect("chat task finished")
}

#[bridge_fn]
fn TESTING_FakeChatRemoteEnd_SendRawServerResponse(chat: &FakeChatRemoteEnd, bytes: &[u8]) {
    chat.0
        .send_response(prost::Message::decode(bytes).expect("invalid Response proto"))
        .expect("chat task finished")
}

#[bridge_fn]
fn TESTING_FakeChatRemoteEnd_SendServerResponse(
    chat: &FakeChatRemoteEnd,
    response: &FakeChatResponse,
) {
    let FakeChatResponse(proto) = response;
    chat.0
        .send_response(proto.clone())
        .expect("chat task finished")
}

#[bridge_io(TokioAsyncContext)]
async fn TESTING_FakeChatRemoteEnd_SendServerGrpcResponse(
    chat: &FakeChatRemoteEnd,
    response: &FakeChatResponse,
) {
    let FakeChatResponse(ResponseProto {
        id,
        status,
        message,
        headers,
        body,
    }) = response;

    assert!(
        message.as_deref().unwrap_or_default().is_empty(),
        "messages not supported for gRPC"
    );
    assert!(headers.is_empty(), "headers not yet implemented for gRPC");

    let body = BodyWithTrailers {
        data: body
            .as_ref()
            .map(|bytes| bytes.to_vec())
            .unwrap_or_default(),
        trailers: grpc_ok_trailers(),
    };

    let http_response = http::Response::builder()
        .status(u16::try_from(status.unwrap_or_default()).unwrap_or(u16::MAX))
        .body(body)
        .expect("valid");

    chat.0
        .grpc()
        .await
        .send_response(id.unwrap_or_default(), http_response)
        .expect("chat task finished");
}

#[bridge_io(TokioAsyncContext)]
async fn TESTING_FakeChatRemoteEnd_SendServerGrpcTestCaseResponse(
    chat: &FakeChatRemoteEnd,
    id: u64,
    response: &GrpcTestCaseBridgedResponse,
) {
    chat.0
        .grpc()
        .await
        .send_response(id, http::Response::new(response.0.clone()))
        .expect("chat task finished");
}

#[bridge_fn]
fn TESTING_FakeChatRemoteEnd_InjectConnectionInterrupted(chat: &FakeChatRemoteEnd) {
    chat.0
        .send_close(Some(1008 /* Policy Violation */))
        .expect("chat task finished")
}

#[bridge_io(TokioAsyncContext, nice_swift = true)]
async fn TESTING_FakeChatRemoteEnd_ReceiveIncomingRequest(
    chat: &FakeChatRemoteEnd,
) -> Option<(HttpRequest, u64)> {
    let request = chat
        .0
        .receive_request()
        .await
        .expect("message was invalid")?;
    let RequestProto {
        verb,
        path,
        body,
        headers,
        id,
    } = request;

    let http_request = HttpRequest {
        method: verb.unwrap().as_str().try_into().unwrap(),
        path: path.unwrap().try_into().unwrap(),
        body,
        headers: headers
            .into_iter()
            .map(|header| {
                let (name, value) = header.split_once(":").expect("previously parsed");
                (
                    name.trim().try_into().unwrap(),
                    value.trim().try_into().unwrap(),
                )
            })
            .collect::<HeaderMap>()
            .into(),
    };

    Some((http_request, id.unwrap()))
}

#[bridge_io(TokioAsyncContext, nice_swift = true)]
async fn TESTING_FakeChatRemoteEnd_ReceiveIncomingGrpcRequest(
    chat: &FakeChatRemoteEnd,
) -> Option<(HttpRequest, u64)> {
    let (id, request) = chat
        .0
        .grpc()
        .await
        .receive_request()
        .await
        .expect("message was invalid")?;
    let (
        http::request::Parts {
            method,
            uri,
            headers,
            ..
        },
        body,
    ) = request.into_parts();

    let http_request = HttpRequest {
        method,
        path: uri
            .into_parts()
            .path_and_query
            .expect("gRPC requests always have paths"),
        body: Some(body),
        headers: headers.into(),
    };

    Some((http_request, id))
}

#[bridge_fn]
fn TESTING_ChatResponseConvert(body_present: bool) -> ChatResponse {
    let body = match body_present {
        true => Some(Bytes::from_static(b"content")),
        false => None,
    };
    let mut headers = HeaderMap::new();
    headers.append(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.append(http::header::FORWARDED, HeaderValue::from_static("1.1.1.1"));
    ChatResponse {
        status: StatusCode::OK,
        message: Some("OK".to_string()),
        body,
        headers,
    }
}

#[bridge_fn]
fn TESTING_ChatRequestGetMethod(request: &HttpRequest) -> String {
    request.method.to_string()
}

#[bridge_fn]
fn TESTING_ChatRequestGetPath(request: &HttpRequest) -> String {
    request.path.to_string()
}

#[bridge_fn]
fn TESTING_ChatRequestGetHeaderNames(request: &HttpRequest) -> Box<[String]> {
    request
        .headers
        .lock()
        .expect("not poisoned")
        .keys()
        .map(ToString::to_string)
        .collect()
}

#[bridge_fn]
fn TESTING_ChatRequestGetHeaderValue(request: &HttpRequest, header_name: String) -> String {
    request
        .headers
        .lock()
        .expect("not poisoned")
        .get(HeaderName::try_from(header_name).expect("valid header name"))
        .expect("header value present")
        .to_str()
        .expect("value is a string")
        .to_string()
}

#[bridge_fn]
fn TESTING_ChatRequestGetBody(request: &HttpRequest) -> &[u8] {
    request.body.as_deref().unwrap_or_default()
}

#[bridge_fn]
fn TESTING_FakeChatResponse_Create(
    id: u64,
    status: u16,
    message: String,
    headers: Box<[String]>,
    body: Option<Box<[u8]>>,
) -> FakeChatResponse {
    FakeChatResponse(ResponseProto {
        id: Some(id),
        status: Some(status.into()),
        message: Some(message),
        headers: headers.into(),
        body: body.map(Into::into),
    })
}

#[bridge_fn]
fn TESTING_FakeChatRemoteEnd_NextGrpcMessage(input: &[u8], offset: u32) -> (u32, u32) {
    // Taking an offset avoids extra copies in the streaming input case.
    let input = &input[offset.try_into().expect("valid offset for buffer")..];
    let message_slice = libsignal_net_grpc::expect_next_grpc_message_for_testing(input);
    // We return a (start, end) pair for the app language to slice.
    // Unfortunately, getting that back out takes a bit of work.
    let message_offset = if let Some(first_elem) = message_slice.first() {
        // TODO: replace with slice::element_offset at MSRV 1.94.
        let first_elem = std::ptr::from_ref(first_elem);
        let slice_range = input.as_ptr_range();
        assert!(
            slice_range.contains(&first_elem),
            "result should be a subslice"
        );
        // Note: subtracting raw addresses only works because the elements are bytes.
        first_elem.addr() - slice_range.start.addr()
    } else {
        // If the message is empty, the header must have been the entire rest of the input.
        input.len()
    };
    let full_offset = offset + u32::try_from(message_offset).expect("input will never be >1GB");
    (
        full_offset,
        full_offset + u32::try_from(message_slice.len()).expect("input will never be >1GB"),
    )
}

#[bridge_fn]
fn TESTING_FakeChatRemoteEnd_GrpcFrameForMessageLength(len: u32) -> Vec<u8> {
    let mut result = Vec::with_capacity(5);
    result.push(0);
    result.extend_from_slice(&len.to_be_bytes());
    result
}

make_error_testing_enum! {
    enum TestingChatConnectError for ConnectError {
        WebSocket => WebSocketConnectionFailed,
        AppExpired => AppExpired,
        DeviceDeregistered => DeviceDeregistered,
        Timeout => Timeout,
        AllAttemptsFailed => AllAttemptsFailed,
        InvalidConnectionConfiguration => InvalidConnectionConfiguration,
        RetryLater => RetryAfter42Seconds,
        ;
        PossibleCaptiveNetwork,
    }
}

#[bridge_fn]
fn TESTING_ChatConnectErrorConvert(
    // The stringly-typed API makes the call sites more self-explanatory.
    error_description: AsType<TestingChatConnectError, String>,
) -> Result<(), ConnectError> {
    Err(match error_description.into_inner() {
        TestingChatConnectError::WebSocketConnectionFailed => {
            ConnectError::WebSocket(libsignal_net::infra::ws::WebSocketConnectError::Transport(
                libsignal_net::infra::errors::TransportConnectError::TcpConnectionFailed,
            ))
        }
        TestingChatConnectError::AppExpired => ConnectError::AppExpired,
        TestingChatConnectError::DeviceDeregistered => ConnectError::DeviceDeregistered,
        TestingChatConnectError::Timeout => ConnectError::Timeout,
        TestingChatConnectError::AllAttemptsFailed => ConnectError::AllAttemptsFailed,
        TestingChatConnectError::InvalidConnectionConfiguration => {
            ConnectError::InvalidConnectionConfiguration
        }
        TestingChatConnectError::RetryAfter42Seconds => ConnectError::RetryLater(RetryLater {
            retry_after_seconds: 42,
        }),
        TestingChatConnectError::PossibleCaptiveNetwork => {
            ConnectError::WebSocket(libsignal_net::infra::ws::WebSocketConnectError::Transport(
                libsignal_net::infra::errors::TransportConnectError::SslFailedHandshake(
                    libsignal_net::infra::errors::FailedHandshakeReason::Cert {
                        error: boring_signal::x509::X509VerifyError::SELF_SIGNED_CERT_IN_CHAIN,
                        cert_hashes: vec![],
                    },
                ),
            ))
        }
    })
}

make_error_testing_enum! {
    enum TestingChatSendError for SendError {
        RequestTimedOut => RequestTimedOut,
        Disconnected => Disconnected,
        ConnectionInvalidated => ConnectionInvalidated,
        ConnectedElsewhere => ConnectedElsewhere,
        WebSocket => WebSocketConnectionReset,
        IncomingDataInvalid => IncomingDataInvalid,
        RequestHasInvalidHeader => RequestHasInvalidHeader,
    }
}

#[bridge_fn]
fn TESTING_ChatSendErrorConvert(
    // The stringly-typed API makes the call sites more self-explanatory.
    error_description: AsType<TestingChatSendError, String>,
) -> Result<(), SendError> {
    Err(match error_description.into_inner() {
        TestingChatSendError::RequestTimedOut => SendError::RequestTimedOut,
        TestingChatSendError::Disconnected => SendError::Disconnected,
        TestingChatSendError::ConnectionInvalidated => SendError::ConnectionInvalidated,
        TestingChatSendError::ConnectedElsewhere => SendError::ConnectedElsewhere,
        TestingChatSendError::WebSocketConnectionReset => {
            SendError::WebSocket(libsignal_net::infra::ws::WebSocketError::Io(
                std::io::ErrorKind::ConnectionReset.into(),
            ))
        }
        TestingChatSendError::IncomingDataInvalid => SendError::IncomingDataInvalid,
        TestingChatSendError::RequestHasInvalidHeader => SendError::RequestHasInvalidHeader,
    })
}

mod grpc_test_cases;
use grpc_test_cases::*;

mod remote_derives {
    use ::zkgroup::ServerPublicParams;
    use ::zkgroup::generic_server_params::GenericServerPublicParams;
    use ::zkgroup::profiles::{ProfileKey, ProfileKeyVersion};
    use ::zkgroup::receipts::{ReceiptCredential, ReceiptCredentialRequestContext};
    use ::zkgroup::zk_credential_key::ZkCredentialKeyPair;
    use libsignal_bridge_macros::{BridgedAsValue, StructuralFrom};
    use libsignal_bridge_types::net::chat::remote_derives::{
        AccountEntitlements, GetStickerUploadFormsResponse, ListMediaResponse,
        StartMfaVerificationResponse,
    };
    use libsignal_bridge_types::net::chat::{
        BridgeAccountIdentity, BridgeCheckIdentityKeysItem, BridgeConfirmedMfaKey,
        BridgeCopyBackupMediaOutcome, BridgeDeleteBackupMediaItem, BridgeMediaBackupInfo,
        BridgeMessageBackupInfo, BridgeMfaMetadata, BridgePendingTotpKey,
        BridgeWebAuthnCreateParameters,
    };
    use libsignal_core::Aci;
    use libsignal_net_chat::api::purchase::{ChargeFailure, PaymentProvider};
    use libsignal_net_chat::api::{S3UploadForm, UserBasedAuthorization};
    use libsignal_net_chat::grpc::accounts::{AccountDataReport, ZkCredentialKeyRotationId};
    use libsignal_net_chat::grpc::devices::{DeviceCapability, LinkedDevice};
    use libsignal_net_chat::grpc::donations::BadgeVisibility;
    use libsignal_net_chat::grpc::keys::DeviceSpecifier;
    use libsignal_net_chat::grpc::login_purchase::LoginReceiptLevel;
    use libsignal_net_chat::grpc::profiles::{
        CdnUrl, ProfileDataHash, ProfileEtag, UnauthProfileAuthorization,
        test_cases as profile_test_cases,
    };
    use libsignal_net_chat::grpc::{login_purchase, subscriptions};
    use libsignal_protocol::{ServiceId, Timestamp};
    use uuid::Uuid;

    use super::*;

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::profiles::test_cases::GetCapabilitiesArgs)]
    pub struct UnauthGetCapabilitiesArgs {
        pub aci: Aci,
        pub auth: UserBasedAuthorization,
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::profiles::test_cases::GetCapabilitiesOut)]
    pub enum UnauthGetCapabilitiesOut {
        Success(BridgeVec<DeviceCapability>),
        Failure(UnauthGetCapabilitiesError),
    }
    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::profiles::GetCapabilitiesError)]
    pub enum UnauthGetCapabilitiesError {
        AccountNotFound,
        FailedUnidentifiedAuthorization,
    }

    #[derive(BridgedAsValue)]
    pub struct CreateStripeBoostArgs {
        pub currency: String,
        pub amount: i64,
        pub level: libsignal_net_chat::grpc::one_time_donations::OneTimeBoostLevel,
        pub payment_method: libsignal_net_chat::grpc::one_time_donations::StripePaymentMethod,
        pub donation_permit: ::zkgroup::donations::DonationPermit,
    }
    impl From<libsignal_net_chat::grpc::one_time_donations::test_cases::CreateStripeBoostArgs>
        for CreateStripeBoostArgs
    {
        fn from(
            libsignal_net_chat::grpc::one_time_donations::test_cases::CreateStripeBoostArgs {
                currency, amount, level, payment_method, donation_permit
            }:
            libsignal_net_chat::grpc::one_time_donations::test_cases::CreateStripeBoostArgs,
        ) -> Self {
            Self {
                currency,
                amount: amount.try_into().expect("Test case values fit in i64"),
                level,
                payment_method,
                donation_permit,
            }
        }
    }
    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(
        libsignal_net_chat::grpc::one_time_donations::test_cases::CreateStripeBoostOut
    )]
    pub enum CreateStripeBoostOut {
        Success(String),
        Failure(CreateStripeBoostError),
    }
    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::one_time_donations::CreateStripeBoostError)]
    pub enum CreateStripeBoostError {
        InvalidSelection,
        InvalidDonationPermit,
    }

    #[derive(BridgedAsValue)]
    pub struct GetProfileArgs {
        pub aci: Aci,
        pub profile_key: ProfileKey,
        pub etag: Option<ProfileEtag>,
        pub avatar_cdn_config_valid_urls: BridgeVec<String>,
    }
    impl From<libsignal_net_chat::grpc::profiles::test_cases::GetProfileArgs> for GetProfileArgs {
        fn from(
            libsignal_net_chat::grpc::profiles::test_cases::GetProfileArgs {
                aci,
                profile_key,
                etag,
                avatar_cdn_config,
            }: libsignal_net_chat::grpc::profiles::test_cases::GetProfileArgs,
        ) -> Self {
            Self {
                aci,
                profile_key,
                etag,
                avatar_cdn_config_valid_urls: avatar_cdn_config
                    .valid_url_prefixes()
                    .to_vec()
                    .into(),
            }
        }
    }

    #[derive(BridgedAsValue)]
    #[bridge(arg = false)]
    #[allow(clippy::large_enum_variant)] // This is just for testing
    pub enum GetProfileOut {
        Success(Option<libsignal_bridge_types::net::chat::remote_derives::FetchedProfile>),
        Failure(AuthGetProfileError),
    }
    impl From<libsignal_net_chat::grpc::profiles::test_cases::GetProfileOut> for GetProfileOut {
        fn from(value: libsignal_net_chat::grpc::profiles::test_cases::GetProfileOut) -> Self {
            match value {
                profile_test_cases::GetProfileOut::Success(fetched_profile) => {
                    Self::Success(fetched_profile.map(Into::into))
                }
                profile_test_cases::GetProfileOut::Failure(auth_get_profile_error) => {
                    Self::Failure(auth_get_profile_error.into())
                }
            }
        }
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::profiles::AuthGetProfileError)]
    pub enum AuthGetProfileError {
        ProfileNotFound,
        ProfileDecodeError { log_safe: String },
    }

    #[derive(BridgedAsValue)]
    pub struct GetAvatarCredentialArgs {
        pub aci: Aci,
        pub key_pair: ZkCredentialKeyPair,
        pub rotation_id: ZkCredentialKeyRotationId,
        pub server_public_params: GenericServerPublicParams,
        pub current_time_seconds: i64,
    }
    impl From<profile_test_cases::GetAvatarCredentialArgs> for GetAvatarCredentialArgs {
        fn from(
            profile_test_cases::GetAvatarCredentialArgs {
                aci,
                key_pair,
                rotation_id,
                server_public_params,
                current_time,
            }: profile_test_cases::GetAvatarCredentialArgs,
        ) -> Self {
            Self {
                aci,
                key_pair,
                rotation_id,
                server_public_params,
                current_time_seconds: current_time
                    .epoch_seconds()
                    .try_into()
                    .expect("fits in i64"),
            }
        }
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(
        libsignal_net_chat::grpc::profiles::test_cases::GetAvatarUploadFormLegacyArgs
    )]
    pub struct GetAvatarUploadFormLegacyArgs {
        pub aci: Aci,
        pub profile_key: ProfileKey,
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::profiles::test_cases::GetAvatarUploadFormArgs)]
    pub struct GetAvatarUploadFormArgs {
        pub credential: AvatarUploadCredentialPresentation,
        pub upload_length: i32,
    }
    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::profiles::test_cases::GetAvatarUploadFormOut)]
    pub enum GetAvatarUploadFormOut {
        Success(S3UploadForm),
        InvalidCredential,
    }

    #[derive(BridgedAsValue)]
    pub struct ServerPublicParamsSerialized {
        pub bytes: Vec<u8>,
    }
    impl From<ServerPublicParams> for ServerPublicParamsSerialized {
        fn from(value: ServerPublicParams) -> Self {
            Self {
                bytes: ::zkgroup::serialize(&value),
            }
        }
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(
        libsignal_net_chat::grpc::login_purchase::test_cases::CreateLoginReceiptCredentialArgs
    )]
    pub struct CreateLoginReceiptCredentialArgs {
        pub payment_processor: PaymentProvider,
        pub purchase_identifier: String,
        pub receipt_credential_request_context: ReceiptCredentialRequestContext,
        pub server_params: ServerPublicParamsSerialized,
        pub purchase_time: Timestamp,
        pub expected_level: LoginReceiptLevel,
    }

    #[derive(BridgedAsValue)]
    #[bridge(arg = false, swift_equatable = true)]
    pub enum ReceiptCredentialError {
        /// The purchase is still pending with the payment provider. The client may retry later.
        PaymentStillProcessing,
        /// The purchase did not complete successfully.
        PaymentRequired {
            // BridgeVec because we don't have generic Option impls; it's not worth it to support
            // it for this test.
            charge_failure: BridgeVec<ChargeFailure>,
        },
        /// The payment provider has no purchase with the provided purchase_identifier
        PaymentNotFound,
        /// The purchase was already redeemed for a receipt credential, but with a different receipt
        /// credential request
        ReceiptAlreadyIssued,
    }
    impl From<login_purchase::ReceiptCredentialError> for ReceiptCredentialError {
        fn from(value: login_purchase::ReceiptCredentialError) -> Self {
            match value {
                login_purchase::ReceiptCredentialError::PaymentStillProcessing => {
                    Self::PaymentStillProcessing
                }
                login_purchase::ReceiptCredentialError::PaymentRequired { charge_failure } => {
                    Self::PaymentRequired {
                        charge_failure: BridgeVec(charge_failure.map(|x| *x).into_iter().collect()),
                    }
                }
                login_purchase::ReceiptCredentialError::PaymentNotFound => Self::PaymentNotFound,
                login_purchase::ReceiptCredentialError::ReceiptAlreadyIssued => {
                    Self::ReceiptAlreadyIssued
                }
            }
        }
    }
    // These don't map exactly, but we reuse the errors on the app language side too.
    impl From<subscriptions::ReceiptCredentialError> for ReceiptCredentialError {
        fn from(value: subscriptions::ReceiptCredentialError) -> Self {
            match value {
                subscriptions::ReceiptCredentialError::NoPaidInvoice => {
                    Self::PaymentStillProcessing
                }
                subscriptions::ReceiptCredentialError::PaymentRequired { charge_failure } => {
                    Self::PaymentRequired {
                        charge_failure: BridgeVec(charge_failure.map(|x| *x).into_iter().collect()),
                    }
                }
                subscriptions::ReceiptCredentialError::SubscriberNotFound => Self::PaymentNotFound,
                subscriptions::ReceiptCredentialError::ReceiptAlreadyIssued => {
                    Self::ReceiptAlreadyIssued
                }
            }
        }
    }

    #[allow(clippy::large_enum_variant)]
    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(
        libsignal_net_chat::grpc::login_purchase::test_cases::CreateLoginReceiptCredentialOut
    )]
    #[bridge(arg = false)]
    pub enum CreateLoginReceiptCredentialOut {
        Success(ReceiptCredential),
        UnexpectedError { contains: String },
        ExplicitError(ReceiptCredentialError),
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(
        libsignal_net_chat::grpc::subscriptions::test_cases::GetReceiptCredentialArgs
    )]
    pub struct GetSubscriptionReceiptCredentialArgs {
        pub subscriber_id: Vec<u8>,
        pub receipt_credential_request_context: ReceiptCredentialRequestContext,
        pub server_params: ServerPublicParamsSerialized,
    }

    #[allow(clippy::large_enum_variant)]
    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::subscriptions::test_cases::GetReceiptCredentialOut)]
    #[bridge(arg = false)]
    pub enum GetSubscriptionReceiptCredentialOut {
        Success(ReceiptCredential),
        UnexpectedError { contains: String },
        ExplicitError(ReceiptCredentialError),
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::devices::test_cases::SetCapabilitiesArgs)]
    pub(super) struct SetCapabilitiesArgs {
        capabilities: BridgeVec<DeviceCapability>,
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::devices::test_cases::SetDeviceNameArgs)]
    pub(super) struct SetDeviceNameArgs {
        id: u8,
        encrypted_name: Vec<u8>,
    }
    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::devices::test_cases::SetDeviceNameOut)]
    pub(super) enum SetDeviceNameOut {
        Success,
        DeviceNotFound,
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::devices::test_cases::RemoveDeviceArgs)]
    pub(super) struct RemoveDeviceArgs {
        id: u8,
    }
    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::devices::test_cases::RemoveDeviceOut)]
    pub(super) enum RemoveDeviceOut {
        Success,
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::usernames::test_cases::ReserveUsernameHashArgs)]
    pub(super) struct ReserveUsernameHashArgs {
        usernames: BridgeVec<[u8; 32]>,
    }
    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::usernames::test_cases::ReserveUsernameHashOut)]
    pub(super) enum ReserveUsernameHashOut {
        Success([u8; 32]),
        UsernameNotAvailable,
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::usernames::test_cases::ConfirmUsernameArgs)]
    pub(super) struct ConfirmUsernameArgs {
        username: String,
        username_ciphertext: Vec<u8>,
    }
    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::usernames::test_cases::ConfirmUsernameOut)]
    pub(super) enum ConfirmUsernameOut {
        Success(Uuid),
        ReservationNotFound,
        UsernameNotAvailable,
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::usernames::test_cases::SetUsernameLinkArgs)]
    pub struct SetUsernameLinkArgs {
        pub username_ciphertext: Vec<u8>,
        pub keep_link_handle: bool,
    }
    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::usernames::test_cases::SetUsernameLinkOut)]
    pub enum SetUsernameLinkOut {
        Success(Uuid),
        UsernameNotSet,
    }
    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::devices::test_cases::GetDevicesOut)]
    pub struct GetDevicesOut {
        pub devices: BridgeVec<LinkedDevice>,
    }

    #[derive(BridgedAsValue)]
    pub enum TestingUserBasedAuthorization {
        AccessKey { key: Vec<u8> },
        GroupSendToken { token: Vec<u8> },
        Unrestricted,
    }

    impl From<UserBasedAuthorization> for TestingUserBasedAuthorization {
        fn from(value: UserBasedAuthorization) -> Self {
            match value {
                UserBasedAuthorization::AccessKey(key) => Self::AccessKey { key: key.to_vec() },
                UserBasedAuthorization::GroupSend(token) => Self::GroupSendToken {
                    token: ::zkgroup::serialize(&token),
                },
                UserBasedAuthorization::UnrestrictedUnauthenticatedAccess => Self::Unrestricted,
            }
        }
    }

    #[derive(BridgedAsValue)]
    pub struct UnauthGetPreKeysArgs {
        pub auth: TestingUserBasedAuthorization,
        pub target: ServiceId,
        pub device_id: i32,
    }

    impl From<libsignal_net_chat::grpc::keys::test_cases::UnauthGetPreKeysArgs>
        for UnauthGetPreKeysArgs
    {
        fn from(value: libsignal_net_chat::grpc::keys::test_cases::UnauthGetPreKeysArgs) -> Self {
            let libsignal_net_chat::grpc::keys::test_cases::UnauthGetPreKeysArgs {
                auth,
                target,
                device,
            } = value;
            Self {
                auth: auth.into(),
                target,
                device_id: testing_device_id(device),
            }
        }
    }

    #[derive(BridgedAsValue)]
    pub struct AuthGetPreKeysArgs {
        pub target: ServiceId,
        pub device_id: i32,
    }

    impl From<libsignal_net_chat::grpc::keys::test_cases::AuthGetPreKeysArgs> for AuthGetPreKeysArgs {
        fn from(value: libsignal_net_chat::grpc::keys::test_cases::AuthGetPreKeysArgs) -> Self {
            let libsignal_net_chat::grpc::keys::test_cases::AuthGetPreKeysArgs { target, device } =
                value;
            Self {
                target,
                device_id: testing_device_id(device),
            }
        }
    }

    /// The app-language test harnesses interpret a negative device ID as "all devices"; `-1` is
    /// the sole sentinel produced by this bridge.
    fn testing_device_id(device: DeviceSpecifier) -> i32 {
        match device {
            DeviceSpecifier::AllDevices => -1,
            DeviceSpecifier::Specific(id) => i32::from(u8::from(id)),
        }
    }

    #[derive(BridgedAsValue)]
    pub enum GetPreKeysOut {
        Success {
            identity_key: Vec<u8>,
            bundle_count: i32,
            unidentified_access_key_fingerprint: Option<[u8; 32]>,
            unrestricted_unidentified_access: bool,
        },
        NotFound,
        Unauthorized,
        Unexpected,
    }

    impl From<libsignal_net_chat::grpc::keys::test_cases::GetPreKeysOut> for GetPreKeysOut {
        fn from(value: libsignal_net_chat::grpc::keys::test_cases::GetPreKeysOut) -> Self {
            use libsignal_net_chat::grpc::keys::test_cases::GetPreKeysOut as Source;
            match value {
                Source::Success {
                    identity_key,
                    bundles,
                    unidentified_access_key_fingerprint,
                    unrestricted_unidentified_access,
                } => Self::Success {
                    identity_key: identity_key.serialize().into_vec(),
                    // This checks less than the Rust-level tests, which compare the contents of
                    // every bundle. We don't expose the contents of the bundles in the same way;
                    // we only bridge opaque handles to clients, so all they need to do is round-trip.
                    bundle_count: bundles
                        .len()
                        .try_into()
                        .expect("test bundle count fits in i32"),
                    unidentified_access_key_fingerprint,
                    unrestricted_unidentified_access,
                },
                Source::NotFound => Self::NotFound,
                Source::Unauthorized => Self::Unauthorized,
                Source::Unexpected => Self::Unexpected,
            }
        }
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::backups::test_cases::CopyBackupMediaOut)]
    #[bridge(arg = false)]
    pub(super) enum CopyBackupMediaOut {
        Item(BridgeCopyBackupMediaOutcome),
        InvalidDataInStream,
        CredentialRejected,
        CredentialRejectedWithoutAppropriateServerInfo,
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::backups::test_cases::DeleteBackupMediaOut)]
    #[bridge(arg = false)]
    pub(super) enum DeleteBackupMediaOut {
        Item(BridgeDeleteBackupMediaItem),
        InvalidDataInStream,
        CredentialRejected,
        CredentialRejectedWithoutAppropriateServerInfo,
    }

    // Test-only; boxing the key would just add noise.
    #[expect(clippy::large_enum_variant)]
    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(
        libsignal_net_chat::grpc::provisioning::test_cases::GetProvisioningPublicKeyOut
    )]
    #[bridge(arg = false)]
    pub(super) enum GetProvisioningPublicKeyOut {
        Success([u8; libsignal_provisioning::v2::PUBKEY_SIZE]),
        AddressNotFound,
        PublicKeyMismatch,
        Unexpected(String),
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(
        libsignal_net_chat::grpc::provisioning::test_cases::SendProvisioningMessageOut
    )]
    #[bridge(arg = false)]
    pub(super) enum SendProvisioningMessageOut {
        Success,
        AddressNotFound,
        Unexpected(String),
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::backups::test_cases::GetMessageBackupInfoOut)]
    #[bridge(arg = false)]
    pub(super) enum GetMessageBackupInfoOut {
        Success(BridgeMessageBackupInfo),
        CredentialRejected,
        MissingResponse,
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::backups::test_cases::GetMediaBackupInfoOut)]
    #[bridge(arg = false)]
    pub(super) enum GetMediaBackupInfoOut {
        Success(BridgeMediaBackupInfo),
        CredentialRejected,
        MissingResponse,
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::usernames::test_cases::LookUpUsernameLinkArgs)]
    pub(super) struct LookUpUsernameLinkArgs {
        uuid: Uuid,
        entropy: [u8; usernames::constants::USERNAME_LINK_ENTROPY_SIZE],
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::usernames::test_cases::LookUpUsernameLinkOut)]
    pub(super) enum LookUpUsernameLinkOut {
        Success(String),
        NotFound,
        LinkDataTooShort,
        MissingResponse,
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::backups::test_cases::SimpleBackupTestOut)]
    pub(super) enum SimpleBackupTestOut {
        Success,
        CredentialRejected,
        MissingResponse,
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::backups::test_cases::GetCdnCredentialsOut)]
    #[bridge(arg = false)]
    pub enum GetCdnCredentialsOut {
        Success(libsignal_net_chat::api::backups::CdnCredentials),
        CredentialRejected,
        MissingResponse,
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::backups::test_cases::GetSvrBCredentialsOut)]
    pub enum GetSvrBCredentialsOut {
        Success { username: String, password: String },
        CredentialRejected,
        MissingResponse,
    }

    #[derive(BridgedAsValue)]
    #[bridge(arg = false)]
    pub(super) struct ListMediaArgs {
        pub cursor: Option<String>,
        pub limit: i32,
    }
    impl From<libsignal_net_chat::grpc::backups::test_cases::ListMediaArgs> for ListMediaArgs {
        fn from(value: libsignal_net_chat::grpc::backups::test_cases::ListMediaArgs) -> Self {
            let libsignal_net_chat::grpc::backups::test_cases::ListMediaArgs { cursor, limit } =
                value;
            Self {
                cursor,
                limit: limit
                    .map(|x| x.try_into().expect("limit maxes out at 10_000"))
                    .unwrap_or(-1),
            }
        }
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::backups::test_cases::ListMediaOut)]
    #[bridge(arg = false)]
    pub enum ListMediaOut {
        Page(ListMediaResponse),
        MalformedMediaId,
        CredentialRejected,
        MissingResponse,
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::backups::test_cases::RedeemBackupReceiptOut)]
    #[bridge(arg = false)]
    pub enum RedeemBackupReceiptOut {
        Success,
        InvalidReceipt,
        MissingBackupId,
        MissingResponse,
    }
    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::credentials::test_cases::CheckSvrCredentialsArgs)]
    pub struct CheckSvrCredentialsArgs {
        pub number: String,
        pub passwords: BridgeVec<String>,
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::stickers::test_cases::GetStickerUploadFormsOut)]
    #[bridge(arg = false)]
    #[allow(clippy::large_enum_variant)]
    pub enum GetStickerUploadFormsOut {
        Success(GetStickerUploadFormsResponse),
        Invalid,
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::accounts::test_cases::GenerateTotpKeyOut)]
    #[bridge(arg = false)]
    pub(super) enum GenerateTotpKeyOut {
        Success(BridgePendingTotpKey),
        TooManyTotpKeys,
        TooManyMfaKeys,
    }

    #[derive(BridgedAsValue)]
    #[bridge(arg = false)]
    pub(super) struct ConfirmTotpKeyArgs {
        pub one_time_password: i32,
        pub name: String,
        pub created_at: Timestamp,
        pub svr_key: [u8; 32],
    }
    impl From<libsignal_net_chat::grpc::accounts::test_cases::ConfirmTotpKeyArgs>
        for ConfirmTotpKeyArgs
    {
        fn from(value: libsignal_net_chat::grpc::accounts::test_cases::ConfirmTotpKeyArgs) -> Self {
            let libsignal_net_chat::grpc::accounts::test_cases::ConfirmTotpKeyArgs {
                one_time_password,
                metadata,
                svr_key,
            } = value;
            let BridgeMfaMetadata { name, created_at } = metadata.into();
            Self {
                one_time_password: one_time_password
                    .try_into()
                    .expect("one-time passwords are small"),
                name,
                created_at,
                svr_key,
            }
        }
    }

    #[derive(BridgedAsValue)]
    #[bridge(arg = false)]
    pub(super) enum ConfirmTotpKeyOut {
        Success(i32),
        OneTimePasswordNotVerified,
        TooManyMfaKeys,
    }
    impl From<libsignal_net_chat::grpc::accounts::test_cases::ConfirmTotpKeyOut> for ConfirmTotpKeyOut {
        fn from(value: libsignal_net_chat::grpc::accounts::test_cases::ConfirmTotpKeyOut) -> Self {
            use libsignal_net_chat::grpc::accounts::test_cases::ConfirmTotpKeyOut as Remote;
            match value {
                Remote::Success(key_id) => {
                    Self::Success(u32::from(key_id).try_into().expect("key IDs are small"))
                }
                Remote::OneTimePasswordNotVerified => Self::OneTimePasswordNotVerified,
                Remote::TooManyMfaKeys => Self::TooManyMfaKeys,
            }
        }
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::accounts::test_cases::StartWebAuthnRegistrationOut)]
    #[bridge(arg = false)]
    pub(super) enum StartWebAuthnRegistrationOut {
        Success(BridgeWebAuthnCreateParameters),
        TooManyMfaKeys,
    }

    #[derive(BridgedAsValue)]
    #[bridge(arg = false)]
    pub(super) struct FinishWebAuthnRegistrationArgs {
        pub attestation_object: Vec<u8>,
        pub collected_client_data_json: String,
        pub name: String,
        pub created_at: Timestamp,
        pub svr_key: [u8; 32],
    }
    impl From<libsignal_net_chat::grpc::accounts::test_cases::FinishWebAuthnRegistrationArgs>
        for FinishWebAuthnRegistrationArgs
    {
        fn from(
            value: libsignal_net_chat::grpc::accounts::test_cases::FinishWebAuthnRegistrationArgs,
        ) -> Self {
            let libsignal_net_chat::grpc::accounts::test_cases::FinishWebAuthnRegistrationArgs {
                attestation_object,
                collected_client_data_json,
                metadata,
                svr_key,
            } = value;
            let BridgeMfaMetadata { name, created_at } = metadata.into();
            Self {
                attestation_object,
                collected_client_data_json,
                name,
                created_at,
                svr_key,
            }
        }
    }

    #[derive(BridgedAsValue)]
    #[bridge(arg = false)]
    pub(super) enum FinishWebAuthnRegistrationOut {
        Success(i32),
        WebAuthnRegistrationUnsuccessful,
        TooManyMfaKeys,
    }
    impl From<libsignal_net_chat::grpc::accounts::test_cases::FinishWebAuthnRegistrationOut>
        for FinishWebAuthnRegistrationOut
    {
        fn from(
            value: libsignal_net_chat::grpc::accounts::test_cases::FinishWebAuthnRegistrationOut,
        ) -> Self {
            use libsignal_net_chat::grpc::accounts::test_cases::FinishWebAuthnRegistrationOut as Remote;
            match value {
                Remote::Success(key_id) => {
                    Self::Success(u32::from(key_id).try_into().expect("key IDs are small"))
                }
                Remote::WebAuthnRegistrationUnsuccessful => Self::WebAuthnRegistrationUnsuccessful,
                Remote::TooManyMfaKeys => Self::TooManyMfaKeys,
            }
        }
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::accounts::test_cases::ListMfaKeysArgs)]
    #[bridge(arg = false)]
    pub(super) struct ListMfaKeysArgs {
        pub svr_key: [u8; 32],
    }

    #[derive(BridgedAsValue)]
    #[bridge(arg = false)]
    pub(super) enum ListMfaKeysOut {
        Success(BridgeVec<BridgeConfirmedMfaKey>),
    }
    impl From<libsignal_net_chat::grpc::accounts::test_cases::ListMfaKeysOut> for ListMfaKeysOut {
        fn from(value: libsignal_net_chat::grpc::accounts::test_cases::ListMfaKeysOut) -> Self {
            use libsignal_net_chat::grpc::accounts::test_cases::ListMfaKeysOut as Remote;
            match value {
                Remote::Success(keys) => Self::Success(
                    keys.into_iter()
                        .map(BridgeConfirmedMfaKey::from)
                        .collect::<Vec<_>>()
                        .into(),
                ),
            }
        }
    }

    #[derive(BridgedAsValue)]
    #[bridge(arg = false)]
    pub(super) struct SetMfaKeyMetadataArgs {
        pub key_id: i32,
        pub name: String,
        pub created_at: Timestamp,
        pub svr_key: [u8; 32],
    }
    impl From<libsignal_net_chat::grpc::accounts::test_cases::SetMfaKeyMetadataArgs>
        for SetMfaKeyMetadataArgs
    {
        fn from(
            value: libsignal_net_chat::grpc::accounts::test_cases::SetMfaKeyMetadataArgs,
        ) -> Self {
            let libsignal_net_chat::grpc::accounts::test_cases::SetMfaKeyMetadataArgs {
                key_id,
                metadata,
                svr_key,
            } = value;
            let BridgeMfaMetadata { name, created_at } = metadata.into();
            Self {
                key_id: u32::from(key_id).try_into().expect("key IDs are small"),
                name,
                created_at,
                svr_key,
            }
        }
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::accounts::test_cases::SetMfaKeyMetadataOut)]
    #[bridge(arg = false)]
    pub(super) enum SetMfaKeyMetadataOut {
        Success,
        KeyNotFound,
    }

    #[derive(BridgedAsValue)]
    #[bridge(arg = false)]
    pub(super) struct RemoveMfaKeyArgs {
        pub key_id: i32,
    }
    impl From<libsignal_net_chat::grpc::accounts::test_cases::RemoveMfaKeyArgs> for RemoveMfaKeyArgs {
        fn from(value: libsignal_net_chat::grpc::accounts::test_cases::RemoveMfaKeyArgs) -> Self {
            let libsignal_net_chat::grpc::accounts::test_cases::RemoveMfaKeyArgs { key_id } = value;
            Self {
                key_id: u32::from(key_id).try_into().expect("key IDs are small"),
            }
        }
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::accounts::test_cases::RemoveMfaKeyOut)]
    #[bridge(arg = false)]
    pub(super) enum RemoveMfaKeyOut {
        Success,
    }

    #[derive(BridgedAsValue)]
    #[bridge(arg = false)]
    pub(super) struct SetOneTimeEcPreKeysArgs {
        pub identity: u8,
        pub pre_keys: BridgeVec<(i32, Vec<u8>)>,
    }

    impl From<libsignal_net_chat::grpc::keys::test_cases::SetOneTimeEcPreKeysArgs>
        for SetOneTimeEcPreKeysArgs
    {
        fn from(
            value: libsignal_net_chat::grpc::keys::test_cases::SetOneTimeEcPreKeysArgs,
        ) -> Self {
            Self {
                identity: value.identity.into(),
                pre_keys: value
                    .pre_keys
                    .into_iter()
                    .map(|(id, key)| {
                        (
                            i32::try_from(u32::from(id)).expect("pre-key IDs fit in i32"),
                            key.serialize().into_vec(),
                        )
                    })
                    .collect(),
            }
        }
    }

    #[derive(BridgedAsValue)]
    struct TestingAnySignedPreKey {
        id: i32,
        key: Vec<u8>,
        sig: Vec<u8>,
    }

    #[derive(BridgedAsValue)]
    #[bridge(arg = false)]
    pub(super) struct SetOneTimeKemPreKeysArgs {
        identity: u8,
        pre_keys: BridgeVec<TestingAnySignedPreKey>,
    }

    impl From<libsignal_net_chat::grpc::keys::test_cases::SetOneTimeKemPreKeysArgs>
        for SetOneTimeKemPreKeysArgs
    {
        fn from(
            value: libsignal_net_chat::grpc::keys::test_cases::SetOneTimeKemPreKeysArgs,
        ) -> Self {
            Self {
                identity: value.identity.into(),
                pre_keys: value
                    .pre_keys
                    .into_iter()
                    .map(|(id, key, sig)| TestingAnySignedPreKey {
                        id: i32::try_from(u32::from(id)).expect("pre-key IDs fit in i32"),
                        key: key.serialize().into_vec(),
                        sig: sig.into_vec(),
                    })
                    .collect(),
            }
        }
    }

    #[derive(BridgedAsValue)]
    #[bridge(arg = false)]
    pub(super) struct SetSignedEcPreKeyArgs {
        identity: u8,
        pre_key: TestingAnySignedPreKey,
    }

    impl From<libsignal_net_chat::grpc::keys::test_cases::SetSignedEcPreKeyArgs>
        for SetSignedEcPreKeyArgs
    {
        fn from(value: libsignal_net_chat::grpc::keys::test_cases::SetSignedEcPreKeyArgs) -> Self {
            let (id, key, sig) = value.pre_key;
            Self {
                identity: value.identity.into(),
                pre_key: TestingAnySignedPreKey {
                    id: i32::try_from(u32::from(id)).expect("pre-key IDs fit in i32"),
                    key: key.serialize().into_vec(),
                    sig: sig.into_vec(),
                },
            }
        }
    }

    #[derive(BridgedAsValue)]
    #[bridge(arg = false)]
    pub(super) struct SetLastResortKemPreKeyArgs {
        identity: u8,
        pre_key: TestingAnySignedPreKey,
    }

    impl From<libsignal_net_chat::grpc::keys::test_cases::SetLastResortKemPreKeyArgs>
        for SetLastResortKemPreKeyArgs
    {
        fn from(
            value: libsignal_net_chat::grpc::keys::test_cases::SetLastResortKemPreKeyArgs,
        ) -> Self {
            let (id, key, sig) = value.pre_key;
            Self {
                identity: value.identity.into(),
                pre_key: TestingAnySignedPreKey {
                    id: i32::try_from(u32::from(id)).expect("pre-key IDs fit in i32"),
                    key: key.serialize().into_vec(),
                    sig: sig.into_vec(),
                },
            }
        }
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::accounts::test_cases::StartMfaVerificationOut)]
    #[bridge(arg = false)]
    pub enum StartMfaVerificationOut {
        Success(StartMfaVerificationResponse),
        Malformed,
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::accounts::test_cases::FinishMfaVerificationOut)]
    #[bridge(arg = false)]
    pub enum FinishMfaVerificationOut {
        Success,
        FailedToVerify,
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::profiles::test_cases::GetProfileKeyCredentialArgs)]
    #[bridge(arg = false)]
    pub struct GetProfileKeyCredentialArgs {
        profile_key_request_context:
            Serialized<::zkgroup::profiles::ProfileKeyCredentialRequestContext>,
        server_params: ServerPublicParamsSerialized,
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::api::profiles::ProfileKeyCredentialRequestError)]
    #[bridge(arg = false, swift_equatable = true)]
    pub enum ProfileKeyCredentialRequestError {
        AuthFailed,
        ProfileNotFound,
    }
    #[allow(clippy::large_enum_variant)]
    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::profiles::test_cases::GetProfileKeyCredentialOut)]
    #[bridge(arg = false)]
    pub enum GetProfileKeyCredentialOut {
        Success(Serialized<::zkgroup::profiles::ExpiringProfileKeyCredential>),
        UnexpectedError { contains: String },
        ExplicitError(ProfileKeyCredentialRequestError),
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::messages::test_cases::ReportMessageArgs)]
    pub(super) struct ReportMessageArgs {
        source: Aci,
        message_guid: Uuid,
        report_spam_token: Vec<u8>,
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::donations::test_cases::CreateDonationPermitsArgs)]
    #[bridge(arg = false)]
    pub struct CreateDonationPermitsArgs {
        request_context: ::zkgroup::donations::DonationPermitRequestContext,
        server_params: ServerPublicParamsSerialized,
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::donations::test_cases::CreateDonationPermitsOut)]
    #[bridge(arg = false)]
    pub enum CreateDonationPermitsOut {
        Success(BridgeVec<::zkgroup::donations::DonationPermit>),
        UnexpectedError { contains: String },
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::donations::test_cases::RedeemDonationReceiptArgs)]
    #[bridge(arg = false)]
    pub struct RedeemDonationReceiptArgs {
        presentation: Serialized<::zkgroup::receipts::ReceiptCredentialPresentation>,
        visibility: BadgeVisibility,
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::donations::test_cases::RedeemDonationReceiptOut)]
    #[bridge(arg = false)]
    pub enum RedeemDonationReceiptOut {
        Success,
        InvalidReceipt,
        AlreadyRedeemed,
        UnexpectedError { contains: String },
    }

    #[derive(BridgedAsValue)]
    #[bridge(arg = false)]
    pub(super) struct GetSenderCertificatesArgs {
        pub aci: Aci,
        pub device_id: libsignal_core::DeviceId,
        pub e164: Option<String>,
        pub trust_root: Vec<u8>,
        pub now: Timestamp,
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::credentials::test_cases::GetSenderCertificatesOut)]
    #[bridge(arg = false)]
    #[expect(clippy::large_enum_variant)]
    pub(super) enum GetSenderCertificatesOut {
        Success(libsignal_net_chat::grpc::credentials::SenderCertificates),
        InvalidResponse,
        PhoneNumberMismatch,
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::accounts::test_cases::GetAccountDataReportOut)]
    #[bridge(arg = false)]
    pub(super) enum GetAccountDataReportOut {
        Success(AccountDataReport),
        Malformed,
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::accounts::test_cases::GetAccountIdentityOut)]
    #[bridge(arg = false)]
    pub(super) enum GetAccountIdentityOut {
        Success(BridgeAccountIdentity),
        MissingIdentifiers,
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::accounts::test_cases::GetEntitlementsOut)]
    #[bridge(arg = false)]
    pub enum GetEntitlementsOut {
        Success(AccountEntitlements),
        Malformed,
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::accounts::test_cases::GetCapabilitiesOut)]
    #[bridge(arg = false)]
    pub enum GetCapabilitiesOut {
        Success(BridgeVec<DeviceCapability>),
        Malformed,
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::accounts::test_cases::AnswerChallengeArgs)]
    pub(super) struct AnswerChallengeArgs {
        token: String,
        answer: libsignal_net_chat::grpc::accounts::ChallengeAnswer,
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::profiles::test_cases::ExtendAvatarTtlOut)]
    #[bridge(arg = false)]
    pub enum ExtendAvatarTtlOut {
        Found(CdnUrl),
        NotFound,
        InvalidCredentials,
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::profiles::SetProfileError)]
    #[bridge(arg = false)]
    pub enum SetProfileError {
        InvalidProfile(
            libsignal_bridge_types::net::chat::remote_derives::ProfileValidationErrorInternal,
        ),
        ExpectedDataWriteConflict,
        ExpectedVersionWriteConflict {
            current_profile_version: Option<ProfileKeyVersion>,
        },
        PaymentsForbiddenInRegion,
        IndeterminatePhoneNumberSharingDisallowedOnOutgoingProfiles,
    }
    #[derive(BridgedAsValue)]
    #[bridge(arg = false)]
    pub struct SetProfileArgs {
        pub rng_seed: i64,
        pub aci: Aci,
        pub profile_key: ProfileKey,
        pub profile: libsignal_bridge_types::net::chat::remote_derives::Profile,
        pub expected_current_data_hash: Option<ProfileDataHash>,
        pub expected_current_profile_key_version: Option<ProfileKeyVersion>,
        pub avatar_cdn_config_valid_urls: BridgeVec<String>,
    }
    impl From<libsignal_net_chat::grpc::profiles::test_cases::SetProfileArgs> for SetProfileArgs {
        fn from(
            libsignal_net_chat::grpc::profiles::test_cases::SetProfileArgs {
                rng_seed,
                aci,
                profile_key,
                profile,
                expected_current_data_hash,
                expected_current_profile_key_version,
                avatar_cdn_config,
            }: libsignal_net_chat::grpc::profiles::test_cases::SetProfileArgs,
        ) -> Self {
            Self {
                rng_seed,
                aci,
                profile_key,
                profile: profile.into(),
                expected_current_data_hash,
                expected_current_profile_key_version,
                avatar_cdn_config_valid_urls: avatar_cdn_config
                    .valid_url_prefixes()
                    .to_vec()
                    .into(),
            }
        }
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::profiles::test_cases::SetProfileOut)]
    #[bridge(arg = false)]
    pub enum SetProfileOut {
        Success(ProfileDataHash),
        Failure(SetProfileError),
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::profiles::test_cases::UnauthGetProfileArgs)]
    #[bridge(arg = false)]
    pub struct UnauthGetProfileArgs {
        pub inner: GetProfileArgs,
        pub auth: UnauthProfileAuthorization,
    }

    #[derive(BridgedAsValue)]
    #[bridge(arg = false)]
    #[allow(clippy::large_enum_variant)] // This is just for testing
    pub enum UnauthGetProfileOut {
        Success(Option<libsignal_bridge_types::net::chat::remote_derives::FetchedProfile>),
        Failure(UnauthGetProfileError),
    }
    impl From<libsignal_net_chat::grpc::profiles::test_cases::UnauthGetProfileOut>
        for UnauthGetProfileOut
    {
        fn from(
            value: libsignal_net_chat::grpc::profiles::test_cases::UnauthGetProfileOut,
        ) -> Self {
            match value {
                profile_test_cases::UnauthGetProfileOut::Success(fetched_profile) => {
                    Self::Success(fetched_profile.map(Into::into))
                }
                profile_test_cases::UnauthGetProfileOut::Failure(unauth_get_profile_error) => {
                    Self::Failure(unauth_get_profile_error.into())
                }
            }
        }
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[structural_from(libsignal_net_chat::grpc::profiles::UnauthGetProfileError)]
    pub enum UnauthGetProfileError {
        ProfileNotFound,
        ProfileDecodeError { log_safe: String },
        FailedUnidentifiedAuthorization,
    }

    #[derive(BridgedAsValue, StructuralFrom)]
    #[bridge(arg = false)]
    #[structural_from(libsignal_net_chat::grpc::keys::test_cases::CheckIdentityKeysOut)]
    pub enum CheckIdentityKeysOut {
        Item(BridgeCheckIdentityKeysItem),
        InvalidDataInStream,
    }
}

#[bridge_fn(nice = true)]
fn TESTING_SetCapabilitiesTests() -> GrpcTestCases<remote_derives::SetCapabilitiesArgs, ()> {
    libsignal_net_chat::grpc::devices::test_cases::set_capabilities_test_cases().into()
}

#[bridge_fn(nice = true)]
fn TESTING_SetDeviceNameTests()
-> GrpcTestCases<remote_derives::SetDeviceNameArgs, remote_derives::SetDeviceNameOut> {
    libsignal_net_chat::grpc::devices::test_cases::set_device_name_test_cases().into()
}

#[bridge_fn(nice = true)]
fn TESTING_ChangeDevicePasswordTests() -> GrpcTestCases<String, ()> {
    libsignal_net_chat::grpc::devices::test_cases::change_device_password_test_cases().into()
}

#[bridge_fn(nice = true)]
fn TESTING_RemoveDeviceTests()
-> GrpcTestCases<remote_derives::RemoveDeviceArgs, remote_derives::RemoveDeviceOut> {
    libsignal_net_chat::grpc::devices::test_cases::remove_device_test_cases().into()
}

#[bridge_fn(nice = true)]
fn TESTING_ReserveUsernameHashTests()
-> GrpcTestCases<remote_derives::ReserveUsernameHashArgs, remote_derives::ReserveUsernameHashOut> {
    libsignal_net_chat::grpc::usernames::test_cases::reserve_username_hash_test_cases().into()
}
#[bridge_fn(nice = true)]
fn TESTING_ConfirmUsernameTests()
-> GrpcTestCases<remote_derives::ConfirmUsernameArgs, remote_derives::ConfirmUsernameOut> {
    libsignal_net_chat::grpc::usernames::test_cases::confirm_username_test_cases().into()
}
#[bridge_fn(nice = true)]
fn TESTING_SetUsernameLinkTests()
-> GrpcTestCases<remote_derives::SetUsernameLinkArgs, remote_derives::SetUsernameLinkOut> {
    libsignal_net_chat::grpc::usernames::test_cases::set_username_link_test_cases().into()
}
#[bridge_fn(nice = true)]
fn TESTING_DeleteUsernameHashTests() -> GrpcTestCases<(), ()> {
    libsignal_net_chat::grpc::usernames::test_cases::delete_username_hash_test_cases().into()
}
#[bridge_fn(nice = true)]
fn TESTING_DeleteUsernameLinkTests() -> GrpcTestCases<(), ()> {
    libsignal_net_chat::grpc::usernames::test_cases::delete_username_link_test_cases().into()
}
#[bridge_fn(nice = true)]
fn TESTING_GetDevicesTests() -> GrpcTestCases<(), remote_derives::GetDevicesOut> {
    libsignal_net_chat::grpc::devices::test_cases::get_devices_test_cases().into()
}
#[bridge_fn(nice = true)]
fn TESTING_UnauthGetPreKeysTests()
-> GrpcTestCases<remote_derives::UnauthGetPreKeysArgs, remote_derives::GetPreKeysOut> {
    libsignal_net_chat::grpc::keys::test_cases::unauth_get_pre_keys_test_cases().into()
}
#[bridge_fn(nice = true)]
fn TESTING_AuthGetPreKeysTests()
-> GrpcTestCases<remote_derives::AuthGetPreKeysArgs, remote_derives::GetPreKeysOut> {
    libsignal_net_chat::grpc::keys::test_cases::auth_get_pre_keys_test_cases().into()
}
// setPushToken is only bridged where each token kind is used: APNs for Swift
// and FCM for Java. (Desktop never sets a push token.)
#[bridge_fn(nice = true, jni = false, node = false)]
fn TESTING_SetPushTokenApnsTests() -> GrpcTestCases<String, ()> {
    libsignal_net_chat::grpc::devices::test_cases::set_push_token_apns_test_cases().into()
}
#[bridge_fn(nice = true, ffi = false, node = false)]
fn TESTING_SetPushTokenFcmTests() -> GrpcTestCases<String, ()> {
    libsignal_net_chat::grpc::devices::test_cases::set_push_token_fcm_test_cases().into()
}
#[bridge_fn(nice = true)]
fn TESTING_ClearPushTokenTests() -> GrpcTestCases<(), ()> {
    libsignal_net_chat::grpc::devices::test_cases::clear_push_token_test_cases().into()
}
#[bridge_fn(nice = true)]
fn TESTING_GetAccountDataReportTests() -> GrpcTestCases<(), remote_derives::GetAccountDataReportOut>
{
    libsignal_net_chat::grpc::accounts::test_cases::get_account_data_report_test_cases().into()
}
#[bridge_fn(nice = true)]
fn TESTING_GetAccountIdentityTests() -> GrpcTestCases<(), remote_derives::GetAccountIdentityOut> {
    libsignal_net_chat::grpc::accounts::test_cases::get_account_identity_test_cases().into()
}
#[bridge_fn(nice = true)]
fn TESTING_DeleteAccountTests() -> GrpcTestCases<(), ()> {
    libsignal_net_chat::grpc::accounts::test_cases::delete_account_test_cases().into()
}
#[bridge_fn(nice = true)]
fn TESTING_SetRegistrationLockTests() -> GrpcTestCases<[u8; 32], ()> {
    libsignal_net_chat::grpc::accounts::test_cases::set_registration_lock_test_cases().into()
}
#[bridge_fn(nice = true)]
fn TESTING_ClearRegistrationLockTests() -> GrpcTestCases<(), ()> {
    libsignal_net_chat::grpc::accounts::test_cases::clear_registration_lock_test_cases().into()
}
#[bridge_fn(nice = true)]
fn TESTING_SetRegistrationRecoveryPasswordTests() -> GrpcTestCases<[u8; 32], ()> {
    libsignal_net_chat::grpc::accounts::test_cases::set_registration_recovery_password_test_cases()
        .into()
}
#[bridge_fn(nice = true)]
fn TESTING_SetDiscoverableByPhoneNumberTests() -> GrpcTestCases<bool, ()> {
    libsignal_net_chat::grpc::accounts::test_cases::set_discoverable_by_phone_number_test_cases()
        .into()
}
#[bridge_fn(nice = true)]
fn TESTING_GenerateTotpKeyTests() -> GrpcTestCases<(), remote_derives::GenerateTotpKeyOut> {
    libsignal_net_chat::grpc::accounts::test_cases::generate_totp_key_test_cases().into()
}
#[bridge_fn(nice = true)]
fn TESTING_ConfirmTotpKeyTests()
-> GrpcTestCases<remote_derives::ConfirmTotpKeyArgs, remote_derives::ConfirmTotpKeyOut> {
    libsignal_net_chat::grpc::accounts::test_cases::confirm_totp_key_test_cases().into()
}
#[bridge_fn(nice = true)]
fn TESTING_StartWebAuthnRegistrationTests()
-> GrpcTestCases<(), remote_derives::StartWebAuthnRegistrationOut> {
    libsignal_net_chat::grpc::accounts::test_cases::start_web_authn_registration_test_cases().into()
}
#[bridge_fn(nice = true)]
fn TESTING_FinishWebAuthnRegistrationTests() -> GrpcTestCases<
    remote_derives::FinishWebAuthnRegistrationArgs,
    remote_derives::FinishWebAuthnRegistrationOut,
> {
    libsignal_net_chat::grpc::accounts::test_cases::finish_web_authn_registration_test_cases()
        .into()
}
#[bridge_fn(nice = true)]
fn TESTING_ListMfaKeysTests()
-> GrpcTestCases<remote_derives::ListMfaKeysArgs, remote_derives::ListMfaKeysOut> {
    libsignal_net_chat::grpc::accounts::test_cases::list_mfa_keys_test_cases().into()
}
#[bridge_fn(nice = true)]
fn TESTING_SetMfaKeyMetadataTests()
-> GrpcTestCases<remote_derives::SetMfaKeyMetadataArgs, remote_derives::SetMfaKeyMetadataOut> {
    libsignal_net_chat::grpc::accounts::test_cases::set_mfa_key_metadata_test_cases().into()
}
#[bridge_fn(nice = true)]
fn TESTING_RemoveMfaKeyTests()
-> GrpcTestCases<remote_derives::RemoveMfaKeyArgs, remote_derives::RemoveMfaKeyOut> {
    libsignal_net_chat::grpc::accounts::test_cases::remove_mfa_key_test_cases().into()
}

#[bridge_fn(nice = true)]
fn TESTING_GetMessageBackupInfoTests() -> GrpcTestCases<(), remote_derives::GetMessageBackupInfoOut>
{
    libsignal_net_chat::grpc::backups::test_cases::get_message_backup_info_test_cases().into()
}

#[bridge_fn(nice = true)]
fn TESTING_GetMediaBackupInfoTests() -> GrpcTestCases<(), remote_derives::GetMediaBackupInfoOut> {
    libsignal_net_chat::grpc::backups::test_cases::get_media_backup_info_test_cases().into()
}

#[bridge_fn(nice = true)]
fn TESTING_CopyBackupMediaTests() -> GrpcTestCases<
    BridgeVec<BridgeCopyBackupMediaItem>,
    BridgeVec<remote_derives::CopyBackupMediaOut>,
> {
    GrpcTestCases::from_generalized_test_cases(
        libsignal_net_chat::grpc::backups::test_cases::copy_media_test_cases()
            .into_iter()
            .map(|case| case.map_request_grpc(|req| prost::Message::encode_to_vec(&req))),
    )
}

#[bridge_fn(nice = true)]
fn TESTING_DeleteBackupMediaTests() -> GrpcTestCases<
    BridgeVec<BridgeDeleteBackupMediaItem>,
    BridgeVec<remote_derives::DeleteBackupMediaOut>,
> {
    GrpcTestCases::from_generalized_test_cases(
        libsignal_net_chat::grpc::backups::test_cases::delete_media_test_cases()
            .into_iter()
            .map(|case| case.map_request_grpc(|req| prost::Message::encode_to_vec(&req))),
    )
}

#[bridge_fn(nice = true)]
fn TESTING_GetProvisioningPublicKeyTests() -> GrpcTestCases<
    (
        [u8; libsignal_net_chat::grpc::provisioning::PROVISIONING_ADDRESS_LEN],
        [u8; 32],
    ),
    remote_derives::GetProvisioningPublicKeyOut,
> {
    libsignal_net_chat::grpc::provisioning::test_cases::get_provisioning_public_key_test_cases()
        .into()
}

#[bridge_fn(nice = true)]
fn TESTING_SendProvisioningMessageTests() -> GrpcTestCases<
    (
        [u8; libsignal_net_chat::grpc::provisioning::PROVISIONING_ADDRESS_LEN],
        Vec<u8>,
    ),
    remote_derives::SendProvisioningMessageOut,
> {
    libsignal_net_chat::grpc::provisioning::test_cases::send_provisioning_message_test_cases()
        .into()
}

#[bridge_fn(nice = true)]
fn TESTING_LookUpUsernameLinkTests()
-> GrpcTestCases<remote_derives::LookUpUsernameLinkArgs, remote_derives::LookUpUsernameLinkOut> {
    libsignal_net_chat::grpc::usernames::test_cases::look_up_username_link_test_cases().into()
}

#[bridge_fn(nice = true)]
fn TESTING_BackupSetPublicKeyTests() -> GrpcTestCases<(), remote_derives::SimpleBackupTestOut> {
    libsignal_net_chat::grpc::backups::test_cases::set_public_key_test_cases().into()
}
#[bridge_fn(nice = true)]
fn TESTING_BackupRefreshTests() -> GrpcTestCases<(), remote_derives::SimpleBackupTestOut> {
    libsignal_net_chat::grpc::backups::test_cases::refresh_test_cases().into()
}
#[bridge_fn(nice = true)]
fn TESTING_BackupDeleteAllTests() -> GrpcTestCases<(), remote_derives::SimpleBackupTestOut> {
    libsignal_net_chat::grpc::backups::test_cases::delete_all_test_cases().into()
}

#[bridge_fn(nice = true)]
fn TESTING_GetBackupCdnCredentialsTests() -> GrpcTestCases<i32, remote_derives::GetCdnCredentialsOut>
{
    libsignal_net_chat::grpc::backups::test_cases::get_cdn_credentials_test_cases().into()
}

#[bridge_fn(nice = true)]
fn TESTING_GetBackupSvrBCredentialsTests()
-> GrpcTestCases<(), remote_derives::GetSvrBCredentialsOut> {
    libsignal_net_chat::grpc::backups::test_cases::get_svrb_credentials_test_cases().into()
}

#[bridge_fn(nice = true)]
fn TESTING_BackupListMediaTests()
-> GrpcTestCases<remote_derives::ListMediaArgs, remote_derives::ListMediaOut> {
    libsignal_net_chat::grpc::backups::test_cases::list_media_test_cases().into()
}
#[bridge_fn(nice = true)]
fn TESTING_SubmitCallQualitySurveyTests() -> GrpcTestCases<CallQualitySurveyInternal, ()> {
    libsignal_net_chat::grpc::call_quality::test_cases::submit_call_quality_survey_test_cases()
        .into()
}

#[bridge_fn(nice = true)]
fn TESTING_RedeemBackupReceiptTests()
-> GrpcTestCases<Vec<u8>, remote_derives::RedeemBackupReceiptOut> {
    GrpcTestCases::from_iter(
        libsignal_net_chat::grpc::backups::test_cases::redeem_receipt_test_cases()
            .into_iter()
            .map(|next| next.map_request(|presentation| ::zkgroup::serialize(&presentation))),
    )
}

#[bridge_fn(nice = true)]
fn TESTING_GetCurrencyConversionsTests() -> GrpcTestCases<(), CurrencyConversionsInternal> {
    libsignal_net_chat::grpc::payments::test_cases::get_currency_conversions_test_cases().into()
}

#[bridge_fn(nice = true)]
fn TESTING_GetSenderCertificatesTests() -> GrpcTestCases<
    remote_derives::GetSenderCertificatesArgs,
    remote_derives::GetSenderCertificatesOut,
> {
    use libsignal_net_chat::grpc::credentials::test_cases::*;

    GrpcTestCases::from_iter(
        get_sender_certificates_test_cases()
            .into_iter()
            .map(|next| {
                next.map_request(
                    |GetSenderCertificatesArgs {
                         aci,
                         device_id,
                         e164,
                         trust_root,
                         now,
                     }| remote_derives::GetSenderCertificatesArgs {
                        aci,
                        device_id,
                        e164,
                        trust_root: trust_root.serialize().into_vec(),
                        now,
                    },
                )
            }),
    )
}

#[bridge_fn(nice = true)]
fn TESTING_CheckSvrCredentialsTests()
-> GrpcTestCases<remote_derives::CheckSvrCredentialsArgs, BridgeVec<(String, AuthCheckResult)>> {
    use libsignal_net_chat::grpc::GrpcTestCase;

    libsignal_net_chat::grpc::credentials::test_cases::check_svr_credentials_test_cases()
        .into_iter()
        .map(
            |GrpcTestCase {
                 name,
                 method,
                 request,
                 request_grpc,
                 response_grpc,
                 response,
             }| GrpcTestCase {
                name,
                method,
                request,
                request_grpc,
                response_grpc,
                response: BridgeVec(response.into_iter().collect()),
            },
        )
        .collect_vec()
        .into()
}

#[bridge_fn(nice = true)]
fn TESTING_GetPreKeyCountTests() -> GrpcTestCases<(), BridgePreKeyCounts> {
    libsignal_net_chat::grpc::keys::test_cases::get_pre_key_count_test_cases().into()
}

#[bridge_fn(nice = true)]
fn TESTING_CreateLoginReceiptCredentialTests() -> GrpcTestCases<
    remote_derives::CreateLoginReceiptCredentialArgs,
    remote_derives::CreateLoginReceiptCredentialOut,
> {
    libsignal_net_chat::grpc::login_purchase::test_cases::create_login_receipt_credential_test_cases().into()
}

#[bridge_fn(nice = true)]
fn TESTING_GetStickerUploadFormTests()
-> GrpcTestCases<i32, remote_derives::GetStickerUploadFormsOut> {
    GrpcTestCases::from_iter(
        libsignal_net_chat::grpc::stickers::test_cases::get_sticker_upload_form_test_cases()
            .into_iter()
            .map(|next| next.map_request(|count| i32::try_from(count).expect("count fits in i32"))),
    )
}

#[bridge_fn(nice = true)]
fn TESTING_SetOneTimeEcPreKeysTests() -> GrpcTestCases<remote_derives::SetOneTimeEcPreKeysArgs, ()>
{
    libsignal_net_chat::grpc::keys::test_cases::set_one_time_ec_pre_keys_test_cases().into()
}

#[bridge_fn(nice = true)]
fn TESTING_SetOneTimeKemPreKeysTests() -> GrpcTestCases<remote_derives::SetOneTimeKemPreKeysArgs, ()>
{
    libsignal_net_chat::grpc::keys::test_cases::set_one_time_kem_pre_keys_test_cases().into()
}

#[bridge_fn(nice = true)]
fn TESTING_SetSignedEcPreKeyTests() -> GrpcTestCases<remote_derives::SetSignedEcPreKeyArgs, ()> {
    libsignal_net_chat::grpc::keys::test_cases::set_signed_ec_pre_key_test_cases().into()
}

#[bridge_fn(nice = true)]
fn TESTING_SetLastResortKemPreKeyTests()
-> GrpcTestCases<remote_derives::SetLastResortKemPreKeyArgs, ()> {
    libsignal_net_chat::grpc::keys::test_cases::set_last_resort_kem_pre_key_test_cases().into()
}

#[bridge_fn(nice = true)]
fn TESTING_StartMfaVerificationTests() -> GrpcTestCases<(), remote_derives::StartMfaVerificationOut>
{
    libsignal_net_chat::grpc::accounts::test_cases::start_mfa_verification_test_cases().into()
}

#[bridge_fn(nice = true)]
fn TESTING_FinishMfaVerificationTests()
-> GrpcTestCases<BridgeMfaVerificationCredential, remote_derives::FinishMfaVerificationOut> {
    libsignal_net_chat::grpc::accounts::test_cases::finish_mfa_verification_test_cases().into()
}

#[bridge_fn(nice = true)]
fn TESTING_GetProfileKeyCredentialTests() -> GrpcTestCases<
    remote_derives::GetProfileKeyCredentialArgs,
    remote_derives::GetProfileKeyCredentialOut,
> {
    libsignal_net_chat::grpc::profiles::test_cases::get_profile_key_credential_test_cases().into()
}

#[bridge_fn(nice = true)]
fn TESTING_ReportMessageTests() -> GrpcTestCases<remote_derives::ReportMessageArgs, ()> {
    libsignal_net_chat::grpc::messages::test_cases::report_message_test_cases().into()
}

#[bridge_fn(nice = true)]
fn TESTING_GetSubscriptionReceiptCredentialTests() -> GrpcTestCases<
    remote_derives::GetSubscriptionReceiptCredentialArgs,
    remote_derives::GetSubscriptionReceiptCredentialOut,
> {
    libsignal_net_chat::grpc::subscriptions::test_cases::get_receipt_credential_test_cases().into()
}

#[bridge_fn(nice = true)]
fn TESTING_GetBadgesTests() -> GrpcTestCases<
    Option<Vec<u8>>,
    Option<libsignal_bridge_types::net::chat::remote_derives::TaggedBadges>,
> {
    libsignal_net_chat::grpc::remote_configuration::test_cases::get_badges_test_cases()
        .into_iter()
        .map(|tc| tc.map_response(|x| x.map(Into::into)))
        .collect_vec()
        .into()
}

#[bridge_fn(nice = true)]
fn TESTING_CreateDonationPermitsTests() -> GrpcTestCases<
    remote_derives::CreateDonationPermitsArgs,
    remote_derives::CreateDonationPermitsOut,
> {
    libsignal_net_chat::grpc::donations::test_cases::create_donation_permits_test_cases().into()
}

#[bridge_fn(nice = true)]
fn TESTING_RedeemDonationReceiptTests() -> GrpcTestCases<
    remote_derives::RedeemDonationReceiptArgs,
    remote_derives::RedeemDonationReceiptOut,
> {
    libsignal_net_chat::grpc::donations::test_cases::redeem_donation_receipt_test_cases().into()
}

#[bridge_fn(nice = true)]
fn TESTING_GetEntitlementsTests() -> GrpcTestCases<(), remote_derives::GetEntitlementsOut> {
    libsignal_net_chat::grpc::accounts::test_cases::get_entitlements_test_cases().into()
}

#[bridge_fn(nice = true)]
fn TESTING_GetCapabilitiesTests() -> GrpcTestCases<(), remote_derives::GetCapabilitiesOut> {
    libsignal_net_chat::grpc::accounts::test_cases::get_capabilities_test_cases().into()
}

#[bridge_fn(nice = true)]
fn TESTING_AnswerChallengeTests() -> GrpcTestCases<remote_derives::AnswerChallengeArgs, bool> {
    libsignal_net_chat::grpc::accounts::test_cases::answer_challenge_test_cases().into()
}

#[bridge_fn(nice = true)]
fn TESTING_SetZkCredentialKeyTests()
-> GrpcTestCases<(), Option<(ZkCredentialKeyPair, ZkCredentialKeyRotationId)>> {
    libsignal_net_chat::grpc::accounts::test_cases::set_zk_credential_key_test_cases().into()
}
#[bridge_fn(nice = true)]
fn TESTING_ExtendAvatarTtlTests()
-> GrpcTestCases<AvatarUploadCredentialPresentation, remote_derives::ExtendAvatarTtlOut> {
    libsignal_net_chat::grpc::profiles::test_cases::extend_avatar_ttl_test_cases().into()
}
#[bridge_fn(nice = true)]
fn TESTING_DeleteAvatarTests() -> GrpcTestCases<
    libsignal_net_chat::grpc::profiles::test_cases::DeleteAvatarArgs,
    libsignal_net_chat::grpc::profiles::test_cases::DeleteAvatarOut,
> {
    libsignal_net_chat::grpc::profiles::test_cases::delete_avatar_test_cases().into()
}
#[bridge_fn(nice = true)]
fn TESTING_GetAvatarUploadFormTests()
-> GrpcTestCases<remote_derives::GetAvatarUploadFormArgs, remote_derives::GetAvatarUploadFormOut> {
    libsignal_net_chat::grpc::profiles::test_cases::get_avatar_upload_form_test_cases().into()
}
#[bridge_fn(nice = true)]
fn TESTING_GetAvatarUploadFormLegacyTests()
-> GrpcTestCases<remote_derives::GetAvatarUploadFormLegacyArgs, S3UploadForm> {
    libsignal_net_chat::grpc::profiles::test_cases::get_avatar_upload_form_legacy_test_cases()
        .into()
}
#[bridge_fn(nice = true)]
fn TESTING_GetAvatarCredentialTests()
-> GrpcTestCases<remote_derives::GetAvatarCredentialArgs, Option<AvatarUploadCredential>> {
    libsignal_net_chat::grpc::profiles::test_cases::get_avatar_credential_test_cases().into()
}
#[bridge_fn(nice = true)]
fn TESTING_SetProfileTests()
-> GrpcTestCases<remote_derives::SetProfileArgs, remote_derives::SetProfileOut> {
    libsignal_net_chat::grpc::profiles::test_cases::set_profile_test_cases().into()
}
#[bridge_fn(nice = true)]
fn TESTING_SetProfileValidationTests()
-> GrpcTestCases<remote_derives::SetProfileArgs, remote_derives::SetProfileOut> {
    libsignal_net_chat::grpc::profiles::test_cases::set_profile_validation_test_cases().into()
}

#[bridge_fn(nice = true)]
fn TESTING_ProfileFieldMaxLengths() -> BridgeVec<(ProfileFieldWithMaxLength, i32)> {
    BridgeVec(
        ProfileFieldWithMaxLength::VARIANTS
            .iter()
            .copied()
            .map(|field| {
                (
                    field,
                    i32::try_from(field.max_length()).expect("fits in i32"),
                )
            })
            .collect(),
    )
}
#[bridge_fn(nice = true)]
fn TESTING_GetProfileTests()
-> GrpcTestCases<remote_derives::GetProfileArgs, remote_derives::GetProfileOut> {
    libsignal_net_chat::grpc::profiles::test_cases::get_profile_test_cases().into()
}

#[bridge_fn(nice = true)]
fn TESTING_UnauthGetProfileTests()
-> GrpcTestCases<remote_derives::UnauthGetProfileArgs, remote_derives::UnauthGetProfileOut> {
    libsignal_net_chat::grpc::profiles::test_cases::get_profile_unauth_test_cases().into()
}

#[bridge_fn(nice = true)]
fn TESTING_GetProductConfigurationTests() -> GrpcTestCases<(), PurchaseProductConfiguration> {
    libsignal_net_chat::grpc::subscriptions::test_cases::get_product_configuration_test_cases()
        .into()
}

#[bridge_fn(nice = true)]
fn TESTING_UnauthGetCapabilitiesTests() -> GrpcTestCases<
    remote_derives::UnauthGetCapabilitiesArgs,
    remote_derives::UnauthGetCapabilitiesOut,
> {
    libsignal_net_chat::grpc::profiles::test_cases::get_capabilities_test_cases().into()
}

#[bridge_fn(nice = true)]
fn TESTING_CheckIdentityKeysTests() -> GrpcTestCases<
    BridgeVec<BridgeCheckIdentityKeysInput>,
    BridgeVec<remote_derives::CheckIdentityKeysOut>,
> {
    GrpcTestCases::from_generalized_test_cases(
        libsignal_net_chat::grpc::keys::test_cases::check_identity_keys_test_cases()
            .into_iter()
            .map(|case| {
                case.map_request_grpc(|reqs| {
                    reqs.into_iter()
                        .flat_map(|next| {
                            let next_encoded = prost::Message::encode_to_vec(&next);
                            [
                                TESTING_FakeChatRemoteEnd_GrpcFrameForMessageLength(
                                    next_encoded
                                        .len()
                                        .try_into()
                                        .expect("messages are never longer than u32"),
                                ),
                                next_encoded,
                            ]
                        })
                        .concat()
                })
            }),
    )
}

#[bridge_fn(nice = true)]
fn TESTING_CreateStripeBoostTests()
-> GrpcTestCases<remote_derives::CreateStripeBoostArgs, remote_derives::CreateStripeBoostOut> {
    libsignal_net_chat::grpc::one_time_donations::test_cases::create_stripe_boost_test_cases()
        .into()
}
