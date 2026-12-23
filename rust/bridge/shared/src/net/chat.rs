//
// Copyright 2024 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

use std::borrow::Cow;
use std::convert::Infallible;
use std::time::Duration;

use ::zkgroup::ServerPublicParams;
use ::zkgroup::avatars::{AvatarUploadCredential, AvatarUploadCredentialPresentation};
use ::zkgroup::generic_server_params::GenericServerPublicParams;
use ::zkgroup::groups::GroupSendFullToken;
use ::zkgroup::profiles::{ProfileKey, ProfileKeyVersion};
use ::zkgroup::receipts::{ReceiptCredential, ReceiptCredentialRequestContext};
use ::zkgroup::zk_credential_key::ZkCredentialKeyPair;
use futures_util::TryStreamExt;
use http::uri::InvalidUri;
use http::{HeaderName, HeaderValue, StatusCode};
use itertools::Itertools as _;
use libsignal_account_keys::{MfaMetadata, SvrKey};
use libsignal_bridge_macros::{bridge_fn, bridge_io};
use libsignal_bridge_types::crypto::RandomNumberGenerator;
use libsignal_bridge_types::net::chat::remote_derives::{
    AccountEntitlements, BridgeMfaVerificationCredential, CallQualitySurveyInternal,
    CurrencyConversionsInternal, GetStickerUploadFormsResponse, ListMediaResponse,
    PurchaseProductConfiguration, StartMfaVerificationResponse,
};
use libsignal_bridge_types::net::chat::*;
use libsignal_bridge_types::net::{ConnectionManager, TokioAsyncContext};
use libsignal_bridge_types::protocol::StrictPreKeyId;
use libsignal_bridge_types::provisioning::{
    BridgeDecryptedProvisionEnvelope, ProvisioningPublicKeyV2,
};
use libsignal_bridge_types::support::AsType;
use libsignal_core::curve::{PrivateKey, PublicKey};
use libsignal_core::{Aci, DeviceId, ServiceId, ServiceIdKind};
use libsignal_net::chat::{self, ConnectError, LanguageList, Response as ChatResponse, SendError};
use libsignal_net_chat::api;
use libsignal_net_chat::api::backups::{
    BackupAuth, BackupAuthCredentialRejected, CdnCredentials, GetUploadFormFailure,
};
use libsignal_net_chat::api::messages::{
    AuthenticatedChatApi, MultiRecipientMessageResponse, MultiRecipientSendAuthorization,
    MultiRecipientSendFailure, SealedSendFailure, SingleOutboundSealedSenderMessage,
    SingleOutboundUnsealedMessage, UnauthenticatedChatApi as _, UnsealedSendFailure,
    UploadTooLarge, UserBasedSendAuthorization,
};
use libsignal_net_chat::api::profiles::{
    ProfileKeyCredentialRequestError, UnauthenticatedAccountExistenceApi,
};
use libsignal_net_chat::api::purchase::PaymentProvider;
use libsignal_net_chat::api::usernames::UnauthenticatedChatApi as _;
use libsignal_net_chat::api::{RequestError, S3UploadForm, UploadForm, UserBasedAuthorization};
use libsignal_net_chat::grpc::accounts::{
    AccountDataReport, ChallengeAnswer, ConfirmTotpKeyError, FinishWebAuthnRegistrationError,
    GenerateTotpKeyError, MAX_MFA_KEY_ID, MfaKeyId, MfaKeyNotFound, MfaVerificationFailed,
    StartWebAuthnRegistrationError, ZkCredentialKeyRotationId,
};
use libsignal_net_chat::grpc::backups::RedeemBackupReceiptFailure;
use libsignal_net_chat::grpc::credentials::{
    AuthCheckResult, PhoneNumberMismatch, SenderCertificates,
};
use libsignal_net_chat::grpc::devices::{
    DeviceCapability, DeviceIdNotFoundInAccount, LinkedDevice,
};
use libsignal_net_chat::grpc::donations::{BadgeVisibility, RedeemDonationReceiptFailure};
use libsignal_net_chat::grpc::keys::{
    DeviceSpecifier, GetPreKeysFailure, PreKeysNotFound, PreKeysResponse, PublicEcPreKey,
    PublicKemPreKey, PublicSignedEcPreKey,
};
use libsignal_net_chat::grpc::one_time_donations::{OneTimeBoostLevel, StripePaymentMethod};
use libsignal_net_chat::grpc::profiles::{
    AvatarCdnUrlValidationConfig, CdnUrl, ProfileDataHash, ProfileEtag,
};
use libsignal_net_chat::grpc::provisioning::{
    GetProvisioningPublicKeyError, PROVISIONING_ADDRESS_LEN, ProvisioningQrCodeContents,
    ProvisioningSessionExpired, ReceiveProvisionMessageError, SendProvisioningMessageError,
};
use libsignal_net_chat::grpc::usernames::{ConfirmUsernameError, UsernameNotAvailable};
use libsignal_net_chat::grpc::{login_purchase, subscriptions};
use libsignal_net_chat::stream_util::{BulkPolledStreamChunk, BulkPolledStreamTerminationReason};
use libsignal_net_chat::ws::OverWs;
use libsignal_protocol::{
    CiphertextMessage, KyberPreKeyId, PreKeyId, SignedPreKeyId, Timestamp, kem,
};
use rand::TryRngCore as _;
use uuid::Uuid;

use crate::support::*;
use crate::*;

bridge_handle_fns!(HttpRequest, clone = false);
bridge_handle_fns!(UnauthenticatedChatConnection, clone = false);
bridge_handle_fns!(AuthenticatedChatConnection, clone = false);
bridge_handle_fns!(ProvisioningChatConnection, clone = false);
bridge_handle_fns!(CopyBackupMediaStream, clone = false);
bridge_handle_fns!(DeleteBackupMediaStream, clone = false);
bridge_handle_fns!(CheckIdentityKeysStream, clone = false);
bridge_handle_fns!(ProvisioningSession, clone = false);
bridge_handle_fns!(AvatarCdnUrlValidationConfig, clone = false);

#[bridge_fn(ffi = false)]
fn HttpRequest_new(
    method: AsType<HttpMethod, String>,
    path: String,
    body_as_slice: Option<&[u8]>,
) -> Result<HttpRequest, InvalidUri> {
    HttpRequest::new(method.into_inner(), path, body_as_slice)
}

#[bridge_fn(jni = false, node = false)]
fn HttpRequest_new_with_body(
    method: AsType<HttpMethod, String>,
    path: String,
    body_as_slice: &[u8],
) -> Result<HttpRequest, InvalidUri> {
    HttpRequest::new(method.into_inner(), path, Some(body_as_slice))
}

#[bridge_fn(jni = false, node = false)]
fn HttpRequest_new_without_body(
    method: AsType<HttpMethod, String>,
    path: String,
) -> Result<HttpRequest, InvalidUri> {
    HttpRequest::new(method.into_inner(), path, None)
}

#[bridge_fn]
fn HttpRequest_add_header(
    request: &HttpRequest,
    name: AsType<HeaderName, String>,
    value: AsType<HeaderValue, String>,
) {
    request.add_header(name.into_inner(), value.into_inner())
}

#[bridge_fn]
fn ChatConnectionInfo_local_port(connection_info: &ChatConnectionInfo) -> u16 {
    connection_info.transport_info.local_addr.port()
}

#[bridge_fn]
fn ChatConnectionInfo_ip_version(connection_info: &ChatConnectionInfo) -> u8 {
    connection_info.transport_info.ip_version() as u8
}

/// Whether the connection was made directly to the Signal service, as opposed to through a
/// reflector or a user-configured proxy.
#[bridge_fn]
fn ChatConnectionInfo_is_direct(connection_info: &ChatConnectionInfo) -> bool {
    connection_info.route_info.unresolved.proxy.is_none()
}

#[bridge_fn]
fn ChatConnectionInfo_description(connection_info: &ChatConnectionInfo) -> String {
    connection_info.to_string()
}

#[bridge_io(TokioAsyncContext)]
async fn UnauthenticatedChatConnection_connect(
    connection_manager: &ConnectionManager,
    languages: LanguageList,
) -> Result<UnauthenticatedChatConnection, ConnectError> {
    UnauthenticatedChatConnection::connect(connection_manager, languages).await
}

#[bridge_fn]
fn UnauthenticatedChatConnection_init_listener(
    chat: &UnauthenticatedChatConnection,
    listener: Box<dyn ChatListener>,
) {
    chat.init_listener(listener)
}

#[bridge_io(TokioAsyncContext)]
async fn UnauthenticatedChatConnection_send(
    chat: &UnauthenticatedChatConnection,
    http_request: &HttpRequest,
    timeout_millis: u32,
) -> Result<ChatResponse, SendError> {
    let headers = http_request.headers.lock().expect("not poisoned").clone();
    let request = chat::Request {
        method: http_request.method.clone(),
        path: http_request.path.clone(),
        headers,
        body: http_request.body.clone(),
    };
    chat.send(request, Duration::from_millis(timeout_millis.into()))
        .await
}

#[bridge_io(TokioAsyncContext)]
async fn UnauthenticatedChatConnection_disconnect(chat: &UnauthenticatedChatConnection) {
    chat.disconnect().await
}

#[bridge_fn]
fn UnauthenticatedChatConnection_info(chat: &UnauthenticatedChatConnection) -> ChatConnectionInfo {
    chat.info()
}

#[bridge_io(TokioAsyncContext, nice_swift = true)]
async fn UnauthenticatedChatConnection_look_up_username_hash(
    chat: &UnauthenticatedChatConnection,
    hash: Box<[u8]>,
) -> Result<Option<Uuid>, RequestError<Infallible>> {
    Ok(chat
        .as_typed(|chat| chat.look_up_username_hash(&hash))
        .await?
        .map(|aci| aci.into()))
}

#[bridge_io(TokioAsyncContext, nice_swift = true)]
async fn UnauthenticatedChatConnection_look_up_username_link(
    chat: &UnauthenticatedChatConnection,
    uuid: Uuid,
    entropy: Box<[u8]>,
) -> Result<Option<(String, [u8; 32])>, RequestError<::usernames::UsernameLinkError>> {
    let entropy = entropy[..].try_into().map_err(|_| {
        RequestError::Other(::usernames::UsernameLinkError::InvalidEntropyDataLength)
    })?;
    Ok(chat
        .as_typed(|chat| chat.look_up_username_link(uuid, &entropy))
        .await?
        .map(|username| {
            // Return both the username and the hash now; we already did the work of computing the
            // hash when validating the decrypted username.
            (username.to_string(), username.hash())
        }))
}

#[bridge_io(TokioAsyncContext)]
async fn UnauthenticatedChatConnection_send_multi_recipient_message(
    chat: &UnauthenticatedChatConnection,
    payload: Box<[u8]>,
    timestamp: Timestamp,
    auth: MultiRecipientSendAuthorization,
    online_only: bool,
    is_urgent: bool,
) -> Result<Vec<ServiceId>, RequestError<MultiRecipientSendFailure>> {
    let MultiRecipientMessageResponse { unregistered_ids } = chat
        .as_typed(|chat| {
            chat.send_multi_recipient_message(
                payload.into(),
                timestamp,
                auth,
                online_only,
                is_urgent,
            )
        })
        .await?;
    Ok(unregistered_ids)
}

#[allow(clippy::too_many_arguments)]
#[bridge_io(TokioAsyncContext)]
async fn UnauthenticatedChatConnection_send_message(
    chat: &UnauthenticatedChatConnection,
    destination: ServiceId,
    timestamp: Timestamp,
    device_ids: Box<[u32]>,
    registration_ids: Box<[u32]>,
    contents: Vec<Vec<u8>>,
    auth_kind: AsType<UserBasedSendAuthorizationKind, u8>,
    auth_buffer: Option<Box<[u8]>>,
    online_only: bool,
    is_urgent: bool,
) -> Result<(), RequestError<SealedSendFailure>> {
    let auth = match auth_kind.into_inner() {
        UserBasedSendAuthorizationKind::Story => UserBasedSendAuthorization::Story,
        UserBasedSendAuthorizationKind::AccessKey => UserBasedAuthorization::AccessKey(
            auth_buffer
                .as_deref()
                .unwrap_or_default()
                .try_into()
                .expect("valid UAK"),
        )
        .into(),
        UserBasedSendAuthorizationKind::Group => UserBasedAuthorization::GroupSend(
            ::zkgroup::deserialize(auth_buffer.as_deref().unwrap_or_default())
                .expect("valid GroupSendFullToken"),
        )
        .into(),
        UserBasedSendAuthorizationKind::UnrestrictedUnauthenticatedAccess => {
            UserBasedAuthorization::UnrestrictedUnauthenticatedAccess.into()
        }
    };

    assert_eq!(contents.len(), device_ids.len());
    assert_eq!(contents.len(), registration_ids.len());

    let messages = contents
        .into_iter()
        .zip(device_ids)
        .zip(registration_ids)
        .map(
            |((contents, device_id), registration_id)| SingleOutboundSealedSenderMessage {
                device_id: device_id.try_into().expect("valid device ID"),
                registration_id,
                contents: Cow::Owned(contents),
            },
        )
        .collect();

    chat.as_typed(|chat| {
        chat.send_message(
            destination,
            timestamp,
            messages,
            auth,
            online_only,
            is_urgent,
        )
    })
    .await
}

#[bridge_io(TokioAsyncContext)]
async fn AuthenticatedChatConnection_preconnect(
    connection_manager: &ConnectionManager,
) -> Result<(), ConnectError> {
    AuthenticatedChatConnection::preconnect(connection_manager).await
}

#[bridge_io(TokioAsyncContext)]
async fn AuthenticatedChatConnection_connect(
    connection_manager: &ConnectionManager,
    username: String,
    password: String,
    receive_stories: bool,
    languages: LanguageList,
) -> Result<AuthenticatedChatConnection, ConnectError> {
    // TODO: Change the app-facing API to require an ACI and device ID, skip the parsing altogether.
    // (And delete `parse_username` at that point.)
    let (aci, device_id) = AuthenticatedChatConnection::parse_username(&username)
        .expect("username must be of the form {ACI}.{deviceId}");
    AuthenticatedChatConnection::connect(
        connection_manager,
        aci,
        device_id,
        password,
        receive_stories,
        languages,
    )
    .await
}

#[bridge_fn]
fn AuthenticatedChatConnection_init_listener(
    chat: &AuthenticatedChatConnection,
    listener: Box<dyn ChatListener>,
) {
    chat.init_listener(listener)
}

#[bridge_io(TokioAsyncContext)]
async fn AuthenticatedChatConnection_send(
    chat: &AuthenticatedChatConnection,
    http_request: &HttpRequest,
    timeout_millis: u32,
) -> Result<ChatResponse, SendError> {
    let headers = http_request.headers.lock().expect("not poisoned").clone();
    let request = chat::Request {
        method: http_request.method.clone(),
        path: http_request.path.clone(),
        headers,
        body: http_request.body.clone(),
    };
    chat.send(request, Duration::from_millis(timeout_millis.into()))
        .await
}

#[bridge_io(TokioAsyncContext)]
async fn AuthenticatedChatConnection_disconnect(chat: &AuthenticatedChatConnection) {
    chat.disconnect().await
}

#[bridge_fn]
fn AuthenticatedChatConnection_info(chat: &AuthenticatedChatConnection) -> ChatConnectionInfo {
    chat.info()
}

bridge_handle_fns!(ServerMessageAck, clone = false);

#[bridge_fn(node = false)]
fn ServerMessageAck_Send(ack: &ServerMessageAck) -> Result<(), SendError> {
    let sender = ack.take().expect("a message is only acked once");
    sender(StatusCode::OK)
}

#[bridge_fn(jni = false, ffi = false)]
fn ServerMessageAck_SendStatus(
    ack: &ServerMessageAck,
    status: AsType<HttpStatus, u16>,
) -> Result<(), SendError> {
    let sender = ack.take().expect("a message is only acked once");
    sender(status.into_inner().into())
}

#[bridge_io(TokioAsyncContext)]
async fn ProvisioningChatConnection_connect(
    connection_manager: &ConnectionManager,
) -> Result<ProvisioningChatConnection, ConnectError> {
    ProvisioningChatConnection::connect(connection_manager).await
}

#[bridge_fn]
fn ProvisioningChatConnection_init_listener(
    chat: &ProvisioningChatConnection,
    listener: Box<dyn ProvisioningListener>,
) {
    chat.init_listener(listener)
}

#[bridge_fn(jni = false)]
fn ProvisioningChatConnection_info(chat: &ProvisioningChatConnection) -> ChatConnectionInfo {
    chat.info()
}

#[bridge_io(TokioAsyncContext)]
async fn ProvisioningChatConnection_disconnect(chat: &ProvisioningChatConnection) {
    chat.disconnect().await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn UnauthenticatedChatConnection_get_pre_keys_access_key_auth(
    chat: BridgeHandleRef<'_, UnauthenticatedChatConnection>,
    auth: [u8; 16],
    target: ServiceId,
    device: DeviceSpecifier,
) -> Result<PreKeysResponse, RequestError<GetPreKeysFailure>> {
    chat.require_grpc()
        .await
        .get_pre_keys(UserBasedAuthorization::AccessKey(auth), target, device)
        .await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn UnauthenticatedChatConnection_get_pre_keys_group_auth(
    chat: BridgeHandleRef<'_, UnauthenticatedChatConnection>,
    auth: GroupSendFullToken,
    target: ServiceId,
    device: DeviceSpecifier,
) -> Result<PreKeysResponse, RequestError<GetPreKeysFailure>> {
    chat.require_grpc()
        .await
        .get_pre_keys(UserBasedAuthorization::GroupSend(auth), target, device)
        .await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn UnauthenticatedChatConnection_get_pre_keys_unrestricted_auth(
    chat: BridgeHandleRef<'_, UnauthenticatedChatConnection>,
    target: ServiceId,
    device: DeviceSpecifier,
) -> Result<PreKeysResponse, RequestError<GetPreKeysFailure>> {
    chat.require_grpc()
        .await
        .get_pre_keys(
            UserBasedAuthorization::UnrestrictedUnauthenticatedAccess,
            target,
            device,
        )
        .await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_get_pre_keys(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    target: ServiceId,
    device: DeviceSpecifier,
) -> Result<PreKeysResponse, RequestError<PreKeysNotFound>> {
    chat.require_grpc().await.get_pre_keys(target, device).await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn UnauthenticatedChatConnection_account_exists(
    chat: BridgeHandleRef<'_, UnauthenticatedChatConnection>,
    account: ServiceId,
) -> Result<bool, RequestError<Infallible>> {
    chat.as_typed(|chat| chat.account_exists(account)).await
}

#[bridge_io(TokioAsyncContext)]
async fn AuthenticatedChatConnection_get_upload_form(
    chat: &AuthenticatedChatConnection,
    upload_length: u64,
) -> Result<UploadForm, RequestError<UploadTooLarge>> {
    chat.as_typed(|chat| chat.get_upload_form(upload_length))
        .await
}

#[bridge_io(TokioAsyncContext)]
async fn UnauthenticatedChatConnection_backup_get_upload_form(
    chat: &UnauthenticatedChatConnection,
    credential: ::zkgroup::backups::BackupAuthCredential,
    server_keys: ::zkgroup::generic_server_params::GenericServerPublicParams,
    signing_key: &PrivateKey,
    upload_size: u64,
    rng: RandomNumberGenerator,
) -> Result<UploadForm, RequestError<GetUploadFormFailure>> {
    let mut rng = rng.create();
    let backup_auth = BackupAuth::new(&credential, &server_keys, signing_key);
    chat.as_typed(|chat| {
        <api::Unauth<_> as api::backups::UnauthenticatedChatApi<OverWs>>::get_upload_form(
            *chat,
            &backup_auth,
            upload_size,
            &mut rng,
        )
    })
    .await
}

#[bridge_io(TokioAsyncContext)]
async fn UnauthenticatedChatConnection_backup_get_media_upload_form(
    chat: &UnauthenticatedChatConnection,
    credential: ::zkgroup::backups::BackupAuthCredential,
    server_keys: ::zkgroup::generic_server_params::GenericServerPublicParams,
    signing_key: &PrivateKey,
    upload_size: u64,
    rng: RandomNumberGenerator,
) -> Result<UploadForm, RequestError<GetUploadFormFailure>> {
    let mut rng = rng.create();
    let backup_auth = BackupAuth::new(&credential, &server_keys, signing_key);
    chat.as_typed(|chat| {
        <api::Unauth<_> as api::backups::UnauthenticatedChatApi<OverWs>>::get_media_upload_form(
            *chat,
            &backup_auth,
            upload_size,
            &mut rng,
        )
    })
    .await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn UnauthenticatedChatConnection_backup_set_public_key(
    chat: BridgeHandleRef<'_, UnauthenticatedChatConnection>,
    credential: ::zkgroup::backups::BackupAuthCredential,
    server_keys: ::zkgroup::generic_server_params::GenericServerPublicParams,
    signing_key: BridgeHandleRef<'_, PrivateKey>,
    rng: RandomNumberGenerator,
) -> Result<(), RequestError<BackupAuthCredentialRejected>> {
    let mut rng = rng.create();
    let backup_auth = BackupAuth::new(&credential, &server_keys, &signing_key);
    chat.require_grpc()
        .await
        .set_backup_public_key(&backup_auth, &mut rng)
        .await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn UnauthenticatedChatConnection_backup_get_cdn_credentials(
    chat: BridgeHandleRef<'_, UnauthenticatedChatConnection>,
    credential: ::zkgroup::backups::BackupAuthCredential,
    server_keys: ::zkgroup::generic_server_params::GenericServerPublicParams,
    signing_key: BridgeHandleRef<'_, PrivateKey>,
    cdn: i32,
    rng: RandomNumberGenerator,
) -> Result<CdnCredentials, RequestError<BackupAuthCredentialRejected>> {
    let mut rng = rng.create();
    let backup_auth = BackupAuth::new(&credential, &server_keys, &signing_key);
    let cdn = cdn
        .try_into()
        .expect("should not be using cdns above INT32_MAX");
    chat.require_grpc()
        .await
        .get_backup_cdn_credentials(&backup_auth, cdn, &mut rng)
        .await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn UnauthenticatedChatConnection_backup_get_svrb_credentials(
    chat: BridgeHandleRef<'_, UnauthenticatedChatConnection>,
    credential: ::zkgroup::backups::BackupAuthCredential,
    server_keys: ::zkgroup::generic_server_params::GenericServerPublicParams,
    signing_key: BridgeHandleRef<'_, PrivateKey>,
    rng: RandomNumberGenerator,
) -> Result<(String, String), RequestError<BackupAuthCredentialRejected>> {
    let mut rng = rng.create();
    let backup_auth = BackupAuth::new(&credential, &server_keys, &signing_key);
    chat.require_grpc()
        .await
        .get_backup_svrb_credentials(&backup_auth, &mut rng)
        .await
        .map(|libsignal_net::auth::Auth { username, password }| (username, password))
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn UnauthenticatedChatConnection_backup_get_message_backup_info(
    chat: BridgeHandleRef<'_, UnauthenticatedChatConnection>,
    credential: ::zkgroup::backups::BackupAuthCredential,
    server_keys: ::zkgroup::generic_server_params::GenericServerPublicParams,
    signing_key: BridgeHandleRef<'_, PrivateKey>,
    rng: RandomNumberGenerator,
) -> Result<BridgeMessageBackupInfo, RequestError<BackupAuthCredentialRejected>> {
    let mut rng = rng.create();
    let backup_auth = BackupAuth::new(&credential, &server_keys, &signing_key);
    chat.require_grpc()
        .await
        .get_message_backup_info(&backup_auth, &mut rng)
        .await
        .map(BridgeMessageBackupInfo::from)
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn UnauthenticatedChatConnection_backup_get_media_backup_info(
    chat: BridgeHandleRef<'_, UnauthenticatedChatConnection>,
    credential: ::zkgroup::backups::BackupAuthCredential,
    server_keys: ::zkgroup::generic_server_params::GenericServerPublicParams,
    signing_key: BridgeHandleRef<'_, PrivateKey>,
    rng: RandomNumberGenerator,
) -> Result<BridgeMediaBackupInfo, RequestError<BackupAuthCredentialRejected>> {
    let mut rng = rng.create();
    let backup_auth = BackupAuth::new(&credential, &server_keys, &signing_key);
    chat.require_grpc()
        .await
        .get_media_backup_info(&backup_auth, &mut rng)
        .await
        .map(BridgeMediaBackupInfo::from)
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn UnauthenticatedChatConnection_backup_refresh(
    chat: BridgeHandleRef<'_, UnauthenticatedChatConnection>,
    credential: ::zkgroup::backups::BackupAuthCredential,
    server_keys: ::zkgroup::generic_server_params::GenericServerPublicParams,
    signing_key: BridgeHandleRef<'_, PrivateKey>,
    rng: RandomNumberGenerator,
) -> Result<(), RequestError<BackupAuthCredentialRejected>> {
    let mut rng = rng.create();
    let backup_auth = BackupAuth::new(&credential, &server_keys, &signing_key);
    chat.require_grpc()
        .await
        .refresh_backup(&backup_auth, &mut rng)
        .await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn UnauthenticatedChatConnection_backup_delete_all(
    chat: BridgeHandleRef<'_, UnauthenticatedChatConnection>,
    credential: ::zkgroup::backups::BackupAuthCredential,
    server_keys: ::zkgroup::generic_server_params::GenericServerPublicParams,
    signing_key: BridgeHandleRef<'_, PrivateKey>,
    rng: RandomNumberGenerator,
) -> Result<(), RequestError<BackupAuthCredentialRejected>> {
    let mut rng = rng.create();
    let backup_auth = BackupAuth::new(&credential, &server_keys, &signing_key);
    chat.require_grpc()
        .await
        .backup_delete_all(&backup_auth, &mut rng)
        .await
}

#[bridge_fn(nice = true)]
fn UnauthenticatedChatConnection_backup_copy_media(
    chat: BridgeHandleRef<'_, UnauthenticatedChatConnection>,
    credential: ::zkgroup::backups::BackupAuthCredential,
    server_keys: ::zkgroup::generic_server_params::GenericServerPublicParams,
    signing_key: BridgeHandleRef<'_, PrivateKey>,
    items: BridgeVec<BridgeCopyBackupMediaItem>,
    rng: RandomNumberGenerator,
) -> CopyBackupMediaStream {
    let mut rng = rng.create();
    let backup_auth = BackupAuth::new(&credential, &server_keys, &signing_key);
    let stream = chat.blocking_require_grpc().copy_backup_media(
        &backup_auth,
        items
            .0
            .into_iter()
            .map(
                |next| libsignal_net_chat::grpc::backups::CopyBackupMediaItem {
                    source_attachment_cdn: next
                        .source_attachment_cdn
                        .try_into()
                        .expect("CDN numbers are non-negative"),
                    source_key: next.source_key,
                    object_length: next
                        .object_length
                        .try_into()
                        .expect("object lengths are non-negative"),
                    media_id: next.media_id,
                    encryption_key: next.encryption_key,
                },
            )
            .collect(),
        &mut rng,
    );
    CopyBackupMediaStream::from(BridgeBulkPolledStream::new(
        stream,
        BULK_POLLED_STREAM_DEFAULT_CHUNK_SIZE,
        BULK_POLLED_STREAM_DEFAULT_DEBOUNCE_TIME,
    ))
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn CopyBackupMediaStream_next(
    stream: BridgeHandleRef<'_, CopyBackupMediaStream>,
) -> CopyBackupMediaNextChunk {
    match stream.next_chunk().await {
        Ok(BulkPolledStreamChunk { chunk, termination }) => CopyBackupMediaNextChunk {
            chunk: chunk.into(),
            termination,
        },
        Err(StreamCancelled) => {
            log::info!("CopyBackupMediaStream polled after cancellation; reporting Timeout");
            CopyBackupMediaNextChunk {
                chunk: Default::default(),
                termination: Some(BulkPolledStreamTerminationReason::Error(
                    RequestError::Timeout,
                )),
            }
        }
    }
}

#[bridge_fn]
fn CopyBackupMediaStream_cancel(stream: BridgeHandleRef<'_, CopyBackupMediaStream>) {
    stream.cancel();
}

#[bridge_fn(nice = true)]
fn UnauthenticatedChatConnection_backup_delete_media(
    chat: BridgeHandleRef<'_, UnauthenticatedChatConnection>,
    credential: ::zkgroup::backups::BackupAuthCredential,
    server_keys: ::zkgroup::generic_server_params::GenericServerPublicParams,
    signing_key: BridgeHandleRef<'_, PrivateKey>,
    items: BridgeVec<BridgeDeleteBackupMediaItem>,
    rng: RandomNumberGenerator,
) -> DeleteBackupMediaStream {
    let mut rng = rng.create();
    let backup_auth = BackupAuth::new(&credential, &server_keys, &signing_key);
    let stream = chat.blocking_require_grpc().delete_backup_media(
        &backup_auth,
        items
            .0
            .into_iter()
            .map(
                |next| libsignal_net_chat::grpc::backups::DeleteBackupMediaItem {
                    media_id: next.media_id,
                    cdn: next.cdn.try_into().expect("CDN numbers are non-negative"),
                },
            )
            .collect_vec(),
        &mut rng,
    );
    DeleteBackupMediaStream::from(BridgeBulkPolledStream::new(
        stream.map_ok(Into::into),
        BULK_POLLED_STREAM_DEFAULT_CHUNK_SIZE,
        BULK_POLLED_STREAM_DEFAULT_DEBOUNCE_TIME,
    ))
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn DeleteBackupMediaStream_next(
    stream: BridgeHandleRef<'_, DeleteBackupMediaStream>,
) -> DeleteBackupMediaNextChunk {
    match stream.next_chunk().await {
        Ok(BulkPolledStreamChunk { chunk, termination }) => DeleteBackupMediaNextChunk {
            chunk: chunk.into(),
            termination,
        },
        Err(StreamCancelled) => DeleteBackupMediaNextChunk {
            chunk: Default::default(),
            termination: Some(BulkPolledStreamTerminationReason::Error(
                RequestError::Timeout,
            )),
        },
    }
}

#[bridge_fn]
fn DeleteBackupMediaStream_cancel(stream: BridgeHandleRef<'_, DeleteBackupMediaStream>) {
    stream.cancel();
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn UnauthenticatedChatConnection_backup_list_media(
    chat: BridgeHandleRef<'_, UnauthenticatedChatConnection>,
    credential: ::zkgroup::backups::BackupAuthCredential,
    server_keys: ::zkgroup::generic_server_params::GenericServerPublicParams,
    signing_key: BridgeHandleRef<'_, PrivateKey>,
    cursor: String,
    limit: i32,
    rng: RandomNumberGenerator,
) -> Result<ListMediaResponse, RequestError<BackupAuthCredentialRejected>> {
    let mut rng = rng.create();
    let backup_auth = BackupAuth::new(&credential, &server_keys, &signing_key);
    chat.require_grpc()
        .await
        .list_backup_media(
            &backup_auth,
            (!cursor.is_empty()).then_some(cursor),
            limit.try_into().ok(),
            &mut rng,
        )
        .await
        .map(Into::into)
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_set_device_name(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    device_id: DeviceId,
    encrypted_name: Vec<u8>,
) -> Result<(), RequestError<DeviceIdNotFoundInAccount>> {
    chat.require_grpc()
        .await
        .set_device_name(device_id, &encrypted_name)
        .await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_change_device_password(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    new_password: String,
) -> Result<(), RequestError<Infallible>> {
    chat.require_grpc()
        .await
        .change_device_password(new_password)
        .await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_remove_device(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    device_id: DeviceId,
) -> Result<(), RequestError<Infallible>> {
    chat.require_grpc().await.remove_device(device_id).await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_reserve_username_hash(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    username_hashes: BridgeVec<[u8; 32]>,
) -> Result<[u8; 32], RequestError<UsernameNotAvailable>> {
    chat.require_grpc()
        .await
        .reserve_username_hash(&username_hashes)
        .await
}

// We bridge the username as a String, but we expect it to have been produced by the `usernames`
// crate.
#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_confirm_username(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    username: String,
    username_ciphertext: Vec<u8>,
    rng: RandomNumberGenerator,
) -> Result<Uuid, RequestError<ConfirmUsernameError>> {
    let username = ::usernames::Username::new(&username)
        .expect("should only be called with an already-validated username");
    let mut rng = rng.create();
    chat.require_grpc()
        .await
        .confirm_username(&username, username_ciphertext, &mut rng)
        .await
}

#[allow(clippy::too_many_arguments)]
#[bridge_io(TokioAsyncContext, jni = false)]
async fn AuthenticatedChatConnection_send_message(
    chat: &AuthenticatedChatConnection,
    destination: ServiceId,
    timestamp: Timestamp,
    device_ids: Box<[u32]>,
    registration_ids: Box<[u32]>,
    contents: &[&CiphertextMessage],
    online_only: bool,
    is_urgent: bool,
) -> Result<(), RequestError<UnsealedSendFailure>> {
    assert_eq!(contents.len(), device_ids.len());
    assert_eq!(contents.len(), registration_ids.len());

    let messages: Vec<_> = contents
        .iter()
        .zip(device_ids)
        .zip(registration_ids)
        .map(
            |((&contents, device_id), registration_id)| SingleOutboundUnsealedMessage {
                device_id: device_id.try_into().expect("valid device ID"),
                registration_id,
                contents,
            },
        )
        .collect();

    chat.as_typed(|chat| {
        chat.send_message(destination, timestamp, &messages, online_only, is_urgent)
    })
    .await
}

// Alternate version for Java since CiphertextMessage isn't opaque in Java.
#[allow(clippy::too_many_arguments)]
#[bridge_io(TokioAsyncContext, ffi = false, node = false)]
async fn AuthenticatedChatConnection_send_message_java(
    chat: &AuthenticatedChatConnection,
    destination: ServiceId,
    timestamp: Timestamp,
    device_ids: Box<[u32]>,
    registration_ids: Box<[u32]>,
    contents: &[jni::CiphertextMessageRef<'_>],
    online_only: bool,
    is_urgent: bool,
) -> Result<(), RequestError<UnsealedSendFailure>> {
    assert_eq!(contents.len(), device_ids.len());
    assert_eq!(contents.len(), registration_ids.len());

    let messages: Vec<_> = contents
        .iter()
        .zip(device_ids)
        .zip(registration_ids)
        .map(
            |((&contents, device_id), registration_id)| SingleOutboundUnsealedMessage {
                device_id: device_id.try_into().expect("valid device ID"),
                registration_id,
                contents,
            },
        )
        .collect();

    chat.as_typed(|chat| {
        chat.send_message(destination, timestamp, &messages, online_only, is_urgent)
    })
    .await
}

#[allow(clippy::too_many_arguments)]
#[bridge_io(TokioAsyncContext, jni = false)]
async fn AuthenticatedChatConnection_send_sync_message(
    chat: &AuthenticatedChatConnection,
    timestamp: Timestamp,
    device_ids: Box<[u32]>,
    registration_ids: Box<[u32]>,
    contents: &[&CiphertextMessage],
    is_urgent: bool,
) -> Result<(), RequestError<UnsealedSendFailure>> {
    assert_eq!(contents.len(), device_ids.len());
    assert_eq!(contents.len(), registration_ids.len());

    let messages: Vec<_> = contents
        .iter()
        .zip(device_ids)
        .zip(registration_ids)
        .map(
            |((&contents, device_id), registration_id)| SingleOutboundUnsealedMessage {
                device_id: device_id.try_into().expect("valid device ID"),
                registration_id,
                contents,
            },
        )
        .collect();

    chat.as_typed(|chat| chat.send_sync_message(timestamp, &messages, is_urgent))
        .await
        .map_err(|e| {
            e.flat_map_other(|e| RequestError::Other(UnsealedSendFailure::MismatchedDevices(e)))
        })
}

// Alternate version for Java since CiphertextMessage isn't opaque in Java.
#[allow(clippy::too_many_arguments)]
#[bridge_io(TokioAsyncContext, ffi = false, node = false)]
async fn AuthenticatedChatConnection_send_sync_message_java(
    chat: &AuthenticatedChatConnection,
    timestamp: Timestamp,
    device_ids: Box<[u32]>,
    registration_ids: Box<[u32]>,
    contents: &[jni::CiphertextMessageRef<'_>],
    is_urgent: bool,
) -> Result<(), RequestError<UnsealedSendFailure>> {
    assert_eq!(contents.len(), device_ids.len());
    assert_eq!(contents.len(), registration_ids.len());

    let messages: Vec<_> = contents
        .iter()
        .zip(device_ids)
        .zip(registration_ids)
        .map(
            |((&contents, device_id), registration_id)| SingleOutboundUnsealedMessage {
                device_id: device_id.try_into().expect("valid device ID"),
                registration_id,
                contents,
            },
        )
        .collect();

    chat.as_typed(|chat| chat.send_sync_message(timestamp, &messages, is_urgent))
        .await
        .map_err(|e| {
            e.flat_map_other(|e| RequestError::Other(UnsealedSendFailure::MismatchedDevices(e)))
        })
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_set_username_link(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    username_ciphertext: Vec<u8>,
    keep_link_handle: bool,
) -> Result<Uuid, RequestError<libsignal_net_chat::grpc::usernames::UsernameNotSet>> {
    chat.require_grpc()
        .await
        .set_username_link(&username_ciphertext, keep_link_handle)
        .await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_get_account_identity(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
) -> Result<BridgeAccountIdentity, RequestError<Infallible>> {
    Ok(chat
        .require_grpc()
        .await
        .get_account_identity()
        .await?
        .into())
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_get_account_data_report(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
) -> Result<AccountDataReport, RequestError<Infallible>> {
    chat.require_grpc().await.get_account_data_report().await
}

// Only an account's primary device may delete the account.
#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_delete_account(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
) -> Result<(), RequestError<Infallible>> {
    chat.require_grpc().await.delete_account().await
}

// Only an account's primary device may set a registration lock.
//
// Takes the account's raw 32-byte SVR key; libsignal derives the registration lock token from it
// before sending (the SVR key itself is never transmitted).
#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_set_registration_lock(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    svr_key: [u8; 32],
) -> Result<(), RequestError<Infallible>> {
    chat.require_grpc()
        .await
        .set_registration_lock(SvrKey::new(svr_key))
        .await
}

// Only an account's primary device may clear a registration lock.
#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_clear_registration_lock(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
) -> Result<(), RequestError<Infallible>> {
    chat.require_grpc().await.clear_registration_lock().await
}

// Takes the account's raw 32-byte SVR key; libsignal derives the registration recovery password
// from it before sending (the SVR key itself is never transmitted).
#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_set_registration_recovery_password(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    svr_key: [u8; 32],
) -> Result<(), RequestError<Infallible>> {
    chat.require_grpc()
        .await
        .set_registration_recovery_password_from_svr_key(SvrKey::new(svr_key))
        .await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_set_discoverable_by_phone_number(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    discoverable: bool,
) -> Result<(), RequestError<Infallible>> {
    chat.require_grpc()
        .await
        .set_discoverable_by_phone_number(discoverable)
        .await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_generate_totp_key(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
) -> Result<BridgePendingTotpKey, RequestError<GenerateTotpKeyError>> {
    chat.require_grpc()
        .await
        .generate_totp_key()
        .await
        .map(Into::into)
}

/// Validates an app-provided MFA key ID, which must be in `0..=MAX_MFA_KEY_ID`.
fn mfa_key_id(key_id: i32) -> Result<MfaKeyId, IllegalArgumentError> {
    u32::try_from(key_id)
        .ok()
        .and_then(|id| MfaKeyId::try_from(id).ok())
        .ok_or_else(|| {
            IllegalArgumentError::new(format!("MFA key IDs must be in 0..={MAX_MFA_KEY_ID}"))
        })
}

/// Builds the metadata from its app-provided fields, enforcing the name length limit.
fn mfa_metadata(name: String, created_at: Timestamp) -> Result<MfaMetadata, IllegalArgumentError> {
    MfaMetadata::new(name, created_at).map_err(|e| IllegalArgumentError::new(e.to_string()))
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_confirm_totp_key(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    one_time_password: i32,
    name: String,
    created_at: Timestamp,
    svr_key: [u8; 32],
    rng: RandomNumberGenerator,
) -> Result<i32, RequestOrArgumentError<ConfirmTotpKeyError>> {
    let one_time_password = u32::try_from(one_time_password)
        .map_err(|_| IllegalArgumentError::new("one-time passwords are non-negative"))?;
    let metadata = mfa_metadata(name, created_at)?;
    let mut rng = rng.create();
    let key_id = chat
        .require_grpc()
        .await
        .confirm_totp_key(
            one_time_password,
            &metadata,
            &SvrKey::new(svr_key),
            &mut rng,
        )
        .await?;
    Ok(u32::from(key_id)
        .try_into()
        .expect("validated by libsignal-net-chat"))
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_start_web_authn_registration(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
) -> Result<BridgeWebAuthnCreateParameters, RequestError<StartWebAuthnRegistrationError>> {
    chat.require_grpc()
        .await
        .start_web_authn_registration()
        .await
        .map(Into::into)
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_finish_web_authn_registration(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    attestation_object: Vec<u8>,
    collected_client_data_json: String,
    name: String,
    created_at: Timestamp,
    svr_key: [u8; 32],
    rng: RandomNumberGenerator,
) -> Result<i32, RequestOrArgumentError<FinishWebAuthnRegistrationError>> {
    let metadata = mfa_metadata(name, created_at)?;
    let mut rng = rng.create();
    let key_id = chat
        .require_grpc()
        .await
        .finish_web_authn_registration(
            attestation_object,
            collected_client_data_json,
            &metadata,
            &SvrKey::new(svr_key),
            &mut rng,
        )
        .await?;
    Ok(u32::from(key_id)
        .try_into()
        .expect("validated by libsignal-net-chat"))
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_list_mfa_keys(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    svr_key: [u8; 32],
) -> Result<BridgeVec<BridgeConfirmedMfaKey>, RequestError<Infallible>> {
    Ok(chat
        .require_grpc()
        .await
        .list_mfa_keys(&SvrKey::new(svr_key))
        .await?
        .into_iter()
        .map(BridgeConfirmedMfaKey::from)
        .collect::<Vec<_>>()
        .into())
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_set_mfa_key_metadata(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    key_id: i32,
    name: String,
    created_at: Timestamp,
    svr_key: [u8; 32],
    rng: RandomNumberGenerator,
) -> Result<(), RequestOrArgumentError<MfaKeyNotFound>> {
    let key_id = mfa_key_id(key_id)?;
    let metadata = mfa_metadata(name, created_at)?;
    let mut rng = rng.create();
    chat.require_grpc()
        .await
        .set_mfa_key_metadata(key_id, &metadata, &SvrKey::new(svr_key), &mut rng)
        .await?;
    Ok(())
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_remove_mfa_key(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    key_id: i32,
) -> Result<(), RequestOrArgumentError<Infallible>> {
    let key_id = mfa_key_id(key_id)?;
    chat.require_grpc().await.remove_mfa_key(key_id).await?;
    Ok(())
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_delete_username_hash(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
) -> Result<(), RequestError<Infallible>> {
    chat.require_grpc().await.delete_username_hash().await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_delete_username_link(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
) -> Result<(), RequestError<Infallible>> {
    chat.require_grpc().await.delete_username_link().await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_get_devices(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
) -> Result<BridgeVec<LinkedDevice>, RequestError<Infallible>> {
    Ok(chat.require_grpc().await.get_devices().await?.into())
}

// APNs is only used on Apple platforms, and Desktop never sets a push token,
// so this is only bridged for Swift.
#[bridge_io(TokioAsyncContext, nice = true, jni = false, node = false)]
async fn AuthenticatedChatConnection_set_push_token_apns(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    apns_token: String,
) -> Result<(), RequestError<Infallible>> {
    chat.require_grpc()
        .await
        .set_push_token_apns(apns_token)
        .await
}

// FCM is only used on Android, and Desktop never sets a push token, so this
// is only bridged for Java.
#[bridge_io(TokioAsyncContext, nice = true, ffi = false, node = false)]
async fn AuthenticatedChatConnection_set_push_token_fcm(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    fcm_token: String,
) -> Result<(), RequestError<Infallible>> {
    chat.require_grpc()
        .await
        .set_push_token_fcm(fcm_token)
        .await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_clear_push_token(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
) -> Result<(), RequestError<Infallible>> {
    chat.require_grpc().await.clear_push_token().await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_get_pre_key_count(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
) -> Result<BridgePreKeyCounts, RequestError<Infallible>> {
    chat.require_grpc()
        .await
        .get_pre_key_count()
        .await
        .map(BridgePreKeyCounts::from)
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn UnauthenticatedChatConnection_submit_call_quality_survey(
    chat: BridgeHandleRef<'_, UnauthenticatedChatConnection>,
    survey: CallQualitySurveyInternal,
) -> Result<(), RequestError<core::convert::Infallible>> {
    chat.require_grpc()
        .await
        .submit_call_quality_survey(survey.into())
        .await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_redeem_backup_receipt(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    presentation: Serialized<::zkgroup::receipts::ReceiptCredentialPresentation>,
) -> Result<(), RequestError<RedeemBackupReceiptFailure>> {
    chat.require_grpc()
        .await
        .redeem_backup_receipt(presentation.into_inner())
        .await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_get_currency_conversions(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
) -> Result<CurrencyConversionsInternal, RequestError<Infallible>> {
    chat.require_grpc()
        .await
        .get_currency_conversions()
        .await
        .map(|x| x.into())
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn UnauthenticatedChatConnection_check_svr_credentials(
    chat: BridgeHandleRef<'_, UnauthenticatedChatConnection>,
    number: String,
    credentials: BridgeVec<String>,
) -> Result<BridgeVec<(String, AuthCheckResult)>, RequestError<core::convert::Infallible>> {
    chat.require_grpc()
        .await
        .check_svr_credentials(number, credentials.0)
        .await
        .map(|entries| BridgeVec(entries.into_iter().collect()))
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_get_sender_certificates(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    aci: Aci,
    device_id: DeviceId,
    e164: Option<String>,
    trust_roots: BridgeVec<BridgeHandleRef<'_, PublicKey>>,
    now: Timestamp,
) -> Result<SenderCertificates, RequestError<PhoneNumberMismatch>> {
    let trust_roots = Vec::from_iter(trust_roots.iter().map(|root| ***root));
    chat.require_grpc()
        .await
        .get_sender_certificates(aci, device_id, e164.as_deref(), &trust_roots, now)
        .await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_set_capabilities(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    capabilities: BridgeVec<DeviceCapability>,
) -> Result<(), RequestError<Infallible>> {
    chat.require_grpc()
        .await
        .set_capabilities(&capabilities)
        .await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn UnauthenticatedChatConnection_create_login_receipt_credential(
    chat: BridgeHandleRef<'_, UnauthenticatedChatConnection>,
    payment_processor: PaymentProvider,
    purchase_identifier: String,
    receipt_credential_request_context: ReceiptCredentialRequestContext,
    server_params: BridgeHandleRef<'_, ServerPublicParams>,
    purchase_time: Timestamp,
    expected_level: login_purchase::LoginReceiptLevel,
) -> Result<ReceiptCredential, RequestError<login_purchase::ReceiptCredentialError>> {
    chat.require_grpc()
        .await
        .create_login_receipt_credential(
            payment_processor,
            purchase_identifier,
            &receipt_credential_request_context,
            &server_params,
            purchase_time,
            expected_level,
        )
        .await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_get_sticker_upload_forms(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    number_of_stickers: i32,
) -> Result<GetStickerUploadFormsResponse, RequestError<core::convert::Infallible>> {
    chat.require_grpc()
        .await
        .get_sticker_upload_forms(
            number_of_stickers
                .try_into()
                .expect("cannot ask for a negative number of stickers"),
        )
        .await
        .map(Into::into)
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_set_one_time_ec_pre_keys(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    identity_type: AsType<ServiceIdKind, u8>,
    pre_key_ids: Vec<StrictPreKeyId<PreKeyId>>,
    pre_key_data: BridgeVec<BridgeHandleRef<'_, PublicKey>>,
) -> Result<(), RequestError<Infallible>> {
    // The lifetimes involved in the parameters make it simpler to pass them as separate arrays and
    // stitch them back together.
    assert_eq!(pre_key_ids.len(), pre_key_data.len());
    let pre_keys = pre_key_ids
        .into_iter()
        .zip(pre_key_data)
        .map(|(id, key)| PublicEcPreKey {
            key_id: id.into_inner(),
            public_key: &key,
        });
    chat.require_grpc()
        .await
        .set_one_time_ec_pre_keys(*identity_type, pre_keys)
        .await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_set_one_time_kem_pre_keys(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    identity_type: AsType<ServiceIdKind, u8>,
    pre_key_ids: Vec<StrictPreKeyId<KyberPreKeyId>>,
    pre_key_data: BridgeVec<BridgeHandleRef<'_, kem::PublicKey>>,
    pre_key_signatures: BridgeVec<Vec<u8>>,
) -> Result<(), RequestError<Infallible>> {
    // The lifetimes involved in the parameters make it simpler to pass them as separate arrays and
    // stitch them back together.
    assert_eq!(pre_key_ids.len(), pre_key_data.len());
    assert_eq!(pre_key_ids.len(), pre_key_signatures.len());
    let pre_keys = pre_key_ids
        .into_iter()
        .zip(pre_key_data)
        .zip(pre_key_signatures)
        .map(|((id, key), sig)| PublicKemPreKey {
            key_id: id.into_inner(),
            public_key: &key,
            signature: Cow::Owned(sig),
        });
    chat.require_grpc()
        .await
        .set_one_time_kem_pre_keys(*identity_type, pre_keys)
        .await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_set_signed_ec_pre_key(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    identity_type: AsType<ServiceIdKind, u8>,
    id: StrictPreKeyId<SignedPreKeyId>,
    key: BridgeHandleRef<'_, PublicKey>,
    signature: Vec<u8>,
) -> Result<(), RequestError<Infallible>> {
    chat.require_grpc()
        .await
        .set_signed_ec_pre_key(
            *identity_type,
            PublicSignedEcPreKey {
                key_id: id.into_inner(),
                public_key: &key,
                signature: Cow::Owned(signature),
            },
        )
        .await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_set_last_resort_kem_pre_key(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    identity_type: AsType<ServiceIdKind, u8>,
    id: StrictPreKeyId<KyberPreKeyId>,
    key: BridgeHandleRef<'_, kem::PublicKey>,
    signature: Vec<u8>,
) -> Result<(), RequestError<Infallible>> {
    chat.require_grpc()
        .await
        .set_last_resort_kem_pre_key(
            *identity_type,
            PublicKemPreKey {
                key_id: id.into_inner(),
                public_key: &key,
                signature: Cow::Owned(signature),
            },
        )
        .await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_start_mfa_verification(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
) -> Result<StartMfaVerificationResponse, RequestError<Infallible>> {
    Ok(chat
        .require_grpc()
        .await
        .start_mfa_verification()
        .await?
        .into())
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_finish_mfa_verification(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    credential: BridgeMfaVerificationCredential,
) -> Result<(), RequestError<MfaVerificationFailed>> {
    chat.require_grpc()
        .await
        .finish_mfa_verification(credential.into())
        .await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn UnauthenticatedChatConnection_get_profile_key_credential(
    chat: BridgeHandleRef<'_, UnauthenticatedChatConnection>,
    profile_key_request_context: Serialized<
        ::zkgroup::profiles::ProfileKeyCredentialRequestContext,
    >,
    server_params: BridgeHandleRef<'_, ::zkgroup::ServerPublicParams>,
) -> Result<
    Serialized<::zkgroup::profiles::ExpiringProfileKeyCredential>,
    RequestError<ProfileKeyCredentialRequestError>,
> {
    chat.require_grpc()
        .await
        .get_profile_key_credential(profile_key_request_context.into_inner(), &server_params)
        .await
        .map(Into::into)
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_report_message(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    source: Aci,
    message_guid: Uuid,
    report_spam_token: Vec<u8>,
) -> Result<(), RequestError<Infallible>> {
    chat.require_grpc()
        .await
        .report_message(source, message_guid, &report_spam_token)
        .await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn UnauthenticatedChatConnection_get_subscription_receipt_credential(
    chat: BridgeHandleRef<'_, UnauthenticatedChatConnection>,
    subscriber_id: subscriptions::SubscriberId,
    receipt_credential_request_context: ReceiptCredentialRequestContext,
    server_params: BridgeHandleRef<'_, ServerPublicParams>,
) -> Result<ReceiptCredential, RequestError<subscriptions::ReceiptCredentialError>> {
    chat.require_grpc()
        .await
        .get_subscription_receipt_credential(
            subscriber_id,
            &receipt_credential_request_context,
            &server_params,
        )
        .await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_create_donation_permits(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    request_context: ::zkgroup::donations::DonationPermitRequestContext,
    server_params: BridgeHandleRef<'_, ServerPublicParams>,
) -> Result<BridgeVec<::zkgroup::donations::DonationPermit>, RequestError<Infallible>> {
    chat.require_grpc()
        .await
        .create_donation_permits(request_context, &server_params)
        .await
        .map(Into::into)
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_redeem_donation_receipt(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    presentation: Serialized<::zkgroup::receipts::ReceiptCredentialPresentation>,
    visibility: BadgeVisibility,
) -> Result<(), RequestError<RedeemDonationReceiptFailure>> {
    chat.require_grpc()
        .await
        .redeem_donation_receipt(&presentation, visibility)
        .await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_get_entitlements(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
) -> Result<AccountEntitlements, RequestError<Infallible>> {
    chat.require_grpc()
        .await
        .get_entitlements()
        .await
        .map(Into::into)
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_get_capabilities(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
) -> Result<BridgeVec<DeviceCapability>, RequestError<Infallible>> {
    chat.require_grpc()
        .await
        .get_capabilities()
        .await
        .map(BridgeVec::from_iter)
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_answer_challenge(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    token: String,
    answer: ChallengeAnswer,
) -> Result<bool, RequestError<Infallible>> {
    chat.require_grpc()
        .await
        .answer_challenge(token, answer)
        .await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn UnauthenticatedChatConnection_get_product_configuration(
    chat: BridgeHandleRef<'_, UnauthenticatedChatConnection>,
) -> Result<PurchaseProductConfiguration, RequestError<Infallible>> {
    chat.require_grpc()
        .await
        .get_purchase_product_configuration()
        .await
        .map(Into::into)
}

#[cfg(test)]
mod test {
    use assert_matches::assert_matches;
    use test_case::test_case;

    use super::*;

    #[test_case(-1 => false)]
    #[test_case(0 => true)]
    #[test_case(MAX_MFA_KEY_ID as i32 => true)]
    #[test_case(MAX_MFA_KEY_ID as i32 + 1 => false)]
    #[test_case(i32::MAX => false)]
    fn mfa_key_id_range(key_id: i32) -> bool {
        mfa_key_id(key_id).is_ok()
    }

    #[test]
    fn mfa_metadata_validation() {
        assert_matches!(
            mfa_metadata("ok".to_owned(), Timestamp::from_epoch_millis(0)),
            Ok(_)
        );
        assert_matches!(
            mfa_metadata(
                "a".repeat(libsignal_account_keys::MFA_KEY_NAME_MAX_LEN + 1),
                Timestamp::from_epoch_millis(0)
            ),
            Err(_)
        );
        // There is no upper bound on the creation time.
        assert_matches!(
            mfa_metadata("ok".to_owned(), Timestamp::from_epoch_millis(u64::MAX)),
            Ok(_)
        );
    }
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_get_badges(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    etag: Option<Vec<u8>>,
) -> Result<Option<remote_derives::TaggedBadges>, RequestError<Infallible>> {
    Ok(chat
        .require_grpc()
        .await
        .get_badges(etag.as_deref())
        .await?
        .map(|x| x.into()))
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_set_zk_credential_key(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    rng: RandomNumberGenerator,
) -> Result<(ZkCredentialKeyPair, ZkCredentialKeyRotationId), RequestError<core::convert::Infallible>>
{
    chat.require_grpc()
        .await
        .set_zk_credential_key(&mut rng.create())
        .await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn UnauthenticatedChatConnection_extend_avatar_ttl(
    chat: BridgeHandleRef<'_, UnauthenticatedChatConnection>,
    credential: AvatarUploadCredentialPresentation,
) -> Result<
    Option<CdnUrl>,
    RequestError<libsignal_net_chat::grpc::profiles::InvalidAvatarUploadCredentialPresentation>,
> {
    chat.require_grpc()
        .await
        .extend_avatar_ttl(&credential)
        .await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn UnauthenticatedChatConnection_delete_avatar(
    chat: BridgeHandleRef<'_, UnauthenticatedChatConnection>,
    credential: AvatarUploadCredentialPresentation,
) -> Result<
    (),
    RequestError<libsignal_net_chat::grpc::profiles::InvalidAvatarUploadCredentialPresentation>,
> {
    chat.require_grpc().await.delete_avatar(&credential).await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn UnauthenticatedChatConnection_get_avatar_upload_form(
    chat: BridgeHandleRef<'_, UnauthenticatedChatConnection>,
    credential: AvatarUploadCredentialPresentation,
    upload_length: i32,
) -> Result<
    S3UploadForm,
    RequestError<libsignal_net_chat::grpc::profiles::InvalidAvatarUploadCredentialPresentation>,
> {
    chat.require_grpc()
        .await
        .get_avatar_upload_form(&credential, upload_length)
        .await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_get_avatar_upload_form_legacy(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    aci: Aci,
    profile_key: ProfileKey,
) -> Result<S3UploadForm, RequestError<Infallible>> {
    chat.require_grpc()
        .await
        .get_avatar_upload_form_legacy(aci, &profile_key)
        .await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_get_avatar_credential(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    aci: Aci,
    key_pair: ZkCredentialKeyPair,
    rotation_id: ZkCredentialKeyRotationId,
    server_public_params: GenericServerPublicParams,
    current_time_seconds: i64,
    rng: RandomNumberGenerator,
) -> Result<
    AvatarUploadCredential,
    RequestError<libsignal_net_chat::grpc::profiles::AccountMissingZkCredentialKey>,
> {
    chat.require_grpc()
        .await
        .get_avatar_credential(
            aci,
            &key_pair,
            rotation_id,
            &server_public_params,
            ::zkgroup::Timestamp::from_epoch_seconds(
                current_time_seconds.try_into().expect("negative seconds"),
            ),
            &mut rng.create(),
        )
        .await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_set_profile(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    rng: RandomNumberGenerator,
    aci: Aci,
    profile_key: ProfileKey,
    profile: remote_derives::Profile,
    expected_current_data_hash: Option<ProfileDataHash>,
    expected_current_profile_key_version: Option<ProfileKeyVersion>,
    avatar_cdn_config: BridgeHandleRef<'_, AvatarCdnUrlValidationConfig>,
) -> Result<ProfileDataHash, RequestError<libsignal_net_chat::grpc::profiles::SetProfileError>> {
    let mut rng = rng.create();
    chat.require_grpc()
        .await
        .set_profile(
            &mut rng,
            aci,
            &profile_key,
            profile.into(),
            expected_current_data_hash,
            expected_current_profile_key_version.as_ref(),
            &avatar_cdn_config,
        )
        .await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_get_profile(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    aci: Aci,
    profile_key: ProfileKey,
    etag: Option<ProfileEtag>,
    avatar_cdn_config: BridgeHandleRef<'_, AvatarCdnUrlValidationConfig>,
) -> Result<
    Option<remote_derives::FetchedProfile>,
    RequestError<libsignal_net_chat::grpc::profiles::AuthGetProfileError>,
> {
    Ok(chat
        .require_grpc()
        .await
        .get_profile(aci, &profile_key, etag, &avatar_cdn_config)
        .await?
        .map(Into::into))
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn UnauthenticatedChatConnection_get_profile(
    chat: BridgeHandleRef<'_, UnauthenticatedChatConnection>,
    aci: Aci,
    profile_key: ProfileKey,
    auth: libsignal_net_chat::grpc::profiles::UnauthProfileAuthorization,
    etag: Option<ProfileEtag>,
    avatar_cdn_config: BridgeHandleRef<'_, AvatarCdnUrlValidationConfig>,
) -> Result<
    Option<remote_derives::FetchedProfile>,
    RequestError<libsignal_net_chat::grpc::profiles::UnauthGetProfileError>,
> {
    Ok(chat
        .require_grpc()
        .await
        .get_profile(aci, &profile_key, &auth, etag, &avatar_cdn_config)
        .await?
        .map(Into::into))
}

// Since any invalid input is a bug in the client library, we simply our error reporting and panic
// on invalid input
#[bridge_fn(nice = true, nice_node = false)]
pub fn AvatarCdnUrlValidationConfig_new(
    valid_url_prefixes: BridgeVec<String>,
) -> AvatarCdnUrlValidationConfig {
    AvatarCdnUrlValidationConfig::new(valid_url_prefixes.0)
        .expect("AvatarCdnUrlValidationConfiguration was invalid")
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn UnauthenticatedChatConnection_get_capabilities(
    chat: BridgeHandleRef<'_, UnauthenticatedChatConnection>,
    aci: Aci,
    auth: UserBasedAuthorization,
) -> Result<
    BridgeVec<DeviceCapability>,
    RequestError<libsignal_net_chat::grpc::profiles::GetCapabilitiesError>,
> {
    chat.require_grpc()
        .await
        .get_capabilities(aci, &auth)
        .await
        .map(|c| c.into_iter().collect())
}

#[bridge_fn(nice = true)]
fn UnauthenticatedChatConnection_check_identity_keys(
    chat: BridgeHandleRef<'_, UnauthenticatedChatConnection>,
    items: BridgeVec<BridgeCheckIdentityKeysInput>,
) -> CheckIdentityKeysStream {
    let stream = chat.blocking_require_grpc().check_identity_keys(
        items
            .into_iter()
            .map(
                |BridgeCheckIdentityKeysInput {
                     target,
                     identity_key,
                 }| (target, identity_key),
            )
            .collect(),
    );
    CheckIdentityKeysStream::from(BridgeBulkPolledStream::new(
        stream.map_ok(Into::into),
        BULK_POLLED_STREAM_DEFAULT_CHUNK_SIZE,
        BULK_POLLED_STREAM_DEFAULT_DEBOUNCE_TIME,
    ))
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn CheckIdentityKeysStream_next(
    stream: BridgeHandleRef<'_, CheckIdentityKeysStream>,
) -> CheckIdentityKeysNextChunk {
    match stream.next_chunk().await {
        Ok(BulkPolledStreamChunk { chunk, termination }) => CheckIdentityKeysNextChunk {
            chunk: chunk.into(),
            termination,
        },
        Err(StreamCancelled) => CheckIdentityKeysNextChunk {
            chunk: Default::default(),
            termination: Some(BulkPolledStreamTerminationReason::Error(
                RequestError::Timeout,
            )),
        },
    }
}

#[bridge_fn]
fn CheckIdentityKeysStream_cancel(stream: BridgeHandleRef<'_, CheckIdentityKeysStream>) {
    stream.cancel();
}

#[bridge_fn(nice = true)]
fn AvatarCdnUrlValidationConfig_validate_url(
    config: BridgeHandleRef<'_, AvatarCdnUrlValidationConfig>,
    url: String,
) -> bool {
    config.validate_url(&url)
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn UnauthenticatedChatConnection_create_stripe_boost(
    chat: BridgeHandleRef<'_, UnauthenticatedChatConnection>,
    currency: String,
    amount: i64,
    level: OneTimeBoostLevel,
    payment_method: StripePaymentMethod,
    donation_permit: ::zkgroup::donations::DonationPermit,
) -> Result<
    String,
    RequestError<libsignal_net_chat::grpc::one_time_donations::CreateStripeBoostError>,
> {
    let amount: u64 = amount.try_into().expect("Amount cannot be negative");
    chat.require_grpc()
        .await
        .create_stripe_boost(currency, amount, level, payment_method, donation_permit)
        .await
}

#[bridge_fn(nice = true, ffi = false, jni = false)]
fn ProfilesV2_compute_etag(
    data: &[u8],
    payment_address: &[u8],
    identity_key: &[u8],
    unidentified_access_key_fingerprint: &[u8],
    unrestricted_unidentified_access: bool,
    badge_ids: BridgeVec<String>,
) -> ProfileEtag {
    libsignal_net_chat::grpc::profiles::profile_etag_from_parts(
        data,
        payment_address,
        identity_key,
        unidentified_access_key_fingerprint,
        unrestricted_unidentified_access,
        &badge_ids.0,
    )
}

// Node has no `nice` converter for returning an owned handle
#[bridge_fn(nice = true, nice_node = false)]
fn UnauthenticatedChatConnection_open_provisioning_session(
    chat: BridgeHandleRef<'_, UnauthenticatedChatConnection>,
    provisioning_type: AsType<libsignal_provisioning::ProvisioningType, u8>,
) -> ProvisioningSession {
    let mut rng = rand::rngs::OsRng.unwrap_err();
    ProvisioningSession::new(
        chat.blocking_require_grpc()
            .open_provisioning_session(&mut rng, provisioning_type.into_inner()),
    )
}

#[bridge_fn]
fn ProvisioningSession_close(session: BridgeHandleRef<'_, ProvisioningSession>) {
    session.close();
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn ProvisioningSession_qr_code_contents(
    session: BridgeHandleRef<'_, ProvisioningSession>,
) -> Result<ProvisioningQrCodeContents, RequestOrArgumentError<ProvisioningSessionExpired>> {
    session.qr_code_contents().await
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn ProvisioningSession_provision_message(
    session: BridgeHandleRef<'_, ProvisioningSession>,
) -> Result<BridgeDecryptedProvisionEnvelope, RequestOrArgumentError<ReceiveProvisionMessageError>>
{
    session.provision_message().await.map(Into::into)
}

// Node has no `nice` converter for returning an owned handle
#[bridge_io(TokioAsyncContext, nice = true, nice_node = false)]
async fn AuthenticatedChatConnection_get_provisioning_public_key(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    address: [u8; PROVISIONING_ADDRESS_LEN],
    expected_public_key_hash: [u8; 32],
) -> Result<ProvisioningPublicKeyV2, RequestError<GetProvisioningPublicKeyError>> {
    chat.require_grpc()
        .await
        .get_provisioning_public_key(&address, &expected_public_key_hash)
        .await
        .map(ProvisioningPublicKeyV2)
}

#[bridge_io(TokioAsyncContext, nice = true)]
async fn AuthenticatedChatConnection_send_provisioning_message(
    chat: BridgeHandleRef<'_, AuthenticatedChatConnection>,
    address: [u8; PROVISIONING_ADDRESS_LEN],
    envelope: Vec<u8>,
) -> Result<(), RequestError<SendProvisioningMessageError>> {
    chat.require_grpc()
        .await
        .send_provisioning_message(&address, &envelope)
        .await
}
