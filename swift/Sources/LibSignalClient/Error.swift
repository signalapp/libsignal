//
// Copyright 2020-2021 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import Foundation
import SignalFfi

public enum SignalError: Error {
    case invalidState(String)
    case internalError(String)
    case nullParameter(String)
    case invalidArgument(String)
    case invalidType(String)
    case invalidUtf8String(String)
    case protobufError(String)
    case legacyCiphertextVersion(String)
    case unknownCiphertextVersion(String)
    case unrecognizedMessageVersion(String)
    case invalidMessage(String)
    case invalidKey(String)
    case invalidSignature(String)
    case invalidAttestationData(String)
    case fingerprintVersionMismatch(theirs: UInt32, ours: UInt32)
    case fingerprintParsingError(String)
    case sealedSenderSelfSend(String)
    case untrustedIdentity(String)
    case invalidKeyIdentifier(String)
    case sessionNotFound(String)
    case invalidSession(String)
    case invalidRegistrationId(address: ProtocolAddress, message: String)
    case invalidProtocolAddress(name: String, deviceId: UInt32, message: String)
    case invalidSenderKeySession(distributionId: UUID, message: String)
    case duplicatedMessage(String)
    case verificationFailed(String)
    case nicknameCannotBeEmpty(String)
    case nicknameCannotStartWithDigit(String)
    case missingSeparator(String)
    case badDiscriminatorCharacter(String)
    case badNicknameCharacter(String)
    case nicknameTooShort(String)
    case nicknameTooLong(String)
    case usernameLinkInvalidEntropyDataLength(String)
    case usernameLinkInvalid(String)
    case usernameDiscriminatorCannotBeEmpty(String)
    case usernameDiscriminatorCannotBeZero(String)
    case usernameDiscriminatorCannotBeSingleDigit(String)
    case usernameDiscriminatorCannotHaveLeadingZeros(String)
    case usernameDiscriminatorTooLarge(String)
    case ioError(String)
    case invalidMediaInput(String)
    case unsupportedMediaInput(String)
    case callbackError(String)
    case webSocketError(String)
    case connectionTimeoutError(String)
    case requestTimeoutError(String)
    case connectionFailed(String)
    case networkProtocolError(String)
    case cdsiInvalidToken(String)
    case rateLimitedError(retryAfter: TimeInterval, message: String)
    case rateLimitChallengeError(
        token: String,
        options: Set<ChallengeOption>,
        retryAfter: TimeInterval?,
        message: String
    )
    case svrDataMissing(String)
    case svrRestoreFailed(triesRemaining: UInt32, message: String)
    case svrRotationMachineTooManySteps(String)
    case svrRequestFailed(String)
    case chatServiceInactive(String)
    case appExpired(String)
    case deviceDeregistered(String)
    case connectionInvalidated(String)
    case connectedElsewhere(String)
    case possibleCaptiveNetwork(String)
    case keyTransparencyError(String)
    case keyTransparencyVerificationFailed(String)
    case requestUnauthorized(String)
    case mismatchedDevices(entries: [MismatchedDeviceEntry], message: String)
    case serviceIdNotFound(String)
    case deviceIdNotFound(String)
    case uploadTooLarge(String)
    case usernameNotAvailable(String)
    case usernameNotSet(String)
    case usernameReservationNotFound(String)
    case invalidReceipt(String)
    case missingBackupId(String)
    case receiptCredentialErrorPaymentStillProcessing(String)
    case receiptCredentialErrorPaymentRequired(chargeFailure: ChargeFailure?, message: String)
    case receiptCredentialErrorPaymentNotFound(String)
    case receiptCredentialErrorReceiptAlreadyIssued(String)
    case tooManyTotpKeys(String)
    case tooManyMfaKeys(String)
    case mfaNotVerified(String)
    case mfaKeyNotFound(String)
    case webAuthnRegistrationUnsuccessful(String)
    case profileNotFound(String)
    case receiptAlreadyRedeemed(String)
    case invalidAvatarUploadCredentialPresentation(String)
    case accountMissingZkCredentialKey(String)
    case setProfileInvalidProfile(profileValidationError: ProfileValidationError, message: String)
    case setProfileExpectedDataWriteConflict(String)
    case setProfileExpectedVersionWriteConflict(currentProfileVersion: ProfileKeyVersion?, message: String)
    case setProfilePaymentsForbiddenInRegion(String)
    case profileCantBeDecoded(String)
    case invalidDonationSelection(String)
    case invalidDonationPermit(String)
    case phoneNumberMismatch(String)
    case provisioningAddressNotFound(String)
    case provisioningSessionExpired(String)
    case provisioningPublicKeyMismatch(String)

    case unknown(UInt32, String)

    @available(*, unavailable, renamed: "mfaNotVerified(_:)")
    public static func oneTimePasswordNotVerified() {}
}

internal typealias SignalFfiErrorRef = OpaquePointer

internal func convertError(_ error: SignalFfiErrorRef?) -> Error? {
    // It would be *slightly* more efficient for checkError to call convertError,
    // instead of the other way around. However, then it would be harder to implement
    // checkError, since some of the conversion operations can themselves throw.
    // So this is more maintainable.
    do {
        try checkError(error)
        return nil
    } catch let thrownError {
        return thrownError
    }
}

internal func checkError(_ error: SignalFfiErrorRef?) throws {
    guard let error = error else { return }

    let errType = signal_error_get_type(error)
    // If this actually throws we'd have an infinite loop before we hit the 'try!'.
    let errStr = try! invokeFnReturningString {
        signal_error_get_message($0, error)
    }
    defer { signal_error_free(error) }

    switch SignalErrorCode(errType) {
    case SignalErrorCodeCancelled:
        // Special case: don't use SignalError for this one.
        throw CancellationError()
    case SignalErrorCodeInvalidState:
        throw SignalError.invalidState(errStr)
    case SignalErrorCodeInternalError:
        throw SignalError.internalError(errStr)
    case SignalErrorCodeNullParameter:
        throw SignalError.nullParameter(errStr)
    case SignalErrorCodeInvalidArgument:
        throw SignalError.invalidArgument(errStr)
    case SignalErrorCodeInvalidType:
        throw SignalError.invalidType(errStr)
    case SignalErrorCodeInvalidUtf8String:
        throw SignalError.invalidUtf8String(errStr)
    case SignalErrorCodeProtobufError:
        throw SignalError.protobufError(errStr)
    case SignalErrorCodeLegacyCiphertextVersion:
        throw SignalError.legacyCiphertextVersion(errStr)
    case SignalErrorCodeUnknownCiphertextVersion:
        throw SignalError.unknownCiphertextVersion(errStr)
    case SignalErrorCodeUnrecognizedMessageVersion:
        throw SignalError.unrecognizedMessageVersion(errStr)
    case SignalErrorCodeInvalidMessage:
        throw SignalError.invalidMessage(errStr)
    case SignalErrorCodeFingerprintParsingError:
        throw SignalError.fingerprintParsingError(errStr)
    case SignalErrorCodeSealedSenderSelfSend:
        throw SignalError.sealedSenderSelfSend(errStr)
    case SignalErrorCodeInvalidKey:
        throw SignalError.invalidKey(errStr)
    case SignalErrorCodeInvalidSignature:
        throw SignalError.invalidSignature(errStr)
    case SignalErrorCodeInvalidAttestationData:
        throw SignalError.invalidAttestationData(errStr)
    case SignalErrorCodeFingerprintVersionMismatch:
        let theirs = try invokeFnReturningInteger {
            signal_error_get_their_fingerprint_version($0, error)
        }
        let ours = try invokeFnReturningInteger {
            signal_error_get_our_fingerprint_version($0, error)
        }
        throw SignalError.fingerprintVersionMismatch(theirs: theirs, ours: ours)
    case SignalErrorCodeUntrustedIdentity:
        throw SignalError.untrustedIdentity(errStr)
    case SignalErrorCodeInvalidKeyIdentifier:
        throw SignalError.invalidKeyIdentifier(errStr)
    case SignalErrorCodeSessionNotFound:
        throw SignalError.sessionNotFound(errStr)
    case SignalErrorCodeInvalidSession:
        throw SignalError.invalidSession(errStr)
    case SignalErrorCodeInvalidRegistrationId:
        let address: ProtocolAddress = try invokeFnReturningNativeHandle {
            signal_error_get_address($0, error)
        }
        throw SignalError.invalidRegistrationId(address: address, message: errStr)
    case SignalErrorCodeInvalidProtocolAddress:
        let pair = try invokeFnReturningValueByPointer(.init()) {
            signal_error_get_invalid_protocol_address($0, error)
        }
        defer { signal_free_string(pair.first) }
        let name = String(cString: pair.first!)
        throw SignalError.invalidProtocolAddress(name: name, deviceId: pair.second, message: errStr)
    case SignalErrorCodeInvalidSenderKeySession:
        let distributionId = try invokeFnReturningUuid {
            signal_error_get_uuid($0, error)
        }
        throw SignalError.invalidSenderKeySession(distributionId: distributionId, message: errStr)
    case SignalErrorCodeDuplicatedMessage:
        throw SignalError.duplicatedMessage(errStr)
    case SignalErrorCodeVerificationFailure:
        throw SignalError.verificationFailed(errStr)
    case SignalErrorCodeUsernameCannotBeEmpty:
        throw SignalError.nicknameCannotBeEmpty(errStr)
    case SignalErrorCodeUsernameCannotStartWithDigit:
        throw SignalError.nicknameCannotStartWithDigit(errStr)
    case SignalErrorCodeUsernameMissingSeparator:
        throw SignalError.missingSeparator(errStr)
    case SignalErrorCodeUsernameBadDiscriminatorCharacter:
        throw SignalError.badDiscriminatorCharacter(errStr)
    case SignalErrorCodeUsernameBadNicknameCharacter:
        throw SignalError.badNicknameCharacter(errStr)
    case SignalErrorCodeUsernameTooShort:
        throw SignalError.nicknameTooShort(errStr)
    case SignalErrorCodeUsernameTooLong:
        throw SignalError.nicknameTooLong(errStr)
    case SignalErrorCodeUsernameDiscriminatorCannotBeEmpty:
        throw SignalError.usernameDiscriminatorCannotBeEmpty(errStr)
    case SignalErrorCodeUsernameDiscriminatorCannotBeZero:
        throw SignalError.usernameDiscriminatorCannotBeZero(errStr)
    case SignalErrorCodeUsernameDiscriminatorCannotBeSingleDigit:
        throw SignalError.usernameDiscriminatorCannotBeSingleDigit(errStr)
    case SignalErrorCodeUsernameDiscriminatorCannotHaveLeadingZeros:
        throw SignalError.usernameDiscriminatorCannotHaveLeadingZeros(errStr)
    case SignalErrorCodeUsernameDiscriminatorTooLarge:
        throw SignalError.usernameDiscriminatorTooLarge(errStr)
    case SignalErrorCodeUsernameLinkInvalidEntropyDataLength:
        throw SignalError.usernameLinkInvalidEntropyDataLength(errStr)
    case SignalErrorCodeUsernameLinkInvalid:
        throw SignalError.usernameLinkInvalid(errStr)
    case SignalErrorCodeIoError:
        throw SignalError.ioError(errStr)
    case SignalErrorCodeInvalidMediaInput:
        throw SignalError.invalidMediaInput(errStr)
    case SignalErrorCodeUnsupportedMediaInput:
        throw SignalError.unsupportedMediaInput(errStr)
    case SignalErrorCodeCallbackError:
        throw SignalError.callbackError(errStr)
    case SignalErrorCodeWebSocket:
        throw SignalError.webSocketError(errStr)
    case SignalErrorCodeConnectionTimedOut:
        throw SignalError.connectionTimeoutError(errStr)
    case SignalErrorCodeRequestTimedOut:
        throw SignalError.requestTimeoutError(errStr)
    case SignalErrorCodeConnectionFailed:
        throw SignalError.connectionFailed(errStr)
    case SignalErrorCodeNetworkProtocol:
        throw SignalError.networkProtocolError(errStr)
    case SignalErrorCodeCdsiInvalidToken:
        throw SignalError.cdsiInvalidToken(errStr)
    case SignalErrorCodeRateLimited:
        let retryAfterSeconds = try invokeFnReturningInteger {
            signal_error_get_retry_after_seconds($0, error)
        }
        throw SignalError.rateLimitedError(retryAfter: TimeInterval(retryAfterSeconds), message: errStr)
    case SignalErrorCodeRateLimitChallenge:
        let outer_pair = try invokeFnReturningValueByPointer(.init()) {
            signal_error_get_rate_limit_challenge($0, error)
        }
        let pair = outer_pair.first
        let retryAfterRaw = outer_pair.second
        defer {
            signal_free_string(pair.first)
            signal_free_buffer(pair.second.base, pair.second.length)
        }
        let token = String(cString: pair.first)
        let options = UnsafeBufferPointer(start: pair.second.base, count: pair.second.length)
        throw SignalError.rateLimitChallengeError(
            token: token,
            options: Set(try options.lazy.map { try ChallengeOption(fromNative: $0) }),
            retryAfter: (retryAfterRaw < 0) ? nil : TimeInterval(retryAfterRaw),
            message: errStr,
        )
    case SignalErrorCodeSvrDataMissing:
        throw SignalError.svrDataMissing(errStr)
    case SignalErrorCodeSvrRestoreFailed:
        let triesRemaining = try invokeFnReturningInteger {
            signal_error_get_tries_remaining($0, error)
        }
        throw SignalError.svrRestoreFailed(triesRemaining: triesRemaining, message: errStr)
    case SignalErrorCodeSvrRotationMachineTooManySteps:
        throw SignalError.svrRotationMachineTooManySteps(errStr)
    case SignalErrorCodeSvrRequestFailed:
        throw SignalError.svrRequestFailed(errStr)
    case SignalErrorCodeChatServiceInactive:
        throw SignalError.chatServiceInactive(errStr)
    case SignalErrorCodeAppExpired:
        throw SignalError.appExpired(errStr)
    case SignalErrorCodeDeviceDeregistered:
        throw SignalError.deviceDeregistered(errStr)
    case SignalErrorCodeConnectionInvalidated:
        throw SignalError.connectionInvalidated(errStr)
    case SignalErrorCodeConnectedElsewhere:
        throw SignalError.connectedElsewhere(errStr)
    case SignalErrorCodePossibleCaptiveNetwork:
        throw SignalError.possibleCaptiveNetwork(errStr)
    case SignalErrorCodeBackupValidation:
        let unknownFields = try invokeFnReturningStringArray {
            signal_error_get_unknown_fields($0, error)
        }
        // Special case: we have a dedicated type for this one.
        throw MessageBackupValidationError(
            errorMessage: errStr,
            unknownFields: MessageBackupUnknownFields(fields: unknownFields)
        )
    case SignalErrorCodeRegistrationUnknown:
        throw RegistrationError.unknown(errStr)
    case SignalErrorCodeRegistrationInvalidSessionId:
        throw RegistrationError.invalidSessionId(errStr)
    case SignalErrorCodeRegistrationSessionNotFound:
        throw RegistrationError.sessionNotFound(errStr)
    case SignalErrorCodeRegistrationNotReadyForVerification:
        throw RegistrationError.notReadyForVerification(errStr)
    case SignalErrorCodeRegistrationSendVerificationCodeFailed:
        throw RegistrationError.sendVerificationFailed(errStr)
    case SignalErrorCodeRegistrationCodeNotDeliverable:
        let pair = try invokeFnReturningValueByPointer(.init()) {
            signal_error_get_registration_error_not_deliverable($0, error)
        }
        defer { signal_free_string(pair.first) }
        let message = String(cString: pair.first!)
        throw RegistrationError.codeNotDeliverable(message: message, permanentFailure: pair.second)
    case SignalErrorCodeRegistrationSessionUpdateRejected:
        throw RegistrationError.sessionUpdateRejected(errStr)
    case SignalErrorCodeRegistrationCredentialsCouldNotBeParsed:
        throw RegistrationError.credentialsCouldNotBeParsed(errStr)
    case SignalErrorCodeRegistrationDeviceTransferPossible:
        throw RegistrationError.deviceTransferPossible(errStr)
    case SignalErrorCodeRegistrationRecoveryVerificationFailed:
        throw RegistrationError.recoveryVerificationFailed(errStr)
    case SignalErrorCodeRegisterAccountRequestRejected:
        throw RegistrationError.registerAccountRequestRejected(errStr)
    case SignalErrorCodeRegistrationInvalidSession:
        throw RegistrationError.invalidSession(errStr)
    case SignalErrorCodeRegistrationInvalidReceipt:
        throw RegistrationError.invalidReceipt(errStr)
    case SignalErrorCodeRegistrationRecoveryPasswordRequired:
        throw RegistrationError.recoveryPasswordRequired(errStr)
    case SignalErrorCodeRegistrationOneTimePasswordRequired:
        throw RegistrationError.oneTimePasswordRequired(errStr)
    case SignalErrorCodeRegistrationLock:
        var timeRemaining: UInt64 = 0
        var credentials = SignalPairOfCStringPtrCStringPtr()
        try checkError(signal_error_get_registration_lock(&timeRemaining, &credentials, error))
        // Despite the type, username and password are either both present or both absent
        let svr2Username = credentials.first.map { username in
            defer { signal_free_string(username) }
            return String(cString: username)
        }
        let svr2Password = credentials.second.map { password in
            defer { signal_free_string(password) }
            return String(cString: password)
        }

        throw RegistrationError.registrationLock(
            timeRemaining: TimeInterval(timeRemaining),
            svr2Username: svr2Username,
            svr2Password: svr2Password
        )
    case SignalErrorCodeKeyTransparencyError:
        throw SignalError.keyTransparencyError(errStr)
    case SignalErrorCodeKeyTransparencyVerificationFailed:
        throw SignalError.keyTransparencyVerificationFailed(errStr)
    case SignalErrorCodeRequestUnauthorized:
        throw SignalError.requestUnauthorized(errStr)
    case SignalErrorCodeMismatchedDevices:
        var entries = SignalOwnedBufferOfFfiMismatchedDevicesError()
        try checkError(signal_error_get_mismatched_device_errors(&entries, error))
        defer { signal_free_list_of_mismatched_device_errors(entries) }
        throw SignalError.mismatchedDevices(
            entries: UnsafeBufferPointer(start: entries.base, count: entries.length).map { MismatchedDeviceEntry($0) },
            message: errStr
        )
    case SignalErrorCodeServiceIdNotFound:
        throw SignalError.serviceIdNotFound(errStr)
    case SignalErrorCodeDeviceIdNotFound:
        throw SignalError.deviceIdNotFound(errStr)
    case SignalErrorCodeUploadTooLarge:
        throw SignalError.uploadTooLarge(errStr)
    case SignalErrorCodeUsernameNotAvailable:
        throw SignalError.usernameNotAvailable(errStr)
    case SignalErrorCodeUsernameNotSet:
        throw SignalError.usernameNotSet(errStr)
    case SignalErrorCodeUsernameReservationNotFound:
        throw SignalError.usernameReservationNotFound(errStr)
    case SignalErrorCodeInvalidReceipt:
        throw SignalError.invalidReceipt(errStr)
    case SignalErrorCodeMissingBackupId:
        throw SignalError.missingBackupId(errStr)
    case SignalErrorCodeReceiptCredentialErrorPaymentStillProcessing:
        throw SignalError.receiptCredentialErrorPaymentStillProcessing(errStr)
    case SignalErrorCodeReceiptCredentialErrorPaymentRequired:
        let chargeFailure = try NativeNice.Error_GetChargeFailure(err: error)
        throw SignalError.receiptCredentialErrorPaymentRequired(
            chargeFailure: chargeFailure,
            message: errStr
        )
    case SignalErrorCodeReceiptCredentialErrorPaymentNotFound:
        throw SignalError.receiptCredentialErrorPaymentNotFound(errStr)
    case SignalErrorCodeReceiptCredentialErrorReceiptAlreadyIssued:
        throw SignalError.receiptCredentialErrorReceiptAlreadyIssued(errStr)
    case SignalErrorCodeTooManyTotpKeys:
        throw SignalError.tooManyTotpKeys(errStr)
    case SignalErrorCodeTooManyMfaKeys:
        throw SignalError.tooManyMfaKeys(errStr)
    case SignalErrorCodeMfaNotVerified:
        throw SignalError.mfaNotVerified(errStr)
    case SignalErrorCodeMfaKeyNotFound:
        throw SignalError.mfaKeyNotFound(errStr)
    case SignalErrorCodeWebAuthnRegistrationUnsuccessful:
        throw SignalError.webAuthnRegistrationUnsuccessful(errStr)
    case SignalErrorCodeProfileNotFound:
        throw SignalError.profileNotFound(errStr)
    case SignalErrorCodeReceiptAlreadyRedeemed:
        throw SignalError.receiptAlreadyRedeemed(errStr)
    case SignalErrorCodeInvalidAvatarUploadCredentialPresentation:
        throw SignalError.invalidAvatarUploadCredentialPresentation(errStr)
    case SignalErrorCodeAccountMissingZkCredentialKey:
        throw SignalError.accountMissingZkCredentialKey(errStr)
    case SignalErrorCodeSetProfileInvalidProfile:
        let e = try NativeNice.Error_GetProfileValidationError(err: error)
        let eConverted: ProfileValidationError
        switch e {
        case .fieldTooLong(let field, let len, let maxLen):
            eConverted = .fieldTooLong(field: field, len: Int(len), maxLen: Int(maxLen))
        case .avatarUrlInvalid:
            eConverted = .avatarUrlInvalid
        }
        throw SignalError.setProfileInvalidProfile(profileValidationError: eConverted, message: errStr)
    case SignalErrorCodeSetProfileExpectedDataWriteConflict:
        throw SignalError.setProfileExpectedDataWriteConflict(errStr)
    case SignalErrorCodeSetProfileExpectedVersionWriteConflict:
        let v = try NativeNice.Error_GetCurrentProfileVersion(err: error)
        throw SignalError.setProfileExpectedVersionWriteConflict(currentProfileVersion: v, message: errStr)
    case SignalErrorCodeSetProfilePaymentsForbiddenInRegion:
        throw SignalError.setProfilePaymentsForbiddenInRegion(errStr)
    case SignalErrorCodeProfileCantBeDecoded:
        throw SignalError.profileCantBeDecoded(errStr)
    case SignalErrorCodeInvalidDonationSelection:
        throw SignalError.invalidDonationSelection(errStr)
    case SignalErrorCodeInvalidDonationPermit:
        throw SignalError.invalidDonationPermit(errStr)
    case SignalErrorCodePhoneNumberMismatch:
        throw SignalError.phoneNumberMismatch(errStr)
    case SignalErrorCodeProvisioningAddressNotFound:
        throw SignalError.provisioningAddressNotFound(errStr)
    case SignalErrorCodeProvisioningSessionExpired:
        throw SignalError.provisioningSessionExpired(errStr)
    case SignalErrorCodeProvisioningPublicKeyMismatch:
        throw SignalError.provisioningPublicKeyMismatch(errStr)
    default:
        throw SignalError.unknown(errType, errStr)
    }
}

internal func failOnError(_ error: SignalFfiErrorRef?) {
    failOnError { try checkError(error) }
}

internal func failOnError<Result>(_ fn: () throws -> Result, file: StaticString = #file, line: UInt32 = #line) -> Result
{
    do {
        return try fn()
    } catch {
        guard let loggerBridge = LoggerBridge.shared else {
            fatalError("unexpected error: \(error)", file: file, line: UInt(line))
        }
        "unexpected error: \(error)".withCString {
            loggerBridge.logger.logFatal(file: String(describing: file), line: line, message: $0)
        }
    }
}
