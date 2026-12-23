//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import XCTest

@testable import LibSignalClient

// These testing endpoints aren't generated in device builds, to save on code size.
#if !os(iOS) || targetEnvironment(simulator)

class UnauthKeysServiceTests: UnauthChatServiceTestBase<any UnauthKeysService> {
    override class var selector: SelectorCheck { .keys }

    func testGetPreKeys() async throws {
        try await testGrpcCases(
            try NativeTestingNice.TESTING_UnauthGetPreKeysTests(),
            invoke: { api, request in
                let auth: UserBasedAuthorization =
                    switch request.auth {
                    case .accessKey(let key):
                        .accessKey(key)
                    case .groupSendToken(let token):
                        .groupSend(try GroupSendFullToken(contents: token))
                    case .unrestricted:
                        .unrestrictedUnauthenticatedAccess
                    }
                return try await api.getPreKeys(
                    for: request.target,
                    device: DeviceSpecifier(testingDeviceId: request.deviceId),
                    auth: auth,
                )
            },
            check: checkGetPreKeysResult,
        )
    }

    func testCheckIdentityKeys() async throws {
        try await testGrpcCases(
            try NativeTestingNice.TESTING_CheckIdentityKeysTests(),
            matchFullRequestBody: true,
            invoke: { api, args in
                let entries = args.map { ($0.target, $0.identityKey) }
                return try await api.checkIdentityKeys(entries).collectUntilError()
            },
            check: { (expected: [CheckIdentityKeysOut], actual) in
                var (actualItems, maybeError) = try! actual.get()
                for nextExpected in expected {
                    switch nextExpected {
                    case .item(let nextItem):
                        let actualItem: CheckIdentityKeysItem = actualItems.removeFirst()
                        XCTAssertEqual(nextItem, actualItem)
                    case .invalidDataInStream:
                        if case SignalError.networkProtocolError(_)? = maybeError.take() {
                        } else {
                            XCTFail("expected error not seen: \(maybeError, default: "<none>")")
                        }
                    }
                }
                XCTAssertEqual(actualItems, [])
                XCTAssertNil(maybeError)
            }
        )

    }
}

// MARK: Shared by the tests for UnauthKeysService.getPreKeys and AuthKeysService.getPreKeys

extension DeviceSpecifier {
    init(testingDeviceId deviceId: Int32) {
        self =
            if deviceId < 0 {
                .allDevices
            } else {
                .specificDevice(DeviceId(validating: UInt32(deviceId))!)
            }
    }
}

func checkGetPreKeysResult(
    expected: GetPreKeysOut,
    actual: Result<PreKeysResponse, any Error>,
) {
    switch (expected, actual) {
    case (
        .success(
            let identityKey,
            let bundleCount,
            let unidentifiedAccessKeyFingerprint,
            let unrestrictedUnidentifiedAccess
        ), .success(let result)
    ):
        XCTAssertEqual(identityKey, result.identityKey.serialize())
        XCTAssertEqual(Int(bundleCount), result.preKeyBundles.count)
        XCTAssertEqual(unidentifiedAccessKeyFingerprint, result.unidentifiedAccessKeyFingerprint)
        XCTAssertEqual(unrestrictedUnidentifiedAccess, result.unrestrictedUnidentifiedAccess)
    case (.notFound, .failure(SignalError.serviceIdNotFound(_))),
        (.unauthorized, .failure(SignalError.requestUnauthorized(_))),
        (.unexpected, .failure):
        break
    case (_, .success):
        XCTFail("expected getPreKeys to fail")
    case (_, .failure(let error)):
        XCTFail("unexpected getPreKeys error: \(error)")
    }
}

#endif
