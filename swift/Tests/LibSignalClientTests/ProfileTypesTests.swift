//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

// These testing endpoints aren't generated in device builds, to save on code size.
#if !os(iOS) || targetEnvironment(simulator)

@testable import LibSignalClient
import Foundation
import SignalFfi
import Testing

struct ProfileTypesTests {
    @Test
    func testAvatarCdnURlValidationConfig() throws {
        let config = try AvatarCdnUrlValidationConfig.fromUrlPrefixes(["https://example.com/"])
        #expect(config.validate(url: "https://not.example.com/foo.png") == false)
        #expect(config.validate(url: "https://example.com/foo.png") == true)
    }
}

#endif
