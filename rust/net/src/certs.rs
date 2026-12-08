//
// Copyright 2023 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

pub use libsignal_net_infra::certs::RootCertificates;

pub const SIGNAL_ROOT_CERTIFICATES: RootCertificates = RootCertificates::FromStaticDers(&[
    // Signal Messenger root, valid through 2032-01-24.
    include_bytes!("../res/signal.cer"),
    // Signal Messenger Ed25519 root, valid through 2036-06-16.
    include_bytes!("../res/signal-ed25519.cer"),
    // Signal Messenger ML-DSA-87 root, valid through 2036-12-04.
    include_bytes!("../res/signal-mldsa-87.cer"),
]);

// GIAG2 cert plus root certs from pki.goog
pub const PROXY_G_ROOT_CERTIFICATES: RootCertificates = RootCertificates::FromStaticDers(&[
    include_bytes!("../res/GIAG2.cer"),
    include_bytes!("../res/GSR2.cer"),
    include_bytes!("../res/GSR4.cer"),
    include_bytes!("../res/GTSR1.cer"),
    include_bytes!("../res/GTSR2.cer"),
    include_bytes!("../res/GTSR3.cer"),
    include_bytes!("../res/GTSR4.cer"),
]);
