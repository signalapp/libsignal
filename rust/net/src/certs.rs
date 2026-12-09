//
// Copyright 2023 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

pub use libsignal_net_infra::certs::RootCertificates;

// Signal Messenger RSA root, valid through 2032-01-24.
const SIGNAL_RSA_ROOT: &[u8] = include_bytes!("../res/signal.cer");
// Signal Messenger Ed25519 root, valid through 2036-06-16.
const SIGNAL_ED25519_ROOT: &[u8] = include_bytes!("../res/signal-ed25519.cer");
// Signal Messenger ML-DSA-87 root, valid through 2036-12-04.
const SIGNAL_MLDSA_87_ROOT: &[u8] = include_bytes!("../res/signal-mldsa-87.cer");

pub(crate) const SIGNAL_ROOT_CERTIFICATES: RootCertificates =
    RootCertificates::FromStaticDers(&[SIGNAL_RSA_ROOT, SIGNAL_ED25519_ROOT, SIGNAL_MLDSA_87_ROOT]);

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ExpireEd25519Root {
    Yes,
    No,
}

impl From<bool> for ExpireEd25519Root {
    fn from(expire: bool) -> Self {
        if expire { Self::Yes } else { Self::No }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ExpireRsaRoot {
    Yes,
    No,
}

impl From<bool> for ExpireRsaRoot {
    fn from(expire: bool) -> Self {
        if expire { Self::Yes } else { Self::No }
    }
}

pub trait SignalRootCertificates: Sized {
    fn signal_root_certs(
        expire_ed25519_root: ExpireEd25519Root,
        expire_rsa_root: ExpireRsaRoot,
    ) -> Self;
}

impl SignalRootCertificates for RootCertificates {
    fn signal_root_certs(
        expire_ed25519_root: ExpireEd25519Root,
        expire_rsa_root: ExpireRsaRoot,
    ) -> Self {
        match (expire_ed25519_root, expire_rsa_root) {
            (ExpireEd25519Root::No, ExpireRsaRoot::No) => SIGNAL_ROOT_CERTIFICATES,
            (ExpireEd25519Root::Yes, ExpireRsaRoot::No) => {
                RootCertificates::FromStaticDers(&[SIGNAL_RSA_ROOT, SIGNAL_MLDSA_87_ROOT])
            }
            (ExpireEd25519Root::No, ExpireRsaRoot::Yes) => {
                RootCertificates::FromStaticDers(&[SIGNAL_ED25519_ROOT, SIGNAL_MLDSA_87_ROOT])
            }
            (ExpireEd25519Root::Yes, ExpireRsaRoot::Yes) => {
                RootCertificates::FromStaticDers(&[SIGNAL_MLDSA_87_ROOT])
            }
        }
    }
}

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

#[cfg(test)]
mod test {
    use test_case::test_matrix;

    use super::*;

    #[test_matrix(
        [ExpireEd25519Root::Yes, ExpireEd25519Root::No],
        [ExpireRsaRoot::Yes, ExpireRsaRoot::No]
    )]
    fn signal_root_certs_drops_only_expired_roots(
        expire_ed25519_root: ExpireEd25519Root,
        expire_rsa_root: ExpireRsaRoot,
    ) {
        let RootCertificates::FromStaticDers(ders) =
            RootCertificates::signal_root_certs(expire_ed25519_root, expire_rsa_root)
        else {
            panic!("expected static DERs");
        };
        let keep_ed25519 = expire_ed25519_root == ExpireEd25519Root::No;
        let keep_rsa = expire_rsa_root == ExpireRsaRoot::No;

        assert_eq!(ders.contains(&SIGNAL_ED25519_ROOT), keep_ed25519);
        assert_eq!(ders.contains(&SIGNAL_RSA_ROOT), keep_rsa);
        assert!(ders.contains(&SIGNAL_MLDSA_87_ROOT));
        assert_eq!(
            ders.len(),
            1 + usize::from(keep_ed25519) + usize::from(keep_rsa)
        );
    }
}
