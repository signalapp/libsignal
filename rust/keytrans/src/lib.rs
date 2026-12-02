//
// Copyright 2024 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

#![warn(clippy::unwrap_used)]

mod commitments;
mod guide;
mod implicit;
mod left_balanced;
mod log;
mod prefix;
mod proto;
mod verify;
mod vrf;

use std::collections::HashMap;
use std::fmt::{Debug, Formatter};
use std::time::SystemTime;

pub use ed25519_dalek::VerifyingKey;
use itertools::Itertools;
pub use proto::{
    ChatMonitorResponse, CondensedTreeSearchResponse,
    DistinguishedResponse as ChatDistinguishedResponse, FullAuditorTreeHead, FullTreeHead,
    MonitorKey, MonitorProof, MonitorRequest, MonitorResponse,
    SearchResponse as ChatSearchResponse, Signature, StoredAccountData, StoredMonitoringData,
    StoredTreeHead, TreeHead, UpdateRequest, UpdateResponse,
};
pub use verify::Error;
use verify::{verify_monitor, verify_search};
pub use vrf::PublicKey as VrfPublicKey;

use crate::proto::AuditorTreeHead;

/// Upper bound on the number of leaves accepted by the tree math.
///
/// Tree math in [`crate::implicit`] and [`crate::log`] performs arithmetic
/// like `2*(n-1)+1` that would overflow for `n > 2^63`. Bounding the number of
/// leaves at `2^62` keeps all such arithmetic safely within `u64`.
pub(crate) const MAX_TREE_SIZE: u64 = 1u64 << 62;

/// A number of leaves that has been checked against [`MAX_TREE_SIZE`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct TreeSize(u64);

impl TreeSize {
    pub(crate) fn new(n: u64) -> Option<Self> {
        (n != 0 && n <= MAX_TREE_SIZE).then_some(Self(n))
    }

    pub(crate) fn get(self) -> u64 {
        self.0
    }

    #[cfg(test)]
    pub(crate) fn for_test(n: u64) -> Self {
        Self::new(n).expect("valid tree size")
    }
}

/// A half-open search range `[start, n)` with `start < n <= MAX_TREE_SIZE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SearchRange {
    start: u64,
    n: TreeSize,
}

impl SearchRange {
    pub(crate) fn new(start: u64, n: TreeSize) -> Option<Self> {
        (start < n.get()).then_some(Self { start, n })
    }

    pub(crate) fn start(self) -> u64 {
        self.start
    }

    pub(crate) fn n(self) -> u64 {
        self.n.get()
    }

    pub(crate) fn size(self) -> TreeSize {
        self.n
    }

    pub(crate) fn contains(self, x: u64) -> bool {
        (self.start..self.n.get()).contains(&x)
    }

    #[cfg(test)]
    pub(crate) fn for_test(start: u64, n: u64) -> Self {
        Self::new(start, TreeSize::for_test(n)).expect("valid range")
    }
}

/// The keys of the third parties in a third-party deployment mode. There is
/// always at least one.
#[derive(PartialEq, Clone)]
pub struct VerifyingKeys(Vec<VerifyingKey>);

impl VerifyingKeys {
    // Panics if `keys` is empty. The keys come from the hardcoded environment.
    pub fn new(keys: impl IntoIterator<Item = VerifyingKey>) -> Self {
        let keys = Vec::from_iter(keys);
        assert!(!keys.is_empty(), "at least one key is required");
        Self(keys)
    }

    pub(crate) fn iter(&self) -> impl ExactSizeIterator<Item = &VerifyingKey> {
        self.0.iter()
    }
}

/// DeploymentMode specifies the way that a transparency log is deployed.
#[derive(PartialEq, Clone)]
pub enum DeploymentMode {
    ContactMonitoring,
    ThirdPartyManagement(VerifyingKeys),
    ThirdPartyAuditing(VerifyingKeys),
}

impl DeploymentMode {
    fn byte(&self) -> u8 {
        match self {
            DeploymentMode::ContactMonitoring => 1,
            DeploymentMode::ThirdPartyManagement(_) => 2,
            DeploymentMode::ThirdPartyAuditing(_) => 3,
        }
    }

    fn get_associated_keys(&self) -> Option<&VerifyingKeys> {
        match self {
            DeploymentMode::ContactMonitoring => None,
            DeploymentMode::ThirdPartyManagement(keys)
            | DeploymentMode::ThirdPartyAuditing(keys) => Some(keys),
        }
    }
}

impl Debug for Signature {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signature")
            .field("auditor_public_key", &hex::encode(&self.auditor_public_key))
            .field("signature", &hex::encode(&self.signature))
            .finish()
    }
}

impl Debug for TreeHead {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TreeHead")
            .field("tree_size", &self.tree_size)
            .field("timestamp", &self.timestamp)
            .field("signatures", &self.signatures.iter().collect::<Vec<_>>())
            .finish()
    }
}

pub type TreeRoot = [u8; 32];

#[derive(Clone, PartialEq)]
pub struct LastTreeHead(pub TreeHead, pub TreeRoot);

impl Debug for LastTreeHead {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("LastTreeHead")
            .field(&self.0)
            .field(&hex::encode(self.1))
            .finish()
    }
}

impl StoredTreeHead {
    pub fn into_last_tree_head(self) -> Option<LastTreeHead> {
        let StoredTreeHead {
            tree_head,
            root,
            stored_at_ms: _,
        } = self;
        Some(LastTreeHead(tree_head?, root.try_into().ok()?))
    }
}

impl LastTreeHead {
    pub fn into_stored(self, stored_at: SystemTime) -> StoredTreeHead {
        let stored_at_ms = stored_at
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("valid SystemTime")
            .as_millis()
            .try_into()
            .expect("enough millis since UNIX_EPOCH");
        let LastTreeHead(head, root) = self;
        StoredTreeHead {
            tree_head: Some(head),
            root: root.into(),
            stored_at_ms,
        }
    }
}

#[derive(Default, Debug, Clone)]
pub struct SearchContext<'a> {
    pub last_tree_head: Option<&'a LastTreeHead>,
    pub last_distinguished_tree_head: Option<&'a LastTreeHead>,
    pub data: Option<MonitoringData>,
}

#[derive(Debug)]
pub struct MonitorContext<'a> {
    pub last_tree_head: Option<&'a LastTreeHead>,
    pub last_distinguished_tree_head: &'a LastTreeHead,
    pub data: HashMap<Vec<u8>, MonitoringData>,
}

#[derive(Clone, Debug)]
pub struct VerifiedSearchResult {
    pub value: Vec<u8>,
    pub state_update: SearchStateUpdate,
}

impl VerifiedSearchResult {
    pub fn tree_root(&self) -> &TreeRoot {
        &self.state_update.tree_root
    }

    pub fn are_all_roots_equal<'b>(
        &self,
        tail: impl IntoIterator<Item = Option<&'b Self>>,
    ) -> bool {
        let mut all_roots_are_equal = true;
        for other in tail.into_iter().flatten() {
            all_roots_are_equal &= self.tree_root() == other.tree_root();
        }
        all_roots_are_equal
    }
}

/// A collection of updates needed to be performed on a local state following
/// the verification of a key transparency operation.
///
/// The data field may be empty if no local data needs updating.
#[derive(Clone, Debug)]
pub struct LocalStateUpdate<T> {
    pub tree_head: TreeHead,
    pub tree_root: TreeRoot,
    pub monitoring_data: T,
}

pub type SearchStateUpdate = LocalStateUpdate<Option<MonitoringData>>;
pub type MonitorStateUpdate = LocalStateUpdate<HashMap<Vec<u8>, MonitoringData>>;

/// PublicConfig wraps the cryptographic keys needed to interact with a
/// transparency tree.
#[derive(Clone)]
pub struct PublicConfig {
    pub mode: DeploymentMode,
    pub signature_key: VerifyingKey,
    pub vrf_key: vrf::PublicKey,
}

/// Search request trimmed to only the parts needed for verification.
#[derive(Clone)]
pub struct SlimSearchRequest {
    pub search_key: Vec<u8>,
    pub version: Option<u32>,
}

impl SlimSearchRequest {
    pub fn new(search_key: Vec<u8>) -> Self {
        Self {
            search_key,
            version: None,
        }
    }
}

/// Self-sufficient key transparency search response.
///
/// In order to produce a consistent result chat server returns three [`CondensedTreeSearchResponse`]
/// with a single [`FullTreeHead`], however each such response is individually verifiable. This type
/// re-creates the original self-sufficient search response.
#[derive(Clone, Debug)]
pub struct FullSearchResponse<'a> {
    pub condensed: CondensedTreeSearchResponse,
    pub tree_head: &'a FullTreeHead,
}

impl<'a> FullSearchResponse<'a> {
    pub fn new(condensed: CondensedTreeSearchResponse, tree_head: &'a FullTreeHead) -> Self {
        Self {
            condensed,
            tree_head,
        }
    }
}

/// Key transparency main API entrypoint
#[derive(Clone)]
pub struct KeyTransparency {
    /// Key transparency system configuration
    pub config: PublicConfig,
}

impl KeyTransparency {
    /// Checks that the output of a Search operation is valid and updates the
    /// client's stored data. `res.value.value` may only be consumed by the
    /// application if this function returns successfully.
    pub fn verify_search(
        &self,
        request: SlimSearchRequest,
        response: FullSearchResponse,
        context: SearchContext,
        force_monitor: bool,
        now: SystemTime,
    ) -> Result<VerifiedSearchResult, verify::Error> {
        let unverified_value = response.condensed.value.as_ref().map(|v| v.value.clone());
        let state_update =
            verify_search(&self.config, request, response, context, force_monitor, now)?;
        let verified_value = unverified_value.ok_or(Error::RequiredFieldMissing("update value"))?;
        Ok(VerifiedSearchResult {
            value: verified_value,
            state_update,
        })
    }

    /// Checks that the output of a Monitor operation is valid and updates the
    /// client's stored data.
    pub fn verify_monitor<'a>(
        &'a self,
        request: &'a MonitorRequest,
        response: &'a MonitorResponse,
        context: MonitorContext,
        now: SystemTime,
    ) -> Result<MonitorStateUpdate, verify::Error> {
        verify_monitor(&self.config, request, response, context, now)
    }
}

/// MonitoringData is the structure retained for each key in the KT server being
/// monitored.
#[derive(Eq, PartialEq, Clone)]
pub struct MonitoringData {
    /// The VRF output on the search key.
    pub index: [u8; 32],
    /// The initial position of the key in the log.
    pub pos: u64,
    /// Map from position in log to observed version.
    pub ptrs: HashMap<u64, u32>,
    /// Whether this client owns the key.
    pub owned: bool,
    /// Search key
    pub search_key: Vec<u8>,
    /// Greatest counter observed in any proof step received for this search
    /// key.
    ///
    /// It includes counter values only present in frontier nodes that
    /// are _not_ used in the monitoring path (only covers the ancestor nodes)
    /// Tracked separately from `ptrs` to keep the monitoring algorithm
    /// unmodified and following the spec precisely.
    ///
    /// Max observed version is only used for the early version change
    /// detection in `libsignal_net_chat::api::keytrans::monitor_and_search`.
    /// Without it the version change will only be detected by monitor after
    /// the tree root has moved to a node that includes the update, which
    /// requires the log to grow by a lot.
    pub max_observed_version: u32,
}

impl Debug for MonitoringData {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let Self {
            index,
            pos,
            ptrs,
            owned,
            search_key,
            max_observed_version,
        } = self;

        let redact_bytes = |bytes: &[u8]| {
            let redacted = if let Some(last) = bytes.last_chunk::<2>() {
                // 2 bytes -> hex -> 4 characters -> [1..] -> 3 characters
                hex::encode(last)[1..].to_owned()
            } else {
                "".to_owned()
            };
            ["[REDACTED]", &redacted].join(" ...")
        };

        f.debug_struct("MonitoringData")
            .field("index", &redact_bytes(index))
            .field("pos", &pos)
            .field("ptrs", &ptrs)
            .field("owned", &owned)
            .field("search_key", &redact_bytes(search_key))
            .field("max_observed_version", &max_observed_version)
            .finish()
    }
}

impl MonitoringData {
    /// Returns the smallest tree size at which one of the monitored positions
    /// gets a new parent to its right, which is when monitoring next has
    /// something to check.
    ///
    /// Returns `None` if there are no entries, or if one of them lies far
    /// outside any tree.
    pub fn next_monitor(&self) -> Option<u64> {
        implicit::next_monitor(&self.entries())
    }

    /// The log positions with an observed version of the key, in ascending
    /// order.
    pub fn entries(&self) -> Vec<u64> {
        let mut out: Vec<u64> = self.ptrs.keys().copied().collect();
        out.sort();
        out
    }

    /// The largest known log position for the given search key.
    pub fn latest_log_position(&self) -> u64 {
        self.ptrs
            .keys()
            .max()
            .copied()
            .expect("at least one version must be present")
    }

    /// The greatest known version of the search key.
    pub fn greatest_version(&self) -> u32 {
        *self
            .ptrs
            .values()
            .chain([&self.max_observed_version])
            .max()
            .expect("at least one version must be present")
    }
}

impl MonitoringData {
    fn into_stored(self, search_key: Vec<u8>) -> StoredMonitoringData {
        let Self {
            index,
            pos,
            ptrs,
            owned,
            // Prefer the search key provided as argument.
            search_key: _,
            max_observed_version,
        } = self;
        StoredMonitoringData {
            index: index.into(),
            pos,
            ptrs,
            owned,
            search_key,
            max_observed_version,
        }
    }
}

impl TryFrom<StoredMonitoringData> for MonitoringData {
    type Error = Error;

    // Stored values come from disk, so this checks them before the rest of
    // the crate relies on them.
    fn try_from(value: StoredMonitoringData) -> Result<Self, Self::Error> {
        let StoredMonitoringData {
            index,
            pos,
            ptrs,
            owned,
            search_key,
            max_observed_version,
        } = value;
        let index: [u8; 32] = index
            .try_into()
            .map_err(|_| Error::BadData("stored monitoring index is not 32 bytes".to_string()))?;
        if pos >= MAX_TREE_SIZE {
            return Err(Error::BadData(
                "stored monitoring position is out of range".to_string(),
            ));
        }
        if ptrs.is_empty() {
            return Err(Error::BadData(
                "stored monitoring data has no pointers".to_string(),
            ));
        }
        if ptrs.keys().any(|p| *p < pos || *p >= MAX_TREE_SIZE) {
            return Err(Error::BadData(
                "stored monitoring pointer is out of range".to_string(),
            ));
        }
        Ok(Self {
            index,
            pos,
            ptrs,
            owned,
            search_key,
            max_observed_version,
        })
    }
}

/// An in-memory representation of the [`StoredAccountData`] with correct optionality of the fields
#[derive(Debug, Clone, PartialEq)]
pub struct AccountData {
    pub aci: MonitoringData,
    pub e164: Option<MonitoringData>,
    pub username_hash: Option<MonitoringData>,
    pub last_tree_head: LastTreeHead,
}

impl TryFrom<StoredAccountData> for AccountData {
    type Error = Error;

    fn try_from(stored: StoredAccountData) -> Result<Self, Self::Error> {
        let StoredAccountData {
            aci,
            e164,
            username_hash,
            last_tree_head,
        } = stored;
        let last_tree_head = last_tree_head.ok_or(Error::RequiredFieldMissing("last_tree_head"))?;
        Ok(Self {
            aci: aci
                .map(MonitoringData::try_from)
                .transpose()?
                .ok_or(Error::RequiredFieldMissing("aci"))?,
            e164: e164.map(MonitoringData::try_from).transpose()?,
            username_hash: username_hash.map(MonitoringData::try_from).transpose()?,
            last_tree_head: last_tree_head
                .into_last_tree_head()
                .ok_or_else(|| Error::BadData("stored last tree head is malformed".to_string()))?,
        })
    }
}

impl AccountData {
    pub fn into_stored(
        self,
        aci_search_key: Vec<u8>,
        e164_search_key: Option<Vec<u8>>,
        username_hash_search_key: Option<Vec<u8>>,
        stored_at: SystemTime,
    ) -> StoredAccountData {
        let AccountData {
            aci,
            e164,
            username_hash,
            last_tree_head,
        } = self;
        let aci = aci.into_stored(aci_search_key);
        let e164 = e164
            .zip(e164_search_key)
            .map(|(data, key)| data.into_stored(key));
        let username_hash = username_hash
            .zip(username_hash_search_key)
            .map(|(data, key)| data.into_stored(key));
        let last_tree_head = last_tree_head.into_stored(stored_at);

        StoredAccountData {
            aci: Some(aci),
            e164,
            username_hash,
            last_tree_head: Some(last_tree_head),
        }
    }
}

/// Wraps a regular TreeHead, but guarantees there is exactly one value in its signatures field.
#[derive(Debug, Clone)]
struct SingleSignatureTreeHead(TreeHead);

trait VerifiableTreeHead {
    fn tree_size(&self) -> u64;
    fn timestamp(&self) -> i64;
    fn signature_bytes(&self) -> &[u8];

    fn to_signable_header(
        &self,
        root: &[u8; 32],
        config: &PublicConfig,
        maybe_auditor_key: Option<&VerifyingKey>,
    ) -> Vec<u8> {
        fn serialize_key(buffer: &mut Vec<u8>, key_material: &[u8], key_kind: &str) {
            let key_len = u16::try_from(key_material.len())
                .unwrap_or_else(|_| panic!("{} {}", key_kind, "key is too long to be encoded"));
            buffer.extend_from_slice(&key_len.to_be_bytes());
            buffer.extend_from_slice(key_material);
        }

        let mut buf = vec![];

        buf.extend_from_slice(&[0, 0]); // Ciphersuite
        buf.push(config.mode.byte()); // Deployment mode

        serialize_key(&mut buf, config.signature_key.as_bytes(), "signature");
        serialize_key(&mut buf, config.vrf_key.as_bytes(), "VRF");

        // If config only had a single auditor key, we could have just used that.
        // But as there can be many we should at least avoid a silly mistake of not
        // passing an auditor key if the mode requires it.
        debug_assert_eq!(
            maybe_auditor_key.is_some(),
            config.mode.get_associated_keys().is_some()
        );

        if let Some(key) = maybe_auditor_key {
            debug_assert!(
                config
                    .mode
                    .get_associated_keys()
                    .is_some_and(|keys| keys.iter().contains(key)),
                "unknown auditor key"
            );
            serialize_key(&mut buf, key.as_bytes(), "third party signature")
        }

        buf.extend_from_slice(&self.tree_size().to_be_bytes()); // Tree size
        buf.extend_from_slice(&self.timestamp().to_be_bytes()); // Timestamp
        buf.extend_from_slice(root); // Root hash

        buf
    }
}

impl VerifiableTreeHead for SingleSignatureTreeHead {
    fn tree_size(&self) -> u64 {
        self.0.tree_size
    }

    fn timestamp(&self) -> i64 {
        self.0.timestamp
    }

    fn signature_bytes(&self) -> &[u8] {
        &self
            .0
            .signatures
            .first()
            .expect("guaranteed by construction")
            .signature
    }
}

impl VerifiableTreeHead for AuditorTreeHead {
    fn tree_size(&self) -> u64 {
        self.tree_size
    }

    fn timestamp(&self) -> i64 {
        self.timestamp
    }

    fn signature_bytes(&self) -> &[u8] {
        &self.signature
    }
}

impl TreeHead {
    /// Takes a tree head with multiple signatures and turns it into a vector of
    /// more conventional single-signature tree heads.
    ///
    /// The matching is based on the given auditor public keys. Note that it is
    /// _not_ signed by an auditor, it is signed by the server but auditor's
    /// public key is part of the data being signed (see
    /// [`VerifiableTreeHead::to_signable_header`]).
    ///
    /// It is possible that the source tree head will not contain all the
    /// matching signatures. In that case the function will return `None`,
    /// deciding whether to treat it an error or not is left to the caller.
    fn to_single_signature_tree_heads<'a>(
        &self,
        keys: &'a VerifyingKeys,
    ) -> Option<Vec<(&'a VerifyingKey, SingleSignatureTreeHead)>> {
        // We expect to have signatures for all the auditor keys that we are configured with.
        find_matching(
            keys.iter(),
            self.signatures.iter(),
            |key, sig| key.as_bytes().as_slice() == sig.auditor_public_key.as_slice(),
            |key, sig| (key, self.with_signature(sig)),
        )
    }

    /// Returns the tree head with its one signature, for `ContactMonitoring`
    /// mode, where there are no auditor keys and the server signs the tree
    /// head once.
    ///
    /// Returns `None` if there is not exactly one signature.
    fn to_single_signature_tree_head(&self) -> Option<SingleSignatureTreeHead> {
        // The signed data has no auditor key, so `auditor_public_key` is not
        // checked.
        let [sig] = self.signatures.as_slice() else {
            return None;
        };
        Some(self.with_signature(sig))
    }

    fn with_signature(&self, sig: &Signature) -> SingleSignatureTreeHead {
        SingleSignatureTreeHead(TreeHead {
            tree_size: self.tree_size,
            timestamp: self.timestamp,
            signatures: vec![sig.clone()],
        })
    }
}

impl FullTreeHead {
    pub fn select_auditor_tree_head(
        &self,
        public_key: &VerifyingKey,
    ) -> Option<&FullAuditorTreeHead> {
        self.full_auditor_tree_heads
            .iter()
            .find(|full_head| full_head.public_key.as_slice() == public_key.as_bytes().as_slice())
    }

    pub fn auditor_tree_heads<'a>(
        &'a self,
        keys: impl ExactSizeIterator<Item = &'a VerifyingKey>,
    ) -> Option<Vec<(&'a VerifyingKey, &'a FullAuditorTreeHead)>> {
        find_matching(
            keys,
            self.full_auditor_tree_heads.iter(),
            |key, head| head.public_key.as_slice() == key.as_bytes().as_slice(),
            |key, head| (key, head),
        )
    }
}

/// Matches elements from `xs` to `ys` using an equality predicate and projects
/// each match into a result.
///
/// This function attempts to find a corresponding element in `ys` for every
/// element in `xs` by applying the equality predicate `eq`, and when a match is
/// found, applies the `project` function to create the result. The matching is
/// performed in O(n*m) time by cloning and iterating through `ys` for each
/// element in `xs`, which is acceptable for small collections. Returns `None`
/// if any element from `xs` cannot be matched to an element in `ys`, otherwise
/// returns `Some` containing a vector of all projected pairs in the order they
/// appeared in `xs`.
fn find_matching<'a, 'b, A: 'a, B: 'b, C>(
    xs: impl ExactSizeIterator<Item = &'a A>,
    ys: impl Iterator<Item = &'b B> + Clone,
    eq: impl Fn(&'a A, &'b B) -> bool,
    project: impl Fn(&'a A, &'b B) -> C,
) -> Option<Vec<C>> {
    debug_assert!(xs.len() <= 10, "quadratic algorithm is being used");
    let mut result = Vec::with_capacity(xs.len());
    for x in xs {
        // Yes, this is O(n*m), but our n and m are both 3 at the time of this writing.
        let y = ys.clone().find(|y| eq(x, *y))?;
        result.push(project(x, y));
    }
    Some(result)
}

#[cfg(test)]
mod test {
    use assert_matches::assert_matches;
    use test_case::test_case;

    use super::*;

    #[test_case(0 => panics "at least one key"; "empty")]
    #[test_case(1; "one")]
    #[test_case(3; "three")]
    fn verifying_keys_new(count: u8) {
        let keys =
            (1..=count).map(|i| ed25519_dalek::SigningKey::from_bytes(&[i; 32]).verifying_key());
        VerifyingKeys::new(keys);
    }

    fn stored_monitoring_data(index_len: usize, pos: u64, ptrs: &[u64]) -> StoredMonitoringData {
        StoredMonitoringData {
            index: vec![0; index_len],
            pos,
            ptrs: ptrs.iter().map(|p| (*p, 1)).collect(),
            owned: true,
            search_key: vec![],
            max_observed_version: 1,
        }
    }

    #[test_case(32, 0, &[0] => matches Ok(_); "valid")]
    #[test_case(0, 0, &[0] => matches Err(Error::BadData(_)); "empty index")]
    #[test_case(31, 0, &[0] => matches Err(Error::BadData(_)); "short index")]
    #[test_case(33, 0, &[0] => matches Err(Error::BadData(_)); "long index")]
    #[test_case(32, MAX_TREE_SIZE - 1, &[MAX_TREE_SIZE - 1] => matches Ok(_); "largest position")]
    #[test_case(32, MAX_TREE_SIZE, &[MAX_TREE_SIZE] => matches Err(Error::BadData(_)); "position past max")]
    #[test_case(32, 0, &[] => matches Err(Error::BadData(_)); "no pointers")]
    #[test_case(32, 5, &[5] => matches Ok(_); "pointer at position")]
    #[test_case(32, 5, &[4] => matches Err(Error::BadData(_)); "pointer before position")]
    #[test_case(32, 0, &[MAX_TREE_SIZE] => matches Err(Error::BadData(_)); "pointer past max")]
    fn monitoring_data_try_from(
        index_len: usize,
        pos: u64,
        ptrs: &[u64],
    ) -> Result<MonitoringData, Error> {
        MonitoringData::try_from(stored_monitoring_data(index_len, pos, ptrs))
    }

    fn stored_account_data(aci: StoredMonitoringData, root_len: usize) -> StoredAccountData {
        StoredAccountData {
            aci: Some(aci),
            e164: None,
            username_hash: None,
            last_tree_head: Some(StoredTreeHead {
                tree_head: Some(TreeHead {
                    tree_size: 8,
                    timestamp: 0,
                    signatures: vec![],
                }),
                root: vec![0; root_len],
                stored_at_ms: 0,
            }),
        }
    }

    #[test]
    fn account_data_accepts_well_formed_store() {
        let stored = stored_account_data(stored_monitoring_data(32, 0, &[0]), 32);
        assert_matches!(AccountData::try_from(stored), Ok(_));
    }

    #[test_case(0; "empty")]
    #[test_case(31; "short")]
    #[test_case(33; "long")]
    fn account_data_rejects_malformed_stored_root(root_len: usize) {
        let stored = stored_account_data(stored_monitoring_data(32, 0, &[0]), root_len);
        assert_matches!(
            AccountData::try_from(stored),
            Err(Error::BadData(msg)) if msg.contains("last tree head")
        );
    }

    #[test_case(&[1, 2, 3], &[10, 20, 30] => Some(vec![11, 22, 33]); "perfect match")]
    #[test_case(&[1, 2, 3], &[10, 20, 30, 40] => Some(vec![11, 22, 33]); "extra ys")]
    #[test_case(&[1], &[] => None; "no match")]
    #[test_case(&[], &[] => Some(vec![]); "empty")]
    fn find_matching_works(xs: &[i32], ys: &[i32]) -> Option<Vec<i32>> {
        find_matching(xs.iter(), ys.iter(), |a, b| a * 10 == *b, |a, b| a + b)
    }

    #[test]
    fn monitoring_data_debug() {
        let data = MonitoringData {
            index: [0x42; 32],
            pos: 42,
            ptrs: Default::default(),
            owned: false,
            search_key: hex::decode("0123456789").unwrap(),
            max_observed_version: 0,
        };
        assert_eq!(
            "MonitoringData { index: \"[REDACTED] ...242\", pos: 42, ptrs: {}, owned: false, search_key: \"[REDACTED] ...789\", max_observed_version: 0 }",
            format!("{data:?}",)
        );
    }
}
