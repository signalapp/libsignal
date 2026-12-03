//
// Copyright 2024 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//
use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use itertools::Itertools as _;
use sha2::{Digest, Sha256};

use crate::commitments::verify as verify_commitment;
use crate::guide::{InvalidState, ProofGuide};
use crate::implicit::{full_monitoring_path, monitoring_path};
use crate::log::{evaluate_batch_proof, verify_consistency_proof};
use crate::prefix::{MalformedProof, evaluate as evaluate_prefix};
use crate::proto::{
    CondensedTreeSearchResponse, FullTreeHead, MonitorKey, MonitorProof, MonitorRequest,
    MonitorResponse, ProofStep, TreeHead,
};
use crate::{
    DeploymentMode, FullSearchResponse, LastTreeHead, MonitorContext, MonitorStateUpdate,
    MonitoringData, PublicConfig, SearchContext, SearchRange, SearchStateUpdate, SlimSearchRequest,
    TreeRoot, TreeSize, VerifiableTreeHead, guide, log, vrf,
};

/// The range of allowed timestamp values relative to "now".
/// The timestamps will have to be in [now - max_behind .. now + max_ahead]
const ALLOWED_TIMESTAMP_RANGE: &TimestampRange = &TimestampRange {
    max_behind: Duration::from_secs(24 * 60 * 60),
    max_ahead: Duration::from_secs(24 * 60 * 60),
};

/// The range of allowed timestamp values relative to "now" used for auditor.
const ALLOWED_AUDITOR_TIMESTAMP_RANGE: &TimestampRange = &TimestampRange {
    max_behind: Duration::from_secs(7 * 24 * 60 * 60),
    max_ahead: Duration::from_secs(24 * 60 * 60),
};
const ENTRIES_MAX_BEHIND: u64 = 10_000_000;

#[derive(Clone, Debug, displaydoc::Display)]
pub enum Error {
    /// Required field '{0}' not found
    RequiredFieldMissing(&'static str),
    /// Bad data: {0}
    BadData(String),
    /// Verification failed: {0}
    VerificationFailed(String),
}

impl std::error::Error for Error {}

impl From<log::Error> for Error {
    fn from(err: log::Error) -> Self {
        Self::VerificationFailed(err.to_string())
    }
}

impl From<vrf::Error> for Error {
    fn from(err: vrf::Error) -> Self {
        Self::VerificationFailed(err.to_string())
    }
}

impl From<guide::InvalidState> for Error {
    fn from(err: InvalidState) -> Self {
        Self::VerificationFailed(err.to_string())
    }
}

impl From<MalformedProof> for Error {
    fn from(err: MalformedProof) -> Self {
        Self::VerificationFailed(err.to_string())
    }
}

type Result<T> = std::result::Result<T, Error>;

fn get_proto_field<'a, T>(field: &'a Option<T>, name: &'static str) -> Result<&'a T> {
    field.as_ref().ok_or(Error::RequiredFieldMissing(name))
}

fn get_hash_proof(proof: &[Vec<u8>]) -> Result<Vec<[u8; 32]>> {
    proof
        .iter()
        .map(|elem| <&[u8] as TryInto<[u8; 32]>>::try_into(elem))
        .collect::<std::result::Result<_, _>>()
        .map_err(|_| Error::BadData("proof element is wrong size".to_string()))
}

fn marshal_update_value(value: &[u8]) -> Result<Vec<u8>> {
    let mut buf = vec![];

    let length = u32::try_from(value.len())
        .map_err(|_| Error::BadData("value too long to be encoded".to_string()))?;
    buf.extend_from_slice(&length.to_be_bytes());
    buf.extend_from_slice(value);

    Ok(buf)
}

/// Returns the hash of the leaf of the transparency tree.
fn leaf_hash(prefix_root: &[u8; 32], commitment: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(prefix_root);
    hasher.update(commitment);

    hasher.finalize().into()
}

/// Checks the signature on the provided transparency tree head using the given key
fn verify_tree_head_signature(
    config: &PublicConfig,
    head: &impl VerifiableTreeHead,
    root: &[u8; 32],
    verifying_key: &VerifyingKey,
    maybe_auditor_key: Option<&VerifyingKey>,
) -> Result<()> {
    let to_be_signed = head.to_signable_header(root, config, maybe_auditor_key);
    let signature = Signature::from_slice(head.signature_bytes())
        .map_err(|_| Error::BadData("signature has wrong size".to_string()))?;
    verifying_key
        .verify(&to_be_signed, &signature)
        .map_err(|_| Error::VerificationFailed("failed to verify tree head signature".to_string()))
}

/// Checks that a FullTreeHead structure is valid, and returns the tree head for
/// the caller to store.
fn verify_full_tree_head(
    config: &PublicConfig,
    fth: &FullTreeHead,
    root: [u8; 32],
    last_tree_head: Option<&LastTreeHead>,
    last_distinguished_tree_head: Option<&LastTreeHead>,
    now: SystemTime,
) -> Result<LastTreeHead> {
    let tree_head = get_proto_field(&fth.tree_head, "tree_head")?;

    // Verify the consistency proofs against the last tree head and the last
    // distinguished tree head that the client stored. If the client has not
    // stored one yet, its proof must be empty.
    {
        let current_tree_head = (tree_head, &root);
        if let Some(verify) = check_consistency_metadata(
            current_tree_head,
            &get_hash_proof(&fth.last)?,
            last_tree_head,
        )? {
            verify()?
        }
        if let Some(verify) = check_consistency_metadata(
            current_tree_head,
            &get_hash_proof(&fth.distinguished)?,
            last_distinguished_tree_head,
        )? {
            verify()?
        }
    }

    // Verify the signatures in TreeHead.signature.
    match config.mode.get_associated_keys() {
        None => {
            let head = tree_head
                .to_single_signature_tree_head()
                .ok_or(Error::BadData(
                    "tree head must have exactly one server signature".to_string(),
                ))?;
            verify_tree_head_signature(config, &head, &root, &config.signature_key, None)?;
        }
        Some(keys) => {
            for (key, head) in
                &tree_head
                    .to_single_signature_tree_heads(keys)
                    .ok_or(Error::BadData(
                        "server signatures are either missing or not available for all auditors"
                            .to_string(),
                    ))?
            {
                verify_tree_head_signature(config, head, &root, &config.signature_key, Some(key))?;
            }
        }
    }

    // Verify that the timestamp in TreeHead is sufficiently recent.
    verify_timestamp(
        Qualifier::Server,
        tree_head.timestamp,
        ALLOWED_TIMESTAMP_RANGE,
        now,
    )?;

    // If third-party auditing is used, verify every auditor_tree_head.
    if let DeploymentMode::ThirdPartyAuditing(auditor_keys) = &config.mode {
        let key_head_pairs = fth
            .auditor_tree_heads(auditor_keys.iter())
            .ok_or(Error::BadData(
                "auditor tree heads are either missing or not available for all auditors"
                    .to_string(),
            ))?;

        for (verifying_key, auditor_tree_head) in key_head_pairs.iter() {
            let auditor_head = get_proto_field(&auditor_tree_head.tree_head, "tree_head")?;

            // Verify that its timestamp is sufficiently recent.
            verify_timestamp(
                Qualifier::Validator,
                auditor_head.timestamp,
                ALLOWED_AUDITOR_TIMESTAMP_RANGE,
                now,
            )?;

            // Verify that its tree_size is sufficiently close to the most recent tree
            // head from the service operator.
            if auditor_head.tree_size > tree_head.tree_size {
                return Err(Error::BadData(
                    "auditor tree head may not be further along than service tree head".to_string(),
                ));
            }
            if tree_head.tree_size - auditor_head.tree_size > ENTRIES_MAX_BEHIND {
                return Err(Error::BadData(
                    "auditor tree head is too far behind service tree head".to_string(),
                ));
            }
            // Verify the consistency proof between this tree head and the most recent
            // tree head from the service operator, and its signature.
            if tree_head.tree_size > auditor_head.tree_size {
                let auditor_root: &[u8; 32] =
                    get_proto_field(&auditor_tree_head.root_value, "root_value")?
                        .as_slice()
                        .try_into()
                        .map_err(|_| {
                            Error::BadData("auditor tree head is malformed".to_string())
                        })?;
                let proof = get_hash_proof(&auditor_tree_head.consistency)?;
                verify_consistency_proof(
                    auditor_head.tree_size,
                    tree_head.tree_size,
                    &proof,
                    auditor_root,
                    &root,
                )?;
                verify_tree_head_signature(
                    config,
                    auditor_head,
                    auditor_root,
                    verifying_key,
                    Some(verifying_key),
                )?;
            } else {
                if !auditor_tree_head.consistency.is_empty() {
                    return Err(Error::BadData(
                        "consistency proof provided when not expected".to_string(),
                    ));
                }
                if auditor_tree_head.root_value.is_some() {
                    return Err(Error::BadData(
                        "explicit root value provided when not expected".to_string(),
                    ));
                }
                verify_tree_head_signature(
                    config,
                    auditor_head,
                    &root,
                    verifying_key,
                    Some(verifying_key),
                )?;
            }
        }
    }

    Ok(LastTreeHead(tree_head.clone(), root))
}

/// Checks if the consistency proof against the baseline tree head needs to be
/// verified and if it does, returns a function that performs the verification.
///
/// The `baseline` parameter is either the last_tree_head or the
/// last_distinguished_tree_head, `proof` is the corresponding consistency proof
/// from the search response, and `current` corresponds to the tree head from
/// the search response.
///
/// * If the baseline is present, the proof should be present and valid.
/// * Unless the current tree head size is equal to the baseline tree head size,
///   in which case the proof should be empty.
/// * If the baseline is absent, the proof must be empty.
fn check_consistency_metadata<'a>(
    current: (&'a TreeHead, &'a TreeRoot),
    proof: &'a [[u8; 32]],
    baseline: Option<&'a LastTreeHead>,
) -> Result<Option<impl FnOnce() -> Result<()> + 'a>> {
    let (current_head, current_root) = current;

    match baseline {
        None => {
            if !proof.is_empty() {
                return Err(Error::BadData(
                    "consistency proof provided when not expected".to_string(),
                ));
            };
            Ok(None)
        }
        Some(LastTreeHead(last, last_root)) if last.tree_size == current_head.tree_size => {
            if current_root != last_root {
                return Err(Error::BadData(
                    "root is different but tree size is same".to_string(),
                ));
            }
            if current_head.timestamp != last.timestamp {
                return Err(Error::BadData(
                    "tree size is the same but timestamps differ".to_string(),
                ));
            }
            if !proof.is_empty() {
                return Err(Error::BadData(
                    "consistency proof provided when not expected".to_string(),
                ));
            }
            Ok(None)
        }
        Some(LastTreeHead(last_head, last_root)) => {
            if current_head.tree_size < last_head.tree_size {
                return Err(Error::BadData(
                    "current tree size is less than previous tree size".to_string(),
                ));
            }
            if current_head.timestamp < last_head.timestamp {
                return Err(Error::BadData(
                    "current timestamp is less than previous timestamp".to_string(),
                ));
            }
            Ok(Some(move || {
                Ok(verify_consistency_proof(
                    last_head.tree_size,
                    current_head.tree_size,
                    proof,
                    last_root,
                    current_root,
                )?)
            }))
        }
    }
}

/// The range of allowed timestamp values relative to "now".
/// The timestamps will have to be in [now - max_behind .. now + max_ahead]
struct TimestampRange {
    max_behind: Duration,
    max_ahead: Duration,
}

#[derive(displaydoc::Display)]
enum Qualifier {
    /// Server
    Server,
    /// Validator
    Validator,
}

fn verify_timestamp(
    qualifier: Qualifier,
    timestamp: i64,
    allowed_range: &TimestampRange,
    now: SystemTime,
) -> Result<()> {
    let TimestampRange {
        max_behind,
        max_ahead,
    } = allowed_range;
    let now = now
        .duration_since(UNIX_EPOCH)
        .expect("valid system time")
        .as_millis() as i128;
    let delta = now - timestamp as i128;
    if delta > max_behind.as_millis() as i128 {
        return Err(Error::BadData(format!(
            "{qualifier} timestamp is too far behind current time (delta: {delta} ms)"
        )));
    }
    if (-delta) > max_ahead.as_millis() as i128 {
        return Err(Error::BadData(format!(
            "{qualifier} timestamp is too far ahead of current time (delta: {delta} ms)"
        )));
    }
    Ok(())
}

fn evaluate_vrf_proof(
    proof: &[u8],
    vrf_key: &vrf::PublicKey,
    search_key: &[u8],
) -> Result<[u8; 32]> {
    let proof = proof.try_into().map_err(|_| MalformedProof)?;
    Ok(vrf_key.proof_to_hash(search_key, proof)?)
}

/// The shared implementation of verify_search and verify_update.
fn verify_search_internal(
    config: &PublicConfig,
    req: SlimSearchRequest,
    res: FullSearchResponse,
    context: SearchContext,
    monitor: bool,
    now: SystemTime,
) -> Result<SearchStateUpdate> {
    let SlimSearchRequest {
        search_key,
        version,
    } = req;
    let FullSearchResponse {
        condensed:
            CondensedTreeSearchResponse {
                vrf_proof,
                search,
                opening,
                value,
            },
        tree_head: full_tree_head,
    } = res;

    let index = evaluate_vrf_proof(&vrf_proof, &config.vrf_key, &search_key)?;

    // Evaluate the search proof.
    let tree_size = {
        let tree_head = get_proto_field(&full_tree_head.tree_head, "tree_head")?;
        tree_head.tree_size
    };
    let search_proof = get_proto_field(&search, "search")?;

    let tree_size = TreeSize::new(tree_size)
        .ok_or_else(|| Error::VerificationFailed("tree_size out of range".to_string()))?;
    let range = SearchRange::new(search_proof.pos, tree_size).ok_or_else(|| {
        Error::VerificationFailed("search proof pos must be less than tree_size".to_string())
    })?;

    let guide = ProofGuide::new(version, range);

    let mut i = 0;
    let mut leaves = HashMap::new();
    let mut steps = HashMap::new();
    let result = guide.consume(|next_id| {
        if i >= search_proof.steps.len() {
            return Err(Error::VerificationFailed(
                "unexpected number of steps in search proof".to_string(),
            ));
        }
        let step = &search_proof.steps[i];
        let prefix_proof = get_proto_field(&step.prefix, "prefix")?;

        // Evaluate the prefix proof and combine it with the commitment to get
        // the value stored in the log.
        let prefix_root = evaluate_prefix(&index, search_proof.pos, prefix_proof)?;
        let commitment = step
            .commitment
            .as_slice()
            .try_into()
            .map_err(|_| MalformedProof)?;
        leaves.insert(next_id, leaf_hash(&prefix_root, commitment));
        steps.insert(next_id, step.clone());

        i += 1;
        Ok::<u32, Error>(prefix_proof.counter)
    })?;

    let root = {
        if i != search_proof.steps.len() {
            return Err(Error::VerificationFailed(
                "unexpected number of steps in search proof".to_string(),
            ));
        }

        let inclusion_proof = get_hash_proof(&search_proof.inclusion)?;

        let (ids, values) = into_sorted_pairs(leaves);
        evaluate_batch_proof(&ids, tree_size.get(), &values, &inclusion_proof)?
    };

    // Verify commitment opening.
    let (result_i, result_id) = result.ok_or_else(|| {
        Error::VerificationFailed("failed to find expected version of key".to_string())
    })?;
    let result_step = &search_proof.steps[result_i];

    let value = marshal_update_value(&get_proto_field(&value, "value")?.value)?;
    let opening = opening
        .as_slice()
        .try_into()
        .map_err(|_| Error::VerificationFailed("malformed opening".to_string()))?;

    if !verify_commitment(&search_key, &result_step.commitment, &value, opening) {
        return Err(Error::VerificationFailed(
            "failed to verify commitment opening".to_string(),
        ));
    }

    let SearchContext {
        last_tree_head,
        last_distinguished_tree_head,
        data,
    } = context;

    // Verify the tree head with the candidate root.
    let updated_tree_head = verify_full_tree_head(
        config,
        full_tree_head,
        root,
        last_tree_head,
        last_distinguished_tree_head,
        now,
    )?;

    // Update stored monitoring data.
    let size = if search_key == b"distinguished" {
        // Make sure we don't update monitoring data based on parts of the tree
        // that we don't intend to retain.
        TreeSize::new(result_id + 1).ok_or_else(|| {
            Error::VerificationFailed("distinguished search result out of range".to_string())
        })?
    } else {
        tree_size
    };
    let ver = get_proto_field(&result_step.prefix, "prefix")?.counter;

    let mut mdw = MonitoringDataWrapper::new(data);
    if monitor || config.mode == DeploymentMode::ContactMonitoring {
        mdw.start_monitoring(&index, search_proof.pos, result_id, ver, monitor);
    }
    mdw.check_search_consistency(size, &index, search_proof.pos, result_id, ver, monitor)?;
    mdw.update(size, &steps)?;

    Ok(SearchStateUpdate {
        tree_head: updated_tree_head.0,
        tree_root: updated_tree_head.1,
        monitoring_data: mdw.into_data_update(),
    })
}

/// Checks that the output of a Search operation is valid and updates the
/// client's stored data. `res.value.value` may only be consumed by the
/// application if this function returns successfully.
pub fn verify_search(
    config: &PublicConfig,
    req: SlimSearchRequest,
    res: FullSearchResponse,
    context: SearchContext,
    force_monitor: bool,
    now: SystemTime,
) -> Result<SearchStateUpdate> {
    verify_search_internal(config, req, res, context, force_monitor, now)
}

/// Checks that the output of a Monitor operation is valid and updates the
/// client's stored data.
pub fn verify_monitor<'a>(
    config: &'a PublicConfig,
    req: &'a MonitorRequest,
    res: &'a MonitorResponse,
    context: MonitorContext,
    now: SystemTime,
) -> Result<MonitorStateUpdate> {
    // Verify proof responses are the expected lengths.
    if req.keys.len() != res.proofs.len() {
        return Err(Error::BadData(
            "monitoring response is malformed: wrong number of key proofs".to_string(),
        ));
    }

    let full_tree_head = get_proto_field(&res.tree_head, "tree_head")?;
    let tree_head = get_proto_field(&full_tree_head.tree_head, "tree_head")?;
    let tree_size = tree_head.tree_size;

    let tree_size = TreeSize::new(tree_size)
        .ok_or_else(|| Error::VerificationFailed("tree_size out of range".to_string()))?;

    let MonitorContext {
        last_tree_head,
        last_distinguished_tree_head,
        data,
    } = context;

    // Process all the individual MonitorProof structures.
    let mut mpa = MonitorProofAcc::new(tree_size);
    for (key, proof) in req.keys.iter().zip(res.proofs.iter()) {
        mpa.process(&data, key, proof)?;
    }

    // Evaluate the inclusion proof to get a candidate root value.
    let inclusion_proof = get_hash_proof(&res.inclusion)?;
    let root = if mpa.leaves.is_empty() {
        match inclusion_proof[..] {
            [root] => root,
            _ => {
                return Err(Error::VerificationFailed(
                    "monitoring response is malformed: inclusion proof should be root".to_string(),
                ));
            }
        }
    } else {
        let (ids, values) = into_sorted_pairs(mpa.leaves);

        evaluate_batch_proof(&ids, tree_size.get(), &values, &inclusion_proof)?
    };

    // Verify the tree head with the candidate root.
    let updated_tree_head = verify_full_tree_head(
        config,
        full_tree_head,
        root,
        last_tree_head,
        Some(last_distinguished_tree_head),
        now,
    )?;

    let MonitorRequest { keys, consistency } = req;

    let mut data_updates = HashMap::with_capacity(keys.len());
    // Update monitoring data.
    for (key, entry) in keys.iter().zip(mpa.entries.iter()) {
        let size = if key.search_key == b"distinguished" {
            // Generally an effort has been made to avoid referencing the
            // "distinguished" key in the core keytrans library, but it
            // simplifies things here:
            //
            // When working with the "distinguished" key, the last observed tree
            // head is always trimmed back to create an anonymity set. As such,
            // when monitoring the "distinguished" key, we need to make sure we
            // don't update monitoring data based on parts of the tree that we
            // don't intend to retain.
            let last = consistency.and_then(|consistency| consistency.last).ok_or(
                Error::RequiredFieldMissing("consistency field when monitoring distinguished key"),
            )?;
            // `consistency.last` comes straight off the request. Bounding it
            // by `tree_size` cannot reject a legitimate client, since the
            // trimmed size is never above the current one.
            TreeSize::new(last)
                .filter(|last| *last <= tree_size)
                .ok_or_else(|| Error::BadData("consistency.last out of range".to_string()))?
        } else {
            tree_size
        };
        let data = data.get(&key.search_key).cloned();
        let mut mdw = MonitoringDataWrapper::new(data);
        mdw.update(size, entry)?;

        if let Some(data_update) = mdw.into_data_update() {
            data_updates.insert(key.search_key.clone(), data_update);
        }
    }

    Ok(MonitorStateUpdate {
        tree_head: updated_tree_head.0,
        tree_root: updated_tree_head.1,
        monitoring_data: data_updates,
    })
}

struct MonitorProofAcc {
    tree_size: TreeSize,
    /// Map from position in the log to leaf hash.
    leaves: HashMap<u64, [u8; 32]>,
    /// For each MonitorProof struct processed, contains the map that needs to be
    /// passed to MonitoringDataWrapper::update to update monitoring data for the
    /// search key.
    entries: Vec<HashMap<u64, ProofStep>>,
}

impl MonitorProofAcc {
    fn new(tree_size: TreeSize) -> Self {
        Self {
            tree_size,
            leaves: HashMap::new(),
            entries: vec![],
        }
    }

    fn process(
        &mut self,
        monitoring_data: &HashMap<Vec<u8>, MonitoringData>,
        key: &MonitorKey,
        proof: &MonitorProof,
    ) -> Result<()> {
        // Get the existing monitoring data from storage and check that it
        // matches the request.
        let data = monitoring_data.get(&key.search_key).ok_or(Error::BadData(
            "unable to process monitoring response for unknown search key".to_string(),
        ))?;

        // Establish `full_monitoring_path`'s precondition, `data.pos <=
        // key.entry_position < tree_size`. `tree_size` is not yet
        // authenticated (`verify_full_tree_head` runs later), and `data.pos`
        // comes from client storage.
        //
        // The checks are split by cause: a `tree_size` at or below `data.pos`
        // means the server misbehaved (`VerificationFailed`), while an
        // `entry_position` below `data.pos` means the caller's request
        // disagrees with its own storage (`BadData`).
        let range = SearchRange::new(data.pos, self.tree_size).ok_or_else(|| {
            Error::VerificationFailed(
                "monitored position is not below the reported tree size".to_string(),
            )
        })?;
        if key.entry_position < data.pos {
            return Err(Error::BadData(
                "monitor key entry position precedes the stored start position".to_string(),
            ));
        }

        // Compute which entry in the log each proof is supposed to correspond to.
        let entries = full_monitoring_path(key.entry_position, range).ok_or_else(|| {
            Error::VerificationFailed("monitored entry is outside the search range".to_string())
        })?;
        if entries.len() != proof.steps.len() {
            return Err(Error::VerificationFailed(
                "monitoring response is malformed: wrong number of proof steps".to_string(),
            ));
        }

        // Evaluate each proof step to get the candidate leaf values.
        let mut steps = HashMap::new();
        for (entry, step) in entries.iter().zip(proof.steps.iter()) {
            let prefix_proof = get_proto_field(&step.prefix, "prefix")?;
            let prefix_root = evaluate_prefix(&data.index, data.pos, prefix_proof)?;
            let commitment = step
                .commitment
                .as_slice()
                .try_into()
                .map_err(|_| MalformedProof)?;
            let leaf = leaf_hash(&prefix_root, commitment);

            if let Some(other) = self.leaves.get(entry) {
                if leaf != *other {
                    return Err(Error::VerificationFailed(
                        "monitoring response is malformed: multiple values for same leaf"
                            .to_string(),
                    ));
                }
            } else {
                self.leaves.insert(*entry, leaf);
            }

            steps.insert(*entry, step.clone());
        }
        self.entries.push(steps);

        Ok(())
    }
}

struct MonitoringDataWrapper {
    inner: Option<MonitoringData>,
}

impl MonitoringDataWrapper {
    fn new(monitoring_data: Option<MonitoringData>) -> Self {
        Self {
            inner: monitoring_data,
        }
    }

    fn into_data_update(self) -> Option<MonitoringData> {
        self.inner
    }

    /// Adds a key to the database of keys to monitor, if it's not already
    /// present.
    fn start_monitoring(
        &mut self,
        index: &[u8; 32],
        zero_pos: u64,
        ver_pos: u64,
        version: u32,
        owned: bool,
    ) {
        if self.inner.is_none() {
            self.inner = Some(MonitoringData {
                index: *index,
                pos: zero_pos,
                ptrs: HashMap::from([(ver_pos, version)]),
                owned,
                search_key: vec![],
                max_observed_version: version,
            });
        }
    }

    fn check_search_consistency(
        &mut self,
        tree_size: TreeSize,
        index: &[u8; 32],
        zero_pos: u64,
        ver_pos: u64,
        version: u32,
        owned: bool,
    ) -> Result<()> {
        let Some(data) = self.inner.as_mut() else {
            return Ok(());
        };

        if *index != data.index {
            return Err(Error::VerificationFailed(
                "given search key index does not match database".to_string(),
            ));
        }
        if zero_pos != data.pos {
            return Err(Error::VerificationFailed(
                "given search start position does not match database".to_string(),
            ));
        }

        match data.ptrs.get(&ver_pos) {
            Some(ver) => {
                if *ver != version {
                    return Err(Error::VerificationFailed(
                        "different versions of key recorded at same position".to_string(),
                    ));
                }
            }
            None => {
                let range = SearchRange::new(zero_pos, tree_size).ok_or_else(|| {
                    Error::VerificationFailed(
                        "stored position is not below the reported tree size".to_string(),
                    )
                })?;
                let path = monitoring_path(ver_pos, range).ok_or_else(|| {
                    Error::VerificationFailed(
                        "search result is outside the monitored range".to_string(),
                    )
                })?;
                match path.into_iter().find_map(|x| data.ptrs.get(&x)) {
                    Some(ver) => {
                        if *ver < version {
                            return Err(Error::VerificationFailed(
                                "prefix tree has unexpectedly low version counter".to_string(),
                            ));
                        }
                    }
                    None => {
                        data.ptrs.insert(ver_pos, version);
                    }
                };
            }
        }

        if version > data.max_observed_version {
            data.max_observed_version = version;
        }

        if !data.owned && owned {
            data.owned = true;
        }

        Ok(())
    }

    /// Updates the internal monitoring data for a key as much as possible given
    /// a set of ProofStep structures. It should only be called after
    /// verify_full_tree_head has succeeded to ensure that we don't store updated
    /// monitoring data tied to a tree head that isn't valid.
    fn update(&mut self, tree_size: TreeSize, entries: &HashMap<u64, ProofStep>) -> Result<()> {
        let Some(data) = self.inner.as_mut() else {
            return Ok(());
        };

        let range = SearchRange::new(data.pos, tree_size)
            .ok_or_else(|| Error::BadData("monitoring position beyond tree size".to_string()))?;

        let tree_mapping = VersionExtractor(entries);

        let mut ptrs = HashMap::with_capacity(data.ptrs.len());
        data.ptrs
            .iter()
            .map(|(pos, ver)| {
                // Find an updated (pos, ver) pair for each of the entries in data.ptrs
                Self::find_updated_mapping((*pos, *ver), range, |position| {
                    tree_mapping.get(position)
                })
                // If no updated pair is found - keep the existing one.
                .map(|maybe_updated| maybe_updated.unwrap_or((*pos, *ver)))
            })
            .process_results(|iter| {
                // Make sure that if there are multiple positions in the updated pairs,
                // they all correspond to the same version.
                Self::collect_ensuring_consistency(&mut ptrs, iter)
            })??;

        data.ptrs = ptrs;

        // Keep the max_observed_version up to date and tracking the maximum
        // version across _all_ nodes, not just the ancestor ones used for
        // `ptrs`.
        if let Some(max_version) = tree_mapping.versions().flatten().max()
            && max_version > data.max_observed_version
        {
            data.max_observed_version = max_version;
        }

        Ok(())
    }

    /// Try to find an updated position->version mapping from the tree response.
    ///
    /// Where position is the position in the log, and version (also known as counter)
    /// is the version of search key value at this position.
    ///
    /// Returns Ok(None) if no update has been found, and the stored mapping is
    /// current.
    fn find_updated_mapping(
        stored_mapping: (u64, u32),
        range: SearchRange,
        get_version_by_position: impl Fn(u64) -> Result<Option<u32>>,
    ) -> Result<Option<(u64, u32)>> {
        let (stored_pos, stored_ver) = stored_mapping;
        let path = monitoring_path(stored_pos, range).ok_or_else(|| {
            Error::BadData("stored monitoring position is outside the search range".to_string())
        })?;
        let mut updated_mapping = None;
        // Bubbling up the monitoring path in search of the top-most position
        // where version is greater or equal to the stored version.
        for intermediate_pos in path {
            match get_version_by_position(intermediate_pos)? {
                None => break,
                Some(new_version) if new_version < stored_ver => {
                    return Err(Error::VerificationFailed(
                        "prefix tree has unexpectedly low version counter".to_string(),
                    ));
                }
                Some(new_version) => updated_mapping = Some((intermediate_pos, new_version)),
            }
        }
        Ok(updated_mapping)
    }

    fn collect_ensuring_consistency(
        out: &mut HashMap<u64, u32>,
        mappings: impl IntoIterator<Item = (u64, u32)>,
    ) -> Result<()> {
        for (pos, ver) in mappings.into_iter() {
            match out.get(&pos) {
                Some(existing_ver) if ver != *existing_ver => {
                    return Err(Error::VerificationFailed(
                        "inconsistent versions found".to_string(),
                    ));
                }
                Some(_) => (), // the right entry is already present in the map
                None => {
                    out.insert(pos, ver);
                }
            }
        }
        Ok(())
    }
}

/// Effectively maps a HashMap<u64, ProofStep> to HashMap<u64, u32>,
/// where value is a version (counter) taken from the ProofStep.
struct VersionExtractor<'a>(&'a HashMap<u64, ProofStep>);

impl VersionExtractor<'_> {
    pub fn get(&self, key: u64) -> Result<Option<u32>> {
        self.0
            .get(&key)
            .map(|step| Ok(get_proto_field(&step.prefix, "prefix")?.counter))
            .transpose()
    }

    pub fn versions(&self) -> impl Iterator<Item = Option<u32>> {
        self.0.values().map(|step| {
            get_proto_field(&step.prefix, "prefix")
                .ok()
                .map(|x| x.counter)
        })
    }
}

fn into_sorted_pairs<K: Ord + Copy, V>(map: HashMap<K, V>) -> (Vec<K>, Vec<V>) {
    let mut pairs = map.into_iter().collect::<Vec<_>>();
    pairs.sort_by_key(|pair| pair.0);
    pairs.into_iter().unzip()
}

#[cfg(test)]
mod test {
    use assert_matches::assert_matches;
    use test_case::test_case;

    use super::*;
    use crate::SingleSignatureTreeHead;
    use crate::proto::PrefixProof;

    const MAX_AHEAD: Duration = Duration::from_secs(42);
    const MAX_BEHIND: Duration = Duration::from_secs(42);
    const TIMESTAMP_RANGE: &TimestampRange = &TimestampRange {
        max_behind: MAX_BEHIND,
        max_ahead: MAX_AHEAD,
    };

    const ONE_SECOND: Duration = Duration::from_secs(1);

    fn make_timestamp(time: SystemTime) -> i64 {
        let duration = time.duration_since(UNIX_EPOCH).unwrap();
        duration.as_millis().try_into().unwrap()
    }

    #[test_case(SystemTime::now() + MAX_AHEAD + ONE_SECOND; "far ahead")]
    #[test_case(SystemTime::now() - MAX_BEHIND - ONE_SECOND; "far behind")]
    fn verify_timestamps_error(time: SystemTime) {
        let ts = make_timestamp(time);
        assert_matches!(
            verify_timestamp(Qualifier::Server, ts, TIMESTAMP_RANGE, SystemTime::now()),
            Err(Error::BadData(_))
        );
    }

    #[test_case(SystemTime::now(); "now")]
    #[test_case(SystemTime::now() + MAX_AHEAD - ONE_SECOND; "just ahead enough")]
    #[test_case(SystemTime::now() - MAX_BEHIND + ONE_SECOND; "just behind enough")]
    fn verify_timestamps_success(time: SystemTime) {
        let ts = make_timestamp(time);
        assert_matches!(
            verify_timestamp(Qualifier::Server, ts, TIMESTAMP_RANGE, SystemTime::now()),
            Ok(())
        );
    }

    enum Baseline {
        Absent,
        WithSize(u64),
        WithTimestamp(i64),
        WithRoot([u8; 32]),
    }

    enum VerifierOutcome {
        NoVerificationNeeded,
        Error,
        Verifier,
    }

    #[test_case(&[Baseline::Absent], false, VerifierOutcome::NoVerificationNeeded; "no baseline no proof no problem")]
    #[test_case(&[Baseline::Absent], true, VerifierOutcome::Error; "proof without baseline")]
    #[test_case(&[], false, VerifierOutcome::NoVerificationNeeded; "baseline is current no proof")]
    #[test_case(&[], true, VerifierOutcome::Error; "baseline is current proof not expected")]
    #[test_case(&[Baseline::WithSize(43)], false, VerifierOutcome::Error; "baseline is larger no proof")]
    #[test_case(&[Baseline::WithSize(43)], true, VerifierOutcome::Error; "baseline is larger with proof")]
    #[test_case(&[Baseline::WithSize(41)], false, VerifierOutcome::Verifier; "baseline is smaller no proof")]
    #[test_case(&[Baseline::WithSize(41)], true, VerifierOutcome::Verifier; "baseline is smaller with proof")]
    #[test_case(&[Baseline::WithTimestamp(42)], false, VerifierOutcome::Error; "baseline is newer no proof")]
    #[test_case(&[Baseline::WithTimestamp(42)], true, VerifierOutcome::Error; "baseline is newer with proof")]
    #[test_case(&[Baseline::WithTimestamp(-42)], false, VerifierOutcome::Error; "baseline is older no proof")]
    #[test_case(&[Baseline::WithTimestamp(-42)], true, VerifierOutcome::Error; "baseline is older with proof")]
    #[test_case(&[Baseline::WithSize(41), Baseline::WithTimestamp(42)], false, VerifierOutcome::Error; "baseline is smaller but newer no proof")]
    #[test_case(&[Baseline::WithSize(41), Baseline::WithTimestamp(42)], true, VerifierOutcome::Error; "baseline is smaller but newer with proof")]
    #[test_case(&[Baseline::WithRoot([1u8; 32])], false, VerifierOutcome::Error; "baseline different root no proof")]
    #[test_case(&[Baseline::WithRoot([1u8; 32])], true, VerifierOutcome::Error; "baseline different root with proof")]
    fn get_consistency_verifier_permutations(
        baseline_mods: &[Baseline],
        has_proof: bool,
        outcome: VerifierOutcome,
    ) {
        let current_head = TreeHead {
            tree_size: 42,
            ..TreeHead::default()
        };
        let current_root = [0u8; 32];

        let baseline = {
            let head = current_head.clone();
            let root = [0u8; 32];
            let mut baseline = Some(LastTreeHead(head, root));

            for baseline_mod in baseline_mods {
                let Some(result) = baseline.as_mut() else {
                    break;
                };
                match baseline_mod {
                    Baseline::Absent => baseline = None,
                    Baseline::WithSize(n) => {
                        result.0.tree_size = *n;
                    }
                    Baseline::WithTimestamp(ts) => {
                        result.0.timestamp = *ts;
                    }
                    Baseline::WithRoot(r) => {
                        result.1 = *r;
                    }
                }
            }
            baseline
        };

        let proof = [[0u8; 32]];

        let result = check_consistency_metadata(
            (&current_head, &current_root),
            if has_proof { &proof } else { &[] },
            baseline.as_ref(),
        );

        match outcome {
            VerifierOutcome::NoVerificationNeeded => assert!(matches!(result, Ok(None))),
            VerifierOutcome::Error => assert!(result.is_err()),
            VerifierOutcome::Verifier => assert!(matches!(result, Ok(Some(_)))),
        }
    }

    // Create ProofStep instance for the MonitoringDataWrapper tests,
    // where proof and commitment fields don't matter.
    fn make_proof_step(ver: u32) -> ProofStep {
        ProofStep {
            prefix: Some(PrefixProof {
                proof: vec![],
                counter: ver,
            }),
            commitment: vec![],
        }
    }

    fn proof_steps(mappings: impl IntoIterator<Item = (u64, u32)>) -> HashMap<u64, ProofStep> {
        HashMap::from_iter(
            mappings
                .into_iter()
                .map(|(pos, ver)| (pos, make_proof_step(ver))),
        )
    }

    #[test]
    fn monitoring_data_update_with_real_data() {
        let mut wrapper = MonitoringDataWrapper::new(Some(MonitoringData {
            index: [0; 32],
            pos: 35,
            // This value is obtained from the hardcoded test account data:
            // See test_stored_account_data in rust/net/chat/src/api/keytrans.rs
            ptrs: HashMap::from_iter([(16777215, 2)]),
            owned: true,
            search_key: vec![],
            max_observed_version: 2,
        }));
        // These values were obtained by running the integration test in
        // rust/net/chat/src/api/keytrans.rs and extracting positions and versions
        // from MonitorProof message.
        let steps = proof_steps([
            (70627367, 2),
            (3621503, 2),
            (3621455, 2),
            (8388607, 2),
            (70627372, 2),
            (3624959, 2),
            (70627327, 2),
            (3407871, 1),
            (16777215, 2),
            (67108863, 2),
            (70627371, 2),
            (70516735, 2),
            (3621471, 2),
            (3621447, 1),
            (3621439, 1),
            (3621453, 1),
            (3621375, 1),
            (3621454, 2),
            (3620863, 1),
            (3145727, 0),
            (3621887, 2),
            (3670015, 2),
            (3621631, 2),
            (69206015, 2),
            (3629055, 2),
            (3637247, 2),
            (33554431, 2),
            (70615039, 2),
            (3622911, 2),
            (70254591, 2),
            (3538943, 1),
            (3604479, 1),
            (4194303, 2),
            (70627359, 2),
            (3621451, 1),
            (2097151, 0),
            (70582271, 2),
            (70623231, 2),
        ]);

        wrapper
            .update(TreeSize::for_test(70627373), &steps)
            .expect("can update");

        assert_eq!(
            HashMap::from_iter([(67108863, 2)]),
            wrapper.inner.expect("valid data").ptrs
        );
    }

    // The following tests consider this tree:
    //                                                [15]
    //                                                  |
    //                                +-----------------+---------------+
    //                                |                                 |
    //                              [07]                                |
    //                                |                                 |
    //              +-----------------+-----------------+               |
    //              |                                   |               |
    //             [03]                               [11]              |
    //              |                                   |               |
    //      +-------+-------+                   +-------+-------+       |
    //      |               |                   |               |       |
    //     [01]           [05]                [09]            [13]      |
    //      |               |                   |               |       |
    //   +--+--+         +--+--+             +--+--+         +--+--+    |
    //   |     |         |     |             |     |         |     |    |
    //  [00]  [02]      [04]  [06]          [08]  [10]      [12]  [14] [16]

    #[test]
    fn monitoring_data_update_success() {
        let mut wrapper = MonitoringDataWrapper::new(Some(MonitoringData {
            index: [0; 32],
            pos: 10, // The search key is introduced here
            ptrs: HashMap::from([(10, 1)]),
            owned: true,
            search_key: vec![],
            max_observed_version: 1,
        }));

        let steps = proof_steps([(11, 1), (15, 2)]);
        wrapper
            .update(TreeSize::for_test(16), &steps)
            .expect("can update");
        assert_eq!(
            HashMap::from_iter([(15, 2)]),
            wrapper.inner.expect("valid data").ptrs,
        )
    }

    fn monitor_proof_acc_fixture(
        pos: u64,
        entry_position: u64,
        tree_size: u64,
    ) -> (
        MonitorProofAcc,
        HashMap<Vec<u8>, MonitoringData>,
        MonitorKey,
    ) {
        let data = HashMap::from([(
            vec![1u8],
            MonitoringData {
                index: [0; 32],
                pos,
                ptrs: HashMap::from([(pos, 1)]),
                owned: true,
                search_key: vec![1u8],
                max_observed_version: 1,
            },
        )]);
        let key = MonitorKey {
            search_key: vec![1u8],
            entry_position,
            ..MonitorKey::default()
        };
        (
            MonitorProofAcc::new(TreeSize::for_test(tree_size)),
            data,
            key,
        )
    }

    #[test]
    fn monitor_rejects_stored_position_at_or_past_tree_size() {
        // The server can report any `tree_size` here, since
        // `verify_full_tree_head` runs later.
        let (mut mpa, data, key) = monitor_proof_acc_fixture(10, 10, 10);
        assert_matches!(
            mpa.process(&data, &key, &MonitorProof::default()),
            Err(Error::VerificationFailed(msg)) if msg.contains("reported tree size")
        );
    }

    #[test]
    fn monitor_rejects_entry_position_past_tree_size() {
        let (mut mpa, data, key) = monitor_proof_acc_fixture(0, 2, 2);
        assert_matches!(
            mpa.process(&data, &key, &MonitorProof::default()),
            Err(Error::VerificationFailed(msg)) if msg.contains("outside the search range")
        );
    }

    #[test]
    fn monitor_rejects_entry_position_before_stored_position() {
        let (mut mpa, data, key) = monitor_proof_acc_fixture(2, 0, 3);
        assert_matches!(
            mpa.process(&data, &key, &MonitorProof::default()),
            Err(Error::BadData(msg)) if msg.contains("precedes the stored start position")
        );
    }

    #[test_case(0, 0, 2; "entry equals pos")]
    #[test_case(0, 1, 2; "entry is the last leaf")]
    #[test_case(2, 2, 3; "pos is not zero")]
    fn monitor_accepts_valid_positions(pos: u64, entry_position: u64, tree_size: u64) {
        // A valid `pos <= entry_position < tree_size` must get past the position
        // guards in `process`.
        let (mut mpa, data, key) = monitor_proof_acc_fixture(pos, entry_position, tree_size);
        match mpa.process(&data, &key, &MonitorProof::default()) {
            Err(Error::VerificationFailed(msg)) => assert!(
                !msg.contains("reported tree size") && !msg.contains("outside the search range"),
                "guard rejected valid input: {msg}"
            ),
            Err(Error::BadData(msg)) => assert!(
                !msg.contains("precedes the stored start position"),
                "guard rejected valid input: {msg}"
            ),
            _ => {}
        }
    }

    #[test]
    fn update_rejects_stored_position_at_or_past_tree_size() {
        let mut wrapper = MonitoringDataWrapper::new(Some(MonitoringData {
            index: [0; 32],
            pos: 10,
            ptrs: HashMap::from([(10, 1)]),
            owned: true,
            search_key: vec![],
            max_observed_version: 1,
        }));
        assert_matches!(
            wrapper.update(TreeSize::for_test(10), &proof_steps([])),
            Err(Error::BadData(msg)) if msg.contains("beyond tree size")
        );
    }

    #[test]
    fn update_rejects_pointer_past_tree_size() {
        let mut wrapper = MonitoringDataWrapper::new(Some(MonitoringData {
            index: [0; 32],
            pos: 0,
            ptrs: HashMap::from([(100, 1)]),
            owned: true,
            search_key: vec![],
            max_observed_version: 1,
        }));
        assert_matches!(
            wrapper.update(TreeSize::for_test(4), &proof_steps([])),
            Err(Error::BadData(msg)) if msg.contains("outside the search range")
        );
    }

    #[test]
    fn monitoring_data_update_bad_version() {
        let mut wrapper = MonitoringDataWrapper::new(Some(MonitoringData {
            index: [0; 32],
            pos: 10, // The search key is introduced here
            ptrs: HashMap::from([(10, 1)]),
            owned: true,
            search_key: vec![],
            max_observed_version: 1,
        }));
        // later position contains a smaller version
        let steps = proof_steps([(11, 0)]);

        let result = wrapper.update(TreeSize::for_test(16), &steps);
        assert_matches!(result, Err(Error::VerificationFailed(s)) => assert!(s.contains("low version")));
    }

    #[test]
    fn monitoring_data_update_unchanged() {
        let mut wrapper = MonitoringDataWrapper::new(Some(MonitoringData {
            index: [0; 32],
            pos: 10, // The search key is introduced here
            ptrs: HashMap::from([(10, 1)]),
            owned: true,
            search_key: vec![],
            max_observed_version: 1,
        }));

        let steps = HashMap::from_iter([
            // no updates
        ]);
        wrapper
            .update(TreeSize::for_test(16), &steps)
            .expect("can update");
        assert_eq!(
            HashMap::from_iter([(10, 1)]),
            wrapper.inner.expect("valid data").ptrs,
        )
    }

    #[test]
    fn monitoring_data_update_inconsistent_versions() {
        let mut wrapper = MonitoringDataWrapper::new(Some(MonitoringData {
            index: [0; 32],
            pos: 10, // The search key is introduced here
            ptrs: HashMap::from([(10, 1), (11, 2)]),
            owned: true,
            search_key: vec![],
            max_observed_version: 2,
        }));
        let steps = proof_steps([(11, 3)]);
        let result = wrapper.update(TreeSize::for_test(16), &steps);
        assert_matches!(result, Err(Error::VerificationFailed(s)) => assert!(s.contains("inconsistent")));
    }

    #[test_case([], true ; "empty")]
    #[test_case([(1, 2), (2, 3)], true ; "distinct")]
    #[test_case([(1, 2), (1, 2)], true ; "consistent")]
    #[test_case([(1, 2), (1, 3)], false ; "inconsistent")]
    fn collect_ensuring_consistency(items: impl IntoIterator<Item = (u64, u32)>, is_ok: bool) {
        let mut out = HashMap::new();
        let result = MonitoringDataWrapper::collect_ensuring_consistency(&mut out, items);
        if is_ok {
            result.expect("consistent data");
        } else {
            assert_matches!(result, Err(Error::VerificationFailed(s)) => assert!(s.contains("inconsistent")));
        }
    }

    struct LowVersionError;

    #[test_case((0, 1), [], Ok(None) ; "no changes in log")]
    #[test_case((6, 1), [(7, 2), (15, 3)], Ok(Some((15, 3))) ; "multiple updates")]
    #[test_case((6, 1), [(7, 2), (16, 3)], Ok(Some((7, 2))) ; "not on path")]
    #[test_case((6, 1), [(7, 2), (15, 0)], Err(LowVersionError) ; "lower version")]
    fn find_updated_mapping(
        stored: (u64, u32),
        tree_items: impl IntoIterator<Item = (u64, u32)>,
        expected: std::result::Result<Option<(u64, u32)>, LowVersionError>,
    ) {
        let tree_items: HashMap<u64, u32> = HashMap::from_iter(tree_items);

        let result = MonitoringDataWrapper::find_updated_mapping(
            stored,
            SearchRange::for_test(0, 16),
            |pos| Ok(tree_items.get(&pos).cloned()),
        );

        match expected {
            Ok(maybe_updated) => {
                assert_eq!(result.expect("valid versions"), maybe_updated);
            }
            Err(_) => {
                assert_matches!(result, Err(Error::VerificationFailed(s)) => assert!(s.contains("low version counter")));
            }
        };
    }

    #[test_case(1, Some(2) ; "found")]
    #[test_case(42, None ; "not found")]
    fn version_extractor_success(key: u64, expected: Option<u32>) {
        let steps = proof_steps([(1, 2), (3, 4)]);

        let extractor = VersionExtractor(&steps);

        let actual = extractor.get(key).expect("valid data");
        assert_eq!(expected, actual);
    }

    #[test]
    fn version_extractor_bad_proof_step() {
        let misstep = ProofStep {
            prefix: None,
            commitment: vec![],
        };

        let steps = HashMap::from_iter([(1, misstep)]);
        let extractor = VersionExtractor(&steps);

        let result = extractor.get(1);
        assert_matches!(result, Err(Error::RequiredFieldMissing(s)) => assert!(s.contains("prefix")));
    }

    // A counter increment that's only visible at a frontier proof (e.g. a
    // recent tombstone for a contact's old E.164) must still be reflected in
    // `MonitoringData::greatest_version`, so that the version-change detector
    // in `monitor_then_search` triggers a follow-up search.
    //
    // For a tree of size 20 with `first_pos = 0`:
    // ```text
    //   root(0, 20)                = 15
    //   monitoring_path(10, 0, 20) = [11, 15]      (ancestors > 10)
    //   full_monitoring_path       = [11, 15, 19]  (adds frontier node 19)
    // ```
    // A tombstone at log position 17 is not yet in the prefix tree at sizes
    // 12 or 16, so the ancestor proofs at positions 11 and 15 report the
    // stored counter (0). It _is_ in the prefix tree at size 20, so the
    // frontier proof at position 19 reports the updated counter (1). The
    // ancestor-only walk in `find_updated_mapping` never visits the frontier
    // node, so `ptrs` does not change. The greatest known version of
    // the search key, however, should reflect the higher counter so that
    // version change detection still works.
    #[test]
    fn frontier_only_version_increment_is_detected() {
        let mut wrapper = MonitoringDataWrapper::new(Some(MonitoringData {
            index: [0; 32],
            pos: 0,
            ptrs: HashMap::from([(10, 0)]),
            owned: false,
            search_key: vec![],
            max_observed_version: 0,
        }));

        let steps = proof_steps([
            // Ancestor nodes
            (11, 0),
            (15, 0),
            // Frontier node with updated version counter
            (19, 1),
        ]);

        wrapper
            .update(TreeSize::for_test(20), &steps)
            .expect("valid test data");
        let data = wrapper.inner.expect("valid test data");

        assert_eq!(1, data.greatest_version(),);
    }

    enum TreeHeadSignature {
        Missing,
        Valid,
        WrongKey,
        WithAuditorKey,
        TwoSignatures,
    }

    #[test_case(TreeHeadSignature::Valid => matches Ok(()); "valid")]
    #[test_case(TreeHeadSignature::Missing => matches Err(Error::BadData(_)); "missing")]
    #[test_case(TreeHeadSignature::WrongKey => matches Err(Error::VerificationFailed(_)); "wrong key")]
    #[test_case(TreeHeadSignature::WithAuditorKey => matches Ok(()); "with auditor key")]
    #[test_case(TreeHeadSignature::TwoSignatures => matches Err(Error::BadData(_)); "two signatures")]
    fn verify_full_tree_head_contact_monitoring(signature: TreeHeadSignature) -> Result<()> {
        use ed25519_dalek::{Signer as _, SigningKey};

        let operator_key = SigningKey::from_bytes(&[1; 32]);
        let config = PublicConfig {
            mode: DeploymentMode::ContactMonitoring,
            signature_key: operator_key.verifying_key(),
            vrf_key: vrf::PublicKey::try_from(const_str::hex!(
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
            ))
            .expect("valid VRF key"),
        };
        let root = [2; 32];
        let now = SystemTime::now();
        let unsigned = TreeHead {
            tree_size: 4,
            timestamp: make_timestamp(now),
            signatures: vec![],
        };
        let sign = |key: &SigningKey, auditor_public_key: Vec<u8>| {
            let header =
                SingleSignatureTreeHead(unsigned.clone()).to_signable_header(&root, &config, None);
            crate::proto::Signature {
                auditor_public_key,
                signature: key.sign(&header).to_bytes().to_vec(),
            }
        };
        let signatures = match signature {
            TreeHeadSignature::Missing => vec![],
            TreeHeadSignature::Valid => vec![sign(&operator_key, vec![])],
            TreeHeadSignature::WrongKey => vec![sign(&SigningKey::from_bytes(&[3; 32]), vec![])],
            TreeHeadSignature::WithAuditorKey => vec![sign(&operator_key, vec![4; 32])],
            TreeHeadSignature::TwoSignatures => {
                vec![sign(&operator_key, vec![]), sign(&operator_key, vec![])]
            }
        };
        let fth = FullTreeHead {
            tree_head: Some(TreeHead {
                signatures,
                ..unsigned
            }),
            last: vec![],
            distinguished: vec![],
            full_auditor_tree_heads: vec![],
        };

        verify_full_tree_head(&config, &fth, root, None, None, now).map(|_| ())
    }
}
