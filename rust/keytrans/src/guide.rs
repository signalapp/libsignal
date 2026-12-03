//
// Copyright 2024 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//
use std::result::Result;

use crate::{SearchRange, implicit};

// Raised when the server's counters are not monotonic (`NON_MONOTONIC`), or
// when the guide's own invariants were broken (any other payload).
/// Search guide reached an invalid state: {0}
#[derive(Debug, displaydoc::Display)]
pub struct InvalidState(&'static str);

impl InvalidState {
    const NON_MONOTONIC: Self = Self("version counters are not monotonic");
}

pub struct VersionedId {
    id: u64,
    version: u32,
}

impl VersionedId {
    pub fn new(id: u64, version: u32) -> Self {
        Self { id, version }
    }
}

/// ProofGuide is used for determining which nodes should be accessed when
/// conducting searches in the Implicit Binary Search Tree.
pub struct ProofGuide {
    /// The validated search range: the key's first occurrence in the log, and
    /// the number of leaf entries.
    range: SearchRange,
    /// The version of the key being searched for.
    version: u32,
    /// List of ids to fetch as part of search. Never empty: it starts with the
    /// root or the frontier, and ids are only added.
    ids: Vec<u64>,
    /// List of ids that were fetched, and the counter found.
    sorted: Vec<VersionedId>,
    // Whether `ids` represent the frontier.
    is_frontier: bool,
}

impl ProofGuide {
    pub fn new(version: Option<u32>, range: SearchRange) -> Self {
        match version {
            None => Self::for_most_recent(range),
            Some(version) => Self::for_version(version, range),
        }
    }

    fn for_version(version: u32, range: SearchRange) -> Self {
        Self {
            range,
            version,
            ids: vec![implicit::root(range)],
            sorted: vec![],

            is_frontier: false,
        }
    }

    fn for_most_recent(range: SearchRange) -> Self {
        Self {
            range,
            version: 0,
            ids: implicit::frontier(range),
            sorted: vec![],

            is_frontier: true,
        }
    }

    /// Returns the next id to fetch, or `None` if the search proof is finished.
    fn poll(&mut self) -> Result<Option<u64>, InvalidState> {
        if let Some(&id) = self.ids.get(self.sorted.len()) {
            return Ok(Some(id));
        }
        self.sorted.sort_by_key(|versioned_id| versioned_id.id);

        // Check that the list of counters is monotonic.
        let sorted = self.sorted.windows(2).all(|w| w[0].version <= w[1].version);
        if !sorted {
            return Err(InvalidState::NON_MONOTONIC);
        }

        // Determine the "last" id looked up. Generally this is actually just
        // the last id that was looked up, but if we just fetched the frontier
        // then we start searching at the first element of the frontier with the
        // greatest version.
        //
        // None of the `expect`s below depend on server or stored client data,
        // so they can only be triggered by a bug in this module.
        let last = if self.is_frontier {
            self.version = self
                .sorted
                .last()
                .expect("sorted has at least as many entries as the non-empty frontier")
                .version;
            self.is_frontier = false;

            self.sorted
                .iter()
                .find(|versioned_id| versioned_id.version == self.version)
                .expect("self.version was just read from sorted")
                .id
        } else {
            *self
                .ids
                .last()
                .expect("ids starts non-empty and only grows")
        };
        if implicit::is_leaf(last) {
            return Ok(None);
        }

        // Find the counter associated with the last id looked up.
        let ctr = self
            .sorted
            .iter()
            .find(|versioned_id| versioned_id.id == last)
            .ok_or(InvalidState(
                "last id looked up must have corresponding entry in sorted",
            ))?
            .version;

        // Find the next id to lookup by moving left or right depending on ctr.
        let next_id = if ctr < self.version {
            if last == self.range.n() - 1 {
                return Ok(None);
            }
            implicit::right(last, self.range)
                .ok_or(InvalidState("search step moved outside the search range"))?
        } else {
            if last == self.range.start() {
                return Ok(None);
            }
            implicit::left(last, self.range)
                .ok_or(InvalidState("search step moved outside the search range"))?
        };
        self.ids.push(next_id);
        Ok(Some(next_id))
    }

    // Returns the index that represents the final search result.
    fn result(self) -> Option<(usize, u64)> {
        // `poll` clears `is_frontier` before it can return `None`, and `consume`
        // calls this only after `poll` returned `None`.
        assert!(
            !self.is_frontier,
            "result() called while the frontier is still pending"
        );

        let VersionedId {
            id: smallest_id,
            version: _,
        } = self
            .sorted
            .iter()
            // Just using find (== version) would iterate over all the items (> version) unnecessarily
            .find(|versioned_id| versioned_id.version >= self.version)
            .filter(|versioned_id| versioned_id.version == self.version)?;

        // Return the index of the search that contains the result we want.
        self.ids
            .into_iter()
            .enumerate()
            .find(|(_, id)| id == smallest_id)
    }

    /// Iterates over the ProofGuide by continuously calling `poll` until it returns `None`.
    /// Invokes `step` on each iteration passing it the current id for this step,
    /// and records the counter that `step` returns for that id.
    pub fn consume<StepF, E>(mut self, mut step: StepF) -> Result<Option<(usize, u64)>, E>
    where
        StepF: FnMut(u64) -> Result<u32, E>,
        E: From<InvalidState>,
    {
        loop {
            let Some(next_id) = self.poll()? else {
                return Ok(self.result());
            };
            let ctr = step(next_id)?;
            self.sorted.push(VersionedId::new(next_id, ctr));
        }
    }
}

#[cfg(test)]
mod test {
    use test_case::test_case;

    use super::*;

    fn execute_guide(
        guide: ProofGuide,
        start: u64,
        end: u64,
        target: u64,
    ) -> (Option<(usize, u64)>, Vec<u64>) {
        let mut ids = vec![];

        let result = guide.consume(|id| {
            assert!(
                (start..end).contains(&id),
                "Requested id is outside the expected range [start, end)"
            );

            ids.push(id);
            Ok::<u32, InvalidState>(if id < target { 0 } else { 1 })
        });

        (result.unwrap(), ids)
    }

    #[test_case(0, 100; "version 0")]
    #[test_case(1, 399; "version 1")]
    fn test_version_proof_guide(version: u32, expected_id: u64) {
        let guide = ProofGuide::for_version(version, SearchRange::for_test(100, 700));
        let (result, ids) = execute_guide(guide, 100, 700, 399);
        let (result_i, result_id) = result.unwrap();
        assert_eq!(ids[result_i], expected_id);
        assert_eq!(result_id, expected_id);
    }

    #[test_case(700, 701, 100; "target 701")]
    #[test_case(700, 399, 399; "target 399")]
    #[test_case(700, 699, 699; "target 699")]
    #[test_case(701, 700, 700; "target 700")]
    fn test_most_recent_proof_guide(end: u64, target: u64, expected_id: u64) {
        let guide = ProofGuide::for_most_recent(SearchRange::for_test(100, end));
        let (result, ids) = execute_guide(guide, 100, end, target);
        let (result_i, result_id) = result.unwrap();
        assert_eq!(ids[result_i], expected_id);
        assert_eq!(result_id, expected_id);
    }
}
