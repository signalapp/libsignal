//
// Copyright 2024 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//
//! Implements the Implicit Binary Search Tree.

use std::collections::HashSet;

pub use crate::left_balanced::is_leaf;
use crate::left_balanced::{left_step, log2, parent_step, right_step};
use crate::{SearchRange, TreeSize};

/// Walks `x` down the tree until it lands inside the search range.
///
/// Returns `None` if no node under `x` is inside the range. `root`, `left`
/// and `right` only call this when one is.
fn move_within(mut x: u64, range: SearchRange) -> Option<u64> {
    while !range.contains(x) {
        x = if x < range.start() {
            right_step(x)?
        } else {
            left_step(x)?
        };
    }
    Some(x)
}

// Returns the root of the whole tree, which `root` narrows down to the search
// range.
fn tree_root(n: TreeSize) -> u64 {
    (1 << log2(n.get())) - 1
}

/// Returns the position of the root node of a search.
pub fn root(range: SearchRange) -> u64 {
    // Any valid range lies inside the tree root's subtree, so `move_within`
    // succeeds.
    move_within(tree_root(range.size()), range).expect("the search range is under the tree root")
}

/// Returns the left child of an intermediate node.
///
/// Returns `None` if `x` is a leaf, outside the range, or equal to `start`,
/// whose left subtree ends at `start - 1`, outside the range.
pub fn left(x: u64, range: SearchRange) -> Option<u64> {
    if x <= range.start() || x >= range.n() {
        return None;
    }
    move_within(left_step(x)?, range)
}

/// Returns the right child of an intermediate node.
///
/// Returns `None` if `x` is a leaf, outside the range, or equal to `n - 1`,
/// whose right subtree starts at `n`, outside the range.
pub fn right(x: u64, range: SearchRange) -> Option<u64> {
    if x < range.start() || x >= range.n() - 1 {
        return None;
    }
    move_within(right_step(x)?, range)
}

// Returns `None` if `x` is the tree root or outside the tree.
fn parent(x: u64, n: TreeSize) -> Option<u64> {
    if x >= n.get() || x == tree_root(n) {
        return None;
    }
    // Any other node is below the tree root, so the climb ends at or below the
    // tree root.
    let mut p = parent_step(x).expect("nodes below the tree root have a parent");
    while p >= n.get() {
        p = parent_step(p).expect("nodes below the tree root have a parent");
    }
    Some(p)
}

/// Returns the ancestors of `x`, lowest first, up to and including the root
/// of the search, or `None` if `x` is outside the search range. The result
/// can include ancestors before the start of the range.
///
/// This is the one place where `x` is checked against the range;
/// [`monitoring_path`] and [`full_monitoring_path`] inherit the check.
fn direct_path(mut x: u64, range: SearchRange) -> Option<Vec<u64>> {
    if !range.contains(x) {
        return None;
    }
    let r = root(range);
    let mut out = vec![];
    while x != r {
        x = parent(x, range.size()).expect("nodes below the search root have a parent");
        out.push(x);
    }
    Some(out)
}

/// Returns the ancestors of `x` to its right, which are checked as part of
/// monitoring a single version of a key, or `None` if `x` is outside the range.
pub fn monitoring_path(x: u64, range: SearchRange) -> Option<Vec<u64>> {
    Some(
        direct_path(x, range)?
            .into_iter()
            .filter(|parent| *parent > x)
            .collect(),
    )
}

/// Returns the frontier of the log.
pub fn frontier(range: SearchRange) -> Vec<u64> {
    let mut last = root(range);
    let mut frontier = vec![last];
    while last != range.n() - 1 {
        last = right(last, range).expect("frontier nodes before n - 1 have a right child");
        frontier.push(last);
    }
    frontier
}

/// Returns the frontier nodes above the highest one already covered by
/// `entries`.
///
/// Returns `None` when no frontier node is covered, which can only happen for
/// an entry outside the search range; `full_monitoring_path` rejects those
/// first.
fn monitoring_frontier(frontier: &[u64], entries: HashSet<u64>) -> Option<Vec<u64>> {
    let (index, _value) = frontier
        .iter()
        .enumerate()
        .rev()
        .find(|(_index, value)| entries.contains(value))?;
    Some(frontier[index + 1..].to_vec())
}

/// Returns the full set of entries that should be checked as part of monitoring
/// a particular version of a key.
///
/// Returns `None` if `entry` is outside the search range; see [`direct_path`].
pub fn full_monitoring_path(entry: u64, range: SearchRange) -> Option<Vec<u64>> {
    let mut path = vec![];
    let mut dedup = HashSet::new();
    for x in monitoring_path(entry, range)? {
        if dedup.insert(x) {
            path.push(x);
        }
    }
    dedup.insert(entry);
    path.extend(monitoring_frontier(&frontier(range), dedup)?);
    Some(path)
}

/// Returns the smallest tree size in which the entry has an ancestor to its
/// right.
///
/// This walks above the tree, so the `MAX_TREE_SIZE` bound that covers the
/// rest of this module does not apply, and it can return `None` for an entry
/// far outside the tree. `entry` is a `MonitoringData::ptrs` key, which can be
/// changed after loading, so it is not guaranteed to be inside the tree.
fn first_parent_to_the_right(entry: &u64) -> Option<u64> {
    let mut out = *entry;
    while out <= *entry {
        out = parent_step(out)?;
    }
    out.checked_add(1)
}

/// Returns the smallest tree size at which one of `entries` gets a new parent
/// to its right, which is when monitoring next has something to check.
///
/// Returns `None` if `entries` is empty, or if one of them is too large for
/// [`first_parent_to_the_right`].
pub fn next_monitor(entries: &[u64]) -> Option<u64> {
    let mut best: Option<u64> = None;
    for entry in entries {
        let candidate = first_parent_to_the_right(entry)?;
        best = Some(best.map_or(candidate, |b: u64| b.min(candidate)));
    }
    best
}

#[cfg(test)]
mod test {
    use proptest::prelude::*;
    use test_case::test_case;

    use super::*;
    use crate::MAX_TREE_SIZE;
    use crate::left_balanced::level;

    #[derive(Clone, Debug)]
    struct StartAndN {
        start: u64,
        n: u64,
    }

    prop_compose! {
        /// `start < n <= MAX_TREE_SIZE`. Half the draws use `n < 64`, where
        /// the interesting cases are.
        fn valid_start_and_n()(n in prop_oneof![1u64..64, 1u64..=MAX_TREE_SIZE])
            (start in 0..n, n in Just(n)) -> StartAndN {
            StartAndN { start, n }
        }
    }

    prop_compose! {
        /// `start <= entry < n`, biased towards the two boundaries.
        fn valid_monitoring_args()(config in valid_start_and_n(), choice in 0u8..3,
                                   offset in any::<u64>()) -> (u64, u64, u64) {
            let StartAndN { start, n } = config;
            let entry = match choice {
                0 => start,
                1 => n - 1,
                _ => start + offset % (n - start),
            };
            (entry, start, n)
        }
    }

    #[test_case(0, 0, 1 => Some(vec![]); "single leaf")]
    #[test_case(15, 0, 20 => Some(vec![]); "root")]
    #[test_case(10, 0, 20 => Some(vec![9, 11, 7, 15]); "leaf")]
    #[test_case(19, 0, 20 => Some(vec![15]); "parent at or above n")]
    #[test_case(2, 2, 4 => Some(vec![1, 3]); "parent below start")]
    #[test_case(MAX_TREE_SIZE - 1, 0, MAX_TREE_SIZE => Some(vec![]); "root of largest tree")]
    #[test_case(1, 2, 4 => None; "before start")]
    #[test_case(4, 2, 4 => None; "at n")]
    #[test_case(u64::MAX, 0, 20 => None; "u64 max")]
    fn direct_path_values(x: u64, start: u64, n: u64) -> Option<Vec<u64>> {
        direct_path(x, SearchRange::for_test(start, n))
    }

    #[test_case(0, 1 => None; "single leaf")]
    #[test_case(15, 20 => None; "root")]
    #[test_case(MAX_TREE_SIZE - 1, MAX_TREE_SIZE => None; "root of largest tree")]
    #[test_case(20, 20 => None; "at n")]
    #[test_case(u64::MAX, 20 => None; "u64 max")]
    #[test_case(0, 20 => Some(1); "first leaf")]
    #[test_case(19, 20 => Some(15); "parent at or above n")]
    #[test_case(MAX_TREE_SIZE - 2, MAX_TREE_SIZE => Some(MAX_TREE_SIZE - 3); "last leaf of largest tree")]
    fn parent_values(x: u64, n: u64) -> Option<u64> {
        parent(x, TreeSize::for_test(n))
    }

    #[test]
    fn root_prop() {
        proptest!(|(config in valid_start_and_n())|{
            let StartAndN { start, n } = config;
            let r = root(SearchRange::for_test(start, n));
            // The search root is inside the range, and its subtree covers the
            // whole range.
            let half_width = (1u64 << level(r)) - 1;
            assert!((start..n).contains(&r));
            assert!(r - half_width <= start);
            assert!(r + half_width >= n - 1);
        });
    }

    #[test]
    fn frontier_prop() {
        proptest!(|(config in valid_start_and_n())| {
            let StartAndN { start, n } = config;
            let f = frontier(SearchRange::for_test(start, n));
            assert!(f.len() <= log2(n) as usize + 1);
            assert_eq!(*f.last().expect("non-empty"), n - 1);
            for x in &f {
                assert!((start..n).contains(x));
            }
        });
    }

    #[test]
    fn full_monitoring_path_prop() {
        proptest!(|((entry, start, n) in valid_monitoring_args())| {
            let path = full_monitoring_path(entry, SearchRange::for_test(start, n))
                .expect("total under the precondition");
            assert!(path.len() <= 2 * log2(n) as usize + 2);
        });
    }

    #[test]
    fn full_monitoring_path_rejects_entry_outside_range() {
        proptest!(|(config in valid_start_and_n(), offset in 1u64..64)| {
            let StartAndN { start, n } = config;
            let r = SearchRange::for_test(start, n);
            assert_eq!(full_monitoring_path(n.saturating_add(offset - 1), r), None);
            if start > 0 {
                assert_eq!(full_monitoring_path(start - 1, r), None);
            }
        });
    }

    #[test]
    fn next_monitor_prop() {
        proptest!(|(entries in prop::collection::vec(
            prop_oneof![0u64..64, 0u64..(1u64 << 62)], 1..8))| {
            let out = next_monitor(&entries).expect("total below 2^63 - 1");
            let min = entries.iter().copied().min().expect("non-empty");
            // Bounded by the smallest entry, since `next_monitor` takes the
            // minimum.
            assert!(out > min);
            assert!(out <= 2 * min + 2);
        });
    }

    #[test]
    fn monitoring_path_rejects_node_outside_range() {
        for n in 1u64..40 {
            for start in 0..n {
                let r = SearchRange::for_test(start, n);
                for x in 0u64..60 {
                    if !r.contains(x) {
                        assert_eq!(monitoring_path(x, r), None, "({x}, {start}, {n})");
                    }
                }
            }
        }
        let r = SearchRange::for_test(2, 4);
        assert_eq!(monitoring_path(0, r), None);
        assert_eq!(monitoring_path(2, r), Some(vec![3]));
    }

    #[test]
    fn next_monitor_returns_none_for_some_large_entries() {
        assert_eq!(next_monitor(&[]), None);
        // These return `None`.
        assert_eq!(next_monitor(&[(1u64 << 63) - 1]), None);
        assert_eq!(next_monitor(&[u64::MAX]), None);
        assert_eq!(next_monitor(&[u64::MAX - 1]), None);
        // ... but `2^63`, which is larger than the first of those, does not.
        assert_eq!(next_monitor(&[1u64 << 63]), Some((1u64 << 63) + 2));
        // One below the boundary still works, and is the tight case.
        assert_eq!(next_monitor(&[(1u64 << 63) - 2]), Some(1u64 << 63));
    }
}
