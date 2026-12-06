//
// Copyright 2024 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

//! Contains functions that are shared between the two left-balanced search tree
//! implementations (the Log Tree and the Implicit Binary Search Tree).
//!
//! This module works on a flat array representation, where the nodes of the
//! tree are numbered from left to right. Leaf nodes are stored in even-numbered
//! indices, while intermediate nodes are stored in odd-numbered indices:
//!
//! ```text
//!                              X
//!                              |
//!                    .---------+---------.
//!                   /                     \
//!                  X                       X
//!                  |                       |
//!              .---+---.               .---+---.
//!             /         \             /         \
//!            X           X           X           X
//!           / \         / \         / \         /
//!          /   \       /   \       /   \       /
//!         X     X     X     X     X     X     X
//!
//! Index:  0  1  2  3  4  5  6  7  8  9 10 11 12 13
//! ```
//!
//! The bit twiddling functions in this file are all taken from RFC 9420,
//! although you will not find more insight on how/why they work there.

use std::num::NonZero;

pub fn log2(n: u64) -> u32 {
    n.checked_ilog2().unwrap_or(0)
}

/// Returns true if x is the position of a leaf node.
pub fn is_leaf(x: u64) -> bool {
    (x & 1) == 0
}

/// Returns the level of a node in the tree. Leaves are level 0, their parents
/// are level 1, and so on.
///
/// Returns 64 for `u64::MAX`.
pub fn level(x: u64) -> usize {
    x.trailing_ones() as usize
}

/// Returns the left child of `x`, or `None` if `x` is a leaf.
pub fn left_step(x: u64) -> Option<u64> {
    let k = NonZero::new(level(x))?;
    Some(x ^ (1 << (k.get() - 1)))
}

/// Returns the right child of `x`, or `None` if `x` is a leaf.
///
/// Panics for `u64::MAX`, whose right child does not fit in a `u64`. No tree
/// bounded by [`crate::MAX_TREE_SIZE`] contains that index, so only a bug can
/// pass it.
pub fn right_step(x: u64) -> Option<u64> {
    assert_ne!(x, u64::MAX, "u64::MAX has no right child");
    let k = NonZero::new(level(x))?;
    Some(x ^ (3 << (k.get() - 1)))
}

// The highest node of a tree with `n` leaves has level `ceil(log2(n))`, so
// `parent_step` returns `Some` for every node of a tree bounded by
// `MAX_TREE_SIZE`.
const _: () = assert!(crate::MAX_TREE_SIZE.next_power_of_two().ilog2() < 63);

/// Returns the parent of `x` in the (unbounded) left-balanced tree, raising
/// the level by exactly one.
///
/// Returns `None` when `level(x) >= 63`, where the shift by `level(x) + 1`
/// below would not fit in a `u64`. No node of a tree bounded by
/// [`crate::MAX_TREE_SIZE`] has that level, but [`crate::implicit`]'s
/// `first_parent_to_the_right` walks above the tree.
pub fn parent_step(x: u64) -> Option<u64> {
    let k = level(x);
    if k >= 63 {
        return None;
    }
    let b = (x >> (k + 1)) & 1;
    Some((x | (1 << k)) ^ (b << (k + 1)))
}
