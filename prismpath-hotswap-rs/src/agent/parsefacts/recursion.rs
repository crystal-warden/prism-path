// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Where Python's `RecursionError` falls in the passes of `parsefacts.py`, so that a tree Python gives up on reads at the
//! restrictive value here too.
//!
//! Python raises `RecursionError` when its stack passes 1000 frames, and the frames above the reading depend on who
//! called it. The Rust reading uses 900 as the edit reader does (`editreach::scope::RECURSION_LIMIT`), so it gives up a
//! little before Python does and never after. A tree in the band between is read `code` and `false` here and may be
//! read otherwise by Python, which is the restrictive side (DIVERGENCES.md).
//!
//! The frames each pass spends per level of the tree, from `copy.py`, `ast.py` and the transformers:
//!   copy.deepcopy   4 through a field that holds a node, 6 through one that holds a list of them
//!   a transformer   2 (`visit` and `generic_visit`), whatever the field holds
//!   ast.dump        1 through a field that holds a node, 2 through a list (`Tree::dump_depth`)

use crate::agent::contextcloud::pyast::{Field, NodeId, Tree};

/// The frames the reading may spend, as `editreach::scope::RECURSION_LIMIT`.
pub const FRAME_BUDGET: usize = 900;
/// The frames a leaf spends beyond the levels above it: the deepcopy of its own state and of an atom.
const LEAF_FRAMES: usize = 8;

/// The most frames `copy.deepcopy` of the tree spends on one path.
pub fn copy_frames(tree: &Tree) -> usize {
    deepest(tree, 4, 6) + LEAF_FRAMES
}

/// The most frames a `NodeTransformer` spends on one path.
pub fn transform_frames(tree: &Tree) -> usize {
    deepest(tree, 2, 2) + LEAF_FRAMES
}

/// The most frames `ast.dump` spends.
pub fn dump_frames(tree: &Tree) -> usize {
    tree.dump_depth()
}

/// The largest sum of the cost of each step down the tree, a node held by a field costing `single` and a node held by a
/// list costing `listed`.
fn deepest(tree: &Tree, single: usize, listed: usize) -> usize {
    let mut worst = 0;
    let mut stack: Vec<(NodeId, usize)> = vec![(tree.root, 0)];
    while let Some((node, spent)) = stack.pop() {
        worst = worst.max(spent);
        for (_, field) in &tree.nodes[node].fields {
            match field {
                Field::Node(child) | Field::OptionalNode(Some(child)) => stack.push((*child, spent + single)),
                Field::Nodes(children) => stack.extend(children.iter().map(|child| (*child, spent + listed))),
                Field::OptionalNodes(children) => stack.extend(children.iter().flatten().map(|child| (*child, spent + listed))),
                _ => {}
            }
        }
    }
    worst
}

/// Whether Python would run out of frames in a pass costing `frames`.
pub fn exhausts(frames: usize) -> bool {
    frames > FRAME_BUDGET
}
