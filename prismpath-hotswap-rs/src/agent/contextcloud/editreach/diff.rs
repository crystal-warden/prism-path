// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The lines an edit changes, found as `difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes()` finds them.
//!
//! Which lines count as changed decides which functions an edit touches, so the matching must be the same one Python
//! makes where two matchings are equally long. This is a port of `find_longest_match` and `get_matching_blocks` with no
//! junk and no automatic popularity filter: the block taken is the longest, the earliest in `a`, and then the
//! earliest in `b`.

use std::collections::HashMap;

/// One matching block: `a[a_start..a_start + size] == b[b_start..b_start + size]`.
type Block = (usize, usize, usize);

fn longest_match(old: &[&str], new_index: &HashMap<&str, Vec<usize>>, new_length: usize, a_range: (usize, usize), b_range: (usize, usize)) -> Block {
    let (a_low, a_high) = a_range;
    let (b_low, b_high) = b_range;
    let (mut best_i, mut best_j, mut best_size) = (a_low, b_low, 0usize);
    // the length of the run that ends at `j` of the line before, and of this line, held by `j + 1` so that `j - 1` of 0 is the
    // empty run, and cleared by the places that were set
    let mut lengths = vec![0usize; new_length + 1];
    let mut next_lengths = vec![0usize; new_length + 1];
    let mut set: Vec<usize> = Vec::new();
    let mut next_set: Vec<usize> = Vec::new();
    for (i, line) in old.iter().enumerate().take(a_high).skip(a_low) {
        if let Some(indices) = new_index.get(line) {
            for &j in indices {
                if j < b_low {
                    continue;
                }
                if j >= b_high {
                    break;
                }
                let size = lengths[j] + 1;
                next_lengths[j + 1] = size;
                next_set.push(j + 1);
                if size > best_size {
                    best_i = i + 1 - size;
                    best_j = j + 1 - size;
                    best_size = size;
                }
            }
        }
        for place in set.drain(..) {
            lengths[place] = 0;
        }
        std::mem::swap(&mut lengths, &mut next_lengths);
        std::mem::swap(&mut set, &mut next_set);
    }
    (best_i, best_j, best_size)
}

/// `get_matching_blocks`, with the blocks that touch merged and the closing empty block left out.
fn matching_blocks(old: &[&str], new: &[&str]) -> Vec<Block> {
    let mut new_index: HashMap<&str, Vec<usize>> = HashMap::new();
    for (index, line) in new.iter().enumerate() {
        new_index.entry(line).or_default().push(index);
    }
    let mut queue = vec![(0usize, old.len(), 0usize, new.len())];
    let mut blocks: Vec<Block> = Vec::new();
    while let Some((a_low, a_high, b_low, b_high)) = queue.pop() {
        let (i, j, size) = longest_match(old, &new_index, new.len(), (a_low, a_high), (b_low, b_high));
        if size > 0 {
            blocks.push((i, j, size));
            if a_low < i && b_low < j {
                queue.push((a_low, i, b_low, j));
            }
            if i + size < a_high && j + size < b_high {
                queue.push((i + size, a_high, j + size, b_high));
            }
        }
    }
    blocks.sort_unstable();
    let mut merged: Vec<Block> = Vec::new();
    for (i, j, size) in blocks {
        match merged.last_mut() {
            Some(last) if last.0 + last.2 == i && last.1 + last.2 == j => last.2 += size,
            _ => merged.push((i, j, size)),
        }
    }
    merged
}

/// The 1 based lines of `a` that change and of `b` that are added, as `changed_lines` takes them from the opcodes that
/// are not `equal`.
pub fn changed_lines(old: &[&str], new: &[&str]) -> (Vec<usize>, Vec<usize>) {
    let (mut old_lines, mut new_lines) = (Vec::new(), Vec::new());
    let (mut i, mut j) = (0usize, 0usize);
    let mut closing = matching_blocks(old, new);
    closing.push((old.len(), new.len(), 0));
    for (a_start, b_start, size) in closing {
        if i < a_start {
            old_lines.extend(i + 1..=a_start);
        }
        if j < b_start {
            new_lines.extend(j + 1..=b_start);
        }
        i = a_start + size;
        j = b_start + size;
    }
    (old_lines, new_lines)
}
