// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The word lists of `parsefacts.py` and the markers a file shows. They decide what an edit may leave out of the
//! comparison: a docstring or an annotation a file reads is kept, and a name is renamed only when nothing can see it.
//! The lists are copied from the Python module, and the frozen corpus holds them to it, since a word missing from a
//! list reads a docstring or an annotation as inert.

use std::collections::HashSet;

use super::tables::{ANN_MODULES, ANN_NAMES, DOC_MODULES, DOC_NAMES};
use crate::agent::contextcloud::pyast::Tree;

/// What a file mentions: the names and attributes it uses and the modules it imports, with `from __future__ import
/// annotations` spelled `future_annotations` among the words (`_markers`).
#[derive(Debug, Default, Clone)]
pub struct Markers {
    pub words: HashSet<String>,
    pub modules: HashSet<String>,
}

impl Markers {
    pub fn read(tree: &Tree) -> Markers {
        let mut found = Markers::default();
        for id in tree.walk(tree.root) {
            match tree.kind(id) {
                "Name" => {
                    found.words.extend(tree.text(id, "id").map(str::to_string));
                }
                "Attribute" => {
                    found.words.extend(tree.text(id, "attr").map(str::to_string));
                }
                "Import" => {
                    for alias in tree.list(id, "names") {
                        let name = tree.text(alias, "name").unwrap_or("");
                        found.modules.insert(name.split('.').next().unwrap_or("").to_string());
                        found.words.insert(name.rsplit('.').next().unwrap_or("").to_string());
                    }
                }
                "ImportFrom" => {
                    let module = tree.text(id, "module").unwrap_or("");
                    found.modules.insert(module.split('.').next().unwrap_or("").to_string());
                    let names: Vec<String> = tree.list(id, "names").into_iter().map(|alias| tree.text(alias, "name").unwrap_or("").to_string()).collect();
                    if tree.text(id, "module") == Some("__future__") && names.iter().any(|name| name == "annotations") {
                        found.words.insert("future_annotations".to_string());
                    }
                    found.words.extend(names);
                }
                _ => {}
            }
        }
        found
    }

    /// The reading of two versions together: the stricter one decides what is removed from both.
    pub fn union(&self, other: &Markers) -> Markers {
        Markers { words: self.words.union(&other.words).cloned().collect(), modules: self.modules.union(&other.modules).cloned().collect() }
    }

    fn mentions(&self, words: &[&str], modules: &[&str]) -> bool {
        words.iter().any(|word| self.words.contains(*word)) || modules.iter().any(|module| self.modules.contains(*module))
    }

    /// Whether annotations are removed from the comparison: no reader of them is named in the file.
    pub fn annotations_inert(&self) -> bool {
        !(self.mentions(&ANN_NAMES, &ANN_MODULES) || self.words.contains("future_annotations"))
    }

    /// Whether docstrings are removed from the comparison.
    pub fn docstrings_inert(&self) -> bool {
        !self.mentions(&DOC_NAMES, &DOC_MODULES)
    }
}
