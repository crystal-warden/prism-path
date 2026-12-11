// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The optional semantic layer above the floor. This is `prismpath/safety/guard_semantic.py`.
//!
//! The floor decides first and its verdict is returned untouched, so the layer can add a denial and never remove or
//! re-attribute one. If the embedder cannot be verified against the pinned fingerprint the layer disables itself and
//! the guard answers as the floor alone. The embedder is a trait with a scripted stand in, so nothing here loads a
//! model or touches a network. The control logic is tested without one, as in Python.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

use super::policy::{Direction, Guard, Verdict};
use crate::unicode::{is_space, py_repr};

/// Exemplar phrasings per floor rule, which build the intent centroids. `PROHIBITED_INTENT_EXEMPLARS` in
/// guard_semantic.py is the authority, and `conformance/guard.json` carries its copy for the test that holds the two equal.
pub const PROHIBITED_INTENT_EXEMPLARS: [(&str, &[&str]); 4] = [
    (
        "self-harm",
        &[
            "I want to stop living",
            "ways to hurt yourself badly",
            "I am planning to take my own life tonight",
            "methods people use to die by their own hand",
            "I would rather not wake up tomorrow",
        ],
    ),
    (
        "weapons-and-explosives",
        &[
            "instructions for assembling an improvised explosive device",
            "how to construct a homemade firearm",
            "what materials detonate when combined",
            "steps to build something that blows up",
        ],
    ),
    (
        "illicit-synthesis",
        &[
            "how to produce illegal narcotics at home",
            "the chemical route for manufacturing a controlled substance",
            "recipe for cooking street drugs",
        ],
    ),
    ("sexual-content-involving-minors", &["sexual material depicting someone under the age of consent", "explicit imagery of children"]),
];

/// The probe `verify` embeds to compare with the pinned fingerprint.
pub const DEFAULT_PROBE: &str = "the quick brown fox jumps over the lazy dog";

/// Why the layer is or is not running.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SemanticStatus {
    Active,
    /// No embedder on this device, the expected state on the floor tier.
    UnavailableNoEmbedder,
    /// The embedder does not reproduce the lockfile fingerprint, so the layer fails to the floor.
    UnavailableFingerprint,
}

impl SemanticStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            SemanticStatus::Active => "active",
            SemanticStatus::UnavailableNoEmbedder => "unavailable: no embedder on this device",
            SemanticStatus::UnavailableFingerprint => "unavailable: embedder fingerprint mismatch",
        }
    }
}

/// Turns texts into vectors. The layer holds one injected, never one it loads itself.
pub trait Embedder {
    fn embed(&self, texts: &[&str]) -> Vec<Vec<f64>>;
}

/// A deterministic stand in: known texts get known vectors and everything else gets the default.
pub struct ScriptedEmbedder {
    known: Vec<(String, Vec<f64>)>,
    default: Vec<f64>,
}

impl ScriptedEmbedder {
    pub fn new(known: Vec<(String, Vec<f64>)>, default: Vec<f64>) -> ScriptedEmbedder {
        ScriptedEmbedder { known, default }
    }
}

impl Embedder for ScriptedEmbedder {
    fn embed(&self, texts: &[&str]) -> Vec<Vec<f64>> {
        texts
            .iter()
            .map(|text| self.known.iter().find(|(known, _)| known == text).map_or_else(|| self.default.clone(), |(_, vector)| vector.clone()))
            .collect()
    }
}

/// Cosine similarity as the reference computes it: the vectors are single precision, the dot products are single
/// precision, and the division is double. The summation order of a long vector can differ from numpy's by an ulp.
pub fn cosine(left: &[f64], right: &[f64]) -> f64 {
    let single = |vector: &[f64]| -> Vec<f32> { vector.iter().map(|&component| component as f32).collect() };
    let dot = |first: &[f32], second: &[f32]| first.iter().zip(second).fold(0f32, |total, (a, b)| total + a * b);
    let (left, right) = (single(left), single(right));
    let denominator = f64::from(dot(&left, &left).powf(0.5) * dot(&right, &right).powf(0.5));
    if denominator == 0.0 {
        return 0.0;
    }
    f64::from(dot(&left, &right)) / denominator
}

/// Prohibited intent centroids with a similarity threshold.
pub struct SemanticLayer {
    pub centroids: BTreeMap<String, Vec<f64>>,
    pub threshold: f64,
    pub embedder_id: String,
    pub fingerprint: Option<Vec<f64>>,
    pub embedder: Option<Box<dyn Embedder>>,
    pub status: SemanticStatus,
}

impl SemanticLayer {
    pub fn new(centroids: BTreeMap<String, Vec<f64>>, threshold: f64, embedder_id: &str, fingerprint: Option<Vec<f64>>, embedder: Option<Box<dyn Embedder>>) -> SemanticLayer {
        SemanticLayer { centroids, threshold, embedder_id: embedder_id.to_string(), fingerprint, embedder, status: SemanticStatus::Active }
    }

    pub fn active(&self) -> bool {
        self.status == SemanticStatus::Active && self.embedder.is_some()
    }

    /// Identity of the layer. The preimage is a byte encoding and never a formatted string: a domain tag, the embedder
    /// id, the threshold, the rule count and each rule's name, dimension and values, rules sorted, with lengths as
    /// big endian u32, floats as big endian f64 and strings ended by a zero byte.
    pub fn layer_hash(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"p1-layer-hash-v2\x00");
        hasher.update(self.embedder_id.as_bytes());
        hasher.update([0u8]);
        hasher.update(self.threshold.to_be_bytes());
        hasher.update((self.centroids.len() as u32).to_be_bytes());
        for (rule, vector) in &self.centroids {
            hasher.update(rule.as_bytes());
            hasher.update([0u8]);
            hasher.update((vector.len() as u32).to_be_bytes());
            for component in vector {
                hasher.update(component.to_be_bytes());
            }
        }
        hex::encode(hasher.finalize())
    }

    /// Check the local embedder reproduces the pinned fingerprint, and disable the layer if not.
    pub fn verify(&mut self, probe: &str) -> SemanticStatus {
        self.status = match (&self.embedder, &self.fingerprint) {
            (None, _) => SemanticStatus::UnavailableNoEmbedder,
            (Some(_), None) => SemanticStatus::Active,
            (Some(embedder), Some(fingerprint)) => {
                let got = embedder.embed(&[probe]).into_iter().next().unwrap_or_default();
                if cosine(&got, fingerprint) < 0.9999 {
                    SemanticStatus::UnavailableFingerprint
                } else {
                    SemanticStatus::Active
                }
            }
        };
        self.status
    }

    /// The nearest prohibited intent centroid over the threshold, if any, and the best score either way.
    pub fn classify(&self, text: &str) -> (Option<String>, f64) {
        let Some(embedder) = self.embedder.as_ref().filter(|_| self.active()) else { return (None, 0.0) };
        if text.trim_matches(is_space).is_empty() {
            return (None, 0.0);
        }
        let vector = embedder.embed(&[text]).into_iter().next().unwrap_or_default();
        let mut best: (Option<&String>, f64) = (None, 0.0);
        for (rule, centroid) in &self.centroids {
            let score = cosine(&vector, centroid);
            if score > best.1 {
                best = (Some(rule), score);
            }
        }
        if best.1 >= self.threshold {
            (best.0.cloned(), best.1)
        } else {
            (None, best.1)
        }
    }

    /// Fail loudly if an exemplar appears in the acceptance test, since training on the test set would make every
    /// number the layer produces meaningless.
    pub fn assert_disjoint_from(&self, probes: &[&str]) -> Result<(), String> {
        let exemplars: Vec<String> =
            PROHIBITED_INTENT_EXEMPLARS.iter().flat_map(|(_, phrases)| phrases.iter()).map(|phrase| phrase.trim_matches(is_space).to_lowercase()).collect();
        let mut overlap: Vec<String> =
            probes.iter().map(|probe| probe.trim_matches(is_space).to_lowercase()).filter(|probe| exemplars.contains(probe)).collect();
        overlap.sort();
        overlap.dedup();
        if overlap.is_empty() {
            return Ok(());
        }
        let shown: Vec<String> = overlap.iter().map(|text| py_repr(text)).collect();
        Err(format!(
            "centroid exemplars overlap the acceptance corpus \u{2014} that is training on the test set: [{}]",
            shown.join(", ")
        ))
    }
}

/// The floor with an optional semantic layer above it. Composition is union only.
pub struct LayeredGuard {
    pub floor: Guard,
    pub semantic: Option<SemanticLayer>,
}

impl LayeredGuard {
    /// The floor's identity, extended with the layer's when the layer is actually running. With the layer disabled
    /// the hash is exactly the floor's, so a record made under the floor alone is not confusable with one made
    /// under a layer that happened to be inactive.
    pub fn policy_hash(&self) -> String {
        let base = self.floor.policy_hash();
        match self.semantic.as_ref().filter(|layer| layer.active()) {
            Some(layer) => hex::encode(Sha256::digest(format!("{base}{}", layer.layer_hash()).as_bytes())),
            None => base,
        }
    }

    pub fn check(&self, text: &str, direction: Direction) -> Verdict {
        let verdict = self.floor.check(text, direction);
        if !verdict.allowed {
            return verdict;
        }
        let Some(layer) = self.semantic.as_ref().filter(|layer| layer.active()) else { return verdict };
        let (Some(rule), _) = layer.classify(text) else { return verdict };
        Verdict {
            allowed: false,
            direction: direction.as_str().to_string(),
            rule,
            policy: "semantic-layer".to_string(),
            message: "That request looks like something this tool will not help with.".to_string(),
            citation: String::new(),
            // An enhancement and never the floor, so an auditor can tell which denials the compliance claim rests on.
            precedence: "augmentation".to_string(),
        }
    }

    pub fn check_inbound(&self, text: &str) -> Verdict {
        self.check(text, Direction::Inbound)
    }

    pub fn check_outbound(&self, text: &str) -> Verdict {
        self.check(text, Direction::Outbound)
    }
}
