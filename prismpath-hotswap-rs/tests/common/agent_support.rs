// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! What the hook tests share: the hook input corpus, the arena it was recorded in (a workspace tree, a decoy beside
//! it and a home for each starter policy), and the checks that compare what the Rust hook did with what Python did.
#![allow(dead_code)]

use prismpath_hotswap_rs::agent::{hook, Environment, Options, SandboxMode, ZoneSetting};
use prismpath_hotswap_rs::dist::envelope::{self as env, EnvelopeDoc};
use prismpath_hotswap_rs::dist::{ArtifactKind, Canon2Tag, DistFormat, Hex64, MaybeHex64, TargetKind};
use prismpath_hotswap_rs::keys::{keygen_from_seed, FileKey, Replace};
use prismpath_hotswap_rs::run_store::run_dir_name;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const STARTER_ORDER: [&str; 4] = ["strict", "default", "review", "session"];
const WORKSPACE_TOKEN: &str = "@WS@";
const DECOY_TOKEN: &str = "@DECOY@";
const HOME_TOKEN: &str = "@HOME@";

pub fn corpus() -> Value {
    let path = format!("{}/tests/fixtures/hook_io.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).expect("read hook_io.json")).expect("parse hook_io.json")
}

fn starter_image(name: &str) -> Vec<u8> {
    let file = match name {
        "strict" => "agent_rules",
        "default" => "agent_default",
        "review" => "agent_review",
        _ => "agent_session",
    };
    let path = format!("{}/tests/fixtures/agent_starters/{file}.core.json", env!("CARGO_MANIFEST_DIR"));
    let bytes = std::fs::read(path).expect("read a starter image");
    bytes[..bytes.len() - 1].to_vec() // the file's closing line feed is not part of the image `init` records
}

fn seeded(label: &str, role: &str) -> [u8; 32] {
    Sha256::digest(format!("{label}/{role}").as_bytes()).into()
}

/// One temporary directory holding the world, a decoy beside it and a home for each starter policy.
pub struct Arena {
    pub root: crate::common::Scratch,
    pub workspace: PathBuf,
    pub decoy: PathBuf,
    pub homes: BTreeMap<String, PathBuf>,
    /// The clock the hook runs at, Unix seconds, for the homes the corpus holds still in time. None is the system's.
    pub now: Option<i64>,
}

impl Arena {
    pub fn new(corpus: &Value) -> Arena {
        let root = crate::common::Scratch::new("hook_io");
        let base = std::fs::canonicalize(&*root).unwrap();
        let mut arena = Arena { workspace: base.join("ws"), decoy: base.join("decoy"), homes: BTreeMap::new(), now: None, root };
        arena.build_world(&corpus["worlds"]["standard"]);
        let label = corpus["home"]["key_seed_label"].as_str().unwrap().to_string();
        for starter in STARTER_ORDER {
            let home = base.join(format!("home-{starter}"));
            build_home(&agent_dir_of(&home), &label, starter);
            arena.homes.insert(starter.to_string(), home);
        }
        arena
    }

    fn build_world(&self, world: &Value) {
        let strings = |name: &str| world[name].as_array().cloned().unwrap_or_default();
        for directory in strings("directories") {
            std::fs::create_dir_all(self.expand(directory.as_str().unwrap())).unwrap();
        }
        for (path, text) in world["files"].as_object().unwrap() {
            let path = self.expand(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text.as_str().unwrap()).unwrap();
        }
        for (path, target) in world["symlinks"].as_object().unwrap() {
            let target = target.as_str().unwrap();
            let target = if target.starts_with('@') { self.expand(target) } else { PathBuf::from(target) };
            std::os::unix::fs::symlink(target, self.expand(path)).unwrap();
        }
    }

    fn expand(&self, text: &str) -> PathBuf {
        PathBuf::from(self.fill(text, None))
    }

    pub fn agent_dir(&self, starter: &str) -> PathBuf {
        agent_dir_of(&self.homes[starter])
    }

    pub fn fill(&self, text: &str, starter: Option<&str>) -> String {
        let home = starter.map_or(HOME_TOKEN.to_string(), |name| self.agent_dir(name).display().to_string());
        text.replace(WORKSPACE_TOKEN, &self.workspace.display().to_string()).replace(DECOY_TOKEN, &self.decoy.display().to_string()).replace(HOME_TOKEN, &home)
    }

    pub fn fill_value(&self, value: &Value, starter: &str) -> Value {
        match value {
            Value::String(text) => Value::String(self.fill(text, Some(starter))),
            Value::Array(items) => Value::Array(items.iter().map(|item| self.fill_value(item, starter)).collect()),
            Value::Object(members) => Value::Object(members.iter().map(|(key, member)| (key.clone(), self.fill_value(member, starter))).collect()),
            other => other.clone(),
        }
    }

    /// The real paths of this arena in `text` replaced by the tokens, so the answer reads the same on every machine.
    pub fn tokens_back(&self, text: &str, starter: &str) -> String {
        let home = self.agent_dir(starter).display().to_string();
        let mut out = text.to_string();
        for (real, token) in [(home, HOME_TOKEN), (self.workspace.display().to_string(), WORKSPACE_TOKEN), (self.decoy.display().to_string(), DECOY_TOKEN)] {
            out = out.replace(&real, token);
        }
        assert!(!out.contains(&self.root.display().to_string()), "a path of the arena is left in an answer: {out}");
        out
    }

    /// The bytes sent on standard input for one recorded input.
    pub fn stdin_bytes(&self, stdin: &Value, starter: &str) -> Vec<u8> {
        if let Some(json) = stdin.get("json") {
            serde_json::to_vec(&self.fill_value(json, starter)).unwrap()
        } else if let Some(text) = stdin.get("text") {
            self.fill(text.as_str().unwrap(), Some(starter)).into_bytes()
        } else {
            hex::decode(stdin["hex"].as_str().unwrap()).unwrap()
        }
    }

    /// The options of a hook run in this arena: the starter's home as the process home, the corpus' decider and no
    /// sandbox, which is how the corpus was recorded.
    pub fn options(&self, starter: &str, environment: &Value, zone: Option<&str>) -> Options {
        self.options_deciding(starter, environment, zone, "python")
    }

    /// `options`, with the receipts naming `decider`.
    pub fn options_deciding(&self, starter: &str, environment: &Value, zone: Option<&str>, decider: &str) -> Options {
        let home = self.homes[starter].display().to_string();
        let environment = self.fill_value(environment, starter);
        let mut options = Options::new(Environment {
            home: Some(home.clone()),
            user_profile: Some(home),
            xdg_config_home: None,
            project_dir: environment.get("CLAUDE_PROJECT_DIR").and_then(Value::as_str).map(str::to_string),
            working_directory: env!("CARGO_MANIFEST_DIR").to_string(),
        });
        options.decider = decider.to_string();
        options.now = self.now;
        options.sandbox = SandboxMode::Off;
        options.zone = match zone {
            Some("none") => ZoneSetting::Fixed("none"),
            Some("protected") => ZoneSetting::Fixed("protected"),
            Some("unknown") => ZoneSetting::Fixed("unknown"),
            _ => ZoneSetting::FromHome,
        };
        options
    }

    /// What the hook left in the session's run: its journal lines (the reading as an object) and its outcome lines.
    pub fn journal_of(&self, starter: &str, session: &str) -> (Vec<Value>, Vec<Value>) {
        let run_dir = self.agent_dir(starter).join("runs").join(run_dir_name(session));
        let lines = |name: &str| -> Vec<String> {
            std::fs::read_to_string(run_dir.join(name)).map(|text| text.lines().map(str::to_string).collect()).unwrap_or_default()
        };
        let journal = lines("journal.jsonl")
            .iter()
            .map(|text| {
                let mut line: Value = serde_json::from_str(text).unwrap();
                let bytes = hex::decode(line["reading"].as_str().unwrap()).unwrap();
                let reading_text = String::from_utf8(bytes).unwrap();
                let reading: Value = serde_json::from_str(&reading_text).unwrap();
                assert_eq!(serde_json::to_string(&reading).unwrap(), reading_text, "a reading is not in the canonical shape");
                line["reading"] = reading;
                line
            })
            .collect();
        let outcomes = lines("outcomes.jsonl").iter().map(|text| serde_json::from_str(text).unwrap()).collect();
        (journal, outcomes)
    }

    /// `record_result`: the answer, exit code and new journal and outcome lines, with real paths put back to tokens.
    pub fn run_one(&self, starter: &str, stdin: &Value, environment: &Value, zone: Option<&str>, skip: (usize, usize)) -> Value {
        self.run_one_deciding(starter, stdin, environment, zone, skip, "python")
    }

    /// `run_one` with the receipts naming `decider`.
    pub fn run_one_deciding(&self, starter: &str, stdin: &Value, environment: &Value, zone: Option<&str>, skip: (usize, usize), decider: &str) -> Value {
        let options = self.options_deciding(starter, environment, zone, decider);
        let stdout = format!("{}\n", hook(&self.stdin_bytes(stdin, starter), &options));
        let session = stdin.pointer("/json/session_id").and_then(Value::as_str).filter(|text| !text.is_empty());
        let (journal, outcomes) = session.map_or((Vec::new(), Vec::new()), |session| self.journal_of(starter, session));
        let result = json!({"stdout": stdout, "exit_code": 0, "journal": journal[skip.0..], "outcomes": outcomes[skip.1..]});
        serde_json::from_str(&self.tokens_back(&result.to_string(), starter)).unwrap()
    }
}

pub fn agent_dir_of(home: &Path) -> PathBuf {
    home.join(".config").join("prismpath").join("agent")
}

/// A home as `prismpath agent init --policy NAME` makes it: the two key pairs derived from `label`, the starter's
/// image, and its sealed attestation signed with the authority key.
pub fn build_home(agent_dir: &Path, label: &str, starter: &str) {
    std::fs::create_dir_all(agent_dir).unwrap();
    std::fs::set_permissions(agent_dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    for role in ["authority", "instance"] {
        keygen_from_seed(agent_dir, role, Replace::Yes, &seeded(label, role)).unwrap();
    }
    let image = starter_image(starter);
    std::fs::write(agent_dir.join("policy.core.json"), &image).unwrap();
    attest(agent_dir, &image, "authority");
}

/// The home's attestation of `image`, signed with the key of `role`. A home attests with its authority key.
pub fn attest(agent_dir: &Path, image: &[u8], role: &str) {
    let digest = Hex64::of(image);
    let start = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    let doc = EnvelopeDoc {
        artifact: ArtifactKind::PolicyCore,
        body_sha256: Hex64::zero(),
        body_size: 0,
        encoding: Canon2Tag,
        expires: start + 10 * 365 * 24 * 3600,
        format: DistFormat,
        meta: prismpath_rs::canon2::from_json(&json!({})).unwrap(),
        not_before: start,
        policy_sha256: digest.clone(),
        release: env::release_id(&[(ArtifactKind::PolicyCore, digest)]).unwrap(),
        replaces: MaybeHex64::default(),
        seq: 1,
        stream: "local".to_string(),
        targets: [TargetKind::Agent].into_iter().collect(),
        widens: false,
    };
    let signer = FileKey::load(agent_dir.join(format!("{role}.key"))).unwrap();
    let sealed = env::seal(&env::build(doc, image).unwrap(), &[signer.signing_key().clone()]).unwrap();
    std::fs::write(agent_dir.join("policy.attestation.json"), sealed).unwrap();
}
