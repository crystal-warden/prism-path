// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The two runtimes meet on one run directory. Python's own run store verifier accepts a run Rust wrote and sealed,
//! Rust verifies a run Python wrote and sealed, a torn last line is recovered to the same bytes by either, and a
//! run begun by one runtime is carried on by the other through the prefix record the first left. The Python half
//! runs through `PRISMPATH_PYTHON` (see `common::python_for_cross_language`) in a scratch HOME.

#[path = "common/mod.rs"]
mod common;
#[path = "common/run_store_support.rs"]
mod support;

use prismpath_hotswap_rs::run_extras::Extras;
use prismpath_hotswap_rs::run_outcomes::RunnerAccount;
use prismpath_hotswap_rs::run_store::{Run, RunError};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use support::{run_store_corpus, write_corpus_keys, CorpusImage};

struct Python {
    python: String,
    repo: String,
    scratch: common::Scratch,
}

impl Python {
    fn new(what: &str) -> Option<Python> {
        let repo = format!("{}/..", env!("CARGO_MANIFEST_DIR"));
        let python = common::python_for_cross_language(&repo, what)?;
        Some(Python { python, repo, scratch: common::Scratch::new("run_store_cross") })
    }

    /// Run `script` with `step` as its input, in a scratch HOME, and read the JSON it prints.
    fn run(&self, script: &str, step: Value) -> Value {
        let home = self.scratch.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let input = self.scratch.join("step.json");
        std::fs::write(&input, step.to_string()).unwrap();
        let out = std::process::Command::new(&self.python)
            .arg("-c")
            .arg(script)
            .current_dir(&*self.scratch)
            .env("HOME", &home)
            .env("PYTHONPATH", common::python_path_for_cross_language(&self.repo))
            .env("PP_REPO", &self.repo)
            .env("PP_IN", &input)
            .output()
            .expect("run the Python half");
        assert!(out.status.success(), "the Python half failed: {}", String::from_utf8_lossy(&out.stderr));
        serde_json::from_slice(&out.stdout).unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(&out.stdout)))
    }

    fn dir(&self, name: &str) -> PathBuf {
        self.scratch.join(name)
    }
}

const PYTHON: &str = r#"
import json, os, sys
sys.path.insert(0, os.environ["PP_REPO"])
from pathlib import Path
from prismpath.ledgers import run_store
from prismpath.kernel import canon2

step = json.loads(open(os.environ["PP_IN"]).read())
store = run_store.RunStore(Path(step["root"]))
KEPT = ("cases", "excluded", "receipts", "root", "root_statement", "images", "observations", "outcomes", "marks", "bound")


def view(run):
    result = run.verify(Path(step["keys"]), seal=False)
    return {key: result[key] for key in KEPT}


def lines(run):
    count, entries = run.snapshot()
    return {"count": count, "lines": entries}


out = {}
if step["op"] == "verify":
    run = store.get(step["session"])
    out = {"verify": view(run), "summary": run.summary(), "lines": lines(run)}
elif step["op"] == "write":
    run = store.open(step["session"], bytes.fromhex(step["image"]))
    for one in step["appends"]:
        kw = {"extras": run_store.Extras(**one["extras"])} if one.get("extras") else {}
        run.append(bytes.fromhex(one["reading"]), one["verdict"], decider=one.get("decider", "python"), **kw)
    for one in step.get("hooks", []):
        run.outcome_of_hook(one["tool_use_id"], one["event"], one["tool"])
    if step.get("seal"):
        out["manifest"] = run.seal(Path(step["keys"]), time_us=step["time_us"])
    out["summary"] = run.summary()
elif step["op"] == "continue":
    run = store.get(step["session"])
    for one in step["appends"]:
        run.append(bytes.fromhex(one["reading"]), one["verdict"], decider="python")
    out = lines(run)
elif step["op"] == "relabel":
    from prismpath.ledgers import core_evidence, root_statement
    run = store.get(step["session"])
    manifest = canon2.loads((run.dir / "run.json").read_bytes().rstrip(b"\n"))
    for key in ("decider", "deciders"):
        manifest.pop(key, None)
    manifest.update(step["members"])
    manifest_bytes = canon2.dumps(manifest)
    (run.dir / "run.json").write_bytes(manifest_bytes + b"\n")
    leaves = [core_evidence.sha256_hex(line) for line in (run.dir / "receipts.jsonl").read_bytes().split(b"\n")[:-1]]
    instance = root_statement.InstanceKey.load(str(Path(step["keys"]) / "instance.key"))
    statement = core_evidence.make_root_statement(instance, root_statement.merkle_root(leaves), len(leaves), manifest_bytes, time_us=step["time_us"])
    (run.dir / "receipts.roots.jsonl").write_bytes(canon2.dumps(statement) + b"\n")
    try:
        view(run)
        out = {"refused": None}
    except core_evidence.Bad as bad:
        out = {"refused": str(bad)}
elif step["op"] == "snapshot":
    run = store.get(step["session"])
    out = lines(run)
elif step["op"] == "observer":
    from prismpath.ledgers import run_observer
    out = run_observer.of_run(store.get(step["session"]))
print(json.dumps(out, sort_keys=True))
"#;

/// Add the bytes a writer killed inside `append` leaves: a line with no line feed.
fn leave_torn(path: &Path, bytes: &[u8]) {
    use std::io::Write;
    std::fs::OpenOptions::new().append(true).open(path).unwrap().write_all(bytes).unwrap();
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for item in std::fs::read_dir(from).unwrap().map(|item| item.unwrap()) {
        std::fs::copy(item.path(), to.join(item.file_name())).unwrap();
    }
}

fn appends_of(corpus: &Value, names: &[&str]) -> Vec<Value> {
    names.iter().map(|name| json!({"reading": corpus["readings"][*name]["hex"], "verdict": corpus["readings"][*name]["verdict"]})).collect()
}

fn append_named(run: &Run, corpus: &Value, name: &str, decider: &str, extras: &Extras) -> usize {
    let (reading, verdict) = CorpusImage::reading(corpus, name);
    run.append(&reading, &verdict, decider, extras, None).unwrap()
}

fn result_of(run: &Run, keys: &Path, image: &CorpusImage, seal: bool) -> Value {
    let result = run.verify(keys, image, seal, true, Some(1_800_000_000_000_000)).unwrap();
    let kept = ["cases", "excluded", "receipts", "root", "root_statement", "images", "observations", "outcomes", "marks", "bound"];
    Value::Object(kept.iter().map(|key| (key.to_string(), result[*key].clone())).collect())
}

fn sandboxed(corpus: &Value, tool_use_id: &str) -> Extras {
    Extras {
        sandbox_profile: Some("ab".repeat(32)),
        sandbox_backend: Some("landlock".into()),
        tool_use_id: Some(tool_use_id.into()),
        zone_questions: corpus["seal_time_us"].as_i64().map(|_| 2),
        ..Extras::default()
    }
}

#[test]
fn python_verifies_a_run_rust_wrote_and_sealed() {
    let Some(python) = Python::new("Python verifying a run Rust sealed") else { return };
    let corpus = run_store_corpus();
    let image = CorpusImage::new(&corpus);
    let (root, keys) = (python.dir("runs"), python.dir("keys"));
    write_corpus_keys(&corpus, &keys);
    let run = Run::open(&root, "from-rust", &image.image, None).unwrap().with_decider("rust");
    append_named(&run, &corpus, "allow", "rust", &sandboxed(&corpus, "toolu_a"));
    append_named(&run, &corpus, "escalate", "rust", &Extras { tool_use_id: Some("toolu_b".into()), ..Extras::default() });
    append_named(&run, &corpus, "refuse", "rust", &Extras::default());
    run.outcome_of_hook(&json!("toolu_a"), "PostToolUse", &json!("Bash"), None).unwrap();
    run.outcome_of_hook(&json!("toolu_b"), "PostToolUseFailure", &json!("Edit"), Some("interrupted")).unwrap();
    let profile = "ab".repeat(32);
    let image_sha = prismpath_hotswap_rs::sha256_hex(&image.image);
    run.observe(0, &image_sha, &profile, &json!({"backend": "landlock", "files": 2})).unwrap();
    run.seal(&keys, Some(corpus["seal_time_us"].as_i64().unwrap()), "rust", &image).unwrap();
    let ours = result_of(&run, &keys, &image, false);
    let theirs = python.run(PYTHON, json!({"op": "verify", "root": root, "keys": keys, "session": "from-rust"}));
    assert_eq!(theirs["verify"], ours, "Python's verify of the run Rust sealed is not Rust's own");
    assert_eq!(theirs["verify"]["receipts"], 3);
    assert_eq!(theirs["verify"]["root_statement"], "signed");
    assert_eq!(theirs["verify"]["marks"], "covered");
    assert_eq!((theirs["verify"]["outcomes"].clone(), theirs["verify"]["observations"].clone()), (json!(2), json!(1)));
    assert_eq!(theirs["summary"]["seal"], "sealed");
    let (_, ours_lines) = run.snapshot().unwrap();
    assert_eq!(theirs["lines"]["lines"], json!(ours_lines));
}

#[test]
fn python_recovers_a_run_rust_left_open_and_verifies_it() {
    let Some(python) = Python::new("Python sealing a run Rust left open") else { return };
    let corpus = run_store_corpus();
    let image = CorpusImage::new(&corpus);
    let (root, keys) = (python.dir("runs"), python.dir("keys"));
    write_corpus_keys(&corpus, &keys);
    let run = Run::open(&root, "left-open", &image.image, None).unwrap();
    append_named(&run, &corpus, "allow", "python", &Extras::default());
    append_named(&run, &corpus, "refuse", "python", &Extras::default());
    let torn = run.dir().join("journal.jsonl");
    leave_torn(&torn, b"{\"i\":2,\"re");
    // Python's verify seals the run first, cutting the torn tail, as its recovery does
    let script = PYTHON.replace("view(run)", "view_sealing(run)").replace("def lines(run):", "def view_sealing(run):\n    result = run.verify(Path(step['keys']), seal=True)\n    return {key: result[key] for key in KEPT}\n\n\ndef lines(run):");
    let theirs = python.run(&script, json!({"op": "verify", "root": root, "keys": keys, "session": "left-open"}));
    assert_eq!(theirs["verify"]["receipts"], 2);
    assert_eq!(theirs["summary"]["seal"], "sealed");
    assert_eq!(std::fs::read(run.dir().join("journal.torn")).unwrap(), b"{\"i\":2,\"re\n");
    let ours = result_of(&run, &keys, &image, false);
    assert_eq!(theirs["verify"], ours);
}

#[test]
fn rust_verifies_a_run_python_wrote_and_sealed() {
    let Some(python) = Python::new("Rust verifying a run Python sealed") else { return };
    let corpus = run_store_corpus();
    let image = CorpusImage::new(&corpus);
    let (root, keys) = (python.dir("runs"), python.dir("keys"));
    write_corpus_keys(&corpus, &keys);
    let step = json!({"op": "write", "root": root, "keys": keys, "session": "from-python", "image": hex::encode(&image.image),
        "appends": appends_of(&corpus, &["allow", "escalate", "refuse", "shell"]), "time_us": corpus["seal_time_us"],
        "hooks": [], "seal": true});
    let written = python.run(PYTHON, step);
    assert_eq!(written["summary"]["seal"], "sealed");
    let run = Run::existing(&root, "from-python", None).unwrap();
    let ours = result_of(&run, &keys, &image, false);
    let theirs = python.run(PYTHON, json!({"op": "verify", "root": root, "keys": keys, "session": "from-python"}));
    assert_eq!(theirs["verify"], ours);
    assert_eq!(ours["receipts"], 4);
    assert_eq!(ours["root_statement"], "signed");
    // Rust agrees with Python's manifest byte for byte, since it decodes the same file
    assert_eq!(json!(run.seal(&keys, None, "python", &image).unwrap()), written["manifest"]);
    // and refuses what Python's verifier refuses
    let receipts = run.dir().join("receipts.jsonl");
    let original = std::fs::read(&receipts).unwrap();
    std::fs::write(&receipts, String::from_utf8(original.clone()).unwrap().replacen("\"decider\":\"python\"", "\"decider\":\"rusty\"", 1)).unwrap();
    assert!(matches!(run.verify(&keys, &image, false, true, None), Err(RunError::Unverified(_))));
    std::fs::write(&receipts, original).unwrap();
    run.verify(&keys, &image, false, true, None).unwrap();
}

#[test]
fn a_torn_tail_is_recovered_to_the_same_bytes_by_either_runtime() {
    let Some(python) = Python::new("recovering a torn tail") else { return };
    let corpus = run_store_corpus();
    let image = CorpusImage::new(&corpus);
    let root = python.dir("runs");
    let run = Run::open(&root, "torn", &image.image, None).unwrap();
    for name in ["allow", "refuse", "escalate"] {
        append_named(&run, &corpus, name, "python", &Extras::default());
    }
    leave_torn(&run.dir().join("journal.jsonl"), b"{\"format\":\"prismpath.jour");
    let for_python = python.dir("copy_python");
    let for_rust = python.dir("copy_rust");
    copy_dir(run.dir(), &for_python.join("torn"));
    copy_dir(run.dir(), &for_rust.join("torn"));
    let theirs = python.run(PYTHON, json!({"op": "snapshot", "root": for_python, "session": "torn"}));
    let (count, lines) = Run::existing(&for_rust, "torn", None).unwrap().snapshot().unwrap();
    assert_eq!((theirs["count"].clone(), theirs["lines"].clone()), (json!(count), json!(lines)));
    assert_eq!(count, 3);
    for name in ["journal.jsonl", "journal.torn", "journal.prefix"] {
        let want = std::fs::read(for_python.join("torn").join(name)).unwrap();
        assert_eq!(std::fs::read(for_rust.join("torn").join(name)).unwrap(), want, "{name} after recovery");
    }
    assert_eq!(std::fs::read(for_rust.join("torn").join("journal.torn")).unwrap(), b"{\"format\":\"prismpath.jour\n");
}

#[test]
fn each_runtime_carries_on_a_run_the_other_began() {
    let Some(python) = Python::new("carrying on a run") else { return };
    let corpus = run_store_corpus();
    let image = CorpusImage::new(&corpus);
    let (root, keys) = (python.dir("runs"), python.dir("keys"));
    write_corpus_keys(&corpus, &keys);
    python.run(PYTHON, json!({"op": "write", "root": root, "keys": keys, "session": "mixed", "image": hex::encode(&image.image),
        "appends": appends_of(&corpus, &["allow", "refuse"]), "hooks": [], "seal": false}));
    let run = Run::existing(&root, "mixed", None).unwrap();
    assert_eq!(append_named(&run, &corpus, "escalate", "python", &Extras::default()), 2);
    assert_eq!(append_named(&run, &corpus, "allow", "python", &Extras::default()), 3);
    let carried = python.run(PYTHON, json!({"op": "continue", "root": root, "session": "mixed", "appends": appends_of(&corpus, &["shell"])}));
    assert_eq!(carried["count"], 5);
    run.seal(&keys, Some(corpus["seal_time_us"].as_i64().unwrap()), "python", &image).unwrap();
    let theirs = python.run(PYTHON, json!({"op": "verify", "root": root, "keys": keys, "session": "mixed"}));
    assert_eq!(theirs["verify"]["receipts"], 5);
    assert_eq!(theirs["summary"]["seal"], "sealed");
}

#[test]
fn a_run_holding_receipts_of_both_hooks_verifies_in_both_runtimes() {
    let Some(python) = Python::new("a run of receipts from both hooks") else { return };
    let corpus = run_store_corpus();
    let image = CorpusImage::new(&corpus);
    let (root, keys) = (python.dir("runs"), python.dir("keys"));
    write_corpus_keys(&corpus, &keys);
    // Rust begins the run and the Python hook carries it on, then Rust seals it
    let run = Run::open(&root, "both-from-rust", &image.image, None).unwrap();
    append_named(&run, &corpus, "allow", "rust", &Extras::default());
    append_named(&run, &corpus, "refuse", "python", &Extras::default());
    append_named(&run, &corpus, "escalate", "rust", &Extras::default());
    let manifest = run.seal(&keys, Some(corpus["seal_time_us"].as_i64().unwrap()), "rust", &image).unwrap();
    assert_eq!(manifest.get("deciders"), Some(&json!(["python", "rust"])));
    assert!(!manifest.contains_key("decider"));
    let ours = result_of(&run, &keys, &image, false);
    let theirs = python.run(PYTHON, json!({"op": "verify", "root": root, "keys": keys, "session": "both-from-rust"}));
    assert_eq!(theirs["verify"], ours, "Python's verify of a mixed run Rust sealed is not Rust's own");
    assert_eq!(theirs["verify"]["receipts"], 3);
    // Python writes and seals one, Rust verifies it
    let written = python.run(PYTHON, json!({"op": "write", "root": root, "keys": keys, "session": "both-from-python", "image": hex::encode(&image.image),
        "appends": [{"reading": corpus["readings"]["allow"]["hex"], "verdict": corpus["readings"]["allow"]["verdict"], "decider": "rust"},
                    {"reading": corpus["readings"]["refuse"]["hex"], "verdict": corpus["readings"]["refuse"]["verdict"]}],
        "time_us": corpus["seal_time_us"], "hooks": [], "seal": true}));
    assert_eq!(written["manifest"]["deciders"], json!(["python", "rust"]));
    let run = Run::existing(&root, "both-from-python", None).unwrap();
    assert_eq!(result_of(&run, &keys, &image, false)["receipts"], 2);
    let sealed = python.run(PYTHON, json!({"op": "verify", "root": root, "keys": keys, "session": "both-from-python"}));
    assert_eq!(sealed["verify"], result_of(&run, &keys, &image, false));
    // a manifest, signed again, that names the wrong deciders for the receipts is refused by both runtimes
    let relabel = |members: Value| python.run(PYTHON, json!({"op": "relabel", "root": root, "keys": keys, "session": "both-from-python", "members": members, "time_us": corpus["seal_time_us"]}));
    assert_eq!(relabel(json!({"deciders": ["python", "rust"]}))["refused"], Value::Null, "the control run, signed again, verifies");
    run.verify(&keys, &image, false, true, None).unwrap();
    for wrong in [json!({"decider": "python"}), json!({"decider": "rust"}), json!({"deciders": ["python", "rust", "other"]})] {
        assert!(relabel(wrong.clone())["refused"].is_string(), "Python accepted {wrong}");
        assert!(matches!(run.verify(&keys, &image, false, true, None), Err(RunError::Unverified(_))), "Rust accepted {wrong}");
    }
    // a decider no receipt names
    let rust_only = Run::open(&root, "rust-only", &image.image, None).unwrap();
    append_named(&rust_only, &corpus, "allow", "rust", &Extras::default());
    rust_only.seal(&keys, Some(corpus["seal_time_us"].as_i64().unwrap()), "rust", &image).unwrap();
    let both_named = json!({"op": "relabel", "root": root, "keys": keys, "session": "rust-only", "members": {"deciders": ["python", "rust"]}, "time_us": corpus["seal_time_us"]});
    assert!(python.run(PYTHON, both_named)["refused"].is_string());
    assert!(matches!(rust_only.verify(&keys, &image, false, true, None), Err(RunError::Unverified(_))));
}

#[test]
fn python_ties_the_reports_a_rust_run_store_wrote_to_the_receipts_that_allowed_them() {
    let Some(python) = Python::new("Python holding Rust's runner reports against its receipts") else { return };
    let corpus = run_store_corpus();
    let image = CorpusImage::new(&corpus);
    let (root, keys) = (python.dir("runs"), python.dir("keys"));
    write_corpus_keys(&corpus, &keys);
    let run = Run::open(&root, "runner-reports", &image.image, None).unwrap().with_decider("rust");
    let (command, other) = (prismpath_hotswap_rs::sha256_hex(b"echo hello"), prismpath_hotswap_rs::sha256_hex(b"echo other"));
    let with_digest = |digest: &str, id: &str| Extras { sandbox_command_sha256: Some(digest.to_string()), ..sandboxed(&corpus, id) };
    append_named(&run, &corpus, "allow", "rust", &with_digest(&command, "toolu_a"));
    append_named(&run, &corpus, "allow", "rust", &with_digest(&command, "toolu_b"));
    let (profile, image_sha) = ("ab".repeat(32), prismpath_hotswap_rs::sha256_hex(&image.image));
    run.outcome_of_runner(0, &image_sha, &profile, 0, false, Some(RunnerAccount { tool_use_id: Some("toolu_a"), command_sha256: &command })).unwrap();
    let observed = |session: &str| python.run(PYTHON, json!({"op": "observer", "root": root, "keys": keys, "session": session}));
    let clean = observed("runner-reports");
    assert_eq!((clean["applied"].clone(), clean["reports"].clone(), clean["unmatched"].clone()), (json!(true), json!(1), json!([])), "{clean}");
    // the runner reports a command the receipt did not allow: Python's observer finds it
    run.outcome_of_runner(1, &image_sha, &profile, 0, false, Some(RunnerAccount { tool_use_id: Some("toolu_b"), command_sha256: &other })).unwrap();
    let found = observed("runner-reports");
    assert_eq!(found["unmatched"].as_array().unwrap().len(), 1, "{found}");
    assert_eq!(found["unmatched"][0]["receipt"], 1);
}
