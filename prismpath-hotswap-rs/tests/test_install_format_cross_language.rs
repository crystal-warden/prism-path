// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The install part of a PEP is one format in both runtimes (`prismpath/distribution/install.py`, section 21 of the
//! distribution spec). The Rust host PEP and the Python host PEP are each given the same anchor and the same signed
//! statements in the same order, and then:
//!
//! - the install part each wrote is byte for byte the same (`marks.json`, `witness.json`, both copies of the record,
//!   the staged file and every blob), which includes `streams` in the marks, `set_id` in a held set and the empty set
//!   a withdrawal leaves in the record
//! - each runtime reads the part the other wrote and gets the same Installed state: the lost flags, the marks, the
//!   witness, the record, the held sets and the staged sets
//! - a part in the older Rust form (a `legacy` mark, no set id, an `applied` member) is read by neither as anything
//!   but a lost part, which is what Python does with a part it cannot read: it holds no set, refuses every release
//!   with `dist:install-lost` and wants a provisioning. Nothing is migrated.
//!
//! The Python half runs through `PRISMPATH_PYTHON`; see `common::python_for_cross_language` for when this skips (CI sets
//! `PRISMPATH_REQUIRE_CROSS_LANGUAGE`, so it cannot skip there).

#[path = "common/mod.rs"]
mod common;
#[path = "common/dist.rs"]
mod dist;
#[path = "common/install.rs"]
mod installs;

use dist::*;
use installs::*;
use prismpath_hotswap_rs::dist::install::{self, SetKind};
use prismpath_rs::canon2;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::Path;

/// The Python half, `op` in `PP_IN`: `install` runs the steps over a Python host PEP and answers what it wrote,
/// `summarize` answers what Python reads of a part that is already there.
const PYTHON: &str = r#"
import hashlib, json, os, sys
sys.path.insert(0, os.environ["PP_REPO"])
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from prismpath import canon
from prismpath.distribution import install
from prismpath.distribution.pep import Pep
from prismpath.distribution.adapters.host import HostAdapter
from prismpath.hotswap.policy_host import PolicyHost
from prismpath.ledgers.root_statement import InstanceKey
from cryptography.hazmat.primitives import serialization as ser

NOW = 1_800_000_000 + 3600
step = json.loads(open(os.environ["PP_IN"]).read())

def key(name):
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(f"prismpath.dist test key {name}".encode()).digest())

def instance(name):
    public = key(name).public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
    return InstanceKey(key(name), public)

def files(dist):
    out = {}
    for top in ("marks.json", "witness.json", "install", "install-copy"):
        path = os.path.join(dist, top)
        if os.path.isfile(path):
            out[top] = open(path, "rb").read().hex()
        for directory, _names, names in os.walk(path):
            for name in names:
                full = os.path.join(directory, name)
                out[os.path.relpath(full, dist)] = open(full, "rb").read().hex()
    return out

def held_doc(held):
    if held is None:
        return None
    doc = held.document()
    doc["empty"] = held.empty
    doc["bodies"] = {name: canon.sha256_hex(body) for name, body in sorted(held.bodies.items())}
    return doc

def summary(dist):
    installed = install.load_installed(dist, "host", domain=step["domain"])
    record = installed.record
    witness = installed.witness
    return {
        "record_lost": installed.record_lost, "ceiling_lost": installed.ceiling_lost,
        "witness_lost": installed.witness_lost,
        "marks": {"ceiling": installed.marks["ceiling"], "install": installed.marks["install"],
                  "streams": sorted(installed.streams)},
        "witness": None if witness is None else {
            "gen": witness.gen, "node": witness.node, "floors": dict(sorted(witness.floors.items())),
            "record": witness.record, "prior": witness.prior, "owed": dict(sorted(witness.owed.items())),
            "marks": {"ceiling": witness.marks["ceiling"], "install": witness.marks["install"],
                      "streams": sorted(witness.streams)}},
        "record": None if record is None else {
            "keys": sorted(public.hex() for public in record.keys.values()),
            "operators": sorted(public.hex() for public in record.operators.values()),
            "threshold": record.threshold, "retired": list(record.retired), "trust_seq": record.trust_seq,
            "trust_id": record.trust_id, "seqs": dict(sorted(record.seqs.items())), "answers": record.answers,
            "overrides": record.overrides, "unable": record.unable, "domain": record.domain,
            "sets": {kind: held_doc(held) for kind, held in sorted(record.sets.items())}},
        "held": {kind: (None if installed.held(kind) is None else installed.held(kind).set_id)
                 for kind in install.SET_KINDS},
        "staged": {kind: staged.seq for kind, staged in sorted(installed.staged.items())},
        "statement_ids": installed.statement_ids(),
    }

out = {}
if step["op"] == "install":
    state = os.path.join(step["dir"], "python_host")
    pep_key = instance("I")
    host = PolicyHost(state, [], dict(step["qualification"]), instance_key=pep_key)
    pep = Pep(state, HostAdapter(host), pep_key, lambda: NOW)
    pep.confirm(pep.provision(bytes.fromhex(step["anchor"]), []))
    for one in step["steps"]:
        if one["op"] == "stage":
            pep.stage(bytes.fromhex(one["sealed"]), bytes.fromhex(one["body"]))
        else:
            pep.commit(step["stream"], one["seq"], one["policy"])
        pep.drain()
    dist = os.path.join(state, "dist")
    out = {"dist": dist, "files": files(dist), "summary": summary(dist)}
else:
    out = {"files": files(step["dist"]), "summary": summary(step["dist"])}
print(json.dumps(out))
"#;

struct Python {
    python: String,
    repo: String,
    dir: common::Scratch,
}

impl Python {
    fn new(what: &str) -> Option<Python> {
        let repo = format!("{}/..", env!("CARGO_MANIFEST_DIR"));
        let python = common::python_for_cross_language(&repo, what)?;
        Some(Python { python, repo, dir: common::Scratch::new("install_format") })
    }

    fn run(&self, mut step: Value) -> Value {
        step["dir"] = json!(self.dir.to_str().unwrap());
        step["domain"] = json!(domain().as_str());
        let input = self.dir.join("step.json");
        std::fs::write(&input, step.to_string()).unwrap();
        let out = std::process::Command::new(&self.python)
            .arg("-c")
            .arg(PYTHON)
            .env("PYTHONPATH", common::python_path_for_cross_language(&self.repo))
            .env("PP_REPO", &self.repo)
            .env("PP_IN", &input)
            .output()
            .expect("run the Python half");
        assert!(out.status.success(), "the Python half failed: {}", String::from_utf8_lossy(&out.stderr));
        serde_json::from_slice(&out.stdout).unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(&out.stdout)))
    }

    fn summarize(&self, dist: &Path) -> Value {
        self.run(json!({"op": "summarize", "dist": dist.to_str().unwrap()}))
    }
}

/// What a runtime wrote of the install part under `dist`: the marks, the witness and both media, each file's bytes as hex
/// by its path under `dist`.
fn files_of(dist: &Path) -> BTreeMap<String, String> {
    fn walk(dist: &Path, at: &Path, out: &mut BTreeMap<String, String>) {
        if at.is_file() {
            out.insert(at.strip_prefix(dist).unwrap().to_string_lossy().into_owned(), hex::encode(std::fs::read(at).unwrap()));
        } else if let Ok(entries) = std::fs::read_dir(at) {
            for entry in entries.flatten() {
                walk(dist, &entry.path(), out);
            }
        }
    }
    let mut out = BTreeMap::new();
    for top in ["marks.json", "witness.json", "install", "install-copy"] {
        walk(dist, &dist.join(top), &mut out);
    }
    out
}

fn files_json(files: &BTreeMap<String, String>) -> Value {
    Value::Object(files.iter().map(|(path, bytes)| (path.clone(), json!(bytes))).collect::<Map<_, _>>())
}

/// The Installed state Rust reads of `dist`, in the shape the Python half answers (`summary`).
fn summary_of(dist: &Path) -> Value {
    let installed = install::load_installed(dist.to_str().unwrap(), &domain(), None);
    let held_doc = |set: &install::InstallSet| {
        let statements: Map<String, Value> = set
            .doc
            .statements
            .iter()
            .map(|(name, held)| (name.name().to_string(), json!({"envelope_id": held.envelope_id.as_str(), "sealed": held.sealed.as_str(), "body": held.body.as_str()})))
            .collect();
        let bodies: Map<String, Value> = set.bodies.iter().map(|(name, body)| (name.name().to_string(), json!(h(body).as_str()))).collect();
        json!({"policy_sha256": set.doc.policy_sha256.as_str(), "release": set.doc.release.as_str(),
               "replaces": set.doc.replaces.0.as_ref().map_or("", |hash| hash.as_str()), "seq": set.seq(),
               "set_id": set.set_id().as_str(), "widens": set.doc.widens, "statements": statements,
               "empty": set.is_empty_set(), "bodies": bodies})
    };
    let by_kind = |each: &dyn Fn(SetKind) -> Value| -> Value { Value::Object(SetKind::ALL.iter().map(|kind| (kind.name().to_string(), each(*kind))).collect()) };
    let witness = installed.witness.as_ref().map(|witness| {
        let owed: Map<String, Value> = witness.owed.iter().map(|(kind, event)| (kind.name().to_string(), json!(event))).collect();
        json!({"gen": witness.gen, "node": witness.node.as_str(),
               "floors": {"install.ceiling": witness.floors.set(SetKind::Ceiling), "install.fallback": witness.floors.set(SetKind::Fallback),
                          "install.floor": witness.floors.set(SetKind::Floor), "install.trust": witness.floors.trust},
               "record": witness.record.as_ref().map_or("", |hash| hash.as_str()), "prior": witness.prior.as_ref().map_or("", |hash| hash.as_str()),
               "owed": owed,
               "marks": {"ceiling": witness.marks.ceiling, "install": witness.marks.install, "streams": witness.marks.streams}})
    });
    let record = installed.record.as_ref().map(|record| {
        let mut keys: Vec<&str> = record.keys.values().map(|public| public.as_str()).collect();
        keys.sort_unstable();
        let mut operators: Vec<&str> = record.operators.values().map(|public| public.as_str()).collect();
        operators.sort_unstable();
        json!({"keys": keys, "operators": operators, "threshold": record.threshold,
               "retired": record.retired.iter().map(|id| id.as_str()).collect::<Vec<_>>(), "trust_seq": record.trust_seq,
               "trust_id": record.trust_id.as_ref().map_or("", |id| id.as_str()),
               "seqs": by_kind(&|kind| json!(record.seq(kind))), "answers": record.answers, "overrides": record.overrides,
               "unable": record.unable, "domain": record.domain.as_str(),
               "sets": by_kind(&|kind| record.named(kind).map_or(Value::Null, held_doc))})
    });
    json!({"record_lost": installed.record_lost, "ceiling_lost": installed.ceiling_lost, "witness_lost": installed.witness_lost,
           "marks": {"ceiling": installed.marks.ceiling, "install": installed.marks.install, "streams": installed.marks.streams},
           "witness": witness, "record": record,
           "held": by_kind(&|kind| installed.held(kind).map_or(Value::Null, |set| json!(set.set_id().as_str()))),
           "staged": Value::Object(installed.staged.iter().map(|(kind, set)| (kind.name().to_string(), json!(set.seq()))).collect()),
           "statement_ids": installed.statement_ids().iter().map(|id| id.as_str()).collect::<Vec<_>>()})
}

/// The steps the two PEPs take: a first ceiling, a fallback policy, a release committed on the stream, the fallback
/// policy withdrawn with the empty set, an install trust that lowers the threshold, and a ceiling at a new sequence.
/// The (sealed, body) pairs of one message.
type Statements = Vec<(Vec<u8>, Vec<u8>)>;

fn steps() -> (Vec<Value>, Vec<Statements>) {
    let first_ceiling = ceiling_set(&[&good_table(), &image(5), &image(9)], &SetArgs { widens: false, ..seq(1) });
    let fallback = fallback_set(&image(9), &seq(1));
    let release = ppt(&image(5), &at(1));
    let mut commit = vec![covering_statement(&release).unwrap()];
    commit.push((release, image(5)));
    let withdrawn = empty_set(FALLBACK, &SetArgs { widens: false, replaces: Some(h(&image(9))), ..seq(2) });
    let trust = vec![install_trust(&INSTALL_KEYS, 1, &[], 1, &["N1", "N2"], true)];
    let second_ceiling = ceiling_set(&[&good_table(), &image(5), &image(9), &image(7)], &seq(2));
    let groups = vec![first_ceiling, fallback, commit, withdrawn, trust, second_ceiling];
    let mut script = Vec::new();
    for (index, group) in groups.iter().enumerate() {
        for (sealed, body) in group {
            script.push(json!({"op": "stage", "sealed": hex::encode(sealed), "body": hex::encode(body)}));
        }
        if index == 2 {
            script.push(json!({"op": "commit", "seq": 1, "policy": h(&image(5)).as_str()}));
        }
    }
    (script, groups)
}

/// A Rust PEP takes the steps over a scratch directory, a Python one takes them over its own, and both leave the same
/// install part, each reading the other's as it reads its own.
#[test]
fn each_runtime_writes_the_install_part_the_other_reads_and_both_write_the_same_bytes() {
    let Some(python) = Python::new("the install part written by each runtime and read by the other") else { return };
    let (script, groups) = steps();
    let anchor = anchor2(&INSTALL_KEYS, 2, &[], 0);
    let mut rust = Installer::plain_with("format", &anchor, &[], false);
    for (index, group) in groups.iter().enumerate() {
        for (sealed, body) in group {
            rust.pep.stage(sealed, body).unwrap();
        }
        if index == 2 {
            rust.pep.commit(STREAM, 1, &h(&image(5)), 0).unwrap();
        }
        rust.pep.drain();
    }
    let rust_dist = rust.dist();
    let python_out = python.run(json!({"op": "install", "anchor": hex::encode(&anchor), "steps": script, "stream": STREAM,
                                       "qualification": qualification()}));
    let python_dist = std::path::PathBuf::from(python_out["dist"].as_str().unwrap());

    // byte equality of the part, member for member
    let (rust_files, python_files) = (files_of(&rust_dist), files_of(&python_dist));
    assert!(rust_files.len() >= 10, "the part holds the marks, the witness, both records and the blobs of every set");
    assert_eq!(rust_files.keys().collect::<Vec<_>>(), python_files.keys().collect::<Vec<_>>(), "the same files");
    for (path, bytes) in &rust_files {
        assert_eq!(bytes, &python_files[path], "{path} is the same bytes in both runtimes");
    }
    assert_eq!(python_out["files"], files_json(&python_files));

    // the Installed state each runtime reads of each part, which holds the withdrawn fallback, the stream and the sets
    let from_rust = (summary_of(&rust_dist), python.summarize(&rust_dist)["summary"].clone());
    let from_python = (summary_of(&python_dist), python_out["summary"].clone());
    assert_eq!(from_rust.0, from_rust.1, "Python reads the part Rust wrote as Rust does");
    assert_eq!(from_python.0, from_python.1, "Rust reads the part Python wrote as Python does");
    assert_eq!(from_rust.0, from_python.0, "both parts read as one state");
    let state = &from_rust.0;
    assert_eq!(state["marks"]["streams"], json!([STREAM]));
    assert_eq!((state["record_lost"].clone(), state["ceiling_lost"].clone(), state["witness_lost"].clone()), (json!(false), json!(false), json!(false)));
    assert_eq!(state["record"]["sets"]["install.fallback"]["empty"], json!(true), "the withdrawal is the empty set the record names");
    assert!(state["held"]["install.fallback"].is_null() && !state["held"]["install.ceiling"].is_null());
    assert_eq!(state["record"]["threshold"], json!(1));
    assert_eq!(state["witness"]["marks"]["streams"], json!([STREAM]));
}

/// The part as the Rust PEP wrote it before it took Python's form, rebuilt from a part written in the new one, is lost in
/// both runtimes. Python reads neither a witness whose marks hold `legacy` and not `streams` nor a record that holds
/// `applied` and no set id, so the part holds no set and every release is `dist:install-lost` until the PEP is provisioned
/// again (IS3, IS10, SI3). Rust does the same, and writes nothing.
#[test]
fn a_part_in_the_older_rust_form_is_lost_in_both_runtimes_and_never_migrated() {
    let Some(python) = Python::new("a part in the older Rust form read by both runtimes") else { return };
    let (_script, groups) = steps();
    let anchor = anchor2(&INSTALL_KEYS, 2, &[], 0);
    let mut rust = Installer::plain_with("older", &anchor, &[], false);
    for group in &groups[..2] {
        for (sealed, body) in group {
            rust.pep.stage(sealed, body).unwrap();
        }
    }
    rust.pep.drain();
    let dist = rust.dist();
    let sign = |doc: &Value| -> Vec<u8> {
        let unsigned = canon2::write_json(doc).unwrap();
        let payload = "application/vnd.prismpath.dist-witness";
        let mut message = format!("DSSEv1 {} {payload} {} ", payload.len(), unsigned.len()).into_bytes();
        message.extend_from_slice(&unsigned);
        let mut signed = doc.clone();
        use ed25519_dalek::Signer;
        signed["sig"] = json!(hex::encode(test_key("I").sign(&message).to_bytes()));
        canon2::write_json(&signed).unwrap()
    };
    let written = |at: &Path| -> Value { canon2::read(&std::fs::read(at).unwrap()).unwrap().to_json() };
    let witness_doc = written(&dist.join("witness.json"));

    // 1. the older witness: marks that hold `legacy` and no `streams`, signed by the instance key
    let mut older_witness = witness_doc.clone();
    older_witness.as_object_mut().unwrap().remove("sig");
    older_witness["marks"] = json!({"ceiling": true, "install": true, "legacy": true});
    for path in [dist.join("witness.json"), dist.join("install-copy/witness.json")] {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, sign(&older_witness)).unwrap();
    }
    let (rust_state, python_state) = (summary_of(&dist), python.summarize(&dist)["summary"].clone());
    assert_eq!(rust_state, python_state, "a witness in the older form reads the same in both");
    assert_eq!((rust_state["witness_lost"].clone(), rust_state["record_lost"].clone(), rust_state["ceiling_lost"].clone()), (json!(true), json!(true), json!(true)));
    assert!(rust_state["held"]["install.fallback"].is_null() && rust_state["held"]["install.ceiling"].is_null());

    // 2. the older record: an `applied` member, no set id, named by a witness in the new form that holds its hash
    let mut record_doc = written(&dist.join("install/record.json"));
    record_doc["applied"] = json!({"install.ceiling": null, "install.fallback": null, "install.floor": null});
    for kind in ["install.ceiling", "install.fallback", "install.floor"] {
        if let Some(set) = record_doc["sets"][kind].as_object_mut() {
            set.remove("set_id");
        }
    }
    let older_record = canon2::write_json(&record_doc).unwrap();
    for path in [dist.join("install/record.json"), dist.join("install-copy/record.json")] {
        std::fs::write(&path, &older_record).unwrap();
    }
    let mut named = witness_doc.clone();
    named.as_object_mut().unwrap().remove("sig");
    named["record"] = json!(h(&older_record).as_str());
    named["prior"] = json!("");
    for path in [dist.join("witness.json"), dist.join("install-copy/witness.json")] {
        std::fs::write(&path, sign(&named)).unwrap();
    }
    let (rust_state, python_state) = (summary_of(&dist), python.summarize(&dist)["summary"].clone());
    assert_eq!(rust_state, python_state, "a record in the older form reads the same in both");
    assert_eq!((rust_state["record_lost"].clone(), rust_state["witness_lost"].clone()), (json!(true), json!(false)));
    assert!(rust_state["record"].is_null() && rust_state["held"]["install.ceiling"].is_null());

    // and a PEP over that part refuses a release as lost, and the part is left as it was
    let before = files_of(&dist);
    let mut again = rust.open().unwrap();
    let refused = again.drain().iter().map(|one| rust.read(one)).any(|record| record.cause.as_deref() == Some("dist:install-lost"));
    assert!(refused, "a start over a part in the older form reports the install part lost");
    drop(again);
    assert_eq!(files_of(&dist), before, "nothing was rewritten");
}
