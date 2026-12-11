// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The Rust twin of the epoch journal part of the telemetry tools corpus. Each history is a list of
//! calls and of files written by hand to stand in for a crash, and after every step the directory's files
//! (byte for byte), the chain, the retained readings, the gaps, the acknowledgment state and the recovery
//! report equal what the Python journal held. A journal Python wrote therefore opens here and the other
//! way round.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use prismpath_telemetry_rs::epoch_journal::{DurableAckReceiver, EpochJournal, JournalError};
use serde_json::{json, Value};

/// A scratch directory removed when it goes out of scope, a failed assertion included.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let directory = std::env::temp_dir().join(format!("pp_journal_{name}_{}_{}", std::process::id(), NEXT.fetch_add(1, Ordering::SeqCst)));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        Scratch(directory)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn corpus() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/telemetry_tools.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("read telemetry_tools.json")).expect("parse telemetry_tools.json")
}

fn files_under(directory: &Path, base: &Path, into: &mut BTreeMap<String, Value>) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files_under(&path, base, into);
        } else {
            let relative = path.strip_prefix(base).unwrap().to_string_lossy().replace('\\', "/");
            into.insert(relative, Value::String(String::from_utf8(std::fs::read(&path).unwrap()).unwrap()));
        }
    }
}

/// Everything the Python script recorded after a step, in the shape it recorded it.
fn state_of(journal: &EpochJournal, directory: &Path) -> Value {
    let mut files = BTreeMap::new();
    files_under(directory, directory, &mut files);
    let retained: serde_json::Map<String, Value> =
        journal.retained().into_iter().map(|(epoch_id, blocks)| (epoch_id.to_string(), json!(blocks))).collect();
    json!({
        "files": files,
        "chain": journal.chain(),
        "verify_chain": journal.verify_chain(),
        "gaps": journal.gaps(),
        "retained": retained,
        "last_seq": journal.last_seq,
        "acked_through": journal.acked_through,
        "recovery": journal.recovery_report().iter().map(|finding| finding.to_json()).collect::<Vec<_>>(),
    })
}

fn replay(case: &Value, secret: &[u8]) {
    let name = case["name"].as_str().unwrap();
    let scratch = Scratch::new("replay");
    let directory = scratch.0.join("journal");
    let mut journal: Option<EpochJournal> = None;
    for (number, step) in case["steps"].as_array().unwrap().iter().enumerate() {
        let label = format!("[{name} step {number} {}]", step["op"]);
        match step["op"].as_str().unwrap() {
            "open" => {
                let max_bytes = step["max_bytes"].as_u64();
                journal = None;
                let opened = EpochJournal::open(&directory, step["block_bits"].as_u64().unwrap() as usize, step["max_data_epochs"].as_u64().unwrap() as usize, max_bytes);
                match (opened, step.get("error")) {
                    (Ok(opened), None) => journal = Some(opened),
                    (Err(JournalError::Corrupt(_)), Some(error)) => assert_eq!(error, "JournalCorrupt", "{label}"),
                    (Ok(_), Some(error)) => panic!("{label} opened a journal Python refused as {error}"),
                    (Err(error), expected) => panic!("{label} refused: {error} (expected {expected:?})"),
                }
            }
            "seal" => {
                journal.as_mut().unwrap().seal(step["bits"].as_str().unwrap()).unwrap();
            }
            "ack" => {
                let answer = DurableAckReceiver::new(journal.as_mut().unwrap(), secret)
                    .on_ack(step["root"].as_str().unwrap(), step["seq"].as_i64().unwrap(), step["tag"].as_str().unwrap())
                    .unwrap();
                let expected = &step["answer"];
                assert_eq!(answer.accepted, expected["accepted"], "{label}");
                assert_eq!(answer.reason, expected["reason"].as_str().unwrap(), "{label}");
                assert_eq!(answer.dropped as u64, expected["dropped"].as_u64().unwrap(), "{label}");
            }
            "write" => {
                let path = directory.join(step["path"].as_str().unwrap());
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, step["text"].as_str().unwrap()).unwrap();
            }
            "remove" => std::fs::remove_file(directory.join(step["path"].as_str().unwrap())).unwrap(),
            other => panic!("{label} unknown step {other}"),
        }
        if let (Some(expected), Some(journal)) = (step.get("state"), journal.as_ref()) {
            assert_eq!(&state_of(journal, &directory), expected, "{label}");
        }
    }
}

#[test]
fn corpus_pinned() {
    let corpus = corpus();
    assert_eq!(corpus["epoch_journal"]["cases"].as_array().unwrap().len(), 27);
}

#[test]
fn every_history_leaves_the_directory_and_the_report_python_left() {
    let corpus = corpus();
    let secret = hex::decode(corpus["epoch_journal"]["secret_hex"].as_str().unwrap()).unwrap();
    for case in corpus["epoch_journal"]["cases"].as_array().unwrap() {
        replay(case, &secret);
    }
}

#[test]
fn a_journal_is_opened_by_the_directory_it_was_written_to_and_misuse_is_refused() {
    let scratch = Scratch::new("misuse");
    let directory = scratch.0.join("journal");
    let mut journal = EpochJournal::open(&directory, 0, 3, None).unwrap();
    assert!(matches!(journal.seal("0101"), Err(JournalError::Misuse(_))), "a block size of zero cannot seal");
    assert!(journal.chain().is_empty());
    assert!(matches!(journal.ack(&"a".repeat(64), 1 << 60), Ok(0)), "a root not in the chain deletes nothing, whatever the sequence");
}

#[test]
fn an_acknowledgment_beyond_the_canon_range_is_refused_before_anything_is_written() {
    let scratch = Scratch::new("range");
    let directory = scratch.0.join("journal");
    let mut journal = EpochJournal::open(&directory, 8, 3, None).unwrap();
    journal.seal("0110100110010110").unwrap();
    let root = journal.chain()[0].clone();
    assert!(matches!(journal.ack(&root, 1 << 60), Err(JournalError::Canonical(_))));
    assert!(!directory.join("acks.json").exists());
    assert_eq!(journal.retained().len(), 1);
}

/// The Rust half of `prismpath/telemetry/tests/test_telemetry_tools_rust.py`. That test names a directory in
/// `PRISMPATH_JOURNAL_CROSS_DIR` and a plan in `plan.json`. This test writes a journal for Python to open
/// and opens the one Python wrote there. Without the variable there is nothing to cross with, and the test
/// says so rather than pass for work it did not do.
#[test]
fn the_journal_python_wrote_opens_here_and_the_journal_rust_wrote_opens_in_python() {
    let Ok(base) = std::env::var("PRISMPATH_JOURNAL_CROSS_DIR") else {
        eprintln!("PRISMPATH_JOURNAL_CROSS_DIR is not set: the cross language journal test runs from Python");
        return;
    };
    let base = PathBuf::from(base);
    let plan: Value = serde_json::from_str(&std::fs::read_to_string(base.join("plan.json")).unwrap()).unwrap();
    let secret = hex::decode(plan["secret_hex"].as_str().unwrap()).unwrap();
    let block_bits = plan["block_bits"].as_u64().unwrap() as usize;

    // Rust writes
    let mut journal = EpochJournal::open(&base.join("rust").join("journal"), block_bits, 5, None).unwrap();
    for bits in plan["bits"].as_array().unwrap() {
        journal.seal(bits.as_str().unwrap()).unwrap();
    }
    let acked = journal.chain()[plan["ack_epoch"].as_u64().unwrap() as usize].clone();
    let tag = prismpath_telemetry_rs::ackchannel::sign_ack(&secret, &acked, 1).unwrap();
    assert!(DurableAckReceiver::new(&mut journal, &secret).on_ack(&acked, 1, &tag).unwrap().accepted);

    // Rust opens what Python wrote
    let opened = EpochJournal::open(&base.join("python").join("journal"), block_bits, 5, None).unwrap();
    let expected: Value = serde_json::from_str(&std::fs::read_to_string(base.join("python").join("expected.json")).unwrap()).unwrap();
    assert!(opened.recovery_report().is_empty(), "a journal Python wrote opens with no finding");
    assert_eq!(json!(opened.chain()), expected["chain"]);
    assert!(opened.verify_chain());
    let retained: serde_json::Map<String, Value> = opened.retained().into_iter().map(|(id, blocks)| (id.to_string(), json!(blocks))).collect();
    assert_eq!(Value::Object(retained), expected["retained"]);
    assert_eq!(opened.last_seq, expected["last_seq"].as_i64().unwrap());
    assert_eq!(json!(opened.acked_through), expected["acked_through"]);
}
