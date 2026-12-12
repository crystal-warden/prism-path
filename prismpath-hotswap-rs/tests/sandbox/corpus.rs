// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The corpus half: the pure data of `fixtures/sandbox.json`.

use crate::common::Scratch;
use crate::Case;
use prismpath_hotswap_rs::sandbox::bwrap::{self, HostFacts, Mounts};
use prismpath_hotswap_rs::sandbox::hook::{self, InputOptions, Observe};
use prismpath_hotswap_rs::sandbox::landlock;
use prismpath_hotswap_rs::sandbox::profile::Profile;
use prismpath_hotswap_rs::sandbox::seccomp;
use serde_json::Value;
use std::path::{Path, PathBuf};

pub fn cases() -> Vec<Case> {
    vec![
        ("corpus_seccomp_program_equals_python", seccomp_program),
        ("corpus_landlock_handled_rights_equal_python", handled_rights),
        ("corpus_landlock_rules_equal_python", landlock_rules),
        ("corpus_bwrap_argv_equals_python", bwrap_argv),
        ("corpus_relay_and_limit_wrappers_equal_python", wrappers),
        ("corpus_profile_bytes_and_hash_equal_python", profile_bytes),
        ("corpus_profile_texts_read_as_python_reads_them", profile_texts),
        ("corpus_hook_rewrite_equals_python", hook_rewrite),
        ("corpus_hook_timeout_equals_python", hook_timeout),
        ("corpus_hook_updated_input_equals_python", hook_input),
    ]
}

fn corpus() -> Value {
    let path = format!("{}/tests/fixtures/sandbox.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).expect("read sandbox.json")).expect("parse sandbox.json")
}

fn text(value: &Value) -> String {
    value.as_str().expect("a string").to_string()
}

fn strings(value: &Value) -> Vec<String> {
    value.as_array().expect("an array").iter().map(text).collect()
}

/// A tree of the corpus built under a fresh temporary root, with `{root}` and `{ws}` in a spelling standing for it.
struct Tree {
    _scratch: Scratch,
    root: String,
}

impl Tree {
    fn build(entries: &Value) -> Tree {
        let scratch = Scratch::new("sandbox_corpus");
        let root = std::fs::canonicalize(&*scratch).unwrap().to_str().unwrap().to_string();
        let tree = Tree { _scratch: scratch, root };
        for entry in entries.as_array().unwrap() {
            let path = Path::new(&tree.root).join(entry["path"].as_str().unwrap());
            match entry["kind"].as_str().unwrap() {
                "dir" => std::fs::create_dir_all(&path).unwrap(),
                "file" => {
                    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                    std::fs::write(&path, "x").unwrap();
                }
                _ => {
                    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                    std::os::unix::fs::symlink(tree.expand(entry["target"].as_str().unwrap()), &path).unwrap();
                }
            }
        }
        tree
    }

    fn expand(&self, spelling: &str) -> String {
        spelling.replace("{root}", &self.root).replace("{ws}", &format!("{}/work", self.root))
    }

    fn spell(&self, real: &str) -> String {
        real.replace(&format!("{}/work", self.root), "{ws}").replace(&self.root, "{root}")
    }
}

fn seccomp_program() {
    let doc = corpus();
    for machine in ["x86_64", "aarch64"] {
        let ours = hex::encode(seccomp::program_bytes(machine).unwrap());
        assert_eq!(ours, doc["seccomp"][machine].as_str().unwrap(), "the seccomp program for {machine}");
    }
    assert!(seccomp::program_bytes("riscv64").is_err(), "a machine with no table must refuse");
}

fn handled_rights() {
    for row in corpus()["landlock_handled"].as_array().unwrap() {
        let abi = row["abi"].as_u64().unwrap() as u32;
        assert_eq!(landlock::handled_fs(abi), row["fs"].as_u64().unwrap(), "fs at abi {abi}");
        assert_eq!(landlock::handled_net(abi), row["net"].as_u64().unwrap(), "net at abi {abi}");
        assert_eq!(landlock::handled_scope(abi), row["scope"].as_u64().unwrap(), "scope at abi {abi}");
    }
}

fn landlock_rules() {
    for case in corpus()["landlock_rules"].as_array().unwrap() {
        let tree = Tree::build(&corpus_tree());
        let holes: Vec<PathBuf> = strings(&case["holes"]).iter().map(|hole| PathBuf::from(tree.expand(hole))).collect();
        let scratch = case["scratch"].as_str().map(|spelled| PathBuf::from(tree.expand(spelled)));
        let rules = landlock::rules_for(&strings(&case["ro_mounts"]), case["host_write"].as_bool().unwrap(), Path::new(&format!("{}/work", tree.root)), scratch.as_deref(), case["proc"].as_bool().unwrap(), &holes);
        let mut ours: Vec<(String, u64)> = rules.iter().map(|rule| (tree.spell(rule.path.to_str().unwrap()), rule.access)).collect();
        ours.sort();
        let want: Vec<(String, u64)> = case["answer"].as_array().unwrap().iter().map(|pair| (text(&pair[0]), pair[1].as_u64().unwrap())).collect();
        assert_eq!(ours, want, "the rules of {}", text(&case["name"]));
    }
}

/// The tree the rules cases are built on.
fn corpus_tree() -> Value {
    corpus()["tree"].clone()
}

fn profile_of(fields: &Value) -> Profile {
    let mut profile = Profile::default();
    if let Some(mounts) = fields.get("ro_mounts") {
        profile.ro_mounts = strings(mounts);
    }
    if let Some(flag) = fields.get("host_write") {
        profile.host_write = flag.as_bool().unwrap();
    }
    if let Some(flag) = fields.get("network") {
        profile.network = flag.as_bool().unwrap();
    }
    if let Some(count) = fields.get("max_processes") {
        profile.max_processes = count.as_u64().unwrap() as u32;
    }
    if let Some(seconds) = fields.get("timeout_s") {
        profile.timeout_s = seconds.as_u64().unwrap();
    }
    if let Some(state) = fields.get("net") {
        profile.net = text(state);
    }
    profile
}

fn bwrap_argv() {
    for case in corpus()["bwrap_argv"].as_array().unwrap() {
        let name = text(&case["name"]);
        let tree = Tree::build(&case["tree"]);
        let host = HostFacts { usr_lib64: case["host"]["usr_lib64"].as_bool().unwrap(), workspace_dir: case["host"]["workspace_dir"].as_bool().unwrap() };
        let expand_all = |key: &str| -> Vec<String> { case.get(key).map(|list| strings(list).iter().map(|item| tree.expand(item)).collect()).unwrap_or_default() };
        let mounts = Mounts {
            extra_ro_binds: case.get("extra_ro_binds").map(|pairs| pairs.as_array().unwrap().iter().map(|pair| (tree.expand(pair[0].as_str().unwrap()), tree.expand(pair[1].as_str().unwrap()))).collect()).unwrap_or_default(),
            mount: case.get("mount").map(text).unwrap_or_else(|| bwrap::MOUNT.to_string()),
            control_binds: expand_all("control_binds"),
            extra_args: case.get("extra_args").map(strings).unwrap_or_default(),
            control_dirs: expand_all("control_dirs"),
        };
        let env: Vec<(String, String)> = case.get("env").map(|pairs| pairs.as_array().unwrap().iter().map(|pair| (text(&pair[0]), text(&pair[1]))).collect()).unwrap_or_default();
        let workspace = tree.expand(case.get("workspace").and_then(Value::as_str).unwrap_or("{ws}"));
        let proxy = tree.expand(case.get("proxy_socket").and_then(Value::as_str).unwrap_or(""));
        let command: Vec<String> = ["/usr/bin/bash", "-c", "echo hi"].iter().map(|word| word.to_string()).collect();
        let got = bwrap::bwrap_argv(Path::new(&workspace), &profile_of(&case["profile"]), &command, &mounts, case["cwd"].as_str().unwrap(), &proxy, &env, host);
        match (&case["answer"], got) {
            (Value::Array(want), Ok(argv)) => {
                let spelled: Vec<String> = argv.iter().map(|word| tree.spell(word)).collect();
                assert_eq!(spelled, want.iter().map(text).collect::<Vec<_>>(), "the bubblewrap line of {name}");
            }
            (Value::Object(want), Err(error)) => assert_eq!(tree.spell(&error.to_string()), text(&want["unavailable"]), "the refusal of {name}"),
            (want, got) => panic!("{name}: Python answered {want}, Rust answered {got:?}"),
        }
    }
}

fn wrappers() {
    let doc = corpus();
    for case in doc["wrappers"]["limited"].as_array().unwrap() {
        let got = bwrap::limited(&strings(&case["command"]), case["max_processes"].as_u64().unwrap() as u32);
        assert_eq!(got, strings(&case["answer"]));
    }
    for case in doc["wrappers"]["relay"].as_array().unwrap() {
        let got = bwrap::with_relay(&strings(&case["command"]), case["model_port"].as_u64().unwrap() as u16);
        assert_eq!(got, strings(&case["answer"]));
    }
}

fn profile_bytes() {
    for case in corpus()["profiles"].as_array().unwrap() {
        let profile = Profile::from_object(&case["profile"]).expect("a corpus profile reads");
        assert_eq!(profile.to_object(), case["profile"], "the object");
        assert_eq!(profile.hash().unwrap(), text(&case["hash"]), "the hash");
        assert_eq!(hex::encode(profile.canonical().unwrap()), text(&case["canonical"]), "the canon/2 bytes");
        assert_eq!(hook::python_json(&profile.to_object()), text(&case["json"]), "the compact JSON the hook puts on the command line");
    }
}

fn profile_texts() {
    for case in corpus()["profile_texts"].as_array().unwrap() {
        let got = Profile::from_json(case["text"].as_str().unwrap());
        match (&case["answer"], got) {
            (Value::Object(want), Err(_)) if want.contains_key("refused") => {}
            (want, Ok(profile)) => assert_eq!(&profile.to_object(), want, "{}", case["text"]),
            (want, got) => panic!("Python answered {want}, Rust answered {got:?} for {}", case["text"]),
        }
    }
}

fn observe_of(value: &Value) -> Observe {
    let session = text(&value["session"]);
    let receipt = value["receipt"].as_u64().unwrap();
    let (image_sha256, profile_sha256) = (text(&value["image_sha256"]), text(&value["profile_sha256"]));
    match value.get("socket") {
        Some(socket) => Observe::Socket { socket: text(socket), session, receipt, image_sha256, profile_sha256, tool_use_id: None },
        None => Observe::Run { run_dir: text(&value["run_dir"]), session, receipt, image_sha256, profile_sha256, tool_use_id: None },
    }
}

fn hook_rewrite() {
    for case in corpus()["hook_rewrite"].as_array().unwrap() {
        let observe = case.get("observe").map(observe_of);
        let cwd = case["cwd"].as_str().filter(|cwd| !cwd.is_empty()).unwrap_or_else(|| case["workspace"].as_str().unwrap());
        let got = hook::rewrite_command(
            case["command"].as_str().unwrap(),
            case["workspace"].as_str().unwrap(),
            cwd,
            &profile_of(&case["profile"]),
            case["python"].as_str().unwrap(),
            case["runner"].as_str().unwrap(),
            case.get("timeout_s").map(|seconds| seconds.as_u64().unwrap()),
            observe.as_ref(),
            case.get("backend").and_then(Value::as_str),
            &case.get("control_paths").map(strings).unwrap_or_default(),
            &case.get("held").map(strings).unwrap_or_default(),
        );
        assert_eq!(got, text(&case["answer"]), "the rewrite of {:?}", case["command"]);
    }
}

fn hook_timeout() {
    for case in corpus()["hook_timeout"].as_array().unwrap() {
        let input = case["tool_input"].as_object().unwrap();
        assert_eq!(hook::call_timeout_seconds(input), case["answer"].as_u64().unwrap(), "{}", case["tool_input"]);
    }
}

fn hook_input() {
    for case in corpus()["hook_input"].as_array().unwrap() {
        let options = InputOptions { python: "/usr/bin/python3", runner: "/opt/pp/sandbox_exec.py", observe: None, backend: None, control_paths: &[], held: &[] };
        let got = hook::sandbox_input(&case["hook_input"], case["workspace"].as_str().unwrap(), &Profile::default(), &options);
        match (&case["answer"], got) {
            (Value::Object(want), Err(error)) if want.contains_key("refused") => assert_eq!(error.to_string(), text(&want["refused"])),
            (want, Ok(updated)) => assert_eq!(&updated, want, "{}", case["hook_input"]),
            (want, got) => panic!("Python answered {want}, Rust answered {got:?}"),
        }
    }
}
