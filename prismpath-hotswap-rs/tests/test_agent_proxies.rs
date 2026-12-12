// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The two proxies of `agent run` against the frozen corpus Python writes (`fixtures/agent_proxies.json`, from
//! `prismpath/portable/gen_agent_proxies_fixtures.py`).
//!
//! The MCP proxy replays each group's client and server lines and must write, in order, the same bytes to the server and
//! to the client, and the same `journal.jsonl` and `journal.prefix`. The egress proxy replays each group's CONNECT requests
//! over a unix socket and must give the same answer bytes, the same log (time masked) and the same journal. The pure
//! functions (`parse_authority`, `address_refusal`) and the agent reading domain are held case by case.
//!
//! Masked, because it cannot be fixed: the log's time (the corpus holds 0), and the receipts' decider, which a Rust handle
//! sets itself, so the replay names `python` for it.
#![cfg(target_os = "linux")]

#[path = "common/agent_proxies_support.rs"]
mod support;
use support::{build_tree, client, corpus, expand, spell, spell_text, Scratch};

use prismpath_hotswap_rs::agent_egress::address::{address_refusal, parse_authority};
use prismpath_hotswap_rs::agent_egress::gate::{GateSetup, PolicyGate};
use prismpath_hotswap_rs::agent_egress::{EgressConfig, EgressProxy, Tunnel};
use prismpath_hotswap_rs::agent_mcp::{read_bounded_line, Bounded, McpGovernor, McpSetup, Proxy, MAX_LINE};
use prismpath_hotswap_rs::agent_policy::agent_domain;
use prismpath_hotswap_rs::core_image::ReadingDomain;
use prismpath_hotswap_rs::sandbox::profile::Profile;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// ------------------------------------------------------------------------------------------------ the domain and the pure functions

#[test]
fn the_agent_reading_domain_is_the_one_python_has() {
    let corpus = corpus();
    let held = ReadingDomain::from_json(&corpus["domain"]).unwrap();
    assert_eq!(agent_domain(), held);
}

#[test]
fn every_authority_is_split_or_refused_as_python_did() {
    let corpus = corpus();
    let mut wrong = Vec::new();
    for case in corpus["parse_authority"].as_array().unwrap() {
        let ports: Vec<u32> = case["ports"].as_array().unwrap().iter().map(|port| port.as_u64().unwrap() as u32).collect();
        let answer = match parse_authority(case["authority"].as_str().unwrap(), &ports) {
            Ok((host, port)) => json!({"host": host, "port": port}),
            Err(refusal) => json!({"reason": refusal.reason, "status": refusal.status}),
        };
        if answer != case["answer"] {
            wrong.push(format!("{:?}: Rust {answer}, Python {}", case["authority"], case["answer"]));
        }
    }
    assert!(wrong.is_empty(), "{} authorities differ, first: {:?}", wrong.len(), &wrong[..wrong.len().min(8)]);
}

#[test]
fn every_address_is_dialled_or_refused_as_python_did() {
    let corpus = corpus();
    let mut wrong = Vec::new();
    let cases = corpus["address_refusal"].as_array().unwrap();
    assert!(cases.len() > 2000);
    for case in cases {
        let answer = address_refusal(case["address"].as_str().unwrap()).map_or(Value::Null, |why| json!(why));
        if answer != case["answer"] {
            wrong.push(format!("{:?}: Rust {answer}, Python {}", case["address"], case["answer"]));
        }
    }
    assert!(wrong.is_empty(), "{} addresses differ, first: {:?}", wrong.len(), &wrong[..wrong.len().min(8)]);
}

// ------------------------------------------------------------------------------------------------ the MCP proxy

/// A writer that records each write with who it is for, in one list.
/// Every write, in order, with who it was for.
type Wire = Arc<Mutex<Vec<(&'static str, Vec<u8>)>>>;

struct Recorder {
    target: &'static str,
    wire: Wire,
}

impl Write for Recorder {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.wire.lock().unwrap().push((self.target, data.to_vec()));
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn journal_files(directory: &Path, root: &str) -> Value {
    let mut out = serde_json::Map::new();
    for name in ["journal.jsonl", "journal.prefix"] {
        let value = std::fs::read_to_string(directory.join(name)).map_or(Value::Null, |text| json!(spell_text(&text, root)));
        out.insert(name.to_string(), value);
    }
    Value::Object(out)
}

/// The receipts name their decider, which a Rust handle sets itself, so the corpus's `python` is what the replay names.
fn replay_mcp(corpus: &Value, group: &Value) -> (Vec<(String, String)>, Value) {
    let scratch = Scratch::new();
    build_tree(corpus, &scratch.0);
    let root = scratch.text();
    let policy = corpus["policies"][group["policy"].as_str().unwrap()].as_str().unwrap();
    let session = group["session"].as_str().unwrap();
    let governor = McpGovernor::new(McpSetup {
        image: Some(policy.as_bytes()),
        runs: &scratch.0.join("runs"),
        session,
        workspace: &scratch.0.join("ws"),
        server_cwd: &format!("{root}/ws"),
        user_home: corpus["home"].as_str().unwrap(),
        decider: "python",
        failure: group["failure"].as_str().map(str::to_string),
    });
    let wire = Arc::new(Mutex::new(Vec::new()));
    let proxy = Proxy::new(
        governor,
        Box::new(Recorder { target: "child", wire: Arc::clone(&wire) }),
        Box::new(Recorder { target: "client", wire: Arc::clone(&wire) }),
    );
    for event in group["events"].as_array().unwrap() {
        if let Some(hex_text) = event.get("client_hex").and_then(Value::as_str) {
            proxy.client_line(&expand(&hex::decode(hex_text).unwrap(), &root));
        } else {
            proxy.to_client(&hex::decode(event["server_hex"].as_str().unwrap()).unwrap());
        }
    }
    let written: Vec<(String, String)> =
        wire.lock().unwrap().iter().map(|(target, data)| (target.to_string(), hex::encode(spell(data, &root)))).collect();
    let run_dir = scratch.0.join("runs").join(session);
    let journal = if run_dir.exists() { journal_files(&run_dir, &root) } else { Value::Null };
    (written, journal)
}

#[test]
fn every_mcp_group_forwards_refuses_and_receipts_as_python_did() {
    let corpus = corpus();
    let mut wrong = Vec::new();
    let mut lines = 0;
    for group in corpus["mcp"].as_array().unwrap() {
        let (wire, journal) = replay_mcp(&corpus, group);
        let held: Vec<(String, String)> =
            group["wire"].as_array().unwrap().iter().map(|entry| (entry["to"].as_str().unwrap().to_string(), entry["hex"].as_str().unwrap().to_string())).collect();
        lines += group["events"].as_array().unwrap().len();
        let name = group["name"].as_str().unwrap();
        if wire.len() != held.len() {
            wrong.push(format!("{name}: {} writes, Python {}", wire.len(), held.len()));
        }
        for (index, (rust, python)) in wire.iter().zip(held.iter()).enumerate() {
            if rust != python {
                let text = |entry: &(String, String)| format!("{} {:?}", entry.0, String::from_utf8_lossy(&hex::decode(&entry.1).unwrap()));
                wrong.push(format!("{name}, write {index}: Rust {}, Python {}", text(rust), text(python)));
                break;
            }
        }
        if journal != group["journal"] {
            wrong.push(format!("{name}: the journal differs\nRust {journal}\nPython {}", group["journal"]));
        }
    }
    assert!(lines > 1000, "the corpus is smaller than it was ({lines} lines)");
    assert!(wrong.is_empty(), "{} groups differ, first: {:#?}", wrong.len(), &wrong[..wrong.len().min(6)]);
}

// ------------------------------------------------------------------------------------------------ the egress proxy

fn echo_dialer(down: Vec<String>) -> prismpath_hotswap_rs::agent_egress::Dialer {
    Arc::new(move |address, _port, _timeout| {
        if down.iter().any(|one| one == address) {
            return Err(std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused by the table"));
        }
        let (near, mut far) = UnixStream::pair()?;
        std::thread::spawn(move || {
            let mut chunk = [0u8; 65536];
            while let Ok(count) = far.read(&mut chunk) {
                if count == 0 || far.write_all(&chunk[..count]).is_err() {
                    break;
                }
            }
        });
        Ok(Box::new(near) as Box<dyn Tunnel>)
    })
}

fn replay_egress(corpus: &Value, group: &Value) -> (Vec<String>, Vec<Value>, Value) {
    let scratch = Scratch::new();
    build_tree(corpus, &scratch.0);
    let root = scratch.text();
    let egress = &corpus["egress"];
    let strings = |value: &Value| -> Vec<String> { value.as_array().unwrap().iter().map(|one| one.as_str().unwrap().to_string()).collect() };
    let hosts = strings(&group["hosts"]);
    let profile = Profile { net: group["net"].as_str().unwrap().to_string(), ..Profile::default() };
    let session = group["session"].as_str().unwrap();
    let gate = Arc::new(
        PolicyGate::new(GateSetup {
            image: corpus["policies"][group["policy"].as_str().unwrap()].as_str().unwrap().as_bytes(),
            runs: &scratch.0.join("runs"),
            session,
            workspace: &scratch.0.join("ws"),
            user_home: corpus["home"].as_str().unwrap(),
            profile: &profile,
            allowed_hosts: &hosts,
            decider: "python",
        })
        .unwrap(),
    );
    let socket_dir = Scratch::new();
    let socket = socket_dir.0.join("e.sock");
    let log = scratch.0.join("egress.log");
    let table: HashMap<String, Vec<String>> = egress["resolve"].as_object().unwrap().iter().map(|(host, addresses)| (host.clone(), strings(addresses))).collect();
    let mut config = EgressConfig::new(&socket, &log);
    config.gate = Some(Arc::new(move |authority| Ok(gate.check(authority))));
    config.resolver = Arc::new(move |host| table.get(host).cloned().ok_or_else(|| std::io::Error::other("no such host in the table")));
    config.connect = echo_dialer(strings(&egress["down"]));
    config.allowed_ports = group["ports"].as_array().unwrap().iter().map(|port| port.as_u64().unwrap() as u32).collect();
    config.header_timeout = Duration::from_secs_f64(egress["header_timeout"].as_f64().unwrap());
    config.idle_timeout = Duration::from_secs(5);
    let mut proxy = EgressProxy::start(config).unwrap();
    let mut answers = Vec::new();
    for request in egress["requests"].as_array().unwrap() {
        let bytes = hex::decode(request["request_hex"].as_str().unwrap()).unwrap();
        let payload = hex::decode(request["payload_hex"].as_str().unwrap()).unwrap();
        let never_ends = request["name"] == "a head that never ends";
        answers.push(hex::encode(client(&socket, &bytes, &payload, request["split"].as_bool().unwrap(), never_ends)));
        // the proxy logs after it answers, so wait for the line before the next request is sent
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && std::fs::read_to_string(&log).map_or(0, |text| text.lines().count()) < answers.len() {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    proxy.close();
    let lines: Vec<Value> = std::fs::read_to_string(&log)
        .unwrap_or_default()
        .lines()
        .map(|line| {
            let mut entry: Value = serde_json::from_str(line).unwrap();
            entry["time"] = json!(0);
            entry
        })
        .collect();
    let run_dir = scratch.0.join("runs").join(session);
    let journal = if run_dir.exists() { journal_files(&run_dir, &root) } else { Value::Null };
    (answers, lines, journal)
}

#[test]
fn every_egress_group_answers_logs_and_receipts_as_python_did() {
    let corpus = corpus();
    let mut wrong = Vec::new();
    let requests = corpus["egress"]["requests"].as_array().unwrap();
    for group in corpus["egress"]["groups"].as_array().unwrap() {
        let name = group["name"].as_str().unwrap();
        let (answers, log, journal) = replay_egress(&corpus, group);
        let held: Vec<&str> = group["answers"].as_array().unwrap().iter().map(|answer| answer.as_str().unwrap()).collect();
        for (index, (rust, python)) in answers.iter().zip(held.iter()).enumerate() {
            if rust != python {
                let text = |hex_text: &str| String::from_utf8_lossy(&hex::decode(hex_text).unwrap()).replace("\r\n", "|");
                wrong.push(format!("{name}, {}: Rust {:?}, Python {:?}", requests[index]["name"], text(rust), text(python)));
            }
        }
        if log != *group["log"].as_array().unwrap() {
            let first = log.iter().zip(group["log"].as_array().unwrap()).position(|(rust, python)| rust != python);
            wrong.push(format!("{name}: the log differs ({} lines, Python {}), first difference {:?}", log.len(), group["log"].as_array().unwrap().len(), first.map(|at| (&log[at], &group["log"][at]))));
        }
        if journal != group["journal"] {
            wrong.push(format!("{name}: the journal differs\nRust {journal}\nPython {}", group["journal"]));
        }
    }
    assert!(wrong.is_empty(), "{} differences, first: {:#?}", wrong.len(), &wrong[..wrong.len().min(8)]);
}

/// Every line `read_bounded_line` finds in `bytes`, with a dropped one as `None`, read through a reader whose buffer holds
/// `buffer` bytes so the discarding crosses refills.
fn bounded_lines(bytes: &[u8], buffer: usize) -> Vec<Option<Vec<u8>>> {
    let mut source = std::io::BufReader::with_capacity(buffer, bytes);
    let (mut line, mut found) = (Vec::new(), Vec::new());
    loop {
        match read_bounded_line(&mut source, &mut line) {
            Bounded::End => return found,
            Bounded::Line => found.push(Some(line.clone())),
            Bounded::TooLong => {
                assert!(line.is_empty(), "a dropped line is not kept");
                found.push(None);
            }
        }
    }
}

#[test]
fn a_line_over_four_mebibytes_is_dropped_and_the_next_one_is_read() {
    assert_eq!(MAX_LINE, 4_194_304);
    let at_the_limit = [vec![b'a'; MAX_LINE], b"\n".to_vec()].concat();
    let over = [vec![b'b'; MAX_LINE + 1], b"\n".to_vec()].concat();
    let way_over = [vec![b'c'; 5 * 1024 * 1024], b"\n".to_vec()].concat();
    let bytes = [b"first\n".to_vec(), at_the_limit.clone(), over, way_over, b"last\n".to_vec()].concat();
    for buffer in [8 * 1024, 64 * 1024] {
        let found = bounded_lines(&bytes, buffer);
        assert_eq!(found, vec![Some(b"first\n".to_vec()), Some(at_the_limit.clone()), None, None, Some(b"last\n".to_vec())], "buffer {buffer}");
    }
}

#[test]
fn a_last_line_with_no_newline_is_read_or_dropped_by_the_same_bound() {
    assert_eq!(bounded_lines(&vec![b'd'; MAX_LINE], 4096), vec![Some(vec![b'd'; MAX_LINE])]);
    assert_eq!(bounded_lines(&vec![b'e'; MAX_LINE + 1], 4096), vec![None]);
    assert_eq!(bounded_lines(b"a\n\nb", 4096), vec![Some(b"a\n".to_vec()), Some(b"\n".to_vec()), Some(b"b".to_vec())]);
}
