// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The two proxies of `agent run`, each run as a program through Python and through Rust (the lines and requests come from
//! the corpus, `fixtures/agent_proxies.json`), with the same scripted server,
//! the same client and the same policy, and compared on everything the outside can see.
//!
//! MCP proxy. A scripted MCP server (a Python script that logs every line it receives and answers every request) is
//! started by the proxy. A client sends the lines of the corpus one at a time, each followed by a `ping` it waits for, so
//! everything the proxy wrote to the client for one line has arrived before the next goes. The transcript is the client's
//! view of each line, the server's log of what reached it, the journal and the exit status. They must be identical.
//!
//! Egress proxy. Each proxy listens on a unix socket in a scratch folder, resolves from a table and dials one loopback
//! port where a thread echoes. The same requests go through each, plus the sequences a corpus cannot hold: the 503 of a full
//! slot table, the idle timeout, a stale socket replaced, a file that is no socket refused, and the socket's mode. The
//! answers, the log (time masked) and the journal must be identical.
//!
//! Masked, because it cannot be fixed: the log's time. The receipts' decider is `python` in one and `rust` in the other, so the
//! Rust proxy is asked to name itself `python` (`--decider`), and the journals are then compared byte for byte. No network beyond
//! loopback and unix sockets. A leg skips with its reason when Python is absent, and fails when
//! `PRISMPATH_REQUIRE_CROSS_LANGUAGE` is set.
#![cfg(target_os = "linux")]

#[path = "common/mod.rs"]
mod common;
#[path = "common/agent_proxies_support.rs"]
mod support;

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use support::{build_tree, client, corpus, expand, Scratch};

const SERVER: &str = r#"
import json, sys
log = open(sys.argv[1], "ab", buffering=0)
for line in sys.stdin.buffer:
    log.write(line)
    try:
        message = json.loads(line)
    except ValueError:
        continue
    for item in (message if isinstance(message, list) else [message]):
        if isinstance(item, dict) and "id" in item and "method" in item:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": item["id"], "result": {"echo": item["method"]}}) + "\n")
            sys.stdout.flush()
"#;

struct Side {
    name: &'static str,
    /// The command that starts this proxy, before its own arguments.
    program: Vec<String>,
    /// Flags this proxy takes that the other does not. The Rust proxy names itself `rust` in a receipt and Python names
    /// itself `python`, so the Rust one is asked to name itself `python` and the journals can be compared byte for byte.
    extra: Vec<&'static str>,
}

fn driver_path() -> String {
    format!("{}/../prismpath/portable/agent_proxies_driver.py", env!("CARGO_MANIFEST_DIR"))
}

fn example_binary() -> String {
    static BUILT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    BUILT.get_or_init(build_example).clone()
}

fn build_example() -> String {
    // Cargo says where it put the example. Where the test binary runs from is no guide: a newer cargo keeps it under
    // target/<profile>/build/<package>/<hash>/out, an older one under target/<profile>/deps.
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let output = Command::new(cargo)
        .args(["build", "-q", "-p", "prismpath-hotswap-rs", "--example", "agent_proxies", "--message-format=json"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .stderr(Stdio::inherit())
        .output()
        .expect("run cargo to build the agent_proxies example");
    assert!(output.status.success(), "cargo build --example agent_proxies failed");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|message| message["reason"] == "compiler-artifact" && message["target"]["name"] == "agent_proxies")
        .find_map(|message| message["executable"].as_str().map(str::to_string))
        .expect("cargo named the agent_proxies executable")
}

fn sides() -> Option<(Side, Side, String)> {
    let repo = format!("{}/..", env!("CARGO_MANIFEST_DIR"));
    let python = common::python_for_cross_language(&repo, "the agent proxies")?;
    let python_side = Side { name: "python", program: vec![python.clone(), driver_path()], extra: vec![] };
    let rust_side = Side { name: "rust", program: vec![example_binary()], extra: vec!["--decider", "python"] };
    Some((python_side, rust_side, python))
}

fn command(side: &Side, python: &str, repo: &str, mode: &str) -> Command {
    let mut command = Command::new(&side.program[0]);
    command.args(&side.program[1..]);
    command.arg(mode).args(&side.extra);
    command.env("HOME", "/home/proxy-fixture").env("PYTHONPATH", common::python_path_for_cross_language(repo)).env("PYTHON", python);
    command
}

/// Kill `child` if the test is still waiting for it after `seconds`, so a proxy that hangs fails the test and does not stall it.
fn watchdog(child: &Child, seconds: u64) -> Arc<AtomicBool> {
    let done = Arc::new(AtomicBool::new(false));
    let (flag, pid) = (Arc::clone(&done), child.id());
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(seconds));
        if !flag.load(Ordering::SeqCst) {
            let _ = Command::new("kill").arg("-9").arg(pid.to_string()).status();
        }
    });
    done
}

/// Compare two journals and say which line of which file is the first to differ.
fn assert_same_journal(rust: &Value, python: &Value, what: &str) {
    for name in ["journal.jsonl", "journal.prefix"] {
        let (rust, python) = (rust[name].as_str().unwrap_or(""), python[name].as_str().unwrap_or(""));
        let first = rust.lines().zip(python.lines()).position(|(left, right)| left != right);
        if let Some(at) = first {
            let (left, right) = (rust.lines().nth(at).unwrap(), python.lines().nth(at).unwrap());
            let from = left.bytes().zip(right.bytes()).position(|(one, other)| one != other).unwrap_or(left.len().min(right.len()));
            let window = |text: &str| text[from.saturating_sub(60)..(from + 120).min(text.len())].to_string();
            panic!("{what}: {name} line {at} differs at byte {from}\nRust   ...{}\nPython ...{}", window(left), window(right));
        }
        assert_eq!(rust.lines().count(), python.lines().count(), "{what}: {name} has another number of lines");
        assert_eq!(rust, python, "{what}: {name} differs");
    }
}

fn journal_of(runs: &Path, session: &str) -> Value {
    let directory = runs.join(session);
    let read = |name: &str| std::fs::read_to_string(directory.join(name)).map_or(Value::Null, |text| json!(text));
    json!({"journal.jsonl": read("journal.jsonl"), "journal.prefix": read("journal.prefix")})
}

// ------------------------------------------------------------------------------------------------ the MCP proxy

struct McpRun {
    reactions: Vec<Vec<String>>,
    server_log: String,
    journal: Value,
    status: Option<i32>,
}

fn run_mcp(side: &Side, python: &str, root: &Path, lines: &[Vec<u8>], image: &Path, failure: Option<&str>) -> McpRun {
    let repo = format!("{}/..", env!("CARGO_MANIFEST_DIR"));
    let tag = format!("{}{}", side.name, if failure.is_some() { "-failure" } else { "" });
    let runs = root.join(format!("runs-{tag}"));
    let server_log = root.join(format!("server-{tag}.log"));
    let session = "cross-mcp";
    let mut proxy = command(side, python, &repo, "mcp");
    proxy
        .args(["--runs"])
        .arg(&runs)
        .args(["--session", session, "--workspace"])
        .arg(root.join("ws"))
        .arg("--image")
        .arg(image);
    if let Some(text) = failure {
        proxy.args(["--failure", text]);
    }
    proxy.arg("--").arg(python).arg("-c").arg(SERVER).arg(&server_log);
    let mut child = proxy.current_dir(root.join("ws")).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn().expect("start the proxy");
    let done = watchdog(&child, 120);
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut reactions = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        input.write_all(line).unwrap();
        input.write_all(b"\n").unwrap();
        let sync = format!("sync-{index}");
        input.write_all(format!("{{\"jsonrpc\":\"2.0\",\"id\":\"{sync}\",\"method\":\"ping\"}}\n").as_bytes()).unwrap();
        input.flush().unwrap();
        let mut seen = Vec::new();
        loop {
            let mut reply = String::new();
            let count = output.read_line(&mut reply).unwrap();
            assert!(count > 0, "{} closed before it answered line {index}: {:?}", side.name, String::from_utf8_lossy(line));
            if serde_json::from_str::<Value>(&reply).is_ok_and(|value| value["id"] == sync.as_str()) {
                break;
            }
            seen.push(reply);
        }
        // a batch that goes on in part is forwarded, and the proxy answers the rest, so the server's answer and the proxy's
        // reach the client in either order in both proxies; within one line they are compared as a set
        seen.sort();
        reactions.push(seen);
    }
    drop(input);
    let status = child.wait().unwrap().code();
    done.store(true, Ordering::SeqCst);
    McpRun { reactions, server_log: std::fs::read_to_string(&server_log).unwrap_or_default(), journal: journal_of(&runs, session), status }
}

/// The client lines of one corpus group, expanded for a real tree. A line that holds a line feed would be two lines to a
/// reader, so the corpus holds none.
fn client_lines(corpus: &Value, group: usize, root: &str) -> Vec<Vec<u8>> {
    corpus["mcp"][group]["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|event| event.get("client_hex").and_then(Value::as_str))
        .map(|hex_text| expand(&hex::decode(hex_text).unwrap(), root))
        .filter(|line| !line.contains(&b'\n'))
        .collect()
}

fn compare_mcp(policy: &str, failure: Option<&str>, groups: &[usize]) {
    let Some((python_side, rust_side, python)) = sides() else { return };
    let corpus = corpus();
    let scratch = Scratch::new();
    build_tree(&corpus, &scratch.0);
    let root = scratch.text();
    let image = scratch.0.join("policy.core.json");
    std::fs::write(&image, corpus["policies"][policy].as_str().unwrap()).unwrap();
    let mut lines = Vec::new();
    for group in groups {
        lines.extend(client_lines(&corpus, *group, &root));
    }
    assert!(lines.len() > 150, "the lines are fewer than they were");
    let from_python = run_mcp(&python_side, &python, &scratch.0, &lines, &image, failure);
    let from_rust = run_mcp(&rust_side, &python, &scratch.0, &lines, &image, failure);
    for (index, (rust, python)) in from_rust.reactions.iter().zip(&from_python.reactions).enumerate() {
        assert_eq!(rust, python, "line {index} {:?} was answered differently", String::from_utf8_lossy(&lines[index]));
    }
    assert_eq!(from_rust.server_log, from_python.server_log, "the server was sent different bytes");
    assert_same_journal(&from_rust.journal, &from_python.journal, "the MCP journals");
    assert_eq!(from_rust.status, from_python.status, "the exit statuses differ");
    assert_eq!(from_python.status, Some(0));
}

#[test]
fn the_mcp_proxy_gives_the_same_transcript_through_python_and_rust() {
    compare_mcp("default", None, &[0, 3]);
}

#[test]
fn the_mcp_proxy_of_a_policy_that_did_not_load_gives_the_same_transcript() {
    compare_mcp("default", Some("the policy could not be loaded (the test says so)"), &[0]);
}

#[test]
fn the_mcp_proxy_under_the_review_policy_gives_the_same_transcript() {
    compare_mcp("review", None, &[2, 5]);
}

/// A ping, padded inside a string so the line holds `length` bytes before its newline.
fn ping_of_length(ident: &str, length: usize) -> Vec<u8> {
    let (head, tail) = (format!("{{\"jsonrpc\":\"2.0\",\"id\":\"{ident}\",\"method\":\"ping\",\"params\":{{\"p\":\""), "\"}}".to_string());
    [head.as_bytes(), &vec![b'x'; length - head.len() - tail.len()], tail.as_bytes()].concat()
}

#[test]
fn a_line_over_four_mebibytes_is_answered_as_one_that_does_not_parse_and_the_next_is_served_by_both() {
    let Some((python_side, rust_side, python)) = sides() else { return };
    let corpus = corpus();
    let scratch = Scratch::new();
    build_tree(&corpus, &scratch.0);
    let image = scratch.0.join("policy.core.json");
    std::fs::write(&image, corpus["policies"]["default"].as_str().unwrap()).unwrap();
    let limit = 4 * 1024 * 1024;
    let lines = vec![
        ping_of_length("at-the-limit", limit),
        ping_of_length("over-by-one", limit + 1),
        ping_of_length("five-mebibytes", 5 * 1024 * 1024),
        b"{\"jsonrpc\":\"2.0\",\"id\":\"after\",\"method\":\"tools/list\",\"params\":{}}".to_vec(),
    ];
    let from_python = run_mcp(&python_side, &python, &scratch.0, &lines, &image, None);
    let from_rust = run_mcp(&rust_side, &python, &scratch.0, &lines, &image, None);
    assert_eq!(from_rust.reactions, from_python.reactions, "the two proxies answered the long lines differently");
    let refused = |reaction: &Vec<String>| reaction.iter().filter(|answer| answer.contains("-32700") && answer.contains("\"id\":null")).count();
    assert_eq!((refused(&from_python.reactions[0]), refused(&from_python.reactions[1]), refused(&from_python.reactions[2])), (0, 1, 1));
    assert!(from_python.reactions[0].iter().any(|answer| answer.contains("at-the-limit")), "the line at the limit was served");
    assert!(from_python.reactions[3].iter().any(|answer| answer.contains("after")), "the message after the long lines was served");
    assert_eq!(from_rust.server_log, from_python.server_log, "the server was sent different bytes");
    assert!(from_rust.server_log.contains("at-the-limit") && from_rust.server_log.contains("after"));
    assert!(!from_rust.server_log.contains("over-by-one") && !from_rust.server_log.contains("five-mebibytes"), "a dropped line reached the server");
    assert_eq!((from_rust.status, from_python.status), (Some(0), Some(0)));
}

// ------------------------------------------------------------------------------------------------ the egress proxy

struct Egress {
    child: Child,
    socket: PathBuf,
    log: PathBuf,
    runs: PathBuf,
    done: Arc<AtomicBool>,
}

impl Egress {
    fn stop(mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.wait();
        self.done.store(true, Ordering::SeqCst);
    }
}

struct EgressOptions<'a> {
    dial: u16,
    max_connections: &'a str,
    idle_timeout: &'a str,
}

fn start_egress(side: &Side, python: &str, root: &Path, corpus: &Value, options: &EgressOptions, tag: &str) -> Result<Egress, String> {
    let repo = format!("{}/..", env!("CARGO_MANIFEST_DIR"));
    let image = root.join("allow-hosts.core.json");
    std::fs::write(&image, corpus["policies"]["allow_hosts"].as_str().unwrap()).unwrap();
    let socket = root.join(format!("e-{tag}.sock"));
    let (log, runs) = (root.join(format!("egress-{tag}.log")), root.join(format!("runs-egress-{tag}")));
    let table: Vec<String> =
        corpus["egress"]["resolve"].as_object().unwrap().iter().map(|(host, addresses)| format!("{host}={}", addresses.as_array().unwrap().iter().map(|one| one.as_str().unwrap()).collect::<Vec<_>>().join(","))).collect();
    let hosts: Vec<&str> = corpus["egress"]["groups"][1]["hosts"].as_array().unwrap().iter().map(|one| one.as_str().unwrap()).collect();
    let mut proxy = command(side, python, &repo, "egress");
    proxy
        .args(["--runs"])
        .arg(&runs)
        .args(["--session", "cross-egress", "--workspace"])
        .arg(root.join("ws"))
        .arg("--image")
        .arg(&image)
        .arg("--socket")
        .arg(&socket)
        .arg("--log")
        .arg(&log)
        .args(["--net", "proxy_allow", "--hosts", &hosts.join(","), "--resolve", &table.join(";"), "--dial", &options.dial.to_string()])
        .args(["--header-timeout", "0.6", "--idle-timeout", options.idle_timeout, "--max-connections", options.max_connections]);
    let mut child = proxy.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|error| error.to_string())?;
    let done = watchdog(&child, 180);
    let mut ready = String::new();
    BufReader::new(child.stdout.take().unwrap()).read_line(&mut ready).map_err(|error| error.to_string())?;
    if ready.trim() != "ready" {
        let mut why = String::new();
        let _ = child.stderr.take().unwrap().read_to_string(&mut why);
        let _ = child.wait();
        done.store(true, Ordering::SeqCst);
        return Err(why);
    }
    Ok(Egress { child, socket, log, runs, done })
}

/// A loopback server that echoes every connection, the one place the proxies dial.
fn echo_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let (mut reader, mut writer) = (stream.try_clone().unwrap(), stream);
                let mut chunk = [0u8; 65536];
                while let Ok(count) = reader.read(&mut chunk) {
                    if count == 0 || writer.write_all(&chunk[..count]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

fn masked_log(path: &Path) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|line| {
            let mut entry: Value = serde_json::from_str(line).unwrap();
            entry["time"] = json!(0);
            entry
        })
        .collect()
}

fn wait_for_lines(path: &Path, count: usize) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline && std::fs::read_to_string(path).map_or(0, |text| text.lines().count()) < count {
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn the_egress_proxy_answers_logs_and_receipts_alike_through_python_and_rust() {
    let Some((python_side, rust_side, python)) = sides() else { return };
    let corpus = corpus();
    let scratch = Scratch::new();
    build_tree(&corpus, &scratch.0);
    let dial = echo_server();
    let options = EgressOptions { dial, max_connections: "32", idle_timeout: "5" };
    let mut results = Vec::new();
    for side in [&python_side, &rust_side] {
        let egress = start_egress(side, &python, &scratch.0, &corpus, &options, side.name).expect("start the egress proxy");
        let mut answers = Vec::new();
        for request in corpus["egress"]["requests"].as_array().unwrap() {
            let bytes = hex::decode(request["request_hex"].as_str().unwrap()).unwrap();
            let payload = hex::decode(request["payload_hex"].as_str().unwrap()).unwrap();
            let never_ends = request["name"] == "a head that never ends";
            answers.push(hex::encode(client(&egress.socket, &bytes, &payload, request["split"].as_bool().unwrap(), never_ends)));
            wait_for_lines(&egress.log, answers.len());
        }
        let log = masked_log(&egress.log);
        let journal = journal_of(&egress.runs, "cross-egress");
        let mode = std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&egress.socket).unwrap().permissions()) & 0o777;
        egress.stop();
        results.push((answers, log, journal, mode));
    }
    let requests = corpus["egress"]["requests"].as_array().unwrap();
    for (index, (rust, python)) in results[1].0.iter().zip(&results[0].0).enumerate() {
        assert_eq!(rust, python, "request {} was answered differently", requests[index]["name"]);
    }
    assert_eq!(results[1].1, results[0].1, "the logs differ");
    assert_same_journal(&results[1].2, &results[0].2, "the egress journals");
    assert_eq!(results[0].3, 0o600, "the socket is not private");
    assert_eq!(results[1].3, results[0].3, "the socket modes differ");
    assert!(results[0].1.iter().any(|entry| entry["decision"] == "allow"), "no connection was allowed, so the relay was not tried");
}

/// Open a tunnel to an allowed host and return the socket, with the answer's head read.
fn open_tunnel(socket: &Path) -> std::os::unix::net::UnixStream {
    let mut sock = std::os::unix::net::UnixStream::connect(socket).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    sock.write_all(b"CONNECT good.example.com:443 HTTP/1.1\r\n\r\n").unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        assert_eq!(sock.read(&mut byte).unwrap(), 1, "the tunnel did not open: {:?}", String::from_utf8_lossy(&head));
        head.push(byte[0]);
    }
    assert!(head.starts_with(b"HTTP/1.1 200"));
    sock
}

#[test]
fn a_full_slot_table_and_an_idle_tunnel_end_alike_through_python_and_rust() {
    let Some((python_side, rust_side, python)) = sides() else { return };
    let corpus = corpus();
    let scratch = Scratch::new();
    build_tree(&corpus, &scratch.0);
    let dial = echo_server();
    let mut seen = Vec::new();
    for side in [&python_side, &rust_side] {
        // one slot: the second connection while the first is open gets a 503
        let options = EgressOptions { dial, max_connections: "1", idle_timeout: "0.5" };
        let egress = start_egress(side, &python, &scratch.0, &corpus, &options, &format!("{}-slots", side.name)).expect("start");
        let mut first = open_tunnel(&egress.socket);
        let mut second = std::os::unix::net::UnixStream::connect(&egress.socket).unwrap();
        second.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
        let busy = support::read_all(&mut second);
        // the idle timeout closes the first tunnel, which sends nothing
        let mut rest = Vec::new();
        let ended = first.read_to_end(&mut rest).is_ok();
        wait_for_lines(&egress.log, 2);
        let log = masked_log(&egress.log);
        egress.stop();
        seen.push((String::from_utf8_lossy(&busy).into_owned(), ended, rest, log));
    }
    assert!(seen[0].0.starts_with("HTTP/1.1 503 Service Unavailable") && seen[0].0.ends_with("too-many-connections\n"), "{:?}", seen[0].0);
    assert!(seen[0].1, "the idle tunnel was not closed");
    assert_eq!(seen[1], seen[0], "the slot table and the idle timeout end differently");
}

#[test]
fn a_stale_socket_is_replaced_and_a_file_that_is_no_socket_is_refused_alike() {
    let Some((python_side, rust_side, python)) = sides() else { return };
    let corpus = corpus();
    let scratch = Scratch::new();
    build_tree(&corpus, &scratch.0);
    let dial = echo_server();
    let options = EgressOptions { dial, max_connections: "32", idle_timeout: "5" };
    for side in [&python_side, &rust_side] {
        // a socket left by a dead proxy
        let stale = scratch.0.join(format!("e-{}-stale.sock", side.name));
        drop(std::os::unix::net::UnixListener::bind(&stale).unwrap());
        assert!(stale.exists());
        let egress = start_egress(side, &python, &scratch.0, &corpus, &options, &format!("{}-stale", side.name)).expect("a stale socket is replaced");
        drop(open_tunnel(&egress.socket));
        egress.stop();
        // a regular file where the socket should be
        let file = scratch.0.join(format!("e-{}-file.sock", side.name));
        std::fs::write(&file, "not a socket").unwrap();
        let refused = start_egress(side, &python, &scratch.0, &corpus, &options, &format!("{}-file", side.name));
        assert!(refused.is_err(), "{} started on a file that is no socket", side.name);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "not a socket", "{} touched the file", side.name);
    }
}
