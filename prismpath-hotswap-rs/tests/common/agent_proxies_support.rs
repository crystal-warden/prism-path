// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! What the two proxy tests share: the corpus, a scratch tree built from it, the spelling of its placeholders, and the
//! client that sends one CONNECT request to a unix socket the way the generator's does.
#![allow(dead_code)]
#![cfg(target_os = "linux")]

use serde_json::Value;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

pub fn corpus() -> Value {
    let path = format!("{}/tests/fixtures/agent_proxies.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).expect("read agent_proxies.json")).expect("parse agent_proxies.json")
}

pub static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// A scratch directory under the system's temporary one, removed when dropped.
pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new() -> Scratch {
        // A fresh directory every time: the process id comes round again, and a directory an earlier run could not
        // remove (a sandbox left part of it read only) must never be found and reused.
        loop {
            let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|elapsed| elapsed.as_nanos()).unwrap_or(0);
            let name = format!("pp-proxies-{}-{}-{nanos}", std::process::id(), COUNTER.fetch_add(1, Ordering::SeqCst));
            let path = std::env::temp_dir().join(name);
            match std::fs::create_dir(&path) {
                Ok(()) => return Scratch(std::fs::canonicalize(path).unwrap()),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("make a scratch directory: {error}"),
            }
        }
    }
    pub fn text(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        make_writable(&self.0);
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Give back the owner's write bit on every directory below `top`, so a tree a sandbox left read only can be removed.
fn make_writable(top: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let Ok(metadata) = std::fs::symlink_metadata(top) else { return };
    if !metadata.is_dir() {
        return;
    }
    let _ = std::fs::set_permissions(top, std::fs::Permissions::from_mode(metadata.permissions().mode() | 0o700));
    if let Ok(entries) = std::fs::read_dir(top) {
        for entry in entries.flatten() {
            make_writable(&entry.path());
        }
    }
}

pub fn build_tree(corpus: &Value, root: &Path) {
    for entry in corpus["tree"].as_array().unwrap() {
        let path = root.join(entry["path"].as_str().unwrap());
        match entry["kind"].as_str().unwrap() {
            "dir" => std::fs::create_dir_all(&path).unwrap(),
            "file" => {
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(&path, "x").unwrap();
            }
            _ => {
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                let target = entry["target"].as_str().unwrap().replace("{root}", &root.to_string_lossy());
                std::os::unix::fs::symlink(target, &path).unwrap();
            }
        }
    }
}

/// Bytes with the corpus placeholders replaced by the real tree, the way the generator spelled them (as latin-1 text).
pub fn expand(data: &[u8], root: &str) -> Vec<u8> {
    let text: String = data.iter().map(|byte| *byte as char).collect();
    let text = text.replace("{ws}", &format!("{root}/ws")).replace("{root}", root);
    text.chars().map(|character| character as u32 as u8).collect()
}

pub fn spell(data: &[u8], root: &str) -> Vec<u8> {
    let text: String = data.iter().map(|byte| *byte as char).collect();
    let text = text.replace(&format!("{root}/ws"), "{ws}").replace(root, "{root}");
    text.chars().map(|character| character as u32 as u8).collect()
}

pub fn spell_text(text: &str, root: &str) -> String {
    text.replace(&format!("{root}/ws"), "{ws}").replace(root, "{root}")
}

pub fn read_all(sock: &mut UnixStream) -> Vec<u8> {
    let mut data = Vec::new();
    let mut chunk = [0u8; 65536];
    while let Ok(count) = sock.read(&mut chunk) {
        if count == 0 {
            break;
        }
        data.extend_from_slice(&chunk[..count]);
    }
    data
}

/// One client, as the generator's: send the request (in pieces when asked), and when the tunnel opens send the payload and
/// read it back echoed. Returns the bytes the proxy answered.
pub fn client(path: &Path, request: &[u8], payload: &[u8], split: bool, never_ends: bool) -> Vec<u8> {
    let mut sock = UnixStream::connect(path).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    if split {
        for piece in request.chunks(7) {
            sock.write_all(piece).unwrap();
            std::thread::sleep(Duration::from_millis(10));
        }
    } else if !request.is_empty() {
        sock.write_all(request).unwrap();
    }
    if request.windows(4).any(|window| window == b"\r\n\r\n") || request.ends_with(b"\n\n") {
        let mut head = Vec::new();
        while !head.windows(4).any(|window| window == b"\r\n\r\n") {
            let mut chunk = [0u8; 4096];
            match sock.read(&mut chunk) {
                Ok(0) | Err(_) => return head,
                Ok(count) => head.extend_from_slice(&chunk[..count]),
            }
        }
        if head.starts_with(b"HTTP/1.1 200") {
            let at = head.windows(4).position(|window| window == b"\r\n\r\n").unwrap() + 4;
            let mut tail = head[at..].to_vec();
            let early = request.windows(4).position(|window| window == b"\r\n\r\n").map_or(0, |end| request.len() - end - 4);
            let mut need = (early + payload.len()) as i64 - tail.len() as i64;
            if !payload.is_empty() {
                sock.write_all(payload).unwrap();
            }
            while need > 0 {
                let mut chunk = [0u8; 4096];
                match sock.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(count) => {
                        tail.extend_from_slice(&chunk[..count]);
                        need -= count as i64;
                    }
                }
            }
            let mut answer = head[..at].to_vec();
            answer.extend_from_slice(&tail);
            return answer;
        }
        let mut answer = head;
        answer.extend_from_slice(&read_all(&mut sock));
        return answer;
    }
    if !request.is_empty() && !never_ends {
        let _ = sock.shutdown(std::net::Shutdown::Write);
    }
    read_all(&mut sock)
}

