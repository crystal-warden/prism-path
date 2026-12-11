// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! An HTTP CONNECT proxy on a unix socket, the one door out of the agent sandbox. The Rust twin of
//! `prismpath/agent/egress.py`, held to it by a frozen corpus (`agent_proxies.json`) and by running the same requests
//! through both on unix sockets.
//!
//! The proxy accepts a CONNECT on the socket, reads the destination as written, and decides it in the order the Python
//! module lists, answering 403 with a short reason at the first refusal: the request line (405 or 400), the head's size
//! and time (431 or 408), the authority (host name and port, never an IP literal in any form), the port, the caller's
//! decision (the gate, asked first with the target as written, or else the decider), and the resolved addresses (every one
//! must be globally routable, and the connection goes to the address that was checked). An allowed tunnel is a byte relay
//! that closes after the idle timeout with no bytes either way. Every attempt appends one JSON line to the log.
//!
//! There is no allowlist here: with no gate and no decider every destination is refused. Blocking threads and `std` only,
//! with `poll` for the relay, and no HTTP crate.

pub mod address;
pub mod gate;

use address::{address_refusal, parse_authority, Refusal};
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const MAX_HEADER_BYTES: usize = 8192;
pub const MAX_CONNECTIONS: usize = 32;
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// An open connection to a destination, which the relay reads, writes and waits on.
pub trait Tunnel: Read + Write + AsRawFd + Send {}
impl<T: Read + Write + AsRawFd + Send> Tunnel for T {}

/// The addresses a name resolves to, as text.
pub type Resolver = Arc<dyn Fn(&str) -> std::io::Result<Vec<String>> + Send + Sync>;
/// A connection to an address and port, within a time.
pub type Dialer = Arc<dyn Fn(&str, u16, Duration) -> std::io::Result<Box<dyn Tunnel>> + Send + Sync>;
/// The gate: asked first with the CONNECT target as written, and answers (allowed, reason). An `Err` is a gate that failed.
pub type Gate = Arc<dyn Fn(&str) -> Result<(bool, String), ()> + Send + Sync>;
/// The decider of a caller with no policy, asked with the target after it is normalised.
pub type Decider = Arc<dyn Fn(&str, u32) -> Result<(bool, String), ()> + Send + Sync>;

/// `system_resolver`: what the system's resolver gives for a stream socket, sorted and without repeats.
pub fn system_resolver(host: &str) -> std::io::Result<Vec<String>> {
    let mut found: Vec<String> = (host, 0u16).to_socket_addrs()?.map(|address| address.ip().to_string()).collect();
    found.sort();
    found.dedup();
    Ok(found)
}

/// `system_connect`: a TCP connection to an address.
pub fn system_connect(address: &str, port: u16, timeout: Duration) -> std::io::Result<Box<dyn Tunnel>> {
    let ip: std::net::IpAddr = address.parse().map_err(|_| std::io::Error::new(ErrorKind::InvalidInput, "not an address"))?;
    Ok(Box::new(TcpStream::connect_timeout(&SocketAddr::new(ip, port), timeout)?))
}

/// What a proxy is made from. `refuse_all` is the decider when none is given: nothing is allowed.
pub struct EgressConfig {
    pub socket_path: PathBuf,
    pub log_path: PathBuf,
    pub decider: Decider,
    pub gate: Option<Gate>,
    pub resolver: Resolver,
    pub connect: Dialer,
    pub allowed_ports: Vec<u32>,
    pub max_header: usize,
    pub max_connections: usize,
    pub header_timeout: Duration,
    pub idle_timeout: Duration,
    pub connect_timeout: Duration,
}

impl EgressConfig {
    /// The Python defaults: port 443 only, the system's resolver and dial, and every destination refused.
    pub fn new(socket_path: impl Into<PathBuf>, log_path: impl Into<PathBuf>) -> EgressConfig {
        EgressConfig {
            socket_path: socket_path.into(),
            log_path: log_path.into(),
            decider: Arc::new(|_host, _port| Ok((false, "no-decider".to_string()))),
            gate: None,
            resolver: Arc::new(system_resolver),
            connect: Arc::new(system_connect),
            allowed_ports: vec![443],
            max_header: MAX_HEADER_BYTES,
            max_connections: MAX_CONNECTIONS,
            header_timeout: HEADER_TIMEOUT,
            idle_timeout: IDLE_TIMEOUT,
            connect_timeout: CONNECT_TIMEOUT,
        }
    }
}

/// How a connection ends early.
enum Stop {
    Refused(Refusal),
    /// The socket failed, so there is nobody to answer.
    Io,
}

impl From<Refusal> for Stop {
    fn from(refusal: Refusal) -> Stop {
        Stop::Refused(refusal)
    }
}

/// A request that parsed: the host and port, and the gate's answer when there is a gate.
struct Request {
    host: String,
    port: u32,
    gated: Option<(bool, String)>,
}

struct Shared {
    config: EgressConfig,
    slots: AtomicUsize,
    log_lock: Mutex<()>,
    closing: AtomicBool,
}

/// A running proxy. Dropping it, or calling `close`, stops the accept thread and removes the socket.
pub struct EgressProxy {
    shared: Arc<Shared>,
    thread: Option<std::thread::JoinHandle<()>>,
}

fn last_os_error() -> std::io::Error {
    std::io::Error::last_os_error()
}

/// Whether `descriptor` has something to read within `timeout`, by `poll`.
fn readable(descriptors: &[i32], timeout: Duration) -> std::io::Result<Vec<bool>> {
    let mut polls: Vec<libc::pollfd> = descriptors.iter().map(|descriptor| libc::pollfd { fd: *descriptor, events: libc::POLLIN, revents: 0 }).collect();
    let milliseconds = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
    // SAFETY: `polls` is a live slice of `pollfd`, and its length is passed with it.
    let ready = unsafe { libc::poll(polls.as_mut_ptr(), polls.len() as libc::nfds_t, milliseconds) };
    if ready < 0 {
        return Err(last_os_error());
    }
    Ok(polls.iter().map(|one| one.revents != 0).collect())
}

impl EgressProxy {
    /// Bind the socket (mode 0600, replacing a stale socket and refusing any other file) and start accepting.
    pub fn start(config: EgressConfig) -> std::io::Result<EgressProxy> {
        if let Ok(metadata) = std::fs::symlink_metadata(&config.socket_path) {
            use std::os::unix::fs::FileTypeExt;
            if !metadata.file_type().is_socket() {
                return Err(std::io::Error::new(ErrorKind::AlreadyExists, format!("{} exists and is not a socket", config.socket_path.display())));
            }
            std::fs::remove_file(&config.socket_path)?;
        }
        // SAFETY: `umask` only changes the process's file creation mask, and the old one is put back below.
        let old = unsafe { libc::umask(0o177) };
        let bound = UnixListener::bind(&config.socket_path);
        // SAFETY: as above.
        unsafe {
            libc::umask(old);
        }
        let listener = bound?;
        listener.set_nonblocking(true)?;
        let shared = Arc::new(Shared { config, slots: AtomicUsize::new(0), log_lock: Mutex::new(()), closing: AtomicBool::new(false) });
        let accepting = Arc::clone(&shared);
        let thread = std::thread::Builder::new().name("egress-accept".to_string()).spawn(move || accepting.serve_forever(listener))?;
        Ok(EgressProxy { shared, thread: Some(thread) })
    }

    pub fn close(&mut self) {
        self.shared.closing.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = std::fs::remove_file(&self.shared.config.socket_path);
    }
}

impl Drop for EgressProxy {
    fn drop(&mut self) {
        self.close();
    }
}

/// `round(time.time(), 3)` spelled as Python spells a float.
fn log_time() -> String {
    let seconds = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |elapsed| elapsed.as_secs_f64());
    let rounded: f64 = format!("{seconds:.3}").parse().unwrap_or(seconds);
    crate::agent_mcp::float_repr(rounded)
}

/// `json.dumps(text, ensure_ascii=True)` of one string.
fn ascii_json(text: &str) -> String {
    let mut out = String::from("\"");
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            control if (control as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", control as u32)),
            plain if plain.is_ascii() => out.push(plain),
            wide => {
                let mut units = [0u16; 2];
                for unit in wide.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
    out
}

fn status_text(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        403 => "Forbidden",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        431 => "Request Header Fields Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle)
}

impl Shared {
    fn serve_forever(self: &Arc<Shared>, listener: UnixListener) {
        while !self.closing.load(Ordering::SeqCst) {
            match readable(&[listener.as_raw_fd()], Duration::from_millis(200)) {
                Ok(ready) if ready.first() == Some(&true) => {}
                Ok(_) => continue,
                Err(_) => return,
            }
            let client = match listener.accept() {
                Ok((client, _)) => client,
                Err(error) if error.kind() == ErrorKind::WouldBlock => continue,
                Err(_) => return,
            };
            let _ = client.set_nonblocking(false);
            if self.slots.fetch_add(1, Ordering::SeqCst) >= self.config.max_connections {
                self.slots.fetch_sub(1, Ordering::SeqCst);
                self.reply(&client, 503, "too-many-connections");
                self.log("-", 0, "refuse", "too-many-connections");
                continue;
            }
            let handler = Arc::clone(self);
            std::thread::spawn(move || {
                handler.serve(client);
                handler.slots.fetch_sub(1, Ordering::SeqCst);
            });
        }
    }

    fn serve(&self, mut client: UnixStream) {
        let (mut host, mut port) = ("-".to_string(), 0u32);
        match self.tunnel(&mut client, &mut host, &mut port) {
            Ok(()) | Err(Stop::Io) => {}
            Err(Stop::Refused(refusal)) => {
                if let Some(target) = &refusal.target {
                    host = target.clone();
                }
                self.log(&host, port, if refusal.status == 502 { "error" } else { "refuse" }, &refusal.reason);
                self.reply(&client, refusal.status, &refusal.reason);
            }
        }
    }

    /// One connection, from the request to the end of the relay.
    fn tunnel(&self, client: &mut UnixStream, host: &mut String, port: &mut u32) -> Result<(), Stop> {
        let (head, rest) = self.read_head(client)?;
        let Request { host: parsed_host, port: parsed_port, gated } = self.parse_request(&head)?;
        *host = parsed_host;
        *port = parsed_port;
        let (allowed, reason) = match gated {
            Some(answer) => answer,
            None => self.decide(host, *port),
        };
        if !allowed {
            return Err(Refusal::forbidden(&reason).into());
        }
        let addresses = self.resolve(host)?;
        let mut upstream = self.dial(&addresses, *port as u16)?;
        self.log(host, *port, "allow", &reason);
        client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").map_err(|_| Stop::Io)?;
        if !rest.is_empty() {
            upstream.write_all(&rest).map_err(|_| Stop::Io)?;
        }
        self.relay(client, upstream.as_mut()).map_err(|_| Stop::Io)
    }

    fn read_head(&self, client: &mut UnixStream) -> Result<(Vec<u8>, Vec<u8>), Stop> {
        let deadline = Instant::now() + self.config.header_timeout;
        let mut data: Vec<u8> = Vec::new();
        while !contains(&data, b"\r\n\r\n") {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(Refusal::new("header-timeout", 408).into());
            }
            client.set_read_timeout(Some(left)).map_err(|_| Stop::Io)?;
            let mut chunk = [0u8; 4096];
            match client.read(&mut chunk) {
                Ok(0) => return Err(Refusal::new("incomplete-request", 400).into()),
                Ok(count) => data.extend_from_slice(&chunk[..count]),
                Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => return Err(Refusal::new("header-timeout", 408).into()),
                Err(_) => return Err(Stop::Io),
            }
            if data.len() > self.config.max_header && !contains(&data[..self.config.max_header], b"\r\n\r\n") {
                return Err(Refusal::new("header-too-large", 431).into());
            }
        }
        let at = data.windows(4).position(|window| window == b"\r\n\r\n").unwrap_or(0);
        let (head, rest) = (data[..at].to_vec(), data[at + 4..].to_vec());
        if head.len() > self.config.max_header {
            return Err(Refusal::new("header-too-large", 431).into());
        }
        client.set_read_timeout(None).map_err(|_| Stop::Io)?;
        Ok((head, rest))
    }

    /// The host and port of a CONNECT request, and the gate's answer when there is a gate.
    fn parse_request(&self, head: &[u8]) -> Result<Request, Stop> {
        let malformed = || Stop::Refused(Refusal::new("malformed-request", 400));
        // `head.replace(b"\r\n", b"")`, then a search for a bare line feed
        let mut stripped = Vec::with_capacity(head.len());
        let mut index = 0;
        while index < head.len() {
            if head[index] == b'\r' && head.get(index + 1) == Some(&b'\n') {
                index += 2;
            } else {
                stripped.push(head[index]);
                index += 1;
            }
        }
        if head.contains(&0) || stripped.contains(&b'\n') {
            return Err(malformed());
        }
        if !head.is_ascii() {
            return Err(malformed());
        }
        let text = std::str::from_utf8(head).map_err(|_| malformed())?;
        let lines: Vec<&str> = text.split("\r\n").collect();
        let parts: Vec<&str> = lines[0].split(' ').collect();
        if parts.len() != 3 || parts[0].is_empty() || !matches!(parts[2], "HTTP/1.1" | "HTTP/1.0") {
            return Err(malformed());
        }
        if parts[0] != "CONNECT" {
            return Err(Refusal::new("method-not-allowed", 405).into());
        }
        for line in &lines[1..] {
            if !line.contains(':') || line.starts_with([' ', '\t']) {
                return Err(malformed());
            }
        }
        let target = parts[1];
        let attach = |mut refusal: Refusal| {
            refusal.target = Some(target.to_string());
            Stop::Refused(refusal)
        };
        let mut gated = None;
        if self.config.gate.is_some() {
            let answer = self.gated(target);
            if !answer.0 {
                return Err(attach(Refusal::forbidden(&answer.1)));
            }
            gated = Some(answer);
        }
        let (host, port) = parse_authority(target, &self.config.allowed_ports).map_err(attach)?;
        Ok(Request { host, port, gated })
    }

    fn gated(&self, authority: &str) -> (bool, String) {
        match self.config.gate.as_ref().map(|gate| gate(authority)) {
            Some(Ok(answer)) => answer,
            _ => (false, "decider-error".to_string()),
        }
    }

    fn decide(&self, host: &str, port: u32) -> (bool, String) {
        match (self.config.decider)(host, port) {
            Ok(answer) => answer,
            Err(()) => (false, "decider-error".to_string()),
        }
    }

    fn resolve(&self, host: &str) -> Result<Vec<String>, Stop> {
        let addresses = match (self.config.resolver)(host) {
            Ok(addresses) if !addresses.is_empty() => addresses,
            _ => return Err(Refusal::new("resolve-failed", 502).into()),
        };
        for address in &addresses {
            if let Some(why) = address_refusal(address) {
                return Err(Refusal::forbidden(why).into());
            }
        }
        Ok(addresses)
    }

    fn dial(&self, addresses: &[String], port: u16) -> Result<Box<dyn Tunnel>, Stop> {
        for address in addresses {
            if let Ok(connection) = (self.config.connect)(address, port, self.config.connect_timeout) {
                return Ok(connection);
            }
        }
        Err(Refusal::new("connect-failed", 502).into())
    }

    /// Copy bytes both ways until either side closes or `idle_timeout` passes with none.
    fn relay(&self, client: &mut UnixStream, upstream: &mut dyn Tunnel) -> std::io::Result<()> {
        let (client_fd, upstream_fd) = (client.as_raw_fd(), upstream.as_raw_fd());
        let mut buffer = vec![0u8; 65536];
        loop {
            let ready = readable(&[client_fd, upstream_fd], self.config.idle_timeout)?;
            if !ready.iter().any(|one| *one) {
                return Ok(());
            }
            if ready[0] {
                let count = client.read(&mut buffer)?;
                if count == 0 {
                    return Ok(());
                }
                upstream.write_all(&buffer[..count])?;
            }
            if ready[1] {
                let count = upstream.read(&mut buffer)?;
                if count == 0 {
                    return Ok(());
                }
                client.write_all(&buffer[..count])?;
            }
        }
    }

    fn reply(&self, client: &UnixStream, status: u16, reason: &str) {
        let body = format!("{reason}\n");
        let message = format!(
            "HTTP/1.1 {status} {}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            status_text(status),
            body.len()
        );
        let mut writer = client;
        let _ = client.set_write_timeout(Some(Duration::from_secs(2)));
        let _ = writer.write_all(message.as_bytes());
    }

    /// Append one line: time, host, port, decision and reason, as `json.dumps` writes them.
    fn log(&self, host: &str, port: u32, decision: &str, reason: &str) {
        let shortened: String = host.chars().take(253).collect();
        let line = format!(
            "{{\"time\": {}, \"host\": {}, \"port\": {port}, \"decision\": {}, \"reason\": {}}}\n",
            log_time(),
            ascii_json(&shortened),
            ascii_json(decision),
            ascii_json(reason)
        );
        let Ok(_guard) = self.log_lock.lock() else { return };
        if let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(&self.config.log_path) {
            let _ = file.write_all(line.as_bytes());
        }
    }
}
