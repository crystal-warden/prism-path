// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Which addresses the egress proxy may dial: `egress.address_refusal` and `egress.parse_authority`, with Python's
//! `ipaddress` module as the reference for what an address is.
//!
//! The tables are the ones of Python 3.12 (`ipaddress._IPv4Constants` and `_IPv6Constants`), which follow the IANA
//! special purpose registries. A Python that moves the registry (3.13 did) answers differently for a few blocks, and the
//! corpus is held to the Python that wrote it. DIVERGENCES.md says so.

use std::net::{Ipv4Addr, Ipv6Addr};

/// A refusal of a request: the short token that is logged and sent, and the HTTP status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub reason: String,
    pub status: u16,
    /// The CONNECT target as written, which the log names instead of the parsed host when it is set.
    pub target: Option<String>,
}

impl Refusal {
    pub fn new(reason: &str, status: u16) -> Refusal {
        Refusal { reason: reason.to_string(), status, target: None }
    }

    pub fn forbidden(reason: &str) -> Refusal {
        Refusal::new(reason, 403)
    }
}

const LABEL_MIDDLE: &str = "abcdefghijklmnopqrstuvwxyz0123456789_-";

/// `_LABEL`: `^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`.
fn label_ok(label: &str) -> bool {
    let bytes = label.as_bytes();
    let edge = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_';
    match bytes {
        [] => false,
        [only] => edge(*only),
        [first, middle @ .., last] => edge(*first) && edge(*last) && middle.len() <= 61 && middle.iter().all(|byte| LABEL_MIDDLE.as_bytes().contains(byte)),
    }
}

/// Whether `text` is an IP address to Python's `ipaddress.ip_address`.
pub fn is_ip(text: &str) -> bool {
    parse_address(text).is_some()
}

/// Split a CONNECT target into (host, port) or refuse it. The host comes back lower case, without a trailing dot.
pub fn parse_authority(authority: &str, allowed_ports: &[u32]) -> Result<(String, u32), Refusal> {
    if authority.is_empty() || authority.chars().count() > 300 || authority.chars().any(|character| (character as u32) < 0x21 || (character as u32) > 0x7e) {
        return Err(Refusal::new("bad-authority", 400));
    }
    if authority.contains('@') {
        return Err(Refusal::new("userinfo", 400));
    }
    if authority.starts_with('[') {
        return Err(Refusal::forbidden("ip-literal"));
    }
    if authority.matches(':').count() != 1 {
        return Err(Refusal::new("bad-authority", 400));
    }
    let (host, port_text) = authority.split_once(':').unwrap_or((authority, ""));
    if port_text.is_empty() || port_text.len() > 5 || !port_text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Refusal::new("bad-port", 400));
    }
    let port: u32 = port_text.parse().unwrap_or(0);
    if !(1..=65535).contains(&port) {
        return Err(Refusal::new("bad-port", 400));
    }
    let mut host = host.to_ascii_lowercase();
    if host.ends_with('.') {
        host.pop();
    }
    if host.is_empty() || host.len() > 253 {
        return Err(Refusal::new("bad-host", 400));
    }
    let labels: Vec<&str> = host.split('.').collect();
    if !labels.iter().all(|label| label_ok(label)) {
        return Err(Refusal::new("bad-host", 400));
    }
    let last = labels[labels.len() - 1];
    // 127.1, 2130706433, 0x7f000001 and 0177.0.0.1 are all addresses to a resolver, whatever the label rules say.
    if (!last.is_empty() && last.bytes().all(|byte| byte.is_ascii_digit())) || last.starts_with("0x") || is_ip(&host) {
        return Err(Refusal::forbidden("ip-literal"));
    }
    if !allowed_ports.contains(&port) {
        return Err(Refusal::forbidden("port-not-allowed"));
    }
    Ok((host, port))
}

/// An address as Python reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Address {
    V4(u32),
    V6(u128),
}

/// `ipaddress.ip_address(text.split("%")[0])`: an IPv4 address of four decimal octets with no leading zero, or an IPv6
/// address in any of its text forms. None for text that is neither.
fn parse_address(text: &str) -> Option<Address> {
    let text = text.split('%').next().unwrap_or("");
    if let Some(address) = parse_v4(text) {
        return Some(Address::V4(address));
    }
    if !text.is_ascii() {
        return None;
    }
    text.parse::<Ipv6Addr>().ok().map(|address| Address::V6(u128::from(address)))
}

fn parse_v4(text: &str) -> Option<u32> {
    if !text.is_ascii() || text.is_empty() {
        return None;
    }
    // Python takes `a.b.c.d` with each octet 1 to 3 ASCII digits, no leading zero unless the octet is 0, at most 255
    let octets: Vec<&str> = text.split('.').collect();
    if octets.len() != 4 {
        return None;
    }
    for octet in &octets {
        if octet.is_empty() || octet.len() > 3 || !octet.bytes().all(|byte| byte.is_ascii_digit()) || (octet.len() > 1 && octet.starts_with('0')) {
            return None;
        }
    }
    text.parse::<Ipv4Addr>().ok().map(u32::from)
}

fn in_v4(address: u32, base: &str, prefix: u32) -> bool {
    let base = u32::from(base.parse::<Ipv4Addr>().unwrap_or(Ipv4Addr::UNSPECIFIED));
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
    address & mask == base & mask
}

fn in_v6(address: u128, base: &str, prefix: u32) -> bool {
    let base = u128::from(base.parse::<Ipv6Addr>().unwrap_or(Ipv6Addr::UNSPECIFIED));
    let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
    address & mask == base & mask
}

/// `_IPv4Constants._private_networks`, the IANA blocks that are not globally reachable.
const V4_PRIVATE: [(&str, u32); 14] = [
    ("0.0.0.0", 8), ("10.0.0.0", 8), ("127.0.0.0", 8), ("169.254.0.0", 16), ("172.16.0.0", 12), ("192.0.0.0", 24), ("192.0.0.170", 31),
    ("192.0.2.0", 24), ("192.168.0.0", 16), ("198.18.0.0", 15), ("198.51.100.0", 24), ("203.0.113.0", 24), ("240.0.0.0", 4), ("255.255.255.255", 32),
];
const V4_PRIVATE_EXCEPTIONS: [(&str, u32); 2] = [("192.0.0.9", 32), ("192.0.0.10", 32)];

const V6_PRIVATE: [(&str, u32); 10] = [
    ("::1", 128), ("::", 128), ("::ffff:0:0", 96), ("64:ff9b:1::", 48), ("100::", 64), ("2001::", 23), ("2001:db8::", 32), ("2002::", 16), ("fc00::", 7),
    ("fe80::", 10),
];
const V6_PRIVATE_EXCEPTIONS: [(&str, u32); 6] =
    [("2001:1::1", 128), ("2001:1::2", 128), ("2001:3::", 32), ("2001:4:112::", 48), ("2001:20::", 28), ("2001:30::", 28)];
const V6_RESERVED: [(&str, u32); 15] = [
    ("::", 8), ("100::", 8), ("200::", 7), ("400::", 6), ("800::", 5), ("1000::", 4), ("4000::", 3), ("6000::", 3), ("8000::", 3), ("a000::", 3), ("c000::", 3),
    ("e000::", 4), ("f000::", 5), ("f800::", 6), ("fe00::", 9),
];

fn v4_private(address: u32) -> bool {
    V4_PRIVATE.iter().any(|(base, prefix)| in_v4(address, base, *prefix)) && !V4_PRIVATE_EXCEPTIONS.iter().any(|(base, prefix)| in_v4(address, base, *prefix))
}

fn v6_private(address: u128) -> bool {
    V6_PRIVATE.iter().any(|(base, prefix)| in_v6(address, base, *prefix)) && !V6_PRIVATE_EXCEPTIONS.iter().any(|(base, prefix)| in_v6(address, base, *prefix))
}

fn v4_refusal(address: u32) -> Option<&'static str> {
    if in_v4(address, "127.0.0.0", 8) {
        return Some("loopback-address");
    }
    if in_v4(address, "169.254.0.0", 16) {
        return Some("link-local-address");
    }
    if v4_private(address) {
        return Some("private-address");
    }
    if address == 0 || in_v4(address, "224.0.0.0", 4) || in_v4(address, "240.0.0.0", 4) {
        return Some("reserved-address");
    }
    if in_v4(address, "100.64.0.0", 10) {
        return Some("non-global-address");
    }
    None
}

/// None when the address may be dialled, else the short reason it may not.
pub fn address_refusal(text: &str) -> Option<&'static str> {
    let Some(address) = parse_address(text) else {
        return Some("bad-address");
    };
    match address {
        Address::V4(address) => v4_refusal(address),
        Address::V6(address) => {
            let mapped = (address >> 32 == 0xFFFF).then_some((address & 0xFFFF_FFFF) as u32);
            let nat64 = || in_v6(address, "64:ff9b::", 96).then_some((address & 0xFFFF_FFFF) as u32);
            let sixtofour = || (address >> 112 == 0x2002).then_some(((address >> 80) & 0xFFFF_FFFF) as u32);
            if let Some(embedded) = mapped.or_else(nat64).or_else(sixtofour) {
                return v4_refusal(embedded);
            }
            if address >> 96 == 0x2001_0000 {
                return Some("teredo-address");
            }
            if address == 1 {
                return Some("loopback-address");
            }
            if in_v6(address, "fe80::", 10) {
                return Some("link-local-address");
            }
            if v6_private(address) {
                return Some("private-address");
            }
            if address == 0 || in_v6(address, "ff00::", 8) || V6_RESERVED.iter().any(|(base, prefix)| in_v6(address, base, *prefix)) {
                return Some("reserved-address");
            }
            None
        }
    }
}
