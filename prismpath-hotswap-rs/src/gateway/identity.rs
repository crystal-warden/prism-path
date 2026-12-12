// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! A workload's SPIFFE ID as one more field of the gateway's reading (`prismpath/gateway/identity.py`,
//! spec-policy-distribution.md section 13.1, ID1 to ID8).
//!
//! Two artifact kinds carry what the gateway needs, `identity.bundle` (each trust domain's X.509 CA certificates) and
//! `identity.map` (SPIFFE ID patterns to classes, read in order, the first match winning). The gateway does not
//! terminate TLS. The front proxy that does passes the client's certificate chain in one header the owner names, as
//! the percent encoded PEM of the leaf followed by its intermediates, and the header is read only from a peer address
//! the owner lists as the front proxy.
//!
//! The reading's `workload` is `none` without the header, `invalid` for a header from a peer that is not the front
//! proxy, more than one header, a value that does not read or a chain that fails ID5, `other` for a valid SPIFFE ID no
//! entry matches, and else the class of the first entry that matches.
//!
//! ID5 is a bounded check. The leaf is a v3 certificate with exactly one URI SAN, a SPIFFE ID with a path, basic
//! constraints with `cA` false and a key usage with digitalSignature and without keyCertSign or cRLSign. Its chain is
//! built to a CA of the leaf's own trust domain alone, through `x509.rs`.

use super::x509::{Certificate, KeyUsage};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

pub const FIELD: &str = "workload";
pub const BUNDLE_FORMAT: &str = "prismpath.dist-identity-bundle/1";
pub const MAP_FORMAT: &str = "prismpath.dist-identity-map/1";
/// Classes the reading gives itself, never a map's.
pub const RESERVED: [&str; 4] = ["invalid", "none", "other", "unknown"];
const SCHEME: &str = "spiffe://";
const MAX_ID: usize = 2048;
const BUNDLE_DOMAINS: usize = 16;
const BUNDLE_CAS: usize = 16;
const CA_MAX: usize = 8192;
const MAP_ENTRIES: usize = 1000;
const MAX_HEADER: usize = 16384;
/// ID5: the certificates of a chain, leaf included.
pub const MAX_CHAIN: usize = 4;

/// The headers the gateway reads or passes on for another purpose, which no certificate header may be.
const HELD_HEADERS: [&str; 9] = ["accept", "accept-language", "content-type", "user-agent", "x-prismpath-grant", "content-length", "transfer-encoding", "host", "connection"];

/// A bundle, a map or a setting that does not read. The text says why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityError(pub String);

impl std::fmt::Display for IdentityError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for IdentityError {}

fn error<T>(text: impl Into<String>) -> Result<T, IdentityError> {
    Err(IdentityError(text.into()))
}

// ------------------------------------------------------------------ SPIFFE IDs (SPIFFE-ID section 2)

fn is_domain(text: &str) -> bool {
    (1..=255).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte))
}

fn is_segment(text: &str) -> bool {
    !text.is_empty() && text != "." && text != ".." && text.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

/// `(trust domain, path segments)` of a SPIFFE ID, or None when `text` is not one. A trust domain alone has no segments.
pub fn parse_id(text: &str) -> Option<(String, Vec<String>)> {
    let rest = text.strip_prefix(SCHEME).filter(|_| text.len() <= MAX_ID)?;
    let (domain, path) = match rest.split_once('/') {
        Some((domain, path)) => (domain, Some(path)),
        None => (rest, None),
    };
    if !is_domain(domain) {
        return None;
    }
    let Some(path) = path else { return Some((domain.to_string(), Vec::new())) };
    let segments: Vec<&str> = path.split('/').collect();
    segments.iter().all(|segment| is_segment(segment)).then(|| (domain.to_string(), segments.into_iter().map(str::to_string).collect()))
}

fn domain_id(domain: &str) -> String {
    format!("{SCHEME}{domain}")
}

// ------------------------------------------------------------------ certificates

fn is_authority(certificate: &Certificate) -> Result<bool, String> {
    let constraints = certificate.basic_constraints()?;
    let usage = certificate.key_usage()?;
    Ok(certificate.version_three && constraints.is_some_and(|(authority, _)| authority) && usage.is_some_and(|usage| usage.key_cert_sign))
}

/// A CA certificate of `domain`'s bundle: DER that is its own canonical encoding, an X.509 v3 CA with keyCertSign, and,
/// when it carries URI SANs, the one URI SAN `spiffe://<domain>` (X509-SVID 4.1).
pub fn read_ca(der: &[u8], domain: &str) -> Result<Certificate, IdentityError> {
    let certificate = Certificate::parse(der).map_err(|why| IdentityError(format!("a CA certificate of {domain} does not read ({why})")))?;
    let uris = certificate.uris().map_err(|why| IdentityError(format!("a CA certificate of {domain} does not read ({why})")))?;
    if !is_authority(&certificate).map_err(|why| IdentityError(format!("a CA certificate of {domain} does not read ({why})")))? {
        return error(format!("a certificate of {domain}'s bundle is not a CA with keyCertSign"));
    }
    if let Some(uris) = uris.filter(|uris| !uris.is_empty()) {
        if uris != [domain_id(domain)] {
            return error(format!("a CA certificate of {domain} names a URI SAN other than {}", domain_id(domain)));
        }
    }
    Ok(certificate)
}

/// A CA certificate as the bundle writes it, standard base64 with padding, canonical.
fn base64_der(text: &Value) -> Result<Vec<u8>, IdentityError> {
    let shape = "a CA certificate is the standard base64 of its DER, with padding";
    let Some(text) = text.as_str() else { return error(shape) };
    let alphabet = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/';
    let digits = text.trim_end_matches('=');
    if digits.is_empty() || !digits.bytes().all(alphabet) || text.len() % 4 != 0 {
        return error(shape);
    }
    match super::base64::decode_standard(text) {
        Some(raw) if (1..=CA_MAX).contains(&raw.len()) => Ok(raw),
        _ => error(format!("a CA certificate is the canonical base64 of at most {CA_MAX} bytes of DER")),
    }
}

/// ID1: the `domains` of a bundle document, each trust domain to its sorted base64 CA certificates, every one read by
/// `read_ca`.
pub fn bundle_doc(doc: &Value) -> Result<BTreeMap<String, Vec<String>>, IdentityError> {
    let shape = format!("an identity bundle is {{\"domains\", \"encoding\": \"canon/2\", \"format\": \"{BUNDLE_FORMAT}\"}}");
    let valid = doc.as_object().is_some_and(|object| {
        object.len() == 3 && object.get("format") == Some(&Value::from(BUNDLE_FORMAT)) && object.get("encoding") == Some(&Value::from("canon/2")) && object.contains_key("domains")
    });
    if !valid {
        return error(shape);
    }
    let Some(domains) = doc["domains"].as_object().filter(|domains| (1..=BUNDLE_DOMAINS).contains(&domains.len())) else {
        return error(format!("an identity bundle names 1 to {BUNDLE_DOMAINS} trust domains"));
    };
    let mut out = BTreeMap::new();
    for (domain, authorities) in domains {
        if !is_domain(domain) {
            return error(format!("{domain:?} is not a trust domain name"));
        }
        let texts: Option<Vec<&str>> = authorities.as_array().and_then(|list| list.iter().map(Value::as_str).collect());
        let sorted_unique = texts.as_ref().is_some_and(|texts| texts.windows(2).all(|pair| pair[0] < pair[1]));
        let Some(texts) = texts.filter(|texts| (1..=BUNDLE_CAS).contains(&texts.len()) && sorted_unique) else {
            return error(format!("{domain}'s CA certificates are 1 to {BUNDLE_CAS}, sorted, without repeats"));
        };
        for text in &texts {
            read_ca(&base64_der(&Value::from(*text))?, domain)?;
        }
        out.insert(domain.clone(), texts.into_iter().map(str::to_string).collect());
    }
    Ok(out)
}

// ------------------------------------------------------------------ the map (ID2)

/// One entry of an identity map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub domain: String,
    pub segments: Vec<String>,
    pub prefix: bool,
    pub name: String,
}

impl Entry {
    fn matches(&self, domain: &str, segments: &[String]) -> bool {
        if domain != self.domain {
            return false;
        }
        if self.prefix {
            return segments.len() >= self.segments.len() && segments[..self.segments.len()] == self.segments[..];
        }
        segments == self.segments.as_slice()
    }

    /// Whether some SPIFFE ID is matched by both entries.
    pub fn overlaps(&self, other: &Entry) -> bool {
        if self.domain != other.domain {
            return false;
        }
        let (short, long) = if self.segments.len() <= other.segments.len() { (self, other) } else { (other, self) };
        if long.segments[..short.segments.len()] != short.segments[..] {
            return false;
        }
        short.prefix || short.segments.len() == long.segments.len()
    }

    /// The match as the map writes it.
    pub fn match_text(&self) -> String {
        let path = self.segments.join("/");
        format!("{}{}{}", domain_id(&self.domain), if path.is_empty() { String::new() } else { format!("/{path}") }, if self.prefix { "/*" } else { "" })
    }
}

/// ID2: the entries of a map document, in order.
pub fn map_doc(doc: &Value) -> Result<Vec<Entry>, IdentityError> {
    let shape = format!("an identity map is {{\"encoding\": \"canon/2\", \"entries\", \"format\": \"{MAP_FORMAT}\"}}");
    let valid = doc.as_object().is_some_and(|object| {
        object.len() == 3 && object.get("format") == Some(&Value::from(MAP_FORMAT)) && object.get("encoding") == Some(&Value::from("canon/2")) && object.contains_key("entries")
    });
    if !valid {
        return error(shape);
    }
    let Some(rows) = doc["entries"].as_array().filter(|rows| (1..=MAP_ENTRIES).contains(&rows.len())) else {
        return error(format!("an identity map has 1 to {MAP_ENTRIES} entries"));
    };
    let mut entries = Vec::new();
    for row in rows {
        let Some(object) = row.as_object().filter(|object| object.len() == 2 && object.contains_key("class") && object.contains_key("match")) else {
            return error(format!("an entry is {{\"class\": NAME, \"match\": SPIFFE ID}}, not {row}"));
        };
        let name = object["class"].as_str().filter(|name| crate::pyval::is_class_name(name) && !RESERVED.contains(name));
        let Some(name) = name else {
            return error(format!("class {} must be lower case letters, digits and `_`, and not one of {RESERVED:?}", object["class"]));
        };
        let matched = object["match"].as_str();
        let prefix = matched.is_some_and(|text| text.ends_with("/*"));
        let base = matched.map(|text| if prefix { &text[..text.len() - 2] } else { text });
        let parsed = base.and_then(parse_id).filter(|(_, segments)| prefix || !segments.is_empty());
        let Some((domain, segments)) = parsed else {
            return error(format!("{} is not a SPIFFE ID with a path, or one or a trust domain followed by `/*`", object["match"]));
        };
        entries.push(Entry { domain, segments, prefix, name: name.to_string() });
    }
    let distinct: BTreeSet<String> = entries.iter().map(Entry::match_text).collect();
    if distinct.len() != entries.len() {
        return error("an identity map lists a match twice");
    }
    Ok(entries)
}

/// The class of a SPIFFE ID under a map: the first entry that matches, `other` when none does, `invalid` for a
/// string that is not a SPIFFE ID.
pub fn classify(entries: &[Entry], spiffe_id: &str) -> String {
    let Some((domain, segments)) = parse_id(spiffe_id) else { return "invalid".into() };
    entries.iter().find(|entry| entry.matches(&domain, &segments)).map_or("other", |entry| entry.name.as_str()).to_string()
}

/// Every value the reading's `workload` can take under this map.
pub fn classes(entries: &[Entry]) -> Vec<String> {
    let names: BTreeSet<String> = entries.iter().map(|entry| entry.name.clone()).chain(["invalid", "none", "other"].map(str::to_string)).collect();
    names.into_iter().collect()
}

// ------------------------------------------------------------------ the chain (ID4, ID5)

/// The text of a percent encoded value. `Ok(None)` for an escape that is not two hex digits, and an error for bytes that
/// are not UTF-8, which Python's strict `unquote` raises and the gateway reads as a request that cannot be read.
fn percent_decode(text: &str) -> Result<Option<String>, IdentityError> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%' {
            let Some(pair) = text.get(at + 1..at + 3).filter(|pair| pair.bytes().all(|byte| byte.is_ascii_hexdigit())) else { return Ok(None) };
            out.push(u8::from_str_radix(pair, 16).map_err(|_| IdentityError("an escape".into()))?);
            at += 3;
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    String::from_utf8(out).map(Some).map_err(|_| IdentityError("a header value that is not UTF-8 once decoded".into()))
}

/// The `-----BEGIN CERTIFICATE-----` blocks of `text` and what lies between and after them.
fn pem_blocks(text: &str) -> (Vec<&str>, String) {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let (mut blocks, mut rest, mut outside) = (Vec::new(), text, String::new());
    while let Some(start) = rest.find(BEGIN) {
        let after = &rest[start + BEGIN.len()..];
        // the body is the characters a block may hold, ended by the first END line (Python's non greedy `+?`)
        let Some(end) = after.find(END) else { break };
        let body = &after[..end];
        if body.is_empty() || !body.chars().all(|character| character.is_ascii_alphanumeric() || "+/=".contains(character) || prismpath_rs::reading::pystr::is_space(character)) {
            break;
        }
        outside.push_str(&rest[..start]);
        blocks.push(body);
        rest = &after[end + END.len()..];
    }
    outside.push_str(rest);
    (blocks, outside)
}

/// The certificates of a header value: the percent encoded PEM of the leaf and then its intermediates, one to
/// MAX_CHAIN of them and nothing else. None when it does not read.
pub fn chain_of(value: &str) -> Result<Option<Vec<Certificate>>, IdentityError> {
    if value.len() > MAX_HEADER || !value.is_ascii() {
        return Ok(None);
    }
    let Some(text) = percent_decode(value)? else { return Ok(None) };
    let (blocks, outside) = pem_blocks(&text);
    if !(1..=MAX_CHAIN).contains(&blocks.len()) || !outside.trim_matches(prismpath_rs::reading::pystr::is_space).is_empty() {
        return Ok(None);
    }
    Ok(blocks
        .iter()
        .map(|block| {
            let body: String = block.chars().filter(|character| !prismpath_rs::reading::pystr::is_space(*character)).collect();
            let der = super::base64::decode_standard(&body)?;
            Certificate::parse(&der).ok()
        })
        .collect())
}

/// X509-SVID sections 2 and 4.3 of a leaf: `(trust domain, segments)` or None.
fn leaf_id(certificate: &Certificate) -> Option<(String, Vec<String>)> {
    if !certificate.version_three {
        return None;
    }
    let uris = certificate.uris().ok()??;
    let [only] = uris.as_slice() else { return None };
    let parsed = parse_id(only).filter(|(_, segments)| !segments.is_empty())?;
    let constraints = certificate.basic_constraints().ok()?;
    let usage: Option<KeyUsage> = certificate.key_usage().ok()?;
    if constraints.is_none_or(|(authority, _)| authority) {
        return None;
    }
    if usage.is_none_or(|usage| !usage.digital_signature || usage.key_cert_sign || usage.crl_sign) {
        return None;
    }
    Some(parsed)
}

/// Whether `candidate` can vouch for `below`, a certificate under it with `depth` intermediates between them: it is
/// valid at `now`, is a CA with keyCertSign, allows that many intermediates, and its key signed `below`.
fn vouches(candidate: &Certificate, below: &Certificate, depth: usize, now: i64) -> bool {
    if candidate.subject != below.issuer || candidate.not_before > now || now > candidate.not_after {
        return false;
    }
    let constraints = candidate.basic_constraints().ok().flatten();
    let allows = constraints.is_some_and(|(authority, length)| authority && length.is_none_or(|limit| limit >= depth as u64));
    allows && is_authority(candidate).unwrap_or(false) && below.signed_by(candidate)
}

/// Whether a chain from `current` reaches a trust anchor of `anchors`, through the `intermediates` not yet `used`.
fn reaches(current: &Certificate, intermediates: &[Certificate], used: &mut Vec<usize>, anchors: &[Certificate], now: i64) -> bool {
    let depth = used.len();
    if anchors.iter().any(|anchor| vouches(anchor, current, depth, now)) {
        return true;
    }
    if depth + 2 > MAX_CHAIN {
        return false; // the leaf, these intermediates and the anchor are at most MAX_CHAIN certificates
    }
    for (index, candidate) in intermediates.iter().enumerate() {
        if used.contains(&index) || !vouches(candidate, current, depth, now) {
            continue;
        }
        used.push(index);
        let found = reaches(candidate, intermediates, used, anchors, now);
        used.pop();
        if found {
            return true;
        }
    }
    false
}

/// ID5: the SPIFFE ID of the leaf `certificates[0]` when it holds X509-SVID sections 2 and 4.3 and its chain, with
/// `certificates[1..]` as intermediates, ends at a CA of the leaf's own trust domain in `bundle` at time `now`.
pub fn validate(certificates: &[Certificate], bundle: &BTreeMap<String, Vec<Certificate>>, now: i64) -> Option<String> {
    let leaf = certificates.first()?;
    let (domain, segments) = leaf_id(leaf)?;
    let anchors = bundle.get(&domain)?;
    let intermediates = &certificates[1..];
    if !intermediates.iter().all(|certificate| is_authority(certificate).unwrap_or(false)) {
        return None;
    }
    if leaf.not_before > now || now > leaf.not_after {
        return None;
    }
    reaches(leaf, intermediates, &mut Vec::new(), anchors, now).then(|| format!("{}/{}", domain_id(&domain), segments.join("/")))
}

// ------------------------------------------------------------------ the reader the gateway holds

/// The lower case name of the header the front proxy passes the chain in, or the error.
pub fn header_name(name: &str) -> Result<String, IdentityError> {
    let token = (1..=64).contains(&name.len()) && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+.^_`|~-".contains(&byte));
    if !token {
        return error(format!("{name:?} is not a header name"));
    }
    let lower = name.to_ascii_lowercase();
    if HELD_HEADERS.contains(&lower.as_str()) {
        return error(format!("{name} is a header the gateway reads or passes on for another purpose"));
    }
    Ok(lower)
}

/// An IP address as Python's `str(ipaddress.ip_address(value))` spells it.
pub fn normalized_address(text: &str) -> Option<String> {
    match text.parse::<IpAddr>().ok()? {
        IpAddr::V4(address) => Some(address.to_string()),
        IpAddr::V6(address) => {
            // Python spells an IPv4 mapped address in hex groups, and compresses the longest run of two zero groups or more
            let groups = address.segments();
            let (mut best, mut length) = (None, 0);
            let mut start = 0;
            while start < 8 {
                let run = groups[start..].iter().take_while(|group| **group == 0).count();
                if run > length.max(1) {
                    (best, length) = (Some(start), run);
                }
                start += run.max(1);
            }
            let hex = |slice: &[u16]| slice.iter().map(|group| format!("{group:x}")).collect::<Vec<_>>().join(":");
            Some(match best {
                Some(at) => format!("{}::{}", hex(&groups[..at]), hex(&groups[at + length..])),
                None => hex(&groups),
            })
        }
    }
}

/// Where the chain comes from: the header the front proxy writes and the peer addresses it connects from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    pub header: String,
    pub front: BTreeSet<String>,
}

impl Setting {
    /// None when neither is given. A front proxy without a header, or a header without a front proxy, is an error.
    pub fn of(header: Option<&str>, front: &[&str]) -> Result<Option<Setting>, IdentityError> {
        let Some(header) = header else {
            return if front.is_empty() { Ok(None) } else { error("a front proxy is named without the header it passes the client certificate in") };
        };
        let mut addresses = BTreeSet::new();
        for value in front {
            addresses.insert(normalized_address(value).ok_or_else(|| IdentityError(format!("{value:?} is not an IP address")))?);
        }
        if addresses.is_empty() {
            return error("name the front proxy's address, from which alone the certificate header is read");
        }
        Ok(Some(Setting { header: header_name(header)?, front: addresses }))
    }
}

/// The workload reader of one gateway: the bundle's CAs per trust domain, the map's entries, where the chain is read
/// from and the gateway's clock.
pub struct Identity {
    bundle: BTreeMap<String, Vec<Certificate>>,
    entries: Vec<Entry>,
    setting: Setting,
    clock: Box<dyn Fn() -> f64 + Send + Sync>,
    pub map_sha256: String,
    pub bundle_sha256: String,
}

impl Identity {
    /// An error when a body does not read or the map names a trust domain the bundle does not hold.
    pub fn from_bodies(bundle: &[u8], mapping: &[u8], setting: Setting, clock: Box<dyn Fn() -> f64 + Send + Sync>) -> Result<Identity, IdentityError> {
        let domains = super::kind::read_identity_bundle(bundle).map_err(|refused| IdentityError(refused.detail))?;
        let entries = super::kind::read_identity_map(mapping).map_err(|refused| IdentityError(refused.detail))?;
        let missing: BTreeSet<&str> = entries.iter().map(|entry| entry.domain.as_str()).filter(|domain| !domains.contains_key(*domain)).collect();
        if !missing.is_empty() {
            return error(format!("the identity map names trust domains the bundle does not hold: {}", missing.into_iter().collect::<Vec<_>>().join(", ")));
        }
        let mut cas = BTreeMap::new();
        for (domain, texts) in &domains {
            let held: Option<Vec<Certificate>> = texts.iter().map(|text| super::base64::decode_standard(text).and_then(|der| Certificate::parse(&der).ok())).collect();
            cas.insert(domain.clone(), held.ok_or_else(|| IdentityError("a committed CA does not read".into()))?);
        }
        Ok(Identity { bundle: cas, entries, setting, clock, map_sha256: crate::sha256_hex(mapping), bundle_sha256: crate::sha256_hex(bundle) })
    }

    /// The `workload` of a request with `values` under the certificate header, from `peer`.
    pub fn read(&self, values: &[&str], peer: Option<&str>) -> Result<String, IdentityError> {
        if values.is_empty() {
            return Ok("none".into());
        }
        let from_front = peer.and_then(normalized_address).is_some_and(|address| self.setting.front.contains(&address));
        if !from_front || values.len() != 1 {
            return Ok("invalid".into());
        }
        let Some(certificates) = chain_of(values[0].trim_matches(prismpath_rs::reading::pystr::is_space))? else { return Ok("invalid".into()) };
        Ok(match validate(&certificates, &self.bundle, (self.clock)() as i64) {
            Some(spiffe_id) => classify(&self.entries, &spiffe_id),
            None => "invalid".into(),
        })
    }

    /// The header the chain is read from.
    pub fn header(&self) -> &str {
        &self.setting.header
    }
}
