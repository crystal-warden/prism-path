// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The state record (spec-policy-distribution.md, section 15.1), `prismpath/distribution/state_record.py` in
//! Rust: the byte string an enforcement point signs with its instance key after every transition and as its
//! heartbeat (H1 to H4, H9, H10).
//!
//! `build` writes and signs one, `read` checks one against the instance public key it should be signed by
//! and refuses with `fleet:state-invalid` when it does not read or does not verify. Both sides of H1 live
//! here, so the PEP and a reader never disagree on an offset.

use super::{Refused, STATE_INVALID};
use ed25519_dalek::{Signer, SigningKey};
use prismpath_rs::causes;
use sha2::{Digest, Sha256};

pub const MAGIC: &[u8; 4] = b"PPSR";
pub const VERSION: u8 = 1;
pub const PAYLOAD_TYPE: &str = "application/vnd.prismpath.dist-state";
/// H1 `event`, by its code. Event 13, `answered`, is the operator's (OP4), which a `host` PEP never sends.
pub const EVENTS: [&str; 16] = [
    "beat", "staged", "refused", "committed", "aborted", "trust-applied", "lapsed", "rolled-back", "provisioned", "held",
    "fallback", "install-applied", "install-widened", "answered", "reconciling", "floor-unable",
];
/// H1 `status`, its low nibble.
pub const STATES: [&str; 5] = ["no-policy", "active", "locked", "reconciling", "contained"];
pub const STAGED_BIT: u8 = 0x80;
pub const DEV_BUILD_BIT: u8 = 0x40;
pub const HELD_BIT: u8 = 0x20;
/// FB2: set while the installed fallback policy decides.
pub const FALLBACK_BIT: u8 = 0x10;
pub const MAX_BODY: usize = 1024;
pub const MAX_EXTENSIONS: usize = 512;
pub const SIGNATURE_SIZE: usize = 64;
/// Bytes 0 to 143, the fixed part.
pub const HEAD_SIZE: usize = 144;
/// H10, H14: the extension type of the reconciling entry and its length.
pub const RECONCILING_TYPE: u8 = 4;
pub const RECONCILING_SIZE: usize = 58;
/// Extension type and payload length for the reconcile deadline in force and its default flag.
pub const RECONCILE_DEADLINE_TYPE: u8 = 5;
pub const RECONCILE_DEADLINE_SIZE: usize = 9;

/// H10: the extension type of the install entry and its length.
pub const INSTALL_TYPE: u8 = 3;
pub const INSTALL_SIZE: usize = 31;
/// H10: what an event of `staged`, `refused`, `answered`, `install-applied` or `install-widened` is about.
pub const SUBJECTS: [&str; 6] = ["none", "install.floor", "install.fallback", "install.ceiling", "install.trust", "operator.answer"];

/// H10: the install entry of a PEP that holds an install statement or install keys, in every record it sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallEntry {
    pub install_id: [u8; 16],
    /// The full install trust sequence; the entry carries its low 16 bits.
    pub trust_seq: u64,
    pub subject: &'static str,
    pub answers: u32,
    pub overrides: u32,
    pub unable: u32,
}

impl InstallEntry {
    /// The entry as one install extension: its type, two byte length, and 31 bytes including the unable count.
    pub fn extension(&self) -> Vec<u8> {
        let subject = SUBJECTS.iter().position(|name| *name == self.subject).expect("a PEP names only the subjects of H10");
        let mut out = vec![INSTALL_TYPE];
        out.extend_from_slice(&(INSTALL_SIZE as u16).to_le_bytes());
        out.extend_from_slice(&self.install_id);
        out.extend_from_slice(&(self.trust_seq as u16).to_le_bytes());
        out.push(subject as u8);
        out.extend_from_slice(&self.answers.to_le_bytes());
        out.extend_from_slice(&self.overrides.to_le_bytes());
        out.extend_from_slice(&self.unable.to_le_bytes());
        out
    }

    fn read(data: &[u8]) -> Result<InstallEntry, Refused> {
        if data.len() != INSTALL_SIZE || usize::from(data[18]) >= SUBJECTS.len() {
            return Err(invalid("an install entry that does not read"));
        }
        let u32_at = |at: usize| u32::from_le_bytes(data[at..at + 4].try_into().expect("four bytes"));
        Ok(InstallEntry {
            install_id: sixteen_at(data, 0),
            trust_seq: u64::from(u16::from_le_bytes([data[16], data[17]])),
            subject: SUBJECTS[usize::from(data[18])],
            answers: u32_at(19),
            overrides: u32_at(23),
            unable: u32_at(27),
        })
    }
}

/// H10: the install entry of a record that reads, None when it carries none, `fleet:state-invalid` for more than
/// one or one that does not read.
pub fn install_entry(record: &StateRecord) -> Result<Option<InstallEntry>, Refused> {
    let entries: Vec<&[u8]> =
        extensions(&record.extensions)?.into_iter().filter(|(kind, _)| *kind == INSTALL_TYPE).map(|(_, bytes)| bytes).collect();
    match entries.as_slice() {
        [] => Ok(None),
        [entry] => InstallEntry::read(entry).map(Some),
        _ => Err(invalid("more than one install entry")),
    }
}

/// H14: the reconciling entry, the one extension a reconciling PEP's record carries. `owed` is an event of H1
/// or `beat` for none, and the hashes are the 16 byte prefixes H1 carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcilingEntry {
    pub owed: &'static str,
    pub cause: Option<String>,
    pub running_policy: [u8; 16],
    pub running_release: [u8; 16],
    pub running_seq: u64,
    pub floor: [u8; 16],
}

/// H14: the events a transition can owe, by their code.
const OWED: [u8; 7] = [0, 3, 6, 7, 10, 11, 12];

impl ReconcilingEntry {
    /// The 58 bytes of H14.
    pub fn bytes(&self) -> Result<Vec<u8>, String> {
        let owed = EVENTS.iter().position(|name| *name == self.owed).map(|code| code as u8).filter(|code| OWED.contains(code));
        let owed = owed.ok_or_else(|| format!("{:?} is not an event a transition owes", self.owed))?;
        let cause = match &self.cause {
            None => 0,
            Some(cause) => causes::code(cause).ok_or_else(|| format!("{cause:?} is not a registered cause"))?,
        };
        let mut out = Vec::with_capacity(RECONCILING_SIZE);
        out.extend_from_slice(&[owed, cause]);
        out.extend_from_slice(&self.running_policy);
        out.extend_from_slice(&self.running_release);
        out.extend_from_slice(&self.running_seq.to_le_bytes());
        out.extend_from_slice(&self.floor);
        debug_assert_eq!(out.len(), RECONCILING_SIZE);
        Ok(out)
    }

    /// The entry as one extension of H10: its type, its two byte length and its bytes.
    pub fn extension(&self) -> Vec<u8> {
        let bytes = self.bytes().expect("a PEP names only events and causes that are registered");
        let mut out = vec![RECONCILING_TYPE];
        out.extend_from_slice(&(RECONCILING_SIZE as u16).to_le_bytes());
        out.extend_from_slice(&bytes);
        out
    }

    fn read(data: &[u8]) -> Result<ReconcilingEntry, Refused> {
        if data.len() != RECONCILING_SIZE || !OWED.contains(&data[0]) {
            return Err(invalid("a reconciling entry that does not read"));
        }
        let cause = match data[1] {
            0 => None,
            code => Some(causes::name(code).ok_or_else(|| invalid("an unregistered cause"))?.to_string()),
        };
        Ok(ReconcilingEntry {
            owed: EVENTS[usize::from(data[0])],
            cause,
            running_policy: sixteen_at(data, 2),
            running_release: sixteen_at(data, 18),
            running_seq: u64_at(data, 34),
            floor: sixteen_at(data, 42),
        })
    }
}

/// H10: the extensions of a record as (type, bytes), or `fleet:state-invalid` when they do not read.
pub fn extensions(area: &[u8]) -> Result<Vec<(u8, &[u8])>, Refused> {
    let mut out = Vec::new();
    let mut rest = area;
    while !rest.is_empty() {
        if rest.len() < 3 {
            return Err(invalid("an extension that does not read"));
        }
        let size = u16_at(rest, 1);
        if rest.len() < 3 + size {
            return Err(invalid("an extension that does not read"));
        }
        out.push((rest[0], &rest[3..3 + size]));
        rest = &rest[3 + size..];
    }
    Ok(out)
}

/// Reconcile deadline extension carrying seconds and whether the default 300 second deadline applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconcileDeadlineEntry {
    pub seconds: u64,
    pub defaulted: bool,
}

impl ReconcileDeadlineEntry {
    pub fn extension(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(3 + RECONCILE_DEADLINE_SIZE);
        out.push(RECONCILE_DEADLINE_TYPE);
        out.extend_from_slice(&(RECONCILE_DEADLINE_SIZE as u16).to_le_bytes());
        out.extend_from_slice(&self.seconds.to_le_bytes());
        out.push(u8::from(self.defaulted));
        out
    }

    pub fn read(data: &[u8]) -> Result<ReconcileDeadlineEntry, Refused> {
        if data.len() != RECONCILE_DEADLINE_SIZE {
            return Err(invalid("a reconcile deadline entry of wrong length"));
        }
        let seconds = u64_at(data, 0);
        let defaulted_flag = data[8];
        if seconds < 1 || defaulted_flag > 1 {
            return Err(invalid("a reconcile deadline entry whose seconds or defaulted flag does not read"));
        }
        Ok(ReconcileDeadlineEntry { seconds, defaulted: defaulted_flag == 1 })
    }
}

/// Read the optional reconcile deadline extension from a state record, refusing duplicates or malformed bytes.
pub fn reconcile_deadline_entry(record: &StateRecord) -> Result<Option<ReconcileDeadlineEntry>, Refused> {
    let entries: Vec<&[u8]> = extensions(&record.extensions)?
        .into_iter()
        .filter(|(kind, _)| *kind == RECONCILE_DEADLINE_TYPE)
        .map(|(_, bytes)| bytes)
        .collect();
    match entries.as_slice() {
        [] => Ok(None),
        [entry] => ReconcileDeadlineEntry::read(entry).map(Some),
        _ => Err(invalid("more than one reconcile deadline entry")),
    }
}

/// H14: the reconciling entry of a record that reads, None when it carries none. Status 3 with no entry or with
/// more than one, an entry under status 0 or 1, and an entry that does not read are `fleet:state-invalid`.
pub fn reconciling_entry(record: &StateRecord) -> Result<Option<ReconcilingEntry>, Refused> {
    let entries: Vec<&[u8]> =
        extensions(&record.extensions)?.into_iter().filter(|(kind, _)| *kind == RECONCILING_TYPE).map(|(_, bytes)| bytes).collect();
    match (record.state, entries.as_slice()) {
        ("reconciling", [entry]) | ("locked", [entry]) => ReconcilingEntry::read(entry).map(Some),
        ("reconciling", _) => Err(invalid("status 3 carries exactly one reconciling entry")),
        (_, []) => Ok(None),
        _ => Err(invalid("a reconciling entry under a status that has none")),
    }
}

/// The first 16 bytes of a SHA-256 given in hex, or zeros for none.
pub fn prefix(hex64: Option<&str>) -> [u8; 16] {
    let mut out = [0u8; 16];
    if let Some(text) = hex64.filter(|text| !text.is_empty()) {
        if let Ok(raw) = hex::decode(text) {
            let size = raw.len().min(16);
            out[..size].copy_from_slice(&raw[..size]);
        }
    }
    out
}

/// The first 16 bytes of the SHA-256 of a stream name.
pub fn stream_prefix(stream: &str) -> [u8; 16] {
    first16(&Sha256::digest(stream.as_bytes()))
}

/// H1: the PEP id is the first 16 bytes of the SHA-256 of the instance public key.
pub fn pep_id(instance_public: &[u8; 32]) -> [u8; 16] {
    first16(&Sha256::digest(instance_public))
}

fn first16(digest: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// One state record, as its fields. Hashes are the 16 byte prefixes H1 carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateRecord {
    pub event: &'static str,
    pub state: &'static str,
    pub cause: Option<String>,
    pub pep_id: [u8; 16],
    pub counter: u64,
    pub time: u64,
    pub stream: [u8; 16],
    pub active_policy: [u8; 16],
    pub active_release: [u8; 16],
    pub active_seq: u64,
    pub floor: u64,
    pub staged_release: [u8; 16],
    pub staged_seq: u64,
    pub trust_seq: u64,
    pub epoch: u64,
    pub staged: bool,
    pub dev_build: bool,
    pub held: bool,
    /// FB2: the installed fallback policy decides.
    pub fallback: bool,
    pub body: Vec<u8>,
    pub extensions: Vec<u8>,
}

impl StateRecord {
    /// A record of `event` in `state` with every other field zero, for a PEP to fill in.
    pub fn new(event: &'static str, state: &'static str) -> StateRecord {
        StateRecord {
            event,
            state,
            cause: None,
            pep_id: [0; 16],
            counter: 0,
            time: 0,
            stream: [0; 16],
            active_policy: [0; 16],
            active_release: [0; 16],
            active_seq: 0,
            floor: 0,
            staged_release: [0; 16],
            staged_seq: 0,
            trust_seq: 0,
            epoch: 0,
            staged: false,
            dev_build: false,
            held: false,
            fallback: false,
            body: Vec::new(),
            extensions: Vec::new(),
        }
    }

    pub fn status(&self) -> Result<u8, String> {
        let state = STATES.iter().position(|name| *name == self.state).ok_or_else(|| format!("{:?} is not a state", self.state))?;
        Ok(state as u8
            | if self.staged { STAGED_BIT } else { 0 }
            | if self.dev_build { DEV_BUILD_BIT } else { 0 }
            | if self.held { HELD_BIT } else { 0 }
            | if self.fallback { FALLBACK_BIT } else { 0 })
    }

    /// Bytes 0 to 148+m+x, the part the signature covers.
    pub fn unsigned_bytes(&self) -> Result<Vec<u8>, String> {
        if self.event == "refused" && self.cause.is_none() {
            return Err("a refused record carries the cause it was refused with".to_string());
        }
        if self.body.len() > MAX_BODY || self.extensions.len() > MAX_EXTENSIONS {
            return Err("a state record body or extension area beyond its bound".to_string());
        }
        let code = match &self.cause {
            None => 0,
            Some(cause) => causes::code(cause).ok_or_else(|| format!("{cause:?} is not a registered cause"))?,
        };
        let event = EVENTS.iter().position(|name| *name == self.event).ok_or_else(|| format!("{:?} is not an event", self.event))?;
        let mut out = Vec::with_capacity(HEAD_SIZE + 4 + self.body.len() + self.extensions.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&[VERSION, event as u8, self.status()?, code]);
        out.extend_from_slice(&self.pep_id);
        out.extend_from_slice(&self.counter.to_le_bytes());
        out.extend_from_slice(&self.time.to_le_bytes());
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.stream);
        out.extend_from_slice(&self.active_policy);
        out.extend_from_slice(&self.active_release);
        out.extend_from_slice(&self.active_seq.to_le_bytes());
        out.extend_from_slice(&self.floor.to_le_bytes());
        out.extend_from_slice(&self.staged_release);
        out.extend_from_slice(&self.staged_seq.to_le_bytes());
        out.extend_from_slice(&self.trust_seq.to_le_bytes());
        debug_assert_eq!(out.len(), HEAD_SIZE);
        out.extend_from_slice(&(self.body.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.body);
        out.extend_from_slice(&(self.extensions.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.extensions);
        Ok(out)
    }
}

/// H1: the instance key signs the DSSE pre-authentication encoding of the record's bytes with its own
/// payload type.
pub fn signed_message(unsigned: &[u8]) -> Vec<u8> {
    let mut out = format!("DSSEv1 {} {PAYLOAD_TYPE} {} ", PAYLOAD_TYPE.len(), unsigned.len()).into_bytes();
    out.extend_from_slice(unsigned);
    out
}

/// The signed record. `instance_key` is the PEP's own instance key and no other (H2).
pub fn build(record: &StateRecord, instance_key: &SigningKey) -> Result<Vec<u8>, String> {
    let mut unsigned = record.unsigned_bytes()?;
    let signature = instance_key.sign(&signed_message(&unsigned));
    unsigned.extend_from_slice(&signature.to_bytes());
    Ok(unsigned)
}

fn invalid(detail: &str) -> Refused {
    Refused::new(STATE_INVALID, detail)
}

fn u64_at(data: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(data[at..at + 8].try_into().expect("eight bytes"))
}

fn sixteen_at(data: &[u8], at: usize) -> [u8; 16] {
    data[at..at + 16].try_into().expect("sixteen bytes")
}

fn u16_at(data: &[u8], at: usize) -> usize {
    usize::from(u16::from_le_bytes([data[at], data[at + 1]]))
}

/// The record, the bytes its signature covers and the signature.
fn parse(data: &[u8]) -> Result<(StateRecord, &[u8], &[u8]), Refused> {
    if data.len() < HEAD_SIZE + 4 + SIGNATURE_SIZE {
        return Err(invalid("shorter than a state record"));
    }
    let (version, event, status, code) = (data[4], usize::from(data[5]), data[6], data[7]);
    let state_code = usize::from(status & 0x0F);
    if &data[..4] != MAGIC || version != VERSION || event >= EVENTS.len() || state_code >= STATES.len() {
        return Err(invalid("magic, version, event or state"));
    }
    if status & (HELD_BIT | FALLBACK_BIT) == HELD_BIT | FALLBACK_BIT {
        return Err(invalid("a status bit this version does not define"));
    }
    let cause = match code {
        0 => None,
        code => Some(causes::name(code).ok_or_else(|| invalid("an unregistered cause"))?.to_string()),
    };
    let m = u16_at(data, HEAD_SIZE);
    if m > MAX_BODY || data.len() < HEAD_SIZE + 2 + m + 2 + SIGNATURE_SIZE {
        return Err(invalid("a body length"));
    }
    let x = u16_at(data, HEAD_SIZE + 2 + m);
    let end = HEAD_SIZE + 4 + m + x;
    if x > MAX_EXTENSIONS || data.len() != end + SIGNATURE_SIZE {
        return Err(invalid("an extension length or a record length"));
    }
    let record = StateRecord {
        event: EVENTS[event],
        state: STATES[state_code],
        cause,
        pep_id: sixteen_at(data, 8),
        counter: u64_at(data, 24),
        time: u64_at(data, 32),
        epoch: u64_at(data, 40),
        stream: sixteen_at(data, 48),
        active_policy: sixteen_at(data, 64),
        active_release: sixteen_at(data, 80),
        active_seq: u64_at(data, 96),
        floor: u64_at(data, 104),
        staged_release: sixteen_at(data, 112),
        staged_seq: u64_at(data, 128),
        trust_seq: u64_at(data, 136),
        staged: status & STAGED_BIT != 0,
        dev_build: status & DEV_BUILD_BIT != 0,
        held: status & HELD_BIT != 0,
        fallback: status & FALLBACK_BIT != 0,
        body: data[HEAD_SIZE + 2..HEAD_SIZE + 2 + m].to_vec(),
        extensions: data[HEAD_SIZE + 4 + m..end].to_vec(),
    };
    reconciling_entry(&record)?;
    install_entry(&record)?;
    reconcile_deadline_entry(&record)?;
    Ok((record, &data[..end], &data[end..]))
}

/// The PEP id a record names, read before its signature is checked, so a reader can find the enrolled key
/// to check it with (H6 step 1). `fleet:state-invalid` when it does not read.
pub fn named_pep(data: &[u8]) -> Result<[u8; 16], Refused> {
    parse(data).map(|(record, _, _)| record.pep_id)
}

/// H1, H2, H6 step 1: the record in `data`, signed by the instance key whose 32 raw public bytes are
/// `instance_public` and naming that key's PEP id. Anything else is `fleet:state-invalid`.
pub fn read(data: &[u8], instance_public: &[u8; 32]) -> Result<StateRecord, Refused> {
    let (record, unsigned, signature) = parse(data)?;
    if record.pep_id != pep_id(instance_public) {
        return Err(invalid("the record names another PEP"));
    }
    if !crate::verify_ed25519(instance_public, &signed_message(unsigned), signature) {
        return Err(invalid("the signature does not verify under the instance key"));
    }
    Ok(record)
}
