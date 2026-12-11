// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The install part of a Python PEP's `dist/`, read by a process that is not that PEP (`prismpath/distribution/
//! install.py`, `Installed.load`, `read_marks`, `read_witness`, with `install_record.py` for the record).
//!
//! The install part holds the action floor, the fallback policy and the ceiling the PEP was given by its install keys
//! (section 21 of the distribution spec). It is a record of the sets held, kept in two copies, and a witness the
//! PEP's instance key signs, which names the record that counts. A reader takes the first copy of the record the
//! witness names and reads each held statement from the first copy of its blobs that is the one the record names.
//! A set none of whose copies reads is lost and left out, and a home that lost its witness lost the whole record, so a
//! floor it held allows nothing (IS3, IS10, SI3).
//!
//! The Rust PEP (`dist/install.rs`) keeps the same part in a form of its own, with a `legacy` mark where the Python
//! form lists `streams`, and no set id in a held set, so its reader cannot read these files and this one reads
//! only these. Nothing is written here.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use prismpath_rs::canon2;
use serde_json::{Map, Value};

use crate::dist::envelope::{self as env, Envelope};
use crate::dist::install::{install_meta, Rate};
use crate::dist::Hex64;

const RECORD_FORMAT: &str = "prismpath.dist-install/1";
const MARKS_FORMAT: &str = "prismpath.dist-marks/1";
const WITNESS_FORMAT: &str = "prismpath.dist-witness/1";
const WITNESS_PAYLOAD: &str = "application/vnd.prismpath.dist-witness";
const FLOOR: &str = "install.floor";
const FALLBACK: &str = "install.fallback";
const CEILING: &str = "install.ceiling";
const TRUST: &str = "install.trust";
/// The kinds of install set, in the order of the install id (H10).
pub const SET_KINDS: [&str; 3] = [FLOOR, FALLBACK, CEILING];
const MAX_RETIRED: usize = 8;
const MAX_SEQ: i64 = canon2::EXACT_LIMIT;
const NONE: &str = "none";

fn is_hex64(value: &Value) -> bool {
    value.as_str().is_some_and(crate::dist::is_hex64)
}

fn is_int(value: Option<&Value>, low: i64, high: i64) -> bool {
    value.is_some_and(|value| !value.is_boolean() && value.as_i64().is_some_and(|number| (low..=high).contains(&number)))
}

fn object_of(raw: &[u8]) -> Option<Map<String, Value>> {
    match canon2::read(raw).ok()?.to_json() {
        Value::Object(members) => Some(members),
        _ => None,
    }
}

/// One install set as the PEP holds it: its `seq`, set id and what its statements share, and per `as` the (envelope id,
/// sealed blob, body blob) of its statement, with the envelope and body read back from the blobs.
#[derive(Debug, Clone)]
pub struct HeldSet {
    pub seq: i64,
    pub policy_sha256: String,
    pub release: String,
    pub replaces: String,
    pub widens: bool,
    pub statements: BTreeMap<String, (String, String, String)>,
    pub envelopes: BTreeMap<String, Envelope>,
    pub bodies: BTreeMap<String, Vec<u8>>,
}

impl HeldSet {
    /// IS1: the empty set, which withdraws its install kind.
    pub fn empty(&self) -> bool {
        self.statements.len() == 1 && self.statements.contains_key(NONE)
    }

    fn first_meta(&self) -> Option<&crate::dist::install::InstallMeta> {
        self.envelopes.values().next().and_then(install_meta)
    }

    /// AF8: the signed rate of an action floor, shared by every statement (V10).
    pub fn rate(&self) -> Option<Rate> {
        self.first_meta().and_then(|meta| meta.rate)
    }

    /// The signed purpose word of one floor rule, `safe` or `recover`, if the statement names one.
    pub fn purpose(&self, rule: &str) -> Option<&str> {
        self.first_meta().and_then(|meta| meta.purpose.as_ref()).and_then(|map| map.get(rule)).map(String::as_str)
    }

    /// The body of the artifact `name` the set holds.
    pub fn body(&self, name: &str) -> Option<&Vec<u8>> {
        self.bodies.get(name)
    }

    fn from_document(doc: &Value) -> Option<HeldSet> {
        let members = doc.as_object()?;
        let mut statements = BTreeMap::new();
        for (name, one) in members.get("statements")?.as_object()? {
            let held = one.as_object().filter(|held| held.len() == 3)?;
            let text = |key: &str| held.get(key).filter(|value| is_hex64(value)).and_then(Value::as_str).map(str::to_string);
            statements.insert(name.clone(), (text("envelope_id")?, text("sealed")?, text("body")?));
        }
        let (seq, set_id, widens) = (members.get("seq"), members.get("set_id")?, members.get("widens")?);
        if !(is_int(seq, 1, MAX_SEQ) && is_hex64(set_id) && !statements.is_empty() && widens.is_boolean()) {
            return None;
        }
        let word = |key: &str| members.get(key).and_then(Value::as_str).map(str::to_string);
        Some(HeldSet {
            seq: seq?.as_i64()?,
            policy_sha256: word("policy_sha256")?,
            release: word("release")?,
            replaces: word("replaces")?,
            widens: widens.as_bool()?,
            statements,
            envelopes: BTreeMap::new(),
            bodies: BTreeMap::new(),
        })
    }
}

/// What a PEP holds of its install part: the sequence of each kind, the set held of each, and the domain the anchor named.
#[derive(Debug, Clone)]
pub struct Record {
    pub seqs: BTreeMap<String, i64>,
    pub sets: BTreeMap<String, Option<HeldSet>>,
    pub domain: String,
}

impl Record {
    /// `Record.from_bytes`: the record in `raw`, or None when it is not one.
    fn from_bytes(raw: &[u8]) -> Option<Record> {
        let doc = object_of(raw)?;
        let base: BTreeSet<&str> = ["encoding", "format", "answers", "domain", "keys", "operators", "overrides", "retired", "seqs", "sets", "threshold", "trust_id", "trust_seq"].into_iter().collect();
        let names: BTreeSet<&str> = doc.keys().map(String::as_str).collect();
        let with_unable: BTreeSet<&str> = base.iter().copied().chain(["unable"]).collect();
        let hexes = |value: Option<&Value>| value.and_then(Value::as_array).is_some_and(|items| items.iter().all(is_hex64));
        let keys = doc.get("keys").and_then(Value::as_array).map_or(0, Vec::len);
        let kinds: BTreeSet<&str> = SET_KINDS.into_iter().collect();
        let seqs = doc.get("seqs").and_then(Value::as_object)?;
        let sets = doc.get("sets").and_then(Value::as_object)?;
        let shaped = (names == base || names == with_unable)
            && doc.get("format").and_then(Value::as_str) == Some(RECORD_FORMAT)
            && hexes(doc.get("keys"))
            && hexes(doc.get("operators"))
            && hexes(doc.get("retired"))
            && (1..=crate::dist::install::INSTALL_KEYS).contains(&keys)
            && doc.get("operators").and_then(Value::as_array).map_or(0, Vec::len) <= crate::dist::install::OPERATOR_KEYS
            && doc.get("retired").and_then(Value::as_array).map_or(0, Vec::len) <= MAX_RETIRED
            && is_int(doc.get("threshold"), 1, keys as i64)
            && is_int(doc.get("trust_seq"), 0, MAX_SEQ)
            && doc.get("trust_id").is_some_and(|value| value == "" || is_hex64(value))
            && doc.get("domain").is_some_and(|value| value == "" || is_hex64(value))
            && seqs.keys().map(String::as_str).collect::<BTreeSet<_>>() == kinds
            && seqs.values().all(|seq| is_int(Some(seq), 0, MAX_SEQ))
            && sets.keys().map(String::as_str).collect::<BTreeSet<_>>() == kinds
            && ["answers", "overrides"].iter().all(|name| is_int(doc.get(*name), 0, (1i64 << 32) - 1))
            && doc.get("unable").is_none_or(|unable| is_int(Some(unable), 0, (1i64 << 32) - 1));
        if !shaped {
            return None;
        }
        let mut held = BTreeMap::new();
        for kind in SET_KINDS {
            let one = &sets[kind];
            held.insert(kind.to_string(), if one.is_null() { None } else { Some(HeldSet::from_document(one)?) });
        }
        Some(Record {
            seqs: SET_KINDS.iter().map(|kind| (kind.to_string(), seqs[*kind].as_i64().unwrap_or(0))).collect(),
            sets: held,
            domain: doc.get("domain").and_then(Value::as_str).unwrap_or("").to_string(),
        })
    }
}

/// SI2, SI3: the witness of the install state, signed by the instance key, the parts a reader uses.
#[derive(Debug, Clone)]
struct Witness {
    gen: i64,
    ceiling: bool,
    install: bool,
    record: String,
    prior: String,
}

impl Witness {
    /// The witness in `raw` when it reads, names `node` (any node for None) and its signature verifies under the key it
    /// names, else None (`Witness.read`).
    fn read(raw: &[u8], node: Option<&[u8; 32]>) -> Option<Witness> {
        let mut doc = object_of(raw)?;
        let members: BTreeSet<&str> = ["encoding", "format", "floors", "gen", "marks", "node", "owed", "prior", "record", "sig"].into_iter().collect();
        if doc.keys().map(String::as_str).collect::<BTreeSet<_>>() != members || doc["format"] != WITNESS_FORMAT {
            return None;
        }
        let floors = doc["floors"].as_object()?;
        let floor_kinds: BTreeSet<&str> = [FLOOR, FALLBACK, CEILING, TRUST].into_iter().collect();
        let marks = doc["marks"].as_object()?;
        let owed = doc["owed"].as_object()?;
        let sig = doc["sig"].as_str()?;
        let shaped = is_hex64(&doc["node"])
            && sig.len() == 128
            && sig.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            && is_int(doc.get("gen"), 0, i64::MAX)
            && floors.keys().map(String::as_str).collect::<BTreeSet<_>>() == floor_kinds
            && floors.values().all(|seq| is_int(Some(seq), 0, MAX_SEQ))
            && marks.keys().map(String::as_str).collect::<BTreeSet<_>>() == ["ceiling", "install", "streams"].into_iter().collect()
            && marks["ceiling"].is_boolean()
            && marks["install"].is_boolean()
            && marks["streams"].as_array().is_some_and(|streams| streams.iter().all(Value::is_string))
            && ["record", "prior"].iter().all(|name| doc[*name] == "" || is_hex64(&doc[*name]))
            && owed.keys().all(|name| SET_KINDS.contains(&name.as_str()))
            && owed.values().all(|event| event == "install-applied" || event == "install-widened");
        if !shaped {
            return None;
        }
        let public = Hex64::try_from(doc["node"].as_str()?).ok()?.raw();
        if node.is_some_and(|expected| public != *expected) {
            return None;
        }
        let signature = hex::decode(sig).ok()?;
        let (gen, ceiling, install) = (doc["gen"].as_i64()?, marks["ceiling"].as_bool()?, marks["install"].as_bool()?);
        let (record, prior) = (doc["record"].as_str()?.to_string(), doc["prior"].as_str()?.to_string());
        doc.remove("sig");
        let signed = crate::intoto_verify::pae(WITNESS_PAYLOAD, &canon2::write_json(&Value::Object(doc.clone())).ok()?);
        if !crate::verify_ed25519(&public, &signed, &signature) {
            return None;
        }
        Some(Witness { gen, ceiling, install, record, prior })
    }
}

/// SI3: the copy of the witness at `paths` that counts with the highest `gen`, and whether any copy is there at all.
fn read_witness(paths: &[String], node: Option<&[u8; 32]>) -> (Option<Witness>, bool) {
    let (mut best, mut there): (Option<Witness>, bool) = (None, false);
    for path in paths {
        match std::fs::read(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => there = true,
            Ok(raw) => {
                there = true;
                if let Some(one) = Witness::read(&raw, node) {
                    if best.as_ref().is_none_or(|held| one.gen > held.gen) {
                        best = Some(one);
                    }
                }
            }
        }
    }
    (best, there)
}

/// The marks of the anchor part under `dist` (`read_marks`): the ceiling mark and the install mark. A file that does not
/// read is taken as every mark set, so a lost file never reopens anything (IS9, IS10, L2). The witness's marks count
/// beside the file's, unchecked, and a provisioned PEP with neither has lost them (SI3).
fn read_marks(dist: &Path) -> (bool, bool) {
    let path = dist.join("marks.json");
    let (mut ceiling, mut install, readable) = match std::fs::read(&path) {
        Err(_) if path.exists() => (true, true, false),
        Err(_) => (false, false, true),
        Ok(raw) => match object_of(&raw) {
            Some(doc) if doc.get("format").and_then(Value::as_str) == Some(MARKS_FORMAT) && doc.get("streams").and_then(Value::as_array).is_some_and(|streams| streams.iter().all(Value::is_string)) => {
                (doc.get("ceiling") == Some(&Value::Bool(true)), doc.get("install") == Some(&Value::Bool(true)), true)
            }
            _ => (true, true, false),
        },
    };
    let witnessed = std::fs::read(dist.join("witness.json")).ok().and_then(|raw| object_of(&raw)).and_then(|doc| {
        let marks = doc.get("marks")?.as_object()?;
        Some((marks.get("ceiling") == Some(&Value::Bool(true)), marks.get("install") == Some(&Value::Bool(true))))
    });
    match witnessed {
        Some((witness_ceiling, witness_install)) => {
            ceiling |= witness_ceiling;
            install |= witness_install;
        }
        None if readable && !path.exists() && dist.join("anchor.json").exists() => return (true, true),
        None => {}
    }
    (ceiling, install)
}

/// The install part of one PEP over `<dist>`, the second copies beside it (IS10), read as a start reads it.
#[derive(Debug)]
pub struct Installed {
    dist: String,
    pub dir: String,
    pub copy: String,
    pub record: Option<Record>,
    pub record_lost: bool,
    pub ceiling_lost: bool,
    ceiling_mark: bool,
}

fn blob(directory: &str, name: &str) -> Option<Vec<u8>> {
    std::fs::read(Path::new(directory).join(name)).ok().filter(|data| crate::sha256_hex(data) == name)
}

impl Installed {
    /// `Installed.load` over `dist`: the witness, then the record from the first copy that reads and that the witness
    /// names, and each held statement from the first copy that is the one the record names with the signed body hash.
    /// A reader writes nothing. `node` is the PEP's instance public key, which signs the witness.
    pub fn load(dist: &Path, node: Option<[u8; 32]>) -> Installed {
        let dist_text = dist.to_string_lossy().into_owned();
        let dir = format!("{dist_text}/install");
        let copy = format!("{dist_text}/install-copy");
        let mut installed = Installed { dist: dist_text, dir, copy, record: None, record_lost: false, ceiling_lost: false, ceiling_mark: false };
        let (mark_ceiling, mark_install) = read_marks(dist);
        let (witness, there) = read_witness(&[format!("{}/witness.json", installed.dist), format!("{}/witness.json", installed.copy)], node.as_ref());
        installed.ceiling_mark = mark_ceiling || witness.as_ref().is_some_and(|witness| witness.ceiling);
        let install_mark = mark_install || witness.as_ref().is_some_and(|witness| witness.install);
        if witness.is_none() && (there || dist.join("anchor.json").exists()) {
            // SI3: a provisioned PEP with no witness that counts has lost it: every mark is set and the record is lost
            (installed.record_lost, installed.ceiling_lost, installed.ceiling_mark) = (true, true, true);
            return installed;
        }
        let named: BTreeSet<String> = witness.iter().flat_map(|witness| [witness.record.clone(), witness.prior.clone()]).filter(|hash| !hash.is_empty()).collect();
        let paths = [format!("{}/record.json", installed.dir), format!("{}/record.json", installed.copy)];
        let mut taken = None;
        for path in &paths {
            let Ok(raw) = std::fs::read(path) else { continue };
            if witness.is_some() && !named.contains(&crate::sha256_hex(&raw)) {
                continue; // SI3: a record the witness does not name is never held
            }
            if let Some(record) = Record::from_bytes(&raw) {
                taken = Some(record);
                break;
            }
        }
        let Some(mut record) = taken else {
            installed.record_lost = install_mark || paths.iter().any(|path| Path::new(path).exists()) || !named.is_empty();
            installed.ceiling_lost = installed.record_lost && installed.ceiling_mark;
            return installed;
        };
        let mut lost_ceiling = false;
        for kind in SET_KINDS {
            let Some(held) = record.sets.get(kind).cloned().flatten() else { continue };
            if held.empty() {
                continue; // IS6: a kind the empty set withdrew holds nothing to read
            }
            match installed.read_set(held) {
                Some(read) => {
                    record.sets.insert(kind.to_string(), Some(read));
                }
                None => {
                    record.sets.insert(kind.to_string(), None);
                    lost_ceiling |= kind == CEILING;
                }
            }
        }
        let named_lost = record.sets[CEILING].is_none() && installed.ceiling_mark && record.seqs[CEILING] > 0;
        installed.ceiling_lost = lost_ceiling || named_lost;
        installed.record = Some(record);
        installed
    }

    /// One statement from the first copy whose sealed envelope is the one the record names, with the signed body hash.
    fn read_statement(&self, envelope_id: &str, sealed: &str, body: &str) -> Option<(Envelope, Vec<u8>)> {
        for directory in [format!("{}/blobs", self.dir), format!("{}/blobs", self.copy)] {
            let (Some(sealed), Some(body)) = (blob(&directory, sealed), blob(&directory, body)) else { continue };
            let Ok((envelope_bytes, _entries)) = env::unseal(&sealed) else { continue };
            let Ok(envelope) = env::read(envelope_bytes) else { continue };
            if envelope.envelope_id().as_str() == envelope_id && envelope.body_sha256.as_str() == crate::sha256_hex(&body) {
                return Some((envelope, body));
            }
        }
        None
    }

    fn read_set(&self, mut held: HeldSet) -> Option<HeldSet> {
        for (name, (envelope_id, sealed, body)) in held.statements.clone() {
            let (envelope, data) = self.read_statement(&envelope_id, &sealed, &body)?;
            held.envelopes.insert(name.clone(), envelope);
            held.bodies.insert(name, data);
        }
        Some(held)
    }

    /// P4, CL4, IS10 at a start: a record whose `domain` is not `domain`, the hash of the domain the PEP is built with
    /// now, does not read for this PEP, since what it holds was checked in another domain. The PEP then holds no set,
    /// as with a record no copy of which reads, and the ceiling is lost when it held one.
    pub fn hold_domain(&mut self, domain: &Hex64) {
        let Some(record) = self.record.as_mut() else { return };
        if record.domain == domain.as_str() {
            return;
        }
        self.ceiling_lost = self.ceiling_lost || record.sets[CEILING].as_ref().is_some_and(|held| !held.empty());
        for held in record.sets.values_mut() {
            if held.as_ref().is_some_and(|one| !one.empty()) {
                *held = None;
            }
        }
        self.record_lost = true;
    }

    /// The held set of `kind`, none when none is, the empty set withdrew it, or the record is lost.
    pub fn held(&self, kind: &str) -> Option<&HeldSet> {
        if self.record_lost {
            return None;
        }
        self.record.as_ref()?.sets.get(kind)?.as_ref().filter(|held| !held.empty())
    }

    /// The held set of `kind` whether or not the record is lost, as `Installed.held` reads the record alone.
    pub fn held_unchecked(&self, kind: &str) -> Option<&HeldSet> {
        self.record.as_ref()?.sets.get(kind)?.as_ref().filter(|held| !held.empty())
    }

    /// The paths of the two copies of a document beside the record, `rates.json` say.
    pub fn paths(&self, name: &str) -> [String; 2] {
        [format!("{}/{name}", self.dir), format!("{}/{name}", self.copy)]
    }
}

pub const FLOOR_KIND: &str = FLOOR;
pub const FALLBACK_KIND: &str = FALLBACK;
pub const CEILING_KIND: &str = CEILING;
