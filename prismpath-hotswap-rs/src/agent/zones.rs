// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The owner's protected code zones, read from the agent home (`prismpath/agent/zones.py`, with the fixed points of
//! `prismpath/information/fixed.py` and `control_paths_of` of `prismpath/information/contextcloud.py`).
//!
//! The owner signs a zone file with the home's authority key. It names the protected functions, classes and modules,
//! the project, the index Context Cloud keeps for it and the sha256 of the recorded policy. A file that does not
//! verify, that is bound to another policy or another project, or that Context Cloud cannot answer for reads `unknown`
//! for every path, never `none`. The index directory is a control path whether or not the point can be used.
//!
//! What is here is the zone file reader, the choice of information point, the control paths and the text a Write or an
//! Edit gives a file. The Context Cloud adapter, which reads a SQLite index and runs `contextcloud reaches` for the
//! functions of a Python file, is `contextcloud`, and it sits behind [`ZoneAdapter`]. A program with no adapter (a build
//! for a platform that has none, or a caller that gives none) reads `unknown` for every path of a zone file that would
//! have reached it (DIVERGENCES.md).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;

use ed25519_dalek::{Signature, VerifyingKey};
use prismpath_rs::canon2::{self, Doc};
use prismpath_rs::reading::posix;
use prismpath_rs::reading::zone::{Evidence, FixedInformationPoint, InformationPoint, InformationPointFailure, Reach};
use serde_json::Value;

use crate::keys::load_public;

pub const ZONE_FORMAT: &str = "prismpath.zones/1";
pub const ATTESTATION_FORMAT: &str = "prismpath.zones.attestation/1";
pub const ZONE_DOMAIN: &[u8] = b"prismpath.zones/1\x00";
pub const ZONES_FILE: &str = "zones.json";
pub const ATTESTATION_FILE: &str = "zones.attestation.json";
const MAX_STATEMENTS: usize = 64;
const MAX_GLOBS: usize = 256;
/// `manifest_home.DEFAULT_CERTAINTY` and `DEFAULT_AGREEMENT`, the terms of a home with no manifest.
const DEFAULT_CERTAINTY: &str = "likely";
const DEFAULT_AGREEMENT: i64 = 1;

/// A zone file that cannot be made, read or trusted (`ZoneError`). The text is the reason the point says for every path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneError(pub String);

/// The verified zone document.
#[derive(Debug, Clone, PartialEq)]
pub struct ZoneDocument {
    pub protected: Vec<String>,
    pub project: String,
    pub index: String,
    /// The whole document as it was signed, which holds the Context Cloud `program` and the owner's `contracts` besides.
    pub raw: Value,
}

/// The terms a home runs under beside its image (`manifest_home.Terms`). A home with no manifest runs the default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Terms {
    /// The names a manifest protects, which join the zone file's own.
    pub protected: Vec<String>,
    pub required_certainty: String,
    pub engine_agreement: i64,
}

impl Default for Terms {
    fn default() -> Terms {
        Terms { protected: Vec::new(), required_certainty: DEFAULT_CERTAINTY.to_string(), engine_agreement: DEFAULT_AGREEMENT }
    }
}

// ------------------------------------------------------------------------------------------------ the zone file

/// The name Python gives the exception an unreadable file raises, which is the only word of it a reason keeps.
pub(crate) fn python_io_name(error: &std::io::Error) -> &'static str {
    match error.raw_os_error() {
        Some(2) => "FileNotFoundError",
        Some(20) => "NotADirectoryError",
        Some(21) => "IsADirectoryError",
        Some(1 | 13) => "PermissionError",
        Some(17) => "FileExistsError",
        _ => "OSError",
    }
}

/// `bytes.fromhex`: pairs of hex digits, ASCII white space allowed between pairs and nowhere else.
fn python_fromhex(text: &str) -> Result<Vec<u8>, &'static str> {
    let digits = text.as_bytes();
    let mut out = Vec::new();
    let mut at = 0;
    let nibble = |byte: u8| (byte as char).to_digit(16);
    while at < digits.len() {
        if matches!(digits[at], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
            at += 1;
            continue;
        }
        let (Some(high), Some(low)) = (nibble(digits[at]), digits.get(at + 1).and_then(|byte| nibble(*byte))) else {
            return Err("ValueError");
        };
        out.push((high * 16 + low) as u8);
        at += 2;
    }
    Ok(out)
}

fn strip_newlines(bytes: &[u8]) -> &[u8] {
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == b'\n' {
        end -= 1;
    }
    &bytes[..end]
}

fn member<'a>(members: &'a [(String, Doc)], name: &str) -> Option<&'a Doc> {
    members.iter().find(|(key, _)| key == name).map(|(_, value)| value)
}

fn text_member<'a>(members: &'a [(String, Doc)], name: &str) -> Option<&'a str> {
    match member(members, name) {
        Some(Doc::Str(text)) => Some(text),
        _ => None,
    }
}

/// `contracts.normalize`, which checks a contract for its shape only. The document holds a contract exactly as `zones set`
/// normalized it, so a contract that normalizes is the contract.
fn check_contract(contract: &Doc) -> Result<(), String> {
    let refuse = |text: &str| Err(text.to_string());
    let Doc::Obj(members) = contract else { return refuse("a contract is an object with exactly `format` and `statements`") };
    if members.len() != 2 || member(members, "format").is_none() || member(members, "statements").is_none() {
        return refuse("a contract is an object with exactly `format` and `statements`");
    }
    let (Some(Doc::Int(_)), Some(Doc::Arr(items))) = (member(members, "format"), member(members, "statements")) else {
        return refuse(&format!("a contract has an integer `format` and 1 to {MAX_STATEMENTS} statements"));
    };
    if items.is_empty() || items.len() > MAX_STATEMENTS {
        return refuse(&format!("a contract has an integer `format` and 1 to {MAX_STATEMENTS} statements"));
    }
    for item in items {
        let named = match item {
            Doc::Obj(fields) => text_member(fields, "statement").filter(|name| lower_case_name(name)),
            _ => None,
        };
        let (Doc::Obj(fields), Some(name)) = (item, named) else {
            return refuse("each statement is an object whose `statement` is a lower case name");
        };
        if name == "test_roots" && !test_roots_well_formed(fields) {
            return refuse("test_roots takes `globs`, a list of relative path globs");
        }
    }
    Ok(())
}

/// `[a-z][a-z0-9_]{0,63}` in full.
fn lower_case_name(text: &str) -> bool {
    let bytes = text.as_bytes();
    (1..=64).contains(&bytes.len()) && bytes[0].is_ascii_lowercase() && bytes[1..].iter().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_')
}

fn test_roots_well_formed(fields: &[(String, Doc)]) -> bool {
    let Some(Doc::Arr(globs)) = member(fields, "globs") else { return false };
    fields.len() == 2
        && !globs.is_empty()
        && globs.len() <= MAX_GLOBS
        && globs.iter().all(|glob| matches!(glob, Doc::Str(text) if !text.is_empty() && !text.starts_with('/') && !text.split('/').any(|part| part == "..")))
}

/// What reading the two files of a zone file says before anything is checked: the verified document, or the name of the
/// exception Python raises and `load` words as "does not verify".
fn read_signed(home: &Path) -> Result<Doc, ZoneError> {
    let doesnt = |name: &str| ZoneError(format!("the zone file does not verify: {name}"));
    let data = std::fs::read(home.join(ZONES_FILE)).map_err(|error| doesnt(python_io_name(&error)))?;
    let attestation_bytes = std::fs::read(home.join(ATTESTATION_FILE)).map_err(|error| doesnt(python_io_name(&error)))?;
    let statement = canon2::read(strip_newlines(&attestation_bytes)).map_err(|_| doesnt("Canon2Error"))?;
    let authority = load_public(home.join("authority.pub")).map_err(|error| doesnt(if matches!(error, crate::keys::KeyError::Io(_)) { "FileNotFoundError" } else { "ValueError" }))?;
    let authority_id = crate::sha256_hex(&authority);
    let named = match &statement {
        Doc::Obj(members) => {
            text_member(members, "format") == Some(ATTESTATION_FORMAT) && text_member(members, "key_id") == Some(authority_id.as_str()) && text_member(members, "zones_sha256") == Some(crate::sha256_hex(&data).as_str())
        }
        _ => false,
    };
    if !named {
        return Err(ZoneError("the zone file's attestation does not name this file and the authority key".to_string()));
    }
    let Doc::Obj(members) = &statement else { return Err(doesnt("TypeError")) };
    let signature = match member(members, "sig") {
        None => return Err(doesnt("KeyError")),
        Some(Doc::Str(text)) => python_fromhex(text).map_err(doesnt)?,
        Some(_) => return Err(doesnt("TypeError")),
    };
    let key = VerifyingKey::from_bytes(&authority).map_err(|_| doesnt("ValueError"))?;
    let signed = Signature::from_slice(&signature).map_err(|_| doesnt("InvalidSignature"))?;
    let message = [ZONE_DOMAIN, data.as_slice()].concat();
    key.verify_strict(&message, &signed).map_err(|_| doesnt("InvalidSignature"))?;
    canon2::read(strip_newlines(&data)).map_err(|_| doesnt("Canon2Error"))
}

/// `zones.load`: the verified zone document, `None` when no zone file exists, and an error when one exists and cannot be
/// trusted. `workspace`, when given, must be the project the file names.
pub fn load(home: &Path, image: &[u8], workspace: Option<&str>) -> Result<Option<ZoneDocument>, ZoneError> {
    if !home.join(ZONES_FILE).exists() && !home.join(ATTESTATION_FILE).exists() {
        return Ok(None);
    }
    // a home that follows a stream takes its protected names from the committed `agent.zones`, which the follower reader
    // refuses, so a zone file lying in such a home reads `unknown`
    if super::home::is_distributed(home) {
        return Err(ZoneError("the home follows a stream, whose zones the Rust hook does not read; decide with the Python hook".to_string()));
    }
    let document = read_signed(home)?;
    let not_a_document = || ZoneError("the zone file is not a prismpath.zones/1 document".to_string());
    let Doc::Obj(members) = &document else { return Err(not_a_document()) };
    let protected: Vec<String> = match member(members, "protected") {
        Some(Doc::Arr(names)) if !names.is_empty() && names.iter().all(|name| matches!(name, Doc::Str(text) if !text.is_empty())) => {
            names.iter().filter_map(|name| if let Doc::Str(text) = name { Some(text.clone()) } else { None }).collect()
        }
        _ => return Err(not_a_document()),
    };
    let (Some(project), Some(index)) = (text_member(members, "project"), text_member(members, "index")) else { return Err(not_a_document()) };
    if text_member(members, "format") != Some(ZONE_FORMAT) {
        return Err(not_a_document());
    }
    if let Some(contract) = member(members, "contracts") {
        check_contract(contract).map_err(|reason| ZoneError(format!("the zone file's contract does not read: {reason}")))?;
    }
    if text_member(members, "policy_sha256") != Some(crate::sha256_hex(image).as_str()) {
        return Err(ZoneError("the zone file is bound to another policy than the recorded one; sign it again".to_string()));
    }
    if let Some(workspace) = workspace {
        if posix::realpath(workspace.as_bytes()) != project.as_bytes() {
            return Err(ZoneError("the zone file is for another project".to_string()));
        }
    }
    Ok(Some(ZoneDocument { protected, project: project.to_string(), index: index.to_string(), raw: document.to_json() }))
}

// ------------------------------------------------------------------------------------------------ the control paths

/// The ancestors of a pure path, nearest first, as `PurePath.parents` lists them.
fn pure_ancestors(path: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut current = path.to_vec();
    loop {
        let parent = posix::pure_parent(&current);
        if parent == current {
            return out;
        }
        out.push(parent.clone());
        current = parent;
    }
}

/// `control_paths_of`: the index's directory, with a trailing slash, when it is strictly inside the project, else the
/// index file and its `-wal` and `-shm` siblings. A function of the verified document alone, so every point built from
/// it names the same paths, an unusable one too.
pub fn control_paths_of(document: &ZoneDocument) -> Vec<String> {
    control_paths_from(&document.index, &document.project)
}

/// `control_paths_of` for an index and a project named by their paths.
pub fn control_paths_from(index: &str, project: &str) -> Vec<String> {
    let index = posix::pure_str(index.as_bytes());
    let project = posix::pure_str(project.as_bytes());
    let parent = posix::pure_parent(&index);
    if parent != project && pure_ancestors(&parent).contains(&project) {
        return vec![format!("{}/", String::from_utf8_lossy(&parent))];
    }
    ["", "-wal", "-shm"].iter().map(|suffix| format!("{}{suffix}", String::from_utf8_lossy(&index))).collect()
}

// ------------------------------------------------------------------------------------------------ the program

/// The two variables of the process `contextcloud_executable` reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ZoneEnvironment {
    pub contextcloud: Option<String>,
    pub path: Option<String>,
}

impl ZoneEnvironment {
    pub fn from_process() -> ZoneEnvironment {
        ZoneEnvironment { contextcloud: std::env::var("CONTEXTCLOUD").ok(), path: std::env::var("PATH").ok() }
    }
}

/// `os.access(path, os.X_OK)`.
fn can_execute(path: &str) -> bool {
    let Ok(text) = CString::new(path.as_bytes()) else { return false };
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `text` is a NUL terminated string that lives for the call.
        unsafe { libc::access(text.as_ptr(), libc::X_OK) == 0 }
    }
    #[cfg(not(target_os = "linux"))]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = text;
        std::fs::metadata(path).is_ok_and(|status| status.permissions().mode() & 0o111 != 0)
    }
}

/// `shutil.which("contextcloud", path=path)`: the first directory of the path that holds an executable file of that name.
fn which(program: &str, path: Option<&str>) -> Option<String> {
    let path = path.unwrap_or("/bin:/usr/bin");
    if path.is_empty() {
        return None;
    }
    let mut seen: Vec<&str> = Vec::new();
    for directory in path.split(':') {
        if seen.contains(&directory) {
            continue;
        }
        seen.push(directory);
        let name = if directory.is_empty() { program.to_string() } else { Path::new(directory).join(program).to_string_lossy().to_string() };
        if Path::new(&name).exists() && can_execute(&name) && !Path::new(&name).is_dir() {
            return Some(name);
        }
    }
    None
}

/// `contextcloud_executable`: `$CONTEXTCLOUD` when it is executable, else `contextcloud` on the path, else `None`.
pub fn contextcloud_executable(environment: &ZoneEnvironment) -> Option<String> {
    match environment.contextcloud.as_deref() {
        Some(named) if !named.is_empty() => can_execute(named).then(|| named.to_string()),
        _ => which("contextcloud", environment.path.as_deref()),
    }
}

// ------------------------------------------------------------------------------------------------ the points

/// The files a point's index may not describe as they are now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaggingFiles {
    /// A point with no index to lag.
    NoIndex,
    Files(BTreeSet<String>),
    /// It cannot tell, or failed to.
    Unknown,
}

/// The text each file a call writes would hold afterwards, by the path the call names, `None` where it cannot be had.
pub type Edits = BTreeMap<String, Option<String>>;

/// A zone information point of the hook: what the classifier asks, what the hold on protected files asks, and what the
/// receipt records of the call. Each optional answer is `None` where the Python object has no such attribute.
pub trait HookZoneInformationPoint: InformationPoint {
    /// `protected_files`: the files that define protected code and why the set is not known, or the name of the error.
    fn protected_files(&self) -> Result<(Option<BTreeSet<String>>, String), String>;
    fn lagging_files(&self) -> LaggingFiles {
        LaggingFiles::NoIndex
    }
    /// The text a Write, Edit or MultiEdit gives a file, handed over before the call is read.
    fn bind_edits(&mut self, _edits: &Edits) {}
    fn release_edits(&mut self) {}
    /// `stats`, a JSON object when the point has them.
    fn stats(&self) -> Option<Value> {
        None
    }
    fn unknown_log(&self) -> Option<Value> {
        None
    }
    fn unknown_reasons(&self) -> Option<Value> {
        None
    }
    fn questions(&self) -> Option<Value> {
        None
    }
    fn contract_log(&self) -> Option<Value> {
        None
    }
}

/// A zone file that cannot be used: every path reads `unknown`, and the index it names, if it verified, stays a control
/// path (`fixed.unusable`).
pub struct UnusableInformationPoint {
    why: String,
    control_paths: Vec<String>,
    fixed: FixedInformationPoint,
}

impl UnusableInformationPoint {
    pub fn new(why: &str, control_paths: Vec<String>) -> UnusableInformationPoint {
        UnusableInformationPoint { why: why.to_string(), control_paths, fixed: FixedInformationPoint::answering("unknown") }
    }
}

impl InformationPoint for UnusableInformationPoint {
    fn reach(&mut self, raw: &str) -> Result<Value, InformationPointFailure> {
        self.fixed.reach(raw)
    }
    fn contract_of(&mut self, raw: &str) -> Option<Result<Value, InformationPointFailure>> {
        self.fixed.contract_of(raw)
    }
    fn facts(&mut self, raw: &str) -> Option<Result<Evidence, InformationPointFailure>> {
        self.fixed.facts(raw)
    }
    fn reach_names(&mut self, raw: &str) -> Option<Result<Reach, InformationPointFailure>> {
        self.fixed.reach_names(raw)
    }
    fn control_paths(&self) -> Vec<Vec<u8>> {
        self.control_paths.iter().map(|path| path.as_bytes().to_vec()).collect()
    }
}

impl HookZoneInformationPoint for UnusableInformationPoint {
    fn protected_files(&self) -> Result<(Option<BTreeSet<String>>, String), String> {
        Ok((None, self.why.clone()))
    }
}

/// What a Context Cloud adapter is built from (`ContextCloudZones.__init__`).
pub struct AdapterRequest<'a> {
    pub document: &'a ZoneDocument,
    pub home: &'a Path,
    /// The project the call is read in, which a relative path of the call is under.
    pub workspace: &'a str,
    pub executable: &'a str,
    /// Whether the recorded policy's sandbox profile writes the host.
    pub host_write: bool,
    /// No per call sandbox confines the agent here (`sandbox_hook.supported` is false), so the index is trusted by
    /// permissions alone.
    pub unconfined: bool,
    pub required_certainty: &'a str,
    pub engine_agreement: i64,
}

/// Builds the information point that answers for a verified zone file whose program and index are there. The Context
/// Cloud adapter is the one the Python hook has, and a Rust program without it gives none.
pub trait ZoneAdapter: Send + Sync {
    fn build(&self, request: &AdapterRequest) -> Box<dyn HookZoneInformationPoint>;
}

/// What a hook is given to build its zone information point with: the two variables of the process and an adapter.
#[derive(Clone, Default)]
pub struct ZoneContext {
    pub environment: ZoneEnvironment,
    pub adapter: Option<Arc<dyn ZoneAdapter>>,
    /// The per call sandbox confines the agent in this run, which lets an index in the right place be trusted.
    pub sandboxed: bool,
}

impl ZoneContext {
    /// The process's own variables and, where the platform has one, the Context Cloud adapter.
    pub fn from_process() -> ZoneContext {
        ZoneContext { environment: ZoneEnvironment::from_process(), adapter: default_adapter(), sandboxed: cfg!(target_os = "linux") }
    }
}

#[cfg(target_os = "linux")]
fn default_adapter() -> Option<Arc<dyn ZoneAdapter>> {
    Some(Arc::new(super::contextcloud::ContextCloudAdapter))
}

/// The Context Cloud adapter is built on Linux, where the sandbox that makes its index trustworthy exists.
#[cfg(not(target_os = "linux"))]
fn default_adapter() -> Option<Arc<dyn ZoneAdapter>> {
    None
}

impl std::fmt::Debug for ZoneContext {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("ZoneContext").field("environment", &self.environment).field("adapter", &self.adapter.is_some()).field("sandboxed", &self.sandboxed).finish()
    }
}

impl PartialEq for ZoneContext {
    fn eq(&self, other: &ZoneContext) -> bool {
        self.environment == other.environment
            && self.sandboxed == other.sandboxed
            && match (&self.adapter, &other.adapter) {
                (Some(left), Some(right)) => Arc::ptr_eq(left, right),
                (None, None) => true,
                _ => false,
            }
    }
}

impl Eq for ZoneContext {}

/// The point of one call, shared between the reading, which asks it, and the hook, which hands it the edits, plans the
/// hold on its files and reads what it noted. One call is read on one thread.
#[derive(Clone)]
pub struct SharedInformationPoint(Rc<RefCell<Box<dyn HookZoneInformationPoint>>>);

impl SharedInformationPoint {
    pub fn new(information_point: Box<dyn HookZoneInformationPoint>) -> SharedInformationPoint {
        SharedInformationPoint(Rc::new(RefCell::new(information_point)))
    }
    pub fn with<T>(&self, action: impl FnOnce(&mut dyn HookZoneInformationPoint) -> T) -> T {
        action(self.0.borrow_mut().as_mut())
    }
}

impl InformationPoint for SharedInformationPoint {
    fn reach(&mut self, raw: &str) -> Result<Value, InformationPointFailure> {
        self.with(|information_point| information_point.reach(raw))
    }
    fn contract_of(&mut self, raw: &str) -> Option<Result<Value, InformationPointFailure>> {
        self.with(|information_point| information_point.contract_of(raw))
    }
    fn facts(&mut self, raw: &str) -> Option<Result<Evidence, InformationPointFailure>> {
        self.with(|information_point| information_point.facts(raw))
    }
    fn reach_names(&mut self, raw: &str) -> Option<Result<Reach, InformationPointFailure>> {
        self.with(|information_point| information_point.reach_names(raw))
    }
    fn note_unknown(&mut self, reason: &str) {
        self.with(|information_point| information_point.note_unknown(reason));
    }
    fn control_paths(&self) -> Vec<Vec<u8>> {
        self.0.borrow().control_paths()
    }
}

#[cfg(target_os = "linux")]
impl super::zone_hold::ZoneNames for SharedInformationPoint {
    fn protected_files(&self) -> Result<(Option<BTreeSet<String>>, String), String> {
        self.0.borrow().protected_files()
    }
    fn lagging_files(&self) -> super::zone_hold::Lagging {
        match self.0.borrow().lagging_files() {
            LaggingFiles::NoIndex => super::zone_hold::Lagging::NoIndex,
            LaggingFiles::Files(files) => super::zone_hold::Lagging::Files(files),
            LaggingFiles::Unknown => super::zone_hold::Lagging::Unknown,
        }
    }
}

/// The recorded policy's sandbox profile writes the host, or that cannot be told (`profile_writes_host`).
fn profile_writes_host(image: &[u8]) -> bool {
    #[cfg(target_os = "linux")]
    {
        super::profile::compile_profile(image, super::profile::Role::Bash).map_or(true, |profile| profile.host_write)
    }
    #[cfg(not(target_os = "linux"))]
    {
            true
    }
}

fn unusable(why: &str, control_paths: Vec<String>) -> SharedInformationPoint {
    SharedInformationPoint::new(Box::new(UnusableInformationPoint::new(why, control_paths)))
}

/// `zones.information_point`: `None` is `NO_ZONES` (no zone file, so nothing is protected). A zone file that does not
/// verify, or has no Context Cloud or index to answer from, is a point that says `unknown`, and otherwise the adapter
/// answers. `image` is the recorded policy, `workspace` the project the call is read in.
pub fn information_point(home: &Path, image: &[u8], workspace: &str, context: &ZoneContext, terms: &Terms) -> Option<SharedInformationPoint> {
    let mut document = match load(home, image, Some(workspace)) {
        Err(error) => return Some(unusable(&error.0, Vec::new())),
        Ok(None) if terms.protected.is_empty() => return None,
        Ok(None) => {
            return Some(unusable("the policy manifest protects names and no zone file says where the project and its index are; run `prismpath agent zones set`", Vec::new()));
        }
        Ok(Some(document)) => document,
    };
    if !terms.protected.is_empty() {
        let union: BTreeSet<&String> = document.protected.iter().chain(&terms.protected).collect();
        document.protected = union.into_iter().cloned().collect();
        document.raw["protected"] = Value::from(document.protected.clone());
    }
    let held = control_paths_of(&document);
    let Some(executable) = contextcloud_executable(&context.environment) else {
        return Some(unusable("Context Cloud is not installed (no `contextcloud` on the PATH and no $CONTEXTCLOUD)", held));
    };
    if !std::fs::metadata(&document.index).is_ok_and(|status| status.is_file()) {
        return Some(unusable(&format!("no Context Cloud index at {}; run `contextcloud index`", document.index), held));
    }
    let Some(adapter) = &context.adapter else {
        return Some(unusable("this program has no Context Cloud adapter, so it cannot say what a change reaches; decide with the Python hook", held));
    };
    let request = AdapterRequest {
        document: &document,
        home,
        workspace,
        executable: &executable,
        host_write: profile_writes_host(image),
        unconfined: !context.sandboxed,
        required_certainty: &terms.required_certainty,
        engine_agreement: terms.engine_agreement,
    };
    Some(SharedInformationPoint::new(adapter.build(&request)))
}

// ------------------------------------------------------------------------------------------------ the edits

/// `edited_text`: the file's text after a Write, Edit or MultiEdit, as Claude Code applies it. `None` where Claude Code
/// would refuse the call or the tool gives no text.
fn edited_text(current: &str, tool_name: &str, tool_input: &serde_json::Map<String, Value>) -> Option<String> {
    let edits: Vec<&Value> = match tool_name {
        "Write" => return tool_input.get("content").and_then(Value::as_str).map(str::to_string),
        "Edit" => return apply_edits(current, &[&Value::Object(tool_input.clone())]),
        "MultiEdit" => match tool_input.get("edits") {
            Some(Value::Array(items)) if !items.is_empty() => items.iter().collect(),
            _ => return None,
        },
        _ => return None,
    };
    apply_edits(current, &edits)
}

fn apply_edits(current: &str, edits: &[&Value]) -> Option<String> {
    let mut text = current.to_string();
    for edit in edits {
        let object = edit.as_object();
        let old = object.and_then(|members| members.get("old_string")).and_then(Value::as_str)?;
        let new = object.and_then(|members| members.get("new_string")).and_then(Value::as_str)?;
        if old.is_empty() || old == new {
            return None;
        }
        let count = text.matches(old).count();
        let replace_all = object.and_then(|members| members.get("replace_all")).is_some_and(python_truthy);
        if count == 0 || (count > 1 && !replace_all) {
            return None;
        }
        text = if replace_all { text.replace(old, new) } else { text.replacen(old, new, 1) };
    }
    Some(text)
}

/// Python's truth of a JSON value.
fn python_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().is_some_and(|float| float != 0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(members) => !members.is_empty(),
    }
}

/// `edit_files`: `{path: (the file's text now, the text the call gives it)}` by the path as the call names it. Only a call
/// read into `write_file` gives one, or `None` for that path when the call cannot be applied to the file on the disk. The
/// zone point reads the second text (`edit_texts`) and the parse point both (`parse_evidence::readings`).
pub fn edit_files(hook_input: &Value, call: &Value) -> BTreeMap<String, Option<(String, String)>> {
    let mut edits = BTreeMap::new();
    if call.get("tool").and_then(Value::as_str) != Some("write_file") || !hook_input.is_object() {
        return edits;
    }
    let Some(raw) = call.pointer("/args/path").and_then(Value::as_str) else { return edits };
    let empty = serde_json::Map::new();
    let tool_input = hook_input.get("tool_input").and_then(Value::as_object).unwrap_or(&empty);
    let tool_name = hook_input.get("tool_name").and_then(Value::as_str).unwrap_or("");
    let pair = std::fs::read(Path::new(std::ffi::OsStr::from_bytes(raw.as_bytes())))
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .and_then(|current| edited_text(&current, tool_name, tool_input).map(|new| (current, new)));
    edits.insert(raw.to_string(), pair);
    edits
}

/// `edit_texts`: `{path: the text the call gives it}` for the point, by the path as the call names it. Only a call read
/// into `write_file` gives one, or `None` for that path when the text cannot be had.
pub fn edit_texts(hook_input: &Value, call: &Value) -> Edits {
    edit_files(hook_input, call).into_iter().map(|(raw, pair)| (raw, pair.map(|(_, new)| new))).collect()
}
