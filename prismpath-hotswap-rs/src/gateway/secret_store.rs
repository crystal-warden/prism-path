// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The secrets a gateway attaches for an agent, held in the gateway's own home and never in a workspace
//! (`prismpath/gateway/secret_store.py`, spec-policy-distribution.md section 13.3).
//!
//!     <home>/secrets.json   {"format": "prismpath.gateway-secrets/1", "secrets": {"admin_token": "Bearer ..."}}
//!
//! The file is a regular file, not a link, owned by the user the gateway runs as, with no permission for its group or
//! anyone else, in a home directory that user owns and no one else can write. The store is read when the gateway starts
//! and when it is told to read it again, never per request. A store that does not read holds nothing, and `failure` says
//! why, so a request whose route class needs a secret is refused. A value is read out only to attach it to a request the
//! gateway allowed.

use serde_json::Value;
use std::collections::BTreeMap;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const FILE: &str = "secrets.json";
pub const FORMAT: &str = "prismpath.gateway-secrets/1";
const MAX_BYTES: u64 = 256 * 1024;
const MAX_VALUE: usize = 8192;
const O_NOFOLLOW: i32 = 0o400000;
const O_CLOEXEC: i32 = 0o2000000;

/// The effective user id the gateway runs as.
pub fn effective_user() -> u32 {
    // SAFETY: POSIX geteuid() has no preconditions and never fails.
    unsafe {
        extern "C" {
            fn geteuid() -> u32;
        }
        geteuid()
    }
}

struct Held {
    values: BTreeMap<String, String>,
    failure: Option<String>,
}

/// The secrets of one gateway home.
pub struct SecretStore {
    path: PathBuf,
    home: PathBuf,
    held: Mutex<Held>,
}

fn is_value(text: &str) -> bool {
    let bytes = text.as_bytes();
    let graphic = |byte: &u8| (0x21..=0x7e).contains(byte);
    match bytes {
        [] => false,
        [only] => graphic(only),
        [first, middle @ .., last] => graphic(first) && graphic(last) && middle.iter().all(|byte| (0x20..=0x7e).contains(byte)),
    }
}

fn read_store(home: &Path, path: &Path) -> Result<BTreeMap<String, String>, String> {
    let user = effective_user();
    let metadata = std::fs::symlink_metadata(home).map_err(|error| error.to_string())?;
    if !metadata.is_dir() || metadata.uid() != user || metadata.mode() & 0o022 != 0 {
        return Err("the gateway home is not a directory the gateway's user owns and only it can write".into());
    }
    let mut file = std::fs::OpenOptions::new().read(true).custom_flags(O_NOFOLLOW | O_CLOEXEC).open(path).map_err(|error| error.to_string())?;
    let info = file.metadata().map_err(|error| error.to_string())?;
    if !info.is_file() {
        return Err("it is not a regular file".into());
    }
    if info.uid() != user {
        return Err("it is not owned by the user the gateway runs as".into());
    }
    if info.mode() & 0o077 != 0 {
        return Err(format!("its mode is {:o}, and it must be 600 or narrower", info.mode() & 0o7777));
    }
    if info.size() > MAX_BYTES {
        return Err(format!("it is over {MAX_BYTES} bytes"));
    }
    let mut raw = Vec::new();
    file.by_ref().take(MAX_BYTES + 1).read_to_end(&mut raw).map_err(|error| error.to_string())?;
    let document: Value = serde_json::from_slice(&raw).map_err(|_| "it is not JSON".to_string())?;
    let shape = format!("it is not {{\"format\": \"{FORMAT}\", \"secrets\": {{NAME: VALUE}}}}");
    let Some(object) = document.as_object().filter(|object| object.len() == 2 && object.get("format") == Some(&Value::from(FORMAT))) else { return Err(shape) };
    let Some(secrets) = object.get("secrets").and_then(Value::as_object) else { return Err(shape) };
    let mut out = BTreeMap::new();
    for (name, value) in secrets {
        if !super::is_class_name(name) {
            return Err(format!("{name:?} is not a secret name"));
        }
        match value.as_str() {
            Some(text) if text.chars().count() <= MAX_VALUE && is_value(text) => out.insert(name.clone(), text.to_string()),
            _ => return Err(format!("the value of {name} is not one printable ASCII header value")),
        };
    }
    Ok(out)
}

impl SecretStore {
    /// The store of `home`, read now.
    pub fn new(home: &Path) -> SecretStore {
        let store = SecretStore { path: home.join(FILE), home: home.to_path_buf(), held: Mutex::new(Held { values: BTreeMap::new(), failure: None }) };
        store.load();
        store
    }

    /// Read the store again. None when it read, else why it did not, and then it holds nothing.
    pub fn load(&self) -> Option<String> {
        let (values, failure) = match read_store(&self.home, &self.path) {
            Ok(values) => (values, None),
            Err(why) => (BTreeMap::new(), Some(format!("the secret store {} cannot be read ({why})", self.path.display()))),
        };
        let mut held = self.held.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        held.values = values;
        held.failure = failure.clone();
        failure
    }

    /// Why the store holds nothing, or None when it read.
    pub fn failure(&self) -> Option<String> {
        self.held.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).failure.clone()
    }

    pub fn has(&self, name: &str) -> bool {
        self.held.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).values.contains_key(name)
    }

    /// The value of a secret, for attaching it to an allowed request. None when the store does not hold it.
    pub fn value(&self, name: &str) -> Option<String> {
        self.held.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).values.get(name).cloned()
    }
}

/// Write a store of these secrets into `home`, mode 0600, replacing any there. For an operator and for tests.
pub fn write(home: &Path, secrets: &BTreeMap<String, String>) -> std::io::Result<PathBuf> {
    use std::io::Write;
    let path = home.join(FILE);
    let temporary = home.join(format!("{FILE}.tmp"));
    let data = serde_json::to_vec(&serde_json::json!({"format": FORMAT, "secrets": secrets}))?;
    let mut file = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&temporary)?;
    file.write_all(&data)?;
    std::fs::set_permissions(&temporary, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    std::fs::rename(&temporary, &path)?;
    Ok(path)
}
