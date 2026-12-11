// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The host's errors and its durable file writes, the bottom of the policy host and of the distribution point that
//! keeps its state beside it (`canon.py`). A write is the old file or the new one, never a torn one, and a test
//! build can cut the power at any write, which is what [`fault`] stands for.

use std::io::Write;

// ------------------------------------------------------------------------------- errors

/// The audit event could not be persisted. The in memory log was not changed; nothing was committed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditWriteError(pub String);

impl std::fmt::Display for AuditWriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AuditWriteError {}

/// Everything a host operation can refuse to do. A swap that is merely rejected is not an error: it is
/// an audited `{"ok": false}` result, unless the caller asked for `strict`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostError {
    /// The audit log could not take an event (`AuditWriteError`).
    Audit(AuditWriteError),
    /// A state file could not be read or written (an `OSError` in the reference).
    Io(String),
    /// The intent record exists and cannot be read (a `RuntimeError` in the reference).
    IntentUnreadable(String),
    /// `swap(.., strict)` was refused; the reasons are those of the audited rejection (`SwapRejected`).
    SwapRejected(Vec<String>),
    /// A verified manifest whose version is not an integer the host can compare.
    BadManifest(String),
    /// A record about to be written has no canonical JSON form (`CanonicalError` in the reference); nothing was written.
    Canonical(String),
    /// Raised by the commit hook before the named step.
    Injected(String),
}

impl HostError {
    /// The class name the host trace corpus records for this error.
    pub fn kind(&self) -> &'static str {
        match self {
            HostError::Audit(_) => "AuditWriteError",
            HostError::Io(_) => "OSError",
            HostError::IntentUnreadable(_) => "IntentUnreadable",
            HostError::SwapRejected(_) => "SwapRejected",
            HostError::BadManifest(_) => "BadManifest",
            HostError::Canonical(_) => "CanonicalError",
            HostError::Injected(_) => "Injected",
        }
    }
}

impl std::fmt::Display for HostError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HostError::Audit(error) => write!(f, "{error}"),
            HostError::Io(text) => write!(f, "{text}"),
            HostError::IntentUnreadable(text) => write!(f, "unreadable intent record {text}"),
            HostError::SwapRejected(reasons) => write!(f, "{}", reasons.join(",")),
            HostError::BadManifest(text) => write!(f, "{text}"),
            HostError::Canonical(text) => write!(f, "{text}"),
            HostError::Injected(step) => write!(f, "injected fault before {step}"),
        }
    }
}

impl std::error::Error for HostError {}

impl From<AuditWriteError> for HostError {
    fn from(error: AuditWriteError) -> HostError {
        HostError::Audit(error)
    }
}

// -------------------------------------------------------------------- files (canon.py)

pub(crate) fn io_text(path: &str, error: &std::io::Error) -> String {
    format!("{path}: {error}")
}

/// `canon.atomic_write_bytes`: the old file or the new one, never a torn one. Parent created, temp
/// file beside the target, flushed and fsynced, then renamed over it.
pub(crate) fn atomic_write_bytes(path: &str, data: &[u8]) -> Result<(), HostError> {
    #[cfg(feature = "test-support")]
    if fault::cut_off() {
        return Err(HostError::Io(format!("{path}: the power is cut")));
    }
    let io = |error: std::io::Error| HostError::Io(io_text(path, &error));
    if let Some(dir) = std::path::Path::new(path).parent() {
        if !dir.as_os_str().is_empty() {
            std::fs::create_dir_all(dir).map_err(io)?;
        }
    }
    let tmp = format!("{path}.tmp");
    let mut file = std::fs::File::create(&tmp).map_err(|error| HostError::Io(io_text(&tmp, &error)))?;
    file.write_all(data).map_err(io)?;
    file.flush().map_err(io)?;
    file.sync_all().map_err(io)?;
    drop(file);
    std::fs::rename(&tmp, path).map_err(io)?;
    fsync_parent(path)
}

/// SI6: make `path` and any missing parent directories owner-only (mode 0700). Existing directories keep
/// their mode so a start can still detect one that group or others can write.
pub(crate) fn make_private_dirs(path: &std::path::Path) -> Result<(), HostError> {
    let mut missing = Vec::new();
    let mut current = path.to_path_buf();
    while !current.as_os_str().is_empty() && !current.is_dir() {
        missing.push(current.clone());
        let Some(parent) = current.parent() else { break };
        if parent == current {
            break;
        }
        current = parent.to_path_buf();
    }
    for one in missing.into_iter().rev() {
        match std::fs::create_dir(&one) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&one, std::fs::Permissions::from_mode(0o700))
                        .map_err(|error| HostError::Io(format!("{}: {error}", one.display())))?;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(HostError::Io(format!("{}: {error}", one.display()))),
        }
    }
    Ok(())
}

/// A removal from the store, which a power cut of the tests stops as it stops a write.
pub(crate) fn remove_file(path: impl AsRef<std::path::Path>) -> std::io::Result<()> {
    #[cfg(feature = "test-support")]
    if fault::is_cut() {
        return Err(std::io::Error::other("the power is cut"));
    }
    std::fs::remove_file(path)
}

/// SI6: `atomic_write_bytes` creating missing parent directories mode 0700 and writing the file mode 0600.
pub(crate) fn atomic_write_private_bytes(path: &str, data: &[u8]) -> Result<(), HostError> {
    #[cfg(feature = "test-support")]
    if fault::cut_off() {
        return Err(HostError::Io(format!("{path}: the power is cut")));
    }
    #[cfg(feature = "test-support")]
    if fault::fails(path) {
        return Err(HostError::Io(format!("{path}: the write fails once")));
    }
    let io = |error: std::io::Error| HostError::Io(io_text(path, &error));
    if let Some(dir) = std::path::Path::new(path).parent() {
        if !dir.as_os_str().is_empty() {
            make_private_dirs(dir)?;
        }
    }
    let tmp = format!("{path}.tmp");
    let mut file = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let handle = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)
                .map_err(|error| HostError::Io(io_text(&tmp, &error)))?;
            handle
                .set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|error| HostError::Io(io_text(&tmp, &error)))?;
            handle
        }
        #[cfg(not(unix))]
        {
            std::fs::File::create(&tmp).map_err(|error| HostError::Io(io_text(&tmp, &error)))?
        }
    };
    file.write_all(data).map_err(io)?;
    file.flush().map_err(io)?;
    file.sync_all().map_err(io)?;
    drop(file);
    std::fs::rename(&tmp, path).map_err(io)?;
    fsync_parent(path)
}

/// Make a rename or removal in `dir` durable. Windows cannot open a directory, so there it is a no-op.
pub(crate) fn fsync_dir(dir: &str) -> Result<(), HostError> {
    #[cfg(unix)]
    {
        let dir = if dir.is_empty() { "." } else { dir };
        std::fs::File::open(dir).and_then(|handle| handle.sync_all()).map_err(|error| HostError::Io(io_text(dir, &error)))
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

fn fsync_parent(path: &str) -> Result<(), HostError> {
    fsync_dir(&std::path::Path::new(path).parent().map_or_else(String::new, |dir| dir.to_string_lossy().into_owned()))
}

/// `os.path.abspath`: joined to the working directory and normalised lexically, no symlink resolved.
pub(crate) fn abspath(path: &str) -> String {
    use std::path::Component;
    let given = std::path::Path::new(path);
    let joined = if given.is_absolute() {
        given.to_path_buf()
    } else {
        std::env::current_dir().map(|dir| dir.join(given)).unwrap_or_else(|_| given.to_path_buf())
    };
    let mut out = std::path::PathBuf::new();
    for component in joined.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !matches!(out.components().next_back(), None | Some(Component::RootDir)) {
                    out.pop();
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out.to_string_lossy().into_owned()
}

// ----------------------------------------------------------------- fault injection

/// The write of an install file that fails once, for the tests of a failed write at a site a whole file cannot be
/// made unwritable for, since an earlier write of the same file in the same call has to take. Only with the
/// `test-support` feature, which the crate's own tests turn on and no build of it does.
#[cfg(feature = "test-support")]
pub mod fault {
    use std::cell::RefCell;

    thread_local! {
        static ARMED: RefCell<Option<(String, usize)>> = const { RefCell::new(None) };
        static CUT: RefCell<Option<usize>> = const { RefCell::new(None) };
    }

    /// A power cut: the `nth` write from now (1 for the next) and every write after it do not reach the store, on
    /// this thread, until `restore`. The writes before it took, so the store holds what a cut there leaves.
    pub fn cut(nth: usize) {
        CUT.with(|cut| *cut.borrow_mut() = Some(nth));
    }

    /// The power is back: no write is cut any more.
    pub fn restore() {
        CUT.with(|cut| *cut.borrow_mut() = None);
    }

    /// Whether a cut has come, so nothing reaches the store, a removal neither.
    pub(crate) fn is_cut() -> bool {
        CUT.with(|cut| *cut.borrow() == Some(0))
    }

    pub(crate) fn cut_off() -> bool {
        CUT.with(|cut| {
            let mut cut = cut.borrow_mut();
            match cut.as_mut() {
                Some(left) if *left <= 1 => {
                    *left = 0;
                    true
                }
                Some(left) => {
                    *left -= 1;
                    false
                }
                None => false,
            }
        })
    }

    /// The `nth` write from now (1 for the next) of a path that ends with `suffix` fails, once, on this thread.
    pub fn fail_write(suffix: &str, nth: usize) {
        ARMED.with(|armed| *armed.borrow_mut() = Some((suffix.to_string(), nth)));
    }

    /// Whether a failure is still armed, so the armed write has not come.
    pub fn pending() -> bool {
        ARMED.with(|armed| armed.borrow().is_some())
    }

    pub(crate) fn fails(path: &str) -> bool {
        ARMED.with(|armed| {
            let mut armed = armed.borrow_mut();
            match armed.as_mut() {
                Some((suffix, nth)) if path.ends_with(suffix.as_str()) => {
                    *nth -= 1;
                    let now = *nth == 0;
                    if now {
                        *armed = None;
                    }
                    now
                }
                _ => false,
            }
        })
    }
}
