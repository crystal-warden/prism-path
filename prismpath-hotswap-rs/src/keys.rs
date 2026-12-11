// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Ed25519 key files and the signer port, the Rust twin of `prismpath/onion/keys.py`.
//!
//! A private key is a PKCS8 PEM file with no password, the file `swap keygen` and `ledger keygen` write and
//! `cryptography` reads, so one key file works in both runtimes. A public key is a file of its 32 raw bytes.
//! Python makes no check of a key file's mode when it reads one, and neither does this module; the mode is
//! set when a key is written (0600) and by nothing after.
//!
//! Two generators are kept apart on purpose (`keygen`). An authority key is replaced when generated again
//! under its name. An instance key is never replaced, because the statements an old instance key signed
//! verify only against it.
//!
//! Anything that signs does so through the [`Signer`] port, so a key held by a signer daemon can stand where
//! a key read from a file does.

use crate::sha256_hex;
use ed25519_dalek::{Signer as DalekSigner, SigningKey};
use std::fmt;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// A key could not be read, written or used.
#[derive(Debug)]
pub enum KeyError {
    /// The file could not be read or written.
    Io(std::io::Error),
    /// The file is not an unencrypted PKCS8 Ed25519 private key in PEM.
    NotAnEd25519Key(String),
    /// A public key file is not exactly 32 bytes.
    BadPublicKey(String),
    /// A key under the name exists and an instance key is never replaced.
    WontReplace(PathBuf),
    /// The signer could not sign, such as a daemon that did not answer.
    Signing(String),
}

impl fmt::Display for KeyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyError::Io(error) => write!(formatter, "{error}"),
            KeyError::NotAnEd25519Key(path) => write!(formatter, "{path}: not a PKCS8 PEM Ed25519 private key"),
            KeyError::BadPublicKey(reason) => write!(formatter, "{reason}"),
            KeyError::WontReplace(path) => write!(
                formatter,
                "refusing to replace an existing key (statements it signed verify only against it); choose another --name or --out: {}",
                path.display()
            ),
            KeyError::Signing(reason) => write!(formatter, "{reason}"),
        }
    }
}

impl std::error::Error for KeyError {}

impl From<std::io::Error> for KeyError {
    fn from(error: std::io::Error) -> Self {
        KeyError::Io(error)
    }
}

/// Whatever signs: `prismpath.ports.keys.Signer`. A file key signs in this process, a daemon key asks a
/// daemon, and the caller cannot tell which.
pub trait Signer: Send {
    /// The 32 raw bytes of the public key.
    fn public_raw(&self) -> [u8; 32];
    /// The Ed25519 signature of `message`, 64 bytes.
    fn sign(&self, message: &[u8]) -> Result<[u8; 64], KeyError>;
    /// sha256 hex of the public key: the identity of a key in every manifest, envelope and statement.
    fn key_id(&self) -> String {
        sha256_hex(&self.public_raw())
    }
    /// The first 16 hex characters of the key id, the short form people compare.
    fn fingerprint(&self) -> String {
        self.key_id()[..16].to_string()
    }
}

/// A signer holding its private key in this process. It never renders its private half: `Debug` shows the
/// fingerprint.
pub struct FileKey {
    private: SigningKey,
}

impl FileKey {
    pub fn from_signing_key(private: SigningKey) -> FileKey {
        FileKey { private }
    }

    /// The key whose private half is the 32 byte `seed`: the fixed test key.
    pub fn from_seed(seed: &[u8; 32]) -> FileKey {
        FileKey { private: SigningKey::from_bytes(seed) }
    }

    /// Read the PKCS8 PEM private key at `path`.
    pub fn load(path: impl AsRef<Path>) -> Result<FileKey, KeyError> {
        let path = path.as_ref();
        let bytes = std::fs::read(path)?;
        parse_private_pem(&bytes)
            .map(FileKey::from_signing_key)
            .ok_or_else(|| KeyError::NotAnEd25519Key(path.display().to_string()))
    }

    /// The `ed25519_dalek` key, for the code that signs with it directly.
    pub fn signing_key(&self) -> &SigningKey {
        &self.private
    }
}

impl Signer for FileKey {
    fn public_raw(&self) -> [u8; 32] {
        self.private.verifying_key().to_bytes()
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; 64], KeyError> {
        Ok(self.private.sign(message).to_bytes())
    }
}

impl fmt::Debug for FileKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "FileKey(fingerprint={:?})", self.fingerprint())
    }
}

const PEM_BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
const PEM_END: &str = "-----END PRIVATE KEY-----";
const BASE64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let word = chunk.iter().enumerate().fold(0u32, |word, (place, byte)| word | u32::from(*byte) << (16 - 8 * place));
        for place in 0..4 {
            if place <= chunk.len() {
                text.push(BASE64_ALPHABET[(word >> (18 - 6 * place) & 63) as usize] as char);
            } else {
                text.push('=');
            }
        }
    }
    text
}

/// The PKCS8 PEM of an Ed25519 private key, byte for byte what `cryptography` writes with
/// `Encoding.PEM`, `PrivateFormat.PKCS8` and `NoEncryption`: the RFC 8410 version 1 structure, base64 in
/// lines of 64, and a line feed after the end line.
pub fn private_pem(seed: &[u8; 32]) -> String {
    let mut der = PKCS8_ED25519.to_vec();
    der.extend_from_slice(seed);
    let body = base64_encode(&der);
    let mut text = String::from(PEM_BEGIN);
    text.push('\n');
    for line in body.as_bytes().chunks(64) {
        text.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        text.push('\n');
    }
    text.push_str(PEM_END);
    text.push('\n');
    text
}

/// The DER of a PKCS8 Ed25519 private key before its 32 byte seed (RFC 8410).
pub(crate) const PKCS8_ED25519: [u8; 16] = [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];

/// Where `needle` first starts in `haystack`.
pub(crate) fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

/// The DER of each `PRIVATE KEY` block of a PEM text, each block read on its own, so a private key block
/// beside a public one is still found. A `-----BEGIN` with no label line or no matching end line is passed
/// over and the scan goes on after it, so it hides no block that follows. The header lines of RFC 1421 a
/// block may open with, up to the blank line after them, are skipped, and whitespace in the base64 is too.
pub(crate) fn pem_private_blocks(text: &[u8]) -> Vec<Vec<u8>> {
    const BEGIN: &[u8] = b"-----BEGIN ";
    const DASHES: &[u8] = b"-----";
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = find(rest, BEGIN) {
        let after = &rest[start + BEGIN.len()..];
        let next = &rest[start + 1..]; // where the scan goes on when this is no block
        let Some(label_end) = find(after, DASHES).filter(|end| !after[..*end].contains(&b'\n')) else {
            rest = next;
            continue;
        };
        let label = &after[..label_end];
        let body = &after[label_end + DASHES.len()..];
        let end_marker = [b"-----END ".as_slice(), label, DASHES].concat();
        let Some(end) = find(body, &end_marker) else {
            rest = next;
            continue;
        };
        if label.ends_with(b"PRIVATE KEY") {
            if let Some(der) = base64_decode(&pem_base64(&body[..end])) {
                out.push(der);
            }
        }
        rest = &body[end + end_marker.len()..];
    }
    out
}

/// The base64 of a PEM block's body: its RFC 1421 header lines, when its first line is one, are dropped up to
/// and with the blank line that ends them, and every whitespace byte is dropped.
fn pem_base64(body: &[u8]) -> Vec<u8> {
    let lines: Vec<&[u8]> = body.split(|byte| *byte == b'\n').map(|line| line.strip_suffix(b"\r").unwrap_or(line)).collect();
    let first = lines.iter().position(|line| !line.iter().all(u8::is_ascii_whitespace)).unwrap_or(lines.len());
    let headed = lines.get(first).is_some_and(|line| line.contains(&b':'));
    let from = if headed {
        lines[first..].iter().position(|line| line.iter().all(u8::is_ascii_whitespace)).map_or(lines.len(), |blank| first + blank + 1)
    } else {
        first
    };
    lines[from.min(lines.len())..].concat().into_iter().filter(|byte| !byte.is_ascii_whitespace()).collect()
}

/// The seed of a PKCS8 Ed25519 private key (RFC 8410), version 1, or version 2 with its public key after it.
pub(crate) fn pkcs8_seed(der: &[u8]) -> Option<[u8; 32]> {
    let v1 = der.len() == 48 && der[..16] == PKCS8_ED25519;
    let mut v2_head = PKCS8_ED25519;
    v2_head[1] = 0x51;
    v2_head[4] = 0x01;
    let v2 = der.len() == 83 && der[..16] == v2_head && der[48..51] == [0x81, 0x21, 0x00];
    if !(v1 || v2) {
        return None;
    }
    let seed: [u8; 32] = der[16..48].try_into().ok()?;
    if v2 && SigningKey::from_bytes(&seed).verifying_key().to_bytes()[..] != der[51..] {
        return None;
    }
    Some(seed)
}

/// Standard base64 with padding, or None.
fn base64_decode(bytes: &[u8]) -> Option<Vec<u8>> {
    let value = |byte: u8| match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    };
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let pad = chunk.iter().rev().take_while(|byte| **byte == b'=').count();
        if pad > 2 {
            return None;
        }
        let mut word = 0u32;
        for byte in &chunk[..4 - pad] {
            word = word << 6 | u32::from(value(*byte)?);
        }
        word <<= 6 * pad as u32;
        let three = [(word >> 16) as u8, (word >> 8) as u8, word as u8];
        out.extend_from_slice(&three[..3 - pad]);
    }
    Some(out)
}

/// The key in the first private key block of a PEM file, or `None` for a file with no such block, a block
/// that is not Ed25519 and an encrypted one. An old style key file that holds a raw 32 byte seed is not read:
/// the key files PrismPath writes are PEM.
pub fn parse_private_pem(bytes: &[u8]) -> Option<SigningKey> {
    let der = pem_private_blocks(bytes).into_iter().next()?;
    pkcs8_seed(&der).map(|seed| SigningKey::from_bytes(&seed))
}

/// A raw 32 byte public key file, as `keygen` writes it.
pub fn load_public(path: impl AsRef<Path>) -> Result<[u8; 32], KeyError> {
    let path = path.as_ref();
    let bytes = std::fs::read(path)?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| KeyError::BadPublicKey(format!("{}: not a raw 32 byte Ed25519 public key ({} bytes)", path.display(), bytes.len())))
}

/// Whether a key already under the name is replaced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Replace {
    /// An authority key: generated again under its name, the old file overwritten.
    Yes,
    /// An instance key: a file under the name, private or public, refuses the whole call before anything is
    /// generated.
    Never,
}

/// What `keygen` made. It never holds private material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyFiles {
    pub private: PathBuf,
    pub public: PathBuf,
    pub key_id: String,
    pub fingerprint: String,
}

/// Generate a keypair: `<name>.key` (PKCS8 PEM, mode 0600) and `<name>.pub` (raw 32 bytes) in `out_dir`.
/// As in the reference, the mode is given when the private file is created, so an overwritten authority key
/// keeps the mode it had, and the public file takes the umask.
pub fn keygen(out_dir: impl AsRef<Path>, name: &str, replace: Replace) -> Result<KeyFiles, KeyError> {
    let seed: [u8; 32] = rand::random();
    keygen_from_seed(out_dir, name, replace, &seed)
}

/// `keygen` for a key whose seed the caller holds: the fixed test key, and the way a parity test makes the
/// file both runtimes can compare.
pub fn keygen_from_seed(out_dir: impl AsRef<Path>, name: &str, replace: Replace, seed: &[u8; 32]) -> Result<KeyFiles, KeyError> {
    let out_dir = out_dir.as_ref();
    std::fs::create_dir_all(out_dir)?;
    let private_path = out_dir.join(format!("{name}.key"));
    let public_path = out_dir.join(format!("{name}.pub"));
    if replace == Replace::Never {
        for path in [&private_path, &public_path] {
            if path.symlink_metadata().is_ok() {
                return Err(KeyError::WontReplace(path.clone()));
            }
        }
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).mode(0o600);
    if replace == Replace::Never {
        options.create_new(true);
    } else {
        options.create(true).truncate(true);
    }
    options.open(&private_path)?.write_all(private_pem(seed).as_bytes())?;
    let public = SigningKey::from_bytes(seed).verifying_key().to_bytes();
    std::fs::write(&public_path, public)?;
    let key_id = sha256_hex(&public);
    Ok(KeyFiles { private: private_path, public: public_path, fingerprint: key_id[..16].to_string(), key_id })
}

/// Refuse an instance key that is also a policy authority key: the key that authorizes policy must not be the
/// key that attests what the deployment recorded under it. `root_statement.check_separation`, over the port.
pub fn check_separation(instance_key: Option<&dyn Signer>, authority_key_ids: &[String]) -> Result<(), String> {
    crate::root_statement::check_separation(instance_key.map(|key| key.key_id()).as_deref(), authority_key_ids)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pp_keys_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn the_pem_is_the_one_cryptography_writes() {
        // The key of RFC 8410 section 10.3, in the text `cryptography` writes for it.
        let seed: [u8; 32] = hex::decode("d4ee72dbf913584ad5b6d8f1f769f8ad3afe7c28cbf1d4fbe097a88f44755842").unwrap().try_into().unwrap();
        assert_eq!(
            private_pem(&seed),
            "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n-----END PRIVATE KEY-----\n"
        );
    }

    #[test]
    fn a_pem_reads_back_and_a_raw_seed_does_not() {
        let seed = [9u8; 32];
        let key = parse_private_pem(private_pem(&seed).as_bytes()).unwrap();
        assert_eq!(key.to_bytes(), seed);
        assert!(parse_private_pem(&seed).is_none());
        assert!(parse_private_pem(b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n").is_none());
        assert!(parse_private_pem(b"").is_none());
    }

    #[test]
    fn an_instance_key_is_never_replaced_and_an_authority_key_is() {
        let dir = scratch("replace");
        let first = keygen(&dir, "instance", Replace::Never).unwrap();
        assert_eq!(first.fingerprint, first.key_id[..16]);
        assert_eq!(std::fs::metadata(&first.private).unwrap().permissions().mode() & 0o777, 0o600);
        let before = std::fs::read(&first.private).unwrap();
        assert!(matches!(keygen(&dir, "instance", Replace::Never), Err(KeyError::WontReplace(_))));
        assert_eq!(std::fs::read(&first.private).unwrap(), before);
        // a lone public file is enough to refuse, and nothing is written
        std::fs::remove_file(&first.private).unwrap();
        assert!(matches!(keygen(&dir, "instance", Replace::Never), Err(KeyError::WontReplace(_))));
        assert!(!first.private.exists());
        let second = keygen(&dir, "authority", Replace::Yes).unwrap();
        let third = keygen(&dir, "authority", Replace::Yes).unwrap();
        assert_ne!(second.key_id, third.key_id);
        assert_eq!(FileKey::load(&third.private).unwrap().key_id(), third.key_id);
        assert_eq!(sha256_hex(&load_public(&third.public).unwrap()), third.key_id);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_public_file_that_is_not_32_bytes_is_refused() {
        let dir = scratch("public");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("short.pub"), [1u8; 31]).unwrap();
        assert!(matches!(load_public(dir.join("short.pub")), Err(KeyError::BadPublicKey(_))));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_key_never_shows_its_private_half() {
        let key = FileKey::from_seed(&[3u8; 32]);
        let shown = format!("{key:?}");
        assert!(shown.contains(&key.fingerprint()));
        assert!(!shown.contains("0303"));
    }

    #[test]
    fn separation_refuses_an_authority_key_as_the_instance_key() {
        let key = FileKey::from_seed(&[4u8; 32]);
        assert!(check_separation(Some(&key), &[key.key_id()]).unwrap_err().contains(&key.fingerprint()));
        assert!(check_separation(Some(&key), &["other".to_string()]).is_ok());
        assert!(check_separation(None, &[key.key_id()]).is_ok());
    }
}
