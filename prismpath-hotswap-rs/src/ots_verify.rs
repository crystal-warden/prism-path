// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! An OpenTimestamps proof file, read in process: the twin of `prismpath/ledgers/ots_proof.py`, whose
//! module documentation says what a verdict claims and what it leaves to a Bitcoin node. A proof is the magic, a
//! version of 1, a sha256 file hash operation and its digest, then a tree of operations ending in attestations.
//! The reader takes sha256, append, prepend and hexlify and refuses any other operation by name, so a proof is
//! never read around a path it could not follow.
//!
//! Every refusal reason is the Python word for word, and `tests/test_verify_proofs_cross_language.rs` holds the two
//! to the frozen corpus `verify_proofs.json`.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const MAGIC: &[u8] = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94";
const VERSION: u64 = 1;
const OPERATION_SHA256: u8 = 0x08;
const OPERATION_APPEND: u8 = 0xF0;
const OPERATION_PREPEND: u8 = 0xF1;
const OPERATION_HEXLIFY: u8 = 0xF3;
const TAG_ATTESTATION: u8 = 0x00;
const TAG_MORE: u8 = 0xFF;
const BITCOIN_TAG: [u8; 8] = [0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01];
const PENDING_TAG: [u8; 8] = [0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e];
/// The longest message an operation may produce, and the longest operand.
const MAX_MESSAGE: usize = 4096;
const MAX_PAYLOAD: usize = 8192;
const MAX_URI: usize = 1000;
const MAX_DEPTH: usize = 256;
const URI_CHARACTERS: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_/:";

pub const COMPLETE: &str = "complete";
pub const PENDING: &str = "pending";
pub const REFUSED: &str = "refused";

/// One attestation a proof holds, in file order. `commitment` is the message the path reached, as hex.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Attestation {
    Bitcoin { height: u64, commitment: String },
    Pending { uri: String, commitment: String },
    Unknown { tag: String, commitment: String },
}

impl Attestation {
    pub fn to_json(&self) -> Value {
        match self {
            Attestation::Bitcoin { height, commitment } => json!({"kind": "bitcoin", "height": height, "commitment": commitment}),
            Attestation::Pending { uri, commitment } => json!({"kind": "pending", "uri": uri, "commitment": commitment}),
            Attestation::Unknown { tag, commitment } => json!({"kind": "unknown", "tag": tag, "commitment": commitment}),
        }
    }
}

struct Reader<'a> {
    data: &'a [u8],
    position: usize,
}

const ENDS_EARLY: &str = "the proof ends before the structure it began is complete";

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], String> {
        let end = self.position.checked_add(count).filter(|end| *end <= self.data.len()).ok_or_else(|| ENDS_EARLY.to_string())?;
        let chunk = &self.data[self.position..end];
        self.position = end;
        Ok(chunk)
    }

    fn byte(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn varuint(&mut self) -> Result<u64, String> {
        let (mut value, mut shift) = (0u64, 0u32);
        for _ in 0..9 {
            let current = self.byte()?;
            value |= u64::from(current & 0x7F) << shift;
            if current & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
        }
        Err("a variable length integer in the proof is longer than 9 bytes".to_string())
    }

    fn varbytes(&mut self, limit: usize, what: &str) -> Result<&'a [u8], String> {
        let length = self.varuint()?;
        if length > limit as u64 {
            return Err(format!("{what} is {length} bytes, more than the {limit} allowed"));
        }
        self.take(length as usize)
    }

    fn at_end(&self) -> bool {
        self.position == self.data.len()
    }
}

fn apply(operation: u8, operand: &[u8], message: &[u8]) -> Result<Vec<u8>, String> {
    let result = match operation {
        OPERATION_SHA256 => Sha256::digest(message).to_vec(),
        OPERATION_APPEND => [message, operand].concat(),
        OPERATION_PREPEND => [operand, message].concat(),
        _ => hex::encode(message).into_bytes(),
    };
    if result.len() > MAX_MESSAGE {
        return Err(format!("an operation produces {} bytes, more than the {MAX_MESSAGE} allowed", result.len()));
    }
    Ok(result)
}

fn attestation(reader: &mut Reader, message: &[u8]) -> Result<Attestation, String> {
    let tag = reader.take(8)?;
    let mut payload = Reader { data: reader.varbytes(MAX_PAYLOAD, "an attestation payload")?, position: 0 };
    let commitment = hex::encode(message);
    let found = if tag == BITCOIN_TAG {
        Attestation::Bitcoin { height: payload.varuint()?, commitment }
    } else if tag == PENDING_TAG {
        let uri = payload.varbytes(MAX_URI, "a calendar address")?;
        if uri.is_empty() || uri.iter().any(|code| !code.is_ascii() || !URI_CHARACTERS.contains(char::from(*code))) {
            return Err("a calendar address is empty or holds a character outside the allowed set".to_string());
        }
        Attestation::Pending { uri: String::from_utf8_lossy(uri).into_owned(), commitment }
    } else {
        return Ok(Attestation::Unknown { tag: hex::encode(tag), commitment });
    };
    if !payload.at_end() {
        return Err("an attestation payload holds bytes past what its kind defines".to_string());
    }
    Ok(found)
}

fn timestamp(reader: &mut Reader, message: &[u8], depth: usize, found: &mut Vec<Attestation>) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err(format!("the proof's operations nest deeper than {MAX_DEPTH}"));
    }
    let mut tag = reader.byte()?;
    loop {
        let more = tag == TAG_MORE;
        if more {
            tag = reader.byte()?;
        }
        match tag {
            TAG_ATTESTATION => found.push(attestation(reader, message)?),
            OPERATION_SHA256 | OPERATION_HEXLIFY => timestamp(reader, &apply(tag, &[], message)?, depth + 1, found)?,
            OPERATION_APPEND | OPERATION_PREPEND => {
                let operand = reader.varbytes(MAX_MESSAGE, "an operand")?;
                if operand.is_empty() {
                    return Err("an append or prepend operand is empty".to_string());
                }
                timestamp(reader, &apply(tag, operand, message)?, depth + 1, found)?;
            }
            other => return Err(format!("the proof uses operation 0x{other:02x}, which this reader does not take")),
        }
        if !more {
            return Ok(());
        }
        tag = reader.byte()?;
    }
}

/// The digest the proof starts from as hex and its attestations in file order, or the refusal reason.
pub fn read_proof(data: &[u8]) -> Result<(String, Vec<Attestation>), String> {
    let mut reader = Reader { data, position: 0 };
    if reader.take(MAGIC.len())? != MAGIC {
        return Err("not an OpenTimestamps proof: the magic bytes are wrong".to_string());
    }
    let version = reader.varuint()?;
    if version != VERSION {
        return Err(format!("the proof is version {version} and this reader takes version {VERSION}"));
    }
    let hash_operation = reader.byte()?;
    if hash_operation != OPERATION_SHA256 {
        return Err(format!("the proof's file hash operation 0x{hash_operation:02x} is not sha256"));
    }
    let digest = reader.take(32)?;
    let mut found = Vec::new();
    timestamp(&mut reader, digest, 0, &mut found)?;
    if !reader.at_end() {
        return Err("the proof has bytes after its last attestation".to_string());
    }
    Ok((hex::encode(digest), found))
}

/// What the proof says about `file_bytes`, the file `ots stamp` was given, as the Python verdict: `status`,
/// `reason` and, unless refused, `attestations`.
pub fn verify_proof(data: &[u8], file_bytes: &[u8]) -> Value {
    let refused = |reason: &str| json!({"status": REFUSED, "reason": reason});
    let (digest, found) = match read_proof(data) {
        Ok(read) => read,
        Err(reason) => return refused(&reason),
    };
    if digest != hex::encode(Sha256::digest(file_bytes)) {
        return refused("the proof is for another file than the one given");
    }
    let bitcoin = found.iter().any(|item| matches!(item, Attestation::Bitcoin { .. }));
    let pending = found.iter().any(|item| matches!(item, Attestation::Pending { .. }));
    if !bitcoin && !pending {
        return refused("the proof carries no Bitcoin or calendar attestation");
    }
    let attestations: Vec<Value> = found.iter().map(Attestation::to_json).collect();
    json!({"status": if bitcoin { COMPLETE } else { PENDING }, "reason": null, "attestations": attestations})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proof(tree: &[u8]) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        bytes.extend([1, OPERATION_SHA256]);
        bytes.extend(Sha256::digest(b"file"));
        bytes.extend(tree);
        bytes
    }

    #[test]
    fn a_height_is_a_little_endian_variable_length_integer() {
        let mut tree = vec![TAG_ATTESTATION];
        tree.extend(BITCOIN_TAG);
        tree.extend([3, 0xE5, 0x8E, 0x26]); // 624485
        let (_, found) = read_proof(&proof(&tree)).unwrap();
        assert!(matches!(&found[0], Attestation::Bitcoin { height: 624485, .. }));
    }

    #[test]
    fn a_proof_for_other_bytes_is_refused_by_name() {
        let mut tree = vec![TAG_ATTESTATION];
        tree.extend(PENDING_TAG);
        tree.extend([4, 3]);
        tree.extend(b"a:b");
        let verdict = verify_proof(&proof(&tree), b"another");
        assert_eq!(verdict["status"], REFUSED);
        assert_eq!(verify_proof(&proof(&tree), b"file")["status"], PENDING);
    }
}
