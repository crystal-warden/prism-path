// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The part of an X.509 certificate the gateway's identity checks read (RFC 5280, X509-SVID), by hand.
//!
//! The Python gateway uses the `cryptography` package for this. The crate carries no X.509 library, and a workload
//! identity needs a few members only: the version, the two names, the validity, the public key, the three extensions
//! the SVID rules name and the signature. The reader is strict DER (definite lengths in their shortest form, one byte
//! tags, nothing after the certificate), so a certificate it reads is its own canonical encoding, which is what
//! Python checks of a CA certificate by encoding it again.
//!
//! Signatures verify for ECDSA with P-256 and SHA-256, and for Ed25519. A certificate signed with anything else reads
//! and never verifies, so a chain through it fails closed (DIVERGENCES.md).

use p256::ecdsa::signature::Verifier;

const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_SUBJECT_ALTERNATIVE_NAME: &[u8] = &[0x55, 0x1d, 0x11];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];

const TAG_BOOLEAN: u8 = 0x01;
const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_UTC_TIME: u8 = 0x17;
const TAG_GENERALIZED_TIME: u8 = 0x18;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_VERSION: u8 = 0xa0;
const TAG_EXTENSIONS: u8 = 0xa3;

/// One DER element: its tag, its content and the bytes after it.
fn element(input: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    let (tag, rest) = input.split_first().ok_or("a certificate is cut short")?;
    if tag & 0x1f == 0x1f {
        return Err("a multi byte tag".into());
    }
    let (first, rest) = rest.split_first().ok_or("a certificate is cut short")?;
    let (length, rest) = if first & 0x80 == 0 {
        (usize::from(*first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || rest.len() < count || rest[0] == 0 {
            return Err("a length that is not definite and shortest".into());
        }
        let length = rest[..count].iter().fold(0usize, |value, byte| (value << 8) | usize::from(*byte));
        if length < 0x80 {
            return Err("a length that is not definite and shortest".into());
        }
        (length, &rest[count..])
    };
    if rest.len() < length {
        return Err("a certificate is cut short".into());
    }
    Ok((*tag, &rest[..length], &rest[length..]))
}

/// The element with `tag` at the start of `input`: its content and the rest.
fn expect(input: &[u8], tag: u8) -> Result<(&[u8], &[u8]), String> {
    let (found, content, rest) = element(input)?;
    if found != tag {
        return Err(format!("expected tag {tag:#x}, found {found:#x}"));
    }
    Ok((content, rest))
}

/// The whole encoding of the element at the start of `input`, and the rest.
fn whole(input: &[u8]) -> Result<(&[u8], &[u8]), String> {
    let (_tag, _content, rest) = element(input)?;
    Ok(input.split_at(input.len() - rest.len()))
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let day_of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn read_time(tag: u8, content: &[u8]) -> Result<i64, String> {
    let text = std::str::from_utf8(content).map_err(|_| "a time that is not ASCII")?;
    let digits = text.strip_suffix('Z').ok_or("a time that does not end in Z")?;
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("a time that is not digits".into());
    }
    let (year, rest) = match (tag, digits.len()) {
        (TAG_UTC_TIME, 12) => {
            let short: i64 = digits[..2].parse().map_err(|_| "a time")?;
            (if short >= 50 { 1900 + short } else { 2000 + short }, &digits[2..])
        }
        (TAG_GENERALIZED_TIME, 14) => (digits[..4].parse::<i64>().map_err(|_| "a time")?, &digits[4..]),
        _ => return Err("a time of another form".into()),
    };
    let part = |from: usize| rest[from..from + 2].parse::<i64>().map_err(|_| "a time".to_string());
    let (month, day, hour, minute, second) = (part(0)?, part(2)?, part(4)?, part(6)?, part(8)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return Err("a time out of range".into());
    }
    Ok(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second)
}

/// An extension of a certificate.
#[derive(Debug, Clone)]
pub struct Extension {
    pub oid: Vec<u8>,
    pub critical: bool,
    pub value: Vec<u8>,
}

/// The key usage bits the SVID rules name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyUsage {
    pub digital_signature: bool,
    pub key_cert_sign: bool,
    pub crl_sign: bool,
}

/// The public key of a certificate, in a form this module can verify with.
#[derive(Debug, Clone)]
pub enum PublicKey {
    P256(Vec<u8>),
    Ed25519([u8; 32]),
    /// A key of another algorithm: it reads and never verifies.
    Unsupported,
}

/// A certificate read as strict DER.
#[derive(Debug, Clone)]
pub struct Certificate {
    pub der: Vec<u8>,
    pub version_three: bool,
    pub issuer: Vec<u8>,
    pub subject: Vec<u8>,
    pub not_before: i64,
    pub not_after: i64,
    pub public_key: PublicKey,
    pub extensions: Vec<Extension>,
    to_be_signed: Vec<u8>,
    signature_algorithm: Vec<u8>,
    signature: Vec<u8>,
}

fn public_key_of(info: &[u8]) -> Result<PublicKey, String> {
    let (content, _) = expect(info, TAG_SEQUENCE)?;
    let (algorithm, rest) = expect(content, TAG_SEQUENCE)?;
    let (bits, rest) = expect(rest, TAG_BIT_STRING)?;
    if !rest.is_empty() || bits.first() != Some(&0) {
        return Err("a subject public key".into());
    }
    let key = &bits[1..];
    let (oid, parameters) = expect(algorithm, TAG_OID)?;
    Ok(match (oid, parameters) {
        (OID_EC_PUBLIC_KEY, parameters) if expect(parameters, TAG_OID).is_ok_and(|(curve, tail)| curve == OID_PRIME256V1 && tail.is_empty()) => {
            PublicKey::P256(key.to_vec())
        }
        (OID_ED25519, []) => <[u8; 32]>::try_from(key).map_or(PublicKey::Unsupported, PublicKey::Ed25519),
        _ => PublicKey::Unsupported,
    })
}

fn read_extensions(content: &[u8]) -> Result<Vec<Extension>, String> {
    let (list, rest) = expect(content, TAG_SEQUENCE)?;
    if !rest.is_empty() {
        return Err("bytes after the extensions".into());
    }
    let mut out: Vec<Extension> = Vec::new();
    let mut remaining = list;
    while !remaining.is_empty() {
        let (item, tail) = expect(remaining, TAG_SEQUENCE)?;
        remaining = tail;
        let (oid, item) = expect(item, TAG_OID)?;
        let (critical, item) = match element(item)? {
            (TAG_BOOLEAN, [flag], rest) => (*flag == 0xff, rest),
            (TAG_BOOLEAN, _, _) => return Err("a boolean".into()),
            _ => (false, item),
        };
        let (value, item) = expect(item, TAG_OCTET_STRING)?;
        if !item.is_empty() || out.iter().any(|held| held.oid == oid) {
            return Err("an extension that is malformed or listed twice".into());
        }
        out.push(Extension { oid: oid.to_vec(), critical, value: value.to_vec() });
    }
    Ok(out)
}

impl Certificate {
    /// The certificate in `der`, which must be that DER and nothing more.
    pub fn parse(der: &[u8]) -> Result<Certificate, String> {
        let (content, rest) = expect(der, TAG_SEQUENCE)?;
        if !rest.is_empty() {
            return Err("bytes after the certificate".into());
        }
        let (tbs_whole, after_tbs) = whole(content)?;
        let (tbs, _) = expect(tbs_whole, TAG_SEQUENCE)?;
        let (algorithm_whole, after_algorithm) = whole(after_tbs)?;
        let (signature_bits, trailing) = expect(after_algorithm, TAG_BIT_STRING)?;
        if !trailing.is_empty() || signature_bits.first() != Some(&0) {
            return Err("a signature".into());
        }
        let mut cursor = tbs;
        let version_three = match element(cursor)? {
            (TAG_VERSION, inner, rest) => {
                let (number, tail) = expect(inner, TAG_INTEGER)?;
                if !tail.is_empty() || !matches!(number, [0] | [1] | [2]) {
                    return Err("a version".into());
                }
                cursor = rest;
                number == [2]
            }
            _ => false,
        };
        let (_serial, cursor) = expect(cursor, TAG_INTEGER)?;
        let (inner_algorithm, cursor) = whole(cursor)?;
        let (issuer, cursor) = whole(cursor)?;
        let (validity, cursor) = expect(cursor, TAG_SEQUENCE)?;
        let (subject, cursor) = whole(cursor)?;
        let (key_info, mut cursor) = whole(cursor)?;
        let (first_tag, first, rest) = element(validity)?;
        let (second_tag, second, tail) = element(rest)?;
        if !tail.is_empty() {
            return Err("a validity".into());
        }
        let mut extensions = Vec::new();
        while !cursor.is_empty() {
            let (tag, inner, rest) = element(cursor)?;
            cursor = rest;
            match tag {
                TAG_EXTENSIONS if version_three && rest.is_empty() => extensions = read_extensions(inner)?,
                0xa1 | 0xa2 => {} // unique identifiers
                _ => return Err("a member of the certificate this reader does not know, or extensions where there can be none".into()),
            }
        }
        if inner_algorithm != algorithm_whole {
            return Err("two signature algorithms that differ".into());
        }
        Ok(Certificate {
            der: der.to_vec(),
            version_three,
            issuer: issuer.to_vec(),
            subject: subject.to_vec(),
            not_before: read_time(first_tag, first)?,
            not_after: read_time(second_tag, second)?,
            public_key: public_key_of(key_info)?,
            extensions,
            to_be_signed: tbs_whole.to_vec(),
            signature_algorithm: algorithm_whole.to_vec(),
            signature: signature_bits[1..].to_vec(),
        })
    }

    fn extension(&self, oid: &[u8]) -> Option<&Extension> {
        self.extensions.iter().find(|held| held.oid == oid)
    }

    /// `(cA, pathLenConstraint)` of the basic constraints, or None when the certificate has none.
    pub fn basic_constraints(&self) -> Result<Option<(bool, Option<u64>)>, String> {
        let Some(extension) = self.extension(OID_BASIC_CONSTRAINTS) else { return Ok(None) };
        let (content, rest) = expect(&extension.value, TAG_SEQUENCE)?;
        if !rest.is_empty() {
            return Err("basic constraints".into());
        }
        let (authority, content) = if content.is_empty() {
            (false, content) // cA false is the default and is not written
        } else {
            match element(content)? {
                (TAG_BOOLEAN, [flag], rest) => (*flag == 0xff, rest),
                (TAG_BOOLEAN, _, _) => return Err("basic constraints".into()),
                _ => (false, content),
            }
        };
        let length = if content.is_empty() {
            None
        } else {
            let (number, tail) = expect(content, TAG_INTEGER)?;
            if !tail.is_empty() || number.len() > 4 || number.first().is_some_and(|byte| byte & 0x80 != 0) {
                return Err("basic constraints".into());
            }
            Some(number.iter().fold(0u64, |value, byte| (value << 8) | u64::from(*byte)))
        };
        Ok(Some((authority, length)))
    }

    /// The key usage bits, or None when the certificate has no key usage.
    pub fn key_usage(&self) -> Result<Option<KeyUsage>, String> {
        let Some(extension) = self.extension(OID_KEY_USAGE) else { return Ok(None) };
        let (bits, rest) = expect(&extension.value, TAG_BIT_STRING)?;
        let (unused, bytes) = bits.split_first().ok_or("a key usage")?;
        if !rest.is_empty() || bytes.is_empty() || *unused > 7 {
            return Err("a key usage".into());
        }
        let bit = |index: usize| bytes.get(index / 8).is_some_and(|byte| byte & (0x80 >> (index % 8)) != 0);
        Ok(Some(KeyUsage { digital_signature: bit(0), key_cert_sign: bit(5), crl_sign: bit(6) }))
    }

    /// The URI names of the subject alternative name, or None when the certificate has none.
    pub fn uris(&self) -> Result<Option<Vec<String>>, String> {
        let Some(extension) = self.extension(OID_SUBJECT_ALTERNATIVE_NAME) else { return Ok(None) };
        let (list, rest) = expect(&extension.value, TAG_SEQUENCE)?;
        if !rest.is_empty() || list.is_empty() {
            return Err("a subject alternative name".into());
        }
        let mut uris = Vec::new();
        let mut remaining = list;
        while !remaining.is_empty() {
            let (tag, content, tail) = element(remaining)?;
            remaining = tail;
            if tag & 0xc0 != 0x80 || tag & 0x1f > 8 {
                return Err("a general name".into());
            }
            if tag == 0x86 {
                if !content.is_ascii() {
                    return Err("a URI that is not ASCII".into());
                }
                uris.push(String::from_utf8_lossy(content).into_owned());
            }
        }
        Ok(Some(uris))
    }

    /// Whether `issuer`'s key signed this certificate. A key or an algorithm this module does not verify is false.
    pub fn signed_by(&self, issuer: &Certificate) -> bool {
        match (&issuer.public_key, self.signature_algorithm.as_slice()) {
            (PublicKey::P256(key_bytes), algorithm) if algorithm_is(algorithm, OID_ECDSA_SHA256) => {
                let (Ok(key), Ok(signature)) = (p256::ecdsa::VerifyingKey::from_sec1_bytes(key_bytes), p256::ecdsa::Signature::from_der(&self.signature)) else {
                    return false;
                };
                key.verify(&self.to_be_signed, &signature).is_ok()
            }
            (PublicKey::Ed25519(key), algorithm) if algorithm_is(algorithm, OID_ED25519) => crate::verify_ed25519(key, &self.to_be_signed, &self.signature),
            _ => false,
        }
    }
}

/// Whether an AlgorithmIdentifier names `oid` with no parameters or null parameters.
fn algorithm_is(algorithm: &[u8], oid: &[u8]) -> bool {
    let Ok((content, rest)) = expect(algorithm, TAG_SEQUENCE) else { return false };
    let Ok((found, parameters)) = expect(content, TAG_OID) else { return false };
    rest.is_empty() && found == oid && (parameters.is_empty() || parameters == [0x05, 0x00])
}
