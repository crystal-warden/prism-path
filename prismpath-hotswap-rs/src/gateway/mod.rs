// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The gateway: an HTTP reverse proxy that has the core decide every request before the service sees it
//! (`prismpath/gateway/` in Python, spec-policy-distribution.md sections 3 and 13).
//!
//!   grants         the header a request carries to pass a rule that needs one, and the verifier that reads it
//!   identity       a workload's SPIFFE ID, from the client certificate a front proxy passes in a header
//!   x509           the part of an X.509 certificate the identity checks read, written out by hand
//!   agents         an agent's own key, its enrollment, its binding and the signature on each request
//!   secret_store   the secrets the gateway attaches for an agent, held in its own home
//!   upstream_socket  the check that a unix socket upstream is reachable only by the gateway's user
//!   kind           the artifacts of a gateway release and the checks a gateway PEP makes of them
//!   target         the checks `policy compile --target gateway` makes of an image
//!   decide         the reading of a request and its decision under the core image, receipted by the governor
//!   proxy          the server loop, over std threads and blocking sockets
//!
//! The gateway does not terminate TLS. A front proxy that does passes the client's certificate chain in a header the
//! owner names, which is read only from a peer address the owner lists, as the Python gateway reads it.

pub mod agents;
pub mod base64;
pub mod decide;
pub mod grants;
pub mod identity;
pub mod kind;
pub mod proxy;
pub mod secret_store;
pub mod target;
pub mod upstream_socket;
pub mod x509;

/// Python's `$` at the end of a pattern: the whole text, or the text before one final line feed.
pub(crate) fn anchored(text: &str, whole: impl Fn(&str) -> bool) -> bool {
    whole(text) || text.strip_suffix('\n').is_some_and(whole)
}

/// Python's `re.fullmatch` of `[a-z][a-z0-9_]{0,31}`: a class name of the owner's tables.
pub(crate) fn is_class_name(text: &str) -> bool {
    let mut characters = text.chars();
    characters.next().is_some_and(|first| first.is_ascii_lowercase())
        && text.len() <= 32
        && characters.all(|character| character.is_ascii_lowercase() || character.is_ascii_digit() || character == '_')
}

/// A lower case hex string of exactly `length` digits.
pub(crate) fn is_lower_hex(text: &str, length: usize) -> bool {
    text.len() == length && text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
