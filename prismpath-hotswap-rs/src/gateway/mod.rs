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
