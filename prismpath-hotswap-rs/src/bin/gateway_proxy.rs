// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The gateway as a program, for the cross language test that runs it beside the Python gateway.
//!
//!     gateway_proxy --home DIR --upstream URL --routes FILE [--session ID] [--decider NAME] [--clock SECONDS]
//!                   [--forward-header NAME]... [--max-response BYTES] [--timeout S] [--listen ADDRESS]
//!                   [--identity-bundle FILE --identity-map FILE --client-cert-header NAME --front-proxy ADDRESS]
//!     gateway_proxy --check-socket PATH
//!
//! The home holds `policy.core.json` and `authority.pub`, the files of a gateway home that holds its own policy, and
//! the run is written under `DIR/runs`. It prints `LISTENING PORT` and serves until it is killed. `--check-socket`
//! prints why a unix socket is not reachable only by this user, or `none`.

use prismpath_hotswap_rs::gateway::decide::{FixedState, State};
use prismpath_hotswap_rs::gateway::grants::Verifier;
use prismpath_hotswap_rs::gateway::identity::{Identity, Setting};
use prismpath_hotswap_rs::gateway::kind::read_routes;
use prismpath_hotswap_rs::gateway::proxy::{serve, Gateway, Options};
use prismpath_hotswap_rs::gateway::{secret_store, upstream_socket};
use std::collections::BTreeMap;
use std::io::Write;
use std::sync::Arc;

fn arguments() -> Result<(BTreeMap<String, Vec<String>>, Vec<String>), String> {
    let mut found: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut raw = std::env::args().skip(1);
    while let Some(name) = raw.next() {
        let name = name.strip_prefix("--").ok_or_else(|| format!("{name} is not an option"))?.to_string();
        let value = raw.next().ok_or_else(|| format!("--{name} needs a value"))?;
        found.entry(name).or_default().push(value);
    }
    Ok((found, Vec::new()))
}

fn run() -> Result<(), String> {
    let (given, _) = arguments()?;
    let one = |name: &str| given.get(name).and_then(|values| values.last()).cloned();
    if let Some(path) = one("check-socket") {
        println!("{}", upstream_socket::refusal_reason(&path, secret_store::effective_user()).unwrap_or_else(|| "none".to_string()));
        return Ok(());
    }
    let need = |name: &str| one(name).ok_or_else(|| format!("--{name} is needed"));
    let home = std::path::PathBuf::from(need("home")?);
    let image = std::fs::read(home.join("policy.core.json")).map_err(|error| error.to_string())?;
    let authority: [u8; 32] = std::fs::read(home.join("authority.pub")).map_err(|error| error.to_string())?.try_into().map_err(|_| "authority.pub is not 32 bytes")?;
    let clock: f64 = one("clock").map_or(Ok(0.0), |text| text.parse().map_err(|_| "--clock is a number".to_string()))?;
    let fixed = one("clock").is_some();
    let clock_fn = move || -> Box<dyn Fn() -> f64 + Send + Sync> {
        if fixed {
            Box::new(move || clock)
        } else {
            Verifier::wall_clock()
        }
    };
    let image_without_line_feed = image.strip_suffix(b"\n").unwrap_or(&image);
    let routes_text = std::fs::read(need("routes")?).map_err(|error| error.to_string())?;
    let routes_document: serde_json::Value = serde_json::from_slice(&routes_text).map_err(|error| error.to_string())?;
    let routes = prismpath_rs::reading::http::Routes::from_doc(&routes_document)?;
    let _ = read_routes; // the canonical table is what the gateway holds, whatever the file's spelling
    let verifier = Verifier::local(authority, &prismpath_hotswap_rs::sha256_hex(image_without_line_feed), Some(home.join("grants.revoked")), clock_fn(), None);
    let identity = match (one("identity-bundle"), one("identity-map"), one("client-cert-header")) {
        (Some(bundle), Some(map), Some(header)) => {
            let front: Vec<String> = given.get("front-proxy").cloned().unwrap_or_default();
            let front: Vec<&str> = front.iter().map(String::as_str).collect();
            let setting = Setting::of(Some(&header), &front).map_err(|error| error.to_string())?.ok_or("a certificate header needs a front proxy")?;
            let bodies = (std::fs::read(bundle).map_err(|error| error.to_string())?, std::fs::read(map).map_err(|error| error.to_string())?);
            Some(Identity::from_bodies(&bodies.0, &bodies.1, setting, clock_fn()).map_err(|error| error.to_string())?)
        }
        _ => None,
    };
    let mut options = Options {
        upstream: need("upstream")?,
        home: home.clone(),
        session: one("session"),
        forward_headers: given.get("forward-header").cloned().unwrap_or_default(),
        decider: one("decider").unwrap_or_else(|| prismpath_hotswap_rs::run_store::DECIDER.to_string()),
        identity_header: one("client-cert-header"),
        fixed_clock: fixed.then_some(clock),
        ..Options::default()
    };
    if let Some(limit) = one("max-response") {
        options.max_response = limit.parse().map_err(|_| "--max-response is a number")?;
    }
    if let Some(seconds) = one("timeout") {
        options.timeout = seconds.parse().map_err(|_| "--timeout is a number")?;
    }
    let state = State { routes, grants: verifier, identity, agents: None };
    let gateway = Arc::new(Gateway::new(options, &image, Box::new(FixedState(Arc::new(state))))?);
    if let Some(failure) = &gateway.failure {
        return Err(failure.clone());
    }
    let listener = std::net::TcpListener::bind(one("listen").unwrap_or_else(|| "127.0.0.1:0".to_string())).map_err(|error| error.to_string())?;
    let server = serve(gateway, listener).map_err(|error| error.to_string())?;
    println!("LISTENING {}", server.address.port());
    std::io::stdout().flush().map_err(|error| error.to_string())?;
    loop {
        std::thread::park();
    }
}

fn main() {
    if let Err(why) = run() {
        eprintln!("gateway_proxy: {why}");
        std::process::exit(1);
    }
}
