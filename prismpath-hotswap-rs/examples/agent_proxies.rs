// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The command line of the two proxies of `agent run`, for the cross language tests and for a person who wants to run
//! one. It reads arguments and starts `prismpath_hotswap_rs::agent_mcp` or `agent_egress`. The Python twin is
//! `prismpath/portable/agent_proxies_driver.py`, which takes the same flags.
//!
//!     agent_proxies mcp --image IMAGE --runs DIR --session ID --workspace DIR [--failure TEXT] [--decider NAME] -- SERVER ARGS...
//!     agent_proxies egress --image IMAGE --runs DIR --session ID --workspace DIR --socket PATH --log FILE --net STATE
//!         [--hosts A,B] [--resolve "host=addr,addr;host=addr"] [--dial PORT] [--ports 443,8443] [--header-timeout SECONDS]
//!         [--idle-timeout SECONDS] [--max-connections N]
//!
//! The egress proxy resolves from the table it is given and dials one loopback port, so nothing leaves the machine, and it
//! stops when its standard input closes.

#[cfg(target_os = "linux")]
mod run {
    use prismpath_hotswap_rs::agent_egress::gate::{GateSetup, PolicyGate};
    use prismpath_hotswap_rs::agent_egress::{EgressConfig, EgressProxy, Tunnel};
    use prismpath_hotswap_rs::agent_mcp::{serve, McpGovernor, McpSetup};
    use prismpath_hotswap_rs::sandbox::profile::Profile;
    use std::collections::HashMap;
    use std::io::Read;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;
    use std::sync::Arc;
    use std::time::Duration;

    fn read_image(path: &str) -> Result<Vec<u8>, String> {
        let bytes = std::fs::read(path).map_err(|error| format!("{path}: {error}"))?;
        Ok(bytes.strip_suffix(b"\n").map(<[u8]>::to_vec).unwrap_or(bytes))
    }

    fn table(text: &str) -> HashMap<String, Vec<String>> {
        text.split(';')
            .filter(|entry| !entry.is_empty())
            .map(|entry| {
                let (host, addresses) = entry.split_once('=').unwrap_or((entry, ""));
                (host.to_string(), addresses.split(',').filter(|one| !one.is_empty()).map(str::to_string).collect())
            })
            .collect()
    }

    fn mcp(flag: &dyn Fn(&str) -> Option<String>, command: &[String]) -> Result<i32, String> {
        let (runs, session, workspace) = (flag("--runs").ok_or("--runs")?, flag("--session").ok_or("--session")?, flag("--workspace").ok_or("--workspace")?);
        let image = flag("--image").map(|path| read_image(&path)).transpose()?;
        let user_home = std::env::var("HOME").unwrap_or_default();
        let server_cwd = std::env::current_dir().map_err(|error| error.to_string())?.to_string_lossy().into_owned();
        let decider = flag("--decider").unwrap_or_else(|| "rust".to_string());
        let governor = McpGovernor::new(McpSetup {
            image: image.as_deref(),
            runs: Path::new(&runs),
            session: &session,
            workspace: Path::new(&workspace),
            server_cwd: &server_cwd,
            user_home: &user_home,
            decider: &decider,
            failure: flag("--failure"),
        });
        serve(command, governor, Box::new(std::io::stdin()), Box::new(std::io::stdout())).map_err(|error| error.to_string())
    }

    fn egress(flag: &dyn Fn(&str) -> Option<String>) -> Result<i32, String> {
        let (runs, session, workspace) = (flag("--runs").ok_or("--runs")?, flag("--session").ok_or("--session")?, flag("--workspace").ok_or("--workspace")?);
        let image = read_image(&flag("--image").ok_or("--image")?)?;
        let hosts: Vec<String> = flag("--hosts").unwrap_or_default().split(',').filter(|one| !one.is_empty()).map(str::to_string).collect();
        let profile = Profile { net: flag("--net").unwrap_or_else(|| "none".into()), ..Profile::default() };
        let user_home = std::env::var("HOME").unwrap_or_default();
        let gate = Arc::new(
            PolicyGate::new(GateSetup {
                image: &image,
                runs: Path::new(&runs),
                session: &session,
                workspace: Path::new(&workspace),
                user_home: &user_home,
                profile: &profile,
                allowed_hosts: &hosts,
                decider: &flag("--decider").unwrap_or_else(|| "rust".to_string()),
            })?,
        );
        let mut config = EgressConfig::new(PathBuf::from(flag("--socket").ok_or("--socket")?), PathBuf::from(flag("--log").ok_or("--log")?));
        config.gate = Some(Arc::new(move |authority| Ok(gate.check(authority))));
        let addresses = table(&flag("--resolve").unwrap_or_default());
        config.resolver = Arc::new(move |host| addresses.get(host).cloned().ok_or_else(|| std::io::Error::other("no such host in the table")));
        let port: u16 = flag("--dial").and_then(|text| text.parse().ok()).unwrap_or(0);
        config.connect = Arc::new(move |_address, _port, timeout| {
            let target = std::net::SocketAddr::from(([127, 0, 0, 1], port));
            Ok(Box::new(std::net::TcpStream::connect_timeout(&target, timeout)?) as Box<dyn Tunnel>)
        });
        if let Some(ports) = flag("--ports") {
            config.allowed_ports = ports.split(',').filter_map(|one| one.parse().ok()).collect();
        }
        let seconds = |name: &str| flag(name).and_then(|text| text.parse::<f64>().ok()).map(Duration::from_secs_f64);
        config.header_timeout = seconds("--header-timeout").unwrap_or(config.header_timeout);
        config.idle_timeout = seconds("--idle-timeout").unwrap_or(config.idle_timeout);
        config.max_connections = flag("--max-connections").and_then(|text| text.parse().ok()).unwrap_or(config.max_connections);
        let mut proxy = EgressProxy::start(config).map_err(|error| error.to_string())?;
        println!("ready");
        let mut sink = Vec::new();
        let _ = std::io::stdin().read_to_end(&mut sink); // the caller closes our standard input to stop us
        proxy.close();
        Ok(0)
    }

    pub fn main() -> ExitCode {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let split = args.iter().position(|arg| arg == "--").unwrap_or(args.len());
        let (own, command) = (&args[..split], args.get(split + 1..).unwrap_or(&[]));
        let flag = |name: &str| own.iter().position(|arg| arg == name).and_then(|at| own.get(at + 1)).cloned();
        let outcome = match own.first().map(String::as_str) {
            Some("mcp") => mcp(&flag, command),
            Some("egress") => egress(&flag),
            _ => Err("agent_proxies mcp|egress ...".to_string()),
        };
        match outcome {
            Ok(code) => ExitCode::from(code as u8),
            Err(message) => {
                eprintln!("agent_proxies: {message}");
                ExitCode::from(2)
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    run::main()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("the agent proxies are built for Linux only");
}
