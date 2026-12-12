// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
use std::collections::HashMap;
use std::process::ExitCode;

use prismpath_preflight::canary::{run, CanaryError, Config};

const USAGE: &str = "\
prismpath-canary-verify: prove the Facet leg of a canary routes exactly like the pipeline you trust.

Usage:
  prismpath-canary-verify FLOW.md --raw raw.ndjson --decoded decoded.ndjson --route-node NODE
                  [--route-field facet_route] [--map FIELD=PATH ...] [--json OUT.json]
                  [--id-field RAW_PATH [--decoded-id-field NAME]]

  FLOW.md             the policy flow both legs run (pin policy_sha256 so it stays that way)
  --raw               NDJSON capture from the existing JSON sink
  --decoded           NDJSON re-emitted by the Facet decoding aggregator
  --route-node        decision node the aggregator routes from (its decoding.route_node)
  --route-field       field carrying the decoded route (default: facet_route, the codec default)
  --map               flow field to raw event path, matching the encoder's field_paths (repeatable)
  --id-field          strict mode: the raw event path carrying a per event identity (dotted path allowed)
  --decoded-id-field  the decoded event field carrying the identity (default: the last segment of --id-field)
  --json              also write the full comparison as JSON

Exit status: 0 = perfect parity, 1 = any mismatch, count drift, or unreadable input, 2 = bad usage.";

fn usage_error(message: &str) -> ExitCode {
    eprintln!("prismpath-canary-verify: error: {message}\n\n{USAGE}");
    ExitCode::from(2)
}

/// An option's value, from `--name value` or `--name=value`.
fn option_value(word: &str, name: &str, rest: &mut impl Iterator<Item = String>) -> Option<Result<String, String>> {
    if word == name {
        return Some(rest.next().ok_or_else(|| format!("argument {name}: expected one argument")));
    }
    word.strip_prefix(&format!("{name}=")).map(|value| Ok(value.to_string()))
}

fn main() -> ExitCode {
    let mut words = std::env::args().skip(1);
    let (mut flow, mut raw, mut decoded, mut route_node) = (None, None, None, None);
    let mut route_field = "facet_route".to_string();
    let mut field_paths: HashMap<String, String> = HashMap::new();
    let (mut id_field, mut decoded_id_field, mut json_out) = (None, None, None);
    while let Some(word) = words.next() {
        if word == "-h" || word == "--help" {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        let mut taken = None;
        for name in ["--raw", "--decoded", "--route-node", "--route-field", "--map", "--id-field", "--decoded-id-field", "--json"] {
            if let Some(value) = option_value(&word, name, &mut words) {
                taken = Some((name, value));
                break;
            }
        }
        match taken {
            Some((_, Err(message))) => return usage_error(&message),
            Some(("--raw", Ok(value))) => raw = Some(value),
            Some(("--decoded", Ok(value))) => decoded = Some(value),
            Some(("--route-node", Ok(value))) => route_node = Some(value),
            Some(("--route-field", Ok(value))) => route_field = value,
            Some(("--map", Ok(value))) => {
                let (field, path) = value.split_once('=').unwrap_or((&value, ""));
                field_paths.insert(field.to_string(), path.to_string());
            }
            Some(("--id-field", Ok(value))) => id_field = Some(value),
            Some(("--decoded-id-field", Ok(value))) => decoded_id_field = Some(value),
            Some(("--json", Ok(value))) => json_out = Some(value),
            _ if word.starts_with("--") => return usage_error(&format!("unrecognized arguments: {word}")),
            _ if flow.is_none() => flow = Some(word),
            _ => return usage_error(&format!("unrecognized arguments: {word}")),
        }
    }
    let (Some(flow), Some(raw), Some(decoded), Some(route_node)) = (flow, raw, decoded, route_node) else {
        return usage_error("the following arguments are required: flow, --raw, --decoded, --route-node");
    };
    let config = Config { flow, raw, decoded, route_node, route_field, field_paths, id_field, decoded_id_field };
    match run(&config) {
        Ok(outcome) => {
            println!("{}", outcome.markdown);
            if let Some(path) = json_out {
                let body = serde_json::to_string_pretty(&outcome.report).unwrap_or_default() + "\n";
                if let Err(error) = std::fs::write(&path, body) {
                    eprintln!("prismpath-canary-verify: cannot write {path:?}: {error}");
                    return ExitCode::FAILURE;
                }
                println!("\nwrote {path}");
            }
            if outcome.parity { ExitCode::SUCCESS } else { ExitCode::FAILURE }
        }
        Err(CanaryError::Usage(message)) => usage_error(&message),
        Err(CanaryError::Failed(message)) => {
            println!("{message}");
            ExitCode::FAILURE
        }
    }
}
