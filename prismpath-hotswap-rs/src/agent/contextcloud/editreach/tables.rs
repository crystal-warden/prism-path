// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Questions the edit reader asks of its word lists (`prismpath/information/editreach.py`): whether outside code is pure,
//! and the small tests on names. The lists themselves are written from Python by `gen_python_names_rs.py`.

use super::python_names::{
    BUILTIN_NAMES, BUILTIN_SAMPLES, IMPLICIT_NAMES, LOOKUP_METHODS, MODULE_ENTRIES, NOT_PURE, PUBLIC_CALLABLES, PURE_BUILTINS, PURE_MODULES,
};

/// `name` is among the builtins the running Python holds.
pub fn is_builtin_name(name: &str) -> bool {
    BUILTIN_NAMES.contains(&name)
}

/// `dunder`: a name of the form `__x__`, longer than four characters.
pub fn dunder(name: &str) -> bool {
    name.chars().count() > 4 && name.starts_with("__") && name.ends_with("__")
}

/// `special`: a special method name other than `__init__`, the one a call graph sees run (a class's construction).
pub fn special(name: &str) -> bool {
    let last = name.rsplit('.').next().unwrap_or("");
    dunder(last) && last != "__init__"
}

/// The method names a function's last name is among, which code runs by protocol.
pub fn implicit_name(last: &str) -> bool {
    IMPLICIT_NAMES.contains(&last)
}

fn under(full: &str, prefix: &str) -> bool {
    full == prefix || (full.starts_with(prefix) && full[prefix.len()..].starts_with('.'))
}

fn public_callables(module: &str) -> &'static [&'static str] {
    PUBLIC_CALLABLES.iter().find(|(name, _)| *name == module).map_or(&[], |(_, names)| names)
}

/// `pure`: outside code of the full name `full` runs only implicitly run functions and the functions it is handed.
pub fn pure(full: &str) -> bool {
    if let Some(rest) = full.strip_prefix("builtins.") {
        let parts: Vec<&str> = rest.split('.').collect();
        if parts.len() == 2 {
            return BUILTIN_SAMPLES.contains(&parts[0]) && !LOOKUP_METHODS.contains(&parts[1]);
        }
        return parts.len() == 1 && PURE_BUILTINS.contains(&parts[0]);
    }
    if NOT_PURE.iter().any(|name| under(full, name)) {
        return false;
    }
    for module in PURE_MODULES {
        if !under(full, module) {
            continue;
        }
        let single = module.contains('.') && !MODULE_ENTRIES.contains(module);
        let rest: Vec<&str> = if full == *module { Vec::new() } else { full[module.len() + 1..].split('.').collect() };
        if single {
            return rest.is_empty();
        }
        if rest.is_empty() || rest.len() > 2 || rest.iter().any(|part| part.starts_with('_')) {
            return false;
        }
        return public_callables(module).contains(&rest[0]);
    }
    false
}
