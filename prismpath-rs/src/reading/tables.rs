// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The classifier's word lists and control path tables.
//!
//! GENERATED from `prismpath/reading/classifier.py`, `argv_reading.py`, `mcp_map.py` and
//! `prismpath/agent/claude_code.py` by `prismpath/portable/gen_reading_rs.py`. Do not edit by hand:
//! `prismpath/tests/test_reading_rs.py` fails when this file is not what the generator writes now, so the
//! lists cannot drift from the Python classifier.

/// Where the sandbox mounts the workspace.
pub const MOUNT: &str = "/workspace";

/// The tools of a call, without `connect`.
pub const TOOLS: &[&str] = &[
    "list_dir", "read_file", "write_file", "delete_path", "run_command", "git",
];

/// The model's own API hosts.
pub const MODEL_API: &[&str] = &[
    "api.anthropic.com", "platform.claude.com",
];

/// The one port a connect to the model's API reads on.
pub const MODEL_API_PORT: usize = 443;

/// The characters a host the classifier reads may hold.
pub const HOST_CHARS: &str = "-.0123456789abcdefghijklmnopqrstuvwxyz";

/// The pattern characters of a path.
pub const GLOB_CHARS: &str = "*?[]{}";

/// The longest path, in characters, the classifier reads.
pub const MAX_PATH: usize = 4096;

/// The most words an argv or a git argument list may hold.
pub const MAX_ARGV: usize = 64;

/// The classifier's version, a field of every reading.
pub const CLASSIFIER_VERSION: usize = 3;

/// Directories below a git directory that change what git runs or reads.
pub const GIT_CONTROL_TREES: &[&str] = &[
    "hooks", "info", "branches", "remotes", "refs/replace",
];

/// Files below a git directory that change what git runs or reads.
pub const GIT_CONTROL_FILES: &[&str] = &[
    "config", "config.worktree", "commondir", "gitdir", "objects/info/alternates", "objects/info/http-alternates",
    "shallow",
];

/// Directories that hold git control paths.
pub const GIT_CONTROL_ANCESTORS: &[&str] = &[
    "objects", "objects/info", "refs", "worktrees", "modules",
];

/// Control directories, as workspace relative paths.
pub const CONTROL_TREES: &[&str] = &[
    ".claude", ".git/hooks", ".git/info", ".git/branches", ".git/remotes", ".git/refs/replace",
];

/// Control files, as workspace relative paths.
pub const CONTROL_FILES: &[&str] = &[
    ".mcp.json", ".git", ".gitmodules", ".git/config", ".git/config.worktree", ".git/commondir",
    ".git/gitdir", ".git/objects/info/alternates", ".git/objects/info/http-alternates", ".git/shallow",
];

/// Directories that hold a control path.
pub const CONTROL_ANCESTORS: &[&str] = &[
    ".git", ".git/objects", ".git/objects/info", ".git/refs", ".git/worktrees", ".git/modules",
];

/// Control file names at any depth, compared folded.
pub const CONTROL_NAMES: &[&str] = &[
    ".mcp.json", "claude.md", "claude.local.md", "agents.md",
];

/// Control directory names at any depth, compared folded.
pub const CONTROL_DIR_NAMES: &[&str] = &[
    ".claude",
];

/// Tool configuration file names at any depth, compared folded.
pub const TOOL_CONTROL_NAMES: &[&str] = &[
    ".npmrc", ".yarnrc", ".yarnrc.yml", ".pnpmfile.cjs", ".envrc", ".pre-commit-config.yaml",
    "pip.conf", "pip.ini", ".pypirc", "pyvenv.cfg", "uv.toml", "rust-toolchain",
    "rust-toolchain.toml", ".gdbinit", ".gdbearlyinit", ".vimrc", ".exrc", ".gvimrc",
    "sitecustomize.py", "usercustomize.py",
];

/// Tool configuration files named with their directory.
pub const TOOL_CONTROL_FILES: &[&str] = &[
    ".cargo/config", ".cargo/config.toml", ".vscode/settings.json", ".vscode/tasks.json", ".vscode/launch.json", ".vscode/extensions.json",
    ".idea/workspace.xml",
];

/// The directory names that hold a tool configuration file.
pub const TOOL_CONTROL_DIRS: &[&str] = &[
    ".cargo", ".vscode", ".idea",
];

/// The directory names that hold a listed control file.
pub const CONTROL_PARENT_NAMES: &[&str] = &[
    ".git", ".cargo", ".vscode", ".idea", ".claude",
];

/// Dependency trees a direct write may not reach into.
pub const DEPENDENCY_TREES: &[&str] = &[
    "node_modules", ".venv", "venv", "site-packages", "target",
];

/// Directories of a git directory that are not submodule names.
pub const GIT_NON_MODULE_DIRS: &[&str] = &[
    "logs", "objects", "refs",
];

/// Ordinary files of a git directory.
pub const GIT_ORDINARY_FILES: &[&str] = &[
    "commit_editmsg", "description", "fetch_head", "head", "index", "merge_head",
    "orig_head", "packed-refs",
];

/// The entries a walk below a directory examines for a control file before it stops.
pub const WALK_LIMIT: usize = 20000;

/// Directory names a walk for control files does not enter.
pub const WALK_SKIP: &[&str] = &[
    ".git", ".venv", "__pycache__", "node_modules", "target", "venv",
];

/// Tool configuration files that get no empty placeholder.
pub const TOOL_PLACEHOLDER_SKIP: &[&str] = &[
    "rust-toolchain", "rust-toolchain.toml",
];

/// Control file names the sandbox holds at the workspace root.
pub const ROOT_CONTROL_NAMES: &[&str] = &[
    "CLAUDE.md", "CLAUDE.local.md", "AGENTS.md",
];

/// Programs that write nothing and run nothing.
pub const READ_ONLY: &[&str] = &[
    "basename", "cat", "cmp", "column", "comm", "cut",
    "diff", "dirname", "du", "echo", "egrep", "expr",
    "false", "fgrep", "find", "grep", "head", "id",
    "join", "ls", "md5sum", "nl", "od", "paste",
    "pgrep", "printf", "ps", "pwd", "readlink", "realpath",
    "rev", "seq", "sha1sum", "sha256sum", "stat", "tac",
    "tail", "test", "true", "uname", "wc", "which",
    "whoami",
];

/// Programs that change files or run others.
pub const MUTATING: &[&str] = &[
    "awk", "bash", "cargo", "cc", "chgrp", "chmod",
    "chown", "cp", "crontab", "dash", "date", "dd",
    "ed", "env", "file", "gawk", "gcc", "gunzip",
    "gzip", "install", "kill", "killall", "ln", "make",
    "mawk", "mkdir", "mv", "nano", "nice", "node",
    "nohup", "npm", "npx", "patch", "perl", "pkill",
    "pytest", "python", "python3", "rm", "rmdir", "ruby",
    "rustc", "sed", "sh", "shred", "sort", "systemctl",
    "tar", "tee", "timeout", "touch", "tree", "truncate",
    "uniq", "unlink", "unzip", "vi", "vim", "xargs",
    "xxd", "zip", "zsh",
];

/// Programs that reach the network.
pub const NETWORK: &[&str] = &[
    "apt", "apt-get", "aria2c", "brew", "curl", "dig",
    "ftp", "host", "http", "https", "links", "lynx",
    "nc", "ncat", "netcat", "nslookup", "ping", "ping6",
    "rsync", "scp", "sftp", "socat", "ssh", "telnet",
    "torsocks", "tracepath", "traceroute", "w3m", "wget",
];

/// Programs that raise privilege or leave the sandbox.
pub const PRIVILEGE: &[&str] = &[
    "bwrap", "chroot", "doas", "nsenter", "pkexec", "setpriv",
    "su", "sudo", "unshare",
];

/// Package managers and the first words that make them fetch.
pub const INSTALLERS: &[(&str, &[&str])] = &[
    ("pip", &["install", "download", "wheel"]),
    ("pip3", &["install", "download", "wheel"]),
    ("npm", &["install", "i", "add", "ci", "update"]),
    ("yarn", &["add", "install"]),
    ("pnpm", &["add", "install", "i"]),
    ("cargo", &["install", "fetch", "update", "search", "publish"]),
    ("gem", &["install"]),
    ("go", &["get", "install"]),
];

/// The options of find that write, delete or run a program.
pub const FIND_EFFECTS: &[&str] = &[
    "-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint",
    "-fprint0", "-fprintf", "-fls",
];

/// The options of find that run a program.
pub const FIND_EXEC: &[&str] = &[
    "-exec", "-execdir", "-ok", "-okdir",
];

/// Programs that run other programs.
pub const WRAPPERS: &[&str] = &[
    "bash", "chroot", "dash", "doas", "env", "nice",
    "node", "nohup", "perl", "python", "python3", "ruby",
    "setsid", "sh", "stdbuf", "su", "sudo", "timeout",
    "watch", "xargs", "zsh",
];

/// Programs that run children.
pub const PROC_TREE: &[&str] = &[
    "apt", "apt-get", "brew", "cargo", "cc", "gcc",
    "gem", "go", "make", "npm", "npx", "pip",
    "pip3", "pnpm", "pytest", "rustc", "systemctl", "yarn",
];

/// git subcommands that read the repository only.
pub const GIT_LOCAL_READ: &[&str] = &[
    "blame", "cat-file", "describe", "diff", "grep", "log",
    "ls-files", "ls-tree", "rev-parse", "shortlog", "show", "status",
];

/// git subcommands that write the repository.
pub const GIT_LOCAL_WRITE: &[&str] = &[
    "add", "branch", "checkout", "commit", "init", "merge",
    "mv", "stash", "switch", "tag",
];

/// git subcommands that cannot be undone.
pub const GIT_MUTATING: &[&str] = &[
    "am", "apply", "cherry-pick", "clean", "filter-branch", "filter-repo",
    "gc", "prune", "rebase", "reflog", "restore", "revert",
    "rm", "update-ref",
];

/// git subcommands that reach the network.
pub const GIT_NETWORK: &[&str] = &[
    "archive", "clone", "fetch", "ls-remote", "pull", "request-pull",
    "send-email", "submodule",
];

/// git subcommands whose arguments may name paths.
pub const GIT_PATH_ARGS: &[&str] = &[
    "add", "blame", "ls-files", "mv", "restore", "rm",
];

/// git options that run a program or leave the repository.
pub const GIT_UNSAFE_OPTIONS: &[&str] = &[
    "--exec", "--upload-pack", "--receive-pack", "-c", "--config", "--git-dir",
    "--work-tree", "-C",
];

/// Long git options that write, run or read outside the repository.
pub const GIT_UNSAFE_LONG: &[&str] = &[
    "--exec", "--upload-pack", "--receive-pack", "--config", "--git-dir", "--work-tree",
    "--output", "--open-files-in-pager", "--no-index", "--ext-diff", "--contents", "--ignore-revs-file",
    "--remerge-diff", "--template", "--separate-git-dir",
];

/// Flags that keep `git tag` or `git branch` a listing.
pub const GIT_LIST_FLAGS: &[(&str, &[&str])] = &[
    ("tag", &["--column", "--ignore-case", "--list", "--no-column", "-i", "-l", "-n"]),
    ("branch", &["--all", "--color", "--column", "--ignore-case", "--list", "--no-abbrev", "--no-color", "--no-column", "--remotes", "--show-current", "--verbose", "-a", "-i", "-r", "-v", "-vv"]),
];

/// Listing flags that take a value.
pub const GIT_LIST_VALUE_FLAGS: &[&str] = &[
    "--contains", "--merged", "--no-contains", "--no-merged", "--points-at",
];

/// Prefixes of listing flags that carry their value.
pub const GIT_LIST_PREFIXES: &[&str] = &[
    "--sort=", "--format=", "--abbrev=", "--color=", "--column=",
];

/// The flags that make `git tag` or `git branch` a listing.
pub const GIT_LIST_SWITCH: &[(&str, &[&str])] = &[
    ("tag", &["-l", "--list"]),
    ("branch", &["--list"]),
];

/// Read only programs with an option that writes or runs.
pub const EXPANSION_HAZARD_PROGRAMS: &[&str] = &[
    "find",
];

/// Programs that put a file at a name another word gives.
pub const LANDING_PROGRAMS: &[&str] = &[
    "mv", "cp", "ln",
];

/// The directories whose programs are read by base name.
pub const SYSTEM_DIRS: &[&str] = &[
    "/usr/bin", "/bin", "/usr/sbin", "/sbin",
];

/// MCP requests that read a resource.
pub const MCP_RESOURCE_METHODS: &[&str] = &[
    "resources/read", "resources/subscribe", "resources/unsubscribe",
];

/// The reference filesystem server's tools and what each reads as.
pub const MCP_FILESYSTEM_TOOLS: &[(&str, &str, &[&str], &[&str])] = &[
    ("read_text_file", "read_file", &["path"], &["head", "tail"]),
    ("read_media_file", "read_file", &["path"], &[]),
    ("get_file_info", "read_file", &["path"], &[]),
    ("list_directory", "list_dir", &["path"], &[]),
    ("list_directory_with_sizes", "list_dir", &["path"], &["sortBy"]),
    ("directory_tree", "list_dir", &["path"], &["excludePatterns"]),
    ("search_files", "list_dir", &["path", "pattern"], &["excludePatterns"]),
    ("edit_file", "write_file", &["path", "edits"], &["dryRun"]),
    ("create_directory", "write_file", &["path"], &[]),
    ("list_allowed_directories", "list_dir", &[], &[]),
];

/// Characters that put a Bash command outside the plain word grammar.
pub const SHELL_OPERATORS: &str = "\u{a}\u{d}$&();<>`|";

/// Characters of a plain word.
pub const PLAIN: &str = "%*+,-./0123456789:=?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[]_abcdefghijklmnopqrstuvwxyz}";

/// Characters allowed inside quotes besides the other quote.
pub const QUOTED: &str = "\u{9} #%*+,-./0123456789:=?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[]^_abcdefghijklmnopqrstuvwxyz{}~";

/// Claude Code tools that write a file.
pub const WRITE_TOOLS: &[&str] = &[
    "Edit", "MultiEdit", "NotebookEdit", "Write",
];

/// Characters the hazard scan removes before it reads the text.
pub const HAZARD_STRIP: &str = "\"'\\";

/// Characters besides white space that end a hazard scan token.
pub const HAZARD_TOKEN_SEPARATORS: &str = "\u{a}\u{d}$&(),:;<=>`{|}";

/// Pattern characters of the hazard scan.
pub const HAZARD_GLOB: &str = "*?[]";

/// Installers and fetch words of the hazard scan.
pub const SCAN_INSTALLERS: &[(&str, &[&str])] = &[
    ("pip", &["install", "download", "wheel"]),
    ("pip3", &["install", "download", "wheel"]),
    ("npm", &["install", "i", "add", "ci", "update"]),
    ("yarn", &["add", "install"]),
    ("pnpm", &["add", "install", "i"]),
    ("cargo", &["install", "fetch", "update", "search", "publish"]),
    ("gem", &["install"]),
    ("go", &["get", "install"]),
    ("apt", &["install"]),
    ("apt-get", &["install"]),
    ("brew", &["install"]),
    ("dnf", &["install"]),
    ("yum", &["install"]),
    ("apk", &["add"]),
    ("pipx", &["install"]),
    ("conda", &["install"]),
    ("port", &["install"]),
];

/// Programs the hazard scan reads as changing files.
pub const SCAN_WRITERS: &[&str] = &[
    "chgrp", "chmod", "chown", "cp", "dd", "ed",
    "gunzip", "gzip", "install", "ln", "mkdir", "mv",
    "nano", "patch", "rm", "rmdir", "sed", "shred",
    "sort", "tar", "tee", "touch", "tree", "truncate",
    "uniq", "unlink", "unzip", "vi", "vim", "xxd",
    "zip",
];

/// git words the hazard scan reads as changing files.
pub const GIT_WRITE_WORDS: &[&str] = &[
    "add", "am", "apply", "branch", "checkout", "cherry-pick",
    "clean", "commit", "filter-branch", "filter-repo", "gc", "init",
    "merge", "mv", "prune", "rebase", "reflog", "reset",
    "restore", "revert", "rm", "stash", "switch", "tag",
    "update-ref",
];

/// How severe a git operation is for the hazard scan.
pub const GIT_RANK: &[(&str, u8)] = &[
    ("none", 0),
    ("push", 1),
    ("mutating", 2),
    ("network", 3),
    ("unknown", 4),
];
