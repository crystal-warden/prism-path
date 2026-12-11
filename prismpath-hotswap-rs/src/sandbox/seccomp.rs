// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The small seccomp filter of the Landlock backend, the same program `prismpath/agent/landlock.py` builds.
//!
//! The filter removes reach and decides nothing about files. A call made through another architecture's table, or the
//! x32 one, kills the process. `socket`, `ptrace`, the cross process memory calls, `io_uring` and the System V shared
//! memory, semaphore and message queue calls return EPERM. Every other call is allowed. `socketpair` stays, because a
//! pipe between a command's own processes is no route out.

use super::SandboxError;

const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;
const RET_ALLOW: u32 = 0x7FFF_0000;
const RET_KILL_PROCESS: u32 = 0x8000_0000;
const RET_ERRNO: u32 = 0x0005_0000;
const X32_RANGE: u32 = 0x4000_0000;

/// name, x86_64 number, aarch64 number
pub const DENIED: [(&str, u32, u32); 19] = [
    ("socket", 41, 198),
    ("ptrace", 101, 117),
    ("process_vm_readv", 310, 270),
    ("process_vm_writev", 311, 271),
    ("io_uring_setup", 425, 425),
    ("io_uring_enter", 426, 426),
    ("io_uring_register", 427, 427),
    ("shmget", 29, 194),
    ("shmat", 30, 196),
    ("shmctl", 31, 195),
    ("shmdt", 67, 197),
    ("semget", 64, 190),
    ("semop", 65, 193),
    ("semctl", 66, 191),
    ("semtimedop", 220, 192),
    ("msgget", 68, 186),
    ("msgsnd", 69, 189),
    ("msgrcv", 70, 188),
    ("msgctl", 71, 187),
];

/// One classic BPF instruction.
pub type Instruction = (u16, u8, u8, u32);

/// The machine this build runs on, spelled as Python's `platform.machine()` after its normalisation.
pub fn machine() -> &'static str {
    std::env::consts::ARCH
}

/// The program as instructions. `machine` is `x86_64` or `aarch64`; any other is `Unavailable`.
pub fn program(machine: &str) -> Result<Vec<Instruction>, SandboxError> {
    let (arch, column) = match machine {
        "x86_64" => (AUDIT_ARCH_X86_64, 0),
        "aarch64" => (AUDIT_ARCH_AARCH64, 1),
        other => return Err(SandboxError::Unavailable(format!("no syscall table for {other}"))),
    };
    let mut code: Vec<Instruction> = vec![
        (0x20, 0, 0, 4),            // load the architecture
        (0x15, 1, 0, arch),         // it matches: skip the kill
        (0x06, 0, 0, RET_KILL_PROCESS),
        (0x20, 0, 0, 0),            // load the call number
    ];
    if machine == "x86_64" {
        code.push((0x35, 0, 1, X32_RANGE));
        code.push((0x06, 0, 0, RET_KILL_PROCESS));
    }
    let mut numbers: Vec<u32> = DENIED.iter().map(|(_, x86, arm)| if column == 0 { *x86 } else { *arm }).collect();
    numbers.sort_unstable();
    numbers.dedup();
    for number in numbers {
        code.push((0x15, 0, 1, number));
        code.push((0x06, 0, 0, RET_ERRNO | libc::EPERM as u32));
    }
    code.push((0x06, 0, 0, RET_ALLOW));
    Ok(code)
}

/// The program as the bytes the kernel reads (Python's `=HBBI` per instruction).
pub fn program_bytes(machine: &str) -> Result<Vec<u8>, SandboxError> {
    let mut bytes = Vec::new();
    for (code, jump_true, jump_false, constant) in program(machine)? {
        bytes.extend_from_slice(&code.to_ne_bytes());
        bytes.push(jump_true);
        bytes.push(jump_false);
        bytes.extend_from_slice(&constant.to_ne_bytes());
    }
    Ok(bytes)
}

/// The program in the form `prctl` takes it, owned so it outlives the fork that installs it.
pub fn filters(machine: &str) -> Result<Vec<libc::sock_filter>, SandboxError> {
    Ok(program(machine)?.into_iter().map(|(code, jt, jf, k)| libc::sock_filter { code, jt, jf, k }).collect())
}

/// Install `filters` on the calling thread. Only system calls, no allocation, so it is safe between fork and exec.
pub fn install(filters: &[libc::sock_filter]) -> std::io::Result<()> {
    let program = libc::sock_fprog { len: filters.len() as libc::c_ushort, filter: filters.as_ptr() as *mut libc::sock_filter };
    // SAFETY: `program` and the filter array it points at live for the whole call.
    let status = unsafe { libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER as libc::c_ulong, &program as *const libc::sock_fprog as libc::c_ulong, 0, 0) };
    if status == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}
