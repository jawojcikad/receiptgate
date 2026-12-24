use crate::crypto::sha256_bytes;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyscallAudit {
    pub tracer: String,
    pub execs: Vec<String>,
    pub network_connects: Vec<String>,
    pub external_writes: Vec<String>,
    pub total_events: usize,
    pub audit_sha256: String,
}

pub fn compute_audit_sha256(
    execs: &[String],
    network_connects: &[String],
    external_writes: &[String],
    total_events: usize,
) -> String {
    let canonical = serde_json::json!({
        "execs": execs,
        "network_connects": network_connects,
        "external_writes": external_writes,
        "total_events": total_events,
    });
    sha256_bytes(canonical.to_string().as_bytes())
}

pub fn strace_available() -> bool {
    Command::new("strace")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn wrap_with_strace(argv: &[String], trace_file: &Path) -> Vec<String> {
    let mut wrapped = vec![
        "strace".to_string(),
        "-f".to_string(),
        "-qq".to_string(),
        "-y".to_string(),
        "-s".to_string(),
        "4096".to_string(),
        "-e".to_string(),
        "trace=execve,execveat,chdir,fchdir,open,openat,openat2,creat,unlink,unlinkat,rename,renameat,renameat2,truncate,symlink,symlinkat,link,linkat,connect,sendto,sendmsg".to_string(),
        "-o".to_string(),
        trace_file.to_string_lossy().into_owned(),
        "--".to_string(),
    ];
    wrapped.extend(argv.iter().cloned());
    wrapped
}

pub fn parse_strace_file(
    trace_file: &Path,
    workspace_root: &Path,
    skip_bwrap_bootstrap: bool,
) -> Result<SyscallAudit, String> {
    let raw = fs::read_to_string(trace_file)
        .map_err(|e| format!("failed to read strace log {}: {}", trace_file.display(), e))?;
    let canonical_root =
        fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
    Ok(parse_strace_text_opts(
        &raw,
        &canonical_root,
        skip_bwrap_bootstrap,
    ))
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn parse_strace_text(raw: &str, canonical_root: &Path) -> SyscallAudit {
    parse_strace_text_opts(raw, canonical_root, false)
}

pub fn parse_strace_text_opts(
    raw: &str,
    canonical_root: &Path,
    skip_bwrap_bootstrap: bool,
) -> SyscallAudit {
    let mut execs = BTreeSet::new();
    let mut network_connects = BTreeSet::new();
    let mut external_writes = BTreeSet::new();
    let mut total_events = 0usize;

    // Reassemble `<unfinished ...>` / `<... syscall resumed>` lines per PID
    let mut unfinished: HashMap<String, String> = HashMap::new();
    let mut complete_calls: Vec<(String, String)> = Vec::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("---") || trimmed.starts_with("+++") {
            continue;
        }
        let (pid, call) = split_pid_prefix(trimmed);

        if let Some(prefix) = call.strip_suffix("<unfinished ...>") {
            unfinished.insert(pid.to_string(), prefix.to_string());
            continue;
        }
        if call.starts_with("<... ") {
            if let Some(resumed_idx) = call.find(" resumed>") {
                let tail = &call[resumed_idx + " resumed>".len()..];
                if let Some(mut head) = unfinished.remove(pid) {
                    head.push_str(tail);
                    complete_calls.push((pid.to_string(), head));
                }
            }
            continue;
        }
        complete_calls.push((pid.to_string(), call.to_string()));
    }
    for (pid, head) in unfinished {
        complete_calls.push((pid, head));
    }

    // Track per-PID current working directory across chdir/fchdir
    let mut pid_cwds: HashMap<String, PathBuf> = HashMap::new();
    // When wrapping bwrap, ignore bwrap's own namespace bootstrap syscalls until the first
    // non-bwrap execve/execveat hands off to the sandboxed target process.
    let mut active = !skip_bwrap_bootstrap;
    let mut bwrap_pid: Option<String> = None;

    for (pid, call) in &complete_calls {
        if !active {
            if let Some(rest) = call
                .strip_prefix("execve(")
                .or_else(|| call.strip_prefix("execveat("))
                && let Some(path) = extract_first_quoted(rest)
            {
                let base = Path::new(&path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(&path);
                if base == "bwrap" {
                    bwrap_pid = Some(pid.clone());
                    continue;
                }
                // First non-bwrap execve starts target execution!
                active = true;
            } else {
                continue;
            }
        }
        // Ignore any trailing teardown syscalls from the host bwrap supervisor PID itself
        if skip_bwrap_bootstrap && bwrap_pid.as_deref() == Some(pid.as_str()) {
            continue;
        }

        let cwd = pid_cwds
            .get(pid)
            .map(PathBuf::as_path)
            .unwrap_or(canonical_root);

        if let Some(rest) = call.strip_prefix("chdir(") {
            total_events += 1;
            if !call_failed(rest)
                && let Some(dir) = extract_first_quoted(rest)
            {
                let next = PathBuf::from(resolve_against_base(&dir, cwd));
                pid_cwds.insert(pid.clone(), next);
            }
        } else if let Some(rest) = call.strip_prefix("fchdir(") {
            total_events += 1;
            if !call_failed(rest)
                && let Some(dir) = extract_fd_annotation(rest)
            {
                pid_cwds.insert(pid.clone(), PathBuf::from(normalize_lexical(Path::new(&dir))));
            }
        } else if let Some(rest) = call.strip_prefix("execve(") {
            total_events += 1;
            if let Some(path) = extract_first_quoted(rest) {
                execs.insert(path);
            }
        } else if let Some(rest) = call.strip_prefix("execveat(") {
            total_events += 1;
            if let Some(resolved) = resolve_at_path(rest, cwd) {
                execs.insert(resolved);
            } else if let Some(path) = extract_first_quoted(rest) {
                execs.insert(path);
            }
        } else if let Some(rest) = call
            .strip_prefix("connect(")
            .or_else(|| call.strip_prefix("sendto("))
            .or_else(|| call.strip_prefix("sendmsg("))
        {
            total_events += 1;
            if rest.contains("AF_INET")
                && let Some(ep) = extract_inet_endpoint(rest)
            {
                network_connects.insert(ep);
            }
        } else if let Some(rest) = call
            .strip_prefix("openat(")
            .or_else(|| call.strip_prefix("openat2("))
        {
            total_events += 1;
            if is_write_flags(rest)
                && let Some(resolved) = resolve_at_path(rest, cwd)
                && is_external_write_path(&resolved, canonical_root)
            {
                external_writes.insert(resolved);
            }
        } else if let Some(rest) = call.strip_prefix("open(") {
            total_events += 1;
            if is_write_flags(rest)
                && let Some(path) = extract_first_quoted(rest)
            {
                let resolved = resolve_against_base(&path, cwd);
                if is_external_write_path(&resolved, canonical_root) {
                    external_writes.insert(resolved);
                }
            }
        } else if let Some(rest) = call
            .strip_prefix("creat(")
            .or_else(|| call.strip_prefix("unlink("))
            .or_else(|| call.strip_prefix("truncate("))
        {
            total_events += 1;
            if let Some(path) = extract_first_quoted(rest) {
                let resolved = resolve_against_base(&path, cwd);
                if is_external_write_path(&resolved, canonical_root) {
                    external_writes.insert(resolved);
                }
            }
        } else if let Some(rest) = call.strip_prefix("unlinkat(") {
            total_events += 1;
            if let Some(resolved) = resolve_at_path(rest, cwd)
                && is_external_write_path(&resolved, canonical_root)
            {
                external_writes.insert(resolved);
            }
        } else if let Some(rest) = call
            .strip_prefix("rename(")
            .or_else(|| call.strip_prefix("symlink("))
            .or_else(|| call.strip_prefix("link("))
        {
            total_events += 1;
            for path in extract_all_quoted(rest) {
                let resolved = resolve_against_base(&path, cwd);
                if is_external_write_path(&resolved, canonical_root) {
                    external_writes.insert(resolved);
                }
            }
        } else if let Some(rest) = call
            .strip_prefix("renameat(")
            .or_else(|| call.strip_prefix("renameat2("))
            .or_else(|| call.strip_prefix("symlinkat("))
            .or_else(|| call.strip_prefix("linkat("))
        {
            total_events += 1;
            for path in extract_all_quoted(rest) {
                let resolved = resolve_against_base(&path, cwd);
                if is_external_write_path(&resolved, canonical_root) {
                    external_writes.insert(resolved);
                }
            }
        }
    }

    let execs: Vec<String> = execs.into_iter().collect();
    let network_connects: Vec<String> = network_connects.into_iter().collect();
    let external_writes: Vec<String> = external_writes.into_iter().collect();
    let audit_sha256 =
        compute_audit_sha256(&execs, &network_connects, &external_writes, total_events);

    SyscallAudit {
        tracer: "linux-strace".to_string(),
        execs,
        network_connects,
        external_writes,
        total_events,
        audit_sha256,
    }
}

fn call_failed(rest: &str) -> bool {
    rest.contains(") = -1 ")
}

fn is_write_flags(rest: &str) -> bool {
    rest.contains("O_WRONLY")
        || rest.contains("O_RDWR")
        || rest.contains("O_CREAT")
        || rest.contains("O_TRUNC")
        || rest.contains("O_APPEND")
}

fn extract_fd_annotation(arg: &str) -> Option<String> {
    let first_arg = arg.split([',', ')']).next().unwrap_or("");
    let lt = first_arg.find('<')?;
    let gt = first_arg.rfind('>')?;
    if lt < gt {
        let s = &first_arg[lt + 1..gt];
        if s.starts_with('/') {
            return Some(s.to_string());
        }
    }
    None
}

fn resolve_at_path(rest: &str, cwd: &Path) -> Option<String> {
    let raw_path = extract_first_quoted(rest)?;
    if raw_path.starts_with('/') {
        return Some(normalize_lexical(Path::new(&raw_path)));
    }
    let base: PathBuf = extract_fd_annotation(rest)
        .map(PathBuf::from)
        .unwrap_or_else(|| cwd.to_path_buf());
    Some(resolve_against_base(&raw_path, &base))
}

pub fn resolve_against_base(raw_path: &str, base: &Path) -> String {
    let p = Path::new(raw_path);
    if p.is_absolute() {
        normalize_lexical(p)
    } else {
        normalize_lexical(&base.join(p))
    }
}

pub fn normalize_lexical(path: &Path) -> String {
    let mut stack: Vec<&std::ffi::OsStr> = Vec::new();
    let mut is_abs = false;
    for comp in path.components() {
        match comp {
            Component::RootDir => {
                is_abs = true;
                stack.clear();
            }
            Component::CurDir => {}
            Component::ParentDir => {
                stack.pop();
            }
            Component::Normal(seg) => stack.push(seg),
            Component::Prefix(_) => {}
        }
    }
    let mut out = PathBuf::new();
    if is_abs {
        out.push("/");
    }
    for seg in stack {
        out.push(seg);
    }
    out.to_string_lossy().into_owned()
}

fn split_pid_prefix(line: &str) -> (&str, &str) {
    if let Some(rest) = line.strip_prefix("[pid ")
        && let Some(idx) = rest.find(']')
    {
        let pid = rest[..idx].trim();
        return (pid, rest[idx + 1..].trim_start());
    }
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i > 0 && i < bytes.len() && bytes[i] == b' ' {
        return (&line[..i], line[i..].trim_start());
    }
    ("0", line)
}

fn extract_first_quoted(s: &str) -> Option<String> {
    extract_all_quoted(s).into_iter().next()
}

fn extract_all_quoted(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '"' {
            let mut item = String::new();
            let mut escaped = false;
            for ch in chars.by_ref() {
                if escaped {
                    item.push(ch);
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    out.push(item);
                    break;
                } else {
                    item.push(ch);
                }
            }
        }
    }
    out
}

fn extract_inet_endpoint(rest: &str) -> Option<String> {
    let family = if rest.contains("AF_INET6") {
        "AF_INET6"
    } else if rest.contains("AF_INET") {
        "AF_INET"
    } else {
        return None;
    };
    let addr_section = rest.find("AF_INET").map(|idx| &rest[idx..]).unwrap_or(rest);
    let ip = extract_first_quoted(addr_section).unwrap_or_else(|| "unknown".to_string());
    let port = addr_section
        .split("htons(")
        .nth(1)
        .and_then(|p| p.split(')').next())
        .unwrap_or("?");
    Some(format!("{}:{}:{}", family, ip, port))
}

pub fn is_external_write_path(resolved_path: &str, canonical_root: &Path) -> bool {
    if !resolved_path.starts_with('/') {
        return true;
    }
    if resolved_path == "/dev/null"
        || resolved_path == "/dev/tty"
        || resolved_path.starts_with("/dev/pts/")
        || resolved_path.starts_with("/proc/self/")
    {
        return false;
    }
    let p = PathBuf::from(resolved_path);
    !p.starts_with(canonical_root)
}
