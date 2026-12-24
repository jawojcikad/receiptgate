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
        "trace=execve,execveat,open,openat,openat2,creat,connect,sendto,sendmsg".to_string(),
        "-o".to_string(),
        trace_file.to_string_lossy().into_owned(),
        "--".to_string(),
    ];
    wrapped.extend(argv.iter().cloned());
    wrapped
}

pub fn parse_strace_file(trace_file: &Path, workspace_root: &Path) -> Result<SyscallAudit, String> {
    let raw = fs::read_to_string(trace_file)
        .map_err(|e| format!("failed to read strace log {}: {}", trace_file.display(), e))?;
    let canonical_root =
        fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
    Ok(parse_strace_text(&raw, &canonical_root))
}

pub fn parse_strace_text(raw: &str, canonical_root: &Path) -> SyscallAudit {
    let mut execs = BTreeSet::new();
    let mut network_connects = BTreeSet::new();
    let mut external_writes = BTreeSet::new();
    let mut total_events = 0usize;

    // Reassemble `<unfinished ...>` / `<... syscall resumed>` lines per PID
    let mut unfinished: HashMap<String, String> = HashMap::new();
    let mut complete_calls: Vec<String> = Vec::new();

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
                    complete_calls.push(head);
                }
            }
            continue;
        }
        complete_calls.push(call.to_string());
    }
    // Flush any unfinished entries (e.g. killed mid-syscall) so they are still audited
    for (_, head) in unfinished {
        complete_calls.push(head);
    }

    for call in &complete_calls {
        if let Some(rest) = call.strip_prefix("execve(") {
            total_events += 1;
            if let Some(path) = extract_first_quoted(rest) {
                execs.insert(path);
            }
        } else if let Some(rest) = call.strip_prefix("execveat(") {
            total_events += 1;
            if let Some(resolved) = resolve_at_path(rest, canonical_root) {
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
            if rest.contains("AF_INET") {
                if let Some(ep) = extract_inet_endpoint(rest) {
                    network_connects.insert(ep);
                }
            }
        } else if let Some(rest) = call.strip_prefix("openat(") {
            total_events += 1;
            if is_write_flags(rest) {
                if let Some(resolved) = resolve_at_path(rest, canonical_root) {
                    if is_external_write_path(&resolved, canonical_root) {
                        external_writes.insert(resolved);
                    }
                }
            }
        } else if let Some(rest) = call.strip_prefix("openat2(") {
            total_events += 1;
            if is_write_flags(rest) {
                if let Some(resolved) = resolve_at_path(rest, canonical_root) {
                    if is_external_write_path(&resolved, canonical_root) {
                        external_writes.insert(resolved);
                    }
                }
            }
        } else if let Some(rest) = call.strip_prefix("open(") {
            total_events += 1;
            if is_write_flags(rest) {
                if let Some(path) = extract_first_quoted(rest) {
                    let resolved = resolve_against_base(&path, canonical_root);
                    if is_external_write_path(&resolved, canonical_root) {
                        external_writes.insert(resolved);
                    }
                }
            }
        } else if let Some(rest) = call.strip_prefix("creat(") {
            total_events += 1;
            if let Some(path) = extract_first_quoted(rest) {
                let resolved = resolve_against_base(&path, canonical_root);
                if is_external_write_path(&resolved, canonical_root) {
                    external_writes.insert(resolved);
                }
            }
        }
    }

    let execs: Vec<String> = execs.into_iter().collect();
    let network_connects: Vec<String> = network_connects.into_iter().collect();
    let external_writes: Vec<String> = external_writes.into_iter().collect();
    let audit_sha256 = compute_audit_sha256(&execs, &network_connects, &external_writes, total_events);

    SyscallAudit {
        tracer: "linux-strace".to_string(),
        execs,
        network_connects,
        external_writes,
        total_events,
        audit_sha256,
    }
}

fn is_write_flags(rest: &str) -> bool {
    rest.contains("O_WRONLY")
        || rest.contains("O_RDWR")
        || rest.contains("O_CREAT")
        || rest.contains("O_TRUNC")
        || rest.contains("O_APPEND")
}

/// Resolves the path argument of `openat` / `openat2` / `execveat`, honoring `strace -y` dirfd
/// annotations such as `4</etc>, "cron.d/evil"` as well as `AT_FDCWD, "../escape"`.
fn resolve_at_path(rest: &str, canonical_root: &Path) -> Option<String> {
    let raw_path = extract_first_quoted(rest)?;
    if raw_path.starts_with('/') {
        return Some(normalize_lexical(Path::new(&raw_path)));
    }
    // Check if the first argument before ',' has a `-y` dirfd annotation like `4</etc>`
    let first_arg = rest.split(',').next().unwrap_or("");
    let base: PathBuf = if let (Some(lt), Some(gt)) = (first_arg.find('<'), first_arg.rfind('>')) {
        if lt < gt {
            let dir_str = &first_arg[lt + 1..gt];
            if dir_str.starts_with('/') {
                PathBuf::from(dir_str)
            } else {
                canonical_root.to_path_buf()
            }
        } else {
            canonical_root.to_path_buf()
        }
    } else {
        canonical_root.to_path_buf()
    };
    Some(resolve_against_base(&raw_path, &base))
}

fn resolve_against_base(raw_path: &str, base: &Path) -> String {
    let p = Path::new(raw_path);
    if p.is_absolute() {
        normalize_lexical(p)
    } else {
        normalize_lexical(&base.join(p))
    }
}

fn normalize_lexical(path: &Path) -> String {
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
    if let Some(rest) = line.strip_prefix("[pid ") {
        if let Some(idx) = rest.find(']') {
            let pid = rest[..idx].trim();
            return (pid, rest[idx + 1..].trim_start());
        }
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
    let start = s.find('"')? + 1;
    let mut out = String::new();
    let mut escaped = false;
    for ch in s[start..].chars() {
        if escaped {
            out.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Some(out);
        } else {
            out.push(ch);
        }
    }
    None
}

fn extract_inet_endpoint(rest: &str) -> Option<String> {
    let family = if rest.contains("AF_INET6") {
        "AF_INET6"
    } else if rest.contains("AF_INET") {
        "AF_INET"
    } else {
        return None;
    };
    let addr_section = rest
        .find("AF_INET")
        .map(|idx| &rest[idx..])
        .unwrap_or(rest);
    let ip = extract_first_quoted(addr_section).unwrap_or_else(|| "unknown".to_string());
    let port = addr_section
        .split("htons(")
        .nth(1)
        .and_then(|p| p.split(')').next())
        .unwrap_or("?");
    Some(format!("{}:{}:{}", family, ip, port))
}

fn is_external_write_path(resolved_path: &str, canonical_root: &Path) -> bool {
    if !resolved_path.starts_with('/') {
        return true;
    }
    // Ignore standard harmless device/proc pseudo-files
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
