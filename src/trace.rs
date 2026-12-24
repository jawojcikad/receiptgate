use crate::crypto::sha256_bytes;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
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
        "-e".to_string(),
        "trace=execve,openat,connect".to_string(),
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
    let canonical_root = fs::canonicalize(workspace_root)
        .unwrap_or_else(|_| workspace_root.to_path_buf());
    Ok(parse_strace_text(&raw, &canonical_root))
}

pub fn parse_strace_text(raw: &str, canonical_root: &Path) -> SyscallAudit {
    let mut execs = BTreeSet::new();
    let mut network_connects = BTreeSet::new();
    let mut external_writes = BTreeSet::new();
    let mut total_events = 0usize;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("---") || trimmed.starts_with("+++") {
            continue;
        }
        // Strip leading PID prefix if present (from -f)
        let call = strip_pid_prefix(trimmed);

        if let Some(rest) = call.strip_prefix("execve(") {
            total_events += 1;
            if let Some(path) = extract_first_quoted(rest) {
                execs.insert(path);
            }
        } else if let Some(rest) = call.strip_prefix("connect(") {
            total_events += 1;
            if rest.contains("AF_INET") {
                // Capture external IPv4/IPv6 socket connects (ignoring pure unix sockets)
                let endpoint = extract_inet_endpoint(rest);
                if let Some(ep) = endpoint {
                    network_connects.insert(ep);
                }
            }
        } else if let Some(rest) = call.strip_prefix("openat(") {
            total_events += 1;
            if rest.contains("O_WRONLY") || rest.contains("O_RDWR") || rest.contains("O_CREAT") {
                if let Some(path) = extract_first_quoted(rest) {
                    if is_external_write_path(&path, canonical_root) {
                        external_writes.insert(path);
                    }
                }
            }
        }
    }

    let execs: Vec<String> = execs.into_iter().collect();
    let network_connects: Vec<String> = network_connects.into_iter().collect();
    let external_writes: Vec<String> = external_writes.into_iter().collect();

    let canonical = format!(
        "execs={:?}\nnet={:?}\next_writes={:?}\nevents={}",
        execs, network_connects, external_writes, total_events
    );
    let audit_sha256 = sha256_bytes(canonical.as_bytes());

    SyscallAudit {
        tracer: "linux-strace".to_string(),
        execs,
        network_connects,
        external_writes,
        total_events,
        audit_sha256,
    }
}

fn strip_pid_prefix(line: &str) -> &str {
    // Handles: "12345 execve(...)" or "[pid 12345] execve(...)"
    if let Some(rest) = line.strip_prefix("[pid ") {
        if let Some(idx) = rest.find(']') {
            return rest[idx + 1..].trim_start();
        }
    }
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i > 0 && i < bytes.len() && bytes[i] == b' ' {
        return line[i..].trim_start();
    }
    line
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
    let ip = extract_first_quoted(rest).unwrap_or_else(|| "unknown".to_string());
    let port = rest
        .split("htons(")
        .nth(1)
        .and_then(|p| p.split(')').next())
        .unwrap_or("?");
    Some(format!("{}:{}:{}", family, ip, port))
}

fn is_external_write_path(path: &str, canonical_root: &Path) -> bool {
    if !path.starts_with('/') {
        return false;
    }
    // Ignore standard harmless device/temp pseudo-files
    if path.starts_with("/dev/") || path.starts_with("/proc/") {
        return false;
    }
    let p = PathBuf::from(path);
    !p.starts_with(canonical_root)
}
