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
        "trace=execve,execveat,chdir,fchdir,open,openat,openat2,creat,unlink,unlinkat,rename,renameat,renameat2,truncate,symlink,symlinkat,link,linkat,mkdir,mkdirat,rmdir,chmod,fchmodat,fchmodat2,chown,lchown,fchownat,mknod,mknodat,setxattr,lsetxattr,removexattr,utimensat,connect,sendto,sendmsg,sendmmsg,bind,listen,io_uring_setup,io_uring_enter".to_string(),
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
    let allow_ephemeral_tmp = skip_bwrap_bootstrap;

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

    let mut pid_cwds: HashMap<String, PathBuf> = HashMap::new();
    // Fix bwrap_pid strictly to the very first PID observed (never match target basename "bwrap"!)
    let mut active = !skip_bwrap_bootstrap;
    let bwrap_root_pid: Option<String> = if skip_bwrap_bootstrap {
        complete_calls.first().map(|(pid, _)| pid.clone())
    } else {
        None
    };

    for (pid, call) in &complete_calls {
        if !active {
            if bwrap_root_pid.as_deref() != Some(pid.as_str())
                && (call.starts_with("execve(") || call.starts_with("execveat("))
            {
                active = true;
            } else {
                continue;
            }
        }
        if skip_bwrap_bootstrap && bwrap_root_pid.as_deref() == Some(pid.as_str()) {
            continue;
        }

        let cwd = pid_cwds
            .get(pid)
            .map(PathBuf::as_path)
            .unwrap_or(canonical_root);

        let mut record_write = |raw_resolved: String| {
            let expanded = expand_proc_root(&raw_resolved);
            let real = canonicalize_best_effort(&expanded);
            if is_external_write_path_opts(&real, canonical_root, allow_ephemeral_tmp) {
                external_writes.insert(real);
            }
        };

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
                pid_cwds.insert(
                    pid.clone(),
                    PathBuf::from(normalize_lexical(Path::new(&dir))),
                );
            }
        } else if let Some(rest) = call.strip_prefix("execve(") {
            total_events += 1;
            if !call_enoent(rest)
                && let Some(path) = extract_first_quoted(rest)
            {
                let canon = canonicalize_best_effort(&path);
                execs.insert(canon);
            }
        } else if let Some(rest) = call.strip_prefix("execveat(") {
            total_events += 1;
            if !call_enoent(rest) {
                if let Some(resolved) = resolve_at_path(rest, cwd) {
                    execs.insert(canonicalize_best_effort(&resolved));
                } else if let Some(path) = extract_first_quoted(rest) {
                    execs.insert(canonicalize_best_effort(&path));
                }
            }
        } else if call.starts_with("io_uring_setup(") || call.starts_with("io_uring_enter(") {
            total_events += 1;
            network_connects.insert("<io_uring-untraceable-bypass>".to_string());
            external_writes.insert("<io_uring-untraceable-bypass>".to_string());
        } else if let Some(rest) = call
            .strip_prefix("connect(")
            .or_else(|| call.strip_prefix("sendto("))
            .or_else(|| call.strip_prefix("sendmsg("))
            .or_else(|| call.strip_prefix("sendmmsg("))
            .or_else(|| call.strip_prefix("bind("))
        {
            total_events += 1;
            if rest.contains("AF_INET")
                && let Some(ep) = extract_inet_endpoint(rest)
            {
                network_connects.insert(ep);
            }
        } else if call.starts_with("listen(") {
            total_events += 1;
            network_connects.insert("listen(socket)".to_string());
        } else if let Some(rest) = call
            .strip_prefix("openat(")
            .or_else(|| call.strip_prefix("openat2("))
        {
            total_events += 1;
            if is_write_flags(rest)
                && let Some(resolved) = resolve_at_path(rest, cwd)
            {
                record_write(resolved);
            }
        } else if let Some(rest) = call.strip_prefix("open(") {
            total_events += 1;
            if is_write_flags(rest)
                && let Some(path) = extract_first_quoted(rest)
            {
                record_write(resolve_against_base(&path, cwd));
            }
        } else if let Some(rest) = call
            .strip_prefix("creat(")
            .or_else(|| call.strip_prefix("unlink("))
            .or_else(|| call.strip_prefix("truncate("))
            .or_else(|| call.strip_prefix("mkdir("))
            .or_else(|| call.strip_prefix("rmdir("))
            .or_else(|| call.strip_prefix("chmod("))
            .or_else(|| call.strip_prefix("chown("))
            .or_else(|| call.strip_prefix("lchown("))
            .or_else(|| call.strip_prefix("mknod("))
            .or_else(|| call.strip_prefix("setxattr("))
            .or_else(|| call.strip_prefix("lsetxattr("))
            .or_else(|| call.strip_prefix("removexattr("))
        {
            total_events += 1;
            if let Some(path) = extract_first_quoted(rest) {
                record_write(resolve_against_base(&path, cwd));
            }
        } else if let Some(rest) = call
            .strip_prefix("unlinkat(")
            .or_else(|| call.strip_prefix("mkdirat("))
            .or_else(|| call.strip_prefix("mknodat("))
            .or_else(|| call.strip_prefix("fchmodat("))
            .or_else(|| call.strip_prefix("fchmodat2("))
            .or_else(|| call.strip_prefix("fchownat("))
            .or_else(|| call.strip_prefix("utimensat("))
        {
            total_events += 1;
            if let Some(resolved) = resolve_at_path(rest, cwd) {
                record_write(resolved);
            }
        } else if let Some(rest) = call
            .strip_prefix("rename(")
            .or_else(|| call.strip_prefix("link("))
        {
            total_events += 1;
            for path in extract_all_quoted(rest) {
                record_write(resolve_against_base(&path, cwd));
            }
        } else if let Some(rest) = call.strip_prefix("symlink(") {
            total_events += 1;
            let q = extract_all_quoted(rest);
            if let Some(linkpath) = q.get(1) {
                record_write(resolve_against_base(linkpath, cwd));
            }
        } else if let Some(rest) = call.strip_prefix("symlinkat(") {
            total_events += 1;
            // symlinkat(target, newdirfd, linkpath)
            if let Some(resolved) = resolve_nth_at_pair(rest, 1, cwd) {
                record_write(resolved);
            }
        } else if let Some(rest) = call
            .strip_prefix("renameat(")
            .or_else(|| call.strip_prefix("renameat2("))
            .or_else(|| call.strip_prefix("linkat("))
        {
            total_events += 1;
            // (olddirfd, oldpath, newdirfd, newpath, ...)
            if let Some(r1) = resolve_nth_at_pair(rest, 0, cwd) {
                record_write(r1);
            }
            if let Some(r2) = resolve_nth_at_pair(rest, 2, cwd) {
                record_write(r2);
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

fn expand_proc_root(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("/proc/self/root") {
        if rest.is_empty() {
            return "/".to_string();
        }
        if rest.starts_with('/') {
            return rest.to_string();
        }
    }
    if let Some(rest) = path.strip_prefix("/proc/thread-self/root") {
        if rest.is_empty() {
            return "/".to_string();
        }
        if rest.starts_with('/') {
            return rest.to_string();
        }
    }
    path.to_string()
}

pub fn canonicalize_best_effort(path: &str) -> String {
    let mut current = PathBuf::from(path);
    for _ in 0..40 {
        if let Ok(canon) = fs::canonicalize(&current) {
            return canon.to_string_lossy().into_owned();
        }
        if let Ok(meta) = fs::symlink_metadata(&current)
            && meta.file_type().is_symlink()
            && let Ok(target) = fs::read_link(&current)
        {
            let next = if target.is_absolute() {
                target
            } else {
                current
                    .parent()
                    .unwrap_or_else(|| Path::new("/"))
                    .join(target)
            };
            current = PathBuf::from(normalize_lexical(&next));
            continue;
        }
        if let (Some(parent), Some(name)) = (current.parent(), current.file_name())
            && let Ok(canon_parent) = fs::canonicalize(parent)
        {
            return canon_parent.join(name).to_string_lossy().into_owned();
        }
        break;
    }
    current.to_string_lossy().into_owned()
}

fn call_failed(rest: &str) -> bool {
    rest.contains(") = -1 ")
}

fn call_enoent(rest: &str) -> bool {
    rest.contains(") = -1 ENOENT")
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

fn split_args_top_level(rest: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut start = 0usize;
    for (i, ch) in rest.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
            continue;
        }
        if ch == '"' {
            in_quotes = true;
        } else if ch == ',' {
            parts.push(rest[start..i].trim());
            start = i + 1;
        } else if ch == ')' {
            parts.push(rest[start..i].trim());
            return parts;
        }
    }
    if start < rest.len() {
        parts.push(rest[start..].trim());
    }
    parts
}

fn resolve_nth_at_pair(rest: &str, fd_arg_idx: usize, cwd: &Path) -> Option<String> {
    let args = split_args_top_level(rest);
    let fd_arg = args.get(fd_arg_idx)?;
    let path_arg = args.get(fd_arg_idx + 1)?;
    let raw_path = extract_first_quoted(path_arg)?;
    if raw_path.starts_with('/') {
        return Some(normalize_lexical(Path::new(&raw_path)));
    }
    let base: PathBuf = extract_fd_annotation(fd_arg)
        .map(PathBuf::from)
        .unwrap_or_else(|| cwd.to_path_buf());
    Some(resolve_against_base(&raw_path, &base))
}

fn resolve_at_path(rest: &str, cwd: &Path) -> Option<String> {
    resolve_nth_at_pair(rest, 0, cwd)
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

pub fn is_external_write_path_opts(
    resolved_path: &str,
    canonical_root: &Path,
    allow_ephemeral_tmp: bool,
) -> bool {
    if !resolved_path.starts_with('/') {
        return true;
    }
    // Only exempt explicit safe character devices — NEVER /proc/self/* or /proc/<pid>/* !
    if resolved_path == "/dev/null"
        || resolved_path == "/dev/tty"
        || resolved_path.starts_with("/dev/pts/")
    {
        return false;
    }
    // Under --isolate, /tmp and /run are ephemeral sandbox-only tmpfs mounts (never touch host)
    if allow_ephemeral_tmp
        && (resolved_path == "/tmp"
            || resolved_path.starts_with("/tmp/")
            || resolved_path == "/run"
            || resolved_path.starts_with("/run/"))
    {
        return false;
    }
    let p = PathBuf::from(resolved_path);
    !p.starts_with(canonical_root)
}
