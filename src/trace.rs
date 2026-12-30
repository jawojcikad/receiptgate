use crate::crypto::sha256_bytes;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::ffi::OsString;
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
        "trace=clone,clone3,fork,vfork,execve,execveat,chdir,fchdir,open,openat,openat2,creat,unlink,unlinkat,rename,renameat,renameat2,truncate,symlink,symlinkat,link,linkat,mkdir,mkdirat,rmdir,chmod,fchmod,fchmodat,fchmodat2,chown,lchown,fchown,fchownat,mknod,mknodat,setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr,utime,utimes,futimesat,utimensat,connect,sendto,sendmsg,sendmmsg,bind,listen,io_uring_setup,io_uring_enter".to_string(),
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

/// Extracts the actual target executable when invoked via dynamic linker (`ld-linux` / `ld-musl`),
/// properly skipping value-taking loader options (`--library-path`, `--argv0`, `--preload`, etc.).
pub fn extract_loader_target(argv: &[String]) -> Option<String> {
    let mut i = 1usize; // skip argv[0] (loader itself)
    while i < argv.len() {
        let tok = argv[i].as_str();
        if tok == "--" {
            return argv.get(i + 1).cloned();
        }
        if matches!(
            tok,
            "--library-path"
                | "--argv0"
                | "--preload"
                | "--audit"
                | "--inhibit-rpath"
                | "--glibc-hwcaps-prepend"
                | "--glibc-hwcaps-mask"
                | "-rpath"
        ) {
            i += 2;
            continue;
        }
        if tok.starts_with('-') {
            i += 1;
            continue;
        }
        return Some(tok.to_string());
    }
    None
}

pub fn is_dynamic_loader_name(path: &str) -> bool {
    let base = Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(path);
    base.starts_with("ld-linux") || base.starts_with("ld-musl")
}

/// Inspects a file's `#!` shebang line (if present) and returns the interpreter binary path.
pub fn read_shebang_interpreter(path: &Path) -> Option<String> {
    let data = fs::read(path).ok()?;
    if !data.starts_with(b"#!") {
        return None;
    }
    let first_line = data
        .split(|&b| b == b'\n' || b == b'\r')
        .next()
        .unwrap_or(&[]);
    let trimmed = String::from_utf8_lossy(&first_line[2..]).trim().to_string();
    let interp = trimmed.split_whitespace().next()?;
    if interp.is_empty() {
        None
    } else {
        Some(interp.to_string())
    }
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
    let mut active = !skip_bwrap_bootstrap;
    let bwrap_root_pid: Option<String> = if skip_bwrap_bootstrap {
        complete_calls.first().map(|(pid, _)| pid.clone())
    } else {
        None
    };

    for (pid, call) in &complete_calls {
        let cwd = pid_cwds
            .get(pid)
            .map(PathBuf::as_path)
            .unwrap_or(canonical_root);

        // Propagate CWD across fork/vfork/clone/clone3 even before auditing activates
        if call.starts_with("clone(")
            || call.starts_with("clone3(")
            || call.starts_with("fork(")
            || call.starts_with("vfork(")
        {
            if let Some(child_pid) = extract_return_pid(call) {
                pid_cwds.insert(child_pid, cwd.to_path_buf());
            }
            continue;
        }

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

        let mut record_write = |raw_joined: PathBuf, return_fd_path: Option<String>| {
            // If strace -y told us the exact kernel-opened fd target (`= 4</real/path>`), trust it first!
            if let Some(ref rf) = return_fd_path {
                if rf.starts_with("pipe:[") || rf.starts_with("socket:[") {
                    return;
                }
                let real = resolve_left_to_right(&expand_proc_root(rf), Path::new("/"), true);
                if is_external_write_path_opts(&real, canonical_root, allow_ephemeral_tmp) {
                    external_writes.insert(real);
                }
                return;
            }
            let raw_s = raw_joined.to_string_lossy();
            // Fail closed on unresolvable /proc/*/fd/* or /dev/fd/* or /dev/std* (never resolve in host context!)
            if is_proc_or_dev_fd_path(&raw_s) {
                external_writes.insert(format!("<unresolvable-fd-write:{}>", raw_s));
                return;
            }
            let real = resolve_left_to_right(&raw_s, Path::new("/"), false);
            if is_proc_or_dev_fd_path(&real) {
                external_writes.insert(format!("<unresolvable-fd-write:{}>", real));
                return;
            }
            if is_external_write_path_opts(&real, canonical_root, allow_ephemeral_tmp) {
                external_writes.insert(real);
            }
        };

        if let Some(rest) = call.strip_prefix("chdir(") {
            total_events += 1;
            if !call_failed(rest)
                && let Some(dir) = extract_first_quoted(rest)
            {
                let next = PathBuf::from(resolve_left_to_right(&dir, cwd, false));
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
                record_strace_exec(&path, rest, 1, cwd, &mut execs);
            }
        } else if let Some(rest) = call.strip_prefix("execveat(") {
            total_events += 1;
            if !call_enoent(rest)
                && let Some(joined) = join_at_path(rest, cwd)
            {
                let p_s = joined.to_string_lossy().into_owned();
                record_strace_exec(&p_s, rest, 2, cwd, &mut execs);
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
            for ep in extract_sockaddr_endpoints(rest, cwd, canonical_root) {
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
                && let Some(joined) = join_at_path(rest, cwd)
            {
                record_write(joined, extract_return_fd_annotation(rest));
            }
        } else if let Some(rest) = call.strip_prefix("open(") {
            total_events += 1;
            if is_write_flags(rest)
                && let Some(path) = extract_first_quoted(rest)
            {
                record_write(
                    join_against_base(&path, cwd),
                    extract_return_fd_annotation(rest),
                );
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
            .or_else(|| call.strip_prefix("lremovexattr("))
            .or_else(|| call.strip_prefix("utime("))
            .or_else(|| call.strip_prefix("utimes("))
        {
            total_events += 1;
            if let Some(path) = extract_first_quoted(rest) {
                record_write(
                    join_against_base(&path, cwd),
                    extract_return_fd_annotation(rest),
                );
            }
        } else if let Some(rest) = call
            .strip_prefix("fchmod(")
            .or_else(|| call.strip_prefix("fchown("))
            .or_else(|| call.strip_prefix("fsetxattr("))
            .or_else(|| call.strip_prefix("fremovexattr("))
        {
            total_events += 1;
            if let Some(fd_path) = extract_fd_annotation(rest) {
                record_write(PathBuf::from(fd_path), None);
            }
        } else if let Some(rest) = call
            .strip_prefix("unlinkat(")
            .or_else(|| call.strip_prefix("mkdirat("))
            .or_else(|| call.strip_prefix("mknodat("))
            .or_else(|| call.strip_prefix("fchmodat("))
            .or_else(|| call.strip_prefix("fchmodat2("))
            .or_else(|| call.strip_prefix("fchownat("))
            .or_else(|| call.strip_prefix("futimesat("))
            .or_else(|| call.strip_prefix("utimensat("))
        {
            total_events += 1;
            if let Some(joined) = join_at_path(rest, cwd) {
                record_write(joined, None);
            } else if let Some(fd_path) = extract_fd_annotation(rest) {
                // utimensat(fd<path>, NULL, ...) (futimens!)
                record_write(PathBuf::from(fd_path), None);
            }
        } else if let Some(rest) = call
            .strip_prefix("rename(")
            .or_else(|| call.strip_prefix("link("))
        {
            total_events += 1;
            for path in extract_all_quoted(rest) {
                record_write(join_against_base(&path, cwd), None);
            }
        } else if let Some(rest) = call.strip_prefix("symlink(") {
            total_events += 1;
            let q = extract_all_quoted(rest);
            if let Some(linkpath) = q.get(1) {
                record_write(join_against_base(linkpath, cwd), None);
            }
        } else if let Some(rest) = call.strip_prefix("symlinkat(") {
            total_events += 1;
            if let Some(joined) = join_nth_at_pair(rest, 1, cwd) {
                record_write(joined, None);
            }
        } else if let Some(rest) = call
            .strip_prefix("renameat(")
            .or_else(|| call.strip_prefix("renameat2("))
            .or_else(|| call.strip_prefix("linkat("))
        {
            total_events += 1;
            if let Some(r1) = join_nth_at_pair(rest, 0, cwd) {
                record_write(r1, None);
            }
            if let Some(r2) = join_nth_at_pair(rest, 2, cwd) {
                record_write(r2, None);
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

fn record_strace_exec(
    raw_path: &str,
    rest: &str,
    argv_arg_idx: usize,
    cwd: &Path,
    execs: &mut BTreeSet<String>,
) {
    if is_proc_or_dev_fd_path(raw_path) {
        execs.insert(format!("<unresolvable-fd-exec:{}>", raw_path));
        return;
    }
    let raw_norm = normalize_lexical(&join_against_base(raw_path, cwd));
    if !raw_norm.is_empty() && !is_proc_or_dev_fd_path(&raw_norm) {
        execs.insert(raw_norm);
    }
    let canon = resolve_left_to_right(raw_path, cwd, false);
    if is_proc_or_dev_fd_path(&canon) {
        execs.insert(format!("<unresolvable-fd-exec:{}>", canon));
        return;
    }
    execs.insert(canon.clone());
    // Inspect #! shebang interpreter if script exists on disk
    if let Some(interp) = read_shebang_interpreter(Path::new(&canon)) {
        execs.insert(resolve_left_to_right(&interp, Path::new("/"), false));
    }
    // Inspect dynamic-loader argv using quote/bracket-aware top-level arg splitting
    // (immune to literal `]` inside `--argv0 "]"`!).
    if is_dynamic_loader_name(&canon) {
        let args = split_args_top_level(rest);
        if let Some(argv_arg) = args.get(argv_arg_idx) {
            let trimmed = argv_arg
                .trim()
                .strip_prefix('[')
                .unwrap_or(argv_arg)
                .strip_suffix(']')
                .unwrap_or(argv_arg);
            let argv = extract_all_quoted(trimmed);
            if let Some(target) = extract_loader_target(&argv) {
                let t_norm = normalize_lexical(&join_against_base(&target, cwd));
                if !t_norm.is_empty() && !is_proc_or_dev_fd_path(&t_norm) {
                    execs.insert(t_norm);
                }
                let t_res = resolve_left_to_right(&target, cwd, false);
                execs.insert(t_res);
            }
        }
    }
}

pub fn is_proc_or_dev_fd_path(path: &str) -> bool {
    path == "/dev/stdin"
        || path == "/dev/stdout"
        || path == "/dev/stderr"
        || path.starts_with("/dev/fd/")
        || path.starts_with("/proc/self/fd/")
        || path.starts_with("/proc/thread-self/fd/")
        || (path.starts_with("/proc/") && path.contains("/fd/"))
}

fn extract_return_pid(call: &str) -> Option<String> {
    let eq = call.rfind(") = ")?;
    let val = call[eq + 4..].split_whitespace().next()?;
    if val.chars().all(|c| c.is_ascii_digit()) && !val.is_empty() && val != "0" {
        Some(val.to_string())
    } else {
        None
    }
}

fn extract_return_fd_annotation(rest: &str) -> Option<String> {
    let eq = rest.rfind(") = ")?;
    let after = &rest[eq + 4..];
    let lt = after.find('<')?;
    let gt = after.rfind('>')?;
    if lt < gt {
        Some(after[lt + 1..gt].to_string())
    } else {
        None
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

/// Strict left-to-right `path_resolution(7)` symlink expander matching Linux kernel semantics
/// (never collapses `..` before expanding preceding symlinks). When `follow_proc_self` is false,
/// halts immediately on `/proc/*/fd/*`, `/dev/fd/*`, or `/dev/std*` so host fds are never read.
pub fn resolve_left_to_right(raw_path: &str, base: &Path, follow_proc_self: bool) -> String {
    let joined = join_against_base(raw_path, base);
    let mut pending: VecDeque<OsString> = VecDeque::new();
    for comp in joined.components() {
        match comp {
            Component::Normal(seg) => pending.push_back(seg.to_os_string()),
            Component::ParentDir => pending.push_back(OsString::from("..")),
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
        }
    }

    let mut resolved: Vec<OsString> = Vec::new();
    let mut hops: usize = 0;

    let build_path = |parts: &[OsString]| -> PathBuf {
        let mut pb = PathBuf::from("/");
        for p in parts {
            pb.push(p);
        }
        pb
    };

    while let Some(comp) = pending.pop_front() {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            resolved.pop();
            continue;
        }
        resolved.push(comp);

        let cur_path = build_path(&resolved);
        let cur_str = cur_path.to_string_lossy();
        if !follow_proc_self && is_proc_or_dev_fd_path(&cur_str) {
            return cur_str.into_owned();
        }
        if resolved.len() == 3
            && resolved[0] == "proc"
            && resolved[2] == "root"
            && (resolved[1] == "self"
                || resolved[1] == "thread-self"
                || resolved[1]
                    .to_str()
                    .is_some_and(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit())))
        {
            resolved.clear();
            continue;
        }
        if resolved[0] == "proc" && resolved.len() <= 3 {
            continue;
        }

        if let Ok(meta) = fs::symlink_metadata(&cur_path)
            && meta.file_type().is_symlink()
        {
            hops += 1;
            if hops > 40 {
                return "<symlink-loop>".to_string();
            }
            if let Ok(target) = fs::read_link(&cur_path) {
                resolved.pop();
                if target.is_absolute() {
                    resolved.clear();
                }
                let mut target_comps: Vec<OsString> = Vec::new();
                for tc in target.components() {
                    match tc {
                        Component::Normal(s) => target_comps.push(s.to_os_string()),
                        Component::ParentDir => target_comps.push(OsString::from("..")),
                        _ => {}
                    }
                }
                for tc in target_comps.into_iter().rev() {
                    pending.push_front(tc);
                }
            }
        }
    }

    build_path(&resolved).to_string_lossy().into_owned()
}

fn call_failed(rest: &str) -> bool {
    rest.rfind(") = ")
        .is_some_and(|idx| rest[idx + 4..].starts_with("-1 "))
}

fn call_enoent(rest: &str) -> bool {
    rest.rfind(") = ")
        .is_some_and(|idx| rest[idx + 4..].starts_with("-1 ENOENT"))
}

fn is_write_flags(rest: &str) -> bool {
    rest.contains("O_WRONLY")
        || rest.contains("O_RDWR")
        || rest.contains("O_CREAT")
        || rest.contains("O_TRUNC")
        || rest.contains("O_APPEND")
}

fn extract_fd_annotation(arg: &str) -> Option<String> {
    let args = split_args_top_level(arg);
    let first_arg = args.first().copied().unwrap_or("");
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

/// Splits top-level comma-separated strace arguments while respecting `"..."` strings
/// AND `<...>` `-y` fd annotations (so commas inside directory names never split an fd arg!).
fn split_args_top_level(rest: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut angle_depth: usize = 0;
    let mut brace_depth: usize = 0;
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
        match ch {
            '"' => in_quotes = true,
            '<' => angle_depth += 1,
            '>' => angle_depth = angle_depth.saturating_sub(1),
            '{' | '[' => brace_depth += 1,
            '}' | ']' => brace_depth = brace_depth.saturating_sub(1),
            ',' if angle_depth == 0 && brace_depth == 0 => {
                parts.push(rest[start..i].trim());
                start = i + 1;
            }
            ')' if angle_depth == 0 && brace_depth == 0 => {
                parts.push(rest[start..i].trim());
                return parts;
            }
            _ => {}
        }
    }
    if start < rest.len() {
        parts.push(rest[start..].trim());
    }
    parts
}

fn join_nth_at_pair(rest: &str, fd_arg_idx: usize, cwd: &Path) -> Option<PathBuf> {
    let args = split_args_top_level(rest);
    let fd_arg = args.get(fd_arg_idx)?;
    let path_arg = args.get(fd_arg_idx + 1)?;
    let raw_path = extract_first_quoted(path_arg)?;
    if raw_path.starts_with('/') {
        return Some(PathBuf::from(raw_path));
    }
    let base: PathBuf = extract_fd_annotation(fd_arg)
        .map(PathBuf::from)
        .unwrap_or_else(|| cwd.to_path_buf());
    Some(base.join(raw_path))
}

fn join_at_path(rest: &str, cwd: &Path) -> Option<PathBuf> {
    join_nth_at_pair(rest, 0, cwd)
}

fn join_against_base(raw_path: &str, base: &Path) -> PathBuf {
    let p = Path::new(raw_path);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base.join(p)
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

/// Extracts network endpoints from strace sockaddr structs ONLY (matching `sa_family=...` so
/// payload text containing `"AF_INET"` never causes false positives).
fn extract_sockaddr_endpoints(rest: &str, cwd: &Path, canonical_root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(idx) = rest.find("sa_family=AF_INET6") {
        let sec = &rest[idx..];
        let ip = extract_first_quoted(sec).unwrap_or_else(|| "unknown".to_string());
        let port = sec
            .split("htons(")
            .nth(1)
            .and_then(|p| p.split(')').next())
            .unwrap_or("?");
        out.push(format!("AF_INET6:{}:{}", ip, port));
    } else if let Some(idx) = rest.find("sa_family=AF_INET") {
        let sec = &rest[idx..];
        let ip = extract_first_quoted(sec).unwrap_or_else(|| "unknown".to_string());
        let port = sec
            .split("htons(")
            .nth(1)
            .and_then(|p| p.split(')').next())
            .unwrap_or("?");
        out.push(format!("AF_INET:{}:{}", ip, port));
    } else if let Some(idx) = rest.find("sa_family=AF_UNIX") {
        let sec = &rest[idx..];
        if let Some(sun) = extract_first_quoted(sec) {
            if sun.starts_with('@') || sun.starts_with('\0') {
                out.push(format!("AF_UNIX:{}", sun));
            } else if !sun.is_empty() && sun != "/var/run/nscd/socket" {
                let real = resolve_left_to_right(&sun, cwd, false);
                if is_external_unix_socket(&real, canonical_root) {
                    out.push(format!("AF_UNIX:{}", real));
                }
            }
        }
    } else if rest.contains("sa_family=AF_PACKET") {
        out.push("AF_PACKET".to_string());
    } else if rest.contains("sa_family=AF_VSOCK") {
        out.push("AF_VSOCK".to_string());
    }
    out
}

pub fn is_external_unix_socket(sun_path: &str, canonical_root: &Path) -> bool {
    if sun_path.is_empty() {
        return false;
    }
    // Abstract Linux Unix sockets (@...) are global within the network namespace
    if sun_path.starts_with('@') || sun_path.starts_with('\0') {
        return true;
    }
    // Exempt standard read-only glibc NSS lookup socket if present
    if sun_path == "/var/run/nscd/socket" {
        return false;
    }
    let norm = normalize_lexical(Path::new(sun_path));
    !Path::new(&norm).starts_with(canonical_root)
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
    // Under --isolate, /tmp, /run, and /dev/shm are ephemeral sandbox-only tmpfs mounts
    if allow_ephemeral_tmp
        && (resolved_path == "/tmp"
            || resolved_path.starts_with("/tmp/")
            || resolved_path == "/run"
            || resolved_path.starts_with("/run/")
            || resolved_path == "/dev/shm"
            || resolved_path.starts_with("/dev/shm/"))
    {
        return false;
    }
    let p = PathBuf::from(resolved_path);
    !p.starts_with(canonical_root)
}
