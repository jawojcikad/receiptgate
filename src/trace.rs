use crate::crypto::sha256_bytes;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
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
        "trace=clone,clone3,fork,vfork,execve,execveat,chdir,fchdir,open,openat,openat2,creat,unlink,unlinkat,rename,renameat,renameat2,truncate,symlink,symlinkat,link,linkat,mkdir,mkdirat,rmdir,chmod,fchmod,fchmodat,fchmodat2,chown,lchown,fchown,fchownat,mknod,mknodat,setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr,utime,utimes,futimesat,utimensat,connect,sendto,sendmsg,sendmmsg,bind,listen,io_uring_setup,io_uring_enter,mount,move_mount,pivot_root,chroot,unshare,setns".to_string(),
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
        true,
    ))
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn parse_strace_text(raw: &str, canonical_root: &Path) -> SyscallAudit {
    parse_strace_text_opts(raw, canonical_root, false, false)
}

/// Extracts the actual target executable when invoked via dynamic linker (`ld-linux` / `ld-musl`),
/// operating on raw `OsString` bytes (preserves non-UTF-8 paths and empty option values like `--library-path ""`).
pub fn extract_loader_target_os(argv: &[OsString]) -> Option<OsString> {
    let mut i = 1usize; // skip argv[0] (loader itself)
    while i < argv.len() {
        let tok = argv[i].as_bytes();
        if tok == b"--" {
            return argv.get(i + 1).cloned();
        }
        if matches!(
            tok,
            b"--library-path"
                | b"--argv0"
                | b"--preload"
                | b"--audit"
                | b"--inhibit-rpath"
                | b"--glibc-hwcaps-prepend"
                | b"--glibc-hwcaps-mask"
                | b"-rpath"
        ) {
            i += 2;
            continue;
        }
        if tok.starts_with(b"-") {
            i += 1;
            continue;
        }
        return Some(argv[i].clone());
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
    live_trace: bool,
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
    let mut sim_symlinks: HashMap<PathBuf, PathBuf> = HashMap::new();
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

        // Propagate CWD across fork/vfork/clone/clone3 even before auditing activates,
        // and fail closed if an audited process invokes clone/clone3 with namespace creation flags!
        if call.starts_with("clone(")
            || call.starts_with("clone3(")
            || call.starts_with("fork(")
            || call.starts_with("vfork(")
        {
            if let Some(child_pid) = extract_return_pid(call) {
                pid_cwds.insert(child_pid, cwd.to_path_buf());
            }
            if active
                && !(skip_bwrap_bootstrap && bwrap_root_pid.as_deref() == Some(pid.as_str()))
                && (call.contains("CLONE_NEWNS")
                    || call.contains("CLONE_NEWUSER")
                    || call.contains("CLONE_NEWNET"))
            {
                total_events += 1;
                let tag = "<namespace-or-mount-bypass>".to_string();
                execs.insert(tag.clone());
                network_connects.insert(tag.clone());
                external_writes.insert(tag);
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

        let mut record_write = |raw_joined: PathBuf,
                                return_fd_path: Option<String>,
                                follow_final: bool,
                                sim_links: &HashMap<PathBuf, PathBuf>| {
            // If strace -y told us the exact kernel-opened fd target (`= 4</real/path>`), trust it first!
            if let Some(ref rf) = return_fd_path {
                if rf.starts_with("pipe:[") || rf.starts_with("socket:[") {
                    return;
                }
                let exp = expand_proc_root(rf);
                let real = resolve_left_to_right_os_with_links(
                    Path::new(&exp),
                    Path::new("/"),
                    true,
                    true,
                    Some(sim_links),
                );
                if is_external_write_path_os(&real, canonical_root, allow_ephemeral_tmp) {
                    external_writes.insert(real.to_string_lossy().into_owned());
                }
                return;
            }
            let raw_s = raw_joined.to_string_lossy();
            if is_proc_or_dev_fd_path(&raw_s) {
                external_writes.insert(format!("<unresolvable-fd-write:{}>", raw_s));
                return;
            }
            let real = resolve_left_to_right_os_with_links(
                &raw_joined,
                Path::new("/"),
                false,
                follow_final,
                Some(sim_links),
            );
            let real_s = real.to_string_lossy();
            if is_proc_or_dev_fd_path(&real_s) || real_s.starts_with('<') {
                external_writes.insert(if real_s.starts_with('<') {
                    real_s.into_owned()
                } else {
                    format!("<unresolvable-fd-write:{}>", real_s)
                });
                return;
            }
            if is_external_write_path_os(&real, canonical_root, allow_ephemeral_tmp) {
                external_writes.insert(real_s.into_owned());
            }
        };

        if call.starts_with("mount(")
            || call.starts_with("move_mount(")
            || call.starts_with("pivot_root(")
            || call.starts_with("chroot(")
            || call.starts_with("unshare(")
            || call.starts_with("setns(")
        {
            total_events += 1;
            let tag = "<namespace-or-mount-bypass>".to_string();
            execs.insert(tag.clone());
            network_connects.insert(tag.clone());
            external_writes.insert(tag);
        } else if let Some(rest) = call.strip_prefix("chdir(") {
            total_events += 1;
            if !call_failed(rest)
                && let Some(dir) = extract_first_quoted_os(rest)
            {
                let next = resolve_left_to_right_os_with_links(
                    Path::new(&dir),
                    cwd,
                    false,
                    true,
                    Some(&sim_symlinks),
                );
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
                && let Some(path) = extract_first_quoted_os(rest)
            {
                record_strace_exec(
                    Path::new(&path),
                    rest,
                    1,
                    cwd,
                    live_trace,
                    &sim_symlinks,
                    &mut execs,
                );
            }
        } else if let Some(rest) = call.strip_prefix("execveat(") {
            total_events += 1;
            if !call_enoent(rest)
                && let Some(joined) = join_at_path(rest, cwd)
            {
                record_strace_exec(&joined, rest, 2, cwd, live_trace, &sim_symlinks, &mut execs);
            }
        } else if call.starts_with("io_uring_setup(") || call.starts_with("io_uring_enter(") {
            total_events += 1;
            network_connects.insert("<io_uring-untraceable-bypass>".to_string());
            external_writes.insert("<io_uring-untraceable-bypass>".to_string());
        } else if let Some(rest) = call
            .strip_prefix("connect(")
            .or_else(|| call.strip_prefix("bind("))
            .or_else(|| call.strip_prefix("sendmsg("))
            .or_else(|| call.strip_prefix("sendmmsg("))
        {
            total_events += 1;
            for ep in extract_sockaddr_endpoints(rest, 1, cwd, canonical_root, &sim_symlinks) {
                network_connects.insert(ep);
            }
        } else if let Some(rest) = call.strip_prefix("sendto(") {
            total_events += 1;
            for ep in extract_sockaddr_endpoints(rest, 4, cwd, canonical_root, &sim_symlinks) {
                network_connects.insert(ep);
            }
        } else if call.starts_with("listen(") {
            total_events += 1;
            network_connects.insert("listen(socket)".to_string());
        } else if let Some(rest) = call.strip_prefix("openat(") {
            total_events += 1;
            if is_write_flags(rest)
                && let Some(joined) = join_at_path(rest, cwd)
            {
                let follow = !arg_contains_flag(rest, 2, "O_NOFOLLOW");
                record_write(
                    joined,
                    extract_return_fd_annotation(rest),
                    follow,
                    &sim_symlinks,
                );
            }
        } else if let Some(rest) = call.strip_prefix("openat2(") {
            total_events += 1;
            if is_write_flags(rest) {
                let follow = !arg_contains_flag(rest, 2, "O_NOFOLLOW");
                let in_root = arg_contains_flag(rest, 2, "RESOLVE_IN_ROOT");
                let joined_opt = if in_root {
                    let args = split_args_top_level(rest);
                    let fd_base = args.first().and_then(|a| extract_fd_annotation(a));
                    let raw_p = args.get(1).and_then(|a| extract_first_quoted_os(a));
                    match (fd_base, raw_p) {
                        (Some(base), Some(p)) => {
                            let stripped = p.as_bytes();
                            let rel = stripped
                                .iter()
                                .position(|&b| b != b'/')
                                .map(|idx| OsString::from_vec(stripped[idx..].to_vec()))
                                .unwrap_or_default();
                            Some(PathBuf::from(base).join(rel))
                        }
                        _ => join_at_path(rest, cwd),
                    }
                } else {
                    join_at_path(rest, cwd)
                };
                if let Some(joined) = joined_opt {
                    record_write(
                        joined,
                        extract_return_fd_annotation(rest),
                        follow,
                        &sim_symlinks,
                    );
                }
            }
        } else if let Some(rest) = call.strip_prefix("open(") {
            total_events += 1;
            if is_write_flags(rest)
                && let Some(path) = extract_first_quoted_os(rest)
            {
                let follow = !arg_contains_flag(rest, 1, "O_NOFOLLOW");
                record_write(
                    join_against_base_os(Path::new(&path), cwd),
                    extract_return_fd_annotation(rest),
                    follow,
                    &sim_symlinks,
                );
            }
        } else if let Some(rest) = call
            .strip_prefix("creat(")
            .or_else(|| call.strip_prefix("truncate("))
            .or_else(|| call.strip_prefix("mkdir("))
            .or_else(|| call.strip_prefix("rmdir("))
            .or_else(|| call.strip_prefix("chmod("))
            .or_else(|| call.strip_prefix("chown("))
            .or_else(|| call.strip_prefix("mknod("))
            .or_else(|| call.strip_prefix("setxattr("))
            .or_else(|| call.strip_prefix("removexattr("))
            .or_else(|| call.strip_prefix("utime("))
            .or_else(|| call.strip_prefix("utimes("))
        {
            total_events += 1;
            if let Some(path) = extract_first_quoted_os(rest) {
                record_write(
                    join_against_base_os(Path::new(&path), cwd),
                    extract_return_fd_annotation(rest),
                    true,
                    &sim_symlinks,
                );
            }
        } else if let Some(rest) = call.strip_prefix("unlink(") {
            total_events += 1;
            if let Some(path) = extract_first_quoted_os(rest) {
                let joined = join_against_base_os(Path::new(&path), cwd);
                record_write(
                    joined.clone(),
                    extract_return_fd_annotation(rest),
                    false,
                    &sim_symlinks,
                );
                if !call_failed(rest) {
                    let resolved_link = resolve_left_to_right_os_with_links(
                        &joined,
                        Path::new("/"),
                        false,
                        false,
                        Some(&sim_symlinks),
                    );
                    sim_symlinks.remove(&resolved_link);
                }
            }
        } else if let Some(rest) = call
            .strip_prefix("lchown(")
            .or_else(|| call.strip_prefix("lsetxattr("))
            .or_else(|| call.strip_prefix("lremovexattr("))
        {
            total_events += 1;
            if let Some(path) = extract_first_quoted_os(rest) {
                record_write(
                    join_against_base_os(Path::new(&path), cwd),
                    extract_return_fd_annotation(rest),
                    false,
                    &sim_symlinks,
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
                record_write(PathBuf::from(fd_path), None, true, &sim_symlinks);
            }
        } else if let Some(rest) = call.strip_prefix("unlinkat(") {
            total_events += 1;
            if let Some(joined) = join_at_path(rest, cwd) {
                record_write(joined.clone(), None, false, &sim_symlinks);
                if !call_failed(rest) {
                    let resolved_link = resolve_left_to_right_os_with_links(
                        &joined,
                        Path::new("/"),
                        false,
                        false,
                        Some(&sim_symlinks),
                    );
                    sim_symlinks.remove(&resolved_link);
                }
            }
        } else if let Some(rest) = call
            .strip_prefix("mkdirat(")
            .or_else(|| call.strip_prefix("mknodat("))
            .or_else(|| call.strip_prefix("futimesat("))
        {
            total_events += 1;
            if let Some(joined) = join_at_path(rest, cwd) {
                record_write(joined, None, true, &sim_symlinks);
            }
        } else if let Some(rest) = call
            .strip_prefix("fchmodat(")
            .or_else(|| call.strip_prefix("fchmodat2("))
            .or_else(|| call.strip_prefix("utimensat("))
        {
            total_events += 1;
            let follow = !arg_contains_flag(rest, 3, "AT_SYMLINK_NOFOLLOW");
            if let Some(joined) = join_at_path(rest, cwd) {
                record_write(joined, None, follow, &sim_symlinks);
            } else if let Some(fd_path) = extract_fd_annotation(rest) {
                // utimensat(fd<path>, NULL, ...) (futimens!)
                record_write(PathBuf::from(fd_path), None, true, &sim_symlinks);
            }
        } else if let Some(rest) = call.strip_prefix("fchownat(") {
            total_events += 1;
            let follow = !arg_contains_flag(rest, 4, "AT_SYMLINK_NOFOLLOW");
            if let Some(joined) = join_at_path(rest, cwd) {
                record_write(joined, None, follow, &sim_symlinks);
            }
        } else if let Some(rest) = call.strip_prefix("rename(") {
            total_events += 1;
            let paths = extract_all_quoted_os(rest);
            for path in &paths {
                record_write(
                    join_against_base_os(Path::new(path), cwd),
                    None,
                    false,
                    &sim_symlinks,
                );
            }
            if !call_failed(rest)
                && let (Some(old_p), Some(new_p)) = (paths.first(), paths.get(1))
            {
                let old_j = join_against_base_os(Path::new(old_p), cwd);
                let new_j = join_against_base_os(Path::new(new_p), cwd);
                update_sim_symlinks_on_rename(&mut sim_symlinks, &old_j, &new_j);
            }
        } else if let Some(rest) = call.strip_prefix("link(") {
            total_events += 1;
            for path in extract_all_quoted_os(rest) {
                record_write(
                    join_against_base_os(Path::new(&path), cwd),
                    None,
                    false,
                    &sim_symlinks,
                );
            }
        } else if let Some(rest) = call.strip_prefix("symlink(") {
            total_events += 1;
            let q = extract_all_quoted_os(rest);
            if let (Some(target), Some(linkpath)) = (q.first(), q.get(1)) {
                let joined = join_against_base_os(Path::new(linkpath), cwd);
                record_write(joined.clone(), None, false, &sim_symlinks);
                if !call_failed(rest) {
                    let resolved_link = resolve_left_to_right_os_with_links(
                        &joined,
                        Path::new("/"),
                        false,
                        false,
                        Some(&sim_symlinks),
                    );
                    sim_symlinks.insert(resolved_link, PathBuf::from(target));
                }
            }
        } else if let Some(rest) = call.strip_prefix("symlinkat(") {
            total_events += 1;
            let target = extract_first_quoted_os(rest);
            if let Some(joined) = join_nth_at_pair(rest, 1, cwd) {
                record_write(joined.clone(), None, false, &sim_symlinks);
                if !call_failed(rest)
                    && let Some(t) = target
                {
                    let resolved_link = resolve_left_to_right_os_with_links(
                        &joined,
                        Path::new("/"),
                        false,
                        false,
                        Some(&sim_symlinks),
                    );
                    sim_symlinks.insert(resolved_link, PathBuf::from(t));
                }
            }
        } else if let Some(rest) = call
            .strip_prefix("renameat(")
            .or_else(|| call.strip_prefix("renameat2("))
        {
            total_events += 1;
            let r1 = join_nth_at_pair(rest, 0, cwd);
            let r2 = join_nth_at_pair(rest, 2, cwd);
            if let Some(ref p1) = r1 {
                record_write(p1.clone(), None, false, &sim_symlinks);
            }
            if let Some(ref p2) = r2 {
                record_write(p2.clone(), None, false, &sim_symlinks);
            }
            if !call_failed(rest)
                && let (Some(old_j), Some(new_j)) = (r1, r2)
            {
                update_sim_symlinks_on_rename(&mut sim_symlinks, &old_j, &new_j);
            }
        } else if let Some(rest) = call.strip_prefix("linkat(") {
            total_events += 1;
            let follow_src = arg_contains_flag(rest, 4, "AT_SYMLINK_FOLLOW");
            if let Some(r1) = join_nth_at_pair(rest, 0, cwd) {
                record_write(r1, None, follow_src, &sim_symlinks);
            }
            if let Some(r2) = join_nth_at_pair(rest, 2, cwd) {
                record_write(r2, None, false, &sim_symlinks);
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
    raw_path: &Path,
    rest: &str,
    argv_arg_idx: usize,
    cwd: &Path,
    live_trace: bool,
    sim_links: &HashMap<PathBuf, PathBuf>,
    execs: &mut BTreeSet<String>,
) {
    let raw_s = raw_path.to_string_lossy();
    if is_proc_or_dev_fd_path(&raw_s) {
        execs.insert(format!("<unresolvable-fd-exec:{}>", raw_s));
        return;
    }
    let raw_norm = normalize_lexical(&join_against_base_os(raw_path, cwd));
    if !raw_norm.is_empty() && !is_proc_or_dev_fd_path(&raw_norm) {
        execs.insert(raw_norm);
    }
    let canon = resolve_left_to_right_os_with_links(raw_path, cwd, false, true, Some(sim_links));
    let canon_s = canon.to_string_lossy().into_owned();
    if is_proc_or_dev_fd_path(&canon_s) || canon_s.starts_with('<') {
        execs.insert(if canon_s.starts_with('<') {
            canon_s
        } else {
            format!("<unresolvable-fd-exec:{}>", canon_s)
        });
        return;
    }
    execs.insert(canon_s.clone());
    // Inspect #! shebang interpreter if script exists on disk; in live strace mode, fail closed
    // if the executed file vanished before post-hoc parsing (prevents self-deleting #! script bypass!).
    if let Some(interp) = read_shebang_interpreter(&canon) {
        let i_res = resolve_left_to_right_os_with_links(
            Path::new(&interp),
            Path::new("/"),
            false,
            true,
            Some(sim_links),
        );
        execs.insert(i_res.to_string_lossy().into_owned());
    } else if live_trace && fs::metadata(&canon).is_err() {
        execs.insert(format!("<vanished-exec-target:{}>", canon_s));
    }
    // Inspect dynamic-loader argv using quote/bracket-aware top-level arg splitting
    // (immune to literal `]` inside `--argv0 "]"` and empty `--library-path ""`!).
    if is_dynamic_loader_name(&canon_s) {
        let args = split_args_top_level(rest);
        if let Some(argv_arg) = args.get(argv_arg_idx) {
            let trimmed = argv_arg
                .trim()
                .strip_prefix('[')
                .unwrap_or(argv_arg)
                .strip_suffix(']')
                .unwrap_or(argv_arg);
            let argv = extract_all_quoted_os(trimmed);
            if let Some(target) = extract_loader_target_os(&argv) {
                let target_s = target.to_string_lossy();
                if is_proc_or_dev_fd_path(&target_s) {
                    execs.insert(format!("<unresolvable-fd-exec:{}>", target_s));
                } else {
                    let t_norm = normalize_lexical(&join_against_base_os(Path::new(&target), cwd));
                    if !t_norm.is_empty() && !is_proc_or_dev_fd_path(&t_norm) {
                        execs.insert(t_norm);
                    }
                    let t_res = resolve_left_to_right_os_with_links(
                        Path::new(&target),
                        cwd,
                        false,
                        true,
                        Some(sim_links),
                    );
                    let t_res_s = t_res.to_string_lossy().into_owned();
                    if is_proc_or_dev_fd_path(&t_res_s) || t_res_s.starts_with('<') {
                        execs.insert(if t_res_s.starts_with('<') {
                            t_res_s
                        } else {
                            format!("<unresolvable-fd-exec:{}>", t_res_s)
                        });
                    } else {
                        execs.insert(t_res_s);
                    }
                }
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

/// Strict left-to-right `path_resolution(7)` symlink expander on raw `OsStr` bytes matching Linux
/// kernel semantics (never collapses `..` before expanding preceding symlinks).
/// When `follow_proc_self` is false, halts/fails closed on `/proc/*/fd/*`, `/proc/*/cwd`,
/// `/proc/*/exe`, `/dev/fd/*`, and `/dev/std*`. When `follow_final` is false, does NOT expand a
/// symlink on the final path component (matching `unlink`, `rename`, `lchown`, `O_NOFOLLOW`, etc.).
pub fn resolve_left_to_right_os(
    raw_path: &Path,
    base: &Path,
    follow_proc_self: bool,
    follow_final: bool,
) -> PathBuf {
    resolve_left_to_right_os_with_links(raw_path, base, follow_proc_self, follow_final, None)
}

fn update_sim_symlinks_on_rename(
    sim_symlinks: &mut HashMap<PathBuf, PathBuf>,
    old_joined: &Path,
    new_joined: &Path,
) {
    let old_res = resolve_left_to_right_os_with_links(
        old_joined,
        Path::new("/"),
        false,
        false,
        Some(sim_symlinks),
    );
    let new_res = resolve_left_to_right_os_with_links(
        new_joined,
        Path::new("/"),
        false,
        false,
        Some(sim_symlinks),
    );
    sim_symlinks.remove(&new_res);
    if let Some(target) = sim_symlinks.remove(&old_res) {
        sim_symlinks.insert(new_res.clone(), target);
    }
    // Also rewrite any simulated symlinks nested inside a renamed directory
    let moved_children: Vec<(PathBuf, PathBuf)> = sim_symlinks
        .keys()
        .filter_map(|k| {
            k.strip_prefix(&old_res)
                .ok()
                .filter(|rel| !rel.as_os_str().is_empty())
                .map(|rel| (k.clone(), new_res.join(rel)))
        })
        .collect();
    for (old_k, new_k) in moved_children {
        if let Some(t) = sim_symlinks.remove(&old_k) {
            sim_symlinks.insert(new_k, t);
        }
    }
}

fn arg_contains_flag(rest: &str, arg_idx: usize, flag: &str) -> bool {
    split_args_top_level(rest)
        .get(arg_idx)
        .is_some_and(|a| a.contains(flag))
}

fn resolve_left_to_right_os_with_links(
    raw_path: &Path,
    base: &Path,
    follow_proc_self: bool,
    follow_final: bool,
    sim_links: Option<&HashMap<PathBuf, PathBuf>>,
) -> PathBuf {
    // Under POSIX/Linux path_resolution(7), a trailing `/` forces dereferencing the final symlink!
    let follow_final = follow_final || raw_path.as_os_str().as_bytes().ends_with(b"/");
    let joined = join_against_base_os(raw_path, base);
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
            return cur_path;
        }
        if resolved.len() == 3
            && resolved[0] == "proc"
            && (resolved[1] == "self"
                || resolved[1] == "thread-self"
                || resolved[1]
                    .to_str()
                    .is_some_and(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit())))
        {
            if resolved[2] == "root" {
                resolved.clear();
                continue;
            }
            if resolved[2] == "cwd" || resolved[2] == "exe" {
                if !follow_proc_self {
                    return PathBuf::from(format!("<unresolvable-proc-link:{}>", cur_str));
                }
                continue;
            }
        }
        if resolved[0] == "proc" && resolved.len() <= 3 {
            continue;
        }

        if follow_final || !pending.is_empty() {
            let link_target_opt: Option<PathBuf> = sim_links
                .and_then(|m| m.get(&cur_path).cloned())
                .or_else(|| {
                    fs::symlink_metadata(&cur_path)
                        .ok()
                        .filter(|m| m.file_type().is_symlink())
                        .and_then(|_| fs::read_link(&cur_path).ok())
                });
            if let Some(target) = link_target_opt {
                hops += 1;
                if hops > 40 {
                    return PathBuf::from("<symlink-loop>");
                }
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

    build_path(&resolved)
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
    let raw_path = extract_first_quoted_os(path_arg)?;
    if raw_path.as_bytes().first() == Some(&b'/') {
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

fn join_against_base_os(raw_path: &Path, base: &Path) -> PathBuf {
    if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        base.join(raw_path)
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

fn extract_first_quoted_os(s: &str) -> Option<OsString> {
    extract_all_quoted_os(s).into_iter().next()
}

fn extract_first_quoted(s: &str) -> Option<String> {
    extract_first_quoted_os(s).map(|o| o.to_string_lossy().into_owned())
}

/// Unescapes strace double-quoted string literals (C escapes, `\xHH`, `\NNN` octal) into raw
/// `OsString` bytes so control characters (`\n`) and non-UTF-8 bytes (`\377`) resolve accurately.
fn extract_all_quoted_os(s: &str) -> Vec<OsString> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            i += 1;
            let mut item: Vec<u8> = Vec::new();
            while i < bytes.len() {
                let b = bytes[i];
                if b == b'"' {
                    i += 1;
                    out.push(OsString::from_vec(item));
                    break;
                }
                if b == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                    let esc = bytes[i];
                    match esc {
                        b'n' => {
                            item.push(b'\n');
                            i += 1;
                        }
                        b'r' => {
                            item.push(b'\r');
                            i += 1;
                        }
                        b't' => {
                            item.push(b'\t');
                            i += 1;
                        }
                        b'v' => {
                            item.push(0x0b);
                            i += 1;
                        }
                        b'f' => {
                            item.push(0x0c);
                            i += 1;
                        }
                        b'a' => {
                            item.push(0x07);
                            i += 1;
                        }
                        b'b' => {
                            item.push(0x08);
                            i += 1;
                        }
                        b'\\' | b'"' | b'\'' => {
                            item.push(esc);
                            i += 1;
                        }
                        b'x' if i + 2 < bytes.len() => {
                            let h1 = (bytes[i + 1] as char).to_digit(16);
                            let h2 = (bytes[i + 2] as char).to_digit(16);
                            if let (Some(a), Some(c)) = (h1, h2) {
                                item.push(((a << 4) | c) as u8);
                                i += 3;
                            } else {
                                item.push(esc);
                                i += 1;
                            }
                        }
                        b'0'..=b'7' => {
                            let mut val: u32 = (esc - b'0') as u32;
                            i += 1;
                            for _ in 0..2 {
                                if i < bytes.len() && (b'0'..=b'7').contains(&bytes[i]) {
                                    val = (val << 3) | ((bytes[i] - b'0') as u32);
                                    i += 1;
                                } else {
                                    break;
                                }
                            }
                            item.push((val & 0xff) as u8);
                        }
                        other => {
                            item.push(other);
                            i += 1;
                        }
                    }
                } else {
                    item.push(b);
                    i += 1;
                }
            }
        } else {
            i += 1;
        }
    }
    out
}

/// Extracts ALL network endpoints from ONLY the syscall's sockaddr argument(s) (skipping `sendto`
/// payload buffers and iterating across every message in `sendmmsg`).
fn extract_sockaddr_endpoints(
    rest: &str,
    sockaddr_arg_idx: usize,
    cwd: &Path,
    canonical_root: &Path,
    sim_links: &HashMap<PathBuf, PathBuf>,
) -> Vec<String> {
    let args = split_args_top_level(rest);
    let Some(target) = args.get(sockaddr_arg_idx).copied() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut cursor = target;
    while let Some(pos) = cursor.find("sa_family=") {
        let after = &cursor[pos + "sa_family=".len()..];
        let next_advance = pos + "sa_family=".len();
        if after.starts_with("AF_INET6") {
            let ip = extract_first_quoted(after).unwrap_or_else(|| "unknown".to_string());
            let port = after
                .split("htons(")
                .nth(1)
                .and_then(|p| p.split(')').next())
                .unwrap_or("?");
            out.push(format!("AF_INET6:{}:{}", ip, port));
        } else if after.starts_with("AF_INET") {
            let ip = extract_first_quoted(after).unwrap_or_else(|| "unknown".to_string());
            let port = after
                .split("htons(")
                .nth(1)
                .and_then(|p| p.split(')').next())
                .unwrap_or("?");
            out.push(format!("AF_INET:{}:{}", ip, port));
        } else if after.starts_with("AF_UNIX") {
            // strace prints abstract Unix sockets with `@` OUTSIDE the quotes: `sun_path=@"name"`!
            let after_sp = after
                .find("sun_path=")
                .map(|idx| after[idx + "sun_path=".len()..].trim_start())
                .unwrap_or(after);
            if after_sp.starts_with("@\"") {
                if let Some(sun) = extract_first_quoted_os(after_sp) {
                    out.push(format!("AF_UNIX:@{}", sun.to_string_lossy()));
                }
            } else if let Some(sun) = extract_first_quoted_os(after_sp) {
                let sun_b = sun.as_bytes();
                if sun_b.first() == Some(&b'@') || sun_b.first() == Some(&0) {
                    out.push(format!("AF_UNIX:{}", sun.to_string_lossy()));
                } else if !sun_b.is_empty() && sun_b != b"/var/run/nscd/socket" {
                    let real = resolve_left_to_right_os_with_links(
                        Path::new(&sun),
                        cwd,
                        false,
                        true,
                        Some(sim_links),
                    );
                    if is_external_unix_socket_os(&real, canonical_root) {
                        out.push(format!("AF_UNIX:{}", real.to_string_lossy()));
                    }
                }
            }
        } else if after.starts_with("AF_PACKET") {
            out.push("AF_PACKET".to_string());
        } else if after.starts_with("AF_VSOCK") {
            out.push("AF_VSOCK".to_string());
        }
        cursor = &cursor[next_advance..];
    }
    out
}

pub fn is_external_unix_socket_os(sun_path: &Path, canonical_root: &Path) -> bool {
    let bytes = sun_path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes == b"/var/run/nscd/socket" {
        return false;
    }
    if bytes[0] == b'@' || bytes[0] == 0 {
        return true;
    }
    !sun_path.starts_with(canonical_root)
}

pub fn is_external_write_path_os(
    resolved_path: &Path,
    canonical_root: &Path,
    allow_ephemeral_tmp: bool,
) -> bool {
    let bytes = resolved_path.as_os_str().as_bytes();
    if bytes.first() != Some(&b'/') {
        return true;
    }
    if bytes == b"/dev/null" || bytes == b"/dev/tty" || bytes.starts_with(b"/dev/pts/") {
        return false;
    }
    if allow_ephemeral_tmp
        && (bytes == b"/tmp"
            || bytes.starts_with(b"/tmp/")
            || bytes == b"/run"
            || bytes.starts_with(b"/run/")
            || bytes == b"/dev/shm"
            || bytes.starts_with(b"/dev/shm/"))
    {
        return false;
    }
    !resolved_path.starts_with(canonical_root)
}

#[allow(dead_code)]
pub fn is_external_write_path_opts(
    resolved_path: &str,
    canonical_root: &Path,
    allow_ephemeral_tmp: bool,
) -> bool {
    is_external_write_path_os(Path::new(resolved_path), canonical_root, allow_ephemeral_tmp)
}

#[allow(dead_code)]
pub fn os_str_contains_proc_fd(p: &OsStr) -> bool {
    is_proc_or_dev_fd_path(&p.to_string_lossy())
}
