use serde::{Deserialize, Serialize};
use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

const MAX_MASKED_ENTRIES: usize = 256;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxSpec {
    #[serde(default)]
    pub isolate: bool,
    #[serde(default)]
    pub allow_network: bool,
    #[serde(default)]
    pub allow_git_write: bool,
    #[serde(default)]
    pub ro_binds: Vec<String>,
    #[serde(default)]
    pub allow_env: Vec<String>,
    #[serde(default)]
    pub mask_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxInfo {
    pub backend: String,
    pub unshare_net: bool,
    pub unshare_pid: bool,
    pub unshare_ipc: bool,
    pub unshare_uts: bool,
    pub ro_binds: Vec<String>,
    pub masked_paths: Vec<String>,
    pub env_allowlist: Vec<String>,
    #[serde(default)]
    pub spec: SandboxSpec,
}

pub fn bwrap_available() -> bool {
    Command::new("bwrap")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn default_env_allowlist() -> Vec<String> {
    vec![
        "PATH".to_string(),
        "LANG".to_string(),
        "LC_ALL".to_string(),
        "TERM".to_string(),
        "TZ".to_string(),
    ]
}

fn expand_home(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/")
        && let Ok(home) = env::var("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    if let Some(rest) = raw.strip_prefix("$HOME/")
        && let Ok(home) = env::var("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(raw)
}

/// Builds a `bwrap` command wrapping `argv` inside isolated Linux namespaces:
/// - `--unshare-pid --as-pid-1` (preserves full PID isolation AND accurate wait4/rusage propagation!)
/// - Minimal read-only OS mounts (`/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/etc`)
/// - Ephemeral `/tmp` and `/run`, private `/proc` and `/dev`
/// - Writable bind ONLY for `workspace`
/// - User `ro_binds` mounted AFTER `/tmp` and `workspace` so they are never shadowed
/// - Automatic masking of `<workspace>/.receiptgate`, `<workspace>/.git` (RO + `.git/config` masked
///   unless `allow_git_write = true`), `--sign-key`, and recursive `sandbox.mask_files` (fail-closed)
/// - Sanitized `PATH` (no host `$HOME` path leakage) + `--clearenv` allowlist
pub fn wrap_with_bwrap(
    argv: &[String],
    workspace: &Path,
    spec: &SandboxSpec,
    deny_network_policy: bool,
    sign_key_path: Option<&Path>,
) -> Result<(Vec<String>, SandboxInfo), String> {
    if !bwrap_available() {
        return Err(
            "FAIL-CLOSED: --isolate / [sandbox].isolate requires 'bwrap' (bubblewrap), which is not installed"
                .to_string(),
        );
    }

    let unshare_net = deny_network_policy || !spec.allow_network;
    let ws_str = workspace.to_string_lossy().into_owned();

    let mut cmd = vec![
        "bwrap".to_string(),
        "--die-with-parent".to_string(),
        "--unshare-user-try".to_string(),
        "--unshare-pid".to_string(),
        "--as-pid-1".to_string(),
        "--unshare-ipc".to_string(),
        "--unshare-uts".to_string(),
        "--hostname".to_string(),
        "receiptgate-sandbox".to_string(),
    ];

    if unshare_net {
        cmd.push("--unshare-net".to_string());
    }

    // 1. Standard read-only OS runtime trees
    let mut ro_binds_used = Vec::new();
    for sys_dir in ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc"] {
        let p = Path::new(sys_dir);
        if p.exists() {
            cmd.push("--ro-bind".to_string());
            cmd.push(sys_dir.to_string());
            cmd.push(sys_dir.to_string());
            ro_binds_used.push(sys_dir.to_string());
        }
    }

    // 2. Virtual filesystems, ephemeral /tmp & /run, and writable workspace
    cmd.extend([
        "--proc".to_string(),
        "/proc".to_string(),
        "--dev".to_string(),
        "/dev".to_string(),
        "--tmpfs".to_string(),
        "/dev/shm".to_string(),
        "--tmpfs".to_string(),
        "/tmp".to_string(),
        "--tmpfs".to_string(),
        "/run".to_string(),
        "--bind".to_string(),
        ws_str.clone(),
        ws_str.clone(),
        "--chdir".to_string(),
        ws_str,
    ]);

    // 3. Extra user-configured read-only binds AFTER /tmp and workspace so they are never shadowed
    let mut extra_ro_paths: Vec<PathBuf> = Vec::new();
    for raw_bind in &spec.ro_binds {
        let resolved = expand_home(raw_bind);
        if resolved.exists() {
            let canon = std::fs::canonicalize(&resolved).unwrap_or(resolved);
            let s = canon.to_string_lossy().into_owned();
            cmd.push("--ro-bind".to_string());
            cmd.push(s.clone());
            cmd.push(s.clone());
            ro_binds_used.push(s);
            extra_ro_paths.push(canon);
        }
    }

    // Track ALL mounted read-only roots (system RO mounts + user ro_binds) so symlink/key masking
    // covers targets reachable through `/etc`, `/usr`, `/lib`, etc. as well as `extra_ro_paths`.
    let mut all_ro_paths: Vec<PathBuf> = extra_ro_paths;
    for p in &ro_binds_used {
        let pb = PathBuf::from(p);
        let canon = std::fs::canonicalize(&pb).unwrap_or(pb);
        if !all_ro_paths.contains(&canon) {
            all_ro_paths.push(canon);
        }
    }

    let mut masked_paths = Vec::new();

    // 4. Mask `<workspace>/.receiptgate` safely (handle dir / regular file / symlink without crashing bwrap)
    let rg_path = workspace.join(".receiptgate");
    if let Ok(meta) = std::fs::symlink_metadata(&rg_path) {
        if meta.is_dir() {
            let rg_str = rg_path.to_string_lossy().into_owned();
            cmd.push("--tmpfs".to_string());
            cmd.push(rg_str.clone());
            masked_paths.push(rg_str);
        } else if meta.is_file() {
            let rg_str = rg_path.to_string_lossy().into_owned();
            cmd.push("--ro-bind".to_string());
            cmd.push("/dev/null".to_string());
            cmd.push(rg_str.clone());
            masked_paths.push(rg_str);
        } else if meta.file_type().is_symlink()
            && let Ok(canon) = std::fs::canonicalize(&rg_path)
            && (canon.starts_with(workspace)
                || all_ro_paths.iter().any(|r| canon.starts_with(r)))
        {
            let c_str = canon.to_string_lossy().into_owned();
            if !masked_paths.contains(&c_str) {
                if canon.is_dir() {
                    cmd.push("--tmpfs".to_string());
                    cmd.push(c_str.clone());
                    masked_paths.push(c_str);
                } else if canon.is_file() {
                    cmd.push("--ro-bind".to_string());
                    cmd.push("/dev/null".to_string());
                    cmd.push(c_str.clone());
                    masked_paths.push(c_str);
                }
            }
        }
    }

    // 5. Protect `<workspace>/.git` (handles dir, worktree/submodule regular file, and symlink safely)
    let git_dir = workspace.join(".git");
    if !spec.allow_git_write
        && let Ok(git_meta) = std::fs::symlink_metadata(&git_dir)
    {
        if git_meta.is_file() {
            // Git worktrees and submodules use a regular `.git` file (`gitdir: ...`)
            let git_str = git_dir.to_string_lossy().into_owned();
            cmd.push("--ro-bind".to_string());
            cmd.push(git_str.clone());
            cmd.push(git_str);
        } else {
            let protect_git_dir = if git_meta.is_dir() {
                Some(git_dir.clone())
            } else if git_meta.file_type().is_symlink() {
                std::fs::canonicalize(&git_dir).ok().filter(|canon| {
                    canon.is_dir()
                        && (canon.starts_with(workspace)
                            || all_ro_paths.iter().any(|r| canon.starts_with(r)))
                })
            } else {
                None
            };
            if let Some(target_git) = protect_git_dir {
                let git_str = target_git.to_string_lossy().into_owned();
                cmd.push("--ro-bind".to_string());
                cmd.push(git_str.clone());
                cmd.push(git_str);
                for secret_file in ["config", "FETCH_HEAD"] {
                    let f = target_git.join(secret_file);
                    if let Ok(m) = std::fs::symlink_metadata(&f)
                        && m.is_file()
                    {
                        let f_str = f.to_string_lossy().into_owned();
                        if !masked_paths.contains(&f_str) {
                            cmd.push("--ro-bind".to_string());
                            cmd.push("/dev/null".to_string());
                            cmd.push(f_str.clone());
                            masked_paths.push(f_str);
                        }
                    }
                }
                let git_logs = target_git.join("logs");
                if let Ok(m) = std::fs::symlink_metadata(&git_logs)
                    && m.is_dir()
                {
                    let l_str = git_logs.to_string_lossy().into_owned();
                    if !masked_paths.contains(&l_str) {
                        cmd.push("--tmpfs".to_string());
                        cmd.push(l_str.clone());
                        masked_paths.push(l_str);
                    }
                }
            }
        }
    }

    // 6. Mask explicit `--sign-key` if inside workspace OR any mounted RO path (including /etc, /usr, ...)
    if let Some(sk) = sign_key_path
        && let Ok(canon_sk) = std::fs::canonicalize(sk)
    {
        let inside_ws = canon_sk.starts_with(workspace) && !canon_sk.starts_with(&rg_path);
        let inside_ro = all_ro_paths.iter().any(|r| canon_sk.starts_with(r));
        if inside_ws || inside_ro {
            let sk_str = canon_sk.to_string_lossy().into_owned();
            if !masked_paths.contains(&sk_str) {
                cmd.push("--ro-bind".to_string());
                cmd.push("/dev/null".to_string());
                cmd.push(sk_str.clone());
                masked_paths.push(sk_str);
            }
        }
    }

    // 7. Recursively mask secret files & dirs matched by `sandbox.mask_files` (never mount onto symlinks!)
    if !spec.mask_files.is_empty() {
        let mask_set = crate::snapshot::build_globset(&spec.mask_files)?;
        let mut candidates = Vec::new();
        collect_mask_candidates(
            workspace,
            workspace,
            &mask_set,
            &mut candidates,
            MAX_MASKED_ENTRIES,
        )?;
        for (target, kind) in candidates {
            match kind {
                MaskKind::Dir => {
                    let t_str = target.to_string_lossy().into_owned();
                    if !masked_paths.contains(&t_str) {
                        cmd.push("--tmpfs".to_string());
                        cmd.push(t_str.clone());
                        masked_paths.push(t_str);
                    }
                }
                MaskKind::File => {
                    let t_str = target.to_string_lossy().into_owned();
                    if !masked_paths.contains(&t_str) {
                        cmd.push("--ro-bind".to_string());
                        cmd.push("/dev/null".to_string());
                        cmd.push(t_str.clone());
                        masked_paths.push(t_str);
                    }
                }
                MaskKind::Symlink => {
                    // Never pass a symlink as a bwrap mount destination (bwrap aborts!).
                    // If the symlink target is reachable inside workspace OR any mounted RO root
                    // (including system RO binds like /etc), mask the canonical target instead.
                    if let Ok(canon) = std::fs::canonicalize(&target) {
                        let reachable = canon.starts_with(workspace)
                            || all_ro_paths.iter().any(|r| canon.starts_with(r));
                        if reachable {
                            let c_str = canon.to_string_lossy().into_owned();
                            if !masked_paths.contains(&c_str) {
                                if canon.is_dir() {
                                    cmd.push("--tmpfs".to_string());
                                    cmd.push(c_str.clone());
                                    masked_paths.push(c_str);
                                } else if canon.is_file() {
                                    cmd.push("--ro-bind".to_string());
                                    cmd.push("/dev/null".to_string());
                                    cmd.push(c_str.clone());
                                    masked_paths.push(c_str);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 8. Scrub environment variables and sanitize PATH to mounted prefixes only
    cmd.push("--clearenv".to_string());
    let env_list = if spec.allow_env.is_empty() {
        default_env_allowlist()
    } else {
        spec.allow_env.clone()
    };
    let mut passed_env = Vec::new();
    for key in &env_list {
        if key == "PATH" {
            let sanitized = sanitize_path(&ro_binds_used, workspace);
            cmd.push("--setenv".to_string());
            cmd.push("PATH".to_string());
            cmd.push(sanitized);
            passed_env.push("PATH(sanitized)".to_string());
        } else if let Ok(val) = env::var(key) {
            cmd.push("--setenv".to_string());
            cmd.push(key.clone());
            cmd.push(val);
            passed_env.push(key.clone());
        }
    }
    if !passed_env.iter().any(|k| k == "HOME") {
        cmd.push("--setenv".to_string());
        cmd.push("HOME".to_string());
        cmd.push("/tmp".to_string());
        passed_env.push("HOME=/tmp".to_string());
    }

    cmd.push("--".to_string());
    cmd.extend(argv.iter().cloned());

    let info = SandboxInfo {
        backend: "linux-bwrap".to_string(),
        unshare_net,
        unshare_pid: true,
        unshare_ipc: true,
        unshare_uts: true,
        ro_binds: ro_binds_used,
        masked_paths,
        env_allowlist: passed_env,
        spec: spec.clone(),
    };

    Ok((cmd, info))
}

fn sanitize_path(ro_binds: &[String], workspace: &Path) -> String {
    let host_path = env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into());
    let mut kept = Vec::new();
    for entry in host_path.split(':') {
        if entry.is_empty() || !entry.starts_with('/') {
            continue;
        }
        // Collapse `..` components before checking prefix so `/usr/bin/../../home/user` cannot leak
        let norm_str = crate::trace::normalize_lexical(Path::new(entry));
        let p = Path::new(&norm_str);
        let mounted = p.starts_with(workspace)
            || ro_binds.iter().any(|r| p.starts_with(Path::new(r)));
        if mounted && !kept.iter().any(|k| k == &norm_str) {
            kept.push(norm_str);
        }
    }
    if kept.is_empty() {
        "/usr/local/bin:/usr/bin:/bin".to_string()
    } else {
        kept.join(":")
    }
}

#[derive(Clone, Copy)]
enum MaskKind {
    Dir,
    File,
    Symlink,
}

fn collect_mask_candidates(
    root: &Path,
    dir: &Path,
    mask_set: &globset::GlobSet,
    out: &mut Vec<(PathBuf, MaskKind)>,
    limit: usize,
) -> Result<(), String> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Ok(());
    };
    let mut entries: Vec<_> = rd.filter_map(|e| e.ok()).collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if matches!(
            name.as_str(),
            ".git" | "target" | "node_modules" | ".receiptgate"
        ) {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");

        if meta.file_type().is_symlink() {
            if mask_set.is_match(&rel) || mask_set.is_match(&name) {
                if out.len() >= limit {
                    return Err(format!(
                        "FAIL-CLOSED: sandbox.mask_files matched more than {} entries; refine globs",
                        limit
                    ));
                }
                out.push((path, MaskKind::Symlink));
            }
        } else if meta.is_dir() {
            if mask_set.is_match(&rel) || mask_set.is_match(&name) {
                if out.len() >= limit {
                    return Err(format!(
                        "FAIL-CLOSED: sandbox.mask_files matched more than {} entries; refine globs",
                        limit
                    ));
                }
                out.push((path, MaskKind::Dir));
            } else {
                collect_mask_candidates(root, &path, mask_set, out, limit)?;
            }
        } else if meta.is_file() && (mask_set.is_match(&rel) || mask_set.is_match(&name)) {
            if out.len() >= limit {
                return Err(format!(
                    "FAIL-CLOSED: sandbox.mask_files matched more than {} entries; refine globs",
                    limit
                ));
            }
            out.push((path, MaskKind::File));
        }
    }
    Ok(())
}
