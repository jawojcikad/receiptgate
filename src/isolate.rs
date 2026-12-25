use serde::{Deserialize, Serialize};
use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SandboxSpec {
    #[serde(default)]
    pub isolate: bool,
    #[serde(default)]
    pub allow_network: bool,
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
/// - Minimal read-only OS mounts (`/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/etc`)
/// - Ephemeral `/tmp` and `/run`, private `/proc` and `/dev`
/// - Writable bind ONLY for `workspace`
/// - Automatic tmpfs masking of `<workspace>/.receiptgate` (hides Ed25519 signing keys!)
/// - Network namespace (`--unshare-net`) unless `allow_network == true` (and never when `deny_network == true`)
/// - Clean environment (`--clearenv`) with explicit allowlist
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
        "--unshare-ipc".to_string(),
        "--unshare-uts".to_string(),
        "--hostname".to_string(),
        "receiptgate-sandbox".to_string(),
    ];

    if unshare_net {
        cmd.push("--unshare-net".to_string());
    }

    // Standard read-only OS runtime trees (host $HOME secrets like ~/.ssh, ~/.aws, ~/.config/gh are NOT mounted)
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

    // Extra user-configured read-only binds (e.g. ~/.cargo, ~/.rustup)
    for raw_bind in &spec.ro_binds {
        let resolved = expand_home(raw_bind);
        if resolved.exists() {
            let s = resolved.to_string_lossy().into_owned();
            cmd.push("--ro-bind".to_string());
            cmd.push(s.clone());
            cmd.push(s.clone());
            ro_binds_used.push(s);
        }
    }

    cmd.extend([
        "--proc".to_string(),
        "/proc".to_string(),
        "--dev".to_string(),
        "/dev".to_string(),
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

    // Mask `<workspace>/.receiptgate` with an empty tmpfs so sandboxed code cannot read signing keys!
    let mut masked_paths = Vec::new();
    let rg_dir = workspace.join(".receiptgate");
    if rg_dir.exists() {
        let rg_str = rg_dir.to_string_lossy().into_owned();
        cmd.push("--tmpfs".to_string());
        cmd.push(rg_str.clone());
        masked_paths.push(rg_str);
    }

    // Also mask an explicit `--sign-key` file if it resides inside the workspace outside `.receiptgate`
    if let Some(sk) = sign_key_path
        && let Ok(canon_sk) = std::fs::canonicalize(sk)
        && canon_sk.starts_with(workspace)
        && !canon_sk.starts_with(&rg_dir)
    {
        let sk_str = canon_sk.to_string_lossy().into_owned();
        cmd.push("--ro-bind".to_string());
        cmd.push("/dev/null".to_string());
        cmd.push(sk_str.clone());
        masked_paths.push(sk_str);
    }

    // Mask workspace secret files (e.g. `.env`, `backend/.env`, `*.pem`, `*.key`) matched by `sandbox.mask_files`
    if !spec.mask_files.is_empty()
        && let Ok(mask_set) = crate::snapshot::build_globset(&spec.mask_files)
    {
        let mut candidates = Vec::new();
        collect_mask_candidates(workspace, workspace, &mask_set, &mut candidates, 64);
        for target in candidates {
            let t_str = target.to_string_lossy().into_owned();
            if !masked_paths.contains(&t_str) {
                cmd.push("--ro-bind".to_string());
                cmd.push("/dev/null".to_string());
                cmd.push(t_str.clone());
                masked_paths.push(t_str);
            }
        }
    }

    // Scrub environment variables to avoid leaking host API keys / GH_TOKEN / AWS keys into the agent
    cmd.push("--clearenv".to_string());
    let env_list = if spec.allow_env.is_empty() {
        default_env_allowlist()
    } else {
        spec.allow_env.clone()
    };
    let mut passed_env = Vec::new();
    for key in &env_list {
        if let Ok(val) = env::var(key) {
            cmd.push("--setenv".to_string());
            cmd.push(key.clone());
            cmd.push(val);
            passed_env.push(key.clone());
        }
    }
    // Always provide a safe isolated HOME=/tmp inside sandbox unless explicitly allowed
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
    };

    Ok((cmd, info))
}

fn collect_mask_candidates(
    root: &Path,
    dir: &Path,
    mask_set: &globset::GlobSet,
    out: &mut Vec<PathBuf>,
    limit: usize,
) {
    if out.len() >= limit {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.filter_map(|e| e.ok()).collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        if out.len() >= limit {
            return;
        }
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
        if meta.is_dir() {
            collect_mask_candidates(root, &path, mask_set, out, limit);
        } else if meta.is_file() || meta.file_type().is_symlink() {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            if mask_set.is_match(&rel) || mask_set.is_match(&name) {
                out.push(path);
            }
        }
    }
}
