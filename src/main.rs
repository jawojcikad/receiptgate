mod contract;
mod crypto;
mod elf;
mod isolate;
mod ptrace_tracer;
mod receipt;
mod runner;
mod snapshot;
mod trace;

use contract::{
    Contract, evaluate_budget, evaluate_ensures, evaluate_requires, preset_contract_toml,
    run_oracles,
};
use crypto::{
    generate_ephemeral_signing_key, generate_keypair, load_signing_key, random_hex, short_hex,
};
use isolate::wrap_with_bwrap;
use ptrace_tracer::{native_ptrace_supported, run_ptrace_measured};
use receipt::{
    BuildReceiptInput, ReceiptEnvelope, build_receipt, diff_receipts, render_markdown_summary,
    render_pr_comment, verify_receipt,
};
use runner::{ExecOutcome, ResourceUsage, StreamDigest, run_measured};
use snapshot::{diff_snapshots, snapshot_workspace};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use trace::{parse_strace_file, strace_available, wrap_with_strace};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
        print_usage();
        return ExitCode::SUCCESS;
    }

    let code = match args[0].as_str() {
        "init" => cmd_init(&args[1..]),
        "keygen" => cmd_keygen(&args[1..]),
        "run" => cmd_run(&args[1..]),
        "verify" => cmd_verify(&args[1..]),
        "replay" => cmd_replay(&args[1..]),
        "diff" => cmd_diff(&args[1..]),
        "--version" | "-V" => {
            println!("receiptgate {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        other => Err(format!(
            "unknown subcommand '{}'. Run 'receiptgate --help'.",
            other
        )),
    };

    match code {
        Ok(0) => ExitCode::SUCCESS,
        Ok(n) => ExitCode::from(n),
        Err(msg) => {
            eprintln!("error: {}", msg);
            ExitCode::from(1)
        }
    }
}

fn print_usage() {
    println!(
        r#"receiptgate {} — Close-to-the-metal execution contracts & signed replay receipts

USAGE:
    receiptgate <SUBCOMMAND> [OPTIONS]

SUBCOMMANDS:
    init [--out receiptgate.toml] [--preset default|agent-safe|rust-release|strict-offline] [--force]
        Write a starter or preset TOML execution contract (requires / sandbox / budget / ensures / oracle).

    keygen [--out-dir .receiptgate/keys] [--name signing] [--force]
        Generate an offline Ed25519 signing/verifying keypair (secret created atomically 0600).

    run [OPTIONS] -- <COMMAND...>
        Execute <COMMAND> under a contract (or zero-config --preset), measure kernel wait4/rusage,
        hash pre/post workspace Merkle trees, run external & differential oracles,
        and emit a tamper-evident JSON receipt (and optional Markdown / PR Proof Block).
        Options:
          --contract <path>     Contract TOML path (default: receiptgate.toml)
          --preset <name>       Built-in zero-config preset: agent-safe | rust-release | strict-offline
          --workspace <dir>     Workspace directory (default: current dir)
          --out <path>          Output JSON receipt path (default: run.receipt.json)
          --summary-md <path>   Optional 1-page Markdown release receipt path
          --pr-comment <path>   Optional compact collapsible GitHub PR Proof Block Markdown path
          --comment-id <id>     Optional PR comment marker ID ([A-Za-z0-9._-]+, max 64 chars)
          --sign-key <path>     Ed25519 secret key to sign the receipt
          --ephemeral-pubkey-out <path>  Generate an in-memory Ed25519 keypair (secret never written to disk) and save pubkey to <path>
          --isolate             Run inside air-gapped Linux namespaces (bwrap: ro mounts, unshare-net, clearenv)
          --trace               Enable kernel syscall audit (default tracer: native ptrace on Linux x86_64)
          --tracer <mode>       Syscall tracer backend: auto | ptrace | strace (default: auto)
          --no-trace            Disable auto-tracing (contract syscall rules fail closed)
          --quiet               Do not echo child stdout/stderr to terminal

    verify <receipt.json> [--pubkey <path>] [--contract <path> | --preset <name>] [--check-workspace <dir>] [--allow-fail]
        Offline cryptographic verification of hash chain, verdict integrity,
        Ed25519 attestation, pinned contract/preset hash, and optional live workspace/artifact drift.
        Fails closed if receipt verdict is FAIL unless --allow-fail is passed.

    replay <receipt.json> --pubkey <path> [OPTIONS]
        Re-execute an attested receipt's command and verify deterministic reproducibility
        (exit code, signal, timeout, stdout SHA-256, post-tree Merkle root, artifacts, ELF hashes, and oracles).
        Fails closed unless --pubkey verifies the receipt (or --unsafe-allow-unsigned is passed).
        Options:
          --pubkey <path>          Required Ed25519 public key that signed <receipt.json>
          --contract <path>        Pin contract SHA-256 and re-run its oracles
          --preset <name>          Pin built-in preset SHA-256 (agent-safe | rust-release | strict-offline)
          --workspace <dir>        Workspace directory to replay inside (default: current dir)
          --isolate                Force Linux bwrap namespace isolation during replay
          --allow-pre-drift        Allow replay even if current pre-tree differs from original
          --strict-oracle-stdout   Require byte-exact stdout on all oracles (not only differential ones)
          --unsafe-allow-unsigned  Explicitly allow replaying an unsigned receipt (NOT recommended)

    diff <receipt_a.json> <receipt_b.json>
        Compare two receipts side-by-side (Peak RSS KiB, wall/CPU ms, stdout digest, diff).

EXIT CODES:
    0   Gate PASS / verification OK
    1   CLI / IO / configuration error
    2   Contract gate FAIL / cryptographic or workspace verification FAIL
"#,
        env!("CARGO_PKG_VERSION")
    );
}

fn cmd_init(args: &[String]) -> Result<u8, String> {
    let mut out = PathBuf::from("receiptgate.toml");
    let mut preset = "default".to_string();
    let mut force = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return Ok(0);
            }
            "--out" => {
                i += 1;
                out = PathBuf::from(args.get(i).ok_or("--out requires a path")?);
            }
            "--preset" => {
                i += 1;
                preset = args.get(i).ok_or("--preset requires a name")?.clone();
            }
            "--force" => force = true,
            flag => return Err(format!("unknown flag for init: {}", flag)),
        }
        i += 1;
    }

    if fs::symlink_metadata(&out).is_ok() && !force {
        return Err(format!(
            "{} already exists (pass --force to overwrite)",
            out.display()
        ));
    }
    if force && fs::symlink_metadata(&out).is_ok() {
        fs::remove_file(&out)
            .map_err(|e| format!("failed to remove existing {}: {}", out.display(), e))?;
    }

    if let Some(parent) = out.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create directory {}: {}", parent.display(), e))?;
    }

    let content = preset_contract_toml(&preset)?;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&out)
        .map_err(|e| format!("failed to create {}: {}", out.display(), e))?;
    f.write_all(content.as_bytes())
        .map_err(|e| format!("failed to write {}: {}", out.display(), e))?;
    println!("Wrote '{}' contract to {}", preset, out.display());
    Ok(0)
}

fn cmd_keygen(args: &[String]) -> Result<u8, String> {
    let mut out_dir = PathBuf::from(".receiptgate/keys");
    let mut name = "signing".to_string();
    let mut force = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return Ok(0);
            }
            "--out-dir" => {
                i += 1;
                out_dir = PathBuf::from(args.get(i).ok_or("--out-dir requires a path")?);
            }
            "--name" => {
                i += 1;
                name = args.get(i).ok_or("--name requires a value")?.clone();
            }
            "--force" => force = true,
            flag => return Err(format!("unknown flag for keygen: {}", flag)),
        }
        i += 1;
    }

    if name.contains('/') || name.contains("..") || name.is_empty() {
        return Err(format!("invalid key name '{}'", name));
    }

    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&out_dir)
        .map_err(|e| format!("failed to create {}: {}", out_dir.display(), e))?;

    let priv_path = out_dir.join(format!("{}.priv", name));
    let pub_path = out_dir.join(format!("{}.pub", name));

    if (fs::symlink_metadata(&priv_path).is_ok() || fs::symlink_metadata(&pub_path).is_ok())
        && !force
    {
        return Err(format!(
            "keypair already exists in {} (pass --force to overwrite)",
            out_dir.display()
        ));
    }
    if force {
        let _ = fs::remove_file(&priv_path);
        let _ = fs::remove_file(&pub_path);
    }

    let (secret_text, public_text) =
        generate_keypair().map_err(|e| format!("failed to generate Ed25519 keypair: {}", e))?;

    // Create secret key file atomically with mode 0600 (no world-readable TOCTOU or symlink follow)
    let mut priv_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&priv_path)
        .map_err(|e| format!("failed to create {}: {}", priv_path.display(), e))?;
    priv_file
        .write_all(secret_text.as_bytes())
        .map_err(|e| format!("failed to write {}: {}", priv_path.display(), e))?;

    // Create public key file atomically with O_CREAT|O_EXCL so it can never follow a symlink
    let mut pub_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&pub_path)
        .map_err(|e| format!("failed to create {}: {}", pub_path.display(), e))?;
    pub_file
        .write_all(public_text.as_bytes())
        .map_err(|e| format!("failed to write {}: {}", pub_path.display(), e))?;

    println!("Generated Ed25519 keypair:");
    println!("  secret: {} (atomic 0600)", priv_path.display());
    println!("  public: {}", pub_path.display());
    Ok(0)
}

fn create_private_trace_dir() -> Result<(PathBuf, PathBuf), String> {
    let rand_suffix =
        random_hex(16).map_err(|e| format!("failed to read OS randomness: {}", e))?;
    let dir = env::temp_dir().join(format!("receiptgate-{}", rand_suffix));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|e| format!("failed to create private trace dir {}: {}", dir.display(), e))?;
    let log_file = dir.join("syscalls.log");
    Ok((dir, log_file))
}

fn cmd_run(args: &[String]) -> Result<u8, String> {
    let mut contract_path = PathBuf::from("receiptgate.toml");
    let mut explicit_contract = false;
    let mut preset_name: Option<String> = None;
    let mut workspace = env::current_dir().map_err(|e| format!("cwd error: {}", e))?;
    let mut out_path = PathBuf::from("run.receipt.json");
    let mut summary_md_path: Option<PathBuf> = None;
    let mut pr_comment_path: Option<PathBuf> = None;
    let mut comment_id: Option<String> = None;
    let mut sign_key_path: Option<PathBuf> = None;
    let mut ephemeral_pubkey_out: Option<PathBuf> = None;
    let mut force_isolate = false;
    let mut force_trace = false;
    let mut no_trace = false;
    let mut tracer_mode = "auto".to_string();
    let mut quiet = false;
    let mut cmd_argv: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        if args[i] == "--" {
            cmd_argv = args[i + 1..].to_vec();
            break;
        }
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return Ok(0);
            }
            "--contract" => {
                i += 1;
                contract_path = PathBuf::from(args.get(i).ok_or("--contract requires a path")?);
                explicit_contract = true;
            }
            "--preset" => {
                i += 1;
                preset_name = Some(args.get(i).ok_or("--preset requires a name")?.clone());
            }
            "--workspace" => {
                i += 1;
                workspace = PathBuf::from(args.get(i).ok_or("--workspace requires a dir")?);
            }
            "--out" => {
                i += 1;
                out_path = PathBuf::from(args.get(i).ok_or("--out requires a path")?);
            }
            "--summary-md" => {
                i += 1;
                summary_md_path = Some(PathBuf::from(
                    args.get(i).ok_or("--summary-md requires a path")?,
                ));
            }
            "--pr-comment" => {
                i += 1;
                pr_comment_path = Some(PathBuf::from(
                    args.get(i).ok_or("--pr-comment requires a path")?,
                ));
            }
            "--comment-id" => {
                i += 1;
                let id = args
                    .get(i)
                    .ok_or("--comment-id requires an identifier")?
                    .clone();
                if id.is_empty()
                    || id.len() > 64
                    || !id
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                {
                    return Err(format!(
                        "invalid --comment-id '{}': must be 1..64 chars of [A-Za-z0-9._-]",
                        id
                    ));
                }
                comment_id = Some(id);
            }
            "--sign-key" => {
                i += 1;
                sign_key_path = Some(PathBuf::from(
                    args.get(i).ok_or("--sign-key requires a path")?,
                ));
            }
            "--ephemeral-pubkey-out" => {
                i += 1;
                ephemeral_pubkey_out = Some(PathBuf::from(
                    args.get(i).ok_or("--ephemeral-pubkey-out requires a path")?,
                ));
            }
            "--isolate" => force_isolate = true,
            "--trace" => force_trace = true,
            "--tracer" => {
                i += 1;
                tracer_mode = args.get(i).ok_or("--tracer requires auto|ptrace|strace")?.clone();
                if !matches!(tracer_mode.as_str(), "auto" | "ptrace" | "strace") {
                    return Err(format!(
                        "invalid --tracer '{}'; expected auto, ptrace, or strace",
                        tracer_mode
                    ));
                }
            }
            "--no-trace" => no_trace = true,
            "--quiet" => quiet = true,
            flag => {
                return Err(format!(
                    "unknown flag for run: {} (use '--' before command)",
                    flag
                ));
            }
        }
        i += 1;
    }

    if cmd_argv.is_empty() {
        return Err("missing command after '--'. Example: receiptgate run -- cargo test".into());
    }

    if explicit_contract && preset_name.is_some() {
        return Err("cannot specify both --contract and --preset".into());
    }
    if sign_key_path.is_some() && ephemeral_pubkey_out.is_some() {
        return Err("cannot specify both --sign-key and --ephemeral-pubkey-out".into());
    }

    let workspace = fs::canonicalize(&workspace)
        .map_err(|e| format!("invalid workspace {}: {}", workspace.display(), e))?;
    let (mut contract, contract_raw) = if let Some(ref preset) = preset_name {
        Contract::load_preset(preset)?
    } else {
        if !explicit_contract {
            let ws_contract = workspace.join("receiptgate.toml");
            if ws_contract.exists() {
                contract_path = ws_contract;
            }
        }
        Contract::load(&contract_path)?
    };
    let (signing_key, ephemeral_pub_text) = match (&sign_key_path, &ephemeral_pubkey_out) {
        (Some(p), None) => (Some(load_signing_key(p)?), None),
        (None, Some(_)) => {
            let (sk, pub_txt) = generate_ephemeral_signing_key()
                .map_err(|e| format!("failed to generate ephemeral Ed25519 key: {}", e))?;
            (Some(sk), Some(pub_txt))
        }
        _ => (None, None),
    };

    // Pre-resolve and lock EVERY output path BEFORE spawning the untrusted child so that
    // symlinked workspace aliases (e.g. `--workspace /tmp/link_ws --out /tmp/link_ws/sub/out.json`)
    // can never be redirected to external host files by the child replacing `sub` with a symlink!
    let cwd_now = env::current_dir().unwrap_or_else(|_| workspace.clone());
    let base_ignore_set = snapshot::build_globset(&contract.effective_ignore_globs())?;
    let deny_write_set = if contract.ensures.deny_write_globs.is_empty() {
        None
    } else {
        Some(snapshot::build_globset(&contract.ensures.deny_write_globs)?)
    };

    let plan_output = |opt_out: &Path, contract: &mut Contract| -> Result<PlannedOutput, String> {
        let resolved_out = resolve_output_path_canonical(opt_out, &cwd_now)?;
        let inside_workspace = if let Ok(rel) = resolved_out.strip_prefix(&workspace) {
            let Some(rel_raw) = rel.to_str() else {
                return Err(format!(
                    "non-UTF-8 output path inside workspace is unsupported: {}",
                    opt_out.display()
                ));
            };
            #[cfg(windows)]
            let rel_s = rel_raw.replace('\\', "/");
            #[cfg(not(windows))]
            let rel_s = rel_raw.to_string();
            if rel_s.is_empty() {
                return Err("output path cannot be the workspace root directory".into());
            }
            if let Ok(meta) = fs::symlink_metadata(&resolved_out)
                && (meta.is_dir() || meta.file_type().is_symlink())
            {
                return Err(format!(
                    "refusing output path '{}': target is a directory or symlink",
                    rel_s
                ));
            }
            let prefix = format!("{}/", rel_s.trim_end_matches('/'));
            let hits_deny = deny_write_set.as_ref().is_some_and(|dw| dw.is_match(&rel_s))
                || contract
                    .ensures
                    .deny_write_globs
                    .iter()
                    .any(|pat| pat == &rel_s || pat.starts_with(&prefix));
            if hits_deny {
                return Err(format!(
                    "refusing output path '{}' because it targets or shadows contract deny_write_globs",
                    rel_s
                ));
            }
            if !base_ignore_set.is_match(&rel_s) {
                let escaped = snapshot::escape_glob_literal(&rel_s);
                if !contract.ignore_globs.contains(&escaped) {
                    contract.ignore_globs.push(escaped);
                }
            }
            true
        } else {
            false
        };
        Ok(PlannedOutput {
            raw: opt_out.to_path_buf(),
            pre_resolved: resolved_out,
            inside_workspace,
        })
    };

    let planned_out = plan_output(&out_path, &mut contract)?;
    let planned_md = summary_md_path
        .as_deref()
        .map(|p| plan_output(p, &mut contract))
        .transpose()?;
    let planned_pr = pr_comment_path
        .as_deref()
        .map(|p| plan_output(p, &mut contract))
        .transpose()?;
    let planned_ephem_pub = ephemeral_pubkey_out
        .as_deref()
        .map(|p| plan_output(p, &mut contract))
        .transpose()?;

    let ignore_globs = contract.effective_ignore_globs();
    let pre_snapshot = snapshot_workspace(&workspace, &ignore_globs)?;
    let mut all_checks = evaluate_requires(&contract, &workspace);
    let requires_ok = all_checks.iter().all(|c| c.passed);

    let (execution, sandbox_info, syscall_audit, post_snapshot, tree_diff, artifacts, elf_reports, oracles) =
        if !requires_ok {
            eprintln!("[receiptgate] Precondition (requires) failed; aborting before execution.");
            let empty_exec = unexecuted_outcome(&cmd_argv);
            let diff = diff_snapshots(&pre_snapshot, &pre_snapshot);
            (
                empty_exec,
                None,
                None,
                pre_snapshot.clone(),
                diff,
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )
        } else {
            let use_isolate = force_isolate || contract.sandbox.isolate;
            let (sandboxed_argv, sandbox_info) = if use_isolate {
                let deny_net = contract.ensures.deny_network.unwrap_or(false);
                let (wrapped, info) = wrap_with_bwrap(
                    &cmd_argv,
                    &workspace,
                    &contract.sandbox,
                    deny_net,
                    sign_key_path.as_deref(),
                )?;
                (wrapped, Some(info))
            } else {
                (cmd_argv.clone(), None)
            };

            let needs_trace_even_isolated = !contract.ensures.deny_exec.is_empty();
            let auto_trace = if use_isolate {
                needs_trace_even_isolated
            } else {
                contract.needs_syscall_trace()
            };
            let use_trace = force_trace || (auto_trace && !no_trace);
            let use_native_ptrace = use_trace
                && match tracer_mode.as_str() {
                    "ptrace" => {
                        if !native_ptrace_supported() {
                            return Err("native ptrace tracer is only supported on Linux x86_64".into());
                        }
                        true
                    }
                    "strace" => false,
                    _ => native_ptrace_supported(),
                };

            let (outcome, audit) = if use_native_ptrace {
                let (o, a) = run_ptrace_measured(
                    &sandboxed_argv,
                    &cmd_argv,
                    &workspace,
                    contract.budget.max_wall_ms,
                    !quiet,
                    use_isolate,
                )?;
                (o, Some(a))
            } else {
                let trace_ctx = if use_trace {
                    if !strace_available() {
                        if force_trace {
                            return Err("--trace requested, but 'strace' is not installed".into());
                        }
                        None
                    } else {
                        Some(create_private_trace_dir()?)
                    }
                } else {
                    None
                };

                let exec_argv = match &trace_ctx {
                    Some((_, tf)) => wrap_with_strace(&sandboxed_argv, tf),
                    None => sandboxed_argv,
                };

                let run_res =
                    run_measured(&exec_argv, &workspace, contract.budget.max_wall_ms, !quiet);
                let mut outcome = match run_res {
                    Ok(o) => o,
                    Err(e) => {
                        if let Some((ref dir, _)) = trace_ctx {
                            let _ = fs::remove_dir_all(dir);
                        }
                        return Err(e);
                    }
                };
                outcome.argv = cmd_argv.clone();

                let audit = match &trace_ctx {
                    Some((dir, tf)) => {
                        let parsed = parse_strace_file(tf, &workspace, use_isolate);
                        let _ = fs::remove_dir_all(dir);
                        Some(parsed?)
                    }
                    None => None,
                };
                (outcome, audit)
            };

            let post = snapshot_workspace(&workspace, &ignore_globs)?;
            let diff = diff_snapshots(&pre_snapshot, &post);

            all_checks.extend(evaluate_budget(&contract, &outcome));
            let ens = evaluate_ensures(
                &contract,
                &workspace,
                &outcome,
                &diff,
                audit.as_ref(),
                sandbox_info.as_ref(),
            )?;
            all_checks.extend(ens.checks);

            let (oracles, oracle_checks) = run_oracles(&contract, &workspace)?;
            all_checks.extend(oracle_checks);

            (
                outcome,
                sandbox_info,
                audit,
                post,
                diff,
                ens.artifacts,
                ens.elf_reports,
                oracles,
            )
        };

    let receipt = build_receipt(
        BuildReceiptInput {
            workspace_root: workspace.to_string_lossy().into_owned(),
            contract,
            contract_raw,
            pre_snapshot,
            post_snapshot,
            tree_diff,
            execution,
            sandbox: sandbox_info,
            syscall_audit,
            artifacts,
            elf_reports,
            oracles,
            checks: all_checks,
        },
        signing_key.as_ref(),
    )?;

    let json = serde_json::to_string_pretty(&receipt)
        .map_err(|e| format!("failed to serialize receipt JSON: {}", e))?;
    write_output_file_nofollow(&planned_out, &cwd_now, &workspace, format!("{}\n", json).as_bytes())?;

    if let (Some(planned_pub), Some(pub_txt)) = (&planned_ephem_pub, &ephemeral_pub_text) {
        write_output_file_nofollow(planned_pub, &cwd_now, &workspace, pub_txt.as_bytes())?;
    }

    if let Some(ref planned) = planned_md {
        let md = render_markdown_summary(&receipt);
        write_output_file_nofollow(planned, &cwd_now, &workspace, md.as_bytes())?;
    }

    if let Some(ref planned) = planned_pr {
        let pr_md = render_pr_comment(&receipt, comment_id.as_deref());
        write_output_file_nofollow(planned, &cwd_now, &workspace, pr_md.as_bytes())?;
    }

    print_terminal_summary(&receipt, &out_path);

    if receipt.payload.verdict == "PASS" {
        Ok(0)
    } else {
        Ok(2)
    }
}

struct PlannedOutput {
    raw: PathBuf,
    pre_resolved: PathBuf,
    inside_workspace: bool,
}

/// Resolves an output path without allowing `..` to traverse through an existing symlink,
/// canonicalizing its longest existing ancestor so symlinked workspace prefixes cannot evade checks.
fn resolve_output_path_canonical(path: &Path, cwd_now: &Path) -> Result<PathBuf, String> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd_now.join(path)
    };

    // Walk components left-to-right and reject any `..` whose immediate parent is an existing symlink!
    let mut stack: Vec<std::ffi::OsString> = Vec::new();
    for comp in abs.components() {
        match comp {
            std::path::Component::RootDir => stack.clear(),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                let mut probe = PathBuf::from("/");
                for s in &stack {
                    probe.push(s);
                }
                if let Ok(meta) = fs::symlink_metadata(&probe)
                    && meta.file_type().is_symlink()
                {
                    return Err(format!(
                        "refusing output path '{}' traversing '..' through symlink '{}'",
                        path.display(),
                        probe.display()
                    ));
                }
                stack.pop();
            }
            std::path::Component::Normal(seg) => stack.push(seg.to_os_string()),
            std::path::Component::Prefix(_) => {}
        }
    }
    let mut norm = PathBuf::from("/");
    for s in &stack {
        norm.push(s);
    }

    // Canonicalize the longest existing parent ancestor (NOT the leaf itself, so a symlinked leaf
    // stays detectable via symlink_metadata!) and rejoin the remaining tail.
    let Some(file_name) = norm.file_name().map(|s| s.to_os_string()) else {
        return Err(format!("invalid output file path '{}'", path.display()));
    };
    let mut cur = norm
        .parent()
        .unwrap_or_else(|| Path::new("/"))
        .to_path_buf();
    let mut tail: Vec<std::ffi::OsString> = vec![file_name];
    loop {
        if let Ok(canon) = fs::canonicalize(&cur) {
            let mut out = canon;
            for seg in tail.into_iter().rev() {
                out.push(seg);
            }
            return Ok(out);
        }
        let Some(seg) = cur.file_name().map(|s| s.to_os_string()) else {
            break;
        };
        tail.push(seg);
        if !cur.pop() {
            break;
        }
    }
    Ok(norm)
}

/// Writes an output file atomically via a fresh `O_CREAT|O_EXCL|O_NOFOLLOW` sibling temp file +
/// `rename`, locking against pre-run canonical target (prevents symlinked workspace-alias escapes!),
/// rejecting symlinks, parent symlinks inside workspace, and hardlinked targets (`nlink > 1`).
fn write_output_file_nofollow(
    planned: &PlannedOutput,
    cwd_now: &Path,
    workspace: &Path,
    data: &[u8],
) -> Result<(), String> {
    let post_resolved = resolve_output_path_canonical(&planned.raw, cwd_now)?;
    if post_resolved != planned.pre_resolved {
        return Err(format!(
            "refusing to write output '{}': path target shifted during execution ({} -> {})",
            planned.raw.display(),
            planned.pre_resolved.display(),
            post_resolved.display()
        ));
    }
    let resolved = &planned.pre_resolved;
    let inside_ws = planned.inside_workspace || resolved.starts_with(workspace);

    if inside_ws
        && let Ok(rel) = resolved.strip_prefix(workspace)
    {
        let mut cur = workspace.to_path_buf();
        if let Some(parent_rel) = rel.parent() {
            for comp in parent_rel.components() {
                cur.push(comp.as_os_str());
                if let Ok(meta) = fs::symlink_metadata(&cur) {
                    if meta.file_type().is_symlink() {
                        return Err(format!(
                            "refusing to write output through symlinked directory '{}'",
                            cur.display()
                        ));
                    }
                    if !meta.is_dir() {
                        return Err(format!(
                            "output parent '{}' exists and is not a directory",
                            cur.display()
                        ));
                    }
                } else {
                    fs::create_dir(&cur).map_err(|e| {
                        format!("failed to create directory {}: {}", cur.display(), e)
                    })?;
                }
            }
        }
    }

    let parent = resolved
        .parent()
        .ok_or_else(|| format!("invalid output path '{}'", resolved.display()))?;
    if !inside_ws && !parent.as_os_str().is_empty() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create directory {}: {}", parent.display(), e))?;
    }

    let check_dest = |dest: &Path| -> Result<(), String> {
        if let Ok(meta) = fs::symlink_metadata(dest) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing to overwrite symlink output path '{}'",
                    dest.display()
                ));
            }
            if meta.is_dir() {
                return Err(format!(
                    "refusing to overwrite directory output path '{}'",
                    dest.display()
                ));
            }
            if inside_ws && meta.nlink() > 1 {
                return Err(format!(
                    "refusing to overwrite hardlinked output path '{}' (nlink={})",
                    dest.display(),
                    meta.nlink()
                ));
            }
        }
        Ok(())
    };
    check_dest(resolved)?;

    // Write to a brand-new inode via O_CREAT|O_EXCL|O_NOFOLLOW and atomically rename into place
    // so an existing inode (even a hardlink) is NEVER truncated or mutated in place!
    let rand_tag = random_hex(8).map_err(|e| format!("rng error: {}", e))?;
    let base_name = resolved
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("receiptgate");
    let tmp_path = parent.join(format!(".{}.rg-tmp-{}", base_name, rand_tag));

    let write_res = (|| -> Result<(), String> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp_path)
            .map_err(|e| format!("failed to create temp output {}: {}", tmp_path.display(), e))?;
        f.write_all(data)
            .map_err(|e| format!("failed to write {}: {}", tmp_path.display(), e))?;
        drop(f);
        check_dest(resolved)?;
        fs::rename(&tmp_path, resolved).map_err(|e| {
            format!(
                "failed to commit output {} -> {}: {}",
                tmp_path.display(),
                resolved.display(),
                e
            )
        })?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn cmd_verify(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        if !args.is_empty() {
            print_usage();
            return Ok(0);
        }
        return Err("verify requires <receipt.json>".into());
    }
    let receipt_path = PathBuf::from(&args[0]);
    let mut pubkey: Option<PathBuf> = None;
    let mut contract: Option<PathBuf> = None;
    let mut preset_name: Option<String> = None;
    let mut check_workspace: Option<PathBuf> = None;
    let mut allow_fail = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return Ok(0);
            }
            "--pubkey" => {
                i += 1;
                pubkey = Some(PathBuf::from(args.get(i).ok_or("--pubkey requires a path")?));
            }
            "--contract" => {
                i += 1;
                contract = Some(PathBuf::from(
                    args.get(i).ok_or("--contract requires a path")?,
                ));
            }
            "--preset" => {
                i += 1;
                preset_name = Some(args.get(i).ok_or("--preset requires a name")?.clone());
            }
            "--check-workspace" => {
                i += 1;
                check_workspace = Some(PathBuf::from(
                    args.get(i).ok_or("--check-workspace requires a dir")?,
                ));
            }
            "--allow-fail" => allow_fail = true,
            flag => return Err(format!("unknown flag for verify: {}", flag)),
        }
        i += 1;
    }

    if contract.is_some() && preset_name.is_some() {
        return Err("cannot specify both --contract and --preset for verify".into());
    }

    let (preset_pin, loaded_contract): (Option<(String, String)>, Option<Contract>) =
        if let Some(ref name) = preset_name {
            let (c, raw) = Contract::load_preset(name)?;
            (Some((name.clone(), crypto::sha256_bytes(raw.as_bytes()))), Some(c))
        } else if let Some(ref cp) = contract {
            let (c, _) = Contract::load(cp)?;
            (None, Some(c))
        } else {
            (None, None)
        };

    let raw = fs::read_to_string(&receipt_path)
        .map_err(|e| format!("failed to read {}: {}", receipt_path.display(), e))?;
    let envelope: ReceiptEnvelope = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid receipt JSON {}: {}", receipt_path.display(), e))?;

    match verify_receipt(
        &envelope,
        pubkey.as_deref(),
        contract.as_deref(),
        preset_pin
            .as_ref()
            .map(|(n, h)| (n.as_str(), h.as_str())),
        loaded_contract.as_ref(),
        check_workspace.as_deref(),
        allow_fail,
    ) {
        Ok(notes) => {
            println!(
                "VERIFIED OK — verdict={} contract={} receipt={}",
                envelope.payload.verdict,
                envelope.payload.contract_name,
                short_hex(&envelope.receipt_sha256, 16)
            );
            for n in notes {
                println!("  [+] {}", n);
            }
            Ok(0)
        }
        Err(errs) => {
            eprintln!("VERIFICATION FAILED for {}:", receipt_path.display());
            for e in errs {
                eprintln!("  [!] {}", e);
            }
            Ok(2)
        }
    }
}

fn cmd_replay(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        if !args.is_empty() {
            print_usage();
            return Ok(0);
        }
        return Err("replay requires <receipt.json>".into());
    }
    let receipt_path = PathBuf::from(&args[0]);
    let mut pubkey: Option<PathBuf> = None;
    let mut contract_path: Option<PathBuf> = None;
    let mut preset_name: Option<String> = None;
    let mut workspace = env::current_dir().map_err(|e| format!("cwd error: {}", e))?;
    let mut force_isolate = false;
    let mut allow_pre_drift = false;
    let mut strict_oracle_stdout = false;
    let mut unsafe_allow_unsigned = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return Ok(0);
            }
            "--pubkey" => {
                i += 1;
                pubkey = Some(PathBuf::from(args.get(i).ok_or("--pubkey requires a path")?));
            }
            "--contract" => {
                i += 1;
                contract_path = Some(PathBuf::from(
                    args.get(i).ok_or("--contract requires a path")?,
                ));
            }
            "--preset" => {
                i += 1;
                preset_name = Some(args.get(i).ok_or("--preset requires a name")?.clone());
            }
            "--workspace" => {
                i += 1;
                workspace = PathBuf::from(args.get(i).ok_or("--workspace requires a dir")?);
            }
            "--isolate" => force_isolate = true,
            "--allow-pre-drift" => allow_pre_drift = true,
            "--strict-oracle-stdout" => strict_oracle_stdout = true,
            "--unsafe-allow-unsigned" => unsafe_allow_unsigned = true,
            flag => return Err(format!("unknown flag for replay: {}", flag)),
        }
        i += 1;
    }

    if contract_path.is_some() && preset_name.is_some() {
        return Err("cannot specify both --contract and --preset for replay".into());
    }

    if pubkey.is_none() && !unsafe_allow_unsigned {
        return Err(
            "FAIL-CLOSED: replay executes the command recorded in the receipt and requires --pubkey <path> (or --unsafe-allow-unsigned)"
                .into(),
        );
    }

    let preset_loaded: Option<(String, Contract, String)> = match preset_name {
        Some(ref name) => {
            let (c, raw) = Contract::load_preset(name)?;
            Some((name.clone(), c, crypto::sha256_bytes(raw.as_bytes())))
        }
        None => None,
    };

    let loaded_contract_opt: Option<Contract> = match (&contract_path, &preset_loaded) {
        (Some(cp), _) => Some(Contract::load(cp)?.0),
        (None, Some((_, c, _))) => Some(c.clone()),
        (None, None) => None,
    };

    let raw = fs::read_to_string(&receipt_path)
        .map_err(|e| format!("failed to read {}: {}", receipt_path.display(), e))?;
    let orig: ReceiptEnvelope = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid receipt JSON {}: {}", receipt_path.display(), e))?;

    // 1. Verify receipt authenticity, contract/preset pinning, & ignore_globs BEFORE executing anything
    if let Err(errs) = verify_receipt(
        &orig,
        pubkey.as_deref(),
        contract_path.as_deref(),
        preset_loaded
            .as_ref()
            .map(|(n, _, h)| (n.as_str(), h.as_str())),
        loaded_contract_opt.as_ref(),
        None,
        false,
    ) {
        eprintln!("REPLAY ABORTED: original receipt failed verification:");
        for e in errs {
            eprintln!("  [!] {}", e);
        }
        return Ok(2);
    }

    let workspace = fs::canonicalize(&workspace)
        .map_err(|e| format!("invalid workspace {}: {}", workspace.display(), e))?;
    let p = &orig.payload;

    // 2. Check pre-state reproducibility
    let live_pre = snapshot_workspace(&workspace, &p.ignore_globs)?;
    let mut mismatches = Vec::new();
    let mut matches = Vec::new();

    if live_pre.merkle_root_sha256 != p.pre_snapshot.merkle_root_sha256 {
        let msg = format!(
            "pre_tree_sha256 mismatch: live={} vs original={}",
            short_hex(&live_pre.merkle_root_sha256, 16),
            short_hex(&p.pre_snapshot.merkle_root_sha256, 16)
        );
        if !allow_pre_drift {
            eprintln!("REPLAY ABORTED: {} (pass --allow-pre-drift to override)", msg);
            return Ok(2);
        }
        matches.push(format!("WARNING (allowed via --allow-pre-drift): {}", msg));
    } else {
        matches.push(format!(
            "pre_tree_sha256 matched ({})",
            short_hex(&live_pre.merkle_root_sha256, 16)
        ));
    }

    let loaded_contract = loaded_contract_opt;

    // 3. Re-execute command preserving exact recorded SandboxSpec (including mask_files & ro_binds!)
    let use_isolate = force_isolate || p.sandbox.is_some();
    let exec_argv = if use_isolate {
        let sb_spec = loaded_contract
            .as_ref()
            .map(|c| c.sandbox.clone())
            .or_else(|| p.sandbox.as_ref().map(|s| s.spec.clone()))
            .unwrap_or_default();
        let deny_net = p
            .sandbox
            .as_ref()
            .map(|s| s.unshare_net)
            .unwrap_or(true);
        let (wrapped, _) = wrap_with_bwrap(&p.execution.argv, &workspace, &sb_spec, deny_net, None)?;
        wrapped
    } else {
        p.execution.argv.clone()
    };

    let timeout = loaded_contract.as_ref().and_then(|c| c.budget.max_wall_ms);
    let replay_outcome = run_measured(&exec_argv, &workspace, timeout, false)?;
    let live_post = snapshot_workspace(&workspace, &p.ignore_globs)?;

    // 4. Compare deterministic outputs (including exit_code, signal, AND timed_out!)
    if replay_outcome.exit_code == p.execution.exit_code
        && replay_outcome.signal == p.execution.signal
        && replay_outcome.timed_out == p.execution.timed_out
    {
        matches.push(format!(
            "termination matched (exit={:?}, signal={:?}, timed_out={})",
            replay_outcome.exit_code, replay_outcome.signal, replay_outcome.timed_out
        ));
    } else {
        mismatches.push(format!(
            "termination diverged: original=(exit={:?}, sig={:?}, to={}), replay=(exit={:?}, sig={:?}, to={})",
            p.execution.exit_code,
            p.execution.signal,
            p.execution.timed_out,
            replay_outcome.exit_code,
            replay_outcome.signal,
            replay_outcome.timed_out
        ));
    }

    if replay_outcome.stdout.truncated || p.execution.stdout.truncated {
        mismatches.push(format!(
            "stdout stream truncated (original={}, replay={})",
            p.execution.stdout.truncated, replay_outcome.stdout.truncated
        ));
    } else if replay_outcome.stdout.sha256 == p.execution.stdout.sha256 {
        matches.push(format!(
            "stdout sha256 matched ({})",
            short_hex(&replay_outcome.stdout.sha256, 16)
        ));
    } else {
        mismatches.push(format!(
            "stdout sha256 diverged: original={}, replay={}",
            short_hex(&p.execution.stdout.sha256, 16),
            short_hex(&replay_outcome.stdout.sha256, 16)
        ));
    }

    if live_post.merkle_root_sha256 == p.post_snapshot.merkle_root_sha256 {
        matches.push(format!(
            "post_tree_sha256 matched ({})",
            short_hex(&live_post.merkle_root_sha256, 16)
        ));
    } else {
        mismatches.push(format!(
            "post_tree_sha256 diverged: original={}, replay={}",
            short_hex(&p.post_snapshot.merkle_root_sha256, 16),
            short_hex(&live_post.merkle_root_sha256, 16)
        ));
    }

    for art in &p.artifacts {
        if art.exists && art.sha256.is_none() {
            mismatches.push(format!(
                "artifact '{}' existed in original receipt but has missing sha256",
                art.path
            ));
            continue;
        }
        if let Some(ref orig_h) = art.sha256 {
            match snapshot::safe_workspace_existing_file(&workspace, &art.path)
                .and_then(|fp| crypto::sha256_file(&fp).map_err(|e| e.to_string()))
            {
                Ok(h) if &h == orig_h => {
                    matches.push(format!("artifact '{}' sha256 matched", art.path));
                }
                Ok(h) => mismatches.push(format!(
                    "artifact '{}' diverged: original={}, replay={}",
                    art.path,
                    short_hex(orig_h, 16),
                    short_hex(&h, 16)
                )),
                Err(e) => mismatches.push(format!("artifact '{}' error: {}", art.path, e)),
            }
        }
    }

    for elf in &p.elf_reports {
        match snapshot::safe_workspace_existing_file(&workspace, &elf.path)
            .and_then(|fp| crypto::sha256_file(&fp).map_err(|e| e.to_string()))
        {
            Ok(h) if h == elf.sha256 => {
                matches.push(format!("ELF '{}' sha256 matched", elf.path));
            }
            Ok(h) => mismatches.push(format!(
                "ELF '{}' diverged: original={}, replay={}",
                elf.path,
                short_hex(&elf.sha256, 16),
                short_hex(&h, 16)
            )),
            Err(e) => mismatches.push(format!("ELF '{}' error: {}", elf.path, e)),
        }
    }

    if let Some(ref contract) = loaded_contract {
        let (replay_oracles, _) = run_oracles(contract, &workspace)?;
        for ro in &replay_oracles {
            if !p.oracles.iter().any(|orig_o| orig_o.name == ro.name) {
                mismatches.push(format!(
                    "contract oracle '{}' missing from original receipt",
                    ro.name
                ));
            }
        }
        for orig_o in &p.oracles {
            match replay_oracles.iter().find(|ro| ro.name == orig_o.name) {
                Some(ro) => {
                    let stdout_required = strict_oracle_stdout || orig_o.matched_oracle.is_some();
                    let stdout_truncated =
                        ro.outcome.stdout.truncated || orig_o.outcome.stdout.truncated;
                    let stdout_same = !stdout_truncated
                        && ro.outcome.stdout.sha256 == orig_o.outcome.stdout.sha256;
                    let status_same = ro.passed == orig_o.passed
                        && ro.outcome.exit_code == orig_o.outcome.exit_code
                        && ro.outcome.signal == orig_o.outcome.signal
                        && ro.outcome.timed_out == orig_o.outcome.timed_out;
                    if status_same && (!stdout_required || stdout_same) {
                        matches.push(format!(
                            "oracle '{}' reproduced (passed={}, stdout={})",
                            orig_o.name,
                            ro.passed,
                            if stdout_truncated {
                                "truncated"
                            } else if stdout_same {
                                "identical"
                            } else {
                                "non-deterministic"
                            }
                        ));
                    } else {
                        mismatches.push(format!(
                            "oracle '{}' diverged (passed: {}->{}, exit: {:?}->{:?}, truncated: {}->{}, stdout: {}->{})",
                            orig_o.name,
                            orig_o.passed,
                            ro.passed,
                            orig_o.outcome.exit_code,
                            ro.outcome.exit_code,
                            orig_o.outcome.stdout.truncated,
                            ro.outcome.stdout.truncated,
                            short_hex(&orig_o.outcome.stdout.sha256, 12),
                            short_hex(&ro.outcome.stdout.sha256, 12)
                        ));
                    }
                }
                None => mismatches.push(format!(
                    "oracle '{}' missing in contract during replay",
                    orig_o.name
                )),
            }
        }
    }

    let ok = mismatches.is_empty();
    println!(
        "\n================ ReceiptGate Replay: {} ================",
        if ok { "REPRODUCED" } else { "DIVERGED" }
    );
    println!(
        "Original : {} ({}/{}) | wall={}ms | rss={} KiB",
        short_hex(&orig.receipt_sha256, 16),
        p.host_os,
        p.host_arch,
        p.execution.rusage.wall_ms,
        p.execution.rusage.peak_rss_kb
    );
    println!(
        "Replay   : {}/{} | wall={}ms | rss={} KiB",
        std::env::consts::OS,
        std::env::consts::ARCH,
        replay_outcome.rusage.wall_ms,
        replay_outcome.rusage.peak_rss_kb
    );
    for m in &matches {
        println!("  [+] {}", m);
    }
    for e in &mismatches {
        println!("  [!] {}", e);
    }

    if ok { Ok(0) } else { Ok(2) }
}

fn cmd_diff(args: &[String]) -> Result<u8, String> {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print_usage();
        return Ok(0);
    }
    if args.len() != 2 {
        return Err("diff requires exactly two arguments: <receipt_a.json> <receipt_b.json>".into());
    }
    let load = |p: &str| -> Result<ReceiptEnvelope, String> {
        let raw = fs::read_to_string(p).map_err(|e| format!("failed to read {}: {}", p, e))?;
        serde_json::from_str(&raw).map_err(|e| format!("invalid receipt JSON {}: {}", p, e))
    };
    let a = load(&args[0])?;
    let b = load(&args[1])?;
    let (report, both_intact) = diff_receipts(&a, &b);
    print!("{}", report);
    if both_intact { Ok(0) } else { Ok(2) }
}

fn print_terminal_summary(env: &ReceiptEnvelope, out_path: &Path) {
    let p = &env.payload;
    let ru = &p.execution.rusage;
    let passed = p.checks.iter().filter(|c| c.passed).count();
    let total = p.checks.len();

    println!("\n================ ReceiptGate: {} ================", p.verdict);
    println!(
        "Contract : {} (sha256:{})",
        p.contract_name,
        short_hex(&p.chain.contract_sha256, 12)
    );
    println!(
        "Receipt  : {} (sha256:{})",
        out_path.display(),
        short_hex(&env.receipt_sha256, 16)
    );
    println!(
        "Rusage   : wall={}ms | cpu={}ms/{}ms | peak_rss={} KiB ({:.2} MiB) | flt={}/{}",
        ru.wall_ms,
        ru.user_ms,
        ru.sys_ms,
        ru.peak_rss_kb,
        ru.peak_rss_kb as f64 / 1024.0,
        ru.minor_page_faults,
        ru.major_page_faults
    );
    println!(
        "Diff     : +{} ~{} -{} ({} B impact) | post_tree={}",
        p.tree_diff.added.len(),
        p.tree_diff.modified.len(),
        p.tree_diff.deleted.len(),
        p.tree_diff.total_changed_bytes,
        short_hex(&p.post_snapshot.merkle_root_sha256, 12)
    );
    if let Some(ref sb) = p.sandbox {
        println!(
            "Sandbox  : {} (net_isolated={}, masked={})",
            sb.backend,
            sb.unshare_net,
            sb.masked_paths.len()
        );
    }
    if let Some(ref audit) = p.syscall_audit {
        println!(
            "Syscalls : {} events | {} execs | {} net_calls | {} ext_writes",
            audit.total_events,
            audit.execs.len(),
            audit.network_connects.len(),
            audit.external_writes.len()
        );
    }
    println!("Gates    : {}/{} passed", passed, total);
    for c in &p.checks {
        let tag = if c.passed { "PASS" } else { "FAIL" };
        println!("  [{}] {} — {}", tag, c.rule, c.detail);
    }
}

fn unexecuted_outcome(argv: &[String]) -> ExecOutcome {
    let empty_hash = crypto::sha256_bytes(b"");
    ExecOutcome {
        argv: argv.to_vec(),
        exit_code: None,
        signal: None,
        timed_out: false,
        rusage: ResourceUsage {
            wall_ms: 0,
            user_ms: 0,
            sys_ms: 0,
            peak_rss_kb: 0,
            minor_page_faults: 0,
            major_page_faults: 0,
            voluntary_ctx_switches: 0,
            involuntary_ctx_switches: 0,
        },
        stdout: StreamDigest {
            bytes: 0,
            sha256: empty_hash.clone(),
            tail_utf8: String::new(),
            truncated: false,
        },
        stderr: StreamDigest {
            bytes: 0,
            sha256: empty_hash,
            tail_utf8: String::new(),
            truncated: false,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::sync::Mutex;

    static CHILD_PROC_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn test_ed25519_domain_separated_roundtrip_and_tamper() {
        let (sec, pubk) = generate_keypair().unwrap();
        let tmp = std::env::temp_dir().join(format!("rg-key-test-{}", random_hex(6).unwrap()));
        fs::create_dir_all(&tmp).unwrap();
        let priv_p = tmp.join("k.priv");
        let pub_p = tmp.join("k.pub");
        fs::write(&priv_p, sec).unwrap();
        fs::write(&pub_p, pubk).unwrap();

        let sk = load_signing_key(&priv_p).unwrap();
        let (pk_hex, sig_hex) = crypto::sign_receipt_hash(&sk, "deadbeef");
        assert!(crypto::verify_receipt_signature(&pk_hex, &sig_hex, "deadbeef").is_ok());
        assert!(crypto::verify_receipt_signature(&pk_hex, &sig_hex, "tampered").is_err());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_strace_catches_relative_escape_dirfd_udp_execveat_and_unfinished() {
        let sample = r#"
1001 execveat(AT_FDCWD, "/usr/bin/curl", ["curl"], 0x7ff, 0) = 0
1002 sendto(3, "\x01\x02", 2, 0, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("8.8.8.8")}, 16) = 2
1003 connect(4, <unfinished ...>
1004 openat(AT_FDCWD, "../outside.txt", O_WRONLY|O_CREAT, 0666) = 5
1003 <... connect resumed> {sa_family=AF_INET6, sin6_port=htons(443), inet_pton(AF_INET6, "2001:db8::1", &sin6_addr)}, 28) = 0
1005 openat(7</etc>, "cron.d/pwn", O_WRONLY|O_CREAT, 0600) = 6
1006 openat(AT_FDCWD, "/workspace/sub/../safe.txt", O_WRONLY|O_CREAT, 0644) = 7
"#;
        let audit = trace::parse_strace_text(sample, Path::new("/workspace"));
        assert_eq!(audit.execs, vec!["/usr/bin/curl"]);
        assert!(audit.network_connects.contains(&"AF_INET:8.8.8.8:53".to_string()));
        assert!(audit.network_connects.contains(&"AF_INET6:2001:db8::1:443".to_string()));
        assert!(audit.external_writes.contains(&"/outside.txt".to_string()));
        assert!(audit.external_writes.contains(&"/etc/cron.d/pwn".to_string()));
        assert!(!audit.external_writes.iter().any(|p| p.contains("safe.txt")));
    }

    #[test]
    fn test_same_length_overwrite_counts_full_impact_bytes() {
        let mut f1 = BTreeMap::new();
        f1.insert(
            "a.bin".into(),
            snapshot::FileEntry {
                kind: "F".into(),
                sha256: "aaa".into(),
                bytes: 100_000,
                executable: false,
            },
        );
        let mut f2 = BTreeMap::new();
        f2.insert(
            "a.bin".into(),
            snapshot::FileEntry {
                kind: "F".into(),
                sha256: "bbb".into(),
                bytes: 100_000,
                executable: false,
            },
        );
        let before = snapshot::TreeSnapshot {
            file_count: 1,
            total_bytes: 100_000,
            merkle_root_sha256: "m1".into(),
            files: f1,
        };
        let after = snapshot::TreeSnapshot {
            file_count: 1,
            total_bytes: 100_000,
            merkle_root_sha256: "m2".into(),
            files: f2,
        };
        let diff = diff_snapshots(&before, &after);
        assert_eq!(diff.total_changed_bytes, 100_000);
    }

    #[test]
    fn test_safe_workspace_join_blocks_traversal_and_abs() {
        let ws = Path::new("/workspace");
        assert!(snapshot::safe_workspace_join(ws, "../etc/passwd").is_err());
        assert!(snapshot::safe_workspace_join(ws, "/etc/passwd").is_err());
        assert!(snapshot::safe_workspace_join(ws, "a/../../b").is_err());
        assert_eq!(
            snapshot::safe_workspace_join(ws, "target/release/bin").unwrap(),
            PathBuf::from("/workspace/target/release/bin")
        );
    }

    #[test]
    fn test_verify_rejects_short_utf8_hashes_without_panic_and_rejects_fail_verdict() {
        let empty = snapshot::TreeSnapshot {
            file_count: 0,
            total_bytes: 0,
            merkle_root_sha256: "🔥".into(),
            files: BTreeMap::new(),
        };
        let diff = diff_snapshots(&empty, &empty);
        let contract: Contract = toml::from_str("name = \"t\"\n").unwrap();
        let fail_check = contract::CheckResult {
            phase: "ensures".into(),
            rule: "ensures.test".into(),
            passed: false,
            detail: "boom".into(),
        };
        let env = build_receipt(
            BuildReceiptInput {
                workspace_root: "/tmp".into(),
                contract,
                contract_raw: "name = \"t\"\n".into(),
                pre_snapshot: empty.clone(),
                post_snapshot: empty,
                tree_diff: diff,
                execution: unexecuted_outcome(&["true".into()]),
                sandbox: None,
                syscall_audit: None,
                artifacts: Vec::new(),
                elf_reports: Vec::new(),
                oracles: Vec::new(),
                checks: vec![fail_check],
            },
            None,
        )
        .unwrap();

        // Default verify must fail closed on verdict=FAIL
        assert!(verify_receipt(&env, None, None, None, None, None, false).is_err());
        // Explicit --allow-fail accepts authentic FAIL receipt
        assert!(verify_receipt(&env, None, None, None, None, None, true).is_ok());

        // Short UTF-8 hash tampering must return Err, NOT panic
        let mut malformed = env.clone();
        malformed.receipt_sha256 = "🔥🔥".into();
        assert!(verify_receipt(&malformed, None, None, None, None, None, true).is_err());
        // Formatting summary/diff on short UTF-8 hashes must also not panic
        let _ = render_markdown_summary(&malformed);
        let (_, intact) = diff_receipts(&malformed, &env);
        assert!(!intact);
    }

    #[test]
    fn test_strace_tracks_chdir_and_unlink_rename_outside_workspace() {
        let sample = r#"
2001 chdir("/tmp") = 0
2001 openat(AT_FDCWD, "sneaky.txt", O_WRONLY|O_CREAT, 0644) = 3
2001 unlinkat(AT_FDCWD, "victim.txt", 0) = 0
2001 renameat2(AT_FDCWD, "a", AT_FDCWD, "b", 0) = 0
"#;
        let audit = trace::parse_strace_text(sample, Path::new("/workspace"));
        assert!(audit.external_writes.contains(&"/tmp/sneaky.txt".to_string()));
        assert!(audit.external_writes.contains(&"/tmp/victim.txt".to_string()));
        assert!(audit.external_writes.contains(&"/tmp/b".to_string()));
    }

    #[test]
    fn test_symlink_vs_regular_file_merkle_cannot_collide_and_escape_blocked() {
        use std::os::unix::fs::symlink;
        let base = std::env::temp_dir().join(format!("rg-sym-test-{}", random_hex(6).unwrap()));
        let ws1 = base.join("ws1");
        let ws2 = base.join("ws2");
        fs::create_dir_all(&ws1).unwrap();
        fs::create_dir_all(&ws2).unwrap();

        fs::write(ws1.join("x"), "/etc/hosts").unwrap();
        symlink("/etc/hosts", ws2.join("x")).unwrap();

        let s1 = snapshot_workspace(&ws1, &[]).unwrap();
        let s2 = snapshot_workspace(&ws2, &[]).unwrap();
        assert_ne!(s1.merkle_root_sha256, s2.merkle_root_sha256);

        // Symlink pointing outside workspace must be blocked by safe_workspace_existing_file
        assert!(snapshot::safe_workspace_existing_file(&ws2, "x").is_err());
        assert!(snapshot::safe_workspace_existing_file(&ws1, "x").is_ok());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_contract_validation_rejects_duplicate_oracles_and_traversal() {
        let dup: Contract = toml::from_str(
            r#"
name = "bad"
[[oracle]]
name = "dup"
cmd = ["true"]
[[oracle]]
name = "dup"
cmd = ["true"]
"#,
        )
        .unwrap();
        assert!(dup.validate().is_err());

        let trav: Contract = toml::from_str(
            r#"
name = "bad"
[requires]
required_files = ["../../etc/passwd"]
"#,
        )
        .unwrap();
        assert!(trav.validate().is_err());
    }

    #[test]
    fn test_elf64_parser_malformed_rwx_missing_gnustack_and_unresolvable_needed() {
        // 1. Truncated / bad magic must error without panic
        assert!(elf::inspect_elf64_bytes("empty", &[]).is_err());
        assert!(elf::inspect_elf64_bytes("txt", b"hello world").is_err());

        // 2. Construct minimal ELF64 with 2 phdrs: RWX PT_LOAD + PT_DYNAMIC with unresolvable DT_NEEDED, NO PT_GNU_STACK
        let mut buf = vec![0u8; 64 + 56 * 2 + 32];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // LE
        buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // x86_64
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        buf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum

        // Phdr 0: PT_LOAD with PF_R|PF_W|PF_X (7), covering the whole 208-byte image
        let p0 = 64;
        buf[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        buf[p0 + 4..p0 + 8].copy_from_slice(&7u32.to_le_bytes()); // RWX
        buf[p0 + 32..p0 + 40].copy_from_slice(&208u64.to_le_bytes()); // filesz
        buf[p0 + 40..p0 + 48].copy_from_slice(&4096u64.to_le_bytes()); // memsz

        // Phdr 1: PT_DYNAMIC pointing to offset/vaddr 64+112=176, size 32
        let p1 = 64 + 56;
        buf[p1..p1 + 4].copy_from_slice(&2u32.to_le_bytes()); // PT_DYNAMIC
        buf[p1 + 8..p1 + 16].copy_from_slice(&176u64.to_le_bytes()); // p_offset
        buf[p1 + 16..p1 + 24].copy_from_slice(&176u64.to_le_bytes()); // p_vaddr
        buf[p1 + 32..p1 + 40].copy_from_slice(&32u64.to_le_bytes()); // p_filesz

        // Dynamic entry 0: DT_NEEDED (1), offset 42 (no DT_STRTAB -> must fail closed!)
        buf[176..184].copy_from_slice(&1u64.to_le_bytes());
        buf[184..192].copy_from_slice(&42u64.to_le_bytes());

        let rep = elf::inspect_elf64_bytes("crafted.elf", &buf).unwrap();
        assert_eq!(rep.arch, "x86_64");
        assert!(rep.has_rwx_segment);
        assert!(rep.has_exec_stack); // missing PT_GNU_STACK on x86_64
        assert!(!rep.is_static); // fail closed on unresolvable DT_NEEDED!
        assert_eq!(rep.needed_libs, vec!["<unresolvable-dt-needed:42>"]);
        assert_eq!(rep.load_memsz_bytes, 4096);

        // 3. Overflowing e_phoff must error cleanly, never panic
        let mut bad_off = buf.clone();
        bad_off[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(elf::inspect_elf64_bytes("overflow.elf", &bad_off).is_err());
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn test_native_ptrace_catches_dangling_symlink_escape() {
        let _guard = CHILD_PROC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        use std::os::unix::fs::symlink;
        let base = std::env::temp_dir().join(format!("rg-pt-ut-{}", random_hex(6).unwrap()));
        let ws = base.join("ws");
        fs::create_dir_all(&ws).unwrap();
        let victim = base.join("victim.txt");
        symlink(&victim, ws.join("escape_link")).unwrap();

        let argv = vec![
            "sh".to_string(),
            "-c".to_string(),
            "echo pwn > escape_link".to_string(),
        ];
        let (outcome, audit) =
            run_ptrace_measured(&argv, &argv, &ws, Some(5000), false, false).unwrap();
        assert_eq!(outcome.exit_code, Some(0));
        assert_eq!(audit.tracer, "linux-ptrace-x86_64");
        assert!(
            audit
                .external_writes
                .iter()
                .any(|p| p.ends_with("victim.txt")),
            "expected victim.txt in external_writes, got {:?}",
            audit.external_writes
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_all_builtin_presets_parse_and_validate() {
        for name in ["default", "agent-safe", "rust-release", "strict-offline"] {
            let (c, raw) = Contract::load_preset(name).unwrap();
            assert!(!c.name.is_empty());
            assert!(!raw.is_empty());
        }
        assert!(Contract::load_preset("nonexistent").is_err());
    }

    #[test]
    fn test_pr_comment_renders_clean_table_and_footer() {
        let empty = snapshot::TreeSnapshot {
            file_count: 0,
            total_bytes: 0,
            merkle_root_sha256: "a".repeat(64),
            files: BTreeMap::new(),
        };
        let diff = diff_snapshots(&empty, &empty);
        let (contract, raw) = Contract::load_preset("agent-safe").unwrap();
        let env = build_receipt(
            BuildReceiptInput {
                workspace_root: "/tmp".into(),
                contract,
                contract_raw: raw,
                pre_snapshot: empty.clone(),
                post_snapshot: empty,
                tree_diff: diff,
                execution: unexecuted_outcome(&["true".into()]),
                sandbox: None,
                syscall_audit: None,
                artifacts: Vec::new(),
                elf_reports: Vec::new(),
                oracles: Vec::new(),
                checks: vec![contract::CheckResult {
                    phase: "ensures".into(),
                    rule: "ensures.ok".into(),
                    passed: true,
                    detail: "line1\nline2|pipe".into(),
                }],
            },
            None,
        )
        .unwrap();
        let pr = render_pr_comment(&env, Some("unit-test"));
        assert!(pr.contains("<!-- receiptgate-pr-proof:unit-test -->"));
        assert!(pr.contains("Verified by <a href=\"https://github.com/jawojcikad/receiptgate\">"));
        assert!(pr.contains("line1 line2\\|pipe"));
    }

    #[test]
    fn test_toml_rejects_unknown_fields_and_invalid_oracle_ref() {
        assert!(toml::from_str::<Contract>("name = \"x\"\n[ensures]\ndeny_networks = true\n").is_err());
        let bad_ref: Contract = toml::from_str(
            r#"
name = "bad-ref"
[[oracle]]
name = "a"
cmd = ["true"]
match_stdout_of = "nonexistent"
"#,
        )
        .unwrap();
        assert!(bad_ref.validate().is_err());
    }

    #[test]
    fn test_globset_star_does_not_cross_slash() {
        let gs = snapshot::build_globset(&["*.txt".to_string()]).unwrap();
        assert!(gs.is_match("top.txt"));
        assert!(!gs.is_match(".github/workflows/evil.txt"));
    }

    #[test]
    fn test_verify_rejects_empty_checks_as_pass() {
        let empty = snapshot::TreeSnapshot {
            file_count: 0,
            total_bytes: 0,
            merkle_root_sha256: "a".repeat(64),
            files: BTreeMap::new(),
        };
        let diff = diff_snapshots(&empty, &empty);
        let (contract, raw) = Contract::load_preset("agent-safe").unwrap();
        let mut env = build_receipt(
            BuildReceiptInput {
                workspace_root: "/tmp".into(),
                contract,
                contract_raw: raw,
                pre_snapshot: empty.clone(),
                post_snapshot: empty,
                tree_diff: diff,
                execution: unexecuted_outcome(&["true".into()]),
                sandbox: None,
                syscall_audit: None,
                artifacts: Vec::new(),
                elf_reports: Vec::new(),
                oracles: Vec::new(),
                checks: Vec::new(),
            },
            None,
        )
        .unwrap();
        assert_eq!(env.payload.verdict, "FAIL");
        // Even if someone tampers verdict to PASS, verify must reject it!
        env.payload.verdict = "PASS".into();
        assert!(verify_receipt(&env, None, None, None, None, None, true).is_err());
    }

    #[test]
    fn test_strace_catches_proc_self_root_renameat_dirfd_and_mkdir() {
        let sample = r#"
3001 openat(AT_FDCWD, "/proc/self/root/tmp/victim.txt", O_WRONLY|O_CREAT, 0644) = 3
3001 renameat2(AT_FDCWD, "src.txt", 5</tmp>, "escaped.txt", 0) = 0
3001 mkdir("/tmp/evil_dir", 0755) = 0
"#;
        let audit = trace::parse_strace_text(sample, Path::new("/workspace"));
        assert!(audit.external_writes.contains(&"/tmp/victim.txt".to_string()));
        assert!(audit.external_writes.contains(&"/tmp/escaped.txt".to_string()));
        assert!(audit.external_writes.contains(&"/tmp/evil_dir".to_string()));
    }

    #[test]
    fn test_elf_extended_shnum_catches_symtab() {
        // ELF64 with e_shnum = 0, Shdr[0].sh_size = 3, Shdr[1] = SHT_SYMTAB (2), Shdr[2] = SHT_STRTAB (3)
        let mut buf = vec![0u8; 64 + 64 * 3 + 16];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // x86_64
        buf[40..48].copy_from_slice(&64u64.to_le_bytes()); // e_shoff = 64
        buf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize = 64
        buf[60..62].copy_from_slice(&0u16.to_le_bytes()); // e_shnum = 0 (extended!)
        buf[62..64].copy_from_slice(&2u16.to_le_bytes()); // e_shstrndx = 2
        // Shdr[0].sh_size (at offset 64 + 32) = 3
        buf[96..104].copy_from_slice(&3u64.to_le_bytes());
        // Shdr[1].sh_type (at offset 128 + 4) = SHT_SYMTAB (2)
        buf[132..136].copy_from_slice(&2u32.to_le_bytes());
        // Shdr[2]: SHT_STRTAB (3) at offset 192, pointing to string table at 256 (len 16)
        let sh2 = 64 + 64 * 2;
        buf[sh2 + 4..sh2 + 8].copy_from_slice(&3u32.to_le_bytes());
        buf[sh2 + 24..sh2 + 32].copy_from_slice(&256u64.to_le_bytes());
        buf[sh2 + 32..sh2 + 40].copy_from_slice(&16u64.to_le_bytes());

        let rep = elf::inspect_elf64_bytes("ext.elf", &buf).unwrap();
        assert!(!rep.is_stripped, "extended e_shnum=0 SHT_SYMTAB must be detected!");

        // Corrupted e_shstrndx = 0 when e_shnum > 1 must fail closed (cannot verify .debug* sections)
        buf[62..64].copy_from_slice(&0u16.to_le_bytes());
        assert!(elf::inspect_elf64_bytes("bad-shstr.elf", &buf).is_err());
    }

    #[test]
    fn test_ed25519_rejects_weak_small_order_pubkey() {
        // Identity / low-order Edwards point 0x0100..00 with trivial all-zero R/S signature
        let weak_pk = format!("01{}", "00".repeat(31));
        let trivial_sig = "00".repeat(64);
        assert!(crypto::verify_receipt_signature(&weak_pk, &trivial_sig, "anything").is_err());
    }

    #[test]
    fn test_escape_glob_literal_and_is_escaped_literal() {
        let esc = snapshot::escape_glob_literal("out/*.toml[1]?{a}");
        assert!(snapshot::is_escaped_literal_glob(&esc));
        let gs = snapshot::build_globset(&[esc]).unwrap();
        assert!(gs.is_match("out/*.toml[1]?{a}"));
        assert!(!gs.is_match("out/receiptgate.toml"));

        assert!(!snapshot::is_escaped_literal_glob("**"));
        assert!(!snapshot::is_escaped_literal_glob("*.rs"));
        assert!(!snapshot::is_escaped_literal_glob("[a-z].txt"));
        assert!(!snapshot::is_escaped_literal_glob("../escape"));
    }

    #[test]
    fn test_elf64_overlapping_pt_load_dt_audit_and_pn_xnum() {
        // 1. Overlapping PT_LOAD must fail closed
        let mut buf = vec![0u8; 64 + 56 * 2];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[16..18].copy_from_slice(&2u16.to_le_bytes());
        buf[18..20].copy_from_slice(&62u16.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes());
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&2u16.to_le_bytes());
        for idx in 0..2 {
            let p = 64 + idx * 56;
            buf[p..p + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
            buf[p + 16..p + 24].copy_from_slice(&0x1000u64.to_le_bytes()); // same vaddr!
            buf[p + 32..p + 40].copy_from_slice(&64u64.to_le_bytes());
            buf[p + 40..p + 48].copy_from_slice(&4096u64.to_le_bytes());
        }
        assert!(elf::inspect_elf64_bytes("overlap.elf", &buf).is_err());

        // 2. PN_XNUM (e_phnum == 0xffff) resolves real phnum from Shdr[0].sh_info
        let mut pn = vec![0u8; 64 + 56 + 64];
        pn[0..4].copy_from_slice(b"\x7fELF");
        pn[4] = 2;
        pn[5] = 1;
        pn[16..18].copy_from_slice(&2u16.to_le_bytes());
        pn[18..20].copy_from_slice(&62u16.to_le_bytes());
        pn[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff = 64
        pn[40..48].copy_from_slice(&(64u64 + 56).to_le_bytes()); // e_shoff = 120
        pn[54..56].copy_from_slice(&56u16.to_le_bytes());
        pn[56..58].copy_from_slice(&0xffffu16.to_le_bytes()); // PN_XNUM
        pn[58..60].copy_from_slice(&64u16.to_le_bytes());
        pn[60..62].copy_from_slice(&1u16.to_le_bytes()); // e_shnum = 1
        // Phdr 0: PT_LOAD
        pn[64..68].copy_from_slice(&1u32.to_le_bytes());
        pn[64 + 4..64 + 8].copy_from_slice(&5u32.to_le_bytes()); // R|X
        pn[64 + 32..64 + 40].copy_from_slice(&64u64.to_le_bytes());
        pn[64 + 40..64 + 48].copy_from_slice(&4096u64.to_le_bytes());
        // Shdr[0].sh_info (offset 120 + 44) = 1
        pn[120 + 44..120 + 48].copy_from_slice(&1u32.to_le_bytes());
        let rep = elf::inspect_elf64_bytes("pnxnum.elf", &pn).unwrap();
        assert_eq!(rep.load_memsz_bytes, 4096);
    }

    #[test]
    fn test_sha256_file_rejects_fifo_without_hanging() {
        let base = std::env::temp_dir().join(format!("rg-fifo-ut-{}", random_hex(6).unwrap()));
        fs::create_dir_all(&base).unwrap();
        let fifo = base.join("pipe.fifo");
        let c_fifo = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(rc, 0);
        // Must error immediately (O_NONBLOCK + !is_file()) without hanging
        assert!(crypto::sha256_file(&fifo).is_err());
        // Snapshot workspace must also succeed without hanging and record kind="P"
        let snap = snapshot_workspace(&base, &[]).unwrap();
        assert_eq!(snap.files.get("pipe.fifo").map(|f| f.kind.as_str()), Some("P"));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_failed_non_required_oracle_cannot_match_stdout_of() {
        let _guard = CHILD_PROC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let base = std::env::temp_dir().join(format!("rg-ora-ut-{}", random_hex(6).unwrap()));
        fs::create_dir_all(&base).unwrap();
        let c: Contract = toml::from_str(
            r#"
name = "diff-fail"
[[oracle]]
name = "ref"
cmd = ["sh", "-c", "echo same; exit 1"]
required = false

[[oracle]]
name = "cand"
cmd = ["sh", "-c", "echo same; exit 0"]
match_stdout_of = "ref"
"#,
        )
        .unwrap();
        let (results, checks) = run_oracles(&c, &base).unwrap();
        assert_eq!(results.len(), 2);
        assert!(!results[1].passed, "cand must FAIL when reference oracle failed!");
        assert!(!checks[1].passed);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_backslash_path_does_not_collide_on_unix() {
        let base = std::env::temp_dir().join(format!("rg-bs-ut-{}", random_hex(6).unwrap()));
        fs::create_dir_all(base.join(".github/workflows")).unwrap();
        fs::write(base.join(".github/workflows/ci.yml"), "clean").unwrap();
        let before = snapshot_workspace(&base, &[]).unwrap();

        fs::write(base.join(".github\\workflows\\ci.yml"), "clean").unwrap();
        fs::write(base.join(".github/workflows/ci.yml"), "backdoored").unwrap();
        let after = snapshot_workspace(&base, &[]).unwrap();

        let diff = diff_snapshots(&before, &after);
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.modified.len(), 1);
        assert_eq!(diff.modified[0].path, ".github/workflows/ci.yml");

        // Escape & unescape backslash literal globs safely
        let esc = snapshot::escape_glob_literal(".github\\workflows\\ci.yml");
        assert!(snapshot::is_escaped_literal_glob(&esc));
        let gs = snapshot::build_globset(&[esc]).unwrap();
        assert!(gs.is_match(".github\\workflows\\ci.yml"));
        assert!(!gs.is_match(".github/workflows/ci.yml"));
        assert!(!snapshot::is_escaped_literal_glob("bad\\escape"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_empty_dir_file_creation_not_reported_as_deleted() {
        let base = std::env::temp_dir().join(format!("rg-edir-ut-{}", random_hex(6).unwrap()));
        fs::create_dir_all(base.join("src")).unwrap();
        let before = snapshot_workspace(&base, &[]).unwrap();
        assert!(before.files.contains_key("src"));

        fs::write(base.join("src/main.rs"), "fn main() {}\n").unwrap();
        let after = snapshot_workspace(&base, &[]).unwrap();
        let diff = diff_snapshots(&before, &after);
        assert!(diff.deleted.is_empty(), "src must not appear deleted: {:?}", diff.deleted);
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.added[0].path, "src/main.rs");

        // Removing the file makes src/ empty again — must not report src as added!
        fs::remove_file(base.join("src/main.rs")).unwrap();
        let after2 = snapshot_workspace(&base, &[]).unwrap();
        let diff2 = diff_snapshots(&after, &after2);
        assert!(diff2.added.is_empty(), "src must not appear added: {:?}", diff2.added);
        assert_eq!(diff2.deleted.len(), 1);
        assert_eq!(diff2.deleted[0].path, "src/main.rs");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_strace_enoent_injection_and_ld_linux_bracket_arg() {
        let sample = r#"
4001 execve("/usr/bin/python3", ["python3", "-c", "print(1)", ") = -1 ENOENT"], 0x7ff) = 0
4002 execve("/lib64/ld-linux-x86-64.so.2", ["/lib64/ld-linux-x86-64.so.2", "--argv0", "]", "/usr/bin/curl", "https://example.com"], 0x7ff) = 0
"#;
        let audit = trace::parse_strace_text(sample, Path::new("/workspace"));
        assert!(
            audit.execs.iter().any(|e| e.ends_with("python3")),
            "ENOENT substring in argv must not hide python3: {:?}",
            audit.execs
        );
        assert!(
            audit.execs.iter().any(|e| e.ends_with("curl")),
            "literal ] in --argv0 must not hide curl: {:?}",
            audit.execs
        );
    }

    #[test]
    fn test_strace_sendto_payload_spoof_sendmmsg_and_mount_bypass() {
        let sample = r#"
5001 sendto(3, "sa_family=AF_UNIX, \"/workspace/ok\"", 36, 0, {sa_family=AF_UNIX, sun_path="/tmp/ext.sock"}, 16) = 36
5002 sendmmsg(4, [{msg_hdr={msg_name={sa_family=AF_UNIX, sun_path="/workspace/a.sock"}}, msg_len=1}, {msg_hdr={msg_name={sa_family=AF_UNIX, sun_path="/tmp/ext2.sock"}}, msg_len=1}], 2, 0) = 2
5003 unshare(CLONE_NEWNS) = 0
"#;
        let audit = trace::parse_strace_text(sample, Path::new("/workspace"));
        assert!(
            audit.network_connects.iter().any(|n| n.contains("/tmp/ext.sock")),
            "sendto payload spoof must not hide real dest_addr: {:?}",
            audit.network_connects
        );
        assert!(
            audit.network_connects.iter().any(|n| n.contains("/tmp/ext2.sock")),
            "sendmmsg second msg must be caught: {:?}",
            audit.network_connects
        );
        assert!(
            audit
                .execs
                .iter()
                .any(|e| e == "<namespace-or-mount-bypass>"),
            "unshare must fail closed: {:?}",
            audit.execs
        );
    }

    #[test]
    fn test_elf64_rejects_pt_dynamic_offset_vaddr_mismatch_and_long_dt_needed() {
        // 1. PT_DYNAMIC p_offset disagrees with PT_LOAD-mapped p_vaddr
        let mut buf = vec![0u8; 64 + 56 * 2 + 64];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[16..18].copy_from_slice(&2u16.to_le_bytes());
        buf[18..20].copy_from_slice(&62u16.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes());
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&2u16.to_le_bytes());
        let p0 = 64;
        buf[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        buf[p0 + 4..p0 + 8].copy_from_slice(&5u32.to_le_bytes());
        let blen = buf.len() as u64;
        buf[p0 + 32..p0 + 40].copy_from_slice(&blen.to_le_bytes());
        buf[p0 + 40..p0 + 48].copy_from_slice(&4096u64.to_le_bytes());
        let p1 = 64 + 56;
        buf[p1..p1 + 4].copy_from_slice(&2u32.to_le_bytes()); // PT_DYNAMIC
        buf[p1 + 8..p1 + 16].copy_from_slice(&208u64.to_le_bytes()); // spoofed p_offset!
        buf[p1 + 16..p1 + 24].copy_from_slice(&176u64.to_le_bytes()); // real p_vaddr!
        buf[p1 + 32..p1 + 40].copy_from_slice(&32u64.to_le_bytes());
        assert!(
            elf::inspect_elf64_bytes("spoof_dyn.elf", &buf).is_err(),
            "PT_DYNAMIC p_offset vs p_vaddr mismatch must fail closed"
        );
    }

    #[test]
    fn test_extract_loader_target_os_preserves_empty_option_value() {
        use std::ffi::OsString;
        let argv = vec![
            OsString::from("/lib64/ld-linux-x86-64.so.2"),
            OsString::from("--library-path"),
            OsString::from(""),
            OsString::from("/usr/bin/curl"),
            OsString::from("--version"),
        ];
        assert_eq!(
            trace::extract_loader_target_os(&argv),
            Some(OsString::from("/usr/bin/curl"))
        );
    }

    #[test]
    fn test_strace_abstract_unix_rename_symlink_and_nofollow_filename() {
        let sample = r#"
6001 bind(3, {sa_family=AF_UNIX, sun_path=@"rg_hidden_abs"}, 16) = 0
6002 symlink("/tmp/ext_target", "a") = 0
6003 rename("a", "b") = 0
6004 truncate("b/victim.txt", 0) = 0
6005 unlink("b") = 0
6006 symlink("/tmp/ext_file", "AT_SYMLINK_NOFOLLOW") = 0
6007 fchmodat(AT_FDCWD, "AT_SYMLINK_NOFOLLOW", 0666, 0) = 0
"#;
        let audit = trace::parse_strace_text(sample, Path::new("/workspace"));
        assert!(
            audit
                .network_connects
                .iter()
                .any(|n| n == "AF_UNIX:@rg_hidden_abs"),
            "strace abstract AF_UNIX @\"...\" must be caught: {:?}",
            audit.network_connects
        );
        assert!(
            audit
                .external_writes
                .iter()
                .any(|w| w == "/tmp/ext_target/victim.txt"),
            "strace renamed symlink must be tracked: {:?}",
            audit.external_writes
        );
        assert!(
            audit.external_writes.iter().any(|w| w == "/tmp/ext_file"),
            "filename AT_SYMLINK_NOFOLLOW must not suppress follow_final: {:?}",
            audit.external_writes
        );
    }

    #[test]
    fn test_elf64_rejects_unterminated_or_truncated_pt_dynamic() {
        // PT_DYNAMIC with p_filesz=0, p_memsz=0 over a PT_LOAD containing DT_NEEDED without DT_NULL
        let mut buf = vec![0u8; 64 + 56 * 2 + 16];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        buf[18..20].copy_from_slice(&62u16.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes());
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&2u16.to_le_bytes());
        let blen = buf.len() as u64;
        let p0 = 64;
        buf[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        buf[p0 + 4..p0 + 8].copy_from_slice(&5u32.to_le_bytes());
        buf[p0 + 32..p0 + 40].copy_from_slice(&blen.to_le_bytes());
        buf[p0 + 40..p0 + 48].copy_from_slice(&4096u64.to_le_bytes());
        let p1 = 64 + 56;
        buf[p1..p1 + 4].copy_from_slice(&2u32.to_le_bytes()); // PT_DYNAMIC
        buf[p1 + 8..p1 + 16].copy_from_slice(&176u64.to_le_bytes());
        buf[p1 + 16..p1 + 24].copy_from_slice(&176u64.to_le_bytes());
        // p_filesz = 0, p_memsz = 0 (truncated!), slot 0 = DT_NEEDED(1, 99), no DT_NULL
        buf[176..184].copy_from_slice(&1u64.to_le_bytes());
        buf[184..192].copy_from_slice(&99u64.to_le_bytes());
        assert!(
            elf::inspect_elf64_bytes("no_dtnull.elf", &buf).is_err(),
            "PT_DYNAMIC without DT_NULL must fail closed"
        );
    }
}
