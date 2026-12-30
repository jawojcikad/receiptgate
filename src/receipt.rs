use crate::contract::{ArtifactMeasurement, CheckResult, Contract, OracleResult};
use crate::crypto::{
    load_verifying_key, sha256_bytes, sha256_file, short_hex, sign_receipt_hash,
    verify_receipt_signature,
};
use crate::elf::ElfReport;
use crate::isolate::SandboxInfo;
use crate::runner::ExecOutcome;
use crate::snapshot::{
    TreeDiff, TreeSnapshot, build_globset, compute_diff_sha256, safe_workspace_existing_file,
    snapshot_workspace, unescape_literal_glob,
};
use crate::trace::{SyscallAudit, compute_audit_sha256};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const SCHEMA_VERSION: &str = "receiptgate/v1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HashChain {
    pub contract_sha256: String,
    pub pre_tree_sha256: String,
    pub post_tree_sha256: String,
    pub tree_diff_sha256: String,
    pub execution_sha256: String,
    pub syscall_audit_sha256: Option<String>,
    pub oracles_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptPayload {
    pub schema_version: String,
    pub timestamp_unix_s: u64,
    pub host_os: String,
    pub host_arch: String,
    pub workspace_root: String,
    pub contract_name: String,
    pub ignore_globs: Vec<String>,
    pub pre_snapshot: TreeSnapshot,
    pub post_snapshot: TreeSnapshot,
    pub tree_diff: TreeDiff,
    pub execution: ExecOutcome,
    #[serde(default)]
    pub sandbox: Option<SandboxInfo>,
    pub syscall_audit: Option<SyscallAudit>,
    pub artifacts: Vec<ArtifactMeasurement>,
    #[serde(default)]
    pub elf_reports: Vec<ElfReport>,
    pub oracles: Vec<OracleResult>,
    pub checks: Vec<CheckResult>,
    pub chain: HashChain,
    pub verdict: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Attestation {
    pub algorithm: String,
    pub public_key_hex: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptEnvelope {
    pub payload: ReceiptPayload,
    pub receipt_sha256: String,
    pub attestation: Option<Attestation>,
}

pub struct BuildReceiptInput {
    pub workspace_root: String,
    pub contract: Contract,
    pub contract_raw: String,
    pub pre_snapshot: TreeSnapshot,
    pub post_snapshot: TreeSnapshot,
    pub tree_diff: TreeDiff,
    pub execution: ExecOutcome,
    pub sandbox: Option<SandboxInfo>,
    pub syscall_audit: Option<SyscallAudit>,
    pub artifacts: Vec<ArtifactMeasurement>,
    pub elf_reports: Vec<ElfReport>,
    pub oracles: Vec<OracleResult>,
    pub checks: Vec<CheckResult>,
}

pub fn build_receipt(
    input: BuildReceiptInput,
    signing_key: Option<&SigningKey>,
) -> Result<ReceiptEnvelope, String> {
    let timestamp_unix_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let verdict = if !input.checks.is_empty() && input.checks.iter().all(|c| c.passed) {
        "PASS".to_string()
    } else {
        "FAIL".to_string()
    };

    let contract_sha256 = sha256_bytes(input.contract_raw.as_bytes());
    let execution_json = serde_json::to_vec(&input.execution)
        .map_err(|e| format!("failed to serialize execution: {}", e))?;
    let oracles_json = serde_json::to_vec(&input.oracles)
        .map_err(|e| format!("failed to serialize oracles: {}", e))?;

    let chain = HashChain {
        contract_sha256,
        pre_tree_sha256: input.pre_snapshot.merkle_root_sha256.clone(),
        post_tree_sha256: input.post_snapshot.merkle_root_sha256.clone(),
        tree_diff_sha256: input.tree_diff.diff_sha256.clone(),
        execution_sha256: sha256_bytes(&execution_json),
        syscall_audit_sha256: input.syscall_audit.as_ref().map(|a| a.audit_sha256.clone()),
        oracles_sha256: sha256_bytes(&oracles_json),
    };

    let payload = ReceiptPayload {
        schema_version: SCHEMA_VERSION.to_string(),
        timestamp_unix_s,
        host_os: std::env::consts::OS.to_string(),
        host_arch: std::env::consts::ARCH.to_string(),
        workspace_root: input.workspace_root,
        contract_name: input.contract.name.clone(),
        ignore_globs: input.contract.effective_ignore_globs(),
        pre_snapshot: input.pre_snapshot,
        post_snapshot: input.post_snapshot,
        tree_diff: input.tree_diff,
        execution: input.execution,
        sandbox: input.sandbox,
        syscall_audit: input.syscall_audit,
        artifacts: input.artifacts,
        elf_reports: input.elf_reports,
        oracles: input.oracles,
        checks: input.checks,
        chain,
        verdict,
    };

    let canonical_payload = serde_json::to_vec(&payload)
        .map_err(|e| format!("failed to serialize payload: {}", e))?;
    let receipt_sha256 = sha256_bytes(&canonical_payload);

    let attestation = signing_key.map(|sk| {
        let (public_key_hex, signature_hex) = sign_receipt_hash(sk, &receipt_sha256);
        Attestation {
            algorithm: "ed25519".to_string(),
            public_key_hex,
            signature_hex,
        }
    });

    Ok(ReceiptEnvelope {
        payload,
        receipt_sha256,
        attestation,
    })
}

pub fn verify_receipt(
    envelope: &ReceiptEnvelope,
    pubkey_path: Option<&Path>,
    contract_path: Option<&Path>,
    expected_contract_sha256: Option<(&str, &str)>, // (label, sha256)
    expected_contract: Option<&Contract>,
    check_workspace: Option<&Path>,
    allow_fail_verdict: bool,
) -> Result<Vec<String>, Vec<String>> {
    let mut notes = Vec::new();
    let mut errors = Vec::new();

    if envelope.payload.schema_version != SCHEMA_VERSION {
        errors.push(format!(
            "unsupported schema_version '{}'",
            envelope.payload.schema_version
        ));
    }

    // 1. Recompute payload hash
    match serde_json::to_vec(&envelope.payload) {
        Ok(bytes) => {
            let computed = sha256_bytes(&bytes);
            if computed != envelope.receipt_sha256 {
                errors.push(format!(
                    "receipt_sha256 mismatch: claimed {}, computed {}",
                    envelope.receipt_sha256, computed
                ));
            } else {
                notes.push(format!(
                    "receipt_sha256 verified ({})",
                    short_hex(&computed, 16)
                ));
            }
        }
        Err(e) => errors.push(format!("failed to serialize payload for verification: {}", e)),
    }

    // 2. Recompute intermediate chain links from underlying data (not just field equality!)
    let p = &envelope.payload;
    if p.chain.pre_tree_sha256 != p.pre_snapshot.merkle_root_sha256 {
        errors.push("chain.pre_tree_sha256 mismatch".into());
    }
    if p.chain.post_tree_sha256 != p.post_snapshot.merkle_root_sha256 {
        errors.push("chain.post_tree_sha256 mismatch".into());
    }
    let recomputed_diff_hash = compute_diff_sha256(
        &p.tree_diff.added,
        &p.tree_diff.modified,
        &p.tree_diff.deleted,
    );
    if recomputed_diff_hash != p.tree_diff.diff_sha256
        || p.chain.tree_diff_sha256 != recomputed_diff_hash
    {
        errors.push("tree_diff.diff_sha256 / chain.tree_diff_sha256 recomputation mismatch".into());
    }
    if let Ok(b) = serde_json::to_vec(&p.execution)
        && sha256_bytes(&b) != p.chain.execution_sha256
    {
        errors.push("chain.execution_sha256 mismatch".into());
    }
    if let Ok(b) = serde_json::to_vec(&p.oracles)
        && sha256_bytes(&b) != p.chain.oracles_sha256
    {
        errors.push("chain.oracles_sha256 mismatch".into());
    }
    match &p.syscall_audit {
        Some(audit) => {
            let recomputed_audit_hash = compute_audit_sha256(
                &audit.execs,
                &audit.network_connects,
                &audit.external_writes,
                audit.total_events,
            );
            if recomputed_audit_hash != audit.audit_sha256
                || p.chain.syscall_audit_sha256.as_deref() != Some(recomputed_audit_hash.as_str())
            {
                errors.push(
                    "syscall_audit.audit_sha256 / chain.syscall_audit_sha256 recomputation mismatch"
                        .into(),
                );
            }
        }
        None => {
            if p.chain.syscall_audit_sha256.is_some() {
                errors.push("chain.syscall_audit_sha256 present without syscall_audit".into());
            }
        }
    }
    if errors.is_empty() {
        notes.push("all 7 hash-chain links recomputed and intact".into());
    }

    // 3. Verify verdict matches checks (empty checks MUST NEVER pass!) AND enforce PASS unless --allow-fail
    let expected_verdict = if !p.checks.is_empty() && p.checks.iter().all(|c| c.passed) {
        "PASS"
    } else {
        "FAIL"
    };
    if p.verdict != expected_verdict {
        errors.push(format!(
            "forged verdict: claimed '{}', checks evaluate to '{}'",
            p.verdict, expected_verdict
        ));
    } else if p.verdict != "PASS" && !allow_fail_verdict {
        errors.push(format!(
            "receipt verdict is '{}' (pass --allow-fail to accept authentic FAIL receipts)",
            p.verdict
        ));
    } else {
        notes.push(format!(
            "verdict '{}' consistent with {}/{} checks",
            p.verdict,
            p.checks.iter().filter(|c| c.passed).count(),
            p.checks.len()
        ));
    }

    // 4. Verify Ed25519 signature + algorithm
    match (&envelope.attestation, pubkey_path) {
        (Some(att), Some(pk_path)) => {
            if att.algorithm != "ed25519" {
                errors.push(format!("unsupported attestation algorithm '{}'", att.algorithm));
            } else {
                match load_verifying_key(pk_path) {
                    Ok(expected_vk) => {
                        let expected_hex = hex::encode(expected_vk.to_bytes());
                        if expected_hex != att.public_key_hex {
                            errors.push(format!(
                                "public key mismatch: receipt signed by {}, expected {}",
                                short_hex(&att.public_key_hex, 16),
                                short_hex(&expected_hex, 16)
                            ));
                        } else if let Err(e) = verify_receipt_signature(
                            &att.public_key_hex,
                            &att.signature_hex,
                            &envelope.receipt_sha256,
                        ) {
                            errors.push(e);
                        } else {
                            notes.push(format!(
                                "Ed25519 signature valid for pinned pubkey ({})",
                                short_hex(&expected_hex, 16)
                            ));
                        }
                    }
                    Err(e) => errors.push(e),
                }
            }
        }
        (Some(att), None) => {
            if att.algorithm != "ed25519" {
                errors.push(format!("unsupported attestation algorithm '{}'", att.algorithm));
            } else if let Err(e) = verify_receipt_signature(
                &att.public_key_hex,
                &att.signature_hex,
                &envelope.receipt_sha256,
            ) {
                errors.push(e);
            } else {
                notes.push(format!(
                    "Ed25519 self-contained signature valid (signer {})",
                    short_hex(&att.public_key_hex, 16)
                ));
            }
        }
        (None, Some(_)) => {
            errors.push("receipt is unsigned, but --pubkey was required".into());
        }
        (None, None) => {
            notes.push("receipt unsigned (integrity verified via hash chain only)".into());
        }
    }

    // 4b. Optional contract pinning check (--contract or --preset)
    if let Some(cpath) = contract_path {
        match sha256_file(cpath) {
            Ok(actual) => {
                if actual != p.chain.contract_sha256 {
                    errors.push(format!(
                        "contract mismatch: receipt ran under sha256:{}, expected {} (sha256:{})",
                        short_hex(&p.chain.contract_sha256, 16),
                        cpath.display(),
                        short_hex(&actual, 16)
                    ));
                } else {
                    notes.push(format!(
                        "contract '{}' sha256 pinned ({})",
                        cpath.display(),
                        short_hex(&actual, 16)
                    ));
                }
            }
            Err(e) => errors.push(format!(
                "unable to hash contract '{}': {}",
                cpath.display(),
                e
            )),
        }
    }
    if let Some((label, expected_sha)) = expected_contract_sha256 {
        if expected_sha != p.chain.contract_sha256 {
            errors.push(format!(
                "preset '{}' contract mismatch: receipt ran under sha256:{}, expected sha256:{}",
                label,
                short_hex(&p.chain.contract_sha256, 16),
                short_hex(expected_sha, 16)
            ));
        } else {
            notes.push(format!(
                "preset '{}' contract sha256 pinned ({})",
                label,
                short_hex(expected_sha, 16)
            ));
        }
    }

    // 4c. When a contract/preset is pinned, verify receipt ignore_globs cannot smuggle wildcards
    //     or hide protected paths (only <= 3 literal escaped output paths may be added by `run`).
    if let Some(exp_contract) = expected_contract {
        let base_ignores = exp_contract.effective_ignore_globs();
        let mut missing_base = false;
        for req_ign in &base_ignores {
            if !p.ignore_globs.contains(req_ign) {
                missing_base = true;
                break;
            }
        }
        if missing_base {
            errors.push("receipt ignore_globs does not include all contract ignore_globs".into());
        }
        let extra: Vec<&String> = p
            .ignore_globs
            .iter()
            .filter(|g| !base_ignores.contains(g))
            .collect();
        if extra.len() > 3 {
            errors.push(format!(
                "receipt ignore_globs contains {} unexpected entries beyond contract ignores (max 3 output files)",
                extra.len()
            ));
        } else {
            let deny_set = build_globset(&exp_contract.ensures.deny_write_globs).ok();
            for g in &extra {
                let Some(unesc) = unescape_literal_glob(g) else {
                    errors.push(format!(
                        "receipt ignore_globs contains non-literal/wildcard entry '{}' not in pinned contract",
                        g
                    ));
                    continue;
                };
                let prefix = format!("{}/", unesc.trim_end_matches('/'));
                let hides_deny = deny_set.as_ref().is_some_and(|ds| ds.is_match(&unesc))
                    || exp_contract
                        .ensures
                        .deny_write_globs
                        .iter()
                        .any(|pat| pat == &unesc || pat.starts_with(&prefix));
                let hides_tracked = exp_contract
                    .requires
                    .required_files
                    .iter()
                    .chain(exp_contract.ensures.artifact_budgets.iter().map(|a| &a.path))
                    .chain(exp_contract.ensures.elf_checks.iter().map(|e| &e.path))
                    .any(|p| p == &unesc || p.starts_with(&prefix));
                if hides_deny || hides_tracked {
                    errors.push(format!(
                        "receipt ignore_globs entry '{}' attempts to hide a protected/tracked path or parent directory",
                        unesc
                    ));
                    continue;
                }
                if let Some(ws) = check_workspace
                    && let Ok(meta) = std::fs::symlink_metadata(ws.join(&unesc))
                    && (meta.is_dir() || meta.file_type().is_symlink())
                {
                    errors.push(format!(
                        "receipt ignore_globs entry '{}' targets a directory or symlink in workspace (only output files allowed)",
                        unesc
                    ));
                }
            }
        }
    }

    // 5. Optional live workspace + artifact drift check
    if let Some(ws) = check_workspace {
        match snapshot_workspace(ws, &p.ignore_globs) {
            Ok(live) => {
                if live.merkle_root_sha256 != p.post_snapshot.merkle_root_sha256 {
                    errors.push(format!(
                        "workspace drift detected: live merkle {} != attested post_tree {}",
                        short_hex(&live.merkle_root_sha256, 16),
                        short_hex(&p.post_snapshot.merkle_root_sha256, 16)
                    ));
                } else {
                    notes.push("live workspace matches attested post_tree_sha256".into());
                }
            }
            Err(e) => errors.push(e),
        }

        for art in &p.artifacts {
            if art.exists && art.sha256.is_none() {
                errors.push(format!(
                    "artifact '{}' existed during run but has missing sha256 (unreadable)",
                    art.path
                ));
                continue;
            }
            if let Some(ref expected_hash) = art.sha256 {
                match safe_workspace_existing_file(ws, &art.path) {
                    Ok(full) => match sha256_file(&full) {
                        Ok(actual) if &actual == expected_hash => {
                            notes.push(format!("artifact '{}' sha256 verified", art.path));
                        }
                        Ok(actual) => {
                            errors.push(format!(
                                "artifact '{}' hash drift: expected {}, got {}",
                                art.path,
                                short_hex(expected_hash, 16),
                                short_hex(&actual, 16)
                            ));
                        }
                        Err(e) => errors.push(format!("artifact '{}' unreadable: {}", art.path, e)),
                    },
                    Err(e) => errors.push(format!("invalid artifact path '{}': {}", art.path, e)),
                }
            }
        }
        for elf in &p.elf_reports {
            match safe_workspace_existing_file(ws, &elf.path) {
                Ok(full) => match sha256_file(&full) {
                    Ok(actual) if actual == elf.sha256 => {
                        notes.push(format!("ELF binary '{}' sha256 verified", elf.path));
                    }
                    Ok(actual) => errors.push(format!(
                        "ELF binary '{}' hash drift: expected {}, got {}",
                        elf.path,
                        short_hex(&elf.sha256, 16),
                        short_hex(&actual, 16)
                    )),
                    Err(e) => errors.push(format!("ELF binary '{}' unreadable: {}", elf.path, e)),
                },
                Err(e) => errors.push(format!("invalid ELF path '{}': {}", elf.path, e)),
            }
        }
    }

    if errors.is_empty() {
        Ok(notes)
    } else {
        Err(errors)
    }
}

pub fn render_markdown_summary(env: &ReceiptEnvelope) -> String {
    let p = &env.payload;
    let ru = &p.execution.rusage;
    let mut md = String::new();

    md.push_str(&format!("# ReceiptGate Release Receipt — `{}`\n\n", p.verdict));
    md.push_str(&format!(
        "- **Contract:** `{}` (`sha256:{}...`)\n",
        p.contract_name,
        short_hex(&p.chain.contract_sha256, 16)
    ));
    md.push_str(&format!("- **Receipt Hash:** `sha256:{}`\n", env.receipt_sha256));
    match &env.attestation {
        Some(att) => md.push_str(&format!(
            "- **Attestation:** `{}` signed by `{}...`\n",
            att.algorithm,
            short_hex(&att.public_key_hex, 16)
        )),
        None => md.push_str("- **Attestation:** unsigned\n"),
    }
    md.push_str(&format!("- **Command:** `{}`\n", p.execution.argv.join(" ")));
    md.push_str(&format!(
        "- **Host:** `{}/{}` | **Timestamp:** `{}`\n\n",
        p.host_os, p.host_arch, p.timestamp_unix_s
    ));

    md.push_str("## Kernel Resource Footprint (`wait4/rusage`)\n\n");
    md.push_str("| Metric | Value |\n| :--- | ---: |\n");
    md.push_str(&format!(
        "| Exit Code | `{:?}` (timed_out: `{}`) |\n",
        p.execution.exit_code, p.execution.timed_out
    ));
    md.push_str(&format!("| Wall Time | `{} ms` |\n", ru.wall_ms));
    md.push_str(&format!(
        "| CPU Time (User / Sys) | `{} ms / {} ms` |\n",
        ru.user_ms, ru.sys_ms
    ));
    md.push_str(&format!(
        "| Peak RSS Memory | `{} KiB` ({:.2} MiB) |\n",
        ru.peak_rss_kb,
        ru.peak_rss_kb as f64 / 1024.0
    ));
    md.push_str(&format!(
        "| Page Faults (Minor / Major) | `{} / {}` |\n",
        ru.minor_page_faults, ru.major_page_faults
    ));
    md.push_str(&format!(
        "| Context Switches (Vol / Invol) | `{} / {}` |\n\n",
        ru.voluntary_ctx_switches, ru.involuntary_ctx_switches
    ));

    md.push_str("## Workspace Boundary Diff\n\n");
    md.push_str(&format!(
        "- **Pre-Tree Merkle:** `{}...` ({} files)\n- **Post-Tree Merkle:** `{}...` ({} files)\n- **Changes:** `+{} added`, `~{} modified`, `-{} deleted` (`{} bytes` impact)\n\n",
        short_hex(&p.pre_snapshot.merkle_root_sha256, 16),
        p.pre_snapshot.file_count,
        short_hex(&p.post_snapshot.merkle_root_sha256, 16),
        p.post_snapshot.file_count,
        p.tree_diff.added.len(),
        p.tree_diff.modified.len(),
        p.tree_diff.deleted.len(),
        p.tree_diff.total_changed_bytes
    ));

    if let Some(ref sb) = p.sandbox {
        md.push_str("## Kernel Namespace Sandbox (`bwrap`)\n\n");
        md.push_str(&format!(
            "- **Namespaces:** `net={} pid={} ipc={} uts={}`\n",
            sb.unshare_net, sb.unshare_pid, sb.unshare_ipc, sb.unshare_uts
        ));
        md.push_str(&format!("- **Masked paths:** `{:?}`\n", sb.masked_paths));
        md.push_str(&format!("- **Env allowlist:** `{:?}`\n\n", sb.env_allowlist));
    }

    if let Some(ref audit) = p.syscall_audit {
        md.push_str(&format!("## Kernel Syscall Audit (`{}`)\n\n", audit.tracer));
        md.push_str(&format!("- **Events observed:** {}\n", audit.total_events));
        md.push_str(&format!(
            "- **Unique `execve`/`execveat` binaries:** {}\n",
            audit.execs.len()
        ));
        md.push_str(&format!(
            "- **Network `connect`/`sendto`/`sendmsg` calls:** {}\n",
            audit.network_connects.len()
        ));
        md.push_str(&format!(
            "- **External writes outside workspace:** {}\n\n",
            audit.external_writes.len()
        ));
    }

    if !p.artifacts.is_empty() {
        md.push_str(
            "## Artifact Byte Budgets\n\n| Path | Size | Limit | Status |\n| :--- | ---: | ---: | :--- |\n",
        );
        for a in &p.artifacts {
            let sz = a
                .bytes
                .map(|b| format!("{} B", b))
                .unwrap_or_else(|| "MISSING".into());
            md.push_str(&format!(
                "| `{}` | `{}` | `{} B` | {} |\n",
                a.path,
                sz,
                a.max_bytes,
                if a.within_budget { "PASS" } else { "FAIL" }
            ));
        }
        md.push('\n');
    }

    if !p.elf_reports.is_empty() {
        md.push_str(
            "## Native ELF64 Binary Inspection\n\n| Path | Arch/Type | Static | Stripped | W^X Safe | Load Mem | Needed Libs |\n| :--- | :--- | :--- | :--- | :--- | ---: | :--- |\n",
        );
        for e in &p.elf_reports {
            md.push_str(&format!(
                "| `{}` | `{}/{}` | `{}` | `{}` | `{}` | `{} B` | `{:?}` |\n",
                e.path,
                e.arch,
                e.elf_type,
                e.is_static,
                e.is_stripped,
                !e.has_rwx_segment && !e.has_exec_stack,
                e.load_memsz_bytes,
                e.needed_libs
            ));
        }
        md.push('\n');
    }

    md.push_str("## Gate Checks\n\n| Phase | Rule | Status | Detail |\n| :--- | :--- | :--- | :--- |\n");
    for c in &p.checks {
        md.push_str(&format!(
            "| `{}` | `{}` | **{}** | {} |\n",
            c.phase,
            c.rule,
            if c.passed { "PASS" } else { "FAIL" },
            c.detail.replace('|', "\\|").replace('\n', " ")
        ));
    }

    md
}

/// Renders a compact, copy-pasteable PR Proof Block with collapsible gate details.
pub fn render_pr_comment(env: &ReceiptEnvelope, comment_id: Option<&str>) -> String {
    let p = &env.payload;
    let ru = &p.execution.rusage;
    let passed = p.checks.iter().filter(|c| c.passed).count();
    let total = p.checks.len();
    let badge = if p.verdict == "PASS" { "PASS" } else { "FAIL" };

    let mut out = String::new();
    match comment_id {
        Some(id) if !id.is_empty() => {
            out.push_str(&format!("<!-- receiptgate-pr-proof:{} -->\n", id));
        }
        _ => out.push_str("<!-- receiptgate-pr-proof -->\n"),
    }
    out.push_str(&format!(
        "### ReceiptGate Proof: **{}** (`{}/{}` gates)\n\n",
        badge, passed, total
    ));
    out.push_str("| Boundary | Measurement |\n| :--- | :--- |\n");
    out.push_str(&format!(
        "| **Contract** | `{}` (`sha256:{}`) |\n",
        p.contract_name,
        short_hex(&p.chain.contract_sha256, 12)
    ));
    out.push_str(&format!(
        "| **Kernel Rusage** | `{}` ms wall · `{}` KiB ({:.2} MiB) peak RSS · `{}/{}` ms CPU |\n",
        ru.wall_ms,
        ru.peak_rss_kb,
        ru.peak_rss_kb as f64 / 1024.0,
        ru.user_ms,
        ru.sys_ms
    ));
    out.push_str(&format!(
        "| **Workspace Diff** | `+{} ~{} -{} ({} B)` · post Merkle `{}` |\n",
        p.tree_diff.added.len(),
        p.tree_diff.modified.len(),
        p.tree_diff.deleted.len(),
        p.tree_diff.total_changed_bytes,
        short_hex(&p.post_snapshot.merkle_root_sha256, 12)
    ));
    if let Some(ref sb) = p.sandbox {
        out.push_str(&format!(
            "| **Namespace Sandbox** | `{}` (`net_isolated={}`, `masked={}`) |\n",
            sb.backend,
            sb.unshare_net,
            sb.masked_paths.len()
        ));
    }
    if let Some(ref audit) = p.syscall_audit {
        out.push_str(&format!(
            "| **Kernel Syscalls** | `{}` (`{} execs · {} net · {} ext_writes`) |\n",
            audit.tracer,
            audit.execs.len(),
            audit.network_connects.len(),
            audit.external_writes.len()
        ));
    }
    for e in &p.elf_reports {
        out.push_str(&format!(
            "| **ELF64 Binary** | `{}` (`{}`, stripped=`{}`, W^X=`{}`, `{}` B, needed=`{:?}`) |\n",
            e.path,
            e.arch,
            e.is_stripped,
            !e.has_rwx_segment && !e.has_exec_stack,
            e.file_bytes,
            e.needed_libs
        ));
    }
    match &env.attestation {
        Some(att) => out.push_str(&format!(
            "| **Attestation** | `ed25519` · receipt `{}` · pubkey `{}` |\n",
            short_hex(&env.receipt_sha256, 16),
            short_hex(&att.public_key_hex, 16)
        )),
        None => out.push_str(&format!(
            "| **Attestation** | unsigned · receipt `{}` |\n",
            short_hex(&env.receipt_sha256, 16)
        )),
    }

    out.push_str("\n<details>\n<summary>Gate checks (click to expand)</summary>\n\n");
    out.push_str("| Phase | Rule | Status | Detail |\n| :--- | :--- | :--- | :--- |\n");
    for c in &p.checks {
        out.push_str(&format!(
            "| `{}` | `{}` | **{}** | {} |\n",
            c.phase,
            c.rule,
            if c.passed { "PASS" } else { "FAIL" },
            c.detail.replace('|', "\\|").replace('\n', " ")
        ));
    }
    out.push_str("\n</details>\n\n");
    out.push_str("<sub>Verified by <a href=\"https://github.com/jawojcikad/receiptgate\">ReceiptGate</a> — close-to-the-metal execution contracts & signed replay receipts.</sub>\n");
    out
}

pub fn diff_receipts(a: &ReceiptEnvelope, b: &ReceiptEnvelope) -> (String, bool) {
    let pa = &a.payload;
    let pb = &b.payload;
    let ra = &pa.execution.rusage;
    let rb = &pb.execution.rusage;

    let pct = |old: u64, new: u64| -> String {
        if old == 0 {
            return "n/a".to_string();
        }
        let delta = ((new as f64 - old as f64) / old as f64) * 100.0;
        format!("{:+.1}%", delta)
    };

    let a_intact = verify_receipt(a, None, None, None, None, None, true).is_ok();
    let b_intact = verify_receipt(b, None, None, None, None, None, true).is_ok();
    let integrity_tag = |ok: bool| -> &'static str { if ok { "INTACT" } else { "TAMPERED!" } };
    let signer_tag = |env: &ReceiptEnvelope| -> String {
        match &env.attestation {
            Some(att) => format!("signed:{}", short_hex(&att.public_key_hex, 12)),
            None => "unsigned".to_string(),
        }
    };

    let mut out = String::new();
    out.push_str("=== ReceiptGate Differential Comparison (A -> B) ===\n");
    out.push_str(&format!(
        "A: {} [{}|{}|{}] ({})\n",
        pa.contract_name,
        pa.verdict,
        integrity_tag(a_intact),
        signer_tag(a),
        short_hex(&a.receipt_sha256, 16)
    ));
    out.push_str(&format!(
        "B: {} [{}|{}|{}] ({})\n",
        pb.contract_name,
        pb.verdict,
        integrity_tag(b_intact),
        signer_tag(b),
        short_hex(&b.receipt_sha256, 16)
    ));
    out.push_str(&format!("Cmd A: {}\n", pa.execution.argv.join(" ")));
    out.push_str(&format!("Cmd B: {}\n\n", pb.execution.argv.join(" ")));

    out.push_str(&format!(
        "Wall Time     : {:>8} ms  -> {:>8} ms  ({})\n",
        ra.wall_ms,
        rb.wall_ms,
        pct(ra.wall_ms, rb.wall_ms)
    ));
    out.push_str(&format!(
        "Peak RSS      : {:>8} KiB -> {:>8} KiB ({})\n",
        ra.peak_rss_kb,
        rb.peak_rss_kb,
        pct(ra.peak_rss_kb, rb.peak_rss_kb)
    ));
    out.push_str(&format!(
        "User CPU      : {:>8} ms  -> {:>8} ms  ({})\n",
        ra.user_ms,
        rb.user_ms,
        pct(ra.user_ms, rb.user_ms)
    ));
    out.push_str(&format!(
        "Sys CPU       : {:>8} ms  -> {:>8} ms  ({})\n",
        ra.sys_ms,
        rb.sys_ms,
        pct(ra.sys_ms, rb.sys_ms)
    ));
    let stdout_status = if pa.execution.stdout.truncated || pb.execution.stdout.truncated {
        "TRUNCATED (cannot guarantee equality)"
    } else if pa.execution.stdout.sha256 == pb.execution.stdout.sha256 {
        "IDENTICAL"
    } else {
        "DIFFERENT"
    };
    out.push_str(&format!(
        "Stdout Digest : {} -> {} ({})\n",
        short_hex(&pa.execution.stdout.sha256, 16),
        short_hex(&pb.execution.stdout.sha256, 16),
        stdout_status
    ));
    out.push_str(&format!(
        "Files Touched : +{} ~{} -{}  ->  +{} ~{} -{}\n",
        pa.tree_diff.added.len(),
        pa.tree_diff.modified.len(),
        pa.tree_diff.deleted.len(),
        pb.tree_diff.added.len(),
        pb.tree_diff.modified.len(),
        pb.tree_diff.deleted.len(),
    ));
    (out, a_intact && b_intact)
}
