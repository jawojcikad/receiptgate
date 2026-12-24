use crate::contract::{ArtifactMeasurement, CheckResult, Contract, OracleResult};
use crate::crypto::{load_verifying_key, sha256_bytes, sha256_file, sign_message, verify_signature};
use crate::runner::ExecOutcome;
use crate::snapshot::{TreeDiff, TreeSnapshot, snapshot_workspace};
use crate::trace::SyscallAudit;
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
    pub syscall_audit: Option<SyscallAudit>,
    pub artifacts: Vec<ArtifactMeasurement>,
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
    pub syscall_audit: Option<SyscallAudit>,
    pub artifacts: Vec<ArtifactMeasurement>,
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

    let verdict = if input.checks.iter().all(|c| c.passed) {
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
        syscall_audit: input.syscall_audit,
        artifacts: input.artifacts,
        oracles: input.oracles,
        checks: input.checks,
        chain,
        verdict,
    };

    let canonical_payload = serde_json::to_vec(&payload)
        .map_err(|e| format!("failed to serialize payload: {}", e))?;
    let receipt_sha256 = sha256_bytes(&canonical_payload);

    let attestation = signing_key.map(|sk| {
        let (public_key_hex, signature_hex) = sign_message(sk, receipt_sha256.as_bytes());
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
    check_workspace: Option<&Path>,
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
                notes.push(format!("receipt_sha256 verified ({})", &computed[..16]));
            }
        }
        Err(e) => errors.push(format!("failed to serialize payload for verification: {}", e)),
    }

    // 2. Recompute intermediate chain links
    let p = &envelope.payload;
    if p.chain.pre_tree_sha256 != p.pre_snapshot.merkle_root_sha256 {
        errors.push("chain.pre_tree_sha256 mismatch".into());
    }
    if p.chain.post_tree_sha256 != p.post_snapshot.merkle_root_sha256 {
        errors.push("chain.post_tree_sha256 mismatch".into());
    }
    if p.chain.tree_diff_sha256 != p.tree_diff.diff_sha256 {
        errors.push("chain.tree_diff_sha256 mismatch".into());
    }
    if let Ok(b) = serde_json::to_vec(&p.execution) {
        if sha256_bytes(&b) != p.chain.execution_sha256 {
            errors.push("chain.execution_sha256 mismatch".into());
        }
    }
    if let Ok(b) = serde_json::to_vec(&p.oracles) {
        if sha256_bytes(&b) != p.chain.oracles_sha256 {
            errors.push("chain.oracles_sha256 mismatch".into());
        }
    }
    let expected_audit_hash = p.syscall_audit.as_ref().map(|a| a.audit_sha256.clone());
    if p.chain.syscall_audit_sha256 != expected_audit_hash {
        errors.push("chain.syscall_audit_sha256 mismatch".into());
    }
    if errors.is_empty() {
        notes.push("all 7 hash-chain links intact".into());
    }

    // 3. Verify verdict matches checks
    let expected_verdict = if p.checks.iter().all(|c| c.passed) {
        "PASS"
    } else {
        "FAIL"
    };
    if p.verdict != expected_verdict {
        errors.push(format!(
            "forged verdict: claimed '{}', checks evaluate to '{}'",
            p.verdict, expected_verdict
        ));
    } else {
        notes.push(format!(
            "verdict '{}' consistent with {}/{} checks",
            p.verdict,
            p.checks.iter().filter(|c| c.passed).count(),
            p.checks.len()
        ));
    }

    // 4. Verify Ed25519 signature
    match (&envelope.attestation, pubkey_path) {
        (Some(att), Some(pk_path)) => {
            match load_verifying_key(pk_path) {
                Ok(expected_vk) => {
                    let expected_hex = hex::encode(expected_vk.to_bytes());
                    if expected_hex != att.public_key_hex {
                        errors.push(format!(
                            "public key mismatch: receipt signed by {}, expected {}",
                            &att.public_key_hex[..16],
                            &expected_hex[..16]
                        ));
                    } else if let Err(e) = verify_signature(
                        &att.public_key_hex,
                        &att.signature_hex,
                        envelope.receipt_sha256.as_bytes(),
                    ) {
                        errors.push(e);
                    } else {
                        notes.push(format!(
                            "Ed25519 signature valid for pinned pubkey ({})",
                            &expected_hex[..16]
                        ));
                    }
                }
                Err(e) => errors.push(e),
            }
        }
        (Some(att), None) => {
            if let Err(e) = verify_signature(
                &att.public_key_hex,
                &att.signature_hex,
                envelope.receipt_sha256.as_bytes(),
            ) {
                errors.push(e);
            } else {
                notes.push(format!(
                    "Ed25519 self-contained signature valid (signer {})",
                    &att.public_key_hex[..16]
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

    // 5. Optional live workspace + artifact drift check
    if let Some(ws) = check_workspace {
        match snapshot_workspace(ws, &p.ignore_globs) {
            Ok(live) => {
                if live.merkle_root_sha256 != p.post_snapshot.merkle_root_sha256 {
                    errors.push(format!(
                        "workspace drift detected: live merkle {} != attested post_tree {}",
                        &live.merkle_root_sha256[..16],
                        &p.post_snapshot.merkle_root_sha256[..16]
                    ));
                } else {
                    notes.push("live workspace matches attested post_tree_sha256".into());
                }
            }
            Err(e) => errors.push(e),
        }

        for art in &p.artifacts {
            if let Some(ref expected_hash) = art.sha256 {
                let full = ws.join(&art.path);
                match sha256_file(&full) {
                    Ok(actual) if &actual == expected_hash => {
                        notes.push(format!("artifact '{}' sha256 verified", art.path));
                    }
                    Ok(actual) => {
                        errors.push(format!(
                            "artifact '{}' hash drift: expected {}, got {}",
                            art.path,
                            &expected_hash[..16],
                            &actual[..16]
                        ));
                    }
                    Err(e) => errors.push(format!("artifact '{}' unreadable: {}", art.path, e)),
                }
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
    md.push_str(&format!("- **Contract:** `{}` (`sha256:{}...`)\n", p.contract_name, &p.chain.contract_sha256[..16]));
    md.push_str(&format!("- **Receipt Hash:** `sha256:{}`\n", env.receipt_sha256));
    match &env.attestation {
        Some(att) => md.push_str(&format!("- **Attestation:** `ed25519` signed by `{}...`\n", &att.public_key_hex[..16])),
        None => md.push_str("- **Attestation:** unsigned\n"),
    }
    md.push_str(&format!("- **Command:** `{}`\n", p.execution.argv.join(" ")));
    md.push_str(&format!("- **Host:** `{}/{}` | **Timestamp:** `{}`\n\n", p.host_os, p.host_arch, p.timestamp_unix_s));

    md.push_str("## Kernel Resource Footprint (`wait4/rusage`)\n\n");
    md.push_str("| Metric | Value |\n| :--- | ---: |\n");
    md.push_str(&format!("| Exit Code | `{:?}` (timed_out: `{}`) |\n", p.execution.exit_code, p.execution.timed_out));
    md.push_str(&format!("| Wall Time | `{} ms` |\n", ru.wall_ms));
    md.push_str(&format!("| CPU Time (User / Sys) | `{} ms / {} ms` |\n", ru.user_ms, ru.sys_ms));
    md.push_str(&format!("| Peak RSS Memory | `{} KiB` ({:.2} MiB) |\n", ru.peak_rss_kb, ru.peak_rss_kb as f64 / 1024.0));
    md.push_str(&format!("| Page Faults (Minor / Major) | `{} / {}` |\n", ru.minor_page_faults, ru.major_page_faults));
    md.push_str(&format!("| Context Switches (Vol / Invol) | `{} / {}` |\n\n", ru.voluntary_ctx_switches, ru.involuntary_ctx_switches));

    md.push_str("## Workspace Boundary Diff\n\n");
    md.push_str(&format!(
        "- **Pre-Tree Merkle:** `{}...` ({} files)\n- **Post-Tree Merkle:** `{}...` ({} files)\n- **Changes:** `+{} added`, `~{} modified`, `-{} deleted` (`{} bytes` delta)\n\n",
        &p.pre_snapshot.merkle_root_sha256[..16],
        p.pre_snapshot.file_count,
        &p.post_snapshot.merkle_root_sha256[..16],
        p.post_snapshot.file_count,
        p.tree_diff.added.len(),
        p.tree_diff.modified.len(),
        p.tree_diff.deleted.len(),
        p.tree_diff.total_changed_bytes
    ));

    if let Some(ref audit) = p.syscall_audit {
        md.push_str("## Kernel Syscall Audit (`strace`)\n\n");
        md.push_str(&format!("- **Events observed:** {}\n", audit.total_events));
        md.push_str(&format!("- **Unique `execve` binaries:** {}\n", audit.execs.len()));
        md.push_str(&format!("- **Network `connect()` calls:** {}\n", audit.network_connects.len()));
        md.push_str(&format!("- **External writes outside workspace:** {}\n\n", audit.external_writes.len()));
    }

    if !p.artifacts.is_empty() {
        md.push_str("## Artifact Byte Budgets\n\n| Path | Size | Limit | Status |\n| :--- | ---: | ---: | :--- |\n");
        for a in &p.artifacts {
            let sz = a.bytes.map(|b| format!("{} B", b)).unwrap_or_else(|| "MISSING".into());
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

    md.push_str("## Gate Checks\n\n| Phase | Rule | Status | Detail |\n| :--- | :--- | :--- | :--- |\n");
    for c in &p.checks {
        md.push_str(&format!(
            "| `{}` | `{}` | **{}** | {} |\n",
            c.phase,
            c.rule,
            if c.passed { "PASS" } else { "FAIL" },
            c.detail.replace('|', "\\|")
        ));
    }

    md
}

pub fn diff_receipts(a: &ReceiptEnvelope, b: &ReceiptEnvelope) -> String {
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

    let mut out = String::new();
    out.push_str("=== ReceiptGate Differential Comparison (A -> B) ===\n");
    out.push_str(&format!("A: {} [{}] ({})\n", pa.contract_name, pa.verdict, &a.receipt_sha256[..16]));
    out.push_str(&format!("B: {} [{}] ({})\n", pb.contract_name, pb.verdict, &b.receipt_sha256[..16]));
    out.push_str(&format!("Cmd A: {}\n", pa.execution.argv.join(" ")));
    out.push_str(&format!("Cmd B: {}\n\n", pb.execution.argv.join(" ")));

    out.push_str(&format!(
        "Wall Time     : {:>8} ms  -> {:>8} ms  ({})\n",
        ra.wall_ms, rb.wall_ms, pct(ra.wall_ms, rb.wall_ms)
    ));
    out.push_str(&format!(
        "Peak RSS      : {:>8} KiB -> {:>8} KiB ({})\n",
        ra.peak_rss_kb, rb.peak_rss_kb, pct(ra.peak_rss_kb, rb.peak_rss_kb)
    ));
    out.push_str(&format!(
        "User CPU      : {:>8} ms  -> {:>8} ms  ({})\n",
        ra.user_ms, rb.user_ms, pct(ra.user_ms, rb.user_ms)
    ));
    out.push_str(&format!(
        "Sys CPU       : {:>8} ms  -> {:>8} ms  ({})\n",
        ra.sys_ms, rb.sys_ms, pct(ra.sys_ms, rb.sys_ms)
    ));
    out.push_str(&format!(
        "Stdout Digest : {} -> {} ({})\n",
        &pa.execution.stdout.sha256[..16],
        &pb.execution.stdout.sha256[..16],
        if pa.execution.stdout.sha256 == pb.execution.stdout.sha256 {
            "IDENTICAL"
        } else {
            "DIFFERENT"
        }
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
    out
}
