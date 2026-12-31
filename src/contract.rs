use crate::crypto::{sha256_file, short_hex};
use crate::elf::{ElfCheckSpec, ElfReport, inspect_elf64_file};
use crate::isolate::{SandboxInfo, SandboxSpec};
use crate::runner::{ExecOutcome, run_measured};
use crate::snapshot::{
    TreeDiff, build_globset, default_ignore_globs, safe_workspace_existing_file,
    safe_workspace_join,
};
use crate::trace::SyscallAudit;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::process::Command;

fn default_true() -> bool {
    true
}

fn default_exit_codes() -> Vec<i32> {
    vec![0]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contract {
    pub name: String,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default = "default_true")]
    pub use_default_ignores: bool,
    #[serde(default)]
    pub ignore_globs: Vec<String>,
    #[serde(default)]
    pub requires: RequiresSpec,
    #[serde(default)]
    pub sandbox: SandboxSpec,
    #[serde(default)]
    pub budget: BudgetSpec,
    #[serde(default)]
    pub ensures: EnsuresSpec,
    #[serde(default)]
    pub oracle: Vec<OracleSpec>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequiresSpec {
    #[serde(default)]
    pub git_clean: Option<bool>,
    #[serde(default)]
    pub required_files: Vec<String>,
    #[serde(default)]
    pub pinned_hashes: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetSpec {
    #[serde(default)]
    pub max_wall_ms: Option<u64>,
    #[serde(default)]
    pub max_peak_rss_kb: Option<u64>,
    #[serde(default)]
    pub max_user_ms: Option<u64>,
    #[serde(default)]
    pub max_sys_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactBudget {
    pub path: String,
    pub max_bytes: u64,
    #[serde(default = "default_true")]
    pub required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnsuresSpec {
    #[serde(default = "default_exit_codes")]
    pub allow_exit_codes: Vec<i32>,
    #[serde(default)]
    pub allow_write_globs: Vec<String>,
    #[serde(default)]
    pub deny_write_globs: Vec<String>,
    #[serde(default)]
    pub max_files_added: Option<usize>,
    #[serde(default)]
    pub max_files_modified: Option<usize>,
    #[serde(default)]
    pub max_files_deleted: Option<usize>,
    #[serde(default)]
    pub max_total_changed_bytes: Option<u64>,
    #[serde(default)]
    pub artifact_budgets: Vec<ArtifactBudget>,
    #[serde(default)]
    pub elf_checks: Vec<ElfCheckSpec>,
    #[serde(default)]
    pub deny_network: Option<bool>,
    #[serde(default)]
    pub deny_exec: Vec<String>,
    #[serde(default)]
    pub deny_external_writes: Option<bool>,
}

impl Default for EnsuresSpec {
    fn default() -> Self {
        Self {
            allow_exit_codes: default_exit_codes(),
            allow_write_globs: Vec::new(),
            deny_write_globs: Vec::new(),
            max_files_added: None,
            max_files_modified: None,
            max_files_deleted: None,
            max_total_changed_bytes: None,
            artifact_budgets: Vec::new(),
            elf_checks: Vec::new(),
            deny_network: None,
            deny_exec: Vec::new(),
            deny_external_writes: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OracleSpec {
    pub name: String,
    pub cmd: Vec<String>,
    #[serde(default = "default_exit_codes")]
    pub allow_exit_codes: Vec<i32>,
    #[serde(default)]
    pub max_wall_ms: Option<u64>,
    #[serde(default)]
    pub max_peak_rss_kb: Option<u64>,
    #[serde(default = "default_true")]
    pub required: bool,
    #[serde(default)]
    pub match_stdout_of: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckResult {
    pub phase: String,
    pub rule: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactMeasurement {
    pub path: String,
    pub exists: bool,
    pub bytes: Option<u64>,
    pub sha256: Option<String>,
    pub max_bytes: u64,
    pub within_budget: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OracleResult {
    pub name: String,
    pub required: bool,
    pub passed: bool,
    pub outcome: ExecOutcome,
    pub matched_oracle: Option<String>,
    pub divergence_detail: Option<String>,
}

impl Contract {
    pub fn load(path: &Path) -> Result<(Self, String), String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read contract {}: {}", path.display(), e))?;
        let parsed: Contract = toml::from_str(&raw)
            .map_err(|e| format!("failed to parse TOML contract {}: {}", path.display(), e))?;
        parsed.validate()?;
        Ok((parsed, raw))
    }

    pub fn load_preset(preset_name: &str) -> Result<(Self, String), String> {
        let raw = preset_contract_toml(preset_name)?.to_string();
        let parsed: Contract = toml::from_str(&raw)
            .map_err(|e| format!("failed to parse built-in preset '{}': {}", preset_name, e))?;
        parsed.validate()?;
        Ok((parsed, raw))
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("contract 'name' cannot be empty".to_string());
        }
        build_globset(&self.effective_ignore_globs())?;
        build_globset(&self.ensures.allow_write_globs)?;
        build_globset(&self.ensures.deny_write_globs)?;
        build_globset(&self.sandbox.mask_files)?;

        let dummy = Path::new("/");
        for rel in &self.requires.required_files {
            safe_workspace_join(dummy, rel)
                .map_err(|e| format!("invalid requires.required_files entry: {}", e))?;
        }
        for rel in self.requires.pinned_hashes.keys() {
            safe_workspace_join(dummy, rel)
                .map_err(|e| format!("invalid requires.pinned_hashes entry: {}", e))?;
        }
        for ab in &self.ensures.artifact_budgets {
            safe_workspace_join(dummy, &ab.path)
                .map_err(|e| format!("invalid ensures.artifact_budgets entry: {}", e))?;
        }
        for ec in &self.ensures.elf_checks {
            safe_workspace_join(dummy, &ec.path)
                .map_err(|e| format!("invalid ensures.elf_checks entry: {}", e))?;
            build_globset(&ec.allow_needed_libs)?;
            build_globset(&ec.deny_needed_libs)?;
        }

        if self.budget.max_wall_ms == Some(0) {
            return Err("budget.max_wall_ms must be greater than 0".to_string());
        }
        if self.ensures.allow_exit_codes.is_empty() {
            return Err("ensures.allow_exit_codes cannot be empty".to_string());
        }
        let mut seen_oracles = HashSet::new();
        for o in &self.oracle {
            if o.name.trim().is_empty() {
                return Err("oracle 'name' cannot be empty".to_string());
            }
            if let Some(ref target) = o.match_stdout_of
                && !seen_oracles.contains(target)
            {
                return Err(format!(
                    "oracle '{}' references unknown or later match_stdout_of '{}'",
                    o.name, target
                ));
            }
            if !seen_oracles.insert(o.name.clone()) {
                return Err(format!("duplicate oracle name '{}'", o.name));
            }
            if o.cmd.is_empty() {
                return Err(format!("oracle '{}' has empty cmd", o.name));
            }
        }
        Ok(())
    }

    pub fn effective_ignore_globs(&self) -> Vec<String> {
        let mut out = if self.use_default_ignores {
            default_ignore_globs()
        } else {
            Vec::new()
        };
        out.extend(self.ignore_globs.iter().cloned());
        out
    }

    pub fn needs_syscall_trace(&self) -> bool {
        self.ensures.deny_network.unwrap_or(false)
            || !self.ensures.deny_exec.is_empty()
            || self.ensures.deny_external_writes.unwrap_or(false)
    }
}

pub fn evaluate_requires(contract: &Contract, workspace: &Path) -> Vec<CheckResult> {
    let mut checks = Vec::new();

    if contract.requires.git_clean == Some(true) {
        let output = Command::new("git")
            .args(["status", "--porcelain"])
            .current_dir(workspace)
            .output();
        match output {
            Ok(out) if out.status.success() => {
                let dirty = String::from_utf8_lossy(&out.stdout);
                let clean = dirty.trim().is_empty();
                checks.push(CheckResult {
                    phase: "requires".into(),
                    rule: "requires.git_clean".into(),
                    passed: clean,
                    detail: if clean {
                        "working tree is clean".into()
                    } else {
                        format!("dirty working tree ({} entries)", dirty.lines().count())
                    },
                });
            }
            Ok(out) => checks.push(CheckResult {
                phase: "requires".into(),
                rule: "requires.git_clean".into(),
                passed: false,
                detail: format!("git status failed with status {}", out.status),
            }),
            Err(e) => checks.push(CheckResult {
                phase: "requires".into(),
                rule: "requires.git_clean".into(),
                passed: false,
                detail: format!("failed to run git: {}", e),
            }),
        }
    }

    for rel in &contract.requires.required_files {
        match safe_workspace_existing_file(workspace, rel) {
            Ok(_) => checks.push(CheckResult {
                phase: "requires".into(),
                rule: format!("requires.required_files:{}", rel),
                passed: true,
                detail: "file present inside workspace".into(),
            }),
            Err(e) => checks.push(CheckResult {
                phase: "requires".into(),
                rule: format!("requires.required_files:{}", rel),
                passed: false,
                detail: e,
            }),
        }
    }

    for (rel, expected_hash) in &contract.requires.pinned_hashes {
        let expected = expected_hash
            .strip_prefix("sha256:")
            .unwrap_or(expected_hash)
            .to_lowercase();
        match safe_workspace_existing_file(workspace, rel) {
            Ok(p) => match sha256_file(&p) {
                Ok(actual) => {
                    let ok = actual == expected;
                    checks.push(CheckResult {
                        phase: "requires".into(),
                        rule: format!("requires.pinned_hashes:{}", rel),
                        passed: ok,
                        detail: if ok {
                            format!("sha256 matched ({})", short_hex(&actual, 12))
                        } else {
                            format!("expected sha256:{}, got sha256:{}", expected, actual)
                        },
                    });
                }
                Err(e) => checks.push(CheckResult {
                    phase: "requires".into(),
                    rule: format!("requires.pinned_hashes:{}", rel),
                    passed: false,
                    detail: format!("unable to hash '{}': {}", rel, e),
                }),
            },
            Err(e) => checks.push(CheckResult {
                phase: "requires".into(),
                rule: format!("requires.pinned_hashes:{}", rel),
                passed: false,
                detail: e,
            }),
        }
    }

    checks
}

pub fn evaluate_budget(contract: &Contract, outcome: &ExecOutcome) -> Vec<CheckResult> {
    let mut checks = Vec::new();
    let ru = &outcome.rusage;

    if let Some(limit) = contract.budget.max_wall_ms {
        let ok = !outcome.timed_out && ru.wall_ms <= limit;
        checks.push(CheckResult {
            phase: "budget".into(),
            rule: "budget.max_wall_ms".into(),
            passed: ok,
            detail: format!(
                "wall={}ms (limit={}ms, timed_out={})",
                ru.wall_ms, limit, outcome.timed_out
            ),
        });
    }

    if let Some(limit) = contract.budget.max_peak_rss_kb {
        let ok = ru.peak_rss_kb <= limit;
        checks.push(CheckResult {
            phase: "budget".into(),
            rule: "budget.max_peak_rss_kb".into(),
            passed: ok,
            detail: format!("peak_rss={} KiB (limit={} KiB)", ru.peak_rss_kb, limit),
        });
    }

    if let Some(limit) = contract.budget.max_user_ms {
        let ok = ru.user_ms <= limit;
        checks.push(CheckResult {
            phase: "budget".into(),
            rule: "budget.max_user_ms".into(),
            passed: ok,
            detail: format!("user_cpu={}ms (limit={}ms)", ru.user_ms, limit),
        });
    }

    if let Some(limit) = contract.budget.max_sys_ms {
        let ok = ru.sys_ms <= limit;
        checks.push(CheckResult {
            phase: "budget".into(),
            rule: "budget.max_sys_ms".into(),
            passed: ok,
            detail: format!("sys_cpu={}ms (limit={}ms)", ru.sys_ms, limit),
        });
    }

    checks
}

pub struct EnsuresOutcome {
    pub checks: Vec<CheckResult>,
    pub artifacts: Vec<ArtifactMeasurement>,
    pub elf_reports: Vec<ElfReport>,
}

pub fn evaluate_ensures(
    contract: &Contract,
    workspace: &Path,
    outcome: &ExecOutcome,
    diff: &TreeDiff,
    trace: Option<&SyscallAudit>,
    sandbox: Option<&SandboxInfo>,
) -> Result<EnsuresOutcome, String> {
    let mut checks = Vec::new();
    let ens = &contract.ensures;

    // 1. Exit code check
    let exit_ok = !outcome.timed_out
        && outcome
            .exit_code
            .map(|c| ens.allow_exit_codes.contains(&c))
            .unwrap_or(false);
    checks.push(CheckResult {
        phase: "ensures".into(),
        rule: "ensures.allow_exit_codes".into(),
        passed: exit_ok,
        detail: format!(
            "exit_code={:?}, signal={:?}, allowed={:?}",
            outcome.exit_code, outcome.signal, ens.allow_exit_codes
        ),
    });

    // 2. Write path boundaries
    let changed_paths = diff.all_changed_paths();
    if !ens.allow_write_globs.is_empty() {
        let allow_set = build_globset(&ens.allow_write_globs)?;
        let violations: Vec<&&str> = changed_paths
            .iter()
            .filter(|p| !allow_set.is_match(**p))
            .collect();
        let ok = violations.is_empty();
        checks.push(CheckResult {
            phase: "ensures".into(),
            rule: "ensures.allow_write_globs".into(),
            passed: ok,
            detail: if ok {
                format!(
                    "all {} changed path(s) within allowed globs",
                    changed_paths.len()
                )
            } else {
                format!("disallowed writes outside allowlist: {:?}", violations)
            },
        });
    }

    if !ens.deny_write_globs.is_empty() {
        let deny_set = build_globset(&ens.deny_write_globs)?;
        let violations: Vec<&&str> = changed_paths
            .iter()
            .filter(|p| deny_set.is_match(**p))
            .collect();
        let ok = violations.is_empty();
        checks.push(CheckResult {
            phase: "ensures".into(),
            rule: "ensures.deny_write_globs".into(),
            passed: ok,
            detail: if ok {
                "no protected paths modified".into()
            } else {
                format!("protected path(s) modified: {:?}", violations)
            },
        });
    }

    // 3. Diff count / byte ceilings
    if let Some(max) = ens.max_files_added {
        let ok = diff.added.len() <= max;
        checks.push(CheckResult {
            phase: "ensures".into(),
            rule: "ensures.max_files_added".into(),
            passed: ok,
            detail: format!("added={} (limit={})", diff.added.len(), max),
        });
    }
    if let Some(max) = ens.max_files_modified {
        let ok = diff.modified.len() <= max;
        checks.push(CheckResult {
            phase: "ensures".into(),
            rule: "ensures.max_files_modified".into(),
            passed: ok,
            detail: format!("modified={} (limit={})", diff.modified.len(), max),
        });
    }
    if let Some(max) = ens.max_files_deleted {
        let ok = diff.deleted.len() <= max;
        checks.push(CheckResult {
            phase: "ensures".into(),
            rule: "ensures.max_files_deleted".into(),
            passed: ok,
            detail: format!("deleted={} (limit={})", diff.deleted.len(), max),
        });
    }
    if let Some(max) = ens.max_total_changed_bytes {
        let ok = diff.total_changed_bytes <= max;
        checks.push(CheckResult {
            phase: "ensures".into(),
            rule: "ensures.max_total_changed_bytes".into(),
            passed: ok,
            detail: format!("changed_bytes={} (limit={})", diff.total_changed_bytes, max),
        });
    }

    // 4. Artifact byte budgets (e.g., ELF binary size ceiling)
    let mut artifacts = Vec::new();
    for ab in &ens.artifact_budgets {
        let joined = safe_workspace_join(workspace, &ab.path)?;
        if !joined.exists() {
            let ok = !ab.required;
            artifacts.push(ArtifactMeasurement {
                path: ab.path.clone(),
                exists: false,
                bytes: None,
                sha256: None,
                max_bytes: ab.max_bytes,
                within_budget: ok,
            });
            checks.push(CheckResult {
                phase: "ensures".into(),
                rule: format!("ensures.artifact_budget:{}", ab.path),
                passed: ok,
                detail: if ab.required {
                    format!("required artifact '{}' not found", ab.path)
                } else {
                    format!("optional artifact '{}' not present", ab.path)
                },
            });
            continue;
        }
        let full = match safe_workspace_existing_file(workspace, &ab.path) {
            Ok(p) => p,
            Err(e) => {
                artifacts.push(ArtifactMeasurement {
                    path: ab.path.clone(),
                    exists: true,
                    bytes: None,
                    sha256: None,
                    max_bytes: ab.max_bytes,
                    within_budget: false,
                });
                checks.push(CheckResult {
                    phase: "ensures".into(),
                    rule: format!("ensures.artifact_budget:{}", ab.path),
                    passed: false,
                    detail: e,
                });
                continue;
            }
        };
        match fs::metadata(&full) {
            Ok(meta) if meta.is_file() => {
                let bytes = meta.len();
                match sha256_file(&full) {
                    Ok(hash) => {
                        let within = bytes <= ab.max_bytes;
                        artifacts.push(ArtifactMeasurement {
                            path: ab.path.clone(),
                            exists: true,
                            bytes: Some(bytes),
                            sha256: Some(hash),
                            max_bytes: ab.max_bytes,
                            within_budget: within,
                        });
                        checks.push(CheckResult {
                            phase: "ensures".into(),
                            rule: format!("ensures.artifact_budget:{}", ab.path),
                            passed: within,
                            detail: format!("size={} bytes (limit={} bytes)", bytes, ab.max_bytes),
                        });
                    }
                    Err(e) => {
                        // Fail closed when an existing artifact is unreadable (e.g. chmod 000)
                        artifacts.push(ArtifactMeasurement {
                            path: ab.path.clone(),
                            exists: true,
                            bytes: Some(bytes),
                            sha256: None,
                            max_bytes: ab.max_bytes,
                            within_budget: false,
                        });
                        checks.push(CheckResult {
                            phase: "ensures".into(),
                            rule: format!("ensures.artifact_budget:{}", ab.path),
                            passed: false,
                            detail: format!("FAIL-CLOSED: artifact '{}' unreadable: {}", ab.path, e),
                        });
                    }
                }
            }
            _ => {
                artifacts.push(ArtifactMeasurement {
                    path: ab.path.clone(),
                    exists: false,
                    bytes: None,
                    sha256: None,
                    max_bytes: ab.max_bytes,
                    within_budget: false,
                });
                checks.push(CheckResult {
                    phase: "ensures".into(),
                    rule: format!("ensures.artifact_budget:{}", ab.path),
                    passed: false,
                    detail: format!("artifact '{}' is not a regular file", ab.path),
                });
            }
        }
    }

    // 4b. Native ELF64 binary inspection checks (zero-dep ELF64 parser)
    let mut elf_reports = Vec::new();
    for ec in &ens.elf_checks {
        let full = match safe_workspace_existing_file(workspace, &ec.path) {
            Ok(p) => p,
            Err(e) => {
                checks.push(CheckResult {
                    phase: "ensures".into(),
                    rule: format!("ensures.elf:{}", ec.path),
                    passed: false,
                    detail: e,
                });
                continue;
            }
        };
        let report = match inspect_elf64_file(&ec.path, &full) {
            Ok(r) => r,
            Err(e) => {
                checks.push(CheckResult {
                    phase: "ensures".into(),
                    rule: format!("ensures.elf:{}", ec.path),
                    passed: false,
                    detail: e,
                });
                continue;
            }
        };

        let mut failures = Vec::new();
        if let Some(ref want_arch) = ec.expected_arch
            && &report.arch != want_arch
        {
            failures.push(format!("arch={} (expected {})", report.arch, want_arch));
        }
        if ec.require_stripped == Some(true) && !report.is_stripped {
            failures.push("binary is not stripped (symtab or .debug* present)".into());
        }
        if ec.require_static == Some(true) && !report.is_static {
            failures.push(format!(
                "binary is dynamically linked (interp={:?}, needed={:?})",
                report.interpreter, report.needed_libs
            ));
        }
        if ec.deny_rwx_segments == Some(true) && report.has_rwx_segment {
            failures.push("W^X violation: PT_LOAD segment has both PF_W and PF_X".into());
        }
        if ec.deny_exec_stack == Some(true) && report.has_exec_stack {
            failures.push("executable stack (PT_GNU_STACK has PF_X)".into());
        }
        if let Some(max_mem) = ec.max_load_memsz_bytes
            && report.load_memsz_bytes > max_mem
        {
            failures.push(format!(
                "load_memsz={} bytes > limit {} bytes",
                report.load_memsz_bytes, max_mem
            ));
        }
        if !ec.allow_needed_libs.is_empty() {
            let allow = build_globset(&ec.allow_needed_libs)?;
            let bad: Vec<&String> = report
                .needed_libs
                .iter()
                .filter(|lib| lib.starts_with('<') || !allow.is_match(lib.as_str()))
                .collect();
            if !bad.is_empty() {
                failures.push(format!("disallowed DT_NEEDED libs: {:?}", bad));
            }
        }
        if !ec.deny_needed_libs.is_empty() {
            let deny = build_globset(&ec.deny_needed_libs)?;
            let bad: Vec<&String> = report
                .needed_libs
                .iter()
                .filter(|lib| {
                    // Fail closed on unresolvable/empty sentinels AND match path-qualified basenames
                    if lib.starts_with('<') {
                        return true;
                    }
                    let base_match = Path::new(lib.as_str())
                        .file_name()
                        .and_then(|s| s.to_str())
                        .is_some_and(|b| deny.is_match(b));
                    deny.is_match(lib.as_str()) || base_match
                })
                .collect();
            if !bad.is_empty() {
                failures.push(format!("forbidden DT_NEEDED libs: {:?}", bad));
            }
        }

        let ok = failures.is_empty();
        checks.push(CheckResult {
            phase: "ensures".into(),
            rule: format!("ensures.elf:{}", ec.path),
            passed: ok,
            detail: if ok {
                format!(
                    "{} {} static={} stripped={} rwx={} load_memsz={}B needed={:?}",
                    report.arch,
                    report.elf_type,
                    report.is_static,
                    report.is_stripped,
                    report.has_rwx_segment,
                    report.load_memsz_bytes,
                    report.needed_libs
                )
            } else {
                failures.join("; ")
            },
        });
        elf_reports.push(report);
    }

    // 5. Kernel syscall & namespace boundary invariants (fail closed when enforcement missing)
    if ens.deny_network == Some(true) {
        let net_ns = sandbox.map(|s| s.unshare_net).unwrap_or(false);
        match (trace, net_ns) {
            (Some(t), true) => {
                let ok = t.network_connects.is_empty();
                checks.push(CheckResult {
                    phase: "ensures".into(),
                    rule: "ensures.deny_network".into(),
                    passed: ok,
                    detail: if ok {
                        "enforced via --unshare-net AND zero AF_INET/AF_INET6 syscalls observed"
                            .into()
                    } else {
                        format!(
                            "network syscall(s) attempted inside --unshare-net: {:?}",
                            t.network_connects
                        )
                    },
                });
            }
            (Some(t), false) => {
                let ok = t.network_connects.is_empty();
                checks.push(CheckResult {
                    phase: "ensures".into(),
                    rule: "ensures.deny_network".into(),
                    passed: ok,
                    detail: if ok {
                        "zero AF_INET/AF_INET6 connect/sendto/sendmsg calls observed".into()
                    } else {
                        format!("network activity detected: {:?}", t.network_connects)
                    },
                });
            }
            (None, true) => checks.push(CheckResult {
                phase: "ensures".into(),
                rule: "ensures.deny_network".into(),
                passed: true,
                detail: "enforced at kernel boundary via isolated network namespace (--unshare-net)"
                    .into(),
            }),
            (None, false) => checks.push(CheckResult {
                phase: "ensures".into(),
                rule: "ensures.deny_network".into(),
                passed: false,
                detail: "FAIL-CLOSED: deny_network requires --trace or --isolate".into(),
            }),
        }
    }

    if !ens.deny_exec.is_empty() {
        match trace {
            Some(t) => {
                let mut forbidden = Vec::new();
                for bin in &t.execs {
                    // Fail closed on fileless memfd, deleted binaries, or any tracer sentinel `<...>`
                    if bin.starts_with("/memfd:")
                        || bin.ends_with(" (deleted)")
                        || bin.starts_with('<')
                    {
                        forbidden.push(bin.clone());
                        continue;
                    }
                    let base = Path::new(bin)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or(bin);
                    if ens.deny_exec.iter().any(|d| d == bin || d == base) {
                        forbidden.push(bin.clone());
                    }
                }
                let ok = forbidden.is_empty();
                checks.push(CheckResult {
                    phase: "ensures".into(),
                    rule: "ensures.deny_exec".into(),
                    passed: ok,
                    detail: if ok {
                        format!(
                            "checked {} unique execve/execveat binary paths; none forbidden",
                            t.execs.len()
                        )
                    } else {
                        format!("forbidden executable(s) invoked: {:?}", forbidden)
                    },
                });
            }
            None => checks.push(CheckResult {
                phase: "ensures".into(),
                rule: "ensures.deny_exec".into(),
                passed: false,
                detail: "FAIL-CLOSED: deny_exec requires --trace (kernel syscall audit)".into(),
            }),
        }
    }

    if ens.deny_external_writes == Some(true) {
        let isolated = sandbox.is_some();
        match (trace, isolated) {
            (Some(t), true) => {
                let ok = t.external_writes.is_empty();
                checks.push(CheckResult {
                    phase: "ensures".into(),
                    rule: "ensures.deny_external_writes".into(),
                    passed: ok,
                    detail: if ok {
                        "enforced via read-only namespace mounts AND zero external writes traced"
                            .into()
                    } else {
                        format!("external write(s) attempted: {:?}", t.external_writes)
                    },
                });
            }
            (Some(t), false) => {
                let ok = t.external_writes.is_empty();
                checks.push(CheckResult {
                    phase: "ensures".into(),
                    rule: "ensures.deny_external_writes".into(),
                    passed: ok,
                    detail: if ok {
                        "zero writes outside workspace root observed".into()
                    } else {
                        format!("external write(s) detected: {:?}", t.external_writes)
                    },
                });
            }
            (None, true) => checks.push(CheckResult {
                phase: "ensures".into(),
                rule: "ensures.deny_external_writes".into(),
                passed: true,
                detail: "enforced at kernel VFS boundary via --isolate read-only mount namespace"
                    .into(),
            }),
            (None, false) => checks.push(CheckResult {
                phase: "ensures".into(),
                rule: "ensures.deny_external_writes".into(),
                passed: false,
                detail: "FAIL-CLOSED: deny_external_writes requires --trace or --isolate".into(),
            }),
        }
    }

    Ok(EnsuresOutcome {
        checks,
        artifacts,
        elf_reports,
    })
}

pub fn run_oracles(
    contract: &Contract,
    workspace: &Path,
) -> Result<(Vec<OracleResult>, Vec<CheckResult>), String> {
    let mut results = Vec::new();
    let mut checks = Vec::new();
    let mut stdout_hashes: HashMap<String, String> = HashMap::new();

    for spec in &contract.oracle {
        let outcome = run_measured(&spec.cmd, workspace, spec.max_wall_ms, false)?;
        let exit_ok = !outcome.timed_out
            && outcome
                .exit_code
                .map(|c| spec.allow_exit_codes.contains(&c))
                .unwrap_or(false);
        let wall_ok = spec
            .max_wall_ms
            .map(|l| !outcome.timed_out && outcome.rusage.wall_ms <= l)
            .unwrap_or(true);
        let rss_ok = spec
            .max_peak_rss_kb
            .map(|l| outcome.rusage.peak_rss_kb <= l)
            .unwrap_or(true);

        let mut diff_ok = true;
        let mut divergence_detail = None;
        if let Some(ref target_name) = spec.match_stdout_of {
            if outcome.stdout.truncated {
                diff_ok = false;
                divergence_detail = Some(
                    "FAIL-CLOSED: candidate stdout stream was truncated/held open by orphan process"
                        .to_string(),
                );
            } else {
                match stdout_hashes.get(target_name) {
                    Some(ref_hash) if ref_hash == "<truncated>" => {
                        diff_ok = false;
                        divergence_detail = Some(format!(
                            "FAIL-CLOSED: reference oracle '{}' stdout stream was truncated",
                            target_name
                        ));
                    }
                    Some(ref_hash) if ref_hash == "<failed>" => {
                        diff_ok = false;
                        divergence_detail = Some(format!(
                            "FAIL-CLOSED: reference oracle '{}' failed (cannot match against failed oracle)",
                            target_name
                        ));
                    }
                    Some(ref_hash) => {
                        if ref_hash != &outcome.stdout.sha256 {
                            diff_ok = false;
                            divergence_detail = Some(format!(
                                "DIVERGENCE vs '{}': expected stdout sha256:{}, got sha256:{}",
                                target_name,
                                short_hex(ref_hash, 12),
                                short_hex(&outcome.stdout.sha256, 12)
                            ));
                        } else {
                            divergence_detail = Some(format!(
                                "byte-exact stdout match with '{}' ({})",
                                target_name,
                                short_hex(ref_hash, 12)
                            ));
                        }
                    }
                    None => {
                        diff_ok = false;
                        divergence_detail = Some(format!(
                            "reference oracle '{}' not found earlier in contract",
                            target_name
                        ));
                    }
                }
            }
        }

        let passed = exit_ok && wall_ok && rss_ok && diff_ok;
        if outcome.stdout.truncated {
            stdout_hashes.insert(spec.name.clone(), "<truncated>".to_string());
        } else if !passed {
            stdout_hashes.insert(spec.name.clone(), "<failed>".to_string());
        } else {
            stdout_hashes.insert(spec.name.clone(), outcome.stdout.sha256.clone());
        }
        let effective_pass = passed || !spec.required;

        let mut detail = format!(
            "exit={:?} wall={}ms rss={}KiB",
            outcome.exit_code, outcome.rusage.wall_ms, outcome.rusage.peak_rss_kb
        );
        if let Some(ref d) = divergence_detail {
            detail.push_str(&format!(" | {}", d));
        }
        if !passed && !spec.required {
            detail.push_str(" (non-required oracle)");
        }

        checks.push(CheckResult {
            phase: "oracle".into(),
            rule: format!("oracle.{}", spec.name),
            passed: effective_pass,
            detail,
        });

        results.push(OracleResult {
            name: spec.name.clone(),
            required: spec.required,
            passed,
            outcome,
            matched_oracle: spec.match_stdout_of.clone(),
            divergence_detail,
        });
    }

    Ok((results, checks))
}

pub fn preset_contract_toml(name: &str) -> Result<&'static str, String> {
    match name {
        "default" => Ok(starter_contract_toml()),
        "agent-safe" => Ok(AGENT_SAFE_PRESET_TOML),
        "rust-release" => Ok(RUST_RELEASE_PRESET_TOML),
        "strict-offline" => Ok(STRICT_OFFLINE_PRESET_TOML),
        other => Err(format!(
            "unknown preset '{}'; available presets: agent-safe, rust-release, strict-offline, default",
            other
        )),
    }
}

const AGENT_SAFE_PRESET_TOML: &str = r#"# ReceiptGate Preset: agent-safe
# Zero-config containment for autonomous coding agents.
name = "preset-agent-safe"
version = "0.2"
use_default_ignores = true

[sandbox]
isolate = false
allow_network = false
mask_files = [".env", ".env.*", "*.pem", "*.key"]

[budget]
max_wall_ms = 300000      # 5 minutes
max_peak_rss_kb = 1048576 # 1 GiB

[ensures]
allow_exit_codes = [0]
deny_write_globs = [".github/**", ".git", ".git/hooks/**", ".git/config", ".env", ".env.*", "**/.env", "**/.env.*", "receiptgate.toml"]
deny_network = true
deny_exec = ["curl", "wget", "nc", "ncat", "ssh", "scp"]
deny_external_writes = true
"#;

const RUST_RELEASE_PRESET_TOML: &str = r#"# ReceiptGate Preset: rust-release
# Release verification for close-to-the-metal Rust builds.
name = "preset-rust-release"
version = "0.2"
use_default_ignores = true

[requires]
required_files = ["Cargo.toml"]

[budget]
max_wall_ms = 300000      # 5 minutes
max_peak_rss_kb = 2097152 # 2 GiB

[ensures]
allow_exit_codes = [0]
deny_write_globs = [".github/**", ".git", ".git/hooks/**", ".git/config", "receiptgate.toml"]
deny_network = true
deny_exec = ["curl", "wget", "nc"]
"#;

const STRICT_OFFLINE_PRESET_TOML: &str = r#"# ReceiptGate Preset: strict-offline
# Air-gapped Linux namespace isolation + tight memory/CPU ceilings.
name = "preset-strict-offline"
version = "0.2"
use_default_ignores = true

[sandbox]
isolate = true
allow_network = false
mask_files = [".env", ".env.*", "*.pem", "*.key"]

[budget]
max_wall_ms = 60000      # 60 seconds
max_peak_rss_kb = 262144 # 256 MiB

[ensures]
allow_exit_codes = [0]
deny_write_globs = [".github/**", ".git", ".git/hooks/**", ".git/config", ".env", ".env.*", "**/.env", "**/.env.*", "receiptgate.toml"]
deny_network = true
deny_exec = ["curl", "wget", "nc", "ncat", "ssh", "scp"]
deny_external_writes = true
"#;

pub fn starter_contract_toml() -> &'static str {
    r#"# ReceiptGate Execution Contract (requires / budget / ensures / oracle)
name = "default-release-gate"
version = "0.1"
use_default_ignores = true

[requires]
# git_clean = true
required_files = []
# [requires.pinned_hashes]
# "receiptgate.toml" = "sha256:..."

[sandbox]
# Set isolate = true to enforce Linux bwrap user/mount/net/pid namespaces automatically
isolate = false
allow_network = false
# ro_binds = ["~/.cargo", "~/.rustup"]
# allow_env = ["PATH", "LANG", "TERM"]

[budget]
# Hard compute & memory scarcity guards measured directly via Linux wait4/rusage
max_wall_ms = 60000
max_peak_rss_kb = 524288 # 512 MiB

[ensures]
allow_exit_codes = [0]
# allow_write_globs = ["src/**", "tests/**"]
deny_write_globs = ["receiptgate.toml", ".github/**"]
max_files_deleted = 10
# Kernel boundary enforcement (native Linux x86_64 ptrace by default, or --isolate):
# deny_network = true
# deny_exec = ["curl", "wget", "nc"]
# deny_external_writes = true

# Optional binary/artifact byte ceilings:
# [[ensures.artifact_budgets]]
# path = "target/release/mybin"
# max_bytes = 2097152

# Optional native ELF64 binary inspection (zero external tools):
# [[ensures.elf_checks]]
# path = "target/release/mybin"
# expected_arch = "x86_64"
# require_stripped = true
# deny_rwx_segments = true
# deny_exec_stack = true
# allow_needed_libs = ["libc.so.6", "libgcc_s.so.1", "libm.so.6"]
# deny_needed_libs = ["libpython*", "libnode*", "libv8*"]

# Deterministic external verification oracles (run outside agent authority):
# [[oracle]]
# name = "unit_tests"
# cmd = ["cargo", "test", "--quiet"]
# max_wall_ms = 60000
#
# Differential oracle example (assert byte-exact stdout equivalence against another oracle):
# [[oracle]]
# name = "reference_impl"
# cmd = ["./ref_tool", "input.dat"]
#
# [[oracle]]
# name = "rust_rewrite"
# cmd = ["./target/release/rust_tool", "input.dat"]
# max_peak_rss_kb = 16384
# match_stdout_of = "reference_impl"
"#
}
