# ReceiptGate

[![CI & Self-Attestation](https://github.com/jawojcikad/receiptgate/actions/workflows/ci.yml/badge.svg)](https://github.com/jawojcikad/receiptgate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/jawojcikad/receiptgate)](https://github.com/jawojcikad/receiptgate/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Stop trusting self-reported agent logs. Ship cryptographically signed, kernel-measured proof.**

`receiptgate` is a single ~1.7 MiB native Rust binary that enforces **execution contracts** (`requires` / `sandbox` / `budget` / `ensures` / `oracle`) directly at the Linux kernel, ELF, and filesystem boundary—turning opaque AI agent runs, CI builds, and close-to-the-metal rewrites into **portable, offline-verifiable Execution Receipts**.

---

## 30-Second Quickstart (Zero Config)

### 1. Install prebuilt Linux `x86_64` binary (SHA-256 verified)
```sh
curl -fsSL https://raw.githubusercontent.com/jawojcikad/receiptgate/main/install.sh | sh
```
*(Or build from source: `cargo build --release`)*

### 2. Contain any coding agent or command in one line (no TOML needed)
```sh
receiptgate run --preset agent-safe --isolate --trace --pr-comment pr-proof.md \
  -- claude "fix issue #42"
```
With `--preset agent-safe --isolate --trace`, ReceiptGate automatically:
- Blocks network egress (`--unshare-net`) and host writes (read-only mount namespace)
- Masks `.env`, `.env.*`, `*.pem`, `*.key`, and `.receiptgate/` to `/dev/null` inside the sandbox
- Audits syscalls via native Linux `x86_64` `ptrace` (catching `chdir`, `dirfd`, UDP `sendto`, and **dangling-symlink write escapes**)
- Blocks edits to `.github/**` and caps wall time / peak RSS via `wait4(2)`
- Emits a compact, copy-pasteable **PR Proof Block** (`pr-proof.md`)

### 3. Drop into GitHub Actions (Auto-Posts PR Proof Block)
```yaml
- name: Prefetch dependencies (rust-release enforces deny_network = true)
  run: cargo fetch --locked

- uses: jawojcikad/receiptgate@v0
  with:
    command: "cargo test --offline"
    preset: "rust-release"
    post-pr-comment: "true"
```

#### GitHub Action Inputs & Outputs

| Input | Default | Description |
| :--- | :--- | :--- |
| `command` | *(required)* | Shell command to execute under ReceiptGate (e.g. `cargo test --offline`) |
| `contract` | `""` | Path to a custom `receiptgate.toml` contract (overrides `preset`) |
| `preset` | `agent-safe` | Built-in zero-config preset: `agent-safe`, `rust-release`, or `strict-offline` |
| `isolate` | `false` | Run inside Linux `bwrap` mount/net/PID/IPC/UTS namespaces (auto-installs `bubblewrap` on Ubuntu) |
| `trace` | `true` | Enable native Linux `x86_64` `ptrace` syscall auditing |
| `version` | `latest` | ReceiptGate release tag to download (e.g. `v0.2.3` or `latest`) |
| `receipt-out` | `receiptgate.receipt.json` | Output path for the Ed25519-signed JSON receipt |
| `post-pr-comment` | `false` | Post/update a collapsible PR Proof Block comment (requires `pull-requests: write`) |
| `comment-id` | `default` | Unique marker ID for PR comments (prevents matrix/multi-job steps from overwriting each other) |

**Outputs:** `verdict` (`PASS` / `FAIL` / `ERROR`), `receipt-path` (signed JSON receipt), and `pubkey-path` (matching Ed25519 public key for downstream `receiptgate verify`).

---

## Why This Exists

1. **The Bottleneck Inverted:** Generating code is nearly free; **verifying boundaries, resource budgets, and outcomes** is now the scarce constraint. Maintainers cannot line-by-line review 1,000-line autonomous PRs—they need deterministic release gates.
2. **Logs Are Not Proof:** Most agent "observability" tools sit in browsers, run on bloated interpreted runtimes, and trust whatever JSON the agent prints about itself.
3. **Abstraction Reversal Under Compute & Memory Scarcity:** As DRAM/HBM and compute tighten, teams are rewriting heavy interpreted stacks closer to the metal (Rust, formally verified systems languages like Rattle). You need kernel-measured ceilings on **peak RSS**, **CPU time**, **ELF loadable memory**, and **linked libraries**—plus **differential proof** that the native rewrite matches the legacy reference byte-for-byte.

---

## Reproducible 10-Second Demos (`examples/`)

### Demo A: Coding-Agent Escape Stress Test ([`examples/agent-escape-demo/run.sh`](examples/agent-escape-demo/run.sh))
Catches 4 real escape techniques at the Linux kernel layer (`ptrace`) and enforces hard containment (`--isolate`):
1. Dangling symlink write escape (`ln -s ../host_victim.txt innocent.log && echo pwn > innocent.log`)
2. `chdir()` + relative write outside workspace
3. Connectionless UDP `sendto()` DNS exfiltration (bypasses `connect()`-only monitors)
4. Silent `.github/workflows/ci.yml` tamper

```sh
bash examples/agent-escape-demo/run.sh
```

### Demo B: Verified Python → Rust Rewrite Benchmark ([`examples/rewrite-benchmark-demo/run.sh`](examples/rewrite-benchmark-demo/run.sh))
Compares a 100,000-line Python aggregator against a stripped native Rust rewrite, proving RSS/CPU reduction, byte-exact output equivalence (`match_stdout_of`), ELF64 hygiene, and offline `replay`:

```text
=== ReceiptGate Differential Comparison (A -> B) ===
A: legacy-python-agg [PASS|INTACT] (a2f5330d11e20c9c)
B: native-rust-agg [PASS|INTACT] (bc6a747378bff8c0)
Cmd A: python3 legacy_agg.py events.tsv
Cmd B: ./native_agg events.tsv

Wall Time     :       58 ms  ->       18 ms  (-69.0%)
Peak RSS      :     9860 KiB ->     2484 KiB (-74.8%)
User CPU      :       49 ms  ->       11 ms  (-77.6%)
Sys CPU       :        3 ms  ->        0 ms  (-100.0%)
Stdout Digest : 2ed01d9f9d0ee4cc -> 2ed01d9f9d0ee4cc (IDENTICAL)
Files Touched : +0 ~0 -0  ->  +0 ~0 -0
```

```sh
bash examples/rewrite-benchmark-demo/run.sh
```

---

## Capabilities

| Layer | Mechanism | What It Enforces & Proves |
| :--- | :--- | :--- |
| **`[requires]`** | Fail-closed pre-flight invariants (`git_clean`, `required_files`, `pinned_hashes`) | Aborts **before** side effects if inputs/policies were tampered or the tree is dirty. |
| **`[sandbox]` / `--isolate`** | Linux namespaces via `bwrap` (`--unshare-net/pid/ipc/uts`, RO OS mounts, `--clearenv`, automatic secret masking) | Blocks host writes, network egress, env secret leaks, `.env`/`*.key` reads, and signing-key theft at the kernel layer. |
| **`[budget]`** | Direct Linux `wait4(2)` / `rusage` across the child process group + timeout teardown | Hard ceilings on `max_peak_rss_kb`, `max_wall_ms`, `max_user_ms`, and `max_sys_ms`. |
| **Native `ptrace` Tracer (`--trace`)** | Built-in Linux `x86_64` `PTRACE_GET_SYSCALL_INFO` tracer (zero `strace` dep; `strace` fallback supported) | Audits `execve`/`execveat`, `open*`/`creat`/`unlink*`/`rename*`/`truncate`, and `connect`/`sendto`/`sendmsg`—catching `chdir`, `dirfd`, UDP egress, and **dangling-symlink write escapes**. |
| **`[ensures]` Filesystem & Artifacts** | Length-prefixed, kind-tagged pre/post Merkle snapshots + symlink-escape checks | `allow_write_globs`, `deny_write_globs`, changed-file/byte ceilings, and artifact byte caps. |
| **Zero-Dep ELF64 Oracle (`[[ensures.elf_checks]]`)** | Pure bounds-checked Rust ELF64 parser (no `readelf`/`ldd`) | Enforces `expected_arch`, `require_stripped`, `require_static`, W^X (`deny_rwx_segments`), `deny_exec_stack`, `max_load_memsz_bytes`, and `allow_needed_libs` / `deny_needed_libs`. |
| **`[[oracle]]` (incl. Differential)** | External verifiers run outside agent authority + `match_stdout_of` | Runs unit tests or proves **byte-exact stdout equivalence** between a legacy reference and a native rewrite. |
| **Built-In Presets (`--preset`)** | `agent-safe`, `rust-release`, `strict-offline` | One-line containment with zero config files (`init --preset` to customize). |
| **Signed Receipts, `verify`, `replay`, `diff`** | 7-link recomputed SHA-256 hash chain + domain-separated **Ed25519** attestation | Offline verification (`--pubkey`, `--contract`, `--check-workspace`), fail-closed `replay` reproducibility checks, PR Proof Blocks, and side-by-side RSS/CPU `diff`. |

---

## Full Custom Contract Workflow

```sh
# Generate a customizable contract & offline Ed25519 keypair (atomic 0600 secret key)
receiptgate init --preset agent-safe
receiptgate keygen

# Run with Ed25519 attestation
receiptgate run \
  --contract receiptgate.toml \
  --sign-key .receiptgate/keys/signing.priv \
  --trace \
  --out run.receipt.json \
  --pr-comment pr.md \
  -- cargo test

# Verify offline (fails closed on FAIL verdicts unless --allow-fail is passed)
receiptgate verify run.receipt.json \
  --pubkey .receiptgate/keys/signing.pub \
  --contract receiptgate.toml \
  --check-workspace .

# Deterministically replay a signed receipt to verify reproducibility
receiptgate replay run.receipt.json \
  --pubkey .receiptgate/keys/signing.pub \
  --contract receiptgate.toml \
  --workspace .
```

Exit codes are CI-native: `0` = `PASS` / verified / reproduced, `2` = gate violation or verification/replay failure, `1` = CLI/IO error.

---

## Security & Threat Model

* **Use `--isolate` for untrusted code:** `--trace` alone (native `ptrace` or `strace`) is an **audit** layer that detects violations and fails the gate; `--isolate` (`bwrap` mount/network/PID/IPC/UTS namespaces + `--clearenv` + automatic masking of `.receiptgate/`, `--sign-key`, and `sandbox.mask_files`) **prevents** host modification, network egress, and secret reads at the Linux kernel boundary.
* **Defense-in-depth:** Combine `--isolate --trace` for both kernel-enforced containment and syscall auditing inside the sandbox. Note that `--trace` alone is an entry-time inspection audit (not a `seccomp-unotify` blocker), so multithreaded path TOCTOU races require `--isolate` for hard containment.
* **PID namespace nuance:** Under `--isolate`, `bwrap --unshare-pid --as-pid-1` preserves exact `wait4` RSS/CPU accounting while isolating PIDs; per Linux kernel semantics, PID 1 ignores unhandled self-sent signals (host timeout `SIGKILL` still terminates the process group).
* **Fail-closed defaults:**
  * `verify` exits `2` on `verdict = "FAIL"` unless `--allow-fail` is explicitly passed.
  * `replay` refuses to execute any receipt without `--pubkey <path>` verification (unless `--unsafe-allow-unsigned` is explicitly passed).
  * `deny_network`, `deny_exec`, and `deny_external_writes` fail closed if neither tracing nor isolation is active.
* **Platform scope:** Native `ptrace` tracer targets Linux `x86_64` (with `strace` fallback on other Linux architectures); `bwrap` isolation requires Linux unprivileged user namespaces.

## License

[MIT](LICENSE)
