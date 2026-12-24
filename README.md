# ReceiptGate

[![CI & Self-Attestation](https://github.com/jawojcikad/receiptgate/actions/workflows/ci.yml/badge.svg)](https://github.com/jawojcikad/receiptgate/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Stop trusting self-reported agent logs. Ship cryptographically signed, kernel-measured proof.**

`receiptgate` is a single ~1.7 MiB native Rust binary that enforces **execution contracts** (`requires` / `sandbox` / `budget` / `ensures` / `oracle`) directly at the Linux kernel, ELF, and filesystem boundary—turning opaque AI agent runs, CI builds, and close-to-the-metal rewrites into **portable, offline-verifiable Execution Receipts**.

---

## Why This Exists

1. **The Bottleneck Inverted:** Generating code is nearly free; **verifying boundaries, resource budgets, and outcomes** is now the scarce constraint. Teams cannot line-by-line review autonomous output at machine speed—they need deterministic release gates.
2. **Logs Are Not Proof:** Most agent "observability" tools sit in browsers, run on bloated interpreted runtimes, and trust whatever JSON the agent prints about itself. An agent can claim *"I never touched CI or called the network"* while doing both.
3. **Abstraction Reversal Under Compute & Memory Scarcity:** As DRAM/HBM and compute tighten, teams are rewriting heavy interpreted/browser stacks closer to the metal (Rust, formally verified systems languages like Rattle). You need kernel-measured ceilings on **peak RSS**, **CPU time**, **ELF loadable memory**, and **linked libraries**—plus **differential proof** that the native rewrite matches the legacy reference byte-for-byte.

Inspired by formal precondition/postcondition contracts (`requires` / `ensures`) and syscall-level build provenance, `receiptgate` enforces verifiable boundaries down to the metal—with **zero external runtime dependencies** and **< 5 MiB RSS**.

---

## Capabilities (v0.2.0)

| Layer | Mechanism | What It Enforces & Proves |
| :--- | :--- | :--- |
| **`[requires]`** | Fail-closed pre-flight invariants (`git_clean`, `required_files`, `pinned_hashes`) | Aborts **before** side effects if inputs/policies were tampered or the tree is dirty. |
| **`[sandbox]` / `--isolate`** | Linux namespaces via `bwrap` (`--unshare-net/pid/ipc/uts`, RO OS mounts, `--clearenv`, automatic signing-key masking) | Blocks host writes, network egress, env secret leaks, and signing-key theft at the kernel VFS/network layer. |
| **`[budget]`** | Direct Linux `wait4(2)` / `rusage` across the child process group + timeout teardown | Hard ceilings on `max_peak_rss_kb`, `max_wall_ms`, `max_user_ms`, and `max_sys_ms`. |
| **Native `ptrace` Tracer (`--trace`)** | Built-in Linux `x86_64` `PTRACE_GET_SYSCALL_INFO` tracer (zero `strace` dep; `strace` fallback supported) | Audits `execve`/`execveat`, `open*`/`creat`/`unlink*`/`rename*`/`truncate`, and `connect`/`sendto`/`sendmsg`—catching `chdir`, `dirfd`, UDP egress, and **dangling-symlink write escapes**. |
| **`[ensures]` Filesystem & Artifacts** | Length-prefixed, kind-tagged pre/post Merkle snapshots + symlink-escape checks | `allow_write_globs`, `deny_write_globs`, changed-file/byte ceilings, and artifact byte caps. |
| **Zero-Dep ELF64 Oracle (`[[ensures.elf_checks]]`)** | Pure bounds-checked Rust ELF64 parser (no `readelf`/`ldd`) | Enforces `expected_arch`, `require_stripped`, `require_static`, W^X (`deny_rwx_segments`), `deny_exec_stack`, `max_load_memsz_bytes`, and `allow_needed_libs` / `deny_needed_libs`. |
| **`[[oracle]]` (incl. Differential)** | External verifiers run outside agent authority + `match_stdout_of` | Runs unit tests or proves **byte-exact stdout equivalence** between a legacy reference and a native rewrite. |
| **Signed Receipts, `verify`, `replay`, `diff`** | 7-link recomputed SHA-256 hash chain + domain-separated **Ed25519** attestation | Offline verification (`--pubkey`, `--contract`, `--check-workspace`), fail-closed `replay` reproducibility checks, and side-by-side RSS/CPU `diff`. |

---

## Quickstart

```bash
# Build stripped LTO native binary (~1.7 MiB, links only libc + libgcc_s)
cargo build --release

# 1. Create a starter contract & offline Ed25519 keypair (atomic 0600 secret key)
./target/release/receiptgate init
./target/release/receiptgate keygen

# 2. Wrap any command, agent, or build under contract + native ptrace + namespace isolation
./target/release/receiptgate run \
  --contract receiptgate.toml \
  --sign-key .receiptgate/keys/signing.priv \
  --trace \
  --out run.receipt.json \
  --summary-md run.receipt.md \
  -- ./target/release/receiptgate --version

# 3. Verify offline (fails closed on FAIL verdicts unless --allow-fail is passed)
./target/release/receiptgate verify run.receipt.json \
  --pubkey .receiptgate/keys/signing.pub \
  --contract receiptgate.toml \
  --check-workspace .

# 4. Deterministically replay a signed receipt to verify reproducibility
./target/release/receiptgate replay run.receipt.json \
  --pubkey .receiptgate/keys/signing.pub \
  --contract receiptgate.toml \
  --workspace .

# 5. Compare two receipts side-by-side (e.g., legacy runtime vs. Rust rewrite)
./target/release/receiptgate diff legacy.receipt.json rust.receipt.json
```

---

## Example Contract (`receiptgate.toml`)

```toml
name = "rust-rewrite-release-gate"
version = "0.2"

[requires]
git_clean = true
required_files = ["Cargo.toml", "src/main.rs"]

[sandbox]
isolate = false                 # set true (or pass --isolate) for bwrap namespace enforcement
allow_network = false

[budget]
max_wall_ms = 30000
max_peak_rss_kb = 262144        # 256 MiB ceiling

[ensures]
allow_exit_codes = [0]
allow_write_globs = ["src/**", "tests/**"]
deny_write_globs = ["receiptgate.toml", ".github/**"]
deny_network = true
deny_exec = ["curl", "wget", "nc"]
deny_external_writes = true

[[ensures.artifact_budgets]]
path = "target/release/my_service"
max_bytes = 2097152             # Hard 2 MiB ELF ceiling

[[ensures.elf_checks]]
path = "target/release/my_service"
expected_arch = "x86_64"
require_stripped = true
deny_rwx_segments = true
deny_exec_stack = true
max_load_memsz_bytes = 4194304
allow_needed_libs = ["libc.so.6", "libgcc_s.so.1", "libm.so.6", "ld-linux-x86-64.so.2"]
deny_needed_libs = ["libpython*", "libnode*", "libv8*"]

[[oracle]]
name = "legacy_reference"
cmd = ["python3", "legacy_tool.py", "fixtures/bench.dat"]

[[oracle]]
name = "native_rust"
cmd = ["./target/release/my_service", "fixtures/bench.dat"]
max_peak_rss_kb = 16384         # Prove <= 16 MiB RSS
match_stdout_of = "legacy_reference"
```

### Real Self-Dogfooding Output

```text
================ ReceiptGate: PASS ================
Contract : receiptgate-self-check (sha256:cf3e7d9b7c01)
Receipt  : /tmp/ci.receipt.json (sha256:e9b425824f8857fb)
Rusage   : wall=7ms | cpu=1ms/3ms | peak_rss=5072 KiB (4.95 MiB) | flt=431/0
Diff     : +0 ~0 -0 (0 B impact) | post_tree=77429cc2b265
Syscalls : 5 events | 1 execs | 0 net_calls | 0 ext_writes
Gates    : 11/11 passed
  [PASS] ensures.artifact_budget:target/release/receiptgate — size=1716944 bytes (limit=2097152 bytes)
  [PASS] ensures.elf:target/release/receiptgate — x86_64 DYN static=false stripped=true rwx=false load_memsz=1714928B needed=["libgcc_s.so.1", "libc.so.6"]
  [PASS] oracle.cargo_unit_tests — exit=Some(0) wall=109ms rss=35908KiB
```

Exit codes are CI-native: `0` = `PASS` / verified / reproduced, `2` = gate violation or verification/replay failure, `1` = CLI/IO error.

---

## Security & Threat Model (Honest Boundaries)

* **Use `--isolate` for untrusted code:** `--trace` alone (native `ptrace` or `strace`) is an **audit** layer—it reliably detects violations and fails the gate, while `--isolate` (`bwrap` mount/network/PID/IPC/UTS namespaces + `--clearenv` + automatic masking of `.receiptgate/` and `--sign-key`) **prevents** host modification, network egress, and credential leakage at the Linux kernel boundary.
* **Defense-in-depth:** Combine `--isolate --trace` to get both kernel-enforced isolation AND `execve`/`connect` auditing inside the sandbox.
* **Fail-closed defaults:**
  * `verify` exits `2` on `verdict = "FAIL"` unless `--allow-fail` is explicitly passed.
  * `replay` refuses to execute any receipt without `--pubkey <path>` verification (unless `--unsafe-allow-unsigned` is explicitly passed).
  * `deny_network`, `deny_exec`, and `deny_external_writes` fail closed if neither tracing nor isolation is active.
* **Current platform scope:** Native `ptrace` tracer targets Linux `x86_64` (with automatic `strace` fallback on other Linux architectures); `bwrap` isolation requires Linux unprivileged user namespaces.

## License

[MIT](LICENSE)
