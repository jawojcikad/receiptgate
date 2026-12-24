# ReceiptGate

**Stop trusting self-reported agent logs. Ship cryptographically signed, kernel-measured proof.**

`receiptgate` is a single ~1.5 MiB native Rust binary that enforces **execution contracts** (`requires` / `budget` / `ensures` / `oracle`) at the Linux OS and filesystem boundary—turning opaque AI agent runs, CI builds, and close-to-the-metal rewrites into **portable, offline-verifiable Execution Receipts**.

---

## Why This Exists

1. **The Bottleneck Inverted:** Generating code is nearly free; **verifying boundaries, resource budgets, and outcomes** is now the scarce constraint. Engineers cannot line-by-line review autonomous output at machine speed—they need deterministic release gates.
2. **Logs Are Not Proof:** Most agent "observability" platforms sit in browsers, run on bloated interpreted stacks, and trust whatever JSON the agent prints about itself. An agent can claim *"I didn't touch CI or call the network"* while doing both.
3. **Abstraction Reversal Under Compute & Memory Scarcity:** As DRAM/HBM and compute tighten, teams are rewriting bloated browser/interpreted runtimes closer to the metal (Rust, verified systems languages like Rattle). You need hard, kernel-enforced ceilings on **peak RSS**, **CPU time**, and **final ELF binary bytes**—plus **differential proof** that the native rewrite produces byte-for-byte identical output to the legacy implementation.

Inspired by formal precondition/postcondition contracts (`requires` / `ensures`) and forward-build syscall tracing, `receiptgate` brings contract enforcement down to the process, filesystem, and syscall boundary—with **zero runtime dependencies** and **< 5 MiB peak RSS**.

---

## What It Enforces & Proves

| Layer | Mechanism | What It Catches |
| :--- | :--- | :--- |
| **`[requires]`** | Fail-closed pre-flight checks (`git_clean`, `required_files`, `pinned_hashes`) | Tampered policies, dirty trees, missing fixtures—aborts **before** executing side effects. |
| **`[budget]`** | Direct Linux `wait4(2)` / `rusage` across the child process group + `SIGKILL` timeout | Runaway memory (`max_peak_rss_kb`), CPU spikes (`max_user_ms`/`max_sys_ms`), hangs (`max_wall_ms`). |
| **`[ensures]`** | Pre/post workspace Merkle roots + glob rules + **artifact byte budgets** | Unauthorized edits to protected paths (`deny_write_globs`), out-of-scope writes (`allow_write_globs`), bloated ELF binaries (`artifact_budgets`). |
| **Kernel Boundary (`--trace`)** | Linux `strace` syscall audit (`execve`, `openat`, `connect`) — **fails closed** if omitted | Silent network egress (`deny_network`), forbidden binaries (`deny_exec = ["curl", "wget"]`), writes outside workspace (`deny_external_writes`). |
| **`[[oracle]]` (incl. Differential)** | External deterministic verifiers run outside agent authority + `match_stdout_of` | Broken builds/tests, or **behavioral divergence** between a legacy reference and a native rewrite. |
| **Tamper-Evident Receipt** | 7-link SHA-256 hash chain + offline **Ed25519** signature + `--check-workspace` | Post-hoc receipt edits, forged `PASS` verdicts, or workspace/artifact drift after sign-off. |

---

## Quickstart

```bash
# Build stripped LTO native binary (~1.5 MiB, zero runtime deps)
cargo build --release

# 1. Create a starter contract & offline Ed25519 keypair
./target/release/receiptgate init
./target/release/receiptgate keygen

# 2. Wrap ANY command, coding agent, or build step under contract + kernel trace
./target/release/receiptgate run \
  --contract receiptgate.toml \
  --sign-key .receiptgate/keys/signing.priv \
  --trace \
  --out run.receipt.json \
  --summary-md run.receipt.md \
  -- cargo test

# 3. Verify offline (hash chain, verdict integrity, Ed25519 sig, live workspace & artifact SHA-256)
./target/release/receiptgate verify run.receipt.json \
  --pubkey .receiptgate/keys/signing.pub \
  --check-workspace .

# 4. Prove a close-to-the-metal rewrite beats legacy on RSS/CPU while matching output
./target/release/receiptgate diff legacy.receipt.json rust.receipt.json
```

### Example Contract (`receiptgate.toml`)

```toml
name = "rust-rewrite-release-gate"
version = "0.1"

[requires]
git_clean = true
required_files = ["Cargo.toml", "src/main.rs"]

[budget]
max_wall_ms = 30000
max_peak_rss_kb = 262144   # 256 MiB ceiling

[ensures]
allow_exit_codes = [0]
allow_write_globs = ["src/**", "tests/**"]
deny_write_globs = ["receiptgate.toml", ".github/**"]
deny_network = true
deny_exec = ["curl", "wget", "nc"]
deny_external_writes = true

[[ensures.artifact_budgets]]
path = "target/release/my_service"
max_bytes = 2097152        # Hard 2 MiB ELF binary ceiling

[[oracle]]
name = "legacy_reference"
cmd = ["python3", "legacy_tool.py", "fixtures/bench.dat"]

[[oracle]]
name = "native_rust"
cmd = ["./target/release/my_service", "fixtures/bench.dat"]
max_peak_rss_kb = 16384    # Prove <= 16 MiB RSS
match_stdout_of = "legacy_reference"
```

### Example Output

```text
================ ReceiptGate: PASS ================
Contract : receiptgate-self-check (sha256:5669029ccffa)
Receipt  : self.receipt.json (sha256:9ec32a75d331b389)
Rusage   : wall=11ms | cpu=2ms/4ms | peak_rss=4908 KiB (4.79 MiB) | flt=430/0
Diff     : +0 ~0 -0 (0 B delta) | post_tree=c3926e0a01c2
Syscalls : 5 events | 1 execs | 0 net_connects | 0 ext_writes
Gates    : 10/10 passed
```

Exit codes are CI-native: `0` = `PASS` / verified, `2` = gate violation or verification failure, `1` = CLI/IO error.

---

## Roadmap

- Native Linux `ptrace` / `seccomp-unotify` backend (zero external `strace` dependency)
- Optional `bwrap` / user-namespace air-gapped execution mode
- Native ELF inspection oracles (dynamic-link allowlists, stripped-binary verification)
- Cross-host `receiptgate replay` for deterministic reproducibility attestation

## License

MIT
