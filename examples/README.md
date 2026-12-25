# ReceiptGate Reproducible Demos

Both demos are self-contained, zero-setup scripts that run in seconds against the local `receiptgate` binary.

## 1. Agent Escape Stress Test (`agent-escape-demo`)

Demonstrates 4 real coding-agent escape attempts caught at the Linux kernel syscall & filesystem boundary (native `ptrace` + Merkle diff), followed by kernel-enforced `--isolate` containment masking `.env` and blocking host writes/network:

```bash
bash examples/agent-escape-demo/run.sh
```

## 2. Verified Python -> Rust Rewrite Benchmark (`rewrite-benchmark-demo`)

Aggregates 100,000 TSV records in Python vs. a stripped native Rust binary, producing signed receipts with:
- Side-by-side `receiptgate diff` showing exact `wait4/rusage` wall-time and peak RSS drop
- Differential oracle (`match_stdout_of`) proving byte-for-byte identical output
- Zero-dep ELF64 inspection (`stripped`, W^X safe, non-exec stack, no dynamic interpreter libs)
- Offline Ed25519 verification + deterministic `replay`

```bash
bash examples/rewrite-benchmark-demo/run.sh
```
