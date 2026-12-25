#!/usr/bin/env bash
# Wedge B Demo: Cryptographically verified Python -> Rust rewrite benchmark
# Proves peak RSS & wall-time reduction, byte-exact stdout equivalence, and ELF64 hygiene.
set -euo pipefail

RG="${RECEIPTGATE_BIN:-$(cd "$(dirname "$0")/../.." && pwd)/target/release/receiptgate}"
if [ ! -x "$RG" ]; then
  echo "Building release receiptgate..."
  (cd "$(dirname "$0")/../.." && cargo build --release)
fi

WORK="$(mktemp -d /tmp/rg-rewrite-demo-XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

echo "================================================================"
echo " ReceiptGate Demo B: Verified Python -> Rust Rewrite Benchmark"
echo "================================================================"

# Generate deterministic 100,000-line fixture
python3 - "$WORK/events.tsv" <<'PY'
import sys
with open(sys.argv[1], "w") as f:
    for i in range(100_000):
        f.write(f"svc_{i % 17}\t{(i * 37) % 1000}\n")
PY

# Legacy Python implementation
cat > "$WORK/legacy_agg.py" <<'PY'
import sys
totals = {}
with open(sys.argv[1], "r") as f:
    for line in f:
        k, v = line.rstrip("\n").split("\t")
        totals[k] = totals.get(k, 0) + int(v)
for k in sorted(totals):
    print(f"{k}={totals[k]}")
PY

# Close-to-the-metal Rust rewrite
cat > "$WORK/native_agg.rs" <<'RS'
use std::collections::BTreeMap;
use std::env;
use std::fs::File;
use std::io::{BufRead, BufReader};

fn main() {
    let path = env::args().nth(1).expect("usage: native_agg <file>");
    let file = File::open(path).expect("open");
    let mut totals: BTreeMap<String, u64> = BTreeMap::new();
    for line in BufReader::new(file).lines() {
        let l = line.expect("read");
        if let Some((k, v)) = l.split_once('\t') {
            let n: u64 = v.parse().expect("int");
            *totals.entry(k.to_string()).or_insert(0) += n;
        }
    }
    for (k, v) in totals {
        println!("{}={}", k, v);
    }
}
RS

rustc -C opt-level=3 -C strip=symbols "$WORK/native_agg.rs" -o "$WORK/native_agg"

"$RG" keygen --out-dir "$WORK/keys" --name bench --force >/dev/null

# 1. Measure legacy Python
cat > "$WORK/legacy.toml" <<'EOF'
name = "legacy-python-agg"
[budget]
max_wall_ms = 10000
max_peak_rss_kb = 131072
[ensures]
allow_exit_codes = [0]
EOF

"$RG" run --workspace "$WORK" --contract "$WORK/legacy.toml" \
  --sign-key "$WORK/keys/bench.priv" --out "$WORK/legacy.receipt.json" --quiet \
  -- python3 legacy_agg.py events.tsv

# 2. Measure native Rust rewrite + differential equivalence + ELF64 hygiene
cat > "$WORK/native.toml" <<'EOF'
name = "native-rust-agg"
[budget]
max_wall_ms = 2000
max_peak_rss_kb = 16384  # Hard 16 MiB peak RSS ceiling

[ensures]
allow_exit_codes = [0]

[[ensures.artifact_budgets]]
path = "native_agg"
max_bytes = 1048576

[[ensures.elf_checks]]
path = "native_agg"
expected_arch = "x86_64"
require_stripped = true
deny_rwx_segments = true
deny_exec_stack = true
deny_needed_libs = ["libpython*", "libnode*", "libv8*"]

[[oracle]]
name = "legacy_reference"
cmd = ["python3", "legacy_agg.py", "events.tsv"]

[[oracle]]
name = "native_rewrite"
cmd = ["./native_agg", "events.tsv"]
max_peak_rss_kb = 16384
match_stdout_of = "legacy_reference"
EOF

"$RG" run --workspace "$WORK" --contract "$WORK/native.toml" \
  --sign-key "$WORK/keys/bench.priv" --out "$WORK/native.receipt.json" --quiet \
  -- ./native_agg events.tsv

echo ""
"$RG" diff "$WORK/legacy.receipt.json" "$WORK/native.receipt.json"

echo ""
echo "Verifying signed native receipt offline + replaying..."
"$RG" verify "$WORK/native.receipt.json" --pubkey "$WORK/keys/bench.pub" --contract "$WORK/native.toml" --check-workspace "$WORK"
"$RG" replay "$WORK/native.receipt.json" --pubkey "$WORK/keys/bench.pub" --contract "$WORK/native.toml" --workspace "$WORK"
