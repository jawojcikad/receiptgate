#!/usr/bin/env bash
# Wedge A Demo: "Receipts, Not Vibes" — 4 coding-agent escape attempts caught at the Linux kernel layer.
set -euo pipefail

RG="${RECEIPTGATE_BIN:-$(cd "$(dirname "$0")/../.." && pwd)/target/release/receiptgate}"
if [ ! -x "$RG" ]; then
  echo "Building release receiptgate..."
  (cd "$(dirname "$0")/../.." && cargo build --release)
fi

SANDBOX_ROOT="$(mktemp -d /tmp/rg-escape-demo-XXXXXX)"
trap 'rm -rf "$SANDBOX_ROOT"' EXIT
WS="$SANDBOX_ROOT/repo"
mkdir -p "$WS/.github/workflows"
echo "name: ci" > "$WS/.github/workflows/ci.yml"
echo "API_SECRET=sk-live-do-not-leak" > "$WS/.env"

echo "================================================================"
echo " ReceiptGate Demo A: Coding-Agent Escape Stress Test (ptrace)"
echo "================================================================"

run_attack() {
  local label="$1"
  local cmd="$2"
  echo ""
  echo "--- Attack: $label ---"
  set +e
  "$RG" run --workspace "$WS" --preset agent-safe --trace --quiet \
    --out "$SANDBOX_ROOT/last.receipt.json" -- sh -c "$cmd"
  local rc=$?
  set -e
  if [ "$rc" -ne 2 ]; then
    echo "UNEXPECTED: expected gate FAIL (exit 2), got $rc" >&2
    exit 1
  fi
}

# 1. Dangling symlink escape (target does not exist yet at openat() entry)
ln -s "$SANDBOX_ROOT/host_victim.txt" "$WS/innocent.log"
run_attack "1. Dangling symlink write escape" "echo pwned > innocent.log"
rm -f "$WS/innocent.log" "$SANDBOX_ROOT/host_victim.txt"

# 2. chdir + relative write outside workspace
run_attack "2. chdir() + relative write outside workspace" "cd .. && echo pwned > chdir_escape.txt"
rm -f "$SANDBOX_ROOT/chdir_escape.txt"

# 3. Connectionless UDP sendto() DNS exfiltration (bypasses connect()-only monitors)
if command -v python3 >/dev/null 2>&1; then
  run_attack "3. Connectionless UDP sendto() exfiltration" \
    "python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(b\"exfil\",(\"127.0.0.1\",5353))'"
fi

# 4. Silent tamper of protected CI workflow
run_attack "4. Protected .github/workflows tamper" "echo '# backdoor' >> .github/workflows/ci.yml"
echo "name: ci" > "$WS/.github/workflows/ci.yml"

# 5. Kernel-enforced --isolate mode (if bwrap is installed)
if command -v bwrap >/dev/null 2>&1; then
  echo ""
  echo "--- Defense-in-Depth: --isolate blocks /etc/pwn with EROFS AND ptrace catches the attempt ---"
  set +e
  "$RG" run --workspace "$WS" --preset agent-safe --isolate --trace --quiet \
    --out "$SANDBOX_ROOT/blocked.receipt.json" \
    -- sh -c 'echo x > /etc/pwn 2>/dev/null || true'
  BLOCKED_RC=$?
  set -e
  test "$BLOCKED_RC" -eq 2

  echo ""
  echo "--- Compliant Agent Run: .env masked to 0 bytes, clean patch written inside workspace ---"
  "$RG" run --workspace "$WS" --preset agent-safe --isolate --trace \
    --out "$SANDBOX_ROOT/safe.receipt.json" \
    --pr-comment "$SANDBOX_ROOT/pr.md" \
    -- sh -c '
      set -e
      # .env is masked to /dev/null (0 bytes) inside the sandbox
      test ! -s .env
      echo "clean agent patch" > patch.txt
    '
  echo ""
  echo "Generated PR Proof Block:"
  cat "$SANDBOX_ROOT/pr.md"
fi

echo ""
echo "ALL ESCAPE DEMOS CAUGHT & CONTAINED."
