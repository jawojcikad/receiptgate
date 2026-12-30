#!/bin/sh
# ReceiptGate 1-line verified installer (Linux x86_64)
# Usage: curl -fsSL https://raw.githubusercontent.com/jawojcikad/receiptgate/main/install.sh | sh
set -eu

REPO="jawojcikad/receiptgate"
VERSION="${RECEIPTGATE_VERSION:-latest}"
INSTALL_DIR="${RECEIPTGATE_INSTALL_DIR:-$HOME/.local/bin}"

OS="$(uname -s)"
ARCH="$(uname -m)"
if [ "$OS" != "Linux" ] || [ "$ARCH" != "x86_64" ]; then
    echo "error: prebuilt binaries currently support Linux x86_64 (detected ${OS}/${ARCH})." >&2
    echo "Build from source with: cargo install --git https://github.com/${REPO}" >&2
    exit 1
fi

if [ "$VERSION" = "latest" ]; then
    BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
    case "$VERSION" in
        v[0-9]*.[0-9]*.[0-9]*)
            if ! printf '%s' "$VERSION" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$'; then
                echo "error: invalid RECEIPTGATE_VERSION '${VERSION}' (expected 'latest' or semver tag like 'v0.2.4')." >&2
                exit 1
            fi
            ;;
        *)
            echo "error: invalid RECEIPTGATE_VERSION '${VERSION}' (expected 'latest' or semver tag like 'v0.2.4')." >&2
            exit 1
            ;;
    esac
    BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

echo "Downloading receiptgate (${VERSION}) for linux-x86_64..."
curl -fsSL "${BASE_URL}/receiptgate-linux-x86_64" -o "${TMP_DIR}/receiptgate-linux-x86_64"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

echo "Verifying SHA-256 checksum..."
(
    cd "$TMP_DIR"
    SUM_LINE="$(awk '$2 == "receiptgate-linux-x86_64" || $2 == "*receiptgate-linux-x86_64"' SHA256SUMS.txt)"
    SUM_COUNT="$(printf '%s\n' "$SUM_LINE" | awk 'NF {c++} END {print c+0}')"
    if [ "$SUM_COUNT" -ne 1 ]; then
        echo "error: expected exactly 1 checksum line for receiptgate-linux-x86_64, found ${SUM_COUNT}" >&2
        exit 1
    fi
    printf '%s\n' "$SUM_LINE" | sha256sum -c -
)

mkdir -p "$INSTALL_DIR"
install -m 0755 "${TMP_DIR}/receiptgate-linux-x86_64" "${INSTALL_DIR}/receiptgate"

echo ""
echo "Installed: ${INSTALL_DIR}/receiptgate"
"${INSTALL_DIR}/receiptgate" --version
case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *) echo "Add to PATH: export PATH=\"${INSTALL_DIR}:\$PATH\"" ;;
esac
