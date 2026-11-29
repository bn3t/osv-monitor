#!/usr/bin/env bash
# Idempotent installer for OSV-Scanner static binary on Linux.
# Usage: ./install-osv-scanner.sh [--update]
set -euo pipefail

OSV_VERSION="${OSV_VERSION:-v2.7.1}"
INSTALL_DIR="${INSTALL_DIR:-/opt/osv-monitor/bin}"
BINARY="${INSTALL_DIR}/osv-scanner"

# Detect architecture
ARCH="$(dpkg --print-architecture 2>/dev/null || uname -m)"
case "${ARCH}" in
    amd64|x86_64) ARCH="amd64" ;;
    arm64|aarch64) ARCH="arm64" ;;
    *)
        echo "ERROR: unsupported architecture: ${ARCH}" >&2
        exit 1
        ;;
esac

BASE="https://github.com/google/osv-scanner/releases/download/${OSV_VERSION}"
ASSET="osv-scanner_linux_${ARCH}"
CHECKSUM_FILE="osv-scanner_SHA256SUMS"

if [[ "${1:-}" != "--update" ]] && [[ -x "${BINARY}" ]]; then
    INSTALLED="$("${BINARY}" --version 2>&1 | head -1)"
    echo "OSV-Scanner already installed: ${INSTALLED}"
    echo "Run with --update to reinstall/upgrade."
    exit 0
fi

echo "Installing OSV-Scanner ${OSV_VERSION} (${ARCH})..."

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "  Downloading binary..."
curl -fsSL -o "${TMP_DIR}/osv-scanner" "${BASE}/${ASSET}"

echo "  Downloading checksums..."
curl -fsSL -o "${TMP_DIR}/checksums.txt" "${BASE}/${CHECKSUM_FILE}"

echo "  Verifying sha256..."
EXPECTED="$(grep " ${ASSET}$" "${TMP_DIR}/checksums.txt" | awk '{print $1}')"
if [[ -z "${EXPECTED}" ]]; then
    echo "ERROR: no checksum entry found for ${ASSET}" >&2
    exit 1
fi
ACTUAL="$(sha256sum "${TMP_DIR}/osv-scanner" | awk '{print $1}')"
if [[ "${ACTUAL}" != "${EXPECTED}" ]]; then
    echo "ERROR: checksum mismatch!" >&2
    echo "  expected: ${EXPECTED}" >&2
    echo "  actual:   ${ACTUAL}" >&2
    exit 1
fi
echo "  Checksum OK: ${ACTUAL}"

mkdir -p "${INSTALL_DIR}"
install -m 0755 "${TMP_DIR}/osv-scanner" "${BINARY}"

echo "Installed to ${BINARY}"
"${BINARY}" --version
