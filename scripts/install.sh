#!/usr/bin/env sh
# Hippo CLI installer for macOS ARM64 & Linux x86_64
# Usage: curl -fsSL https://raw.githubusercontent.com/MegacoderKim/hippo/main/scripts/install.sh | sh
set -eu

REPO="MegacoderKim/hippo"
INSTALL_DIR="${HIPPO_INSTALL_DIR:-$HOME/.local/bin}"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}:${ARCH}" in
  Darwin:arm64|Darwin:aarch64)
    TARGET="aarch64-apple-darwin"
    ;;
  Linux:x86_64|Linux:amd64)
    TARGET="x86_64-unknown-linux-gnu"
    ;;
  *)
    echo "Unsupported platform ${OS}/${ARCH}. Install from source with: cargo install --git https://github.com/${REPO} hippo-cli" >&2
    exit 1
    ;;
esac

if [ -n "${HIPPO_VERSION:-}" ]; then
  VERSION="${HIPPO_VERSION}"
else
  VERSION="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases" \
    | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' \
    | head -n 1)"
fi

if [ -z "${VERSION}" ]; then
  echo "Failed to determine latest Hippo release version." >&2
  exit 1
fi

ARCHIVE="hippo-${VERSION}-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "Downloading Hippo ${VERSION} (${TARGET})..."
curl -fsSL -o "${TMP_DIR}/${ARCHIVE}" "${BASE_URL}/${ARCHIVE}"
curl -fsSL -o "${TMP_DIR}/SHA256SUMS.txt" "${BASE_URL}/SHA256SUMS.txt"

EXPECTED_SHA="$(grep " ${ARCHIVE}$" "${TMP_DIR}/SHA256SUMS.txt" | awk '{print $1}')"
if [ -z "${EXPECTED_SHA}" ]; then
  echo "Warning: checksum entry for ${ARCHIVE} not found in SHA256SUMS.txt" >&2
else
  if command -v shasum >/dev/null 2>&1; then
    ACTUAL_SHA="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
  elif command -v sha256sum >/dev/null 2>&1; then
    ACTUAL_SHA="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
  else
    echo "Neither shasum nor sha256sum found; cannot verify download integrity." >&2
    exit 1
  fi
  if [ "${EXPECTED_SHA}" != "${ACTUAL_SHA}" ]; then
    echo "Checksum mismatch for ${ARCHIVE}! Expected ${EXPECTED_SHA}, got ${ACTUAL_SHA}" >&2
    exit 1
  fi
  echo "SHA-256 verified (${ACTUAL_SHA})."
fi

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}"
mkdir -p "${INSTALL_DIR}"
install -m 0755 "${TMP_DIR}/hippo-${VERSION}-${TARGET}/hippo" "${INSTALL_DIR}/hippo"

echo ""
echo "Installed hippo ${VERSION} to ${INSTALL_DIR}/hippo"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo "Add ${INSTALL_DIR} to your PATH:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
echo "Verify your host hypervisor & CoW filesystem with: hippo doctor"
