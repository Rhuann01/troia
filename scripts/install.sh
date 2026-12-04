#!/usr/bin/env bash
set -euo pipefail

REPO="Rhuann01/troia"
BASE_URL="https://github.com/${REPO}/releases/latest/download"
RAW_URL="https://raw.githubusercontent.com/${REPO}/main"

BIN_DIR="${HOME}/.local/bin"
APP_DIR="${HOME}/.local/share/applications"
ICON_DIR="${HOME}/.local/share/icons/hicolor/128x128/apps"

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "Error: Troia installer currently supports Linux only." >&2
  exit 1
fi

ARCH="$(uname -m)"
if [[ "${ARCH}" != "x86_64" ]]; then
  echo "Error: prebuilt binaries are only published for x86_64 (found: ${ARCH})." >&2
  echo "You can build from source with: cargo build --release -p troia-mcp && npm run tauri build -- --no-bundle" >&2
  exit 1
fi

for cmd in curl sha256sum install; do
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    echo "Error: required command '${cmd}' not found." >&2
    exit 1
  fi
done

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

echo "Downloading latest Troia release for Linux x86_64..."
curl -sSfL "${BASE_URL}/troia-desktop-linux-x86_64" -o "${TMP_DIR}/troia-desktop-linux-x86_64"
curl -sSfL "${BASE_URL}/troia-mcp-linux-x86_64" -o "${TMP_DIR}/troia-mcp-linux-x86_64"
curl -sSfL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

echo "Verifying SHA-256 checksums..."
(
  cd "${TMP_DIR}"
  # SHA256SUMS.txt may list paths with a release-artifacts/ prefix
  sed -i 's|release-artifacts/||g' SHA256SUMS.txt
  sha256sum -c SHA256SUMS.txt
)

mkdir -p "${BIN_DIR}" "${APP_DIR}" "${ICON_DIR}"
install -m 755 "${TMP_DIR}/troia-desktop-linux-x86_64" "${BIN_DIR}/troia"
install -m 755 "${TMP_DIR}/troia-mcp-linux-x86_64" "${BIN_DIR}/troia-mcp"

if curl -sSfL "${RAW_URL}/src-tauri/icons/128x128.png" -o "${TMP_DIR}/troia.png"; then
  install -m 644 "${TMP_DIR}/troia.png" "${ICON_DIR}/troia.png"
fi

if [[ ! -f "${APP_DIR}/troia.desktop" ]]; then
  cat > "${APP_DIR}/troia.desktop" <<EOF
[Desktop Entry]
Name=Troia
Comment=Local-first Application Security Studio
Exec=${BIN_DIR}/troia
Icon=troia
Terminal=false
Type=Application
Categories=Development;Security;
EOF
fi

echo ""
echo "Troia installed/updated successfully:"
echo "  - Desktop app: ${BIN_DIR}/troia"
echo "  - MCP server:  ${BIN_DIR}/troia-mcp"

case ":${PATH}:" in
  *":${BIN_DIR}:"*) ;;
  *)
    echo ""
    echo "Note: ${BIN_DIR} is not in your PATH. Add it to ~/.bashrc or ~/.zshrc:"
    echo "  export PATH=\"\${HOME}/.local/bin:\${PATH}\""
    ;;
esac
