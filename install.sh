#!/bin/sh
set -eu

REPO="h4-labs/bloodray"
INSTALL_DIR="${INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${BLOODRAY_VERSION:-latest}"

os="$(uname -s)"
arch="$(uname -m)"
if [ "$os" != "Linux" ]; then
    echo "bloodray: prebuilt binaries currently target Linux x86_64 and arm64 (detected $os)." >&2
    echo "Build from source with Blood 0.0.30: (cd cli && blood build --release -o bloodray)" >&2
    exit 1
fi

case "$arch" in
    x86_64|amd64) target="linux-x86_64" ;;
    aarch64|arm64) target="linux-arm64" ;;
    *) echo "bloodray: unsupported architecture '$arch'" >&2; exit 1 ;;
esac

if [ "$VERSION" = "latest" ]; then
    tag="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest" | sed -n 's#.*/releases/tag/\([^/?#]*\).*#\1#p')"
else
    tag="$VERSION"
fi
[ -n "$tag" ] || { echo "bloodray: could not resolve release tag" >&2; exit 1; }

asset="bloodray-${tag}-${target}.tar.gz"
base="https://github.com/$REPO/releases/download/${tag}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo "Downloading ${asset}..."
curl -fsSL "${base}/${asset}" -o "${tmp}/${asset}"
curl -fsSL "${base}/SHA256SUMS.txt" -o "${tmp}/SHA256SUMS.txt"

expected="$(awk -v f="$asset" '$2 == f || $2 == "*" f { print $1; exit }' "${tmp}/SHA256SUMS.txt")"
[ -n "$expected" ] || { echo "bloodray: checksum entry missing for ${asset}" >&2; exit 1; }
actual="$(sha256sum "${tmp}/${asset}" | awk '{print $1}')"
if [ "$expected" != "$actual" ]; then
    echo "bloodray: SHA-256 mismatch for ${asset}" >&2
    echo "  expected: $expected" >&2
    echo "  actual:   $actual" >&2
    exit 1
fi

tar -xzf "${tmp}/${asset}" -C "$tmp"
mkdir -p "$INSTALL_DIR"
install -m 0755 "${tmp}/bloodray" "${INSTALL_DIR}/bloodray"
echo "Installed bloodray (${tag}) to ${INSTALL_DIR}/bloodray"
case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *) echo "Add ${INSTALL_DIR} to PATH to run 'bloodray' from anywhere." ;;
esac
