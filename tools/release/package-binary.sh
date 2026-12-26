#!/usr/bin/env bash
# Verify and package a release binary with static OpenSSL into a deterministic tarball.
set -euo pipefail
umask 022

if [[ $# -lt 4 || $# -gt 5 ]]; then
    echo 'Usage: bash tools/release/package-binary.sh amd64|arm64 VERSION BINARY_PATH OUTPUT_DIR [OPENSSL_LICENSE_FILE]' >&2
    exit 2
fi

arch=$1
version=$2
binary_path=$3
output_dir=$4
openssl_license=${5:-}

case "$arch" in
    amd64|arm64) ;;
    *) echo "Unsupported architecture: $arch" >&2; exit 2 ;;
esac

case "$version" in
    ''|-*|*/*|*$'\n'*|*' '*) echo "Invalid version: $version" >&2; exit 2 ;;
esac

if [[ ! -f "$binary_path" || ! -x "$binary_path" ]]; then
    echo "Binary is missing or not executable: $binary_path" >&2
    exit 1
fi

repo=$(git -C "$(dirname "$0")/../.." rev-parse --show-toplevel)

# Verify release isolation (no test-signal URL/CA overrides in the binary).
python3 "$repo/tests/check_signal_overrides_absent.py" --binary "$binary_path"

# Confirm OpenSSL was linked statically (no runtime libssl/libcrypto SONAME dependency).
if command -v ldd >/dev/null 2>&1; then
    ldd_out=$(ldd "$binary_path" 2>&1 || true)
    if printf '%s\n' "$ldd_out" | grep -Eq 'lib(ssl|crypto)\.so'; then
        echo "FAIL: release binary still dynamically links OpenSSL:" >&2
        printf '%s\n' "$ldd_out" >&2
        exit 1
    fi
fi

if [[ -n "$openssl_license" ]]; then
    if [[ ! -f "$openssl_license" || ! -r "$openssl_license" ]]; then
        echo "OpenSSL license/notice file is missing or unreadable: $openssl_license" >&2
        exit 1
    fi
fi

mkdir -p "$output_dir"
output_dir=$(realpath "$output_dir")

stage_parent=$(mktemp -d)
trap 'rm -rf "$stage_parent"' EXIT

bundle_name="colliesocket-${version}-linux-${arch}"
stage="$stage_parent/$bundle_name"
mkdir -p "$stage"

install -m 0755 "$binary_path" "$stage/colliesocket"
install -m 0644 "$repo/colliesocket.service" "$stage/colliesocket.service"
install -m 0644 "$repo/colliesocket-vapid.service" "$stage/colliesocket-vapid.service"
install -m 0644 "$repo/LICENSE.txt" "$stage/LICENSE.txt"
install -m 0644 "$repo/crates/colliesocket-push/LICENSE-web-push-native-MIT" "$stage/LICENSE-web-push-native-MIT"
if [[ -n "$openssl_license" ]]; then
    install -m 0644 "$openssl_license" "$stage/LICENSE-OpenSSL-Apache-2.0.txt"
fi

source_epoch=$(git -C "$repo" show -s --format=%ct HEAD)
tarball="$output_dir/${bundle_name}.tar.gz"
tar --sort=name \
    --mtime="@${source_epoch}" \
    --owner=0 --group=0 --numeric-owner \
    -C "$stage_parent" -cf - "$bundle_name" \
    | gzip -n > "$tarball"

(
    cd "$output_dir"
    sha256sum "${bundle_name}.tar.gz" > "${bundle_name}.tar.gz.sha256"
)

echo "Packaged $tarball"
cat "$output_dir/${bundle_name}.tar.gz.sha256"
