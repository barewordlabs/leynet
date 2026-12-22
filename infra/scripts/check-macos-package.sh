#!/usr/bin/env bash
# Exercise the native fallback with real binaries, even when cross builds exist.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
case "$(uname -m)" in
    arm64) target=aarch64-apple-darwin; other=x86_64-apple-darwin ;;
    x86_64) target=x86_64-apple-darwin; other=aarch64-apple-darwin ;;
    *) echo "Unsupported macOS host" >&2; exit 1 ;;
esac
scratch=$(mktemp -d "${TMPDIR:-/tmp}/leynet-package.XXXXXXXX")
trap 'rm -rf "$scratch"' EXIT
mkdir "$scratch/release"
cp "${CARGO_TARGET_DIR:-$root/target}/release/"{leynetd,leynet-meet} "$scratch/release/"
export CARGO_TARGET_DIR="$scratch" LEYNET_DIST_DIR="$scratch/dist"
if "$root/infra/scripts/package.sh" "$other" > /dev/null 2>"$scratch/rejection"; then
    echo "Accepted a mismatched macOS archive" >&2
    exit 1
fi
grep -q "Cannot package .* for $other" "$scratch/rejection"
test ! -e "$LEYNET_DIST_DIR"
archive=$("$root/infra/scripts/package.sh" "$target")
python3 "$root/infra/scripts/notices.py" "$target" "$archive"
python3 "$root/infra/scripts/check-package.py" "$target" "$archive"
cd "$LEYNET_DIST_DIR"
shasum -a 256 -c "$(basename "$archive").sha256"
tar -xzf "$archive" leynetd leynet-meet dev.leynet.owner.plist
plutil -lint dev.leynet.owner.plist
for bin in leynetd leynet-meet; do
    cmp "$bin" "$scratch/release/$bin"
    lipo "$bin" -verify_arch "$(uname -m)"
done
