#!/usr/bin/env bash
# Package a release build of leynetd + leynet-meet with operational assets and SHA-256 digest.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
target=${1:?Expected a target triple}
target_dir=${CARGO_TARGET_DIR:-"$root/target"}
case "$target" in
    aarch64-unknown-linux-musl|x86_64-unknown-linux-musl|aarch64-unknown-linux-gnu|x86_64-unknown-linux-gnu)
        binaries="$target_dir/$target/release"
        unit_dir="$root/infra/systemd"
        unit=leynet@.service ;;
    aarch64-apple-darwin|x86_64-apple-darwin)
        if [[ -x "$target_dir/$target/release/leynetd" ]]; then
            binaries="$target_dir/$target/release"
        else
            binaries="$target_dir/release"
        fi
        arch=${target%%-*}
        if [[ "$arch" == aarch64 ]]; then arch=arm64; fi
        for bin in leynetd leynet-meet; do
            if ! lipo "$binaries/$bin" -verify_arch "$arch"; then
                echo "Cannot package $bin for $target. Build both binaries with --target $target." >&2
                exit 1
            fi
        done
        unit_dir="$root/infra/launchd"
        unit=dev.leynet.owner.plist ;;
    *)
        echo "Unsupported package target: $target" >&2
        exit 2 ;;
esac
test -x "$binaries/leynetd"
test -x "$binaries/leynet-meet"
out="${LEYNET_DIST_DIR:-$root/dist}"
mkdir -p "$out"
stage=$(mktemp -d "$out/leynet-stage.XXXXXXXX")
trap 'rm -f "$stage/archive" "$stage/THIRD_PARTY_NOTICES.txt"; rmdir "$stage"' EXIT
archive="$stage/archive"
python3 "$root/infra/scripts/notices.py" "$target" > "$stage/THIRD_PARTY_NOTICES.txt"
set --
if [[ $(uname -s) == Darwin ]]; then
    set -- --no-xattrs --no-mac-metadata
fi
COPYFILE_DISABLE=1 tar "$@" -czf "$archive" \
    -C "$binaries" leynetd leynet-meet \
    -C "$unit_dir" "$unit" \
    -C "$unit_dir" owner.json \
    -C "$root/infra/systemd" relay.json \
    -C "$root/infra/postgres" schema.sql access.sql migrate-001.sql \
    -C "$root/infra/monitoring" alerts.yml alerts.test.yml probe.py \
    -C "$root/infra" README.md \
    -C "$stage" THIRD_PARTY_NOTICES.txt \
    -C "$root" LICENSE
output="$out/leynet-$target.${stage##*.}.tar.gz"
mv -n "$archive" "$output"
test ! -e "$archive"
if command -v sha256sum >/dev/null 2>&1; then
    (cd "$out" && sha256sum "$(basename "$output")") > "${output}.sha256"
else
    (cd "$out" && shasum -a 256 "$(basename "$output")") > "${output}.sha256"
fi
printf '%s\n' "$output"
