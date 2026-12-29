#!/usr/bin/env bash
# Enforce LeyNet crate boundaries, sans-I/O purity, feature matrix compilation,
# formatting, clippy, rustdoc, tests, and Cloudflare switch parity.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"

echo "==> 1. Formatting"
cargo fmt --check

# Rust's harness cannot mark a test ignored at runtime. Select installed
# interpreters here and let each requested live test fail on launch errors.
shell_tests=()
missing_shells=()
for program in fish pwsh zsh; do
    if command -v "$program" >/dev/null 2>&1; then
        shell_tests+=("$program")
    else
        missing_shells+=("$program")
        echo "NOT RUN: $program is unavailable for live completion checks" >&2
    fi
done
if (( ${#missing_shells[@]} )) && [[ ${LEYNET_REQUIRE_SHELLS:-0} == 1 ]]; then
    exit 1
fi

echo "==> 2. Crate license parity"
for crate_dir in crates/*/; do
    if ! cmp -s LICENSE "${crate_dir}LICENSE"; then
        echo "FAIL: ${crate_dir}LICENSE is missing or differs from root LICENSE" >&2
        exit 1
    fi
done

echo "==> 3. leynet-core sans-I/O purity (cargo tree)"
core_tree=$(cargo tree --locked -p leynet-core --all-features --prefix none)
forbidden_core='^(tokio|futures-util|rustls|tokio-rustls|aws-lc|ring|openssl|tungstenite|tokio-tungstenite|tun|if-addrs|tokio-postgres|clap|reqwest|objc2|esp-idf-svc) '
if printf '%s\n' "$core_tree" | grep -E "$forbidden_core"; then
    echo "FAIL: forbidden I/O or OS crate leaked into leynet-core" >&2
    exit 1
fi

echo "==> 4. leynet-daemon and leynet-ffi must never pull tun"
daemon_tree=$(cargo tree --locked -p leynet-daemon --prefix none)
if printf '%s\n' "$daemon_tree" | grep -E '^(raft|hydra-raft|tokio-postgres|tokio-postgres-rustls) '; then
    echo "FAIL: HA dependency in standalone build" >&2
    exit 1
fi
daemon_tree=$(cargo tree --locked -p leynet-daemon --all-features --prefix none)
if printf '%s\n' "$daemon_tree" | grep -E '^tun '; then
    echo "FAIL: tun crate leaked into leynet-daemon" >&2
    exit 1
fi
# The Prost-only Raft graph must not bring back the legacy parser or fxhash.
all_platforms=$(cargo tree --locked -p leynet-daemon --all-features --target all --prefix none)
if grep -Eq '^(protobuf|fxhash) ' <<< "$all_platforms"; then
    echo "FAIL: legacy Raft dependency in the daemon graph" >&2
    exit 1
fi
ffi_tree=$(cargo tree --locked -p leynet-ffi --all-features --prefix none)
if printf '%s\n' "$ffi_tree" | grep -E '^tun '; then
    echo "FAIL: tun crate leaked into leynet-ffi" >&2
    exit 1
fi
wasm_tree=$(cargo tree --locked -p leynet-wasm --all-features --prefix none)
if printf '%s\n' "$wasm_tree" | grep -E '^(leynet-host|tokio|futures-util|rustls|tun|tokio-postgres|clap) '; then
    echo "FAIL: forbidden runtime or host crate leaked into leynet-wasm" >&2
    exit 1
fi

echo "==> 5. Feature combination matrix"
for f in "" "simulation" "channel" "psk-rpc" "serde" "channel,serde" "channel,psk-rpc,serde"; do
    if [[ -n "$f" ]]; then
        cargo check --locked -p leynet-core --no-default-features --features "$f"
    else
        cargo check --locked -p leynet-core --no-default-features
    fi
done
for f in "" "tun" "psk-gateway" "resident" "tun,psk-gateway" "psk-gateway,resident"; do
    if [[ -n "$f" ]]; then
        cargo check --locked -p leynet-host --no-default-features --features "$f"
    else
        cargo check --locked -p leynet-host --no-default-features
    fi
done
cargo check --locked -p leynet-daemon --all-targets
cargo check --locked -p leynet-daemon --all-targets --features postgres
cargo check --locked -p leynet-daemon --all-targets --features raft
cargo check --locked --workspace --all-features --all-targets

echo "==> 6. Clippy (-D warnings)"
cargo clippy --locked --workspace --all-features --all-targets -- -D warnings

echo "==> 7. Rustdoc (-D warnings)"
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --workspace --all-features

echo "==> 8. Rust unit, integration, differential, FFI, and doc tests"
cargo test --workspace --all-features --locked --lib --bins --tests
if (( ${#shell_tests[@]} )); then
    python3 -B infra/scripts/required_tests.py shells "${shell_tests[@]}"
fi
cargo test --workspace --all-features --locked --doc

echo "==> 9. PostgreSQL daemon integration tests"
./infra/scripts/test-postgres.sh

echo "==> 10. Synthetic monitoring probe syntax"
python3 -B -m py_compile infra/monitoring/probe.py

echo "==> 11. Cloudflare Worker switch tests"
(cd infra/cloudflare && node --test test/switch.test.mjs)

if command -v promtool >/dev/null 2>&1; then
    echo "==> 12. Prometheus alert rules"
    promtool test rules infra/monitoring/alerts.test.yml
fi

if (( ${#missing_shells[@]} )); then
    echo "Local checks passed. NOT RUN: ${missing_shells[*]} completion tests."
else
    echo "OK: all LeyNet boundary, purity, and verification gates passed."
fi
