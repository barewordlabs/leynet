# AGENTS.md

LeyNet is a standalone, platform-neutral peer-to-peer mesh and transport stack.

## Specs

- `specs/leynet-v1.md` — wire formats, cryptography, addressing, rendezvous, and daemon behavior.
- `specs/architecture-and-boundaries.md` — crate boundaries, feature isolation, and platform seams.

## Boundaries

- `leynet-core` is strictly sans-I/O: never add async runtimes, TLS, TUN, database, or OS-specific crates.
- Closed dependency graph: `leynet-daemon` and `leynet-ffi` -> `leynet-host` -> `leynet-core`. Neither `leynet-daemon` nor `leynet-ffi` may pull `tun`.
- Keep `leynet-host::meeting::Switch` and `infra/cloudflare/src/switch.mjs` wire-identical (`differential_switch`).

## Rules

- Fail closed: validate keys, frames, and bounds before allocating memory.
- Avoid `unwrap`, `expect`, and panic control flow in library code outside tests.
- Wrap secrets in `Zeroizing` and never log keys, tokens, join codes, or private payloads.
- Run `./infra/scripts/check-boundaries.sh` before finishing changes.
