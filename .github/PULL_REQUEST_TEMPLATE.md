## Summary

<!-- Briefly describe what this change does and why. -->

## Specification & Boundary Impact

- [ ] No wire or boundary changes, **or** updated `specs/leynet-v1.md` / `specs/architecture-and-boundaries.md` in this PR
- [ ] `leynet-core` remains sans-I/O (zero async, TLS, TUN, DB, or OS FFI deps)
- [ ] Any `LNR1` switch changes preserve Rust <-> Cloudflare parity (`differential_switch`)

## Verification

- [ ] `./infra/scripts/check-boundaries.sh` passes locally
- [ ] Added or updated tests covering the change
- [ ] Updated `CHANGELOG.md` under `[Unreleased]` (for user-visible changes)
- [ ] No real keys, secrets, certificates, or local paths included
