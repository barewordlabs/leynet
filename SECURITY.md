# Security Policy

## Supported Versions

| Version | Security fixes |
|---|---|
| Latest release | Yes |
| `main` | Yes. Fixes land here first |
| Older releases and commits | No. Upgrade to the latest release |

LeyNet is before version 1.0, so fixes ship in a new release and are not
backported. LeyNet has not had an independent security review yet.

## Reporting a Vulnerability

**Do not open a public issue or pull request for a suspected security
vulnerability.**

Email [hello@barewordlabs.com](mailto:hello@barewordlabs.com) with the
subject `LeyNet security report`. Start with a redacted summary and request
a secure exchange channel for sensitive details. If the repository's
[Advisories page](https://github.com/barewordlabs/leynet/security/advisories)
offers **Report a vulnerability**, you can also use that private form.

Please include:

- Affected crate, binary, or infrastructure component (`leynet-core`,
  `leynet-host`, `leynet-wasm`, `leynet-daemon`, `leynet-ffi` including
  Swift/Kotlin/Python/Node bindings, or `infra/cloudflare`)
- Version or commit SHA and target platform/architecture
- Minimal reproduction steps, proof of concept, or packet trace (redacted)
- Security impact assessment and any suggested mitigation

Maintainers will acknowledge reports within 7 days, investigate and prioritize
them, and coordinate a fix and disclosure timeline with the reporter. When
active exploitation or user safety requires immediate action, a fix may be
released without advance public notice.

## Security Model & Scope

LeyNet's wire and runtime security invariants are specified in
[`specs/leynet-v1.md`](specs/leynet-v1.md). A full threat model, cryptographic
inventory, unsafe-code map, list of dependencies that need extra review, and
high-priority review checklist for external auditors is maintained in
[`docs/AUDIT-SCOPE.md`](docs/AUDIT-SCOPE.md). Issues that violate any of the
following guarantees are strictly in scope:

- **Mutual peer authentication (`LNM1`):** `Noise_KK_25519_ChaChaPoly_SHA256`
  handshake authenticity, rejection of noncanonical or low-order public keys,
  replay-window enforcement, and rekey bounds.
- **Short-code rendezvous (`LNJ1`):** SPAKE2 reflection/substitution resistance,
  key confirmation, and bounded attempt/expiry enforcement.
- **`/v1/meet` switch (`LNR1`):** Isolation across 8-byte
  `app_domain` namespaces, opaque payload forwarding, per-source quotas, and
  Rust/Cloudflare behavioral parity.
- **Fencing & bounds:** `LNC1` `path_revision` reset enforcement, `LNF1`
  pre-allocation length validation, `LNS1` single-use PSK isolation, and
  SAC writer exclusion, PostgreSQL lease fencing and Raft quorum checks
  in `leynetd`.
- **Memory safety & secret handling:** Unsafe FFI boundaries in `leynet-ffi`,
  secret zeroization, and unintended secret leakage in logs or snapshots.

### Explicit Non-Goals

As documented in [`specs/leynet-v1.md`](specs/leynet-v1.md),
LeyNet does **not** attempt to provide IP-layer or traffic-analysis anonymity:
outer `LNM1` headers carry 8-byte peer IDs, and UDP endpoints and packet timing
are visible to network observers. The switch sees registration metadata
and keeps source buckets and pending room keys for admission and matching.
See [retention and logging](infra/cloudflare/README.md#what-the-switch-sees-and-retains).

## Sensitive Data Hygiene

Never include real static private keys, contact cards from production peers,
active `LNJ1` join codes, profile store files, wrapping keys, TLS private keys,
Raft group keys, SAC files or PostgreSQL credentials in issues, pull requests, or advisory attachments.
Use synthetic keys and redact any diagnostic logs before sharing.

## Release Artifact Integrity

Each archive has a `.sha256` file beside it. Check it before you install.

```sh
shasum -a 256 -c leynet-*.sha256
```

Releases also carry a build attestation that ties the archive to this
repository, the commit and the workflow.

```sh
gh attestation verify leynet-*.tar.gz --repo barewordlabs/leynet
```

macOS programs are signed and notarized. Windows programs are not signed yet.
