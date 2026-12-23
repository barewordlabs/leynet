//! Monotonic clock bridge converting caller-supplied millisecond timestamps
//! into [`leynet_core::Instant`].

use leynet_core::Instant;

/// Convert a millisecond timestamp (`now_ms`, e.g. `Date.now()` or monotonic
/// milliseconds in tests) into a [`leynet_core::Instant`].
///
/// On `wasm32-unknown-unknown`, this directly constructs `Instant::from_millis(now_ms)`
/// without touching `std::time` (which traps on `wasm32-unknown-unknown`).
/// On native targets, it offsets a process-local monotonic anchor by `now_ms`.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
pub fn instant_from_ms(now_ms: u64) -> Instant {
    Instant::from_millis(now_ms)
}

/// Convert a millisecond timestamp (`now_ms`) into a [`leynet_core::Instant`]
/// on non-`wasm32-unknown-unknown` targets using a fixed process-local anchor.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub fn instant_from_ms(now_ms: u64) -> Instant {
    use std::sync::OnceLock;
    use std::time::Duration;

    // Cap offset at 100 years (~3.15e18 ns) so `checked_add` never overflows
    // 64-bit monotonic clocks on macOS/Linux/Windows.
    const MAX_OFFSET_MS: u64 = 100 * 365 * 86_400 * 1_000;
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    let base = *ORIGIN.get_or_init(Instant::now);
    let clamped = now_ms.min(MAX_OFFSET_MS);
    base.checked_add(Duration::from_millis(clamped))
        .unwrap_or(base)
}
