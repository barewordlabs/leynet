//! Platform-neutral monotonic instant for sans-I/O protocol timers.
//!
//! On native targets, [`Instant`] is a direct type alias for
//! [`std::time::Instant`]. On `wasm32-unknown-unknown` — where `std::time`
//! traps unconditionally — [`Instant`] wraps a caller-supplied
//! [`std::time::Duration`] so WebAssembly hosts can drive protocol timers
//! deterministically from JavaScript clocks (`Date.now()` / `performance.now()`).

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub type Instant = std::time::Instant;

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
mod wasm_instant {
    use std::ops::{Add, AddAssign, Sub, SubAssign};
    use std::time::Duration;

    /// Caller-driven monotonic timestamp for `wasm32-unknown-unknown`.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct Instant(Duration);

    impl Instant {
        /// Construct an instant from milliseconds since a monotonic (or Unix) epoch.
        pub const fn from_millis(ms: u64) -> Self {
            Self(Duration::from_millis(ms))
        }

        /// Construct an instant from microseconds since a monotonic (or Unix) epoch.
        pub const fn from_micros(us: u64) -> Self {
            Self(Duration::from_micros(us))
        }

        /// Microseconds represented by this timestamp (saturating to `u64::MAX`).
        pub const fn as_micros(self) -> u64 {
            let us = self.0.as_micros();
            if us > u64::MAX as u128 {
                u64::MAX
            } else {
                us as u64
            }
        }

        /// Returns the duration elapsed since `earlier`, saturating to zero if `earlier > self`.
        pub fn duration_since(&self, earlier: Instant) -> Duration {
            self.0.saturating_sub(earlier.0)
        }

        /// Returns the duration elapsed since `earlier`, or zero if `earlier > self`.
        pub fn saturating_duration_since(&self, earlier: Instant) -> Duration {
            self.0.saturating_sub(earlier.0)
        }

        /// Returns `Some(self + duration)` if representable, or `None` on overflow.
        pub fn checked_add(&self, duration: Duration) -> Option<Instant> {
            self.0.checked_add(duration).map(Instant)
        }

        /// Returns `Some(self - duration)` if representable, or `None` on underflow.
        pub fn checked_sub(&self, duration: Duration) -> Option<Instant> {
            self.0.checked_sub(duration).map(Instant)
        }
    }

    impl Add<Duration> for Instant {
        type Output = Instant;
        fn add(self, rhs: Duration) -> Self::Output {
            Instant(self.0.saturating_add(rhs))
        }
    }

    impl AddAssign<Duration> for Instant {
        fn add_assign(&mut self, rhs: Duration) {
            self.0 = self.0.saturating_add(rhs);
        }
    }

    impl Sub<Duration> for Instant {
        type Output = Instant;
        fn sub(self, rhs: Duration) -> Self::Output {
            Instant(self.0.saturating_sub(rhs))
        }
    }

    impl SubAssign<Duration> for Instant {
        fn sub_assign(&mut self, rhs: Duration) {
            self.0 = self.0.saturating_sub(rhs);
        }
    }

    impl Sub<Instant> for Instant {
        type Output = Duration;
        fn sub(self, rhs: Instant) -> Self::Output {
            self.0.saturating_sub(rhs.0)
        }
    }
}

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
pub use wasm_instant::Instant;
