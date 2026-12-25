//! Bound an entire transport generation to one lease. A paused process must
//! recheck at point of use, even before its supervisor runs again.

use crate::waiting::Mutex;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

#[derive(Clone, Copy)]
pub struct LeaseStart(Instant, SystemTime);

impl LeaseStart {
    pub fn now() -> Self {
        Self(Instant::now(), SystemTime::now())
    }

    fn fresh(self, span: Duration) -> bool {
        self.0.elapsed() < span && self.1.elapsed().is_ok_and(|age| age < span)
    }
}

#[derive(Clone, Copy)]
enum Lease {
    Expiring(LeaseStart, Duration),
    Manual,
}

type Deadline = Option<Lease>;

/// An unrestricted local host has no external lease. A managed generation may
/// renew only before expiry. Revocation is terminal across all clones.
#[derive(Clone, Default)]
pub struct Fence(Option<Arc<Mutex<Deadline>>>);

impl Fence {
    pub fn leased(start: LeaseStart, span: Duration) -> Self {
        Self(Some(Arc::new(Mutex::new(Some(Lease::Expiring(
            start, span,
        ))))))
    }

    /// A non-expiring fence whose [`Self::revoke`] terminates all clones.
    pub fn revocable() -> Self {
        Self(Some(Arc::new(Mutex::new(Some(Lease::Manual)))))
    }

    pub fn valid(&self) -> bool {
        self.0.as_ref().is_none_or(|clock| {
            clock.lock().is_ok_and(|mut slot| match *slot {
                Some(Lease::Manual) => true,
                Some(Lease::Expiring(start, span)) if start.fresh(span) => true,
                _ => {
                    *slot = None;
                    false
                }
            })
        })
    }

    pub fn renew(&self, start: LeaseStart) -> bool {
        self.0.as_ref().is_some_and(|clock| {
            clock.lock().is_ok_and(|mut slot| {
                if let Some(Lease::Expiring(previous, span)) = *slot
                    && start.0 >= previous.0
                    && previous.fresh(span)
                    && start.fresh(span)
                {
                    *slot = Some(Lease::Expiring(start, span));
                    return true;
                }
                *slot = None;
                false
            })
        })
    }

    pub fn revoke(&self) {
        if let Some(clock) = &self.0
            && let Ok(mut slot) = clock.lock()
        {
            *slot = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_generations_cannot_be_renewed() {
        let expired = Fence::leased(LeaseStart::now(), Duration::ZERO);
        assert!(!expired.renew(LeaseStart::now()));
        let live = Fence::leased(LeaseStart::now(), Duration::from_secs(10));
        let worker = live.clone();
        assert!(worker.valid());
        live.revoke();
        assert!(!worker.valid());
        assert!(!live.renew(LeaseStart::now()));
    }

    #[test]
    fn revocable_fence_and_same_tick_renewal_work_reliably() {
        let start = LeaseStart::now();
        let live = Fence::leased(start, Duration::from_secs(10));
        // Consecutive renewals on the same coarse clock tick must succeed.
        assert!(live.renew(start));
        assert!(live.valid());

        let manual = Fence::revocable();
        let clone = manual.clone();
        assert!(manual.valid());
        assert!(clone.valid());
        manual.revoke();
        assert!(!manual.valid());
        assert!(!clone.valid());
    }
}
