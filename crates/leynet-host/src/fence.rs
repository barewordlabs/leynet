//! Bound an entire transport generation to one lease. A paused process must
//! recheck at point of use, even before its supervisor runs again.

use std::sync::{Arc, Mutex};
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

type Deadline = Option<(LeaseStart, Duration)>;

/// An unrestricted local host has no external lease. A managed generation may
/// renew only before expiry. Revocation is terminal across all clones.
#[derive(Clone, Default)]
pub struct Fence(Option<Arc<Mutex<Deadline>>>);

impl Fence {
    pub fn leased(start: LeaseStart, span: Duration) -> Self {
        Self(Some(Arc::new(Mutex::new(Some((start, span))))))
    }

    pub fn valid(&self) -> bool {
        self.0.as_ref().is_none_or(|clock| {
            clock.lock().is_ok_and(|mut slot| {
                if slot.is_some_and(|(start, span)| start.fresh(span)) {
                    true
                } else {
                    *slot = None;
                    false
                }
            })
        })
    }

    pub fn renew(&self, start: LeaseStart) -> bool {
        self.0.as_ref().is_some_and(|clock| {
            clock.lock().is_ok_and(|mut slot| {
                if let Some((previous, span)) = *slot
                    && start.0 > previous.0
                    && previous.fresh(span)
                    && start.fresh(span)
                {
                    *slot = Some((start, span));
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
}
