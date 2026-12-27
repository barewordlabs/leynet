//! How much somebody may have forwarded. Without I/O.
//!
//! Matches `Purse` in `infra/cloudflare/src/switch.mjs`.

use tokio::time::Instant;

use super::Limits;

/// What a message costs at least, and the longest one that can overdraw an account.
/// Heartbeats, confirmations and what paths need are shorter.
const LEAST: usize = 256;
/// How much may be dropped beyond the allowance. Until a device notices that something
/// got lost, it has sent more already.
const PATIENCE: f64 = 1048576.0;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Toll {
    Forward,
    Drop,
    /// Its device goes on as if nothing were lost.
    End,
}

/// The account of one customer, or of one address.
pub(super) struct Purse {
    most: f64,
    per_second: f64,
    left: f64,
    /// What was dropped lately.
    waste: f64,
    at: Instant,
}

impl Purse {
    /// `None` without an allowance.
    pub fn new(limits: &Limits, now: Instant) -> Option<Self> {
        let most = f64::from(limits.relay_allowance);
        (limits.relay_allowance > 0).then_some(Self {
            most,
            per_second: limits.relay_allowance_per_second.into(),
            left: most,
            waste: 0.0,
            at: now,
        })
    }

    fn catch_up(&mut self, now: Instant) {
        let back = now.duration_since(self.at).as_secs_f64() * self.per_second;
        self.left = (self.left + back).min(self.most);
        self.waste = (self.waste - back).max(0.0);
        self.at = now;
    }

    pub fn take(&mut self, length: usize, now: Instant) -> Toll {
        self.catch_up(now);
        let cost = length.max(LEAST) as f64;
        let least = if length <= LEAST {
            -self.most / 4.0
        } else {
            0.0
        };
        if self.left - cost >= least {
            self.left -= cost;
            return Toll::Forward;
        }
        self.waste += cost;
        match self.waste > self.most + PATIENCE {
            true => Toll::End,
            false => Toll::Drop,
        }
    }

    /// Whether a new one would be the same.
    pub fn is_full(&mut self, now: Instant) -> bool {
        self.catch_up(now);
        self.left >= self.most && self.waste <= 0.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn purse(now: Instant) -> Purse {
        let limits = Limits {
            relay_allowance: 100_000,
            relay_allowance_per_second: 1000,
            ..Limits::default()
        };
        Purse::new(&limits, now).expect("an allowance")
    }

    #[test]
    fn an_account_runs_out_and_fills_up_again() {
        let now = Instant::now();
        assert!(Purse::new(&Limits::default(), now).is_none());
        let mut purse = purse(now);
        assert!(purse.is_full(now));
        for _ in 0..100 {
            assert_eq!(purse.take(1000, now), Toll::Forward);
        }
        assert_eq!(purse.take(1000, now), Toll::Drop);
        // Ten seconds are worth ten of them.
        let later = now + Duration::from_secs(10);
        for _ in 0..10 {
            assert_eq!(purse.take(1000, later), Toll::Forward);
        }
        assert_eq!(purse.take(1000, later), Toll::Drop);
        assert!(!purse.is_full(later));
        // It never holds more than at first.
        let much_later = later + Duration::from_secs(1_000_000);
        assert!(purse.is_full(much_later));
        let sent = (0..1000).filter(|_| purse.take(1000, much_later) == Toll::Forward);
        assert_eq!(sent.count(), 100);
    }

    #[test]
    fn devices_keep_each_other_while_an_account_is_empty() {
        let mut now = Instant::now();
        let mut purse = purse(now);
        while purse.take(1200, now) == Toll::Forward {}
        // A day of heartbeats in both directions, and somebody who tries again and again.
        for second in 0..86_400 {
            now += Duration::from_secs(1);
            if second % 10 == 0 {
                assert_eq!(purse.take(100, now), Toll::Forward, "{second}");
                assert_eq!(purse.take(100, now), Toll::Forward, "{second}");
            }
            assert_ne!(purse.take(1200, now), Toll::End);
            assert!(purse.left >= -25_000.0);
        }
        // Small messages alone cannot get around it either.
        let sent = (0..10_000).filter(|_| purse.take(1, now) == Toll::Forward);
        assert!(sent.count() <= (125_000 / 256));
    }

    #[test]
    fn whoever_does_not_slow_down_has_to_go() {
        let now = Instant::now();
        let mut purse = purse(now);
        let tolls: Vec<_> = (0..1300).map(|_| purse.take(1000, now)).collect();
        let count = |toll| tolls.iter().filter(|t| **t == toll).count();
        assert_eq!((count(Toll::Forward), count(Toll::Drop)), (100, 1148));
        // That is over some time after it stopped.
        let later = now + Duration::from_secs(1200);
        assert_eq!(purse.take(1000, later), Toll::Forward);
    }
}
