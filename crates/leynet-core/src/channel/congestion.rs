//! CUBIC congestion control and smoothed RTT estimation for `LNC1`.

use crate::Instant;
use std::time::Duration;

/// CUBIC growth (RFC 9438) below the receiver credit. Slow start also ends
/// when delay rises, before a queue overflows. One loss response covers all
/// frames outstanding when the loss was found.
#[derive(Debug)]
pub(super) struct Congestion {
    pub(super) window: f64,
    pub(super) limit: usize,
    pub(super) slow_start: bool,
    // Growth origin: the window at the last loss, when growth restarted and
    // the seconds needed to return to that window.
    pub(super) peak: f64,
    pub(super) growth: Option<(Instant, f64)>,
    pub(super) recovering_through: Option<u32>,
    pub(super) srtt: Option<Duration>,
    pub(super) minimum: Duration,
    pub(super) delayed: u8,
    pub(super) variation: Duration,
    pub(super) timeout: Duration,
}

impl Congestion {
    pub(super) const MIN: Duration = Duration::from_millis(100);
    pub(super) const MAX: Duration = Duration::from_secs(3);
    pub(super) const SCALE: f64 = 0.4;
    pub(super) const LOSS: f64 = 0.7;
    pub(super) const TIMEOUT: f64 = 0.5;
    pub(super) const INITIAL: usize = 4;

    pub(super) fn new(limit: usize, interval: Duration) -> Self {
        Self {
            slow_start: true,
            window: limit.min(Self::INITIAL) as f64,
            limit,
            peak: limit as f64,
            growth: None,
            minimum: Self::MAX,
            delayed: 0,
            recovering_through: None,
            srtt: None,
            variation: Duration::ZERO,
            timeout: interval.clamp(Self::MIN, Self::MAX),
        }
    }

    pub(super) fn sample(&mut self, elapsed: Duration) {
        let sample = elapsed.clamp(Duration::from_micros(1), Self::MAX);
        let srtt = if let Some(prev) = self.srtt {
            self.variation = (self.variation * 3 + prev.abs_diff(sample)) / 4;
            (prev * 7 + sample) / 8
        } else {
            self.variation = sample / 2;
            sample
        };
        self.srtt = Some(srtt);
        self.minimum = self.minimum.min(sample);
        self.timeout = (srtt + (self.variation * 4).max(Duration::from_millis(50)))
            .clamp(Self::MIN, Self::MAX);
        if self.slow_start {
            let slack = (self.minimum / 4).clamp(Duration::from_millis(4), Self::MIN);
            self.delayed = if sample > self.minimum + slack {
                self.delayed + 1
            } else {
                0
            };
            if self.delayed >= 8 {
                self.slow_start = false;
                self.peak = self.window;
            }
        }
    }
    pub(super) fn loss(&mut self, last_sent: u32) {
        self.timeout = (self.timeout * 2).min(Self::MAX);
        self.reduce(last_sent, Self::TIMEOUT);
    }
    pub(super) fn reduce(&mut self, last_sent: u32, factor: f64) {
        if self.recovering_through.is_none() {
            self.slow_start = false;
            // Release capacity early when a new flow squeezed this one.
            self.peak = if self.window < self.peak {
                self.window * (1.0 + Self::LOSS) / 2.0
            } else {
                self.window
            };
            self.window = (self.window * factor).max(1.0);
            self.growth = None;
            self.recovering_through = Some(last_sent);
        }
    }
    pub(super) fn acknowledged(&mut self, count: usize, cumulative: u32, now: Instant) {
        if let Some(end) = self.recovering_through {
            if cumulative >= end {
                self.recovering_through = None;
            }
            return;
        }
        let limit = self.limit as f64;
        if self.slow_start {
            self.window = (self.window + count as f64).min(limit);
            return;
        }
        let (start, inflection) = *self.growth.get_or_insert_with(|| {
            let rise = (self.peak - self.window).max(0.0);
            (now, (rise / Self::SCALE).cbrt())
        });
        // Aim one round trip ahead. Never grow slower than one frame per window.
        let ahead = now.saturating_duration_since(start) + self.srtt.unwrap_or_default();
        let target = self.peak + Self::SCALE * (ahead.as_secs_f64() - inflection).powi(3);
        let target = target.min(self.window * 1.5);
        let step = (target - self.window).max(1.0) / self.window;
        self.window = (self.window + step * count as f64).min(limit);
    }
}
