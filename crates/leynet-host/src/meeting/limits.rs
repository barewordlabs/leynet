//! One budget per source IP (IPv6 `/64`), shared across app domains, purposes,
//! and rooms. Bounds both live reservations and memory used by past sources.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use leynet_core::pass::Holder;
use leynet_core::{Error, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub connections: usize,
    pub handshakes: usize,
    pub per_source: usize,
    pub attempts_per_minute: u32,
    pub offers_per_source: usize,
    pub bytes_per_second: u32,
    /// Connections with the same pass at a time. Only counts if there are [`Passes`].
    ///
    /// [`Passes`]: super::Passes
    pub per_pass: usize,
    /// Bytes that somebody can have forwarded at once, and what comes back each second.
    /// Zero means that there is no such limit.
    pub relay_allowance: u32,
    pub relay_allowance_per_second: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connections: 1024,
            handshakes: 128,
            per_source: 128,
            attempts_per_minute: 480,
            offers_per_source: 100,
            bytes_per_second: 4 * 1024 * 1024,
            per_pass: 64,
            relay_allowance: 0,
            relay_allowance_per_second: 0,
        }
    }
}

impl Limits {
    pub fn check(&self) -> Result<()> {
        // Less would not carry the heartbeats of a few devices.
        let allowance = match self.relay_allowance {
            0 => self.relay_allowance_per_second == 0,
            most => most >= 262_144 && (1024..=most).contains(&self.relay_allowance_per_second),
        };
        if !allowance
            || self.per_pass == 0
            || !(8..=65536).contains(&self.connections)
            || !(2..=self.connections).contains(&self.handshakes)
            || !(2..=self.connections).contains(&self.per_source)
            || !(1..=1024).contains(&self.offers_per_source)
            || !(4..=60000).contains(&self.attempts_per_minute)
            || !(16384..=268_435_456).contains(&self.bytes_per_second)
        {
            return Err(Error::Configuration);
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct Traffic {
    pub connected: AtomicU64,
    pub pending: AtomicU64,
    pub waiting: AtomicU64,
    pub pairs: AtomicU64,
    pub accepted_total: AtomicU64,
    pub refused_total: AtomicU64,
    pub invalid_total: AtomicU64,
    pub timeout_total: AtomicU64,
    pub limited_total: AtomicU64,
    pub pairs_total: AtomicU64,
    pub frames_total: AtomicU64,
    pub bytes_total: AtomicU64,
    /// Connections that were refused because of their pass, or because they had none.
    pub unpassed_total: AtomicU64,
    /// Messages that were dropped because an account was empty.
    pub dropped_total: AtomicU64,
}

pub(super) struct Count<'a>(&'a AtomicU64);

impl<'a> Count<'a> {
    pub fn new(n: &'a AtomicU64) -> Self {
        n.fetch_add(1, Ordering::Relaxed);
        Self(n)
    }
}

impl Drop for Count<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct Source {
    active: usize,
    opening: usize,
    offers: usize,
    tokens: f64,
    last: Instant,
}

struct Book {
    active: usize,
    last_sweep: Instant,
    sources: HashMap<IpAddr, Source>,
    /// Connections of each customer.
    holders: HashMap<Holder, usize>,
}

pub(super) struct Admission {
    limits: Limits,
    traffic: Arc<Traffic>,
    book: Mutex<Book>,
}

pub(super) struct Permit {
    admission: Arc<Admission>,
    ip: IpAddr,
    opening: bool,
    offering: bool,
    holder: Option<Holder>,
}

fn prefix(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v) => IpAddr::V6((u128::from(v) & (u128::MAX << 64)).into()),
        v => v,
    }
}

impl Admission {
    pub fn new(limits: Limits, traffic: Arc<Traffic>) -> Self {
        Self {
            limits,
            traffic,
            book: Mutex::new(Book {
                active: 0,
                last_sweep: Instant::now(),
                sources: HashMap::new(),
                holders: HashMap::new(),
            }),
        }
    }

    pub fn admit(self: &Arc<Self>, ip: IpAddr) -> Option<Permit> {
        let ip = prefix(ip);
        let mut book = self.book.lock().ok()?;
        let now = Instant::now();
        if now.duration_since(book.last_sweep) >= Duration::from_secs(5) {
            book.sources.retain(|_, s| {
                s.active > 0 || now.duration_since(s.last) < Duration::from_secs(60)
            });
            book.last_sweep = now;
        }
        if book.active >= self.limits.connections
            || (book.sources.len() >= self.limits.connections * 8
                && !book.sources.contains_key(&ip))
        {
            return None;
        }
        let max = f64::from(self.limits.attempts_per_minute);
        let s = book.sources.entry(ip).or_insert(Source {
            active: 0,
            opening: 0,
            offers: 0,
            tokens: max,
            last: now,
        });
        s.tokens = (s.tokens + now.duration_since(s.last).as_secs_f64() * max / 60.0).min(max);
        s.last = now;
        if s.tokens < 1.0
            || s.active >= self.limits.per_source
            || s.opening >= (self.limits.handshakes / 2).max(1)
        {
            return None;
        }
        s.tokens -= 1.0;
        s.active += 1;
        s.opening += 1;
        book.active += 1;
        self.traffic.connected.fetch_add(1, Ordering::Relaxed);
        self.traffic.accepted_total.fetch_add(1, Ordering::Relaxed);
        Some(Permit {
            admission: self.clone(),
            ip,
            opening: true,
            offering: false,
            holder: None,
        })
    }
}

impl Permit {
    pub fn register(&mut self, offering: bool) -> Result<()> {
        let mut book = self.admission.book.lock().map_err(|_| Error::State)?;
        let source = book.sources.get_mut(&self.ip).ok_or(Error::State)?;
        if !self.opening || (offering && source.offers >= self.admission.limits.offers_per_source) {
            return Err(Error::Capacity);
        }
        self.opening = false;
        source.opening -= 1;
        self.offering = offering;
        source.offers += usize::from(offering);
        Ok(())
    }

    /// Notes whose pass this connection has. Fails if there are too many already.
    pub fn hold(&mut self, holder: Holder) -> Result<()> {
        let mut book = self.admission.book.lock().map_err(|_| Error::State)?;
        let active = book.holders.entry(holder).or_default();
        if self.holder.is_some() || *active >= self.admission.limits.per_pass {
            return Err(Error::Capacity);
        }
        *active += 1;
        self.holder = Some(holder);
        Ok(())
    }

    /// Where the connection comes from: one address, or one network with IPv6.
    pub fn source(&self) -> IpAddr {
        self.ip
    }

    pub fn holder(&self) -> Option<Holder> {
        self.holder
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        if let Ok(mut book) = self.admission.book.lock() {
            if let Some(s) = book.sources.get_mut(&self.ip) {
                s.active -= 1;
                s.opening -= usize::from(self.opening);
                s.offers -= usize::from(self.offering);
            }
            if let Some(holder) = &self.holder
                && let Some(active) = book.holders.get_mut(holder)
            {
                *active -= 1;
                if *active == 0 {
                    book.holders.remove(holder);
                }
            }
            book.active -= 1;
        }
        self.admission
            .traffic
            .connected
            .fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_source_cannot_starve_registration_or_code_slots() -> Result<()> {
        let a = Arc::new(Admission::new(
            Limits {
                handshakes: 4,
                offers_per_source: 1,
                ..Limits::default()
            },
            Arc::new(Traffic::default()),
        ));
        let first = IpAddr::from([127, 0, 0, 1]);
        let mut one = a.admit(first).ok_or(Error::State)?;
        let mut two = a.admit(first).ok_or(Error::State)?;
        assert!(a.admit(first).is_none());
        assert!(a.admit([127, 0, 0, 2].into()).is_some());
        one.register(true)?;
        assert!(two.register(true).is_err());
        assert!(a.admit(first).is_some());
        drop(one);
        two.register(true)?;
        Ok(())
    }

    #[test]
    fn shared_prefix_and_cancellation_return_capacity() -> Result<()> {
        let traffic = Arc::new(Traffic::default());
        let a = Arc::new(Admission::new(
            Limits {
                per_source: 2,
                ..Limits::default()
            },
            traffic.clone(),
        ));
        let ip = |s: &str| s.parse::<IpAddr>().map_err(|_| Error::Configuration);
        let held = [a.admit(ip("2001:db8::1")?), a.admit(ip("2001:db8::2")?)];
        assert!(a.admit(ip("2001:db8::3")?).is_none());
        assert!(a.admit(ip("2001:db8:0:1::1")?).is_some());
        drop(held);
        assert_eq!(traffic.connected.load(Ordering::Relaxed), 0);
        assert!(a.admit(ip("2001:db8::3")?).is_some());
        Ok(())
    }
}
