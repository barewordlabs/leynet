//! Routed channel envelope (`LNE1`). A route selects an inbox, a fresh exchange
//! selects this particular open, and the LNC1 session still checks the full
//! binding.
use super::{ChannelFrame, MAX_ENCODED_FRAME};
use crate::Instant;
use crate::{Error, Result, random};
use std::time::Duration;

pub type Route = [u8; 16];
pub const PREFIX: &[u8; 4] = b"LNE1";
const HEADER: usize = 36;
const CONFIRM: &[u8] = &[1];

#[derive(Debug)]
pub struct Packet<'a> {
    pub route: Route,
    source: u64,
    destination: u64,
    body: &'a [u8],
}
impl<'a> Packet<'a> {
    pub fn decode(bytes: &'a [u8]) -> Result<Self> {
        if !(HEADER..=HEADER + MAX_ENCODED_FRAME).contains(&bytes.len())
            || !bytes.starts_with(PREFIX)
        {
            return Err(Error::Packet);
        }
        let route = bytes[4..20].try_into().map_err(|_| Error::Packet)?;
        let source = u64::from_be_bytes(bytes[20..28].try_into().map_err(|_| Error::Packet)?);
        let destination = u64::from_be_bytes(bytes[28..36].try_into().map_err(|_| Error::Packet)?);
        let body = &bytes[HEADER..];
        if source == 0 || destination == 0 && !body.is_empty() {
            return Err(Error::Packet);
        }
        if !body.is_empty() && body != CONFIRM {
            validate_body(body)?;
        }
        Ok(Self {
            route,
            source,
            destination,
            body,
        })
    }
    /// A first frame, from a peer that opens this route.
    pub fn opens(&self) -> bool {
        self.destination == 0
    }
    pub fn datagram(&self) -> bool {
        self.body.starts_with(DATAGRAM)
    }
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER + self.body.len());
        out.extend(PREFIX);
        out.extend(self.route);
        out.extend(self.source.to_be_bytes());
        out.extend(self.destination.to_be_bytes());
        out.extend(self.body);
        out
    }
}

const DATAGRAM: &[u8; 4] = b"LND1";
/// Best effort payload within an established, authenticated route.
pub struct Datagram<'a> {
    pub sequence: u64,
    pub expires_ms: u64,
    pub payload: &'a [u8],
}
impl<'a> Datagram<'a> {
    pub fn decode(bytes: &'a [u8]) -> Result<Self> {
        if !(20..=20 + super::MAX_FRAME_PAYLOAD).contains(&bytes.len())
            || !bytes.starts_with(DATAGRAM)
        {
            return Err(Error::Packet);
        }
        let sequence = u64::from_be_bytes(bytes[4..12].try_into().map_err(|_| Error::Packet)?);
        if sequence == 0 {
            return Err(Error::Packet);
        }
        Ok(Self {
            sequence,
            expires_ms: u64::from_be_bytes(bytes[12..20].try_into().map_err(|_| Error::Packet)?),
            payload: &bytes[20..],
        })
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.sequence == 0 || self.payload.len() > super::MAX_FRAME_PAYLOAD {
            return Err(Error::Packet);
        }
        Ok([
            DATAGRAM.as_slice(),
            &self.sequence.to_be_bytes(),
            &self.expires_ms.to_be_bytes(),
            self.payload,
        ]
        .concat())
    }
}
fn validate_body(body: &[u8]) -> Result<()> {
    if body.starts_with(DATAGRAM) {
        Datagram::decode(body)?;
    } else {
        ChannelFrame::validate_header(body)?;
    }
    Ok(())
}

fn fresh() -> Result<u64> {
    Ok(u64::from_be_bytes(random()?).max(1))
}

struct Challenge {
    remote: u64,
    local: u64,
    since: Instant,
}

pub enum Event<'a> {
    Ignore,
    Reply(Vec<u8>),
    Established(Vec<u8>),
    Frame(&'a [u8]),
}

/// Never replace an established pair based on an unsolicited hello alone.
/// A changed peer has to echo a fresh challenge. Delayed old frames cannot
/// select a session, even when a name is immediately reused.
pub struct Exchange {
    route: Route,
    local: u64,
    remote: u64,
    candidate: Option<Challenge>,
    last: Option<Instant>,
}

impl Exchange {
    pub fn new(route: Route) -> Result<Self> {
        Ok(Self {
            route,
            local: fresh()?,
            remote: 0,
            candidate: None,
            last: None,
        })
    }
    pub fn established(&self) -> bool {
        self.remote != 0
    }
    fn hello(&self, source: u64, destination: u64) -> Vec<u8> {
        Packet {
            route: self.route,
            source,
            destination,
            body: &[],
        }
        .encode()
    }
    fn confirm(&self) -> Vec<u8> {
        Packet {
            route: self.route,
            source: self.local,
            destination: self.remote,
            body: CONFIRM,
        }
        .encode()
    }
    pub fn frame(&self, body: &[u8]) -> Result<Vec<u8>> {
        if !self.established() {
            return Err(Error::State);
        }
        validate_body(body)?;
        Ok(Packet {
            route: self.route,
            source: self.local,
            destination: self.remote,
            body,
        }
        .encode())
    }
    fn expire(&mut self, now: Instant) {
        if self
            .candidate
            .as_ref()
            .is_some_and(|c| now.saturating_duration_since(c.since) >= Duration::from_secs(5))
        {
            self.candidate = None;
        }
    }
    pub fn poll(&mut self, now: Instant) -> Option<Vec<u8>> {
        self.poll_binding(now, true)
    }
    /// Until the inner binding completes, keep probing in case a peer
    /// released its old route immediately after answering our hello.
    pub fn poll_binding(&mut self, now: Instant, bound: bool) -> Option<Vec<u8>> {
        self.expire(now);
        if self
            .last
            .is_some_and(|last| now.saturating_duration_since(last) < Duration::from_millis(250))
        {
            return None;
        }
        let (source, target) = if self.established() && (bound || self.candidate.is_some()) {
            let c = self.candidate.as_ref()?;
            (c.local, c.remote)
        } else {
            (self.local, 0)
        };
        self.last = Some(now);
        Some(self.hello(source, target))
    }
    pub fn receive<'a>(&mut self, bytes: &'a [u8], now: Instant) -> Result<Event<'a>> {
        let p = Packet::decode(bytes)?;
        if p.route != self.route {
            return Err(Error::Denied);
        }
        self.expire(now);
        if p.destination == 0 {
            if !self.established() || p.source == self.remote {
                return Ok(Event::Reply(self.hello(self.local, p.source)));
            }
            if self.candidate.as_ref().is_none_or(|c| c.remote != p.source) {
                self.candidate = Some(Challenge {
                    remote: p.source,
                    local: fresh()?,
                    since: now,
                });
            }
            let challenge = self.candidate.as_ref().ok_or(Error::State)?;
            return Ok(Event::Reply(self.hello(challenge.local, p.source)));
        }
        if (p.body.is_empty() || p.body == CONFIRM)
            && ((!self.established() && p.destination == self.local)
                || self
                    .candidate
                    .as_ref()
                    .is_some_and(|c| c.local == p.destination && c.remote == p.source))
        {
            self.remote = p.source;
            self.local = p.destination;
            self.candidate = None;
            return Ok(Event::Established(self.confirm()));
        }
        if p.destination != self.local || p.source != self.remote || p.body == CONFIRM {
            return Ok(Event::Ignore);
        }
        if p.body.is_empty() {
            return Ok(Event::Reply(self.confirm()));
        }
        Ok(Event::Frame(p.body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stale_open_cannot_replace_a_live_pair_and_a_one_sided_restart_can() -> Result<()> {
        let now = Instant::now();
        let mut a = Exchange::new([1; 16])?;
        let mut b = Exchange::new([1; 16])?;
        let old = a.poll(now).ok_or(Error::State)?;
        let Event::Reply(challenge) = b.receive(&old, now)? else {
            panic!()
        };
        let Event::Established(answer) = a.receive(&challenge, now)? else {
            panic!()
        };
        assert!(matches!(b.receive(&answer, now)?, Event::Established(_)));
        let body = b"LNC1\x01\x05\0\0\0\0\0\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
        let stale = a.frame(body)?;
        assert!(matches!(b.receive(&stale, now)?, Event::Frame(_)));
        let mut next = Exchange::new([1; 16])?;
        let Event::Reply(c) = b.receive(&next.poll(now).ok_or(Error::State)?, now)? else {
            panic!()
        };
        let Event::Established(rebound) = next.receive(&c, now)? else {
            panic!()
        };
        // Drop the first confirmation. The incumbent retries a challenge
        // bound to this candidate, never a broadcast to an unrelated open.
        let retry = b
            .poll(now + Duration::from_millis(300))
            .ok_or(Error::State)?;
        let Event::Reply(another) = next.receive(&retry, now)? else {
            panic!()
        };
        assert_eq!(another, rebound);
        assert!(matches!(b.receive(&another, now)?, Event::Established(_)));
        assert!(matches!(b.receive(&old, now)?, Event::Reply(_)));
        assert!(matches!(b.receive(&answer, now)?, Event::Ignore));
        assert!(matches!(b.receive(&stale, now)?, Event::Ignore));
        assert!(matches!(
            b.receive(&next.frame(body)?, now)?,
            Event::Frame(_)
        ));
        Ok(())
    }
    #[test]
    fn frozen_header_and_invalid_lengths() {
        let wire = Packet {
            route: [7; 16],
            source: 1,
            destination: 0,
            body: &[],
        }
        .encode();
        assert_eq!(&wire,b"LNE1\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\0\0\0\0\0\0\0\x01\0\0\0\0\0\0\0\0");
        for n in 0..HEADER {
            assert!(Packet::decode(&wire[..n]).is_err());
        }
        let mut bad = wire.clone();
        bad.push(1);
        assert!(Packet::decode(&bad).is_err());
        bad.resize(HEADER + MAX_ENCODED_FRAME + 1, 0);
        assert!(Packet::decode(&bad).is_err());
    }
}
