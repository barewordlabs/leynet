//! Routed channel envelope (`LNE1`). A route selects an inbox, a fresh exchange
//! selects this particular open, and the LNC1 session still checks the full
//! binding.
use super::{ChannelFrame, MAX_ENCODED_FRAME};
use crate::Instant;
use crate::{Error, Result, random};
use std::time::Duration;

pub type Route = [u8; 16];
pub const PREFIX: &[u8; 4] = b"LNE1";
/// Fixed 36-byte `LNE1` routed envelope header length.
pub const HEADER_LEN: usize = 36;
/// Maximum encoded `LNE1` packet size (`HEADER_LEN + MAX_ENCODED_FRAME`).
pub const MAX_ENCODED_PACKET: usize = HEADER_LEN + MAX_ENCODED_FRAME;
const HEADER: usize = HEADER_LEN;
const CONFIRM: &[u8] = &[1];
/// The answer to a frame between two opens that this device does not know.
const UNKNOWN: &[u8] = &[2];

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
        if !body.is_empty() && body != CONFIRM && body != UNKNOWN {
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
    /// What to answer when nobody here has the channel of this frame. Only a
    /// frame that wants a receipt gets it, so no answer leads to another one.
    pub fn unknown(&self) -> Option<Vec<u8>> {
        let framed = self.body.len() > UNKNOWN.len() && !self.datagram();
        let answer = Packet {
            route: self.route,
            source: self.destination,
            destination: self.source,
            body: UNKNOWN,
        };
        framed.then(|| answer.encode())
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

    fn encode_to_slice(&self, out: &mut [u8]) -> Result<usize> {
        let total = HEADER + self.body.len();
        if out.len() < total {
            return Err(Error::Packet);
        }
        out[..4].copy_from_slice(PREFIX);
        out[4..20].copy_from_slice(&self.route);
        out[20..28].copy_from_slice(&self.source.to_be_bytes());
        out[28..36].copy_from_slice(&self.destination.to_be_bytes());
        out[HEADER..total].copy_from_slice(self.body);
        Ok(total)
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
        let mut out = Vec::with_capacity(20 + self.payload.len());
        out.extend_from_slice(DATAGRAM);
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.expires_ms.to_be_bytes());
        out.extend_from_slice(self.payload);
        Ok(out)
    }

    /// Encode this datagram into a caller-provided slice without allocating.
    pub fn encode_to_slice(&self, out: &mut [u8]) -> Result<usize> {
        let total = 20 + self.payload.len();
        if self.sequence == 0 || self.payload.len() > super::MAX_FRAME_PAYLOAD || out.len() < total
        {
            return Err(Error::Packet);
        }
        out[..4].copy_from_slice(DATAGRAM);
        out[4..12].copy_from_slice(&self.sequence.to_be_bytes());
        out[12..20].copy_from_slice(&self.expires_ms.to_be_bytes());
        out[20..total].copy_from_slice(self.payload);
        Ok(total)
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
    /// The peer lost this channel without a goodbye.
    Unknown,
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

    /// Encode a routed frame into `out` without allocating heap memory.
    pub fn encode_frame_into(&self, body: &[u8], out: &mut [u8]) -> Result<usize> {
        if !self.established() {
            return Err(Error::State);
        }
        validate_body(body)?;
        Packet {
            route: self.route,
            source: self.local,
            destination: self.remote,
            body,
        }
        .encode_to_slice(out)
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
        if p.body == UNKNOWN {
            let ours = self.established() && p.destination == self.local && p.source == self.remote;
            return Ok(if ours { Event::Unknown } else { Event::Ignore });
        }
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
            // A frame for this open can overtake the confirmation. Any other
            // one is for an open that this device lost.
            let lost = !self.established() && p.destination != self.local;
            let answer = lost.then(|| p.unknown()).flatten();
            return Ok(answer.map_or(Event::Ignore, Event::Reply));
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
    fn only_the_pair_that_a_device_lost_hears_that_it_is_unknown() -> Result<()> {
        let now = Instant::now();
        let mut a = Exchange::new([1; 16])?;
        let mut b = Exchange::new([1; 16])?;
        let hello = a.poll(now).ok_or(Error::State)?;
        assert!(Packet::decode(&hello)?.unknown().is_none());
        let Event::Reply(challenge) = b.receive(&hello, now)? else {
            panic!()
        };
        assert!(Packet::decode(&challenge)?.unknown().is_none());
        let Event::Established(confirm) = a.receive(&challenge, now)? else {
            panic!()
        };
        assert!(Packet::decode(&confirm)?.unknown().is_none());
        assert!(matches!(b.receive(&confirm, now)?, Event::Established(_)));

        let body = b"LNC1\x01\x05\0\0\0\0\0\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
        let frame = a.frame(body)?;
        let answer = Packet::decode(&frame)?.unknown().ok_or(Error::State)?;
        assert_eq!(answer.len(), HEADER + 1);
        // It never gets an answer itself, and neither does a datagram.
        assert!(Packet::decode(&answer)?.unknown().is_none());
        let datagram = Datagram {
            sequence: 1,
            expires_ms: 0,
            payload: b"x",
        };
        let datagram = a.frame(&datagram.encode()?)?;
        assert!(Packet::decode(&datagram)?.unknown().is_none());

        assert!(matches!(a.receive(&answer, now)?, Event::Unknown));
        // It means nothing to the other side, to a new open, or to a later
        // pair on the same route.
        assert!(matches!(b.receive(&answer, now)?, Event::Ignore));
        let mut next = Exchange::new([1; 16])?;
        assert!(matches!(next.receive(&answer, now)?, Event::Ignore));
        // A new open on the same route gives the same answer.
        let Event::Reply(again) = next.receive(&frame, now)? else {
            panic!()
        };
        assert_eq!(again, answer);
        let Event::Reply(challenge) = b.receive(&next.poll(now).ok_or(Error::State)?, now)? else {
            panic!()
        };
        assert!(matches!(
            next.receive(&challenge, now)?,
            Event::Established(_)
        ));
        assert!(matches!(next.receive(&answer, now)?, Event::Ignore));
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
