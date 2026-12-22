//! Independent directional `Noise_KK` links (`LNM1`).
//!
//! Separating the two directions removes simultaneous-open races and lets both
//! NATs acquire UDP mappings. Replacing a receive key requires confirmation
//! with the first authenticated transport packet.

use std::time::{Duration, Instant};

use snow::{HandshakeState, StatelessTransportState};
use zeroize::Zeroizing;

use super::{AGREEMENT, Peer};
use crate::compat::{Offer, Protocol, Selection};
use crate::identity::{Id, KeyHandle};
use crate::{Error, Result, random};

pub(super) const HEADER: usize = 37;
pub const MAGIC: &[u8; 4] = crate::compat::Protocol::Mesh.magic();
const MANAGED_UDP_PROLOGUE: &[u8] = b"leynet/v1/managed-udp";
const LIFE: Duration = Duration::from_secs(300);
const RETRY: Duration = Duration::from_secs(3);
const PING: Duration = Duration::from_secs(10);
pub(super) const MAX: usize = 1690;

type Token = [u8; 8];

/// Confirms the remote peer has received an authenticated frame on this session.
struct PathEcho {
    token: Token,
    sequence: u64,
}

pub(super) struct Packet<'a> {
    pub from: Id,
    pub to: Id,
    kind: u8,
    pub(super) token: Token,
    sequence: u64,
    header: &'a [u8],
    body: &'a [u8],
}

impl<'a> Packet<'a> {
    pub fn is_hello(&self) -> bool {
        self.kind == 0
    }

    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        if !bytes.starts_with(MAGIC) || !(HEADER + 16..=MAX).contains(&bytes.len()) || bytes[36] > 2
        {
            return Err(Error::Packet);
        }
        let mut input = &bytes[4..];
        let mut next = || {
            let (a, b) = input.split_first_chunk::<8>().ok_or(Error::Packet)?;
            input = b;
            Ok::<_, Error>(*a)
        };
        Ok(Self {
            from: Id::from_bytes(next()?),
            to: Id::from_bytes(next()?),
            token: next()?,
            sequence: u64::from_be_bytes(next()?),
            kind: bytes[36],
            header: &bytes[..HEADER],
            body: &bytes[HEADER..],
        })
    }
}

fn header(from: Id, to: Id, token: Token, sequence: u64, kind: u8) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(HEADER);
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(from.as_bytes());
    bytes.extend_from_slice(to.as_bytes());
    bytes.extend_from_slice(&token);
    bytes.extend_from_slice(&sequence.to_be_bytes());
    bytes.push(kind);
    bytes
}

struct Opening {
    token: Token,
    state: HandshakeState,
    created: Instant,
}

struct Session {
    token: Token,
    state: StatelessTransportState,
    created: Instant,
    high: u64,
    seen: u128,
    offer: Option<([u8; 17], Selection)>,
    rejected: bool,
    next_offer: Option<Instant>,
    service_grant: Option<Zeroizing<[u8; 16]>>,
    advertisement: Option<(u64, bool, Instant)>,
    next_echo: u64,
    confirmed: Option<Instant>,
}

impl Opening {
    fn established(self, now: Instant) -> Result<Session> {
        Ok(Session {
            token: self.token,
            state: self.state.into_stateless_transport_mode()?,
            created: now,
            high: 0,
            seen: 0,
            offer: None,
            rejected: false,
            next_offer: None,
            service_grant: None,
            advertisement: None,
            next_echo: 0,
            confirmed: None,
        })
    }
}

impl Session {
    fn open(
        &mut self,
        p: &Packet<'_>,
        now: Instant,
        managed: bool,
    ) -> Result<(Vec<u8>, Option<PathEcho>)> {
        if p.token != self.token
            || now.duration_since(self.created) > LIFE
            || p.sequence == u64::MAX
        {
            return Err(Error::Authentication);
        }
        let age = self.high.saturating_sub(p.sequence);
        if age >= 128 || (self.seen & (1u128 << age) != 0 && self.high >= p.sequence) {
            return Err(Error::Authentication);
        }
        let mut out = vec![0u8; p.body.len()];
        let n = self
            .state
            .read_message_with_additional_data(p.sequence, p.header, p.body, &mut out)?;
        if p.sequence > self.high {
            let shift = p.sequence - self.high;
            self.seen = if shift >= 128 { 0 } else { self.seen << shift };
            self.high = p.sequence;
        }
        self.seen |= 1u128 << age;
        out.truncate(n);
        // Only authenticated, replay-checked plaintext can set the
        // immutable offer. Never recover from an invalid offer by fallback.
        if self.rejected {
            return Err(Error::Denied);
        }
        if out.first() == Some(&AGREEMENT) {
            self.rejected = true;
            let bytes: [u8; 17] = out[1..].try_into().map_err(|_| Error::Packet)?;
            let selected = Offer::peer().negotiate(&bytes)?;
            if self.offer.is_some_and(|(old, _)| old != bytes) {
                return Err(Error::Denied);
            }
            self.offer = Some((bytes, selected));
            self.rejected = false;
        }
        let mut echo = None;
        let extended = managed
            && match out.as_slice() {
                [0, 0..=1, ..] => out.len() == 18,
                [0, 2, ..] => out.len() == 34,
                _ => false,
            };
        if extended {
            let body = out.len() - 16;
            let (token, seq) = out[body..].split_at(8);
            echo = Some(PathEcho {
                token: token.try_into().map_err(|_| Error::Packet)?,
                sequence: u64::from_be_bytes(seq.try_into().map_err(|_| Error::Packet)?),
            });
            out.truncate(body);
        }
        let grant = matches!(out.as_slice(), [0, 2, ..] if out.len() == 18);
        if (grant || matches!(out.as_slice(), [0, 0..=1]))
            && self
                .advertisement
                .is_none_or(|(seq, _, _)| p.sequence > seq)
        {
            self.advertisement = Some((p.sequence, out[1] != 0, now));
            self.service_grant = if grant {
                let key = out[2..].try_into().map_err(|_| Error::Packet)?;
                out[2..].fill(0);
                Some(Zeroizing::new(key))
            } else {
                None
            };
        }
        Ok((out, echo))
    }
}

#[derive(Default)]
pub(super) struct Link {
    private_direct: bool,
    opening: Option<Opening>,
    offered: Option<Session>,
    inbound: Option<Session>,
    outbound: Option<Session>,
    last_seen: Option<Instant>,
    last_ping: Option<Instant>,
    last_offer: Option<Instant>,
    handshake_ms: Option<u64>,
    // A confirmed inbound replacement can mean the peer lost both directions.
    // Renew the return path without discarding the still-usable outbound key.
    return_refresh: bool,
    awaiting_return: Option<Instant>,
}

pub(super) enum Event {
    Reply(Vec<u8>),
    Established(Instant),
    Data { bytes: Vec<u8>, newest: bool },
}

fn handshake(
    identity: &KeyHandle,
    peer: &Peer,
    token: Token,
    initiator: bool,
    private_direct: bool,
    now: Instant,
) -> Result<Opening> {
    let (from, to) = if initiator {
        (identity.id, peer.id)
    } else {
        (peer.id, identity.id)
    };
    let mut prologue = header(from, to, token, 0, 0);
    if private_direct {
        prologue.extend_from_slice(MANAGED_UDP_PROLOGUE);
    }
    let builder = identity
        .handshake()?
        .remote_public_key(&peer.key)?
        .prologue(&prologue)?;
    let state = if initiator {
        builder.build_initiator()?
    } else {
        builder.build_responder()?
    };
    Ok(Opening {
        token,
        state,
        created: now,
    })
}

fn send_hello(from: Id, to: Id, opening: &mut Opening, kind: u8) -> Result<Vec<u8>> {
    let mut frame = header(from, to, opening.token, 0, kind);
    frame.resize(HEADER + 48, 0);
    if opening.state.write_message(&[], &mut frame[HEADER..])? != 48 {
        return Err(Error::Packet);
    }
    Ok(frame)
}

impl Link {
    pub fn managed_path() -> Self {
        Self {
            private_direct: true,
            ..Self::default()
        }
    }

    fn interval(&self) -> Duration {
        if self.private_direct {
            Duration::from_secs(2)
        } else {
            PING
        }
    }

    pub fn service_grant(&self, now: Instant) -> Option<&Zeroizing<[u8; 16]>> {
        self.gateway(now).then_some(())?;
        self.inbound.as_ref()?.service_grant.as_ref()
    }

    pub fn announce(&mut self) {
        self.last_ping = None;
    }

    #[cfg(feature = "channel")]
    pub(crate) fn clear_outbound(&mut self) {
        self.outbound = None;
        self.opening = None;
        self.last_ping = None;
    }

    pub fn rejected(&self) -> bool {
        self.inbound.as_ref().is_some_and(|s| s.rejected)
    }

    pub fn selection(&self, now: Instant) -> Option<Selection> {
        let s = self.inbound.as_ref()?;
        if s.rejected || now.duration_since(s.created) >= LIFE {
            return None;
        }
        s.offer.map(|(_, selected)| selected)
    }

    pub fn v4(&self, now: Instant) -> bool {
        self.selection(now)
            .is_some_and(|s| s.version(Protocol::Mesh) == Some(4))
    }
    pub fn permits(&self, strict: bool, tag: u8, now: Instant) -> bool {
        if self.inbound.as_ref().is_some_and(|s| s.rejected) {
            return false;
        }
        if matches!(tag, super::PROBE | super::SAMPLE) {
            return self.v4(now);
        }
        if matches!(
            tag,
            super::members::INTEREST | super::members::APPLIED | super::members::DELTA
        ) {
            return self
                .selection(now)
                .is_some_and(|s| matches!(s.version(Protocol::Mesh), Some(3..=4)));
        }
        if tag == super::DIRECTORY_PAGE {
            return self
                .selection(now)
                .is_some_and(|s| matches!(s.version(Protocol::Mesh), Some(2..=4)));
        }
        match self.selection(now) {
            None => !strict && self.inbound.as_ref().is_none_or(|s| s.offer.is_none()),
            Some(selected) => {
                tag != 11 || matches!(selected.version(Protocol::Channel), Some(1..=4))
            }
        }
    }

    // A separate encrypted control datagram preserves all existing v1 frames.
    pub fn offer(&mut self, from: Id, to: Id, now: Instant) -> Option<Vec<u8>> {
        let session = self.outbound.as_mut()?;
        if self.last_ping != Some(now) || session.next_offer.is_some_and(|at| at > now) {
            return None;
        }
        session.next_offer = now.checked_add(if now.duration_since(session.created) < PING * 3 {
            PING
        } else {
            PING * 6
        });
        let mut plain = [AGREEMENT; 18];
        plain[1..].copy_from_slice(&Offer::peer().encode());
        self.seal(from, to, &plain, now).ok()
    }

    pub fn live(&self, now: Instant) -> bool {
        self.last_seen
            .is_some_and(|last| now.duration_since(last) < self.interval() * 3)
            && self.outbound.as_ref().is_some_and(|s| {
                now.duration_since(s.created) < LIFE
                    && (!self.private_direct
                        || s.confirmed
                            .is_some_and(|at| now.duration_since(at) < self.interval() * 3))
            })
    }

    pub fn gateway(&self, now: Instant) -> bool {
        self.live(now)
            && self
                .inbound
                .as_ref()
                .and_then(|s| s.advertisement)
                .is_some_and(|(_, enabled, at)| enabled && now.duration_since(at) < PING * 3)
    }

    pub fn latency(&self, now: Instant) -> Option<u64> {
        self.handshake_ms.filter(|_| self.live(now))
    }

    pub fn tick(
        &mut self,
        identity: &KeyHandle,
        peer: &Peer,
        now: Instant,
        advertisement: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        let refresh = self.return_refresh
            || self.outbound.as_ref().is_none_or(|s| {
                now.duration_since(s.created) >= LIFE - PING * 3
                    || (!self.live(now) && now.duration_since(s.created) > self.interval())
            });
        if refresh
            && self
                .opening
                .as_ref()
                .is_none_or(|o| now.duration_since(o.created) >= RETRY)
        {
            let mut opening = handshake(identity, peer, random()?, true, self.private_direct, now)?;
            let bytes = send_hello(identity.id, peer.id, &mut opening, 0)?;
            self.opening = Some(opening);
            return Ok(Some(bytes));
        }
        if self.outbound.is_some()
            && self
                .last_ping
                .is_none_or(|last| now.duration_since(last) >= self.interval())
        {
            self.last_ping = Some(now);
            if self.private_direct
                && let Some(inbound) = &self.inbound
            {
                let mut message = Zeroizing::new(Vec::with_capacity(advertisement.len() + 16));
                message.extend_from_slice(advertisement);
                message.extend_from_slice(&inbound.token);
                message.extend_from_slice(&inbound.high.to_be_bytes());
                return self.seal(identity.id, peer.id, &message, now).map(Some);
            }
            return self
                .seal(identity.id, peer.id, advertisement, now)
                .map(Some);
        }
        Ok(None)
    }

    pub fn seal(&mut self, from: Id, to: Id, data: &[u8], now: Instant) -> Result<Vec<u8>> {
        if data.len() + HEADER + 16 > MAX {
            return Err(Error::Packet);
        }
        let s = self.outbound.as_mut().ok_or(Error::Unavailable)?;
        if now.duration_since(s.created) > LIFE {
            return Err(Error::Unavailable);
        }
        let nonce = s.high;
        s.high = nonce.checked_add(1).ok_or(Error::State)?;
        let mut bytes = header(from, to, s.token, nonce, 2);
        bytes.resize(HEADER + data.len() + 16, 0);
        let (ad, cipher) = bytes.split_at_mut(HEADER);
        s.state
            .write_message_with_additional_data(nonce, ad, data, cipher)?;
        Ok(bytes)
    }

    pub fn receive(
        &mut self,
        identity: &KeyHandle,
        peer: &Peer,
        p: &Packet<'_>,
        now: Instant,
    ) -> Result<Event> {
        match p.kind {
            0 if p.sequence == 0 && p.body.len() == 48 => {
                if self
                    .last_offer
                    .is_some_and(|last| now.duration_since(last) < Duration::from_millis(200))
                {
                    return Err(Error::Capacity);
                }
                self.last_offer = Some(now);
                let mut opening =
                    handshake(identity, peer, p.token, false, self.private_direct, now)?;
                if opening.state.read_message(p.body, &mut [0; 48])? != 0 {
                    return Err(Error::Packet);
                }
                let frame = send_hello(identity.id, peer.id, &mut opening, 1)?;
                self.offered = Some(opening.established(now)?);
                Ok(Event::Reply(frame))
            }
            1 if p.sequence == 0 && p.body.len() == 48 => {
                let opening = self
                    .opening
                    .as_mut()
                    .filter(|o| o.token == p.token && now.duration_since(o.created) < RETRY)
                    .ok_or(Error::Authentication)?;
                if opening.state.read_message(p.body, &mut [0; 48])? != 0 {
                    return Err(Error::Packet);
                }
                let requested_at = opening.created;
                self.handshake_ms = Some(now.duration_since(requested_at).as_millis() as u64);
                // A locally initiated renewal can itself elicit a return
                // handshake. Consume that response without starting a loop.
                self.awaiting_return =
                    if !self.return_refresh && self.outbound.is_some() && self.inbound.is_some() {
                        now.checked_add(RETRY)
                    } else {
                        None
                    };
                self.return_refresh = false;
                self.outbound = Some(self.opening.take().ok_or(Error::State)?.established(now)?);
                self.last_ping = None;
                Ok(Event::Established(requested_at))
            }
            2 => {
                let (bytes, echo) = if let Some(active) =
                    self.inbound.as_mut().filter(|s| s.token == p.token)
                {
                    active.open(p, now, self.private_direct)?
                } else {
                    let body = self.offered.as_mut().ok_or(Error::Authentication)?.open(
                        p,
                        now,
                        self.private_direct,
                    )?;
                    let reciprocal = self.awaiting_return.take().is_some_and(|until| now < until);
                    if self.inbound.is_some()
                        && self.outbound.is_some()
                        && self.opening.is_none()
                        && !reciprocal
                    {
                        self.return_refresh = true;
                    }
                    self.inbound = self.offered.take();
                    if self.private_direct {
                        self.last_ping = None;
                        if let Some(outbound) = &mut self.outbound {
                            outbound.confirmed = None;
                        }
                    }
                    body
                };
                if let (Some(echo), Some(outbound)) = (echo, &mut self.outbound)
                    && outbound.token == echo.token
                    && echo.sequence < outbound.high
                    && echo.sequence >= outbound.next_echo
                {
                    outbound.next_echo = echo.sequence + 1;
                    outbound.confirmed = Some(now);
                }
                let newest = self.inbound.as_ref().is_some_and(|s| s.high == p.sequence);
                if newest {
                    self.last_seen = Some(now);
                }
                Ok(Event::Data { bytes, newest })
            }
            _ => Err(Error::Packet),
        }
    }
}
