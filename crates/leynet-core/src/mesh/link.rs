//! Independent directional `Noise_KK` links (`LNM1`).
//!
//! Separating the two directions removes simultaneous-open races and lets both
//! NATs acquire UDP mappings. Replacing a receive key requires confirmation
//! with the first authenticated transport packet.
//!
//! Handshake frames carry each side's protocol offer, so a session cannot
//! exist without an agreed revision. A MAC keyed by the pair's static secret
//! rejects forged frames before any Noise work or rate limit is charged, and
//! an increasing initiation stamp keeps replays from displacing a live attempt.

use std::time::Duration;
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
use std::time::SystemTime;

use hmac::{Hmac, Mac};
use sha2::Sha256;
use snow::{HandshakeState, StatelessTransportState};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use super::Peer;
use crate::compat::{Offer, Protocol, Selection};
use crate::identity::{Id, KeyHandle};
use crate::{Error, Instant, Result, random};

pub(super) const HEADER: usize = 37;
pub const MAGIC: &[u8; 4] = crate::compat::Protocol::Mesh.magic();
const MANAGED_UDP_PROLOGUE: &[u8] = b"leynet/v1/managed-udp";
const LIFE: Duration = Duration::from_secs(300);
const RETRY: Duration = Duration::from_secs(3);
const PING: Duration = Duration::from_secs(10);
pub(super) const MAX: usize = 1690;
/// Ephemeral key, encrypted 17-byte offer and Noise tag.
const NOISE: usize = 32 + 17 + 16;
const TAG: usize = 16;
/// Complete size of either handshake frame.
#[cfg(test)]
pub(super) const HELLO: usize = HEADER + NOISE + TAG;
/// Time left for an answer once the peer is known to be present.
const HASTEN: Duration = Duration::from_millis(250);
/// Time for a direct session to prove itself before another handshake, which
/// starts the proof again. Outlasts the slowest answer, or one lost ping.
const PATIENCE: Duration = Duration::from_secs(5);
/// A peer's renewal this soon after ours answers it and needs none in return.
/// Two round trips and a half at the slowest pace a handshake allows.
const RECIPROCAL: Duration = Duration::from_secs(9);
/// Minimum spacing of authenticated initiations from one peer.
const SPACING: Duration = Duration::from_millis(200);
/// Fresh initiations allowed in one burst when a middlebox flushes queued retries.
const FRESH_BURST: u32 = 3;
/// A stale initiation cannot replace an unconfirmed attempt younger than this.
/// Keep it below RETRY so a peer whose clock went backwards still connects.
const SHELTER: Duration = Duration::from_secs(2);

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
    pub(super) sequence: u64,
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

fn header_bytes(from: Id, to: Id, token: Token, sequence: u64, kind: u8) -> [u8; HEADER] {
    let mut bytes = [0u8; HEADER];
    bytes[..4].copy_from_slice(MAGIC);
    bytes[4..12].copy_from_slice(from.as_bytes());
    bytes[12..20].copy_from_slice(to.as_bytes());
    bytes[20..28].copy_from_slice(&token);
    bytes[28..36].copy_from_slice(&sequence.to_be_bytes());
    bytes[36] = kind;
    bytes
}

/// Buffers that every packet reuses. Plaintext is erased after each use.
pub(super) struct Scratch {
    pub(super) plain: Box<[u8; MAX]>,
    /// A frame for another member, while it is sealed again for the relay.
    /// Absent during that step, like the next two during theirs.
    pub(super) relay: Option<Box<[u8; MAX]>>,
    /// What the relay delivered, and the frame inside it.
    pub(super) outer: Option<Box<[u8; MAX]>>,
    pub(super) inner: Option<Box<[u8; MAX]>>,
}

impl Default for Scratch {
    fn default() -> Self {
        let buffer = || Box::new([0; MAX]);
        Self {
            plain: buffer(),
            relay: Some(buffer()),
            outer: Some(buffer()),
            inner: Some(buffer()),
        }
    }
}

/// Drop guard that zeroizes only the exact decrypted bytes written into
/// a borrowed `[u8; MAX]` buffer on every normal or error exit path.
pub(super) struct PlainGuard<'a> {
    buf: &'a mut [u8; MAX],
    dirty: usize,
}

impl<'a> PlainGuard<'a> {
    pub(super) fn new(buf: &'a mut [u8; MAX]) -> Self {
        Self { buf, dirty: 0 }
    }

    pub(super) fn as_slice(&self, len: usize) -> &[u8] {
        &self.buf[..len]
    }
}

impl Drop for PlainGuard<'_> {
    fn drop(&mut self) {
        if self.dirty > 0 {
            self.buf[..self.dirty].zeroize();
        }
    }
}

struct Opening {
    token: Token,
    stamp: u64,
    state: HandshakeState,
    created: Instant,
}

struct Session {
    token: Token,
    state: StatelessTransportState,
    created: Instant,
    stamp: u64,
    selection: Selection,
    high: u64,
    seen: u128,
    service_grant: Option<Zeroizing<[u8; 16]>>,
    /// Without a sequence it comes from the session before this one.
    advertisement: Option<(Option<u64>, bool, Instant)>,
    next_echo: u64,
    confirmed: Option<Instant>,
    // Since when a confirmation is due.
    unproven: Instant,
}

impl Opening {
    fn established(self, selection: Selection, now: Instant) -> Result<Session> {
        Ok(Session {
            token: self.token,
            stamp: self.stamp,
            selection,
            state: self.state.into_stateless_transport_mode()?,
            created: now,
            high: 0,
            seen: 0,
            service_grant: None,
            advertisement: None,
            next_echo: 0,
            confirmed: None,
            unproven: now,
        })
    }
}

impl Session {
    fn open_into(
        &mut self,
        p: &Packet<'_>,
        now: Instant,
        managed: bool,
        scratch: &mut PlainGuard<'_>,
    ) -> Result<(usize, Option<PathEcho>)> {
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
        let n = self.state.read_message_with_additional_data(
            p.sequence,
            p.header,
            p.body,
            &mut scratch.buf[..p.body.len()],
        )?;
        scratch.dirty = scratch.dirty.max(n);
        if p.sequence > self.high {
            let shift = p.sequence - self.high;
            self.seen = if shift >= 128 { 0 } else { self.seen << shift };
            self.high = p.sequence;
        }
        self.seen |= 1u128 << age;
        let mut len = n;
        let mut echo = None;
        let extended = managed
            && match &scratch.buf[..len] {
                [0, 0..=1, ..] => len == 18,
                [0, 2, ..] => len == 34,
                _ => false,
            };
        if extended {
            let body = len - 16;
            let (token, seq) = scratch.buf[body..len].split_at(8);
            echo = Some(PathEcho {
                token: token.try_into().map_err(|_| Error::Packet)?,
                sequence: u64::from_be_bytes(seq.try_into().map_err(|_| Error::Packet)?),
            });
            len = body;
        }
        let grant = matches!(&scratch.buf[..len], [0, 2, ..] if len == 18);
        if (grant || matches!(&scratch.buf[..len], [0, 0..=1]))
            && self
                .advertisement
                .is_none_or(|(seq, _, _)| seq.is_none_or(|seq| p.sequence > seq))
        {
            self.advertisement = Some((Some(p.sequence), scratch.buf[1] != 0, now));
            self.service_grant = if grant {
                let key = scratch.buf[2..len].try_into().map_err(|_| Error::Packet)?;
                scratch.buf[2..len].zeroize();
                Some(Zeroizing::new(key))
            } else {
                None
            };
        }
        Ok((len, echo))
    }
}

#[derive(Default)]
pub(super) struct Link {
    private_direct: bool,
    // A roster has a link for every known peer. Allocate handshake and
    // transport state only for attempts in flight and established sessions.
    opening: Option<Box<Opening>>,
    // An unanswered attempt replaced early, and when to replace the current one.
    overtaken: Option<Box<Opening>>,
    hasten: Option<Instant>,
    offered: Option<Box<Session>>,
    // The attempt before it. A peer that retried early may use either answer.
    replaced: Option<Box<Session>>,
    inbound: Option<Box<Session>>,
    outbound: Option<Box<Session>>,
    /// The outbound session before the current one. The peer may not have seen
    /// the new one yet.
    former: Option<Token>,
    last_seen: Option<Instant>,
    last_ping: Option<Instant>,
    // Initiation stamps survive a path reset. The highest accepted remote
    // stamp fences replays, the highest local stamp keeps ours increasing.
    heard: u64,
    stamped: u64,
    accepted: Option<Instant>,
    fresh_debt: Duration,
    accepted_stale: Option<Instant>,
    incompatible: Option<Instant>,
    #[cfg(test)]
    pub(super) offer: Option<Offer>,
    handshake_ms: Option<u64>,
    // A confirmed inbound replacement can mean the peer lost both directions.
    // Renew the return path without discarding the still-usable outbound key.
    return_refresh: bool,
    // The same, but an attempt of ours was on its way and may renew that path.
    // It counts only if nobody answers the attempt.
    return_owed: bool,
    awaiting_return: Option<Instant>,
}

pub(super) enum Event {
    Reply(Vec<u8>),
    Established(Instant),
    Data {
        len: usize,
        /// No later frame of this session arrived first.
        newest: bool,
    },
}

/// Wall time only orders attempts across restarts. It grants no authority, and
/// a peer whose clock moved backwards still connects through the stale path.
pub(super) fn stamp(last: &mut u64, now: Instant) -> u64 {
    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    let wall = now.as_micros();
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    let wall = {
        let _ = now;
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()
            .and_then(|t| u64::try_from(t.as_micros()).ok())
            .unwrap_or_default()
    };
    *last = wall.max(last.saturating_add(1));
    *last
}

fn handshake(
    identity: &KeyHandle,
    peer: &Peer,
    (token, stamp): (Token, u64),
    initiator: bool,
    private_direct: bool,
    now: Instant,
) -> Result<Opening> {
    let (from, to) = if initiator {
        (identity.id, peer.id)
    } else {
        (peer.id, identity.id)
    };
    let mut prologue = [0u8; HEADER + MANAGED_UDP_PROLOGUE.len()];
    prologue[..HEADER].copy_from_slice(&header_bytes(from, to, token, stamp, 0));
    let prologue_slice = if private_direct {
        prologue[HEADER..].copy_from_slice(MANAGED_UDP_PROLOGUE);
        &prologue[..]
    } else {
        &prologue[..HEADER]
    };
    let builder = identity
        .handshake()?
        .remote_public_key(&peer.key)?
        .prologue(prologue_slice)?;
    let state = if initiator {
        builder.build_initiator()?
    } else {
        builder.build_responder()?
    };
    Ok(Opening {
        token,
        stamp,
        state,
        created: now,
    })
}

fn authenticator(key: &[u8; 32], frame: &[&[u8]]) -> Result<[u8; TAG]> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| Error::Configuration)?;
    for part in frame {
        mac.update(part);
    }
    let full = mac.finalize().into_bytes();
    full[..TAG].try_into().map_err(|_| Error::Configuration)
}

fn send_hello(
    identity: &KeyHandle,
    peer: &Peer,
    opening: &mut Opening,
    kind: u8,
    offer: Offer,
) -> Result<Vec<u8>> {
    let mut frame = vec![0u8; HEADER + NOISE + TAG];
    frame[..HEADER].copy_from_slice(&header_bytes(
        identity.id,
        peer.id,
        opening.token,
        opening.stamp,
        kind,
    ));
    if opening
        .state
        .write_message(&offer.encode(), &mut frame[HEADER..HEADER + NOISE])?
        != NOISE
    {
        return Err(Error::Packet);
    }
    let tag = authenticator(peer.gate(identity)?, &[&frame[..HEADER + NOISE]])?;
    frame[HEADER + NOISE..].copy_from_slice(&tag);
    Ok(frame)
}

/// Check the pair MAC before touching link state, then return the Noise body.
fn authentic<'a>(identity: &KeyHandle, peer: &Peer, p: &Packet<'a>) -> Result<&'a [u8]> {
    if p.body.len() != NOISE + TAG {
        return Err(Error::Packet);
    }
    let (body, tag) = p.body.split_at(NOISE);
    let expected = authenticator(peer.gate(identity)?, &[p.header, body])?;
    if !bool::from(expected.ct_eq(tag)) {
        return Err(Error::Authentication);
    }
    Ok(body)
}

fn remote_offer(opening: &mut Opening, body: &[u8]) -> Result<[u8; 17]> {
    let mut plain = [0; 17];
    if opening.state.read_message(body, &mut plain)? != plain.len() {
        return Err(Error::Packet);
    }
    Ok(plain)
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

    fn patience(&self) -> Duration {
        if self.private_direct { PATIENCE } else { PING }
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
        (self.opening, self.overtaken, self.hasten) = (None, None, None);
        self.last_ping = None;
    }

    /// Drop every session. Stamps survive so recorded initiations stay stale.
    pub fn reset(&mut self) {
        *self = Self {
            private_direct: self.private_direct,
            heard: self.heard,
            stamped: self.stamped,
            #[cfg(test)]
            offer: self.offer,
            ..Self::default()
        };
    }

    #[cfg(test)]
    pub(super) fn advance_heard(&mut self, stamp: u64) {
        self.heard = stamp;
    }

    fn local_offer(&self) -> Offer {
        #[cfg(test)]
        if let Some(offer) = self.offer {
            return offer;
        }
        Offer::peer()
    }

    /// The peer authenticated recently but shares no required revision.
    pub fn rejected(&self, now: Instant) -> bool {
        self.incompatible
            .is_some_and(|at| now.duration_since(at) < PING * 3)
    }

    /// Revisions agreed by the session that carries outgoing traffic.
    pub fn selection(&self, now: Instant) -> Option<Selection> {
        [&self.outbound, &self.inbound]
            .into_iter()
            .flatten()
            .find(|s| now.duration_since(s.created) < LIFE)
            .map(|s| s.selection)
    }

    pub fn permits(&self, tag: u8, now: Instant) -> bool {
        self.selection(now)
            .is_some_and(|s| tag != super::CHANNEL || s.version(Protocol::Channel).is_some())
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
        plain_scratch: &mut [u8; MAX],
    ) -> Result<Option<Vec<u8>>> {
        let refresh = self.return_refresh
            || self.return_owed
            || self.outbound.as_ref().is_none_or(|s| {
                now.duration_since(s.created) >= LIFE - PING * 3
                    || (!self.live(now) && now.duration_since(s.unproven) > self.patience())
            });
        if refresh
            && (self
                .opening
                .as_ref()
                .is_none_or(|o| now.duration_since(o.created) >= RETRY)
                || self.hasten.is_some_and(|at| now >= at))
        {
            // Still accept a late answer to the attempt this one overtakes.
            self.overtaken = self.hasten.take().and(self.opening.take());
            let attempt = (random()?, stamp(&mut self.stamped, now));
            let mut opening = handshake(identity, peer, attempt, true, self.private_direct, now)?;
            let bytes = send_hello(identity, peer, &mut opening, 0, self.local_offer())?;
            self.opening = Some(Box::new(opening));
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
                let mut suffix = [0u8; 16];
                suffix[..8].copy_from_slice(&inbound.token);
                suffix[8..].copy_from_slice(&inbound.high.to_be_bytes());
                return self
                    .seal(
                        (identity.id, peer.id),
                        [advertisement, &suffix],
                        now,
                        plain_scratch,
                    )
                    .map(Some);
            }
            return self
                .seal(
                    (identity.id, peer.id),
                    [&[], advertisement],
                    now,
                    plain_scratch,
                )
                .map(Some);
        }
        Ok(None)
    }

    /// Seals `parts`, one after the other, as one frame. `ends` is the sender and
    /// the recipient.
    pub fn seal(
        &mut self,
        ends: (Id, Id),
        parts: [&[u8]; 2],
        now: Instant,
        plain: &mut [u8; MAX],
    ) -> Result<Vec<u8>> {
        let mut out = [0; MAX];
        let len = self.seal_into(ends, parts, now, plain, &mut out)?;
        Ok(out[..len].to_vec())
    }

    /// Like [`Self::seal`], but writes to `out` and returns the length.
    pub fn seal_into(
        &mut self,
        (from, to): (Id, Id),
        [prefix, data]: [&[u8]; 2],
        now: Instant,
        plain: &mut [u8; MAX],
        out: &mut [u8; MAX],
    ) -> Result<usize> {
        let length = prefix.len().checked_add(data.len()).ok_or(Error::Packet)?;
        let total = length
            .checked_add(HEADER + 16)
            .filter(|&n| n <= MAX)
            .ok_or(Error::Packet)?;
        let s = self.outbound.as_mut().ok_or(Error::Unavailable)?;
        if now.duration_since(s.created) > LIFE {
            return Err(Error::Unavailable);
        }
        let nonce = s.high;
        s.high = nonce.checked_add(1).ok_or(Error::State)?;
        let (header, cipher) = out[..total].split_at_mut(HEADER);
        header.copy_from_slice(&header_bytes(from, to, s.token, nonce, 2));
        if prefix.is_empty() {
            s.state
                .write_message_with_additional_data(nonce, header, data, cipher)?;
        } else {
            let plain = &mut plain[..length];
            plain[..prefix.len()].copy_from_slice(prefix);
            plain[prefix.len()..].copy_from_slice(data);
            let sealed = s
                .state
                .write_message_with_additional_data(nonce, header, plain, cipher);
            plain.zeroize();
            sealed?;
        }
        Ok(total)
    }

    pub fn receive_into(
        &mut self,
        identity: &KeyHandle,
        peer: &Peer,
        p: &Packet<'_>,
        now: Instant,
        scratch: &mut PlainGuard<'_>,
    ) -> Result<Event> {
        match p.kind {
            0 => {
                let body = authentic(identity, peer, p)?;
                let fresh = p.sequence > self.heard;
                if fresh {
                    // Allow a small burst of strictly newer initiations so queued
                    // retries released together by a NAT/firewall still answer the
                    // active attempt, while keeping the sustained rate at 1/SPACING.
                    let debt = self.accepted.map_or(Duration::ZERO, |last| {
                        self.fresh_debt.saturating_sub(now.duration_since(last))
                    });
                    if debt + SPACING > SPACING * FRESH_BURST {
                        return Err(Error::Capacity);
                    }
                    self.fresh_debt = debt + SPACING;
                    self.accepted = Some(now);
                } else {
                    // Either a replay, or a peer whose clock moved backwards.
                    // Never let it displace an attempt that may still confirm.
                    if self
                        .offered
                        .as_ref()
                        .is_some_and(|s| now.duration_since(s.created) < SHELTER)
                    {
                        return Err(Error::Authentication);
                    }
                    if self
                        .accepted_stale
                        .is_some_and(|last| now.duration_since(last) < SPACING)
                    {
                        return Err(Error::Capacity);
                    }
                    self.accepted_stale = Some(now);
                }
                // The peer is there now. An attempt it has not answered may
                // have come too early, so do not wait out the whole retry.
                if self.opening.is_some()
                    && self
                        .overtaken
                        .as_ref()
                        .is_none_or(|o| now.duration_since(o.created) >= RETRY)
                {
                    self.hasten.get_or_insert(now + HASTEN);
                }
                let attempt = (p.token, p.sequence);
                let mut opening =
                    handshake(identity, peer, attempt, false, self.private_direct, now)?;
                let offer = remote_offer(&mut opening, body)?;
                self.heard = self.heard.max(p.sequence);
                let local = self.local_offer();
                // Always answer an authentic peer. It learns why no session
                // follows from our offer instead of retrying in the dark.
                let frame = send_hello(identity, peer, &mut opening, 1, local)?;
                match local.negotiate(&offer) {
                    Ok(selection) => {
                        let session = opening.established(selection, now)?;
                        self.replaced = self.offered.replace(Box::new(session));
                    }
                    Err(_) => self.incompatible = Some(now),
                }
                Ok(Event::Reply(frame))
            }
            1 => {
                let body = authentic(identity, peer, p)?;
                let local = self.local_offer();
                let answered = |o: &Opening| {
                    o.token == p.token
                        && o.stamp == p.sequence
                        && now.duration_since(o.created) < RETRY
                };
                let slot = if self.overtaken.as_deref().is_some_and(answered) {
                    &mut self.overtaken
                } else {
                    &mut self.opening
                };
                let opening = slot
                    .as_mut()
                    .filter(|o| answered(o))
                    .ok_or(Error::Authentication)?;
                let offer = remote_offer(opening, body)?;
                let selection = match local.negotiate(&offer) {
                    Ok(selection) => selection,
                    Err(e) => {
                        self.incompatible = Some(now);
                        return Err(e);
                    }
                };
                let opening = slot.take().ok_or(Error::State)?;
                (self.opening, self.overtaken, self.hasten) = (None, None, None);
                let requested_at = opening.created;
                self.handshake_ms = Some(now.duration_since(requested_at).as_millis() as u64);
                // A locally initiated renewal can itself elicit a return
                // handshake. Consume that response without starting a loop.
                self.awaiting_return =
                    if !self.return_refresh && self.outbound.is_some() && self.inbound.is_some() {
                        now.checked_add(RECIPROCAL)
                    } else {
                        None
                    };
                (self.return_refresh, self.return_owed) = (false, false);
                self.incompatible = None;
                let mut session = opening.established(selection, now)?;
                if let Some(before) = &self.outbound {
                    self.former = Some(before.token);
                    // The answer took the same path. What proved it lately
                    // still counts until the next proof is due.
                    session.confirmed = before.confirmed;
                }
                self.outbound = Some(Box::new(session));
                self.last_ping = None;
                Ok(Event::Established(requested_at))
            }
            2 => {
                let (len, echo) = if let Some(active) =
                    self.inbound.as_mut().filter(|s| s.token == p.token)
                {
                    active.open_into(p, now, self.private_direct, scratch)?
                } else {
                    let early = self.replaced.as_ref().is_some_and(|s| s.token == p.token);
                    let slot = if early {
                        &mut self.replaced
                    } else {
                        &mut self.offered
                    };
                    let body = slot.as_mut().ok_or(Error::Authentication)?.open_into(
                        p,
                        now,
                        self.private_direct,
                        scratch,
                    )?;
                    let reciprocal = self.awaiting_return.take().is_some_and(|until| now < until);
                    if self.inbound.is_some() && self.outbound.is_some() && !reciprocal {
                        match self.opening {
                            Some(_) => self.return_owed = true,
                            None => self.return_refresh = true,
                        }
                    }
                    let before = self.inbound.take();
                    if early {
                        self.inbound = self.replaced.take();
                    } else {
                        self.inbound = self.offered.take();
                        self.replaced = None;
                        // Confirmation proves this attempt is live. Follow its
                        // stamp even when the peer's clock moved backwards.
                        if let Some(session) = &self.inbound {
                            self.heard = session.stamp;
                        }
                    }
                    // What the peer announced holds until its next heartbeat.
                    if let (Some(before), Some(session)) = (before, &mut self.inbound)
                        && session.advertisement.is_none()
                    {
                        session.advertisement =
                            before.advertisement.map(|(_, on, at)| (None, on, at));
                        session.service_grant = before.service_grant;
                    }
                    self.incompatible = None;
                    if self.private_direct {
                        self.last_ping = None;
                        // A peer that renews its key still knows a session of
                        // ours. It names it in a heartbeat, or sends data, which
                        // takes a proven path. After a restart it knows none.
                        let renewal = match &body.1 {
                            Some(echo) => [self.outbound.as_ref().map(|s| s.token), self.former]
                                .contains(&Some(echo.token)),
                            None => scratch.as_slice(body.0).first() != Some(&0),
                        };
                        if !renewal && let Some(outbound) = &mut self.outbound {
                            outbound.confirmed = None;
                            outbound.unproven = now;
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
                Ok(Event::Data { len, newest })
            }
            _ => Err(Error::Packet),
        }
    }
}
