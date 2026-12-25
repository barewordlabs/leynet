//! Reciprocal peer introduction and explicit one-hop relay authorization.

use crate::Instant;
use std::net::SocketAddr;
use std::time::Duration;

use super::{ENDPOINT, Mesh, ReceivedAction, validate_endpoint};
use crate::identity::Id;
use crate::{Error, Result};

impl Mesh {
    fn observed(&self, id: Id, now: Instant) -> Result<SocketAddr> {
        let entry = self.peers.get(&id).ok_or(Error::Denied)?;
        if entry.peer.via.is_some() || entry.peer.meet.is_some() || !entry.selected(now).live(now) {
            return Err(Error::Denied);
        }
        if self.is_managed() {
            return entry.peer.contact.endpoint.ok_or(Error::Unavailable);
        }
        entry.learned.map(|(a, _)| a).ok_or(Error::Unavailable)
    }

    pub(super) fn reciprocal_relay(&mut self, from: Id, to: Id, now: Instant) -> Result<bool> {
        self.observed(from, now)?;
        self.observed(to, now)?;
        self.relay_requests.insert((from, to), now);
        Ok(self
            .relay_requests
            .get(&(to, from))
            .is_some_and(|at| now.saturating_duration_since(*at) < Duration::from_secs(30)))
    }

    pub(super) fn introduce(&mut self, a: Id, body: &[u8], now: Instant) -> Result<ReceivedAction> {
        let b = Id::from_bytes(body.try_into().map_err(|_| Error::Packet)?);
        if a == b {
            return Err(Error::Denied);
        }
        let addr_a = self.observed(a, now)?;
        let addr_b = self.observed(b, now)?;
        if addr_a == addr_b || addr_a.is_ipv4() != addr_b.is_ipv4() {
            return Err(Error::Denied);
        }
        if !self
            .requests
            .remove(&(b, a))
            .is_some_and(|at| now.saturating_duration_since(at) < Duration::from_secs(10))
        {
            self.requests.insert((a, b), now);
            return Ok(ReceivedAction::None);
        }
        self.requests.remove(&(a, b));
        let encode = |id: Id, addr: SocketAddr| {
            let mut payload = id.as_bytes().to_vec();
            payload.extend(addr.to_string().bytes());
            payload
        };
        Ok(ReceivedAction::Introduce(
            self.envelope(a, ENDPOINT, &encode(b, addr_b), now)?,
            self.envelope(b, ENDPOINT, &encode(a, addr_a), now)?,
        ))
    }

    pub(super) fn candidate(
        &mut self,
        helper: Id,
        body: &[u8],
        now: Instant,
    ) -> Result<ReceivedAction> {
        let (id, data) = body.split_first_chunk::<8>().ok_or(Error::Packet)?;
        let peer = self
            .peers
            .get_mut(&Id::from_bytes(*id))
            .ok_or(Error::Denied)?;
        if peer.helper() != Some(helper)
            || peer.learned.is_some()
            || peer
                .asked
                .is_none_or(|at| now.saturating_duration_since(at) >= Duration::from_secs(10))
        {
            return Err(Error::Denied);
        }
        let addr: SocketAddr = std::str::from_utf8(data)
            .map_err(|_| Error::Packet)?
            .parse()
            .map_err(|_| Error::Packet)?;
        validate_endpoint(addr)?;
        peer.asked = None;
        peer.candidate = Some((addr, now));
        Ok(ReceivedAction::None)
    }
}
