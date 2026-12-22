//! Managed directory mode: a member delegates roster authority to one pinned
//! owner. Learned members travel inside the owner's Noise link and expire on
//! disconnect or after 24 seconds without renewal.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use super::{Access, Action, Contact, Datagram, Entry, LIMIT, Link, Mesh, Peer};
use crate::identity::{Id, format_contact_card};
use crate::{Error, Result, random};

pub(super) const DIRECTORY: u8 = 9;
const LEASE: Duration = Duration::from_secs(24);

#[derive(Default)]
pub(super) enum Directory {
    #[default]
    None,
    Owner {
        next: Option<Instant>,
    },
    Member {
        owner: Id,
        until: Option<Instant>,
    },
}

impl Directory {
    pub(super) fn authorized(&self, now: Instant) -> bool {
        match self {
            Self::Member { until, .. } => until.is_some_and(|deadline| now < deadline),
            _ => true,
        }
    }
}

fn grant(tag: u8) -> Result<Access> {
    match tag {
        0 => Ok(Access::Full),
        1 => Ok(Access::Services),
        2 => Ok(Access::Packets),
        _ => Err(Error::Packet),
    }
}

impl Mesh {
    fn withdraw_invalid_grant(&mut self) {
        if let Some(id) = self.shared
            && !self
                .peers
                .get(&id)
                .is_some_and(|entry| entry.peer.contact.access.service())
        {
            self.shared = None;
            self.service_grant = None;
        }
    }

    /// Reset a peer's primary transport session and advance its `path_revision`.
    pub fn reset_peer_path(&mut self, id: Id) {
        if let Some(entry) = self.peers.get_mut(&id) {
            entry.link = Link::default();
            entry.path_revision = entry.path_revision.wrapping_add(1);
            if entry.shortcut.is_none() {
                entry.learned = None;
            }
        }
        self.requests.retain(|(a, b), _| *a != id && *b != id);
        self.relay_requests.retain(|(a, b), _| *a != id && *b != id);
        match &mut self.directory {
            Directory::Member { owner, until }
                if *owner == id
                    && !self
                        .peers
                        .get(&id)
                        .is_some_and(|p| p.use_direct(Instant::now())) =>
            {
                self.peers.retain(|member, _| *member == id);
                *until = None;
            }
            Directory::Owner { next } => *next = None,
            _ => {}
        }
    }

    /// Update the live roster of a managed owner while preserving active Noise
    /// sessions and virtual interfaces for every unaffected member.
    pub fn replace_members(&mut self, mut next: Mesh) -> Result<()> {
        if self.policy != super::HostPolicy::Standard
            || !matches!(self.directory, Directory::Owner { .. })
            || self.id() != next.id()
            || self.config.address_plan != next.config.address_plan
        {
            return Err(Error::Denied);
        }
        for (&id, entry) in &mut next.peers {
            if let Some(mut old) = self.peers.remove(&id)
                && old.peer.key == entry.peer.key
            {
                old.peer.contact = entry.peer.contact.clone();
                *entry = old;
            } else {
                entry.shortcut = Some(Box::new(Link::managed_path()));
            }
        }
        self.peers = next.peers;
        #[cfg(feature = "channel")]
        self.app_scopes.retain(|id, _| self.peers.contains_key(id));
        self.withdraw_invalid_grant();
        self.requests
            .retain(|(a, b), _| self.peers.contains_key(a) && self.peers.contains_key(b));
        self.relay_requests
            .retain(|(a, b), _| self.peers.contains_key(a) && self.peers.contains_key(b));
        self.directory = Directory::Owner { next: None };
        self.next_hints = None;
        Ok(())
    }

    /// Configure this mesh as a managed owner publishing rosters to admitted members.
    pub fn set_managed_owner(&mut self) -> Result<()> {
        self.set_directory(None)
    }

    /// Configure this mesh as a managed member pinned to `owner`.
    pub fn set_managed_member(&mut self, owner: Id) -> Result<()> {
        self.set_directory(Some(owner))
    }

    pub(super) fn set_directory(&mut self, owner: Option<Id>) -> Result<()> {
        if self.policy != super::HostPolicy::Standard {
            return Err(Error::Denied);
        }
        self.path_epoch = random()?;
        for entry in self.peers.values_mut() {
            entry.shortcut = Some(Box::new(Link::managed_path()));
        }
        self.directory = if let Some(id) = owner {
            if self.peers.len() != 1 || !self.peers.contains_key(&id) {
                return Err(Error::Denied);
            }
            Directory::Member {
                owner: id,
                until: None,
            }
        } else {
            self.config.relay = true;
            Directory::Owner { next: None }
        };
        Ok(())
    }

    pub(super) fn roster(&mut self, from: Id, body: &[u8], now: Instant) -> Result<Action> {
        let Directory::Member { owner, .. } = self.directory else {
            return Err(Error::Denied);
        };
        let (&scope, body) = body.split_first().ok_or(Error::Packet)?;
        let role = grant(scope)?;
        if self.policy != super::HostPolicy::Standard
            && (role != Access::Packets || !body.is_empty())
        {
            self.directory = Directory::Member { owner, until: None };
            return Err(Error::Denied);
        }
        if from != owner || !body.len().is_multiple_of(33) || body.len() > 33 * (LIMIT - 1) {
            return Err(Error::Denied);
        }
        let plan = &self.config.address_plan;
        let mut keys = BTreeMap::new();
        for bytes in body.chunks_exact(33) {
            let key: [u8; 32] = bytes[1..].try_into().map_err(|_| Error::Packet)?;
            let id = Id::of_public_key(&key);
            let access = grant(bytes[0])?;
            if id == self.id() || id == owner || keys.contains_key(&id) {
                return Err(Error::Denied);
            }
            let contact = Contact {
                name: format!("Peer {}", &id.text()[12..]),
                card: format_contact_card(&key),
                endpoint: None,
                access,
                automatic: false,
                via: Some(owner.text()),
                meet: None,
            };
            if [self.id(), owner]
                .into_iter()
                .chain(keys.keys().copied())
                .any(|other| {
                    plan.mac_of(other) == plan.mac_of(id) || plan.ipv4_of(other) == plan.ipv4_of(id)
                })
            {
                return Err(Error::Configuration);
            }
            keys.insert(id, contact);
        }
        let mut incoming = Vec::new();
        for (&id, c) in &keys {
            if self
                .peers
                .get(&id)
                .is_none_or(|e| e.peer.contact.card != c.card || e.peer.contact.access != c.access)
            {
                incoming.push(Peer::parse(c.clone(), &self.identity)?);
            }
        }
        self.peers
            .get_mut(&owner)
            .ok_or(Error::Denied)?
            .peer
            .contact
            .access = role;
        self.peers
            .retain(|id, _| *id == owner || keys.contains_key(id));
        for peer in incoming {
            let mut entry = Box::new(Entry::new(peer));
            entry.shortcut = Some(Box::new(Link::managed_path()));
            self.peers.insert(entry.peer.id, entry);
            self.next_hints = None;
        }
        let was_authorized = self.directory.authorized(now);
        self.withdraw_invalid_grant();
        self.directory = Directory::Member {
            owner,
            until: Some(now + LEASE),
        };
        if !was_authorized && (self.gateway || self.shared.is_some()) {
            for entry in self.peers.values_mut() {
                entry.link.announce();
                if let Some(link) = &mut entry.shortcut {
                    link.announce();
                }
            }
        }
        Ok(Action::None)
    }

    pub(super) fn refresh_roster(&mut self, now: Instant, output: &mut Vec<Datagram>) {
        match &mut self.directory {
            Directory::None => return,
            Directory::Member { owner, until } => {
                if until.is_some_and(|deadline| now >= deadline)
                    || self
                        .peers
                        .get(owner)
                        .is_none_or(|e| !e.selected(now).live(now))
                {
                    self.peers.retain(|id, _| id == owner);
                    *until = None;
                }
                return;
            }
            Directory::Owner { next } => {
                if next.is_some_and(|t| now < t) {
                    return;
                }
                *next = Some(now + Duration::from_secs(4));
            }
        }
        let online = self
            .peers
            .iter()
            .filter(|(_, p)| p.selected(now).live(now))
            .map(|(&id, p)| (id, p.peer.key, p.peer.contact.access))
            .collect::<Vec<_>>();
        for &(target, _, access) in &online {
            let mut body = vec![match access {
                Access::Full => 0,
                Access::Services => 1,
                Access::Packets => 2,
            }];
            for &(id, pk, mode) in &online {
                if id == target {
                    continue;
                }
                let scope = match (mode, access) {
                    (Access::Services, Access::Packets) | (Access::Packets, Access::Services) => {
                        continue;
                    }
                    (Access::Services, _) | (_, Access::Services) => 1,
                    (Access::Packets, _) | (_, Access::Packets) => 2,
                    _ => 0,
                };
                body.push(scope);
                body.extend_from_slice(&pk);
            }
            if let Ok(packet) = self.envelope(target, DIRECTORY, &body, now) {
                output.push(packet);
            }
        }
    }
}
