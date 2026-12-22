//! Managed directory mode: a member delegates roster authority to one pinned
//! owner. Learned members travel inside the owner's Noise link and expire on
//! disconnect or after 24 seconds without renewal.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use super::{Access, Action, Contact, Datagram, Entry, LIMIT, Link, Mesh, Peer};
use crate::identity::{Id, format_contact_card};
use crate::{Error, Result, random};

pub(super) const DIRECTORY: u8 = 9;
pub(super) const DIRECTORY_PAGE: u8 = 13;
pub(super) const DELTA: u8 = 14;
pub(super) const APPLIED: u8 = 15;
pub(super) const INTEREST: u8 = 16;
const PAGE: usize = 31;

/// Symmetric owner-selected discovery edges. Absent entries see only the owner.
#[derive(Default, Clone, PartialEq, Eq)]
pub struct Interests {
    edges: BTreeMap<Id, BTreeSet<Id>>,
    count: usize,
}
impl Interests {
    pub fn connect(&mut self, a: Id, b: Id) -> Result<()> {
        if a == b {
            return Err(Error::Configuration);
        }
        if self.contains(a, b) {
            return Ok(());
        }
        if self.count >= LIMIT * 8
            || self.edges.len()
                + usize::from(!self.edges.contains_key(&a))
                + usize::from(!self.edges.contains_key(&b))
                > LIMIT
        {
            return Err(Error::Capacity);
        }
        self.edges.entry(a).or_default().insert(b);
        self.edges.entry(b).or_default().insert(a);
        self.count += 1;
        Ok(())
    }
    pub fn pairs(&self) -> impl Iterator<Item = (Id, Id)> + '_ {
        self.edges.iter().flat_map(|(&id, set)| {
            set.range((std::ops::Bound::Excluded(id), std::ops::Bound::Unbounded))
                .map(move |&other| (id, other))
        })
    }
    pub fn contains(&self, a: Id, b: Id) -> bool {
        self.edges.get(&a).is_some_and(|s| s.contains(&b))
    }
}
impl Mesh {
    pub fn set_interests(&mut self, edges: Option<std::sync::Arc<Interests>>) -> Result<()> {
        if !matches!(self.directory, Directory::Owner { .. })
            || self.policy != super::HostPolicy::Standard
        {
            return Err(Error::Denied);
        }
        self.interests = edges;
        self.publication = Publication::default();
        self.directory = Directory::Owner { next: None };
        self.relay_requests.clear();
        Ok(())
    }
}
type View = BTreeMap<Id, ([u8; 32], Access)>;

#[derive(Default)]
pub(super) struct Publication {
    pub(super) current: Option<[u8; 8]>,
    previous: View,
    acknowledged: BTreeSet<Id>,
    // One sorted projection per permission class. A cursor skips the
    // recipient's own entry without allocating another directory.
    views: [Vec<(Id, u8, [u8; 32])>; 3],
    pending: std::collections::VecDeque<Cursor>,
}
#[cfg(test)]
impl Publication {
    // Supply a large immutable projection without keeping a process per
    // peer. Use the actual scheduler, packet encoder and established links.
    pub(super) fn queue_fixture(&mut self, target: Id, keys: BTreeMap<Id, [u8; 32]>) {
        self.current = Some([7; 8]);
        self.views[0] = keys.into_iter().map(|(id, key)| (id, 0, key)).collect();
        let skip = self.views[0]
            .binary_search_by_key(&target, |r| r.0)
            .unwrap();
        self.pending.push_back(Cursor {
            sparse: None,
            target,
            role: 0,
            skip,
            page: 0,
        });
    }
}
struct Cursor {
    sparse: Option<Vec<(Id, u8, [u8; 32])>>,
    target: Id,
    role: u8,
    skip: usize,
    page: usize,
}

fn code(access: Access) -> u8 {
    match access {
        Access::Full => 0,
        Access::Services => 1,
        Access::Packets => 2,
    }
}

fn scope(a: Access, b: Access) -> Option<u8> {
    match (a, b) {
        (Access::Services, Access::Packets) | (Access::Packets, Access::Services) => None,
        (Access::Full, x) | (x, Access::Full) => Some(code(x)),
        _ => Some(code(a)),
    }
}

fn append(body: &mut Vec<u8>, mode: u8, key: &[u8; 32]) {
    body.push(mode);
    body.extend_from_slice(key);
}

// Only changed contacts can affect a recipient whose own access is unchanged.
// The publication retains one global view, never a quadratic set of per-peer copies.
fn changes(previous: &View, current: &View) -> Vec<Id> {
    previous
        .keys()
        .chain(current.keys().filter(|id| !previous.contains_key(id)))
        .filter(|id| previous.get(id) != current.get(id))
        .take(PAGE + 1)
        .copied()
        .collect()
}

pub(super) const LEGACY_BYTES: usize = 1 + PAGE * 33;
const PERIOD: Duration = Duration::from_secs(4);

pub(super) struct Assembly {
    session: [u8; 8],
    generation: [u8; 8],
    deadline: Instant,
    data: Vec<u8>,
    received: Vec<bool>,
    remaining: usize,
}

const _: () = assert!(LIMIT <= u16::MAX as usize);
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
        self.reset_peer_path_at(id, Instant::now());
    }

    /// Same reset transition with an externally supplied clock.
    pub fn reset_peer_path_at(&mut self, id: Id, now: Instant) {
        self.reset_primary(id, now, true);
    }

    /// A meeting leg closed. Preserve an independently authenticated managed
    /// direct session. An explicit application reset always fences the route.
    pub fn reset_meeting_leg(&mut self, id: Id, now: Instant) {
        let keep = self.is_managed()
            && self.policy == super::HostPolicy::Standard
            && self.directory.authorized(now)
            && self.peers.get(&id).is_some_and(|entry| {
                entry.use_direct(now) && entry.selected(now).selection(now).is_some()
            });
        self.reset_primary(id, now, !keep);
    }
    fn reset_primary(&mut self, id: Id, now: Instant, fence: bool) {
        if let Some(entry) = self.peers.get_mut(&id) {
            entry.link = Link::default();
            if fence {
                entry.path_revision = entry.path_revision.wrapping_add(1);
            }
            if entry.shortcut.is_none() {
                entry.learned = None;
            }
        }
        self.publication.acknowledged.remove(&id);
        self.requests.retain(|(a, b), _| *a != id && *b != id);
        self.relay_requests.retain(|(a, b), _| *a != id && *b != id);
        match &mut self.directory {
            Directory::Member { owner, until }
                if *owner == id && !self.peers.get(&id).is_some_and(|p| p.use_direct(now)) =>
            {
                self.pending_roster = None;
                self.publication.current = None;
                self.peers.retain(|member, _| *member == id);
                *until = None;
                self.prune_authorizations();
            }
            Directory::Owner { next } => *next = None,
            _ => {}
        }
    }

    // A later admission of the same card must not resurrect old channels.
    fn prune_authorizations(&mut self) {
        #[cfg(feature = "channel")]
        self.app_scopes.retain(|id, _| self.peers.contains_key(id));
        self.withdraw_invalid_grant();
        self.requests
            .retain(|(a, b), _| self.peers.contains_key(a) && self.peers.contains_key(b));
        self.relay_requests
            .retain(|(a, b), _| self.peers.contains_key(a) && self.peers.contains_key(b));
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
        self.publication.pending.clear();
        self.peers = next.peers;
        self.prune_authorizations();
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
        self.pending_roster = None;
        self.publication = Publication::default();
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

    // The first page we see must advance the authenticated replay window.
    // Reordering is safe only within this session and this publication.
    pub(super) fn roster_page(
        &mut self,
        from: Id,
        page: &[u8],
        session: [u8; 8],
        newest: bool,
        now: Instant,
    ) -> Result<Action> {
        if !matches!(self.directory, Directory::Member {owner, ..} if owner == from)
            || self.policy != super::HostPolicy::Standard
        {
            return Err(Error::Denied);
        }
        let (header, records) = page.split_at_checked(13).ok_or(Error::Packet)?;
        let generation = header[..8].try_into().map_err(|_| Error::Packet)?;
        let count = u16::from_be_bytes([header[8], header[9]]) as usize;
        let index = u16::from_be_bytes([header[10], header[11]]) as usize;
        grant(header[12])?;
        let start = index * PAGE;
        if !(PAGE + 1..LIMIT).contains(&count)
            || (count > 1023
                && !self
                    .peers
                    .get(&from)
                    .is_some_and(|e| e.selected(now).v4(now)))
            || start >= count
            || records.len() != (count - start).min(PAGE) * 33
        {
            return Err(Error::Packet);
        }
        if self
            .pending_roster
            .as_ref()
            .is_none_or(|p| p.session != session || p.generation != generation || now >= p.deadline)
        {
            if !newest {
                return Err(Error::Denied);
            }
            let mut data = vec![0; 1 + count * 33];
            data[0] = header[12];
            self.pending_roster = Some(Assembly {
                session,
                generation,
                deadline: now + if count > 1023 { LEASE } else { PERIOD },
                data,
                received: vec![false; count.div_ceil(PAGE)],
                remaining: count.div_ceil(PAGE),
            });
        }
        let pending = self.pending_roster.as_mut().ok_or(Error::State)?;
        if pending.data.len() != 1 + count * 33
            || pending.data[0] != header[12]
            || pending.received[index]
        {
            return Err(Error::Packet);
        }
        let offset = 1 + start * 33;
        pending.data[offset..offset + records.len()].copy_from_slice(records);
        pending.received[index] = true;
        pending.remaining -= 1;
        if pending.remaining != 0 {
            return Ok(Action::None);
        }
        let full = self.pending_roster.take().ok_or(Error::State)?;
        self.roster(from, &full.data, now)?;
        Ok(self.acknowledge(from, generation, now))
    }

    fn acknowledge(&mut self, owner: Id, generation: [u8; 8], now: Instant) -> Action {
        self.publication.current = Some(generation);
        self.envelope(owner, APPLIED, &generation, now)
            .map_or(Action::None, Action::Send)
    }

    // The owner never forwards an unsolicited relay packet. A small hint
    // lets a dormant recipient initiate its own authenticated connection.
    pub(super) fn interest(&mut self, from: Id, to: Id, now: Instant) -> Result<Action> {
        if !matches!(self.directory, Directory::Owner { .. }) {
            return Ok(Action::None);
        }
        let a = self.peers.get(&from).ok_or(Error::Denied)?;
        let b = self.peers.get(&to).ok_or(Error::Denied)?;
        if scope(a.peer.contact.access, b.peer.contact.access).is_none()
            || !b.selected(now).permits(true, INTEREST, now)
        {
            return Ok(Action::None);
        }
        self.envelope(to, INTEREST, from.as_bytes(), now)
            .map(Action::Send)
    }
    pub(super) fn receive_interest(
        &mut self,
        from: Id,
        body: &[u8],
        now: Instant,
    ) -> Result<Action> {
        let id = Id::from_bytes(body.try_into().map_err(|_| Error::Packet)?);
        if !matches!(self.directory,Directory::Member{owner,..} if owner==from)
            || !self.directory.authorized(now)
            || self.policy != super::HostPolicy::Standard
            || self.peers.get(&id).is_none_or(|e| e.peer.via != Some(from))
        {
            return Err(Error::Denied);
        }
        self.request_peer(id)?;
        Ok(Action::None)
    }
    pub(super) fn applied(&mut self, from: Id, body: &[u8]) -> Result<Action> {
        if !matches!(self.directory, Directory::Owner { .. })
            || !self.publication.previous.contains_key(&from)
            || !self.publication.current.is_some_and(|id| id == body)
        {
            return Err(Error::Denied);
        }
        self.publication.acknowledged.insert(from);
        Ok(Action::None)
    }

    pub(super) fn receive_delta(&mut self, from: Id, body: &[u8], now: Instant) -> Result<Action> {
        let Directory::Member {
            owner,
            until: Some(until),
        } = self.directory
        else {
            return Err(Error::Denied);
        };
        let (header, updates) = body.split_at_checked(16).ok_or(Error::Packet)?;
        if owner != from
            || now >= until
            || (self.peers.len() > 1024
                && !self
                    .peers
                    .get(&owner)
                    .is_some_and(|entry| entry.selected(now).v4(now)))
            || self.policy != super::HostPolicy::Standard
            || !self.publication.current.is_some_and(|id| id == header[..8])
            || header[..8] == header[8..]
            || updates.len() > PAGE * 33
            || !updates.len().is_multiple_of(33)
        {
            return Err(Error::Denied);
        }
        let generation = header[8..].try_into().map_err(|_| Error::Packet)?;
        if updates.is_empty() {
            self.directory = Directory::Member {
                owner,
                until: Some(now + LEASE),
            };
        } else {
            let role = self
                .peers
                .get(&owner)
                .ok_or(Error::Denied)?
                .peer
                .contact
                .access;
            let mut view: View = self
                .peers
                .iter()
                .filter(|(id, _)| **id != owner)
                .map(|(&id, p)| (id, (p.peer.key, p.peer.contact.access)))
                .collect();
            let mut touched = BTreeSet::new();
            for record in updates.chunks_exact(33) {
                let key = record[1..].try_into().map_err(|_| Error::Packet)?;
                let id = Id::of_public_key(&key);
                if id == owner
                    || id == self.id()
                    || !touched.insert(id)
                    || view.get(&id).is_some_and(|(old, _)| *old != key)
                {
                    return Err(Error::Denied);
                }
                if record[0] == 3 {
                    view.remove(&id).ok_or(Error::Denied)?;
                } else {
                    let access = grant(record[0])?;
                    if scope(role, access) != Some(record[0]) {
                        return Err(Error::Denied);
                    }
                    view.insert(id, (key, access));
                }
            }
            if !(PAGE + 1..LIMIT).contains(&view.len())
                || (view.len() > 1023
                    && !self
                        .peers
                        .get(&owner)
                        .is_some_and(|entry| entry.selected(now).v4(now)))
            {
                return Err(Error::Packet);
            }
            let mut data = vec![code(role)];
            for (key, mode) in view.values() {
                append(&mut data, code(*mode), key);
            }
            self.roster(owner, &data, now)?;
        }
        self.pending_roster = None;
        Ok(self.acknowledge(owner, generation, now))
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
        let mut ips = BTreeSet::from([plan.ipv4_of(self.id()), plan.ipv4_of(owner)]);
        let mut macs = BTreeSet::from([plan.mac_of(self.id()), plan.mac_of(owner)]);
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
            if !ips.insert(plan.ipv4_of(id)) || !macs.insert(plan.mac_of(id)) {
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
                incoming.push(Peer::parse(c.clone())?);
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
        let defer = self.on_demand
            && self
                .peers
                .get(&owner)
                .is_some_and(|entry| entry.selected(now).permits(true, INTEREST, now));
        if self.on_demand && !defer {
            for entry in self.peers.values_mut() {
                entry.dormant = false;
            }
        }
        for peer in incoming {
            let mut entry = Box::new(Entry::new(peer));
            entry.dormant = defer;
            entry.shortcut = Some(Box::new(Link::managed_path()));
            self.peers.insert(entry.peer.id, entry);
            self.next_hints = None;
        }
        let was_authorized = self.directory.authorized(now);
        self.prune_authorizations();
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
        if !self.publication.pending.is_empty() {
            self.flush_snapshots(now, output);
            return;
        }
        match &mut self.directory {
            Directory::None => return,
            Directory::Member { owner, until } => {
                if until.is_some_and(|deadline| now >= deadline)
                    || self
                        .peers
                        .get(owner)
                        .is_none_or(|e| !e.selected(now).live(now))
                {
                    self.pending_roster = None;
                    self.publication.current = None;
                    self.peers.retain(|id, _| id == owner);
                    *until = None;
                    self.prune_authorizations();
                }
                return;
            }
            Directory::Owner { next } => {
                if next.is_some_and(|t| now < t) {
                    return;
                }
                *next = Some(now + PERIOD);
            }
        }
        let online: View = self
            .peers
            .iter()
            .filter(|(_, p)| p.selected(now).live(now))
            .map(|(&id, p)| (id, (p.peer.key, p.peer.contact.access)))
            .collect();
        let generation = (online.len() > PAGE + 1)
            .then(random::<8>)
            .and_then(Result::ok);
        let previous = std::mem::take(&mut self.publication);
        // Both modes retain the same acknowledged base. Graph replacement
        // clears the base so no delta can cross an interest-policy boundary.
        let interests = self.interests.clone();
        let changed = changes(&previous.previous, &online);
        let views = [Access::Full, Access::Services, Access::Packets].map(|role| {
            if interests.is_some() {
                return Vec::new();
            }
            online
                .iter()
                .filter_map(|(&id, &(key, mode))| scope(role, mode).map(|a| (id, a, key)))
                .collect::<Vec<_>>()
        });
        for (&target, &(_, access)) in &online {
            let role = code(access);
            let sparse = interests.as_ref().map(|edges| {
                edges
                    .edges
                    .get(&target)
                    .into_iter()
                    .flatten()
                    .filter_map(|id| {
                        let (key, mode) = online.get(id)?;
                        Some((*id, scope(access, *mode)?, *key))
                    })
                    .collect::<Vec<_>>()
            });
            let projection = sparse.as_ref().unwrap_or(&views[role as usize]);
            // A dense view includes the recipient. A sparse one never does.
            let visible = projection.len() - usize::from(sparse.is_none());
            if visible > 1023 && !self.peers[&target].selected(now).v4(now) {
                continue;
            }
            if let (Some(base), Some(next)) = (previous.current, generation)
                && previous.acknowledged.contains(&target)
                && previous.previous.get(&target) == online.get(&target)
                && visible > PAGE
                && changed.len() <= PAGE
                && self
                    .peers
                    .get(&target)
                    .is_some_and(|p| p.selected(now).permits(true, DELTA, now))
            {
                let mut delta = Vec::with_capacity(16 + changed.len() * 33);
                delta.extend_from_slice(&base);
                delta.extend_from_slice(&next);
                for id in &changed {
                    if interests
                        .as_ref()
                        .is_some_and(|edges| !edges.contains(target, *id))
                    {
                        continue;
                    }
                    let old = previous
                        .previous
                        .get(id)
                        .and_then(|(k, m)| scope(*m, access).map(|a| (k, a)));
                    let new = online
                        .get(id)
                        .and_then(|(k, m)| scope(*m, access).map(|a| (k, a)));
                    if old != new {
                        if let Some((k, a)) = new {
                            append(&mut delta, a, k);
                        } else if let Some((k, _)) = old {
                            append(&mut delta, 3, k);
                        }
                    }
                }
                if let Ok(packet) = self.envelope(target, DELTA, &delta, now) {
                    output.push(packet);
                }
                continue;
            }
            if visible <= PAGE {
                let mut body = vec![role];
                for (id, a, key) in projection {
                    if *id != target {
                        append(&mut body, *a, key);
                    }
                }
                if let Ok(packet) = self.envelope(target, DIRECTORY, &body, now) {
                    output.push(packet);
                }
            } else if generation.is_some()
                && self.peers[&target]
                    .selected(now)
                    .permits(true, DIRECTORY_PAGE, now)
            {
                let skip = if sparse.is_some() {
                    usize::MAX
                } else if let Ok(skip) = projection.binary_search_by_key(&target, |r| r.0) {
                    skip
                } else {
                    continue;
                };
                self.publication.pending.push_back(Cursor {
                    sparse,
                    target,
                    role,
                    skip,
                    page: 0,
                });
            }
        }
        self.publication.previous = online;
        self.publication.views = views;
        self.publication.current = generation;
        self.flush_snapshots(now, output);
    }

    fn flush_snapshots(&mut self, now: Instant, output: &mut Vec<Datagram>) {
        let Some(generation) = self.publication.current else {
            return;
        };
        // A switched leg has 64 queue slots. Reserve half for other traffic.
        // Bound temporary ciphertext independently of the number of members.
        let mut budget = 2048;
        let mut active = Vec::new();
        let mut body = Vec::with_capacity(13 + PAGE * 33);
        while budget > 0
            && let Some(mut cursor) = self.publication.pending.pop_front()
        {
            let mut resume = true;
            for _ in 0..32.min(budget) {
                let view = cursor
                    .sparse
                    .as_ref()
                    .unwrap_or(&self.publication.views[cursor.role as usize]);
                let count = view.len() - usize::from(cursor.sparse.is_none());
                let start = cursor.page * PAGE;
                let end = (start + PAGE).min(count);
                body.clear();
                body.extend_from_slice(&generation);
                body.extend_from_slice(&(count as u16).to_be_bytes());
                body.extend_from_slice(&(cursor.page as u16).to_be_bytes());
                body.push(cursor.role);
                for i in start..end {
                    let (_, mode, key) = &view[i + usize::from(i >= cursor.skip)];
                    append(&mut body, *mode, key);
                }
                budget -= 1;
                let Ok(packet) = self.envelope(cursor.target, DIRECTORY_PAGE, &body, now) else {
                    resume = false;
                    break;
                };
                output.push(packet);
                cursor.page += 1;
                if end == count {
                    resume = false;
                    break;
                }
            }
            if resume {
                active.push(cursor);
            }
        }
        for cursor in active.into_iter().rev() {
            self.publication.pending.push_front(cursor);
        }
        if self.publication.pending.is_empty() {
            self.publication.views = Default::default();
        }
    }
}
