//! Managed directory mode: a member delegates roster authority to one pinned
//! owner. Learned members travel inside the owner's Noise link. A member that
//! loses the owner keeps the last directory for the offline window the owner
//! published. With a zero window the directory ends with the owner link, or
//! after 24 seconds without renewal.

use crate::Instant;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use super::{Access, Addresses, Contact, Datagram, Entry, LIMIT, Mesh, Peer, ReceivedAction};
use crate::config::MAX_OFFLINE_WINDOW;
use crate::identity::{Id, format_contact_card};
use crate::{Error, Result, random};
use zeroize::Zeroizing;

pub(super) const DIRECTORY: u8 = 9;
pub(super) const DELTA: u8 = 14;
pub(super) const APPLIED: u8 = 15;
pub(super) const INTEREST: u8 = 16;
const PAGE: usize = 31;
/// `generation[8] || count[2] || index[2] || window_seconds[4] || role[1]`.
const PAGE_HEADER: usize = 17;
/// A member that dropped off recently is still listed, and so is every admitted
/// member right after the owner starts. Others keep their direct paths to it.
const SETTLE: Duration = Duration::from_secs(30);
/// Largest roster listed in full while an owner settles.
const SETTLE_LIMIT: usize = 1023;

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
        self.republish();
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
    // Resend early, once, if a connected member has not confirmed by then.
    retry: Option<Instant>,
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

const PERIOD: Duration = Duration::from_secs(4);
const RESEND: Duration = Duration::from_secs(1);

pub(super) struct Assembly {
    session: [u8; 8],
    generation: [u8; 8],
    deadline: Instant,
    window: Duration,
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
        settled: Option<Instant>,
    },
    Member {
        owner: Id,
        // The last window the owner published, and when this copy expires.
        window: Duration,
        until: Option<Instant>,
    },
}

/// How current a managed member's directory is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectoryState {
    /// This node owns its roster, or the owner is connected.
    Current,
    /// The owner is away. The last directory stays valid for this long.
    Offline { remaining: Duration },
    /// No valid directory. Only the owner is reachable.
    Missing,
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
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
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
        if keep
            && let Some(entry) = self.peers.get_mut(&id)
            && let Ok(token) = crate::random()
        {
            entry.suspect = Some((now, token));
        }
    }

    /// The peer is gone. Drop both sessions and fence its route.
    pub(super) fn disconnect(&mut self, id: Id, now: Instant) {
        if let Some(entry) = self.peers.get_mut(&id) {
            entry.suspect = None;
            entry.learned = None;
            entry.candidate = None;
            entry.candidate_ipv6 = None;
            entry.remote_hints = None;
            if entry.shortcut.is_some() {
                entry.renew_shortcut();
            }
        }
        self.reset_primary(id, now, true);
    }

    pub(super) fn prove_paths(&mut self, now: Instant, output: &mut Vec<super::Datagram>) {
        let suspects: Vec<_> = self
            .peers
            .iter()
            .filter_map(|(&id, entry)| entry.suspect.map(|(at, token)| (id, at, token)))
            .collect();
        for (id, at, token) in suspects {
            if now.saturating_duration_since(at) >= super::PROOF {
                self.disconnect(id, now);
            } else if let Ok(probe) = self.path_probe(id, token, 96, now) {
                output.push(probe);
            }
        }
    }
    fn reset_primary(&mut self, id: Id, now: Instant, fence: bool) {
        if let Some(entry) = self.peers.get_mut(&id) {
            entry.link.reset();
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
            Directory::Member { owner, .. }
                if *owner == id && !self.peers.get(&id).is_some_and(|p| p.use_direct(now)) =>
            {
                self.pending_roster = None;
                self.publication.current = None;
                self.expire_directory(now, true);
            }
            Directory::Owner { .. } => self.republish(),
            _ => {}
        }
    }

    fn republish(&mut self) {
        if let Directory::Owner { next, .. } = &mut self.directory {
            *next = None;
        }
    }

    // `lost` means the owner link ended. That alone ends a zero window.
    fn expire_directory(&mut self, now: Instant, lost: bool) {
        let Directory::Member {
            owner,
            window,
            until,
        } = &mut self.directory
        else {
            return;
        };
        // Without a directory nothing can expire. Its first pages may be here.
        if until.is_none_or(|deadline| now < deadline && !(lost && window.is_zero())) {
            return;
        }
        let owner = *owner;
        *until = None;
        self.pending_roster = None;
        self.publication.current = None;
        self.peers.retain(|id, _| *id == owner);
        self.rebuild_address_indexes();
        self.prune_authorizations();
    }

    /// A member with a valid directory whose owner is not connected.
    pub(super) fn owner_offline(&self, now: Instant) -> bool {
        matches!(self.directory, Directory::Member { owner, .. }
            if self.directory.authorized(now)
                && !self.peers.get(&owner).is_some_and(|e| e.selected(now).live(now)))
    }

    pub fn directory_state(&self, now: Instant) -> DirectoryState {
        match self.directory {
            Directory::Member { until, .. } if self.owner_offline(now) => DirectoryState::Offline {
                remaining: until.map_or(Duration::ZERO, |at| at.saturating_duration_since(now)),
            },
            _ if self.directory.authorized(now) => DirectoryState::Current,
            _ => DirectoryState::Missing,
        }
    }

    /// Members that need their own meeting room because the owner relay is
    /// away and no direct path leads to them. Empty while the owner is
    /// connected. At most [`super::ROOM_LIMIT`].
    pub fn meeting_peers(&self, now: Instant) -> Vec<Id> {
        if !self.owner_offline(now) {
            return Vec::new();
        }
        self.active_peers
            .iter()
            .copied()
            .filter(|id| {
                self.peers
                    .get(id)
                    .is_some_and(|e| e.peer.via.is_some() && !e.dormant && !e.use_direct(now))
            })
            .take(super::ROOM_LIMIT)
            .collect()
    }

    /// Bilateral `/v1/meet` room for a member met without the owner.
    pub fn meeting_room(&self, id: Id) -> Result<Zeroizing<[u8; 32]>> {
        let card = &self.peers.get(&id).ok_or(Error::NoRoute)?.peer.contact.card;
        self.identity
            .channel_room(card, self.config.app_domain)
            .map(Zeroizing::new)
    }

    /// How long this directory outlives its owner. Zero without a window.
    pub fn directory_window(&self) -> Duration {
        match self.directory {
            Directory::Member { window, .. } => window,
            _ => Duration::ZERO,
        }
    }

    /// Export the last published directory for a restart without the owner.
    /// It contains public cards and access modes only. Store it with the
    /// profile, because whoever can replace it chooses this node's peers.
    pub fn directory_snapshot(&self, now: Instant) -> Option<Vec<u8>> {
        let Directory::Member { owner, window, .. } = self.directory else {
            return None;
        };
        if window.is_zero() || !self.directory.authorized(now) {
            return None;
        }
        let role = self.peers.get(&owner)?.peer.contact.access;
        let mut out = Vec::with_capacity(5 + self.peers.len() * 33);
        out.extend_from_slice(&(window.as_secs() as u32).to_be_bytes());
        out.push(code(role));
        for entry in self.peers.values().filter(|e| e.peer.via.is_some()) {
            append(&mut out, code(entry.peer.contact.access), &entry.peer.key);
        }
        Some(out)
    }

    /// Resume from a snapshot last renewed `age` ago. The owner replaces it as
    /// soon as it is reachable. Fails once the published window has passed.
    pub fn restore_directory(&mut self, saved: &[u8], age: Duration, now: Instant) -> Result<()> {
        let Directory::Member {
            owner, until: None, ..
        } = self.directory
        else {
            return Err(Error::State);
        };
        let (seconds, body) = saved.split_first_chunk::<4>().ok_or(Error::Packet)?;
        let window = Duration::from_secs(u32::from_be_bytes(*seconds).into());
        let remaining = window
            .checked_sub(age)
            .filter(|left| !left.is_zero() && window <= MAX_OFFLINE_WINDOW)
            .ok_or(Error::Expired)?;
        self.roster(owner, body, window, now)?;
        if let Directory::Member { until, .. } = &mut self.directory {
            *until = now.checked_add(remaining);
        }
        Ok(())
    }

    /// Count time that monotonic clocks missed, such as system sleep, against
    /// the owner's offline window.
    pub fn age_directory(&mut self, by: Duration, now: Instant) {
        if let Directory::Member {
            until: Some(at), ..
        } = &mut self.directory
        {
            *at = at.checked_sub(by).unwrap_or(now);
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
                let service = |peer: &Peer| peer.contact.access.service();
                if service(&old.peer) && !service(&entry.peer) {
                    // What is open belongs to the access that ends here.
                    old.path_revision = old.path_revision.wrapping_add(1);
                    #[cfg(feature = "channel")]
                    self.app_scopes.remove(&id);
                }
                old.peer.contact = entry.peer.contact.clone();
                *entry = old;
            } else {
                entry.renew_shortcut();
                self.admissions = self.admissions.wrapping_add(1);
                entry.path_revision = self.admissions;
            }
        }
        self.publication.pending.clear();
        self.peers = next.peers;
        self.rebuild_address_indexes();
        self.prune_authorizations();
        self.republish();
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
            entry.renew_shortcut();
        }
        self.directory = if let Some(id) = owner {
            if self.peers.len() != 1 || !self.peers.contains_key(&id) {
                return Err(Error::Denied);
            }
            Directory::Member {
                owner: id,
                window: Duration::ZERO,
                until: None,
            }
        } else {
            self.config.relay = true;
            Directory::Owner {
                next: None,
                settled: None,
            }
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
        direct: bool,
        now: Instant,
    ) -> Result<ReceivedAction> {
        if !matches!(self.directory, Directory::Member {owner, ..} if owner == from) {
            return Err(Error::Denied);
        }
        let (header, records) = page.split_at_checked(PAGE_HEADER).ok_or(Error::Packet)?;
        let generation: [u8; 8] = header[..8].try_into().map_err(|_| Error::Packet)?;
        let count = u16::from_be_bytes([header[8], header[9]]) as usize;
        let index = u16::from_be_bytes([header[10], header[11]]) as usize;
        let seconds = header[12..16].try_into().map_err(|_| Error::Packet)?;
        let window = Duration::from_secs(u32::from_be_bytes(seconds).into());
        let role = header[16];
        grant(role)?;
        // An empty directory is still one page.
        let pages = count.div_ceil(PAGE).max(1);
        let start = index * PAGE;
        if count >= LIMIT
            || window > MAX_OFFLINE_WINDOW
            || index >= pages
            || records.len() != (count - start).min(PAGE) * 33
        {
            return Err(Error::Packet);
        }
        let patience = if count > 1023 { LEASE } else { PERIOD };
        if self
            .pending_roster
            .as_ref()
            .is_none_or(|p| p.session != session || p.generation != generation || now >= p.deadline)
        {
            // Generations only grow. An owner whose clock moved backwards
            // starts over with a new session.
            let known = &mut self.owner_sessions[usize::from(direct)];
            if *known == Some(session)
                && self
                    .publication
                    .current
                    .is_some_and(|last| generation <= last)
            {
                return Err(Error::Denied);
            }
            *known = Some(session);
            let mut data = vec![0; 1 + count * 33];
            data[0] = role;
            self.pending_roster = Some(Assembly {
                session,
                generation,
                deadline: now + patience,
                window,
                data,
                received: vec![false; pages],
                remaining: pages,
            });
        }
        let pending = self.pending_roster.as_mut().ok_or(Error::State)?;
        if pending.data.len() != 1 + count * 33
            || pending.data[0] != role
            || pending.window != window
            || pending.received[index]
        {
            return Err(Error::Packet);
        }
        let offset = 1 + start * 33;
        pending.data[offset..offset + records.len()].copy_from_slice(records);
        pending.received[index] = true;
        pending.remaining -= 1;
        // On a slow connection the pages arrive one by one.
        pending.deadline = now + patience;
        if pending.remaining != 0 {
            return Ok(ReceivedAction::None);
        }
        let full = self.pending_roster.take().ok_or(Error::State)?;
        self.roster(from, &full.data, window, now)?;
        Ok(self.acknowledge(from, generation, now))
    }

    fn acknowledge(&mut self, owner: Id, generation: [u8; 8], now: Instant) -> ReceivedAction {
        self.publication.current = Some(generation);
        self.envelope(owner, APPLIED, &generation, now)
            .map_or(ReceivedAction::None, ReceivedAction::Send)
    }

    // The owner never forwards an unsolicited relay packet. A small hint
    // lets a dormant recipient initiate its own authenticated connection.
    pub(super) fn interest(&mut self, from: Id, to: Id, now: Instant) -> Result<ReceivedAction> {
        if !matches!(self.directory, Directory::Owner { .. }) {
            return Ok(ReceivedAction::None);
        }
        let a = self.peers.get(&from).ok_or(Error::Denied)?;
        let b = self.peers.get(&to).ok_or(Error::Denied)?;
        if scope(a.peer.contact.access, b.peer.contact.access).is_none()
            || !b.selected(now).permits(INTEREST, now)
        {
            return Ok(ReceivedAction::None);
        }
        self.envelope(to, INTEREST, from.as_bytes(), now)
            .map(ReceivedAction::Send)
    }
    pub(super) fn receive_interest(
        &mut self,
        from: Id,
        body: &[u8],
        now: Instant,
    ) -> Result<ReceivedAction> {
        let id = Id::from_bytes(body.try_into().map_err(|_| Error::Packet)?);
        if !matches!(self.directory,Directory::Member{owner,..} if owner==from)
            || !self.directory.authorized(now)
            || self.policy != super::HostPolicy::Standard
            || self.peers.get(&id).is_none_or(|e| e.peer.via != Some(from))
        {
            return Err(Error::Denied);
        }
        self.request_peer(id)?;
        Ok(ReceivedAction::None)
    }
    pub(super) fn applied(&mut self, from: Id, body: &[u8]) -> Result<ReceivedAction> {
        if !matches!(self.directory, Directory::Owner { .. })
            || !self.publication.previous.contains_key(&from)
            || !self.publication.current.is_some_and(|id| id == body)
        {
            return Err(Error::Denied);
        }
        self.publication.acknowledged.insert(from);
        Ok(ReceivedAction::None)
    }

    pub(super) fn receive_delta(
        &mut self,
        from: Id,
        body: &[u8],
        now: Instant,
    ) -> Result<ReceivedAction> {
        let Directory::Member {
            owner,
            window,
            until: Some(until),
        } = self.directory
        else {
            return Err(Error::Denied);
        };
        let (header, updates) = body.split_at_checked(16).ok_or(Error::Packet)?;
        if owner != from
            || now >= until
            || (self.policy != super::HostPolicy::Standard && !updates.is_empty())
            || !self.publication.current.is_some_and(|id| id == header[..8])
            || header[8..] <= header[..8]
            || updates.len() > PAGE * 33
            || !updates.len().is_multiple_of(33)
        {
            return Err(Error::Denied);
        }
        let generation = header[8..].try_into().map_err(|_| Error::Packet)?;
        if updates.is_empty() {
            self.directory = Directory::Member {
                owner,
                window,
                until: Some(now + window.max(LEASE)),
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
            if view.len() >= LIMIT {
                return Err(Error::Packet);
            }
            let mut data = vec![code(role)];
            for (key, mode) in view.values() {
                append(&mut data, code(*mode), key);
            }
            self.roster(owner, &data, window, now)?;
        }
        self.pending_roster = None;
        Ok(self.acknowledge(owner, generation, now))
    }

    pub(super) fn roster(
        &mut self,
        from: Id,
        body: &[u8],
        window: Duration,
        now: Instant,
    ) -> Result<()> {
        let Directory::Member { owner, .. } = self.directory else {
            return Err(Error::Denied);
        };
        let (&scope, body) = body.split_first().ok_or(Error::Packet)?;
        let role = grant(scope)?;
        if self.policy != super::HostPolicy::Standard
            && (role != Access::Packets || !body.is_empty())
        {
            self.directory = Directory::Member {
                owner,
                window: Duration::ZERO,
                until: None,
            };
            return Err(Error::Denied);
        }
        if from != owner || !body.len().is_multiple_of(33) || body.len() > 33 * (LIMIT - 1) {
            return Err(Error::Denied);
        }
        let plan = &self.config.address_plan;
        let mut addresses = Addresses::default();
        addresses.claim(plan, self.id(), role)?;
        addresses.claim(plan, owner, role)?;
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
            addresses.claim(plan, id, access)?;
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
                .is_some_and(|entry| entry.selected(now).permits(INTEREST, now));
        if self.on_demand && !defer {
            for entry in self.peers.values_mut() {
                entry.dormant = false;
            }
        }
        for peer in incoming {
            let mut entry = Box::new(Entry::new(peer));
            entry.dormant = defer;
            entry.renew_shortcut();
            self.admissions = self.admissions.wrapping_add(1);
            entry.path_revision = self.admissions;
            self.peers.insert(entry.peer.id, entry);
            self.next_hints = None;
        }
        self.rebuild_address_indexes();
        let was_authorized = self.directory.authorized(now);
        self.prune_authorizations();
        self.directory = Directory::Member {
            owner,
            window,
            until: Some(now + window.max(LEASE)),
        };
        if !was_authorized && (self.gateway || self.shared.is_some()) {
            for entry in self.peers.values_mut() {
                entry.link.announce();
                if let Some(link) = &mut entry.shortcut {
                    link.announce();
                }
            }
        }
        Ok(())
    }

    pub(super) fn refresh_roster(&mut self, now: Instant, output: &mut Vec<Datagram>) {
        if !self.publication.pending.is_empty() {
            self.flush_snapshots(now, output);
            return;
        }
        let window = self.config.offline_window;
        let again;
        let settling = match &mut self.directory {
            Directory::None => return,
            Directory::Member { owner, .. } => {
                let lost = self
                    .peers
                    .get(owner)
                    .is_none_or(|e| !e.selected(now).live(now));
                self.expire_directory(now, lost);
                return;
            }
            Directory::Owner { next, settled } => {
                let retry = self.peers.len() <= SETTLE_LIMIT
                    && self.publication.retry.take_if(|at| now >= *at).is_some()
                    && self.peers.iter().any(|(id, p)| {
                        p.selected(now).live(now) && !self.publication.acknowledged.contains(id)
                    });
                if !retry && next.is_some_and(|t| now < t) {
                    return;
                }
                again = !retry;
                *next = Some(now + PERIOD);
                now < *settled.get_or_insert(now + SETTLE)
            }
        };
        let everyone = settling && !window.is_zero() && self.peers.len() <= SETTLE_LIMIT;
        let mut connected = BTreeSet::new();
        let online: View = self
            .peers
            .iter_mut()
            .filter_map(|(&id, p)| {
                let live = p.selected(now).live(now);
                if live {
                    p.present = Some(now);
                    connected.insert(id);
                }
                // Members use a zero window to require live presence.
                let recent = !window.is_zero()
                    && p.present
                        .is_some_and(|at| now.saturating_duration_since(at) < SETTLE);
                (live || recent || everyone).then_some((id, (p.peer.key, p.peer.contact.access)))
            })
            .collect();
        let generation = super::link::stamp(&mut self.published, now).to_be_bytes();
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
        for (&target, &(_, access)) in online.iter().filter(|(id, _)| connected.contains(id)) {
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
            if let Some(base) = previous.current
                && previous.acknowledged.contains(&target)
                && previous.previous.get(&target) == online.get(&target)
                && changed.len() <= PAGE
            {
                let mut delta = Vec::with_capacity(16 + changed.len() * 33);
                delta.extend_from_slice(&base);
                delta.extend_from_slice(&generation);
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
            // A dense view includes the recipient. A sparse one never does.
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
        self.publication.previous = online;
        self.publication.views = views;
        self.publication.current = Some(generation);
        self.publication.retry = again.then(|| now + RESEND);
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
        let window = self.config.offline_window.as_secs() as u32;
        let mut body = Vec::with_capacity(PAGE_HEADER + PAGE * 33);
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
                body.extend_from_slice(&window.to_be_bytes());
                body.push(cursor.role);
                for i in start..end {
                    let (_, mode, key) = &view[i + usize::from(i >= cursor.skip)];
                    append(&mut body, *mode, key);
                }
                budget -= 1;
                let Ok(packet) = self.envelope(cursor.target, DIRECTORY, &body, now) else {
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
