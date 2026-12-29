//! Channels of the native application API inside a [`WasmMesh`]: messages,
//! independent streams, files, services and updates, each under a name.
//!
//! The protocol itself is [`leynet_core::channel::named`], which native hosts
//! run as well. This part holds the open channels, grants their scopes while
//! they are open, and turns steps into packets and events. Each channel has a
//! number of its own here and no scope of the application's choice.

use std::collections::{BTreeMap, VecDeque};

use leynet_core::channel::named::{Binding, Channel, ChannelKind, MAX_MESSAGE, Output, Step};
use leynet_core::channel::{AppScope, ChannelSession, FrameKind, MAX_WINDOW, SendWindow, routed};
use leynet_core::identity::Id;
use leynet_core::{Error, Instant};
use serde::Deserialize;

use crate::clock::instant_from_ms;
use crate::error::{AbiErrorCode, WasmError, WasmResult};
use crate::mesh::{
    Grant, InboundChannelMessage, MAX_INBOUND_MESSAGES, MAX_OUTBOUND_DATAGRAMS, MeshEvent,
    OpenChannelSummary, SendMessageSummary, WasmMesh, queue_frame,
};

/// Longest lifetime of an update, one day.
const MAX_TTL_MS: u32 = 86_400_000;
/// What one channel may have under way on the best path.
const MAX_UNCONFIRMED: usize = 32 * MAX_MESSAGE;

/// JSON configuration for opening a named channel.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamedChannelConfig {
    /// Target peer 16-char hex ID.
    pub peer_id: String,
    /// What the channel is for, as in its binding (`0..=7`).
    pub kind: u8,
    /// 1 to 128 printable ASCII characters without spaces.
    pub name: String,
    /// Number of an independent stream, for kind 2 only.
    #[serde(default)]
    pub stream: Option<u32>,
    /// Wait until the peer opens the name, without looking for it.
    #[serde(default)]
    pub passive: bool,
    /// Lifetime of each update sent, or zero for no limit. The times passed to
    /// this mesh must then be Unix milliseconds.
    #[serde(default)]
    pub ttl_ms: u32,
}

struct Named {
    peer: Id,
    channel: Channel,
    passive: bool,
    ttl_ms: u32,
    /// The application was told that the channel is ready, at least once.
    opened: bool,
    /// It was told since the channel last started over.
    told: bool,
    grant: Option<Grant>,
    /// The size of each message that waits for its acknowledgement.
    unconfirmed: VecDeque<usize>,
    window: SendWindow,
}

impl Named {
    /// Whether a message has to wait, so that the queues on its way stay short.
    fn full(&self, bytes: usize) -> bool {
        let under_way: usize = self.unconfirmed.iter().map(|&size| size.max(64)).sum();
        under_way + bytes.max(64) > self.window.limit()
    }

    fn confirm(&mut self, messages: usize, now: Instant) {
        let count = messages.min(self.unconfirmed.len());
        if count == 0 {
            return;
        }
        let bytes: u64 = self.unconfirmed.drain(..count).map(|n| n as u64).sum();
        let session = self.channel.session();
        let rtt = session.and_then(ChannelSession::smoothed_rtt);
        self.window.delivered(bytes, rtt, now);
    }

    /// Go on after the path or the peer's end changed. That fails if a message is
    /// `uncertain`, because it may have arrived, and no call survives it.
    fn start_over(&mut self, uncertain: usize, now: Instant) -> Result<(), End> {
        if uncertain > 0 {
            return Err(End::Failed(Error::DeliveryUncertain));
        }
        if self.channel.binding().kind() == ChannelKind::Rpc && self.opened {
            return Err(End::Failed(Error::State));
        }
        self.told = false;
        self.grant = None;
        self.unconfirmed.clear();
        self.window.restart(now);
        Ok(())
    }

    fn transmit(
        &mut self,
        out: &mut Output,
        packet: &mut [u8],
        now: Instant,
        send: &mut impl FnMut(&[u8]),
    ) -> Result<(), Error> {
        for (sequence, _) in out.frames.drain(..) {
            if let Some(length) = self.channel.transmit_into(sequence, now, packet)? {
                send(&packet[..length]);
            }
        }
        Ok(())
    }
}

/// Every open named channel of a mesh.
pub(crate) struct NamedChannels {
    open: BTreeMap<u32, Named>,
    routes: BTreeMap<(Id, AppScope, routed::Route), u32>,
    last: u32,
    out: Output,
    packet: Box<[u8; routed::MAX_ENCODED_PACKET]>,
}

impl Default for NamedChannels {
    fn default() -> Self {
        Self {
            open: BTreeMap::new(),
            routes: BTreeMap::new(),
            last: 0,
            out: Output::default(),
            packet: Box::new([0; routed::MAX_ENCODED_PACKET]),
        }
    }
}

impl NamedChannels {
    pub(crate) fn len(&self) -> usize {
        self.open.len()
    }

    /// Whether a named channel to `peer` holds this scope.
    pub(crate) fn uses(&self, peer: Id, scope: AppScope) -> bool {
        self.routes
            .range((peer, scope, [0; 16])..=(peer, scope, [0xff; 16]))
            .next()
            .is_some()
    }

    fn insert(&mut self, named: Named) -> u32 {
        // There are far fewer channels than numbers, and zero is none.
        while self.last == 0 || self.open.contains_key(&self.last) {
            self.last = self.last.wrapping_add(1);
        }
        let (number, binding) = (self.last, named.channel.binding());
        let key = (named.peer, binding.scope(), binding.route());
        self.last = self.last.wrapping_add(1);
        self.routes.insert(key, number);
        self.open.insert(number, named);
        number
    }
}

/// The channel that the application means.
fn find(open: &mut BTreeMap<u32, Named>, peer: Id, number: u32) -> WasmResult<&mut Named> {
    open.get_mut(&number)
        .filter(|named| named.peer == peer)
        .ok_or_else(|| WasmError::from(Error::State))
}

/// How a channel ends without the application's doing.
enum End {
    Closed,
    Stalled,
    Failed(Error),
}

impl From<Error> for End {
    fn from(error: Error) -> Self {
        Self::Failed(error)
    }
}

impl WasmMesh {
    /// Open a named channel. The next tick looks for the peer. The channel is
    /// ready once an event says so, which can take until the peer is online and
    /// opens the same name.
    pub fn open_named_channel(
        &mut self,
        config: &NamedChannelConfig,
        now_ms: u64,
    ) -> WasmResult<OpenChannelSummary> {
        let peer = Id::parse(&config.peer_id)?;
        let kind = ChannelKind::try_from(config.kind)?;
        let binding = Binding::new(kind, &config.name, config.stream)?;
        if config.ttl_ms > MAX_TTL_MS || config.ttl_ms != 0 && !kind.unreliable() {
            return Err(WasmError::invalid_arg(
                "ttl_ms must be within one day, and only updates expire",
            ));
        }
        let path_revision = self
            .effective_path_revision(peer)
            .ok_or_else(|| WasmError::from(Error::NoRoute))?;
        let (scope, route) = (binding.scope(), binding.route());
        if self.named.routes.contains_key(&(peer, scope, route)) {
            return Err(WasmError::new(
                AbiErrorCode::State,
                Error::State.code(),
                "this name is already open for the peer",
            ));
        }
        if self.has_raw_channel(peer, scope) {
            return Err(WasmError::new(
                AbiErrorCode::State,
                Error::State.code(),
                "a raw channel uses the scope of this name",
            ));
        }
        self.check_channel_limit()?;
        let channel = Channel::new(
            self.identity_id,
            peer,
            path_revision,
            binding,
            MAX_WINDOW,
            config.passive,
        )?;
        self.grant_channel_scope(peer, scope)?;
        let channel_id = self.named.insert(Named {
            peer,
            channel,
            passive: config.passive,
            ttl_ms: config.ttl_ms,
            opened: false,
            told: false,
            grant: None,
            unconfirmed: VecDeque::new(),
            window: SendWindow::new(MAX_UNCONFIRMED, u32::MAX, instant_from_ms(now_ms)),
        });
        Ok(OpenChannelSummary {
            peer_id: peer.text(),
            scope: 0,
            channel_id,
            path_revision,
            outbound_count: self.pending_outbound.len(),
        })
    }

    /// Send a message, or an update on a channel of an unreliable kind. Fails
    /// with `unavailable` while the channel is not ready or the peer is silent,
    /// and with `capacity` while enough is under way. Then try again later.
    pub fn send_named(
        &mut self,
        peer: Id,
        number: u32,
        stream_id: u32,
        payload: &[u8],
        now_ms: u64,
    ) -> WasmResult<SendMessageSummary> {
        let now = instant_from_ms(now_ms);
        let current = self.mesh.peer_path_revision(peer);
        let channel = &find(&mut self.named.open, peer, number)?.channel;
        let scope = channel.binding().scope();
        if !channel.ready()
            || current != Some(channel.revision())
            || !self.mesh.is_peer_live(peer, now)
        {
            return Err(WasmError::from(Error::Unavailable));
        }
        self.check_send(peer, scope, now)?;
        let named = find(&mut self.named.open, peer, number)?;
        let mut send = |packet: &[u8]| {
            queue_frame(
                &mut self.mesh,
                &mut self.wire_buf,
                &mut self.pending_outbound,
                (peer, scope),
                packet,
                now,
            );
        };
        let packet = self.named.packet.as_mut_slice();
        if named.channel.binding().kind().unreliable() {
            if stream_id != 1 {
                return Err(WasmError::from(Error::Packet));
            }
            let expires_ms = match named.ttl_ms {
                0 => 0,
                ttl => now_ms.saturating_add(ttl.into()),
            };
            let length = named.channel.update_into(payload, expires_ms, packet)?;
            send(&packet[..length]);
        } else {
            if named.full(payload.len()) {
                return Err(WasmError::from(Error::Capacity));
            }
            let out = &mut self.named.out;
            named.channel.send(stream_id, payload, now, out)?;
            if named.unconfirmed.is_empty() {
                named.window.note_active(now);
            }
            named.unconfirmed.push_back(payload.len());
            named.transmit(out, packet, now, &mut send)?;
        }
        let session = named.channel.session();
        Ok(SendMessageSummary {
            frames_queued: session.map_or(0, ChannelSession::queued_count),
            inflight: session.map_or(0, ChannelSession::inflight_count),
            outbound_count: self.pending_outbound.len(),
        })
    }

    /// Say goodbye and forget the channel. An unknown one is closed already.
    pub fn close_named(&mut self, peer: Id, number: u32, now_ms: u64) -> usize {
        if let Ok(named) = find(&mut self.named.open, peer, number) {
            let scope = named.channel.binding().scope();
            let packet = self.named.packet.as_mut_slice();
            // Fails if the ends never met.
            if let Ok(length) = named.channel.close_into(packet) {
                queue_frame(
                    &mut self.mesh,
                    &mut self.wire_buf,
                    &mut self.pending_outbound,
                    (peer, scope),
                    &packet[..length],
                    instant_from_ms(now_ms),
                );
            }
            self.remove_named(number);
        }
        self.pending_outbound.len()
    }

    /// Say how many frames of a channel's messages the application has not read
    /// yet. They use up the window, so that the peer waits for a slow reader.
    pub fn set_named_unread(
        &mut self,
        peer: Id,
        number: u32,
        frames: usize,
        now_ms: u64,
    ) -> WasmResult<()> {
        let now = instant_from_ms(now_ms);
        let named = find(&mut self.named.open, peer, number)?;
        let credit = |named: &Named| {
            let session = named.channel.session();
            session.map_or(0, ChannelSession::advertised_credit)
        };
        let before = credit(named);
        named.channel.set_unread(frames);
        if credit(named) > before {
            named.grant = Some(Grant::new(now));
            self.repeat_named_grant(number, now)?;
        }
        Ok(())
    }

    /// Say goodbye on every channel. An application that waits for a message
    /// would otherwise wait until this client comes back.
    pub(crate) fn close_all_named(&mut self, now_ms: u64) {
        let open = self.named.open.iter();
        let all: Vec<(Id, u32)> = open.map(|(&number, named)| (named.peer, number)).collect();
        for (peer, number) in all {
            self.close_named(peer, number, now_ms);
        }
    }

    /// Drop the channels to a peer that is no contact any more.
    pub(crate) fn forget_named(&mut self, peer: Id) {
        let open = self.named.open.iter();
        let of_peer = open.filter(|(_, named)| named.peer == peer);
        let numbers: Vec<u32> = of_peer.map(|(&number, _)| number).collect();
        for number in numbers {
            self.remove_named(number);
        }
    }

    pub(crate) fn revoke_named(&mut self, peer: Id, events: &mut Vec<MeshEvent>) {
        let numbers: Vec<u32> = self
            .named
            .open
            .iter()
            .filter_map(|(&number, named)| (named.peer == peer).then_some(number))
            .collect();
        for number in numbers {
            self.end_named(number, End::Failed(Error::Denied), events);
        }
    }

    /// Forget a channel. Its scope goes with the last one that uses it, unless
    /// the application granted it as well.
    fn remove_named(&mut self, number: u32) {
        let Some(named) = self.named.open.remove(&number) else {
            return;
        };
        let (peer, binding) = (named.peer, named.channel.binding());
        let scope = binding.scope();
        self.named.routes.remove(&(peer, scope, binding.route()));
        if !self.named.uses(peer, scope) && !self.granted(peer, scope) {
            self.mesh.revoke_app_scope(peer, scope);
        }
    }

    fn end_named(&mut self, number: u32, end: End, events: &mut Vec<MeshEvent>) {
        let Some(named) = self.named.open.get(&number) else {
            return;
        };
        let (peer_id, scope, channel_id) = (named.peer.text(), 0, number);
        events.push(match end {
            End::Closed => MeshEvent::ChannelClosed {
                peer_id,
                scope,
                channel_id,
            },
            End::Stalled => MeshEvent::ChannelStalled {
                peer_id,
                scope,
                channel_id,
            },
            End::Failed(error) => MeshEvent::ChannelFailed {
                peer_id,
                scope,
                channel_id,
                error: error.code(),
            },
        });
        self.remove_named(number);
    }

    /// Take a packet in an `LNE1` envelope. The mesh has authenticated the peer
    /// and checked the envelope and the scope.
    pub(crate) fn receive_named(
        &mut self,
        (from, scope): (Id, AppScope),
        path_revision: u64,
        packet: &[u8],
        now_ms: u64,
        events: &mut Vec<MeshEvent>,
    ) -> WasmResult<()> {
        let now = instant_from_ms(now_ms);
        let envelope = routed::Packet::decode(packet)?;
        let Some(&number) = self.named.routes.get(&(from, scope, envelope.route)) else {
            // Nobody here has this channel. Say so to a peer that may use the
            // scope, or else it repeats itself until it gives up.
            if self.granted(from, scope)
                && let Some(unknown) = envelope.unknown()
            {
                queue_frame(
                    &mut self.mesh,
                    &mut self.wire_buf,
                    &mut self.pending_outbound,
                    (from, scope),
                    &unknown,
                    now,
                );
            }
            return Ok(());
        };
        let step = self
            .follow_path(number, path_revision, now)
            .and_then(|()| self.step_named(number, packet, now_ms, events));
        match step {
            Ok(true) => self.drive_named(number, now, events),
            Ok(false) => {}
            Err(end) => self.end_named(number, end, events),
        }
        Ok(())
    }

    /// Start over on another path, unless something may be lost.
    fn follow_path(&mut self, number: u32, revision: u64, now: Instant) -> Result<(), End> {
        let named = self.named.open.get_mut(&number).ok_or(Error::State)?;
        if named.channel.revision() == revision {
            return Ok(());
        }
        named.start_over(named.channel.uncertain(), now)?;
        // The application still has to read what it has.
        let unread = named.channel.unread();
        named.channel = Channel::new(
            self.identity_id,
            named.peer,
            revision,
            named.channel.binding().clone(),
            MAX_WINDOW,
            named.passive && !named.opened,
        )?;
        named.channel.set_unread(unread);
        Ok(())
    }

    /// Returns whether the channel has something to say at once.
    fn step_named(
        &mut self,
        number: u32,
        packet: &[u8],
        now_ms: u64,
        events: &mut Vec<MeshEvent>,
    ) -> Result<bool, End> {
        let now = instant_from_ms(now_ms);
        let room = MAX_INBOUND_MESSAGES.saturating_sub(self.inbound_messages.len());
        let named = self.named.open.get_mut(&number).ok_or(Error::State)?;
        let (peer, scope) = (named.peer, named.channel.binding().scope());
        let (out, buffer) = (&mut self.named.out, self.named.packet.as_mut_slice());
        let mut send = |packet: &[u8]| {
            queue_frame(
                &mut self.mesh,
                &mut self.wire_buf,
                &mut self.pending_outbound,
                (peer, scope),
                packet,
                now,
            );
        };
        let revision = named.channel.revision();
        let step = named
            .channel
            .receive(packet, revision, now, || Ok(now_ms), room, out)?;
        let (kind, acknowledge, delivered) = match step {
            Step::Ignored | Step::Full | Step::Dropped => return Ok(false),
            Step::Reply(reply) => {
                send(&reply);
                return Ok(false);
            }
            Step::Paired(reply) => {
                send(&reply);
                return Ok(true);
            }
            Step::Restarted { reply, uncertain } => {
                named.start_over(uncertain, now)?;
                send(&reply);
                return Ok(true);
            }
            // Every call went with the channel. Other kinds wait for the peer to
            // open it again.
            Step::Unknown => {
                if named.channel.binding().kind() == ChannelKind::Rpc && named.opened {
                    return Err(End::Failed(Error::State));
                }
                return Ok(false);
            }
            Step::Closed(reply) => {
                if let Some(reply) = reply {
                    send(&reply);
                }
                return Err(End::Closed);
            }
            Step::Update(update) => {
                if room > 0 {
                    self.inbound_messages.push_back(InboundChannelMessage {
                        peer_id: peer,
                        scope: None,
                        channel_id: number,
                        stream_id: 1,
                        is_mutation: false,
                        payload: update.payload.to_vec(),
                        expires_ms: update.expires_ms,
                    });
                }
                return Ok(false);
            }
            Step::Frame {
                kind,
                acknowledge,
                delivered,
            } => (kind, acknowledge, delivered),
        };
        if kind == FrameKind::Data {
            // The acknowledgement below also carries the credit.
            named.grant = None;
        }
        if acknowledge {
            let length = named.channel.acknowledge_into(buffer)?;
            send(&buffer[..length]);
        }
        named.transmit(out, buffer, now, &mut send)?;
        for message in out.messages.drain(..) {
            self.inbound_messages.push_back(InboundChannelMessage {
                peer_id: peer,
                scope: None,
                channel_id: number,
                stream_id: message.stream_id,
                is_mutation: true,
                payload: message.payload,
                expires_ms: 0,
            });
        }
        if delivered > 0 {
            named.confirm(delivered, now);
            events.push(MeshEvent::MessagesDelivered {
                peer_id: peer.text(),
                scope: 0,
                channel_id: number,
                count: delivered,
            });
        }
        if named.channel.ready() && !named.told {
            (named.opened, named.told) = (true, true);
            events.push(MeshEvent::ChannelOpened {
                peer_id: peer.text(),
                scope: 0,
                channel_id: number,
                path_revision: revision,
            });
        }
        Ok(false)
    }

    pub(crate) fn tick_named(&mut self, now: Instant, events: &mut Vec<MeshEvent>) {
        let numbers: Vec<u32> = self.named.open.keys().copied().collect();
        for number in numbers {
            self.drive_named(number, now, events);
        }
    }

    /// Look for the peer, repeat what was lost, and end what waited too long.
    fn drive_named(&mut self, number: u32, now: Instant, events: &mut Vec<MeshEvent>) {
        let Some(named) = self.named.open.get(&number) else {
            return;
        };
        let revision = self.mesh.peer_path_revision(named.peer);
        let result = match revision {
            Some(revision) => self
                .follow_path(number, revision, now)
                .and_then(|()| self.repeat_named(number, now)),
            None => Err(End::Closed),
        };
        if let Err(end) = result {
            self.end_named(number, end, events);
        }
    }

    fn repeat_named(&mut self, number: u32, now: Instant) -> Result<(), End> {
        let named = self.named.open.get_mut(&number).ok_or(Error::State)?;
        if named.channel.overdue(now) {
            return Err(End::Stalled);
        }
        let (peer, scope) = (named.peer, named.channel.binding().scope());
        // What does not fit now is still due in the next tick.
        if !self.mesh.is_peer_live(peer, now)
            || self.pending_outbound.len() >= MAX_OUTBOUND_DATAGRAMS
        {
            return Ok(());
        }
        let mut send = |packet: &[u8]| {
            queue_frame(
                &mut self.mesh,
                &mut self.wire_buf,
                &mut self.pending_outbound,
                (peer, scope),
                packet,
                now,
            );
        };
        if let Some(hello) = named.channel.probe(now) {
            send(&hello);
        }
        let (out, buffer) = (&mut self.named.out, self.named.packet.as_mut_slice());
        let open = named.channel.tick(now, out).map_err(|error| match error {
            Error::Unavailable => End::Stalled,
            error => End::Failed(error),
        })?;
        if let Some(open) = open {
            send(&open);
        }
        named.transmit(out, buffer, now, &mut send)?;
        self.repeat_named_grant(number, now)?;
        Ok(())
    }

    fn repeat_named_grant(&mut self, number: u32, now: Instant) -> Result<(), Error> {
        let Some(named) = self.named.open.get_mut(&number) else {
            return Ok(());
        };
        if Grant::take_due(&mut named.grant, now) {
            let packet = self.named.packet.as_mut_slice();
            let length = named.channel.acknowledge_into(packet)?;
            queue_frame(
                &mut self.mesh,
                &mut self.wire_buf,
                &mut self.pending_outbound,
                (named.peer, named.channel.binding().scope()),
                &packet[..length],
                now,
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
