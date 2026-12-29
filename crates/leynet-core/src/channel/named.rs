//! Named application channels (`specs/leynet-v1.md`, "Named application
//! channels"), without I/O.
//!
//! This is all that both ends of a name have to do alike: compare the
//! [`Binding`], pair their opens (`LNE1`), run the `LNC1` session of the pair
//! and carry `LND1` updates beside it. The caller moves packets and time, holds
//! what its application has not read, and decides who may open what.

use std::collections::VecDeque;
use std::time::Duration;

use sha2::{Digest, Sha256};

use super::routed::{self, Datagram, Event, Exchange, Route};
use super::{
    AppScope, ChannelFrameRef, ChannelProfile, ChannelSession, ChannelStepEvent, FrameKind,
    MAX_CONCURRENT_STREAMS, MAX_FRAME_PAYLOAD, ReceivedMessage, random_channel_id,
};
use crate::identity::Id;
use crate::{Error, Instant, Result};

/// Largest reliable message.
pub const MAX_MESSAGE: usize = 65536;
/// How long a message may wait for its acknowledgement.
pub const WRITE_LIMIT: Duration = Duration::from_secs(30);
/// Carries the binding, before any message.
const BIND: u32 = u32::MAX;
// Every message admitted to one channel, split into frames.
const MAX_QUEUED_FRAMES: usize = 32 * MAX_MESSAGE.div_ceil(MAX_FRAME_PAYLOAD);
const RETRY: Duration = Duration::from_millis(250);

/// What a name is used for. Both ends have to choose the same.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[repr(u8)]
pub enum ChannelKind {
    Messages = 0,
    Service = 1,
    Stream = 2,
    File = 3,
    Datagram = 4,
    Sequenced = 5,
    Latest = 6,
    Rpc = 7,
}

impl ChannelKind {
    /// Whether it carries updates that nobody confirms or repeats.
    pub const fn unreliable(self) -> bool {
        matches!(self, Self::Datagram | Self::Sequenced | Self::Latest)
    }
}

impl TryFrom<u8> for ChannelKind {
    type Error = Error;

    /// The purpose byte of a binding.
    fn try_from(purpose: u8) -> Result<Self> {
        Ok(match purpose {
            0 => Self::Messages,
            1 => Self::Service,
            2 => Self::Stream,
            3 => Self::File,
            4 => Self::Datagram,
            5 => Self::Sequenced,
            6 => Self::Latest,
            7 => Self::Rpc,
            _ => return Err(Error::Configuration),
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Message {
    pub stream_id: u32,
    pub payload: Vec<u8>,
}

/// The name, purpose and stream number that both ends compare (`LNB1`).
#[derive(Clone, Debug)]
pub struct Binding {
    kind: ChannelKind,
    name: String,
    scope: AppScope,
    route: Route,
    bytes: Vec<u8>,
}

impl Binding {
    /// Only [`ChannelKind::Stream`] has a stream number, and it is not zero.
    pub fn new(kind: ChannelKind, name: &str, stream: Option<u32>) -> Result<Self> {
        if !(1..=128).contains(&name.len())
            || !name.bytes().all(|c| c.is_ascii_graphic())
            || (kind == ChannelKind::Stream) != stream.is_some()
            || stream == Some(0)
        {
            return Err(Error::Configuration);
        }
        let mut bytes = b"LNB1".to_vec();
        bytes.push(kind as u8);
        if let Some(id) = stream {
            bytes.extend(id.to_be_bytes())
        }
        bytes.extend_from_slice(name.as_bytes());
        // Only a routing hint. Verify every byte on both peers before delivering data.
        let hash = Sha256::digest(&bytes);
        let tag = hash[0].max(1);
        let mut route = [0; 16];
        route.copy_from_slice(&hash[..16]);
        Ok(Self {
            kind,
            name: name.into(),
            scope: AppScope::from_wire_tag(tag)?,
            route,
            bytes,
        })
    }
    pub fn kind(&self) -> ChannelKind {
        self.kind
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn scope(&self) -> AppScope {
        self.scope
    }
    pub fn route(&self) -> Route {
        self.route
    }
}

/// The `LNC1` session of one pair of opens, up to and past its binding.
struct Driver {
    local: Id,
    peer: Id,
    revision: u64,
    binding: Binding,
    session: Option<ChannelSession>,
    last_open: Option<Instant>,
    sent_binding: bool,
    remote_bound: bool,
    ready: bool,
    window: u16,
    unread: usize,
    retries: u64,
    completed: Vec<ReceivedMessage>,
}

impl Driver {
    fn new(local: Id, peer: Id, revision: u64, binding: Binding, window: u16) -> Self {
        Self {
            local,
            peer,
            revision,
            binding,
            session: None,
            last_open: None,
            sent_binding: false,
            remote_bound: false,
            ready: false,
            window,
            unread: 0,
            retries: 0,
            completed: Vec::new(),
        }
    }
    fn session(&self, id: u32) -> Result<ChannelSession> {
        let mut session = ChannelSession::new(
            self.peer,
            self.binding.scope,
            self.revision,
            id,
            ChannelProfile {
                max_message_bytes: MAX_MESSAGE,
                initial_credit: self.window,
                max_outbound_queue: usize::from(self.window) + MAX_QUEUED_FRAMES,
                retransmit_interval: RETRY,
                max_retransmits: 40,
            },
        )?
        .with_congestion_control();
        session.set_unread(self.held());
        Ok(session)
    }
    /// The unread frames that count against the window. The peer's binding always
    /// fits, or else a slow reader would keep the two ends from meeting.
    fn held(&self) -> usize {
        if self.remote_bound {
            self.unread
        } else {
            self.unread.min(usize::from(self.window).saturating_sub(1))
        }
    }
    fn idle(&self) -> bool {
        self.session
            .as_ref()
            .is_none_or(|s| s.inflight_count() == 0 && s.queued_count() == 0)
    }
    /// Returns the `OPEN` frame when that is due.
    fn tick(&mut self, now: Instant, seqs: &mut Vec<(u32, usize)>) -> Result<Option<Vec<u8>>> {
        let mut open = None;
        if self.local < self.peer
            && !self.sent_binding
            && self
                .last_open
                .is_none_or(|t| now.saturating_duration_since(t) >= RETRY)
        {
            if self.session.is_none() {
                self.session = Some(self.session(random_channel_id()?)?);
            } else {
                self.retries += 1;
            }
            self.last_open = Some(now);
            open = Some(self.session.as_mut().ok_or(Error::State)?.open_frame()?);
        }
        if let Some(session) = &mut self.session {
            let added = session.poll_retransmit_seqs(now, seqs)?;
            self.retries += added as u64;
        }
        Ok(open)
    }
    /// Returns whether the frame wants an acknowledgement.
    fn input(
        &mut self,
        frame: ChannelFrameRef<'_>,
        revision: u64,
        now: Instant,
        out: &mut Output,
    ) -> Result<bool> {
        if self.session.is_none() {
            if self.local < self.peer || frame.kind != FrameKind::Open {
                return Ok(false);
            }
            self.session = Some(self.session(frame.channel_id)?);
        }
        let session = self.session.as_mut().ok_or(Error::State)?;
        if frame.channel_id != session.channel_id() {
            return Ok(false);
        }
        if frame.kind == FrameKind::Open && self.local < self.peer {
            return Err(Error::State);
        }
        let mut needs_ack = false;
        match session.receive_frame_step_reusing(
            frame,
            revision,
            now,
            &mut out.frames,
            &mut self.completed,
        )? {
            ChannelStepEvent::Opened => needs_ack = true,
            ChannelStepEvent::Acked => {}
            ChannelStepEvent::Data { mut messages } => {
                for m in messages.drain(..) {
                    if !self.remote_bound {
                        if m.stream_id != BIND || m.payload != self.binding.bytes {
                            return Err(Error::Denied);
                        }
                        self.remote_bound = true;
                        session.set_unread(self.unread);
                    } else {
                        if !(1..=MAX_CONCURRENT_STREAMS as u32).contains(&m.stream_id) {
                            return Err(Error::Packet);
                        }
                        out.messages.push(Message {
                            stream_id: m.stream_id,
                            payload: m.payload,
                        });
                    }
                }
                self.completed = messages;
                needs_ack = true;
            }
            ChannelStepEvent::Closed | ChannelStepEvent::RemoteError { .. } => {
                return Err(Error::Unavailable);
            }
            ChannelStepEvent::ChannelReset(_) | ChannelStepEvent::StreamCancelled { .. } => {
                return Err(Error::State);
            }
        }
        if !self.sent_binding {
            session.enqueue_message_seqs(BIND, &self.binding.bytes, false, now, &mut out.frames)?;
            self.sent_binding = true;
        }
        self.ready |= self.remote_bound && self.idle();
        Ok(needs_ack)
    }
}

/// What a step leaves to do, in lists that the caller uses again.
#[derive(Debug, Default)]
pub struct Output {
    /// Sequence and encoded length of each frame that may go out. Take it with
    /// [`Channel::transmit_into`] when its turn comes.
    pub frames: Vec<(u32, usize)>,
    /// Complete messages, in order. An acknowledgement confirms them.
    pub messages: Vec<Message>,
}

impl Output {
    fn clear(&mut self) {
        self.frames.clear();
        self.messages.clear();
    }
}

/// What a packet from the peer means. An error ends the channel.
#[derive(Debug)]
pub enum Step<'a> {
    /// Nothing, for example a repetition.
    Ignored,
    /// Send this packet.
    Reply(Vec<u8>),
    /// Send this packet. This end knows the peer's open now. Before the channel is
    /// ready, that can be a newer one than before.
    Paired(Vec<u8>),
    /// Send this packet. The peer opened the channel anew, so this end started
    /// over too. The `uncertain` messages may have arrived or not.
    Restarted {
        reply: Vec<u8>,
        uncertain: usize,
    },
    /// The peer has lost this channel.
    Unknown,
    /// There is no room for the messages that this frame completes. The peer
    /// sends it again.
    Full,
    /// An update that comes too early or too late.
    Dropped,
    Update(Datagram<'a>),
    /// A frame of the session. The [`Output`] has the rest.
    Frame {
        kind: FrameKind,
        /// The peer waits for an acknowledgement. One can answer many frames.
        acknowledge: bool,
        /// How many more of our messages have arrived, oldest first.
        delivered: usize,
    },
    /// The peer ended the channel. Send this packet, if there is one.
    Closed(Option<Vec<u8>>),
}

/// One end of a named channel with one peer, on one path.
pub struct Channel {
    exchange: Exchange,
    driver: Driver,
    passive: bool,
    /// The last frame of each message that waits for its acknowledgement.
    pending: VecDeque<(u32, Instant)>,
    /// Updates sent, and the newest one accepted.
    updates: u64,
    newest: u64,
    ack: Vec<u8>,
}

impl Channel {
    /// `window` is how many frames this end holds for the peer. A `passive` end
    /// says nothing before the peer does.
    pub fn new(
        local: Id,
        peer: Id,
        revision: u64,
        binding: Binding,
        window: u16,
        passive: bool,
    ) -> Result<Self> {
        Ok(Self {
            exchange: Exchange::new(binding.route)?,
            driver: Driver::new(local, peer, revision, binding, window),
            passive,
            pending: VecDeque::new(),
            updates: 0,
            newest: 0,
            ack: Vec::new(),
        })
    }
    pub fn binding(&self) -> &Binding {
        &self.driver.binding
    }
    pub fn revision(&self) -> u64 {
        self.driver.revision
    }
    /// Whether messages can pass in both directions.
    pub fn ready(&self) -> bool {
        self.driver.ready
    }
    /// Messages that were sent and may not have arrived.
    pub fn uncertain(&self) -> usize {
        self.pending.len()
    }
    /// Whether the oldest message has waited too long for its acknowledgement.
    pub fn overdue(&self, now: Instant) -> bool {
        self.pending
            .front()
            .is_some_and(|&(_, sent)| now.saturating_duration_since(sent) >= WRITE_LIMIT)
    }
    /// Frames and openings that were repeated after a timeout.
    pub fn retries(&self) -> u64 {
        self.driver.retries
    }
    /// The session below, for its measurements.
    pub fn session(&self) -> Option<&ChannelSession> {
        self.driver.session.as_ref()
    }
    /// See [`ChannelSession::path_moved`].
    pub fn path_moved(&mut self, now: Instant) {
        if let Some(session) = &mut self.driver.session {
            session.path_moved(now);
        }
    }
    /// See [`ChannelSession::set_unread`].
    pub fn set_unread(&mut self, frames: usize) {
        self.driver.unread = frames;
        let held = self.driver.held();
        if let Some(session) = &mut self.driver.session {
            session.set_unread(held);
        }
    }

    /// The frames from the last [`Self::set_unread`].
    pub fn unread(&self) -> usize {
        self.driver.unread
    }

    /// Take a packet from the peer. `slots` is how many complete messages the
    /// caller has room for. `unix_ms` is asked for updates that expire.
    pub fn receive<'a>(
        &mut self,
        packet: &'a [u8],
        revision: u64,
        now: Instant,
        unix_ms: impl FnOnce() -> Result<u64>,
        slots: usize,
        out: &mut Output,
    ) -> Result<Step<'a>> {
        out.clear();
        if revision != self.driver.revision {
            return Err(Error::State);
        }
        self.passive = false;
        // Without a settled pair, no frame has come and nothing starts over.
        let known = self.exchange.settled();
        let body = match self.exchange.receive(packet, now)? {
            Event::Ignore => return Ok(Step::Ignored),
            Event::Reply(reply) => return Ok(Step::Reply(reply)),
            Event::Unknown => return Ok(Step::Unknown),
            Event::Established(reply) if !known => return Ok(Step::Paired(reply)),
            Event::Established(reply) => {
                let uncertain = self.pending.len();
                self.start_over();
                return Ok(Step::Restarted { reply, uncertain });
            }
            Event::Frame(body) => body,
        };
        if routed::is_datagram(body) {
            return self.update(Datagram::decode(body)?, unix_ms);
        }
        let frame = ChannelFrameRef::decode(body)?;
        let driver = &mut self.driver;
        if frame.kind == FrameKind::Data
            && driver.remote_bound
            && !driver
                .session
                .as_ref()
                .is_some_and(|s| s.can_receive(&frame, slots))
        {
            return Ok(Step::Full);
        }
        let (kind, id, ack_seq) = (frame.kind, frame.channel_id, frame.ack_seq);
        let acknowledge = match driver.input(frame, revision, now, out) {
            // Only echo a validated CLOSE for this channel incarnation.
            Err(Error::Unavailable) if kind == FrameKind::Close => {
                let session = driver.session.as_mut();
                let echo = session.and_then(|s| s.close_frame().ok());
                let echo = echo.and_then(|frame| self.exchange.frame(&frame).ok());
                return Ok(Step::Closed(echo));
            }
            result => result?,
        };
        if driver.binding.kind.unreliable() && !out.messages.is_empty() {
            return Err(Error::Packet);
        }
        let mut delivered = 0;
        if kind == FrameKind::Ack
            && driver
                .session
                .as_ref()
                .is_some_and(|s| s.channel_id() == id)
        {
            while self
                .pending
                .front()
                .is_some_and(|&(last, _)| last <= ack_seq)
            {
                self.pending.pop_front();
                delivered += 1;
            }
        }
        Ok(Step::Frame {
            kind,
            acknowledge,
            delivered,
        })
    }

    fn update<'a>(
        &mut self,
        update: Datagram<'a>,
        unix_ms: impl FnOnce() -> Result<u64>,
    ) -> Result<Step<'a>> {
        let kind = self.driver.binding.kind;
        if !kind.unreliable() {
            return Err(Error::Packet);
        }
        if !self.driver.remote_bound
            || (kind != ChannelKind::Datagram && update.sequence <= self.newest)
            || (update.expires_ms != 0 && update.expires_ms <= unix_ms()?)
        {
            return Ok(Step::Dropped);
        }
        self.newest = update.sequence;
        Ok(Step::Update(update))
    }

    fn start_over(&mut self) {
        let old = &self.driver;
        let binding = old.binding.clone();
        self.driver = Driver {
            unread: old.unread,
            ..Driver::new(old.local, old.peer, old.revision, binding, old.window)
        };
        self.pending.clear();
        self.updates = 0;
        self.newest = 0;
    }

    /// Whether this packet answers our own close. Nothing else counts any more.
    pub fn closes(&mut self, packet: &[u8], now: Instant) -> bool {
        let id = self.driver.session.as_ref().map(ChannelSession::channel_id);
        matches!(self.exchange.receive(packet, now), Ok(Event::Frame(body))
            if ChannelFrameRef::decode(body)
                .is_ok_and(|f| f.kind == FrameKind::Close && Some(f.channel_id) == id))
    }

    /// The packet that looks for the peer's end, when it is due. Call this and
    /// then [`Self::tick`] every 100 ms or more often.
    pub fn probe(&mut self, now: Instant) -> Option<Vec<u8>> {
        if self.passive {
            return None;
        }
        self.exchange.poll_binding(now, self.driver.ready)
    }

    /// Whether both ends know each other's open, so that [`Self::tick`] can go on.
    pub fn paired(&self) -> bool {
        self.exchange.established()
    }

    /// Repeat what was lost. Returns the packet that opens the session when that
    /// is due. It goes before the frames in `out`.
    pub fn tick(&mut self, now: Instant, out: &mut Output) -> Result<Option<Vec<u8>>> {
        out.clear();
        if !self.paired() {
            return Ok(None);
        }
        let open = self.driver.tick(now, &mut out.frames)?;
        open.map(|frame| self.exchange.frame(&frame)).transpose()
    }

    /// Accept a reliable message. Its frames repeat until they arrive.
    pub fn send(
        &mut self,
        stream_id: u32,
        payload: &[u8],
        now: Instant,
        out: &mut Output,
    ) -> Result<()> {
        out.clear();
        if self.driver.binding.kind.unreliable()
            || payload.len() > MAX_MESSAGE
            || !(1..=MAX_CONCURRENT_STREAMS as u32).contains(&stream_id)
        {
            return Err(Error::Packet);
        }
        if !self.driver.ready {
            return Err(Error::State);
        }
        let session = self.driver.session.as_mut().ok_or(Error::State)?;
        session.enqueue_message_seqs(stream_id, payload, true, now, &mut out.frames)?;
        self.pending.push_back((session.last_sequence(), now));
        Ok(())
    }

    /// Write one update to `out`, for a channel of an unreliable kind. Nobody
    /// repeats it. A zero `expires_ms` never expires.
    pub fn update_into(
        &mut self,
        payload: &[u8],
        expires_ms: u64,
        out: &mut [u8],
    ) -> Result<usize> {
        if !self.driver.binding.kind.unreliable() || payload.len() > MAX_FRAME_PAYLOAD {
            return Err(Error::Packet);
        }
        if !self.driver.ready {
            return Err(Error::State);
        }
        self.updates = self.updates.checked_add(1).ok_or(Error::State)?;
        let mut body = [0u8; routed::DATAGRAM_HEADER_LEN + MAX_FRAME_PAYLOAD];
        let length = Datagram {
            sequence: self.updates,
            expires_ms,
            payload,
        }
        .encode_to_slice(&mut body)?;
        self.exchange.encode_frame_into(&body[..length], out)
    }

    /// Write a frame from [`Output::frames`] to `out`. `None` if it was
    /// acknowledged while it waited for its turn.
    pub fn transmit_into(
        &mut self,
        sequence: u32,
        now: Instant,
        out: &mut [u8],
    ) -> Result<Option<usize>> {
        let session = self.driver.session.as_mut().ok_or(Error::State)?;
        session
            .take_for_transmit(sequence, now)
            .map(|frame| self.exchange.encode_frame_into(frame, out))
            .transpose()
    }

    /// Write the current acknowledgement to `out`.
    pub fn acknowledge_into(&mut self, out: &mut [u8]) -> Result<usize> {
        let session = self.driver.session.as_ref().ok_or(Error::State)?;
        session.build_ack_frame_into(&mut self.ack)?;
        self.exchange.encode_frame_into(&self.ack, out)
    }

    /// End the session and write the goodbye to `out`. Fails if there was none.
    pub fn close_into(&mut self, out: &mut [u8]) -> Result<usize> {
        let session = self.driver.session.as_mut().ok_or(Error::State)?;
        self.exchange
            .encode_frame_into(&session.close_frame()?, out)
    }
}

#[cfg(test)]
mod tests;
