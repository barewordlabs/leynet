//! Reliable, ordered, credit-flow-controlled application channels (`LNC1`)
//! multiplexed inside `LNM1` Noise records (`specs/leynet-v1.md` §5).
//!
//! - Uses explicit opt-in open [`AppScope`] peer permissions (`1..=255`)
//!   completely separate from `Access::{Full, Services, Packets}`.
//! - Enforces strict bounded receiver-advertised frame credit and caller-defined
//!   [`ChannelProfile`] message ceilings.
//! - Binds every session to `(peer_id, scope, path_revision, channel_nonce)`.
//!   Normal Noise rekeying on the same `path_revision` continues seamlessly; any
//!   `path_revision` advance immediately terminates the session (`ChannelReset`),
//!   drops all retransmission queues, and reports in-flight mutating streams so
//!   callers map them to outcome-unknown without replaying them.

mod congestion;
mod frame;
pub mod named;
pub mod routed;
#[cfg(test)]
mod tests;
mod window;

use crate::Instant;
use std::borrow::Cow;
use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

use crate::identity::Id;
use crate::{Error, Result, random};
use congestion::Congestion;
pub use frame::{
    AppScope, ChannelFrame, ChannelFrameRef, FLAG_FIN_MESSAGE, FLAG_IS_MUTATION, FrameKind,
    HEADER_LEN, MAGIC, MAX_CONCURRENT_STREAMS, MAX_ENCODED_FRAME, MAX_FRAME_PAYLOAD, MAX_WINDOW,
    VERSION,
};
pub use window::SendWindow;

/// Caller-defined resource and flow-control profile for one `LNC1` channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelProfile {
    pub max_message_bytes: usize,
    pub initial_credit: u16,
    pub max_outbound_queue: usize,
    pub retransmit_interval: Duration,
    pub max_retransmits: u8,
}

/// One in-flight stream reported when a `path_revision` reset tears down a channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InflightStreamOutcome {
    pub stream_id: u32,
    pub is_mutation: bool,
}

/// Terminal reset summary emitted whenever `path_revision` advances.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelResetInfo {
    pub old_revision: u64,
    pub new_revision: u64,
    pub inflight_streams: Vec<InflightStreamOutcome>,
}

/// One complete, ordered application message delivered by [`ChannelSession`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedMessage {
    pub stream_id: u32,
    pub is_mutation: bool,
    pub payload: Vec<u8>,
}

/// Events surfaced to upper-layer consumers of [`ChannelSession`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelEvent {
    /// Peer opened the channel; caller should transmit `ack_frame`.
    Opened { ack_frame: Vec<u8> },
    /// One or more complete ordered application messages assembled; caller should transmit `ack_frame`.
    Messages {
        messages: Vec<ReceivedMessage>,
        ack_frame: Vec<u8>,
    },
    /// Partial/out-of-order data buffered; caller should transmit `ack_frame`.
    AckOnly { ack_frame: Vec<u8> },
    /// Peer ACK freed send credit; caller should transmit any newly ready frames.
    OutboundReady { frames: Vec<Vec<u8>> },
    /// Peer explicitly cancelled `stream_id`.
    StreamCancelled { stream_id: u32 },
    /// Peer closed the channel cleanly.
    Closed,
    /// Peer returned a protocol/backpressure error and closed the channel.
    RemoteError { code: u16, detail: String },
    /// Underlying `LNM1` `path_revision` changed; channel is closed and must NOT replay mutations.
    ChannelReset(ChannelResetInfo),
}

/// Outcome of [`ChannelSession::receive_frame_step`]. The caller builds the ACK
/// and takes each ready frame when it is due.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelStepEvent {
    /// Peer opened the channel; caller should transmit an ACK frame.
    Opened,
    /// Data processed; zero or more complete ordered messages assembled.
    Data { messages: Vec<ReceivedMessage> },
    /// Peer ACK processed; any newly ready or fast-repaired `(seq, len)` were pushed to `out_seqs`.
    Acked,
    /// Peer explicitly cancelled `stream_id`.
    StreamCancelled { stream_id: u32 },
    /// Peer closed the channel cleanly.
    Closed,
    /// Peer returned a protocol/backpressure error and closed the channel.
    RemoteError { code: u16, detail: String },
    /// Underlying `LNM1` `path_revision` changed; channel is closed and must NOT replay mutations.
    ChannelReset(ChannelResetInfo),
}

#[derive(Debug, Clone)]
struct PendingOutbound {
    seq: u32,
    stream_id: u32,
    encoded: Vec<u8>,
    is_mutation: bool,
    /// The first fragment of its message.
    begins: bool,
}

#[derive(Debug, Clone)]
struct InflightFrame {
    seq: u32,
    stream_id: u32,
    is_mutation: bool,
    encoded: Vec<u8>,
    last_sent: Instant,
    retransmits: u8,
}

#[derive(Debug, Clone)]
struct BufferedData {
    stream_id: u32,
    flags: u16,
    payload: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
struct StreamAssembly {
    is_mutation: bool,
    bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionState {
    Active,
    Closed,
    Reset,
}

/// Enough recycled frame buffers for up to nine pipelined 64 KiB messages; cleared on idle.
const SPARE: usize = 512;

/// Reliable ordered credit-flow-controlled `LNC1` session bound to one
/// `(peer_id, scope, path_revision, channel_nonce)`.
#[derive(Debug)]
pub struct ChannelSession {
    peer_id: Id,
    scope: AppScope,
    path_revision: u64,
    channel_id: u32,
    channel_nonce: [u8; 16],
    profile: ChannelProfile,
    state: SessionState,
    opened: bool,
    effective_max_send_message_bytes: usize,

    // Outbound state
    next_send_seq: u32,
    highest_sent_seq: u32,
    fast_repairs: u64,
    peer_credit_limit: u32,
    /// Whether the peer has stated its window. Until then ours has to do.
    window_stated: bool,
    congestion: Option<Congestion>,
    /// In sequence order, with gaps where frames were acknowledged early.
    inflight: VecDeque<InflightFrame>,
    queued: VecDeque<PendingOutbound>,
    /// Buffers of acknowledged frames, for the next ones.
    spare: Vec<Vec<u8>>,
    idle_since: Option<Instant>,

    // Inbound state
    expected_recv_seq: u32,
    recv_window: BTreeMap<u32, BufferedData>,
    stream_assemblies: BTreeMap<u32, StreamAssembly>,
    total_assembly_bytes: usize,
    /// Size of the last message that had several fragments.
    last_assembly: usize,
    unread: usize,
}

impl ChannelSession {
    /// Creates a new `LNC1` session bound to `(peer_id, scope, path_revision)`.
    pub fn new(
        peer_id: Id,
        scope: AppScope,
        path_revision: u64,
        channel_id: u32,
        profile: ChannelProfile,
    ) -> Result<Self> {
        if channel_id == 0
            || !(1..=MAX_WINDOW).contains(&profile.initial_credit)
            || profile.max_message_bytes == 0
        {
            return Err(Error::Configuration);
        }
        Ok(Self {
            peer_id,
            scope,
            path_revision,
            channel_id,
            channel_nonce: random()?,
            effective_max_send_message_bytes: profile.max_message_bytes,
            profile,
            state: SessionState::Active,
            opened: false,
            next_send_seq: 1,
            highest_sent_seq: 0,
            fast_repairs: 0,
            peer_credit_limit: u32::from(profile.initial_credit),
            window_stated: false,
            congestion: None,
            inflight: VecDeque::new(),
            queued: VecDeque::new(),
            spare: Vec::new(),
            idle_since: None,
            expected_recv_seq: 1,
            recv_window: BTreeMap::new(),
            stream_assemblies: BTreeMap::new(),
            total_assembly_bytes: 0,
            last_assembly: 0,
            unread: 0,
        })
    }

    pub const fn peer_id(&self) -> Id {
        self.peer_id
    }

    pub const fn scope(&self) -> AppScope {
        self.scope
    }

    pub const fn path_revision(&self) -> u64 {
        self.path_revision
    }

    pub const fn channel_id(&self) -> u32 {
        self.channel_id
    }

    pub const fn channel_nonce(&self) -> &[u8; 16] {
        &self.channel_nonce
    }

    pub const fn is_active(&self) -> bool {
        matches!(self.state, SessionState::Active)
    }

    pub const fn is_opened(&self) -> bool {
        self.opened
    }

    pub const fn effective_max_send_message_bytes(&self) -> usize {
        self.effective_max_send_message_bytes
    }

    /// Layer a local congestion window over the remote credit limit. The
    /// default leaves pacing to the caller for compatibility with raw sessions.
    pub fn with_congestion_control(mut self) -> Self {
        self.congestion = Some(Congestion::new(
            usize::from(self.profile.initial_credit),
            self.profile.retransmit_interval,
        ));
        self
    }

    /// The route changed under this session. Forget the old path's estimates
    /// and make the oldest frames due now, not after a backed-off timeout.
    pub fn path_moved(&mut self, now: Instant) {
        if let Some(control) = &mut self.congestion {
            *control = Congestion::new(control.limit, self.profile.retransmit_interval);
        }
        let due = now.checked_sub(self.retransmit_timeout()).unwrap_or(now);
        for (index, item) in self.inflight.iter_mut().enumerate() {
            item.last_sent = if index < Congestion::INITIAL {
                due
            } else {
                now
            };
            // Not zero: an acknowledgement could still be for the old copy.
            item.retransmits = 1;
        }
    }

    /// Last fragment assigned, including data waiting for credit.
    pub fn last_sequence(&self) -> u32 {
        self.next_send_seq - 1
    }
    /// A buffered FIN can release one message for every missing predecessor.
    /// Reserve that many slots before selectively acknowledging it. Non-final
    /// fragments can use the full receive window without reserving a slot each.
    pub fn can_receive(&self, frame: &ChannelFrameRef<'_>, slots: usize) -> bool {
        let seq = frame.seq;
        seq < self.expected_recv_seq
            || self.recv_window.contains_key(&seq)
            || slots > 0
                && (frame.flags & FLAG_FIN_MESSAGE == 0
                    || ((seq - self.expected_recv_seq) as usize) < slots)
    }

    pub fn fast_retransmits(&self) -> u64 {
        self.fast_repairs
    }

    pub fn congestion_window(&self) -> Option<usize> {
        self.congestion.as_ref().map(|c| c.window as usize)
    }

    /// Bytes per second that spread the congestion window over a round trip,
    /// with headroom to grow. Absent before the first round-trip sample.
    pub fn pacing_rate(&self) -> Option<f64> {
        let control = self.congestion.as_ref()?;
        let gain = if control.slow_start { 2.0 } else { 1.25 };
        let trip = control.srtt?.max(Duration::from_micros(100));
        Some(gain * control.window * MAX_FRAME_PAYLOAD as f64 / trip.as_secs_f64())
    }

    /// Smoothed time from submission to acknowledgement of an original frame.
    pub fn smoothed_rtt(&self) -> Option<Duration> {
        self.congestion.as_ref().and_then(|c| c.srtt)
    }

    pub fn retransmit_timeout(&self) -> Duration {
        self.congestion
            .as_ref()
            .map_or(self.profile.retransmit_interval, |c| c.timeout)
    }

    /// Whether a data sequence was already delivered in order. A full
    /// application queue must still acknowledge these retransmissions.
    pub fn already_delivered(&self, seq: u32) -> bool {
        seq != 0 && seq < self.expected_recv_seq
    }

    pub fn inflight_count(&self) -> usize {
        self.inflight.len()
    }

    pub fn queued_count(&self) -> usize {
        self.queued.len()
    }

    /// Builds an `OPEN` control frame binding `channel_nonce`, `scope`, and the credit
    /// that is free now, marking the local initiator side opened.
    pub fn open_frame(&mut self) -> Result<Vec<u8>> {
        if !self.is_active() {
            return Err(Error::State);
        }
        self.opened = true;
        let credit = self.advertised_credit();
        let max_msg =
            u32::try_from(self.profile.max_message_bytes).map_err(|_| Error::Configuration)?;
        let mut payload = [0u8; 23];
        payload[..16].copy_from_slice(&self.channel_nonce);
        payload[16] = self.scope.wire_tag();
        payload[17..21].copy_from_slice(&max_msg.to_be_bytes());
        payload[21..23].copy_from_slice(&credit.to_be_bytes());
        let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
        ChannelFrameRef {
            version: VERSION,
            kind: FrameKind::Open,
            flags: 0,
            channel_id: self.channel_id,
            stream_id: 0,
            seq: 0,
            ack_seq: 0,
            credit,
            payload: &payload,
        }
        .encode_into(&mut out)?;
        Ok(out)
    }

    /// Builds a `CANCEL` frame for one logical stream and drops its messages that
    /// have not begun. A message that is on its way still arrives whole, because
    /// every stream shares one sequence. The peer decides what to do with it.
    pub fn cancel_stream(&mut self, stream_id: u32) -> Result<Vec<u8>> {
        if !self.is_active() {
            return Err(Error::State);
        }
        if let Some(first) = self.queued.front().map(|item| item.seq) {
            let mut begun = true;
            self.queued.retain(|item| {
                begun &= !item.begins;
                begun || item.stream_id != stream_id
            });
            // The peer waits for every number, so leave no gap.
            let mut next = first;
            for item in &mut self.queued {
                item.seq = next;
                item.encoded[16..20].copy_from_slice(&next.to_be_bytes());
                next += 1;
            }
            self.next_send_seq = next;
        }
        ChannelFrame {
            version: VERSION,
            kind: FrameKind::Cancel,
            flags: 0,
            channel_id: self.channel_id,
            stream_id,
            seq: 0,
            ack_seq: self.expected_recv_seq.saturating_sub(1),
            credit: self.advertised_credit(),
            payload: Vec::new(),
        }
        .encode()
    }

    /// Builds a graceful `CLOSE` frame and terminates the local session.
    pub fn close_frame(&mut self) -> Result<Vec<u8>> {
        self.end(SessionState::Closed);
        ChannelFrame {
            version: VERSION,
            kind: FrameKind::Close,
            flags: 0,
            channel_id: self.channel_id,
            stream_id: 0,
            seq: 0,
            ack_seq: self.expected_recv_seq.saturating_sub(1),
            credit: 0,
            payload: Vec::new(),
        }
        .encode()
    }

    /// Builds an `ERROR` frame that tells the peer why this session has ended, for
    /// example after a message that was too long. At most 1,198 bytes of `detail`.
    pub fn error_frame(&mut self, code: u16, detail: &str) -> Result<Vec<u8>> {
        self.end(SessionState::Closed);
        let mut payload = code.to_be_bytes().to_vec();
        payload.extend_from_slice(detail.as_bytes());
        ChannelFrame {
            version: VERSION,
            kind: FrameKind::Error,
            flags: 0,
            channel_id: self.channel_id,
            stream_id: 0,
            seq: 0,
            ack_seq: 0,
            credit: 0,
            payload,
        }
        .encode()
    }

    /// Enqueues a framed application message on `stream_id` and returns all frames
    /// immediately permitted by the peer's advertised credit window.
    pub fn send_message(
        &mut self,
        stream_id: u32,
        payload: &[u8],
        is_mutation: bool,
        now: Instant,
    ) -> Result<Vec<Vec<u8>>> {
        let mut ready = Vec::new();
        self.enqueue_message_seqs(stream_id, payload, is_mutation, now, &mut ready)?;
        Ok(self.copies(&ready))
    }

    /// Like [`Self::send_message`], but appends `(sequence, encoded length)` to
    /// `out`. Take each frame with [`Self::take_for_transmit`] when it is due.
    pub fn enqueue_message_seqs(
        &mut self,
        stream_id: u32,
        payload: &[u8],
        is_mutation: bool,
        now: Instant,
        out: &mut Vec<(u32, usize)>,
    ) -> Result<()> {
        if !self.is_active() || !self.opened {
            return Err(Error::State);
        }
        if stream_id == 0 || payload.len() > self.effective_max_send_message_bytes {
            return Err(Error::Packet);
        }
        let count = payload.len().div_ceil(MAX_FRAME_PAYLOAD).max(1);
        if self.queued.len().saturating_add(count) > self.profile.max_outbound_queue {
            return Err(Error::Capacity);
        }
        // Validate the entire sequence range before modifying the queue.
        self.next_send_seq
            .checked_add(u32::try_from(count).map_err(|_| Error::State)?)
            .ok_or(Error::State)?;
        let ack_seq = self.expected_recv_seq.saturating_sub(1);
        let credit = self.advertised_credit();
        // Size the free list for this flight, including earlier unacked frames.
        // Tiny requests should not reserve space for 512 frame descriptors.
        self.idle_since = None;
        let flight = (self.queued.len() + self.inflight.len() + count).min(SPARE);
        self.spare.reserve(flight.saturating_sub(self.spare.len()));
        for idx in 0..count {
            let offset = idx * MAX_FRAME_PAYLOAD;
            let chunk = &payload[offset..(offset + MAX_FRAME_PAYLOAD).min(payload.len())];
            let seq = self.next_send_seq;
            self.next_send_seq = self.next_send_seq.checked_add(1).ok_or(Error::State)?;
            let mut flags = 0u16;
            if idx + 1 == count {
                flags |= FLAG_FIN_MESSAGE;
            }
            if is_mutation {
                flags |= FLAG_IS_MUTATION;
            }
            let mut encoded = self.spare.pop().unwrap_or_default();
            ChannelFrameRef {
                version: VERSION,
                kind: FrameKind::Data,
                flags,
                channel_id: self.channel_id,
                stream_id,
                seq,
                ack_seq,
                credit,
                payload: chunk,
            }
            .encode_into(&mut encoded)?;
            self.queued.push_back(PendingOutbound {
                seq,
                stream_id,
                encoded,
                is_mutation,
                begins: idx == 0,
            });
        }
        self.flush_credited(now, out);
        Ok(())
    }

    /// Where a frame that waits for its acknowledgement is kept.
    fn sent(&self, sequence: u32) -> Option<usize> {
        self.inflight
            .binary_search_by_key(&sequence, |frame| frame.seq)
            .ok()
    }

    fn copies(&self, ready: &[(u32, usize)]) -> Vec<Vec<u8>> {
        ready
            .iter()
            .filter_map(|&(seq, _)| self.inflight.get(self.sent(seq)?))
            .map(|frame| frame.encoded.clone())
            .collect()
    }

    /// Processes an incoming `LNC1` frame received over `LNM1` at `path_revision`.
    pub fn receive_frame(
        &mut self,
        bytes: &[u8],
        path_revision: u64,
        now: Instant,
    ) -> Result<ChannelEvent> {
        if let Some(reset) = self.on_path_revision(path_revision) {
            return Ok(ChannelEvent::ChannelReset(reset));
        }
        if !self.is_active() {
            return Err(Error::State);
        }
        let mut ready = Vec::new();
        let frame = ChannelFrameRef::decode(bytes)?;
        Ok(
            match self.receive_frame_step(frame, path_revision, now, &mut ready)? {
                ChannelStepEvent::Opened => ChannelEvent::Opened {
                    ack_frame: self.build_ack_frame()?,
                },
                ChannelStepEvent::Data { messages } => {
                    let ack_frame = self.build_ack_frame()?;
                    if messages.is_empty() {
                        ChannelEvent::AckOnly { ack_frame }
                    } else {
                        ChannelEvent::Messages {
                            messages,
                            ack_frame,
                        }
                    }
                }
                ChannelStepEvent::Acked => ChannelEvent::OutboundReady {
                    frames: self.copies(&ready),
                },
                ChannelStepEvent::StreamCancelled { stream_id } => {
                    ChannelEvent::StreamCancelled { stream_id }
                }
                ChannelStepEvent::Closed => ChannelEvent::Closed,
                ChannelStepEvent::RemoteError { code, detail } => {
                    ChannelEvent::RemoteError { code, detail }
                }
                ChannelStepEvent::ChannelReset(reset) => ChannelEvent::ChannelReset(reset),
            },
        )
    }

    /// Processes a borrowed [`ChannelFrameRef`] without cloning newly credited
    /// or fast-repaired frames and without constructing an ACK frame inline.
    /// Call [`Self::build_ack_frame_into`] when emitting an ACK.
    pub fn receive_frame_step(
        &mut self,
        frame: ChannelFrameRef<'_>,
        path_revision: u64,
        now: Instant,
        out_seqs: &mut Vec<(u32, usize)>,
    ) -> Result<ChannelStepEvent> {
        self.receive_frame_step_reusing(frame, path_revision, now, out_seqs, &mut Vec::new())
    }

    /// On a successful data step, moves the filled message buffer into the event.
    fn receive_frame_step_reusing(
        &mut self,
        frame: ChannelFrameRef<'_>,
        path_revision: u64,
        now: Instant,
        out_seqs: &mut Vec<(u32, usize)>,
        completed: &mut Vec<ReceivedMessage>,
    ) -> Result<ChannelStepEvent> {
        if let Some(reset) = self.on_path_revision(path_revision) {
            return Ok(ChannelStepEvent::ChannelReset(reset));
        }
        if !self.is_active() {
            return Err(Error::State);
        }
        ChannelFrame::check_flags(frame.kind, frame.flags)?;
        if frame.version != VERSION || frame.payload.len() > MAX_FRAME_PAYLOAD {
            return Err(Error::Packet);
        }
        if frame.channel_id != self.channel_id {
            return Err(Error::Denied);
        }
        match frame.kind {
            FrameKind::Open => {
                self.handle_open_payload(frame.payload)?;
                Ok(ChannelStepEvent::Opened)
            }
            FrameKind::Data => {
                if !self.opened {
                    return Err(Error::State);
                }
                self.handle_data_parts(
                    frame.stream_id,
                    frame.seq,
                    frame.flags,
                    Cow::Borrowed(frame.payload),
                    completed,
                )?;
                Ok(ChannelStepEvent::Data {
                    messages: std::mem::take(completed),
                })
            }
            FrameKind::Ack => {
                self.handle_ack(frame.ack_seq, frame.credit, frame.payload, now, out_seqs)?;
                Ok(ChannelStepEvent::Acked)
            }
            // This can overtake fragments, so it changes nothing about them.
            FrameKind::Cancel => Ok(ChannelStepEvent::StreamCancelled {
                stream_id: frame.stream_id,
            }),
            FrameKind::Close => {
                self.end(SessionState::Closed);
                Ok(ChannelStepEvent::Closed)
            }
            FrameKind::Error => {
                self.end(SessionState::Closed);
                let (code, detail) = decode_remote_error(frame.payload);
                Ok(ChannelStepEvent::RemoteError { code, detail })
            }
        }
    }

    fn end(&mut self, state: SessionState) {
        self.state = state;
        self.queued.clear();
        self.inflight.clear();
        self.spare = Vec::new();
        self.recv_window.clear();
        self.stream_assemblies.clear();
        self.total_assembly_bytes = 0;
    }

    fn handle_open_payload(&mut self, payload: &[u8]) -> Result<()> {
        if payload.len() != 23 {
            return Err(Error::Packet);
        }
        let scope = AppScope::from_wire_tag(payload[16])?;
        if scope != self.scope {
            return Err(Error::Denied);
        }
        let peer_max =
            u32::from_be_bytes([payload[17], payload[18], payload[19], payload[20]]) as usize;
        if peer_max == 0 {
            return Err(Error::Packet);
        }
        if self.opened {
            if payload[..16] != self.channel_nonce {
                return Err(Error::State);
            }
            return Ok(());
        }
        self.channel_nonce.copy_from_slice(&payload[..16]);
        self.effective_max_send_message_bytes = peer_max.min(self.profile.max_message_bytes);
        let peer_credit = u16::from_be_bytes([payload[21], payload[22]]).max(1);
        self.peer_credit_limit = u32::from(peer_credit);
        self.window_stated = true;
        self.opened = true;
        Ok(())
    }

    /// Checks whether the underlying peer `path_revision` changed.
    pub fn on_path_revision(&mut self, new_revision: u64) -> Option<ChannelResetInfo> {
        if new_revision == self.path_revision {
            return None;
        }
        let old_revision = self.path_revision;
        let mut streams: BTreeMap<u32, bool> = BTreeMap::new();
        for inflight in &self.inflight {
            let entry = streams.entry(inflight.stream_id).or_insert(false);
            *entry |= inflight.is_mutation;
        }
        self.end(SessionState::Reset);
        Some(ChannelResetInfo {
            old_revision,
            new_revision,
            inflight_streams: streams
                .into_iter()
                .map(|(stream_id, is_mutation)| InflightStreamOutcome {
                    stream_id,
                    is_mutation,
                })
                .collect(),
        })
    }

    /// The encoded frame that a paced transport is about to send. `now` becomes
    /// the origin of its RTT sample. `None` if it was acknowledged while it
    /// waited for its turn.
    pub fn take_for_transmit(&mut self, sequence: u32, now: Instant) -> Option<&[u8]> {
        let index = self.sent(sequence)?;
        let item = self.inflight.get_mut(index)?;
        item.last_sent = now;
        Some(item.encoded.as_slice())
    }

    /// Returns outstanding frames past the current retransmission timeout.
    /// Fails with [`Error::Unavailable`] and closes the channel on stall.
    pub fn poll_retransmits(&mut self, now: Instant) -> Result<Vec<Vec<u8>>> {
        let mut ready = Vec::new();
        self.poll_retransmit_seqs(now, &mut ready)?;
        Ok(self.copies(&ready))
    }

    /// Like [`Self::poll_retransmits`], but appends `(sequence, encoded length)`
    /// to `out` and returns how many frames that were.
    pub fn poll_retransmit_seqs(
        &mut self,
        now: Instant,
        out: &mut Vec<(u32, usize)>,
    ) -> Result<usize> {
        if !self.is_active() {
            return Err(Error::State);
        }
        // Polling between two bursts can observe a fully acknowledged queue.
        // Release storage only after a sustained idle interval.
        if self.inflight.is_empty()
            && self.queued.is_empty()
            && !self.spare.is_empty()
            && now.saturating_duration_since(*self.idle_since.get_or_insert(now))
                >= Duration::from_secs(1)
        {
            self.spare = Vec::new();
            self.idle_since = None;
        }
        let before = out.len();
        let timeout = self.retransmit_timeout();
        for inflight in &mut self.inflight {
            if now.saturating_duration_since(inflight.last_sent) >= timeout {
                if inflight.retransmits >= self.profile.max_retransmits {
                    self.state = SessionState::Closed;
                    self.inflight.clear();
                    self.queued.clear();
                    return Err(Error::Unavailable);
                }
                inflight.retransmits = inflight.retransmits.saturating_add(1);
                inflight.last_sent = now;
                out.push((inflight.seq, inflight.encoded.len()));
            }
        }
        let added = out.len() - before;
        if added > 0
            && let Some(c) = &mut self.congestion
        {
            c.loss(self.highest_sent_seq);
        }
        Ok(added)
    }

    fn flush_credited(&mut self, now: Instant, out: &mut Vec<(u32, usize)>) {
        while let Some(front) = self.queued.front() {
            if front.seq > self.peer_credit_limit
                || self
                    .congestion
                    .as_ref()
                    .is_some_and(|c| self.inflight.len() >= c.window as usize)
            {
                break;
            }
            if let Some(item) = self.queued.pop_front() {
                self.highest_sent_seq = self.highest_sent_seq.max(item.seq);
                let len = item.encoded.len();
                out.push((item.seq, len));
                self.inflight.push_back(InflightFrame {
                    seq: item.seq,
                    stream_id: item.stream_id,
                    is_mutation: item.is_mutation,
                    encoded: item.encoded,
                    last_sent: now,
                    retransmits: 0,
                });
            }
        }
    }

    /// Count `frames` of received messages that the application has not read yet
    /// against the window. The peer waits instead of filling the memory here.
    pub fn set_unread(&mut self, frames: usize) {
        self.unread = frames;
    }

    /// How many frames the peer may send past the cumulative acknowledgement.
    pub fn advertised_credit(&self) -> u16 {
        let taken = self.recv_window.len().saturating_add(self.unread);
        usize::from(self.profile.initial_credit)
            .saturating_sub(taken)
            .min(usize::from(u16::MAX)) as u16
    }

    /// Encode the current cumulative + selective ACK frame into `out` (clearing
    /// `out` first) with zero heap allocations when `out` has sufficient capacity.
    pub fn build_ack_frame_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let cum_ack = self.expected_recv_seq.saturating_sub(1);
        // Bit n covers the frame n + 2 past the cumulative ACK. The frame right
        // after it is always the first gap. Omit trailing zero words.
        const MAX_SACK_WORDS: usize = (MAX_WINDOW as usize) / 64;
        let mut sack = [0u64; MAX_SACK_WORDS];
        let mut words = 1usize;
        if let Some(base) = self.expected_recv_seq.checked_add(1) {
            for &seq in self.recv_window.keys() {
                if let Some(bit) = seq.checked_sub(base) {
                    let word = bit as usize / 64;
                    if word < MAX_SACK_WORDS {
                        sack[word] |= 1u64 << (bit % 64);
                        if word + 1 > words {
                            words = word + 1;
                        }
                    }
                }
            }
        }
        let payload_len = words * 8;
        out.clear();
        out.reserve(HEADER_LEN + payload_len);
        frame::write_header_fields(
            out,
            VERSION,
            FrameKind::Ack,
            0,
            self.channel_id,
            0,
            0,
            cum_ack,
            self.advertised_credit(),
        );
        for &w in &sack[..words] {
            out.extend_from_slice(&w.to_be_bytes());
        }
        Ok(())
    }

    /// Build the current cumulative + selective ACK frame as an owned buffer.
    pub fn build_ack_frame(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(HEADER_LEN + 8);
        self.build_ack_frame_into(&mut out)?;
        Ok(out)
    }

    fn consume_in_order(
        &mut self,
        stream_id: u32,
        flags: u16,
        payload: Cow<'_, [u8]>,
        max_total_assembly: usize,
        completed: &mut Vec<ReceivedMessage>,
    ) -> Result<()> {
        self.expected_recv_seq = self.expected_recv_seq.checked_add(1).ok_or(Error::State)?;
        let existing = self.stream_assemblies.contains_key(&stream_id);
        if !existing && self.stream_assemblies.len() >= MAX_CONCURRENT_STREAMS {
            return Err(Error::Capacity);
        }
        let plen = payload.len();
        if self.total_assembly_bytes.saturating_add(plen) > max_total_assembly {
            if let Some(removed) = self.stream_assemblies.remove(&stream_id) {
                self.total_assembly_bytes = self
                    .total_assembly_bytes
                    .saturating_sub(removed.bytes.len());
            }
            return Err(Error::Capacity);
        }
        // Fast path: single-fragment complete message with no prior assembly.
        if !existing && (flags & FLAG_FIN_MESSAGE != 0) {
            if plen > self.profile.max_message_bytes {
                return Err(Error::Packet);
            }
            completed.push(ReceivedMessage {
                stream_id,
                is_mutation: flags & FLAG_IS_MUTATION != 0,
                payload: payload.into_owned(),
            });
            return Ok(());
        }
        let (alone, last) = (self.stream_assemblies.is_empty(), self.last_assembly);
        let assembly = self.stream_assemblies.entry(stream_id).or_default();
        if flags & FLAG_IS_MUTATION != 0 {
            assembly.is_mutation = true;
        }
        if assembly.bytes.len().saturating_add(plen) > self.profile.max_message_bytes {
            let old_len = assembly.bytes.len();
            self.stream_assemblies.remove(&stream_id);
            self.total_assembly_bytes = self.total_assembly_bytes.saturating_sub(old_len);
            return Err(Error::Packet);
        }
        if assembly.bytes.is_empty() {
            // The next message is often as long as the last one. Expect that of
            // one message at a time, so that a peer cannot reserve much memory
            // with little data.
            let expected = if alone { last } else { 0 };
            assembly.bytes.reserve(
                plen.saturating_mul(4)
                    .max(expected)
                    .min(self.profile.max_message_bytes)
                    .max(plen),
            );
        }
        assembly.bytes.extend_from_slice(&payload);
        self.total_assembly_bytes = self.total_assembly_bytes.saturating_add(plen);
        if flags & FLAG_FIN_MESSAGE != 0
            && let Some(done) = self.stream_assemblies.remove(&stream_id)
        {
            self.total_assembly_bytes = self.total_assembly_bytes.saturating_sub(done.bytes.len());
            self.last_assembly = done.bytes.len();
            completed.push(ReceivedMessage {
                stream_id,
                is_mutation: done.is_mutation,
                payload: done.bytes,
            });
        }
        Ok(())
    }

    /// Takes the next fragment in order and all that waited for it.
    fn consume_ready(
        &mut self,
        stream_id: u32,
        flags: u16,
        payload: Cow<'_, [u8]>,
        completed: &mut Vec<ReceivedMessage>,
    ) -> Result<()> {
        let most = self.profile.max_message_bytes.saturating_mul(2);
        // Fast path: in-order delivery bypasses recv_window entirely.
        self.consume_in_order(stream_id, flags, payload, most, completed)?;
        while let Some(item) = self.recv_window.remove(&self.expected_recv_seq) {
            let payload = Cow::Owned(item.payload);
            self.consume_in_order(item.stream_id, item.flags, payload, most, completed)?;
        }
        Ok(())
    }

    fn handle_data_parts(
        &mut self,
        stream_id: u32,
        seq: u32,
        flags: u16,
        payload: Cow<'_, [u8]>,
        completed: &mut Vec<ReceivedMessage>,
    ) -> Result<()> {
        if stream_id == 0 || seq == 0 {
            return Err(Error::Packet);
        }
        if seq < self.expected_recv_seq {
            return Ok(());
        }
        let window_end = self
            .expected_recv_seq
            .saturating_add(u32::from(self.profile.initial_credit));
        if seq >= window_end {
            return Err(Error::Capacity);
        }

        if seq == self.expected_recv_seq {
            // The next acknowledgement would cover a fragment that is refused
            // here, and the rest of its message would pass for a whole one.
            if let Err(error) = self.consume_ready(stream_id, flags, payload, completed) {
                self.end(SessionState::Closed);
                completed.clear();
                return Err(error);
            }
            return Ok(());
        }

        if let Some(existing) = self.recv_window.get(&seq) {
            if existing.stream_id != stream_id
                || existing.flags != flags
                || existing.payload != *payload
            {
                return Err(Error::Packet);
            }
        } else {
            self.recv_window.insert(
                seq,
                BufferedData {
                    stream_id,
                    flags,
                    payload: payload.into_owned(),
                },
            );
        }
        Ok(())
    }

    fn validate_sack(&self, ack_seq: u32, payload: &[u8]) -> Result<(u32, usize, [u32; 3])> {
        if ack_seq > self.highest_sent_seq {
            return Err(Error::Packet);
        }
        if !payload.len().is_multiple_of(8) || payload.len() > usize::from(MAX_WINDOW) / 8 {
            return Err(Error::Packet);
        }
        let hole = ack_seq.saturating_add(1);
        let mut sack_count = 0usize;
        let mut last3 = [0u32; 3];
        for (index, word) in payload.as_chunks::<8>().0.iter().enumerate() {
            let mut word = u64::from_be_bytes(*word);
            while word != 0 {
                let bit = index as u32 * 64 + word.trailing_zeros();
                let seq = hole.saturating_add(1 + bit);
                if seq > self.highest_sent_seq {
                    return Err(Error::Packet);
                }
                last3[0] = last3[1];
                last3[1] = last3[2];
                last3[2] = seq;
                sack_count += 1;
                word &= word - 1;
            }
        }
        Ok((hole, sack_count, last3))
    }

    fn handle_ack(
        &mut self,
        ack_seq: u32,
        credit: u16,
        payload: &[u8],
        now: Instant,
        out_seqs: &mut Vec<(u32, usize)>,
    ) -> Result<()> {
        let (hole, sack_count, last3) = self.validate_sack(ack_seq, payload)?;
        let before = self.inflight.len();
        // At most one sample per ACK. A retransmitted frame has an
        // ambiguous send time and duplicate ACKs provide no new evidence.
        let mut sample = None;
        let spare = &mut self.spare;
        self.inflight.retain_mut(|item| {
            let seq = item.seq;
            let acknowledged =
                seq <= ack_seq || (sack_count > 0 && sack_contains(payload, hole, seq));
            if acknowledged && item.retransmits == 0 {
                sample = Some(now.saturating_duration_since(item.last_sent));
            }
            if acknowledged && spare.len() < SPARE {
                spare.push(std::mem::take(&mut item.encoded));
            }
            !acknowledged
        });
        if let Some(c) = &mut self.congestion {
            if let Some(elapsed) = sample {
                c.sample(elapsed);
            }
            // Three distinct later frames reached the receiver. Repair every such
            // gap once, without backing off the timeout or sampling the ambiguous
            // ACK. Repeat a repair only when its own ACK is overdue.
            if before > self.inflight.len() && sack_count >= 3 {
                let edge = last3[0];
                let patience = c
                    .srtt
                    .map_or(c.timeout, |rtt| rtt + c.variation * 4 + rtt / 4);
                let mut repaired = 0u64;
                for item in self.inflight.iter_mut().take_while(|f| f.seq < edge) {
                    if item.retransmits >= self.profile.max_retransmits
                        || item.retransmits > 0
                            && now.saturating_duration_since(item.last_sent) <= patience
                    {
                        continue;
                    }
                    item.retransmits += 1;
                    item.last_sent = now;
                    out_seqs.push((item.seq, item.encoded.len()));
                    repaired += 1;
                }
                if repaired > 0 {
                    self.fast_repairs = self.fast_repairs.saturating_add(repaired);
                    c.reduce(self.highest_sent_seq, Congestion::LOSS);
                }
            }
            c.acknowledged(before - self.inflight.len(), ack_seq, now);
        }
        // The first ACK that arrives states the peer's window, also when an
        // earlier one got lost. Later ones only extend it.
        let advertised_limit = ack_seq.saturating_add(u32::from(credit));
        if !self.window_stated
            || self.highest_sent_seq == 0
            || advertised_limit > self.peer_credit_limit
        {
            self.window_stated = true;
            self.peer_credit_limit = advertised_limit;
        }
        if !self.queued.is_empty() {
            self.flush_credited(now, out_seqs);
        }
        Ok(())
    }
}

fn decode_remote_error(payload: &[u8]) -> (u16, String) {
    if payload.len() >= 2 {
        let code = u16::from_be_bytes([payload[0], payload[1]]);
        let detail = String::from_utf8_lossy(&payload[2..]).into_owned();
        (code, detail)
    } else {
        (0, "remote channel error".into())
    }
}

fn sack_contains(payload: &[u8], hole: u32, seq: u32) -> bool {
    let Some(offset) = seq.checked_sub(hole).and_then(|d| d.checked_sub(1)) else {
        return false;
    };
    let word_idx = (offset as usize) / 64;
    let bit_idx = offset % 64;
    let Some(word_bytes) = payload.get(word_idx * 8..(word_idx + 1) * 8) else {
        return false;
    };
    let Ok(arr) = <[u8; 8]>::try_from(word_bytes) else {
        return false;
    };
    (u64::from_be_bytes(arr) & (1u64 << bit_idx)) != 0
}

/// Generate a non-zero random `LNC1` channel identifier.
pub fn random_channel_id() -> Result<u32> {
    let raw: [u8; 4] = random()?;
    Ok(u32::from_le_bytes(raw).max(1))
}

#[cfg(test)]
mod ack_overflow_tests {
    use super::*;

    #[test]
    fn build_ack_frame_handles_expected_recv_seq_u32_max_without_overflow() {
        let profile = ChannelProfile {
            max_message_bytes: 64 * 1024,
            initial_credit: 16,
            max_outbound_queue: 64,
            retransmit_interval: Duration::from_millis(200),
            max_retransmits: 5,
        };
        let mut session = ChannelSession::new(
            Id::from_bytes([1; 8]),
            AppScope::try_new(1).unwrap(),
            1,
            1,
            profile,
        )
        .unwrap();
        session.expected_recv_seq = u32::MAX;
        session.recv_window.insert(
            u32::MAX,
            BufferedData {
                stream_id: 1,
                flags: 0,
                payload: vec![1],
            },
        );
        let encoded = session.build_ack_frame().unwrap();
        let decoded = ChannelFrame::decode(&encoded).unwrap();
        assert_eq!(decoded.kind, FrameKind::Ack);
        assert_eq!(decoded.ack_seq, u32::MAX - 1);
        assert_eq!(decoded.payload, [0u8; 8]);
    }
}
