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
pub mod routed;
#[cfg(test)]
mod tests;

use crate::Instant;
use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

use crate::identity::Id;
use crate::{Error, Result, random};
use congestion::Congestion;
pub use frame::{
    AppScope, ChannelFrame, FLAG_FIN_MESSAGE, FLAG_IS_MUTATION, FrameKind, HEADER_LEN, MAGIC,
    MAX_CONCURRENT_STREAMS, MAX_ENCODED_FRAME, MAX_FRAME_PAYLOAD, MAX_WINDOW, VERSION,
};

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
    congestion: Option<Congestion>,
    inflight: BTreeMap<u32, InflightFrame>,
    queued: VecDeque<PendingOutbound>,

    // Inbound state
    expected_recv_seq: u32,
    recv_window: BTreeMap<u32, BufferedData>,
    stream_assemblies: BTreeMap<u32, StreamAssembly>,
    total_assembly_bytes: usize,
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
            congestion: None,
            inflight: BTreeMap::new(),
            queued: VecDeque::new(),
            expected_recv_seq: 1,
            recv_window: BTreeMap::new(),
            stream_assemblies: BTreeMap::new(),
            total_assembly_bytes: 0,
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
        for (index, item) in self.inflight.values_mut().enumerate() {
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
    pub fn can_receive(&self, frame: &ChannelFrame, slots: usize) -> bool {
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

    /// Builds an `OPEN` control frame binding `channel_nonce`, `scope`, and initial credit,
    /// marking the local initiator side opened.
    pub fn open_frame(&mut self) -> Result<Vec<u8>> {
        if !self.is_active() {
            return Err(Error::State);
        }
        self.opened = true;
        let max_msg =
            u32::try_from(self.profile.max_message_bytes).map_err(|_| Error::Configuration)?;
        let mut payload = Vec::with_capacity(23);
        payload.extend_from_slice(&self.channel_nonce);
        payload.push(self.scope.wire_tag());
        payload.extend_from_slice(&max_msg.to_be_bytes());
        payload.extend_from_slice(&self.profile.initial_credit.to_be_bytes());
        ChannelFrame {
            version: VERSION,
            kind: FrameKind::Open,
            flags: 0,
            channel_id: self.channel_id,
            stream_id: 0,
            seq: 0,
            ack_seq: 0,
            credit: self.profile.initial_credit,
            payload,
        }
        .encode()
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
        self.state = SessionState::Closed;
        self.queued.clear();
        self.inflight.clear();
        self.recv_window.clear();
        self.stream_assemblies.clear();
        self.total_assembly_bytes = 0;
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

    /// Enqueues a framed application message on `stream_id` and returns all frames
    /// immediately permitted by the peer's advertised credit window.
    pub fn send_message(
        &mut self,
        stream_id: u32,
        payload: &[u8],
        is_mutation: bool,
        now: Instant,
    ) -> Result<Vec<Vec<u8>>> {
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
            let frame = ChannelFrame {
                version: VERSION,
                kind: FrameKind::Data,
                flags,
                channel_id: self.channel_id,
                stream_id,
                seq,
                ack_seq: self.expected_recv_seq.saturating_sub(1),
                credit: self.advertised_credit(),
                payload: Vec::new(),
            };
            let encoded = frame.encode_payload(chunk)?;
            self.queued.push_back(PendingOutbound {
                seq,
                stream_id,
                encoded,
                is_mutation,
                begins: idx == 0,
            });
        }
        Ok(self.flush_credited(now))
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
        self.process(ChannelFrame::decode(bytes)?, now)
    }

    /// Transfer ownership after application routing and capacity checks.
    /// Check the same invariants as the wire decoder, including caller edits.
    pub fn receive_decoded(
        &mut self,
        frame: ChannelFrame,
        path_revision: u64,
        now: Instant,
    ) -> Result<ChannelEvent> {
        if let Some(reset) = self.on_path_revision(path_revision) {
            return Ok(ChannelEvent::ChannelReset(reset));
        }
        if !self.is_active() {
            return Err(Error::State);
        }
        frame.validate(frame.payload.len())?;
        self.process(frame, now)
    }

    fn process(&mut self, frame: ChannelFrame, now: Instant) -> Result<ChannelEvent> {
        if frame.channel_id != self.channel_id {
            return Err(Error::Denied);
        }
        match frame.kind {
            FrameKind::Open => {
                if frame.payload.len() != 23 {
                    return Err(Error::Packet);
                }
                let scope = AppScope::from_wire_tag(frame.payload[16])?;
                if scope != self.scope {
                    return Err(Error::Denied);
                }
                let peer_max = u32::from_be_bytes([
                    frame.payload[17],
                    frame.payload[18],
                    frame.payload[19],
                    frame.payload[20],
                ]) as usize;
                if peer_max == 0 {
                    return Err(Error::Packet);
                }
                if self.opened {
                    if frame.payload[..16] != self.channel_nonce {
                        return Err(Error::State);
                    }
                    let ack_frame = self.build_ack_frame()?;
                    return Ok(ChannelEvent::Opened { ack_frame });
                }
                self.channel_nonce.copy_from_slice(&frame.payload[..16]);
                self.effective_max_send_message_bytes =
                    peer_max.min(self.profile.max_message_bytes);
                let peer_credit = u16::from_be_bytes([frame.payload[21], frame.payload[22]]).max(1);
                self.peer_credit_limit = u32::from(peer_credit);
                self.opened = true;
                let ack_frame = self.build_ack_frame()?;
                Ok(ChannelEvent::Opened { ack_frame })
            }
            FrameKind::Data => {
                if !self.opened {
                    return Err(Error::State);
                }
                self.handle_data(frame)
            }
            FrameKind::Ack => self.handle_ack(frame, now),
            // This can overtake fragments, so it changes nothing about them.
            FrameKind::Cancel => Ok(ChannelEvent::StreamCancelled {
                stream_id: frame.stream_id,
            }),
            FrameKind::Close => {
                self.state = SessionState::Closed;
                self.queued.clear();
                self.inflight.clear();
                self.recv_window.clear();
                self.stream_assemblies.clear();
                self.total_assembly_bytes = 0;
                Ok(ChannelEvent::Closed)
            }
            FrameKind::Error => {
                self.state = SessionState::Closed;
                self.queued.clear();
                self.inflight.clear();
                self.recv_window.clear();
                self.stream_assemblies.clear();
                self.total_assembly_bytes = 0;
                let (code, detail) = if frame.payload.len() >= 2 {
                    let code = u16::from_be_bytes([frame.payload[0], frame.payload[1]]);
                    let detail = String::from_utf8_lossy(&frame.payload[2..]).into_owned();
                    (code, detail)
                } else {
                    (0, "remote channel error".into())
                };
                Ok(ChannelEvent::RemoteError { code, detail })
            }
        }
    }

    /// Checks whether the underlying peer `path_revision` changed.
    pub fn on_path_revision(&mut self, new_revision: u64) -> Option<ChannelResetInfo> {
        if new_revision == self.path_revision {
            return None;
        }
        let old_revision = self.path_revision;
        let mut streams: BTreeMap<u32, bool> = BTreeMap::new();
        for inflight in self.inflight.values() {
            let entry = streams.entry(inflight.stream_id).or_insert(false);
            *entry |= inflight.is_mutation;
        }
        self.state = SessionState::Reset;
        self.inflight.clear();
        self.queued.clear();
        self.recv_window.clear();
        self.stream_assemblies.clear();
        self.total_assembly_bytes = 0;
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

    /// Correct the RTT origin when a paced transport actually emits this fragment.
    /// A queued retry can have been acknowledged before it reached the wire.
    pub fn mark_transmitted(&mut self, sequence: u32, now: Instant) -> bool {
        if let Some(item) = self.inflight.get_mut(&sequence) {
            item.last_sent = now;
            true
        } else {
            false
        }
    }

    /// Returns outstanding frames past the current retransmission timeout.
    /// Fails with [`Error::Unavailable`] and closes the channel on stall.
    pub fn poll_retransmits(&mut self, now: Instant) -> Result<Vec<Vec<u8>>> {
        if !self.is_active() {
            return Err(Error::State);
        }
        let mut resend = Vec::new();
        let timeout = self.retransmit_timeout();
        for inflight in self.inflight.values_mut() {
            if now.saturating_duration_since(inflight.last_sent) >= timeout {
                if inflight.retransmits >= self.profile.max_retransmits {
                    self.state = SessionState::Closed;
                    self.inflight.clear();
                    self.queued.clear();
                    return Err(Error::Unavailable);
                }
                inflight.retransmits = inflight.retransmits.saturating_add(1);
                inflight.last_sent = now;
                resend.push(inflight.encoded.clone());
            }
        }
        if !resend.is_empty()
            && let Some(c) = &mut self.congestion
        {
            c.loss(self.highest_sent_seq);
        }
        Ok(resend)
    }

    fn flush_credited(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let mut ready = Vec::new();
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
                ready.push(item.encoded.clone());
                self.inflight.insert(
                    item.seq,
                    InflightFrame {
                        stream_id: item.stream_id,
                        is_mutation: item.is_mutation,
                        encoded: item.encoded,
                        last_sent: now,
                        retransmits: 0,
                    },
                );
            }
        }
        ready
    }

    fn advertised_credit(&self) -> u16 {
        let buffered = self.recv_window.len();
        usize::from(self.profile.initial_credit)
            .saturating_sub(buffered)
            .min(usize::from(u16::MAX)) as u16
    }

    fn build_ack_frame(&self) -> Result<Vec<u8>> {
        let cum_ack = self.expected_recv_seq.saturating_sub(1);
        // Bit n covers the frame n + 2 past the cumulative ACK. The frame right
        // after it is always the first gap. Omit trailing zero words.
        let mut sack = vec![0u64];
        if let Some(base) = self.expected_recv_seq.checked_add(1) {
            for &seq in self.recv_window.keys() {
                if let Some(bit) = seq.checked_sub(base) {
                    let word = bit as usize / 64;
                    if word >= sack.len() {
                        sack.resize(word + 1, 0);
                    }
                    sack[word] |= 1 << (bit % 64);
                }
            }
        }
        ChannelFrame {
            version: VERSION,
            kind: FrameKind::Ack,
            flags: 0,
            channel_id: self.channel_id,
            stream_id: 0,
            seq: 0,
            ack_seq: cum_ack,
            credit: self.advertised_credit(),
            payload: sack.iter().flat_map(|word| word.to_be_bytes()).collect(),
        }
        .encode()
    }

    fn handle_data(&mut self, frame: ChannelFrame) -> Result<ChannelEvent> {
        if frame.stream_id == 0 || frame.seq == 0 {
            return Err(Error::Packet);
        }
        if frame.seq < self.expected_recv_seq {
            let ack_frame = self.build_ack_frame()?;
            return Ok(ChannelEvent::AckOnly { ack_frame });
        }
        let window_end = self
            .expected_recv_seq
            .saturating_add(u32::from(self.profile.initial_credit));
        if frame.seq >= window_end {
            return Err(Error::Capacity);
        }
        if let Some(existing) = self.recv_window.get(&frame.seq) {
            if existing.stream_id != frame.stream_id
                || existing.flags != frame.flags
                || existing.payload != frame.payload
            {
                return Err(Error::Packet);
            }
        } else {
            self.recv_window.insert(
                frame.seq,
                BufferedData {
                    stream_id: frame.stream_id,
                    flags: frame.flags,
                    payload: frame.payload,
                },
            );
        }

        let max_total_assembly = self.profile.max_message_bytes.saturating_mul(2);
        let mut completed = Vec::new();
        while let Some(item) = self.recv_window.remove(&self.expected_recv_seq) {
            self.expected_recv_seq = self.expected_recv_seq.checked_add(1).ok_or(Error::State)?;
            if !self.stream_assemblies.contains_key(&item.stream_id)
                && self.stream_assemblies.len() >= MAX_CONCURRENT_STREAMS
            {
                return Err(Error::Capacity);
            }
            if self.total_assembly_bytes.saturating_add(item.payload.len()) > max_total_assembly {
                if let Some(removed) = self.stream_assemblies.remove(&item.stream_id) {
                    self.total_assembly_bytes = self
                        .total_assembly_bytes
                        .saturating_sub(removed.bytes.len());
                }
                return Err(Error::Capacity);
            }
            let assembly = self.stream_assemblies.entry(item.stream_id).or_default();
            if item.flags & FLAG_IS_MUTATION != 0 {
                assembly.is_mutation = true;
            }
            if assembly.bytes.len().saturating_add(item.payload.len())
                > self.profile.max_message_bytes
            {
                let old_len = assembly.bytes.len();
                self.stream_assemblies.remove(&item.stream_id);
                self.total_assembly_bytes = self.total_assembly_bytes.saturating_sub(old_len);
                return Err(Error::Packet);
            }
            assembly.bytes.extend_from_slice(&item.payload);
            self.total_assembly_bytes =
                self.total_assembly_bytes.saturating_add(item.payload.len());
            if item.flags & FLAG_FIN_MESSAGE != 0
                && let Some(done) = self.stream_assemblies.remove(&item.stream_id)
            {
                self.total_assembly_bytes =
                    self.total_assembly_bytes.saturating_sub(done.bytes.len());
                completed.push(ReceivedMessage {
                    stream_id: item.stream_id,
                    is_mutation: done.is_mutation,
                    payload: done.bytes,
                });
            }
        }

        let ack_frame = self.build_ack_frame()?;
        if !completed.is_empty() {
            Ok(ChannelEvent::Messages {
                messages: completed,
                ack_frame,
            })
        } else {
            Ok(ChannelEvent::AckOnly { ack_frame })
        }
    }

    fn handle_ack(&mut self, frame: ChannelFrame, now: Instant) -> Result<ChannelEvent> {
        if frame.ack_seq > self.highest_sent_seq {
            return Err(Error::Packet);
        }
        if !frame.payload.len().is_multiple_of(8)
            || frame.payload.len() > usize::from(MAX_WINDOW) / 8
        {
            return Err(Error::Packet);
        }
        let mut sacked = Vec::new();
        let hole = frame.ack_seq.saturating_add(1);
        for (index, word) in frame.payload.as_chunks::<8>().0.iter().enumerate() {
            let mut word = u64::from_be_bytes(*word);
            while word != 0 {
                let bit = index as u32 * 64 + word.trailing_zeros();
                let seq = hole.saturating_add(1 + bit);
                if seq > self.highest_sent_seq {
                    return Err(Error::Packet);
                }
                sacked.push(seq);
                word &= word - 1;
            }
        }
        let before = self.inflight.len();
        // At most one sample per ACK. A retransmitted frame has an
        // ambiguous send time and duplicate ACKs provide no new evidence.
        let mut sample = None;
        let mut selected = sacked.iter().peekable();
        self.inflight.retain(|&seq, item| {
            while selected.next_if(|&&s| s < seq).is_some() {}
            let acknowledged = seq <= frame.ack_seq || selected.peek() == Some(&&seq);
            if acknowledged && item.retransmits == 0 {
                sample = Some(now.saturating_duration_since(item.last_sent));
            }
            !acknowledged
        });
        let mut repairs = Vec::new();
        if let Some(c) = &mut self.congestion {
            if let Some(elapsed) = sample {
                c.sample(elapsed);
            }
            // Three distinct later frames reached the receiver. Repair every such
            // gap once, without backing off the timeout or sampling the ambiguous
            // ACK. Repeat a repair only when its own ACK is overdue.
            if before > self.inflight.len()
                && let Some(&edge) = sacked.len().checked_sub(3).and_then(|n| sacked.get(n))
            {
                let patience = c
                    .srtt
                    .map_or(c.timeout, |rtt| rtt + c.variation * 4 + rtt / 4);
                for (_, item) in self.inflight.range_mut(..edge) {
                    if item.retransmits >= self.profile.max_retransmits
                        || item.retransmits > 0
                            && now.saturating_duration_since(item.last_sent) <= patience
                    {
                        continue;
                    }
                    item.retransmits += 1;
                    item.last_sent = now;
                    repairs.push(item.encoded.clone());
                }
                if !repairs.is_empty() {
                    self.fast_repairs = self.fast_repairs.saturating_add(repairs.len() as u64);
                    c.reduce(self.highest_sent_seq, Congestion::LOSS);
                }
            }
            c.acknowledged(before - self.inflight.len(), frame.ack_seq, now);
        }
        // The first ACK states the peer's window. Later ones only extend it.
        if self.highest_sent_seq == 0 {
            self.peer_credit_limit = frame.credit.into();
        }
        let advertised_limit = frame.ack_seq.saturating_add(u32::from(frame.credit));
        if advertised_limit > self.peer_credit_limit {
            self.peer_credit_limit = advertised_limit;
        }
        repairs.extend(self.flush_credited(now));
        Ok(ChannelEvent::OutboundReady { frames: repairs })
    }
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
