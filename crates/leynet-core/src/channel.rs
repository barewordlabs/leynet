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

pub mod routed;

use std::collections::{BTreeMap, VecDeque};
use std::num::NonZeroU8;
use std::time::{Duration, Instant};

#[cfg(feature = "serde")]
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::identity::Id;
use crate::{Error, Result, random};

/// Fixed 4-byte `LNC1` protocol magic.
pub const MAGIC: &[u8; 4] = crate::compat::Protocol::Channel.magic();
/// Current `LNC1` wire protocol version.
pub const VERSION: u8 = 1;
/// Fixed 26-byte big-endian `LNC1` frame header length.
pub const HEADER_LEN: usize = 26;
/// Maximum payload bytes per `LNC1` frame (fits inside `LNM1` 1,690 B ceiling).
pub const MAX_FRAME_PAYLOAD: usize = 1_200;
/// Maximum encoded `LNC1` frame size (`HEADER_LEN + MAX_FRAME_PAYLOAD`).
pub const MAX_ENCODED_FRAME: usize = HEADER_LEN + MAX_FRAME_PAYLOAD;
/// Largest receive window in frames. Selective ACKs cover all of it.
pub const MAX_WINDOW: u16 = 1_024;
/// Maximum number of concurrent partially-assembled inbound streams permitted per session.
pub const MAX_CONCURRENT_STREAMS: usize = 16;

/// Marks the final fragment of a framed application message on `stream_id`.
pub const FLAG_FIN_MESSAGE: u16 = 0x0001;
/// Marks a stream carrying a non-idempotent mutation that must never be replayed across a reset.
pub const FLAG_IS_MUTATION: u16 = 0x0002;

/// Opaque, non-zero application channel scope (`1..=255`; `0` is reserved).
///
/// Consuming applications define their own scope constants without modifying
/// `leynet-core`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AppScope(NonZeroU8);

impl AppScope {
    /// Construct an [`AppScope`] from a non-zero `u8` tag (`1..=255`).
    pub const fn try_new(tag: u8) -> Option<Self> {
        match NonZeroU8::new(tag) {
            Some(nz) => Some(Self(nz)),
            None => None,
        }
    }

    pub const fn from_non_zero(tag: NonZeroU8) -> Self {
        Self(tag)
    }

    pub const fn from_wire_tag(tag: u8) -> Result<Self> {
        match Self::try_new(tag) {
            Some(scope) => Ok(scope),
            None => Err(Error::Packet),
        }
    }

    pub const fn wire_tag(self) -> u8 {
        self.0.get()
    }
}

#[cfg(feature = "serde")]
impl Serialize for AppScope {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_u8(self.wire_tag())
    }
}

#[cfg(feature = "serde")]
impl<'de> Deserialize<'de> for AppScope {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let raw = u8::deserialize(deserializer)?;
        Self::try_new(raw).ok_or_else(|| serde::de::Error::custom("app scope tag must be 1..=255"))
    }
}

/// Closed `LNC1` frame kind discriminator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameKind {
    Open = 1,
    Data = 2,
    Ack = 3,
    Cancel = 4,
    Close = 5,
    Error = 6,
}

impl FrameKind {
    pub const fn from_u8(raw: u8) -> Result<Self> {
        match raw {
            1 => Ok(Self::Open),
            2 => Ok(Self::Data),
            3 => Ok(Self::Ack),
            4 => Ok(Self::Cancel),
            5 => Ok(Self::Close),
            6 => Ok(Self::Error),
            _ => Err(Error::Packet),
        }
    }
}

/// Decoded `LNC1` wire frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelFrame {
    pub version: u8,
    pub kind: FrameKind,
    pub flags: u16,
    pub channel_id: u32,
    pub stream_id: u32,
    pub seq: u32,
    pub ack_seq: u32,
    pub credit: u16,
    pub payload: Vec<u8>,
}

impl ChannelFrame {
    fn check_flags(kind: FrameKind, flags: u16) -> Result<()> {
        let allowed = if kind == FrameKind::Data {
            FLAG_FIN_MESSAGE | FLAG_IS_MUTATION
        } else {
            0
        };
        if flags & !allowed != 0 {
            return Err(Error::Packet);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.encode_payload(&self.payload)
    }

    fn encode_payload(&self, payload: &[u8]) -> Result<Vec<u8>> {
        self.validate(payload.len())?;
        let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
        out.extend_from_slice(MAGIC);
        out.push(self.version);
        out.push(self.kind as u8);
        out.extend_from_slice(&self.flags.to_be_bytes());
        out.extend_from_slice(&self.channel_id.to_be_bytes());
        out.extend_from_slice(&self.stream_id.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.ack_seq.to_be_bytes());
        out.extend_from_slice(&self.credit.to_be_bytes());
        out.extend_from_slice(payload);
        Ok(out)
    }

    fn validate(&self, len: usize) -> Result<()> {
        Self::check_flags(self.kind, self.flags)?;
        if self.version != VERSION || len > MAX_FRAME_PAYLOAD {
            return Err(Error::Packet);
        }
        Ok(())
    }

    fn validate_header(bytes: &[u8]) -> Result<FrameKind> {
        if bytes.len() < HEADER_LEN
            || bytes.len() > MAX_ENCODED_FRAME
            || &bytes[..4] != MAGIC
            || bytes[4] != VERSION
        {
            return Err(Error::Packet);
        }
        let kind = FrameKind::from_u8(bytes[5])?;
        Self::check_flags(kind, u16::from_be_bytes([bytes[6], bytes[7]]))?;
        Ok(kind)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let kind = Self::validate_header(bytes)?;
        let u16_at = |i: usize| -> Result<u16> {
            Ok(u16::from_be_bytes(
                bytes[i..i + 2].try_into().map_err(|_| Error::Packet)?,
            ))
        };
        let u32_at = |i: usize| -> Result<u32> {
            Ok(u32::from_be_bytes(
                bytes[i..i + 4].try_into().map_err(|_| Error::Packet)?,
            ))
        };
        Ok(Self {
            version: bytes[4],
            kind,
            flags: u16_at(6)?,
            channel_id: u32_at(8)?,
            stream_id: u32_at(12)?,
            seq: u32_at(16)?,
            ack_seq: u32_at(20)?,
            credit: u16_at(24)?,
            payload: bytes[HEADER_LEN..].to_vec(),
        })
    }
}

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

/// CUBIC growth (RFC 9438) below the receiver credit. Slow start also ends
/// when delay rises, before a queue overflows. One loss response covers all
/// frames outstanding when the loss was found.
#[derive(Debug)]
struct Congestion {
    window: f64,
    limit: usize,
    slow_start: bool,
    // Growth origin: the window at the last loss, when growth restarted and
    // the seconds needed to return to that window.
    peak: f64,
    growth: Option<(Instant, f64)>,
    recovering_through: Option<u32>,
    srtt: Option<Duration>,
    minimum: Duration,
    delayed: u8,
    variation: Duration,
    timeout: Duration,
}

impl Congestion {
    const MIN: Duration = Duration::from_millis(100);
    const MAX: Duration = Duration::from_secs(3);
    const SCALE: f64 = 0.4;
    const LOSS: f64 = 0.7;
    const TIMEOUT: f64 = 0.5;
    const INITIAL: usize = 4;

    fn new(limit: usize, interval: Duration) -> Self {
        Self {
            slow_start: true,
            window: limit.min(Self::INITIAL) as f64,
            limit,
            peak: limit as f64,
            growth: None,
            minimum: Self::MAX,
            delayed: 0,
            recovering_through: None,
            srtt: None,
            variation: Duration::ZERO,
            timeout: interval.clamp(Self::MIN, Self::MAX),
        }
    }

    fn sample(&mut self, elapsed: Duration) {
        let sample = elapsed.clamp(Duration::from_micros(1), Self::MAX);
        let srtt = if let Some(prev) = self.srtt {
            self.variation = (self.variation * 3 + prev.abs_diff(sample)) / 4;
            (prev * 7 + sample) / 8
        } else {
            self.variation = sample / 2;
            sample
        };
        self.srtt = Some(srtt);
        self.minimum = self.minimum.min(sample);
        self.timeout = (srtt + (self.variation * 4).max(Duration::from_millis(50)))
            .clamp(Self::MIN, Self::MAX);
        if self.slow_start {
            let slack = (self.minimum / 4).clamp(Duration::from_millis(4), Self::MIN);
            self.delayed = if sample > self.minimum + slack {
                self.delayed + 1
            } else {
                0
            };
            if self.delayed >= 8 {
                self.slow_start = false;
                self.peak = self.window;
            }
        }
    }
    fn loss(&mut self, last_sent: u32) {
        self.timeout = (self.timeout * 2).min(Self::MAX);
        self.reduce(last_sent, Self::TIMEOUT);
    }
    fn reduce(&mut self, last_sent: u32, factor: f64) {
        if self.recovering_through.is_none() {
            self.slow_start = false;
            // Release capacity early when a new flow squeezed this one.
            self.peak = if self.window < self.peak {
                self.window * (1.0 + Self::LOSS) / 2.0
            } else {
                self.window
            };
            self.window = (self.window * factor).max(1.0);
            self.growth = None;
            self.recovering_through = Some(last_sent);
        }
    }
    fn acknowledged(&mut self, count: usize, cumulative: u32, now: Instant) {
        if let Some(end) = self.recovering_through {
            if cumulative >= end {
                self.recovering_through = None;
            }
            return;
        }
        let limit = self.limit as f64;
        if self.slow_start {
            self.window = (self.window + count as f64).min(limit);
            return;
        }
        let (start, inflection) = *self.growth.get_or_insert_with(|| {
            let rise = (self.peak - self.window).max(0.0);
            (now, (rise / Self::SCALE).cbrt())
        });
        // Aim one round trip ahead. Never grow slower than one frame per window.
        let ahead = now.saturating_duration_since(start) + self.srtt.unwrap_or_default();
        let target = self.peak + Self::SCALE * (ahead.as_secs_f64() - inflection).powi(3);
        let target = target.min(self.window * 1.5);
        let step = (target - self.window).max(1.0) / self.window;
        self.window = (self.window + step * count as f64).min(limit);
    }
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

    /// Builds a `CANCEL` frame for one logical stream and drops unsent queued fragments.
    pub fn cancel_stream(&mut self, stream_id: u32) -> Result<Vec<u8>> {
        if !self.is_active() {
            return Err(Error::State);
        }
        self.queued.retain(|item| item.stream_id != stream_id);
        if let Some(removed) = self.stream_assemblies.remove(&stream_id) {
            self.total_assembly_bytes = self
                .total_assembly_bytes
                .saturating_sub(removed.bytes.len());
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
            FrameKind::Cancel => {
                if let Some(removed) = self.stream_assemblies.remove(&frame.stream_id) {
                    self.total_assembly_bytes = self
                        .total_assembly_bytes
                        .saturating_sub(removed.bytes.len());
                }
                self.queued.retain(|item| item.stream_id != frame.stream_id);
                Ok(ChannelEvent::StreamCancelled {
                    stream_id: frame.stream_id,
                })
            }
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
        for &seq in self.recv_window.keys() {
            if let Some(bit) = seq.checked_sub(self.expected_recv_seq + 1) {
                let word = bit as usize / 64;
                if word >= sack.len() {
                    sack.resize(word + 1, 0);
                }
                sack[word] |= 1 << (bit % 64);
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
mod tests {
    use super::*;
    use crate::config::MeshConfig;
    use crate::identity::Identity;
    use crate::mesh::{Access, Action, Contact, Mesh};
    use std::net::{Ipv4Addr, SocketAddr};

    const SCOPE_ALPHA: AppScope = AppScope::try_new(1).unwrap();
    const SCOPE_BETA: AppScope = AppScope::try_new(2).unwrap();

    fn test_id(byte: u8) -> Id {
        Id::from_bytes([byte; 8])
    }

    fn default_test_profile() -> ChannelProfile {
        ChannelProfile {
            max_message_bytes: 64 * 1024,
            initial_credit: 32,
            max_outbound_queue: 96,
            retransmit_interval: Duration::from_millis(200),
            max_retransmits: 12,
        }
    }

    #[test]
    fn scope_zero_is_rejected() {
        assert!(AppScope::try_new(0).is_none());
        assert!(AppScope::from_wire_tag(0).is_err());
        assert_eq!(AppScope::from_wire_tag(42).unwrap().wire_tag(), 42);
    }

    #[test]
    fn fragments_reorders_retransmits_and_respects_credit_bounds() {
        let now = Instant::now();
        let peer_a = test_id(0xaa);
        let peer_b = test_id(0xbb);
        let profile = ChannelProfile {
            max_message_bytes: 16 * 1024,
            initial_credit: 2,
            max_outbound_queue: 16,
            retransmit_interval: Duration::from_millis(100),
            max_retransmits: 4,
        };
        let mut sender = ChannelSession::new(peer_b, SCOPE_ALPHA, 0, 7, profile).unwrap();
        let mut receiver = ChannelSession::new(peer_a, SCOPE_ALPHA, 0, 7, profile).unwrap();

        let open = sender.open_frame().unwrap();
        let ChannelEvent::Opened { ack_frame } = receiver.receive_frame(&open, 0, now).unwrap()
        else {
            panic!("expected Opened");
        };
        sender.receive_frame(&ack_frame, 0, now).unwrap();

        let payload: Vec<u8> = (0..3100usize).map(|i| (i % 251) as u8).collect();
        let batch1 = sender.send_message(1, &payload, false, now).unwrap();
        assert_eq!(batch1.len(), 2);
        assert_eq!(sender.queued_count(), 1);

        let ChannelEvent::AckOnly { ack_frame: sack } =
            receiver.receive_frame(&batch1[1], 0, now).unwrap()
        else {
            panic!("expected AckOnly");
        };
        sender.receive_frame(&sack, 0, now).unwrap();
        assert_eq!(sender.inflight_count(), 1);

        let later = now + Duration::from_millis(150);
        let retrans = sender.poll_retransmits(later).unwrap();
        assert_eq!(retrans.len(), 1);

        let ChannelEvent::AckOnly { ack_frame: ack2 } =
            receiver.receive_frame(&retrans[0], 0, later).unwrap()
        else {
            panic!("expected AckOnly");
        };
        let ChannelEvent::OutboundReady { frames: batch2 } =
            sender.receive_frame(&ack2, 0, later).unwrap()
        else {
            panic!("expected OutboundReady");
        };
        assert_eq!(batch2.len(), 1);

        let ChannelEvent::Messages {
            messages,
            ack_frame: ack3,
        } = receiver.receive_frame(&batch2[0], 0, later).unwrap()
        else {
            panic!("expected Messages");
        };
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].stream_id, 1);
        assert!(!messages[0].is_mutation);
        assert_eq!(messages[0].payload, payload);

        sender.receive_frame(&ack3, 0, later).unwrap();
        assert_eq!(sender.inflight_count(), 0);
        assert_eq!(sender.queued_count(), 0);
    }

    #[test]
    fn selective_ack_does_not_overcommit_remaining_delivery_slots() -> Result<()> {
        let now = Instant::now();
        let mut tx = ChannelSession::new(test_id(1), SCOPE_ALPHA, 0, 7, default_test_profile())?;
        let mut rx = ChannelSession::new(test_id(2), SCOPE_ALPHA, 0, 7, default_test_profile())?;
        rx.receive_frame(&tx.open_frame()?, 0, now)?;
        let mut frames = vec![];
        for id in 0..3 {
            frames.push(tx.send_message(1, &[id], true, now)?.remove(0));
        }
        let last = ChannelFrame::decode(&frames[2])?;
        assert!(!rx.can_receive(&last, 2));
        assert!(rx.can_receive(&last, 3));
        rx.receive_frame(&frames[2], 0, now)?;
        rx.receive_frame(&frames[0], 0, now)?;
        assert!(rx.can_receive(&ChannelFrame::decode(&frames[1])?, 2));
        let ChannelEvent::Messages { messages, .. } = rx.receive_frame(&frames[1], 0, now)? else {
            return Err(Error::State);
        };
        assert_eq!(messages.len(), 2);
        assert!(rx.can_receive(&last, 0));
        Ok(())
    }

    #[test]
    fn sack_repairs_one_hole_before_timeout() -> Result<()> {
        let now = Instant::now();
        let mut a = ChannelSession::new(test_id(1), SCOPE_ALPHA, 0, 7, default_test_profile())?
            .with_congestion_control();
        let mut b = ChannelSession::new(test_id(2), SCOPE_ALPHA, 0, 7, default_test_profile())?;
        b.receive_frame(&a.open_frame()?, 0, now)?;
        let packets = a.send_message(1, &[42; 4096], true, now)?;
        assert_eq!(packets.len(), 4);
        for (index, packet) in packets.iter().enumerate().skip(1) {
            let ack = match b.receive_frame(packet, 0, now)? {
                ChannelEvent::Messages { ack_frame, .. } | ChannelEvent::AckOnly { ack_frame } => {
                    ack_frame
                }
                _ => panic!(),
            };
            for attempt in 0..2 {
                let ChannelEvent::OutboundReady { frames } = a.receive_frame(&ack, 0, now)? else {
                    panic!()
                };
                if index == 3 && attempt == 0 {
                    assert_eq!(frames, packets[..1]);
                } else {
                    assert!(frames.is_empty());
                }
            }
        }
        assert_eq!(a.fast_retransmits(), 1);
        assert!(
            matches!(b.receive_frame(&packets[0],0,now)?,ChannelEvent::Messages{messages,..} if messages.len()==1)
        );
        Ok(())
    }
    #[test]
    fn sack_repairs_every_hole_in_a_wide_window_in_one_round_trip() -> Result<()> {
        let now = Instant::now();
        let profile = ChannelProfile {
            initial_credit: MAX_WINDOW,
            max_outbound_queue: 4096,
            max_message_bytes: 4 << 20,
            ..default_test_profile()
        };
        let mut a =
            ChannelSession::new(test_id(1), SCOPE_ALPHA, 0, 7, profile)?.with_congestion_control();
        let mut b = ChannelSession::new(test_id(2), SCOPE_ALPHA, 0, 7, profile)?;
        b.receive_frame(&a.open_frame()?, 0, now)?;
        let body = vec![9; 1500 * MAX_FRAME_PAYLOAD];
        let mut wire = VecDeque::from(a.send_message(1, &body, true, now)?);
        let (mut at, mut lost, mut widest, mut done) = (now, 0, 0, false);
        for round in 0..64 {
            at += Duration::from_millis(50);
            let mut replies = vec![];
            for (n, frame) in std::mem::take(&mut wire).into_iter().enumerate() {
                // Drop scattered frames once the window is wide.
                if round == 7 && n % 97 == 5 {
                    lost += 1;
                    continue;
                }
                match b.receive_frame(&frame, 0, at)? {
                    ChannelEvent::AckOnly { ack_frame } => replies.push(ack_frame),
                    ChannelEvent::Messages {
                        messages,
                        ack_frame,
                    } => {
                        done = messages[0].payload == body;
                        replies.push(ack_frame);
                    }
                    _ => return Err(Error::State),
                }
            }
            for ack in replies {
                widest = widest.max(ack.len() - HEADER_LEN);
                if let ChannelEvent::OutboundReady { frames } = a.receive_frame(&ack, 0, at)? {
                    wire.extend(frames);
                }
            }
            assert!(
                a.poll_retransmits(at)?.is_empty(),
                "timeout in round {round}"
            );
        }
        assert!(done && lost >= 5 && widest > 64, "{done} {lost} {widest}");
        assert_eq!(a.fast_retransmits(), lost);
        Ok(())
    }

    #[test]
    fn the_first_ack_sets_the_peer_window() -> Result<()> {
        let now = Instant::now();
        let mut a = ChannelSession::new(test_id(1), SCOPE_ALPHA, 0, 7, default_test_profile())?;
        let small = ChannelProfile {
            initial_credit: 2,
            ..default_test_profile()
        };
        let mut b = ChannelSession::new(test_id(2), SCOPE_ALPHA, 0, 7, small)?;
        let ChannelEvent::Opened { ack_frame } = b.receive_frame(&a.open_frame()?, 0, now)? else {
            return Err(Error::State);
        };
        a.receive_frame(&ack_frame, 0, now)?;
        assert_eq!(a.send_message(1, &[1; 9000], true, now)?.len(), 2);
        let wide = ChannelProfile {
            initial_credit: MAX_WINDOW + 1,
            ..small
        };
        assert!(ChannelSession::new(test_id(1), SCOPE_ALPHA, 0, 7, wide).is_err());
        Ok(())
    }

    #[test]
    fn adaptive_timer_excludes_ambiguous_and_duplicate_acks() -> Result<()> {
        let now = Instant::now();
        let mut a = ChannelSession::new(test_id(1), SCOPE_ALPHA, 0, 7, default_test_profile())?
            .with_congestion_control();
        let mut b = ChannelSession::new(test_id(2), SCOPE_ALPHA, 0, 7, default_test_profile())?;
        b.receive_frame(&a.open_frame()?, 0, now)?;
        let send = a.send_message(1, b"first", true, now)?;
        let ChannelEvent::Messages { ack_frame, .. } = b.receive_frame(&send[0], 0, now)? else {
            panic!()
        };
        a.receive_frame(&ack_frame, 0, now + Duration::from_millis(80))?;
        assert_eq!(a.smoothed_rtt(), Some(Duration::from_millis(80)));
        assert_eq!(a.retransmit_timeout(), Duration::from_millis(240));
        let t = now + Duration::from_secs(1);
        a.send_message(1, b"second", true, t)?;
        assert!(
            a.poll_retransmits(t + Duration::from_millis(239))?
                .is_empty()
        );
        let later = t + Duration::from_millis(240);
        let retry = a.poll_retransmits(later)?;
        assert_eq!(a.retransmit_timeout(), Duration::from_millis(480));
        let ChannelEvent::Messages { ack_frame, .. } = b.receive_frame(&retry[0], 0, later)? else {
            panic!()
        };
        a.receive_frame(&ack_frame, 0, later)?;
        a.receive_frame(&ack_frame, 0, later + Duration::from_secs(2))?;
        assert_eq!(a.smoothed_rtt(), Some(Duration::from_millis(80)));
        assert_eq!(a.retransmit_timeout(), Duration::from_millis(480));
        Ok(())
    }

    #[test]
    fn congestion_reduces_once_per_loss_window_and_recovers_on_new_acks() {
        let now = Instant::now();
        let mut sender = ChannelSession::new(test_id(1), SCOPE_ALPHA, 0, 7, default_test_profile())
            .unwrap()
            .with_congestion_control();
        sender.open_frame().unwrap();
        let data = vec![1; 12 * MAX_FRAME_PAYLOAD];
        let batch = sender.send_message(1, &data, false, now).unwrap();
        assert_eq!(batch.len(), 4);
        for attempt in 1..=2 {
            assert_eq!(
                sender
                    .poll_retransmits(now + Duration::from_secs(attempt))
                    .unwrap()
                    .len(),
                4
            );
            assert_eq!(sender.congestion_window(), Some(2));
        }
        let mut ack = ChannelFrame::decode(&batch[0]).unwrap();
        ack.kind = FrameKind::Ack;
        ack.stream_id = 0;
        ack.seq = 0;
        ack.flags = 0;
        ack.payload.clear();
        for (seq, count) in [(4, 2), (4, 0), (6, 3)] {
            ack.ack_seq = seq;
            let ChannelEvent::OutboundReady { frames } = sender
                .receive_frame(&ack.encode().unwrap(), 0, now + Duration::from_secs(3))
                .unwrap()
            else {
                panic!("expected ACK")
            };
            assert_eq!(frames.len(), count);
        }
        assert_eq!(sender.congestion_window(), Some(3));
    }

    #[test]
    fn path_revision_change_fences_inflight_mutations_without_replay() {
        let now = Instant::now();
        let mut sender =
            ChannelSession::new(test_id(0x11), SCOPE_ALPHA, 3, 9, default_test_profile()).unwrap();
        let _ = sender.open_frame().unwrap();

        let frames = sender
            .send_message(42, b"mutating-payload", true, now)
            .unwrap();
        assert_eq!(frames.len(), 1);
        assert_eq!(sender.inflight_count(), 1);

        assert!(sender.on_path_revision(3).is_none());
        assert!(sender.is_active());

        let reset = sender
            .on_path_revision(4)
            .expect("path revision advance must trigger ChannelReset");
        assert_eq!(reset.old_revision, 3);
        assert_eq!(reset.new_revision, 4);
        assert_eq!(
            reset.inflight_streams,
            vec![InflightStreamOutcome {
                stream_id: 42,
                is_mutation: true,
            }]
        );
        assert!(!sender.is_active());
        assert_eq!(sender.inflight_count(), 0);
        assert!(
            sender
                .poll_retransmits(now + Duration::from_secs(5))
                .is_err()
        );
    }

    #[test]
    fn mesh_enforces_explicit_app_scope_separately_from_access_full() {
        let host_id = Identity::generate().unwrap();
        let guest_id = Identity::generate().unwrap();
        let host_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 40100));
        let guest_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 40101));

        let mut host = Mesh::new(
            Identity::from_secret(*host_id.storage_key()).unwrap(),
            vec![Contact {
                name: "guest".into(),
                card: guest_id.contact(),
                access: Access::Full,
                automatic: false,
                endpoint: Some(guest_addr),
                via: None,
                meet: None,
            }],
            MeshConfig::default(),
        )
        .unwrap();
        let mut guest = Mesh::new(
            Identity::from_secret(*guest_id.storage_key()).unwrap(),
            vec![Contact {
                name: "host".into(),
                card: host_id.contact(),
                access: Access::Full,
                automatic: false,
                endpoint: Some(host_addr),
                via: None,
                meet: None,
            }],
            MeshConfig::default(),
        )
        .unwrap();

        let now = Instant::now();
        for pkt in host.tick(now) {
            if let Ok(Action::Send(reply)) = guest.receive(host_addr, &pkt.1, now) {
                host.receive(guest_addr, &reply.1, now).unwrap();
            }
        }
        for pkt in guest.tick(now) {
            if let Ok(Action::Send(reply)) = host.receive(guest_addr, &pkt.1, now) {
                guest.receive(host_addr, &reply.1, now).unwrap();
            }
        }

        let sample_frame =
            ChannelSession::new(host_id.id, SCOPE_ALPHA, 0, 1, default_test_profile())
                .unwrap()
                .open_frame()
                .unwrap();
        assert!(
            guest
                .send_channel_frame(host_id.id, SCOPE_ALPHA, &sample_frame, now)
                .is_err()
        );

        guest.grant_app_scope(host_id.id, SCOPE_ALPHA).unwrap();
        let (dgram, _) = guest
            .send_channel_frame(host_id.id, SCOPE_ALPHA, &sample_frame, now)
            .unwrap();
        assert!(host.receive(guest_addr, &dgram.1, now).is_err());

        host.grant_app_scope(guest_id.id, SCOPE_ALPHA).unwrap();
        let (dgram2, rev) = guest
            .send_channel_frame(host_id.id, SCOPE_ALPHA, &sample_frame, now)
            .unwrap();
        assert_eq!(rev, 0);
        let Action::Channel {
            from,
            scope,
            path_revision,
            body,
        } = host.receive(guest_addr, &dgram2.1, now).unwrap()
        else {
            panic!("expected Action::Channel");
        };
        assert_eq!(from, guest_id.id);
        assert_eq!(scope, SCOPE_ALPHA);
        assert_eq!(path_revision, 0);
        assert_eq!(body, sample_frame);

        assert!(
            guest
                .send_channel_frame(host_id.id, SCOPE_BETA, &sample_frame, now)
                .is_err()
        );
    }

    #[test]
    fn rejects_data_before_open_open_hijack_forged_ack_and_stream_oom_dos() {
        let now = Instant::now();
        let peer_a = test_id(0xaa);
        let peer_b = test_id(0xbb);
        let client_profile = ChannelProfile {
            max_message_bytes: 2048,
            initial_credit: 32,
            max_outbound_queue: 64,
            retransmit_interval: Duration::from_millis(100),
            max_retransmits: 4,
        };
        let server_profile = ChannelProfile {
            max_message_bytes: 8192,
            initial_credit: 32,
            max_outbound_queue: 64,
            retransmit_interval: Duration::from_millis(100),
            max_retransmits: 4,
        };
        let mut client = ChannelSession::new(peer_b, SCOPE_ALPHA, 0, 5, client_profile).unwrap();
        let mut server = ChannelSession::new(peer_a, SCOPE_ALPHA, 0, 5, server_profile).unwrap();

        assert!(client.send_message(1, b"early", false, now).is_err());
        let early_data = ChannelFrame {
            version: VERSION,
            kind: FrameKind::Data,
            flags: FLAG_FIN_MESSAGE,
            channel_id: 5,
            stream_id: 1,
            seq: 1,
            ack_seq: 0,
            credit: 16,
            payload: b"early".to_vec(),
        }
        .encode()
        .unwrap();
        assert!(matches!(
            server.receive_frame(&early_data, 0, now),
            Err(Error::State)
        ));

        let open = client.open_frame().unwrap();
        let ChannelEvent::Opened { ack_frame } = server.receive_frame(&open, 0, now).unwrap()
        else {
            panic!("expected Opened");
        };
        assert_eq!(server.effective_max_send_message_bytes(), 2048);
        assert!(server.send_message(1, &[0u8; 3000], false, now).is_err());
        client.receive_frame(&ack_frame, 0, now).unwrap();

        assert!(matches!(
            server.receive_frame(&open, 0, now),
            Ok(ChannelEvent::Opened { .. })
        ));
        let mut rogue = ChannelSession::new(peer_b, SCOPE_ALPHA, 0, 5, client_profile).unwrap();
        let hijack_open = rogue.open_frame().unwrap();
        assert!(matches!(
            server.receive_frame(&hijack_open, 0, now),
            Err(Error::State)
        ));

        let forged_ack = ChannelFrame {
            version: VERSION,
            kind: FrameKind::Ack,
            flags: 0,
            channel_id: 5,
            stream_id: 0,
            seq: 0,
            ack_seq: 999,
            credit: u16::MAX,
            payload: 0u64.to_be_bytes().to_vec(),
        }
        .encode()
        .unwrap();
        assert!(matches!(
            client.receive_frame(&forged_ack, 0, now),
            Err(Error::Packet)
        ));

        for i in 1..=(MAX_CONCURRENT_STREAMS as u32) {
            let frag = ChannelFrame {
                version: VERSION,
                kind: FrameKind::Data,
                flags: 0,
                channel_id: 5,
                stream_id: i,
                seq: i,
                ack_seq: 0,
                credit: 32,
                payload: vec![0x42; 64],
            }
            .encode()
            .unwrap();
            server.receive_frame(&frag, 0, now).unwrap();
        }
        let overflow_stream = ChannelFrame {
            version: VERSION,
            kind: FrameKind::Data,
            flags: 0,
            channel_id: 5,
            stream_id: (MAX_CONCURRENT_STREAMS as u32) + 1,
            seq: (MAX_CONCURRENT_STREAMS as u32) + 1,
            ack_seq: 0,
            credit: 32,
            payload: vec![0x42; 64],
        }
        .encode()
        .unwrap();
        assert!(matches!(
            server.receive_frame(&overflow_stream, 0, now),
            Err(Error::Capacity)
        ));
    }
}
