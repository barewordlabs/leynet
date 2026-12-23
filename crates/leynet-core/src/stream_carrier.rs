//! Bounded stream-framed record carrier (`LNF1`) and generic exclusive
//! single-stream [`LinkArbiter`] (`specs/leynet-v1.md` §9).
//!
//! - Carries complete `LNM1` Noise records across any byte stream (UART, Wi-Fi
//!   Aware TCP bridge, BLE L2CAP, local pipe) without an access point or
//!   meeting point.
//! - Enforces the `1,690`-byte (`crate::mesh::DATAGRAM`) record ceiling strictly
//!   **before** allocating payload memory.
//! - Handles arbitrarily split and coalesced reads while bounding queued
//!   records and bytes in both directions.
//! - Discards incomplete frames and queues immediately on disconnect or
//!   `(session_id, generation)` change.

use crate::Instant;
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::time::Duration;

use crate::mesh::DATAGRAM;
use crate::{Error, Result};

/// Fixed 4-byte `LNF1` stream-record framing magic.
pub const STREAM_RECORD_MAGIC: &[u8; 4] = crate::compat::Protocol::Carrier.magic();
/// Fixed 6-byte big-endian record header (`LNF1 || u16_be(len)`).
pub const STREAM_RECORD_HEADER_LEN: usize = 6;
/// Hard per-record payload ceiling matching `LNM1` (`1,690` bytes).
pub const MAX_STREAM_RECORD_BYTES: usize = DATAGRAM;
/// Bounded queued records per direction.
pub const MAX_QUEUED_RECORDS: usize = 32;
/// Bounded queued bytes per direction (`64 KiB`).
pub const MAX_QUEUED_BYTES: usize = 64 * 1024;
/// Default directional idle deadline on a paired stream.
pub const DEFAULT_STREAM_IDLE_DEADLINE: Duration = Duration::from_secs(30);

/// Active lease on an exclusive single-stream transport multiplexed over
/// caller-defined service kind `S`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionToken<S> {
    pub service: S,
    pub session_id: u32,
    pub generation: u32,
}

/// Enforces exclusive ownership of a single multiplexed byte stream and rejects
/// competing sessions cleanly rather than corrupting framing.
#[derive(Debug)]
pub struct LinkArbiter<S> {
    generation: u32,
    active: Option<SessionToken<S>>,
}

impl<S> Default for LinkArbiter<S> {
    fn default() -> Self {
        Self {
            generation: 0,
            active: None,
        }
    }
}

impl<S: Copy + Eq> LinkArbiter<S> {
    pub const fn new(generation: u32) -> Self {
        Self {
            generation,
            active: None,
        }
    }

    pub const fn generation(&self) -> u32 {
        self.generation
    }

    pub const fn active(&self) -> Option<SessionToken<S>> {
        self.active
    }

    /// Acquire exclusive stream ownership for `(service, session_id)`.
    /// Refuses a competing session with [`Error::Capacity`] when another stream is active.
    pub fn acquire(&mut self, service: S, session_id: u32) -> Result<SessionToken<S>> {
        if session_id == 0 {
            return Err(Error::Configuration);
        }
        if self.active.is_some() {
            return Err(Error::Capacity);
        }
        let token = SessionToken {
            service,
            session_id,
            generation: self.generation,
        };
        self.active = Some(token);
        Ok(token)
    }

    /// Verify that `token` still owns the active stream on the current generation.
    pub fn validate(&self, token: SessionToken<S>) -> Result<()> {
        if self.active == Some(token) && token.generation == self.generation {
            Ok(())
        } else {
            Err(Error::State)
        }
    }

    /// Release an active session cleanly on disconnect.
    pub fn release(&mut self, token: SessionToken<S>) {
        if self.active == Some(token) {
            self.active = None;
        }
    }

    /// Advance the link generation (e.g. hardware reset or reboot), immediately
    /// invalidating any active lease.
    pub fn on_generation_reset(&mut self, new_generation: u32) {
        self.generation = new_generation;
        self.active = None;
    }
}

/// Encode one complete `LNM1` Noise record into an `LNF1` length-prefixed wire
/// frame, enforcing `1 <= record.len() <= 1,690` before allocation.
pub fn encode_stream_record(record: &[u8]) -> Result<Vec<u8>> {
    if record.is_empty() || record.len() > MAX_STREAM_RECORD_BYTES {
        return Err(Error::Packet);
    }
    let len = u16::try_from(record.len()).map_err(|_| Error::Packet)?;
    let mut out = Vec::with_capacity(STREAM_RECORD_HEADER_LEN + record.len());
    out.extend_from_slice(STREAM_RECORD_MAGIC);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(record);
    Ok(out)
}

#[derive(Debug)]
enum DecodePhase {
    Header {
        buf: [u8; STREAM_RECORD_HEADER_LEN],
        filled: usize,
    },
    Payload {
        expected: usize,
        buf: Vec<u8>,
    },
}

impl Default for DecodePhase {
    fn default() -> Self {
        Self::Header {
            buf: [0u8; STREAM_RECORD_HEADER_LEN],
            filled: 0,
        }
    }
}

/// Bounded streaming `LNF1` record codec handling split & coalesced reads while
/// enforcing the `1,690`-byte record ceiling BEFORE allocating payload memory.
#[derive(Debug)]
pub struct StreamRecordCodec {
    session_id: u32,
    generation: u32,
    phase: DecodePhase,
    inbound: VecDeque<Vec<u8>>,
    inbound_bytes: usize,
    outbound: VecDeque<Vec<u8>>,
    outbound_bytes: usize,
    last_activity: Instant,
    idle_deadline: Duration,
}

impl StreamRecordCodec {
    pub fn new(session_id: u32, generation: u32, now: Instant) -> Self {
        Self {
            session_id,
            generation,
            phase: DecodePhase::default(),
            inbound: VecDeque::new(),
            inbound_bytes: 0,
            outbound: VecDeque::new(),
            outbound_bytes: 0,
            last_activity: now,
            idle_deadline: DEFAULT_STREAM_IDLE_DEADLINE,
        }
    }

    pub fn with_idle_deadline(mut self, deadline: Duration) -> Self {
        self.idle_deadline = deadline;
        self
    }

    pub const fn session_id(&self) -> u32 {
        self.session_id
    }

    pub const fn generation(&self) -> u32 {
        self.generation
    }

    pub fn inbound_len(&self) -> usize {
        self.inbound.len()
    }

    pub fn outbound_len(&self) -> usize {
        self.outbound.len()
    }

    pub fn is_idle_expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.last_activity) > self.idle_deadline
    }

    /// Discard all partial framing state and queued records on disconnect or
    /// when `(session_id, generation)` advances.
    pub fn reset_for_session(&mut self, new_session_id: u32, new_generation: u32, now: Instant) {
        self.session_id = new_session_id;
        self.generation = new_generation;
        self.discard_all();
        self.last_activity = now;
    }

    /// Feed raw bytes received from the byte stream.
    /// Rejects malformed magic, zero-length records, records exceeding `1,690`
    /// bytes (strictly before allocating payload storage), or queue overflow.
    pub fn push_bytes(&mut self, mut chunk: &[u8], now: Instant) -> Result<usize> {
        if self.is_idle_expired(now) {
            self.discard_all();
            return Err(Error::Unavailable);
        }
        let mut completed = 0usize;
        while !chunk.is_empty() {
            match &mut self.phase {
                DecodePhase::Header { buf, filled } => {
                    let need = STREAM_RECORD_HEADER_LEN - *filled;
                    let take = chunk.len().min(need);
                    buf[*filled..*filled + take].copy_from_slice(&chunk[..take]);
                    *filled += take;
                    chunk = &chunk[take..];
                    if *filled == STREAM_RECORD_HEADER_LEN {
                        if &buf[..4] != STREAM_RECORD_MAGIC {
                            self.discard_all();
                            return Err(Error::Packet);
                        }
                        let payload_len = usize::from(u16::from_be_bytes([buf[4], buf[5]]));
                        if payload_len == 0 || payload_len > MAX_STREAM_RECORD_BYTES {
                            self.discard_all();
                            return Err(Error::Packet);
                        }
                        if self.inbound.len() >= MAX_QUEUED_RECORDS
                            || self.inbound_bytes.saturating_add(payload_len) > MAX_QUEUED_BYTES
                        {
                            self.discard_all();
                            return Err(Error::Capacity);
                        }
                        self.phase = DecodePhase::Payload {
                            expected: payload_len,
                            buf: Vec::with_capacity(payload_len),
                        };
                    }
                }
                DecodePhase::Payload { expected, buf } => {
                    let need = *expected - buf.len();
                    let take = chunk.len().min(need);
                    buf.extend_from_slice(&chunk[..take]);
                    chunk = &chunk[take..];
                    if buf.len() == *expected {
                        let record = std::mem::take(buf);
                        self.inbound_bytes = self.inbound_bytes.saturating_add(record.len());
                        self.inbound.push_back(record);
                        self.phase = DecodePhase::default();
                        completed += 1;
                    }
                }
            }
        }
        self.last_activity = now;
        Ok(completed)
    }

    pub fn pop_inbound(&mut self) -> Option<Vec<u8>> {
        let rec = self.inbound.pop_front()?;
        self.inbound_bytes = self.inbound_bytes.saturating_sub(rec.len());
        Some(rec)
    }

    pub fn queue_outbound(&mut self, record: &[u8], now: Instant) -> Result<()> {
        if self.is_idle_expired(now) {
            self.discard_all();
            return Err(Error::Unavailable);
        }
        let framed = encode_stream_record(record)?;
        if self.outbound.len() >= MAX_QUEUED_RECORDS
            || self.outbound_bytes.saturating_add(framed.len()) > MAX_QUEUED_BYTES
        {
            return Err(Error::Capacity);
        }
        self.outbound_bytes = self.outbound_bytes.saturating_add(framed.len());
        self.outbound.push_back(framed);
        self.last_activity = now;
        Ok(())
    }

    pub fn pop_outbound_frame(&mut self) -> Option<Vec<u8>> {
        let frame = self.outbound.pop_front()?;
        self.outbound_bytes = self.outbound_bytes.saturating_sub(frame.len());
        Some(frame)
    }

    pub fn on_disconnect(&mut self) {
        self.discard_all();
    }

    fn discard_all(&mut self) {
        self.phase = DecodePhase::default();
        self.inbound.clear();
        self.inbound_bytes = 0;
        self.outbound.clear();
        self.outbound_bytes = 0;
    }
}

/// Write one complete `LNM1` record framed as `LNF1` onto a stream.
pub fn write_stream_record<W: Write>(writer: &mut W, record: &[u8]) -> Result<()> {
    let frame = encode_stream_record(record)?;
    writer.write_all(&frame)?;
    writer.flush()?;
    Ok(())
}

/// Read one complete `LNF1`-framed `LNM1` record from a stream, enforcing
/// `1 <= len <= 1,690` strictly before allocating payload storage.
pub fn read_stream_record<R: Read>(reader: &mut R) -> Result<Vec<u8>> {
    let mut hdr = [0u8; STREAM_RECORD_HEADER_LEN];
    reader.read_exact(&mut hdr)?;
    if &hdr[..4] != STREAM_RECORD_MAGIC {
        return Err(Error::Packet);
    }
    let len = usize::from(u16::from_be_bytes([hdr[4], hdr[5]]));
    if len == 0 || len > MAX_STREAM_RECORD_BYTES {
        return Err(Error::Packet);
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum TestService {
        ControlHttp,
        LeyNetV1,
    }

    #[test]
    fn enforces_1690_byte_ceiling_before_allocation_and_handles_split_and_coalesced_reads() {
        let now = Instant::now();
        let mut codec = StreamRecordCodec::new(1, 7, now);

        let mut bad_hdr = [0u8; 6];
        bad_hdr[..4].copy_from_slice(STREAM_RECORD_MAGIC);
        bad_hdr[4..6].copy_from_slice(&((DATAGRAM as u16) + 1).to_be_bytes());
        assert!(matches!(
            codec.push_bytes(&bad_hdr, now),
            Err(Error::Packet)
        ));

        let mut zero_hdr = [0u8; 6];
        zero_hdr[..4].copy_from_slice(STREAM_RECORD_MAGIC);
        assert!(matches!(
            codec.push_bytes(&zero_hdr, now),
            Err(Error::Packet)
        ));

        let r1 = vec![0x5a; MAX_STREAM_RECORD_BYTES];
        let r2 = b"LNM1-second-record".to_vec();
        let mut wire = encode_stream_record(&r1).unwrap();
        wire.extend_from_slice(&encode_stream_record(&r2).unwrap());

        let mut total_completed = 0;
        for byte in &wire {
            total_completed += codec.push_bytes(std::slice::from_ref(byte), now).unwrap();
        }
        assert_eq!(total_completed, 2);
        assert_eq!(codec.pop_inbound().unwrap(), r1);
        assert_eq!(codec.pop_inbound().unwrap(), r2);
        assert!(codec.pop_inbound().is_none());

        codec.queue_outbound(b"queued-record", now).unwrap();
        assert_eq!(codec.outbound_len(), 1);
        codec.reset_for_session(2, 8, now);
        assert_eq!(codec.outbound_len(), 0);
        assert_eq!(codec.inbound_len(), 0);
    }

    #[test]
    fn arbiter_enforces_exclusive_stream_ownership_and_generation_reset() {
        let mut arbiter = LinkArbiter::new(1);
        let http = arbiter.acquire(TestService::ControlHttp, 10).unwrap();
        assert!(arbiter.validate(http).is_ok());

        assert!(matches!(
            arbiter.acquire(TestService::LeyNetV1, 11),
            Err(Error::Capacity)
        ));

        arbiter.release(http);
        let net = arbiter.acquire(TestService::LeyNetV1, 12).unwrap();
        assert!(arbiter.validate(net).is_ok());

        arbiter.on_generation_reset(2);
        assert!(matches!(arbiter.validate(net), Err(Error::State)));
    }

    #[cfg(feature = "channel")]
    #[test]
    fn carries_offline_lnm1_and_lnc1_over_loopback_stream() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};

        use crate::channel::{AppScope, ChannelEvent, ChannelProfile, ChannelSession};
        use crate::config::MeshConfig;
        use crate::identity::Identity;
        use crate::mesh::{Access, Action, Contact, Mesh};

        let scope = AppScope::try_new(4).unwrap();
        let profile = ChannelProfile {
            max_message_bytes: 8 * 1024,
            initial_credit: 8,
            max_outbound_queue: 16,
            retransmit_interval: Duration::from_millis(200),
            max_retransmits: 15,
        };

        let host_id = Identity::generate().unwrap();
        let ctrl_id = Identity::generate().unwrap();
        let host_peer_id = host_id.id;
        let ctrl_peer_id = ctrl_id.id;
        let host_card = host_id.contact();
        let ctrl_card = ctrl_id.contact();
        let host_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 48774);
        let ctrl_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 48775);
        let now = Instant::now();

        let mut host_mesh = Mesh::new(
            host_id,
            vec![Contact {
                name: "controller".into(),
                card: ctrl_card,
                access: Access::Services,
                automatic: false,
                endpoint: Some(ctrl_addr),
                via: None,
                meet: None,
            }],
            MeshConfig::default(),
        )
        .unwrap();
        host_mesh.grant_app_scope(ctrl_peer_id, scope).unwrap();

        let mut ctrl_mesh = Mesh::new(
            ctrl_id,
            vec![Contact {
                name: "host".into(),
                card: host_card,
                access: Access::Services,
                automatic: false,
                endpoint: Some(host_addr),
                via: None,
                meet: None,
            }],
            MeshConfig::default(),
        )
        .unwrap();
        ctrl_mesh.grant_app_scope(host_peer_id, scope).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client_stream = std::net::TcpStream::connect(addr).unwrap();
        let (mut server_stream, _) = listener.accept().unwrap();

        for pkt in host_mesh.tick(now) {
            write_stream_record(&mut client_stream, &pkt.1).unwrap();
            let rx_init = read_stream_record(&mut server_stream).unwrap();
            if let Ok(Action::Send(reply)) = ctrl_mesh.receive(host_addr, &rx_init, now) {
                write_stream_record(&mut server_stream, &reply.1).unwrap();
                let rx_resp = read_stream_record(&mut client_stream).unwrap();
                let _ = host_mesh.receive(ctrl_addr, &rx_resp, now).unwrap();
            }
        }
        for pkt in ctrl_mesh.tick(now) {
            write_stream_record(&mut server_stream, &pkt.1).unwrap();
            let rx = read_stream_record(&mut client_stream).unwrap();
            if let Ok(Action::Send(reply)) = host_mesh.receive(ctrl_addr, &rx, now) {
                write_stream_record(&mut client_stream, &reply.1).unwrap();
                let rx2 = read_stream_record(&mut server_stream).unwrap();
                let _ = ctrl_mesh.receive(host_addr, &rx2, now).unwrap();
            }
        }

        let mut host_ch = ChannelSession::new(ctrl_peer_id, scope, 0, 1, profile).unwrap();
        let mut ctrl_ch = ChannelSession::new(host_peer_id, scope, 0, 1, profile).unwrap();

        let open_frame = host_ch.open_frame().unwrap();
        let (open_dgram, _) = host_mesh
            .send_channel_frame(ctrl_peer_id, scope, &open_frame, now)
            .unwrap();
        write_stream_record(&mut client_stream, &open_dgram.1).unwrap();

        let rx_open = read_stream_record(&mut server_stream).unwrap();
        let Action::Channel {
            scope: rx_scope,
            path_revision,
            body,
            ..
        } = ctrl_mesh.receive(host_addr, &rx_open, now).unwrap()
        else {
            panic!("expected channel frame");
        };
        assert_eq!(rx_scope, scope);
        let ChannelEvent::Opened { ack_frame } =
            ctrl_ch.receive_frame(&body, path_revision, now).unwrap()
        else {
            panic!("expected Opened");
        };
        let (ack_dgram, _) = ctrl_mesh
            .send_channel_frame(host_peer_id, scope, &ack_frame, now)
            .unwrap();
        write_stream_record(&mut server_stream, &ack_dgram.1).unwrap();

        let rx_ack = read_stream_record(&mut client_stream).unwrap();
        let Action::Channel {
            path_revision,
            body,
            ..
        } = host_mesh.receive(ctrl_addr, &rx_ack, now).unwrap()
        else {
            panic!("expected ack channel frame");
        };
        host_ch.receive_frame(&body, path_revision, now).unwrap();

        let frames = host_ch
            .send_message(1, br#"{"requestId":"req-offline-1"}"#, true, now)
            .unwrap();
        for f in frames {
            let (dgram, _) = host_mesh
                .send_channel_frame(ctrl_peer_id, scope, &f, now)
                .unwrap();
            write_stream_record(&mut client_stream, &dgram.1).unwrap();
            let rx = read_stream_record(&mut server_stream).unwrap();
            let Action::Channel {
                path_revision,
                body,
                ..
            } = ctrl_mesh.receive(host_addr, &rx, now).unwrap()
            else {
                panic!("expected msg channel frame");
            };
            if let ChannelEvent::Messages { messages, .. } =
                ctrl_ch.receive_frame(&body, path_revision, now).unwrap()
            {
                assert_eq!(messages.len(), 1);
                assert_eq!(messages[0].payload, br#"{"requestId":"req-offline-1"}"#);
                return;
            }
        }
        panic!("expected delivered offline message");
    }
}
