//! Wire framing, scope tags, and frame header validation for `LNC1`.

use std::num::NonZeroU8;

#[cfg(feature = "serde")]
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{Error, Result};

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

/// Zero-copy borrowed view of a decoded `LNC1` wire frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelFrameRef<'a> {
    pub version: u8,
    pub kind: FrameKind,
    pub flags: u16,
    pub channel_id: u32,
    pub stream_id: u32,
    pub seq: u32,
    pub ack_seq: u32,
    pub credit: u16,
    pub payload: &'a [u8],
}

impl<'a> ChannelFrameRef<'a> {
    /// Decode and validate an `LNC1` frame without allocating heap memory.
    pub fn decode(bytes: &'a [u8]) -> Result<Self> {
        let kind = ChannelFrame::validate_header(bytes)?;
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
            payload: &bytes[HEADER_LEN..],
        })
    }

    /// Encode this frame into `out` (clearing `out` first), performing zero
    /// allocations when `out` already has capacity `HEADER_LEN + self.payload.len()`.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        ChannelFrame::check_flags(self.kind, self.flags)?;
        if self.version != VERSION || self.payload.len() > MAX_FRAME_PAYLOAD {
            return Err(Error::Packet);
        }
        out.clear();
        out.reserve(HEADER_LEN + self.payload.len());
        write_header_fields(
            out,
            self.version,
            self.kind,
            self.flags,
            self.channel_id,
            self.stream_id,
            self.seq,
            self.ack_seq,
            self.credit,
        );
        out.extend_from_slice(self.payload);
        Ok(())
    }

    /// Materialize an owned [`ChannelFrame`] by copying `payload`.
    pub fn to_owned(&self) -> ChannelFrame {
        ChannelFrame {
            version: self.version,
            kind: self.kind,
            flags: self.flags,
            channel_id: self.channel_id,
            stream_id: self.stream_id,
            seq: self.seq,
            ack_seq: self.ack_seq,
            credit: self.credit,
            payload: self.payload.to_vec(),
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn write_header_fields(
    out: &mut Vec<u8>,
    version: u8,
    kind: FrameKind,
    flags: u16,
    channel_id: u32,
    stream_id: u32,
    seq: u32,
    ack_seq: u32,
    credit: u16,
) {
    let mut hdr = [0u8; HEADER_LEN];
    hdr[..4].copy_from_slice(MAGIC);
    hdr[4] = version;
    hdr[5] = kind as u8;
    hdr[6..8].copy_from_slice(&flags.to_be_bytes());
    hdr[8..12].copy_from_slice(&channel_id.to_be_bytes());
    hdr[12..16].copy_from_slice(&stream_id.to_be_bytes());
    hdr[16..20].copy_from_slice(&seq.to_be_bytes());
    hdr[20..24].copy_from_slice(&ack_seq.to_be_bytes());
    hdr[24..26].copy_from_slice(&credit.to_be_bytes());
    out.extend_from_slice(&hdr);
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
    pub(super) fn check_flags(kind: FrameKind, flags: u16) -> Result<()> {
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

    pub fn as_ref(&self) -> ChannelFrameRef<'_> {
        ChannelFrameRef {
            version: self.version,
            kind: self.kind,
            flags: self.flags,
            channel_id: self.channel_id,
            stream_id: self.stream_id,
            seq: self.seq,
            ack_seq: self.ack_seq,
            credit: self.credit,
            payload: &self.payload,
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.encode_payload(&self.payload)
    }

    /// Encode this frame into `out` (clearing `out` first), performing zero
    /// allocations when `out` already has enough capacity.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        self.encode_payload_into(&self.payload, out)
    }

    pub(super) fn encode_payload_into(&self, payload: &[u8], out: &mut Vec<u8>) -> Result<()> {
        self.validate(payload.len())?;
        out.clear();
        out.reserve(HEADER_LEN + payload.len());
        write_header_fields(
            out,
            self.version,
            self.kind,
            self.flags,
            self.channel_id,
            self.stream_id,
            self.seq,
            self.ack_seq,
            self.credit,
        );
        out.extend_from_slice(payload);
        Ok(())
    }

    pub(super) fn encode_payload(&self, payload: &[u8]) -> Result<Vec<u8>> {
        self.validate(payload.len())?;
        let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
        write_header_fields(
            &mut out,
            self.version,
            self.kind,
            self.flags,
            self.channel_id,
            self.stream_id,
            self.seq,
            self.ack_seq,
            self.credit,
        );
        out.extend_from_slice(payload);
        Ok(out)
    }

    pub(super) fn validate(&self, len: usize) -> Result<()> {
        Self::check_flags(self.kind, self.flags)?;
        if self.version != VERSION || len > MAX_FRAME_PAYLOAD {
            return Err(Error::Packet);
        }
        Ok(())
    }

    pub(super) fn validate_header(bytes: &[u8]) -> Result<FrameKind> {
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
        Ok(ChannelFrameRef::decode(bytes)?.to_owned())
    }
}
