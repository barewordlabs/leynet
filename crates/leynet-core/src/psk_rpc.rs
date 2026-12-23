//! Optional single-shot ephemeral PSK RPC (`LNS1`, `Noise_NNpsk0`).
//!
//! One authenticated operation per ephemeral Noise session. Replay of a
//! handshake can never replay a command. No 0-RTT data is accepted.

use crate::Instant;
use std::net::SocketAddr;
use std::time::Duration;

use hkdf::Hkdf;
use sha2::Sha256;
use snow::{Builder, HandshakeState, TransportState};
use zeroize::Zeroizing;

use crate::{Error, Result, random};

/// Maximum `LNS1` wire record size in bytes.
pub const MAX: usize = 1200;
/// Fixed 4-byte `LNS1` magic prefix.
pub const MAGIC: &[u8; 4] = crate::compat::Protocol::Rpc.magic();
/// Fixed 13-byte header (`LNS1 || exchange_id[8] || kind`).
pub const HEADER: usize = 13;
/// Maximum plaintext request/reply payload length (`MAX - HEADER - 16`).
pub const MAX_PAYLOAD: usize = MAX - HEADER - 16;
/// Default HKDF info label when a caller does not require an app-specific context.
pub const DEFAULT_CONTEXT: &[u8] = b"default";

const HKDF_SALT: &[u8] = b"leynet/v1/psk-rpc";
const EXPIRES: Duration = Duration::from_secs(12);
const CAPACITY: usize = 4;

type ExchangeId = [u8; 8];

/// 32-byte PSK derived from a 16-byte shared secret and domain-separated context.
pub struct Key(Zeroizing<[u8; 32]>);

impl Key {
    /// Derive a 32-byte `LNS1` PSK from a 16-byte secret and non-empty `context`
    /// info string (e.g. `b"my-app/control/v1"` or [`DEFAULT_CONTEXT`]).
    pub fn derive(secret: &[u8], context: &[u8]) -> Result<Self> {
        if secret.len() != 16 || context.is_empty() {
            return Err(Error::Configuration);
        }
        let mut key = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(Some(HKDF_SALT), secret)
            .expand(context, key.as_mut())
            .map_err(|_| Error::Configuration)?;
        Ok(Self(key))
    }

    fn handshake(&self, id: &ExchangeId, initiate: bool) -> Result<HandshakeState> {
        let mut prologue = [0u8; 12];
        prologue[..4].copy_from_slice(MAGIC);
        prologue[4..].copy_from_slice(id);
        let builder = Builder::new("Noise_NNpsk0_25519_ChaChaPoly_SHA256".parse()?)
            .prologue(&prologue)?
            .psk(0, &self.0)?;
        Ok(if initiate {
            builder.build_initiator()?
        } else {
            builder.build_responder()?
        })
    }
}

fn frame(id: ExchangeId, kind: u8) -> Vec<u8> {
    let mut packet = vec![0u8; MAX];
    packet[..4].copy_from_slice(MAGIC);
    packet[4..12].copy_from_slice(&id);
    packet[12] = kind;
    packet
}

/// Parse an `LNS1` outer envelope without decrypting its payload.
pub fn parse(packet: &[u8]) -> Result<(ExchangeId, u8, &[u8])> {
    if !(HEADER + 16..=MAX).contains(&packet.len()) || !packet.starts_with(MAGIC) || packet[12] > 3
    {
        return Err(Error::Packet);
    }
    Ok((
        packet[4..12].try_into().map_err(|_| Error::Packet)?,
        packet[12],
        &packet[HEADER..],
    ))
}

/// Correlates an outbound `LNS1` request packet to its expected reply header
/// before waking a waiter. Noise still authenticates the full reply body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedReply(ExchangeId, u8);

impl ExpectedReply {
    pub fn for_request(bytes: &[u8]) -> Result<Self> {
        let (id, kind, _) = parse(bytes)?;
        match kind {
            0 | 2 => Ok(Self(id, kind + 1)),
            _ => Err(Error::Packet),
        }
    }

    pub fn matches(&self, bytes: &[u8]) -> bool {
        matches!(parse(bytes), Ok((id, kind, _)) if id == self.0 && kind == self.1)
    }
}

fn hello(state: &mut HandshakeState, id: ExchangeId, kind: u8) -> Result<Vec<u8>> {
    let mut out = frame(id, kind);
    let size = state.write_message(&[], &mut out[HEADER..])?;
    out.truncate(HEADER + size);
    Ok(out)
}

fn accept(state: &mut HandshakeState, msg: &[u8]) -> Result<()> {
    if msg.len() != 48 || state.read_message(msg, &mut [0; 48])? != 0 {
        return Err(Error::Authentication);
    }
    Ok(())
}

fn seal(state: &mut TransportState, id: ExchangeId, kind: u8, bytes: &[u8]) -> Result<Vec<u8>> {
    if bytes.len() > MAX_PAYLOAD {
        return Err(Error::Packet);
    }
    let mut packet = frame(id, kind);
    let n = state.write_message(bytes, &mut packet[HEADER..])?;
    packet.truncate(n + HEADER);
    Ok(packet)
}

fn open(state: &mut TransportState, bytes: &[u8]) -> Result<Vec<u8>> {
    let mut plain = vec![0u8; bytes.len()];
    let n = state.read_message(bytes, &mut plain)?;
    plain.truncate(n);
    Ok(plain)
}

struct Pending {
    id: ExchangeId,
    address: SocketAddr,
    expires: Instant,
    transport: TransportState,
}

pub enum Received {
    Handshake(Vec<u8>),
    Operation(Operation),
}

pub struct Operation {
    pending: Pending,
    body: Vec<u8>,
}

impl Operation {
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    pub fn respond(mut self, bytes: &[u8]) -> Result<Vec<u8>> {
        seal(&mut self.pending.transport, self.pending.id, 3, bytes)
    }
}

/// Single-use, bounded `LNS1` responder (`CAPACITY = 4`, `12 s` pending expiry).
pub struct Responder {
    key: Key,
    max_body: usize,
    pending: Vec<Pending>,
}

impl Responder {
    /// Construct a responder enforcing `max_body <= MAX_PAYLOAD`.
    pub fn new(key: Key, max_body: usize) -> Result<Self> {
        if max_body > MAX_PAYLOAD {
            return Err(Error::Configuration);
        }
        Ok(Self {
            key,
            max_body,
            pending: Vec::new(),
        })
    }

    pub fn receive(&mut self, from: SocketAddr, packet: &[u8], now: Instant) -> Result<Received> {
        let (id, kind, data) = parse(packet)?;
        self.pending.retain(|entry| now < entry.expires);
        let index = self
            .pending
            .iter()
            .position(|p| p.id == id && p.address == from);
        match (kind, index) {
            (0, None) => {
                if self.pending.len() >= CAPACITY {
                    return Err(Error::Capacity);
                }
                let mut state = self.key.handshake(&id, false)?;
                accept(&mut state, data)?;
                let reply = hello(&mut state, id, 1)?;
                self.pending.push(Pending {
                    id,
                    address: from,
                    expires: now + EXPIRES,
                    transport: state.into_transport_mode()?,
                });
                Ok(Received::Handshake(reply))
            }
            (2, Some(i)) if data.len() <= 16 + self.max_body => {
                let body = open(&mut self.pending[i].transport, data)?;
                Ok(Received::Operation(Operation {
                    pending: self.pending.swap_remove(i),
                    body,
                }))
            }
            _ => Err(Error::Authentication),
        }
    }
}

/// Execute one ephemeral `LNS1` handshake + encrypted request/reply over `send`.
///
/// Failed exchanges are never retried automatically.
pub fn exchange(
    key: &Key,
    body: &[u8],
    max_body: usize,
    mut send: impl FnMut(&[u8]) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    if max_body > MAX_PAYLOAD || body.len() > max_body {
        return Err(Error::Packet);
    }
    let id = random()?;
    let mut handshake = key.handshake(&id, true)?;
    let first = send(&hello(&mut handshake, id, 0)?)?;
    let (reply_id, kind, msg) = parse(&first)?;
    if reply_id != id || kind != 1 {
        return Err(Error::Authentication);
    }
    accept(&mut handshake, msg)?;
    let mut session = handshake.into_transport_mode()?;
    let second = send(&seal(&mut session, id, 2, body)?)?;
    let (reply_id, kind, msg) = parse(&second)?;
    if reply_id != id || kind != 3 {
        return Err(Error::Authentication);
    }
    open(&mut session, msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_use_exchange_authenticates_context_and_rejects_replay() {
        let secret = [0x33u8; 16];
        let k_client = Key::derive(&secret, b"app/rpc/v1").unwrap();
        let k_server = Key::derive(&secret, b"app/rpc/v1").unwrap();
        let k_wrong_ctx = Key::derive(&secret, b"app/other/v1").unwrap();
        let peer: SocketAddr = ([127, 0, 0, 1], 49999).into();
        let now = Instant::now();

        let mut responder = Responder::new(k_server, 512).unwrap();
        let mut captured_op = Vec::new();
        let reply = exchange(&k_client, b"ping", 512, |pkt| {
            let expected = ExpectedReply::for_request(pkt).unwrap();
            if pkt[12] == 2 {
                captured_op = pkt.to_vec();
            }
            let out = match responder.receive(peer, pkt, now)? {
                Received::Handshake(h) => h,
                Received::Operation(op) => {
                    assert_eq!(op.body(), b"ping");
                    op.respond(b"pong")?
                }
            };
            assert!(expected.matches(&out));
            Ok(out)
        })
        .unwrap();
        assert_eq!(reply, b"pong");

        // Replaying the consumed operation packet must fail.
        assert!(responder.receive(peer, &captured_op, now).is_err());

        // Mismatched context key must fail handshake authentication.
        let res = exchange(&k_wrong_ctx, b"ping", 512, |pkt| {
            match responder.receive(peer, pkt, now)? {
                Received::Handshake(h) => Ok(h),
                Received::Operation(op) => op.respond(b"pong"),
            }
        });
        assert!(res.is_err());
    }
}
