//! One bounded protobuf message per mutually authenticated Noise session.
//! All voters are trusted. The prologue binds the seed, voter set and service.
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use prost::Message as _;
use raft::eraftpb::{Message, MessageType::*};
use snow::{Builder, TransportState};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use zeroize::Zeroizing;

use crate::{Failure, Result};

const MAX: usize = 1024 * 1024;
const CHUNK: usize = 60 * 1024;
const TIMEOUT: Duration = Duration::from_secs(2);

// Extension of the Raft Message protobuf, inside the authenticated frame.
// Only used for a direct reply when the sender joined while we were offline.
#[derive(prost::Message)]
struct Extensions {
    #[prost(uint32, tag = "50002")]
    features: u32,
    #[prost(string, tag = "50001")]
    address: String,
}

pub const MEMBERSHIP: u32 = 1;

pub struct Network {
    pub id: u64,
    pub return_address: Option<SocketAddr>,
    pub key: Zeroizing<[u8; 32]>,
    pub domain: [u8; 32],
}

pub enum Event {
    Incoming(Box<Message>, Option<SocketAddr>, u32),
    Sent { to: u64, snapshot: bool, ok: bool },
    Rejected,
}

fn protocol<T, E>(_: E) -> Result<T> {
    Err(Failure::Consensus)
}

impl Network {
    async fn session(&self, stream: &mut TcpStream, send: bool) -> Result<TransportState> {
        stream.set_nodelay(true)?;
        let params = "Noise_NNpsk0_25519_ChaChaPoly_SHA256"
            .parse()
            .and_then(|p| Builder::new(p).prologue(&self.domain)?.psk(0, &self.key))
            .or_else(protocol)?;
        let mut hs = if send {
            params.build_initiator()
        } else {
            params.build_responder()
        }
        .or_else(protocol)?;
        let mut buf = [0u8; 64];
        for write in [send, !send] {
            if write {
                let n = hs.write_message(&[], &mut buf).or_else(protocol)?;
                stream.write_u16(n as u16).await?;
                stream.write_all(&buf[..n]).await?;
            } else {
                let n = stream.read_u16().await? as usize;
                let frame = buf.get_mut(..n).ok_or(Failure::Consensus)?;
                stream.read_exact(frame).await?;
                hs.read_message(frame, &mut []).or_else(protocol)?;
            }
        }
        hs.into_transport_mode().or_else(protocol)
    }

    async fn receive(&self, mut stream: TcpStream) -> Result<(Message, Option<SocketAddr>, u32)> {
        let mut session = self.session(&mut stream, false).await?;
        // Authenticate the total length before allocating or accepting any chunks.
        let mut header = [0; 20];
        stream.read_exact(&mut header).await?;
        let mut size = [0; 4];
        session.read_message(&header, &mut size).or_else(protocol)?;
        let len = u32::from_be_bytes(size) as usize;
        if !(1..=MAX).contains(&len) {
            return Err(Failure::Consensus);
        }
        let mut bytes = vec![0; len];
        let mut buf = vec![0; CHUNK + 16];
        for chunk in bytes.chunks_mut(CHUNK) {
            let frame = &mut buf[..chunk.len() + 16];
            stream.read_exact(frame).await?;
            session.read_message(frame, chunk).or_else(protocol)?;
        }
        let msg = Message::decode(bytes.as_slice()).or_else(protocol)?;
        if msg.to != self.id
            || msg.from == self.id
            || !(1..=u64::from(u32::MAX)).contains(&msg.from)
            || !matches!(
                msg.get_msg_type(),
                MsgAppend
                    | MsgAppendResponse
                    | MsgRequestVote
                    | MsgRequestVoteResponse
                    | MsgSnapshot
                    | MsgHeartbeat
                    | MsgHeartbeatResponse
                    | MsgRequestPreVote
                    | MsgTimeoutNow
                    | MsgRequestPreVoteResponse
            )
        {
            return Err(Failure::Consensus);
        }
        let hint = Extensions::decode(bytes.as_slice()).or_else(protocol)?;
        let mut route = None;
        if matches!(msg.get_msg_type(), MsgHeartbeat | MsgAppend | MsgSnapshot)
            && !hint.address.is_empty()
        {
            let addr: SocketAddr = hint.address.parse().or_else(protocol)?;
            if addr.port() == 0 || addr.ip().is_unspecified() || addr.ip().is_multicast() {
                return Err(Failure::Consensus);
            }
            route = Some(addr);
        }
        let n = session.write_message(&[], &mut buf).or_else(protocol)?;
        stream.write_all(&buf[..n]).await?;
        Ok((msg, route, hint.features))
    }

    async fn send(&self, msg: Message, target: SocketAddr) -> Result<()> {
        let mut stream = TcpStream::connect(target).await?;
        let mut session = self.session(&mut stream, true).await?;
        let mut bytes = msg.encode_to_vec();
        let address = self
            .return_address
            .filter(|_| matches!(msg.get_msg_type(), MsgHeartbeat | MsgAppend | MsgSnapshot));
        Extensions {
            address: address.map(|a| a.to_string()).unwrap_or_default(),
            features: MEMBERSHIP,
        }
        .encode(&mut bytes)
        .or_else(protocol)?;
        if bytes.len() > MAX {
            return Err(Failure::Consensus);
        }
        let mut header = [0; 20];
        session
            .write_message(&(bytes.len() as u32).to_be_bytes(), &mut header)
            .or_else(protocol)?;
        stream.write_all(&header).await?;
        let mut buf = vec![0; CHUNK + 16];
        for chunk in bytes.chunks(CHUNK) {
            let n = session.write_message(chunk, &mut buf).or_else(protocol)?;
            stream.write_all(&buf[..n]).await?;
        }
        let mut ack = [0; 16];
        stream.read_exact(&mut ack).await?;
        session.read_message(&ack, &mut []).or_else(protocol)?;
        Ok(())
    }

    pub async fn incoming(self: Arc<Self>, stream: TcpStream) -> Event {
        match timeout(TIMEOUT, self.receive(stream)).await {
            Ok(Ok((msg, route, features))) => Event::Incoming(Box::new(msg), route, features),
            _ => Event::Rejected,
        }
    }
    pub async fn outgoing(self: Arc<Self>, msg: Message, target: SocketAddr) -> Event {
        Event::Sent {
            to: msg.to,
            snapshot: msg.has_snapshot(),
            ok: matches!(timeout(TIMEOUT, self.send(msg, target)).await, Ok(Ok(()))),
        }
    }
}
