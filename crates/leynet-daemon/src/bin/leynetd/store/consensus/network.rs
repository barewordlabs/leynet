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

pub struct Network {
    pub id: u64,
    pub peers: Vec<SocketAddr>,
    pub key: Zeroizing<[u8; 32]>,
    pub domain: [u8; 32],
}

pub enum Event {
    Incoming(Box<Message>),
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

    async fn receive(&self, mut stream: TcpStream) -> Result<Message> {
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
            || !(1..=self.peers.len() as u64).contains(&msg.from)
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
                    | MsgRequestPreVoteResponse
            )
        {
            return Err(Failure::Consensus);
        }
        let n = session.write_message(&[], &mut buf).or_else(protocol)?;
        stream.write_all(&buf[..n]).await?;
        Ok(msg)
    }

    async fn send(&self, msg: Message) -> Result<()> {
        let target = self
            .peers
            .get(msg.to.wrapping_sub(1) as usize)
            .ok_or(Failure::Consensus)?;
        let mut stream = TcpStream::connect(target).await?;
        let mut session = self.session(&mut stream, true).await?;
        let bytes = msg.encode_to_vec();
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
            Ok(Ok(msg)) => Event::Incoming(Box::new(msg)),
            _ => Event::Rejected,
        }
    }
    pub async fn outgoing(self: Arc<Self>, msg: Message) -> Event {
        Event::Sent {
            to: msg.to,
            snapshot: msg.has_snapshot(),
            ok: matches!(timeout(TIMEOUT, self.send(msg)).await, Ok(Ok(()))),
        }
    }
}
