//! Single room authority per meeting point (`LNR1` / `LNJ1` / `LNM1`).
//!
//! A reservation owns its slot until cancellation or atomic handoff. Neither
//! the handshake nor either direction of a pair can block the accept loop.
//! Every `(app_domain, purpose)` gets an isolated 100-slot rendezvous pool,
//! and every `app_domain` isolates its `KIND_DATA` rooms independently.

use std::collections::HashMap;
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use leynet_core::mesh;
use leynet_core::rendezvous::{
    ECHO_LEN, JOIN_MAGIC, KIND_DATA, KIND_RENDEZVOUS, REGISTRATION_LEN, ROLE_JOINER, ROLE_RESERVE,
    Registration,
};
use leynet_core::{Error, Result};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, oneshot};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::{WebSocketStream, accept_hdr_async_with_config};
use tungstenite::Message;

use super::limits::{Admission, Count, Limits, Permit, Traffic};
use super::{MeetingUpgrade, config};
use crate::Fence;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum RoomKey {
    Data {
        app_domain: [u8; 8],
        room: [u8; 32],
    },
    Rendezvous {
        app_domain: [u8; 8],
        purpose: u8,
        selector: [u8; 2],
    },
}

type Rooms = Mutex<HashMap<RoomKey, Waiting>>;

trait Socket: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Socket for T {}

struct Leg {
    ws: WebSocketStream<Box<dyn Socket>>,
    _permit: Permit,
    fence: Fence,
    budget: u32,
    left: u32,
    since: Instant,
    last: Instant,
}

impl Leg {
    async fn send(&mut self, message: Message) -> Result<()> {
        if !self.fence.valid() {
            return Err(Error::State);
        }
        timeout(Duration::from_secs(4), self.ws.send(message))
            .await
            .map_err(|_| Error::CodeExpired)?
            .map_err(|_| Error::Unavailable)
    }

    async fn receive(&mut self) -> Result<Option<tungstenite::Bytes>> {
        let Some(Ok(m)) = self.ws.next().await else {
            return Err(Error::Unavailable);
        };
        if self.since.elapsed() >= Duration::from_secs(1) {
            self.left = self.budget;
            self.since = Instant::now();
        }
        self.left = self
            .left
            .checked_sub(m.len().max(256) as u32)
            .ok_or(Error::Capacity)?;
        match m {
            Message::Binary(bytes) => Ok(Some(bytes)),
            Message::Ping(_) | Message::Pong(_) => Ok(None),
            Message::Close(_) => Err(Error::Unavailable),
            _ => Err(Error::Packet),
        }
    }
}

struct Waiting {
    host: bool,
    deliver: oneshot::Sender<Leg>,
    token: Arc<()>,
}

struct Reservation<'a> {
    rooms: &'a Rooms,
    key: RoomKey,
    token: Arc<()>,
    arrival: oneshot::Receiver<Leg>,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if let Ok(mut rooms) = self.rooms.lock()
            && rooms
                .get(&self.key)
                .is_some_and(|s| Arc::ptr_eq(&s.token, &self.token))
        {
            rooms.remove(&self.key);
        }
    }
}

enum Slot<'a> {
    Wait(Reservation<'a>),
    Match(oneshot::Sender<Leg>),
    Full,
}

struct State {
    limits: Limits,
    rooms: Rooms,
    traffic: Arc<Traffic>,
    admission: Arc<Admission>,
    drain: AtomicBool,
}

#[derive(Clone)]
pub struct Switch(Arc<State>);

impl Switch {
    pub fn new(limits: Limits) -> Result<Self> {
        limits.check()?;
        let traffic = Arc::new(Traffic::default());
        Ok(Self(Arc::new(State {
            limits,
            rooms: Mutex::default(),
            admission: Arc::new(Admission::new(limits, traffic.clone())),
            traffic,
            drain: AtomicBool::new(false),
        })))
    }

    pub fn traffic(&self) -> Arc<Traffic> {
        self.0.traffic.clone()
    }

    pub fn drain(&self) {
        self.0.drain.store(true, Ordering::Release);
    }

    pub async fn serve(
        &self,
        listener: TcpListener,
        tls: Option<Arc<rustls::ServerConfig>>,
        fence: Fence,
    ) -> Result<()> {
        listener.set_nonblocking(true)?;
        let listener = tokio::net::TcpListener::from_std(listener)?;
        let tls = tls.map(TlsAcceptor::from);
        let pending = Arc::new(Semaphore::new(self.0.limits.handshakes));
        let mut tasks = JoinSet::new();
        let traffic = &self.0.traffic;
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        while fence.valid() {
            tokio::select! {
                _ = tick.tick() => (),
                done = tasks.join_next(), if !tasks.is_empty() => {
                    if matches!(done, Some(Err(_))) {
                        return Err(Error::State);
                    }
                }
                accepted = listener.accept() => {
                    let (socket, address) = match accepted {
                        Ok(v) => v,
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::ConnectionAborted
                                    | std::io::ErrorKind::ConnectionReset
                                    | std::io::ErrorKind::Interrupted
                                    | std::io::ErrorKind::WouldBlock
                                    | std::io::ErrorKind::InvalidInput
                            ) =>
                        {
                            continue;
                        }
                        Err(_) => {
                            // Transient resource pressure (e.g. EMFILE/ENFILE) must not
                            // tear down the entire meeting switch for existing pairs.
                            sleep(Duration::from_millis(100)).await;
                            continue;
                        }
                    };
                    let Ok(handshake) = pending.clone().try_acquire_owned() else {
                        traffic.refused_total.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    if self.0.drain.load(Ordering::Acquire) {
                        traffic.refused_total.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let Some(permit) = self.0.admission.admit(address.ip()) else {
                        traffic.refused_total.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    let (switch, tls, fence) = (self.clone(), tls.clone(), fence.clone());
                    tasks.spawn(async move {
                        let stats = &switch.0.traffic;
                        let opening = Count::new(&stats.pending);
                        let result = timeout(
                            Duration::from_secs(5),
                            switch.open(socket, permit, tls, fence),
                        )
                        .await;
                        drop(opening);
                        drop(handshake);
                        let result = match result {
                            Ok(Ok((leg, reg))) => switch.route(leg, &reg).await,
                            Ok(Err(e)) => Err(e),
                            Err(_) => Err(Error::CodeExpired),
                        };
                        match result {
                            Err(Error::Capacity) => &stats.limited_total,
                            Err(Error::CodeExpired) => &stats.timeout_total,
                            Err(Error::Denied | Error::Packet) => &stats.invalid_total,
                            _ => return,
                        }
                        .fetch_add(1, Ordering::Relaxed);
                    });
                }
            }
        }
        Err(Error::State)
    }

    async fn open(
        &self,
        stream: TcpStream,
        mut permit: Permit,
        tls: Option<TlsAcceptor>,
        fence: Fence,
    ) -> Result<(Leg, Registration)> {
        stream.set_nodelay(true)?;
        let io: Box<dyn Socket> = match tls {
            Some(acceptor) => Box::new(acceptor.accept(stream).await.map_err(|_| Error::Denied)?),
            None => Box::new(stream),
        };
        let mut ws = accept_hdr_async_with_config(io, MeetingUpgrade, Some(config()))
            .await
            .map_err(|_| Error::Denied)?;
        let Some(Ok(Message::Binary(record))) = ws.next().await else {
            return Err(Error::Packet);
        };
        if record.len() != REGISTRATION_LEN {
            return Err(Error::Packet);
        }
        let reg = Registration::decode(record.as_ref()).map_err(|_| Error::Denied)?;
        permit.register(reg.kind == KIND_RENDEZVOUS && reg.role != ROLE_JOINER)?;
        let budget = self.0.limits.bytes_per_second;
        Ok((
            Leg {
                ws,
                _permit: permit,
                fence,
                budget,
                left: budget,
                since: Instant::now(),
                last: Instant::now(),
            },
            reg,
        ))
    }

    fn slot(&self, reg: &Registration) -> Result<Slot<'_>> {
        let host = reg.role != ROLE_JOINER;
        let mut rooms = self.0.rooms.lock().map_err(|_| Error::State)?;
        // Keep sockets available for the second half of each pair.
        let limit = self.0.limits.connections * 3 / 4;

        let key = match reg.kind {
            KIND_DATA => {
                let key = RoomKey::Data {
                    app_domain: reg.app_domain,
                    room: reg.room,
                };
                // Only the pair knows this label. A second registration from the
                // same side means that the device lost the first one, which can
                // look alive for a long time after a change of network.
                match rooms.remove(&key) {
                    Some(other) if other.host != host => return Ok(Slot::Match(other.deliver)),
                    _ => key,
                }
            }
            KIND_RENDEZVOUS if reg.role == ROLE_RESERVE => {
                let policy = reg.selector_policy()?;
                let first = (reg.room[0] - b'0') * 10 + (reg.room[1] - b'0');
                let mut chosen = None;
                for offset in 0..100u8 {
                    let n = (first + offset) % 100;
                    let a = b'0' + n / 10;
                    let b = b'0' + n % 10;
                    if !policy.matches(a, b) {
                        continue;
                    }
                    let candidate = RoomKey::Rendezvous {
                        app_domain: reg.app_domain,
                        purpose: reg.purpose,
                        selector: [a, b],
                    };
                    if !rooms.contains_key(&candidate) {
                        chosen = Some(candidate);
                        break;
                    }
                }
                let Some(key) = chosen else {
                    return Ok(Slot::Full);
                };
                key
            }
            KIND_RENDEZVOUS => {
                let key = RoomKey::Rendezvous {
                    app_domain: reg.app_domain,
                    purpose: reg.purpose,
                    selector: [reg.room[0], reg.room[1]],
                };
                if let Some(other) = rooms.get(&key) {
                    if host == other.host {
                        return Err(Error::Denied);
                    }
                    return Ok(Slot::Match(rooms.remove(&key).ok_or(Error::State)?.deliver));
                } else if !host {
                    return Err(Error::Denied);
                }
                key
            }
            _ => return Err(Error::Denied),
        };

        if rooms.len() >= limit {
            return Err(Error::Capacity);
        }
        let (deliver, arrival) = oneshot::channel();
        let token = Arc::new(());
        rooms.insert(
            key,
            Waiting {
                host,
                deliver,
                token: token.clone(),
            },
        );
        Ok(Slot::Wait(Reservation {
            key,
            rooms: &self.0.rooms,
            token,
            arrival,
        }))
    }

    async fn route(&self, mut leg: Leg, reg: &Registration) -> Result<()> {
        let stats = &self.0.traffic;
        let mut slot = match self.slot(reg)? {
            Slot::Full => {
                leg.send(Message::binary([0, 0, 0].to_vec())).await?;
                return Err(Error::Capacity);
            }
            Slot::Match(tx) => {
                leg.send(Message::binary(vec![1])).await?;
                return tx.send(leg).map_err(|_| Error::Unavailable);
            }
            Slot::Wait(slot) => slot,
        };
        let ack = match slot.key {
            RoomKey::Rendezvous { selector, .. } if reg.role == ROLE_RESERVE => {
                vec![1, selector[0], selector[1]]
            }
            _ => vec![1],
        };
        leg.send(Message::binary(ack)).await?;
        let _waiting = Count::new(&stats.waiting);
        let ttl = sleep(Duration::from_secs(if reg.kind == KIND_DATA {
            42
        } else {
            182
        }));
        tokio::pin!(ttl);
        let other = loop {
            tokio::select! {
                result = &mut slot.arrival => break result.map_err(|_| Error::Unavailable)?,
                _ = &mut ttl => return Err(Error::CodeExpired),
                msg = leg.receive() => if msg?.is_some() { return Err(Error::Packet); },
            }
        };
        drop(slot);
        drop(_waiting);
        let (mut host, mut guest) = if reg.role != ROLE_JOINER {
            (leg, other)
        } else {
            (other, leg)
        };
        host.send(Message::binary(vec![2])).await?;
        guest.send(Message::binary(vec![2])).await?;
        let _pair = Count::new(&stats.pairs);
        stats.pairs_total.fetch_add(1, Ordering::Relaxed);
        if reg.kind == KIND_DATA {
            forward(host, guest, stats).await
        } else {
            timeout(Duration::from_secs(26), exchange(host, guest, reg.purpose))
                .await
                .map_err(|_| Error::CodeExpired)?
        }
    }
}

async fn exchange(mut host: Leg, mut guest: Leg, purpose: u8) -> Result<()> {
    for (step, len) in [4, 66, 98, 32].into_iter().enumerate() {
        let (from, to) = if step.is_multiple_of(2) {
            (&mut guest, &mut host)
        } else {
            (&mut host, &mut guest)
        };
        let msg = loop {
            if let Some(m) = from.receive().await? {
                break m;
            }
        };
        let data: &[u8] = msg.as_ref();
        if data.len() != len
            || (step == 0 && data != JOIN_MAGIC)
            || (step == 1 && data[0] != purpose)
        {
            return Err(Error::Packet);
        }
        to.send(Message::Binary(msg)).await?;
    }
    Ok(())
}

async fn forward(mut a: Leg, mut b: Leg, stats: &Traffic) -> Result<()> {
    let mut pulse = tokio::time::interval(Duration::from_secs(5));
    pulse.tick().await;
    let mut seen = [Instant::now(); 2];
    a.last = seen[0];
    b.last = seen[1];
    loop {
        let (msg, source, target) = tokio::select! {
            result = a.receive() => { seen[0] = Instant::now(); (result?, &mut a, &mut b) }
            result = b.receive() => { seen[1] = Instant::now(); (result?, &mut b, &mut a) }
            _ = pulse.tick() => {
                if seen.iter().any(|s| s.elapsed() >= Duration::from_secs(15))
                    || a.last.elapsed().max(b.last.elapsed()) > Duration::from_secs(60)
                {
                    return Err(Error::CodeExpired);
                }
                a.send(Message::Ping(Default::default())).await?;
                b.send(Message::Ping(Default::default())).await?;
                continue;
            }
        };
        let Some(msg) = msg else { continue };
        if msg.len() == ECHO_LEN {
            // Browsers cannot send pings. Like one, this does not count as use.
            source.send(Message::Binary(msg)).await?;
            continue;
        }
        if !mesh::framed(msg.as_ref()) {
            return Err(Error::Packet);
        }
        source.last = Instant::now();
        let size = msg.len();
        target.send(Message::Binary(msg)).await?;
        stats.frames_total.fetch_add(1, Ordering::Relaxed);
        stats.bytes_total.fetch_add(size as u64, Ordering::Relaxed);
    }
}
