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
use std::time::Duration;

use futures_util::{FutureExt, SinkExt, StreamExt};
use leynet_core::mesh;
use leynet_core::rendezvous::{
    ECHO_LEN, JOIN_MAGIC, KIND_DATA, KIND_RENDEZVOUS, REGISTRATION_LEN, ROLE_JOINER, ROLE_RESERVE,
    Registration,
};
use leynet_core::{Error, Result};
use tokio::net::TcpStream;
use tokio::sync::{Notify, Semaphore, oneshot};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, sleep_until, timeout, timeout_at};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::{WebSocketStream, accept_hdr_async_with_config};
use tungstenite::Message;

use super::limits::{Admission, Count, Limits, Permit, Traffic};
use super::stream::Stream;
use super::{MeetingUpgrade, QUESTION, config};
use crate::Fence;

/// A leg that says nothing for so long after the question has lost its device.
/// Matches `ANSWER_TIMEOUT_MS` in `infra/cloudflare/src/switch.mjs`.
const ANSWER: Duration = Duration::from_secs(3);
/// What to read at most from a leg that has just broken.
const LAST: (usize, Duration) = (1024, Duration::from_secs(1));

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

#[derive(Default)]
struct Rooms {
    waiting: HashMap<RoomKey, Waiting>,
    /// The pairs of data rooms. A device that runs twice can be in several.
    pairs: HashMap<RoomKey, Vec<Arc<Pair>>>,
}

struct Leg {
    ws: WebSocketStream<Stream>,
    _permit: Permit,
    fence: Fence,
    budget: u32,
    left: u32,
    since: Instant,
    /// When it last sent anything, and when it last used the pair.
    seen: Instant,
    last: Instant,
    /// Until when it has to answer the question.
    asked: Option<Instant>,
}

impl Leg {
    async fn send(&mut self, message: Message) -> Result<()> {
        if !self.fence.valid() {
            return Err(Error::State);
        }
        let sent = timeout(Duration::from_secs(4), self.ws.send(message)).await;
        match sent {
            Ok(Ok(())) if !self.broken() => Ok(()),
            Ok(_) => Err(Error::Unavailable),
            Err(_) => {
                self.ws.get_mut().give_up();
                Err(Error::CodeExpired)
            }
        }
    }

    /// Nothing more can be sent. What has arrived can still be read.
    fn broken(&self) -> bool {
        self.ws.get_ref().broken()
    }

    /// Ask whether the device is still there. Asking again gives it no more time.
    async fn ask(&mut self) -> Result<()> {
        let end = *self.asked.get_or_insert(Instant::now() + ANSWER);
        let question = Message::Binary(tungstenite::Bytes::from_static(&QUESTION));
        match timeout_at(end, self.send(question)).await {
            Ok(sent) => sent,
            Err(_) => {
                self.ws.get_mut().give_up();
                Err(Error::CodeExpired)
            }
        }
    }

    async fn receive(&mut self) -> Result<Option<tungstenite::Bytes>> {
        let Some(Ok(m)) = self.ws.next().await else {
            return Err(Error::Unavailable);
        };
        self.seen = Instant::now();
        if self.since.elapsed() >= Duration::from_secs(1) {
            self.left = self.budget;
            self.since = Instant::now();
        }
        self.left = self
            .left
            .checked_sub(m.len().max(256) as u32)
            .ok_or(Error::Capacity)?;
        match m {
            Message::Binary(bytes) => {
                self.asked = None;
                Ok(Some(bytes))
            }
            Message::Ping(_) | Message::Pong(_) => Ok(None),
            Message::Close(_) => Err(Error::Unavailable),
            _ => Err(Error::Packet),
        }
    }
}

/// The second leg, with the entry of their pair for a data room.
type Arrival = (Leg, Option<Paired>);

struct Waiting {
    host: bool,
    deliver: oneshot::Sender<Arrival>,
    token: Arc<()>,
}

struct Reservation<'a> {
    rooms: &'a Mutex<Rooms>,
    key: RoomKey,
    token: Arc<()>,
    arrival: oneshot::Receiver<Arrival>,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if let Ok(mut rooms) = self.rooms.lock()
            && rooms
                .waiting
                .get(&self.key)
                .is_some_and(|s| Arc::ptr_eq(&s.token, &self.token))
        {
            rooms.waiting.remove(&self.key);
        }
    }
}

/// Has the task of a pair ask one of its devices.
#[derive(Default)]
struct Pair {
    host: Notify,
    guest: Notify,
}

/// The entry of a pair, for as long as it lasts.
struct Paired {
    switch: Switch,
    key: RoomKey,
    pair: Arc<Pair>,
}

impl Drop for Paired {
    fn drop(&mut self) {
        if let Ok(mut rooms) = self.switch.0.rooms.lock()
            && let Some(pairs) = rooms.pairs.get_mut(&self.key)
        {
            pairs.retain(|pair| !Arc::ptr_eq(pair, &self.pair));
            if pairs.is_empty() {
                rooms.pairs.remove(&self.key);
            }
        }
    }
}

enum Slot<'a> {
    Wait(Reservation<'a>),
    Match(oneshot::Sender<Arrival>, Option<Paired>),
    Full,
}

struct State {
    limits: Limits,
    rooms: Mutex<Rooms>,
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
        let io = match tls {
            Some(acceptor) => {
                Stream::new(acceptor.accept(stream).await.map_err(|_| Error::Denied)?)
            }
            None => Stream::new(stream),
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
                seen: Instant::now(),
                last: Instant::now(),
                asked: None,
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
                // This device may be half of a pair already. Then it either runs
                // twice or lost that connection, which can look alive for a long
                // time after a change of network. Its peer uses the other half
                // until the pair ends. So ask the older one.
                for pair in rooms.pairs.get(&key).into_iter().flatten() {
                    let side = if host { &pair.host } else { &pair.guest };
                    side.notify_one();
                }
                // Only the pair knows this label. A leg of the same side that
                // still waits is one that the device has lost.
                match rooms.waiting.remove(&key) {
                    Some(other) if other.host != host => {
                        let pair = Arc::<Pair>::default();
                        rooms.pairs.entry(key).or_default().push(pair.clone());
                        let switch = self.clone();
                        let pair = Paired { switch, key, pair };
                        return Ok(Slot::Match(other.deliver, Some(pair)));
                    }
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
                    if !rooms.waiting.contains_key(&candidate) {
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
                if let Some(other) = rooms.waiting.get(&key) {
                    if host == other.host {
                        return Err(Error::Denied);
                    }
                    let other = rooms.waiting.remove(&key).ok_or(Error::State)?;
                    return Ok(Slot::Match(other.deliver, None));
                } else if !host {
                    return Err(Error::Denied);
                }
                key
            }
            _ => return Err(Error::Denied),
        };

        if rooms.waiting.len() >= limit {
            return Err(Error::Capacity);
        }
        let (deliver, arrival) = oneshot::channel();
        let token = Arc::new(());
        rooms.waiting.insert(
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
            Slot::Match(tx, pair) => {
                leg.send(Message::binary(vec![1])).await?;
                return tx.send((leg, pair)).map_err(|_| Error::Unavailable);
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
        let (other, pair) = loop {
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
        match pair {
            Some(entry) => forward(host, guest, &entry.pair, stats).await,
            None => timeout(Duration::from_secs(26), exchange(host, guest, reg.purpose))
                .await
                .map_err(|_| Error::CodeExpired)?,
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
            tokio::select! {
                msg = from.receive() => if let Some(m) = msg? {
                    break m;
                },
                // A person may have to decide first. Nobody needs the answer once
                // the other side has left, and it has nothing to say now.
                msg = to.receive() => if msg?.is_some() {
                    return Err(Error::Packet);
                },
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

async fn forward(mut host: Leg, mut guest: Leg, pair: &Pair, stats: &Traffic) -> Result<()> {
    let result = relay(&mut host, &mut guest, pair, stats).await;
    match (host.broken(), guest.broken()) {
        (true, false) => rest(&mut host, &mut guest, stats).await,
        (false, true) => rest(&mut guest, &mut host, stats).await,
        _ => {}
    }
    result
}

/// Pass on what a leg had sent before writing to it failed. A device that leaves
/// says goodbye first, and nobody repeats that.
async fn rest(from: &mut Leg, to: &mut Leg, stats: &Traffic) {
    let read = async {
        for _ in 0..LAST.0 {
            match from.receive().await? {
                Some(msg) if msg.len() != ECHO_LEN => pass(msg, to, stats).await?,
                _ => {}
            }
        }
        Ok::<_, Error>(())
    };
    let _ = timeout(LAST.1, read).await;
}

async fn pass(msg: tungstenite::Bytes, to: &mut Leg, stats: &Traffic) -> Result<()> {
    if !mesh::framed(msg.as_ref()) {
        return Err(Error::Packet);
    }
    let size = msg.len();
    to.send(Message::Binary(msg)).await?;
    stats.frames_total.fetch_add(1, Ordering::Relaxed);
    stats.bytes_total.fetch_add(size as u64, Ordering::Relaxed);
    Ok(())
}

async fn relay(host: &mut Leg, guest: &mut Leg, pair: &Pair, stats: &Traffic) -> Result<()> {
    let mut pulse = tokio::time::interval(Duration::from_secs(5));
    pulse.tick().await;
    for leg in [&mut *host, &mut *guest] {
        leg.seen = Instant::now();
        leg.last = leg.seen;
    }
    loop {
        let end = [host.asked, guest.asked].into_iter().flatten().min();
        let late = async move {
            match end {
                Some(end) => sleep_until(end).await,
                None => std::future::pending().await,
            }
        };
        let (msg, source, target) = tokio::select! {
            result = host.receive() => (result?, &mut *host, &mut *guest),
            result = guest.receive() => (result?, &mut *guest, &mut *host),
            () = pair.host.notified() => {
                host.ask().await?;
                continue;
            }
            () = pair.guest.notified() => {
                guest.ask().await?;
                continue;
            }
            () = late => {
                let (asked, other) = if host.asked == end {
                    (&mut *host, &mut *guest)
                } else {
                    (&mut *guest, &mut *host)
                };
                // The answer may be here, and only a slow receiver held this up.
                match asked.receive().now_or_never() {
                    Some(result) => (result?, asked, other),
                    None => return Err(Error::CodeExpired),
                }
            }
            _ = pulse.tick() => {
                let unseen = host.seen.elapsed().max(guest.seen.elapsed());
                let unused = host.last.elapsed().max(guest.last.elapsed());
                if unseen >= Duration::from_secs(15) || unused > Duration::from_secs(60) {
                    return Err(Error::CodeExpired);
                }
                host.send(Message::Ping(Default::default())).await?;
                guest.send(Message::Ping(Default::default())).await?;
                continue;
            }
        };
        let Some(msg) = msg else { continue };
        if msg.len() == ECHO_LEN {
            // Browsers cannot send pings. Like one, this does not count as use. An
            // answer must not go back, or it would go back and forth forever.
            if msg[..] != QUESTION {
                source.send(Message::Binary(msg)).await?;
            }
            continue;
        }
        source.last = Instant::now();
        pass(msg, target, stats).await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use leynet_core::rendezvous::ROLE_OFFERER;
    use tokio::io::DuplexStream;
    use tungstenite::protocol::Role;

    type Client = WebSocketStream<DuplexStream>;

    /// Registers a new connection, as `serve` does it.
    async fn register(switch: &Switch, kind: u8, role: u8) -> Result<Client> {
        let (here, there) = tokio::io::duplex(1 << 16);
        let here = Stream::new(here);
        let mut leg = Leg {
            ws: WebSocketStream::from_raw_socket(here, Role::Server, Some(config())).await,
            _permit: switch
                .0
                .admission
                .admit([127, 0, 0, 1].into())
                .ok_or(Error::Capacity)?,
            fence: Fence::default(),
            budget: switch.0.limits.bytes_per_second,
            left: switch.0.limits.bytes_per_second,
            since: Instant::now(),
            seen: Instant::now(),
            last: Instant::now(),
            asked: None,
        };
        leg._permit.register(false)?;
        let reg = Registration {
            kind,
            role,
            purpose: 3,
            app_domain: [7; 8],
            room: [b'4'; 32],
        };
        let switch = switch.clone();
        tokio::spawn(async move { switch.route(leg, &reg).await });
        let mut client = WebSocketStream::from_raw_socket(there, Role::Client, None).await;
        assert_eq!(next(&mut client).await, Some(vec![1]));
        Ok(client)
    }

    /// The next message, or `None` once the switch has closed the connection.
    async fn next(client: &mut Client) -> Option<Vec<u8>> {
        loop {
            match client.next().await {
                Some(Ok(Message::Binary(bytes))) => return Some(bytes.to_vec()),
                Some(Ok(_)) => {}
                _ => return None,
            }
        }
    }

    async fn pair(switch: &Switch, kind: u8) -> Result<[Client; 2]> {
        let mut host = register(switch, kind, ROLE_OFFERER).await?;
        let mut guest = register(switch, kind, ROLE_JOINER).await?;
        assert_eq!(next(&mut host).await, Some(vec![2]));
        assert_eq!(next(&mut guest).await, Some(vec![2]));
        Ok([host, guest])
    }

    fn frame(n: u8) -> Vec<u8> {
        let mut out = vec![n; 100];
        out[..4].copy_from_slice(b"LNM1");
        out[4..12].fill(1);
        out[12..20].fill(2);
        out[36] = 2;
        out
    }

    async fn say(client: &mut Client, bytes: Vec<u8>) -> bool {
        client.send(Message::binary(bytes)).await.is_ok()
    }

    #[cfg(feature = "simulation")]
    async fn meets(a: &mut Client, b: &mut Client, n: u8) -> bool {
        meets_one_way(a, b, n).await && meets_one_way(b, a, n).await
    }

    #[cfg(feature = "simulation")]
    async fn meets_one_way(from: &mut Client, to: &mut Client, n: u8) -> bool {
        say(from, frame(n)).await && next(to).await == Some(frame(n))
    }

    #[tokio::test]
    async fn what_a_device_sent_before_it_left_arrives() -> Result<()> {
        // The switch cannot answer any of these questions any more. Browsers ask
        // the first one, and other devices the second one.
        let questions = [
            Message::binary(vec![9; ECHO_LEN]),
            Message::Ping("9".into()),
        ];
        for question in questions {
            for host_leaves in [true, false] {
                let switch = Switch::new(Limits::default())?;
                let [host, guest] = pair(&switch, KIND_DATA).await?;
                let (mut one, mut other) = if host_leaves {
                    (host, guest)
                } else {
                    (guest, host)
                };
                assert!(say(&mut one, frame(1)).await);
                assert!(one.send(question.clone()).await.is_ok());
                assert!(say(&mut one, frame(2)).await && say(&mut one, frame(3)).await);
                drop(one);
                for n in 1..=3 {
                    assert_eq!(next(&mut other).await, Some(frame(n)), "{question:?}");
                }
                assert_eq!(next(&mut other).await, None);
            }
        }
        Ok(())
    }

    #[cfg(feature = "simulation")]
    #[tokio::test(start_paused = true)]
    async fn a_device_that_lost_its_connection_takes_its_peer_along() -> Result<()> {
        let ms = Duration::from_millis;
        for role in [ROLE_OFFERER, ROLE_JOINER] {
            let switch = Switch::new(Limits::default())?;
            let [host, guest] = pair(&switch, KIND_DATA).await?;
            let (mut lost, mut peer) = if role == ROLE_OFFERER {
                (host, guest)
            } else {
                (guest, host)
            };
            assert!(meets(&mut lost, &mut peer, 1).await);

            // The old connection is open, and nobody uses it any more.
            let start = Instant::now();
            let mut first = register(&switch, KIND_DATA, role).await?;
            assert_eq!(next(&mut lost).await, Some(QUESTION.to_vec()));
            sleep(ms(2500)).await;
            assert!(meets_one_way(&mut peer, &mut lost, 2).await);
            // Asking again gives it no more time.
            let mut again = register(&switch, KIND_DATA, role).await?;
            assert_eq!(next(&mut first).await, None);
            assert_eq!(next(&mut lost).await, Some(QUESTION.to_vec()));
            assert_eq!(next(&mut lost).await, None);
            assert_eq!(next(&mut peer).await, None);
            let ended = start.elapsed();
            assert!(ended >= ANSWER && ended < ANSWER + ms(100), "{ended:?}");

            let other = ROLE_OFFERER + ROLE_JOINER - role;
            let mut peer = register(&switch, KIND_DATA, other).await?;
            assert_eq!(next(&mut again).await, Some(vec![2]));
            assert_eq!(next(&mut peer).await, Some(vec![2]));
            assert!(meets(&mut again, &mut peer, 3).await);
        }
        Ok(())
    }

    #[cfg(feature = "simulation")]
    #[tokio::test(start_paused = true)]
    async fn a_device_that_runs_twice_keeps_all_its_connections() -> Result<()> {
        let answers = [QUESTION.to_vec(), vec![9; ECHO_LEN], frame(9)];
        for answer in answers {
            let switch = Switch::new(Limits::default())?;
            let mut pairs: Vec<[Client; 2]> = vec![];
            // Each time, both devices run once more than before.
            for n in 0..4 {
                let mut roles = [ROLE_OFFERER, ROLE_JOINER];
                roles.rotate_left(n % 2);
                let mut new = vec![];
                for role in roles {
                    new.push(register(&switch, KIND_DATA, role).await?);
                    for pair in &mut pairs {
                        let [host, guest] = pair;
                        let (asked, other) = if role == ROLE_OFFERER {
                            (host, guest)
                        } else {
                            (guest, host)
                        };
                        assert_eq!(next(asked).await, Some(QUESTION.to_vec()));
                        assert!(say(asked, answer.clone()).await);
                        // Only the switch itself takes note of an answer.
                        if answer == frame(9) {
                            assert_eq!(next(other).await.as_ref(), Some(&answer));
                        } else if answer != QUESTION {
                            assert_eq!(next(asked).await.as_ref(), Some(&answer));
                        }
                    }
                }
                for client in &mut new {
                    assert_eq!(next(client).await, Some(vec![2]));
                }
                new.rotate_left(n % 2);
                pairs.push(new.try_into().map_err(|_| Error::State)?);
                sleep(2 * ANSWER).await;
                for [host, guest] in &mut pairs {
                    assert!(meets(host, guest, 10).await);
                }
            }
            let entries = || {
                switch
                    .0
                    .rooms
                    .lock()
                    .map_or(0, |r| r.pairs.values().flatten().count())
            };
            assert_eq!(entries(), 4);
            drop(pairs);
            while entries() > 0 {
                sleep(ANSWER).await;
            }
            assert!(switch.0.rooms.lock().is_ok_and(|r| r.pairs.is_empty()));
        }
        Ok(())
    }

    /// A slow device answers in time, and the switch is still busy with it then.
    #[cfg(feature = "simulation")]
    #[tokio::test(start_paused = true)]
    async fn an_answer_counts_from_when_it_was_sent() -> Result<()> {
        let mut large = frame(1);
        large.resize(1200, 1);
        for _ in 0..16 {
            let switch = Switch::new(Limits::default())?;
            let [mut host, mut guest] = pair(&switch, KIND_DATA).await?;
            let _again = register(&switch, KIND_DATA, ROLE_OFFERER).await?;
            // More than the way to the device can hold.
            for _ in 0..80 {
                assert!(say(&mut guest, large.clone()).await);
            }
            sleep(ANSWER / 2).await;
            assert!(say(&mut host, QUESTION.to_vec()).await);
            sleep(ANSWER / 2 + Duration::from_millis(500)).await;
            assert_eq!(next(&mut host).await, Some(QUESTION.to_vec()));
            for _ in 0..80 {
                assert_eq!(next(&mut host).await.as_ref(), Some(&large));
            }
            sleep(ANSWER).await;
            assert!(meets(&mut host, &mut guest, 2).await);
        }
        Ok(())
    }

    #[cfg(feature = "simulation")]
    #[tokio::test(start_paused = true)]
    async fn an_exchange_ends_once_the_side_that_waits_leaves_or_speaks() -> Result<()> {
        let steps = [JOIN_MAGIC.to_vec(), vec![3; 66], vec![4; 98], vec![5; 32]];
        for done in 0..steps.len() {
            for leaves in [true, false] {
                let switch = Switch::new(Limits::default())?;
                let [host, guest] = pair(&switch, KIND_RENDEZVOUS).await?;
                let (mut speaks, mut waits) = (guest, host);
                for step in &steps[..done] {
                    assert!(say(&mut speaks, step.clone()).await);
                    assert_eq!(next(&mut waits).await.as_ref(), Some(step));
                    (speaks, waits) = (waits, speaks);
                }
                // The next message could take a while, because a person decides.
                let start = Instant::now();
                if leaves {
                    drop(waits);
                } else {
                    assert!(say(&mut waits, steps[done].clone()).await);
                }
                assert_eq!(next(&mut speaks).await, None);
                assert!(start.elapsed() < Duration::from_secs(1), "{done} {leaves}");
            }
        }
        Ok(())
    }
}
