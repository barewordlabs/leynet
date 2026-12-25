//! Multiplexed service requests. One bounded reply queue per call. A slow
//! consumer only spends its own credit. END and FAIL have a reserved slot.
use crate::{ChannelKind, Error, MAX_MESSAGE, MessageChannel, Peer, Result, application::Settings};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{Semaphore, mpsc, watch},
    time::Instant,
};

mod operations;
pub use operations::{Begin, OperationReceipt, Transition};

const REQUEST: u8 = 1;
const CHUNK: u8 = 2;
const END: u8 = 3;
const FAIL: u8 = 4;
const CANCEL: u8 = 5;
const CREDIT: u8 = 6;
const WINDOW: usize = 16;
const REFILL: usize = WINDOW / 2;
const CALLS: usize = 32;
/// A device can lose a call without a goodbye, for example when it moves to
/// another path or starts again. While a call hears nothing, a sign of life
/// finds out: first after this time, then after twice as long each time.
const SILENCE: Duration = Duration::from_secs(2);
const LONGEST_SILENCE: Duration = Duration::from_secs(30);
/// No call has this ID, and a server ignores that it is cancelled.
const NO_CALL: u64 = u64::MAX;

fn encode(op: u8, id: u64, bytes: &[u8]) -> Result<Vec<u8>> {
    if bytes.len() > MAX_MESSAGE - 9 {
        return Err(Error::Capacity);
    }
    let mut out = Vec::with_capacity(9 + bytes.len());
    out.push(op);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(out)
}
async fn read(channel: &MessageChannel) -> Result<(u8, u64, Vec<u8>)> {
    let mut data = channel.receive_message().await?;
    if data.stream_id != 1 || data.payload.len() < 9 {
        return Err(Error::Packet);
    }
    let id = u64::from_be_bytes(data.payload[1..9].try_into().map_err(|_| Error::Packet)?);
    let op = data.payload[0];
    if id == 0 || op > CHUNK && data.payload.len() != 9 {
        return Err(Error::Packet);
    }
    let payload_len = data.payload.len() - 9;
    data.payload.copy_within(9.., 0);
    data.payload.truncate(payload_len);
    Ok((op, id, data.payload))
}
struct Worker(tokio::task::JoinHandle<()>);
impl Drop for Worker {
    fn drop(&mut self) {
        self.0.abort();
    }
}
type Calls = Arc<Mutex<BTreeMap<u64, mpsc::Sender<Result<Option<Vec<u8>>>>>>>;
struct Client {
    channel: Arc<MessageChannel>,
    next: AtomicU64,
    calls: Calls,
    called: Arc<tokio::sync::Notify>,
    control: mpsc::Sender<(u8, u64)>,
    _writer: Worker,
    _worker: Worker,
}
#[derive(Clone)]
pub struct ServiceClient {
    pub(crate) peer: Peer,
    pub(crate) name: String,
    session: Arc<tokio::sync::Mutex<Arc<Client>>>,
}
pub struct Responses {
    client: Arc<Client>,
    cancel: Option<mpsc::OwnedPermit<(u8, u64)>>,
    consumed: usize,
    id: u64,
    rx: mpsc::Receiver<Result<Option<Vec<u8>>>>,
    end: Instant,
    finished: bool,
}
impl ServiceClient {
    pub async fn call(&self, input: impl AsRef<[u8]>, timeout: Duration) -> Result<Responses> {
        let end = Instant::now()
            .checked_add(timeout)
            .ok_or(Error::Configuration)?;
        let client = tokio::time::timeout_at(end, async {
            let mut session = self.session.lock().await;
            if session.control.is_closed() || session.channel.terminated() {
                *session = self.peer.connect_service(&self.name).await?;
            }
            Ok::<_, Error>(session.clone())
        })
        .await
        .map_err(|_| Error::Expired)??;
        let id = client
            .next
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |i| i.checked_add(1))
            .map_err(|_| Error::Capacity)?;
        let bytes = encode(REQUEST, id, input.as_ref())?;
        let (tx, rx) = mpsc::channel(WINDOW + 1);
        // Reserve cancellation capacity before a request can become visible.
        let cancel = client
            .control
            .clone()
            .try_reserve_owned()
            .map_err(|_| Error::Capacity)?;
        {
            let mut calls = client.calls.lock().map_err(|_| Error::State)?;
            if calls.len() >= self.peer.network.resource_budget().calls_per_service {
                return Err(Error::Capacity);
            }
            calls.insert(id, tx);
        }
        client.called.notify_one();
        let responses = Responses {
            client,
            id,
            rx,
            end,
            finished: false,
            cancel: Some(cancel),
            consumed: 0,
        };
        responses
            .client
            .channel
            .send_with_deadline(bytes, end)
            .await?;
        Ok(responses)
    }
}
impl Responses {
    pub async fn next(&mut self) -> Result<Option<Vec<u8>>> {
        if self.finished {
            return Ok(None);
        }
        let result = match tokio::time::timeout_at(self.end, async {
            if self.consumed == REFILL {
                // Await *before* dequeuing so cancelling next never loses a reply.
                if !self.rx.is_closed() {
                    let _ = self.client.control.send((CREDIT, self.id)).await;
                }
                self.consumed = 0;
            }
            self.rx.recv().await
        })
        .await
        {
            Ok(Some(msg)) => msg,
            Ok(None) => Err(Error::DeliveryUncertain),
            Err(_) => Err(Error::DeliveryUncertain),
        };
        if matches!(result, Ok(None) | Err(Error::ServiceUnavailable)) {
            self.finished = true;
            self.cancel.take();
        } else if result.is_err() {
            self.cancel()
        } else {
            self.consumed += 1;
        }
        result
    }
    pub fn cancel(&mut self) {
        if !self.finished {
            self.finished = true;
            self.rx.close();
            if let Ok(mut calls) = self.client.calls.lock() {
                calls.remove(&self.id);
            }
            if let Some(permit) = self.cancel.take() {
                permit.send((CANCEL, self.id));
            }
        }
    }
}
impl Drop for Responses {
    fn drop(&mut self) {
        self.cancel()
    }
}
pub struct ServiceListener {
    rx: mpsc::Receiver<Request>,
    _worker: Worker,
}
impl ServiceListener {
    pub async fn accept(&mut self) -> Result<Request> {
        loop {
            let request = self.rx.recv().await.ok_or(Error::Unavailable)?;
            if !request.cancelled.has_changed().unwrap_or(true) {
                return Ok(request);
            }
        }
    }
}
struct Call {
    signal: watch::Sender<bool>,
    credit: Arc<Semaphore>,
}
type Active = Arc<Mutex<BTreeMap<u64, Call>>>;
struct Session(Active);
impl Drop for Session {
    fn drop(&mut self) {
        if let Ok(mut calls) = self.0.lock() {
            calls.clear();
        }
    }
}
pub struct Request {
    service: String,
    pub body: Vec<u8>,
    id: u64,
    channel: Arc<MessageChannel>,
    credit: Arc<Semaphore>,
    cancelled: watch::Receiver<bool>,
    active: Active,
    failed: mpsc::Sender<u64>,
    completed: bool,
}
impl Request {
    /// The device that is asking.
    pub fn peer(&self) -> &Peer {
        self.channel.peer()
    }
    pub async fn cancelled(&mut self) {
        let _ = self.cancelled.wait_for(|v| *v).await;
    }
    pub async fn chunk(&mut self, bytes: impl AsRef<[u8]>) -> Result<()> {
        let credit = self.credit.clone();
        let permit = tokio::select! { biased;
            _=self.cancelled()=>return Err(Error::Cancelled),
            result=credit.acquire()=>result.map_err(|_|Error::Cancelled)?
        };
        // Do not wait a round trip per chunk. The END receipt covers them all.
        let frame = encode(CHUNK, self.id, bytes.as_ref())?;
        tokio::select! {biased;
            _=self.cancelled.wait_for(|v|*v)=>return Err(Error::Cancelled),
            result=self.channel.queue(frame)=>drop(result?)
        }
        permit.forget();
        Ok(())
    }
    pub async fn finish(mut self) -> Result<()> {
        if self.cancelled.has_changed().unwrap_or(true) {
            return Err(Error::Cancelled);
        }
        let frame = encode(END, self.id, &[])?;
        // A caller that has everything may leave at once. Its receipt then
        // arrives together with the end of the channel, and the receipt counts.
        tokio::select! {biased;
            result=self.channel.send(frame)=>result?,
            _=self.cancelled.wait_for(|v|*v)=>return Err(Error::Cancelled)
        }
        self.completed = true;
        Ok(())
    }
    pub async fn respond(mut self, bytes: impl AsRef<[u8]>) -> Result<()> {
        self.chunk(bytes).await?;
        self.finish().await
    }
}
impl Drop for Request {
    fn drop(&mut self) {
        if let Ok(mut active) = self.active.lock()
            && active.remove(&self.id).is_some()
            && !self.completed
        {
            let _ = self.failed.try_send(self.id);
        }
    }
}

impl Peer {
    /// Call a service that this peer serves under the same name.
    pub async fn service_client(&self, name: &str) -> Result<ServiceClient> {
        Ok(ServiceClient {
            peer: self.clone(),
            name: name.into(),
            session: Arc::new(tokio::sync::Mutex::new(self.connect_service(name).await?)),
        })
    }
    async fn rpc_channel(
        &self,
        name: &str,
        passive: bool,
        probe: bool,
    ) -> Result<Arc<MessageChannel>> {
        Ok(Arc::new(
            MessageChannel::configured(
                self.clone(),
                ChannelKind::Rpc,
                name,
                None,
                Settings {
                    passive,
                    probe,
                    priority: crate::Priority::Interactive,
                    ..Settings::default()
                },
            )
            .await?,
        ))
    }
    async fn connect_service(&self, name: &str) -> Result<Arc<Client>> {
        let channel = self.rpc_channel(name, false, false).await?;
        let calls = Calls::default();
        let budget_calls = self.network.resource_budget().calls_per_service.max(1);
        let (control, mut commands) = mpsc::channel(budget_calls.saturating_mul(3).max(CALLS * 3));
        let routes = calls.clone();
        let ch = channel.clone();
        let writer = tokio::spawn(async move {
            while let Some((op, id)) = commands.recv().await {
                let Ok(frame) = encode(op, id, &[]) else {
                    break;
                };
                if ch.send(frame).await.is_err() {
                    break;
                }
            }
        });
        let ch = channel.clone();
        let stop = writer.abort_handle();
        let called = Arc::new(tokio::sync::Notify::new());
        let (new_call, probe) = (called.clone(), control.clone());
        let worker = tokio::spawn(async move {
            let mut silence = SILENCE;
            loop {
                let waiting = routes.lock().is_ok_and(|calls| !calls.is_empty());
                let message = tokio::select! {
                    message = read(&ch) => message,
                    () = new_call.notified(), if !waiting => {
                        silence = SILENCE;
                        continue;
                    }
                    () = tokio::time::sleep(silence), if waiting => {
                        // A lost channel ends here, and every call with it.
                        let _ = probe.try_send((CANCEL, NO_CALL));
                        silence = (silence * 2).min(LONGEST_SILENCE);
                        continue;
                    }
                };
                let Ok((op, id, data)) = message else { break };
                silence = SILENCE;
                let response = match op {
                    CHUNK => Ok(Some(data)),
                    END => Ok(None),
                    FAIL => Err(Error::ServiceUnavailable),
                    _ => break,
                };
                let tx = {
                    let Ok(mut map) = routes.lock() else { break };
                    if op == CHUNK {
                        map.get(&id).cloned()
                    } else {
                        map.remove(&id)
                    }
                };
                if let Some(tx) = tx
                    && let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(response)
                {
                    break;
                }
            }
            stop.abort();
            if let Ok(mut map) = routes.lock() {
                map.clear()
            }
        });
        Ok(Arc::new(Client {
            channel,
            next: AtomicU64::new(1),
            calls,
            called,
            control,
            _worker: Worker(worker),
            _writer: Worker(writer),
        }))
    }
    /// Serve calls from this peer. One side of a pair serves a given name and
    /// the other calls it. When both sides offer the same service, give each
    /// direction its own name, for example by including the server's ID.
    pub async fn listen_service(&self, name: &str) -> Result<ServiceListener> {
        let mut channel = self.rpc_channel(name, true, false).await?;
        let cap = self.network.resource_budget().calls_per_service.max(1);
        let (tx, rx) = mpsc::channel(cap);
        let peer = self.clone();
        let name = name.to_owned();
        let worker = tokio::spawn(async move {
            loop {
                serve(channel, &tx, &name).await;
                if tx.is_closed() {
                    break;
                }
                // A replacement path may itself be retired while opening.
                // Keep the listener alive, but never retry a submitted request.
                let mut delay = Duration::from_millis(25);
                channel = loop {
                    let changed = peer.network.runtime.changes.subscribe();
                    if peer
                        .network
                        .wait_admission(peer.id, ChannelKind::Rpc)
                        .await
                        .is_err()
                    {
                        return;
                    }
                    match peer.rpc_channel(&name, true, true).await {
                        Ok(next) => break next,
                        Err(Error::Denied) if changed.has_changed().unwrap_or(false) => continue,
                        Err(
                            Error::State
                            | Error::Unavailable
                            | Error::ServiceUnavailable
                            | Error::Capacity,
                        ) if peer.status().is_ok() => {
                            tokio::time::sleep(delay).await;
                            delay = (delay * 2).min(Duration::from_secs(1));
                        }
                        Err(_) => return,
                    }
                };
            }
        });
        Ok(ServiceListener {
            rx,
            _worker: Worker(worker),
        })
    }
}
/// Answers calls to one service from any number of devices. A device uses a
/// channel only while it has a client open. See [`crate::LeyNet::serve`].
pub struct Services {
    door: crate::application::Door,
    tx: mpsc::Sender<Request>,
    rx: mpsc::Receiver<Request>,
    sessions: tokio::task::JoinSet<()>,
}
impl crate::LeyNet {
    /// Serve calls from the devices that you allow. They call it with
    /// [`Peer::service_client`]. Use one of these per name.
    pub fn serve(&self, name: &str) -> Services {
        let cap = self
            .resource_budget()
            .calls_per_service
            .saturating_mul(4)
            .max(CALLS);
        let (tx, rx) = mpsc::channel(cap);
        Services {
            door: crate::application::Door::new(self, name, ChannelKind::Rpc),
            tx,
            rx,
            sessions: Default::default(),
        }
    }
}
impl Services {
    /// Add devices by ID.
    pub fn allow(mut self, ids: impl IntoIterator<Item = crate::identity::Id>) -> Self {
        self.door.allow(ids);
        self
    }
    /// Allow every device in this network that may use services, including
    /// those that join later.
    pub fn allow_members(mut self) -> Self {
        self.door.allow_members();
        self
    }
    /// Check the name and that every allowed device is in the roster.
    pub fn validate(&self) -> Result<()> {
        self.door.validate()
    }
    /// The next call from any device. Waits through full budgets and pauses.
    /// Calls that are already running continue while nobody waits here.
    pub async fn accept(&mut self) -> Result<Request> {
        loop {
            tokio::select! {
                Some(request) = self.rx.recv() => {
                    if !request.cancelled.has_changed().unwrap_or(true) {
                        return Ok(request);
                    }
                }
                channel = self.door.next(true) => {
                    let (channel, tx) = (Arc::new(channel?), self.tx.clone());
                    let name = self.door.name.clone();
                    self.sessions.spawn(async move { serve(channel, &tx, &name).await });
                }
                Some(_) = self.sessions.join_next(), if !self.sessions.is_empty() => {}
            }
        }
    }
}
async fn serve(channel: Arc<MessageChannel>, tx: &mpsc::Sender<Request>, name: &str) {
    let max_calls = channel
        .peer()
        .network
        .resource_budget()
        .calls_per_service
        .max(1);
    let fail_cap = max_calls.saturating_mul(4).max(128);
    let (failed, mut failures) = mpsc::channel::<u64>(fail_cap);
    let fail_channel = channel.clone();
    let fail_writer = tokio::spawn(async move {
        while let Some(id) = failures.recv().await {
            let Ok(frame) = encode(FAIL, id, &[]) else {
                break;
            };
            if fail_channel.send(frame).await.is_err() {
                break;
            }
        }
    });
    struct AbortOnDrop(tokio::task::AbortHandle);
    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let _writer_guard = AbortOnDrop(fail_writer.abort_handle());
    let session = Session(Active::default());
    let active = &session.0;
    loop {
        let Ok((op, id, body)) = read(&channel).await else {
            break;
        };
        let action = {
            let Ok(mut map) = active.lock() else { break };
            if op == CANCEL {
                if let Some(call) = map.remove(&id) {
                    let _ = call.signal.send(true);
                }
                None
            } else if op == CREDIT {
                if let Some(tokens) = map.get(&id).map(|c| &c.credit) {
                    if tokens.available_permits() > WINDOW - REFILL {
                        break;
                    }
                    tokens.add_permits(REFILL);
                }
                None
            } else if op != REQUEST || map.contains_key(&id) {
                break;
            } else if map.len() >= max_calls {
                Some(Err(()))
            } else {
                let (signal, cancelled) = watch::channel(false);
                let credit = Arc::new(Semaphore::new(WINDOW));
                map.insert(
                    id,
                    Call {
                        signal,
                        credit: credit.clone(),
                    },
                );
                Some(Ok((cancelled, credit)))
            }
        };
        let Some(action) = action else {
            continue;
        };
        let Ok((cancelled, credit)) = action else {
            // Queue the FAIL asynchronously so a slow-reading flooder cannot
            // stall CANCEL/CREDIT handling; fail closed if the fail queue fills.
            if failed.try_send(id).is_err() {
                break;
            }
            continue;
        };
        let request = Request {
            service: name.into(),
            body,
            id,
            channel: channel.clone(),
            cancelled,
            credit,
            active: active.clone(),
            failed: failed.clone(),
            completed: false,
        };
        if let Err(err) = tx.try_send(request) {
            let mut req = match err {
                mpsc::error::TrySendError::Full(r) | mpsc::error::TrySendError::Closed(r) => r,
            };
            req.completed = true;
            if let Ok(mut map) = active.lock() {
                map.remove(&id);
            }
            if failed.try_send(id).is_err() {
                break;
            }
        }
    }
}
