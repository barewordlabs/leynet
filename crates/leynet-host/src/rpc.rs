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
pub use operations::OperationReceipt;

const REQUEST: u8 = 1;
const CHUNK: u8 = 2;
const END: u8 = 3;
const FAIL: u8 = 4;
const CANCEL: u8 = 5;
const CREDIT: u8 = 6;
const WINDOW: usize = 16;
const REFILL: usize = WINDOW / 2;
const CALLS: usize = 32;

fn encode(op: u8, id: u64, bytes: &[u8]) -> Result<Vec<u8>> {
    if bytes.len() > MAX_MESSAGE - 9 {
        return Err(Error::Capacity);
    }
    Ok([&[op][..], &id.to_be_bytes(), bytes].concat())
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
    Ok((op, id, data.payload.split_off(9)))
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
    control: mpsc::Sender<(u8, u64)>,
    credit: bool,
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
            if self.client.credit && self.consumed == REFILL {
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
        } else if self.client.credit {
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
    credit: Option<Arc<Semaphore>>,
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
    credit: Option<Arc<Semaphore>>,
    cancelled: watch::Receiver<bool>,
    active: Active,
    failed: mpsc::Sender<u64>,
    completed: bool,
}
impl Request {
    pub async fn cancelled(&mut self) {
        let _ = self.cancelled.wait_for(|v| *v).await;
    }
    async fn send(&mut self, op: u8, bytes: &[u8]) -> Result<()> {
        let frame = encode(op, self.id, bytes)?;
        tokio::select! {biased;
            _=self.cancelled.wait_for(|v|*v)=>Err(Error::Cancelled),
            result=self.channel.send(frame)=>result
        }
    }
    pub async fn chunk(&mut self, bytes: impl AsRef<[u8]>) -> Result<()> {
        let credit = self.credit.clone();
        let permit = if let Some(credit) = &credit {
            Some(tokio::select! { biased;
                _=self.cancelled()=>return Err(Error::Cancelled),
                result=credit.acquire()=>result.map_err(|_|Error::Cancelled)?
            })
        } else {
            None
        };
        self.send(CHUNK, bytes.as_ref()).await?;
        if let Some(permit) = permit {
            permit.forget()
        }
        Ok(())
    }
    pub async fn finish(mut self) -> Result<()> {
        self.send(END, &[]).await?;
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
        let credit = channel.stats()?.channel_revision >= 4;
        let calls = Calls::default();
        let (control, mut commands) = mpsc::channel(CALLS * 3);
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
        let worker = tokio::spawn(async move {
            while let Ok((op, id, data)) = read(&ch).await {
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
                if let Some(tx) = tx {
                    if credit {
                        if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(response) {
                            break;
                        }
                    } else {
                        // Older senders do not understand CREDIT. Apply transport pressure.
                        let _ = tx.send(response).await;
                    }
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
            control,
            credit,
            _worker: Worker(worker),
            _writer: Worker(writer),
        }))
    }
    pub async fn listen_service(&self, name: &str) -> Result<ServiceListener> {
        let mut channel = self.rpc_channel(name, true, false).await?;
        let (tx, rx) = mpsc::channel(CALLS);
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
async fn serve(channel: Arc<MessageChannel>, tx: &mpsc::Sender<Request>, name: &str) {
    let credit = channel.stats().is_ok_and(|s| s.channel_revision >= 4);
    let (failed, mut failures) = mpsc::channel(CALLS);
    let session = Session(Active::default());
    let active = &session.0;
    loop {
        let (op, id, body) = tokio::select! {
            Some(id)=failures.recv()=>{let Ok(frame)=encode(FAIL,id,&[]) else{break};if channel.send(frame).await.is_err(){break} continue}
            msg=read(&channel)=>match msg{Ok(m)=>m,Err(_)=>break}
        };
        let Ok(mut map) = active.lock() else { break };
        if op == CANCEL {
            if let Some(call) = map.remove(&id) {
                let _ = call.signal.send(true);
            }
            continue;
        }
        if op == CREDIT && credit {
            if let Some(tokens) = map.get(&id).and_then(|c| c.credit.as_ref()) {
                if tokens.available_permits() > WINDOW - REFILL {
                    break;
                }
                tokens.add_permits(REFILL);
            }
            continue;
        }
        if op != REQUEST || map.contains_key(&id) {
            break;
        }
        if map.len() >= channel.peer().network.resource_budget().calls_per_service {
            if failed.try_send(id).is_err() {
                break;
            }
            continue;
        }
        let (signal, cancelled) = watch::channel(false);
        let credit = credit.then(|| Arc::new(Semaphore::new(WINDOW)));
        map.insert(
            id,
            Call {
                signal,
                credit: credit.clone(),
            },
        );
        drop(map);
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
        let _ = tx.try_send(request);
    }
}
