//! `leynet up`: stay connected, answer other devices and local commands.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use leynet_host::{Error, Peer, ServiceClient, identity::Id};
use serde::{Deserialize, Serialize};
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, Lines, Take,
};
use tokio::net::{TcpListener, TcpStream};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};

use crate::home::Home;
use crate::jobs::{Console, Event, Job, answer, file_channel, perform, show};
use crate::node::{NAMES, Node, Tunnel, control};
use crate::sync::Promise;
use crate::transfers::Offer;
use crate::{Failure, Result, transfers, tunnel};
use zeroize::Zeroizing;

/// The largest request, apart from one with the contents of small files.
const REQUEST: usize = 4096;
/// How long a device may take to answer. It saves small files first, and a slow disk
/// can need some time for that.
const ANSWER: Duration = Duration::from_secs(15);
const SAVING: Duration = Duration::from_secs(120);
/// Allow for local control I/O in addition to the requested discovery wait.
const LOCAL_STATUS_LIMIT: Duration = Duration::from_secs(5);
/// Requests with small files that are saved at the same time.
const UNPACKING: usize = 4;

#[derive(Clone)]
pub struct Share {
    name: String,
    target: String,
}
impl Share {
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn target(&self) -> &str {
        &self.target
    }
}
impl FromStr for Share {
    type Err = String;
    fn from_str(text: &str) -> std::result::Result<Self, String> {
        let (name, target) = text.split_once('=').ok_or("use NAME=HOST:PORT")?;
        if !service_name(name) {
            return Err("use lowercase letters, digits and - in the name".into());
        }
        let (host, port) = target.rsplit_once(':').ok_or("use NAME=HOST:PORT")?;
        if host.is_empty() || port.parse::<u16>().unwrap_or(0) == 0 {
            return Err("use NAME=HOST:PORT".into());
        }
        Ok(Self {
            name: name.into(),
            target: target.into(),
        })
    }
}

#[derive(Clone)]
pub struct Forward {
    listen: SocketAddr,
    peer: String,
    name: String,
}
impl Forward {
    pub fn listen(&self) -> SocketAddr {
        self.listen
    }
    pub fn peer(&self) -> &str {
        &self.peer
    }
    pub fn name(&self) -> &str {
        &self.name
    }
}
impl FromStr for Forward {
    type Err = String;
    fn from_str(text: &str) -> std::result::Result<Self, String> {
        const FORM: &str = "use [ADDRESS:]PORT=DEVICE/NAME";
        let (listen, target) = text.split_once('=').ok_or(FORM)?;
        let listen = listen
            .parse::<u16>()
            .map(|port| SocketAddr::from(([127, 0, 0, 1], port)))
            .or_else(|_| listen.parse())
            .map_err(|_| FORM)?;
        let (peer, name) = target.rsplit_once('/').ok_or(FORM)?;
        if peer.is_empty() || !service_name(name) {
            return Err(FORM.into());
        }
        Ok(Self {
            listen,
            peer: peer.into(),
            name: name.into(),
        })
    }
}
fn service_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub struct Up {
    pub inbox: Option<PathBuf>,
    pub max_file: u64,
    pub max_pending: u64,
    pub shares: Vec<Share>,
    pub forwards: Vec<Forward>,
    pub syncs: Vec<crate::sync::SyncSpec>,
    pub share_proxy: bool,
    pub proxy_egress: crate::socks::ProxyEgress,
    pub socks: Vec<crate::socks::SocksForward>,
    pub http: Option<crate::discovery::HttpBind>,
    pub allow: Vec<String>,
}

/// What one device asks another for.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "call", deny_unknown_fields)]
pub enum Call {
    Offer(Offer),
    /// Small files with their contents, which follow in the next line. The answer
    /// says how many of them are saved, from the first one on.
    Pack {
        files: Vec<Offer>,
        #[serde(skip)]
        data: Vec<u8>,
    },
    /// The sender cancelled an offer. Free what it reserved.
    Withdraw {
        token: String,
    },
    Open {
        name: String,
    },
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Reply {
    /// The number of a stream, or of files.
    Ready {
        stream: u32,
    },
    Refused {
        reason: String,
    },
}
impl Call {
    pub fn encoded(&self) -> Result<Vec<u8>> {
        let mut text = serde_json::to_vec(self)?;
        if let Self::Pack { data, .. } = self {
            text.push(b'\n');
            text.extend_from_slice(data);
        }
        Ok(text)
    }
    pub fn read(body: &[u8]) -> Result<Self> {
        let end = body.iter().position(|b| *b == b'\n');
        let (text, rest) = body.split_at(end.unwrap_or(body.len()));
        if end.is_none() && text.len() > REQUEST {
            return Err(Error::Packet.into());
        }
        match (serde_json::from_slice(text)?, rest.strip_prefix(b"\n")) {
            (Self::Pack { files, .. }, Some(rest)) => Ok(Self::Pack {
                files,
                data: rest.to_vec(),
            }),
            (Self::Pack { .. }, None) | (_, Some(_)) => Err(Error::Packet.into()),
            (call, None) => Ok(call),
        }
    }
    pub async fn ask(&self, client: &ServiceClient) -> Result<u32> {
        let limit = match self {
            Self::Pack { .. } => SAVING,
            _ => ANSWER,
        };
        let mut responses = client.call(self.encoded()?, limit).await?;
        let data = responses.next().await?.ok_or(Error::Packet)?;
        while responses.next().await?.is_some() {}
        match serde_json::from_slice(&data)? {
            Reply::Ready { stream } => Ok(stream),
            Reply::Refused { reason } => Err(Failure::Message(
                reason
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(200)
                    .collect(),
            )),
        }
    }
}

/// The files at the start of a message that can be taken. The sender asks about the
/// next one again, and hears what is wrong with it.
fn good_files(
    mut files: Vec<Offer>,
    mut data: Vec<u8>,
    max_file: u64,
) -> Result<(Vec<Offer>, Vec<u8>)> {
    let sum = |files: &[Offer]| {
        let mut sizes = files.iter().map(|file| file.size);
        let sum = sizes.try_fold(0u64, |sum, size| sum.checked_add(size));
        sum.and_then(|sum| usize::try_from(sum).ok())
    };
    if sum(&files) != Some(data.len()) {
        return Err(Error::Packet.into());
    }
    let good = files.iter().take_while(|file| file.check(max_file).is_ok());
    let good = good.count();
    if good == 0 {
        files.first().ok_or(Error::Packet)?.check(max_file)?;
    }
    files.truncate(good);
    data.truncate(sum(&files).unwrap_or(0));
    Ok((files, data))
}

struct Server {
    node: Arc<Node>,
    up: Up,
    allowed: BTreeSet<Id>,
    unpacking: tokio::sync::Semaphore,
    saving: Saving,
}

/// Small files that are being saved, by their devices and tokens. If a device sends
/// some again because an answer got lost, the first request can still be at work.
#[derive(Default)]
struct Saving {
    files: std::sync::Mutex<BTreeSet<(Id, String)>>,
    done: tokio::sync::Notify,
}

/// Keeps other requests away from some files until it is dropped.
struct Claimed<'a>(&'a Saving, BTreeSet<(Id, String)>);

impl Saving {
    async fn claim(&self, id: Id, files: &[Offer]) -> Result<Claimed<'_>> {
        let wanted: BTreeSet<_> = files.iter().map(|file| (id, file.token.clone())).collect();
        if wanted.len() != files.len() {
            return Err(Error::Packet.into());
        }
        loop {
            let done = self.done.notified();
            tokio::pin!(done);
            done.as_mut().enable();
            {
                let mut all = self.files.lock().map_err(|_| Error::State)?;
                if all.is_disjoint(&wanted) {
                    all.extend(wanted.iter().cloned());
                    return Ok(Claimed(self, wanted));
                }
            }
            done.await;
        }
    }
}
impl Drop for Claimed<'_> {
    fn drop(&mut self) {
        if let Ok(mut all) = self.0.files.lock() {
            all.retain(|file| !self.1.contains(file));
        }
        self.0.done.notify_waiters();
    }
}

impl Server {
    fn admits(&self, id: Id) -> bool {
        self.allowed.is_empty() || self.allowed.contains(&id)
    }
    /// What people call the device that this request is from.
    fn name(&self, peer: &Peer) -> String {
        let id = peer.id().text();
        self.node.name(&id).unwrap_or(id)
    }
    /// The folder for what a device wants to send, if it may.
    fn inbox_for(&self, peer: &Peer) -> Result<PathBuf> {
        let inbox = self.up.inbox.as_deref();
        let inbox = inbox.ok_or("That device is not receiving files.")?;
        self.node.grants.check(peer.id(), "files")?;
        if inbox.canonicalize()? != inbox {
            return Err("That device's inbox moved. Restart leynet up there.".into());
        }
        let homes = crate::sync::Homes::new(crate::home::own_folders());
        if homes.hold(inbox) || crate::sync::is_home(inbox) {
            return Err(Failure::Message(format!(
                "That device's inbox cannot receive files ({}).",
                crate::sync::OWN
            )));
        }
        Ok(inbox.to_owned())
    }
    /// Receives one file that was offered.
    async fn receive(
        self: Arc<Self>,
        peer: Peer,
        inbox: PathBuf,
        path: PathBuf,
        size: u64,
        token: String,
        mut room: Option<Promise>,
    ) {
        let (from, id) = (self.name(&peer), peer.id());
        let (owner, offer) = (self.clone(), token.clone());
        let folder = inbox.clone();
        let control = leynet_host::TransferControl::default().on_offer(move |digest| {
            let bound = owner.node.transfers.bind_offer(&folder, id, &offer, digest);
            bound.map_err(|e| match e {
                Failure::Network(e) => e,
                Failure::Io(e) => e.into(),
                Failure::Message(_) => Error::State,
            })
        });
        let mut progress = control.progress();
        // What has arrived takes no more room.
        let spend = async {
            let mut seen = None;
            while progress.changed().await.is_ok() {
                let now = progress.borrow_and_update().bytes;
                let new = now.saturating_sub(seen.unwrap_or(now));
                if let Some(room) = &mut room {
                    room.spend(usize::try_from(new).unwrap_or(usize::MAX));
                }
                seen = Some(now);
            }
            std::future::pending::<()>().await;
        };
        let channel = file_channel(&token);
        let result = tokio::select! {
            result = peer.receive_file_with(&channel, &path, size, &control) => result,
            () = self.node.grants.ended(id, "files") => Err(Error::Denied),
            () = spend => return,
        };
        let transfers = &self.node.transfers;
        let noted = match result {
            Ok(_) => {
                eprintln!("Received {} from {from}.", path.display());
                transfers.received(id, &token)
            }
            Err(e) => {
                eprintln!("Receiving {} from {from} stopped: {e}", path.display());
                let full = matches!(&e, Error::Io(e) if transfers::is_full(e));
                transfers.stopped(&inbox, id, &token, full)
            }
        };
        if let Err(e) = noted {
            eprintln!("Could not record it: {e}");
        }
    }
    async fn answer(self: &Arc<Self>, peer: &Peer, body: &[u8]) -> Result<u32> {
        if !self.admits(peer.id()) {
            return Err("That device does not accept requests from this one.".into());
        }
        let call = Call::read(body)?;
        self.node.grants.wait_known(&self.node.net, peer.id()).await;
        match call {
            Call::Offer(offer) => {
                // A small one comes with its content.
                if offer.size <= transfers::SMALL {
                    return Err(Error::Packet.into());
                }
                let inbox = self.inbox_for(peer)?;
                offer.check(self.up.max_file)?;
                let (token, size) = (offer.token.clone(), offer.size);
                let mut arrivals = self.node.arrivals.lock().map_err(|_| Error::State)?;
                let transfers = &self.node.transfers;
                let (path, room) =
                    transfers.target(&inbox, peer.id(), &offer, self.up.max_pending)?;
                let (server, peer) = (self.clone(), peer.clone());
                let task = server.receive(peer, inbox, path.clone(), size, token, room);
                let task = tokio::spawn(task);
                arrivals.retain(|_, task| !task.is_finished());
                if let Some(old) = arrivals.insert(path, task.abort_handle()) {
                    old.abort();
                }
                Ok(0)
            }
            Call::Pack { files, data } => {
                let inbox = self.inbox_for(peer)?;
                let (files, data) = good_files(files, data, self.up.max_file)?;
                let id = peer.id();
                let _claimed = self.saving.claim(id, &files).await?;
                let _turn = self.unpacking.acquire().await.map_err(|_| Error::State)?;
                let server = self.clone();
                let saving = tokio::task::spawn_blocking(move || {
                    let most = server.up.max_pending;
                    let transfers = &server.node.transfers;
                    transfers.unpack(&inbox, id, &files, &data, most)
                });
                let saved = saving.await.map_err(|_| Error::State)??;
                let from = self.name(peer);
                for (path, _) in saved.iter().filter(|(_, new)| *new) {
                    eprintln!("Received {} from {from}.", path.display());
                }
                Ok(u32::try_from(saved.len()).map_err(|_| Error::State)?)
            }
            Call::Withdraw { token } => {
                let name = |r: &transfers::Receiving| {
                    let name = r.path.file_name().unwrap_or_default();
                    name.to_string_lossy().into_owned()
                };
                for _ in 0..30 {
                    let Some(entry) = self.node.transfers.offer(peer.id(), &token)? else {
                        return Ok(0);
                    };
                    {
                        // Its sender gave up, so nothing more will come.
                        let arrivals = self.node.arrivals.lock().map_err(|_| Error::State)?;
                        if let Some(task) = arrivals.get(&entry.path) {
                            task.abort();
                        }
                    }
                    if self.node.transfers.discard(&entry.id()).is_ok() {
                        eprintln!("{} cancelled {}.", self.name(peer), name(&entry));
                        return Ok(0);
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err("The part of that file could not be removed.".into())
            }
            Call::Open { name } => {
                self.node.grants.check(peer.id(), &name)?;
                let share = self
                    .up
                    .shares
                    .iter()
                    .find(|s| s.name == name)
                    .ok_or("That device does not share this service.")?;
                let tunnel = self.node.tunnels.accept(peer.id()).await?;
                let socket = tokio::time::timeout(
                    Duration::from_secs(10),
                    TcpStream::connect(share.target.as_str()),
                )
                .await
                .ok()
                .and_then(|r| r.ok())
                .ok_or("The shared service is not running.")?;
                let _ = socket.set_nodelay(true);
                let mut id = [0; 4];
                getrandom::fill(&mut id).map_err(|_| Error::Entropy)?;
                let stream = u32::from_be_bytes(id) | 1;
                let (server, peer) = (self.clone(), peer.clone());
                tokio::spawn(async move {
                    let _tunnel = tunnel;
                    let over = server.node.grants.ended(peer.id(), &name);
                    let _ = tunnel::run_tcp(peer.clone(), tunnel::SHARE, stream, socket, &[], over)
                        .await;
                });
                Ok(stream)
            }
        }
    }
    /// Answer requests from every device that is allowed, now or later.
    async fn attend(self: Arc<Self>) -> Result<()> {
        // A device that joins a network learns its own ID from the first list.
        let own = loop {
            let snapshot = self.node.snapshot()?;
            if snapshot.owner.is_some() {
                break snapshot.id;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        let services = self.node.net.serve(&control(&own));
        let mut services = if self.allowed.is_empty() {
            services.allow_members()
        } else {
            services.allow(self.allowed.iter().copied())
        };
        loop {
            let request = match services.accept().await {
                Ok(request) => request,
                // Every allowed device can be away or removed for a while.
                Err(_) => {
                    self.node.net.snapshot()?;
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
            };
            let server = self.clone();
            tokio::spawn(async move {
                let reply = match server.answer(request.peer(), &request.body).await {
                    Ok(stream) => Reply::Ready { stream },
                    Err(Failure::Io(e)) if transfers::is_full(&e) => Reply::Refused {
                        reason: transfers::NO_ROOM.into(),
                    },
                    Err(e) => Reply::Refused {
                        reason: e.to_string(),
                    },
                };
                if let Ok(data) = serde_json::to_vec(&reply) {
                    let _ = request.respond(data).await;
                }
            });
        }
    }
    /// Say when other devices cannot connect here, and when they can again.
    async fn exposed(self: Arc<Self>) -> Result<()> {
        if let Some(problem) = self.node.blocked().await {
            eprintln!("{problem}");
            while self.node.blocked().await.is_some() {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            eprintln!("Other devices can connect now.");
        }
        std::future::pending().await
    }
    /// Say what to do if the owner has not told this device who may use it.
    async fn uninformed(self: Arc<Self>) -> Result<()> {
        let joined = self.node.snapshot()?.owner == Some(false);
        if joined
            && !self
                .node
                .grants
                .wait_informed(Duration::from_secs(10))
                .await
        {
            eprintln!("{}", crate::grants::UNINFORMED);
        }
        std::future::pending().await
    }
    /// Say when a device connects, changes its path or leaves.
    async fn follow(self: Arc<Self>) -> Result<()> {
        let mut online = BTreeMap::new();
        loop {
            for device in self.node.devices()? {
                let path = device
                    .online
                    .then_some(if device.relayed { "relay" } else { "direct" });
                if online.insert(device.id, path).flatten() != path {
                    match path {
                        Some(path) => eprintln!("{} is connected ({path}).", device.name),
                        None => eprintln!("{} is offline.", device.name),
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
    async fn forward(self: Arc<Self>, listener: TcpListener, forward: Forward) -> Result<()> {
        loop {
            let socket = match listener.accept().await {
                Ok((socket, _)) => socket,
                // Running out of descriptors must not end the listener.
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let (server, forward) = (self.clone(), forward.clone());
            tokio::spawn(async move {
                let _ = socket.set_nodelay(true);
                // A connection that is refused below is not an empty answer.
                let _ = socket.set_zero_linger();
                match server.open(&forward).await {
                    Ok((peer, stream, _tunnel)) => {
                        let over = server.node.left();
                        let _ =
                            tunnel::run_tcp(peer, tunnel::SHARE, stream, socket, &[], over).await;
                    }
                    Err(e) => eprintln!("{}/{}: {e}", forward.peer, forward.name),
                }
            });
        }
    }
    async fn open(&self, forward: &Forward) -> Result<(Peer, u32, Tunnel)> {
        let (peer, status) = self.node.find_soon(&forward.peer, NAMES).await?;
        let tunnel = self.node.tunnel(&peer).await?;
        let call = Call::Open {
            name: forward.name.clone(),
        };
        let stream = self.node.ask(&peer, &status, &call).await?;
        Ok((peer, stream, tunnel))
    }
}

/// The devices of an `--allow` option. The right belongs to the device that has the
/// name now, whatever it is called later.
pub async fn allowed(node: &Node, names: &[String]) -> Result<BTreeSet<Id>> {
    let mut allowed = BTreeSet::new();
    for name in names {
        // A member needs the owner's list before it knows any names.
        let (peer, _) = node.find_soon(name, Duration::from_secs(15)).await?;
        allowed.insert(peer.id());
    }
    Ok(allowed)
}

pub async fn up(home: &Home, mut up: Up) -> Result<()> {
    if let Some(inbox) = &mut up.inbox {
        let homes = crate::sync::Homes::new(crate::home::own_folders());
        if homes.hold(inbox) || crate::sync::is_home(inbox) {
            return Err(Failure::Message(format!(
                "The inbox cannot be inside {} ({}).",
                inbox.display(),
                crate::sync::OWN
            )));
        }
        std::fs::create_dir_all(&*inbox)?;
        *inbox = std::fs::canonicalize(&*inbox)?;
        if homes.hold(inbox) || crate::sync::is_home(inbox) {
            return Err(Failure::Message(format!(
                "The inbox cannot be inside {} ({}).",
                inbox.display(),
                crate::sync::OWN
            )));
        }
    }
    let mut names = BTreeSet::new();
    if !up.shares.iter().all(|s| names.insert(s.name.as_str())) {
        return Err("Each shared service needs its own name.".into());
    }
    let mut sync_names = BTreeSet::new();
    if !up.syncs.iter().all(|s| sync_names.insert(s.name())) {
        return Err("Each synced folder needs its own name.".into());
    }
    crate::sync::prepare(&mut up.syncs)?;
    let mut listeners = Vec::new();
    for forward in &up.forwards {
        let listener = TcpListener::bind(forward.listen).await.map_err(|e| {
            Failure::Message(format!("Could not listen on {}: {e}", forward.listen))
        })?;
        let address = listener.local_addr()?;
        eprintln!("{address} reaches {}/{}.", forward.peer, forward.name);
        if !address.ip().is_loopback() {
            eprintln!("Anyone who can reach {address} can use that service.");
        }
        listeners.push((listener, forward.clone()));
    }
    let mut socks_listeners = Vec::new();
    for forward in &up.socks {
        let listener = TcpListener::bind(forward.listen()).await.map_err(|e| {
            Failure::Message(format!("Could not listen on {}: {e}", forward.listen()))
        })?;
        let address = listener.local_addr()?;
        eprintln!("{address} proxies SOCKS5 through {}.", forward.peer());
        if !address.ip().is_loopback() {
            eprintln!("Anyone who can reach {address} can use that proxy.");
        }
        socks_listeners.push((listener, forward.clone()));
    }
    let http_listener = match &up.http {
        Some(bind) => {
            let listener = TcpListener::bind(bind.addr()).await.map_err(|e| {
                Failure::Message(format!("Could not listen on {}: {e}", bind.addr()))
            })?;
            let address = listener.local_addr()?;
            eprintln!(
                "{address} routes http://<service>.<device>.localhost:{}/.",
                address.port()
            );
            if !address.ip().is_loopback() {
                eprintln!("Anyone who can reach {address} can reach shared HTTP services.");
            }
            let page = crate::discovery::Page::new(address)?;
            if let Some(address) = page.address() {
                eprintln!("Manage this device at {}", address.as_str());
            }
            Some((listener, page))
        }
        None => None,
    };
    let node = Arc::new(Node::open(home).await?);
    let _ = node.grants.sweep_expired(&node.net).await;
    let allowed = allowed(&node, &up.allow).await?;
    if !allowed.is_empty() {
        // A name can move to another device later, but this right does not.
        let named = |id: &Id| {
            let id = id.text();
            node.name(&id)
                .map_or(id.clone(), |name| format!("{name} ({id})"))
        };
        let names: Vec<_> = allowed.iter().map(named).collect();
        eprintln!("Only {} can use what this device offers.", names.join(", "));
    }
    if let Err(e) = node.transfers.tidy()
        && node.transfers.damage().is_none()
    {
        eprintln!("Old unfinished files are still there: {e}");
    }
    let syncs = up.syncs.clone();
    let share_proxy = up.share_proxy;
    let proxy_egress = up.proxy_egress;
    let advertised = crate::discovery::AdvertisedServices {
        shares: up.shares.iter().map(|s| s.name.clone()).collect(),
        inbox: up.inbox.is_some(),
        proxy: share_proxy,
        syncs: syncs.iter().map(|s| s.name().to_owned()).collect(),
    };
    let server = Arc::new(Server {
        node,
        up,
        allowed: allowed.clone(),
        unpacking: tokio::sync::Semaphore::new(UNPACKING),
        saving: Saving::default(),
    });
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(server.clone().follow());
    tasks.spawn(server.clone().exposed());
    tasks.spawn(server.clone().attend());
    tasks.spawn(transfers::keep_sending(server.node.clone()));
    tasks.spawn(crate::grants::enforce(server.node.clone()));
    tasks.spawn(server.clone().uninformed());
    tasks.spawn(crate::discovery::serve(
        server.node.clone(),
        advertised,
        allowed.clone(),
    ));
    if let Some((listener, page)) = http_listener {
        let node = server.node.clone();
        tasks.spawn(crate::discovery::http_proxy(node, listener, page));
    }
    for (listener, forward) in listeners {
        tasks.spawn(server.clone().forward(listener, forward));
    }
    if !syncs.is_empty() {
        tasks.spawn(crate::sync::run(
            server.node.clone(),
            syncs,
            allowed.clone(),
        ));
    }
    if share_proxy {
        tasks.spawn(crate::socks::serve(
            server.node.clone(),
            allowed,
            proxy_egress,
        ));
    }
    for (listener, forward) in socks_listeners {
        tasks.spawn(crate::socks::forward(
            server.node.clone(),
            listener,
            forward,
        ));
    }
    #[cfg(unix)]
    {
        let path = home.socket();
        // This process holds the network's lock, so an old socket is stale.
        let _ = std::fs::remove_file(&path);
        let (address, _alias) = home.socket_address()?;
        let listener = UnixListener::bind(address)
            .map_err(|e| Failure::Message(format!("Could not create {}: {e}", path.display())))?;
        tasks.spawn(server.clone().listen(listener));
    }
    #[cfg(not(unix))]
    let _control_guard = {
        let control = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let token = generate_token()?;
        let guard = publish_control(home, control.local_addr()?, &token)?;
        tasks.spawn(server.clone().listen_tcp(control, token));
        guard
    };
    let this = match server.node.net.snapshot()? {
        // It only gets its ID in this network with the first invitation.
        s if s.owner.is_none() && server.node.owns(&s).is_some() => {
            "the owner of a new network".into()
        }
        s => s.id,
    };
    eprintln!("Connected as {this}. Press Ctrl-C to stop.");
    let result = tokio::select! {
        ended = tasks.join_next() => Err(why_it_ended(ended)),
        () = stopped() => {
            // A change from a moment ago reaches the devices that are connected.
            tokio::select! {
                _ = crate::grants::before_leaving(&server.node) => {}
                () = stopped() => {}
            }
            Ok(())
        }
    };
    #[cfg(unix)]
    let _ = std::fs::remove_file(home.socket());
    #[cfg(not(unix))]
    drop(_control_guard);
    tasks.shutdown().await;
    // Tell other devices at once instead of leaving them to a timeout.
    let _ = server.node.net.shutdown().await;
    server.node.shutdown_station().await;
    result
}

/// No part of `leynet up` ends on its own. If one does, whatever started this
/// program has to start it again, and does so only after an error.
fn why_it_ended(part: Option<std::result::Result<Result<()>, tokio::task::JoinError>>) -> Failure {
    match part {
        Some(Ok(Err(e))) => e,
        _ => "A part of leynet up has ended because of an error in LeyNet. Start it again.".into(),
    }
}

async fn stopped() {
    #[cfg(unix)]
    if let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
        return;
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(any(not(unix), test))]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlEndpoint {
    addr: SocketAddr,
    token: String,
}

#[cfg(any(not(unix), test))]
fn generate_token() -> Result<Arc<Zeroizing<String>>> {
    let mut raw = Zeroizing::new([0u8; 32]);
    getrandom::fill(raw.as_mut_slice()).map_err(|_| Error::Entropy)?;
    Ok(Arc::new(Zeroizing::new(hex::encode(raw.as_slice()))))
}

/// What a program gets to send before it has shown the token.
const MAX_TOKEN_LINE: u64 = 1 << 10;
/// The largest job, which names every file of a large folder.
const MAX_JOB: u64 = 64 << 20;

/// Read the job of a new connection. If every program on this computer can connect,
/// the token comes first, in a line of its own.
async fn first_job<R: AsyncRead + Unpin>(
    lines: &mut Lines<BufReader<Take<R>>>,
    expected: Option<&str>,
) -> Result<Job> {
    if let Some(expected) = expected {
        let shown = Zeroizing::new(lines.next_line().await?.ok_or(Error::Packet)?);
        if !token_matches(&shown, expected) {
            return Err(Error::Denied.into());
        }
    }
    lines.get_mut().get_mut().set_limit(MAX_JOB);
    let line = lines.next_line().await?.ok_or(Error::Packet)?;
    Ok(serde_json::from_str(&line)?)
}

fn token_matches(got: &str, expected: &str) -> bool {
    got.len() == expected.len()
        && got
            .as_bytes()
            .iter()
            .zip(expected.as_bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

#[cfg(not(unix))]
struct ControlGuard {
    #[cfg(windows)]
    _file: std::fs::File,
    #[cfg(not(windows))]
    path: PathBuf,
}

#[cfg(all(not(unix), not(windows)))]
impl Drop for ControlGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(not(unix))]
fn publish_control(home: &Home, addr: SocketAddr, token: &str) -> Result<ControlGuard> {
    let endpoint = ControlEndpoint {
        addr,
        token: token.to_owned(),
    };
    let data = Zeroizing::new(serde_json::to_vec(&endpoint)?);
    let path = home.control();
    let _ = std::fs::remove_file(&path);
    #[cfg(windows)]
    {
        let file = crate::windows::publish(&path, &data)?;
        Ok(ControlGuard { _file: file })
    }
    #[cfg(not(windows))]
    {
        std::fs::write(&path, &data)?;
        Ok(ControlGuard { path })
    }
}

#[cfg(not(unix))]
fn read_control(home: &Home) -> Result<Option<ControlEndpoint>> {
    let path = home.control();
    #[cfg(windows)]
    let raw = match crate::windows::read(&path) {
        Ok(raw) => raw,
        Err(Failure::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    #[cfg(not(windows))]
    let raw = match std::fs::read(&path) {
        Ok(raw) => Zeroizing::new(raw),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let endpoint: ControlEndpoint = serde_json::from_slice(&raw)?;
    if !endpoint.addr.ip().is_loopback()
        || endpoint.token.len() != 64
        || !endpoint.token.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("Invalid local control file.".into());
    }
    Ok(Some(endpoint))
}

impl Server {
    #[cfg(unix)]
    /// Run commands from this user. The folder keeps everyone else out.
    async fn listen(self: Arc<Self>, listener: UnixListener) -> Result<()> {
        loop {
            let (stream, _) = match listener.accept().await {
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
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let server = self.clone();
            tokio::spawn(async move {
                let (read, write) = stream.into_split();
                let _ = server.handle_stream(read, write, None).await;
            });
        }
    }

    #[cfg(not(unix))]
    async fn listen_tcp(
        self: Arc<Self>,
        listener: TcpListener,
        token: Arc<Zeroizing<String>>,
    ) -> Result<()> {
        loop {
            let (stream, _) = match listener.accept().await {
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
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let server = self.clone();
            let token = token.clone();
            tokio::spawn(async move {
                let (read, write) = stream.into_split();
                let _ = server.handle_stream(read, write, Some(token)).await;
            });
        }
    }

    async fn handle_stream<R, W>(
        self: Arc<Self>,
        read: R,
        write: W,
        expected_token: Option<Arc<Zeroizing<String>>>,
    ) -> Result<()>
    where
        R: AsyncRead + Send + Unpin,
        W: AsyncWrite + Send + Unpin + 'static,
    {
        let mut lines = BufReader::new(read.take(MAX_TOKEN_LINE)).lines();
        let job = first_job(&mut lines, expected_token.as_ref().map(|t| t.as_str())).await?;
        let (tx, answers) = tokio::sync::mpsc::channel(1);
        let mut console = Console::Remote(Box::pin(write), answers);
        if let Job::Pipe { peer, name, allow } = job {
            let mut read = lines.into_inner();
            read.get_mut().set_limit(u64::MAX);
            let wish = crate::pipe::Wish { peer, name, allow };
            return crate::pipe::host(&self.node, &wish, read, console).await;
        }
        let gone = async {
            while let Ok(Some(line)) = lines.next_line().await {
                let _ = tx.send(line == "yes").await;
            }
        };
        let end = tokio::select! {
            result = perform(&self.node, job, &mut console) => match result {
                Ok(()) => Event::Done,
                Err(e) => Event::Failed(e.to_string()),
            },
            // The command was interrupted.
            () = gone => return Ok(()),
        };
        console.emit(end).await
    }
}

/// A connection to `leynet up`, which has just got a job.
pub type Connection = (
    BufReader<Box<dyn AsyncRead + Send + Unpin>>,
    Box<dyn AsyncWrite + Send + Unpin>,
);

#[cfg(unix)]
async fn control_stream(home: &Home) -> Result<Option<UnixStream>> {
    let (address, _alias) = home.socket_address()?;
    match UnixStream::connect(address).await {
        Ok(stream) => Ok(Some(stream)),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(e.into()),
    }
}

/// Give a job to a running `leynet up`. None when none is running.
pub async fn hand_over(home: &Home, job: &Job) -> Result<Option<Connection>> {
    if !home.exists() {
        return Ok(None);
    }
    home.check()?;
    #[cfg(unix)]
    let (stream, mut line) = {
        let Some(stream) = control_stream(home).await? else {
            return Ok(None);
        };
        (stream, Zeroizing::new(serde_json::to_vec(job)?))
    };
    #[cfg(not(unix))]
    let (stream, mut line) = {
        let Some(endpoint) = read_control(home)? else {
            return Ok(None);
        };
        let Ok(stream) = TcpStream::connect(endpoint.addr).await else {
            return Ok(None);
        };
        let mut request = Zeroizing::new(endpoint.token.into_bytes());
        request.push(b'\n');
        request.extend(serde_json::to_vec(job)?);
        (stream, request)
    };
    line.push(b'\n');
    let (read, mut write) = stream.into_split();
    write.write_all(&line).await?;
    Ok(Some((BufReader::new(Box::new(read)), Box::new(write))))
}

/// What a command says if its `leynet up` ends first.
pub const LEFT: &str = "leynet up stopped before it finished.";

/// Whether `leynet up` is currently answering local commands for this home.
pub async fn is_running(home: &Home) -> bool {
    if !home.exists() || home.check().is_err() {
        return false;
    }
    #[cfg(unix)]
    {
        matches!(control_stream(home).await, Ok(Some(_)))
    }
    #[cfg(not(unix))]
    {
        let Ok(Some(endpoint)) = read_control(home) else {
            return false;
        };
        TcpStream::connect(endpoint.addr).await.is_ok()
    }
}

/// Ask a running `leynet up` for its current JSON status snapshot.
pub async fn status_json(home: &Home) -> Result<Option<serde_json::Value>> {
    let job = Job::Status {
        json: true,
        wait: 0,
    };
    let Some(text) = dispatch(home, &job, false).await? else {
        return Ok(None);
    };
    Ok(Some(serde_json::from_str(&text)?))
}

/// Hand a command to a running `leynet up`. False when none is running.
pub async fn delegate(home: &Home, job: &Job) -> Result<bool> {
    Ok(dispatch(home, job, true).await?.is_some())
}

async fn dispatch(home: &Home, job: &Job, interactive: bool) -> Result<Option<String>> {
    let request = exchange(home, job, interactive);
    let Job::Status { wait, .. } = job else {
        return request.await;
    };
    let limit = LOCAL_STATUS_LIMIT.saturating_add(Duration::from_secs(*wait));
    tokio::time::timeout(limit, request).await.map_err(|_| {
        Failure::Message(format!(
            "leynet up did not answer the local status request within {} seconds. Resume or restart leynet up and try again.",
            limit.as_secs()
        ))
    })?
}

async fn exchange(home: &Home, job: &Job, interactive: bool) -> Result<Option<String>> {
    let Some((read, mut write)) = hand_over(home, job).await? else {
        return Ok(None);
    };
    let mut lines = read.lines();
    let (mut captured, mut early) = (String::new(), None);
    while let Some(line) = match early.take() {
        Some(line) => Some(line),
        None => lines.next_line().await?,
    } {
        match serde_json::from_str(&line)? {
            Event::Done => return Ok(Some(captured)),
            Event::Failed(reason) => return Err(Failure::Message(reason)),
            Event::Output(text) if !interactive => captured = text,
            event => {
                if interactive {
                    show(&event);
                    if matches!(event, Event::Confirm(_)) {
                        tokio::select! {
                            yes = answer() => {
                                let text: &[u8] = if yes { b"yes\n" } else { b"no\n" };
                                write.write_all(text).await?;
                            }
                            // Nobody waits for an answer any more.
                            line = lines.next_line() => early = line?,
                        }
                    }
                }
            }
        }
    }
    Err(LEFT.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn received_names_stay_in_the_inbox() {
        for name in [
            "report.pdf",
            "Ünïcode notes",
            "a",
            "com10.txt",
            "console.log",
        ] {
            assert_eq!(transfers::file_name(name), Some(name));
        }
        for name in [
            "",
            ".",
            "..",
            "../up",
            "a/b",
            "a\\b",
            ".bashrc",
            "x\0",
            "a\nb",
            "c:evil",
            "NUL",
            "con.txt",
            "LPT1.log",
            "end.",
            "end ",
            "txt\u{202e}exe.pdf",
        ] {
            assert_eq!(transfers::file_name(name), None, "{name:?}");
        }
        assert_eq!(transfers::file_name(&"x".repeat(201)), None);

        assert_eq!(
            transfers::folder_segments("photos/day1"),
            Some(vec!["photos", "day1"])
        );
        // As deep as a synced folder.
        let deep = ["a"; crate::sync::MAX_DEPTH].join("/");
        assert!(transfers::folder_segments(&deep).is_some());
        for bad in [
            "",
            "/abs",
            "a/",
            "a//b",
            "../escape",
            "a/../b",
            "a/.git",
            "a\\b",
            &["a"; crate::sync::MAX_DEPTH + 1].join("/"),
            &vec!["n".repeat(200); 5].join("/"),
        ] {
            assert_eq!(transfers::folder_segments(bad), None, "{bad:?}");
        }
    }
    #[test]
    fn options_are_checked_before_anything_starts() {
        assert!("ssh=127.0.0.1:22".parse::<Share>().is_ok());
        assert!("web=[::1]:80".parse::<Share>().is_ok());
        for bad in ["ssh", "ssh=22", "SSH=h:22", "=h:22", "ssh=h:0", "ssh=:22"] {
            assert!(bad.parse::<Share>().is_err(), "{bad}");
        }
        let forward = "2222=my laptop/ssh".parse::<Forward>();
        assert!(forward.is_ok_and(|f| f.listen.ip().is_loopback() && f.peer == "my laptop"));
        assert!("0.0.0.0:80=a/web".parse::<Forward>().is_ok());
        for bad in ["2222", "x=a/b", "1=/b", "1=a/", "1=a", "99999=a/b"] {
            assert!(bad.parse::<Forward>().is_err(), "{bad}");
        }
    }

    #[test]
    fn token_comparison_and_endpoint_roundtrip() {
        let token = generate_token().unwrap();
        assert_eq!(token.len(), 64);
        assert!(token_matches(&token, &token));
        let mut wrong = (**token).clone();
        wrong.replace_range(0..1, if wrong.starts_with('0') { "1" } else { "0" });
        assert!(!token_matches(&wrong, &token));
        assert!(!token_matches(&token[..63], &token));

        let endpoint = ControlEndpoint {
            addr: ([127, 0, 0, 1], 48774).into(),
            token: (**token).clone(),
        };
        let ep_bytes = serde_json::to_vec(&endpoint).unwrap();
        let ep_back: ControlEndpoint = serde_json::from_slice(&ep_bytes).unwrap();
        assert_eq!(ep_back.addr, endpoint.addr);
        assert!(token_matches(&ep_back.token, &token));
    }

    /// Without the token nobody gets this program to remember a large job.
    #[tokio::test]
    async fn a_large_job_comes_after_the_token() -> Result<()> {
        let token = "7".repeat(64);
        let long = &"x".repeat(3 << 20);
        let job = serde_json::to_string(&Job::Cancel { id: long.clone() })?;
        let read = |data: String, expected: Option<String>| async move {
            let mut rest = data.as_bytes();
            let mut lines = BufReader::new((&mut rest).take(MAX_TOKEN_LINE)).lines();
            let job = first_job(&mut lines, expected.as_deref()).await;
            drop(lines);
            (
                job.is_ok_and(|job| matches!(job, Job::Cancel { id } if id == *long)),
                rest.len(),
            )
        };
        let taken = |data: &str, left: usize| data.len() - left;
        let with = |first: &str| format!("{first}\n{job}\n");
        for good in [
            (job.clone() + "\n", None),
            (with(&token), Some(token.clone())),
        ] {
            assert_eq!(read(good.0, good.1).await, (true, 0));
        }
        let other = "8".repeat(64);
        for bad in [with(&other), with(""), job.clone(), "y".repeat(3 << 20)] {
            let (done, left) = read(bad.clone(), Some(token.clone())).await;
            assert!(!done && taken(&bad, left) as u64 <= MAX_TOKEN_LINE);
        }
        Ok(())
    }

    /// Otherwise the same file could get two names.
    #[tokio::test]
    async fn nobody_saves_a_file_that_is_being_saved() -> Result<()> {
        let saving = Saving::default();
        let files = |tokens: &[&str]| -> Vec<Offer> {
            let offer = |token: &&str| Offer {
                name: "a".into(),
                size: 1,
                token: (*token).into(),
                folder: None,
                modified: 1,
                executable: false,
            };
            tokens.iter().map(offer).collect()
        };
        let (one, two) = (Id::from_bytes([1; 8]), Id::from_bytes([2; 8]));
        let first = saving.claim(one, &files(&["a", "b"])).await?;
        assert!(saving.claim(one, &files(&["c", "c"])).await.is_err());
        // Others are not in the way, even with the same tokens.
        drop(saving.claim(one, &files(&["c"])).await?);
        drop(saving.claim(two, &files(&["a"])).await?);
        let again = files(&["c", "b"]);
        let second = saving.claim(one, &again);
        tokio::pin!(second);
        let soon = tokio::time::timeout(Duration::from_millis(50), &mut second).await;
        assert!(soon.is_err());
        drop(first);
        drop(second.await?);
        assert!(saving.files.lock().is_ok_and(|all| all.is_empty()));
        Ok(())
    }

    #[test]
    fn a_file_with_a_bad_name_stops_none_before_it() -> Result<()> {
        let offer = |name: &str, size| Offer {
            name: name.into(),
            size,
            token: "0f".repeat(16),
            folder: None,
            modified: 1,
            executable: false,
        };
        let take = |files: &[Offer], data: &str| -> Result<(usize, String)> {
            let (files, data) = good_files(files.to_vec(), data.into(), 9)?;
            Ok((files.len(), String::from_utf8_lossy(&data).into_owned()))
        };
        let (a, b) = (offer("a", 2), offer("b", 3));
        let all = [a.clone(), b.clone(), offer("up/c", 1), offer("d", 1)];
        assert_eq!(take(&all, "aabbbcd")?, (2, "aabbb".into()));
        assert_eq!(take(&[a.clone(), offer("e", 10)], &"x".repeat(12))?.0, 1);
        for (files, data, why) in [
            (&all[2..], "cd", "name is not accepted"),
            (&[offer("e", 10)], "0123456789", "larger than"),
            (&all, "aabbbc", "invalid"),
            (&[a, offer("b", u64::MAX)], "a", "invalid"),
            (&[], "", "invalid"),
        ] {
            let e = take(files, data).err().ok_or("refused")?.to_string();
            assert!(e.contains(why), "{e}");
        }
        Ok(())
    }

    #[test]
    fn a_request_is_only_as_long_as_it_has_to_be() -> Result<()> {
        let offer = |name: &str, size| Offer {
            name: name.into(),
            size,
            token: "0f".repeat(16),
            folder: None,
            modified: 7,
            executable: true,
        };
        let one = Call::Offer(offer("a", 9)).encoded()?;
        assert!(matches!(Call::read(&one)?, Call::Offer(o) if o.size == 9 && o.executable));
        let files = vec![offer("a", 2), offer("b", 3)];
        // Whatever is in them, also what ends a line.
        let data = b"\n{\n\0\n".to_vec();
        let pack = Call::Pack {
            files,
            data: data.clone(),
        };
        let pack = pack.encoded()?;
        let read = Call::read(&pack)?;
        assert!(matches!(read, Call::Pack { files, data: d } if files.len() == 2 && d == data));

        let end = pack.iter().position(|b| *b == b'\n').ok_or("a line")?;
        let with_data = [&one[..], b"\nmore"].concat();
        let long = Call::Offer(offer(&"n".repeat(REQUEST), 1)).encoded()?;
        let text = String::from_utf8_lossy(&one);
        let extra = text.replace("\"size\"", "\"x\":1,\"size\"");
        assert!(extra != text && !text.contains("data"));
        for bad in [
            &pack[..end],
            &with_data,
            &long,
            extra.as_bytes(),
            b"",
            b"\n",
        ] {
            assert!(Call::read(bad).is_err());
        }
        Ok(())
    }
}
