//! `leynet up`: stay connected, answer other devices and local commands.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use leynet_host::{Error, Peer, ServiceClient, identity::Id};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};

use crate::home::Home;
use crate::jobs::{Console, Event, Job, answer, file_channel, perform, show};
use crate::node::{Node, control};
use crate::{Failure, Result, transfers, tunnel};
use zeroize::Zeroizing;

const REQUEST: usize = 4096;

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
    Offer {
        name: String,
        size: u64,
        token: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        folder: Option<String>,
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
    Ready { stream: u32 },
    Refused { reason: String },
}
impl Call {
    pub async fn ask(&self, client: &ServiceClient) -> Result<u32> {
        let mut responses = client
            .call(serde_json::to_vec(self)?, Duration::from_secs(15))
            .await?;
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

fn is_blocked_dir_entry(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

/// Create and verify a relative destination directory strictly inside `inbox`.
fn safe_dest_dir(inbox: &std::path::Path, folder: Option<&str>) -> Result<PathBuf> {
    let inbox_canon = inbox.canonicalize()?;
    if inbox_canon != inbox {
        return Err("The destination folder escaped the inbox.".into());
    }
    let Some(rel) = folder else {
        return Ok(inbox_canon);
    };
    let segments = transfers::folder_segments(rel).ok_or("That folder name is not accepted.")?;
    let mut cur = inbox_canon.clone();
    for seg in segments {
        let candidate = cur.join(seg);
        match candidate.symlink_metadata() {
            Ok(meta) => {
                if is_blocked_dir_entry(&meta) {
                    return Err("A file or symlink blocks that destination folder.".into());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                match std::fs::create_dir(&candidate) {
                    Ok(()) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                        let meta = candidate.symlink_metadata()?;
                        if is_blocked_dir_entry(&meta) {
                            return Err("A file or symlink blocks that destination folder.".into());
                        }
                    }
                    Err(err) => return Err(err.into()),
                }
            }
            Err(e) => return Err(e.into()),
        }
        // Verify each canonicalized step stays a direct child of `cur` inside `inbox`.
        // This blocks symlink/junction escapes while tolerating case-preserving
        // filesystems (macOS APFS, Windows NTFS) when an existing directory differs in case.
        let next = candidate.canonicalize()?;
        if next.parent() != Some(cur.as_path()) || !next.starts_with(&inbox_canon) {
            return Err("The destination folder escaped the inbox.".into());
        }
        cur = next;
    }
    Ok(cur)
}

struct Server {
    node: Arc<Node>,
    up: Up,
    allowed: BTreeSet<Id>,
    tunnels: Arc<tokio::sync::Semaphore>,
}

impl Server {
    fn admits(&self, id: Id) -> bool {
        self.allowed.is_empty() || self.allowed.contains(&id)
    }
    async fn answer(self: &Arc<Self>, peer: &Peer, body: &[u8]) -> Result<u32> {
        if !self.admits(peer.id()) {
            return Err("That device does not accept requests from this one.".into());
        }
        if body.len() > REQUEST {
            return Err(Error::Packet.into());
        }
        match serde_json::from_slice(body)? {
            Call::Offer {
                name,
                size,
                token,
                folder,
            } => {
                let inbox = self
                    .up
                    .inbox
                    .as_deref()
                    .ok_or("That device is not receiving files.")?;
                self.node.grants.check(peer.id(), "files")?;
                if inbox.canonicalize()? != inbox {
                    return Err("The inbox moved. Restart leynet up.".into());
                }
                if size > self.up.max_file {
                    return Err("That file is larger than the other device accepts.".into());
                }
                if token.len() != 32 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(Error::Packet.into());
                }
                let name = transfers::file_name(&name).ok_or("That file name is not accepted.")?;
                let dest_dir = safe_dest_dir(inbox, folder.as_deref())?;
                let mut arrivals = self.node.arrivals.lock().map_err(|_| Error::State)?;
                let path = self.node.transfers.target(
                    &dest_dir,
                    peer.id(),
                    &token,
                    name,
                    size,
                    self.up.max_pending,
                )?;
                let task = tokio::spawn({
                    let (server, peer, path) = (self.clone(), peer.clone(), path.clone());
                    async move {
                        let from = peer.status().map(|s| s.name).unwrap_or_default();
                        let (owner, id, offer) = (server.clone(), peer.id(), token.clone());
                        let control =
                            leynet_host::TransferControl::default().on_offer(move |digest| {
                                owner.node.transfers.bind_offer(id, &offer, digest)
                            });
                        let result = peer
                            .receive_file_with(&file_channel(&token), &path, size, &control)
                            .await;
                        match result {
                            Ok(_) => {
                                eprintln!("Received {} from {from}.", path.display());
                                if let Err(e) = server.node.transfers.received(peer.id(), &token) {
                                    eprintln!("Could not record it: {e}");
                                }
                            }
                            Err(e) => {
                                eprintln!("Receiving {} from {from} stopped: {e}", path.display());
                            }
                        }
                    }
                });

                arrivals.retain(|_, task| !task.is_finished());
                if let Some(old) = arrivals.insert(path, task.abort_handle()) {
                    old.abort();
                }
                Ok(0)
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
                        let from = peer.status().map(|s| s.name).unwrap_or_default();
                        eprintln!("{from} cancelled {}.", name(&entry));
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
                let permit = self
                    .tunnels
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| Failure::from("That device has reached its tunnel limit."))?;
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
                let peer = peer.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = tunnel::run(peer, stream, socket).await;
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
    /// Continue files that an earlier run could not finish.
    async fn resume(self: Arc<Self>) -> Result<()> {
        let mut wait = BTreeMap::new();
        let mut running = BTreeSet::new();
        let mut jobs = tokio::task::JoinSet::new();
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                Some(done) = jobs.join_next(), if !jobs.is_empty() => {
                    let (entry, result): (transfers::Sending, Result<()>) =
                        done.map_err(|_| Error::State)?;
                    running.remove(&entry.peer);
                    match result {
                        Ok(()) => { wait.remove(&entry.token); }
                        Err(e) => {
                            if !wait.contains_key(&entry.token) {
                                eprintln!("{} is waiting: {e}", entry.name());
                            }
                            let later = tokio::time::Instant::now() + Duration::from_secs(60);
                            wait.insert(entry.token, later);
                        }
                    }
                }
            }
            let entries = self.node.transfers.sending()?;
            let pending: BTreeSet<_> = entries.iter().map(|e| e.token.clone()).collect();
            wait.retain(|key, _| pending.contains(key));
            if entries.is_empty() {
                continue;
            }
            let online: BTreeSet<_> = self
                .node
                .devices()?
                .into_iter()
                .filter(|d| d.online)
                .map(|d| d.id)
                .collect();
            for entry in entries {
                if jobs.len() >= self.node.parallelism() {
                    break;
                }
                if !online.contains(&entry.peer)
                    || self.node.transfers.busy(&entry.token)?
                    || wait
                        .get(&entry.token)
                        .is_some_and(|t| tokio::time::Instant::now() < *t)
                    || !running.insert(entry.peer.clone())
                {
                    continue;
                }
                let server = self.clone();
                jobs.spawn(async move {
                    let result =
                        transfers::deliver(&server.node, &entry, &mut Console::Quiet).await;
                    if matches!(result, Ok(true)) {
                        eprintln!("Sent {} to {}.", entry.display_name(), entry.device)
                    }
                    (entry, result.map(drop))
                });
            }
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
                match server.open(&forward).await {
                    Ok((peer, stream)) => {
                        let _ = tunnel::run(peer, stream, socket).await;
                    }
                    Err(e) => eprintln!("{}/{}: {e}", forward.peer, forward.name),
                }
            });
        }
    }
    async fn open(&self, forward: &Forward) -> Result<(Peer, u32)> {
        let (peer, status) = self.node.find(&forward.peer)?;
        let call = Call::Open {
            name: forward.name.clone(),
        };
        let stream = self.node.ask(&peer, &status, &call).await?;
        Ok((peer, stream))
    }
}

pub async fn up(home: &Home, mut up: Up) -> Result<()> {
    if let Some(inbox) = &mut up.inbox {
        std::fs::create_dir_all(&*inbox)?;
        *inbox = std::fs::canonicalize(&*inbox)?;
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
            Some(listener)
        }
        None => None,
    };
    let node = Arc::new(Node::open(home).await?);
    let _ = node.grants.sweep_expired(&node.net).await;
    let mut allowed = BTreeSet::new();
    for name in &up.allow {
        // A member needs the owner's list before it knows any names.
        let end = tokio::time::Instant::now() + Duration::from_secs(15);
        let peer = loop {
            match node.find(name) {
                Ok((peer, _)) => break peer,
                Err(e) if tokio::time::Instant::now() >= end => return Err(e),
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        };
        allowed.insert(peer.id());
    }
    if let Err(e) = node.transfers.tidy() {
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
        tunnels: Arc::new(tokio::sync::Semaphore::new(64)),
    });
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(server.clone().follow());
    tasks.spawn(server.clone().exposed());
    tasks.spawn(server.clone().attend());
    tasks.spawn(server.clone().resume());
    tasks.spawn(crate::grants::enforce(server.node.clone()));
    tasks.spawn(crate::grants::distribute(server.node.clone()));
    tasks.spawn(crate::discovery::serve(
        server.node.clone(),
        advertised,
        allowed.clone(),
    ));
    if let Some(listener) = http_listener {
        tasks.spawn(crate::discovery::http_proxy(server.node.clone(), listener));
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
        let listener = UnixListener::bind(&path)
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
    eprintln!(
        "Connected as {}. Press Ctrl-C to stop.",
        server.node.snapshot()?.id
    );
    let result = tokio::select! {
        ended = tasks.join_next() => ended.and_then(|r| r.ok()).unwrap_or(Ok(())),
        () = stopped() => Ok(()),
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
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthenticatedJob {
    token: String,
    job: Job,
}

#[cfg(any(not(unix), test))]
fn generate_token() -> Result<Arc<Zeroizing<String>>> {
    let mut raw = Zeroizing::new([0u8; 32]);
    getrandom::fill(raw.as_mut_slice()).map_err(|_| Error::Entropy)?;
    Ok(Arc::new(Zeroizing::new(hex::encode(raw.as_slice()))))
}

#[cfg(any(not(unix), test))]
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
        let mut lines = BufReader::new(read.take(1 << 20)).lines();
        let first = lines.next_line().await?.ok_or(Error::Packet)?;
        let job: Job = match expected_token {
            None => serde_json::from_str(&first)?,
            Some(expected) => {
                #[cfg(any(not(unix), test))]
                {
                    let envelope: AuthenticatedJob = serde_json::from_str(&first)?;
                    if !token_matches(&envelope.token, expected.as_str()) {
                        return Err(Error::Denied.into());
                    }
                    envelope.job
                }
                #[cfg(all(unix, not(test)))]
                {
                    let _ = expected;
                    return Err(Error::Denied.into());
                }
            }
        };
        let inviting = matches!(job, Job::Invite { .. });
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
            () = gone => {
                if inviting {
                    self.node.net.cancel_invite().await?;
                }
                return Ok(());
            }
        };
        console.emit(end).await
    }
}

/// A connection to `leynet up`, which has just got a job.
pub type Connection = (
    BufReader<Box<dyn AsyncRead + Send + Unpin>>,
    Box<dyn AsyncWrite + Send + Unpin>,
);

/// Give a job to a running `leynet up`. None when none is running.
pub async fn hand_over(home: &Home, job: &Job) -> Result<Option<Connection>> {
    if !home.exists() {
        return Ok(None);
    }
    home.check()?;
    #[cfg(unix)]
    let (stream, mut line) = {
        let Ok(stream) = UnixStream::connect(home.socket()).await else {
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
        let request = serde_json::json!({ "token": endpoint.token, "job": job });
        (stream, Zeroizing::new(serde_json::to_vec(&request)?))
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
        UnixStream::connect(home.socket()).await.is_ok()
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
    let Some((read, mut write)) = hand_over(home, job).await? else {
        return Ok(None);
    };
    let mut lines = read.lines();
    let mut captured = String::new();
    while let Some(line) = lines.next_line().await? {
        match serde_json::from_str(&line)? {
            Event::Done => return Ok(Some(captured)),
            Event::Failed(reason) => return Err(Failure::Message(reason)),
            Event::Output(text) if !interactive => captured = text,
            event => {
                if interactive {
                    show(&event);
                    if matches!(event, Event::Confirm(_)) {
                        let text: &[u8] = if answer().await { b"yes\n" } else { b"no\n" };
                        write.write_all(text).await?;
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
        for bad in [
            "",
            "/abs",
            "a/",
            "a//b",
            "../escape",
            "a/../b",
            "a/.git",
            "a\\b",
            "a/b/c/d/e/f/g/h/i",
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
    fn token_comparison_and_envelope_roundtrip() {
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

        let payload = serde_json::to_vec(&AuthenticatedJob {
            token: (**token).clone(),
            job: Job::Transfers,
        })
        .unwrap();
        let parsed: AuthenticatedJob = serde_json::from_slice(&payload).unwrap();
        assert!(token_matches(&parsed.token, &token));
        assert!(matches!(parsed.job, Job::Transfers));
    }

    #[test]
    fn safe_dest_dir_handles_case_differing_dirs_and_blocks_escapes() {
        let root = tempfile::tempdir().unwrap();
        let inbox = root.path().canonicalize().unwrap();

        // Pre-create an uppercase directory, then resolve a lowercase nested path into it.
        // On case-insensitive filesystems (macOS APFS, Windows NTFS), `photos` resolves to
        // `Photos` on disk; on case-sensitive filesystems, `photos` is created as a sibling.
        // In both cases `safe_dest_dir` must succeed and remain strictly inside `inbox`.
        std::fs::create_dir(inbox.join("Photos")).unwrap();
        let dest = safe_dest_dir(&inbox, Some("photos/day1")).unwrap();
        assert!(dest.starts_with(&inbox));
        assert!(dest.is_dir());

        // A regular file blocking a directory segment must be rejected.
        std::fs::write(inbox.join("blocked"), b"x").unwrap();
        assert!(safe_dest_dir(&inbox, Some("blocked/sub")).is_err());

        // Path traversal must be rejected.
        assert!(safe_dest_dir(&inbox, Some("../outside")).is_err());

        // Symlink inside inbox pointing outside (or even inside) must be rejected.
        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().unwrap();
            std::os::unix::fs::symlink(outside.path(), inbox.join("escape")).unwrap();
            assert!(safe_dest_dir(&inbox, Some("escape/sub")).is_err());
            std::os::unix::fs::symlink(inbox.join("Photos"), inbox.join("alias")).unwrap();
            assert!(safe_dest_dir(&inbox, Some("alias/sub")).is_err());
        }
    }
}
