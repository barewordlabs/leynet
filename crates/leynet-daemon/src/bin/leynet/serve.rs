//! `leynet up`: stay connected, answer other devices and local commands.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use leynet_host::{Error, Peer, ServiceClient, identity::Id};
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream};
#[cfg(unix)]
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
};

use crate::home::Home;
use crate::jobs::file_channel;
#[cfg(unix)]
use crate::jobs::{Console, Event, Job, answer, perform, show};
use crate::node::{Node, control};
use crate::{Failure, Result, tunnel};

/// Each device needs one channel for requests. Keep room for real work.
const SERVED: usize = 96;
const REQUEST: usize = 4096;

#[derive(Clone)]
pub struct Share {
    name: String,
    target: String,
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
    pub shares: Vec<Share>,
    pub forwards: Vec<Forward>,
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

/// Keep a received name inside the inbox and honest on screen.
fn file_name(name: &str) -> Option<&str> {
    let stem = name.split('.').next().unwrap_or_default().trim_end();
    let device = ["CON", "PRN", "AUX", "NUL"]
        .iter()
        .any(|d| stem.eq_ignore_ascii_case(d))
        || stem.len() == 4
            && stem.is_char_boundary(3)
            && (stem[..3].eq_ignore_ascii_case("COM") || stem[..3].eq_ignore_ascii_case("LPT"))
            && stem.ends_with(|c: char| c.is_ascii_digit());
    let hidden = |c: char| {
        c.is_control()
            || "/\\:*?\"<>|".contains(c)
            || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    (!name.is_empty()
        && name.len() <= 200
        && !device
        && !name.starts_with('.')
        && !name.ends_with(['.', ' '])
        && !name.contains(hidden))
    .then_some(name)
}

#[derive(Default)]
struct Arrivals {
    /// Where each offer goes, so a repeated offer resumes the same file.
    targets: BTreeMap<(Id, String), PathBuf>,
    running: HashMap<PathBuf, tokio::task::AbortHandle>,
}
impl Arrivals {
    fn target(&mut self, inbox: &Path, id: Id, token: &str, name: &str) -> Result<PathBuf> {
        let key = (id, token.to_owned());
        if let Some(path) = self.targets.get(&key) {
            return Ok(path.clone());
        }
        if self.targets.len() >= 1024 {
            // Finished offers are only kept for late retries.
            let running = &self.running;
            self.targets
                .retain(|_, path| running.get(path).is_some_and(|t| !t.is_finished()));
            self.running.retain(|_, t| !t.is_finished());
        }
        let (stem, extension) = match name.rsplit_once('.') {
            Some((stem, extension)) => (stem, format!(".{extension}")),
            None => (name, String::new()),
        };
        for n in 1..1000 {
            let path = inbox.join(if n == 1 {
                name.to_owned()
            } else {
                format!("{stem} ({n}){extension}")
            });
            if !self.targets.values().any(|p| p == &path) && path.symlink_metadata().is_err() {
                self.targets.insert(key, path.clone());
                return Ok(path);
            }
        }
        Err("Too many files have this name.".into())
    }
}

struct Server {
    node: Node,
    up: Up,
    allowed: BTreeSet<Id>,
    arrivals: Mutex<Arrivals>,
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
            Call::Offer { name, size, token } => {
                let inbox = self
                    .up
                    .inbox
                    .as_deref()
                    .ok_or("That device is not receiving files.")?;
                if size > self.up.max_file {
                    return Err("That file is larger than the other device accepts.".into());
                }
                if token.len() != 32 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(Error::Packet.into());
                }
                let name = file_name(&name).ok_or("That file name is not accepted.")?;
                let mut arrivals = self.arrivals.lock().map_err(|_| Error::State)?;
                let path = arrivals.target(inbox, peer.id(), &token, name)?;
                let task = tokio::spawn({
                    let (peer, path) = (peer.clone(), path.clone());
                    async move {
                        let from = peer.status().map(|s| s.name).unwrap_or_default();
                        match peer.receive_file(&file_channel(&token), &path, size).await {
                            Ok(_) => eprintln!("Received {} from {from}.", path.display()),
                            Err(e) => {
                                eprintln!("Receiving {} from {from} stopped: {e}", path.display())
                            }
                        }
                    }
                });
                if let Some(old) = arrivals.running.insert(path, task.abort_handle()) {
                    old.abort();
                }
                Ok(0)
            }
            Call::Open { name } => {
                let share = self
                    .up
                    .shares
                    .iter()
                    .find(|s| s.name == name)
                    .ok_or("That device does not share this service.")?;
                let socket = tokio::time::timeout(
                    Duration::from_secs(10),
                    TcpStream::connect(share.target.as_str()),
                )
                .await
                .ok()
                .and_then(|r| r.ok())
                .ok_or("The shared service is not running.")?;
                let mut id = [0; 4];
                getrandom::fill(&mut id).map_err(|_| Error::Entropy)?;
                let stream = u32::from_be_bytes(id) | 1;
                let peer = peer.clone();
                tokio::spawn(async move { tunnel::run(peer, stream, socket).await });
                Ok(stream)
            }
        }
    }
    /// Answer one device for as long as it belongs to the network.
    async fn attend(self: Arc<Self>, peer: Peer, name: String) {
        while peer.status().is_ok() {
            if let Ok(mut listener) = peer.listen_service(&name).await {
                while let Ok(request) = listener.accept().await {
                    let (server, peer) = (self.clone(), peer.clone());
                    tokio::spawn(async move {
                        let reply = match server.answer(&peer, &request.body).await {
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
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
    /// Follow the roster: new devices are answered without a restart.
    async fn follow(self: Arc<Self>) -> Result<()> {
        let mut attended = HashMap::<Id, tokio::task::JoinHandle<()>>::new();
        let mut online = BTreeMap::new();
        let mut full = false;
        loop {
            attended.retain(|_, task| !task.is_finished());
            let own = self.node.snapshot()?.id;
            for device in self.node.devices()? {
                let id = Id::parse(&device.id)?;
                let path = device
                    .online
                    .then_some(if device.relayed { "relay" } else { "direct" });
                if online.insert(id, path).flatten() != path {
                    match path {
                        Some(path) => eprintln!("{} is connected ({path}).", device.name),
                        None => eprintln!("{} is offline.", device.name),
                    }
                }
                if !self.admits(id) || attended.contains_key(&id) {
                    continue;
                }
                if attended.len() >= SERVED {
                    if !std::mem::replace(&mut full, true) {
                        eprintln!(
                            "Answering the first {SERVED} devices. Choose others with --allow."
                        );
                    }
                    continue;
                }
                if let Ok(peer) = self.node.net.peer(id) {
                    attended.insert(id, tokio::spawn(self.clone().attend(peer, control(&own))));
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
    let node = Node::open(home).await?;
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
    let server = Arc::new(Server {
        node,
        up,
        allowed,
        arrivals: Mutex::default(),
    });
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(server.clone().follow());
    for (listener, forward) in listeners {
        tasks.spawn(server.clone().forward(listener, forward));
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
    // Tell other devices at once instead of leaving them to a timeout.
    let _ = server.node.net.shutdown().await;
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

#[cfg(unix)]
impl Server {
    /// Run commands from this user. The folder keeps everyone else out.
    async fn listen(self: Arc<Self>, listener: UnixListener) -> Result<()> {
        loop {
            let (stream, _) = listener.accept().await?;
            let server = self.clone();
            tokio::spawn(async move { server.command(stream).await });
        }
    }
    async fn command(self: Arc<Self>, stream: UnixStream) -> Result<()> {
        let (read, write) = stream.into_split();
        let mut lines = BufReader::new(read.take(1 << 20)).lines();
        let job: Job = serde_json::from_str(&lines.next_line().await?.ok_or(Error::Packet)?)?;
        let inviting = matches!(job, Job::Invite { .. });
        let (tx, answers) = tokio::sync::mpsc::channel(1);
        let mut console = Console::Remote(write, answers);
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

/// Hand a command to a running `leynet up`. False when none is running.
#[cfg(unix)]
pub async fn delegate(home: &Home, job: &Job) -> Result<bool> {
    if !home.exists() {
        return Ok(false);
    }
    home.check()?;
    let Ok(stream) = UnixStream::connect(home.socket()).await else {
        return Ok(false);
    };
    let (read, mut write) = stream.into_split();
    let mut line = serde_json::to_vec(job)?;
    line.push(b'\n');
    write.write_all(&line).await?;
    let mut lines = BufReader::new(read).lines();
    while let Some(line) = lines.next_line().await? {
        match serde_json::from_str(&line)? {
            Event::Done => return Ok(true),
            Event::Failed(reason) => return Err(Failure::Message(reason)),
            event => {
                show(&event);
                if matches!(event, Event::Confirm(_)) {
                    let text: &[u8] = if answer().await { b"yes\n" } else { b"no\n" };
                    write.write_all(text).await?;
                }
            }
        }
    }
    Err("leynet up stopped before it finished.".into())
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
            assert_eq!(file_name(name), Some(name));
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
            assert_eq!(file_name(name), None, "{name:?}");
        }
        assert_eq!(file_name(&"x".repeat(201)), None);
    }
    #[test]
    fn repeated_offers_resume_and_new_ones_never_overwrite() -> Result<()> {
        let inbox = tempfile::tempdir()?;
        std::fs::write(inbox.path().join("a.txt"), "kept")?;
        let mut arrivals = Arrivals::default();
        let id = Id::from_bytes([1; 8]);
        let first = arrivals.target(inbox.path(), id, "one", "a.txt")?;
        assert_eq!(first, inbox.path().join("a (2).txt"));
        assert_eq!(arrivals.target(inbox.path(), id, "one", "a.txt")?, first);
        assert_eq!(
            arrivals.target(inbox.path(), id, "two", "a.txt")?,
            inbox.path().join("a (3).txt")
        );
        // Another device cannot claim an offer by repeating its token.
        assert_ne!(
            arrivals.target(inbox.path(), Id::from_bytes([2; 8]), "one", "a.txt")?,
            first
        );
        Ok(())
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
}
