//! A native application for the live tests of the browser package. It knows
//! nothing about browsers and uses only the application API, like any other app.
//!
//! `crates/leynet-wasm/ts/native.test.mjs` starts it (`infra/scripts/check-wasm.py`).
//! Each line on standard input is a number and a command. The answer is one line
//! on standard output with that number, then `ok` and a result or `error` and a
//! code. Commands run at the same time.

use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use leynet_host::{
    Error, HostConfig, LeyNet, MemoryStorage, MessageChannel, PairCode, Peer, Request, Result,
    TransferControl, TransferReceipt,
    identity::{Id, Identity},
    mesh::Access,
};
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, watch};

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [endpoint, namespace] = args.as_slice() else {
        eprintln!("usage: wasm_application <meeting_endpoint> <namespace>");
        return Err(Error::Configuration);
    };
    let network = LeyNet::builder()
        .identity(Identity::generate()?)
        .namespace(namespace)
        .meeting(endpoint)
        .offline_window(Duration::ZERO)
        .storage(MemoryStorage::default())
        .config(HostConfig {
            stun: Some(String::new()),
            ..HostConfig::default()
        })
        .build()
        .await?;
    let folder = tempfile::tempdir()?;
    let app = App {
        network: network.clone(),
        peer: watch::channel(None).0.into(),
        cancelled: watch::channel(0).0.into(),
        folder: folder.path().to_owned(),
    };

    let (tell, mut lines) = mpsc::unbounded_channel();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines().map_while(|line| line.ok()) {
            if tell.send(line).is_err() {
                break;
            }
        }
    });
    while let Some(line) = lines.recv().await {
        let app = app.clone();
        tokio::spawn(async move {
            let mut words = line.split(' ');
            let number = words.next().unwrap_or_default();
            let words: Vec<&str> = words.collect();
            match app.run(&words).await {
                Ok(result) => println!("{number} ok {result}"),
                Err(error) => println!("{number} error {}", error.code()),
            }
        });
    }
    network.shutdown().await
}

#[derive(Clone)]
struct App {
    network: LeyNet,
    peer: Arc<watch::Sender<Option<Peer>>>,
    /// How many calls the other side has given up.
    cancelled: Arc<watch::Sender<usize>>,
    folder: PathBuf,
}

/// The content of a test file, as in the JavaScript test.
fn content(size: usize, seed: usize) -> Vec<u8> {
    let byte = |i: usize| (i * 41 + seed) ^ (i >> 8) ^ ((i >> 16) * 13);
    (0..size).map(|i| byte(i) as u8).collect()
}

fn number(word: &str) -> Result<usize> {
    word.parse().map_err(|_| Error::Configuration)
}

fn receipt(receipt: TransferReceipt) -> String {
    format!("{} {}", receipt.bytes, receipt.resumed_from)
}

impl App {
    async fn run(&self, words: &[&str]) -> Result<String> {
        match *words {
            // Pairing. Either side can issue the code.
            ["invite"] => {
                let code = self.network.invite().await?;
                let app = self.clone();
                tokio::spawn(async move {
                    if let Ok(peer) = app.network.accept().await {
                        app.peer.send_replace(Some(peer));
                    }
                });
                Ok(code.expose().into())
            }
            ["pair", code] => {
                let code = PairCode::parse(code.into())?;
                let peer = self.network.pair(code).await?;
                let id = peer.id().text();
                self.peer.send_replace(Some(peer));
                Ok(id)
            }
            ["peer"] => Ok(self.peer().await?.id().text()),
            ["id"] => Ok(self.network.snapshot()?.id),
            ["status", id] => {
                let peer = self.network.peer(Id::parse(id)?)?;
                Ok(if peer.status()?.online {
                    "online"
                } else {
                    "waiting"
                }
                .into())
            }
            ["revoke", id] => self
                .network
                .revoke(Id::parse(id)?)
                .await
                .map(|()| String::new()),
            ["packets-only", id] => self
                .network
                .set_member(Id::parse(id)?, "Packets", Access::Packets)
                .await
                .map(|()| String::new()),

            // Channels. This side opens them like the other one, or listens.
            ["echo", kind, name] => echo(self.open(kind, name).await?).await,
            ["echo-peer", id, name] => {
                let peer = self.network.peer(Id::parse(id)?)?;
                echo(peer.channel(name).open().await?).await
            }
            ["listen", name] => {
                let id = self.peer().await?.id();
                let mut listener = self.network.listen(name).allow([id]);
                echo(listener.accept_when_ready().await?).await
            }
            ["say", kind, name, text] => {
                let channel = self.open(kind, name).await?;
                channel.send(text).await?;
                let answer = channel.receive().await?;
                channel.close().await;
                Ok(String::from_utf8_lossy(&answer).into_owned())
            }

            // Files.
            ["send-file", name, size, seed] => {
                let source = self.folder.join(format!("{name}.source"));
                std::fs::write(&source, content(number(size)?, number(seed)?))?;
                let peer = self.peer().await?;
                peer.send_file(name, source).await.map(receipt)
            }
            ["receive-file", name, size, seed] => {
                let (target, size) = (self.folder.join(name), number(size)?);
                let peer = self.peer().await?;
                let done = peer.receive_file(name, &target, size as u64).await?;
                if std::fs::read(target)? != content(size, number(seed)?) {
                    return Err(Error::Packet);
                }
                Ok(receipt(done))
            }
            // How much of a file an unfinished transfer has stored.
            ["partial", name, size, seed] => {
                let digest = Sha256::digest(content(number(size)?, number(seed)?));
                let target = self.folder.join(name);
                let id = self.peer().await?.id();
                let part = TransferControl::partial_path(id, &target, &digest.into())?;
                Ok(length(&part).to_string())
            }

            // Services.
            ["serve", name] => {
                let id = self.peer().await?.id();
                let mut service = self.network.serve(name).allow([id]);
                loop {
                    let request = service.accept().await?;
                    tokio::spawn(answer(request, self.cancelled.clone()));
                }
            }
            ["cancelled", count] => {
                let count = number(count)?;
                let mut cancelled = self.cancelled.subscribe();
                let done = cancelled.wait_for(|n| *n >= count).await;
                done.map(|n| n.to_string()).map_err(|_| Error::State)
            }
            // Several calls at the same time, with one answer for each.
            ["call", name, ref requests @ ..] => {
                let service = self.peer().await?.service_client(name).await?;
                let calls = requests.iter().map(async |&request| {
                    let mut pages = service.call(request, Duration::from_secs(60)).await?;
                    let mut all = Vec::new();
                    while let Some(page) = pages.next().await? {
                        all.push(String::from_utf8_lossy(&page).into_owned());
                    }
                    Ok::<_, Error>(all.join(","))
                });
                Ok(futures_util::future::try_join_all(calls).await?.join(" "))
            }

            // The network goes away and comes back.
            ["suspend"] => self.network.suspend().await.map(|()| String::new()),
            ["resume"] => self.network.resume().await.map(|()| String::new()),
            _ => Err(Error::Configuration),
        }
    }

    /// The device that paired with this one, once there is one.
    async fn peer(&self) -> Result<Peer> {
        let mut paired = self.peer.subscribe();
        let peer = paired.wait_for(Option::is_some).await;
        peer.map_err(|_| Error::State)?.clone().ok_or(Error::State)
    }

    async fn open(&self, kind: &str, name: &str) -> Result<MessageChannel> {
        let peer = self.peer().await?;
        let updates = || peer.channel(name).unreliable();
        match kind {
            "messages" => peer.channel(name).open().await,
            "service" => peer.service(name).open().await,
            "stream" => peer.open_stream(name, 3).await,
            "datagram" => updates().open().await,
            "sequenced" => updates().sequenced().open().await,
            "latest" => updates().latest_only().open().await,
            _ => Err(Error::Configuration),
        }
    }
}

fn length(path: &Path) -> u64 {
    std::fs::metadata(path).map_or(0, |file| file.len())
}

/// Sends every message back until the other side closes the channel. Returns
/// how many there were.
async fn echo(channel: MessageChannel) -> Result<String> {
    let mut count = 0;
    loop {
        let message = match channel.receive_message().await {
            Ok(message) => message,
            // An idle channel goes on after a change of the path.
            Err(Error::State) => continue,
            Err(_) => return Ok(count.to_string()),
        };
        count += 1;
        // The other side does not wait for the answer to its last updates. If the
        // channel has ended, the next receive says so.
        let _ = channel.send_on(message.stream_id, message.payload).await;
    }
}

async fn answer(mut request: Request, cancelled: Arc<watch::Sender<usize>>) -> Result<()> {
    let text = String::from_utf8_lossy(&request.body).into_owned();
    match text.split_once('-') {
        Some(("count", pages)) => {
            for page in 0..number(pages)? {
                request.chunk(page.to_string()).await?;
            }
            request.finish().await
        }
        // Dropping an unfinished request reports a failure.
        Some(("fail", _)) => Ok(()),
        Some(("wait", _)) => {
            request.cancelled().await;
            cancelled.send_modify(|n| *n += 1);
            Ok(())
        }
        Some(("slow", milliseconds)) => {
            let time = Duration::from_millis(number(milliseconds)? as u64);
            tokio::time::sleep(time).await;
            request.respond("done").await
        }
        _ => request.respond(text).await,
    }
}
