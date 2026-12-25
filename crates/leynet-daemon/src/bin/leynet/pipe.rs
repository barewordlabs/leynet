//! Composable cross-machine authenticated pipes (`leynet pipe`).
//!
//! If `leynet up` holds the network on this device, the command reaches the
//! other device through it, over the connection that other commands use too.

use std::collections::BTreeSet;
use std::future::Future;
use std::io::{self, ErrorKind, IsTerminal, Read, Write};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use leynet_host::{Error, Peer, mesh::Status};
use serde::{Deserialize, Serialize};
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, DuplexStream,
    ReadBuf,
};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::home::Home;
use crate::jobs::{Console, Event, Job, show};
use crate::node::Node;
use crate::serve::{Connection, LEFT, hand_over};
use crate::{Failure, Result, tunnel};

/// Maximum JSON payload for pipe control RPC messages.
const MAX_PIPE_MSG: usize = 512;
/// How long to wait for `--allow` or member directory resolution.
const DIRECTORY_WAIT: Duration = Duration::from_secs(15);
/// How long an initiator retries opening the remote pipe service.
const CONNECT_WAIT: Duration = Duration::from_secs(20);
/// Per-attempt timeout for the `PipeOpen` RPC call.
const RPC_TIMEOUT: Duration = Duration::from_secs(15);
/// Time to tell the other device that a pipe broke.
const FAREWELL: Duration = Duration::from_secs(2);
/// Most bytes in one piece, and how many wait between two steps.
const PIECE: usize = 32 << 10;
const WAITING: usize = 64 << 10;
/// Between a command and `leynet up`, each piece has its length in front. These
/// two say something else: no more bytes follow, or all that came are written.
const END: u32 = 0;
const WRITTEN: u32 = u32::MAX;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
struct PipeOpen {
    stream: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "status", deny_unknown_fields)]
enum PipeReply {
    Ready {},
    Refused { reason: String },
}

fn valid_pipe_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn pipe_service_name(peer_id: &str, name: &str) -> String {
    format!("leynet.pipe.v1.{peer_id}.{name}")
}

fn pipe_channel_name(name: &str) -> String {
    format!("leynet.pipe.{name}")
}

fn sanitize_reason(reason: &str) -> String {
    let clean: String = reason
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect();
    if clean.is_empty() {
        "The remote device refused the pipe.".into()
    } else {
        clean
    }
}

fn decode_open(body: &[u8]) -> std::result::Result<PipeOpen, String> {
    if body.len() > MAX_PIPE_MSG {
        return Err("Pipe request exceeds size limit.".into());
    }
    let open: PipeOpen =
        serde_json::from_slice(body).map_err(|_| "Malformed pipe request.".to_owned())?;
    if open.stream == 0 {
        return Err("Pipe stream ID must be nonzero.".into());
    }
    Ok(open)
}

fn decode_reply(body: &[u8]) -> Result<PipeReply> {
    if body.len() > MAX_PIPE_MSG {
        return Err(Error::Packet.into());
    }
    Ok(serde_json::from_slice(body)?)
}

fn random_stream_id() -> Result<u32> {
    let mut id = [0u8; 4];
    getrandom::fill(&mut id).map_err(|_| Error::Entropy)?;
    Ok(u32::from_be_bytes(id) | 1)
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

async fn find_with_wait(node: &Node, wanted: &str, limit: Duration) -> Result<(Peer, Status)> {
    let end = Instant::now() + limit;
    loop {
        match node.find(wanted) {
            Ok(found) => return Ok(found),
            Err(e) => {
                // The owner already holds the authoritative roster locally.
                let is_owner = node.snapshot().ok().and_then(|s| s.owner) == Some(true);
                if is_owner || Instant::now() >= end {
                    return Err(e);
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn send_reply(request: leynet_host::Request, reply: &PipeReply) -> Result<()> {
    let data = serde_json::to_vec(reply)?;
    request.respond(data).await?;
    Ok(())
}

/// Why this side of a pipe broke.
#[derive(Clone, Default)]
struct Fault(Arc<Mutex<Option<io::Error>>>);

impl Fault {
    fn set(&self, e: io::Error) {
        if let Ok(mut first) = self.0.lock() {
            first.get_or_insert(e);
        }
    }
    fn take(&self) -> Option<io::Error> {
        self.0.lock().ok()?.take()
    }
}

/// Bytes for the other device. An end that nobody announced is an error, so
/// that half a file never looks complete.
struct Input {
    bytes: DuplexStream,
    ended: Arc<AtomicBool>,
}

impl AsyncRead for Input {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.remaining();
        ready!(Pin::new(&mut self.bytes).poll_read(cx, buf))?;
        if before > 0 && buf.remaining() == before && !self.ended.load(Ordering::Acquire) {
            return Poll::Ready(Err(ErrorKind::UnexpectedEof.into()));
        }
        Poll::Ready(Ok(()))
    }
}

/// Bytes from the other device. It only hears that all of them arrived when
/// `written` says so.
struct Output {
    bytes: DuplexStream,
    written: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send>>>,
}

impl AsyncWrite for Output {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.bytes).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.bytes).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut self.bytes).poll_shutdown(cx))?;
        if let Some(written) = &mut self.written {
            let result = ready!(written.as_mut().poll(cx));
            self.written = None;
            return Poll::Ready(result);
        }
        Poll::Ready(Ok(()))
    }
}

/// Standard input and output of this command. The task ends when all output
/// that will come is written.
fn terminal(fault: &Fault) -> (Input, Output, JoinHandle<()>) {
    let (done, finished) = watch::channel(false);
    let (bytes, from_peer) = tokio::io::duplex(WAITING);
    let (runtime, broken) = (tokio::runtime::Handle::current(), fault.clone());
    let writing = tokio::task::spawn_blocking(move || match print(&runtime, from_peer) {
        Ok(()) => drop(done.send_replace(true)),
        Err(e) => broken.set(e),
    });
    let mut all = finished.clone();
    let written = async move {
        let all = all.wait_for(|done| *done).await;
        all.map(drop).map_err(|_| ErrorKind::BrokenPipe.into())
    };
    let output = Output {
        bytes,
        written: Some(Box::pin(written)),
    };

    let (to_peer, bytes) = tokio::io::duplex(WAITING);
    let ended = Arc::new(AtomicBool::new(false));
    tokio::spawn(feed(to_peer, ended.clone(), finished, fault.clone()));
    (Input { bytes, ended }, output, writing)
}

fn print(runtime: &tokio::runtime::Handle, mut from: DuplexStream) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    let mut piece = vec![0; PIECE];
    loop {
        let n = runtime.block_on(from.read(&mut piece))?;
        stdout.write_all(&piece[..n])?;
        stdout.flush()?;
        if n == 0 {
            return Ok(());
        }
    }
}

async fn feed(
    mut to: DuplexStream,
    ended: Arc<AtomicBool>,
    mut finished: watch::Receiver<bool>,
    fault: Fault,
) {
    let (pieces, mut read) = mpsc::channel(1);
    // Nothing interrupts a read, so nobody waits for this thread to end.
    std::thread::spawn(move || {
        let mut stdin = io::stdin().lock();
        loop {
            let mut piece = vec![0; PIECE];
            let read = match stdin.read(&mut piece) {
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                read => read.map(|n| {
                    piece.truncate(n);
                    piece
                }),
            };
            let last = read.as_ref().map_or(true, Vec::is_empty);
            if pieces.blocking_send(read).is_err() || last {
                return;
            }
        }
    });
    // A terminal never ends by itself. Nobody should have to press Ctrl-D once
    // the other device has sent everything.
    let typed = io::stdin().is_terminal();
    loop {
        let piece = tokio::select! {
            piece = read.recv() => piece,
            _ = finished.wait_for(|done| *done), if typed => Some(Ok(Vec::new())),
        };
        match piece {
            Some(Ok(piece)) if piece.is_empty() => {
                ended.store(true, Ordering::Release);
                let _ = to.shutdown().await;
                return;
            }
            Some(Ok(piece)) => {
                if to.write_all(&piece).await.is_err() {
                    return;
                }
            }
            Some(Err(e)) => return fault.set(e),
            None => return,
        }
    }
}

/// Carries both directions until they have ended. If `gone` completes first,
/// the other device hears that the pipe broke.
async fn bridge(
    found: &Found,
    name: &str,
    (input, output): (Input, Output),
    gone: impl Future<Output = ()> + Send,
) -> std::result::Result<(), Error> {
    let (tell, told) = oneshot::channel::<()>();
    let broken = async {
        let _ = told.await;
    };
    let (peer, channel) = (found.peer.clone(), pipe_channel_name(name));
    let work = tunnel::run_until(peer, &channel, found.stream, input, output, broken);
    let end = async {
        gone.await;
        let _ = tell.send(());
        tokio::time::sleep(FAREWELL).await;
    };
    tokio::select! {
        result = work => result,
        () = end => Err(Error::Cancelled),
    }
}

fn explained(result: std::result::Result<(), Error>) -> Result<()> {
    result.map_err(|e| match e {
        Error::Cancelled => "The other device ended the pipe before it was complete.".into(),
        e => e.into(),
    })
}

/// A device at the other end, which has agreed to a pipe.
struct Found {
    peer: Peer,
    stream: u32,
    _listening: Option<Listening>,
}

/// Keeps the name, and goes on answering the device that has the pipe.
struct Listening {
    answers: Option<JoinHandle<()>>,
    names: Arc<Mutex<BTreeSet<String>>>,
    name: String,
}

impl Listening {
    fn new(node: &Node, name: &str) -> Result<Self> {
        let mut names = node.pipes.lock().map_err(|_| Error::State)?;
        if !names.insert(name.to_owned()) {
            return Err(Failure::Message(format!(
                "Pipe '{name}' is already waiting or in use on this device."
            )));
        }
        Ok(Self {
            answers: None,
            names: node.pipes.clone(),
            name: name.to_owned(),
        })
    }
}

impl Drop for Listening {
    fn drop(&mut self) {
        if let Some(answers) = &self.answers {
            answers.abort();
        }
        if let Ok(mut names) = self.names.lock() {
            names.remove(&self.name);
        }
    }
}

async fn listen(node: &Node, wish: &Wish, console: &mut Console) -> Result<Found> {
    let Wish { name, allow, .. } = wish;
    let mut listening = Listening::new(node, name)?;
    let mut allowed = BTreeSet::new();
    for device in allow {
        let end = Instant::now() + DIRECTORY_WAIT;
        let peer = loop {
            match node.find(device) {
                Ok((peer, _)) => break peer,
                Err(e) if Instant::now() >= end => return Err(e),
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        };
        allowed.insert(peer.id());
    }

    let own = loop {
        let snapshot = node.snapshot()?;
        if snapshot.owner.is_some() {
            break snapshot.id;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };

    let _ = node.grants.sweep_expired(&node.net).await;
    let _ = crate::grants::sync_once(node).await;
    let service_name = pipe_service_name(&own, name);
    let services = node.net.serve(&service_name);
    let mut services = if allowed.is_empty() {
        services.allow_members()
    } else {
        services.allow(allowed.iter().copied())
    };
    let capability = format!("pipe:{name}");

    let note = format!("Listening for pipe '{name}' as {own}...");
    console.emit(Event::Note(note)).await?;

    let (first_request, peer, stream) = loop {
        let request = match services.accept().await {
            Ok(request) => request,
            Err(_) => {
                node.net.snapshot()?;
                tokio::time::sleep(Duration::from_millis(250)).await;
                continue;
            }
        };
        let peer = request.peer().clone();
        if !allowed.is_empty() && !allowed.contains(&peer.id()) {
            let _ = send_reply(
                request,
                &PipeReply::Refused {
                    reason: "That device is not allowed to use this pipe.".into(),
                },
            )
            .await;
            continue;
        }
        if let Err(err) = node.grants.check(peer.id(), &capability) {
            let _ = send_reply(
                request,
                &PipeReply::Refused {
                    reason: err.to_string(),
                },
            )
            .await;
            continue;
        }
        match decode_open(&request.body) {
            Ok(open) => break (request, peer, open.stream),
            Err(reason) => {
                let _ = send_reply(request, &PipeReply::Refused { reason }).await;
            }
        }
    };

    // Reply concurrently with opening the data stream and keep answering
    // idempotent retries of the same `(peer, stream)` while active. This
    // avoids deadlocking if the initiator drops the RPC client before the
    // server sees the END ack, or retries `PipeOpen` after a path switch.
    let active_peer = peer.id();
    listening.answers = Some(tokio::spawn(async move {
        let _ = send_reply(first_request, &PipeReply::Ready {}).await;
        loop {
            let Ok(request) = services.accept().await else {
                break;
            };
            let retry_same = request.peer().id() == active_peer
                && decode_open(&request.body).is_ok_and(|open| open.stream == stream);
            let reply = if retry_same {
                PipeReply::Ready {}
            } else {
                PipeReply::Refused {
                    reason: "This pipe is already in use.".into(),
                }
            };
            let _ = send_reply(request, &reply).await;
        }
    }));
    Ok(Found {
        peer,
        stream,
        _listening: Some(listening),
    })
}

async fn request_open(
    node: &Node,
    peer: &Peer,
    status: &Status,
    name: &str,
    stream: u32,
) -> Result<()> {
    let service_name = pipe_service_name(&status.id, name);
    let payload = serde_json::to_vec(&PipeOpen { stream })?;
    let end = Instant::now() + CONNECT_WAIT;

    loop {
        node.online(peer, &status.name).await?;
        let remaining = end.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Failure::Message(format!(
                "{} is not listening for pipe '{name}'.",
                status.name
            )));
        }

        let attempt = async {
            let client = tokio::time::timeout_at(end, peer.service_client(&service_name))
                .await
                .map_err(|_| Failure::Network(Error::ServiceUnavailable))??;
            let call_timeout = remaining.min(RPC_TIMEOUT);
            let mut responses = client.call(&payload, call_timeout).await?;
            let data = responses.next().await?.ok_or(Error::Packet)?;
            while responses.next().await?.is_some() {}
            drop(responses);
            drop(client);
            decode_reply(&data)
        };

        match attempt.await {
            Ok(PipeReply::Ready {}) => return Ok(()),
            Ok(PipeReply::Refused { reason }) => {
                return Err(Failure::Message(sanitize_reason(&reason)));
            }
            Err(e) if e.passing() && Instant::now() < end => {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            Err(Failure::Network(Error::ServiceUnavailable | Error::Unavailable)) => {
                return Err(Failure::Message(format!(
                    "{} is not listening for pipe '{name}'.",
                    status.name
                )));
            }
            Err(e) => return Err(e),
        }
    }
}

async fn reach(node: &Node, wanted: &str, name: &str) -> Result<Found> {
    let (peer, status) = find_with_wait(node, wanted, DIRECTORY_WAIT).await?;
    node.online(&peer, &status.name).await?;
    let stream = random_stream_id()?;
    request_open(node, &peer, &status, name, stream).await?;
    Ok(Found {
        peer,
        stream,
        _listening: None,
    })
}

/// What a `leynet pipe` command asks for. Without a device it waits for one.
pub struct Wish {
    pub peer: Option<String>,
    pub name: String,
    pub allow: Vec<String>,
}

async fn find(node: &Node, wish: &Wish, console: &mut Console) -> Result<Found> {
    if !valid_pipe_name(&wish.name) {
        return Err("Invalid pipe name: use 1 to 32 lowercase letters, digits, or '-'.".into());
    }
    match &wish.peer {
        Some(peer) => reach(node, peer, &wish.name).await,
        None => listen(node, wish, console).await,
    }
}

/// Runs the pipe on a network that this command opened.
async fn alone(node: &Node, wish: &Wish) -> Result<()> {
    let mut console = Console::Terminal;
    let found = tokio::select! {
        found = find(node, wish, &mut console) => found?,
        () = stopped() => return Err(STOPPED.into()),
    };
    let fault = Fault::default();
    let (input, output, writing) = terminal(&fault);
    let mut interrupted = false;
    let gone = async {
        stopped().await;
        interrupted = true;
    };
    let result = bridge(&found, &wish.name, (input, output), gone).await;
    if interrupted {
        return Err(STOPPED.into());
    }
    let _ = writing.await;
    fault.take().map_or(explained(result), |e| Err(e.into()))
}

async fn event(read: &mut (impl AsyncRead + Unpin + Send)) -> Result<Event> {
    // Read no further than the line, because bytes of the pipe can follow it.
    let mut line = Vec::new();
    while line.last() != Some(&b'\n') {
        if line.len() >= PIECE {
            return Err(Error::Packet.into());
        }
        line.push(read.read_u8().await?);
    }
    Ok(serde_json::from_slice(&line)?)
}

async fn send_piece(write: &mut (impl AsyncWrite + Unpin), piece: &[u8]) -> io::Result<()> {
    // It fits, because no piece is longer than PIECE.
    write.write_u32(piece.len() as u32).await?;
    write.write_all(piece).await
}

/// Runs the pipe through `leynet up`, which holds the network.
async fn through((mut read, mut write): Connection) -> Result<()> {
    loop {
        match event(&mut read).await? {
            Event::Open => break,
            Event::Failed(reason) => return Err(Failure::Message(reason)),
            event => show(&event),
        }
    }
    let fault = Fault::default();
    let (mut input, mut output, writing) = terminal(&fault);
    let (tell, mut told) = oneshot::channel();
    let sending = async {
        let mut piece = vec![0; PIECE];
        let (mut open, mut writing) = (true, true);
        while open || writing {
            tokio::select! {
                read = input.read(&mut piece), if open => {
                    let n = read?;
                    if send_piece(&mut write, &piece[..n]).await.is_err() {
                        break;
                    }
                    open = n > 0;
                }
                _ = &mut told, if writing => {
                    if write.write_u32(WRITTEN).await.is_err() {
                        break;
                    }
                    writing = false;
                }
            }
        }
        // The other half finds out how it ended.
        std::future::pending::<io::Result<()>>().await
    };
    let receiving = async {
        let mut piece = vec![0; PIECE];
        loop {
            let n = read.read_u32().await? as usize;
            let piece = piece.get_mut(..n).ok_or(Error::Packet)?;
            if piece.is_empty() {
                break;
            }
            read.read_exact(piece).await?;
            output.write_all(piece).await?;
        }
        output.shutdown().await?;
        let _ = tell.send(());
        match event(&mut read).await? {
            Event::Done => Ok(()),
            Event::Failed(reason) => Err(Failure::Message(reason)),
            _ => Err(Error::Packet.into()),
        }
    };
    let result = tokio::select! {
        result = receiving => result,
        result = sending => result.map_err(Failure::from),
    };
    // What arrived is written, also if the pipe broke.
    drop(output);
    let _ = writing.await;
    match fault.take() {
        Some(e) => Err(e.into()),
        None => result,
    }
}

/// Runs a pipe for a command at the other end of this connection.
pub async fn host<R>(
    node: &Node,
    wish: &Wish,
    mut read: BufReader<R>,
    mut console: Console,
) -> Result<()>
where
    R: AsyncRead + Send + Unpin,
{
    let found = tokio::select! {
        found = find(node, wish, &mut console) => found,
        // It sends nothing yet, so it was interrupted.
        _ = read.fill_buf() => return Ok(()),
    };
    let found = match found {
        Ok(found) => found,
        Err(e) => return console.emit(Event::Failed(e.to_string())).await,
    };
    console.emit(Event::Open).await?;
    let Console::Remote(mut write, answers) = console else {
        return Err(Error::State.into());
    };

    let (mut to_peer, bytes) = tokio::io::duplex(WAITING);
    let ended = Arc::new(AtomicBool::new(false));
    let input = Input {
        bytes,
        ended: ended.clone(),
    };
    let (confirm, confirmed) = oneshot::channel::<()>();
    let taking = async move {
        let (mut piece, mut confirm) = (vec![0; PIECE], Some(confirm));
        // It only returns if the command is gone or makes no sense.
        while let Ok(n) = read.read_u32().await {
            match n {
                WRITTEN => {
                    if let Some(confirm) = confirm.take() {
                        let _ = confirm.send(());
                    }
                }
                _ if ended.load(Ordering::Acquire) => return,
                END => {
                    ended.store(true, Ordering::Release);
                    let _ = to_peer.shutdown().await;
                }
                n => {
                    let Some(piece) = piece.get_mut(..n as usize) else {
                        return;
                    };
                    if read.read_exact(piece).await.is_err()
                        || to_peer.write_all(piece).await.is_err()
                    {
                        return;
                    }
                }
            }
        }
    };
    let (bytes, mut from_peer) = tokio::io::duplex(WAITING);
    let written = async { confirmed.await.map_err(|_| ErrorKind::BrokenPipe.into()) };
    let output = Output {
        bytes,
        written: Some(Box::pin(written)),
    };
    let giving = async move {
        let mut piece = vec![0; PIECE];
        loop {
            let n = from_peer.read(&mut piece).await?;
            send_piece(&mut write, &piece[..n]).await?;
            if n == 0 {
                return Ok::<_, io::Error>(write);
            }
        }
    };
    let (result, given) = tokio::join!(bridge(&found, &wish.name, (input, output), taking), giving);
    let end = match explained(result) {
        Ok(()) => Event::Done,
        Err(e) => Event::Failed(e.to_string()),
    };
    Console::Remote(given?, answers).emit(end).await
}

const STOPPED: &str = "Stopped.";

pub async fn run(
    home: &Home,
    peer: Option<String>,
    name: String,
    listen: bool,
    allow: Vec<String>,
) -> Result<()> {
    if listen && peer.is_some() {
        return Err("Cannot specify a device when using --listen.".into());
    }
    if !listen && !allow.is_empty() {
        return Err("--allow can only be used with --listen.".into());
    }
    if !listen && peer.as_ref().is_none_or(String::is_empty) {
        return Err("Specify a device name or ID, or pass --listen.".into());
    }
    let job = Job::Pipe {
        peer: peer.clone(),
        name: name.clone(),
        allow: allow.clone(),
    };
    if let Some(connection) = hand_over(home, &job).await? {
        return tokio::select! {
            result = through(connection) => result.map_err(|e| match e {
                Failure::Io(e) if e.kind() == ErrorKind::UnexpectedEof => LEFT.into(),
                e => e,
            }),
            () = stopped() => Err(STOPPED.into()),
        };
    }
    let node = Node::open(home).await?;
    let result = alone(&node, &Wish { peer, name, allow }).await;
    node.close().await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_pipe_name_checks_length_and_charset() {
        assert!(valid_pipe_name("default"));
        assert!(valid_pipe_name("a"));
        assert!(valid_pipe_name("backup-2026"));
        assert!(valid_pipe_name(&"a".repeat(32)));

        assert!(!valid_pipe_name(""));
        assert!(!valid_pipe_name(&"a".repeat(33)));
        assert!(!valid_pipe_name("Backup"));
        assert!(!valid_pipe_name("my_pipe"));
        assert!(!valid_pipe_name("a.b"));
        assert!(!valid_pipe_name("a/b"));
        assert!(!valid_pipe_name("a b"));
        assert!(!valid_pipe_name("a\0b"));
    }

    #[test]
    fn service_and_channel_names_match_protocol() {
        assert_eq!(
            pipe_service_name("0123456789abcdef", "backup"),
            "leynet.pipe.v1.0123456789abcdef.backup"
        );
        assert_eq!(pipe_channel_name("backup"), "leynet.pipe.backup");
    }

    #[test]
    fn decode_open_enforces_bounds_and_nonzero_stream() {
        let ok = serde_json::to_vec(&PipeOpen { stream: 7 }).unwrap();
        assert_eq!(decode_open(&ok), Ok(PipeOpen { stream: 7 }));

        let zero = serde_json::to_vec(&PipeOpen { stream: 0 }).unwrap();
        assert!(decode_open(&zero).is_err());

        let unknown = br#"{"stream":7,"extra":true}"#;
        assert!(decode_open(unknown).is_err());

        let oversized = vec![b' '; MAX_PIPE_MSG + 1];
        assert!(decode_open(&oversized).is_err());

        assert!(decode_open(b"not json").is_err());
    }

    #[test]
    fn decode_reply_enforces_bounds_and_sanitizes_reason() {
        let ready = serde_json::to_vec(&PipeReply::Ready {}).unwrap();
        assert_eq!(decode_reply(&ready).unwrap(), PipeReply::Ready {});

        let refused = serde_json::to_vec(&PipeReply::Refused {
            reason: "denied".into(),
        })
        .unwrap();
        assert_eq!(
            decode_reply(&refused).unwrap(),
            PipeReply::Refused {
                reason: "denied".into()
            }
        );

        let oversized = vec![b' '; MAX_PIPE_MSG + 1];
        assert!(decode_reply(&oversized).is_err());

        let unknown = br#"{"status":"ready","extra":1}"#;
        assert!(decode_reply(unknown).is_err());

        assert_eq!(sanitize_reason("bad\x1b[31m\n\0msg"), "bad[31mmsg");
        assert_eq!(sanitize_reason(&"x".repeat(300)).len(), 200);
        assert!(!sanitize_reason("\n\r\t").is_empty());
    }
}
