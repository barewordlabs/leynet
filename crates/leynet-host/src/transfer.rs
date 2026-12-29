//! Receiver-selected file destinations, bounded streaming, and explicit retry.
//! The final receipt is sent only after publication. No remote path is accepted.
use crate::{Error, MAX_MESSAGE, MessageChannel, Peer, Result};
use aws_lc_rs::digest;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{ErrorKind, Read, Seek, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::fs::{self, OpenOptions};

mod jobs;
pub use jobs::TransferJob;
pub(crate) use jobs::{details, targets, unfinished};
use tokio::sync::watch;
#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
pub struct TransferProgress {
    pub bytes: u64,
    pub total: u64,
    pub resumed_from: u64,
    pub published: bool,
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum Command {
    Run,
    Pause,
    Cancel,
}
type OfferRecorder = std::sync::Arc<dyn Fn([u8; 32]) -> Result<()> + Send + Sync>;
/// One control per transfer. Pause at chunk boundaries. Cancellation is terminal.
#[derive(Clone)]
pub struct TransferControl {
    prepared: Option<OfferRecorder>,
    command: watch::Sender<Command>,
    progress: watch::Sender<TransferProgress>,
}
impl Default for TransferControl {
    fn default() -> Self {
        Self {
            prepared: None,
            command: watch::channel(Command::Run).0,
            progress: watch::channel(TransferProgress::default()).0,
        }
    }
}
impl TransferControl {
    /// Persist the digest before touching the destination or its staging file.
    /// Runs on a blocking thread. Returning an error refuses the transfer.
    pub fn on_offer(
        mut self,
        record: impl Fn([u8; 32]) -> Result<()> + Send + Sync + 'static,
    ) -> Self {
        self.prepared = Some(std::sync::Arc::new(record));
        self
    }
    /// Exact staging path for a received offer. Only remove idle, unpublished partials.
    pub fn partial_path(
        sender: crate::identity::Id,
        path: &Path,
        digest: &[u8; 32],
    ) -> Result<PathBuf> {
        let name = path.file_name().ok_or(Error::Configuration)?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut key = Sha256::new();
        key.update(b"leynet/partial/v1");
        key.update(sender.as_bytes());
        key.update(digest);
        key.update(name.as_encoded_bytes());
        let stage = parent.join(format!(".leynet-{}.part", hex::encode(key.finalize())));
        Ok(stage)
    }

    fn set(&self, next: Command) {
        self.command.send_if_modified(|v| {
            if *v == Command::Cancel {
                return false;
            }
            *v = next;
            true
        });
    }
    pub fn pause(&self) {
        self.set(Command::Pause)
    }
    pub fn resume(&self) {
        self.set(Command::Run)
    }
    pub fn cancel(&self) {
        self.set(Command::Cancel)
    }
    pub fn progress(&self) -> watch::Receiver<TransferProgress> {
        self.progress.subscribe()
    }
    fn paused(&self) -> bool {
        *self.command.borrow() == Command::Pause
    }
    fn report(&self, total: u64, left: u64, resumed_from: u64) {
        self.progress.send_replace(TransferProgress {
            bytes: total - left,
            total,
            resumed_from,
            published: false,
        });
    }
    async fn checkpoint(&self, total: u64, left: u64, resumed_from: u64) -> Result<()> {
        self.report(total, left, resumed_from);
        let mut rx = self.command.subscribe();
        let command = *rx
            .wait_for(|v| *v != Command::Pause)
            .await
            .map_err(|_| Error::State)?;
        if command == Command::Cancel {
            return Err(Error::Cancelled);
        }
        Ok(())
    }
    async fn drive(
        &self,
        transfer: impl Future<Output = Result<TransferReceipt>>,
    ) -> Result<TransferReceipt> {
        let mut rx = self.command.subscribe();
        tokio::select! {biased;
            _=rx.wait_for(|v|*v==Command::Cancel)=>Err(Error::Cancelled),
            result=transfer=>{
                let receipt=result?;
                self.progress.send_replace(TransferProgress{bytes:receipt.bytes,total:receipt.bytes,resumed_from:receipt.resumed_from,published:true});
                Ok(receipt)
            }
        }
    }
}

const IDLE: Duration = Duration::from_secs(120);
/// How long to wait for an answer that may have got lost with the old path.
const SETTLE: Duration = Duration::from_secs(5);

/// The time that a peer needs to read this much of a file.
fn reading(bytes: u64) -> Duration {
    Duration::from_secs((bytes >> 24).min(86_400))
}

/// Both endpoints return the same receipt. Only the suffix after
/// `resumed_from` was transferred on this attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferReceipt {
    pub bytes: u64,
    pub resumed_from: u64,
    pub sha256: [u8; 32],
}

/// Another path can end the channel with [`Error::State`]. The files are as they
/// were, so another attempt can go on from there.
fn interrupted(error: Error) -> Error {
    match error {
        Error::State | Error::ServiceUnavailable => Error::Unavailable,
        error => error,
    }
}

async fn put(ch: &MessageChannel, record: impl AsRef<[u8]>) -> Result<()> {
    ch.send(record).await.map_err(interrupted)
}

/// The next message, and whether others got lost before it. What this end has
/// confirmed but not read is gone when the path changes.
async fn next_within(ch: &MessageChannel, limit: Duration) -> Result<(Vec<u8>, bool)> {
    let end = tokio::time::Instant::now() + limit;
    let mut lost = false;
    loop {
        let message = tokio::time::timeout_at(end, ch.receive_message()).await;
        match message.map_err(|_| Error::Unavailable)? {
            Ok(m) if m.stream_id == 1 => return Ok((m.payload, lost)),
            Ok(_) => return Err(Error::Packet),
            Err(Error::State) => lost = true,
            Err(e) => return Err(e),
        }
    }
}

fn number(bytes: &[u8]) -> Result<u64> {
    Ok(u64::from_be_bytes(
        bytes.try_into().map_err(|_| Error::Packet)?,
    ))
}

fn open_source(path: &Path) -> Result<File> {
    if !std::fs::symlink_metadata(path)?.is_file() {
        return Err(Error::Configuration);
    }
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags, open};
        // The path could now name a FIFO or symlink in place of the file.
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOFOLLOW;
        File::from(open(path, flags, Mode::empty()).map_err(std::io::Error::from)?)
    };
    #[cfg(not(unix))]
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(Error::Configuration);
    }
    Ok(file)
}

/// Work on a file, away from the threads that serve the network.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| Error::State)?
}

/// Bytes to read or hash in one go. A cancelled transfer stops after that.
const BLOCK: usize = 16 * MAX_MESSAGE;

/// A file with the digest of everything up to its position. The digest uses
/// the processor's own instructions, unlike the portable one for small inputs.
struct Hashed {
    file: File,
    hash: digest::Context,
}
impl Hashed {
    async fn prefix(mut file: File, mut length: u64) -> Result<Self> {
        file = blocking(move || {
            file.rewind()?;
            Ok(file)
        })
        .await?;
        let mut hashed = Self {
            file,
            hash: digest::Context::new(&digest::SHA256),
        };
        let mut buffer = vec![0; length.min(BLOCK as u64) as usize];
        while length > 0 {
            let n = length.min(BLOCK as u64) as usize;
            (hashed, buffer) = blocking(move || {
                hashed.file.read_exact(&mut buffer[..n])?;
                hashed.hash.update(&buffer[..n]);
                Ok((hashed, buffer))
            })
            .await?;
            length -= n as u64;
        }
        Ok(hashed)
    }
    async fn append(mut self, data: Vec<u8>) -> Result<Self> {
        blocking(move || {
            self.file.write_all(&data)?;
            self.hash.update(&data);
            Ok(self)
        })
        .await
    }
    fn digest(&self) -> Result<[u8; 32]> {
        let digest = self.hash.clone().finish();
        digest.as_ref().try_into().map_err(|_| Error::State)
    }
}

fn record(op: &[u8; 4], value: &[u8]) -> Vec<u8> {
    [op.as_slice(), value].concat()
}

/// What a record of this kind carries.
fn body(mut msg: Vec<u8>, op: &[u8; 4], size: usize) -> Result<Vec<u8>> {
    if msg.len() != size + 4 || !msg.starts_with(op) {
        return Err(Error::Packet);
    }
    msg.copy_within(4.., 0);
    msg.truncate(size);
    Ok(msg)
}

/// Whether nobody else can have seen or changed an unfinished file.
#[cfg(unix)]
async fn is_private(stage: &Path, meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    let others = meta.mode() & 0o077;
    meta.nlink() == 1 && (others == 0 || others & 0o022 == 0 && new_files_show(stage, others).await)
}

/// FAT and exFAT store no rights and show the same ones for every file. Then a new
/// private file has them as well, and they say nothing about this one.
#[cfg(unix)]
async fn new_files_show(stage: &Path, others: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    let probe = stage.with_extension("probe");
    let _ = fs::remove_file(&probe).await;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    let shown = match options.open(&probe).await {
        Ok(file) => file.metadata().await.map(|meta| meta.mode() & 0o077),
        Err(e) => Err(e),
    };
    let _ = fs::remove_file(&probe).await;
    shown.is_ok_and(|shown| shown == others)
}

/// Gives a complete file its name on a drive without hard links, such as one with
/// FAT or exFAT. All that is left there is to look first. An empty file that holds the
/// name would have to go as well, and a crash in between would leave it for good.
async fn take_name(stage: &Path, destination: &Path) -> Result<()> {
    match fs::symlink_metadata(destination).await {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(fs::rename(stage, destination).await?),
        Err(e) => Err(e.into()),
        Ok(_) => Err(Error::State),
    }
}

/// What the receiver says to a record of the sender.
enum Answer {
    Body(Vec<u8>),
    /// It has the whole file in its place.
    Published,
    /// The record or its answer got lost with the old path, or the receiver has
    /// started over and waits for an offer.
    Lost,
}

/// Send a record and wait for an answer of this kind, or for the `receipt`. The
/// receiver reads or writes `bytes` of a file before.
async fn ask(
    ch: &MessageChannel,
    question: Vec<u8>,
    (op, size): (&[u8; 4], usize),
    bytes: u64,
    receipt: &[u8],
) -> Result<Answer> {
    // The path can also change right after the record has arrived.
    let start = ch.stats()?.reconnects;
    put(ch, question).await?;
    let answer = async {
        loop {
            let msg = match ch.receive_message().await {
                Err(Error::State) => return Ok(Answer::Lost),
                msg => msg?,
            };
            if msg.stream_id == 1 && msg.payload == receipt {
                return Ok(Answer::Published);
            }
            if msg.payload.starts_with(op) {
                return body(msg.payload, op, size).map(Answer::Body);
            }
            // Only the answers to an earlier offer can still be on their way.
            if ![b"LFO1", b"LFA1"]
                .iter()
                .any(|op| msg.payload.starts_with(*op))
            {
                return Err(Error::Packet);
            }
        }
    };
    let forgotten = async {
        while ch.stats().is_ok_and(|s| s.reconnects == start) {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        tokio::time::sleep(SETTLE + reading(bytes)).await;
    };
    tokio::select! {
        biased;
        answer = tokio::time::timeout(IDLE + reading(bytes), answer) => {
            answer.map_err(|_| Error::Unavailable)?
        }
        () = forgotten => Ok(Answer::Lost),
    }
}

/// The sender's next record. `None` means that it has started over, after the path
/// changed. It repeats its offer then. That contains the digest of the file, so
/// no part of the file looks the same.
async fn follow(ch: &MessageChannel, offer: &[u8], limit: Duration) -> Result<Option<Vec<u8>>> {
    match next_within(ch, limit).await? {
        (msg, _) if msg == offer => Ok(None),
        (msg, false) => Ok(Some(msg)),
        // The sender does not know that. It starts over when this channel closes.
        (_, true) => Err(Error::Unavailable),
    }
}

impl Peer {
    /// Send a regular file in bounded chunks and await the receiver's
    /// verified publication receipt. Retry with the same name and contents.
    pub async fn send_file(&self, name: &str, source: impl AsRef<Path>) -> Result<TransferReceipt> {
        self.send_file_with(name, source, &TransferControl::default())
            .await
    }
    pub async fn send_file_with(
        &self,
        name: &str,
        source: impl AsRef<Path>,
        control: &TransferControl,
    ) -> Result<TransferReceipt> {
        control
            .drive(self.send_inner(name, source.as_ref(), control, None))
            .await
    }
    /// The channel for one attempt.
    async fn file_channel(&self, name: &str) -> Result<MessageChannel> {
        // An earlier transfer can keep the name for a moment after it has ended.
        let end = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let settings = crate::application::Settings {
                priority: crate::Priority::Background,
                ..Default::default()
            };
            let kind = crate::ChannelKind::File;
            match MessageChannel::configured(self.clone(), kind, name, None, settings).await {
                Err(Error::State) if tokio::time::Instant::now() < end => {
                    // Fails if the network is closed.
                    self.network.roster_unknown()?;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                result => return result,
            }
        }
    }
    async fn send_inner(
        &self,
        name: &str,
        path: &Path,
        control: &TransferControl,
        job: Option<&TransferJob>,
    ) -> Result<TransferReceipt> {
        let source = path.to_owned();
        let file = blocking(move || open_source(&source)).await?;
        let ch = self.file_channel(name).await?;
        let result = Self::offer_file(&ch, file, control, job).await;
        // The next attempt needs the name and the room of this channel.
        ch.close().await;
        result
    }
    async fn offer_file(
        ch: &MessageChannel,
        file: File,
        control: &TransferControl,
        job: Option<&TransferJob>,
    ) -> Result<TransferReceipt> {
        if let Some(job) = job {
            job.check_peer()?;
        }
        let bytes = file.metadata()?.len();
        let whole = Hashed::prefix(file, bytes).await?;
        let sha256 = whole.digest()?;
        if let Some(job) = job {
            job.bind(bytes, sha256).await?;
        }
        let source = whole.file;
        let mut receipt = TransferReceipt {
            bytes,
            resumed_from: 0,
            sha256,
        };
        while !Self::give_file(ch, source.try_clone()?, &mut receipt, control).await? {}
        // The receiver closes after its receipt is acknowledged. Keep our
        // pump alive for that ACK and possible receipt retransmissions,
        // even when the caller will shut down immediately on return. Only
        // the verified LFR1 establishes publication, never CLOSE.
        let _ = tokio::time::timeout(Duration::from_secs(2), ch.termination()).await;
        Ok(receipt)
    }
    /// Offer a file and send what is missing. False if that got stuck because the
    /// path changed. Then the same offer starts over from what has arrived.
    async fn give_file(
        ch: &MessageChannel,
        file: File,
        receipt: &mut TransferReceipt,
        control: &TransferControl,
    ) -> Result<bool> {
        let TransferReceipt { bytes, sha256, .. } = *receipt;
        let published = record(b"LFR1", &sha256);
        let mut offer = record(b"LFT1", &bytes.to_be_bytes());
        offer.extend(sha256);
        let offset = match ask(ch, offer, (b"LFO1", 8), 0, &published).await? {
            Answer::Body(offset) => offset,
            other => return Ok(matches!(other, Answer::Published)),
        };
        let resumed_from = number(&offset)?;
        if resumed_from > bytes {
            return Err(Error::Packet);
        }
        receipt.resumed_from = resumed_from;
        let known = Hashed::prefix(file, resumed_from).await?;
        let prefix = record(b"LFP1", &known.digest()?);
        match ask(ch, prefix, (b"LFA1", 0), resumed_from, &published).await? {
            Answer::Body(_) => {}
            other => return Ok(matches!(other, Answer::Published)),
        }
        // Fill the path instead of waiting a round trip per chunk. Report only
        // acknowledged bytes, and finish what is in flight before a pause.
        let (mut unread, mut left) = (bytes - resumed_from, bytes - resumed_from);
        let mut file = known.file;
        let (mut block, mut at) = (Vec::new(), 0);
        let mut sent = std::collections::VecDeque::new();
        control.checkpoint(bytes, left, resumed_from).await?;
        while left > 0 {
            while unread > 0 && sent.len() < ch.depth() && !control.paused() {
                if at == block.len() {
                    block.resize(unread.min(BLOCK as u64) as usize, 0);
                    (file, block) = blocking(move || {
                        file.read_exact(&mut block)?;
                        Ok((file, block))
                    })
                    .await?;
                    at = 0;
                }
                let chunk = &block[at..block.len().min(at + MAX_MESSAGE)];
                let arrival = ch.queue(chunk).await.map_err(interrupted)?;
                sent.push_back((chunk.len() as u64, arrival));
                at += chunk.len();
                unread -= chunk.len() as u64;
            }
            if let Some((n, arrival)) = sent.pop_front() {
                arrival.delivered().await.map_err(interrupted)?;
                left -= n;
            }
            if sent.is_empty() {
                control.checkpoint(bytes, left, resumed_from).await?;
            } else {
                control.report(bytes, left, resumed_from);
            }
        }
        if file.metadata()?.len() != bytes {
            return Err(Error::State);
        }
        let end = record(b"LFE1", &sha256);
        match ask(ch, end, (b"LFR1", 32), bytes - resumed_from, &published).await? {
            Answer::Body(_) => Err(Error::Packet),
            other => Ok(matches!(other, Answer::Published)),
        }
    }

    /// Receive into an application-controlled directory. The limit is
    /// checked before opening a staging file. An existing target is accepted
    /// only if the size and digest already match this exact transfer.
    pub async fn receive_file(
        &self,
        name: &str,
        destination: impl AsRef<Path>,
        limit: u64,
    ) -> Result<TransferReceipt> {
        self.receive_file_with(name, destination, limit, &TransferControl::default())
            .await
    }
    pub async fn receive_file_with(
        &self,
        name: &str,
        destination: impl AsRef<Path>,
        limit: u64,
        control: &TransferControl,
    ) -> Result<TransferReceipt> {
        control
            .drive(self.receive_inner(name, destination.as_ref(), limit, control, None))
            .await
    }
    async fn receive_inner(
        &self,
        name: &str,
        destination: &Path,
        limit: u64,
        control: &TransferControl,
        job: Option<&TransferJob>,
    ) -> Result<TransferReceipt> {
        // The sender may not know that an earlier attempt has ended here, and go on
        // with that. It starts over when it finds its channel closed.
        for _ in 0..2 {
            let ch = self.file_channel(name).await?;
            let result = self
                .accept_file(&ch, destination, limit, control, job)
                .await;
            // The next attempt needs the name and the room of this channel.
            ch.close().await;
            if let Some(receipt) = result? {
                return Ok(receipt);
            }
        }
        Err(Error::Unavailable)
    }
    /// Take part in one or more exchanges about the same file. `None` if the other
    /// device sends something else than an offer.
    async fn accept_file(
        &self,
        ch: &MessageChannel,
        destination: &Path,
        limit: u64,
        control: &TransferControl,
        job: Option<&TransferJob>,
    ) -> Result<Option<TransferReceipt>> {
        if let Some(job) = job {
            job.check_peer()?;
        }
        // The sender computes the digest of the whole file first.
        let (offer, _) = next_within(ch, IDLE + reading(limit)).await?;
        let Ok(content) = body(offer.clone(), b"LFT1", 40) else {
            return Ok(None);
        };
        let bytes = number(&content[..8])?;
        if bytes > limit {
            return Err(Error::Capacity);
        }
        let sha256: [u8; 32] = content[8..].try_into().map_err(|_| Error::Packet)?;
        if let Some(job) = job {
            job.bind(bytes, sha256).await?;
        }
        if let Some(record) = control.prepared.clone() {
            tokio::task::spawn_blocking(move || record(sha256))
                .await
                .map_err(|_| Error::State)??;
        }
        loop {
            let exchange = self.take_file(ch, &offer, (bytes, sha256), destination, control, job);
            if let Some(receipt) = exchange.await? {
                return Ok(Some(receipt));
            }
        }
    }
    /// Receive what is missing of an offered file. `None` if the sender has started
    /// over with the same offer.
    async fn take_file(
        &self,
        ch: &MessageChannel,
        offer: &[u8],
        (bytes, sha256): (u64, [u8; 32]),
        destination: &Path,
        control: &TransferControl,
        job: Option<&TransferJob>,
    ) -> Result<Option<TransferReceipt>> {
        let (file, stage) = self.destination(destination, &sha256, bytes).await?;
        let resumed_from = file.metadata()?.len();
        if resumed_from > bytes {
            return Err(Error::State);
        }
        put(ch, record(b"LFO1", &resumed_from.to_be_bytes())).await?;
        let mut partial = Hashed::prefix(file, resumed_from).await?;
        let Some(prefix) = follow(ch, offer, IDLE + reading(resumed_from)).await? else {
            return Ok(None);
        };
        if body(prefix, b"LFP1", 32)? != partial.digest()? {
            // A crash can damage the partial file. Let the next attempt start over.
            if stage.is_some() {
                partial.file.set_len(0)?;
                if job.is_some() {
                    return Err(Error::Unavailable);
                }
            }
            return Err(Error::State);
        }
        put(ch, b"LFA1").await?;
        let (mut unread, mut left) = (bytes - resumed_from, bytes - resumed_from);
        control.checkpoint(bytes, left, resumed_from).await?;
        // Write one chunk while the next one arrives.
        let mut arrived = Vec::new();
        while left > 0 {
            let size = arrived.len() as u64;
            let write = async move {
                match arrived.is_empty() {
                    true => Ok(partial),
                    false => partial.append(arrived).await,
                }
            };
            let receive = async {
                if unread == 0 {
                    return Ok(Some(Vec::new()));
                }
                let chunk = follow(ch, offer, IDLE).await?;
                if chunk
                    .as_ref()
                    .is_some_and(|c| c.len() as u64 != unread.min(MAX_MESSAGE as u64))
                {
                    return Err(Error::Packet);
                }
                Ok(chunk)
            };
            // Wait for both. Until the write is over, nobody else can go on with
            // this file.
            let (written, received) = tokio::join!(write, receive);
            partial = written?;
            let Some(received) = received? else {
                return Ok(None);
            };
            unread -= received.len() as u64;
            (arrived, left) = (received, left - size);
            control.checkpoint(bytes, left, resumed_from).await?;
        }
        let Some(end) = follow(ch, offer, IDLE).await? else {
            return Ok(None);
        };
        if body(end, b"LFE1", 32)? != sha256 || partial.digest()? != sha256 {
            // The source changed on the way, so none of this can be used.
            if stage.is_some() {
                partial.file.set_len(0)?;
            }
            return Err(Error::Packet);
        }
        if let Some(stage) = stage {
            let file = partial.file;
            let file = blocking(move || {
                file.sync_all()?;
                Ok(file)
            })
            .await?;
            if file.metadata()?.len() != bytes {
                return Err(Error::State);
            }
            // Creating a hard link is atomic and cannot clobber a raced target.
            match fs::hard_link(&stage, destination).await {
                Ok(()) => fs::remove_file(&stage).await?,
                Err(e) if e.kind() == ErrorKind::AlreadyExists => return Err(e.into()),
                Err(_) => take_name(&stage, destination).await?,
            }
            #[cfg(unix)]
            fs::File::open(stage.parent().ok_or(Error::Configuration)?)
                .await?
                .sync_all()
                .await?;
        }
        let receipt = TransferReceipt {
            bytes,
            resumed_from,
            sha256,
        };
        if let Some(job) = job {
            job.publish(receipt)?;
        }
        put(ch, record(b"LFR1", &sha256)).await?;
        Ok(Some(receipt))
    }

    async fn destination(
        &self,
        path: &Path,
        digest: &[u8; 32],
        size: u64,
    ) -> Result<(File, Option<PathBuf>)> {
        let stage = TransferControl::partial_path(self.id(), path, digest)?;
        match fs::symlink_metadata(path).await {
            Ok(m) if m.is_file() && m.len() == size => {
                return Ok((fs::File::open(path).await?.into_std().await, None));
            }
            Ok(_) => return Err(Error::State),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let file = match options.open(&stage).await {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                let meta = fs::symlink_metadata(&stage).await?;
                if !meta.is_file() || meta.len() > size {
                    return Err(Error::State);
                }
                #[cfg(unix)]
                if !is_private(&stage, &meta).await {
                    return Err(Error::Denied);
                }
                let opened = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&stage)
                    .await?;
                let opened_meta = opened.metadata().await?;
                if !opened_meta.is_file() || opened_meta.len() > size {
                    return Err(Error::State);
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if opened_meta.ino() != meta.ino()
                        || opened_meta.dev() != meta.dev()
                        || !is_private(&stage, &opened_meta).await
                    {
                        return Err(Error::Denied);
                    }
                }
                opened
            }
            Err(e) => return Err(e.into()),
        };
        let file = file.into_std().await;
        let file = blocking(move || {
            crate::profiles::lock_file(&file, true)?;
            Ok(file)
        });
        Ok((file.await?, Some(stage)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ChannelKind, LeyNet, MemoryStorage, identity::Identity};

    #[cfg(all(unix, not(target_os = "android")))]
    #[test]
    fn source_open_refuses_fifo_and_checks_its_handle() -> Result<()> {
        use rustix::fs::{OFlags, fcntl_getfl};

        let folder = tempfile::tempdir()?;
        let source = folder.path().join("source");
        std::fs::write(&source, b"contents")?;
        let file = open_source(&source)?;
        let flags = fcntl_getfl(&file).map_err(std::io::Error::from)?;
        assert!(flags.contains(OFlags::NONBLOCK));
        drop(file);
        std::fs::remove_file(&source)?;
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&source)
                .status()?
                .success()
        );

        let (done, checked) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let _ = done.send(open_source(&source));
        });
        let result = checked
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| Error::Expired)?;
        worker.join().map_err(|_| Error::State)?;
        assert!(matches!(result, Err(Error::Configuration)));
        Ok(())
    }

    #[tokio::test]
    async fn a_file_on_a_drive_without_hard_links_replaces_no_other_one() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let [stage, free, used, missing] =
            ["stage", "free", "used", "missing"].map(|name| folder.path().join(name));
        std::fs::write(&stage, b"received")?;
        std::fs::write(&used, b"mine")?;
        assert!(take_name(&stage, &used).await.is_err());
        assert_eq!(std::fs::read(&used)?, b"mine");
        take_name(&stage, &free).await?;
        assert_eq!(std::fs::read(&free)?, b"received");
        // Without a file to move, the name stays free.
        assert!(!stage.exists());
        assert!(take_name(&stage, &missing).await.is_err() && !missing.exists());
        Ok(())
    }

    #[tokio::test]
    async fn sender_keeps_receipt_route_live_until_receiver_finishes() -> Result<()> {
        let endpoint = || -> Result<_> {
            Ok(LeyNet::builder()
                .identity(Identity::generate()?)
                .namespace("org.example.receipt")
                .storage(MemoryStorage::default())
                .build())
        };
        let (a, b) = tokio::try_join!(endpoint()?, endpoint()?)?;
        let code = a.invite().await?;
        let (sender, receiver) = tokio::try_join!(a.accept(), b.pair(code))?;
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("empty");
        fs::write(&source, []).await?;
        let digest: [u8; 32] = Sha256::digest([]).into();
        let mut transfer = Box::pin(sender.send_file("file", &source));
        let publish = async {
            let channel = MessageChannel::configured(
                receiver,
                ChannelKind::File,
                "file",
                None,
                Default::default(),
            )
            .await?;
            let expect = async |op, size| body(channel.receive().await?, op, size);
            let offer = expect(b"LFT1", 40).await?;
            assert_eq!(number(&offer[..8])?, 0);
            assert_eq!(offer[8..], digest);
            channel.send(record(b"LFO1", &0u64.to_be_bytes())).await?;
            assert_eq!(expect(b"LFP1", 32).await?, digest);
            channel.send(b"LFA1").await?;
            assert_eq!(expect(b"LFE1", 32).await?, digest);
            channel.send(record(b"LFR1", &digest)).await?;
            Ok::<_, Error>(channel)
        };
        let channel = tokio::select! {
            result = &mut transfer => panic!("sender tore down before peer close: {result:?}"),
            result = publish => result?,
            _ = tokio::time::sleep(Duration::from_secs(10)) => return Err(Error::Expired),
        };
        // Deliberately delay receiver shutdown after transport acknowledgment.
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut transfer)
                .await
                .is_err()
        );
        channel.close().await;
        let receipt = tokio::time::timeout(Duration::from_secs(1), transfer)
            .await
            .map_err(|_| Error::Expired)??;
        assert_eq!(receipt.sha256, digest);
        assert_eq!(receipt.bytes, 0);
        Ok(())
    }
}
