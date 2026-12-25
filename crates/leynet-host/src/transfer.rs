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

/// How long to wait for a peer that first has to read this much of a file.
fn reading(bytes: u64) -> Duration {
    IDLE + Duration::from_secs((bytes >> 24).min(86_400))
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

async fn next(ch: &MessageChannel) -> Result<Vec<u8>> {
    next_within(ch, IDLE).await
}

async fn next_within(ch: &MessageChannel, limit: Duration) -> Result<Vec<u8>> {
    let m = tokio::time::timeout(limit, ch.receive_message())
        .await
        .map_err(|_| Error::Unavailable)??;
    if m.stream_id != 1 {
        return Err(Error::Packet);
    }
    Ok(m.payload)
}

fn number(bytes: &[u8]) -> Result<u64> {
    Ok(u64::from_be_bytes(
        bytes.try_into().map_err(|_| Error::Packet)?,
    ))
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

async fn expect(ch: &MessageChannel, op: &[u8; 4], size: usize) -> Result<Vec<u8>> {
    expect_within(ch, op, size, IDLE).await
}

async fn expect_within(
    ch: &MessageChannel,
    op: &[u8; 4],
    size: usize,
    limit: Duration,
) -> Result<Vec<u8>> {
    let mut msg = next_within(ch, limit).await?;
    if msg.len() != size + 4 || !msg.starts_with(op) {
        return Err(Error::Packet);
    }
    msg.copy_within(4.., 0);
    msg.truncate(size);
    Ok(msg)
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
    async fn send_inner(
        &self,
        name: &str,
        path: &Path,
        control: &TransferControl,
        job: Option<&TransferJob>,
    ) -> Result<TransferReceipt> {
        if !fs::symlink_metadata(path).await?.is_file() {
            return Err(Error::Configuration);
        }
        let source = path.to_owned();
        let file = blocking(move || Ok(File::open(source)?)).await?;
        let bytes = file.metadata()?.len();
        let ch = MessageChannel::configured(
            self.clone(),
            crate::ChannelKind::File,
            name,
            None,
            crate::application::Settings {
                priority: crate::Priority::Background,
                ..Default::default()
            },
        )
        .await?;
        let whole = Hashed::prefix(file, bytes).await?;
        let sha256 = whole.digest()?;
        if let Some(job) = job {
            job.bind(bytes, sha256).await?;
        }
        let mut offer = record(b"LFT1", &bytes.to_be_bytes());
        offer.extend(sha256);
        ch.send(offer).await?;
        let resumed_from = number(&expect(&ch, b"LFO1", 8).await?)?;
        if resumed_from > bytes {
            return Err(Error::Packet);
        }
        let known = Hashed::prefix(whole.file, resumed_from).await?;
        ch.send(record(b"LFP1", &known.digest()?)).await?;
        expect_within(&ch, b"LFA1", 0, reading(resumed_from)).await?;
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
                sent.push_back((chunk.len() as u64, ch.queue(chunk).await?));
                at += chunk.len();
                unread -= chunk.len() as u64;
            }
            if let Some((n, receipt)) = sent.pop_front() {
                receipt.delivered().await?;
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
        ch.send(record(b"LFE1", &sha256)).await?;
        if expect(&ch, b"LFR1", 32).await? != sha256 {
            return Err(Error::Packet);
        }
        // The receiver closes after its receipt is acknowledged. Keep our
        // pump alive for that ACK and possible receipt retransmissions,
        // even when the caller will shut down immediately on return. Only
        // the verified LFR1 above establishes publication, never CLOSE.
        let _ = tokio::time::timeout(Duration::from_secs(2), ch.termination()).await;
        ch.close().await;
        Ok(TransferReceipt {
            bytes,
            resumed_from,
            sha256,
        })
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
        let ch = MessageChannel::configured(
            self.clone(),
            crate::ChannelKind::File,
            name,
            None,
            crate::application::Settings {
                priority: crate::Priority::Background,
                ..Default::default()
            },
        )
        .await?;
        // The sender computes the digest of the whole file first.
        let offer = expect_within(&ch, b"LFT1", 40, reading(limit)).await?;
        let bytes = number(&offer[..8])?;
        if bytes > limit {
            return Err(Error::Capacity);
        }
        let sha256: [u8; 32] = offer[8..].try_into().map_err(|_| Error::Packet)?;
        if let Some(job) = job {
            job.bind(bytes, sha256).await?;
        }
        if let Some(record) = control.prepared.clone() {
            tokio::task::spawn_blocking(move || record(sha256))
                .await
                .map_err(|_| Error::State)??;
        }
        let (file, stage) = self.destination(destination, &sha256, bytes).await?;
        let resumed_from = file.metadata()?.len();
        if resumed_from > bytes {
            return Err(Error::State);
        }
        ch.send(record(b"LFO1", &resumed_from.to_be_bytes()))
            .await?;
        let mut partial = Hashed::prefix(file, resumed_from).await?;
        let prefix = expect_within(&ch, b"LFP1", 32, reading(resumed_from)).await?;
        if prefix != partial.digest()? {
            // A crash can damage the partial file. Let the next attempt start over.
            if stage.is_some() {
                partial.file.set_len(0)?;
            }
            return Err(Error::State);
        }
        ch.send(b"LFA1").await?;
        let (mut unread, mut left) = (bytes - resumed_from, bytes - resumed_from);
        control.checkpoint(bytes, left, resumed_from).await?;
        // Write one chunk while the next one arrives.
        let mut arrived = None;
        while left > 0 {
            let size = arrived.as_ref().map_or(0, Vec::len) as u64;
            let write = async {
                match arrived.take() {
                    Some(data) => partial.append(data).await,
                    None => Ok(partial),
                }
            };
            let receive = async {
                if unread == 0 {
                    return Ok(None);
                }
                let data = next(&ch).await?;
                if data.len() != unread.min(MAX_MESSAGE as u64) as usize {
                    return Err(Error::Packet);
                }
                Ok(Some(data))
            };
            let (written, received) = tokio::try_join!(write, receive)?;
            unread -= received.as_ref().map_or(0, Vec::len) as u64;
            (partial, arrived, left) = (written, received, left - size);
            control.checkpoint(bytes, left, resumed_from).await?;
        }
        if expect(&ch, b"LFE1", 32).await? != sha256 || partial.digest()? != sha256 {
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
            fs::hard_link(&stage, destination).await?;
            fs::remove_file(&stage).await?;
            #[cfg(unix)]
            fs::File::open(stage.parent().ok_or(Error::Configuration)?)
                .await?
                .sync_all()
                .await?;
        }
        ch.send(record(b"LFR1", &sha256)).await?;
        ch.close().await;
        Ok(TransferReceipt {
            bytes,
            resumed_from,
            sha256,
        })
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
                {
                    use std::os::unix::fs::MetadataExt;
                    if meta.nlink() != 1 || meta.mode() & 0o077 != 0 {
                        return Err(Error::Denied);
                    }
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
                        || opened_meta.nlink() != 1
                        || opened_meta.mode() & 0o077 != 0
                    {
                        return Err(Error::Denied);
                    }
                }
                opened
            }
            Err(e) => return Err(e.into()),
        };
        let file = file.into_std().await;
        file.try_lock().map_err(|_| Error::State)?;
        Ok((file, Some(stage)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ChannelKind, LeyNet, MemoryStorage, identity::Identity};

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
            let offer = expect(&channel, b"LFT1", 40).await?;
            assert_eq!(number(&offer[..8])?, 0);
            assert_eq!(offer[8..], digest);
            channel.send(record(b"LFO1", &0u64.to_be_bytes())).await?;
            assert_eq!(expect(&channel, b"LFP1", 32).await?, digest);
            channel.send(b"LFA1").await?;
            assert_eq!(expect(&channel, b"LFE1", 32).await?, digest);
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
