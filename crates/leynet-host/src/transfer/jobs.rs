//! Durable, single-writer, caller-authorized transfer jobs. The journal never
//! supplies a filesystem path or selects a peer on behalf of the application.
use super::*;
use crate::waiting::Mutex;
use crate::{FileStorage, Storage};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, atomic::Ordering};
use zeroize::Zeroizing;

#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Plan {
    version: u8,
    scope: (String, String, String),
    name: String,
    path_hash: [u8; 32],
    receive_limit: Option<u64>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    plan: Plan,
    content: Option<(u64, [u8; 32])>,
    receipt: Option<TransferReceipt>,
}
pub(crate) fn details(bytes: &[u8]) -> Result<crate::WorkDetails> {
    let r: Record = serde_json::from_slice(bytes).map_err(|_| Error::Configuration)?;
    let peer = crate::identity::card_id(&r.plan.scope.2).ok_or(Error::Configuration)?;
    Ok(crate::WorkDetails {
        peer: Some(peer.text()),
        name: Some(r.plan.name),
        receive_limit: r.plan.receive_limit,
        sha256: r.content.map(|(_, d)| hex::encode(d)),
        bytes: r.content.map(|(n, _)| n),
        resumed_from: r.receipt.map(|v| v.resumed_from),
        ..Default::default()
    })
}
pub(crate) fn targets(
    bytes: &[u8],
    ids: &std::collections::BTreeSet<crate::identity::Id>,
) -> Result<bool> {
    let record: Record = serde_json::from_slice(bytes).map_err(|_| Error::Configuration)?;
    Ok(record.receipt.is_none()
        && ids
            .contains(&crate::identity::card_id(&record.plan.scope.2).ok_or(Error::Configuration)?))
}
pub(crate) fn unfinished(bytes: &[u8]) -> Result<bool> {
    let record: Record = serde_json::from_slice(bytes).map_err(|_| Error::Configuration)?;
    if record.plan.version != 1 {
        return Err(Error::Configuration);
    }
    Ok(record.receipt.is_none())
}
struct Journal {
    record: Record,
    store: Box<dyn Storage>,
}
impl Journal {
    fn commit(&mut self, next: Record) -> Result<()> {
        let data = Zeroizing::new(serde_json::to_vec(&next).map_err(|_| Error::State)?);
        self.store.commit(&data)?;
        self.record = next;
        Ok(())
    }
}
/// Use one private directory per operation. Reopen with identical parameters
/// after restart. The operation ID is the caller-selected journal directory.
pub struct TransferJob {
    journal: Arc<Mutex<Journal>>,
    peer: Peer,
    path: PathBuf,
    plan: Plan,
    /// The file is in its place, but the sender may not know it yet.
    published: Mutex<Option<TransferReceipt>>,
}
impl TransferJob {
    pub async fn open(
        peer: Peer,
        name: &str,
        path: impl AsRef<Path>,
        receive_limit: Option<u64>,
        directory: impl AsRef<Path>,
    ) -> Result<Self> {
        let directory = directory.as_ref().to_owned();
        Self::with_store(peer, name, path, receive_limit, move || {
            Ok(Box::new(FileStorage::open_job(directory)?))
        })
        .await
    }
    pub(crate) async fn with_store(
        peer: Peer,
        name: &str,
        path: impl AsRef<Path>,
        receive_limit: Option<u64>,
        open: impl FnOnce() -> Result<Box<dyn Storage>> + Send + 'static,
    ) -> Result<Self> {
        if !(1..=128).contains(&name.len()) || !name.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(Error::Configuration);
        }
        let path = std::path::absolute(path)?;
        let plan = Plan {
            version: 1,
            scope: peer.job_scope()?,
            name: name.into(),
            path_hash: Sha256::digest(path.as_os_str().as_encoded_bytes()).into(),
            receive_limit,
        };

        let expected = plan.clone();
        let journal = tokio::task::spawn_blocking(move || {
            let mut store = open()?;
            let data = store.load()?;
            let record: Record = match &data {
                Some(data) => serde_json::from_slice(data).map_err(|_| Error::Configuration)?,
                None => Record {
                    plan: expected.clone(),
                    content: None,
                    receipt: None,
                },
            };
            if record.plan != expected
                || record.receipt.is_some_and(|r| {
                    r.resumed_from > r.bytes || Some((r.bytes, r.sha256)) != record.content
                })
                || record
                    .content
                    .is_some_and(|(size, _)| receive_limit.is_some_and(|limit| size > limit))
            {
                return Err(Error::Denied);
            }
            let mut journal = Journal { record, store };
            if data.is_none() {
                journal.commit(journal.record.clone())?
            }
            Ok(journal)
        })
        .await
        .map_err(|_| Error::State)??;
        Ok(Self {
            journal: Arc::new(Mutex::new(journal)),
            peer,
            path,
            plan,
            published: Mutex::new(None),
        })
    }
    async fn store(
        &self,
        content: (u64, [u8; 32]),
        receipt: Option<TransferReceipt>,
    ) -> Result<()> {
        let journal = self.journal.clone();
        tokio::task::spawn_blocking(move || {
            let mut j = journal.lock().map_err(|_| Error::State)?;
            if j.record.content.is_some_and(|previous| previous != content) {
                return Err(Error::Denied);
            }
            let mut next = j.record.clone();
            next.content = Some(content);
            next.receipt = receipt.or(next.receipt);
            j.commit(next)
        })
        .await
        .map_err(|_| Error::State)?
    }
    pub(super) async fn bind(&self, bytes: u64, hash: [u8; 32]) -> Result<()> {
        self.store((bytes, hash), None).await
    }
    /// Bind this job to an expected file size and SHA-256 content digest before
    /// starting transfer attempts. Any mismatch against the file on disk fails
    /// closed with [`Error::Denied`].
    pub async fn bind_content(&self, bytes: u64, sha256: [u8; 32]) -> Result<()> {
        self.bind(bytes, sha256).await
    }
    pub(super) fn publish(&self, receipt: TransferReceipt) -> Result<()> {
        *self.published.lock().map_err(|_| Error::State)? = Some(receipt);
        Ok(())
    }
    /// Whether the peer is still the one that this job is for.
    pub(super) fn check_peer(&self) -> Result<()> {
        if self.peer.job_scope()? != self.plan.scope {
            return Err(Error::Denied);
        }
        Ok(())
    }
    async fn attempt(&self, control: &TransferControl) -> Result<TransferReceipt> {
        let network = &self.peer.network;
        // The application can pause its network for hours. That uses no attempt.
        let mut changes = network.runtime.changes.subscribe();
        while network.runtime.suspended.load(Ordering::Acquire) {
            changes.changed().await.map_err(|_| Error::State)?;
        }
        match self.check_peer() {
            // The channel waits for the list of devices, and is checked after that.
            Err(_) if network.roster_unknown()? => {}
            checked => checked?,
        }
        let (name, path) = (&self.plan.name, &self.path);
        match self.plan.receive_limit {
            Some(limit) => {
                let receive = self
                    .peer
                    .receive_inner(name, path, limit, control, Some(self));
                receive.await
            }
            None => self.peer.send_inner(name, path, control, Some(self)).await,
        }
    }
    /// Historical publication receipt. No transfer is initiated.
    pub fn receipt(&self) -> Result<Option<TransferReceipt>> {
        Ok(self
            .journal
            .lock()
            .map_err(|_| Error::State)?
            .record
            .receipt)
    }
    /// Retry the handshake even after local completion, e.g. if the other side
    /// crashed while persisting the final receipt. No duplicate publication.
    pub async fn reconcile(
        &mut self,
        control: &TransferControl,
        attempts: u8,
    ) -> Result<TransferReceipt> {
        if !(1..=10).contains(&attempts) {
            return Err(Error::Configuration);
        }
        control
            .drive(async {
                let receipt = self.exchange(control, attempts).await?;
                self.store((receipt.bytes, receipt.sha256), Some(receipt))
                    .await?;
                Ok(receipt)
            })
            .await
    }
    async fn exchange(&self, control: &TransferControl, attempts: u8) -> Result<TransferReceipt> {
        let published = || self.published.lock().map_err(|_| Error::State);
        *published()? = None;
        let mut failed = 0;
        loop {
            let before = *published()?;
            let error = match self.attempt(control).await {
                Ok(receipt) => return Ok(receipt),
                Err(error) => error,
            };
            failed += 1;
            let passing = matches!(
                error,
                Error::Unavailable | Error::DeliveryUncertain | Error::NoRoute
            );
            if !passing || failed == attempts {
                // An earlier attempt has verified the file and put it in its place.
                // The sender did not ask again since, so it knows that.
                return before.ok_or(error);
            }
            tokio::time::sleep(Duration::from_millis(125 << failed.min(6))).await;
        }
    }
    /// Resume unfinished work or return its cached receipt without contacting a peer.
    pub async fn run(
        &mut self,
        control: &TransferControl,
        attempts: u8,
    ) -> Result<TransferReceipt> {
        if let Some(receipt) = self.receipt()? {
            return Ok(receipt);
        }
        self.reconcile(control, attempts).await
    }
    pub fn spawn(
        mut self,
        control: TransferControl,
        attempts: u8,
    ) -> tokio::task::JoinHandle<Result<TransferReceipt>> {
        tokio::spawn(async move { self.run(&control, attempts).await })
    }
}
