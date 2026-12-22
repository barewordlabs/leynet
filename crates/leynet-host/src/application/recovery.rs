//! Profile-backed operation records. No journal can choose a filesystem path
//! or cause traffic on startup. Handles are exclusive across network clones.
mod inventory;
mod resume;
use super::*;
use inventory::{Archive, Route};
pub use inventory::{Inventory, WorkDetails, WorkItem, WorkState, WriterStatus};
pub use resume::{RecoveryOutcome, RecoveryResult, RecoveryWatch};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use zeroize::Zeroize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Enrollment,
    Publication,
    Transfer,
    Command,
    Broadcast,
    Channel,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Retry {
    Resume,
    SameRequest,
    VerifyReceipt,
    Never,
}

#[derive(Clone, Debug, Serialize)]
pub struct Problem {
    pub operation: Operation,
    pub resource: String,
    pub cause: &'static str,
    pub retry: Retry,
    pub action: &'static str,
}
impl Problem {
    /// Use an opaque application identifier, never a code, path or payload.
    pub fn explain(operation: Operation, resource: impl Into<String>, error: &Error) -> Self {
        use Error::*;
        let (cause, mut retry, mut action) = match error {
            DeliveryUncertain | ServiceReply => (
                "unconfirmed",
                Retry::VerifyReceipt,
                "Check the recipient's durable receipt before resending.",
            ),
            Superseded if operation == Operation::Broadcast => (
                "epoch_changed",
                Retry::SameRequest,
                writer_action(operation),
            ),
            Cancelled | Superseded => ("cancelled", Retry::Never, "Discard the obsolete request."),
            Capacity => (
                "capacity",
                Retry::Resume,
                "Drain queued work or acknowledge outstanding publications.",
            ),
            Unavailable | NoRoute | Meeting | ServiceUnavailable => (
                "offline",
                Retry::Resume,
                "Wait for the peer or meeting point to reconnect.",
            ),
            Expired => (
                "expired",
                Retry::Never,
                "Choose a new deadline for a fresh request.",
            ),
            CodeExpired | CodeUnavailable | WrongCode => (
                "invitation",
                Retry::Never,
                "Request a fresh invitation from the owner.",
            ),
            Configuration | Packet => (
                "invalid_input",
                Retry::Never,
                "Check the operation parameters and protocol version.",
            ),
            Authentication | Denied | ServiceHandshake => (
                "trust",
                Retry::Never,
                "Verify identity and permissions with the owner.",
            ),
            Io(_) | State => (
                "state",
                Retry::VerifyReceipt,
                "Reopen the authoritative store and check the latest receipt.",
            ),
            Entropy | Interface => (
                "platform",
                Retry::Never,
                "Restore the required platform service.",
            ),
        };
        if matches!(operation, Operation::Command | Operation::Broadcast)
            && matches!(
                error,
                DeliveryUncertain
                    | ServiceReply
                    | Expired
                    | Cancelled
                    | Unavailable
                    | Meeting
                    | NoRoute
                    | ServiceUnavailable
                    | Superseded
                    | Capacity
            )
        {
            retry = Retry::SameRequest;
            action = writer_action(operation);
        } else if operation == Operation::Enrollment && retry == Retry::VerifyReceipt {
            action = "Reconcile the pending device before issuing another invitation.";
        }
        let resource = resource.into();
        if matches!(error, Capacity) {
            action = match resource.as_str() {
                "channels" | "peer_channels" => {
                    "Release an idle channel or wait for another open to finish."
                }
                "write_tickets" => "Wait for outstanding sends to finish before retrying.",
                "job_leases" => "Close an active recovery handle to free a lease.",
                "jobs" => {
                    "Inspect inventory. Close active handles and retire completed or blocked work."
                }
                "profile_bytes" => {
                    "Archive completed jobs or release archived receipts before retrying."
                }
                _ => action,
            };
        }
        if operation == Operation::Broadcast && resource == "refused" && matches!(error, Capacity) {
            retry = Retry::Resume;
            action = "The sequencer refused this write. Drain the backlog, then publish again.";
        }
        Self {
            operation,
            resource,
            cause,
            retry,
            action,
        }
    }
}
fn writer_action(op: Operation) -> &'static str {
    match op {
        Operation::Command => {
            "Retry submit with the original service, key and bytes. A new deadline is safe."
        }
        _ => {
            "Retry the same key and bytes in the original epoch. After advance, reconcile_epoch on the current topic with the saved epoch. Verify externally if history expired."
        }
    }
}
impl Retry {
    fn action(self, operation: Operation) -> &'static str {
        match self {
            Self::Never => "Access ended. Retire the blocked job without resending.",
            Self::VerifyReceipt if operation == Operation::Enrollment => {
                "Reconcile this device before issuing another invitation."
            }
            Self::VerifyReceipt => {
                "Reconcile uncertain recipients against their receipts before redelivery."
            }
            Self::Resume if operation == Operation::Transfer => {
                "Resume the same file and transfer plan using this key."
            }
            Self::Resume => "Deliver only to pending recipients using the saved publication.",
            Self::SameRequest => writer_action(operation),
        }
    }
}
#[derive(Debug, Serialize)]
pub struct Unresolved {
    pub epoch: Option<u64>,
    pub can_abandon: bool,
    pub can_retire: bool,
    pub action: &'static str,
    pub key: String,
    pub operation: Operation,
    pub retry: Retry,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Entry {
    pub(super) operation: Operation,
    pub(super) data: String,
    #[serde(skip)]
    pub(super) payload: Option<[u8; 32]>,
    #[serde(skip)]
    pub(super) retry_cache: std::sync::OnceLock<Option<Retry>>,
    #[serde(skip)]
    pub(super) metadata: std::sync::OnceLock<Arc<WorkDetails>>,
}
impl Drop for Entry {
    fn drop(&mut self) {
        self.data.zeroize()
    }
}
pub(super) type Entries = BTreeMap<String, Entry>;
impl Entry {
    pub(super) fn bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(
            hex::decode(&self.data).map_err(|_| Error::Configuration)?,
        ))
    }
    fn pending(&self) -> Result<Option<Retry>> {
        if let Some(retry) = self.retry_cache.get() {
            return Ok(*retry);
        }
        let bytes = self.bytes()?;
        let retry = match self.operation {
            Operation::Transfer => crate::transfer::unfinished(&bytes)?.then_some(Retry::Resume),
            Operation::Publication => group::unfinished(&bytes)?,
            Operation::Command | Operation::Broadcast => {
                let writer: Writer =
                    serde_json::from_slice(&bytes).map_err(|_| Error::Configuration)?;
                if writer.sequence == 0 {
                    return Err(Error::Configuration);
                }
                writer.pending.then_some(Retry::SameRequest)
            }
            _ => return Err(Error::Configuration),
        };
        let _ = self.retry_cache.set(retry);
        Ok(retry)
    }
}
pub(super) fn validate(entries: &Entries) -> Result<()> {
    if entries.len() > JOB_LIMIT {
        return Err(Error::Capacity);
    }
    for (key, entry) in entries {
        if !trust::valid_account(key) || entry.data.len() > 2 * crate::STORE_BYTES {
            return Err(Error::Configuration);
        }
        entry.pending()?;
    }
    Ok(())
}
pub(super) const JOB_LIMIT: usize = 128;
const STREAM_LIMIT: usize = 65536;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Checkpoint {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    route: Option<Route>,
    epoch: u64,
    sequence: u64,
    key: Option<String>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Lifecycle {
    #[serde(default, skip_serializing_if = "std::collections::VecDeque::is_empty")]
    archive: std::collections::VecDeque<Archive>,
    #[serde(default = "archive_default", skip_serializing_if = "default_limit")]
    archive_limit: usize,
    streams: BTreeMap<String, Checkpoint>,
    pub(super) retired: BTreeMap<String, String>,
    pub(super) blocked: std::collections::BTreeSet<String>,
    pub(super) successor: Option<(String, String)>,
}
fn archive_default() -> usize {
    JOB_LIMIT
}
fn default_limit(n: &usize) -> bool {
    *n == JOB_LIMIT
}
impl Default for Lifecycle {
    fn default() -> Self {
        Self {
            archive: Default::default(),
            archive_limit: JOB_LIMIT,
            streams: Default::default(),
            retired: Default::default(),
            blocked: Default::default(),
            successor: None,
        }
    }
}
impl Lifecycle {
    pub(super) fn empty(&self) -> bool {
        self.archive.is_empty()
            && self.archive_limit == JOB_LIMIT
            && self.streams.is_empty()
            && self.retired.is_empty()
            && self.blocked.is_empty()
            && self.successor.is_none()
    }
    pub(super) fn stream_count(&self) -> usize {
        self.streams.len()
    }

    pub(super) fn migrate(&mut self, jobs: &mut Entries) -> Result<()> {
        self.check_archive(jobs)?;
        let mut keys = std::collections::BTreeSet::new();
        if self.streams.len() > STREAM_LIMIT
            || self.retired.len() > 4096
            || self.blocked.iter().any(|k| !jobs.contains_key(k))
            || self.streams.iter().any(|(k, c)| {
                k.len() != 64
                    || !k.bytes().all(|b| b.is_ascii_hexdigit())
                    || c.sequence == 0
                    || c.key
                        .as_ref()
                        .is_some_and(|k| !trust::valid_account(k) || !keys.insert(k.clone()))
            })
        {
            return Err(Error::Configuration);
        }
        // Older profiles kept all confirmed writer bodies in the live queue.
        let mut migrated = vec![];
        for (key, entry) in jobs.iter() {
            if matches!(entry.operation, Operation::Broadcast | Operation::Command) {
                let writer = entry.writer()?;
                let (stream, epoch) = writer.stream(entry.operation)?;
                if !writer.pending {
                    if self
                        .streams
                        .get(&stream)
                        .is_none_or(|c| (c.epoch, c.sequence) < (epoch, writer.sequence))
                    {
                        self.streams.insert(
                            stream,
                            Checkpoint {
                                epoch,
                                sequence: writer.sequence,
                                route: Some(writer.route(entry.operation)?),
                                key: Some(key.clone()),
                            },
                        );
                    }
                    migrated.push(key.clone());
                }
            }
        }
        for key in migrated {
            jobs.remove(&key);
        }
        let mut pending = std::collections::BTreeSet::new();
        let mut additional = 0;
        for (key, entry) in jobs.iter() {
            if matches!(entry.operation, Operation::Command | Operation::Broadcast) {
                let writer = entry.writer()?;
                let (stream, epoch) = writer.stream(entry.operation)?;
                if !pending.insert(stream.clone()) {
                    return Err(Error::Configuration);
                }
                match self.streams.get(&stream) {
                    Some(c)
                        if epoch < c.epoch
                            || (epoch == c.epoch
                                && (c.sequence.checked_add(1) != Some(writer.sequence)
                                    || c.key.as_ref().is_some_and(|old| old != key))) =>
                    {
                        return Err(Error::Configuration);
                    }
                    None => additional += 1,
                    _ => {}
                }
            }
        }
        if self.streams.len() + additional > STREAM_LIMIT {
            return Err(Error::Capacity);
        }
        Ok(())
    }
}
impl Entry {
    fn writer(&self) -> Result<Writer> {
        serde_json::from_slice(&self.bytes()?).map_err(|_| Error::Configuration)
    }
    pub(super) fn apply_revocations(
        &mut self,
        ids: &std::collections::BTreeSet<Id>,
    ) -> Result<bool> {
        match self.operation {
            Operation::Publication => {
                if let Some(next) = group::revoke(&self.bytes()?, ids)? {
                    self.data.zeroize();
                    self.payload = None;
                    self.retry_cache.take();
                    self.metadata.take();
                    self.data = hex::encode(&*next);
                }
                Ok(false)
            }
            Operation::Transfer => crate::transfer::targets(&self.bytes()?, ids),
            Operation::Broadcast | Operation::Command => Ok(ids.contains(
                &crate::identity::card_id(&self.writer()?.scope.2).ok_or(Error::Configuration)?,
            )),
            _ => Err(Error::Configuration),
        }
    }
}

pub struct RecoveryBook(LeyNet);
impl LeyNet {
    pub fn recovery(&self) -> RecoveryBook {
        RecoveryBook(self.clone())
    }
}
pub(crate) struct Slot {
    network: LeyNet,
    key: String,
    operation: Operation,
    wake_on_release: bool,
    automatic: bool,
}
impl Drop for Slot {
    fn drop(&mut self) {
        if let Ok(mut s) = self.network.inner.lock() {
            s.busy.remove(&self.key);
        }
        if self.wake_on_release {
            self.network.runtime.wake_recovery();
        }
    }
}
impl Storage for Slot {
    fn load(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.network
            .lock()?
            .store
            .jobs
            .get(&self.key)
            .map(Entry::bytes)
            .transpose()
    }
    fn commit(&mut self, data: &[u8]) -> Result<()> {
        if data.len() > crate::STORE_BYTES {
            return Err(Error::Capacity);
        }
        let mut s = self.network.lock()?;
        let State {
            host, store, busy, ..
        } = &mut *s;
        let withdrawn = busy.get(&self.key).ok_or(Error::State)?;
        if withdrawn.len() >= storage::MAX_REVOKED || store.lifecycle.blocked.contains(&self.key) {
            return Err(Error::Denied);
        }
        let mut entry = Entry {
            operation: self.operation,
            data: hex::encode(data),
            payload: None,
            retry_cache: Default::default(),
            metadata: Default::default(),
        };
        // A negative receipt after succession must not re-enable the old pin.
        if self.operation == Operation::Publication && !store.lifecycle.retired.is_empty() {
            let retired = store
                .lifecycle
                .retired
                .keys()
                .map(|id| Id::parse(id))
                .collect::<Result<std::collections::BTreeSet<_>>>()?;
            let mut retired = retired;
            for contact in host.profiles().peers() {
                if let Some(id) = crate::mesh::contact_id(contact) {
                    retired.remove(&id);
                }
            }
            entry.apply_revocations(&retired)?;
        }
        // Recheck at commit, including handles opened before a revocation.
        if (!withdrawn.is_empty() && entry.apply_revocations(withdrawn)?)
            || (!store.revoked.is_empty() && entry.apply_revocations(&store.revoked)?)
        {
            return Err(Error::Denied);
        }
        let mut changed = None;
        let old = if matches!(self.operation, Operation::Command | Operation::Broadcast) {
            let candidate = entry.writer()?;
            let (stream, epoch) = candidate.stream(self.operation)?;
            if candidate.pending {
                if store.jobs.contains_key(&self.key)
                    || candidate.sequence != candidate.next(store, self.operation, &self.key)?
                {
                    return Err(Error::State);
                }
                store.jobs.insert(self.key.clone(), entry)
            } else {
                let pending = store.jobs.get(&self.key).ok_or(Error::State)?.writer()?;
                if !pending.pending
                    || pending.digest != candidate.digest
                    || pending.sequence != candidate.sequence
                    || pending.scope != candidate.scope
                    || pending.name != candidate.name
                {
                    return Err(Error::State);
                }
                let previous = store.lifecycle.streams.insert(
                    stream.clone(),
                    Checkpoint {
                        epoch,
                        sequence: candidate.sequence,
                        route: Some(candidate.route(self.operation)?),
                        key: Some(self.key.clone()),
                    },
                );
                changed = Some((stream, previous));
                store.jobs.remove(&self.key)
            }
        } else {
            store.jobs.insert(self.key.clone(), entry)
        };
        if let Err(e) = store.admit_job(host.profiles(), busy) {
            if matches!(e, Error::Capacity) {
                self.network.runtime.problem(
                    self.operation,
                    if store.jobs.len() > JOB_LIMIT {
                        "jobs"
                    } else {
                        "profile_bytes"
                    },
                    &e,
                );
            }
            if let Some((stream, previous)) = changed {
                store.lifecycle.streams.remove(&stream);
                if let Some(c) = previous {
                    store.lifecycle.streams.insert(stream, c);
                }
            }
            store.jobs.remove(&self.key);
            if let Some(old) = old {
                store.jobs.insert(self.key.clone(), old);
            }
            // A failed backing commit may already be visible after restart.
            // Never allow a second profile mutation to overwrite that evidence.
            if store.poisoned || !matches!(e, Error::Capacity) {
                store.poisoned = true;
                host.stop();
                return Err(Error::DeliveryUncertain);
            }
            return Err(e);
        }
        if self.operation == Operation::Publication && !self.automatic {
            // Notify after the last durable write and lease release. Merely
            // inspecting a receipt or settling an automatic pass is silent.
            self.wake_on_release = store
                .jobs
                .get(&self.key)
                .is_some_and(|e| matches!(e.pending(), Ok(Some(Retry::Resume))));
        }
        Ok(())
    }
}
impl RecoveryBook {
    pub async fn unresolved(&self) -> Result<Vec<Unresolved>> {
        Ok(self
            .live_items()
            .await?
            .into_iter()
            .filter_map(|item| {
                Some(Unresolved {
                    epoch: item.details.epoch,
                    can_abandon: item.can_abandon,
                    can_retire: item.can_retire,
                    action: item.action,
                    key: item.key,
                    operation: item.operation,
                    retry: item.retry?,
                })
            })
            .collect())
    }
    pub(crate) fn slot(&self, key: &str, operation: Operation) -> Result<Slot> {
        let mut s = self.0.lock()?;
        if s.store.poisoned {
            return Err(Error::DeliveryUncertain);
        }
        if !trust::valid_account(key)
            || (s.host.profiles().group().is_none() && s.carrier.is_none())
            || s.store
                .jobs
                .get(key)
                .is_some_and(|e| e.operation != operation)
        {
            return Err(Error::Configuration);
        }
        if s.store.lifecycle.archive.iter().any(|a| a.key == key)
            || s.store.lifecycle.blocked.contains(key)
            || (!matches!(operation, Operation::Command | Operation::Broadcast)
                && s.store
                    .lifecycle
                    .streams
                    .values()
                    .any(|c| c.key.as_deref() == Some(key)))
        {
            return Err(Error::Denied);
        }
        if s.busy.contains_key(key) {
            return Err(Error::State);
        }
        if s.busy.len() >= JOB_LIMIT {
            self.0
                .runtime
                .problem(operation, "job_leases", &Error::Capacity);
            return Err(Error::Capacity);
        }
        s.busy.insert(key.to_owned(), Default::default());
        Ok(Slot {
            network: self.0.clone(),
            key: key.to_owned(),
            operation,
            wake_on_release: false,
            automatic: false,
        })
    }
    /// Release a completed job or writer key. The compact sequence fence survives retirement.
    pub async fn retire(&self, key: &str) -> Result<()> {
        self.release(key, false).await
    }
    /// Forget unresolved work without asserting non-delivery. Permanently
    /// fence this writer generation. Does not cancel a live handle.
    pub async fn abandon(&self, key: &str) -> Result<()> {
        self.release(key, true).await
    }
    async fn release(&self, key: &str, abandon: bool) -> Result<()> {
        let key = key.to_owned();
        self.0
            .update(move |s| {
                if s.busy.contains_key(&key) {
                    return Err(Error::Denied);
                }
                if !s.store.jobs.contains_key(&key) {
                    if abandon {
                        return Err(Error::State);
                    }
                    if let Some(index) = s.store.lifecycle.archive.iter().position(|a| a.key == key)
                    {
                        let row = s
                            .store
                            .lifecycle
                            .archive
                            .remove(index)
                            .ok_or(Error::State)?;
                        if let Err(e) = s.store.save(s.host.profiles()) {
                            s.store.lifecycle.archive.insert(index, row);
                            return Err(e);
                        }
                        return Ok(());
                    }
                    let stream = s
                        .store
                        .lifecycle
                        .streams
                        .iter()
                        .find(|(_, c)| c.key.as_ref() == Some(&key))
                        .map(|(id, _)| id.clone())
                        .ok_or(Error::State)?;
                    s.store
                        .lifecycle
                        .streams
                        .get_mut(&stream)
                        .ok_or(Error::State)?
                        .key = None;
                    if let Err(e) = s.store.save(s.host.profiles()) {
                        s.store
                            .lifecycle
                            .streams
                            .get_mut(&stream)
                            .ok_or(Error::State)?
                            .key = Some(key);
                        return Err(e);
                    }
                    return Ok(());
                }
                let entry = s.store.jobs.get(&key).ok_or(Error::State)?;
                let blocked = s.store.lifecycle.blocked.contains(&key);
                if abandon && !blocked && entry.terminal()? {
                    return Err(Error::Denied);
                }
                if abandon || blocked {
                    // Retiring a blocked writer permanently closes its generation.
                    // The recipient may already have applied the lost operation.
                    let mut next = s.store.lifecycle.clone();
                    next.blocked.remove(&key);
                    if matches!(entry.operation, Operation::Command | Operation::Broadcast) {
                        let (stream, epoch) = entry.writer()?.stream(entry.operation)?;
                        next.streams.insert(
                            stream,
                            Checkpoint {
                                epoch,
                                sequence: u64::MAX,
                                route: Some(entry.writer()?.route(entry.operation)?),
                                key: None,
                            },
                        );
                    }
                    let previous = std::mem::replace(&mut s.store.lifecycle, next);
                    let old = s.store.jobs.remove(&key).ok_or(Error::State)?;
                    if let Err(e) = s.store.save(s.host.profiles()) {
                        s.store.jobs.insert(key, old);
                        s.store.lifecycle = previous;
                        return Err(e);
                    }
                    return Ok(());
                }
                if entry.pending()?.is_some()
                    || !matches!(
                        entry.operation,
                        Operation::Transfer | Operation::Publication
                    )
                {
                    return Err(Error::Denied);
                }
                let old = s.store.jobs.remove(&key).ok_or(Error::State)?;
                if let Err(e) = s.store.save(s.host.profiles()) {
                    s.store.jobs.insert(key, old);
                    return Err(e);
                }
                Ok(())
            })
            .await
    }
    pub async fn stage(
        &self,
        key: &str,
        name: &str,
        ids: impl IntoIterator<Item = Id>,
        payload: &[u8],
    ) -> Result<GroupJob> {
        GroupJob::stage(
            &self.0,
            name,
            ids,
            payload,
            self.slot(key, Operation::Publication)?,
        )
        .await
    }
    pub async fn publication(&self, key: &str) -> Result<GroupJob> {
        GroupJob::restore(self.slot(key, Operation::Publication)?).await
    }
    pub async fn transfer(
        &self,
        key: &str,
        id: Id,
        name: &str,
        path: impl AsRef<std::path::Path>,
        limit: Option<u64>,
    ) -> Result<crate::TransferJob> {
        let slot = self.slot(key, Operation::Transfer)?;
        crate::TransferJob::with_store(self.0.peer(id)?, name, path, limit, move || {
            Ok(Box::new(slot))
        })
        .await
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[derive(PartialEq, Eq)]
pub(crate) struct Writer {
    scope: (String, String, String),
    name: String,
    pub(crate) sequence: u64,
    pub(super) digest: [u8; 32],
    pending: bool,
}
impl Writer {
    // One persistent counter per logical stream. Epochs are ordered, so a
    // retired generation can be rejected without keeping its receipt forever.
    fn logical_name(&self, op: Operation) -> Result<(&str, u64)> {
        Ok(if op == Operation::Broadcast {
            if let Some(name) = self.name.strip_prefix("leynet.broadcast.v1.") {
                (name, 0)
            } else {
                let (epoch, name) = self
                    .name
                    .strip_prefix("leynet.broadcast.v2.")
                    .and_then(|s| s.split_once('.'))
                    .ok_or(Error::Configuration)?;
                (
                    name,
                    epoch.parse::<u64>().map_err(|_| Error::Configuration)?,
                )
            }
        } else {
            (self.name.as_str(), 0)
        })
    }
    fn stream(&self, op: Operation) -> Result<(String, u64)> {
        let (name, epoch) = self.logical_name(op)?;
        let id = serde_json::to_vec(&(op, &self.scope, name)).map_err(|_| Error::State)?;
        Ok((hex::encode(Sha256::digest(id)), epoch))
    }

    fn next(&self, store: &Store, op: Operation, key: &str) -> Result<u64> {
        let (stream, epoch) = self.stream(op)?;
        for other in store.jobs.values().filter(|e| e.operation == op) {
            let (id, prior) = other.writer()?.stream(op)?;
            if id == stream {
                if prior < epoch {
                    return Err(Error::Superseded);
                }
                return Err(Error::Denied);
            }
        }
        if store
            .lifecycle
            .streams
            .iter()
            .any(|(id, c)| *id != stream && c.key.as_deref() == Some(key))
        {
            return Err(Error::Denied);
        }
        let Some(c) = store.lifecycle.streams.get(&stream) else {
            if store.lifecycle.streams.len()
                + store
                    .jobs
                    .values()
                    .filter(|e| matches!(e.operation, Operation::Broadcast | Operation::Command))
                    .count()
                >= STREAM_LIMIT
            {
                return Err(Error::Capacity);
            }
            return Ok(1);
        };
        if epoch < c.epoch
            || (epoch == c.epoch
                && (c.sequence == u64::MAX || c.key.as_ref().is_some_and(|k| k != key)))
        {
            return Err(Error::Denied);
        }
        if epoch > c.epoch {
            Ok(1)
        } else {
            c.sequence.checked_add(1).ok_or(Error::Capacity)
        }
    }

    pub(crate) async fn reserve(
        peer: &Peer,
        name: &str,
        key: &str,
        op: Operation,
        data: &[u8],
    ) -> Result<(Self, Slot)> {
        Self::reserve_inner(peer, name, key, op, data)
            .await
            .inspect_err(|e| {
                peer.network.runtime.problem(op, "reservation", e);
            })
    }

    async fn reserve_inner(
        peer: &Peer,
        name: &str,
        key: &str,
        op: Operation,
        data: &[u8],
    ) -> Result<(Self, Slot)> {
        let mut slot = peer.network.recovery().slot(key, op)?;
        let scope = peer.job_scope()?;
        let name = name.to_owned();
        let digest = Sha256::digest(data).into();
        blocking(move || {
            if let Some(bytes) = slot.load()? {
                let old: Self = serde_json::from_slice(&bytes).map_err(|_| Error::Configuration)?;
                if old.scope != scope || old.name != name {
                    if op == Operation::Broadcast && old.scope == scope {
                        let candidate = Self {
                            scope,
                            name,
                            sequence: 0,
                            digest,
                            pending: true,
                        };
                        let (stream, epoch) = candidate.stream(op)?;
                        let (id, prior) = old.stream(op)?;
                        if stream == id && prior < epoch {
                            return Err(Error::Superseded);
                        }
                    }
                    return Err(Error::Denied);
                }
                if old.pending {
                    if old.digest != digest {
                        return Err(Error::DeliveryUncertain);
                    }
                    return Ok((old, slot));
                }
                return Err(Error::State);
            }
            let mut writer = Self {
                scope,
                name,
                sequence: 0,
                digest,
                pending: true,
            };
            writer.sequence = writer.next(&slot.network.lock()?.store, op, &slot.key)?;
            slot.commit(&serde_json::to_vec(&writer).map_err(|_| Error::State)?)?;
            Ok((writer, slot))
        })
        .await
    }
    pub(super) fn previous(peer: &Peer, name: &str, key: &str) -> Result<(Self, Slot)> {
        let mut slot = peer.network.recovery().slot(key, Operation::Broadcast)?;
        let bytes = slot.load()?.ok_or(Error::State)?;
        let writer: Self = serde_json::from_slice(&bytes).map_err(|_| Error::Configuration)?;
        if !writer.pending || writer.scope != peer.job_scope()? || writer.name != name {
            return Err(Error::Denied);
        }
        Ok((writer, slot))
    }
    // A refusal preserves the last confirmed clock. A predecessor receipt
    // seals its epoch, including when the requested row never landed.
    pub(super) async fn settle(self, slot: Slot, fence: bool) -> Result<()> {
        let rt = slot.network.runtime.clone();
        blocking(move || {
            let mut s = slot.network.lock()?;
            let State { host, store, .. } = &mut *s;
            if store.lifecycle.blocked.contains(&slot.key)
                || store.jobs.get(&slot.key).ok_or(Error::State)?.writer()? != self
            {
                return Err(Error::State);
            }
            let (stream, epoch) = self.stream(slot.operation)?;
            let route = self.route(slot.operation)?;
            let old = store.jobs.remove(&slot.key).ok_or(Error::State)?;
            let prior = if fence {
                store.lifecycle.streams.insert(
                    stream.clone(),
                    Checkpoint {
                        sequence: u64::MAX,
                        route: Some(route),
                        epoch,
                        key: None,
                    },
                )
            } else {
                None
            };
            if let Err(e) = store.save(host.profiles()) {
                store.jobs.insert(slot.key.clone(), old);
                if fence {
                    store.lifecycle.streams.remove(&stream);
                    if let Some(prior) = prior {
                        store.lifecycle.streams.insert(stream, prior);
                    }
                }
                return Err(e);
            }
            Ok(())
        })
        .await
        .map_err(|_| {
            rt.problem(Operation::Broadcast, "settlement", &Error::State);
            Error::DeliveryUncertain
        })
    }
    pub(crate) async fn confirm(mut self, mut slot: Slot) -> Result<()> {
        let runtime = slot.network.runtime.clone();
        let operation = slot.operation;
        blocking(move || {
            self.pending = false;
            slot.commit(&serde_json::to_vec(&self).map_err(|_| Error::State)?)
        })
        .await
        .map_err(|_| {
            runtime.problem(operation, "confirmation", &Error::State);
            Error::DeliveryUncertain
        })
    }
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;

    #[tokio::test]
    async fn lifecycle_compacts_2048_generations_and_rejects_stale_replay() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("writer");
        let build = || -> Result<_> {
            Ok(LeyNet::builder()
                .identity(Identity::from_secret([79; 32])?)
                .namespace("com.example.lifecycle")
                .storage(FileStorage::open(&path)?)
                .build())
        };
        let owner = build()?.await?;
        let guest = LeyNet::builder()
            .namespace("com.example.lifecycle")
            .identity(Identity::generate()?)
            .storage(MemoryStorage::default())
            .build()
            .await?;
        let code = owner.invite().await?;
        let (peer, _) = tokio::try_join!(owner.accept(), guest.pair(code))?;
        let id = peer.id();
        let mut lifecycle = Lifecycle::default();
        for epoch in 1..=2048 {
            let w = Writer {
                scope: peer.job_scope()?,
                name: format!("leynet.broadcast.v2.{epoch}.edits"),
                sequence: 1,
                digest: [0; 32],
                pending: false,
            };
            let mut old = Entries::from([(
                format!("key{epoch}"),
                Entry {
                    operation: Operation::Broadcast,
                    data: hex::encode(serde_json::to_vec(&w).unwrap()),
                    payload: None,
                    retry_cache: Default::default(),
                    metadata: Default::default(),
                },
            )]);
            lifecycle.migrate(&mut old)?;
            assert!(old.is_empty());
        }
        assert_eq!(lifecycle.streams.len(), 1);
        owner
            .update(move |s| {
                s.store.lifecycle = lifecycle;
                s.store.save(s.host.profiles())
            })
            .await?;
        owner.shutdown().await?;
        let owner = build()?.await?;
        let peer = owner.peer(id)?;
        for epoch in 2049..=2060 {
            let (w, slot) = Writer::reserve(
                &peer,
                &format!("leynet.broadcast.v2.{epoch}.edits"),
                "editor",
                Operation::Broadcast,
                b"test",
            )
            .await?;
            assert_eq!(w.sequence, 1);
            w.confirm(slot).await?;
        }
        owner.recovery().retire("editor").await?;
        let (w, slot) = Writer::reserve(
            &peer,
            "leynet.broadcast.v2.2060.edits",
            "new",
            Operation::Broadcast,
            b"test",
        )
        .await?;
        assert_eq!(w.sequence, 2);
        w.confirm(slot).await?;
        assert!(matches!(
            Writer::reserve(
                &peer,
                "leynet.broadcast.v2.2059.edits",
                "old",
                Operation::Broadcast,
                b"test"
            )
            .await,
            Err(Error::Denied)
        ));
        assert!(owner.recovery().unresolved().await?.is_empty());
        assert_eq!(owner.lock()?.store.lifecycle.streams.len(), 1);
        Ok(())
    }
}
