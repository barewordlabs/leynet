//! A consistent view of durable state. No path, key material or message bytes.
use super::*;
use std::collections::{BTreeSet, VecDeque};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkState {
    Pending,
    Uncertain,
    Blocked,
    Complete,
    Archived,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct WorkDetails {
    pub name: Option<String>,
    pub peer: Option<String>,
    pub recipients: BTreeMap<String, Delivery>,
    pub epoch: Option<u64>,
    pub sequence: Option<u64>,
    pub sha256: Option<String>,
    pub bytes: Option<u64>,
    pub receive_limit: Option<u64>,
    pub resumed_from: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WorkItem {
    pub key: String,
    pub operation: Operation,
    pub state: WorkState,
    pub details: WorkDetails,
    pub retry: Option<Retry>,
    pub action: &'static str,
    pub busy: bool,
    pub can_retire: bool,
    pub can_abandon: bool,
    pub can_archive: bool,
    pub record_bytes: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Archive {
    pub key: String,
    pub operation: Operation,
    pub details: WorkDetails,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Route {
    pub operation: Operation,
    pub name: String,
    pub peer: String,
}
impl Writer {
    pub(super) fn route(&self, operation: Operation) -> Result<Route> {
        let (name, _) = self.logical_name(operation)?;
        Ok(Route {
            operation,
            name: name.to_owned(),
            peer: crate::identity::card_id(&self.scope.2)
                .ok_or(Error::Configuration)?
                .text(),
        })
    }
}
#[derive(Debug, Serialize)]
pub struct WriterStatus {
    pub stream: String,
    pub key: Option<String>,
    pub epoch: u64,
    pub sequence: u64,
    pub sealed: bool,
    pub can_retire: bool,
    pub operation: Option<Operation>,
    pub name: Option<String>,
    pub peer: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Inventory {
    pub items: Vec<WorkItem>,
    pub writers: Vec<WriterStatus>,
    pub archive_limit: usize,
    pub job_limit: usize,
    pub stream_limit: usize,
    pub live_jobs: usize,
    pub reclaimable: usize,
    pub profile_bytes: usize,
    pub profile_limit: usize,
    pub leased_keys: Vec<String>,
}

impl Lifecycle {
    pub(in crate::application) fn extended(&self) -> bool {
        !self.archive.is_empty()
            || self.archive_limit != JOB_LIMIT
            || self.streams.values().any(|c| c.route.is_some())
    }
    pub(super) fn check_archive(&self, jobs: &Entries) -> Result<()> {
        let mut seen = BTreeSet::new();
        if self.archive_limit > JOB_LIMIT || self.archive.len() > self.archive_limit {
            return Err(Error::Configuration);
        }
        for a in &self.archive {
            let d = &a.details;
            if !seen.insert(&a.key)
                || !trust::valid_account(&a.key)
                || jobs.contains_key(&a.key)
                || d.name.as_ref().is_none_or(|n| {
                    n.is_empty() || n.len() > 128 || !n.bytes().all(|b| b.is_ascii_graphic())
                })
                || d.epoch.is_some()
                || d.sequence.is_some()
                || match a.operation {
                    Operation::Publication => {
                        d.peer.is_some()
                            || d.receive_limit.is_some()
                            || d.resumed_from.is_some()
                            || d.sha256.is_some()
                            || d.bytes.is_none_or(|n| n > crate::MAX_MESSAGE as u64)
                            || d.recipients.is_empty()
                            || d.recipients.len() > GroupJob::MAX_RECIPIENTS
                            || d.recipients.iter().any(|(id, s)| {
                                Id::parse(id).is_err()
                                    || !matches!(s, Delivery::Acknowledged | Delivery::Revoked)
                            })
                    }
                    Operation::Transfer => {
                        d.peer.as_ref().is_none_or(|id| Id::parse(id).is_err())
                            || !d.recipients.is_empty()
                            || d.bytes.is_none_or(|n| {
                                d.resumed_from.is_none_or(|offset| offset > n)
                                    || d.receive_limit.is_some_and(|limit| n > limit)
                            })
                            || d.sha256.as_ref().is_none_or(|v| {
                                v.len() != 64 || !v.bytes().all(|b| b.is_ascii_hexdigit())
                            })
                    }
                    _ => true,
                }
            {
                return Err(Error::Configuration);
            }
        }
        for c in self.streams.values() {
            if c.key.as_ref().is_some_and(|k| seen.contains(k))
                || c.route.as_ref().is_some_and(|r| {
                    !matches!(r.operation, Operation::Broadcast | Operation::Command)
                        || Id::parse(&r.peer).is_err()
                        || r.name.is_empty()
                        || r.name.len() > 128
                        || !r.name.bytes().all(|b| b.is_ascii_graphic())
                        || (r.operation == Operation::Command && c.epoch != 0)
                })
            {
                return Err(Error::Configuration);
            }
        }
        Ok(())
    }
    fn push(&mut self, row: Archive) {
        self.archive.push_back(row);
        self.archive
            .drain(..self.archive.len().saturating_sub(self.archive_limit));
    }
}

impl Entry {
    pub(super) fn details(&self) -> Result<WorkDetails> {
        if let Some(details) = self.metadata.get() {
            return Ok((**details).clone());
        }
        let value = self.decode_details()?;
        let _ = self.metadata.set(Arc::new(value.clone()));
        Ok(value)
    }
    fn decode_details(&self) -> Result<WorkDetails> {
        match self.operation {
            Operation::Transfer => crate::transfer::details(&self.bytes()?),
            Operation::Publication => group::details(&self.bytes()?),
            Operation::Broadcast | Operation::Command => {
                let writer = self.writer()?;
                let route = writer.route(self.operation)?;
                Ok(WorkDetails {
                    name: Some(route.name),
                    peer: Some(route.peer),
                    epoch: if self.operation == Operation::Broadcast {
                        Some(writer.stream(self.operation)?.1)
                    } else {
                        None
                    },
                    sequence: Some(writer.sequence),
                    sha256: Some(hex::encode(writer.digest)),
                    ..Default::default()
                })
            }
            _ => Err(Error::Configuration),
        }
    }
    pub(in crate::application) fn terminal(&self) -> Result<bool> {
        Ok(
            matches!(self.operation, Operation::Transfer | Operation::Publication)
                && self.pending()?.is_none(),
        )
    }
}

// A transaction holds displaced entries until the manifest commits. On
// failure restore both the full jobs and any displaced archive receipts.
pub(in crate::application) struct Displaced {
    jobs: Entries,
    archive: VecDeque<Archive>,
}
impl Displaced {
    pub(in crate::application) fn restore(self, store: &mut Store) {
        store.lifecycle.archive = self.archive;
        store.jobs.extend(self.jobs);
    }
}
impl Store {
    // Resource polling must not clone writer routes, receipts, or payload metadata.
    pub(in crate::application) fn resource_rows(
        &self,
        busy: &BTreeMap<String, BTreeSet<Id>>,
    ) -> Result<Vec<ResourceUse>> {
        if self.poisoned {
            return Err(Error::DeliveryUncertain);
        }
        let life = &self.lifecycle;
        let mut reclaimable = false;
        if life.archive_limit > 0 {
            for (key, entry) in &self.jobs {
                if !busy.contains_key(key) && !life.blocked.contains(key) && entry.terminal()? {
                    reclaimable = true;
                    break;
                }
            }
        }
        let row =
            |kind, used, limit, action| ResourceUse::new(kind, None, None, used, limit, action);
        Ok(vec![
            row(
                ResourceKind::Jobs,
                self.jobs.len(),
                JOB_LIMIT,
                if reclaimable {
                    "The next admission can archive idle completed jobs."
                } else {
                    "Close live handles and resolve or retire jobs listed in inventory."
                },
            ),
            row(
                ResourceKind::JobLeases,
                busy.len(),
                JOB_LIMIT,
                "Close an active recovery handle to free a lease.",
            ),
            row(
                ResourceKind::ProfileBytes,
                self.logical_bytes,
                storage::MAX,
                "Archive completed work or release older receipts.",
            ),
            row(
                ResourceKind::Archive,
                life.archive.len(),
                life.archive_limit,
                "Export receipts before automatic FIFO eviction.",
            ),
            row(
                ResourceKind::WriterStreams,
                life.streams.len(),
                STREAM_LIMIT,
                "Reuse logical streams. Retiring a key preserves its sequence fence.",
            ),
        ])
    }
    pub(in crate::application) fn compact(
        &mut self,
        busy: &BTreeMap<String, BTreeSet<Id>>,
        only: Option<&str>,
    ) -> Result<Displaced> {
        let mut staged = Vec::new();
        if self.lifecycle.archive_limit > 0 {
            for (key, e) in &self.jobs {
                if only.is_some_and(|k| k != key)
                    || busy.contains_key(key)
                    || self.lifecycle.blocked.contains(key)
                    || !e.terminal()?
                {
                    continue;
                }
                staged.push(Archive {
                    key: key.clone(),
                    operation: e.operation,
                    details: e.details()?,
                });
            }
        }
        let mut old = Displaced {
            jobs: Entries::new(),
            archive: self.lifecycle.archive.clone(),
        };
        for row in staged {
            if let Some(entry) = self.jobs.remove(&row.key) {
                old.jobs.insert(row.key.clone(), entry);
                self.lifecycle.push(row);
            }
        }
        Ok(old)
    }
    pub(super) fn admit_job(
        &mut self,
        profiles: &crate::Profiles,
        busy: &BTreeMap<String, BTreeSet<Id>>,
    ) -> Result<()> {
        let first = if self.jobs.len() > JOB_LIMIT {
            Err(Error::Capacity)
        } else {
            self.save(profiles)
        };
        if self.poisoned || !matches!(first, Err(Error::Capacity)) {
            return first;
        }
        let old = self.compact(busy, None)?;
        if old.jobs.is_empty() || self.jobs.len() > JOB_LIMIT {
            old.restore(self);
            return Err(Error::Capacity);
        }
        if let Err(e) = self.save(profiles) {
            old.restore(self);
            return Err(e);
        }
        Ok(())
    }
}
impl RecoveryBook {
    pub(super) async fn live_items(&self) -> Result<Vec<WorkItem>> {
        self.0.update(|s| Self::items(s)).await
    }
    pub(super) fn items(s: &State) -> Result<Vec<WorkItem>> {
        let store = &s.store;
        if store.poisoned {
            return Err(Error::DeliveryUncertain);
        }
        let life = &store.lifecycle;
        let mut items = Vec::new();
        for id in &store.pending {
            items.push(WorkItem {
                key: id.text(),
                operation: Operation::Enrollment,
                state: WorkState::Uncertain,
                details: WorkDetails {
                    peer: Some(id.text()),
                    ..Default::default()
                },
                retry: Some(Retry::VerifyReceipt),
                action: Retry::VerifyReceipt.action(Operation::Enrollment),
                busy: false,
                can_retire: false,
                can_abandon: false,
                can_archive: false,
                record_bytes: 0,
            });
        }
        for (key, entry) in &store.jobs {
            let busy = s.busy.contains_key(key);
            let retry = if life.blocked.contains(key) {
                Some(Retry::Never)
            } else {
                entry.pending()?
            };
            let state = match retry {
                None => WorkState::Complete,
                Some(Retry::Never) => WorkState::Blocked,
                Some(Retry::VerifyReceipt | Retry::SameRequest) => WorkState::Uncertain,
                _ => WorkState::Pending,
            };
            let action = if busy {
                "Close the active operation handle before changing its record."
            } else {
                match retry {
                    Some(r) => r.action(entry.operation),
                    None if life.archive_limit == 0 => "Retire the completed job.",
                    None => "Retire the completed job or archive its receipt.",
                }
            };
            items.push(WorkItem {
                key: key.clone(),
                operation: entry.operation,
                state,
                details: entry.details()?,
                retry,
                action,
                busy,
                can_retire: !busy && matches!(state, WorkState::Complete | WorkState::Blocked),
                can_abandon: !busy && retry.is_some(),
                can_archive: !busy && state == WorkState::Complete && life.archive_limit > 0,
                record_bytes: entry.data.len() / 2,
            });
        }
        Ok(items)
    }
    /// Includes live and archived jobs, pending enrollment and durable writer fences.
    pub async fn inventory(&self) -> Result<Inventory> {
        self.0
            .update(|s| {
                let mut items = Self::items(s)?;
                let store = &s.store;
                let life = &store.lifecycle;
                for a in &life.archive {
                    items.push(WorkItem {
                        key: a.key.clone(),
                        operation: a.operation,
                        state: WorkState::Archived,
                        details: a.details.clone(),
                        retry: None,
                        action: "Retire the archived receipt to release its key.",
                        busy: false,
                        can_retire: true,
                        can_abandon: false,
                        can_archive: false,
                        record_bytes: 0,
                    });
                }
                let writers = life
                    .streams
                    .iter()
                    .map(|(stream, c)| WriterStatus {
                        stream: stream.clone(),
                        key: c.key.clone(),
                        epoch: c.epoch,
                        sequence: c.sequence,
                        sealed: c.sequence == u64::MAX,
                        can_retire: c.key.as_ref().is_some_and(|k| {
                            !s.busy.contains_key(k) && !store.jobs.contains_key(k)
                        }),
                        operation: c.route.as_ref().map(|r| r.operation),
                        name: c.route.as_ref().map(|r| r.name.clone()),
                        peer: c.route.as_ref().map(|r| r.peer.clone()),
                    })
                    .collect();
                Ok(Inventory {
                    reclaimable: items.iter().filter(|i| i.can_archive).count(),
                    items,
                    writers,
                    archive_limit: life.archive_limit,
                    job_limit: JOB_LIMIT,
                    stream_limit: STREAM_LIMIT,
                    live_jobs: store.jobs.len(),
                    profile_bytes: store.logical_bytes,
                    profile_limit: storage::MAX,
                    leased_keys: s.busy.keys().cloned().collect(),
                })
            })
            .await
    }
    /// Archive a terminal record without retaining payload bytes.
    pub async fn archive(&self, key: &str) -> Result<()> {
        let key = key.to_owned();
        self.0
            .update(move |s| {
                let old = s.store.compact(&s.busy, Some(&key))?;
                if old.jobs.is_empty() {
                    return Err(Error::Denied);
                }
                if let Err(e) = s.store.save(s.host.profiles()) {
                    old.restore(&mut s.store);
                    return Err(e);
                }
                Ok(())
            })
            .await
    }
    /// Bound compact receipts. Zero opts out of automatic reclamation.
    /// Reducing the bound discards the oldest archived receipts immediately.
    pub async fn set_archive_limit(&self, limit: usize) -> Result<()> {
        if limit > JOB_LIMIT {
            return Err(Error::Configuration);
        }
        self.0
            .update(move |s| {
                if s.host.profiles().group().is_none() && s.carrier.is_none() {
                    return Err(Error::State);
                }
                let life = &mut s.store.lifecycle;
                let old = life.archive.clone();
                let prior = std::mem::replace(&mut life.archive_limit, limit);
                life.archive
                    .drain(..life.archive.len().saturating_sub(limit));
                if let Err(e) = s.store.save(s.host.profiles()) {
                    s.store.lifecycle.archive = old;
                    s.store.lifecycle.archive_limit = prior;
                    return Err(e);
                }
                Ok(())
            })
            .await
    }
}
