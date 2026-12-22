//! Explicit, bounded recovery. Never infer non-delivery from a timeout.
use super::*;

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryOutcome {
    Completed,
    Deferred,
    Review,
    Busy,
}

#[derive(Debug, Serialize)]
pub struct RecoveryResult {
    pub key: String,
    pub operation: Operation,
    pub outcome: RecoveryOutcome,
    pub action: &'static str,
}

/// Coalescing recovery hints. Subscribe before a pass so a concurrent
/// release cannot be lost. Does not keep the network or its store alive.
pub struct RecoveryWatch(tokio::sync::watch::Receiver<bool>);
impl RecoveryWatch {
    /// Wait for a reason to recheck the inventory. False ends the loop.
    /// Dropping this future does not consume a future notification.
    pub async fn changed(&mut self) -> bool {
        if *self.0.borrow() || self.0.changed().await.is_err() {
            return false;
        }
        !*self.0.borrow_and_update()
    }
}

impl RecoveryBook {
    pub fn watch(&self) -> RecoveryWatch {
        RecoveryWatch(self.0.runtime.recovery_changed.subscribe())
    }

    /// Attempt safe work within one shared time budget. No implicit file
    /// access, uncertain replays, writer retries, archival or retirement.
    /// Each pass takes a fresh inventory. Callers can drop the future.
    pub async fn resume_safe(&self, budget: Duration) -> Result<Vec<RecoveryResult>> {
        if budget.is_zero() || budget > Duration::from_secs(300) {
            return Err(Error::Configuration);
        }
        let end = tokio::time::Instant::now() + budget;
        let (items, versions) = self
            .0
            .update(|s| {
                let items = Self::items(s)?;
                // Keep a reference to each immutable record, not its payload.
                // Reusing a job key with identical destinations must not release
                // a newer message under an earlier pass's authorization.
                let versions = s
                    .store
                    .jobs
                    .iter()
                    .filter_map(|(key, entry)| Some((key.clone(), entry.metadata.get()?.clone())))
                    .collect::<BTreeMap<_, _>>();
                Ok((items, versions))
            })
            .await?;
        let mut reports = Vec::new();
        let mut left = items
            .iter()
            .filter(|i| {
                !i.busy && i.state == WorkState::Pending && i.operation == Operation::Publication
            })
            .count();
        for item in items.into_iter().filter(|i| i.retry.is_some()) {
            use RecoveryOutcome::*;
            let (outcome, action) = if item.busy {
                (Busy, item.action)
            } else if item.operation == Operation::Enrollment {
                // Only confirm an already authenticated, negotiated connection.
                let id = Id::parse(&item.key)?;
                let ready = self
                    .0
                    .peer(id)
                    .and_then(|p| p.status())
                    .is_ok_and(|s| s.online && s.negotiated.is_some());
                if ready && tokio::time::Instant::now() < end {
                    match self.0.reconcile(id, Duration::ZERO).await {
                        Ok(_) => (Completed, "Enrollment confirmed."),
                        Err(Error::DeliveryUncertain | Error::NoRoute | Error::Denied) => {
                            (Review, item.action)
                        }
                        Err(e) => return Err(e),
                    }
                } else {
                    (Review, item.action)
                }
            } else if item.operation == Operation::Publication && item.state == WorkState::Pending {
                let share =
                    end.saturating_duration_since(tokio::time::Instant::now()) / left.max(1) as u32;
                left = left.saturating_sub(1);
                if share.is_zero() || self.0.runtime.suspended.load(Ordering::Acquire) {
                    (
                        Deferred,
                        "Retry when the network is active and time is available.",
                    )
                } else {
                    let version = versions.get(&item.key).ok_or(Error::State)?;
                    match tokio::time::timeout(
                        share,
                        self.resume_publication(&item, version, share),
                    )
                    .await
                    {
                        Ok(Ok(Completed)) => (
                            Completed,
                            "All remaining destinations are settled. Inspect the receipt before retiring.",
                        ),
                        Ok(Ok(Review)) | Err(_) => (
                            Review,
                            "Check current receipts before retrying. A timed-out write may have arrived.",
                        ),
                        Ok(Ok(_))
                        | Ok(Err(
                            Error::Capacity
                            | Error::Unavailable
                            | Error::ServiceUnavailable
                            | Error::NoRoute,
                        )) => (
                            Deferred,
                            "Retry when the peer and channel capacity are available.",
                        ),
                        Ok(Err(Error::State | Error::Denied)) => (
                            Review,
                            "Inspect the current lease, destination and access grant.",
                        ),
                        Ok(Err(e)) => return Err(e),
                    }
                }
            } else {
                (Review, item.action)
            };
            reports.push(RecoveryResult {
                key: item.key,
                operation: item.operation,
                outcome,
                action,
            });
        }
        Ok(reports)
    }

    async fn resume_publication(
        &self,
        item: &WorkItem,
        version: &Arc<WorkDetails>,
        share: Duration,
    ) -> Result<RecoveryOutcome> {
        let deadline = tokio::time::Instant::now() + share;
        let mut slot = self.slot(&item.key, Operation::Publication)?;
        slot.automatic = true;
        {
            let state = self.0.lock()?;
            let current = state
                .store
                .jobs
                .get(&item.key)
                .and_then(|e| e.metadata.get());
            if !current.is_some_and(|v| Arc::ptr_eq(version, v)) {
                return Ok(RecoveryOutcome::Review);
            }
        }
        let mut job = GroupJob::restore(slot).await?;
        // The lease is now held. Re-check the destination list, pins and
        // receipt before opening a socket, including after key reuse.
        let name = item.details.name.as_deref().ok_or(Error::Configuration)?;
        if !job.matches_pending(name, &item.details.recipients) {
            return Ok(RecoveryOutcome::Review);
        }
        let pending = item
            .details
            .recipients
            .iter()
            .filter(|(_, s)| **s == Delivery::Pending)
            .map(|(id, _)| Id::parse(id))
            .collect::<Result<Vec<_>>>()?;
        // Bound simultaneous handshakes independently of roster size.
        // Each wave shares one intent commit and one settlement commit.
        // A stalled handshake can use at most half of this wave's share.
        let width = self.0.resource_budget().channels.clamp(1, 8);
        let mut waves = pending.chunks(width);
        while let Some(ids) = waves.next() {
            let now = tokio::time::Instant::now();
            let wave = deadline.saturating_duration_since(now) / (waves.len() + 1) as u32;
            let slice = wave / 2;
            let close_by = now + wave;
            // Each submitted send resolves independently before the outer
            // timeout. Keep a settlement margin for writing all receipts.
            let send_by = close_by - (wave / 10).min(Duration::from_millis(250));
            if slice.is_zero() {
                break;
            }
            let mut peers = Vec::new();
            for &id in ids {
                // Requesting a peer activates an on-demand route. Check
                // the gate first. Let the bounded open await authentication
                // after a resume instead of losing the only wake-up.
                if !self.0.runtime.permits(id, ChannelKind::Messages)? {
                    continue;
                }
                let Ok(peer) = self.0.peer(id) else { continue };
                let status = peer.status()?;
                if status.state != crate::mesh::PeerState::Incompatible
                    && status.access.service()
                    && job.pinned(&peer)?
                {
                    peers.push(peer);
                }
            }
            let opened = futures_util::future::join_all(peers.into_iter().map(|peer| async move {
                let result = tokio::time::timeout_at(now + slice, peer.channel(name).open()).await;
                (peer.id(), result)
            }))
            .await;
            let mut members = Vec::new();
            for (id, result) in opened {
                match result {
                    Ok(Ok(channel)) if self.0.runtime.permits(id, ChannelKind::Messages)? => {
                        members.push((id, channel));
                    }
                    Ok(Err(
                        Error::Denied
                        | Error::Unavailable
                        | Error::Capacity
                        | Error::State
                        | Error::NoRoute
                        | Error::ServiceUnavailable,
                    ))
                    | Err(_)
                    | Ok(Ok(_)) => {}
                    Ok(Err(e)) => return Err(e),
                }
            }
            if members.is_empty() || tokio::time::Instant::now() >= send_by {
                continue;
            }
            let group = GroupChannel::connected(&self.0, name, members);
            job = job.deliver_until(&group, Some(send_by)).await?;
            let _ = tokio::time::timeout_at(close_by, group.close()).await;
        }
        let receipt = job.receipt();
        Ok(
            if receipt
                .recipients
                .values()
                .any(|v| *v == Delivery::Uncertain)
            {
                RecoveryOutcome::Review
            } else if receipt.recipients.values().any(|v| *v == Delivery::Pending) {
                RecoveryOutcome::Deferred
            } else {
                RecoveryOutcome::Completed
            },
        )
    }

    /// Opt in to ongoing recovery for the lifetime of this future. No
    /// detached task. Drop to stop. A storage failure ends the loop.
    pub async fn maintain(&self, interval: Duration, budget: Duration) -> Result<()> {
        if !(Duration::from_secs(1)..=Duration::from_secs(86400)).contains(&interval) {
            return Err(Error::Configuration);
        }
        let mut changes = self.watch();
        loop {
            let reports = match self.resume_safe(budget).await {
                // Shutdown may race a pass already queued on a storage worker.
                Err(Error::State) if self.0.inner.lock().is_ok_and(|s| s.closed) => return Ok(()),
                result => result?,
            };
            if !reports.is_empty() {
                self.0.runtime.record(
                    "recovery_pass",
                    "Inspect the recovery inventory for remaining actions.",
                );
            }
            if let Ok(false) = tokio::time::timeout(interval, changes.changed()).await {
                return Ok(());
            }
        }
    }

    /// Reopen an existing transfer with an explicitly authorized path.
    /// The original plan still verifies path, namespace, direction and both cards.
    pub async fn reopen_transfer(
        &self,
        key: &str,
        path: impl AsRef<std::path::Path>,
    ) -> Result<crate::TransferJob> {
        let slot = self.slot(key, Operation::Transfer)?;
        let details = {
            let s = self.0.lock()?;
            s.store.jobs.get(key).ok_or(Error::State)?.details()?
        };
        let id = Id::parse(details.peer.as_deref().ok_or(Error::Configuration)?)?;
        let name = details.name.ok_or(Error::Configuration)?;
        crate::TransferJob::with_store(
            self.0.peer(id)?,
            &name,
            path,
            details.receive_limit,
            move || Ok(Box::new(slot)),
        )
        .await
    }
}
