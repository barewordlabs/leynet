//! Replay application decisions with disposable identities and private, per-run stores.
//! Scenarios contain synthetic payload sizes and node indices only.
use super::{Identity, Lab, StorageFaults, WriteFault};
use crate::{Delivery, Error, FileStorage, GroupJob, PeerLimits, Result};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// A bounded experiment. Run on a paused current-thread Tokio runtime.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    pub nodes: usize,
    pub seed: u64,
    pub actions: Vec<Action>,
}

/// One operation on a virtual application. Job numbers are local to the scenario.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Advance(u32),
    Partition(usize, usize),
    Heal,
    Rebind(usize),
    Suspend(usize),
    Resume(usize),
    /// Change the sender's admission policy.
    Permit {
        from: usize,
        to: usize,
        allow: bool,
    },
    /// Interrupt the next durable write, before or after its commit.
    Interrupt {
        after_commit: bool,
    },
    Stage {
        job: u16,
        from: usize,
        to: usize,
        bytes: usize,
    },
    /// Bound the wait in virtual milliseconds. A timed-out open is dropped.
    Deliver {
        job: u16,
        budget_ms: u32,
    },
    Inspect(u16),
    /// Commit one synthetic counter increment, or replay it after a restart.
    Command {
        from: usize,
        to: usize,
        sequence: u64,
        increment: u8,
    },
    /// Discard every runtime and path. Reopen jobs from disk with the same identities.
    Restart,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Applied,
    Missing,
    Command { applied: bool, state: [u8; 32] },
    Refused,
    TimedOut,
    BeforeCommit,
    AfterCommit,
    Receipt(Delivery),
}

/// Replay compares the effect of every operation, including persisted receipts.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScenarioTrace {
    format_version: u8,
    pub scenario: Scenario,
    pub outcomes: Vec<Outcome>,
}

impl ScenarioTrace {
    pub async fn replay(&self) -> Result<()> {
        if self.format_version != 1 || self.outcomes.len() != self.scenario.actions.len() {
            return Err(Error::Configuration);
        }
        if self.scenario.run().await?.outcomes != self.outcomes {
            return Err(Error::State);
        }
        Ok(())
    }
}

impl Scenario {
    pub async fn run(&self) -> Result<ScenarioTrace> {
        if !(2..=16).contains(&self.nodes) || self.actions.len() > 1024 {
            return Err(Error::Capacity);
        }
        let mut time = 0u64;
        for action in &self.actions {
            use Action::*;
            match *action {
                Command { .. } => time += 30_000,
                Advance(ms) | Deliver { budget_ms: ms, .. } => time += u64::from(ms),
                Stage { bytes, .. } if bytes > crate::MAX_MESSAGE => return Err(Error::Capacity),
                _ => {}
            }
        }
        if time > 600_000 {
            return Err(Error::Capacity);
        }
        let keys = (0..self.nodes)
            .map(|_| Identity::generate())
            .collect::<Result<Vec<_>>>()?;
        let fresh = || {
            Lab::new(
                keys.iter()
                    .map(|i| Identity::from_secret(*i.storage_key()))
                    .collect::<Result<_>>()?,
                self.seed,
            )
        };
        let mut lab = fresh()?;
        let root = tempfile::tempdir()?;
        let faults = StorageFaults::default();
        let store = |job: u16| {
            FileStorage::open_publication(root.path().join(job.to_string())).map(|s| faults.wrap(s))
        };
        // Retain only the external workload description across a restart.
        let mut plans = std::collections::BTreeMap::new();
        let mut outcomes = Vec::with_capacity(self.actions.len());
        for action in &self.actions {
            use Action::*;
            let outcome = match *action {
                Command {
                    from,
                    to,
                    sequence,
                    increment,
                } => {
                    let source = lab.peer(from, to)?;
                    let target = lab.peer(to, from)?;
                    let directory = root.path().join(format!("counter-{from}-{to}"));
                    let limit = Duration::from_secs(30);
                    lab.run_until(limit, async {
                        let (client, mut listener) = tokio::try_join!(
                            source.service_client("counter"),
                            target.listen_service("counter")
                        )?;
                        let server = async {
                            let request = listener.accept().await?;
                            match request.begin(directory).await? {
                                crate::Begin::Repeated(receipt) => Ok((receipt, false)),
                                crate::Begin::New(t) => {
                                    let [value] = t.command() else {
                                        return Err(Error::Packet);
                                    };
                                    let total = t
                                        .state()
                                        .first()
                                        .copied()
                                        .unwrap_or_default()
                                        .wrapping_add(*value);
                                    Ok((t.commit(vec![total]).await?, true))
                                }
                            }
                        };
                        let (reply, (receipt, applied)) =
                            tokio::try_join!(client.commit(sequence, [increment], limit), server)?;
                        if reply != receipt {
                            return Err(Error::State);
                        }
                        Ok(Outcome::Command {
                            applied,
                            state: reply.state_sha256,
                        })
                    })
                    .await?
                }
                Stage {
                    job,
                    from,
                    to,
                    bytes,
                } => {
                    let sender = lab.host(from)?;
                    let id = lab.peer(from, to)?.id();
                    if plans.insert(job, (from, to, bytes)).is_some() {
                        return Err(Error::Configuration);
                    }
                    let body = vec![job as u8; bytes];
                    match GroupJob::stage(&sender, &format!("job-{job}"), [id], &body, store(job)?)
                        .await
                    {
                        Ok(_) => Outcome::Receipt(Delivery::Pending),
                        Err(Error::Unavailable) => Outcome::BeforeCommit,
                        Err(Error::DeliveryUncertain) => Outcome::AfterCommit,
                        Err(e) => return Err(e),
                    }
                }
                Inspect(job) | Deliver { job, .. } => {
                    let &(from, to, bytes) = plans.get(&job).ok_or(Error::Configuration)?;
                    let id = lab.peer(from, to)?.id();
                    let publication = match GroupJob::restore(store(job)?).await {
                        Ok(p) => p,
                        Err(Error::State) => {
                            outcomes.push(Outcome::Missing);
                            continue;
                        }
                        Err(e) => return Err(e),
                    };
                    let receipt = *publication
                        .receipt()
                        .recipients
                        .get(&id.text())
                        .ok_or(Error::State)?;
                    if let Deliver { budget_ms, .. } = *action
                        && receipt == Delivery::Pending
                    {
                        let sender = lab.host(from)?;
                        let subscriber = lab.peer(to, from)?;
                        let name = format!("job-{job}");
                        let limit = Duration::from_millis(budget_ms.into());
                        let op = async {
                            let (group, rx) = tokio::try_join!(
                                sender.open_group(&name, [id]),
                                subscriber.channel(&name).accept()
                            )?;
                            let (done, received) =
                                tokio::try_join!(publication.deliver(&group), rx.receive())?;
                            if received != vec![job as u8; bytes] || !done.receipt().complete() {
                                return Err(Error::State);
                            }
                            Ok(())
                        };
                        match lab.run_until(limit, op).await {
                            Ok(()) => Outcome::Receipt(Delivery::Acknowledged),
                            Err(Error::Expired) => Outcome::TimedOut,
                            Err(Error::Denied) => Outcome::Refused,
                            Err(Error::Unavailable) => Outcome::BeforeCommit,
                            Err(Error::DeliveryUncertain) => Outcome::AfterCommit,
                            Err(e) => return Err(e),
                        }
                    } else {
                        Outcome::Receipt(receipt)
                    }
                }
                _ => {
                    match *action {
                        Advance(ms) => lab.advance(Duration::from_millis(ms.into())).await?,
                        Partition(a, b) => {
                            lab.host(a)?;
                            lab.host(b)?;
                            lab.partition(&[a], &[b])?;
                        }
                        Heal => lab.heal()?,
                        Rebind(n) => lab.rebind(n)?,
                        Suspend(n) => lab.host(n)?.suspend().await?,
                        Resume(n) => lab.host(n)?.resume().await?,
                        Interrupt { after_commit } => faults.interrupt(
                            0,
                            if after_commit {
                                WriteFault::AfterCommit
                            } else {
                                WriteFault::BeforeCommit
                            },
                        )?,
                        Permit { from, to, allow } => {
                            lab.peer(from, to)?.set_limits(PeerLimits {
                                channel_kinds: if allow { 255 } else { 0 },
                                ..Default::default()
                            })?
                        }
                        Restart => {
                            lab = fresh()?;
                        }
                        _ => return Err(Error::Configuration),
                    }
                    Outcome::Applied
                }
            };
            outcomes.push(outcome);
        }
        Ok(ScenarioTrace {
            format_version: 1,
            scenario: self.clone(),
            outcomes,
        })
    }
}
