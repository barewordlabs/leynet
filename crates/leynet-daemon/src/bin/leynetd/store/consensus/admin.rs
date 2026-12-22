//! Private management commands. Membership transitions are committed by
//! Raft itself. A timeout is ambiguous, so inspect status before retrying.
use super::{Client, DEADLINE, Node, Op, membership::Members, recovery};
use crate::{Failure, Result};
use raft::eraftpb::{ConfChange, ConfChangeType};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{net::SocketAddr, path::PathBuf};
use tokio::{sync::oneshot, time::timeout};

#[derive(clap::Subcommand, Deserialize, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Admin {
    /// Read local membership and replication progress, including on standbys.
    Status,
    /// Add the next unused member ID as a non-voting learner.
    Add {
        #[arg(long)]
        id: u64,
        #[arg(long)]
        address: SocketAddr,
    },
    /// Promote a caught-up learner to voting membership.
    Promote {
        #[arg(long)]
        id: u64,
    },
    /// Remove another member. At least three voters must remain.
    Remove {
        #[arg(long)]
        id: u64,
    },
    /// Request leadership transfer to a current, caught-up voter.
    Transfer {
        #[arg(long)]
        id: u64,
    },
    /// Export an encrypted backup or provision the named learner on the leader.
    Export {
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        learner: Option<u64>,
    },
}

pub(super) type Response = oneshot::Sender<Result<Value>>;
pub(super) struct Pending {
    pub members: Members,
    pub reply: Response,
}

#[derive(Default, Serialize, Clone)]
pub(crate) struct Status {
    pub id: u64,
    pub leader: u64,
    pub term: u64,
    pub commit: u64,
    pub applied: u64,
    pub last_index: u64,
    pub next_id: u64,
    pub membership_enabled: bool,
    pub members: Vec<Progress>,
}

#[derive(Serialize, Clone)]
pub(crate) struct Progress {
    pub id: u64,
    address: SocketAddr,
    pub learner: bool,
    pub matched: Option<u64>,
    pub active: bool,
}

impl Client {
    pub(crate) fn status(&self) -> Result<Status> {
        if self.tx.is_closed() {
            return Err(Failure::Consensus);
        }
        self.status
            .lock()
            .map(|s| s.clone())
            .map_err(|_| Failure::Consensus)
    }
    pub(crate) async fn admin(&self, cmd: Admin) -> Result<Value> {
        if matches!(cmd, Admin::Status) {
            return Ok(json!(self.status()?));
        }
        let term = self.request(Op::Barrier).await?.epoch;
        let fence = self
            .active
            .lock()
            .map_err(|_| Failure::Fenced)?
            .as_ref()
            .filter(|(epoch, f)| *epoch == term && f.valid())
            .map(|(_, f)| f.clone())
            .ok_or(Failure::Inactive)?;
        let (tx, rx) = oneshot::channel();
        self.admin_tx
            .try_send((term, fence, cmd, tx))
            .map_err(|_| Failure::Busy)?;
        timeout(DEADLINE, rx)
            .await
            .map_err(|_| Failure::Fenced)?
            .map_err(|_| Failure::Consensus)?
    }
}

impl Node {
    pub(super) fn status(&self) -> Result<Status> {
        let r = &self.raw.raft;
        let log = self.disk.log()?;
        let book = log.members();
        let leader = r.leader_id == r.id;
        let members = book
            .nodes
            .iter()
            .map(|(&id, &address)| {
                let p = r.prs().get(id);
                Progress {
                    id,
                    address,
                    learner: book.learner == Some(id),
                    matched: if id == r.id {
                        Some(r.raft_log.last_index())
                    } else {
                        p.filter(|_| leader).map(|p| p.matched)
                    },
                    active: id == r.id || (leader && p.is_some_and(|p| p.recent_active)),
                }
            })
            .collect();
        Ok(Status {
            id: r.id,
            leader: r.leader_id,
            term: r.term,
            commit: r.raft_log.committed,
            applied: log.commit,
            last_index: r.raft_log.last_index(),
            next_id: book.last_id + 1,
            membership_enabled: log.membership.is_some(),
            members,
        })
    }

    pub(super) fn execute(&mut self, cmd: Admin) -> Result<Option<Members>> {
        let r = &self.raw.raft;
        let members = self.disk.log()?.members();
        if self.pending.is_some()
            || r.has_pending_conf()
            || r.raft_log.last_index() != self.disk.log()?.commit
        {
            return Err(Failure::Busy);
        }
        let caught_up = |id| {
            r.prs()
                .get(id)
                .is_some_and(|p| p.matched == r.raft_log.last_index() && p.recent_active)
        };
        let (kind, id, context) = match cmd {
            Admin::Add { id, address } => (
                ConfChangeType::AddLearnerNode,
                id,
                serde_json::to_vec(&address).map_err(|_| Failure::Config)?,
            ),
            Admin::Promote { id } if caught_up(id) => (ConfChangeType::AddNode, id, vec![]),
            Admin::Remove { id } if id != r.id => (ConfChangeType::RemoveNode, id, vec![]),
            Admin::Transfer { id }
                if id != r.id && Some(id) != members.learner && caught_up(id) =>
            {
                self.raw.transfer_leader(id);
                return Ok(None);
            }
            _ => return Err(Failure::Refused),
        };
        if self.disk.log()?.membership.is_none() {
            return Err(Failure::Upgrade);
        }
        let change = ConfChange {
            node_id: id,
            change_type: kind as i32,
            context,
            ..Default::default()
        };
        let next = members.changed(&change)?;
        // Require a reachable majority under the resulting configuration.
        let voters = next.conf().voters;
        if voters
            .iter()
            .filter(|&&id| id == r.id || caught_up(id))
            .count()
            <= voters.len() / 2
        {
            return Err(Failure::Busy);
        }
        self.raw.propose_conf_change(vec![], change)?;
        Ok(Some(next))
    }

    pub(super) fn administer(
        &mut self,
        term: i64,
        fence: leynet_host::Fence,
        cmd: Admin,
        reply: Response,
    ) -> Result<()> {
        self.disk.verify()?;
        if !fence.valid() || self.leader.is_none_or(|(t, _)| t as i64 != term) {
            let _ = reply.send(Err(Failure::Fenced));
            return Ok(());
        }
        if let Admin::Export { output, learner } = cmd {
            let Ok(slot) = self.export_slot.clone().try_acquire_owned() else {
                let _ = reply.send(Err(Failure::Busy));
                return Ok(());
            };
            let image = match recovery::capture(&self.disk, learner) {
                Ok(image) => image,
                Err(e) => {
                    let _ = reply.send(Err(e));
                    return Ok(());
                }
            };
            let key = self.network.key.clone();
            let receipt = json!({"term":term,"revision":self.disk.applied()?.revision,"index":self.disk.log()?.commit});
            // Keep the permit even if the caller times out. The worker owns
            // only an immutable committed image and cannot block Raft ticks.
            tokio::task::spawn_blocking(move || {
                let result = recovery::write(image, &key, &output).map(|()| receipt);
                drop(slot);
                let _ = reply.send(result);
            });
            return Ok(());
        }
        match self.execute(cmd) {
            Ok(Some(members)) => self.pending = Some(Pending { members, reply }),
            Ok(None) => {
                let _=reply.send(Ok(json!({"term":term,"revision":self.disk.applied()?.revision,"index":self.disk.log()?.commit})));
            }
            Err(e) => {
                let _ = reply.send(Err(e));
            }
        }
        Ok(())
    }
}
