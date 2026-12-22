//! Replicated service authority. Only a leader with a fresh quorum ReadIndex
//! may serve. Each new term waits out all possible prior local grants.
mod admin;
mod membership;
mod recovery;
pub(crate) use admin::Admin;
pub(crate) use recovery::install;
mod journal;
mod network;
#[cfg(test)]
mod simulation;

use leynet_host::{Fence, LeaseStart};
use raft::{RawNode, SnapshotStatus, StateRole, Storage, storage::MemStorage};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::{MissedTickBehavior, interval, timeout};
use zeroize::Zeroizing;

use super::{Grant, State, local::Disk};
use crate::{
    Config, Failure, Result,
    config::{Raft, private_file},
};
pub use journal::Journal;
use network::{Event, Network};

const GRANT: Duration = Duration::from_secs(5);
const HANDOFF: Duration = Duration::from_secs(7);
const DEADLINE: Duration = Duration::from_secs(2);

enum Op {
    Load,
    Barrier,
    Save(State),
}
type Reply = oneshot::Sender<Result<State>>;
type Management = (i64, Fence, Admin, admin::Response);
pub struct Client {
    admin_tx: mpsc::Sender<Management>,
    status: Arc<Mutex<admin::Status>>,
    barrier: tokio::sync::Mutex<()>,
    tx: mpsc::Sender<(Op, Reply)>,
    active: Mutex<Option<(i64, Fence)>>,
}

impl Drop for Client {
    fn drop(&mut self) {
        if let Ok(Some((_, f))) = self.active.get_mut() {
            f.revoke();
        }
    }
}

impl Client {
    async fn request(&self, op: Op) -> Result<State> {
        // Serialize barriers so an administrative read cannot displace renewal.
        let _guard = if matches!(op, Op::Barrier) {
            Some(self.barrier.lock().await)
        } else {
            None
        };
        let (tx, rx) = oneshot::channel();
        self.tx.try_send((op, tx)).map_err(|_| Failure::Consensus)?;
        timeout(DEADLINE, rx)
            .await
            .map_err(|_| Failure::Fenced)?
            .map_err(|_| Failure::Consensus)?
    }
    pub async fn load(&self) -> Result<State> {
        self.request(Op::Load).await
    }

    pub async fn acquire(&self, state: &State) -> Result<Option<Grant>> {
        let start = LeaseStart::now();
        let current = match self.request(Op::Barrier).await {
            Ok(current) => current,
            Err(Failure::Inactive) => return Ok(None),
            Err(e) => return Err(e),
        };
        if &current != state || !state.enabled {
            return Ok(None);
        }
        let mut slot = self.active.lock().map_err(|_| Failure::Fenced)?;
        if slot.is_some() {
            return Ok(None);
        }
        let fence = Fence::leased(start, GRANT);
        if !fence.valid() {
            return Err(Failure::Fenced);
        }
        *slot = Some((state.epoch, fence.clone()));
        Ok(Some(Grant {
            epoch: state.epoch,
            fence,
        }))
    }

    pub async fn renew(&self, grant: &Grant) -> Result<()> {
        let start = LeaseStart::now();
        if !grant.fence.valid()
            || self
                .request(Op::Barrier)
                .await
                .map_err(|_| Failure::Fenced)?
                .epoch
                != grant.epoch
            || !grant.fence.renew(start)
        {
            return Err(Failure::Fenced);
        }
        Ok(())
    }

    pub async fn save(&self, epoch: i64, revision: i64, sealed: &[u8]) -> Result<()> {
        let current = self.load().await?;
        let next = current.updated(epoch, revision, sealed)?;
        let live = || {
            self.active.lock().is_ok_and(|s| {
                s.as_ref()
                    .is_some_and(|(term, f)| *term == epoch && f.valid())
            })
        };
        if !live() {
            return Err(Failure::Fenced);
        }
        self.request(Op::Save(next)).await?;
        if !live() {
            return Err(Failure::Fenced);
        }
        Ok(())
    }
}

pub fn secret(cfg: &Config, r: &Raft) -> Result<Zeroizing<[u8; 32]>> {
    let bytes = private_file(&r.key_file, 32)?;
    if bytes.as_slice() == [0; 32] {
        return Err(Failure::Config);
    }
    if let crate::config::Service::Owner { key_file, .. } = &cfg.service
        && bytes == private_file(key_file, 32)?
    {
        return Err(Failure::Config);
    }
    Ok(Zeroizing::new(
        bytes.as_slice().try_into().map_err(|_| Failure::Config)?,
    ))
}

pub async fn start(cfg: &Config, r: &Raft) -> Result<Client> {
    let mut disk = Disk::open(cfg)?;
    let state = disk.applied()?.clone();
    if !state.enabled {
        return Err(Failure::Missing);
    }
    let key = secret(cfg, r)?;
    let domain = Sha256::new()
        .chain_update(b"leynet/raft/v1")
        .chain_update(disk.log()?.seed)
        .chain_update(serde_json::to_vec(&r.peers).map_err(|_| Failure::Config)?)
        .chain_update(cfg.role())
        .chain_update(&cfg.cluster)
        .finalize()
        .into();
    let address = *disk
        .log()?
        .members()
        .nodes
        .get(&r.id)
        .ok_or(Failure::Config)?;
    let network = Arc::new(Network {
        id: r.id,
        return_address: (r.id > r.peers.len() as u64).then_some(address),
        key,
        domain,
    });
    let listener = TcpListener::bind(address).await?;
    if disk.log()?.id == 0 || disk.log()?.format_version == 0 {
        disk.journal.as_mut().ok_or(Failure::Consensus)?.id = r.id;
        disk.publish(state)?;
    }
    let node = Node::new(disk, network)?;
    let status = Arc::new(Mutex::new(node.status()?));
    let view = status.clone();
    let (admin_tx, admin_rx) = mpsc::channel(4);
    let (tx, rx) = mpsc::channel(8);
    // SAC synchronization must never block the daemon's async workers.
    tokio::task::spawn_blocking(move || {
        if let Err(reason) =
            tokio::runtime::Handle::current().block_on(node.run(listener, rx, admin_rx, view))
        {
            tracing::error!(event="raft_stopped",reason=%reason);
        }
    });
    Ok(Client {
        admin_tx,
        status,
        barrier: tokio::sync::Mutex::new(()),
        tx,
        active: Mutex::new(None),
    })
}

struct Node {
    // Only authenticated responses in this leadership term count.
    capable: std::collections::BTreeSet<u64>,
    export_slot: Arc<tokio::sync::Semaphore>,
    pending: Option<admin::Pending>,
    raw: RawNode<MemStorage>,
    disk: Disk,
    network: Arc<Network>,
    io: JoinSet<Event>,
    leader: Option<(u64, Instant)>,
    read: Option<(Vec<u8>, Reply)>,
    write: Option<(State, Reply)>,
}

impl Node {
    fn new(disk: Disk, network: Arc<Network>) -> Result<Self> {
        let mem = disk.log()?.restore()?;
        let params = raft::Config {
            id: network.id,
            applied: disk.log()?.commit,
            heartbeat_tick: 3,
            election_tick: 15,
            check_quorum: true,
            pre_vote: true,
            max_size_per_msg: 768 * 1024,
            max_inflight_msgs: 4,
            max_uncommitted_size: 768 * 1024,
            ..Default::default()
        };
        let raw = RawNode::new(&params, mem, &slog::Logger::root(slog::Discard, slog::o!()))?;
        Ok(Self {
            capable: Default::default(),
            export_slot: Arc::new(tokio::sync::Semaphore::new(1)),
            raw,
            disk,
            network,
            io: JoinSet::new(),
            leader: None,
            read: None,
            write: None,
            pending: None,
        })
    }

    fn persist(
        &mut self,
        mem: &MemStorage,
        snapshot: Option<&raft::eraftpb::Snapshot>,
    ) -> Result<()> {
        let changes = self.disk.persist(mem, snapshot)?;
        for cc in changes {
            let conf = self.raw.apply_conf_change(&cc)?;
            mem.wl().set_conf_state(conf);
        }
        let members = self.disk.log()?.members();
        if !members.matches(&mem.initial_state()?.conf_state)
            || !members.nodes.contains_key(&self.network.id)
        {
            return Err(Failure::Consensus);
        }
        Ok(())
    }

    fn receive(&mut self, msg: raft::eraftpb::Message, features: u32) -> Result<()> {
        let book = self.disk.log()?.members();
        if !book.nodes.contains_key(&msg.from) {
            // Ignore removed voters and delayed responses. A newer leader can
            // catch up a lagging member through an authenticated snapshot.
            use raft::eraftpb::MessageType::*;
            if msg.from <= book.last_id
                || !matches!(msg.get_msg_type(), MsgAppend | MsgHeartbeat | MsgSnapshot)
            {
                return Ok(());
            }
        }
        let from = msg.from;
        let response = msg.get_msg_type() == raft::eraftpb::MessageType::MsgHeartbeatResponse
            && msg.term == self.raw.raft.term;
        self.raw.step(msg)?;
        if response
            && self.raw.raft.state == StateRole::Leader
            && self.disk.log()?.membership.is_none()
        {
            if features & network::MEMBERSHIP != 0 {
                self.capable.insert(from);
            } else {
                self.capable.remove(&from);
            }
            let r = &self.raw.raft;
            if r.lead_transferee.is_none()
                && r.apply_to_current_term()
                && r.raft_log.last_index() == self.disk.log()?.commit
                && book.nodes.keys().all(|id| {
                    *id == r.id
                        || (self.capable.contains(id)
                            && r.prs()
                                .get(*id)
                                .is_some_and(|p| p.matched == r.raft_log.last_index()))
                })
            {
                self.raw.propose(journal::ACTIVATE.to_vec(), vec![])?;
            }
        }
        Ok(())
    }

    fn current(&self) -> Result<State> {
        Ok(State {
            epoch: self.raw.raft.term as i64,
            ..self.disk.applied()?.clone()
        })
    }

    fn handle(&mut self, op: Op, reply: Reply, now: Instant) -> Result<()> {
        self.disk.verify()?;
        let current = self.current()?;
        if matches!(op, Op::Load) {
            let _ = reply.send(Ok(current));
            return Ok(());
        }
        if !self
            .leader
            .is_some_and(|(_, start)| now.saturating_duration_since(start) >= HANDOFF)
            || !self.raw.raft.apply_to_current_term()
        {
            let _ = reply.send(Err(Failure::Inactive));
            return Ok(());
        }
        match op {
            Op::Barrier if self.read.is_none() => {
                let mut token = vec![0; 16];
                getrandom::fill(&mut token).map_err(|_| Failure::Consensus)?;
                self.raw.read_index(token.clone());
                self.read = Some((token, reply));
            }
            Op::Save(next)
                if self.write.is_none()
                    && next.epoch == current.epoch
                    && Some(next.revision) == current.revision.checked_add(1) =>
            {
                self.raw.propose(
                    vec![],
                    serde_json::to_vec(&next).map_err(|_| Failure::Consensus)?,
                )?;
                self.write = Some((next, reply));
            }
            _ => {
                let _ = reply.send(Err(Failure::Fenced));
            }
        }
        Ok(())
    }

    fn sent(&mut self, to: u64, snapshot: bool, ok: bool) {
        if snapshot {
            self.raw.report_snapshot(
                to,
                if ok {
                    SnapshotStatus::Finish
                } else {
                    SnapshotStatus::Failure
                },
            );
        }
        if !ok {
            self.raw.report_unreachable(to);
        }
    }

    fn drain(&mut self, now: Instant) -> Result<Vec<raft::eraftpb::Message>> {
        let mut outgoing = Vec::new();
        while self.raw.has_ready() {
            let mut rd = self.raw.ready();
            let mem = self.raw.store().clone();
            let mut msgs = rd.take_messages();
            msgs.extend(rd.take_persisted_messages());
            self.disk.attach(&mut msgs)?;
            let snapshot = (!rd.snapshot().is_empty()).then(|| rd.snapshot());
            if let Some(s) = snapshot {
                mem.wl().apply_snapshot(s.clone())?;
            }
            if !rd.entries().is_empty() {
                mem.wl().append(rd.entries())?;
            }
            if let Some(h) = rd.hs() {
                mem.wl().set_hardstate(h.clone());
            }
            if snapshot.is_some() || !rd.entries().is_empty() || rd.hs().is_some() {
                self.persist(&mem, snapshot)?;
            }
            let reads = rd.take_read_states();
            let mut light = self.raw.advance(rd);
            let mut later = light.take_messages();
            self.disk.attach(&mut later)?;
            msgs.extend(later);
            if let Some(index) = light.commit_index() {
                mem.wl().mut_hard_state().commit = index;
                self.persist(&mem, None)?;
            }
            self.raw.advance_apply();
            let applied = self.disk.log()?.commit;
            if applied > mem.first_index()? + 16 {
                mem.wl().compact(applied)?;
            }

            outgoing.extend(msgs);
            let term = self.raw.raft.term;
            if self.raw.raft.state != StateRole::Leader
                || self.leader.is_none_or(|(t, _)| t != term)
            {
                self.capable.clear();
                self.leader = (self.raw.raft.state == StateRole::Leader).then_some((term, now));
                if let Some(pending) = self.pending.take() {
                    let _ = pending.reply.send(Err(Failure::Fenced));
                }
                if let Some((_, reply)) = self.read.take() {
                    let _ = reply.send(Err(Failure::Fenced));
                }
                if let Some((_, reply)) = self.write.take() {
                    let _ = reply.send(Err(Failure::Fenced));
                }
            }
            if let Some(pending) = self.pending.take() {
                if self.disk.log()?.members() == pending.members {
                    let _ = pending
                        .reply
                        .send(Ok(serde_json::json!({"index":applied,"term":term})));
                } else {
                    self.pending = Some(pending);
                }
            }
            for read in reads {
                if read.index <= applied
                    && self
                        .read
                        .as_ref()
                        .is_some_and(|(ctx, _)| ctx == &read.request_ctx)
                    && let Some((_, reply)) = self.read.take()
                {
                    let _ = reply.send(self.current());
                }
            }
            if let Some((expected, _)) = &self.write
                && self.disk.applied()? == expected
                && let Some((_, reply)) = self.write.take()
            {
                let _ = reply.send(self.current());
            }
        }
        Ok(outgoing)
    }

    async fn run(
        mut self,
        listener: TcpListener,
        mut commands: mpsc::Receiver<(Op, Reply)>,
        mut management: mpsc::Receiver<Management>,
        status: Arc<Mutex<admin::Status>>,
    ) -> Result<()> {
        let mut tick = interval(Duration::from_millis(100));
        // Discard the return route after the immediate response. Only
        // replicated membership grants voting rights or a permanent route.
        let mut reply_route = None;
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            let msgs = self.drain(Instant::now())?;
            let book = self.disk.log()?.members();
            let route = reply_route.take();
            for msg in msgs {
                use raft::eraftpb::MessageType::{MsgAppendResponse, MsgHeartbeatResponse};
                let target = book.nodes.get(&msg.to).copied().or_else(|| {
                    route
                        .filter(|(id, _)| {
                            *id == msg.to
                                && msg.to > book.last_id
                                && matches!(
                                    msg.get_msg_type(),
                                    MsgAppendResponse | MsgHeartbeatResponse
                                )
                        })
                        .map(|(_, addr)| addr)
                });
                if let Some(addr) = target {
                    if self.io.len() < 64 {
                        self.io.spawn(self.network.clone().outgoing(msg, addr));
                    } else {
                        self.sent(msg.to, msg.has_snapshot(), false);
                    }
                }
            }
            *status.lock().map_err(|_| Failure::Consensus)? = self.status()?;
            tokio::select! {
                _=tick.tick()=>{self.raw.tick();}
                item=management.recv()=>match item{
                    Some((term,fence,cmd,reply))=>self.administer(term,fence,cmd,reply)?,
                    None=>return Ok(()),
                },
                command=commands.recv()=>match command{
                    Some((op,reply))=>self.handle(op,reply,Instant::now())?,
                    None=>return Ok(()),
                },
                conn=listener.accept(), if self.io.len()<48=>{
                    let (stream,_)=conn?;
                    self.io.spawn(self.network.clone().incoming(stream));
                }
                Some(event)=self.io.join_next()=>match event.map_err(|_|Failure::Consensus)?{
                    Event::Incoming(msg,route,features)=>{
                        if msg.from > book.last_id && msg.term >= self.raw.raft.term {
                            reply_route = route.map(|addr| (msg.from, addr));
                        }
                        self.receive(*msg,features)?;
                    },
                    Event::Sent{to,snapshot,ok}=>self.sent(to,snapshot,ok),
                    Event::Rejected=>(),
                }
            }
        }
    }
}
