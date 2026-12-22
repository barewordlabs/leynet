//! One atomic SAC publication holds the current hard state, a state-machine
//! snapshot through commit, and the complete uncommitted tail. MemStorage
//! is only a cache. No protocol response precedes durable publication.
use std::net::SocketAddr;

use prost::Message as _;
use raft::eraftpb::{ConfChange, Entry, EntryType, HardState, Message, Snapshot};
use raft::{GetEntriesContext, Storage, storage::MemStorage};
use serde::{Deserialize, Serialize};

use super::{Disk, State, membership::Members};
use crate::{Failure, Result, config::Raft};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    pub format_version: u16,
    pub(super) membership: Members,
    pub seed: [u8; 16],
    pub(super) peers: Vec<SocketAddr>,
    pub id: u64,
    pub(super) term: u64,
    pub(super) vote: u64,
    pub commit: u64,
    applied_term: u64,
    pub(super) tail: Vec<String>,
}

impl From<raft::Error> for Failure {
    fn from(_: raft::Error) -> Self {
        Self::Consensus
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Image {
    format_version: u16,
    membership: Members,
    state: State,
}

impl Journal {
    pub(super) fn members(&self) -> Members {
        self.membership.clone()
    }

    pub fn seed(cfg: &Raft) -> Result<Self> {
        let mut seed = [0; 16];
        getrandom::fill(&mut seed).map_err(|_| Failure::Consensus)?;
        Ok(Self {
            format_version: 1,
            membership: Members::initial(&cfg.peers),
            seed,
            peers: cfg.peers.clone(),
            id: 0,
            term: 0,
            vote: 0,
            commit: 0,
            applied_term: 0,
            tail: vec![],
        })
    }

    pub fn check(&self, cfg: &Raft) -> Result<()> {
        let members = self.members();
        members.check()?;
        if self.format_version != 1
            || self.peers != cfg.peers
            || !members.nodes.contains_key(&cfg.id)
            || (self.id != 0 && self.id != cfg.id)
            || self.vote > members.last_id
            || self.term < self.applied_term
            || self.term >= i64::MAX as u64
            || self.commit >= i64::MAX as u64
            || (self.commit == 0) != (self.applied_term == 0)
            || (self.id == 0 && (self.commit != 0 || self.vote != 0 || !self.tail.is_empty()))
        {
            return Err(Failure::Config);
        }
        Ok(())
    }

    pub fn restore(&self) -> Result<MemStorage> {
        let conf = self.members().conf();
        let mem = MemStorage::new_with_conf_state(conf.clone());
        let mut w = mem.wl();
        if self.commit != 0 {
            let mut snapshot = Snapshot::default();
            let meta = snapshot.mut_metadata();
            meta.index = self.commit;
            meta.term = self.applied_term;
            meta.set_conf_state(conf);
            w.apply_snapshot(snapshot)?;
        }
        w.set_hardstate(HardState {
            term: self.term,
            vote: self.vote,
            commit: self.commit,
        });
        let mut term = self.applied_term;
        for (i, hex) in self.tail.iter().enumerate() {
            let data = hex::decode(hex).map_err(|_| Failure::Consensus)?;
            let entry = Entry::decode(data.as_slice()).map_err(|_| Failure::Consensus)?;
            if entry.index != self.commit + 1 + i as u64
                || entry.term < term
                || entry.term > self.term
                || !matches!(entry.entry_type, 0 | 1)
            {
                return Err(Failure::Consensus);
            }
            term = entry.term;
            w.append(&[entry])?;
        }
        drop(w);
        Ok(mem)
    }
}

fn entries(mem: &MemStorage, lo: u64, hi: u64) -> Result<Vec<Entry>> {
    if lo >= hi {
        return Ok(vec![]);
    }
    Ok(mem.entries(lo, hi, None, GetEntriesContext::empty(false))?)
}

impl Disk {
    pub fn log(&self) -> Result<&Journal> {
        self.journal.as_ref().ok_or(Failure::Consensus)
    }
    pub fn applied(&self) -> Result<&State> {
        self.state.as_ref().ok_or(Failure::Missing)
    }

    // raft-rs supplies the snapshot metadata. Attach the exact application
    // image that was current when raft-rs generated this batch of messages.
    pub fn attach(&self, msgs: &mut [Message]) -> Result<()> {
        for msg in msgs.iter_mut().filter(|m| m.has_snapshot()) {
            if msg.get_snapshot().get_metadata().index != self.log()?.commit {
                return Err(Failure::Consensus);
            }
            msg.mut_snapshot().data = serde_json::to_vec(&Image {
                format_version: 1,
                membership: self.log()?.members(),
                state: self.applied()?.clone(),
            })
            .map_err(|_| Failure::Consensus)?;
        }
        Ok(())
    }

    pub fn persist(
        &mut self,
        mem: &MemStorage,
        snapshot: Option<&Snapshot>,
    ) -> Result<Vec<ConfChange>> {
        let mut changes = Vec::new();
        let hs = mem.initial_state()?.hard_state;
        let mut log = self.log()?.clone();
        let mut state = self.applied()?.clone();
        if let Some(s) = snapshot {
            let meta = s.get_metadata();
            if meta.index <= log.commit {
                return Err(Failure::Consensus);
            }
            let image: Image = serde_json::from_slice(&s.data).map_err(|_| Failure::Consensus)?;
            image.membership.check()?;
            if image.format_version != 1 || image.membership.last_id < log.membership.last_id {
                return Err(Failure::Consensus);
            }
            log.membership = image.membership;
            state = image.state;
            if !log.members().matches(meta.get_conf_state())
                || state.revision < self.applied()?.revision
                || !state.enabled
            {
                return Err(Failure::Consensus);
            }
            log.commit = meta.index;
            log.applied_term = meta.term;
        }
        if hs.commit < log.commit || hs.commit > mem.last_index()? {
            return Err(Failure::Consensus);
        }
        for entry in entries(mem, log.commit + 1, hs.commit + 1)? {
            if entry.entry_type == EntryType::EntryConfChange as i32 {
                let change =
                    ConfChange::decode(entry.data.as_slice()).map_err(|_| Failure::Consensus)?;
                log.membership = log.membership.changed(&change)?;
                changes.push(change);
            } else if entry.entry_type != EntryType::EntryNormal as i32 {
                return Err(Failure::Consensus);
            } else if !entry.data.is_empty() {
                let next: State =
                    serde_json::from_slice(&entry.data).map_err(|_| Failure::Consensus)?;
                if next.revision != state.revision.checked_add(1).ok_or(Failure::Consensus)?
                    || next.epoch != entry.term as i64
                    || !next.enabled
                {
                    return Err(Failure::Consensus);
                }
                state = next;
            }
            log.applied_term = entry.term;
        }
        log.term = hs.term;
        log.vote = hs.vote;
        log.commit = hs.commit;
        log.tail = entries(mem, hs.commit + 1, mem.last_index()? + 1)?
            .iter()
            .map(|e| hex::encode(e.encode_to_vec()))
            .collect();
        self.journal = Some(log);
        self.publish(state)?;
        Ok(changes)
    }
}
