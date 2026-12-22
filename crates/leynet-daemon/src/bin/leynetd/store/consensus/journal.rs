//! One atomic SAC publication holds the current hard state, a state-machine
//! snapshot through commit, and the complete uncommitted tail. MemStorage
//! is only a cache. No protocol response precedes durable publication.
use std::net::SocketAddr;

use prost::Message as _;
use raft::eraftpb::{ConfState, Entry, EntryType, HardState, Message, Snapshot};
use raft::{GetEntriesContext, Storage, storage::MemStorage};
use serde::{Deserialize, Serialize};

use super::{Disk, State};
use crate::{Failure, Result, config::Raft};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    pub seed: [u8; 16],
    peers: Vec<SocketAddr>,
    pub id: u64,
    term: u64,
    vote: u64,
    pub commit: u64,
    applied_term: u64,
    tail: Vec<String>,
}

impl From<raft::Error> for Failure {
    fn from(_: raft::Error) -> Self {
        Self::Consensus
    }
}

fn voters(n: usize) -> ConfState {
    ConfState::from(((1..=n as u64).collect::<Vec<_>>(), vec![]))
}

impl Journal {
    pub fn seed(cfg: &Raft) -> Result<Self> {
        let mut seed = [0; 16];
        getrandom::fill(&mut seed).map_err(|_| Failure::Consensus)?;
        Ok(Self {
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
        if self.peers != cfg.peers
            || (self.id != 0 && self.id != cfg.id)
            || self.vote > self.peers.len() as u64
            || self.term < self.applied_term
            || self.term >= i64::MAX as u64
            || self.commit >= i64::MAX as u64
            || (self.commit == 0) != (self.applied_term == 0)
            || (self.id == 0 && (self.term != 0 || self.vote != 0 || !self.tail.is_empty()))
        {
            return Err(Failure::Config);
        }
        Ok(())
    }

    pub fn restore(&self) -> Result<MemStorage> {
        let conf = voters(self.peers.len());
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
                || entry.get_entry_type() != EntryType::EntryNormal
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
            msg.mut_snapshot().data =
                serde_json::to_vec(self.applied()?).map_err(|_| Failure::Consensus)?;
        }
        Ok(())
    }

    pub fn persist(&mut self, mem: &MemStorage, snapshot: Option<&Snapshot>) -> Result<()> {
        let hs = mem.initial_state()?.hard_state;
        let mut log = self.log()?.clone();
        let mut state = self.applied()?.clone();
        if let Some(s) = snapshot {
            let meta = s.get_metadata();
            if meta.get_conf_state() != &voters(log.peers.len()) || meta.index <= log.commit {
                return Err(Failure::Consensus);
            }
            state = serde_json::from_slice(&s.data).map_err(|_| Failure::Consensus)?;
            log.commit = meta.index;
            log.applied_term = meta.term;
        }
        if hs.commit < log.commit || hs.commit > mem.last_index()? {
            return Err(Failure::Consensus);
        }
        for entry in entries(mem, log.commit + 1, hs.commit + 1)? {
            if entry.get_entry_type() != EntryType::EntryNormal {
                return Err(Failure::Consensus);
            }
            if !entry.data.is_empty() {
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
        self.publish(state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_previous_prost_journal_and_voter_encoding() -> Result<()> {
        // The previous schema encoded repeated voter IDs as packed varints.
        // Both forms must remain readable during snapshot catch-up.
        let packed = ConfState::decode(&[0x0a, 3, 1, 2, 3][..]).map_err(|_| Failure::Consensus)?;
        assert_eq!(packed, voters(3));
        assert_eq!(
            ConfState::decode(packed.encode_to_vec().as_slice()).unwrap(),
            packed
        );

        let log = Journal {
            seed: [1; 16],
            peers: (1..=3)
                .map(|i| SocketAddr::from(([127, 0, 0, 1], i)))
                .collect(),
            id: 1,
            term: 3,
            vote: 1,
            commit: 1,
            applied_term: 2,
            // EntryNormal, term 3, index 2, one data byte.
            tail: vec!["10031802220161".into()],
        };
        let restored = log.restore()?;
        assert_eq!(restored.term(1)?, 2);
        let tail = entries(&restored, 2, 3)?;
        assert_eq!(tail[0].term, 3);
        assert_eq!(hex::encode(tail[0].encode_to_vec()), log.tail[0]);
        Ok(())
    }
}
