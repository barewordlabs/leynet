//! Single-step Raft changes. Only the committed log mutates the address book.
//! Keep the original bootstrap list as the immutable v1 transport domain.
use crate::{Failure, Result};
use raft::eraftpb::{ConfChange, ConfChangeType, ConfState};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Members {
    pub last_id: u64,
    pub nodes: BTreeMap<u64, SocketAddr>,
    pub learner: Option<u64>,
}

impl Members {
    pub fn initial(peers: &[SocketAddr]) -> Self {
        Self {
            last_id: peers.len() as u64,
            nodes: (1..).zip(peers.iter().copied()).collect(),
            learner: None,
        }
    }

    pub fn check(&self) -> Result<()> {
        let voters = self
            .nodes
            .len()
            .saturating_sub(usize::from(self.learner.is_some()));
        if !(3..=6).contains(&voters)
            || self.last_id > u32::MAX.into()
            || self.nodes.keys().any(|&id| id == 0 || id > self.last_id)
            || self
                .learner
                .is_some_and(|id| id != self.last_id || !self.nodes.contains_key(&id))
            || self
                .nodes
                .values()
                .any(|a| a.port() == 0 || a.ip().is_unspecified() || a.ip().is_multicast())
            || self.nodes.values().collect::<BTreeSet<_>>().len() != self.nodes.len()
        {
            return Err(Failure::Config);
        }
        Ok(())
    }

    pub fn conf(&self) -> ConfState {
        ConfState::from((
            self.nodes
                .keys()
                .copied()
                .filter(|&id| Some(id) != self.learner)
                .collect::<Vec<u64>>(),
            self.learner.into_iter().collect::<Vec<u64>>(),
        ))
    }

    pub fn matches(&self, conf: &ConfState) -> bool {
        let mut actual = conf.clone();
        actual.voters.sort_unstable();
        actual == self.conf()
    }

    pub fn changed(&self, cc: &ConfChange) -> Result<Self> {
        let mut next = self.clone();
        let id = cc.node_id;
        match ConfChangeType::from_i32(cc.change_type).ok_or(Failure::Consensus)? {
            ConfChangeType::AddLearnerNode
                if self.learner.is_none() && self.nodes.len() < 6 && id == self.last_id + 1 =>
            {
                let addr = serde_json::from_slice(&cc.context).map_err(|_| Failure::Config)?;
                next.nodes.insert(id, addr);
                next.last_id = id;
                next.learner = Some(id);
            }
            ConfChangeType::AddNode if self.learner == Some(id) => next.learner = None,
            ConfChangeType::RemoveNode if self.nodes.contains_key(&id) => {
                next.nodes.remove(&id);
                if self.learner == Some(id) {
                    next.learner = None;
                }
            }
            _ => return Err(Failure::Conflict),
        }
        next.check()?;
        Ok(next)
    }
}
