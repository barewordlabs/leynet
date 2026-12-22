//! Readiness for a new application channel. No implicit traffic or enrollment.
use super::*;
use serde::Serialize;

/// Session-local restrictions. A zero rate inherits the network ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PeerLimits {
    pub channel_kinds: u8,
    pub bytes_per_second: u32,
}
impl Default for PeerLimits {
    fn default() -> Self {
        Self {
            channel_kinds: 255,
            bytes_per_second: 0,
        }
    }
}
impl PeerLimits {
    pub(super) fn cap(self, ceiling: u32) -> u32 {
        if self.bytes_per_second == 0 {
            ceiling
        } else {
            ceiling.min(self.bytes_per_second)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    Connected,
    Recovering,
    Paused,
    Busy,
    ActionRequired,
}

/// A point-in-time explanation. Admission still rechecks policy and capacity.
#[derive(Clone, Debug, Serialize)]
pub struct Connectivity {
    pub state: ConnectionState,
    pub reason: &'static str,
    pub action: &'static str,
    pub online: bool,
    pub relayed: bool,
    pub latency_ms: Option<u64>,
    pub path_revision: u64,
    pub generation: u64,
    pub available_channels: usize,
    pub permitted_kinds: u8,
    pub rate_ceiling: u32,
    pub limits: PeerLimits,
}
impl Peer {
    /// Narrow future channel admission and update this peer's live flow ceiling.
    pub fn set_limits(&self, limits: PeerLimits) -> Result<()> {
        let s = self.network.lock()?;
        s.host.peer_status(self.id)?;
        self.network.runtime.restrict(self.id, limits)
    }
    pub fn connectivity(&self) -> Result<Connectivity> {
        self.connectivity_for(ChannelKind::Messages)
    }
    pub fn connectivity_for(&self, kind: ChannelKind) -> Result<Connectivity> {
        use crate::mesh::PeerState;
        use ConnectionState::*;
        let s = self.network.lock()?;
        let rt = &self.network.runtime;
        let status = s.host.peer_status(self.id)?;
        let limits = rt.limits(self.id)?;
        let permitted_kinds = s.conditions.channel_kinds & limits.channel_kinds;
        let available_channels = rt.available(self.id)?;
        let (state, reason, action) = if s.store.pending.contains(&self.id) {
            (
                ActionRequired,
                "enrollment",
                "Reconcile the pending enrollment before sending.",
            )
        } else if !status.access.service() {
            (
                ActionRequired,
                "access",
                "Ask the owner to review this peer's service access.",
            )
        } else if rt.suspended.load(Ordering::Acquire) {
            (
                Paused,
                "suspended",
                "Resume the network to open new channels.",
            )
        } else if permitted_kinds & (1 << kind as u8) == 0 {
            (
                Paused,
                "policy",
                "Wait for the application to allow this channel kind.",
            )
        } else if status.state == PeerState::Incompatible {
            (
                ActionRequired,
                "incompatible",
                "Update the incompatible peer before retrying.",
            )
        } else if available_channels == 0 {
            (
                Busy,
                "capacity",
                "Reuse an existing channel or close an idle channel.",
            )
        } else {
            match status.state {
                PeerState::Online if status.relayed => {
                    (Connected, "relay", "Connected through a relay.")
                }
                PeerState::Online => (
                    Connected,
                    "online",
                    "The authenticated transport is online.",
                ),
                PeerState::AwaitingDirectory => {
                    (Recovering, "directory", "Waiting for a directory lease.")
                }
                PeerState::Negotiating => (
                    Recovering,
                    "negotiating",
                    "Waiting for protocol negotiation.",
                ),
                _ => (
                    Recovering,
                    "connecting",
                    "Open a channel to activate an on-demand route.",
                ),
            }
        };
        Ok(Connectivity {
            state,
            reason,
            action,
            online: status.online,
            relayed: status.relayed,
            latency_ms: status.latency_ms,
            path_revision: status.path_revision,
            generation: s.conditions.generation,
            available_channels,
            permitted_kinds,
            rate_ceiling: limits.cap(
                s.conditions
                    .ceiling(s.manual_rate, rt.budget.bytes_per_second),
            ),
            limits,
        })
    }
}

impl LeyNet {
    // Subscribe before reading state. A change between the test and await
    // remains pending. Shutdown wakes waiters even if a mask is still set.
    pub(crate) async fn wait_admission(&self, id: Id, kind: ChannelKind) -> Result<()> {
        let mut signal = self.runtime.changes.subscribe();
        loop {
            {
                let state = self.lock()?;
                if !self.runtime.suspended.load(Ordering::Acquire)
                    && self.runtime.permits(id, kind)?
                {
                    return Ok(());
                }
                if !state.host.peer_status(id)?.access.service() {
                    return Err(Error::Denied);
                }
            }
            signal.changed().await.map_err(|_| Error::State)?;
        }
    }
}
