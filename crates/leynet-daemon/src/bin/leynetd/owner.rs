mod topics;

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};

use leynet_core::identity::Id;
use leynet_core::mesh::Access;
use leynet_core::rendezvous::SelectorPolicy;
use leynet_host::{Fence, Host, Options, Profiles};
use serde_json::{Value, json};
use tokio::runtime::Handle;
use tokio::sync::mpsc;

use crate::config::Service;
use crate::control::{Job, Monitor};
use crate::identity::{Owner, Vault};
use crate::store::Store;
use crate::{Command, Failure, Result};
pub use topics::TopicPlan;

pub struct Resident {
    profile: Owner,
    vault: Vault,
    host: Host,
    invite_purpose: u8,
    topics: Option<TopicPlan>,
    epoch: i64,
    revision: i64,
    fence: Fence,
    db: Arc<Store>,
    monitor: Arc<Monitor>,
}

struct PersistCtx<'a> {
    vault: &'a Vault,
    profile: &'a Owner,
    db: &'a Arc<Store>,
    fence: &'a Fence,
    monitor: &'a Arc<Monitor>,
    epoch: i64,
    revision: &'a mut i64,
}

impl PersistCtx<'_> {
    fn save(&mut self, profiles: &Profiles) -> leynet_core::Result<()> {
        let next_rev = self
            .revision
            .checked_add(1)
            .ok_or(leynet_core::Error::State)?;
        // Refuse an oversized roster before touching the store. The lease and
        // the current roster stay valid.
        let sealed = match self.vault.seal(next_rev, self.profile, profiles) {
            Ok(sealed) => sealed,
            Err(Failure::Full) => return Err(leynet_core::Error::Capacity),
            Err(_) => return Err(leynet_core::Error::State),
        };
        let persist = || -> Result<()> {
            if !self.fence.valid() {
                return Err(Failure::Fenced);
            }
            Handle::current().block_on(self.db.save(self.epoch, *self.revision, &sealed))?;
            if !self.fence.valid() {
                return Err(Failure::Fenced);
            }
            Ok(())
        };
        if persist().is_err() {
            // An ambiguous commit requires reading the authoritative
            // state again under a new grant, never command replay.
            self.fence.revoke();
            return Err(leynet_core::Error::State);
        }
        *self.revision = next_rev;
        self.monitor.revision.store(next_rev, Relaxed);
        tracing::info!(
            event = "roster_committed",
            epoch = self.epoch,
            revision = next_rev
        );
        Ok(())
    }
}

impl Resident {
    pub fn prepare(
        profile: Owner,
        vault: Vault,
        service: &Service,
        topics: Option<TopicPlan>,
        fence: Fence,
        db: Arc<Store>,
        monitor: Arc<Monitor>,
    ) -> Result<Self> {
        let Service::Owner { gateway, .. } = service else {
            return Err(Failure::Config);
        };
        let host_cfg = service.owner_host_config()?;
        let invite_purpose = service.invite_purpose();
        let mut host = Host::resident(
            *profile.key,
            profile.profiles.clone(),
            host_cfg,
            fence.clone(),
        )?;
        host.start(Options {
            gateway: *gateway,
            port: 0,
            ..Options::default()
        })?;
        Ok(Self {
            profile,
            vault,
            host,
            invite_purpose,
            topics,
            fence,
            db,
            revision: monitor.revision.load(Relaxed),
            epoch: monitor.epoch.load(Relaxed),
            monitor,
        })
    }

    pub fn topic_readiness(&self) -> Option<Arc<AtomicBool>> {
        self.topics.as_ref().map(|plan| plan.ready.clone())
    }

    fn command(&mut self, cmd: Command) -> Result<Value> {
        if !self.fence.valid() {
            return Err(Failure::Fenced);
        }
        match cmd {
            Command::Status => {
                let s = self.host.snapshot()?;
                Ok(json!({
                    "ready": true,
                    "epoch": self.epoch,
                    "revision": self.revision,
                    "network": s.network,
                    "id": s.id,
                    "inviting": s.inviting,
                    "members": s.peers,
                    "forwarded": s.forwarded,
                    "dropped": s.dropped,
                }))
            }
            Command::Invite { access } => {
                let role = access.unwrap_or_default();
                let (snap, code) = self.host.issue_member_invite(
                    Access::from(role),
                    self.invite_purpose,
                    SelectorPolicy::unrestricted(),
                )?;
                // What people enter on a device, which needs both parts.
                let meeting = snap.meeting.as_deref().unwrap_or_default();
                Ok(json!({
                    "invitation": format!("lyn1/{meeting}/{code}"),
                    "code": code,
                    "meeting": meeting,
                    "access": role,
                }))
            }
            Command::Cancel => {
                self.host.cancel_invite();
                Ok(json!({"inviting": false}))
            }
            Command::Member { id, name, access } => {
                let peer_id = Id::parse(&id)?;
                let mut ctx = PersistCtx {
                    vault: &self.vault,
                    profile: &self.profile,
                    db: &self.db,
                    fence: &self.fence,
                    monitor: &self.monitor,
                    epoch: self.epoch,
                    revision: &mut self.revision,
                };
                let res = self
                    .host
                    .set_member(peer_id, name, Access::from(access), |profiles| {
                        ctx.save(profiles)
                    });
                if !self.fence.valid() {
                    return Err(Failure::Fenced);
                }
                res?;
                Ok(json!({"revision": self.revision}))
            }
            Command::Remove { id } => {
                let peer_id = Id::parse(&id)?;
                let mut ctx = PersistCtx {
                    vault: &self.vault,
                    profile: &self.profile,
                    db: &self.db,
                    fence: &self.fence,
                    monitor: &self.monitor,
                    epoch: self.epoch,
                    revision: &mut self.revision,
                };
                let res = self
                    .host
                    .forget_peer(peer_id, |profiles| ctx.save(profiles));
                if !self.fence.valid() {
                    return Err(Failure::Fenced);
                }
                res?;
                self.monitor.revocations.fetch_add(1, Relaxed);
                Ok(json!({"revision": self.revision}))
            }
            _ => Err(Failure::Refused),
        }
    }

    fn poll_invite(&mut self) -> Result<bool> {
        if !self.fence.valid() {
            return Err(Failure::Fenced);
        }
        let before = self.revision;
        let mut ctx = PersistCtx {
            vault: &self.vault,
            profile: &self.profile,
            db: &self.db,
            fence: &self.fence,
            monitor: &self.monitor,
            epoch: self.epoch,
            revision: &mut self.revision,
        };
        let res = self.host.poll_member_invite(|profiles| ctx.save(profiles));
        if !self.fence.valid() {
            return Err(Failure::Fenced);
        }
        if self.revision != before {
            self.monitor.admissions.fetch_add(1, Relaxed);
        }
        match res {
            Ok((snap, _)) => Ok(snap.inviting),
            Err(err) => {
                tracing::warn!(event = "invitation_ended", epoch = self.epoch, reason = %err);
                Ok(false)
            }
        }
    }

    pub fn run(mut self, mut inbox: mpsc::Receiver<Job>) -> Result<()> {
        if let Some(plan) = self.topics.take() {
            return self.serve_topics(plan, inbox);
        }
        let mut next = Instant::now();
        let mut inviting = false;
        while self.fence.valid() {
            if Instant::now() >= next {
                let snapshot = self.host.snapshot()?;
                if !snapshot.running {
                    return Err(Failure::Fenced);
                }
                self.monitor
                    .members
                    .store(snapshot.peers.len() as u64, Relaxed);
                self.monitor.online.store(
                    snapshot.peers.iter().filter(|p| p.online).count() as u64,
                    Relaxed,
                );
                inviting = snapshot.inviting;
                next = Instant::now() + Duration::from_millis(500);
            }
            if inviting {
                inviting = self.poll_invite()?;
                if !inviting {
                    next = Instant::now();
                }
            }
            match inbox.try_recv() {
                Ok((cmd, tx)) if !tx.is_closed() => {
                    let reply = self.command(cmd);
                    let _ = tx.send(reply);
                    next = Instant::now();
                }
                Err(mpsc::error::TryRecvError::Disconnected) => break,
                _ => std::thread::sleep(Duration::from_millis(60)),
            }
        }
        self.host.stop();
        Ok(())
    }
}
