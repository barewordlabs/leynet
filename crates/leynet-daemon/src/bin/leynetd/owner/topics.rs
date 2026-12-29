use std::collections::BTreeMap;
use std::sync::atomic::{
    AtomicBool,
    Ordering::{Relaxed, Release},
};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use leynet_core::Error;
use leynet_core::identity::Id;
use leynet_host::{Broadcast, DeploymentProfile, Fence, LeyNet, Storage};
use serde_json::{Value, json};
use tokio::runtime::Handle;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use super::{PersistCtx, Resident};
use crate::config::Service;
use crate::control::{Job, Monitor};
use crate::identity::{Owner, Vault};
use crate::store::Store;
use crate::topic_state::TopicState;
use crate::{Command, Failure, Result};

pub struct TopicPlan {
    names: Vec<String>,
    namespace: String,
    members: Vec<Id>,
    capacity: usize,
    pub ready: Arc<AtomicBool>,
}

impl TopicPlan {
    pub fn prepare(vault: &Vault, profile: &Owner, service: &Service) -> Result<Option<Self>> {
        let Some((namespace, names)) = service.owner_topics()? else {
            profile.topics.check_names(&[])?;
            return Ok(None);
        };
        profile.topics.check_names(&names)?;
        let peers = profile.profiles.peers();
        if peers.is_empty()
            || peers.len() * names.len() > DeploymentProfile::Server.budget().channels
        {
            return Err(Failure::Config);
        }
        let members = peers
            .iter()
            .map(|contact| {
                if !contact.access.service() {
                    return Err(Failure::Config);
                }
                leynet_core::mesh::contact_id(contact).ok_or(Failure::Config)
            })
            .collect::<Result<_>>()?;
        let reserved = profile.profiles.encode()?.len() + TopicState::metadata_bytes(&names);
        let capacity = vault
            .capacity()
            .checked_sub(reserved)
            .ok_or(Failure::Full)?
            / names.len();
        if names.iter().any(|name| {
            profile
                .topics
                .get(name)
                .is_some_and(|log| log.len() > capacity)
        }) {
            return Err(Failure::Full);
        }
        Ok(Some(Self {
            names,
            namespace,
            members,
            capacity,
            ready: Arc::new(AtomicBool::new(false)),
        }))
    }
}

// Hold the revision and every durable topic together across a fenced commit.
// Each log has a fixed share of the vault so concurrent appends can do their
// capacity checks independently, before changing in-memory cursors or rows.
struct TopicImage {
    profile: Owner,
    vault: Vault,
    staging: bool,
    epoch: i64,
    revision: i64,
    fence: Fence,
    db: Arc<Store>,
    monitor: Arc<Monitor>,
}

impl TopicImage {
    fn save(&mut self) -> leynet_core::Result<()> {
        let mut ctx = PersistCtx {
            vault: &self.vault,
            profile: &self.profile,
            db: &self.db,
            fence: &self.fence,
            monitor: &self.monitor,
            epoch: self.epoch,
            revision: &mut self.revision,
        };
        let result = ctx.save(&self.profile.profiles);
        if result.is_err() {
            // log.commit() has already changed the checkpoint in memory. No
            // writer may publish this image under the current grant again.
            self.fence.revoke();
        }
        result
    }
}

struct TopicStore {
    name: String,
    capacity: usize,
    image: Arc<Mutex<TopicImage>>,
}

impl Storage for TopicStore {
    fn capacity(&self) -> usize {
        self.capacity
    }

    fn load(&mut self) -> leynet_core::Result<Option<Zeroizing<Vec<u8>>>> {
        let image = self.image.lock().map_err(|_| Error::State)?;
        if !image.fence.valid() {
            return Err(Error::State);
        }
        let log = image.profile.topics.get(&self.name);
        if log.is_none() && !image.staging {
            return Err(Error::State);
        }
        Ok(log.cloned())
    }

    fn commit(&mut self, data: &[u8]) -> leynet_core::Result<()> {
        if data.is_empty() || data.len() > self.capacity {
            return Err(Error::Capacity);
        }
        let mut image = self.image.lock().map_err(|_| Error::State)?;
        if !image.fence.valid() {
            return Err(Error::State);
        }
        image.profile.topics.replace(&self.name, data);
        if !image.staging {
            image.save()?;
        }
        Ok(())
    }
}

fn status(topics: &BTreeMap<String, Broadcast>, mut status: Value) -> Result<Value> {
    let mut progress = BTreeMap::new();
    for (name, topic) in topics {
        let (position, lag) = topic.lag()?;
        progress.insert(
            name,
            json!({"position": position, "max_lag": lag.values().max()}),
        );
    }
    if topics.len() == 1
        && let Some(row) = progress.values().next()
    {
        status["position"] = row["position"].clone();
        status["max_lag"] = row["max_lag"].clone();
    }
    status["topics"] = json!(progress);
    Ok(status)
}

impl Resident {
    pub(super) fn serve_topics(
        self,
        plan: TopicPlan,
        mut inbox: mpsc::Receiver<Job>,
    ) -> Result<()> {
        let mut profile = self.profile;
        let staging = matches!(profile.topics, TopicState::Empty);
        if staging && plan.names.len() > 1 {
            profile.topics = TopicState::Named(BTreeMap::new());
        }
        let image = Arc::new(Mutex::new(TopicImage {
            profile,
            vault: self.vault,
            staging,
            epoch: self.epoch,
            revision: self.revision,
            fence: self.fence.clone(),
            db: self.db,
            monitor: self.monitor.clone(),
        }));
        let net = LeyNet::resident(self.host, plan.namespace)?;
        Handle::current().block_on(async move {
            let mut topics = BTreeMap::new();
            for name in plan.names {
                let store = TopicStore {
                    name: name.clone(),
                    capacity: plan.capacity,
                    image: image.clone(),
                };
                let topic = net
                    .broadcast(&name, plan.members.iter().copied(), store)
                    .await
                    .map_err(|error| {
                        if !self.fence.valid() {
                            Failure::Fenced
                        } else if !staging {
                            Failure::Topics
                        } else if matches!(error, Error::Capacity) {
                            Failure::Full
                        } else {
                            error.into()
                        }
                    })?;
                topics.insert(name, topic);
            }
            if staging {
                // Do not write a partial manifest, even if opening a later
                // topic fails after earlier logs have staged their first checkpoint.
                tokio::task::spawn_blocking(move || {
                    let mut image = image.lock().map_err(|_| Error::State)?;
                    image.save()?;
                    image.staging = false;
                    Ok::<_, Error>(())
                })
                .await
                .map_err(|_| Failure::Fenced)??;
            }
            plan.ready.store(true, Release);
            let mut serving: FuturesUnordered<_> = topics.values().map(Broadcast::run).collect();
            let mut tick = tokio::time::interval(Duration::from_millis(250));
            while self.fence.valid() {
                tokio::select! {
                    result = serving.next() => {
                        if let Some(result) = result {
                            result?;
                        }
                        return Err(Failure::Fenced);
                    }
                    _ = tick.tick() => {
                        let snapshot = net.snapshot()?;
                        if !snapshot.running {
                            return Err(Failure::Fenced);
                        }
                        let online = snapshot.peers.iter().filter(|peer| peer.online).count();
                        self.monitor.members.store(snapshot.peers.len() as u64, Relaxed);
                        self.monitor.online.store(online as u64, Relaxed);
                    }
                    job = inbox.recv() => {
                        let Some((cmd, reply)) = job else { break };
                        let result = if matches!(cmd, Command::Status) && self.fence.valid() {
                            let snapshot = net.snapshot()?;
                            status(&topics, json!({
                                "ready": true,
                                "epoch": self.epoch,
                                "revision": self.monitor.revision.load(Relaxed),
                                "network": snapshot.network,
                                "id": snapshot.id,
                                "members": snapshot.peers,
                            }))
                        } else {
                            Err(Failure::Refused)
                        };
                        let _ = reply.send(result);
                    }
                }
            }
            Ok(())
        })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::{Config, identity};

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn topic_checkpoints_share_one_fenced_revision()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
        let key = dir.path().join("owner.key");
        fs::write(&key, [53; 32])?;
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600))?;
        let path = dir.path().join("owner.json");
        fs::write(
            &path,
            json!({
                "cluster": "topics",
                "health": "127.0.0.1:9402",
                "run_dir": dir.path(),
                "service": { "role": "owner", "key_file": key }
            })
            .to_string(),
        )?;
        let cfg = Config::read(&path)?;
        let db = Arc::new(Store::serving(&cfg).await?);
        identity::initialize(
            &cfg,
            &db,
            Some("Workspace".into()),
            Some("127.0.0.1:4321".into()),
        )
        .await?;
        let first = db.load().await?;
        let grant = db.acquire(&first).await?.unwrap();
        let vault = Vault::open(&cfg)?;
        let mut profile = vault.unseal(&first)?;
        profile.topics = TopicState::Named(BTreeMap::new());
        let image = Arc::new(Mutex::new(TopicImage {
            profile,
            vault,
            staging: true,
            epoch: grant.epoch,
            revision: first.revision,
            fence: grant.fence.clone(),
            db: db.clone(),
            monitor: Arc::new(Monitor::default()),
        }));
        let store = |name: &str| TopicStore {
            name: name.into(),
            capacity: 16,
            image: image.clone(),
        };
        let mut changes = store("changes");
        let mut events = store("events");
        changes.commit(b"first change")?;
        assert_eq!(db.load().await?.revision, 0);
        events.commit(b"first event")?;
        let staged = image.clone();
        tokio::task::spawn_blocking(move || -> leynet_core::Result<()> {
            let mut image = staged.lock().unwrap();
            image.save()?;
            image.staging = false;
            Ok(())
        })
        .await??;
        assert_eq!(db.load().await?.revision, 1);

        let (a, b) = tokio::join!(
            tokio::task::spawn_blocking(move || changes.commit(b"second change")),
            tokio::task::spawn_blocking(move || events.commit(b"second event")),
        );
        a??;
        b??;

        let state = db.load().await?;
        let vault = Vault::open(&cfg)?;
        let profile = vault.unseal(&state)?;
        assert_eq!(state.revision, 3);
        assert_eq!(
            profile.topics.get("changes").unwrap().as_slice(),
            b"second change"
        );
        assert_eq!(
            profile.topics.get("events").unwrap().as_slice(),
            b"second event"
        );
        assert!(matches!(
            store("changes").commit(&[0; 17]),
            Err(Error::Capacity)
        ));
        assert!(grant.fence.valid());

        // A stale revision must fence this image and every topic using it.
        let sealed = vault.seal(4, &profile, &profile.profiles)?;
        db.save(grant.epoch, state.revision, &sealed).await?;
        let mut stale = store("changes");
        assert!(
            tokio::task::spawn_blocking(move || stale.commit(b"lost change"))
                .await?
                .is_err()
        );
        assert!(!grant.fence.valid());
        assert!(store("events").commit(b"lost event").is_err());
        let state = db.load().await?;
        assert_eq!(state.revision, 4);
        assert_eq!(state.sealed, sealed);
        Ok(())
    }
}
