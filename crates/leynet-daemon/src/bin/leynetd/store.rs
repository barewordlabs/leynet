//! Storage selection is explicit. Never fall back to local state on HA failure.
#[cfg(feature = "raft")]
pub(crate) mod consensus;
mod local;
#[cfg(feature = "postgres")]
mod postgres;
#[cfg(test)]
mod tests;

use crate::{Config, Failure, Result};
use leynet_host::Fence;
use serde::{Deserialize, Serialize};

pub enum Store {
    Local(local::Local),
    #[cfg(feature = "postgres")]
    Postgres(Box<postgres::Store>),
    #[cfg(feature = "raft")]
    Raft(consensus::Client),
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub epoch: i64,
    pub revision: i64,
    pub enabled: bool,
    #[serde(with = "hex::serde")]
    pub sealed: Vec<u8>,
}

pub struct Grant {
    pub epoch: i64,
    pub fence: Fence,
}

impl Drop for Grant {
    fn drop(&mut self) {
        self.fence.revoke();
    }
}

impl State {
    fn validate(&self, role: &str) -> Result<()> {
        if self.epoch < 0
            || self.revision < 0
            || (!self.enabled && (self.revision != 0 || self.epoch != 0))
            || !match role {
                "owner" => (104..=leynet_host::STORE_BYTES + 104).contains(&self.sealed.len()),
                "relay" => self.enabled && self.sealed.is_empty() && self.revision == 0,
                _ => false,
            }
        {
            return Err(Failure::Storage);
        }
        Ok(())
    }

    fn updated(&self, epoch: i64, revision: i64, sealed: &[u8]) -> Result<Self> {
        if !self.enabled || self.revision != revision || self.epoch != epoch {
            return Err(Failure::Fenced);
        }
        let next = Self {
            epoch,
            revision: revision.checked_add(1).ok_or(Failure::Fenced)?,
            enabled: true,
            sealed: sealed.to_vec(),
        };
        next.validate("owner")?;
        Ok(next)
    }
}

impl Store {
    pub fn migrate(cfg: &Config) -> Result<()> {
        #[cfg(feature = "postgres")]
        if cfg.database.is_some() {
            return Err(Failure::Config);
        }
        local::Disk::migrate(cfg)
    }

    pub async fn connect(cfg: &Config) -> Result<Self> {
        #[cfg(feature = "postgres")]
        if cfg.database.is_some() {
            return Ok(Self::Postgres(Box::new(
                postgres::Store::connect(cfg).await?,
            )));
        }
        Ok(Self::Local(local::Local::open(cfg)?))
    }

    pub async fn serving(cfg: &Config) -> Result<Self> {
        #[cfg(feature = "raft")]
        if let Some(options) = &cfg.raft {
            return Ok(Self::Raft(consensus::start(cfg, options).await?));
        }
        Self::connect(cfg).await
    }

    pub async fn insert(&self, sealed: &[u8], enabled: bool) -> Result<()> {
        match self {
            Self::Local(db) => db.insert(sealed, enabled),
            #[cfg(feature = "postgres")]
            Self::Postgres(db) => db.insert(sealed, enabled).await,
            #[cfg(feature = "raft")]
            Self::Raft(_) => Err(Failure::Conflict),
        }
    }

    pub async fn activate(&self, state: &State) -> Result<()> {
        match self {
            Self::Local(db) => db.activate(state),
            #[cfg(feature = "postgres")]
            Self::Postgres(db) => db.activate(state).await,
            #[cfg(feature = "raft")]
            Self::Raft(_) => Err(Failure::Conflict),
        }
    }

    pub async fn load(&self) -> Result<State> {
        match self {
            Self::Local(db) => db.load(),
            #[cfg(feature = "postgres")]
            Self::Postgres(db) => db.load().await,
            #[cfg(feature = "raft")]
            Self::Raft(db) => db.load().await,
        }
    }

    pub async fn acquire(&self, state: &State) -> Result<Option<Grant>> {
        match self {
            Self::Local(db) => db.acquire(state),
            #[cfg(feature = "postgres")]
            Self::Postgres(db) => db.acquire(state).await,
            #[cfg(feature = "raft")]
            Self::Raft(db) => db.acquire(state).await,
        }
    }

    pub async fn renew(&self, grant: &Grant) -> Result<()> {
        match self {
            Self::Local(db) => db.renew(grant),
            #[cfg(feature = "postgres")]
            Self::Postgres(db) => db.renew(grant).await,
            #[cfg(feature = "raft")]
            Self::Raft(db) => db.renew(grant).await,
        }
    }

    pub async fn save(&self, epoch: i64, revision: i64, sealed: &[u8]) -> Result<()> {
        match self {
            Self::Local(db) => db.save(epoch, revision, sealed),
            #[cfg(feature = "postgres")]
            Self::Postgres(db) => db.save(epoch, revision, sealed).await,
            #[cfg(feature = "raft")]
            Self::Raft(db) => db.save(epoch, revision, sealed).await,
        }
    }

    pub async fn release(&self, grant: &Grant) -> Result<()> {
        grant.fence.revoke();
        #[cfg(feature = "postgres")]
        if let Self::Postgres(db) = self {
            return db.release(grant).await;
        }
        Ok(())
    }
}
