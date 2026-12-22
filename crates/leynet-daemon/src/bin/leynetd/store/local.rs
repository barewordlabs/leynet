//! The writable SAC handle holds exclusive publication authority for the
//! entire service lifetime. Only durable publications become visible.
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use leynet_host::{Fence, LeaseStart};
use sac::{LiveMap, NativeStore};
use serde::{Deserialize, Serialize};

use super::{Grant, State};
use crate::{Config, Failure, Result};

const KEY: &[u8] = b"leynet-v1";
const MAX_FILE: u64 = 128 << 20;

impl From<sac::Error> for Failure {
    fn from(error: sac::Error) -> Self {
        match error {
            sac::Error::Busy => Self::Busy,
            sac::Error::RecoveryRequired => Self::Recovery,
            _ => Self::Storage,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    #[serde(default)]
    format_version: u16,
    cluster: String,
    role: String,
    state: State,
    #[cfg(feature = "raft")]
    #[serde(skip_serializing_if = "Option::is_none")]
    raft: Option<super::consensus::Journal>,
}

pub(super) struct Disk {
    store: NativeStore,
    map: LiveMap,
    pub(super) cluster: String,
    pub(super) role: &'static str,
    pub state: Option<State>,
    #[cfg(feature = "raft")]
    pub journal: Option<super::consensus::Journal>,
    active: Option<Fence>,
    failed: bool,
}

impl Disk {
    pub fn open(cfg: &Config) -> Result<Self> {
        let path = &cfg.state_file;
        #[cfg(feature = "raft")]
        if let Some(r) = &cfg.raft {
            super::consensus::secret(cfg, r)?;
        }
        let parent = path.parent().ok_or(Failure::Config)?.symlink_metadata()?;
        if !parent.is_dir() {
            return Err(Failure::Permissions);
        }
        #[cfg(unix)]
        if parent.mode() & 0o077 != 0 {
            return Err(Failure::Permissions);
        }
        let mut store = match path.symlink_metadata() {
            Ok(meta) => {
                if !meta.is_file() || meta.len() > MAX_FILE {
                    return Err(Failure::Storage);
                }
                #[cfg(unix)]
                if meta.nlink() != 1 || meta.mode() & 0o077 != 0 {
                    return Err(Failure::Permissions);
                }
                NativeStore::open(path, true)?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut incarnation = [0; 16];
                getrandom::fill(&mut incarnation).map_err(|_| Failure::Storage)?;
                NativeStore::create_live(path, incarnation)?
            }
            Err(e) => return Err(e.into()),
        };
        store.set_file_byte_limit(MAX_FILE)?;
        store.set_compression_level(0);
        let map = store.live_map()?;
        let mut disk = Self {
            store,
            map,
            cluster: cfg.cluster.clone(),
            role: cfg.role(),
            state: None,
            #[cfg(feature = "raft")]
            journal: cfg
                .raft
                .as_ref()
                .map(super::consensus::Journal::seed)
                .transpose()?,
            active: None,
            failed: false,
        };
        if disk.store.root().is_some() {
            let record = disk.read()?;
            #[cfg(feature = "raft")]
            {
                match (&record.raft, &cfg.raft) {
                    (Some(log), Some(options)) => log.check(options)?,
                    (None, None) => (),
                    _ => return Err(Failure::Config),
                }
                if let Some(log) = &record.raft {
                    log.restore()?;
                }
                disk.journal = record.raft;
            }
            disk.state = Some(record.state);
        }
        Ok(disk)
    }

    fn read(&self) -> Result<Record> {
        let data = self
            .map
            .reader(&self.store)?
            .get(KEY)?
            .ok_or(Failure::Storage)?;
        let record: Record = serde_json::from_slice(&data).map_err(|_| Failure::Storage)?;
        if record.format_version > 1 || record.cluster != self.cluster || record.role != self.role {
            return Err(Failure::Config);
        }
        record.state.validate(self.role)?;
        Ok(record)
    }

    pub fn migrate(cfg: &Config) -> Result<()> {
        if !cfg.state_file.try_exists()? {
            return Err(Failure::Missing);
        }
        let mut disk = Self::open(cfg)?;
        let state = disk.current()?.clone();
        let legacy = disk.read()?.format_version == 0;
        #[cfg(feature = "raft")]
        let legacy = legacy
            || disk
                .journal
                .as_ref()
                .is_some_and(|log| log.format_version == 0);
        if legacy {
            disk.publish(state)?;
        }
        Ok(())
    }

    #[cfg(all(test, feature = "raft"))]
    pub(super) fn interrupt_snapshot(&mut self) {
        self.store
            .inject_publication_fault_once(sac::PublicationFault::ChunksBarrier);
    }

    pub fn verify(&self) -> Result<()> {
        if self.failed {
            return Err(Failure::Storage);
        }
        self.store.verify_current_path()?;
        Ok(())
    }

    pub fn publish(&mut self, state: State) -> Result<()> {
        self.verify()?;
        state.validate(self.role)?;
        #[cfg(feature = "raft")]
        if let Some(log) = &mut self.journal {
            log.format_version = 1;
        }
        let record = Record {
            format_version: 1,
            cluster: self.cluster.clone(),
            role: self.role.into(),
            state,
            #[cfg(feature = "raft")]
            raft: self.journal.clone(),
        };
        let data = serde_json::to_vec(&record).map_err(|_| Failure::Storage)?;
        // Any failure from here requires reopening the committed generation.
        self.failed = true;
        self.map.set(&mut self.store, KEY, &data)?;
        self.map.publish(&mut self.store)?;
        if self.store.file_len() > MAX_FILE / 2 {
            self.store.compact()?;
            self.map = self.store.live_map()?;
        }
        let saved = self.read()?;
        if saved.format_version != 1 || saved.state != record.state {
            return Err(Failure::Storage);
        }
        #[cfg(feature = "raft")]
        if saved.raft != record.raft {
            return Err(Failure::Storage);
        }
        self.state = Some(saved.state);
        self.failed = false;
        Ok(())
    }

    fn current(&self) -> Result<&State> {
        self.state.as_ref().ok_or(Failure::Missing)
    }
}

impl Drop for Disk {
    fn drop(&mut self) {
        if let Some(f) = &self.active {
            f.revoke();
        }
    }
}

pub struct Local(Mutex<Box<Disk>>);
impl Local {
    pub fn open(cfg: &Config) -> Result<Self> {
        #[cfg(feature = "raft")]
        if cfg
            .raft
            .as_ref()
            .is_some_and(|r| r.id > r.peers.len() as u64)
            && !cfg.state_file.try_exists()?
        {
            return Err(Failure::Missing);
        }
        Ok(Self(Mutex::new(Box::new(Disk::open(cfg)?))))
    }
    fn lock(&self) -> Result<MutexGuard<'_, Box<Disk>>> {
        let disk = self.0.lock().map_err(|_| Failure::Storage)?;
        disk.verify()?;
        Ok(disk)
    }

    #[cfg(test)]
    pub fn fail_next_publish(&self) -> Result<()> {
        self.lock()?
            .store
            .inject_publication_fault_once(sac::PublicationFault::ChunksBarrier);
        Ok(())
    }

    pub fn load(&self) -> Result<State> {
        Ok(self.lock()?.current()?.clone())
    }

    pub fn insert(&self, sealed: &[u8], enabled: bool) -> Result<()> {
        let mut disk = self.lock()?;
        if disk.state.is_some() {
            return Err(Failure::Conflict);
        }
        disk.publish(State {
            epoch: 0,
            revision: 0,
            enabled,
            sealed: sealed.to_vec(),
        })
    }

    pub fn activate(&self, state: &State) -> Result<()> {
        let mut disk = self.lock()?;
        if state.enabled || state != disk.current()? {
            return Err(Failure::Conflict);
        }
        disk.publish(State {
            enabled: true,
            ..state.clone()
        })
    }

    pub fn acquire(&self, state: &State) -> Result<Option<Grant>> {
        let mut disk = self.lock()?;
        #[cfg(feature = "raft")]
        if disk.journal.is_some() {
            return Err(Failure::Config);
        }
        if !state.enabled
            || disk.current()? != state
            || disk.active.as_ref().is_some_and(Fence::valid)
        {
            return Ok(None);
        }
        let epoch = state.epoch.checked_add(1).ok_or(Failure::Fenced)?;
        disk.publish(State {
            epoch,
            ..state.clone()
        })?;
        let fence = Fence::leased(LeaseStart::now(), Duration::from_secs(5));
        disk.active = Some(fence.clone());
        Ok(Some(Grant { epoch, fence }))
    }

    pub fn renew(&self, grant: &Grant) -> Result<()> {
        let disk = self.lock()?;
        if disk.current()?.epoch != grant.epoch
            || !disk.active.as_ref().is_some_and(Fence::valid)
            || !grant.fence.renew(LeaseStart::now())
        {
            return Err(Failure::Fenced);
        }
        Ok(())
    }

    pub fn save(&self, epoch: i64, revision: i64, sealed: &[u8]) -> Result<()> {
        let mut disk = self.lock()?;
        if disk.role != "owner" || !disk.active.as_ref().is_some_and(Fence::valid) {
            return Err(Failure::Fenced);
        }
        let next = disk.current()?.updated(epoch, revision, sealed)?;
        disk.publish(next)
    }
}

#[cfg(test)]
mod migrations {
    use super::*;
    #[test]
    fn upgrade_is_atomic_retryable_and_rejects_future_records() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700))?;
        }
        let file = tmp.path().join("relay.json");
        std::fs::write(&file,serde_json::json!({"cluster":"old","run_dir":tmp.path(),"health":"127.0.0.1:9111","service":{"role":"relay","listen":"127.0.0.1:9100"}}).to_string())?;
        let cfg = Config::read(&file)?;
        assert!(Disk::migrate(&cfg).is_err());
        assert!(!cfg.state_file.exists());
        let legacy=br#"{"cluster":"old","role":"relay","state":{"epoch":23,"revision":0,"enabled":true,"sealed":""}}"#;
        let mut refused = 0;
        for (case, fault) in [
            sac::PublicationFault::ChunksBarrier,
            sac::PublicationFault::SlotWrite { bytes: 87 },
            sac::PublicationFault::SlotWrite { bytes: 1 },
            sac::PublicationFault::SlotWrite { bytes: 4095 },
            sac::PublicationFault::SlotSync,
        ]
        .into_iter()
        .enumerate()
        {
            let mut cfg = Config::read(&file)?;
            cfg.state_file = tmp.path().join(format!("migration-{case}.sac"));
            let mut disk = Disk::open(&cfg)?;
            disk.map.set(&mut disk.store, KEY, legacy)?;
            disk.map.publish(&mut disk.store)?;
            drop(disk);
            let backup = tmp.path().join(format!("closed-{case}.sac"));
            std::fs::copy(&cfg.state_file, &backup)?;
            let mut disk = Disk::open(&cfg)?;
            assert_eq!(disk.read()?.format_version, 0);
            let original = disk.current()?.clone();
            disk.store.inject_publication_fault_once(fault);
            assert!(disk.publish(original.clone()).is_err());
            drop(disk);
            // A torn slot cannot prove the latest durable epoch. Never
            // automatically roll a voter back to an older generation.
            let damaged = std::fs::read(&cfg.state_file)?;
            match Disk::migrate(&cfg) {
                Err(Failure::Recovery) => {
                    refused += 1;
                    assert_eq!(std::fs::read(&cfg.state_file)?, damaged);
                    std::fs::rename(
                        &cfg.state_file,
                        tmp.path().join(format!("preserved-{case}.sac")),
                    )?;
                    // This copy was closed immediately before the offline
                    // operation. No serving or vote could intervene.
                    std::fs::copy(backup, &cfg.state_file)?;
                    Disk::migrate(&cfg)?;
                }
                other => other?,
            }
            Disk::migrate(&cfg)?;
            let disk = Disk::open(&cfg)?;
            let record = disk.read()?;
            assert!(record.state == original);
            assert_eq!(record.format_version, 1);
        }
        assert!(refused > 0);
        let mut cfg = cfg;
        cfg.state_file = tmp.path().join("migration-0.sac");
        let mut disk = Disk::open(&cfg)?;
        let mut record = disk.read()?;
        record.format_version = 2;
        disk.map
            .set(&mut disk.store, KEY, &serde_json::to_vec(&record).unwrap())?;
        disk.map.publish(&mut disk.store)?;
        drop(disk);
        assert!(Disk::migrate(&cfg).is_err());
        Ok(())
    }
}
