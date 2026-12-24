//! Transfer only committed state. A joining learner gets no vote or suffix
//! from the donor. Disaster recovery creates a disjoint transport domain.
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use zeroize::Zeroizing;

use super::{Disk, Journal, State, secret};
use crate::{Config, Failure, Result, config::private_file};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Export {
    format_version: u16,
    cluster: String,
    role: String,
    state: State,
    log: Journal,
}

fn cipher(key: &[u8; 32]) -> XChaCha20Poly1305 {
    let bytes = Zeroizing::new(<[u8; 32]>::from(
        Sha256::new()
            .chain_update(b"leynet/raft/export/v1")
            .chain_update(key)
            .finalize(),
    ));
    XChaCha20Poly1305::new((&*bytes).into())
}

pub(super) fn capture(disk: &Disk, learner: Option<u64>) -> Result<Export> {
    let mut log = disk.log()?.clone();
    if learner.is_some() && log.members().learner != learner {
        return Err(Failure::Conflict);
    }
    log.id = learner.unwrap_or(0);
    log.tail.clear();
    log.vote = 0;
    Ok(Export {
        format_version: 1,
        cluster: disk.cluster.clone(),
        role: disk.role.into(),
        state: disk.applied()?.clone(),
        log,
    })
}

pub(super) fn write(image: Export, key: &[u8; 32], path: &Path) -> Result<()> {
    #[cfg(test)]
    if path
        .file_name()
        .is_some_and(|name| name == "delayed-backup.bin")
    {
        std::thread::sleep(std::time::Duration::from_secs(4));
    }
    let plain = Zeroizing::new(serde_json::to_vec(&image).map_err(|_| Failure::Storage)?);
    let mut nonce = [0; 24];
    getrandom::fill(&mut nonce).map_err(|_| Failure::Seal)?;
    let sealed = cipher(key)
        .encrypt(XNonce::from_slice(&nonce), plain.as_slice())
        .map_err(|_| Failure::Seal)?;
    let dir = path
        .parent()
        .filter(|p| p.is_absolute())
        .ok_or(Failure::Config)?;
    let meta = dir.symlink_metadata()?;
    if !meta.is_dir() {
        return Err(Failure::Permissions);
    }
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        if meta.mode() & 0o077 != 0 {
            return Err(Failure::Permissions);
        }
        opts.mode(0o600);
    }
    #[cfg(windows)]
    let _guard = crate::windows::directory(dir)?;
    let mut f = opts.open(path)?;
    #[cfg(windows)]
    crate::windows::private(&f)?;
    f.write_all(&nonce)?;
    f.write_all(&sealed)?;
    f.sync_all()?;
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}

pub(crate) fn install(
    cfg: &Config,
    input: &Path,
    recovery: Option<(&Path, i64, bool)>,
) -> Result<()> {
    let options = cfg.raft.as_ref().ok_or(Failure::Config)?;
    let current = secret(cfg, options)?;
    let key = match recovery {
        Some((previous, _, true)) => {
            let bytes = private_file(previous, 32)?;
            if bytes.as_slice() == [0; 32] || bytes.as_slice() == current.as_slice() {
                return Err(Failure::Config);
            }
            Zeroizing::new(<[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| Failure::Config)?)
        }
        Some(_) => return Err(Failure::Refused),
        None => current,
    };
    let data = private_file(input, 1024 * 1024)?;
    let (nonce, sealed) = data.split_first_chunk::<24>().ok_or(Failure::Seal)?;
    let plain = Zeroizing::new(
        cipher(&key)
            .decrypt(XNonce::from_slice(nonce), sealed)
            .map_err(|_| Failure::Seal)?,
    );
    let image: Export = serde_json::from_slice(&plain).map_err(|_| Failure::Storage)?;
    if image.format_version != 1
        || image.cluster != cfg.cluster
        || image.role != cfg.role()
        || !image.state.enabled
        || image.log.format_version != 1
        || !image.log.tail.is_empty()
        || image.log.vote != 0
    {
        return Err(Failure::Config);
    }
    image.state.validate(cfg.role())?;
    if cfg.role() == "owner" {
        let owner = crate::identity::Vault::open(cfg)?.unseal(&image.state)?;
        owner.profiles.validate(
            &owner.key,
            &cfg.service.owner_host_config()?.mesh_config(false),
        )?;
        if !owner.profiles.dedicated() {
            return Err(Failure::Config);
        }
    }
    let journal = if let Some((_, revision, _)) = recovery {
        if image.log.id != 0 || image.state.revision != revision {
            return Err(Failure::Conflict);
        }
        let mut fresh = Journal::seed(options)?;
        fresh.term = image.log.term.checked_add(1).ok_or(Failure::Consensus)?;
        fresh
    } else {
        if image.log.id != options.id || image.log.members().learner != Some(options.id) {
            return Err(Failure::Conflict);
        }
        image.log
    };
    journal.check(options)?;
    journal.restore()?;
    if cfg.state_file.try_exists()? {
        return Err(Failure::Conflict);
    }
    let mut disk = Disk::open(cfg)?;
    if disk.state.is_some() {
        return Err(Failure::Conflict);
    }
    disk.journal = Some(journal);
    disk.publish(image.state)
}
