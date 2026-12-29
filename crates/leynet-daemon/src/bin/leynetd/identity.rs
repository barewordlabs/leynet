//! Seal just the resident key and its own roster. The backend never needs
//! the wrapping key, the original device root or any other network.

use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use leynet_core::identity::Identity;
use leynet_host::{PROFILE_BYTES, Profiles, lock_profiles};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::config::{Config, Service, private_file};
use crate::store::{State, Store};
use crate::topic_state::{NAMED_SECTION, TopicState};
use crate::{Failure, Result};

// Key and move fingerprint, then the length of the optional topic log.
const HEADER: usize = 64 + 4;

pub struct Vault {
    key: Zeroizing<[u8; 32]>,
    cluster: String,
    capacity: usize,
}

pub struct Owner {
    pub topics: TopicState,
    pub key: Zeroizing<[u8; 32]>,
    pub profiles: Profiles,
    moved: [u8; 32],
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0; N];
    getrandom::fill(&mut b).map_err(|_| Failure::Seal)?;
    Ok(b)
}

fn exact(bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    Ok(Zeroizing::new(bytes.try_into().map_err(|_| Failure::Seal)?))
}

impl Vault {
    pub fn open(cfg: &Config) -> Result<Self> {
        let Service::Owner { key_file, .. } = &cfg.service else {
            return Err(Failure::Config);
        };
        let key = exact(&private_file(key_file, 32)?)?;
        if *key == [0; 32] {
            return Err(Failure::Seal);
        }
        Ok(Self {
            key,
            cluster: cfg.cluster.clone(),
            capacity: cfg.vault_bytes(),
        })
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    fn binding(&self, revision: i64) -> Vec<u8> {
        [
            b"leynet/v1/resident-owner\0".as_slice(),
            &revision.to_be_bytes(),
            self.cluster.as_bytes(),
        ]
        .concat()
    }

    pub fn seal(&self, revision: i64, owner: &Owner, profiles: &Profiles) -> Result<Vec<u8>> {
        let nonce = random::<24>()?;
        let profile = profiles.encode()?;
        let topic_len = owner.topics.len();
        if profile.len() + topic_len > self.capacity {
            return Err(Failure::Full);
        }
        let mut body = Zeroizing::new(Vec::with_capacity(HEADER + topic_len + profile.len()));
        body.extend_from_slice(owner.key.as_slice());
        body.extend_from_slice(&owner.moved);
        owner.topics.encode(&mut body);
        body.extend_from_slice(&profile);
        let encrypted = XChaCha20Poly1305::new((&*self.key).into())
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &body,
                    aad: &self.binding(revision),
                },
            )
            .map_err(|_| Failure::Seal)?;
        Ok([nonce.as_slice(), &encrypted].concat())
    }

    pub fn unseal(&self, state: &State) -> Result<Owner> {
        let (nonce, encrypted) = state
            .sealed
            .split_first_chunk::<24>()
            .ok_or(Failure::Seal)?;
        let body = Zeroizing::new(
            XChaCha20Poly1305::new((&*self.key).into())
                .decrypt(
                    nonce.into(),
                    Payload {
                        msg: encrypted,
                        aad: &self.binding(state.revision),
                    },
                )
                .map_err(|_| Failure::Seal)?,
        );
        let (header, rest) = body.split_first_chunk::<64>().ok_or(Failure::Seal)?;
        let (len, rest) = rest.split_first_chunk::<4>().ok_or(Failure::Seal)?;
        let len = u32::from_be_bytes(*len);
        if rest.len() > self.capacity {
            return Err(Failure::Full);
        }
        let (topic, profile) = rest
            .split_at_checked((len & !NAMED_SECTION) as usize)
            .ok_or(Failure::Seal)?;
        Ok(Owner {
            topics: TopicState::decode(len & NAMED_SECTION != 0, topic)?,
            key: exact(&header[..32])?,
            moved: header[32..].try_into().map_err(|_| Failure::Seal)?,
            profiles: Profiles::decode(profile)?,
        })
    }
}

pub async fn initialize(
    cfg: &Config,
    db: &Store,
    name: Option<String>,
    meeting: Option<String>,
) -> Result<()> {
    let sealed = match &cfg.service {
        Service::Owner { .. } => {
            let profiles = Profiles::resident(
                name.ok_or(Failure::Config)?,
                meeting.ok_or(Failure::Config)?,
            )?;
            let owner = Owner {
                topics: TopicState::Empty,
                key: Identity::generate()?.storage_key(),
                profiles,
                moved: [0; 32],
            };
            Vault::open(cfg)?.seal(0, &owner, &owner.profiles)?
        }
        Service::Relay { .. } if name.is_none() && meeting.is_none() => Vec::new(),
        _ => return Err(Failure::Config),
    };
    db.insert(&sealed, true).await
}

// Write a private sibling and fsync both sides of the rename. The original
// stays authoritative until the disabled, encrypted copy reads back.
fn replace(directory: &Path, previous: &[u8], remaining: &[u8]) -> Result<()> {
    let target = directory.join("peers.json");
    let temp = directory.join(format!(".move-{}", hex::encode(random::<16>()?)));
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(&temp)?;
    let result = (|| {
        file.write_all(remaining)?;
        file.sync_all()?;
        drop(file);
        if private_file(&target, PROFILE_BYTES)?.as_slice() != previous {
            return Err(Failure::Conflict);
        }
        fs::rename(&temp, &target)?;
        #[cfg(unix)]
        fs::File::open(directory)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

fn fingerprint(root: &[u8; 32], name: &str, remaining: &[u8]) -> Result<[u8; 32]> {
    let identity = Identity::from_secret(*root)?;
    Ok(Sha256::new()
        .chain_update(identity.contact().as_bytes())
        .chain_update(name.as_bytes())
        .chain_update([0])
        .chain_update(remaining)
        .finalize()
        .into())
}

/// Repeating the exact move after an interrupted publication can complete
/// either side of the local rename. A different profile or directory fails.
pub async fn move_owner(cfg: &Config, db: &Store, dir: &Path, name: String) -> Result<()> {
    let vault = Vault::open(cfg)?;
    let mesh_cfg = cfg.service.owner_host_config()?.mesh_config(false);
    let _lock = lock_profiles(dir, true).map_err(|_| Failure::Busy)?;
    let root = exact(&private_file(&dir.join("identity"), 32)?)?;
    let before = private_file(&dir.join("peers.json"), PROFILE_BYTES)?;
    let mut profiles = Profiles::decode(&before)?;
    let state = match db.load().await {
        Ok(s) if !s.enabled && s.revision == 0 => s,
        Ok(_) => return Err(Failure::Conflict),
        Err(Failure::Missing) => {
            let (key, selected) = profiles.take_owner(name.clone(), &root, &mesh_cfg)?;
            let moved = fingerprint(&root, &name, &profiles.encode()?)?;
            let owner = Owner {
                topics: TopicState::Empty,
                key,
                profiles: selected,
                moved,
            };
            db.insert(&vault.seal(0, &owner, &owner.profiles)?, false)
                .await?;
            db.load().await?
        }
        Err(e) => return Err(e),
    };
    let owner = vault.unseal(&state)?;
    if state.enabled || state.revision != 0 {
        return Err(Failure::Conflict);
    }
    if owner.moved != fingerprint(&root, &name, &before)? {
        let mut source = Profiles::decode(&before)?;
        let (key, selected) = source.take_owner(name.clone(), &root, &mesh_cfg)?;
        let remaining = source.encode()?;
        if key != owner.key
            || selected.encode()? != owner.profiles.encode()?
            || owner.moved != fingerprint(&root, &name, &remaining)?
        {
            return Err(Failure::Conflict);
        }
        replace(dir, &before, &remaining)?;
    }
    db.activate(&state).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use leynet_core::identity::format_contact_card;
    use leynet_core::mesh::{Access, Contact, LIMIT};

    /// The owner's profile after approving this many members.
    fn enroll(owner: &mut Owner, members: usize) -> Result<()> {
        let roster: Vec<_> = (0..members)
            .map(|n| Contact {
                name: format!("Workspace {n:04x}"),
                card: format_contact_card(&Sha256::digest(n.to_be_bytes()).into()),
                endpoint: None,
                access: Access::Services,
                via: None,
                meet: None,
                automatic: false,
            })
            .collect();
        let json = |e| Failure::Parse(e);
        let mut value: serde_json::Value =
            serde_json::from_slice(&owner.profiles.encode()?).map_err(json)?;
        value["networks"][0]["peers"] = serde_json::to_value(roster).map_err(json)?;
        owner.profiles = Profiles::decode(&serde_json::to_vec(&value).map_err(json)?)?;
        assert_eq!(owner.profiles.peers().len(), members);
        Ok(())
    }

    #[test]
    fn a_full_network_survives_a_restart() -> Result<()> {
        let mut vault = Vault {
            key: Zeroizing::new([19; 32]),
            cluster: "full".into(),
            capacity: leynet_host::RESIDENT_BYTES,
        };
        let mut owner = Owner {
            topics: TopicState::Empty,
            key: Identity::generate()?.storage_key(),
            profiles: Profiles::resident("Workspace".into(), "meet.example.com".into())?,
            moved: [0; 32],
        };
        enroll(&mut owner, LIMIT)?;
        let state = State {
            enabled: true,
            epoch: 1,
            revision: 2,
            sealed: vault.seal(2, &owner, &owner.profiles)?,
        };
        let restored = vault.unseal(&state)?.profiles;
        assert_eq!(restored.peers().len(), LIMIT);
        assert!(restored.peers() == owner.profiles.peers());
        // Raft copies the vault in one message. The documentation promises
        // this many members, and more must fail before anything is stored.
        vault.capacity = leynet_host::STORE_BYTES;
        enroll(&mut owner, 1300)?;
        assert!(vault.seal(2, &owner, &owner.profiles).is_ok());
        enroll(&mut owner, LIMIT)?;
        assert!(matches!(
            vault.seal(2, &owner, &owner.profiles),
            Err(Failure::Full)
        ));
        Ok(())
    }

    #[test]
    fn encrypted_state_binds_the_cluster_revision_and_key() -> Result<()> {
        let mut vault = Vault {
            key: Zeroizing::new([19; 32]),
            cluster: "one".into(),
            capacity: leynet_host::RESIDENT_BYTES,
        };
        let owner = Owner {
            topics: TopicState::Empty,
            key: Identity::generate()?.storage_key(),
            profiles: Profiles::resident("Private".into(), "127.0.0.1:4321".into())?,
            moved: [0; 32],
        };
        let mut state = State {
            enabled: true,
            epoch: 1,
            revision: 2,
            sealed: vault.seal(2, &owner, &owner.profiles)?,
        };
        assert_eq!(vault.unseal(&state)?.key.as_slice(), owner.key.as_slice());
        state.revision = 1;
        assert!(vault.unseal(&state).is_err());
        state.revision = 2;
        vault.cluster = "two".into();
        assert!(vault.unseal(&state).is_err());
        vault.cluster = "one".into();
        state.sealed[26] ^= 1;
        assert!(vault.unseal(&state).is_err());
        Ok(())
    }
}
