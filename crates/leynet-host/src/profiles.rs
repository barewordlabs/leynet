//! Local network profiles. Names are display labels, never passwords.
//!
//! Each additional profile receives a random 16-byte salt and a domain-separated
//! identity derived via `HKDF-SHA256(salt, root, "leynet/v1/profile")`. Profile
//! `0` (`Personal`, or the sole profile of a dedicated resident owner) uses the
//! root secret directly unless salted. External devices use separate slots
//! indexed by the same salts instead of deriving software secrets.

use leynet_core::config::MeshConfig;
use leynet_core::identity::{Identity, KeyHandle, StaticKey};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// Resolve an existing root (None) or an independent key for a profile salt.
/// Provision a new slot on first use of a new salt. Never replace a lost
/// key or return the root for a profile.
pub trait KeyStore: Send + Sync {
    fn slot(&self, salt: Option<[u8; 16]>) -> Result<Arc<dyn StaticKey>>;
}

/// Exercise an application's actual root and profile slots without opening
/// a network. Supply existing salts only, since a provider may provision
/// unknown salts. Success verifies agreement and stable independent mapping,
/// not hardware provenance or lifetime persistence.
pub fn check_key_store(store: &dyn KeyStore, salts: &[[u8; 16]]) -> Result<()> {
    if salts.len() >= MAX_NETWORKS {
        return Err(Error::Capacity);
    }
    if salts
        .iter()
        .enumerate()
        .any(|(i, s)| salts[..i].contains(s))
    {
        return Err(Error::Configuration);
    }
    let mut seen = Vec::with_capacity(salts.len() + 1);
    for salt in std::iter::once(None).chain(salts.iter().copied().map(Some)) {
        let handle = KeyHandle::external(store.slot(salt)?)?;
        if seen
            .iter()
            .any(|(_, public)| *public == handle.public_key())
        {
            return Err(Error::Configuration);
        }
        seen.push((salt, handle.public_key()));
    }
    // Reacquire independently. Do not let the runtime's slot cache hide
    // unstable mappings or failed session release.
    for (salt, expected) in seen.into_iter().rev() {
        if KeyHandle::external(store.slot(salt)?)?.public_key() != expected {
            return Err(Error::Authentication);
        }
    }
    Ok(())
}

type Slots = BTreeMap<Option<[u8; 16]>, KeyHandle>;

pub(crate) enum Root {
    Software(Zeroizing<[u8; 32]>),
    External(Arc<dyn KeyStore>, Mutex<Slots>),
}

impl Root {
    pub(crate) fn external(store: Arc<dyn KeyStore>) -> Self {
        Self::External(store, Mutex::new(Slots::new()))
    }

    pub(crate) fn resolve(&self, salt: Option<[u8; 16]>) -> Result<KeyHandle> {
        match self {
            Self::Software(root) => Ok(match salt {
                None => Identity::from_secret(**root)?,
                Some(salt) => Identity::derive_profile(root, &salt)?,
            }
            .into()),
            Self::External(store, cache) => {
                let mut slots = cache.lock().map_err(|_| Error::State)?;
                if let Some(slot) = slots.get(&salt) {
                    return Ok(slot.clone());
                }
                let slot = KeyHandle::external(store.slot(salt)?)?;
                if slots.values().any(|other| other.id == slot.id) {
                    return Err(Error::Configuration);
                }
                if slots.len() >= MAX_NETWORKS {
                    return Err(Error::Capacity);
                }
                slots.insert(salt, slot.clone());
                Ok(slot)
            }
        }
    }
}

use leynet_core::mesh::{Contact, Mesh};
use leynet_core::rendezvous;
use leynet_core::{Error, Result};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const PERSONAL: &str = "Personal";
pub const MAX_NETWORKS: usize = 8;
pub const STORE_BYTES: usize = 256 * 1024;
/// Application profiles have a separate budget from sealed resident and Raft payloads.
pub const PROFILE_BYTES: usize = 24 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub owner: bool,
    pub meeting: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    group: Option<Group>,
    name: String,
    salt: Option<[u8; 16]>,
    peers: Vec<Contact>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(try_from = "StoredProfiles")]
pub struct Profiles {
    format_version: u16,
    selected: usize,
    networks: Vec<Profile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredProfiles {
    #[serde(default)]
    format_version: u16,
    selected: usize,
    networks: Vec<Profile>,
}

impl TryFrom<StoredProfiles> for Profiles {
    type Error = Error;
    fn try_from(store: StoredProfiles) -> Result<Self> {
        if store.format_version > 1
            || store.selected >= store.networks.len()
            || store.networks.len() > MAX_NETWORKS
            || store
                .networks
                .iter()
                .any(|p| p.peers.len() > leynet_core::mesh::LIMIT)
        {
            return Err(Error::Configuration);
        }
        Ok(Self {
            format_version: 1,
            selected: store.selected,
            networks: store.networks,
        })
    }
}

impl Profiles {
    pub fn personal(peers: Vec<Contact>) -> Self {
        Self {
            format_version: 1,
            selected: 0,
            networks: vec![Profile {
                group: None,
                name: PERSONAL.into(),
                salt: None,
                peers,
            }],
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > PROFILE_BYTES {
            return Err(Error::Capacity);
        }
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Stored {
            Profiles(Profiles),
            Original(Vec<Contact>),
        }
        match serde_json::from_slice(bytes).map_err(|_| Error::Configuration)? {
            Stored::Profiles(store) => Ok(store),
            Stored::Original(peers) if peers.len() <= leynet_core::mesh::LIMIT => {
                Ok(Self::personal(peers))
            }
            Stored::Original(_) => Err(Error::Capacity),
        }
    }

    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let bytes = Zeroizing::new(serde_json::to_vec(self).map_err(|_| Error::Configuration)?);
        if bytes.len() > PROFILE_BYTES {
            return Err(Error::Capacity);
        }
        Ok(bytes)
    }

    /// Original object form for v1 resident payloads during rolling upgrades.
    #[cfg(feature = "resident")]
    pub fn encode_legacy(&self) -> Result<Zeroizing<Vec<u8>>> {
        #[derive(Serialize)]
        struct Legacy<'a> {
            selected: usize,
            networks: &'a [Profile],
        }
        let bytes = Zeroizing::new(
            serde_json::to_vec(&Legacy {
                selected: self.selected,
                networks: &self.networks,
            })
            .map_err(|_| Error::Configuration)?,
        );
        if bytes.len() > STORE_BYTES {
            return Err(Error::Capacity);
        }
        Ok(bytes)
    }

    pub fn group(&self) -> Option<&Group> {
        self.networks[self.selected].group.as_ref()
    }

    pub(crate) fn manage(&mut self, owner: bool, meeting: String) {
        self.networks[self.selected].group = Some(Group { owner, meeting });
    }

    pub fn dedicated(&self) -> bool {
        self.networks.len() == 1
            && self.selected == 0
            && self
                .group()
                .is_some_and(|group| group.owner && !group.meeting.is_empty())
    }

    #[cfg(feature = "resident")]
    pub fn resident(name: String, meeting: String) -> Result<Self> {
        if !valid_name(&name) || name.eq_ignore_ascii_case(PERSONAL) {
            return Err(Error::Configuration);
        }
        rendezvous::validate_endpoint(&meeting)?;
        let mut profiles = Self::personal(Vec::new());
        profiles.networks[0].name = name;
        profiles.manage(true, meeting);
        Ok(profiles)
    }

    /// Separate the selected owner's derived secret from the device root.
    /// Neither the root nor any sibling profile leaves the source device.
    #[cfg(feature = "resident")]
    pub fn take_owner(
        &mut self,
        name: String,
        root: &[u8; 32],
        config: &MeshConfig,
    ) -> Result<(Zeroizing<[u8; 32]>, Self)> {
        self.validate(root, config)?;
        self.select(name, false)?;
        let group = self
            .group()
            .filter(|group| group.owner)
            .ok_or(Error::Denied)?;
        let mut resident = Self::resident(self.name(), group.meeting.clone())?;
        resident.set_peers(self.peers().to_vec());
        let key = self.identity(root)?.storage_key();
        resident.validate(&key, config)?;
        self.remove_selected()?;
        Ok((key, resident))
    }

    pub fn validate(&self, root: &[u8; 32], config: &MeshConfig) -> Result<()> {
        self.validate_with(&Root::Software(Zeroizing::new(*root)), config)
    }

    // Failed enrollment can allocate a provisional slot. Drop references
    // to uncommitted slots before another attempt. The device controls
    // physical retirement, so this never deletes a provisioned key.
    pub(crate) fn retain_slots(&self, root: &Root) -> Result<()> {
        if let Root::External(_, cache) = root {
            cache
                .lock()
                .map_err(|_| Error::State)?
                .retain(|salt, _| self.networks.iter().any(|p| p.salt == *salt));
        }
        Ok(())
    }

    pub(crate) fn cards(&self, root: &Root) -> Result<Vec<String>> {
        self.networks
            .iter()
            .map(|p| Ok(root.resolve(p.salt)?.contact()))
            .collect()
    }

    pub(crate) fn handle(&self, root: &Root) -> Result<KeyHandle> {
        root.resolve(
            self.networks
                .get(self.selected)
                .ok_or(Error::Configuration)?
                .salt,
        )
    }

    pub(crate) fn validate_with(&self, root: &Root, config: &MeshConfig) -> Result<()> {
        config.validate()?;
        if self.selected >= self.networks.len() || self.networks.len() > MAX_NETWORKS {
            return Err(Error::Configuration);
        }
        let mut check_cfg = config.clone();
        check_cfg.relay = false;
        for (index, network) in self.networks.iter().enumerate() {
            if !valid_name(&network.name)
                || (index == 0 && network.name != PERSONAL && !self.dedicated())
                || network.salt.is_none() != (index == 0)
                || self.networks[..index]
                    .iter()
                    .any(|n| n.name.eq_ignore_ascii_case(&network.name) || n.salt == network.salt)
            {
                return Err(Error::Configuration);
            }
            if let Some(group) = &network.group {
                if (index == 0 && !self.dedicated())
                    || (!group.owner && (group.meeting.is_empty() || network.peers.len() != 1))
                    || network
                        .peers
                        .iter()
                        .any(|c| c.endpoint.is_some() || c.meet.is_some() || c.via.is_some())
                {
                    return Err(Error::Configuration);
                }
                if !group.meeting.is_empty() {
                    rendezvous::validate_endpoint(&group.meeting)?;
                }
            }
            Mesh::new(
                root.resolve(network.salt)?,
                network.peers.clone(),
                check_cfg.clone(),
            )?;
        }
        Ok(())
    }

    pub fn identity(&self, root: &[u8; 32]) -> Result<Identity> {
        self.networks
            .get(self.selected)
            .ok_or(Error::Configuration)?
            .identity(root)
    }

    pub fn peers(&self) -> &[Contact] {
        &self.networks[self.selected].peers
    }

    pub(crate) fn set_peers(&mut self, peers: Vec<Contact>) {
        self.networks[self.selected].peers = peers;
    }

    pub fn name(&self) -> String {
        self.networks[self.selected].name.clone()
    }

    pub fn names(&self) -> Vec<String> {
        self.networks.iter().map(|n| n.name.clone()).collect()
    }

    pub(crate) fn remove_selected(&mut self) -> Result<()> {
        if self.selected == 0 {
            return Err(Error::Denied);
        }
        self.networks.remove(self.selected);
        self.selected = 0;
        Ok(())
    }

    pub(crate) fn select(&mut self, name: String, create: bool) -> Result<()> {
        if !valid_name(&name) {
            return Err(Error::Configuration);
        }
        let found = self
            .networks
            .iter()
            .position(|n| n.name.eq_ignore_ascii_case(&name));
        self.selected = match (create, found) {
            (false, Some(index)) => index,
            (true, None) if self.networks.len() < MAX_NETWORKS => {
                self.networks.push(Profile {
                    group: None,
                    name,
                    salt: Some(crate::random()?),
                    peers: Vec::new(),
                });
                self.networks.len() - 1
            }
            _ => return Err(Error::Configuration),
        };
        Ok(())
    }
}

fn valid_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name.trim() == name
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" -_".contains(&b))
}

impl Profile {
    fn identity(&self, root: &[u8; 32]) -> Result<Identity> {
        match self.salt {
            None => Identity::from_secret(*root),
            Some(salt) => Identity::derive_profile(root, &salt),
        }
    }
}

/// Cross-platform profile directory lock using stdlib `File::try_lock*`.
/// Local sessions acquire a shared lock; offline owner moves require exclusive
/// ownership across every local process.
pub fn lock_profiles(directory: &std::path::Path, moving: bool) -> Result<std::fs::File> {
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(directory.join(".profiles.lock"))?;
    if moving {
        lock.try_lock()
    } else {
        lock.try_lock_shared()
    }
    .map_err(|_| Error::State)?;
    Ok(lock)
}

#[cfg(all(test, feature = "resident"))]
mod tests {
    use super::*;

    #[test]
    fn relocation_preserves_only_the_chosen_identity() -> Result<()> {
        let root = [34; 32];
        let cfg = MeshConfig::default();
        let mut profiles = Profiles::personal(vec![]);
        profiles.select("Other".into(), true)?;
        let other = profiles.identity(&root)?.contact();
        profiles.select("Group".into(), true)?;
        profiles.manage(true, "127.0.0.1:48774".into());
        let expected = profiles.identity(&root)?.contact();
        let (key, group) = profiles.take_owner("Group".into(), &root, &cfg)?;
        assert_ne!(root, *key);
        assert_eq!(group.identity(&key)?.contact(), expected);
        assert_eq!(group.names(), ["Group"]);
        assert_eq!(profiles.names(), ["Personal", "Other"]);
        profiles.select("Other".into(), false)?;
        assert_eq!(profiles.identity(&root)?.contact(), other);
        assert!(profiles.take_owner("Other".into(), &root, &cfg).is_err());
        Ok(())
    }
}

#[cfg(test)]
mod format_tests {
    use super::*;
    #[test]
    fn migrate_original_and_unversioned_stores() -> Result<()> {
        let old = br#"{"selected":0,"networks":[{"name":"Personal","salt":null,"peers":[]}]}"#;
        for input in [b"[]".as_slice(), old] {
            let profiles = Profiles::decode(input)?;
            let bytes = profiles.encode()?;
            assert_eq!(&**bytes, br#"{"format_version":1,"selected":0,"networks":[{"name":"Personal","salt":null,"peers":[]}]}"#);
            assert_eq!(Profiles::decode(&bytes)?.encode()?, bytes);
            #[cfg(feature = "resident")]
            assert_eq!(&**profiles.encode_legacy()?, old);
        }
        for invalid in [
            r#"{"selected":0,"networks":[]}"#,
            r#"{"format_version":2,"selected":0,"networks":[{"name":"Personal","peers":[]}]}"#,
            r#"{"selected":1,"networks":[{"name":"Personal","peers":[]}]}"#,
        ] {
            assert!(Profiles::decode(invalid.as_bytes()).is_err());
            assert!(serde_json::from_str::<Profiles>(invalid).is_err());
        }
        Ok(())
    }
}
